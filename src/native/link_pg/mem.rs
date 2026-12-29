//! In-memory `LinkStore` with the real schema's constraints, for the deterministic tests.

use std::collections::BTreeMap;

use super::{model::*, store::*};
use crate::native::{Db, Expiry, FenceToken, Namespace, Reply, dispatch};

#[derive(Clone)]
pub(crate) struct MemState {
    pub namespace: Namespace,
    pub expected_save_version: u32,
    pub meta: Meta,
    pub ceilings: BTreeMap<Seq, i64>,
    pub last_values: BTreeMap<Seq, i64>,
    pub nodes: BTreeMap<String, Node>,
    pub certs: BTreeMap<[u8; 32], Cert>,
    pub boots: BTreeMap<(String, Bytes), Boot>,
    pub games: BTreeMap<i64, Game>,
    pub leases: BTreeMap<i64, Lease>,
    pub fences: BTreeMap<String, Fence>,
    pub groups: BTreeMap<Id16, Group>,
    pub receipts: BTreeMap<(Id16, i64), Receipt>,
    pub bindings: BTreeMap<String, Binding>,
    pub dev_menu: BTreeMap<String, DevMenuAccount>,
    pub hosting_blocks: BTreeMap<HostTarget, HostingBlock>,
    pub restore_hold: bool,
    pub invites: BTreeMap<i64, Invite>,
    pub invited_accounts: BTreeMap<String, InvitedAccount>,
    pub devices: BTreeMap<DeviceKey, Device>,
    pub owner_proofs: BTreeMap<String, OwnerProof>,
    pub keys: BTreeMap<i16, TicketKey>,
    pub key_acks: BTreeMap<(String, i16), Ts>,
    pub audit_events: BTreeMap<(String, Id16, u64), AuditEventRow>,
    pub audit_alerts: BTreeMap<i64, AuditAlertRow>,
    pub next_alert_id: i64,
    pub db: Db,
}

impl MemState {
    pub(crate) fn new(namespace: Namespace, incarnation: Id16) -> Self {
        Self {
            namespace,
            expected_save_version: d2_save::d2r::DEFAULT_VERSION,
            meta: Meta {
                version: 1,
                incarnation,
                hub_boot_epoch: 0,
                auth_watermark: Ts::MIN,
                max_key_id: 0,
                journal_seq: 0,
                journal_head: None,
                restore_generation: 0,
            },
            ceilings: Seq::ALL.into_iter().map(|s| (s, CEILING_BLOCK)).collect(),
            last_values: BTreeMap::new(),
            nodes: BTreeMap::new(),
            certs: BTreeMap::new(),
            boots: BTreeMap::new(),
            games: BTreeMap::new(),
            leases: BTreeMap::new(),
            fences: BTreeMap::new(),
            groups: BTreeMap::new(),
            receipts: BTreeMap::new(),
            bindings: BTreeMap::new(),
            dev_menu: BTreeMap::new(),
            hosting_blocks: BTreeMap::new(),
            restore_hold: false,
            invites: BTreeMap::new(),
            invited_accounts: BTreeMap::new(),
            devices: BTreeMap::new(),
            owner_proofs: BTreeMap::new(),
            keys: BTreeMap::new(),
            key_acks: BTreeMap::new(),
            audit_events: BTreeMap::new(),
            audit_alerts: BTreeMap::new(),
            next_alert_id: 1,
            db: Db::new(),
        }
    }
}

/// A transaction over a private copy of the state. Savepoints stack snapshots.
pub(crate) struct MemStore<'a> {
    pub state: &'a mut MemState,
    savepoints: Vec<(String, MemState)>,
}

impl<'a> MemStore<'a> {
    pub(crate) fn new(state: &'a mut MemState) -> Self {
        Self {
            state,
            savepoints: Vec::new(),
        }
    }
}

fn check_game(game: &Game) -> TxResult<()> {
    // The schema CHECKs of §R5.7.
    let unset = [
        game.local_id.is_none(),
        game.opened_boot.is_none(),
        game.opened_gen.is_none(),
    ];
    if unset.iter().any(|&u| u != unset[0]) {
        return Err(TxError::Invalid(
            "games check: open fields are all or nothing",
        ));
    }
    if !matches!(game.state, GameState::Reserved | GameState::Aborted) && game.local_id.is_none() {
        return Err(TxError::Invalid(
            "games check: local_id required once opened",
        ));
    }
    if game.state == GameState::Reserved && game.reserved_until.is_none() {
        return Err(TxError::Invalid(
            "games check: reserved needs reserved_until",
        ));
    }
    if game.local_id.is_some_and(|id| !(1..=65534).contains(&id)) {
        return Err(TxError::Invalid("games check: local_id range"));
    }
    Ok(())
}

fn check_lease(lease: &Lease) -> TxResult<()> {
    let sizes = lease.device_key.as_ref().is_none_or(|key| key.len() == 32);
    let ending = lease.seat_end_at.is_some();
    let only_classic = lease.classic || (lease.device_key.is_none() && !ending);
    let reason = lease.seat_end_reason;
    if !sizes
        || !only_classic
        || reason.is_some() != ending
        || reason.is_some_and(|r| !(1..=3).contains(&r))
    {
        return Err(TxError::Invalid("constraint violation"));
    }
    Ok(())
}

impl LinkStore for MemStore<'_> {
    fn auth_tick(&mut self, hub_now: Ts) -> TxResult<Ts> {
        self.state.meta.auth_watermark = self.state.meta.auth_watermark.max(hub_now);
        Ok(self.state.meta.auth_watermark)
    }

    fn meta(&mut self) -> TxResult<Meta> {
        Ok(self.state.meta.clone())
    }

    fn set_journal(&mut self, seq: i64, head: &[u8]) -> TxResult<()> {
        self.state.meta.journal_seq = seq;
        self.state.meta.journal_head = Some(head.to_vec());
        Ok(())
    }

    fn set_incarnation(&mut self, incarnation: Id16, restore_generation: i64) -> TxResult<()> {
        self.state.meta.incarnation = incarnation;
        self.state.meta.restore_generation = restore_generation;
        Ok(())
    }

    fn bump_hub_boot_epoch(&mut self) -> TxResult<i64> {
        self.state.meta.hub_boot_epoch += 1;
        Ok(self.state.meta.hub_boot_epoch)
    }

    fn set_max_key_id(&mut self, key_id: i16) -> TxResult<()> {
        self.state.meta.max_key_id = key_id;
        Ok(())
    }

    fn next_seq(&mut self, seq: Seq) -> TxResult<i64> {
        let next = self.state.last_values.get(&seq).copied().unwrap_or(0) + 1;
        if next > self.state.ceilings[&seq] {
            return Err(TxError::SeqExhausted(seq));
        }
        self.state.last_values.insert(seq, next);
        Ok(next)
    }

    fn seq_ceiling(&mut self, seq: Seq) -> TxResult<i64> {
        Ok(self.state.ceilings[&seq])
    }

    fn alter_ceiling(&mut self, seq: Seq, ceiling: i64) -> TxResult<()> {
        if ceiling < self.state.last_values.get(&seq).copied().unwrap_or(0) {
            return Err(TxError::Invalid("MAXVALUE below the sequence's last value"));
        }
        self.state.ceilings.insert(seq, ceiling);
        Ok(())
    }

    fn floor_seq(&mut self, seq: Seq, floor: i64) -> TxResult<()> {
        if floor > self.state.ceilings[&seq] {
            return Err(TxError::Invalid("setval beyond MAXVALUE"));
        }
        let last = self.state.last_values.entry(seq).or_insert(0);
        *last = (*last).max(floor);
        Ok(())
    }

    fn node(&mut self, node_id: &str) -> TxResult<Option<Node>> {
        Ok(self.state.nodes.get(node_id).cloned())
    }

    fn nodes(&mut self) -> TxResult<Vec<Node>> {
        Ok(self.state.nodes.values().cloned().collect())
    }

    fn put_node(&mut self, node: &Node) -> TxResult<()> {
        if self
            .state
            .nodes
            .values()
            .any(|n| n.node_id != node.node_id && n.gsid == node.gsid)
        {
            return Err(TxError::Invalid("duplicate gsid"));
        }
        self.state.nodes.insert(node.node_id.clone(), node.clone());
        Ok(())
    }

    fn certs(&mut self, node_id: &str) -> TxResult<Vec<Cert>> {
        Ok(self
            .state
            .certs
            .values()
            .filter(|c| c.node_id == node_id)
            .cloned()
            .collect())
    }

    fn unrevoked_certs(&mut self) -> TxResult<Vec<Cert>> {
        let nodes = &self.state.nodes;
        Ok(self
            .state
            .certs
            .values()
            .filter(|c| nodes.get(&c.node_id).is_some_and(|n| n.revoked_at.is_none()))
            .cloned()
            .collect())
    }

    fn cert_by_fp(&mut self, fp: &[u8; 32]) -> TxResult<Option<Cert>> {
        Ok(self.state.certs.get(fp).cloned())
    }

    fn put_cert(&mut self, cert: &Cert) -> TxResult<()> {
        if self
            .state
            .certs
            .values()
            .any(|c| c.fp != cert.fp && c.node_id == cert.node_id && c.role == cert.role)
        {
            return Err(TxError::Invalid("node_certs_role unique violation"));
        }
        self.state.certs.insert(cert.fp, cert.clone());
        Ok(())
    }

    fn delete_cert(&mut self, fp: &[u8; 32]) -> TxResult<()> {
        self.state.certs.remove(fp);
        Ok(())
    }

    fn delete_node_certs(&mut self, node_id: &str) -> TxResult<()> {
        self.state.certs.retain(|_, c| c.node_id != node_id);
        Ok(())
    }

    fn boot(&mut self, node_id: &str, boot_id: &[u8]) -> TxResult<Option<Boot>> {
        Ok(self
            .state
            .boots
            .get(&(node_id.to_owned(), boot_id.to_vec()))
            .cloned())
    }

    fn current_boot(&mut self, node_id: &str) -> TxResult<Option<Boot>> {
        Ok(self
            .state
            .boots
            .values()
            .find(|b| b.node_id == node_id && b.state == BootState::Current)
            .cloned())
    }

    fn put_boot(&mut self, boot: &Boot) -> TxResult<()> {
        if boot.state == BootState::Current
            && self.state.boots.values().any(|b| {
                b.node_id == boot.node_id
                    && b.state == BootState::Current
                    && b.boot_id != boot.boot_id
            })
        {
            return Err(TxError::Invalid("node_boots_current unique violation"));
        }
        self.state
            .boots
            .insert((boot.node_id.clone(), boot.boot_id.clone()), boot.clone());
        Ok(())
    }

    fn supersede_all_boots(&mut self, at: Ts) -> TxResult<()> {
        for boot in self.state.boots.values_mut() {
            boot.state = BootState::Superseded;
            boot.changed_at = at;
        }
        Ok(())
    }

    fn supersede_node_boots(&mut self, node_id: &str, at: Ts) -> TxResult<()> {
        for boot in self.state.boots.values_mut() {
            if boot.node_id == node_id {
                boot.state = BootState::Superseded;
                boot.changed_at = at;
            }
        }
        Ok(())
    }

    fn game(&mut self, game_uid: i64) -> TxResult<Option<Game>> {
        Ok(self.state.games.get(&game_uid).cloned())
    }

    fn put_game(&mut self, game: &Game, insert: bool) -> TxResult<bool> {
        check_game(game)?;
        if insert == self.state.games.contains_key(&game.game_uid) {
            return Ok(false);
        }
        if game.state == GameState::Open
            && self.state.games.values().any(|g| {
                g.game_uid != game.game_uid
                    && g.state == GameState::Open
                    && g.node_id == game.node_id
                    && g.local_id == game.local_id
            })
        {
            return Ok(false);
        }
        self.state.games.insert(game.game_uid, game.clone());
        Ok(true)
    }

    fn games_of_node(&mut self, node_id: &str, states: &[GameState]) -> TxResult<Vec<Game>> {
        Ok(self
            .state
            .games
            .values()
            .filter(|g| g.node_id == node_id && states.contains(&g.state))
            .cloned()
            .collect())
    }

    fn expired_reservations(&mut self, now: Ts) -> TxResult<Vec<Game>> {
        Ok(self
            .state
            .games
            .values()
            .filter(|g| {
                g.state == GameState::Reserved && g.reserved_until.is_some_and(|u| u <= now)
            })
            .cloned()
            .collect())
    }

    fn all_games(&mut self, states: &[GameState]) -> TxResult<Vec<Game>> {
        Ok(self
            .state
            .games
            .values()
            .filter(|g| states.contains(&g.state))
            .cloned()
            .collect())
    }

    fn lease(&mut self, lease_id: i64) -> TxResult<Option<Lease>> {
        Ok(self.state.leases.get(&lease_id).cloned())
    }

    fn leases(&mut self, ids: &[i64]) -> TxResult<Vec<Lease>> {
        let wanted: std::collections::BTreeSet<_> = ids.iter().collect();
        Ok(self
            .state
            .leases
            .values()
            .filter(|l| wanted.contains(&l.lease_id))
            .cloned()
            .collect())
    }

    fn insert_lease(&mut self, lease: &Lease) -> TxResult<bool> {
        check_lease(lease)?;
        if self.state.leases.contains_key(&lease.lease_id) {
            return Ok(false);
        }
        if lease.state.live_state()
            && self.state.leases.values().any(|l| {
                l.state.live_state()
                    && (l.account_key == lease.account_key
                        || l.character_key == lease.character_key)
            })
        {
            return Ok(false);
        }
        self.state.leases.insert(lease.lease_id, lease.clone());
        Ok(true)
    }

    fn put_lease(&mut self, lease: &Lease) -> TxResult<()> {
        check_lease(lease)?;
        if lease.state.live_state()
            && self.state.leases.values().any(|l| {
                l.lease_id != lease.lease_id
                    && l.state.live_state()
                    && (l.account_key == lease.account_key
                        || l.character_key == lease.character_key)
            })
        {
            return Err(TxError::Invalid("leases_live unique violation"));
        }
        self.state.leases.insert(lease.lease_id, lease.clone());
        Ok(())
    }

    fn live_leases_of_node(&mut self, node_id: &str) -> TxResult<Vec<Lease>> {
        Ok(self
            .state
            .leases
            .values()
            .filter(|l| l.owner_node == node_id && l.state.live_state())
            .cloned()
            .collect())
    }

    fn live_leases_of_game(&mut self, game_uid: i64) -> TxResult<Vec<Lease>> {
        Ok(self
            .state
            .leases
            .values()
            .filter(|l| l.game_uid == game_uid && l.state.live_state())
            .cloned()
            .collect())
    }

    fn leases_of_game(&mut self, game_uid: i64) -> TxResult<Vec<Lease>> {
        Ok(self
            .state
            .leases
            .values()
            .filter(|l| l.game_uid == game_uid)
            .cloned()
            .collect())
    }

    fn live_leases_for(
        &mut self,
        accounts: &[String],
        characters: &[String],
    ) -> TxResult<Vec<Lease>> {
        Ok(self
            .state
            .leases
            .values()
            .filter(|l| {
                l.state.live_state()
                    && (accounts.contains(&l.account_key) || characters.contains(&l.character_key))
            })
            .cloned()
            .collect())
    }

    fn live_leases_in_state(&mut self, state: LeaseState) -> TxResult<Vec<Lease>> {
        Ok(self
            .state
            .leases
            .values()
            .filter(|l| l.state == state && state.live_state())
            .cloned()
            .collect())
    }

    fn all_live_leases(&mut self) -> TxResult<Vec<Lease>> {
        Ok(self
            .state
            .leases
            .values()
            .filter(|l| l.state.live_state())
            .cloned()
            .collect())
    }

    fn ending_leases(&mut self) -> TxResult<Vec<Lease>> {
        let mut rows = self.all_live_leases()?;
        rows.retain(|l| l.seat_end_at.is_some());
        Ok(rows)
    }

    fn overdue_leases(&mut self, now: Ts) -> TxResult<Vec<Lease>> {
        Ok(self
            .state
            .leases
            .values()
            .filter(|l| l.state.live_state() && l.expires_at <= now)
            .cloned()
            .collect())
    }

    fn fence(&mut self, scope: &str) -> TxResult<Option<Fence>> {
        Ok(self.state.fences.get(scope).cloned())
    }

    fn fences(&mut self, scopes: &[String]) -> TxResult<Vec<Fence>> {
        Ok(scopes
            .iter()
            .filter_map(|s| self.state.fences.get(s).cloned())
            .collect())
    }

    fn install_fence(&mut self, scope: &str, epoch: i64, holder: i64) -> TxResult<bool> {
        match self.state.fences.get_mut(scope) {
            Some(fence) if fence.epoch >= epoch => Ok(false),
            Some(fence) => {
                fence.epoch = epoch;
                fence.holder_lease = Some(holder);
                Ok(true)
            }
            None => {
                self.state.fences.insert(
                    scope.to_owned(),
                    Fence {
                        scope: scope.to_owned(),
                        epoch,
                        holder_lease: Some(holder),
                        hold_until: Ts::MIN,
                        last_lease: None,
                        last_end_state: None,
                    },
                );
                Ok(true)
            }
        }
    }

    fn release_fences(&mut self, lease: i64, state: EndState, hold_until: Ts) -> TxResult<u64> {
        let held: Vec<String> = self
            .state
            .fences
            .values()
            .filter(|f| f.holder_lease == Some(lease))
            .map(|f| f.scope.clone())
            .collect();
        for scope in &held {
            let epoch = self.next_seq(Seq::Epoch)?;
            let fence = self.state.fences.get_mut(scope).unwrap();
            fence.epoch = epoch;
            fence.holder_lease = None;
            fence.last_lease = Some(lease);
            fence.last_end_state = Some(state);
            fence.hold_until = fence.hold_until.max(hold_until);
        }
        Ok(held.len() as u64)
    }

    fn group(&mut self, group_id: &Id16) -> TxResult<Option<Group>> {
        Ok(self.state.groups.get(group_id).cloned())
    }

    fn insert_group(&mut self, group: &Group) -> TxResult<()> {
        if self.state.groups.contains_key(&group.group_id) {
            return Err(TxError::Invalid("save_groups primary key violation"));
        }
        if group.outcome == Outcome::Committed
            && self.state.groups.values().any(|g| {
                g.outcome == Outcome::Committed
                    && g.game_uid == group.game_uid
                    && g.group_seq == group.group_seq
            })
        {
            return Err(TxError::Invalid(
                "save_groups_committed_seq unique violation",
            ));
        }
        self.state.groups.insert(group.group_id, group.clone());
        Ok(())
    }

    fn insert_receipt(&mut self, receipt: &Receipt) -> TxResult<()> {
        if self
            .state
            .receipts
            .values()
            .any(|r| r.lease_id == receipt.lease_id && r.save_seq == receipt.save_seq)
        {
            return Err(TxError::Invalid(
                "save_receipts (lease_id, save_seq) violation",
            ));
        }
        self.state
            .receipts
            .insert((receipt.group_id, receipt.lease_id), receipt.clone());
        Ok(())
    }

    fn receipts(&mut self, group_id: &Id16) -> TxResult<Vec<Receipt>> {
        Ok(self
            .state
            .receipts
            .values()
            .filter(|r| r.group_id == *group_id)
            .cloned()
            .collect())
    }

    fn binding(&mut self, account_key: &str) -> TxResult<Option<Binding>> {
        Ok(self.state.bindings.get(account_key).cloned())
    }

    fn bindings_by_user_hash(&mut self, user_hash: &[u8; 32]) -> TxResult<Vec<Binding>> {
        Ok(self
            .state
            .bindings
            .values()
            .filter(|b| b.user_hash == *user_hash)
            .cloned()
            .collect())
    }

    fn put_binding(&mut self, binding: &Binding) -> TxResult<()> {
        self.state
            .bindings
            .insert(binding.account_key.clone(), binding.clone());
        Ok(())
    }

    fn delete_binding(&mut self, account_key: &str) -> TxResult<bool> {
        Ok(self.state.bindings.remove(account_key).is_some())
    }

    fn dev_menu_account(&mut self, account_key: &str) -> TxResult<Option<DevMenuAccount>> {
        Ok(self.state.dev_menu.get(account_key).cloned())
    }

    fn dev_menu_accounts(&mut self) -> TxResult<Vec<DevMenuAccount>> {
        Ok(self.state.dev_menu.values().cloned().collect())
    }

    fn put_dev_menu_account(&mut self, row: &DevMenuAccount) -> TxResult<()> {
        self.state
            .dev_menu
            .insert(row.account_key.clone(), row.clone());
        Ok(())
    }

    fn delete_dev_menu_account(&mut self, account_key: &str) -> TxResult<bool> {
        Ok(self.state.dev_menu.remove(account_key).is_some())
    }

    fn hosting_blocks(&mut self) -> TxResult<Vec<HostingBlock>> {
        Ok(self.state.hosting_blocks.values().cloned().collect())
    }

    fn put_hosting_block(&mut self, block: &HostingBlock) -> TxResult<()> {
        self.state
            .hosting_blocks
            .insert(block.subject.clone(), block.clone());
        Ok(())
    }

    fn delete_hosting_block(&mut self, subject: &HostTarget) -> TxResult<()> {
        self.state.hosting_blocks.remove(subject);
        Ok(())
    }

    fn restore_hold(&mut self) -> TxResult<bool> {
        Ok(self.state.restore_hold)
    }

    fn set_restore_hold(&mut self, hold: bool) -> TxResult<()> {
        self.state.restore_hold = hold;
        Ok(())
    }

    fn insert_invite(&mut self, invite: &Invite) -> TxResult<i64> {
        let taken = |i: &Invite| i.code_hash == invite.code_hash;
        if self.state.invites.values().any(taken) || invite.expires_at <= invite.created_at {
            return Err(TxError::Invalid("constraint violation"));
        }
        let invite_id = self.state.invites.keys().last().map_or(1, |id| id + 1);
        let row = Invite {
            invite_id,
            ..invite.clone()
        };
        self.state.invites.insert(invite_id, row);
        Ok(invite_id)
    }

    fn update_invite(&mut self, invite: &Invite) -> TxResult<()> {
        if invite.redeemed_at.is_some() != invite.redeemed_by.is_some() {
            return Err(TxError::Invalid("constraint violation"));
        }
        let row = self
            .state
            .invites
            .get_mut(&invite.invite_id)
            .ok_or(TxError::Invalid("no such invite"))?;
        row.redeemed_at = invite.redeemed_at;
        row.redeemed_by = invite.redeemed_by.clone();
        row.revoked_at = invite.revoked_at;
        Ok(())
    }

    fn invite(&mut self, invite_id: i64) -> TxResult<Option<Invite>> {
        Ok(self.state.invites.get(&invite_id).cloned())
    }

    fn invite_by_hash(&mut self, code_hash: &[u8; 32]) -> TxResult<Option<Invite>> {
        let mut rows = self.state.invites.values();
        Ok(rows.find(|i| i.code_hash == *code_hash).cloned())
    }

    fn invites(&mut self) -> TxResult<Vec<Invite>> {
        Ok(self.state.invites.values().cloned().collect())
    }

    fn invited_account(&mut self, account_key: &str) -> TxResult<Option<InvitedAccount>> {
        Ok(self.state.invited_accounts.get(account_key).cloned())
    }

    fn put_invited_account(&mut self, account: &InvitedAccount) -> TxResult<()> {
        let same_principal = |a: &InvitedAccount| {
            a.principal_id == account.principal_id && a.account_key != account.account_key
        };
        if self.state.invited_accounts.values().any(same_principal)
            || !self.state.invites.contains_key(&account.invite_id)
            || account.closed_at.is_some() != account.close_reason.is_some()
        {
            return Err(TxError::Invalid("constraint violation"));
        }
        self.state
            .invited_accounts
            .insert(account.account_key.clone(), account.clone());
        Ok(())
    }

    fn device(&mut self, device_key: &DeviceKey) -> TxResult<Option<Device>> {
        Ok(self.state.devices.get(device_key).cloned())
    }

    fn devices_of(&mut self, account_key: &str) -> TxResult<Vec<Device>> {
        let mut rows: Vec<Device> = self
            .state
            .devices
            .values()
            .filter(|d| d.account_key == account_key)
            .cloned()
            .collect();
        rows.sort_by_key(|d| (d.linked_at, d.device_key));
        Ok(rows)
    }

    fn live_devices(&mut self) -> TxResult<Vec<Device>> {
        let mut rows: Vec<Device> = self
            .state
            .devices
            .values()
            .filter(|d| d.revoked_at.is_none())
            .cloned()
            .collect();
        rows.sort_by(|a, b| {
            (&a.account_key, a.linked_at, a.device_key).cmp(&(
                &b.account_key,
                b.linked_at,
                b.device_key,
            ))
        });
        Ok(rows)
    }

    fn insert_device(&mut self, device: &Device) -> TxResult<bool> {
        let taken = |d: &Device| {
            d.device_key == device.device_key || d.device_ref == device.device_ref
        };
        if self.state.devices.values().any(taken) {
            return Ok(false);
        }
        self.state
            .devices
            .insert(device.device_key, device.clone());
        Ok(true)
    }

    fn update_device(&mut self, device: &Device) -> TxResult<()> {
        let row = self
            .state
            .devices
            .get_mut(&device.device_key)
            .ok_or(TxError::Invalid("no such device"))?;
        row.last_used_at = device.last_used_at;
        row.revoked_at = device.revoked_at;
        Ok(())
    }

    fn owner_proof(&mut self, account_key: &str) -> TxResult<Option<OwnerProof>> {
        Ok(self.state.owner_proofs.get(account_key).cloned())
    }

    fn put_owner_proof(&mut self, proof: &OwnerProof) -> TxResult<()> {
        self.state
            .owner_proofs
            .insert(proof.account_key.clone(), proof.clone());
        Ok(())
    }

    fn ticket_keys(&mut self) -> TxResult<Vec<TicketKey>> {
        Ok(self.state.keys.values().cloned().collect())
    }

    fn put_ticket_key(&mut self, key: &TicketKey) -> TxResult<()> {
        self.state.keys.insert(key.key_id, key.clone());
        Ok(())
    }

    fn key_acked(&mut self, node_id: &str, key_id: i16) -> TxResult<bool> {
        Ok(self
            .state
            .key_acks
            .contains_key(&(node_id.to_owned(), key_id)))
    }

    fn put_key_ack(&mut self, node_id: &str, key_id: i16, at: Ts) -> TxResult<()> {
        if !self.state.nodes.contains_key(node_id) || !self.state.keys.contains_key(&key_id) {
            return Err(TxError::Invalid("key ack foreign key violation"));
        }
        self.state.key_acks.insert((node_id.to_owned(), key_id), at);
        Ok(())
    }

    fn clear_key_acks(&mut self, node_id: &str) -> TxResult<()> {
        self.state.key_acks.retain(|(node, _), _| node != node_id);
        Ok(())
    }

    fn put_audit_event(&mut self, row: &AuditEventRow) -> TxResult<()> {
        if !self.state.nodes.contains_key(&row.node_id) {
            return Err(TxError::Invalid("audit_events node foreign key violation"));
        }
        for value in [row.seq, row.hub_unix_ms, row.game_uid, row.lease_id] {
            i64::try_from(value)
                .map_err(|_| TxError::Invalid("u64 value exceeds bigint range"))?;
        }
        self.state
            .audit_events
            .entry((row.node_id.clone(), row.boot_id, row.seq))
            .or_insert_with(|| row.clone());
        Ok(())
    }

    fn latest_audit_event(
        &mut self,
        node_id: &str,
        boot_id: Id16,
    ) -> TxResult<Option<AuditEventRow>> {
        let start = (node_id.to_owned(), boot_id, 0);
        let end = (node_id.to_owned(), boot_id, u64::MAX);
        Ok(self
            .state
            .audit_events
            .range(start..=end)
            .next_back()
            .map(|(_, row)| row.clone()))
    }

    fn audit_event(
        &mut self,
        node_id: &str,
        boot_id: Id16,
        seq: u64,
    ) -> TxResult<Option<AuditEventRow>> {
        i64::try_from(seq).map_err(|_| TxError::Invalid("u64 value exceeds bigint range"))?;
        Ok(self
            .state
            .audit_events
            .get(&(node_id.to_owned(), boot_id, seq))
            .cloned())
    }

    fn list_audit_events(&mut self, node_id: &str, boot_id: Id16) -> TxResult<Vec<AuditEventRow>> {
        let start = (node_id.to_owned(), boot_id, 0);
        let end = (node_id.to_owned(), boot_id, u64::MAX);
        Ok(self
            .state
            .audit_events
            .range(start..=end)
            .map(|(_, row)| row.clone())
            .collect())
    }

    fn put_audit_alert(&mut self, alert: &AuditAlertRow) -> TxResult<()> {
        if let Some(game_uid) = alert.game_uid {
            i64::try_from(game_uid)
                .map_err(|_| TxError::Invalid("u64 value exceeds bigint range"))?;
        }
        let alert_id = self.state.next_alert_id;
        self.state.next_alert_id += 1;
        let mut row = alert.clone();
        row.alert_id = alert_id;
        self.state.audit_alerts.insert(alert_id, row);
        Ok(())
    }

    fn list_audit_alerts(&mut self, node_id: Option<&str>) -> TxResult<Vec<AuditAlertRow>> {
        Ok(self
            .state
            .audit_alerts
            .values()
            .filter(|a| node_id.is_none_or(|n| a.node_id == n))
            .cloned()
            .collect())
    }

    fn savepoint(&mut self, name: &str) -> TxResult<()> {
        self.savepoints.push((name.to_owned(), self.state.clone()));
        Ok(())
    }

    fn rollback_to(&mut self, name: &str) -> TxResult<()> {
        let Some(at) = self.savepoints.iter().rposition(|(n, _)| n == name) else {
            return Err(TxError::Invalid("no such savepoint"));
        };
        // Rolling back destroys the later savepoints and keeps this one.
        self.savepoints.truncate(at + 1);
        let last_values = std::mem::take(&mut self.state.last_values);
        *self.state = self.savepoints[at].1.clone();
        self.state.last_values = last_values;
        Ok(())
    }

    fn release_savepoint(&mut self, name: &str) -> TxResult<()> {
        let Some(at) = self.savepoints.iter().rposition(|(n, _)| n == name) else {
            return Err(TxError::Invalid("no such savepoint"));
        };
        self.savepoints.truncate(at);
        Ok(())
    }

    fn kv(&mut self, _token: &FenceToken, cmd: &[Bytes]) -> TxResult<Result<Reply, &'static str>> {
        self.run_kv(cmd)
    }

    fn kv_read(&mut self, cmd: &[Bytes]) -> TxResult<Result<Reply, &'static str>> {
        self.run_kv(cmd)
    }

    fn soj_ledger(
        &mut self,
        scope: u32,
    ) -> TxResult<Option<std::collections::BTreeMap<Bytes, Bytes>>> {
        let key = format!("realmd:soj:{scope}").into_bytes();
        match self.state.db.get(&key) {
            None => Ok(None),
            Some(crate::native::Value::Hash(hash)) => Ok(Some(hash.clone())),
            Some(_) => Err(TxError::Invalid("invalid sale ledger")),
        }
    }

    fn gc(&mut self, before_groups: Ts, before_terminal: Ts) -> TxResult<GcReport> {
        let mut report = GcReport::default();
        let old: Vec<Id16> = self
            .state
            .groups
            .values()
            .filter(|g| g.committed_at < before_groups)
            .map(|g| g.group_id)
            .collect();
        for id in &old {
            self.state.groups.remove(id);
            self.state.receipts.retain(|(group, _), _| group != id);
        }
        report.groups = old.len() as u64;
        let leases = self.state.leases.len();
        self.state.leases.retain(|_, l| {
            l.state.live_state() || l.ended_at.is_none_or(|at| at >= before_terminal)
        });
        report.leases = (leases - self.state.leases.len()) as u64;
        let referenced: std::collections::BTreeSet<i64> = self
            .state
            .leases
            .values()
            .map(|l| l.game_uid)
            .chain(self.state.groups.values().map(|g| g.game_uid))
            .collect();
        let games = self.state.games.len();
        self.state.games.retain(|uid, g| {
            matches!(g.state, GameState::Open | GameState::Reserved)
                || referenced.contains(uid)
                || g.ended_at.is_none_or(|at| at >= before_terminal)
        });
        report.games = (games - self.state.games.len()) as u64;
        Ok(report)
    }

    fn dump(&mut self) -> TxResult<String> {
        let st = &*self.state;
        Ok(format!(
            "{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}",
            st.games,
            st.groups,
            st.receipts,
            st.fences,
            st.leases,
            st.invites,
            st.invited_accounts,
            st.devices,
            st.owner_proofs,
            st.restore_hold,
            st.db
        ))
    }
}

impl MemStore<'_> {
    fn run_kv(&mut self, cmd: &[Bytes]) -> TxResult<Result<Reply, &'static str>> {
        let namespace = self.state.namespace;
        let keys = match dispatch::keys(cmd, namespace) {
            Ok(keys) => keys,
            Err(error) => return Ok(Err(error)),
        };
        let keys: Vec<&Bytes> = keys.collect();
        let mut staged = Db::new();
        for key in &keys {
            if let Some(value) = self.state.db.get(*key) {
                staged.insert((*key).clone(), value.clone());
            }
        }
        let mut expiry = Expiry::new();
        let reply = match dispatch::apply(
            &mut staged,
            &mut expiry,
            cmd,
            namespace,
            self.state.expected_save_version,
        ) {
            Ok(reply) => reply,
            Err(error) => return Ok(Err(error)),
        };
        for key in keys {
            match staged.get(key) {
                Some(value) => self.state.db.insert(key.clone(), value.clone()),
                None => self.state.db.remove(key),
            };
        }
        Ok(Ok(reply))
    }
}
