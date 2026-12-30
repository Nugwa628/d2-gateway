//! The surface the link hub and the games layer call.

use std::time::Duration;

use super::{
    hub::{Backend, Hub},
    model::*,
    tx::{
        Ctx, Session,
        admin::{
            self, BindOutcome, DevMenuGrant, HostTarget, HostingList, HostingRestored,
            HostingRevoked, NodeSpec, Revoked, UnbindOutcome,
        },
        classic::{
            self, ClassicRefusal, ClassicStatus, DeviceHolder, InviteCreated, InviteRevoked,
            InviteSpec, RedeemReq, Redeemed, SeatEndDue, SeatsEnded,
        },
        games::{
            self, CloseOutcome, OpenOutcome, ReserveOutcome, ReserveReq, SnapshotEntry,
            SnapshotOutcome,
        },
        hello::{self, HelloOutcome, HelloReq, SweepReport},
        lease::{
            self, AbortOutcome, ClaimOutcome, ClassicSeat, DeviceTake, EntOutcome, GrantOutcome,
            GrantReq, Heartbeat, KeyAckOutcome, RenewOutcome, TakeOutcome,
        },
        save::{self, RejectRequest, SaveGroup, SaveOutcome},
    },
};
use crate::native::{FenceToken, GatewayFence, fence::GatewayScopes};

pub(crate) use super::tx::admin::{CommunityEnrollResult, CommunityEnrollSpec};

pub(crate) struct Link<'a> {
    pub hub: &'a mut Hub,
    pub backend: &'a mut dyn Backend,
}

/// `GatewayFence`: no live lease covers the scopes of a gateway-side write, checked in its transaction.
pub(crate) fn gateway_fence(
    s: &mut dyn super::store::LinkStore,
    now: Ts,
    scopes: &GatewayScopes,
) -> TxResult<Result<FenceToken, &'static str>> {
    let accounts: Vec<String> = scopes.accounts.iter().cloned().collect();
    let characters: Vec<String> = scopes.characters.iter().cloned().collect();
    let busy = s
        .live_leases_for(&accounts, &characters)?
        .iter()
        .any(|lease| lease.live(now));
    Ok(GatewayFence::admit(busy))
}

impl Link<'_> {
    fn run<T>(
        &mut self,
        body: impl FnMut(&mut dyn super::store::LinkStore, &mut Ctx<'_>) -> TxResult<T>,
    ) -> TxResult<T> {
        self.hub.run(self.backend, body)
    }

    /// The hub's authorization clock, as a transaction sees it.
    pub(crate) fn now(&mut self) -> TxResult<Ts> {
        self.run(|_, c| Ok(c.now))
    }

    /// Read through the store under the full protocol (authorization tick included).
    pub(crate) fn read<T>(
        &mut self,
        mut body: impl FnMut(&mut dyn super::store::LinkStore) -> TxResult<T>,
    ) -> TxResult<T> {
        self.run(|s, _| body(s))
    }

    /// A refusal that ends the Hello without effect is an outcome, not a failure.
    pub(crate) fn hello(&mut self, req: &HelloReq) -> TxResult<HelloOutcome> {
        let outcome = match self.run(|s, c| hello::t_hello(s, c, req)) {
            Err(TxError::Refuse(refusal)) => Ok(HelloOutcome::Refused(refusal)),
            other => other,
        }?;
        if let HelloOutcome::Welcome(ref welcome) = outcome {
            self.hub.mark_connected(&req.node_id, welcome.generation);
        }
        Ok(outcome)
    }

    /// Release a node's live connection guard when its link closes (no-op for obsolete sessions).
    pub(crate) fn disconnect(&mut self, session: &Session) {
        self.hub
            .mark_disconnected(&session.node_id, session.generation);
    }

    pub(crate) fn sweep(&mut self) -> TxResult<(SweepReport, Vec<Lease>)> {
        self.run(hello::t_sweep)
    }

    pub(crate) fn gc(&mut self) -> TxResult<super::store::GcReport> {
        self.run(hello::t_gc)
    }

    pub(crate) fn reserve_game(&mut self, req: &ReserveReq) -> TxResult<ReserveOutcome> {
        self.run(|s, c| games::t_game_reserve(s, c, req))
    }

    pub(crate) fn open_game(
        &mut self,
        session: &Session,
        game_uid: i64,
        local_id: i32,
    ) -> TxResult<OpenOutcome> {
        self.run(|s, c| games::t_game_open(s, c, session, game_uid, local_id))
    }

    pub(crate) fn close_game(
        &mut self,
        session: &Session,
        game_uid: i64,
    ) -> TxResult<CloseOutcome> {
        self.run(|s, c| games::t_game_close(s, c, session, game_uid))
    }

    pub(crate) fn abort_game(&mut self, session: &Session, game_uid: i64) -> TxResult<Vec<i64>> {
        self.run(|s, c| games::t_game_abort(s, c, session, game_uid))
    }

    pub(crate) fn games_snapshot(
        &mut self,
        session: &Session,
        entries: &[SnapshotEntry],
    ) -> TxResult<SnapshotOutcome> {
        self.run(|s, c| games::t_games_snapshot(s, c, session, entries))
    }

    pub(crate) fn grant(&mut self, req: &GrantReq) -> TxResult<GrantOutcome> {
        self.run(|s, c| lease::t_grant(s, c, req))
    }

    /// A seat for a 1.14d client. The holder carries the entitlements and the principal for the `SeatGrant`.
    pub(crate) fn grant_classic(
        &mut self,
        req: &GrantReq,
        seat: &ClassicSeat,
    ) -> TxResult<(GrantOutcome, Option<DeviceHolder>)> {
        self.run(|s, c| lease::t_grant_classic(s, c, req, seat))
    }

    /// `SeatTakeDevice`.
    pub(crate) fn take_device(
        &mut self,
        session: &Session,
        take: &DeviceTake,
        proof_max_age: Option<Duration>,
    ) -> TxResult<TakeOutcome> {
        self.run(|s, c| lease::t_take_device(s, c, session, take, proof_max_age))
    }

    pub(crate) fn invite_create(&mut self, spec: &InviteSpec) -> TxResult<InviteCreated> {
        self.run(|s, c| classic::t_invite_create(s, c, spec))
    }

    pub(crate) fn invites(&mut self) -> TxResult<Vec<Invite>> {
        self.run(|s, _| s.invites())
    }

    pub(crate) fn invite_revoke(&mut self, invite_id: i64) -> TxResult<InviteRevoked> {
        self.run(|s, c| classic::t_invite_revoke(s, c, invite_id))
    }

    pub(crate) fn redeem(&mut self, req: &RedeemReq) -> TxResult<Result<Redeemed, ClassicRefusal>> {
        self.run(|s, c| classic::t_redeem(s, c, req))
    }

    /// After a good `0xE6` and a successful [`Link::bind`]; `false` when the account is bound otherwise.
    pub(crate) fn record_owner_proof(
        &mut self,
        account_key: &str,
        user_hash: [u8; 32],
        entitlements: u32,
    ) -> TxResult<bool> {
        self.run(|s, c| classic::t_owner_proof(s, c, account_key, user_hash, entitlements))
    }

    pub(crate) fn device_link(
        &mut self,
        account_key: &str,
        owner: &[u8; 32],
        device_key: DeviceKey,
        label: &str,
        proof_max_age: Duration,
    ) -> TxResult<Result<DeviceHolder, ClassicRefusal>> {
        self.run(|s, c| {
            classic::t_device_link(s, c, account_key, owner, device_key, label, proof_max_age)
        })
    }

    /// Whether the account is still bound to `owner`.
    pub(crate) fn owner_check(
        &mut self,
        account_key: &str,
        owner: &[u8; 32],
    ) -> TxResult<Result<(), ClassicRefusal>> {
        self.run(|s, _| classic::t_owner_check(s, account_key, owner))
    }

    pub(crate) fn owner_devices(
        &mut self,
        account_key: &str,
        owner: &[u8; 32],
    ) -> TxResult<Result<Vec<Device>, ClassicRefusal>> {
        self.run(|s, _| classic::t_owner_devices(s, account_key, owner))
    }

    pub(crate) fn owner_device_revoke(
        &mut self,
        account_key: &str,
        owner: &[u8; 32],
        device_ref: &DeviceRef,
    ) -> TxResult<Result<SeatsEnded, ClassicRefusal>> {
        self.run(|s, c| classic::t_owner_device_revoke(s, c, account_key, owner, device_ref))
    }

    pub(crate) fn device_sign_in(
        &mut self,
        device_key: &DeviceKey,
        proof_max_age: Duration,
    ) -> TxResult<Result<DeviceHolder, ClassicRefusal>> {
        self.run(|s, c| classic::t_device_sign_in(s, c, device_key, proof_max_age))
    }

    /// Every device the account ever had; the revoked ones carry `revoked_at`.
    /// Every device the account ever had, for the operator.
    pub(crate) fn devices(&mut self, account_key: &str) -> TxResult<Vec<Device>> {
        self.run(|s, _| s.devices_of(account_key))
    }

    pub(crate) fn device_revoke(
        &mut self,
        account_key: &str,
        device_ref: &DeviceRef,
    ) -> TxResult<Option<SeatsEnded>> {
        self.run(|s, c| classic::t_device_revoke(s, c, account_key, device_ref))
    }

    pub(crate) fn invited_account(
        &mut self,
        account_key: &str,
    ) -> TxResult<Option<InvitedAccount>> {
        self.run(|s, _| s.invited_account(account_key))
    }

    pub(crate) fn invited_account_close(
        &mut self,
        account_key: &str,
    ) -> TxResult<Option<SeatsEnded>> {
        self.run(|s, c| classic::t_account_close(s, c, account_key))
    }

    /// The live seats to send `SeatEnd` for, again and again.
    pub(crate) fn seat_ends(&mut self) -> TxResult<Vec<SeatEndDue>> {
        self.run(classic::t_seat_ends)
    }

    /// End a seat its node did not let go in time; then send `LeaseRevoked`. `None` when it is not (or no longer) due.
    pub(crate) fn seat_end_revoke(
        &mut self,
        lease_id: i64,
        lease_epoch: i64,
        link_up: Option<Duration>,
    ) -> TxResult<Option<Lease>> {
        self.run(|s, c| classic::t_seat_end_revoke(s, c, lease_id, lease_epoch, link_up))
    }

    pub(crate) fn confirm_restore(&mut self) -> TxResult<bool> {
        self.run(|s, _| classic::t_confirm_restore(s))
    }

    pub(crate) fn classic_status(&mut self) -> TxResult<ClassicStatus> {
        self.run(classic::t_classic_status)
    }

    /// Give up the exact `offered` lease of `lease_epoch`; `false` when it was claimed, superseded or already over.
    pub(crate) fn cancel_offer(&mut self, lease_id: i64, lease_epoch: i64) -> TxResult<bool> {
        self.run(|s, c| lease::t_cancel_offer(s, c, lease_id, lease_epoch))
    }

    /// `KeysAck`: record that the session's node holds `key_id`, which T-GRANT then accepts.
    pub(crate) fn ack_key(&mut self, session: &Session, key_id: i16) -> TxResult<KeyAckOutcome> {
        self.run(|s, c| lease::t_ack_key(s, c, session, key_id))
    }

    pub(crate) fn claim(
        &mut self,
        session: &Session,
        lease_id: i64,
        epoch: i64,
        nonce: &[u8; 16],
        attempt_id: &[u8; 16],
    ) -> TxResult<ClaimOutcome> {
        self.run(|s, c| lease::t_claim(s, c, session, lease_id, epoch, nonce, attempt_id))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn take(
        &mut self,
        session: &Session,
        lease_id: i64,
        epoch: i64,
        attempt_id: &[u8; 16],
        user_hash: &[u8; 32],
        entitlements: u32,
    ) -> TxResult<TakeOutcome> {
        self.run(|s, c| {
            lease::t_take(
                s,
                c,
                session,
                lease_id,
                epoch,
                attempt_id,
                user_hash,
                entitlements,
            )
        })
    }

    pub(crate) fn abort_seat(
        &mut self,
        session: &Session,
        lease_id: i64,
        epoch: i64,
        attempt_id: &[u8; 16],
    ) -> TxResult<AbortOutcome> {
        self.run(|s, c| lease::t_abort(s, c, session, lease_id, epoch, attempt_id))
    }

    pub(crate) fn renew(&mut self, session: &Session, beat: &Heartbeat) -> TxResult<RenewOutcome> {
        self.run(|s, c| lease::t_renew(s, c, session, beat))
    }

    pub(crate) fn entitlements(
        &mut self,
        session: &Session,
        lease_id: i64,
        epoch: i64,
        bits: u32,
    ) -> TxResult<EntOutcome> {
        self.run(|s, c| lease::t_ent(s, c, session, lease_id, epoch, bits))
    }

    pub(crate) fn save(&mut self, session: &Session, group: &SaveGroup) -> TxResult<SaveOutcome> {
        self.run(|s, c| save::t_save(s, c, session, group))
    }

    pub(crate) fn reject(
        &mut self,
        session: &Session,
        req: &RejectRequest,
    ) -> TxResult<SaveOutcome> {
        self.run(|s, c| save::t_reject(s, c, session, req))
    }

    pub(crate) fn bind(&mut self, account_key: &str, user_hash: [u8; 32]) -> TxResult<BindOutcome> {
        let outcome = self.run(|s, c| admin::t_bind(s, c, account_key, user_hash))?;
        if let BindOutcome::Bound(ended) = &outcome {
            for node_id in &ended.nodes {
                self.hub.clear_connected(node_id);
            }
        }
        Ok(outcome)
    }

    pub(crate) fn unbind(&mut self, account_key: &str) -> TxResult<UnbindOutcome> {
        self.run(|s, c| admin::t_unbind(s, c, account_key))
    }

    pub(crate) fn dev_menu_grant(
        &mut self,
        account_key: &str,
        note: Option<&str>,
    ) -> TxResult<DevMenuGrant> {
        self.run(|s, c| admin::t_dev_menu_grant(s, c, account_key, note))
    }

    pub(crate) fn dev_menu_revoke(&mut self, account_key: &str) -> TxResult<bool> {
        self.run(|s, c| admin::t_dev_menu_revoke(s, c, account_key))
    }

    pub(crate) fn dev_menu_list(&mut self) -> TxResult<Vec<DevMenuAccount>> {
        self.run(|s, _| s.dev_menu_accounts())
    }

    pub(crate) fn node_add(&mut self, spec: &NodeSpec) -> TxResult<()> {
        self.run(|s, c| admin::t_node_add(s, c, spec))
    }

    pub(crate) fn enroll_community_node(
        &mut self,
        spec: &CommunityEnrollSpec,
    ) -> TxResult<CommunityEnrollResult> {
        let result = self.run(|s, c| admin::t_enroll_community_node(s, c, spec))?;
        if result.cert_rotated {
            self.hub.clear_connected(&result.node_id);
        }
        Ok(result)
    }

    pub(crate) fn node(&mut self, node_id: &str) -> TxResult<Option<Node>> {
        self.run(|s, _| s.node(node_id))
    }

    pub(crate) fn nodes(&mut self) -> TxResult<Vec<Node>> {
        self.run(|s, _| s.nodes())
    }

    pub(crate) fn record_audit_event(&mut self, row: &AuditEventRow) -> TxResult<()> {
        self.run(|s, c| {
            let mut stamped = row.clone();
            if stamped.recorded_at == Ts::default() {
                stamped.recorded_at = c.now;
            }
            s.put_audit_event(&stamped)
        })
    }

    pub(crate) fn record_audit_alert(&mut self, alert: &AuditAlertRow) -> TxResult<()> {
        self.run(|s, c| {
            let mut stamped = alert.clone();
            if stamped.created_at == Ts::default() {
                stamped.created_at = c.now;
            }
            s.put_audit_alert(&stamped)
        })
    }

    pub(crate) fn latest_audit_event(
        &mut self,
        node_id: &str,
        boot_id: Id16,
    ) -> TxResult<Option<AuditEventRow>> {
        self.run(|s, _| s.latest_audit_event(node_id, boot_id))
    }

    pub(crate) fn audit_event(
        &mut self,
        node_id: &str,
        boot_id: Id16,
        seq: u64,
    ) -> TxResult<Option<AuditEventRow>> {
        self.run(|s, _| s.audit_event(node_id, boot_id, seq))
    }

    pub(crate) fn audit_events(
        &mut self,
        node_id: &str,
        boot_id: Id16,
    ) -> TxResult<Vec<AuditEventRow>> {
        self.run(|s, _| s.list_audit_events(node_id, boot_id))
    }

    pub(crate) fn audit_alerts(&mut self, node_id: Option<&str>) -> TxResult<Vec<AuditAlertRow>> {
        self.run(|s, _| s.list_audit_alerts(node_id))
    }

    pub(crate) fn node_rekey(&mut self, node_id: &str, fingerprint: [u8; 32]) -> TxResult<()> {
        self.run(|s, c| admin::t_node_rekey(s, c, node_id, fingerprint))
    }

    pub(crate) fn node_rekey_finish(&mut self, node_id: &str) -> TxResult<()> {
        self.run(|s, c| admin::t_node_rekey_finish(s, c, node_id))?;
        self.hub.clear_connected(node_id);
        Ok(())
    }

    pub(crate) fn node_revoke(&mut self, node_id: &str) -> TxResult<Revoked> {
        let revoked = self.run(|s, c| admin::t_node_revoke(s, c, node_id))?;
        self.hub.clear_connected(node_id);
        Ok(revoked)
    }

    pub(crate) fn hosting_revoke(
        &mut self,
        target: &HostTarget,
        note: Option<&str>,
    ) -> TxResult<HostingRevoked> {
        let revoked = self.run(|s, c| admin::t_hosting_revoke(s, c, target, note))?;
        for node_id in &revoked.ended.nodes {
            self.hub.clear_connected(node_id);
        }
        Ok(revoked)
    }

    pub(crate) fn hosting_restore(
        &mut self,
        target: &HostTarget,
    ) -> TxResult<HostingRestored> {
        self.run(|s, c| admin::t_hosting_restore(s, c, target))
    }

    pub(crate) fn hosting_list(&mut self) -> TxResult<HostingList> {
        self.run(|s, _| admin::hosting_list(s))
    }

    pub(crate) fn key_stage(&mut self, key_id: i16, public_key: &[u8]) -> TxResult<()> {
        self.run(|s, c| admin::t_key_stage(s, c, key_id, public_key.to_vec()))
    }

    pub(crate) fn key_activate(&mut self, key_id: i16) -> TxResult<()> {
        self.run(|s, c| admin::t_key_activate(s, c, key_id))
    }

    pub(crate) fn key_retire(&mut self, key_id: i16) -> TxResult<()> {
        self.run(|s, c| admin::t_key_retire(s, c, key_id))
    }

    pub(crate) fn key_emergency(&mut self, key_id: i16) -> TxResult<()> {
        self.run(|s, c| admin::t_key_emergency(s, c, key_id))
    }

    /// Read-only snapshots for the node certificate verifier and the lobby rebuild.
    pub(crate) fn certs(&mut self) -> TxResult<Vec<Cert>> {
        self.run(|s, _| s.unrevoked_certs())
    }

    pub(crate) fn open_games(&mut self) -> TxResult<Vec<Game>> {
        self.run(|s, _| s.all_games(&[GameState::Open]))
    }
}
