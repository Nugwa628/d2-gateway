//! The row-level seam every `d2link` transaction runs against.

use super::model::*;
use crate::native::{FenceToken, Reply};

pub(crate) trait LinkStore {
    /// `d2link.auth_tick`: raise the stored watermark to `hub_now` and return the result.
    fn auth_tick(&mut self, hub_now: Ts) -> TxResult<Ts>;
    fn meta(&mut self) -> TxResult<Meta>;
    fn set_journal(&mut self, seq: i64, head: &[u8]) -> TxResult<()>;
    fn set_incarnation(&mut self, incarnation: Id16, restore_generation: i64) -> TxResult<()>;
    fn bump_hub_boot_epoch(&mut self) -> TxResult<i64>;
    fn set_max_key_id(&mut self, key_id: i16) -> TxResult<()>;
    /// `SeqExhausted` once the sequence reaches its journaled `MAXVALUE`.
    fn next_seq(&mut self, seq: Seq) -> TxResult<i64>;
    fn seq_ceiling(&mut self, seq: Seq) -> TxResult<i64>;
    fn alter_ceiling(&mut self, seq: Seq, ceiling: i64) -> TxResult<()>;
    /// `ALTER SEQUENCE ... MAXVALUE` has already run; raise `last_value` to `floor`.
    fn floor_seq(&mut self, seq: Seq, floor: i64) -> TxResult<()>;

    fn node(&mut self, node_id: &str) -> TxResult<Option<Node>>;
    fn nodes(&mut self) -> TxResult<Vec<Node>>;
    fn put_node(&mut self, node: &Node) -> TxResult<()>;
    fn certs(&mut self, node_id: &str) -> TxResult<Vec<Cert>>;
    /// The certificates of every node that is not revoked.
    fn unrevoked_certs(&mut self) -> TxResult<Vec<Cert>>;
    fn cert_by_fp(&mut self, fp: &[u8; 32]) -> TxResult<Option<Cert>>;
    fn put_cert(&mut self, cert: &Cert) -> TxResult<()>;
    fn delete_cert(&mut self, fp: &[u8; 32]) -> TxResult<()>;
    fn delete_node_certs(&mut self, node_id: &str) -> TxResult<()>;

    fn boot(&mut self, node_id: &str, boot_id: &[u8]) -> TxResult<Option<Boot>>;
    fn current_boot(&mut self, node_id: &str) -> TxResult<Option<Boot>>;
    fn put_boot(&mut self, boot: &Boot) -> TxResult<()>;
    /// Restore marks every boot superseded, tombstones included.
    fn supersede_all_boots(&mut self, at: Ts) -> TxResult<()>;
    /// Mark every boot of one node superseded so its old session can never resume.
    fn supersede_node_boots(&mut self, node_id: &str, at: Ts) -> TxResult<()>;

    fn game(&mut self, game_uid: i64) -> TxResult<Option<Game>>;
    /// `insert` fails on an existing `game_uid`; a taken `(node, local_id)` while open affects no row.
    fn put_game(&mut self, game: &Game, insert: bool) -> TxResult<bool>;
    fn games_of_node(&mut self, node_id: &str, states: &[GameState]) -> TxResult<Vec<Game>>;
    fn expired_reservations(&mut self, now: Ts) -> TxResult<Vec<Game>>;
    fn all_games(&mut self, states: &[GameState]) -> TxResult<Vec<Game>>;

    fn lease(&mut self, lease_id: i64) -> TxResult<Option<Lease>>;
    /// Locks the rows in `lease_id` order. Unknown ids are skipped.
    fn leases(&mut self, ids: &[i64]) -> TxResult<Vec<Lease>>;
    /// `Ok(false)` when a live lease already holds the account or the character.
    fn insert_lease(&mut self, lease: &Lease) -> TxResult<bool>;
    fn put_lease(&mut self, lease: &Lease) -> TxResult<()>;
    fn live_leases_of_node(&mut self, node_id: &str) -> TxResult<Vec<Lease>>;
    fn live_leases_of_game(&mut self, game_uid: i64) -> TxResult<Vec<Lease>>;
    fn leases_of_game(&mut self, game_uid: i64) -> TxResult<Vec<Lease>>;
    /// Leases in a live state for the account or the character, whatever their deadline.
    fn live_leases_for(
        &mut self,
        accounts: &[String],
        characters: &[String],
    ) -> TxResult<Vec<Lease>>;
    fn live_leases_in_state(&mut self, state: LeaseState) -> TxResult<Vec<Lease>>;
    fn all_live_leases(&mut self) -> TxResult<Vec<Lease>>;
    fn overdue_leases(&mut self, now: Ts) -> TxResult<Vec<Lease>>;
    /// Leases in a live state whose node was asked to end the seat.
    fn ending_leases(&mut self) -> TxResult<Vec<Lease>>;

    fn fence(&mut self, scope: &str) -> TxResult<Option<Fence>>;
    fn fences(&mut self, scopes: &[String]) -> TxResult<Vec<Fence>>;
    /// Install `epoch` for `holder` unless the stored epoch is already at least as new.
    fn install_fence(&mut self, scope: &str, epoch: i64, holder: i64) -> TxResult<bool>;
    /// `d2link.release_fences`: touch only the rows `lease` still holds.
    fn release_fences(&mut self, lease: i64, state: EndState, hold_until: Ts) -> TxResult<u64>;

    fn group(&mut self, group_id: &Id16) -> TxResult<Option<Group>>;
    fn insert_group(&mut self, group: &Group) -> TxResult<()>;
    fn insert_receipt(&mut self, receipt: &Receipt) -> TxResult<()>;
    fn receipts(&mut self, group_id: &Id16) -> TxResult<Vec<Receipt>>;

    fn binding(&mut self, account_key: &str) -> TxResult<Option<Binding>>;
    /// Every realm account bound to one Battle.net identity.
    fn bindings_by_user_hash(&mut self, user_hash: &[u8; 32]) -> TxResult<Vec<Binding>>;
    fn put_binding(&mut self, binding: &Binding) -> TxResult<()>;
    fn delete_binding(&mut self, account_key: &str) -> TxResult<bool>;

    fn dev_menu_account(&mut self, account_key: &str) -> TxResult<Option<DevMenuAccount>>;
    /// Ordered by `account_key`.
    fn dev_menu_accounts(&mut self) -> TxResult<Vec<DevMenuAccount>>;
    fn put_dev_menu_account(&mut self, row: &DevMenuAccount) -> TxResult<()>;
    fn delete_dev_menu_account(&mut self, account_key: &str) -> TxResult<bool>;

    /// Ordered by `subject`.
    fn hosting_blocks(&mut self) -> TxResult<Vec<HostingBlock>>;
    fn put_hosting_block(&mut self, block: &HostingBlock) -> TxResult<()>;
    fn delete_hosting_block(&mut self, subject: &HostTarget) -> TxResult<()>;

    fn ticket_keys(&mut self) -> TxResult<Vec<TicketKey>>;
    fn put_ticket_key(&mut self, key: &TicketKey) -> TxResult<()>;
    /// Has the node acknowledged holding this ticket key since its current boot began?
    fn key_acked(&mut self, node_id: &str, key_id: i16) -> TxResult<bool>;
    fn put_key_ack(&mut self, node_id: &str, key_id: i16, at: Ts) -> TxResult<()>;
    /// A fresh boot has seen no keys yet.
    fn clear_key_acks(&mut self, node_id: &str) -> TxResult<()>;

    fn put_audit_event(&mut self, row: &AuditEventRow) -> TxResult<()>;
    fn latest_audit_event(&mut self, node_id: &str, boot_id: Id16) -> TxResult<Option<AuditEventRow>>;
    fn audit_event(
        &mut self,
        node_id: &str,
        boot_id: Id16,
        seq: u64,
    ) -> TxResult<Option<AuditEventRow>>;
    fn list_audit_events(&mut self, node_id: &str, boot_id: Id16) -> TxResult<Vec<AuditEventRow>>;
    fn put_audit_alert(&mut self, alert: &AuditAlertRow) -> TxResult<()>;
    fn list_audit_alerts(&mut self, node_id: Option<&str>) -> TxResult<Vec<AuditAlertRow>>;

    fn savepoint(&mut self, name: &str) -> TxResult<()>;
    fn rollback_to(&mut self, name: &str) -> TxResult<()>;
    fn release_savepoint(&mut self, name: &str) -> TxResult<()>;

    /// Run a fenced realm command in this transaction. `Err(reason)` is a domain rejection.
    fn kv(&mut self, token: &FenceToken, cmd: &[Bytes]) -> TxResult<Result<Reply, &'static str>>;
    /// Read-only realm command (loads, revisions).
    fn kv_read(&mut self, cmd: &[Bytes]) -> TxResult<Result<Reply, &'static str>>;
    /// Read the full Stone of Jordan ledger hash for `scope`, if present.
    fn soj_ledger(&mut self, scope: u32)
    -> TxResult<Option<std::collections::BTreeMap<Bytes, Bytes>>>;

    fn gc(&mut self, before_groups: Ts, before_terminal: Ts) -> TxResult<GcReport>;

    /// Canonical text of the seat-bearing tables, for before/after comparisons.
    fn dump(&mut self) -> TxResult<String>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GcReport {
    pub groups: u64,
    pub leases: u64,
    pub games: u64,
}
