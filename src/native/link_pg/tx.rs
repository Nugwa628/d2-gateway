//! Shared context, session checks and request types for the `T-*` transactions.

use std::{collections::BTreeMap, time::Duration};

use super::{journal::JournalOp, model::*, store::LinkStore};
use crate::native::sha256::sha256;

pub(crate) mod admin;
pub(crate) mod games;
pub(crate) mod hello;
pub(crate) mod lease;
pub(crate) mod save;
pub(crate) mod soj;

/// Timing constants of the link protocol (spec §5.6) plus the hub's deadlines.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Policy {
    pub margin: Duration,
    pub offer_ttl: Duration,
    pub admit_ttl: Duration,
    pub control_timeout: Duration,
    pub takeover_limit: Duration,
    pub unlisted_window: Duration,
    /// `max(nodes.lease_ttl_ms)` at start: the first-window grace is this plus the margin.
    pub max_ttl: Duration,
}

impl Policy {
    pub(crate) const REMOTE: Self = Self {
        margin: Duration::from_secs(5),
        offer_ttl: Duration::from_secs(30),
        admit_ttl: Duration::from_secs(20),
        control_timeout: Duration::from_secs(10),
        takeover_limit: Duration::from_secs(10),
        unlisted_window: Duration::from_secs(4),
        max_ttl: Duration::from_secs(120),
    };

    pub(crate) fn grace(&self) -> Duration {
        self.max_ttl + self.margin
    }
}

/// Records one authority change per transaction in the write-ahead journal.
pub(crate) trait Intents {
    /// Called before the transaction writes anything the op describes.
    fn intent(&mut self, op: JournalOp) -> TxResult<()>;
}

/// Journaling is not needed or not wanted (read-only paths, tests of pure logic).
pub(crate) struct NoIntents;

impl Intents for NoIntents {
    fn intent(&mut self, _op: JournalOp) -> TxResult<()> {
        Ok(())
    }
}

pub(crate) struct Ctx<'a> {
    /// `d2link.auth_tick` result: the transaction's single authorization time.
    pub now: Ts,
    pub policy: &'a Policy,
    /// The in-process real-time grant hold is still running.
    pub startup_active: bool,
    /// Authorization time until which expiries get a persisted `hold_until`.
    pub startup_auth_end: Ts,
    /// Currently connected node sessions (`node_id -> live link_epoch`) on this hub process.
    pub live_sessions: &'a BTreeMap<String, i64>,
    pub intents: &'a mut dyn Intents,
}

impl Ctx<'_> {
    /// True iff `node_id` currently has an active, welcomed link session at `generation`.
    pub(crate) fn is_connected(&self, node_id: &str, generation: i64) -> bool {
        self.live_sessions.get(node_id) == Some(&generation)
    }

    /// The `hold_until` a scope gets when its lease ends inside the startup window.
    pub(crate) fn hold_for(&self, end: EndState) -> Ts {
        if end.needs_hold() && self.now < self.startup_auth_end {
            self.now.plus(self.policy.grace())
        } else {
            Ts::MIN
        }
    }
}

/// The authenticated node session a request arrives on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Session {
    pub node_id: String,
    pub generation: i64,
    pub boot_id: Bytes,
}

/// `P_SESSION`: the node exists, is not revoked or expired, and this is its current boot and generation.
pub(crate) fn p_session(s: &mut dyn LinkStore, session: &Session) -> TxResult<Node> {
    let Some(node) = s.node(&session.node_id)? else {
        return refuse(Refusal::Naut);
    };
    if node.revoked_at.is_some() {
        return refuse(Refusal::Lrev);
    }
    if node.expires_at.is_some() && node.is_expired(s.meta()?.auth_watermark) {
        return refuse(Refusal::Naut);
    }
    let current = s.current_boot(&node.node_id)?;
    if node.link_epoch != session.generation
        || current.is_none_or(|boot| boot.boot_id != session.boot_id)
    {
        return refuse(Refusal::Lsup);
    }
    Ok(node)
}

/// `OWN_GAME` (§R5.7): the game is this node's, was opened by its current boot and is not a reservation.
pub(crate) fn own_game(s: &mut dyn LinkStore, session: &Session, game_uid: i64) -> TxResult<Game> {
    match s.game(game_uid)? {
        Some(game) if owns(&game, session) => Ok(game),
        _ => refuse(Refusal::Lpro),
    }
}

pub(crate) fn owns(game: &Game, session: &Session) -> bool {
    game.node_id == session.node_id
        && game.state != GameState::Reserved
        && game.opened_boot.as_deref() == Some(session.boot_id.as_slice())
}

/// A list a node reports about itself names every row once.
pub(crate) fn all_distinct<T: Ord>(items: &[T]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    items.iter().all(|item| seen.insert(item))
}

pub(crate) fn nonzero(mgen: i64) -> Option<i64> {
    (mgen != 0).then_some(mgen)
}

/// §R5.5 at every persistence site: `pending_final` reports a real value, and a stored one never changes.
pub(crate) fn attachment_ok(stored: Option<i64>, reported: i64, pending_final: bool) -> bool {
    !(pending_final && reported == 0)
        && (reported == 0 || stored.is_none() || stored == Some(reported))
}

/// `attached_mgen := COALESCE(attached_mgen, NULLIF($reported, 0))`: `0` is never stored.
pub(crate) fn attached_after(stored: Option<i64>, reported: i64) -> Option<i64> {
    stored.or(nonzero(reported))
}

/// `identity_ref = SHA-256("d2-tickets/uh/v1\0" || user_hash)[..16]`.
pub(crate) fn identity_ref(user_hash: &[u8; 32]) -> Id16 {
    let digest = sha256(&[b"d2-tickets/uh/v1\0".as_slice(), user_hash].concat());
    digest[..16].try_into().unwrap()
}

/// The stored lobby password check: one definition with the gateway's join check, `d2_link::game_password_digest`.
pub(crate) fn password_digest(game_uid: i64, password: &str) -> [u8; 32] {
    d2_link::game_password_digest(u64::try_from(game_uid).unwrap_or_default(), password)
}

/// End a lease and free its fences in one step. `state` is the terminal lease state.
pub(crate) fn end_lease(
    s: &mut dyn LinkStore,
    ctx: &Ctx<'_>,
    lease: &mut Lease,
    end: EndState,
) -> TxResult<()> {
    lease.state = end.lease_state();
    lease.ended_at = Some(ctx.now);
    lease.end_reason = Some(match end {
        EndState::Expired => 0,
        EndState::Revoked => 1,
        EndState::Released => 2,
    });
    s.put_lease(lease)?;
    s.release_fences(lease.lease_id, end, ctx.hold_for(end))?;
    Ok(())
}

/// Revoke every live lease of a game.
pub(crate) fn revoke_game_leases(
    s: &mut dyn LinkStore,
    ctx: &Ctx<'_>,
    game_uid: i64,
) -> TxResult<Vec<i64>> {
    let mut revoked = Vec::new();
    for mut lease in s.live_leases_of_game(game_uid)? {
        end_lease(s, ctx, &mut lease, EndState::Revoked)?;
        revoked.push(lease.lease_id);
    }
    Ok(revoked)
}

/// Seat states a node reports about its own seats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Local {
    Offered,
    Admitting,
    Attached,
    PendingFinal,
    Aborting,
    Taking,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub lease: i64,
    pub epoch: i64,
    pub last_acked_seq: i64,
    pub local: Local,
    pub attached_mgen: i64,
    pub final_group_id: Id16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_ref_and_password_digest_are_domain_separated() {
        let a = identity_ref(&[1; 32]);
        let b = identity_ref(&[2; 32]);
        assert_ne!(a, b);
        assert_ne!(password_digest(1, "pw"), password_digest(2, "pw"));
        assert_ne!(password_digest(1, "pw"), password_digest(1, "pw2"));
        // The u64 game id keeps adjacent id/password splits apart.
        assert_ne!(
            password_digest(0x0102, "\x03pw"),
            password_digest(0x0001_0203, "pw")
        );
        assert_eq!(
            password_digest(7, "pw"),
            d2_link::game_password_digest(7, "pw")
        );
    }

    #[test]
    fn hold_is_set_only_for_non_clean_ends_inside_the_startup_window() {
        let policy = Policy::REMOTE;
        let live_sessions = BTreeMap::new();
        let mut intents = NoIntents;
        let mut ctx = Ctx {
            now: Ts(1_000),
            policy: &policy,
            startup_active: true,
            startup_auth_end: Ts(2_000),
            live_sessions: &live_sessions,
            intents: &mut intents,
        };
        assert_eq!(ctx.hold_for(EndState::Released), Ts::MIN);
        assert_eq!(
            ctx.hold_for(EndState::Expired),
            Ts(1_000).plus(policy.grace())
        );
        assert_eq!(
            ctx.hold_for(EndState::Revoked),
            Ts(1_000).plus(policy.grace())
        );
        ctx.now = Ts(2_000);
        assert_eq!(ctx.hold_for(EndState::Expired), Ts::MIN);
    }
}
