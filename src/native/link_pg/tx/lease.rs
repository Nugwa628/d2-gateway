//! Seat lifecycle: T-GRANT, T-CANCEL-OFFER, T-CLAIM, T-TAKE, T-ABORT, T-RENEW and T-ENT.

use std::time::Duration;

use super::{
    Ctx, Local, Session, all_distinct, attached_after, attachment_ok,
    classic::{ClassicRefusal, DeviceHolder, DevicePrincipal, valid_device},
    end_lease,
    hello::released_by_final,
    identity_ref, p_session,
};
use crate::native::{
    FenceToken, Reply,
    link_pg::{model::*, store::LinkStore},
    sha256::sha256,
};

/// The seat's load command: the character and stash pair, or the character alone when the lease has no stash.
fn load_command(req: &GrantReq) -> Vec<Bytes> {
    let (account, character, mode) = (&req.account, &req.character, &req.stash_mode);
    let revision = format!("realmd:charver:{account}/{character}").into_bytes();
    let image = format!("realmd:char:{account}:{character}").into_bytes();
    if !req.requires_stash {
        return vec![b"MGET".to_vec(), revision, image];
    }
    vec![
        b"D2PAIR.LOAD1".to_vec(),
        revision,
        image,
        format!("realmd:stashver:{account}:{mode}").into_bytes(),
        format!("realmd:stash:{account}:{mode}").into_bytes(),
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GrantReq {
    pub node_id: String,
    /// The generation of the node's live session, as the hub holds it for this connection.
    pub expected_link_epoch: i64,
    /// The active ticket key this offer will be signed with.
    pub key_id: i16,
    /// The canonical lowercase account, as the realm keys spell it.
    pub account: String,
    /// The cased character name, as the realm keys spell it.
    pub character: String,
    /// Stash mode suffix (`sc`, `hcl`, `e2:sc`, ...): fixes the stash scope for the lease.
    pub stash_mode: String,
    /// A Native34 seat loads and saves the character with its stash; a legacy seat is character-only.
    pub requires_stash: bool,
    pub game_uid: i64,
    pub offer_conn: Option<i64>,
    pub ticket_nonce_hash: Bytes,
    pub identity_ref: Id16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unavailable {
    /// Unknown, revoked, not linked, or the request's session generation is not the live one.
    Node,
    Game,
    Request,
    /// The signing key is not the active one, or the node has not acknowledged it.
    Key,
    /// The device may not play now.
    Device(ClassicRefusal),
}

/// A seat of a 1.14d client, and how it will prove itself to the node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ClassicSeat {
    /// The owner's own `0xED` proof.
    RealmProof,
    Device {
        key: DeviceKey,
        /// The oldest owner proof a linked device may live on.
        proof_max_age: Duration,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Busy {
    /// A live lease or a fence hold covers the account, character or stash.
    CharacterBusy,
    /// The real-time startup hold is running for a scope that ended abnormally.
    RealmStarting,
}

#[derive(Clone, Debug, PartialEq)]
// The granted lease is returned by value, once per grant.
#[allow(clippy::large_enum_variant)]
pub(crate) enum GrantOutcome {
    Granted {
        lease: Lease,
        load: Reply,
        /// Predecessor `offered` lease IDs of the same connection revoked by this grant.
        superseded: Vec<i64>,
        /// Whether the account is on `d2link.dev_menu_accounts` at grant time.
        dev_menu: bool,
    },
    Busy(Busy),
    Unavailable(Unavailable),
}

fn name_ok(text: &str, max: usize, lowercase: bool) -> bool {
    (1..=max).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && (!lowercase || !text.bytes().any(|b| b.is_ascii_uppercase()))
}

/// The one spelling of an account key in `d2link`: what the gateway logon canonicalizes to.
pub(crate) fn account_key_ok(text: &str) -> bool {
    name_ok(text, 31, true)
}

pub(crate) fn t_grant(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    req: &GrantReq,
) -> TxResult<GrantOutcome> {
    t_grant_seat(s, ctx, req, None, None)
}

/// T-GRANT for a 1.14d client. The holder is who the device key was at this moment; `None` for a realm proof.
pub(crate) fn t_grant_classic(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    req: &GrantReq,
    seat: &ClassicSeat,
) -> TxResult<(GrantOutcome, Option<DeviceHolder>)> {
    let refused = |why| Ok((GrantOutcome::Unavailable(why), None));
    let holder = match seat {
        ClassicSeat::RealmProof if s.invited_account(&req.account)?.is_some() => {
            return refused(Unavailable::Request);
        }
        ClassicSeat::RealmProof => None,
        ClassicSeat::Device { key, proof_max_age } => {
            match valid_device(s, ctx.now, key, *proof_max_age)? {
                Err(why) => return refused(Unavailable::Device(why)),
                Ok(holder)
                    if holder.account_key != req.account
                        || holder.principal.identity_ref() != req.identity_ref =>
                {
                    return refused(Unavailable::Request);
                }
                Ok(holder) => Some(holder),
            }
        }
    };
    let outcome = t_grant_seat(s, ctx, req, Some(seat), holder.as_ref())?;
    Ok((outcome, holder))
}

fn t_grant_seat(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    req: &GrantReq,
    classic: Option<&ClassicSeat>,
    holder: Option<&DeviceHolder>,
) -> TxResult<GrantOutcome> {
    let now = ctx.now;
    if !account_key_ok(&req.account)
        || !name_ok(&req.character, 15, false)
        || req.ticket_nonce_hash.len() != 32
        || req.stash_mode.is_empty()
        || req.identity_ref == ZERO_ID
    {
        return Ok(GrantOutcome::Unavailable(Unavailable::Request));
    }
    // P_GRANT (§5.4): a live session, a game open on its current boot, an acknowledged active key.
    let Some(node) = s.node(&req.node_id)? else {
        return Ok(GrantOutcome::Unavailable(Unavailable::Node));
    };
    let boot = s.current_boot(&node.node_id)?;
    let live_session = node.revoked_at.is_none()
        && node.link_epoch > 0
        && node.link_epoch == req.expected_link_epoch
        && ctx.is_connected(&node.node_id, req.expected_link_epoch);
    let Some(boot) = boot.filter(|_| live_session) else {
        return Ok(GrantOutcome::Unavailable(Unavailable::Node));
    };
    // An invited player only sits on a node of the operator.
    if node.tier != 1
        && holder.is_some_and(|h| matches!(h.principal, DevicePrincipal::Invited { .. }))
    {
        return Ok(GrantOutcome::Unavailable(Unavailable::Node));
    }
    match s.game(req.game_uid)? {
        Some(game)
            if game.node_id == node.node_id
                && game.state == GameState::Open
                && game.opened_boot.as_deref() == Some(boot.boot_id.as_slice()) => {}
        _ => return Ok(GrantOutcome::Unavailable(Unavailable::Game)),
    }
    let active = s
        .ticket_keys()?
        .iter()
        .any(|key| key.key_id == req.key_id && key.state == KeyState::Active);
    if !active || !s.key_acked(&node.node_id, req.key_id)? {
        return Ok(GrantOutcome::Unavailable(Unavailable::Key));
    }
    let character_key = req.character.to_ascii_lowercase();
    let stash_scope = format!("{}:{}", req.account, req.stash_mode);

    // Dead rows expire first regardless of whether this grant admits.
    let holders = s.live_leases_for(
        std::slice::from_ref(&req.account),
        std::slice::from_ref(&character_key),
    )?;
    let mut to_supersede = Vec::new();
    for mut holder in holders {
        let dead = !holder.live(now);
        let superseded = req.offer_conn.is_some()
            && holder.offer_conn == req.offer_conn
            && holder.state == LeaseState::Offered
            && holder.account_key == req.account;
        if dead {
            end_lease(s, ctx, &mut holder, EndState::Expired)?;
        } else if superseded {
            to_supersede.push(holder);
        }
    }

    // Same-connection supersession is atomic with a successful replacement: if a fence hold,
    // startup hold, or concurrent seat prevents the new grant, roll back the revocation so
    // the predecessor offer stays live and valid.
    s.savepoint("grant_supersede")?;
    let mut superseded_ids = Vec::with_capacity(to_supersede.len());
    for mut holder in to_supersede {
        superseded_ids.push(holder.lease_id);
        end_lease(s, ctx, &mut holder, EndState::Revoked)?;
    }

    for scope in [char_scope(&character_key), stash_scope_name(&stash_scope)] {
        let Some(fence) = s.fence(&scope)? else {
            continue;
        };
        if now < fence.hold_until {
            s.rollback_to("grant_supersede")?;
            s.release_savepoint("grant_supersede")?;
            return Ok(GrantOutcome::Busy(Busy::CharacterBusy));
        }
        if ctx.startup_active
            && matches!(
                fence.last_end_state,
                Some(EndState::Expired | EndState::Revoked)
            )
        {
            s.rollback_to("grant_supersede")?;
            s.release_savepoint("grant_supersede")?;
            return Ok(GrantOutcome::Busy(Busy::RealmStarting));
        }
    }

    let lease_id = s.next_seq(Seq::Lease)?;
    let lease_epoch = s.next_seq(Seq::Epoch)?;
    let lease = Lease {
        lease_id,
        account_key: req.account.clone(),
        character_key: character_key.clone(),
        character_name: req.character.clone(),
        stash_scope: stash_scope.clone(),
        requires_stash: req.requires_stash,
        owner_node: node.node_id.clone(),
        lease_epoch,
        link_epoch: node.link_epoch,
        game_uid: req.game_uid,
        offer_conn: req.offer_conn,
        ticket_nonce_hash: req.ticket_nonce_hash.clone(),
        identity_ref: req.identity_ref.to_vec(),
        attempt_id: None,
        taken_user_hash: None,
        state: LeaseState::Offered,
        attached_mgen: None,
        final_group_id: None,
        last_save_seq: 0,
        taken_at: None,
        unlisted_beats: 0,
        expires_at: now.plus(ctx.policy.offer_ttl),
        created_at: now,
        ended_at: None,
        end_reason: None,
        classic: classic.is_some(),
        device_key: holder.map(|h| h.device_key.to_vec()),
        seat_end_at: None,
        seat_end_reason: None,
    };
    if !s.insert_lease(&lease)? {
        s.rollback_to("grant_supersede")?;
        s.release_savepoint("grant_supersede")?;
        return Ok(GrantOutcome::Busy(Busy::CharacterBusy));
    }
    s.release_savepoint("grant_supersede")?;
    // Both fences must take the new epoch: a newer one means a successor already holds the scope.
    for scope in [lease.char_scope(), lease.stash_scope_key()] {
        if !s.install_fence(&scope, lease_epoch, lease_id)? {
            return Err(TxError::Invalid("fence installation lost to a newer epoch"));
        }
    }
    let load = s.kv_read(&load_command(req))?.map_err(TxError::Invalid)?;
    let dev_menu = classic.is_none() && s.dev_menu_account(&req.account)?.is_some();
    Ok(GrantOutcome::Granted {
        lease,
        load,
        superseded: superseded_ids,
        dev_menu,
    })
}

/// T-CANCEL-OFFER: the gateway gives up an offer the node never claimed. Only the exact live `offered`
/// lease of that epoch ends, as released: it was never claimed, so no seat or save can exist and nothing is held back.
pub(crate) fn t_cancel_offer(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    lease_id: i64,
    lease_epoch: i64,
) -> TxResult<bool> {
    let Some(mut lease) = s.lease(lease_id)? else {
        return Ok(false);
    };
    if lease.state != LeaseState::Offered
        || lease.lease_epoch != lease_epoch
        || !lease.live(ctx.now)
    {
        return Ok(false);
    }
    end_lease(s, ctx, &mut lease, EndState::Released)?;
    Ok(true)
}

fn stash_scope_name(scope: &str) -> String {
    stash_scope(scope)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyAckOutcome {
    Acked,
    /// Not a key a node can hold: unknown, retired or compromised.
    Unusable,
}

/// T-KEYS-ACK: the node reports holding a staged, active or previous ticket key.
pub(crate) fn t_ack_key(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    key_id: i16,
) -> TxResult<KeyAckOutcome> {
    let node = p_session(s, session)?;
    let usable = s.ticket_keys()?.iter().any(|key| {
        key.key_id == key_id
            && matches!(
                key.state,
                KeyState::Next | KeyState::Active | KeyState::Previous
            )
    });
    if !usable {
        return Ok(KeyAckOutcome::Unusable);
    }
    s.put_key_ack(&node.node_id, key_id, ctx.now)?;
    Ok(KeyAckOutcome::Acked)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaimOutcome {
    Admitting,
    Lost,
}

/// The lease is this session's, at this epoch, and still live.
fn owned(lease: &Lease, session: &Session, epoch: i64, now: Ts) -> bool {
    lease.owner_node == session.node_id
        && lease.link_epoch == session.generation
        && lease.lease_epoch == epoch
        && lease.live(now)
}

pub(crate) fn t_claim(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    lease_id: i64,
    epoch: i64,
    nonce: &[u8; 16],
    attempt_id: &[u8; 16],
) -> TxResult<ClaimOutcome> {
    p_session(s, session)?;
    let Some(mut lease) = s.lease(lease_id)? else {
        return Ok(ClaimOutcome::Lost);
    };
    if !owned(&lease, session, epoch, ctx.now) {
        return Ok(ClaimOutcome::Lost);
    }
    if lease.state == LeaseState::Admitting && lease.attempt_id.as_deref() == Some(attempt_id) {
        return Ok(ClaimOutcome::Admitting);
    }
    if lease.state != LeaseState::Offered || lease.ticket_nonce_hash != sha256(nonce) {
        return Ok(ClaimOutcome::Lost);
    }
    lease.state = LeaseState::Admitting;
    lease.attempt_id = Some(attempt_id.to_vec());
    lease.expires_at = lease.expires_at.min(ctx.now.plus(ctx.policy.admit_ttl));
    s.put_lease(&lease)?;
    Ok(ClaimOutcome::Admitting)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TakeOutcome {
    Active,
    Lost,
    IdentityMismatch,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn t_take(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    lease_id: i64,
    epoch: i64,
    attempt_id: &[u8; 16],
    user_hash: &[u8; 32],
    entitlements: u32,
) -> TxResult<TakeOutcome> {
    let node = p_session(s, session)?;
    let Some(mut lease) = s.lease(lease_id)? else {
        return Ok(TakeOutcome::Lost);
    };
    if !owned(&lease, session, epoch, ctx.now)
        || lease.attempt_id.as_deref() != Some(attempt_id.as_slice())
    {
        return Ok(TakeOutcome::Lost);
    }
    if lease.state == LeaseState::Active && lease.taken_user_hash.as_deref() == Some(user_hash) {
        return Ok(TakeOutcome::Active);
    }
    if lease.state != LeaseState::Admitting {
        return Ok(TakeOutcome::Lost);
    }
    // D13-A: the gateway bound this identity at login; several accounts may share one hash.
    let bound = s
        .binding(&lease.account_key)?
        .is_some_and(|binding| binding.user_hash == *user_hash);
    // A device seat has a proof of its own and no entitlements a node could report.
    if lease.device_key.is_some()
        || lease.seat_end_at.is_some()
        || !bound
        || lease.identity_ref != identity_ref(user_hash)
    {
        end_lease(s, ctx, &mut lease, EndState::Revoked)?;
        return Ok(TakeOutcome::IdentityMismatch);
    }
    lease.taken_user_hash = Some(user_hash.to_vec());
    activate(s, ctx, &node, &mut lease)?;
    write_entitlements(s, &lease.account_key, entitlements)?;
    Ok(TakeOutcome::Active)
}

fn activate(s: &mut dyn LinkStore, ctx: &Ctx<'_>, node: &Node, lease: &mut Lease) -> TxResult<()> {
    lease.state = LeaseState::Active;
    lease.taken_at = Some(ctx.now);
    lease.expires_at = ctx.now.plus(node.ttl());
    lease.unlisted_beats = 0;
    lease.attached_mgen = None;
    s.put_lease(lease)
}

/// What a node reports when a device key proved a seat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceTake {
    pub lease_id: i64,
    pub epoch: i64,
    pub attempt_id: Id16,
    pub identity_ref: Id16,
    pub device_key: DeviceKey,
}

/// T-TAKE for a seat that a device key proved. It never writes entitlements or an identity hash.
/// Without a `proof_max_age` the realm takes no new device seat; a repeat for an active one is still answered.
pub(crate) fn t_take_device(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    take: &DeviceTake,
    proof_max_age: Option<Duration>,
) -> TxResult<TakeOutcome> {
    let node = p_session(s, session)?;
    let Some(mut lease) = s.lease(take.lease_id)? else {
        return Ok(TakeOutcome::Lost);
    };
    if !owned(&lease, session, take.epoch, ctx.now)
        || lease.attempt_id.as_deref() != Some(take.attempt_id.as_slice())
    {
        return Ok(TakeOutcome::Lost);
    }
    let same_seat = lease.device_key.as_deref() == Some(take.device_key.as_slice())
        && lease.identity_ref == take.identity_ref;
    // The answer got lost: the row alone decides, also when the device was revoked in between.
    if lease.state == LeaseState::Active && same_seat {
        return Ok(TakeOutcome::Active);
    }
    if lease.state != LeaseState::Admitting {
        return Ok(TakeOutcome::Lost);
    }
    let holder = match proof_max_age {
        Some(max_age) if same_seat && lease.seat_end_at.is_none() => {
            valid_device(s, ctx.now, &take.device_key, max_age)?.ok()
        }
        _ => None,
    };
    let still_theirs = holder.is_some_and(|holder| {
        holder.account_key == lease.account_key
            && holder.principal.identity_ref() == take.identity_ref
    });
    if !still_theirs {
        end_lease(s, ctx, &mut lease, EndState::Revoked)?;
        return Ok(TakeOutcome::IdentityMismatch);
    }
    activate(s, ctx, &node, &mut lease)?;
    Ok(TakeOutcome::Active)
}

fn write_entitlements(s: &mut dyn LinkStore, account_key: &str, bits: u32) -> TxResult<()> {
    let token = FenceToken::from_entitlements();
    let cmd = [
        b"SET".to_vec(),
        format!("realmd:entitlements:{account_key}").into_bytes(),
        bits.to_string().into_bytes(),
    ];
    s.kv(&token, &cmd)?.map(drop).map_err(TxError::Invalid)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntOutcome {
    Stored,
    Lost,
    /// A device proved this seat, so a node has nothing to report for it. Nothing was stored; the lease goes on.
    DeviceSeat,
}

/// T-ENT: entitlements for the account of a live, active lease of this session.
pub(crate) fn t_ent(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    lease_id: i64,
    epoch: i64,
    bits: u32,
) -> TxResult<EntOutcome> {
    p_session(s, session)?;
    let Some(lease) = s.lease(lease_id)? else {
        return Ok(EntOutcome::Lost);
    };
    if !owned(&lease, session, epoch, ctx.now)
        || !matches!(lease.state, LeaseState::Active | LeaseState::PendingFinal)
    {
        return Ok(EntOutcome::Lost);
    }
    if lease.device_key.is_some() {
        return Ok(EntOutcome::DeviceSeat);
    }
    write_entitlements(s, &lease.account_key, bits)?;
    Ok(EntOutcome::Stored)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AbortOutcome {
    Revoked,
    AlreadyEnded,
    /// An attached seat leaves only through its final group.
    Rejected,
}

/// T-ABORT, idempotent: a seat that never attached ends here, an attached one does not.
pub(crate) fn t_abort(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    lease_id: i64,
    epoch: i64,
    attempt_id: &[u8; 16],
) -> TxResult<AbortOutcome> {
    p_session(s, session)?;
    let Some(mut lease) = s.lease(lease_id)? else {
        return Ok(AbortOutcome::AlreadyEnded);
    };
    if lease.owner_node != session.node_id || lease.lease_epoch != epoch {
        return refuse(Refusal::Lpro);
    }
    if !lease.state.live_state() {
        return Ok(AbortOutcome::AlreadyEnded);
    }
    let same_attempt = lease.attempt_id.as_deref().is_none_or(|a| a == attempt_id);
    let revocable = match lease.state {
        LeaseState::Offered | LeaseState::Admitting => same_attempt,
        LeaseState::Active => lease.attached_mgen.is_none() && lease.last_save_seq == 0,
        _ => false,
    };
    if !revocable {
        return Ok(AbortOutcome::Rejected);
    }
    end_lease(s, ctx, &mut lease, EndState::Revoked)?;
    Ok(AbortOutcome::Revoked)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HbSeat {
    pub lease: i64,
    pub epoch: i64,
    pub local: Local,
    pub attached_mgen: i64,
    pub final_group_id: Id16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Heartbeat {
    pub games: Vec<(i64, i64)>,
    pub seats: Vec<HbSeat>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HbVerdict {
    Renewed,
    Revoked,
    Expired,
    Unknown,
    ReleasedByFinal,
    /// A `taking` seat the hub still holds as `admitting`: not renewed.
    Admitting,
    /// A `taking` seat the hub holds as `active`.
    TakeCommitted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RenewOutcome {
    pub verdicts: Vec<(i64, HbVerdict)>,
    /// Seats revoked because the node stopped listing them twice running.
    pub unlisted_revoked: Vec<i64>,
    pub granted_ttl_ms: i32,
}

pub(crate) fn t_renew(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    beat: &Heartbeat,
) -> TxResult<RenewOutcome> {
    let now = ctx.now;
    let node = p_session(s, session)?;
    let ids: Vec<i64> = beat.seats.iter().map(|seat| seat.lease).collect();
    if !all_distinct(&ids) {
        return refuse(Refusal::Lpro);
    }
    for &(game_uid, mgen) in &beat.games {
        let mut game = super::own_game(s, session, game_uid)?;
        if game.state == GameState::Open && mgen > game.membership_gen {
            game.membership_gen = mgen;
            s.put_game(&game, false)?;
        }
    }
    let rows = s.leases(&ids)?;
    let mut verdicts = Vec::with_capacity(beat.seats.len());
    let mut presented = std::collections::BTreeSet::new();
    for seat in &beat.seats {
        presented.insert(seat.lease);
        if seat.local == Local::PendingFinal && seat.attached_mgen == 0 {
            return refuse(Refusal::Lpro);
        }
        let Some(mut lease) = rows.iter().find(|l| l.lease_id == seat.lease).cloned() else {
            verdicts.push((seat.lease, HbVerdict::Unknown));
            continue;
        };
        if seat.local == Local::PendingFinal && lease.owner_node == session.node_id {
            if !attachment_ok(lease.attached_mgen, seat.attached_mgen, true) {
                return refuse(Refusal::Lpro);
            }
            if released_by_final(s, &session.node_id, &lease, &seat.final_group_id)? {
                verdicts.push((seat.lease, HbVerdict::ReleasedByFinal));
                continue;
            }
        }
        if !owned(&lease, session, seat.epoch, now) {
            verdicts.push((seat.lease, classify_dead(&lease, now)));
            continue;
        }
        if seat.local == Local::Taking {
            let verdict = match lease.state {
                LeaseState::Admitting => HbVerdict::Admitting,
                LeaseState::Active => HbVerdict::TakeCommitted,
                _ => classify_dead(&lease, now),
            };
            verdicts.push((seat.lease, verdict));
            continue;
        }
        let renewable = matches!(lease.state, LeaseState::Active | LeaseState::PendingFinal)
            && matches!(seat.local, Local::Attached | Local::PendingFinal)
            && !(lease.state == LeaseState::PendingFinal && seat.local == Local::Attached);
        if !renewable {
            verdicts.push((seat.lease, HbVerdict::Revoked));
            continue;
        }
        // §R5.5: the immutable `attached_mgen` is stored once, and `0` never.
        let pending_final = seat.local == Local::PendingFinal;
        if !attachment_ok(lease.attached_mgen, seat.attached_mgen, pending_final) {
            return refuse(Refusal::Lpro);
        }
        lease.attached_mgen = attached_after(lease.attached_mgen, seat.attached_mgen);
        lease.expires_at = now.plus(node.ttl());
        lease.unlisted_beats = 0;
        if seat.local == Local::PendingFinal {
            lease.state = LeaseState::PendingFinal;
        }
        s.put_lease(&lease)?;
        verdicts.push((seat.lease, HbVerdict::Renewed));
    }
    let mut unlisted_revoked = Vec::new();
    for mut lease in s.live_leases_of_node(&session.node_id)? {
        if presented.contains(&lease.lease_id)
            || lease.link_epoch != session.generation
            || !lease.live(now)
            || !matches!(lease.state, LeaseState::Active | LeaseState::PendingFinal)
            || lease
                .taken_at
                .is_none_or(|at| at >= now.minus(ctx.policy.unlisted_window))
        {
            continue;
        }
        lease.unlisted_beats += 1;
        if lease.unlisted_beats >= 2 {
            end_lease(s, ctx, &mut lease, EndState::Revoked)?;
            unlisted_revoked.push(lease.lease_id);
        } else {
            s.put_lease(&lease)?;
        }
    }
    Ok(RenewOutcome {
        verdicts,
        unlisted_revoked,
        granted_ttl_ms: node.lease_ttl_ms,
    })
}

fn classify_dead(lease: &Lease, now: Ts) -> HbVerdict {
    if lease.state == LeaseState::Expired || (lease.state.live_state() && lease.expires_at <= now) {
        HbVerdict::Expired
    } else {
        HbVerdict::Revoked
    }
}
