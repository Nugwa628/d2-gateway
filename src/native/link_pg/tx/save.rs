//! T-SAVE and T-REJECT, in the exact §R4.1 order.

use std::collections::BTreeMap;

use super::{
    Ctx, Session, attached_after, attachment_ok, end_lease, nonzero, own_game, p_session,
    revoke_game_leases,
};
use crate::native::{
    FenceToken, Reply, counter_exhausted,
    link_pg::{model::*, store::LinkStore},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StashBlock {
    pub base_rev: i64,
    pub base_sha256: [u8; 32],
    pub image: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sale {
    pub soj_scope: u32,
    pub id: Bytes,
    pub weight: u32,
    pub threshold: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SeatSave {
    pub lease: i64,
    pub epoch: i64,
    pub save_seq: i64,
    pub is_final: bool,
    pub attached_mgen: i64,
    pub base_char_rev: i64,
    pub base_char_sha256: [u8; 32],
    pub char_image: Bytes,
    pub stash: Option<StashBlock>,
    pub sale: Option<Sale>,
}

/// One decoded and integrity-checked `D2SG`. The ingest layer hashes the payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SaveGroup {
    pub incarnation: Id16,
    pub game_uid: i64,
    pub mgen: i64,
    pub group_seq: i64,
    pub prev_group_id: Id16,
    pub group_id: Id16,
    pub payload_sha256: [u8; 32],
    pub seats: Vec<SeatSave>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i16)]
pub(crate) enum RejectReason {
    Barrier = 1,
    Membership = 2,
    Fenced = 3,
    Order = 4,
    Shape = 5,
    Kv = 6,
    /// The game was already terminal: nothing is stored for it.
    Terminal = 7,
}

impl RejectReason {
    fn from_code(code: i16) -> Option<Self> {
        [
            Self::Barrier,
            Self::Membership,
            Self::Fenced,
            Self::Order,
            Self::Shape,
            Self::Kv,
            Self::Terminal,
        ]
        .into_iter()
        .find(|reason| *reason as i16 == code)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SaveOutcome {
    Committed(Vec<Receipt>),
    Duplicate(Vec<Receipt>),
    Stale,
    Rejected(RejectReason),
    /// A realm counter is exhausted: nothing was written and the same group may be retried.
    Busy,
}

fn first_group(prev: &Id16, seq: i64, last_seq: i64) -> bool {
    // Genesis is all-or-nothing: seq 1 <=> zero prev <=> nothing committed yet.
    (seq == 1) == (*prev == ZERO_ID) && (*prev == ZERO_ID) == (last_seq == 0)
}

/// The durable terminal rejection: record the group, end the sender's game and revoke its leases.
#[allow(clippy::too_many_arguments)]
fn reject_writes(
    s: &mut dyn LinkStore,
    ctx: &Ctx<'_>,
    session: &Session,
    game: &mut Game,
    group_id: Id16,
    payload: [u8; 32],
    group_seq: i64,
    reason: RejectReason,
) -> TxResult<()> {
    s.insert_group(&Group {
        group_id,
        node_id: session.node_id.clone(),
        game_uid: game.game_uid,
        group_seq,
        payload_sha256: payload,
        outcome: Outcome::Rejected,
        reject_reason: Some(reason as i16),
        committed_at: ctx.now,
    })?;
    game.state = GameState::Aborted;
    game.ended_at = Some(ctx.now);
    s.put_game(game, false)?;
    revoke_game_leases(s, ctx, game.game_uid)?;
    Ok(())
}

/// A group the ingest layer already knows to be invalid, as `T-REJECT` takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RejectRequest {
    pub incarnation: Id16,
    pub game_uid: i64,
    pub group_id: Id16,
    pub payload_sha256: [u8; 32],
    pub reason: RejectReason,
}

/// T-REJECT: the incarnation comes first, as in T-SAVE, so an old receipt is never replayed.
pub(crate) fn t_reject(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    req: &RejectRequest,
) -> TxResult<SaveOutcome> {
    if req.incarnation != s.meta()?.incarnation {
        return refuse(Refusal::Lpro);
    }
    if let Some(prior) = replay(s, session, &req.group_id, &req.payload_sha256)? {
        return Ok(prior);
    }
    p_session(s, session)?;
    let mut game = own_game(s, session, req.game_uid)?;
    if game.state != GameState::Open {
        return Ok(SaveOutcome::Rejected(RejectReason::Terminal));
    }
    reject_writes(
        s,
        ctx,
        session,
        &mut game,
        req.group_id,
        req.payload_sha256,
        0,
        req.reason,
    )?;
    Ok(SaveOutcome::Rejected(req.reason))
}

/// A stored terminal outcome is answered again, never recomputed.
fn replay(
    s: &mut dyn LinkStore,
    session: &Session,
    group_id: &Id16,
    payload: &[u8; 32],
) -> TxResult<Option<SaveOutcome>> {
    let Some(stored) = s.group(group_id)? else {
        return Ok(None);
    };
    if stored.node_id != session.node_id || stored.payload_sha256 != *payload {
        return refuse(Refusal::Lpro);
    }
    Ok(Some(match stored.outcome {
        Outcome::Committed => SaveOutcome::Duplicate(s.receipts(group_id)?),
        Outcome::Stale => SaveOutcome::Stale,
        Outcome::Rejected => SaveOutcome::Rejected(
            stored
                .reject_reason
                .and_then(RejectReason::from_code)
                .ok_or(TxError::Invalid("stored rejection without a known reason"))?,
        ),
    }))
}

/// The attachment a saved seat ends with: stored, else reported, else the first group's `mgen`.
fn saved_attachment(lease: &Lease, seat: &SeatSave, group_mgen: i64) -> Option<i64> {
    attached_after(lease.attached_mgen, seat.attached_mgen)
        .or_else(|| nonzero(group_mgen).filter(|_| seat.save_seq == 1))
}

fn pair_command(lease: &Lease, seat: &SeatSave) -> Option<Vec<Bytes>> {
    let account = &lease.account_key;
    let name = &lease.character_name;
    let mode = lease.stash_scope.strip_prefix(&format!("{account}:"))?;
    let mut cmd = vec![
        if seat.sale.is_some() {
            b"D2PAIR.SOJ2".to_vec()
        } else {
            b"D2PAIR.SAVE2".to_vec()
        },
        format!("realmd:char:{account}:{name}").into_bytes(),
        format!("realmd:charver:{account}/{name}").into_bytes(),
        format!("realmd:chars:{account}").into_bytes(),
        b"realmd:dirty".to_vec(),
        format!("realmd:stash:{account}:{mode}").into_bytes(),
        format!("realmd:stashver:{account}:{mode}").into_bytes(),
        seat.base_char_rev.to_string().into_bytes(),
        name.clone().into_bytes(),
        format!("{account}/{name}").into_bytes(),
    ];
    match &seat.stash {
        Some(stash) => {
            cmd.push(stash.base_rev.to_string().into_bytes());
            cmd.push(seat.char_image.clone());
            cmd.push(seat.base_char_sha256.to_vec());
            cmd.push(stash.image.clone());
            // A first stash has no baseline image to digest.
            cmd.push(if stash.base_rev == 0 {
                Vec::new()
            } else {
                stash.base_sha256.to_vec()
            });
        }
        None => {
            cmd.push(Vec::new());
            cmd.push(seat.char_image.clone());
            cmd.push(seat.base_char_sha256.to_vec());
            cmd.push(Vec::new());
            cmd.push(Vec::new());
        }
    }
    if let Some(sale) = &seat.sale {
        cmd.push(format!("realmd:soj:{}", sale.soj_scope).into_bytes());
        cmd.push(sale.id.clone());
        cmd.push(sale.weight.to_string().into_bytes());
        cmd.push(sale.threshold.to_string().into_bytes());
    }
    Some(cmd)
}

/// Shape checks that need no database: a failure is a durable rejection.
fn shaped(group: &SaveGroup) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    (1..=8).contains(&group.seats.len())
        && group.group_id != ZERO_ID
        && group.seats.iter().all(|seat| {
            seen.insert(seat.lease)
                && seat.save_seq >= 1
                && seat.base_char_rev >= 0
                && seat.stash.as_ref().is_none_or(|s| {
                    s.base_rev >= 0 && (s.base_rev != 0 || s.base_sha256 == [0; 32])
                })
        })
}

/// Checks over the group's seats and the game's leases (§R4.1 step 7). `Ok(None)` is clean.
fn check_seats(
    s: &mut dyn LinkStore,
    ctx: &Ctx<'_>,
    session: &Session,
    group: &SaveGroup,
    leases: &BTreeMap<i64, Lease>,
) -> TxResult<Option<RejectReason>> {
    let now = ctx.now;
    // The required set: attached at or before this capture, not yet finalized.
    for lease in leases.values() {
        let required = matches!(lease.state, LeaseState::Active | LeaseState::PendingFinal)
            && lease.attached_mgen.is_some_and(|m| m <= group.mgen);
        if required && !group.seats.iter().any(|seat| seat.lease == lease.lease_id) {
            return Ok(Some(RejectReason::Membership));
        }
    }
    for seat in &group.seats {
        let Some(lease) = leases.get(&seat.lease) else {
            return Ok(Some(RejectReason::Membership));
        };
        if lease.owner_node != session.node_id
            || lease.lease_epoch != seat.epoch
            || lease.link_epoch != session.generation
            || !lease.live(now)
            || !matches!(lease.state, LeaseState::Active | LeaseState::PendingFinal)
        {
            return Ok(Some(RejectReason::Fenced));
        }
        for scope in [lease.char_scope(), lease.stash_scope_key()] {
            let held = s.fence(&scope)?.is_some_and(|f| {
                f.epoch == lease.lease_epoch && f.holder_lease == Some(lease.lease_id)
            });
            if !held {
                return Ok(Some(RejectReason::Fenced));
            }
        }
        if seat.save_seq != lease.last_save_seq + 1 {
            return Ok(Some(RejectReason::Order));
        }
        if seat.stash.is_some() != lease.requires_stash {
            return Ok(Some(RejectReason::Shape));
        }
        if !attachment_ok(lease.attached_mgen, seat.attached_mgen, seat.is_final) {
            return refuse(Refusal::Lpro);
        }
        let first_save = seat.save_seq == 1;
        // An attachment after the capture cannot be in the group, whatever the seat reports.
        if seat.attached_mgen > group.mgen || lease.attached_mgen.is_some_and(|m| m > group.mgen) {
            return Ok(Some(RejectReason::Membership));
        }
        // A seat outside the required set joined after the capture or has not saved yet.
        let required = lease.attached_mgen.is_some_and(|m| m <= group.mgen);
        if !required && !(lease.state == LeaseState::Active && first_save) {
            return Ok(Some(RejectReason::Membership));
        }
        // `0` is never stored: the attachment comes from the lease, the seat or the first group.
        if saved_attachment(lease, seat, group.mgen).is_none() {
            return Ok(Some(RejectReason::Membership));
        }
    }
    Ok(None)
}

fn parse_save_level(bytes: &[u8]) -> Result<u8, &'static str> {
    if bytes.len() < 16 || bytes[0..4] != d2_save::save_header::MAGIC {
        return Err("invalid save magic or truncated header");
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().expect("4 bytes"));
    if version == d2_save::save_header::VERSION {
        let header = d2_save::save_header::SaveHeader::parse(bytes)
            .map_err(|_| "invalid v96 save header")?;
        return Ok(header.level);
    }
    if !(d2_save::d2r::FIRST_VERSION..=d2_save::d2r::LAST_VERSION).contains(&version)
        && version != d2_save::EXTENDED_VERSION
    {
        return Err("unsupported save version");
    }
    let mut reader = d2_save::layout::d2r_head::Reader::new(bytes);
    let header = d2_save::layout::d2r_head::Header::read(
        &mut reader,
        &d2_save::layout::d2r_head::Params {},
    )
    .map_err(|_| "invalid d2r save header")?;
    if header.size as usize != bytes.len() {
        return Err("save size mismatch");
    }
    if header.checksum != d2_save::save_header::checksum(bytes) {
        return Err("save checksum mismatch");
    }
    Ok(header.level)
}

fn parse_stash_totals(bytes: &[u8]) -> Result<(u64, u64), &'static str> {
    let parts: Vec<&[u8]> = match d2_save::stash::sections_any(bytes) {
        Ok((sections, _)) => sections.into_iter().collect(),
        Err(_) => d2_save::stash::ExtendedStash::sections(bytes)
            .map_err(|_| "invalid stash sections")?,
    };
    let mut total_gold = 0u64;
    let mut total_items = 0u64;
    for part in parts {
        let section = d2_save::layout::d2r_stash::D2rStash::decode(part)
            .map_err(|_| "invalid stash section")?;
        total_gold = total_gold.saturating_add(u64::from(section.header.gold));
        if let Some(items) = section.items {
            total_items = total_items.saturating_add(u64::from(items.count));
        }
    }
    Ok((total_gold, total_items))
}

fn read_prior_blob(s: &mut dyn LinkStore, key: &[u8]) -> TxResult<Option<Bytes>> {
    let cmd = [b"GET".to_vec(), key.to_vec()];
    Ok(match s.kv_read(&cmd)? {
        Ok(Reply::Bulk(bytes)) => Some(bytes),
        _ => None,
    })
}

fn check_tier2_save_anomalies(
    session: &Session,
    game_uid: i64,
    lease: &Lease,
    seat: &SeatSave,
    prior_char: Option<&[u8]>,
    prior_stash: Option<&[u8]>,
    now: Ts,
) -> Vec<AuditAlertRow> {
    let mut alerts = Vec::new();
    let boot_id = session.boot_id.as_slice().try_into().ok();
    let game_uid = u64::try_from(game_uid).ok();
    let make_alert = |alert_kind: &str, severity: &str, detail: String| AuditAlertRow {
        alert_id: 0,
        node_id: session.node_id.clone(),
        boot_id,
        game_uid,
        account: Some(lease.account_key.clone()),
        character_name: Some(lease.character_name.clone()),
        alert_kind: alert_kind.to_owned(),
        severity: severity.to_owned(),
        detail,
        created_at: now,
    };

    let new_level = match parse_save_level(&seat.char_image) {
        Ok(level) => Some(level),
        Err(reason) => {
            alerts.push(make_alert("invalid_save_header", "high", reason.to_owned()));
            None
        }
    };

    if let (Some(old_bytes), Some(new_level)) = (prior_char, new_level)
        && let Ok(old_level) = parse_save_level(old_bytes)
        && new_level > old_level.saturating_add(20)
    {
        alerts.push(make_alert(
            "level_jump",
            "high",
            format!(
                "level jumped from {old_level} to {new_level} (+{})",
                new_level - old_level
            ),
        ));
    }

    if let Some(old_bytes) = prior_char
        && seat.char_image.len() > old_bytes.len().saturating_add(16_384)
    {
        alerts.push(make_alert(
            "save_size_surge",
            "warn",
            format!(
                "save bytes grew from {} to {}",
                old_bytes.len(),
                seat.char_image.len()
            ),
        ));
    }

    if let Some(stash) = &seat.stash {
        match parse_stash_totals(&stash.image) {
            Ok((new_gold, new_items)) => {
                let (old_gold, old_items) = prior_stash
                    .and_then(|bytes| parse_stash_totals(bytes).ok())
                    .unwrap_or((0, 0));
                if new_gold > old_gold.saturating_add(5_000_000)
                    || new_items > old_items.saturating_add(64)
                {
                    alerts.push(make_alert(
                        "stash_surge",
                        "warn",
                        format!(
                            "stash grew from gold={old_gold}, items={old_items} to gold={new_gold}, items={new_items}"
                        ),
                    ));
                }
            }
            Err(reason) => {
                alerts.push(make_alert("invalid_stash_format", "high", reason.to_owned()));
            }
        }
    }

    alerts
}

pub(crate) fn t_save(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    group: &SaveGroup,
) -> TxResult<SaveOutcome> {
    let now = ctx.now;
    // 0. The incarnation, before any receipt can be read.
    if group.incarnation != s.meta()?.incarnation {
        return refuse(Refusal::Lpro);
    }
    // 1. A replay is answered from the stored outcome.
    if let Some(prior) = replay(s, session, &group.group_id, &group.payload_sha256)? {
        return Ok(prior);
    }
    // 2-3. Session, then ownership of the game: neither may change anything on failure.
    let node = p_session(s, session)?;
    let mut game = own_game(s, session, group.game_uid)?;
    // 4. Everything below can be undone back to here, after the locks are held.
    s.savepoint("pre")?;
    // 5.
    if game.state != GameState::Open {
        s.rollback_to("pre")?;
        return Ok(SaveOutcome::Rejected(RejectReason::Terminal));
    }
    let reject =
        |s: &mut dyn LinkStore, game: &mut Game, reason: RejectReason| -> TxResult<SaveOutcome> {
            s.rollback_to("pre")?;
            reject_writes(
                s,
                ctx,
                session,
                game,
                group.group_id,
                group.payload_sha256,
                group.group_seq,
                reason,
            )?;
            Ok(SaveOutcome::Rejected(reason))
        };
    // 6. The barrier, with its explicit genesis.
    if group.group_seq != game.last_group_seq + 1
        || group.prev_group_id != game.last_group_id
        || !first_group(&group.prev_group_id, group.group_seq, game.last_group_seq)
        || group.mgen < game.committed_mgen
    {
        return reject(s, &mut game, RejectReason::Barrier);
    }
    // 7. Leases (in id order), fences, required set, shape.
    if !shaped(group) {
        return reject(s, &mut game, RejectReason::Shape);
    }
    let leases: BTreeMap<i64, Lease> = s
        .leases_of_game(group.game_uid)?
        .into_iter()
        .map(|l| (l.lease_id, l))
        .collect();
    if let Some(reason) = check_seats(s, ctx, session, group, &leases)? {
        return reject(s, &mut game, reason);
    }
    // 8. The realm writes, all or nothing.
    s.savepoint("kv")?;
    let token = FenceToken::from_save();
    let mut seats: Vec<&SeatSave> = group.seats.iter().collect();
    seats.sort_by_key(|seat| seat.lease);
    let mut receipts = Vec::with_capacity(seats.len());
    let mut pending_alerts = Vec::new();
    for seat in &seats {
        let lease = &leases[&seat.lease];
        let Some(cmd) = pair_command(lease, seat) else {
            s.rollback_to("kv")?;
            return reject(s, &mut game, RejectReason::Shape);
        };
        if node.tier == 2 {
            let prior_char = read_prior_blob(s, &cmd[1])?;
            let prior_stash = if !cmd[10].is_empty() {
                read_prior_blob(s, &cmd[5])?
            } else {
                None
            };
            pending_alerts.extend(check_tier2_save_anomalies(
                session,
                group.game_uid,
                lease,
                seat,
                prior_char.as_deref(),
                prior_stash.as_deref(),
                now,
            ));
        }
        match s.kv(&token, &cmd)? {
            Ok(Reply::Array(revs)) => {
                let rev = |reply: &Reply| match reply {
                    Reply::Bulk(bytes) => std::str::from_utf8(bytes).ok()?.parse::<i64>().ok(),
                    _ => None,
                };
                let (Some(char_rev), stash_rev) =
                    (revs.first().and_then(rev), revs.get(1).and_then(rev))
                else {
                    return Err(TxError::Invalid("unexpected realm save reply"));
                };
                receipts.push(Receipt {
                    group_id: group.group_id,
                    lease_id: seat.lease,
                    save_seq: seat.save_seq,
                    char_rev,
                    stash_rev,
                });
            }
            // A baseline mismatch: the whole group is stale and its game ends.
            Ok(Reply::Nil) => {
                s.rollback_to("kv")?;
                s.rollback_to("pre")?;
                s.insert_group(&Group {
                    group_id: group.group_id,
                    node_id: session.node_id.clone(),
                    game_uid: game.game_uid,
                    group_seq: group.group_seq,
                    payload_sha256: group.payload_sha256,
                    outcome: Outcome::Stale,
                    reject_reason: None,
                    committed_at: now,
                })?;
                game.state = GameState::Aborted;
                game.ended_at = Some(now);
                s.put_game(&game, false)?;
                revoke_game_leases(s, ctx, game.game_uid)?;
                return Ok(SaveOutcome::Stale);
            }
            Ok(_) => return Err(TxError::Invalid("unexpected realm save reply")),
            Err(reason) if counter_exhausted(reason) => {
                s.rollback_to("kv")?;
                s.rollback_to("pre")?;
                return Ok(SaveOutcome::Busy);
            }
            Err(_) => {
                s.rollback_to("kv")?;
                let outcome = reject(s, &mut game, RejectReason::Kv)?;
                for alert in &pending_alerts {
                    s.put_audit_alert(alert)?;
                }
                return Ok(outcome);
            }
        }
    }
    s.release_savepoint("kv")?;
    // 9. The group, its receipts and the seat and game bookkeeping.
    s.insert_group(&Group {
        group_id: group.group_id,
        node_id: session.node_id.clone(),
        game_uid: game.game_uid,
        group_seq: group.group_seq,
        payload_sha256: group.payload_sha256,
        outcome: Outcome::Committed,
        reject_reason: None,
        committed_at: now,
    })?;
    for receipt in &receipts {
        s.insert_receipt(receipt)?;
    }
    for alert in &pending_alerts {
        s.put_audit_alert(alert)?;
    }
    game.last_group_seq = group.group_seq;
    game.last_group_id = group.group_id;
    game.committed_mgen = group.mgen;
    game.membership_gen = game.membership_gen.max(group.mgen);
    s.put_game(&game, false)?;
    for seat in &group.seats {
        let mut lease = leases[&seat.lease].clone();
        lease.last_save_seq = seat.save_seq;
        lease.attached_mgen = saved_attachment(&lease, seat, group.mgen);
        if seat.is_final {
            lease.final_group_id = Some(group.group_id.to_vec());
            end_lease(s, ctx, &mut lease, EndState::Released)?;
        } else {
            s.put_lease(&lease)?;
        }
    }
    Ok(SaveOutcome::Committed(receipts))
}
