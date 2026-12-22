//! T-STARTUP, T-HELLO (R1/R1′/R2/R3, §R4.3/§R5.1/§R5.3), T-SWEEP and T-GC.

use super::{Ctx, Held, Local, all_distinct, attached_after, attachment_ok, end_lease};
use crate::native::link_pg::{
    journal::JournalOp,
    model::*,
    store::{GcReport, LinkStore},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HelloReq {
    pub node_id: String,
    pub fingerprint: [u8; 32],
    pub boot_id: Bytes,
    pub hello_nonce: Bytes,
    pub attempt_no: u32,
    pub incarnation: Id16,
    pub resume_gen: i64,
    pub held: Vec<Held>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeldVerdict {
    Kept,
    Lost,
    ReleasedByFinal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HelloCase {
    /// R1.
    Resume,
    /// R1′: a retried Hello after a lost `Welcome`.
    Retry,
    /// R2.
    Fresh,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Welcome {
    pub generation: i64,
    pub incarnation: Id16,
    pub case: HelloCase,
    pub hello_nonce: Bytes,
    pub attempt_no: u32,
    pub verdicts: Vec<(i64, HeldVerdict)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HelloOutcome {
    Welcome(Welcome),
    /// A durable refusal: the presented generation was recorded.
    Refused(Refusal),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SweepReport {
    pub expired: u64,
    pub reservations: u64,
}

/// Expire every overdue live row and abort expired reservations.
pub(crate) fn t_sweep(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
) -> TxResult<(SweepReport, Vec<Lease>)> {
    let mut report = SweepReport::default();
    let mut ended = Vec::new();
    for mut lease in s.overdue_leases(ctx.now)? {
        end_lease(s, ctx, &mut lease, EndState::Expired)?;
        report.expired += 1;
        ended.push(lease);
    }
    for mut game in s.expired_reservations(ctx.now)? {
        game.state = GameState::Aborted;
        game.ended_at = Some(ctx.now);
        s.put_game(&game, false)?;
        report.reservations += 1;
    }
    Ok((report, ended))
}

/// T-STARTUP: bump the hub boot epoch and sweep what expired while the hub was down.
pub(crate) fn t_startup(s: &mut dyn LinkStore, ctx: &mut Ctx<'_>) -> TxResult<(i64, SweepReport)> {
    let epoch = s.bump_hub_boot_epoch()?;
    let (report, _) = t_sweep(s, ctx)?;
    Ok((epoch, report))
}

/// Hourly: old groups, old terminal leases and games. Boot tombstones are never collected.
pub(crate) fn t_gc(s: &mut dyn LinkStore, ctx: &mut Ctx<'_>) -> TxResult<GcReport> {
    const DAY: u64 = 24 * 3600;
    s.gc(
        ctx.now.minus(std::time::Duration::from_secs(7 * DAY)),
        ctx.now.minus(std::time::Duration::from_secs(30 * DAY)),
    )
}

fn zero_incarnation(id: &Id16) -> bool {
    *id == ZERO_ID
}

/// Was `lease` released by exactly this node's committed final `group_id`? Read-only (§R5.1 [R6]).
pub(crate) fn released_by_final(
    s: &mut dyn LinkStore,
    node_id: &str,
    lease: &Lease,
    group_id: &Id16,
) -> TxResult<bool> {
    if *group_id == ZERO_ID
        || lease.owner_node != node_id
        || lease.state != LeaseState::Released
        || lease.final_group_id.as_deref() != Some(group_id.as_slice())
    {
        return Ok(false);
    }
    Ok(s.group(group_id)?
        .is_some_and(|group| group.outcome == Outcome::Committed && group.node_id == node_id))
}

pub(crate) fn t_hello(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    req: &HelloReq,
) -> TxResult<HelloOutcome> {
    let now = ctx.now;
    let Some(mut node) = s.node(&req.node_id)? else {
        return refuse(Refusal::Naut);
    };
    let cert = s.cert_by_fp(&req.fingerprint)?;
    if cert.is_none_or(|cert| cert.node_id != req.node_id) || !matches!(node.tier, 1 | 2) {
        return refuse(Refusal::Naut);
    }
    if node.revoked_at.is_some() {
        return refuse(Refusal::Lrev);
    }
    // A block revokes its nodes as it is made. This holds even if one was missed.
    if node.tier == 2
        && let Some(owner) = &node.owner_identity_hash
        && super::admin::identity_barred(s, owner)?
    {
        return refuse(Refusal::Lrev);
    }

    // §R5.1: a foreign lease anywhere in Held ends the Hello before any branch.
    let ids: Vec<i64> = req.held.iter().map(|h| h.lease).collect();
    if !all_distinct(&ids) {
        return refuse(Refusal::Lpro);
    }
    let rows = s.leases(&ids)?;
    if rows.iter().any(|lease| lease.owner_node != req.node_id) {
        return refuse(Refusal::Lpro);
    }

    let meta = s.meta()?;
    let boot = s.boot(&req.node_id, &req.boot_id)?;
    // Always record what the node presented, even when it is then refused.
    let refuse_durably = |s: &mut dyn LinkStore, boot: Option<Boot>| -> TxResult<HelloOutcome> {
        if let Some(mut boot) = boot {
            boot.last_presented_gen = req.resume_gen;
            s.put_boot(&boot)?;
        }
        Ok(HelloOutcome::Refused(Refusal::Lsup))
    };
    let zeros = req.resume_gen == 0 && zero_incarnation(&req.incarnation);
    let case = match &boot {
        Some(nb) if nb.state == BootState::Superseded => return refuse_durably(s, boot),
        Some(nb) if nb.created_incarnation != meta.incarnation => return refuse_durably(s, boot),
        Some(_) if req.resume_gen == node.link_epoch => HelloCase::Resume,
        Some(nb)
            if req.hello_nonce == nb.hello_nonce
                && req.resume_gen == nb.presented_resume_gen
                && req.incarnation.as_slice() == nb.presented_incarnation.as_slice() =>
        {
            HelloCase::Retry
        }
        Some(_) => return refuse_durably(s, boot),
        None if req.resume_gen == 0 => HelloCase::Fresh,
        None => return refuse_durably(s, None),
    };
    // The incarnation check is skipped only for the exact (0, zero) retry and fresh boot.
    let skip_incarnation = zeros && matches!(case, HelloCase::Retry | HelloCase::Fresh);
    let incarnation_ok = req.incarnation == meta.incarnation
        || (case == HelloCase::Fresh && zero_incarnation(&req.incarnation))
        || skip_incarnation;
    if !incarnation_ok {
        return refuse(Refusal::Lpro);
    }
    if case == HelloCase::Fresh
        && node
            .last_takeover_at
            .is_some_and(|at| now < at.plus(ctx.policy.takeover_limit))
    {
        return refuse(Refusal::Rate);
    }

    let gen_resumed = node.link_epoch;
    let new_gen = s.next_seq(Seq::Epoch)?;
    let old_boot = if case == HelloCase::Fresh {
        s.current_boot(&req.node_id)?
    } else {
        None
    };
    if case == HelloCase::Fresh {
        ctx.intents.intent(JournalOp::BootAccept {
            node_id: req.node_id.clone(),
            boot_id: req.boot_id.clone(),
            superseded: old_boot.as_ref().map(|b| b.boot_id.clone()),
            generation: new_gen,
        })?;
    }

    // Boot registry.
    if let Some(mut old) = old_boot {
        old.state = BootState::Superseded;
        old.changed_at = now;
        s.put_boot(&old)?;
    }
    let accepted = match (case, boot) {
        (HelloCase::Fresh, _) => Boot {
            node_id: req.node_id.clone(),
            boot_id: req.boot_id.clone(),
            state: BootState::Current,
            hello_nonce: req.hello_nonce.clone(),
            hello_prev_gen: req.resume_gen,
            last_presented_gen: req.resume_gen,
            accepted_gen: new_gen,
            presented_resume_gen: req.resume_gen,
            presented_incarnation: req.incarnation.to_vec(),
            created_incarnation: meta.incarnation.to_vec(),
            changed_at: now,
        },
        (HelloCase::Resume, Some(mut nb)) => {
            nb.hello_nonce = req.hello_nonce.clone();
            nb.hello_prev_gen = req.resume_gen;
            nb.last_presented_gen = req.resume_gen;
            nb.accepted_gen = new_gen;
            nb.presented_resume_gen = req.resume_gen;
            nb.presented_incarnation = req.incarnation.to_vec();
            nb.changed_at = now;
            nb
        }
        (HelloCase::Retry, Some(mut nb)) => {
            // The presented values stay as first recorded; only the generation moves on.
            nb.last_presented_gen = req.resume_gen;
            nb.accepted_gen = new_gen;
            nb.changed_at = now;
            nb
        }
        (_, None) => return Err(TxError::Invalid("accepted boot without a registry row")),
    };
    s.put_boot(&accepted)?;

    node.link_epoch = new_gen;
    node.boot_id = Some(req.boot_id.clone());
    node.hello_nonce = Some(req.hello_nonce.clone());
    node.hello_prev_gen = Some(req.resume_gen);
    node.last_seen_at = Some(now);
    if case == HelloCase::Fresh {
        node.last_takeover_at = Some(now);
    }
    s.put_node(&node)?;

    let verdicts = if case == HelloCase::Fresh {
        s.clear_key_acks(&req.node_id)?;
        retire_node(s, ctx, &req.node_id)?;
        req.held
            .iter()
            .map(|h| (h.lease, HeldVerdict::Lost))
            .collect()
    } else {
        reconcile(s, ctx, &node, req, gen_resumed, rows)?
    };
    Ok(HelloOutcome::Welcome(Welcome {
        generation: new_gen,
        incarnation: meta.incarnation,
        case,
        hello_nonce: req.hello_nonce.clone(),
        attempt_no: req.attempt_no,
        verdicts,
    }))
}

/// R2 and revocation: revoke every live lease of the node and retire the games of its old process.
pub(super) fn retire_node(
    s: &mut dyn LinkStore,
    ctx: &Ctx<'_>,
    node_id: &str,
) -> TxResult<()> {
    for mut lease in s.live_leases_of_node(node_id)? {
        end_lease(s, ctx, &mut lease, EndState::Revoked)?;
    }
    for mut game in s.games_of_node(node_id, &[GameState::Open, GameState::Reserved])? {
        game.state = if game.state == GameState::Open {
            GameState::Retired
        } else {
            GameState::Aborted
        };
        game.ended_at = Some(ctx.now);
        s.put_game(&game, false)?;
    }
    Ok(())
}

/// R1/R1′: keep what the node and the hub agree on, revoke the rest.
fn reconcile(
    s: &mut dyn LinkStore,
    ctx: &Ctx<'_>,
    node: &Node,
    req: &HelloReq,
    gen_resumed: i64,
    rows: Vec<Lease>,
) -> TxResult<Vec<(i64, HeldVerdict)>> {
    let now = ctx.now;
    let mut listed = std::collections::BTreeSet::new();
    let mut verdicts = Vec::with_capacity(req.held.len());
    for held in &req.held {
        if held.local == Local::PendingFinal && held.attached_mgen == 0 {
            return refuse(Refusal::Lpro);
        }
        let Some(mut lease) = rows.iter().find(|l| l.lease_id == held.lease).cloned() else {
            verdicts.push((held.lease, HeldVerdict::Lost));
            continue;
        };
        // [R6] a committed final answers whatever generation the lease was last at,
        // after §R5.5's attachment sentinel and immutability checks pass.
        if held.local == Local::PendingFinal {
            if !attachment_ok(lease.attached_mgen, held.attached_mgen, true) {
                return refuse(Refusal::Lpro);
            }
            if released_by_final(s, &req.node_id, &lease, &held.final_group_id)? {
                verdicts.push((held.lease, HeldVerdict::ReleasedByFinal));
                continue;
            }
        }
        if lease.link_epoch != gen_resumed || lease.lease_epoch != held.epoch {
            verdicts.push((held.lease, HeldVerdict::Lost));
            continue;
        }
        listed.insert(lease.lease_id);
        if held.local == Local::Aborting {
            if lease.state.live_state() {
                end_lease(s, ctx, &mut lease, EndState::Revoked)?;
            }
            verdicts.push((held.lease, HeldVerdict::Lost));
            continue;
        }
        let agrees = lease.live(now)
            && matches!(
                (lease.state, held.local),
                (LeaseState::Offered, Local::Offered)
                    | (LeaseState::Admitting, Local::Admitting | Local::Taking)
                    | (LeaseState::Active, Local::Taking)
                    | (
                        LeaseState::Active | LeaseState::PendingFinal,
                        Local::Attached | Local::PendingFinal
                    )
            );
        if !agrees {
            if lease.state.live_state() {
                end_lease(s, ctx, &mut lease, EndState::Revoked)?;
            }
            verdicts.push((held.lease, HeldVerdict::Lost));
            continue;
        }
        if matches!(held.local, Local::Attached | Local::PendingFinal) {
            // §R5.5: `0` is never stored, and a mismatch is a protocol violation.
            let pending_final = held.local == Local::PendingFinal;
            if !attachment_ok(lease.attached_mgen, held.attached_mgen, pending_final) {
                return refuse(Refusal::Lpro);
            }
            lease.attached_mgen = attached_after(lease.attached_mgen, held.attached_mgen);
        }
        lease.link_epoch = node.link_epoch;
        if held.local == Local::PendingFinal {
            lease.state = LeaseState::PendingFinal;
        }
        if matches!(lease.state, LeaseState::Active | LeaseState::PendingFinal) {
            lease.expires_at = now.plus(node.ttl());
            lease.unlisted_beats = 0;
        }
        s.put_lease(&lease)?;
        verdicts.push((held.lease, HeldVerdict::Kept));
    }
    // Every other live lease of this node and generation is gone.
    for mut lease in s.live_leases_of_node(&req.node_id)? {
        if !listed.contains(&lease.lease_id) && lease.link_epoch == gen_resumed {
            end_lease(s, ctx, &mut lease, EndState::Revoked)?;
        }
    }
    Ok(verdicts)
}
