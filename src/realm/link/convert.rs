//! Wire frames and records to the `d2link` transaction types and back.

use d2_link::{
    SaveGroup as WireGroup,
    control::{
        self as ctl, HeartbeatVerdictKind, LocalSeatState, SaveOutcome as WireOutcome,
        SaveRejectReason, SnapshotGame, WelcomeVerdictKind,
    },
    streams::SeatSave as WireSeat,
};

use super::hub::SojTerms;
use crate::native::link_pg::{
    model::{Id16, Receipt},
    tx::{
        Held, Local,
        games::SnapshotEntry,
        hello::{HeldVerdict, HelloReq},
        lease::{HbSeat, HbVerdict, Heartbeat},
        save::{RejectReason, Sale, SaveGroup, SaveOutcome, SeatSave, StashBlock},
    },
};

/// A field no honest node sends: the link is closed with `LPRO`.
#[derive(Debug)]
pub(super) struct Violation(pub(super) &'static str);

type Checked<T> = Result<T, Violation>;

pub(super) fn int(value: u64) -> Checked<i64> {
    i64::try_from(value).map_err(|_| Violation("counter outside the signed 63-bit range"))
}

pub(super) fn uint(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn local(state: LocalSeatState) -> Local {
    match state {
        LocalSeatState::Offered => Local::Offered,
        LocalSeatState::Admitting => Local::Admitting,
        LocalSeatState::Attached => Local::Attached,
        LocalSeatState::PendingFinal => Local::PendingFinal,
        LocalSeatState::Aborting => Local::Aborting,
        LocalSeatState::Taking => Local::Taking,
    }
}

pub(super) fn hello_req(hello: &ctl::Hello, fingerprint: [u8; 32]) -> Checked<HelloReq> {
    let held = hello
        .held
        .iter()
        .map(|h| {
            Ok(Held {
                lease: int(h.lease_id)?,
                epoch: int(h.lease_epoch)?,
                last_acked_seq: int(h.last_acked_seq)?,
                local: local(h.local),
                attached_mgen: int(h.attached_mgen)?,
                final_group_id: h.final_group_id,
            })
        })
        .collect::<Checked<Vec<_>>>()?;
    Ok(HelloReq {
        node_id: hello.node_id.clone(),
        fingerprint,
        boot_id: hello.boot_id.to_vec(),
        hello_nonce: hello.hello_nonce.to_vec(),
        attempt_no: hello.attempt_no,
        incarnation: hello.incarnation,
        resume_gen: int(hello.resume_gen)?,
        held,
    })
}

pub(super) fn welcome_verdicts(verdicts: &[(i64, HeldVerdict)]) -> Vec<ctl::WelcomeVerdict> {
    verdicts
        .iter()
        .map(|&(lease, verdict)| ctl::WelcomeVerdict {
            lease_id: uint(lease),
            verdict: match verdict {
                HeldVerdict::Kept => WelcomeVerdictKind::Kept,
                HeldVerdict::Lost => WelcomeVerdictKind::Lost,
                HeldVerdict::ReleasedByFinal => WelcomeVerdictKind::ReleasedByFinal,
            },
        })
        .collect()
}

pub(super) fn heartbeat(beat: &ctl::Heartbeat) -> Checked<Heartbeat> {
    Ok(Heartbeat {
        games: beat
            .games
            .iter()
            .map(|g| Ok((int(g.game_uid)?, int(g.mgen)?)))
            .collect::<Checked<_>>()?,
        seats: beat
            .seats
            .iter()
            .map(|s| {
                Ok(HbSeat {
                    lease: int(s.lease_id)?,
                    epoch: int(s.lease_epoch)?,
                    local: local(s.local),
                    attached_mgen: int(s.attached_mgen)?,
                    final_group_id: s.final_group_id,
                })
            })
            .collect::<Checked<_>>()?,
    })
}

pub(super) fn heartbeat_verdict(verdict: HbVerdict) -> HeartbeatVerdictKind {
    match verdict {
        HbVerdict::Renewed | HbVerdict::TakeCommitted => HeartbeatVerdictKind::Renewed,
        HbVerdict::Revoked => HeartbeatVerdictKind::Revoked,
        HbVerdict::Expired => HeartbeatVerdictKind::Expired,
        HbVerdict::Unknown => HeartbeatVerdictKind::Unknown,
        HbVerdict::ReleasedByFinal => HeartbeatVerdictKind::ReleasedByFinal,
        HbVerdict::Admitting => HeartbeatVerdictKind::Admitting,
    }
}

pub(super) fn snapshot_entries(games: &[SnapshotGame]) -> Checked<Vec<SnapshotEntry>> {
    games
        .iter()
        .map(|g| {
            Ok(SnapshotEntry {
                game_uid: int(g.game_uid)?,
                local_id: i32::from(g.local_id),
                mgen: int(g.mgen)?,
                name: g.name.clone(),
                password_digest: (g.password_digest != [0; 32]).then(|| g.password_digest.to_vec()),
                difficulty: i16::from(g.difficulty),
                // The column is a signed integer: the flag word travels as its bit pattern.
                game_flags: g.game_flags as i32,
                creator_level: i16::from(g.creator_level),
                level_difference: i16::from(g.level_difference),
                max_players: i16::from(g.max_players),
            })
        })
        .collect()
}

fn seat_save(seat: &WireSeat, sale: SojTerms) -> Checked<SeatSave> {
    Ok(SeatSave {
        lease: int(seat.lease_id)?,
        epoch: int(seat.lease_epoch)?,
        save_seq: int(seat.save_seq)?,
        is_final: seat.is_final,
        attached_mgen: int(seat.attached_mgen)?,
        base_char_rev: int(seat.base_char_rev)?,
        base_char_sha256: seat.base_char_sha256,
        char_image: seat.char_image.clone(),
        stash: seat
            .stash
            .as_ref()
            .map(|s| {
                Ok(StashBlock {
                    base_rev: int(s.base_rev)?,
                    base_sha256: s.base_sha256,
                    image: s.image.clone(),
                })
            })
            .transpose()?,
        sale: seat.sale.map(|s| Sale {
            soj_scope: sale.scope,
            id: s.sale_id.to_vec(),
            weight: s.count,
            threshold: sale.threshold,
        }),
    })
}

pub(super) fn save_group(
    group: &WireGroup,
    payload_sha256: [u8; 32],
    sale: SojTerms,
) -> Checked<SaveGroup> {
    Ok(SaveGroup {
        incarnation: group.incarnation,
        game_uid: int(group.game_uid)?,
        mgen: int(group.mgen)?,
        group_seq: int(group.group_seq)?,
        prev_group_id: group.prev_group_id,
        group_id: group.group_id,
        payload_sha256,
        seats: group
            .seats
            .iter()
            .map(|seat| seat_save(seat, sale))
            .collect::<Checked<_>>()?,
    })
}

fn revisions(receipts: &[Receipt]) -> Vec<ctl::SeatSaveRevision> {
    receipts
        .iter()
        .map(|r| ctl::SeatSaveRevision {
            lease_id: uint(r.lease_id),
            save_seq: uint(r.save_seq),
            char_rev: uint(r.char_rev),
            stash_rev: r.stash_rev.map(uint),
        })
        .collect()
}

fn reject_reason(reason: RejectReason) -> SaveRejectReason {
    match reason {
        RejectReason::Barrier | RejectReason::Order => SaveRejectReason::Order,
        RejectReason::Membership => SaveRejectReason::Membership,
        RejectReason::Fenced => SaveRejectReason::Fenced,
        RejectReason::Shape | RejectReason::Kv => SaveRejectReason::Shape,
        RejectReason::Terminal => SaveRejectReason::Terminal,
    }
}

pub(super) fn receipt(group_id: Id16, outcome: &SaveOutcome) -> ctl::SaveReceipt {
    let (outcome, reason, revisions) = match outcome {
        SaveOutcome::Committed(r) => (WireOutcome::Committed, SaveRejectReason::None, revisions(r)),
        SaveOutcome::Duplicate(r) => (
            WireOutcome::DuplicateOfCommitted,
            SaveRejectReason::None,
            revisions(r),
        ),
        SaveOutcome::Stale => (WireOutcome::Stale, SaveRejectReason::None, Vec::new()),
        SaveOutcome::Rejected(reason) => {
            (WireOutcome::Rejected, reject_reason(*reason), Vec::new())
        }
        SaveOutcome::Busy => (WireOutcome::Busy, SaveRejectReason::None, Vec::new()),
    };
    ctl::SaveReceipt {
        group_id,
        outcome,
        reject_reason: reason,
        revisions,
    }
}
