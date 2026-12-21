//! T-SAVE and T-REJECT: commit, replay, staleness, the barrier, fences and final release.

use super::rig::*;
use crate::native::{
    Reply,
    link_pg::{
        model::*,
        tx::{
            Local, Session,
            lease::{HbSeat, HbVerdict, Heartbeat},
            save::{RejectReason, Sale, SaveGroup, SaveOutcome, SeatSave},
            soj::{self, SojPosition},
        },
    },
};

fn attach<R: Rig>(rig: &mut R, session: &Session, lease: &Lease, mgen: i64) {
    let seat = HbSeat {
        lease: lease.lease_id,
        epoch: lease.lease_epoch,
        local: Local::Attached,
        attached_mgen: mgen,
        final_group_id: ZERO_ID,
    };
    let beat = Heartbeat {
        games: Vec::new(),
        seats: vec![seat],
    };
    let out = rig.link(|l| l.renew(session, &beat)).unwrap();
    assert_eq!(out.verdicts, vec![(lease.lease_id, HbVerdict::Renewed)]);
}

fn committed(outcome: SaveOutcome) -> Vec<Receipt> {
    match outcome {
        SaveOutcome::Committed(receipts) => receipts,
        other => panic!("expected a commit, got {other:?}"),
    }
}

fn save_group<R: Rig>(rig: &mut R, session: &Session, group: &SaveGroup) -> SaveOutcome {
    rig.link(|l| l.save(session, group)).unwrap()
}

fn a_group_commits_replays_and_goes_stale<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    let first = group(
        g,
        1,
        1,
        ZERO_ID,
        0x41,
        inc,
        vec![seat_save(rig, &lease, 1, 9, false)],
    );
    // R1(a): the revisions advance together, the stored image is the group's.
    let receipts = committed(save_group(rig, &s, &first));
    assert_eq!(receipts.len(), 1);
    assert_eq!((receipts[0].char_rev, receipts[0].stash_rev), (38, Some(3)));
    assert_eq!(kv(rig, "realmd:charver:alice/Iris"), Some(b"38".to_vec()));
    assert_eq!(kv(rig, "realmd:char:alice:Iris"), Some(image(b"Iris", 9)));
    assert_eq!(
        kv(rig, &format!("realmd:stash:alice:{MODE}")),
        Some(stash_image(9))
    );
    let row = lease_row(rig, &lease);
    assert_eq!((row.last_save_seq, row.attached_mgen), (1, Some(1)));
    let game = game(rig, g);
    assert_eq!(
        (game.last_group_seq, game.last_group_id, game.committed_mgen),
        (1, [0x41; 16], 1)
    );
    // A replay is answered from the receipts, never run twice.
    let before = dump(rig);
    assert_eq!(
        save_group(rig, &s, &first),
        SaveOutcome::Duplicate(receipts.clone())
    );
    assert_eq!(dump(rig), before);
    // The same id with another payload, or from another node, is a protocol violation.
    let altered = SaveGroup {
        payload_sha256: [7; 32],
        ..first.clone()
    };
    let r = rig.link(|l| l.save(&s, &altered));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    let b = link_node(rig, "b", 2, 2, 2);
    let r = rig.link(|l| l.save(&b, &first));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    // Another incarnation is refused before anything is read.
    let foreign = SaveGroup {
        incarnation: [3; 16],
        ..first.clone()
    };
    let r = rig.link(|l| l.save(&s, &foreign));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    assert_eq!(dump(rig), before);
    // The next group advances both revisions again.
    let second = group(
        g,
        1,
        2,
        first.group_id,
        0x42,
        inc,
        vec![next_seat(rig, &lease, 2, 11, false)],
    );
    let receipts = committed(save_group(rig, &s, &second));
    assert_eq!((receipts[0].char_rev, receipts[0].stash_rev), (39, Some(4)));
    // A wrong baseline digest is stale: nothing written, the game ends, the seat is revoked.
    let mut third_seat = next_seat(rig, &lease, 3, 12, false);
    third_seat.base_char_sha256 = [0xEE; 32];
    let third = group(g, 1, 3, second.group_id, 0x43, inc, vec![third_seat]);
    let image_before = kv(rig, "realmd:char:alice:Iris");
    assert_eq!(save_group(rig, &s, &third), SaveOutcome::Stale);
    assert_eq!(kv(rig, "realmd:char:alice:Iris"), image_before);
    assert_eq!(kv(rig, "realmd:charver:alice/Iris"), Some(b"39".to_vec()));
    assert_eq!(game_state(rig, g), GameState::Aborted);
    assert_eq!(lease_row(rig, &lease).state, LeaseState::Revoked);
    let stored = rig
        .link(|l| l.read(|s| s.group(&third.group_id)))
        .unwrap()
        .unwrap();
    assert_eq!(stored.outcome, Outcome::Stale);
    // The stale outcome is itself replayed.
    assert_eq!(save_group(rig, &s, &third), SaveOutcome::Stale);
}

/// A seat save built on the lease's current row.
fn next_seat<R: Rig>(rig: &mut R, lease: &Lease, seq: i64, level: u8, last: bool) -> SeatSave {
    let current = lease_row(rig, lease);
    seat_save(rig, &current, seq, level, last)
}

fn lease_row<R: Rig>(rig: &mut R, lease: &Lease) -> Lease {
    super::rig::lease(rig, lease.lease_id)
}

fn game_state<R: Rig>(rig: &mut R, uid: i64) -> GameState {
    game(rig, uid).state
}

fn the_barrier_and_genesis_reject_durably<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let inc = meta(rig).incarnation;
    // V-ISO-2: seq 2 with no history, and seq 1 naming a predecessor.
    let cases: [(i64, Id16); 2] = [(2, ZERO_ID), (1, [9; 16])];
    for (n, (seq, prev)) in cases.into_iter().enumerate() {
        let g = open_game(rig, &s, n as i32 + 1);
        let account = format!("acct{n}");
        let name = format!("Hero{n}");
        let lease = seat(rig, &s, g, &account, &name, n as i64 + 1);
        let bad_seat = seat_save(rig, &lease, 1, 9, false);
        let char_before = kv(rig, &format!("realmd:char:{account}:{name}"));
        let bad = group(g, 1, seq, prev, 0x50 + n as u8, inc, vec![bad_seat]);
        let outcome = save_group(rig, &s, &bad);
        assert_eq!(
            outcome,
            SaveOutcome::Rejected(RejectReason::Barrier),
            "case {n}"
        );
        assert_eq!(game_state(rig, g), GameState::Aborted);
        assert_eq!(lease_row(rig, &lease).state, LeaseState::Revoked);
        let stored = rig
            .link(|l| l.read(|s| s.group(&bad.group_id)))
            .unwrap()
            .unwrap();
        assert_eq!(
            (stored.outcome, stored.reject_reason),
            (Outcome::Rejected, Some(RejectReason::Barrier as i16))
        );
        // The rejection is durable and is answered again with its reason.
        assert_eq!(save_group(rig, &s, &bad), outcome);
        assert_eq!(
            kv(rig, &format!("realmd:char:{account}:{name}")),
            char_before
        );
    }
    // A later group may not go back in mgen.
    let (s2, g2, lease2, first) = first_commit_named(rig);
    let backwards = group(
        g2,
        0,
        2,
        first.group_id,
        0x60,
        inc,
        vec![seat_save(rig, &lease2, 2, 10, false)],
    );
    assert_eq!(
        save_group(rig, &s2, &backwards),
        SaveOutcome::Rejected(RejectReason::Barrier)
    );
}

fn first_commit_named<R: Rig>(rig: &mut R) -> (Session, i64, Lease, SaveGroup) {
    let s = link_node(rig, "c", 3, 3, 3);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "zed", "Zee", 9);
    let inc = meta(rig).incarnation;
    let group = group(
        g,
        1,
        1,
        ZERO_ID,
        0x5F,
        inc,
        vec![seat_save(rig, &lease, 1, 9, false)],
    );
    committed(save_group(rig, &s, &group));
    (s, g, lease_row(rig, &lease), group)
}

fn a_second_group_with_a_zero_prev_is_rejected<R: Rig>(rig: &mut R) {
    let (s, g, lease, first) = first_commit_named(rig);
    let inc = meta(rig).incarnation;
    let second = group(
        g,
        1,
        2,
        ZERO_ID,
        0x61,
        inc,
        vec![next_seat(rig, &lease, 2, 10, false)],
    );
    assert_eq!(
        save_group(rig, &s, &second),
        SaveOutcome::Rejected(RejectReason::Barrier)
    );
    // The committed first group stays the game's last, and its receipt still answers.
    assert!(matches!(
        save_group(rig, &s, &first),
        SaveOutcome::Duplicate(_)
    ));
    assert_eq!(game_state(rig, g), GameState::Aborted);
}

fn a_reject_ends_the_game_and_later_writes_find_it_terminal<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    let image_before = kv(rig, "realmd:char:alice:Iris");
    let seat1 = seat_save(rig, &lease, 1, 9, false);
    // V-PG-11: the ingest layer found the group invalid.
    let req = reject_req(rig, g, [0x70; 16], [1; 32], RejectReason::Shape);
    let out = rig.link(|l| l.reject(&s, &req)).unwrap();
    assert_eq!(out, SaveOutcome::Rejected(RejectReason::Shape));
    assert_eq!(game_state(rig, g), GameState::Aborted);
    assert_eq!(lease_row(rig, &lease).state, LeaseState::Revoked);
    // The same group answers the same way, and any other group finds the game terminal.
    let again = rig.link(|l| l.reject(&s, &req)).unwrap();
    assert_eq!(again, out);
    let later = group(g, 1, 1, ZERO_ID, 0x71, inc, vec![seat1]);
    assert_eq!(
        save_group(rig, &s, &later),
        SaveOutcome::Rejected(RejectReason::Terminal)
    );
    assert_eq!(kv(rig, "realmd:char:alice:Iris"), image_before);
    // Terminal groups store nothing.
    assert!(
        rig.link(|l| l.read(|s| s.group(&later.group_id)))
            .unwrap()
            .is_none()
    );
    // Another node's game is never touched by a reject from here.
    let b = link_node(rig, "b", 2, 2, 2);
    let foreign = reject_req(rig, g, [0x72; 16], [1; 32], RejectReason::Shape);
    let r = rig.link(|l| l.reject(&b, &foreign));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
}

fn the_required_set_and_late_joiners<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let a = seat(rig, &s, g, "alice", "Iris", 1);
    let b = seat(rig, &s, g, "bob", "Bo", 2);
    let inc = meta(rig).incarnation;
    attach(rig, &s, &a, 1);
    attach(rig, &s, &b, 2);
    let (a, b) = (lease_row(rig, &a), lease_row(rig, &b));
    // R1(d): a capture at mgen 1 predates B's join, so A alone is the required set.
    let one = group(
        g,
        1,
        1,
        ZERO_ID,
        0x80,
        inc,
        vec![seat_save(rig, &a, 1, 9, false)],
    );
    committed(save_group(rig, &s, &one));
    // A capture at mgen 2 must include B: leaving it out is a membership violation.
    let two = group(
        g,
        2,
        2,
        one.group_id,
        0x81,
        inc,
        vec![next_seat(rig, &a, 2, 9, false)],
    );
    assert_eq!(
        save_group(rig, &s, &two),
        SaveOutcome::Rejected(RejectReason::Membership)
    );
    assert_eq!(game_state(rig, g), GameState::Aborted);
    assert_eq!(lease_row(rig, &b).state, LeaseState::Revoked);
}

fn a_joiner_may_save_first_even_if_not_required<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let a = seat(rig, &s, g, "alice", "Iris", 1);
    let b = seat(rig, &s, g, "bob", "Bo", 2);
    let inc = meta(rig).incarnation;
    attach(rig, &s, &a, 1);
    // B has not reported an attach yet: it is outside the required set but may save first.
    let mut joiner = next_seat(rig, &b, 1, 9, false);
    joiner.attached_mgen = 0;
    let both = group(
        g,
        1,
        1,
        ZERO_ID,
        0x82,
        inc,
        vec![next_seat(rig, &a, 1, 9, false), joiner],
    );
    let receipts = committed(save_group(rig, &s, &both));
    assert_eq!(receipts.len(), 2);
    assert!(receipts[0].lease_id < receipts[1].lease_id);
    assert_eq!(lease_row(rig, &b).attached_mgen, Some(1));
    // A stored attachment never changes: another value is a protocol violation, nothing written.
    let before = dump(rig);
    let mut late = next_seat(rig, &b, 2, 10, false);
    late.attached_mgen = 3;
    let again = group(
        g,
        1,
        2,
        both.group_id,
        0x83,
        inc,
        vec![next_seat(rig, &a, 2, 10, false), late],
    );
    let r = rig.link(|l| l.save(&s, &again));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    assert_eq!(dump(rig), before);
}

fn the_attachment_sentinel_rules_hold_at_every_save<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let a = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    attach(rig, &s, &a, 1);
    // A final group reports a real attach generation even when one is already stored.
    let before = dump(rig);
    let mut zero_final = next_seat(rig, &a, 1, 9, true);
    zero_final.attached_mgen = 0;
    let bad = group(g, 1, 1, ZERO_ID, 0x90, inc, vec![zero_final]);
    let r = rig.link(|l| l.save(&s, &bad));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    assert_eq!(dump(rig), before);

    // A group at mgen 0 cannot attach a first-save seat: `0` is never stored.
    let b = seat(rig, &s, g, "bob", "Bo", 2);
    let mut joiner = next_seat(rig, &b, 1, 9, false);
    joiner.attached_mgen = 0;
    let zero_mgen = group(g, 0, 1, ZERO_ID, 0x91, inc, vec![joiner]);
    assert_eq!(
        save_group(rig, &s, &zero_mgen),
        SaveOutcome::Rejected(RejectReason::Membership)
    );
    assert_eq!(lease_row(rig, &b).attached_mgen, None);
    assert_eq!(game_state(rig, g), GameState::Aborted);

    // A first-save seat whose stored attachment is after the capture is refused even when it reports 0.
    let h = open_game(rig, &s, 2);
    let c = seat(rig, &s, h, "carol", "Cy", 3);
    attach(rig, &s, &c, 5);
    let mut first = next_seat(rig, &c, 1, 9, false);
    first.attached_mgen = 0;
    let late = group(h, 2, 1, ZERO_ID, 0x92, inc, vec![first]);
    assert_eq!(
        save_group(rig, &s, &late),
        SaveOutcome::Rejected(RejectReason::Membership)
    );
    assert_eq!(lease_row(rig, &c).attached_mgen, Some(5));
    assert_eq!(lease_row(rig, &c).last_save_seq, 0);
}

fn a_counter_overflow_is_busy_and_leaves_the_game_alone<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    rig.seed(
        b"realmd:charver:alice/Iris",
        crate::native::Value::Blob(i64::MAX.to_string().into_bytes()),
    );
    let full = group(
        g,
        1,
        1,
        ZERO_ID,
        0xA0,
        inc,
        vec![seat_save(rig, &lease, 1, 9, false)],
    );
    let before = dump(rig);
    // §5.4 step 7: the only retriable outcome; no group row, no abort, no revocation.
    assert_eq!(save_group(rig, &s, &full), SaveOutcome::Busy);
    assert_eq!(dump(rig), before);
    assert_eq!(game_state(rig, g), GameState::Open);
    assert_eq!(lease_row(rig, &lease).state, LeaseState::Active);
    assert!(
        rig.link(|l| l.read(|s| s.group(&full.group_id)))
            .unwrap()
            .is_none()
    );
    assert_eq!(save_group(rig, &s, &full), SaveOutcome::Busy);
}

fn a_standalone_reject_checks_the_incarnation_before_any_replay<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    let first = group(
        g,
        1,
        1,
        ZERO_ID,
        0xB0,
        inc,
        vec![seat_save(rig, &lease, 1, 9, false)],
    );
    committed(save_group(rig, &s, &first));
    let mut old = reject_req(
        rig,
        g,
        first.group_id,
        first.payload_sha256,
        RejectReason::Shape,
    );
    let before = dump(rig);
    old.incarnation = [0xEE; 16];
    let r = rig.link(|l| l.reject(&s, &old));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    assert_eq!(dump(rig), before);
    // The current incarnation still reads the stored receipts.
    old.incarnation = inc;
    assert!(matches!(
        rig.link(|l| l.reject(&s, &old)).unwrap(),
        SaveOutcome::Duplicate(_)
    ));
}

fn seat_order_fences_and_shape_are_enforced<R: Rig>(rig: &mut R) {
    let inc = |rig: &mut R| meta(rig).incarnation;
    let cases: [(&str, RejectReason); 4] = [
        ("order", RejectReason::Order),
        ("fenced-epoch", RejectReason::Fenced),
        ("shape-stash", RejectReason::Shape),
        ("duplicate-seat", RejectReason::Shape),
    ];
    for (n, (what, expected)) in cases.into_iter().enumerate() {
        let s = link_node(
            rig,
            &format!("n{n}"),
            n as i32 + 1,
            n as u8 + 1,
            n as u8 + 1,
        );
        let g = open_game(rig, &s, 1);
        let lease = seat(rig, &s, g, &format!("acct{n}"), &format!("Hero{n}"), 1);
        let mut one = seat_save(rig, &lease, 1, 9, false);
        match what {
            "order" => one.save_seq = 2,
            "fenced-epoch" => one.epoch += 1,
            "shape-stash" => one.stash = None,
            _ => {}
        }
        let mut seats = vec![one.clone()];
        if what == "duplicate-seat" {
            seats.push(one);
        }
        let incarnation = inc(rig);
        let bad = group(g, 1, 1, ZERO_ID, 0x90 + n as u8, incarnation, seats);
        assert_eq!(
            save_group(rig, &s, &bad),
            SaveOutcome::Rejected(expected),
            "{what}"
        );
        assert_eq!(game_state(rig, g), GameState::Aborted, "{what}");
        assert_eq!(lease_row(rig, &lease).state, LeaseState::Revoked, "{what}");
    }
}

fn a_final_group_releases_without_a_hold<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    attach(rig, &s, &lease, 1);
    let fin = group(
        g,
        1,
        1,
        ZERO_ID,
        0xA0,
        inc,
        vec![next_seat(rig, &lease, 1, 9, true)],
    );
    committed(save_group(rig, &s, &fin));
    let released = lease_row(rig, &lease);
    // R1(e): released, with the group that released it.
    assert_eq!(
        (released.state, released.end_reason),
        (LeaseState::Released, Some(2))
    );
    assert_eq!(released.final_group_id, Some(fin.group_id.to_vec()));
    let fence = rig
        .link(|l| l.read(|s| s.fence(&released.char_scope())))
        .unwrap()
        .unwrap();
    assert_eq!(
        (fence.holder_lease, fence.last_end_state, fence.hold_until),
        (None, Some(EndState::Released), Ts::MIN)
    );
    // Even inside the startup window the scope is free again at once.
    let again = grant(rig, &grant_req("a", g, "alice", "Iris", 2));
    assert_eq!(again.state, LeaseState::Offered);
    // R1(f): the node still reports the seat as pending-final: the hub answers from the group.
    let beat = Heartbeat {
        games: Vec::new(),
        seats: vec![HbSeat {
            lease: lease.lease_id,
            epoch: lease.lease_epoch,
            local: Local::PendingFinal,
            attached_mgen: 1,
            final_group_id: fin.group_id,
        }],
    };
    let out = rig.link(|l| l.renew(&s, &beat)).unwrap();
    assert_eq!(
        out.verdicts,
        vec![(lease.lease_id, HbVerdict::ReleasedByFinal)]
    );
    // A final group leaves nothing live to save for the same seat.
    let next = group(
        g,
        1,
        2,
        fin.group_id,
        0xA1,
        inc,
        vec![seat_save(rig, &released, 2, 9, false)],
    );
    assert_eq!(
        save_group(rig, &s, &next),
        SaveOutcome::Rejected(RejectReason::Fenced)
    );
}

fn release_fences_touches_only_the_holder_and_sweep_only_live_rows<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let old = seat(rig, &s, g, "alice", "Iris", 1);
    rig.link(|l| l.abort_game(&s, g)).unwrap();
    // V-PG-9: a successor holds the scope; the dead lease's release leaves it alone.
    let h = open_game(rig, &s, 2);
    rig.clock().advance(secs(130));
    let next = grant(rig, &grant_req("a", h, "alice", "Iris", 2));
    let scope = next.char_scope();
    let before = rig.link(|l| l.read(|s| s.fence(&scope))).unwrap().unwrap();
    assert_eq!(before.holder_lease, Some(next.lease_id));
    let touched = rig
        .link(|l| {
            l.read(|s| s.release_fences(old.lease_id, EndState::Expired, T0.plus(secs(86_400))))
        })
        .unwrap();
    assert_eq!(touched, 0);
    assert_eq!(
        rig.link(|l| l.read(|s| s.fence(&scope))).unwrap().unwrap(),
        before
    );
    // The sweep never rewrites a terminal row, however overdue its deadline is.
    let ended = lease_row(rig, &old);
    assert_eq!(ended.state, LeaseState::Revoked);
    rig.clock().advance(secs(3600));
    rig.link(|l| l.sweep()).unwrap();
    assert_eq!(lease_row(rig, &old), ended);
}

fn a_sale_commits_with_its_ledger_and_the_group<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    let sale = |id: &[u8]| Sale {
        soj_scope: 4,
        id: id.to_vec(),
        weight: 2,
        threshold: 3,
    };
    let head = |rig: &mut R| {
        let cmd = [b"HGET".to_vec(), b"realmd:soj:4".to_vec(), b"head".to_vec()];
        match rig.link(|l| l.read(|s| s.kv_read(&cmd))).unwrap().unwrap() {
            Reply::Bulk(bytes) => Some(String::from_utf8(bytes).unwrap()),
            _ => None,
        }
    };
    let mut one = seat_save(rig, &lease, 1, 9, false);
    one.sale = Some(sale(b"id:one"));
    let first = group(g, 1, 1, ZERO_ID, 0xB0, inc, vec![one]);
    committed(save_group(rig, &s, &first));
    assert_eq!(head(rig).as_deref(), Some("1:0"));
    assert_eq!(kv(rig, "realmd:charver:alice/Iris"), Some(b"38".to_vec()));
    // A replayed group does not sell twice.
    assert!(matches!(
        save_group(rig, &s, &first),
        SaveOutcome::Duplicate(_)
    ));
    assert_eq!(head(rig).as_deref(), Some("1:0"));
    // The next sale advances the ledger and the cycle.
    let mut two = next_seat(rig, &lease, 2, 10, false);
    two.sale = Some(sale(b"id:two"));
    committed(save_group(
        rig,
        &s,
        &group(g, 1, 2, first.group_id, 0xB1, inc, vec![two]),
    ));
    assert_eq!(head(rig).as_deref(), Some("2:1"));
    // The node reads the same ledger: sale 1 ended in epoch 0, sale 2 in epoch 1.
    let position =
        |rig: &mut R, scope, since| rig.link(|l| l.read(|s| soj::t_soj_poll(s, scope, since)));
    let at = |sold, spawned| SojPosition { sold, spawned };
    assert_eq!(position(rig, 4, 0).unwrap(), at(2, true));
    assert_eq!(position(rig, 4, 1).unwrap(), at(2, true));
    assert_eq!(position(rig, 4, 2).unwrap(), at(2, false));
    assert!(matches!(position(rig, 4, 3), Err(TxError::Invalid(_))));
    assert_eq!(
        rig.link(|l| l.read(|s| soj::t_soj_enroll(s, 4))).unwrap(),
        at(2, false)
    );
    // An empty ledger has sold nothing.
    assert_eq!(position(rig, 5, 0).unwrap(), at(0, false));
    assert!(matches!(position(rig, 5, 1), Err(TxError::Invalid(_))));
}

fn damaged_soj_ledgers_are_rejected<R: Rig>(rig: &mut R) {
    let seed_hash = |rig: &mut R, scope: u32, entries: &[(&[u8], &[u8])]| {
        let map: std::collections::BTreeMap<Bytes, Bytes> = entries
            .iter()
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect();
        rig.seed(
            format!("realmd:soj:{scope}").as_bytes(),
            crate::native::Value::Hash(map),
        );
    };
    let check_rejected = |rig: &mut R, scope: u32| {
        assert!(matches!(
            rig.link(|l| l.read(|s| soj::t_soj_enroll(s, scope))),
            Err(TxError::Invalid(_))
        ));
        assert!(matches!(
            rig.link(|l| l.read(|s| soj::t_soj_poll(s, scope, 0))),
            Err(TxError::Invalid(_))
        ));
    };

    // Missing head with orphaned sale entries must not read as empty.
    seed_hash(rig, 10, &[(b"1", b"0"), (b"cycle", b"0:0")]);
    check_rejected(rig, 10);

    // Syntactically valid head without cycle must be rejected.
    seed_hash(rig, 11, &[(b"head", b"1:0"), (b"1", b"0")]);
    check_rejected(rig, 11);

    // Valid head + cycle with missing recorded head sale must be rejected.
    seed_hash(rig, 12, &[(b"head", b"1:0"), (b"cycle", b"0:0")]);
    check_rejected(rig, 12);

    // Valid head + cycle with mismatched recorded head sale epoch must be rejected.
    seed_hash(
        rig,
        13,
        &[(b"head", b"1:1"), (b"cycle", b"0:0"), (b"1", b"0")],
    );
    check_rejected(rig, 13);

    // Invalid cycle (progress == 0 && target != 0, or progress >= target) must be rejected.
    seed_hash(
        rig,
        14,
        &[(b"head", b"1:0"), (b"cycle", b"0:5"), (b"1", b"0")],
    );
    check_rejected(rig, 14);
    seed_hash(
        rig,
        15,
        &[(b"head", b"1:0"), (b"cycle", b"3:3"), (b"1", b"0")],
    );
    check_rejected(rig, 15);

    // Non-hash value at ledger key must be rejected.
    rig.seed(b"realmd:soj:16", crate::native::Value::Blob(b"1:0".to_vec()));
    check_rejected(rig, 16);
}

fn character_only_seats_save_without_the_stash<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    bind(rig, "alice");
    let mut req = grant_req("a", g, "alice", "Iris", 1);
    req.requires_stash = false;
    let lease = grant(rig, &req);
    activate(rig, &s, &lease, 1);
    let inc = meta(rig).incarnation;
    let mut one = next_seat(rig, &lease, 1, 9, false);
    one.stash = None;
    let receipts = committed(save_group(
        rig,
        &s,
        &group(g, 1, 1, ZERO_ID, 0xC0, inc, vec![one]),
    ));
    assert_eq!((receipts[0].char_rev, receipts[0].stash_rev), (38, None));
    assert_eq!(
        kv(rig, &format!("realmd:stashver:alice:{MODE}")),
        Some(b"2".to_vec())
    );
    assert_eq!(
        kv(rig, &format!("realmd:stash:alice:{MODE}")),
        Some(stash_image(1))
    );
}

fn padded_image(name: &[u8], level: u8, extra_trailing: usize) -> Bytes {
    use d2_bnet::mcp_client::char_flags;
    use d2_save::{
        d2r::game_version,
        layout::d2r_head::{D2rHead, HeaderLadder, Params, Reader},
        save_header::{MAGIC, checksum},
    };
    let mut blank = vec![0; 403 + 298 + 80 + 52];
    blank[..4].copy_from_slice(&MAGIC);
    blank[4..8].copy_from_slice(&105u32.to_le_bytes());
    blank[403..407].copy_from_slice(b"Woo!");
    blank[701..703].copy_from_slice(b"WS");
    blank[781..783].copy_from_slice(&[1, 119]);
    let mut head = D2rHead::read(&mut Reader::new(&blank), &Params {}).unwrap();
    let HeaderLadder::LadderV104(ladder) = &mut head.header.ladder else {
        panic!()
    };
    ladder.game_version = game_version::WARLOCK;
    head.header.preview_name[..name.len()].copy_from_slice(name);
    head.header.status = (char_flags::HARDCORE | char_flags::LADDER) as u8;
    head.header.level = level;
    head.trailing = b"gf\0".to_vec();
    head.trailing.resize(3 + extra_trailing, 0);
    head.header.size = head.encode().len() as u32;
    head.header.checksum = checksum(&head.encode());
    head.encode()
}

fn tier2_save_anomaly_guard_alerts_without_blocking<R: Rig>(rig: &mut R) {
    let (enrolled, s) = link_community_node(rig, 0x71, 0x81, 0x11, secs(24 * 3600));
    let g = open_game(rig, &s, 1);
    let empty_stash = valid_stash_image([0; 5], 0);
    rig.seed(
        b"realmd:char:alice:Iris",
        crate::native::Value::Blob(image(b"Iris", 10)),
    );
    rig.seed(
        b"realmd:charver:alice/Iris",
        crate::native::Value::Blob(b"1".to_vec()),
    );
    rig.seed(
        b"realmd:chars:alice",
        crate::native::Value::Set([b"Iris".to_vec()].into()),
    );
    rig.seed(
        format!("realmd:stash:alice:{MODE}").as_bytes(),
        crate::native::Value::Blob(empty_stash.clone()),
    );
    rig.seed(
        format!("realmd:stashver:alice:{MODE}").as_bytes(),
        crate::native::Value::Blob(b"1".to_vec()),
    );
    bind(rig, "alice");
    let lease = grant(rig, &grant_req(&enrolled.node_id, g, "alice", "Iris", 1));
    activate(rig, &s, &lease, 1);
    let inc = meta(rig).incarnation;

    // Normal level 10 -> 15 save produces 0 alerts.
    let mut seat1 = next_seat(rig, &lease, 1, 15, false);
    seat1.stash.as_mut().unwrap().image = empty_stash.clone();
    let g1 = group(g, 1, 1, ZERO_ID, 0xE1, inc, vec![seat1]);
    committed(save_group(rig, &s, &g1));
    assert!(
        rig.link(|l| l.audit_alerts(Some(&enrolled.node_id)))
            .unwrap()
            .is_empty()
    );

    // Level jump 15 -> 50 (+35 > +20) commits normally and records a level_jump alert.
    let mut seat2 = next_seat(rig, &lease, 2, 50, false);
    seat2.stash.as_mut().unwrap().image = empty_stash.clone();
    let g2 = group(g, 1, 2, g1.group_id, 0xE2, inc, vec![seat2]);
    committed(save_group(rig, &s, &g2));
    assert_eq!(kv(rig, "realmd:char:alice:Iris"), Some(image(b"Iris", 50)));
    let alerts = rig
        .link(|l| l.audit_alerts(Some(&enrolled.node_id)))
        .unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].alert_kind, "level_jump");
    assert_eq!(alerts[0].severity, "high");
    assert_eq!(alerts[0].account.as_deref(), Some("alice"));
    assert_eq!(alerts[0].character_name.as_deref(), Some("Iris"));
    assert_eq!(alerts[0].game_uid, Some(g as u64));
    assert_eq!(alerts[0].boot_id, Some([0x11; 16]));
    assert!(alerts[0].detail.contains("15 to 50 (+35)"), "{}", alerts[0].detail);

    // Save byte-size surge (> 16 KiB) commits normally and records save_size_surge.
    let mut seat3 = next_seat(rig, &lease, 3, 55, false);
    seat3.char_image = padded_image(b"Iris", 55, 20_000);
    seat3.stash.as_mut().unwrap().image = empty_stash.clone();
    let g3 = group(g, 1, 3, g2.group_id, 0xE3, inc, vec![seat3]);
    committed(save_group(rig, &s, &g3));
    let alerts = rig
        .link(|l| l.audit_alerts(Some(&enrolled.node_id)))
        .unwrap();
    assert_eq!(alerts.last().unwrap().alert_kind, "save_size_surge");
    assert_eq!(alerts.last().unwrap().severity, "warn");

    // Shared stash gold surge (+6_000_000 > +5_000_000) commits normally and records stash_surge.
    let mut seat4 = next_seat(rig, &lease, 4, 56, false);
    seat4.stash.as_mut().unwrap().image =
        valid_stash_image([2_000_000, 2_000_000, 2_000_000, 0, 0], 0);
    let g4 = group(g, 1, 4, g3.group_id, 0xE4, inc, vec![seat4]);
    committed(save_group(rig, &s, &g4));
    let alerts = rig
        .link(|l| l.audit_alerts(Some(&enrolled.node_id)))
        .unwrap();
    assert_eq!(alerts.last().unwrap().alert_kind, "stash_surge");
    assert_eq!(alerts.last().unwrap().severity, "warn");

    // Invalid stash format commits normally and records invalid_stash_format.
    let mut seat5 = next_seat(rig, &lease, 5, 57, false);
    seat5.stash.as_mut().unwrap().image = stash_image(57);
    let g5 = group(g, 1, 5, g4.group_id, 0xE5, inc, vec![seat5]);
    committed(save_group(rig, &s, &g5));
    let alerts = rig
        .link(|l| l.audit_alerts(Some(&enrolled.node_id)))
        .unwrap();
    assert_eq!(alerts.last().unwrap().alert_kind, "invalid_stash_format");
    assert_eq!(alerts.last().unwrap().severity, "high");

    // Corrupt character checksum emits invalid_save_header even when Native34 KV rejects it.
    let mut seat6 = next_seat(rig, &lease, 6, 58, false);
    seat6.char_image[12] ^= 0xFF;
    seat6.stash.as_mut().unwrap().image = empty_stash;
    let g6 = group(g, 1, 6, g5.group_id, 0xE6, inc, vec![seat6]);
    assert_eq!(
        save_group(rig, &s, &g6),
        SaveOutcome::Rejected(RejectReason::Kv)
    );
    let alerts = rig
        .link(|l| l.audit_alerts(Some(&enrolled.node_id)))
        .unwrap();
    assert_eq!(alerts.last().unwrap().alert_kind, "invalid_save_header");
    assert_eq!(alerts.last().unwrap().severity, "high");

    // Official tier-1 nodes produce zero alerts even for large level jumps.
    let official = link_node(rig, "off", 1, 1, 1);
    let og = open_game(rig, &official, 1);
    let olease = seat(rig, &official, og, "bob", "Bo", 9);
    let ogroup = group(
        og,
        1,
        1,
        ZERO_ID,
        0xE7,
        inc,
        vec![seat_save(rig, &olease, 1, 60, false)],
    );
    committed(save_group(rig, &official, &ogroup));
    assert!(rig.link(|l| l.audit_alerts(Some("off"))).unwrap().is_empty());
}

scenarios!(
    a_group_commits_replays_and_goes_stale,
    the_barrier_and_genesis_reject_durably,
    a_second_group_with_a_zero_prev_is_rejected,
    a_reject_ends_the_game_and_later_writes_find_it_terminal,
    the_required_set_and_late_joiners,
    a_joiner_may_save_first_even_if_not_required,
    the_attachment_sentinel_rules_hold_at_every_save,
    a_counter_overflow_is_busy_and_leaves_the_game_alone,
    a_standalone_reject_checks_the_incarnation_before_any_replay,
    seat_order_fences_and_shape_are_enforced,
    a_final_group_releases_without_a_hold,
    release_fences_touches_only_the_holder_and_sweep_only_live_rows,
    a_sale_commits_with_its_ledger_and_the_group,
    damaged_soj_ledgers_are_rejected,
    character_only_seats_save_without_the_stash,
    tier2_save_anomaly_guard_alerts_without_blocking,
);

#[test]
fn link_t_save_accepts_extended_save_version_and_rejects_cross_version() {
    use d2_save::{
        d2r::{EXTENDED_VERSION, game_version},
        layout::d2r_head::{D2rHead, HeaderLadder, Params, Reader},
        save_header::{MAGIC, checksum},
    };

    let ext_image = |name: &[u8], level: u8| -> Bytes {
        let mut blank = vec![0; 403 + 298 + 80 + 52];
        blank[..4].copy_from_slice(&MAGIC);
        blank[4..8].copy_from_slice(&EXTENDED_VERSION.to_le_bytes());
        blank[403..407].copy_from_slice(b"Woo!");
        blank[701..703].copy_from_slice(b"WS");
        blank[781..783].copy_from_slice(&[1, 119]);
        let mut head = D2rHead::read(&mut Reader::new(&blank), &Params {}).unwrap();
        let HeaderLadder::LadderV104(ladder) = &mut head.header.ladder else {
            panic!()
        };
        ladder.game_version = game_version::WARLOCK;
        head.header.preview_name[..name.len()].copy_from_slice(name);
        head.header.status =
            (d2_bnet::mcp_client::char_flags::HARDCORE | d2_bnet::mcp_client::char_flags::LADDER)
                as u8;
        head.header.level = level;
        head.trailing = b"gf\0".to_vec();
        head.header.size = head.encode().len() as u32;
        head.header.checksum = checksum(&head.encode());
        head.encode()
    };

    let mut rig = MemRig::new();
    rig.backend.state.expected_save_version = EXTENDED_VERSION;
    let s = link_node(&mut rig, "a", 1, 1, 1);
    let g = open_game(&mut rig, &s, 1);
    let initial = ext_image(b"Iris", 1);
    rig.seed(
        b"realmd:char:alice:Iris",
        crate::native::Value::Blob(initial.clone()),
    );
    rig.seed(
        b"realmd:charver:alice/Iris",
        crate::native::Value::Blob(b"1".to_vec()),
    );
    rig.seed(
        format!("realmd:stash:alice:{MODE}").as_bytes(),
        crate::native::Value::Blob(stash_image(1)),
    );
    rig.seed(
        format!("realmd:stashver:alice:{MODE}").as_bytes(),
        crate::native::Value::Blob(b"2".to_vec()),
    );
    bind(&mut rig, "alice");
    let lease = grant(&mut rig, &grant_req("a", g, "alice", "Iris", 1));
    activate(&mut rig, &s, &lease, 1);
    let inc = meta(&mut rig).incarnation;

    // Extended image commits cleanly through T-SAVE -> D2PAIR.SAVE2.
    let updated = ext_image(b"Iris", 120);
    let mut seat = next_seat(&mut rig, &lease, 1, 120, false);
    seat.base_char_rev = 1;
    seat.base_char_sha256 = crate::native::sha256::sha256(&initial);
    seat.char_image = updated.clone();
    let one = group(g, 1, 1, ZERO_ID, 0xD1, inc, vec![seat]);
    let receipts = committed(save_group(&mut rig, &s, &one));
    assert_eq!((receipts[0].char_rev, receipts[0].stash_rev), (2, Some(3)));
    assert_eq!(kv(&mut rig, "realmd:char:alice:Iris"), Some(updated.clone()));

    // A vanilla v105 image on the same extended realm is rejected with RejectReason::Kv.
    let mut bad_seat = next_seat(&mut rig, &lease, 2, 10, false);
    bad_seat.base_char_rev = 2;
    bad_seat.base_char_sha256 = crate::native::sha256::sha256(&updated);
    bad_seat.char_image = image(b"Iris", 10);
    let two = group(g, 1, 2, one.group_id, 0xD2, inc, vec![bad_seat]);
    assert_eq!(
        save_group(&mut rig, &s, &two),
        SaveOutcome::Rejected(RejectReason::Kv)
    );
}

#[test]
fn tier2_save_anomaly_guard_handles_v96_and_extended_versions() {
    use d2_save::{
        d2r::{EXTENDED_VERSION, game_version},
        layout::d2r_head::{D2rHead, HeaderLadder, Params, Reader},
        save_header::{HEADER_LEN, MAGIC, VERSION as V96_VERSION, checksum},
    };

    let ext_image = |name: &[u8], level: u8| -> Bytes {
        let mut blank = vec![0; 403 + 298 + 80 + 52];
        blank[..4].copy_from_slice(&MAGIC);
        blank[4..8].copy_from_slice(&EXTENDED_VERSION.to_le_bytes());
        blank[403..407].copy_from_slice(b"Woo!");
        blank[701..703].copy_from_slice(b"WS");
        blank[781..783].copy_from_slice(&[1, 119]);
        let mut head = D2rHead::read(&mut Reader::new(&blank), &Params {}).unwrap();
        let HeaderLadder::LadderV104(ladder) = &mut head.header.ladder else {
            panic!()
        };
        ladder.game_version = game_version::WARLOCK;
        head.header.preview_name[..name.len()].copy_from_slice(name);
        head.header.status =
            (d2_bnet::mcp_client::char_flags::HARDCORE | d2_bnet::mcp_client::char_flags::LADDER)
                as u8;
        head.header.level = level;
        head.trailing = b"gf\0".to_vec();
        head.header.size = head.encode().len() as u32;
        head.header.checksum = checksum(&head.encode());
        head.encode()
    };

    let v96_image = |name: &[u8], level: u8| -> Bytes {
        let mut bytes = vec![0u8; HEADER_LEN];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..8].copy_from_slice(&V96_VERSION.to_le_bytes());
        bytes[8..12].copy_from_slice(&(HEADER_LEN as u32).to_le_bytes());
        bytes[0x14..0x14 + name.len()].copy_from_slice(name);
        bytes[0x2b] = level;
        let sum = checksum(&bytes);
        bytes[12..16].copy_from_slice(&sum.to_le_bytes());
        bytes
    };

    // Part A: D2R EXTENDED_VERSION (0x5844_0069) on tier-2 node.
    let mut rig = MemRig::new();
    rig.backend.state.expected_save_version = EXTENDED_VERSION;
    let (enrolled, s) = link_community_node(&mut rig, 0x91, 0x92, 0x22, secs(24 * 3600));
    let g = open_game(&mut rig, &s, 1);
    let initial = ext_image(b"Iris", 10);
    let empty_ext_stash = d2_save::stash::Stash::empty_extended_bytes();
    rig.seed(
        b"realmd:char:alice:Iris",
        crate::native::Value::Blob(initial.clone()),
    );
    rig.seed(
        b"realmd:charver:alice/Iris",
        crate::native::Value::Blob(b"1".to_vec()),
    );
    rig.seed(
        b"realmd:chars:alice",
        crate::native::Value::Set([b"Iris".to_vec()].into()),
    );
    rig.seed(
        format!("realmd:stash:alice:{MODE}").as_bytes(),
        crate::native::Value::Blob(empty_ext_stash.clone()),
    );
    rig.seed(
        format!("realmd:stashver:alice:{MODE}").as_bytes(),
        crate::native::Value::Blob(b"1".to_vec()),
    );
    bind(&mut rig, "alice");
    let lease = grant(&mut rig, &grant_req(&enrolled.node_id, g, "alice", "Iris", 1));
    activate(&mut rig, &s, &lease, 1);
    let inc = meta(&mut rig).incarnation;

    let mut jump = next_seat(&mut rig, &lease, 1, 45, false);
    jump.char_image = ext_image(b"Iris", 45);
    jump.stash.as_mut().unwrap().image = empty_ext_stash.clone();
    let g1 = group(g, 1, 1, ZERO_ID, 0xF1, inc, vec![jump]);
    committed(save_group(&mut rig, &s, &g1));
    let alerts = rig
        .link(|l| l.audit_alerts(Some(&enrolled.node_id)))
        .unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].alert_kind, "level_jump");
    assert!(alerts[0].detail.contains("10 to 45 (+35)"), "{}", alerts[0].detail);

    // Normal 45 -> 50 save with item surge (+70 > +64 items) triggers stash_surge only.
    let mut item_surge = next_seat(&mut rig, &lease, 2, 50, false);
    item_surge.char_image = ext_image(b"Iris", 50);
    item_surge.stash.as_mut().unwrap().image = valid_stash_image([0; 5], 70);
    let g2 = group(g, 1, 2, g1.group_id, 0xF2, inc, vec![item_surge]);
    committed(save_group(&mut rig, &s, &g2));
    let alerts = rig
        .link(|l| l.audit_alerts(Some(&enrolled.node_id)))
        .unwrap();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[1].alert_kind, "stash_surge");
    assert_eq!(alerts[1].severity, "warn");

    // Part B: Classic v96 on Namespace::Legacy tier-2 node (character-only).
    let mut legacy = MemRig::new();
    legacy.backend.state.namespace = crate::native::Namespace::Legacy;
    let (l_enrolled, ls) = link_community_node(&mut legacy, 0x93, 0x94, 0x23, secs(24 * 3600));
    let lg = open_game(&mut legacy, &ls, 1);
    let v96_start = v96_image(b"Hero", 10);
    legacy.seed(
        b"realmd:char:bob:Hero",
        crate::native::Value::Blob(v96_start.clone()),
    );
    legacy.seed(
        b"realmd:charver:bob/Hero",
        crate::native::Value::Blob(b"1".to_vec()),
    );
    legacy.seed(
        b"realmd:chars:bob",
        crate::native::Value::Set([b"Hero".to_vec()].into()),
    );
    bind(&mut legacy, "bob");
    let mut lreq = grant_req(&l_enrolled.node_id, lg, "bob", "Hero", 1);
    lreq.requires_stash = false;
    let llease = grant(&mut legacy, &lreq);
    activate(&mut legacy, &ls, &llease, 1);
    let linc = meta(&mut legacy).incarnation;

    let v96_jump = v96_image(b"Hero", 45);
    let s1 = SeatSave {
        lease: llease.lease_id,
        epoch: llease.lease_epoch,
        save_seq: 1,
        is_final: false,
        attached_mgen: 1,
        base_char_rev: 1,
        base_char_sha256: sha(&v96_start),
        char_image: v96_jump.clone(),
        stash: None,
        sale: None,
    };
    let lg1 = group(lg, 1, 1, ZERO_ID, 0xF3, linc, vec![s1]);
    committed(save_group(&mut legacy, &ls, &lg1));
    let alerts = legacy
        .link(|l| l.audit_alerts(Some(&l_enrolled.node_id)))
        .unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].alert_kind, "level_jump");

    let mut corrupt = v96_image(b"Hero", 46);
    corrupt[12] ^= 0xFF;
    let s2 = SeatSave {
        lease: llease.lease_id,
        epoch: llease.lease_epoch,
        save_seq: 2,
        is_final: false,
        attached_mgen: 1,
        base_char_rev: 2,
        base_char_sha256: sha(&v96_jump),
        char_image: corrupt,
        stash: None,
        sale: None,
    };
    let lg2 = group(lg, 1, 2, lg1.group_id, 0xF4, linc, vec![s2]);
    committed(save_group(&mut legacy, &ls, &lg2));
    let alerts = legacy
        .link(|l| l.audit_alerts(Some(&l_enrolled.node_id)))
        .unwrap();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[1].alert_kind, "invalid_save_header");
    assert_eq!(alerts[1].severity, "high");
}
