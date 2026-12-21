//! Game rows: V-LOBBY-2/3, V-ISO-1, the snapshot and the schema CHECKs.

use super::rig::*;
use crate::native::link_pg::{
    model::*,
    tx::{
        games::{CloseOutcome, GameVerdict, OpenOutcome, SnapshotEntry},
        lease::Heartbeat,
        password_digest,
        save::{RejectReason, SaveOutcome},
    },
};

fn refusal<T: std::fmt::Debug>(result: TxResult<T>) -> Refusal {
    match result {
        Err(TxError::Refuse(r)) => r,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn reservation_open_and_expiry_follow_the_atomic_update<R: Rig>(rig: &mut R) {
    let a = link_node(rig, "a", 1, 1, 1);
    let b = link_node(rig, "b", 2, 2, 2);
    // V-LOBBY-2: the hub reserves the uid and stores the digest; the node confirms.
    let uid = reserve(rig, "a", Some("hunter2"));
    let reserved = game(rig, uid);
    assert_eq!(reserved.state, GameState::Reserved);
    assert_eq!(
        reserved.password_digest,
        Some(password_digest(uid, "hunter2").to_vec())
    );
    assert_eq!(
        (
            reserved.local_id,
            reserved.opened_boot.clone(),
            reserved.opened_gen
        ),
        (None, None, None)
    );
    assert_eq!(reserved.last_group_id, ZERO_ID);
    let now = meta(rig).auth_watermark;
    assert!(reserved.reserved_until.unwrap() > now);
    // Another node cannot open it, a taken local id cannot be reused, then it opens.
    assert_eq!(
        rig.link(|l| l.open_game(&b, uid, 3)).unwrap(),
        OpenOutcome::Abort
    );
    assert_eq!(game(rig, uid).state, GameState::Reserved);
    let first = open_game(rig, &a, 7);
    let clash = reserve(rig, "a", None);
    assert_eq!(
        rig.link(|l| l.open_game(&a, clash, 7)).unwrap(),
        OpenOutcome::Abort
    );
    assert_eq!(game(rig, clash).state, GameState::Reserved);
    assert_eq!(
        rig.link(|l| l.open_game(&a, uid, 8)).unwrap(),
        OpenOutcome::Opened
    );
    let opened = game(rig, uid);
    assert_eq!(opened.state, GameState::Open);
    assert_eq!(
        (opened.local_id, opened.opened_gen),
        (Some(8), Some(a.generation))
    );
    assert_eq!(opened.opened_boot, Some(a.boot_id.clone()));
    assert_eq!(opened.reserved_until, None);
    // V-LOBBY-3: a second open of the same reservation is refused, and the row is intact.
    assert_eq!(
        rig.link(|l| l.open_game(&a, uid, 9)).unwrap(),
        OpenOutcome::Abort
    );
    assert_eq!(game(rig, uid), opened);
    // An open after the deadline is an abort, and the sweep ends the reservation.
    rig.clock().advance(secs(11));
    assert_eq!(
        rig.link(|l| l.open_game(&a, clash, 9)).unwrap(),
        OpenOutcome::Abort
    );
    let (report, _) = rig.link(|l| l.sweep()).unwrap();
    assert_eq!(report.reservations, 1);
    let ended = game(rig, clash);
    assert_eq!(ended.state, GameState::Aborted);
    assert_eq!(
        (ended.local_id, ended.opened_boot, ended.opened_gen),
        (None, None, None)
    );
    assert_eq!(game(rig, first).state, GameState::Open);
    // Without a password there is no digest.
    let plain = reserve(rig, "a", None);
    assert_eq!(game(rig, plain).password_digest, None);
}

fn the_games_table_checks_hold<R: Rig>(rig: &mut R) {
    let a = link_node(rig, "a", 1, 1, 1);
    let uid = open_game(rig, &a, 1);
    let template = game(rig, uid);
    let invalid = |change: &dyn Fn(&mut Game)| {
        let mut bad = template.clone();
        bad.game_uid += 100;
        bad.local_id = Some(2);
        change(&mut bad);
        bad
    };
    let bad_games = [
        // `open` needs its three fields.
        invalid(&|g| g.local_id = None),
        // The three open fields are all or nothing.
        invalid(&|g| g.opened_boot = None),
        invalid(&|g| g.opened_gen = None),
        // `reserved` needs a deadline.
        invalid(&|g| {
            g.state = GameState::Reserved;
            g.local_id = None;
            g.opened_boot = None;
            g.opened_gen = None;
            g.reserved_until = None;
        }),
        invalid(&|g| g.local_id = Some(0)),
    ];
    for bad in bad_games {
        let result = rig.link(|l| l.read(|s| s.put_game(&bad, true)));
        assert!(
            matches!(result, Err(TxError::Invalid(_))),
            "{bad:?} -> {result:?}"
        );
    }
    // An aborted, never-opened reservation has the three fields NULL: allowed.
    let mut expired = template.clone();
    expired.game_uid += 200;
    expired.state = GameState::Aborted;
    expired.local_id = None;
    expired.opened_boot = None;
    expired.opened_gen = None;
    assert!(
        rig.link(|l| l.read(|s| s.put_game(&expired, true)))
            .unwrap()
    );
}

fn a_foreign_node_changes_nothing_in_another_nodes_game<R: Rig>(rig: &mut R) {
    let x = link_node(rig, "x", 1, 1, 1);
    let y = link_node(rig, "y", 2, 2, 2);
    let uid = open_game(rig, &y, 1);
    let lease = seat(rig, &y, uid, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    let seat_save = seat_save(rig, &lease, 1, 9, false);
    let before = dump(rig);
    let grp = group(uid, 1, 1, ZERO_ID, 0x41, inc, vec![seat_save.clone()]);
    assert_eq!(refusal(rig.link(|l| l.save(&x, &grp))), Refusal::Lpro);
    assert_eq!(refusal(rig.link(|l| l.abort_game(&x, uid))), Refusal::Lpro);
    assert_eq!(refusal(rig.link(|l| l.close_game(&x, uid))), Refusal::Lpro);
    let entry = SnapshotEntry {
        game_uid: uid,
        local_id: 1,
        mgen: 5,
        name: "stolen".into(),
        password_digest: None,
        difficulty: 0,
        game_flags: 0,
        creator_level: 1,
        level_difference: 0,
        max_players: 2,
    };
    assert_eq!(
        refusal(rig.link(|l| l.games_snapshot(&x, std::slice::from_ref(&entry)))),
        Refusal::Lpro
    );
    let beat = Heartbeat {
        games: vec![(uid, 9)],
        seats: Vec::new(),
    };
    assert_eq!(refusal(rig.link(|l| l.renew(&x, &beat))), Refusal::Lpro);
    let foreign = reject_req(rig, uid, [0x42; 16], [1; 32], RejectReason::Shape);
    let reject = rig.link(|l| l.reject(&x, &foreign));
    assert_eq!(refusal(reject), Refusal::Lpro);
    // V-ISO-1: zero rows changed, and Y's game goes on to commit.
    assert_eq!(dump(rig), before);
    let ok = group(uid, 1, 1, ZERO_ID, 0x43, inc, vec![seat_save]);
    assert!(matches!(
        rig.link(|l| l.save(&y, &ok)).unwrap(),
        SaveOutcome::Committed(_)
    ));
}

fn the_snapshot_keeps_updates_and_aborts<R: Rig>(rig: &mut R) {
    let a = link_node(rig, "a", 1, 1, 1);
    let g1 = open_game(rig, &a, 1);
    let g2 = open_game(rig, &a, 2);
    let lease = seat(rig, &a, g2, "alice", "Iris", 1);
    let entry = |uid, local| SnapshotEntry {
        game_uid: uid,
        local_id: local,
        mgen: 4,
        name: "renamed".into(),
        password_digest: None,
        difficulty: 1,
        game_flags: 7,
        creator_level: 12,
        level_difference: 3,
        max_players: 6,
    };
    // An unknown id and a wrong local id are aborted; g2 is not reported at all.
    let out = rig
        .link(|l| l.games_snapshot(&a, &[entry(g1, 1), entry(777_777, 3)]))
        .unwrap();
    assert_eq!(
        out.verdicts,
        vec![(g1, GameVerdict::Keep), (777_777, GameVerdict::Abort)]
    );
    assert_eq!(out.missing, vec![g2]);
    let kept = game(rig, g1);
    assert_eq!(
        (kept.name.as_str(), kept.membership_gen, kept.max_players),
        ("renamed", 4, 6)
    );
    assert_eq!(game(rig, g2).state, GameState::Aborted);
    assert_eq!(lease_state(rig, lease.lease_id), LeaseState::Revoked);
    let wrong = rig.link(|l| l.games_snapshot(&a, &[entry(g1, 9)])).unwrap();
    assert_eq!(wrong.verdicts, vec![(g1, GameVerdict::Abort)]);
}

fn lease_state<R: Rig>(rig: &mut R, id: i64) -> LeaseState {
    lease(rig, id).state
}

fn close_and_abort_follow_the_seats<R: Rig>(rig: &mut R) {
    let a = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &a, 1);
    let lease = seat(rig, &a, g, "alice", "Iris", 1);
    assert_eq!(
        rig.link(|l| l.close_game(&a, g)).unwrap(),
        CloseOutcome::Busy
    );
    assert_eq!(
        rig.link(|l| l.abort_game(&a, g)).unwrap(),
        vec![lease.lease_id]
    );
    assert_eq!(lease_state(rig, lease.lease_id), LeaseState::Revoked);
    assert_eq!(game(rig, g).state, GameState::Aborted);
    // Repeating is harmless.
    assert!(rig.link(|l| l.abort_game(&a, g)).unwrap().is_empty());
    assert_eq!(
        rig.link(|l| l.close_game(&a, g)).unwrap(),
        CloseOutcome::AlreadyEnded
    );
    let h = open_game(rig, &a, 2);
    assert_eq!(
        rig.link(|l| l.close_game(&a, h)).unwrap(),
        CloseOutcome::Closed
    );
}

fn snapshot_entry(game_uid: i64, local_id: i32) -> SnapshotEntry {
    SnapshotEntry {
        game_uid,
        local_id,
        mgen: 1,
        name: "game".into(),
        password_digest: None,
        difficulty: 2,
        game_flags: 0x20,
        creator_level: 30,
        level_difference: 5,
        max_players: 8,
    }
}

fn a_reservation_is_not_an_owned_game<R: Rig>(rig: &mut R) {
    let a = link_node(rig, "a", 1, 1, 1);
    let uid = reserve(rig, "a", None);
    let before = dump(rig);
    // §R5.7: OWN_GAME requires `state <> 'reserved'`, so every game path refuses it untouched.
    assert_eq!(refusal(rig.link(|l| l.abort_game(&a, uid))), Refusal::Lpro);
    assert_eq!(refusal(rig.link(|l| l.close_game(&a, uid))), Refusal::Lpro);
    let entries = [snapshot_entry(uid, 1)];
    assert_eq!(
        refusal(rig.link(|l| l.games_snapshot(&a, &entries))),
        Refusal::Lpro
    );
    assert_eq!(dump(rig), before);
    assert_eq!(game(rig, uid).state, GameState::Reserved);
    // Only the sweep ends an expired reservation.
    rig.clock().advance(secs(11));
    rig.link(|l| l.sweep()).unwrap();
    assert_eq!(game(rig, uid).state, GameState::Aborted);
}

fn the_snapshot_refuses_games_the_session_does_not_own<R: Rig>(rig: &mut R) {
    let a = link_node(rig, "a", 1, 1, 1);
    let b = link_node(rig, "b", 2, 2, 2);
    let old = open_game(rig, &a, 1);
    let foreign = open_game(rig, &b, 1);
    // A fresh boot of `a` retires its old game: the new boot did not open it.
    let a2 = relink(rig, "a", 1, 3);
    let before = dump(rig);
    let mut wrong_node = snapshot_entry(foreign, 1);
    wrong_node.name = "stolen".into();
    for (session, entry) in [(&a2, snapshot_entry(old, 1)), (&a2, wrong_node)] {
        let entries = [snapshot_entry(0, 9), entry];
        let result = rig.link(|l| l.games_snapshot(session, &entries));
        assert_eq!(refusal(result), Refusal::Lpro);
    }
    assert_eq!(dump(rig), before);
    // A terminal game of this very boot is a verdict, and an unknown id too.
    let own = open_game(rig, &a2, 2);
    rig.link(|l| l.close_game(&a2, own)).unwrap();
    let entries = [snapshot_entry(own, 2), snapshot_entry(777_777, 3)];
    let out = rig.link(|l| l.games_snapshot(&a2, &entries)).unwrap();
    assert_eq!(
        out.verdicts,
        vec![(own, GameVerdict::Abort), (777_777, GameVerdict::Abort)]
    );
}

fn the_snapshot_preserves_the_reserved_password_digest<R: Rig>(rig: &mut R) {
    let a = link_node(rig, "a", 1, 1, 1);
    let locked = reserve(rig, "a", Some("hunter2"));
    assert_eq!(
        rig.link(|l| l.open_game(&a, locked, 1)).unwrap(),
        OpenOutcome::Opened
    );
    let stored = password_digest(locked, "hunter2").to_vec();
    let plain = open_game(rig, &a, 2);
    // V-LOBBY-1: the node cannot report the digest, so the reconnect snapshot carries none.
    let out = rig
        .link(|l| l.games_snapshot(&a, &[snapshot_entry(locked, 1), snapshot_entry(plain, 2)]))
        .unwrap();
    assert_eq!(
        out.verdicts,
        vec![(locked, GameVerdict::Keep), (plain, GameVerdict::Keep)]
    );
    assert!(out.missing.is_empty());
    assert_eq!(game(rig, locked).password_digest, Some(stored.clone()));
    assert_eq!(game(rig, plain).password_digest, None);
    // A reported digest that equals the stored one agrees.
    let mut same = snapshot_entry(locked, 1);
    same.password_digest = Some(stored.clone());
    let out = rig
        .link(|l| l.games_snapshot(&a, &[same, snapshot_entry(plain, 2)]))
        .unwrap();
    assert_eq!(out.verdicts[0], (locked, GameVerdict::Keep));
    // A reported digest that differs, or any digest on an unpassworded game, aborts it.
    let mut wrong = snapshot_entry(locked, 1);
    wrong.password_digest = Some(password_digest(locked, "other").to_vec());
    let mut spurious = snapshot_entry(plain, 2);
    spurious.password_digest = Some(password_digest(plain, "pw").to_vec());
    let out = rig
        .link(|l| l.games_snapshot(&a, &[wrong, spurious]))
        .unwrap();
    assert_eq!(
        out.verdicts,
        vec![(locked, GameVerdict::Abort), (plain, GameVerdict::Abort)]
    );
    assert_eq!(game(rig, locked).password_digest, Some(stored));
}

fn community_node_reserves_until_expiry<R: Rig>(rig: &mut R) {
    let (enrolled, session) = link_community_node(rig, 0x51, 0x61, 1, secs(3600));
    let uid = open_game(rig, &session, 1);
    assert_eq!(game(rig, uid).state, GameState::Open);

    rig.clock().advance(secs(3601));
    let req = crate::native::link_pg::tx::games::ReserveReq {
        node_id: enrolled.node_id.clone(),
        name: "expired-game".into(),
        password: None,
        difficulty: 2,
        game_flags: 0x20,
        creator_level: 30,
        level_difference: 5,
        max_players: 8,
    };
    assert_eq!(
        rig.link(|l| l.reserve_game(&req)).unwrap(),
        crate::native::link_pg::tx::games::ReserveOutcome::NodeUnavailable
    );
    assert_eq!(
        refusal(rig.link(|l| l.close_game(&session, uid))),
        Refusal::Naut
    );
    assert_eq!(
        refusal(rig.link(|l| l.abort_game(&session, uid))),
        Refusal::Naut
    );
}

scenarios!(
    reservation_open_and_expiry_follow_the_atomic_update,
    the_games_table_checks_hold,
    a_foreign_node_changes_nothing_in_another_nodes_game,
    the_snapshot_keeps_updates_and_aborts,
    close_and_abort_follow_the_seats,
    a_reservation_is_not_an_owned_game,
    the_snapshot_refuses_games_the_session_does_not_own,
    the_snapshot_preserves_the_reserved_password_digest,
    community_node_reserves_until_expiry,
);
