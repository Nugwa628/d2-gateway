//! T-HELLO: R1, R1′, R2, R3a-c, the foreign-lease rule and reconciliation.

use super::rig::*;
use crate::native::link_pg::{
    model::*,
    tx::{
        Local,
        hello::{HeldVerdict, HelloCase, HelloOutcome},
        save::SaveOutcome,
    },
};

fn offer<R: Rig>(
    rig: &mut R,
    session: &crate::native::link_pg::tx::Session,
    game: i64,
    account: &str,
    name: &str,
    conn: i64,
) -> Lease {
    seed_character(rig, account, name, 37, 2);
    bind(rig, account);
    grant(rig, &grant_req(&session.node_id, game, account, name, conn))
}

fn refused<R: Rig>(rig: &mut R, req: &crate::native::link_pg::tx::hello::HelloReq) -> Refusal {
    match rig.link(|l| l.hello(req)).unwrap() {
        HelloOutcome::Refused(r) => r,
        HelloOutcome::Welcome(w) => panic!("expected a refusal, got {w:?}"),
    }
}

fn fresh_then_resume_advances_the_generation<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    let inc = meta(rig).incarnation;
    let fresh = hello_req("a", 1, 1, 1, 0, ZERO_ID);
    let first = welcome(rig, &fresh);
    assert_eq!(first.case, HelloCase::Fresh);
    assert_eq!(first.incarnation, inc);
    let resume = hello_req("a", 1, 1, 2, first.generation, inc);
    let second = welcome(rig, &resume);
    assert_eq!(second.case, HelloCase::Resume);
    assert!(second.generation > first.generation);
    // Every accepted boot is journaled: one node add and one boot accept, both resolved.
    let chain = rig.link(|l| l.hub.journal().chain().lines());
    assert_eq!(chain.len(), 4);
    assert!(chain[2].contains("|boot;"));
}

fn lost_welcome_on_a_fresh_boot_is_retried_with_zero_generation<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    let fresh = hello_req("a", 1, 7, 7, 0, ZERO_ID);
    let first = welcome(rig, &fresh);
    // R5(e)/(h): the same boot and nonce again, (0, zero), must not be displaced.
    let retry = welcome(rig, &fresh);
    assert_eq!(retry.case, HelloCase::Retry);
    assert!(retry.generation > first.generation);
    // The boot registry still has exactly one current boot.
    let boots = rig
        .link(|l| l.read(|s| s.current_boot("a")))
        .unwrap()
        .unwrap();
    assert_eq!(boots.boot_id, vec![7; 16]);
    assert_eq!(boots.presented_resume_gen, 0);
    assert_eq!(boots.accepted_gen, retry.generation);
    // A different nonce for the same fresh values is not a retry.
    let other = hello_req("a", 1, 7, 8, 0, ZERO_ID);
    assert_eq!(refused(rig, &other), Refusal::Lsup);
}

fn lost_welcome_after_a_resume_keeps_every_seat<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    let mut req = hello_req("a", 1, 1, 9, s.generation, inc);
    req.held = vec![held(&lease, Local::Attached, 1)];
    let first = welcome(rig, &req);
    assert_eq!(first.case, HelloCase::Resume);
    assert_eq!(first.verdicts, vec![(lease.lease_id, HeldVerdict::Kept)]);
    // The Welcome was lost: the node presents the same Hello again.
    let retry = welcome(rig, &req);
    assert_eq!(retry.case, HelloCase::Retry);
    assert_eq!(retry.verdicts, vec![(lease.lease_id, HeldVerdict::Kept)]);
    assert!(retry.generation > first.generation);
    let now = lease_row(rig, lease.lease_id);
    assert_eq!(now.state, LeaseState::Active);
    assert_eq!(now.link_epoch, retry.generation);
}

fn lease_row<R: Rig>(rig: &mut R, id: i64) -> Lease {
    lease(rig, id)
}

fn a_displaced_boot_is_refused_for_good<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    let a = hello_req("a", 1, 1, 1, 0, ZERO_ID);
    welcome(rig, &a);
    rig.clock().advance(secs(11));
    // R5(f): B takes over; A retries with resume_gen 0 and its old boot.
    welcome(rig, &hello_req("a", 1, 2, 2, 0, ZERO_ID));
    assert_eq!(refused(rig, &a), Refusal::Lsup);
    // R5(i): thirty-one days later it is still a tombstone, and GC keeps it.
    rig.clock().advance(secs(31 * 24 * 3600));
    rig.link(|l| l.gc()).unwrap();
    assert_eq!(refused(rig, &a), Refusal::Lsup);
    let kept = rig
        .link(|l| l.read(|s| s.boot("a", &[1; 16])))
        .unwrap()
        .unwrap();
    assert_eq!(kept.state, BootState::Superseded);
    assert_eq!(kept.last_presented_gen, 0);
}

fn refusals_are_exact<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    let inc = meta(rig).incarnation;
    let first = welcome(rig, &hello_req("a", 1, 1, 1, 0, ZERO_ID));
    // Unknown node, a fingerprint of another node, a revoked node.
    assert_eq!(
        refused(rig, &hello_req("zz", 1, 1, 1, 0, ZERO_ID)),
        Refusal::Naut
    );
    assert_eq!(
        refused(rig, &hello_req("a", 9, 1, 1, 0, ZERO_ID)),
        Refusal::Naut
    );
    // R3b: the current boot at the wrong generation; R3c: an unknown boot, not fresh.
    let wrong = hello_req("a", 1, 1, 5, first.generation + 100, inc);
    assert_eq!(refused(rig, &wrong), Refusal::Lsup);
    assert_eq!(
        refused(rig, &hello_req("a", 1, 3, 3, 4, inc)),
        Refusal::Lsup
    );
    // The presented generation is recorded even when refused.
    let boot = rig
        .link(|l| l.read(|s| s.boot("a", &[1; 16])))
        .unwrap()
        .unwrap();
    assert_eq!(boot.last_presented_gen, first.generation + 100);
    // A resume under another incarnation is a protocol violation.
    let stale = hello_req("a", 1, 1, 6, first.generation, [3; 16]);
    assert_eq!(refused(rig, &stale), Refusal::Lpro);
    rig.link(|l| l.node_revoke("a")).unwrap();
    assert_eq!(
        refused(rig, &hello_req("a", 1, 1, 1, 0, ZERO_ID)),
        Refusal::Lrev
    );
}

fn fresh_boots_are_rate_limited<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    welcome(rig, &hello_req("a", 1, 1, 1, 0, ZERO_ID));
    rig.clock().advance(secs(3));
    assert_eq!(
        refused(rig, &hello_req("a", 1, 2, 2, 0, ZERO_ID)),
        Refusal::Rate
    );
    rig.clock().advance(secs(8));
    assert_eq!(
        welcome(rig, &hello_req("a", 1, 2, 2, 0, ZERO_ID)).case,
        HelloCase::Fresh
    );
}

fn a_foreign_lease_in_held_ends_the_hello_without_effect<R: Rig>(rig: &mut R) {
    let a = link_node(rig, "a", 1, 1, 1);
    let b = link_node(rig, "b", 2, 2, 2);
    let g = open_game(rig, &a, 1);
    let lease = seat(rig, &a, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    for local in [Local::Aborting, Local::PendingFinal, Local::Attached] {
        let before = dump(rig);
        let mut req = hello_req("b", 2, 2, 20, b.generation, inc);
        req.held = vec![held(&lease, local, 1)];
        assert_eq!(refused(rig, &req), Refusal::Lpro, "{local:?}");
        assert_eq!(dump(rig), before, "{local:?} changed the store");
    }
    // V-ISO-3: the owner's seat is untouched and still live.
    assert!(lease_row(rig, lease.lease_id).state.live_state());
    assert_eq!(game(rig, g).state, GameState::Open);
}

fn reconciliation_keeps_revokes_and_never_extends_pending_deadlines<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let alice = seat(rig, &s, g, "alice", "Iris", 1);
    let bob = offer(rig, &s, g, "bob", "Rook", 2);
    let carol = offer(rig, &s, g, "carol", "Cleo", 3);
    rig.link(|l| l.claim(&s, carol.lease_id, carol.lease_epoch, &[3; 16], &ATTEMPT))
        .unwrap();
    let carol = lease_row(rig, carol.lease_id);
    let dave = seat(rig, &s, g, "dave", "Dax", 4);
    let erin = seat(rig, &s, g, "erin", "Eve", 5);
    rig.clock().advance(secs(5));
    let inc = meta(rig).incarnation;
    let mut req = hello_req("a", 1, 1, 9, s.generation, inc);
    req.held = vec![
        held(&alice, Local::Attached, 1),
        held(&bob, Local::Offered, 0),
        held(&carol, Local::Admitting, 0),
        held(&erin, Local::Aborting, 1),
        crate::native::link_pg::tx::Held {
            lease: 999_999,
            ..held(&alice, Local::Attached, 1)
        },
    ];
    let w = welcome(rig, &req);
    let verdict = |id| w.verdicts.iter().find(|(l, _)| *l == id).unwrap().1;
    assert_eq!(verdict(alice.lease_id), HeldVerdict::Kept);
    assert_eq!(verdict(bob.lease_id), HeldVerdict::Kept);
    assert_eq!(verdict(carol.lease_id), HeldVerdict::Kept);
    assert_eq!(verdict(erin.lease_id), HeldVerdict::Lost);
    assert_eq!(verdict(999_999), HeldVerdict::Lost);
    let now = meta(rig).auth_watermark;
    // Active seats are renewed; offered and admitting keep exactly their old deadline.
    assert!(lease_row(rig, alice.lease_id).expires_at >= now.plus(secs(29)));
    assert_eq!(lease_row(rig, bob.lease_id).expires_at, bob.expires_at);
    assert_eq!(lease_row(rig, carol.lease_id).expires_at, carol.expires_at);
    assert_eq!(lease_row(rig, bob.lease_id).link_epoch, w.generation);
    // The aborting seat and the unlisted one are revoked, with their fences released.
    assert_eq!(lease_row(rig, erin.lease_id).state, LeaseState::Revoked);
    assert_eq!(lease_row(rig, dave.lease_id).state, LeaseState::Revoked);
    let fence = rig
        .link(|l| l.read(|s| s.fence(&char_scope("dax"))))
        .unwrap()
        .unwrap();
    assert_eq!(fence.holder_lease, None);
    assert_eq!(fence.last_end_state, Some(EndState::Revoked));
}

fn a_fresh_boot_revokes_seats_and_retires_games<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let reserved = reserve(rig, "a", None);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let fresh = relink(rig, "a", 1, 2);
    assert_ne!(fresh.generation, s.generation);
    assert_eq!(lease_row(rig, lease.lease_id).state, LeaseState::Revoked);
    assert_eq!(game(rig, g).state, GameState::Retired);
    assert_eq!(game(rig, reserved).state, GameState::Aborted);
    // The old process can no longer act: P_SESSION fails with no change.
    let err = rig.link(|l| l.renew(&s, &Default::default())).unwrap_err();
    assert!(matches!(err, TxError::Refuse(Refusal::Lsup)), "{err:?}");
    // The retired game's local id is free again.
    open_game(rig, &fresh, 1);
}

fn the_committed_final_answers_after_a_generation_bump<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    let final_seat = seat_save(rig, &lease, 1, 9, true);
    let grp = group(g, 1, 1, ZERO_ID, 0x31, inc, vec![final_seat]);
    assert!(matches!(
        rig.link(|l| l.save(&s, &grp)).unwrap(),
        SaveOutcome::Committed(_)
    ));
    assert_eq!(lease_row(rig, lease.lease_id).state, LeaseState::Released);
    // Two resumes later the receipt is still answered (R6): no link_epoch predicate.
    let mut current = s.generation;
    for nonce in [10u8, 11] {
        let mut req = hello_req("a", 1, 1, nonce, current, inc);
        let mut entry = held(&lease, Local::PendingFinal, 1);
        entry.final_group_id = [0x31; 16];
        req.held = vec![entry];
        let w = welcome(rig, &req);
        assert_eq!(
            w.verdicts,
            vec![(lease.lease_id, HeldVerdict::ReleasedByFinal)]
        );
        current = w.generation;
    }
    // §R5.5: pending_final with reported 0 or a mismatched attached_mgen is LPRO,
    // even when the final group committed and its receipt would otherwise match.
    for bad_mgen in [0, 2] {
        let mut req = hello_req("a", 1, 1, 13, current, inc);
        let mut entry = held(&lease, Local::PendingFinal, bad_mgen);
        entry.final_group_id = [0x31; 16];
        req.held = vec![entry];
        assert_eq!(refused(rig, &req), Refusal::Lpro, "mgen {bad_mgen}");
    }
    // Any other group id is not a committed final of this lease.
    let mut req = hello_req("a", 1, 1, 12, current, inc);
    let mut entry = held(&lease, Local::PendingFinal, 1);
    entry.final_group_id = [0x32; 16];
    req.held = vec![entry];
    assert_eq!(
        welcome(rig, &req).verdicts,
        vec![(lease.lease_id, HeldVerdict::Lost)]
    );
}

fn a_lease_listed_twice_in_held_ends_the_hello_without_effect<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    let before = dump(rig);
    let node_before = rig.link(|l| l.read(|s| s.node("a"))).unwrap();
    // An `aborting` entry would revoke the seat and the later `attached` one would keep it.
    for entries in [
        [
            held(&lease, Local::Aborting, 0),
            held(&lease, Local::Attached, 1),
        ],
        [
            held(&lease, Local::Attached, 1),
            held(&lease, Local::Aborting, 0),
        ],
    ] {
        let mut req = hello_req("a", 1, 1, 9, s.generation, inc);
        req.held = entries.to_vec();
        assert_eq!(refused(rig, &req), Refusal::Lpro);
    }
    assert_eq!(dump(rig), before);
    assert_eq!(rig.link(|l| l.read(|s| s.node("a"))).unwrap(), node_before);
    assert_eq!(lease_state(rig, lease.lease_id), LeaseState::Active);
}

fn lease_state<R: Rig>(rig: &mut R, id: i64) -> LeaseState {
    lease(rig, id).state
}

fn community_node_links_until_expiry_then_is_refused<R: Rig>(rig: &mut R) {
    let (enrolled, session) = link_community_node(rig, 0x31, 0x41, 1, secs(3600));
    let inc = meta(rig).incarnation;
    let resume = welcome(
        rig,
        &hello_req(&enrolled.node_id, 0x41, 1, 2, session.generation, inc),
    );
    assert_eq!(resume.case, HelloCase::Resume);
    let session = crate::native::link_pg::tx::Session {
        generation: resume.generation,
        ..session
    };

    let g = open_game(rig, &session, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    bind(rig, "alice");
    let offered = grant(rig, &grant_req(&enrolled.node_id, g, "alice", "Iris", 1));
    assert_eq!(offered.state, LeaseState::Offered);

    rig.clock().advance(secs(3601));
    assert_eq!(
        refused(rig, &hello_req(&enrolled.node_id, 0x41, 2, 3, 0, ZERO_ID)),
        Refusal::Naut
    );
    assert_eq!(
        refused(
            rig,
            &hello_req(&enrolled.node_id, 0x41, 1, 4, session.generation, inc)
        ),
        Refusal::Naut
    );
    let err = rig
        .link(|l| l.renew(&session, &Default::default()))
        .unwrap_err();
    assert!(matches!(err, TxError::Refuse(Refusal::Naut)), "{err:?}");

    seed_character(rig, "bob", "Bo", 37, 2);
    bind(rig, "bob");
    let mut req = grant_req(&enrolled.node_id, g, "bob", "Bo", 2);
    req.expected_link_epoch = session.generation;
    req.key_id = active_key(rig);
    assert_eq!(
        rig.link(|l| l.grant(&req)).unwrap(),
        crate::native::link_pg::tx::lease::GrantOutcome::Unavailable(
            crate::native::link_pg::tx::lease::Unavailable::Node
        )
    );
}

scenarios!(
    a_lease_listed_twice_in_held_ends_the_hello_without_effect,
    fresh_then_resume_advances_the_generation,
    lost_welcome_on_a_fresh_boot_is_retried_with_zero_generation,
    lost_welcome_after_a_resume_keeps_every_seat,
    a_displaced_boot_is_refused_for_good,
    refusals_are_exact,
    fresh_boots_are_rate_limited,
    a_foreign_lease_in_held_ends_the_hello_without_effect,
    reconciliation_keeps_revokes_and_never_extends_pending_deadlines,
    a_fresh_boot_revokes_seats_and_retires_games,
    the_committed_final_answers_after_a_generation_bump,
    community_node_links_until_expiry_then_is_refused,
);
