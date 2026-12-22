//! The seat lifecycle: grant, claim, take, abort, renew and entitlements.

use super::rig::*;
use crate::native::link_pg::{
    model::*,
    tx::{
        Local,
        admin::{BindOutcome, UnbindOutcome},
        identity_ref,
        lease::{
            AbortOutcome, Busy, ClaimOutcome, EntOutcome, GrantOutcome, GrantReq, HbSeat,
            HbVerdict, Heartbeat, KeyAckOutcome, TakeOutcome, Unavailable,
        },
    },
};

fn beat(seats: Vec<HbSeat>) -> Heartbeat {
    Heartbeat {
        games: Vec::new(),
        seats,
    }
}

fn hb(lease: &Lease, local: Local, mgen: i64) -> HbSeat {
    HbSeat {
        lease: lease.lease_id,
        epoch: lease.lease_epoch,
        local,
        attached_mgen: mgen,
        final_group_id: ZERO_ID,
    }
}

fn grant_outcome<R: Rig>(
    rig: &mut R,
    req: &crate::native::link_pg::tx::lease::GrantReq,
) -> GrantOutcome {
    let req = ready(rig, req);
    rig.link(|l| l.grant(&req)).unwrap()
}

/// Leave the real-time startup window, in which abnormal ends hold their scopes.
fn after_startup<R: Rig>(rig: &mut R) {
    rig.clock().advance(secs(130));
}

fn grants_are_exclusive_and_the_same_connection_supersedes<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    bind(rig, "alice");
    after_startup(rig);
    let first = grant(rig, &grant_req("a", g, "alice", "Iris", 1));
    assert_eq!(first.state, LeaseState::Offered);
    // Another connection, the same character, and the same account with another character.
    assert!(matches!(
        grant_outcome(rig, &grant_req("a", g, "alice", "Iris", 2)),
        GrantOutcome::Busy(Busy::CharacterBusy)
    ));
    assert!(matches!(
        grant_outcome(rig, &grant_req("a", g, "alice", "IRIS", 3)),
        GrantOutcome::Busy(Busy::CharacterBusy)
    ));
    // Both of the offer's scopes are held by it.
    let fence = rig
        .link(|l| l.read(|s| s.fence(&first.char_scope())))
        .unwrap()
        .unwrap();
    assert_eq!(
        (fence.holder_lease, fence.epoch),
        (Some(first.lease_id), first.lease_epoch)
    );
    // The same connection asking again replaces its unclaimed offer, with a higher epoch.
    let again = grant(rig, &grant_req("a", g, "alice", "Iris", 1));
    assert!(again.lease_epoch > first.lease_epoch && again.lease_id > first.lease_id);
    assert_eq!(lease(rig, first.lease_id).state, LeaseState::Revoked);
    let fence = rig
        .link(|l| l.read(|s| s.fence(&again.char_scope())))
        .unwrap()
        .unwrap();
    assert_eq!(fence.holder_lease, Some(again.lease_id));
    // A claimed offer is no longer an offer: the same connection is refused.
    let nonce = [1u8; 16];
    rig.link(|l| l.claim(&s, again.lease_id, again.lease_epoch, &nonce, &ATTEMPT))
        .unwrap();
    assert!(matches!(
        grant_outcome(rig, &grant_req("a", g, "alice", "Iris", 1)),
        GrantOutcome::Busy(Busy::CharacterBusy)
    ));
}

fn grant_validates_its_request_and_the_node<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    bind(rig, "alice");
    let unavailable = |rig: &mut R, req: &crate::native::link_pg::tx::lease::GrantReq, why| {
        assert!(
            matches!(grant_outcome(rig, req), GrantOutcome::Unavailable(u) if u == why),
            "{req:?}"
        );
    };
    let ok = grant_req("a", g, "alice", "Iris", 1);
    unavailable(
        rig,
        &crate::native::link_pg::tx::lease::GrantReq {
            account: "Alice".into(),
            ..ok.clone()
        },
        Unavailable::Request,
    );
    unavailable(
        rig,
        &crate::native::link_pg::tx::lease::GrantReq {
            character: "bad name".into(),
            ..ok.clone()
        },
        Unavailable::Request,
    );
    unavailable(
        rig,
        &crate::native::link_pg::tx::lease::GrantReq {
            ticket_nonce_hash: vec![1; 31],
            ..ok.clone()
        },
        Unavailable::Request,
    );
    unavailable(
        rig,
        &crate::native::link_pg::tx::lease::GrantReq {
            identity_ref: ZERO_ID,
            ..ok.clone()
        },
        Unavailable::Request,
    );
    unavailable(
        rig,
        &crate::native::link_pg::tx::lease::GrantReq {
            node_id: "zz".into(),
            ..ok.clone()
        },
        Unavailable::Node,
    );
    unavailable(
        rig,
        &crate::native::link_pg::tx::lease::GrantReq {
            game_uid: g + 1,
            ..ok.clone()
        },
        Unavailable::Game,
    );
    // A game of another node is not a game of this one.
    link_node(rig, "b", 2, 2, 2);
    let other = reserve(rig, "b", None);
    unavailable(
        rig,
        &crate::native::link_pg::tx::lease::GrantReq {
            game_uid: other,
            ..ok.clone()
        },
        Unavailable::Game,
    );
    // No lease or fence row was created by any refusal.
    assert!(
        rig.link(|l| l.read(|s| s.leases_of_game(g)))
            .unwrap()
            .is_empty()
    );
    // A revoked node cannot take grants.
    rig.link(|l| l.node_revoke("a")).unwrap();
    unavailable(rig, &ok, Unavailable::Node);
}

fn a_hold_blocks_regrants_after_an_abnormal_end_in_the_startup_window<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let seated = seat(rig, &s, g, "alice", "Iris", 1);
    // R2(h): the lease expires inside the startup window, so its scopes stay held.
    rig.clock().advance(secs(31));
    let blocked = grant_outcome(rig, &grant_req("a", g, "alice", "Iris", 2));
    assert!(
        matches!(blocked, GrantOutcome::Busy(Busy::CharacterBusy)),
        "{blocked:?}"
    );
    let ended = lease(rig, seated.lease_id);
    assert_eq!(
        (ended.state, ended.end_reason),
        (LeaseState::Expired, Some(0))
    );
    let fence = rig
        .link(|l| l.read(|s| s.fence(&seated.char_scope())))
        .unwrap()
        .unwrap();
    assert_eq!(fence.holder_lease, None);
    assert_eq!(fence.last_end_state, Some(EndState::Expired));
    let hold = fence.hold_until;
    assert!(hold > meta(rig).auth_watermark);
    // R2(j): the hold is a stored time, so it is over exactly when the clock passes it.
    rig.clock().advance(secs(130));
    assert!(meta(rig).auth_watermark > hold);
    let lease = grant(rig, &grant_req("a", g, "alice", "Iris", 2));
    assert_eq!(lease.state, LeaseState::Offered);
}

fn claim_and_take_are_idempotent_and_exact<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    bind(rig, "alice");
    let lease = grant(rig, &grant_req("a", g, "alice", "Iris", 1));
    let (id, epoch) = (lease.lease_id, lease.lease_epoch);
    let nonce = [1u8; 16];
    // Wrong nonce, stale epoch, unknown id: all lost, nothing changed.
    assert_eq!(
        rig.link(|l| l.claim(&s, id, epoch, &[9; 16], &ATTEMPT))
            .unwrap(),
        ClaimOutcome::Lost
    );
    assert_eq!(
        rig.link(|l| l.claim(&s, id, epoch + 1, &nonce, &ATTEMPT))
            .unwrap(),
        ClaimOutcome::Lost
    );
    assert_eq!(
        rig.link(|l| l.claim(&s, id + 99, epoch, &nonce, &ATTEMPT))
            .unwrap(),
        ClaimOutcome::Lost
    );
    assert_eq!(super::rig::lease(rig, id).state, LeaseState::Offered);
    // A node that does not own the lease loses it.
    let b = link_node(rig, "b", 2, 2, 2);
    assert_eq!(
        rig.link(|l| l.claim(&b, id, epoch, &nonce, &ATTEMPT))
            .unwrap(),
        ClaimOutcome::Lost
    );
    // R4(c): the claim is idempotent for its attempt, and another attempt loses.
    assert_eq!(
        rig.link(|l| l.claim(&s, id, epoch, &nonce, &ATTEMPT))
            .unwrap(),
        ClaimOutcome::Admitting
    );
    assert_eq!(
        rig.link(|l| l.claim(&s, id, epoch, &nonce, &ATTEMPT))
            .unwrap(),
        ClaimOutcome::Admitting
    );
    assert_eq!(
        rig.link(|l| l.claim(&s, id, epoch, &nonce, &[0xB8; 16]))
            .unwrap(),
        ClaimOutcome::Lost
    );
    assert!(super::rig::lease(rig, id).expires_at <= meta(rig).auth_watermark.plus(secs(20)));
    // Take: wrong attempt lost; right attempt active; the retry is the same answer.
    assert_eq!(
        rig.link(|l| l.take(&s, id, epoch, &[0xB8; 16], &USER, 7))
            .unwrap(),
        TakeOutcome::Lost
    );
    assert_eq!(
        rig.link(|l| l.take(&s, id, epoch, &ATTEMPT, &USER, 7))
            .unwrap(),
        TakeOutcome::Active
    );
    assert_eq!(
        rig.link(|l| l.take(&s, id, epoch, &ATTEMPT, &USER, 7))
            .unwrap(),
        TakeOutcome::Active
    );
    // A different identity cannot take over an active seat.
    assert_eq!(
        rig.link(|l| l.take(&s, id, epoch, &ATTEMPT, &[0x78; 32], 7))
            .unwrap(),
        TakeOutcome::Lost
    );
    let active = super::rig::lease(rig, id);
    assert_eq!(active.state, LeaseState::Active);
    assert_eq!(active.taken_user_hash, Some(USER.to_vec()));
    assert_eq!(active.attached_mgen, None);
    assert_eq!(kv(rig, "realmd:entitlements:alice"), Some(b"7".to_vec()));
}

fn identity_mismatch_revokes_and_accounts_may_share_an_identity<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    bind(rig, "alice");
    let lease = grant(rig, &grant_req("a", g, "alice", "Iris", 1));
    let (id, epoch) = (lease.lease_id, lease.lease_epoch);
    rig.link(|l| l.claim(&s, id, epoch, &[1; 16], &ATTEMPT))
        .unwrap();
    let other = [0x78; 32];
    assert_eq!(
        rig.link(|l| l.take(&s, id, epoch, &ATTEMPT, &other, 1))
            .unwrap(),
        TakeOutcome::IdentityMismatch
    );
    let ended = super::rig::lease(rig, id);
    assert_eq!(
        (ended.state, ended.end_reason),
        (LeaseState::Revoked, Some(1))
    );
    assert_eq!(ended.taken_user_hash, None);
    // The identity written into the offer must match the one that takes it, too.
    let mut forged = grant_req("a", g, "alice", "Iris", 2);
    forged.identity_ref = identity_ref(&other);
    after_startup(rig);
    let forged_lease = grant(rig, &forged);
    rig.link(|l| {
        l.claim(
            &s,
            forged_lease.lease_id,
            forged_lease.lease_epoch,
            &[2; 16],
            &ATTEMPT,
        )
    })
    .unwrap();
    assert_eq!(
        rig.link(|l| l.take(
            &s,
            forged_lease.lease_id,
            forged_lease.lease_epoch,
            &ATTEMPT,
            &USER,
            1
        ))
        .unwrap(),
        TakeOutcome::IdentityMismatch
    );
    // D13-A: one identity may bind several accounts, and a bound account is not rebound.
    assert_eq!(
        rig.link(|l| l.bind("alice", USER)).unwrap(),
        BindOutcome::AlreadyBound
    );
    assert_eq!(
        rig.link(|l| l.bind("bob", USER)).unwrap(),
        BindOutcome::Bound(Default::default())
    );
    assert_eq!(
        rig.link(|l| l.bind("alice", other)).unwrap(),
        BindOutcome::BoundToAnother
    );
    let bindings = rig
        .link(|l| l.read(|s| Ok((s.binding("alice")?, s.binding("bob")?))))
        .unwrap();
    assert_eq!(bindings.0.unwrap().user_hash, USER);
    assert_eq!(bindings.1.unwrap().user_hash, USER);
    assert_eq!(
        rig.link(|l| l.unbind("bob")).unwrap(),
        UnbindOutcome::Unbound {
            named_hosting_block: false
        }
    );
    assert_eq!(
        rig.link(|l| l.unbind("bob")).unwrap(),
        UnbindOutcome::NotBound
    );
}

fn abort_ends_only_seats_that_never_attached<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    bind(rig, "alice");
    // An admitting seat ends on its own attempt only.
    let offer = grant(rig, &grant_req("a", g, "alice", "Iris", 1));
    let (id, epoch) = (offer.lease_id, offer.lease_epoch);
    rig.link(|l| l.claim(&s, id, epoch, &[1; 16], &ATTEMPT))
        .unwrap();
    assert_eq!(
        rig.link(|l| l.abort_seat(&s, id, epoch, &[0xB8; 16]))
            .unwrap(),
        AbortOutcome::Rejected
    );
    assert_eq!(
        rig.link(|l| l.abort_seat(&s, id, epoch, &ATTEMPT)).unwrap(),
        AbortOutcome::Revoked
    );
    assert_eq!(
        rig.link(|l| l.abort_seat(&s, id, epoch, &ATTEMPT)).unwrap(),
        AbortOutcome::AlreadyEnded
    );
    assert_eq!(
        rig.link(|l| l.abort_seat(&s, id + 99, epoch, &ATTEMPT))
            .unwrap(),
        AbortOutcome::AlreadyEnded
    );
    // Another node cannot abort it, live or not.
    let b = link_node(rig, "b", 2, 2, 2);
    let r = rig.link(|l| l.abort_seat(&b, id, epoch, &ATTEMPT));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    // An active seat that never attached and never saved can leave; an attached one cannot.
    after_startup(rig);
    let active = seat(rig, &s, g, "alice", "Iris", 2);
    assert_eq!(
        rig.link(|l| l.abort_seat(&s, active.lease_id, active.lease_epoch, &ATTEMPT))
            .unwrap(),
        AbortOutcome::Revoked
    );
    after_startup(rig);
    let attached = seat(rig, &s, g, "alice", "Iris", 3);
    let r = rig
        .link(|l| l.renew(&s, &beat(vec![hb(&attached, Local::Attached, 1)])))
        .unwrap();
    assert_eq!(r.verdicts, vec![(attached.lease_id, HbVerdict::Renewed)]);
    assert_eq!(
        rig.link(|l| l.abort_seat(&s, attached.lease_id, attached.lease_epoch, &ATTEMPT))
            .unwrap(),
        AbortOutcome::Rejected
    );
    assert_eq!(lease(rig, attached.lease_id).state, LeaseState::Active);
}

fn renew_answers_each_seat_by_the_stored_row<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let seated = seat(rig, &s, g, "alice", "Iris", 1);
    rig.clock().advance(secs(10));
    let now = meta(rig).auth_watermark;
    // Renewed: the deadline moves a full ttl, and the first reported mgen is stored once.
    let out = rig
        .link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::Attached, 4)])))
        .unwrap();
    assert_eq!(out.verdicts, vec![(seated.lease_id, HbVerdict::Renewed)]);
    assert_eq!(out.granted_ttl_ms, 30_000);
    let row = lease(rig, seated.lease_id);
    assert_eq!(row.attached_mgen, Some(4));
    assert!(row.expires_at > now.plus(secs(29)));
    // The immutable mgen: a different non-zero value is a protocol violation, and rolls back.
    let before = dump(rig);
    let r = rig.link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::Attached, 5)])));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    assert_eq!(dump(rig), before);
    // V-MGEN-0: zero never overwrites and is never stored, nor is a final reported with zero first.
    rig.link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::Attached, 0)])))
        .unwrap();
    assert_eq!(lease(rig, seated.lease_id).attached_mgen, Some(4));
    // Unknown id, wrong epoch.
    let ghost = HbSeat {
        lease: seated.lease_id + 99,
        ..hb(&seated, Local::Attached, 4)
    };
    let stale = HbSeat {
        epoch: seated.lease_epoch + 1,
        ..hb(&seated, Local::Attached, 4)
    };
    let out = rig
        .link(|l| l.renew(&s, &beat(vec![ghost.clone(), stale.clone()])))
        .unwrap();
    assert_eq!(
        out.verdicts,
        vec![
            (ghost.lease, HbVerdict::Unknown),
            (seated.lease_id, HbVerdict::Revoked)
        ]
    );
    // PendingFinal moves the seat there; Attached afterwards is not renewable.
    rig.link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::PendingFinal, 4)])))
        .unwrap();
    assert_eq!(lease(rig, seated.lease_id).state, LeaseState::PendingFinal);
    let out = rig
        .link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::Attached, 4)])))
        .unwrap();
    assert_eq!(out.verdicts, vec![(seated.lease_id, HbVerdict::Revoked)]);
    // Revoked and expired leases are told so.
    let h = open_game(rig, &s, 2);
    after_startup(rig);
    let second = seat(rig, &s, h, "bob", "Bo", 2);
    rig.link(|l| l.abort_game(&s, h)).unwrap();
    let out = rig
        .link(|l| l.renew(&s, &beat(vec![hb(&second, Local::Attached, 1)])))
        .unwrap();
    assert_eq!(out.verdicts, vec![(second.lease_id, HbVerdict::Revoked)]);
    let k = open_game(rig, &s, 3);
    let third = seat(rig, &s, k, "cy", "Cyd", 3);
    rig.clock().advance(secs(31));
    let out = rig
        .link(|l| l.renew(&s, &beat(vec![hb(&third, Local::Attached, 1)])))
        .unwrap();
    assert_eq!(out.verdicts, vec![(third.lease_id, HbVerdict::Expired)]);
}

fn a_final_reported_without_an_attach_generation_is_a_violation<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let seated = seat(rig, &s, g, "alice", "Iris", 1);
    let r = rig.link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::PendingFinal, 0)])));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    assert_eq!(lease(rig, seated.lease_id).state, LeaseState::Active);
}

fn the_sentinel_rules_hold_even_after_the_seat_attached<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let seated = seat(rig, &s, g, "alice", "Iris", 1);
    let out = rig
        .link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::Attached, 4)])))
        .unwrap();
    assert_eq!(out.verdicts, vec![(seated.lease_id, HbVerdict::Renewed)]);
    assert_eq!(lease(rig, seated.lease_id).attached_mgen, Some(4));
    let before = dump(rig);
    // §R5.5: a pending final reports a real value, whether or not one is already stored.
    let r = rig.link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::PendingFinal, 0)])));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    // The stored value never changes, and `0` is accepted from an attached seat without storing it.
    let r = rig.link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::Attached, 5)])));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    assert_eq!(dump(rig), before);
    rig.link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::Attached, 0)])))
        .unwrap();
    assert_eq!(lease(rig, seated.lease_id).attached_mgen, Some(4));
}

fn duplicate_heartbeat_seats_are_a_protocol_violation<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let seated = seat(rig, &s, g, "alice", "Iris", 1);
    let before = dump(rig);
    let twice = beat(vec![
        hb(&seated, Local::Attached, 1),
        hb(&seated, Local::PendingFinal, 1),
    ]);
    let r = rig.link(|l| l.renew(&s, &twice));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lpro))), "{r:?}");
    assert_eq!(dump(rig), before);
    assert_eq!(lease(rig, seated.lease_id).state, LeaseState::Active);
}

fn a_grant_needs_the_live_session_and_an_acknowledged_active_key<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    seed_character(rig, "bob", "Bo", 37, 2);
    bind(rig, "alice");
    bind(rig, "bob");
    let live = |rig: &mut R, req: &crate::native::link_pg::tx::lease::GrantReq| {
        let outcome = grant_outcome(rig, req);
        assert!(
            matches!(outcome, GrantOutcome::Granted { .. }),
            "{outcome:?}"
        );
    };
    let mut req = grant_req("a", g, "alice", "Iris", 1);
    req.expected_link_epoch = s.generation;
    req.key_id = 1;
    let refused = |rig: &mut R, req: &crate::native::link_pg::tx::lease::GrantReq, why| {
        let outcome = rig.link(|l| l.grant(req)).unwrap();
        assert!(
            matches!(outcome, GrantOutcome::Unavailable(u) if u == why),
            "{outcome:?}"
        );
    };
    // No such key, then a staged one, then an active one the node has not acknowledged.
    refused(rig, &req, Unavailable::Key);
    rig.link(|l| l.key_stage(1, &[1; 32])).unwrap();
    refused(rig, &req, Unavailable::Key);
    rig.link(|l| l.key_activate(1)).unwrap();
    refused(rig, &req, Unavailable::Key);
    assert_eq!(
        rig.link(|l| l.ack_key(&s, 9)).unwrap(),
        KeyAckOutcome::Unusable
    );
    refused(rig, &req, Unavailable::Key);
    // An acknowledged key that is only staged is not the key to sign with.
    rig.link(|l| l.key_stage(2, &[2; 32])).unwrap();
    assert_eq!(
        rig.link(|l| l.ack_key(&s, 2)).unwrap(),
        KeyAckOutcome::Acked
    );
    refused(
        rig,
        &crate::native::link_pg::tx::lease::GrantReq {
            key_id: 2,
            ..req.clone()
        },
        Unavailable::Key,
    );
    assert_eq!(
        rig.link(|l| l.ack_key(&s, 1)).unwrap(),
        KeyAckOutcome::Acked
    );
    // The generation must be the live session's, whatever else is right.
    for stale in [0, s.generation - 1, s.generation + 1] {
        refused(
            rig,
            &crate::native::link_pg::tx::lease::GrantReq {
                expected_link_epoch: stale,
                ..req.clone()
            },
            Unavailable::Node,
        );
    }
    assert!(
        rig.link(|l| l.read(|s| s.leases_of_game(g)))
            .unwrap()
            .is_empty()
    );
    live(rig, &req);
    // A fresh boot starts with no acknowledged keys, and the old session can no longer ack.
    let s2 = relink(rig, "a", 1, 2);
    let g2 = open_game(rig, &s2, 1);
    let mut next = grant_req("a", g2, "bob", "Bo", 2);
    next.expected_link_epoch = s2.generation;
    next.key_id = 1;
    refused(rig, &next, Unavailable::Key);
    let r = rig.link(|l| l.ack_key(&s, 1));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lsup))), "{r:?}");
    refused(
        rig,
        &crate::native::link_pg::tx::lease::GrantReq {
            expected_link_epoch: s.generation,
            ..next.clone()
        },
        Unavailable::Node,
    );
    rig.link(|l| l.ack_key(&s2, 1)).unwrap();
    // Disconnecting an obsolete session must not clear the current connection's guard.
    rig.link(|l| l.disconnect(&s));
    live(rig, &next);

    // Disconnecting the live connection refuses a queued grant carrying its persisted generation.
    seed_character(rig, "carol", "Cal", 37, 2);
    bind(rig, "carol");
    let mut queued = grant_req("a", g2, "carol", "Cal", 3);
    queued.expected_link_epoch = s2.generation;
    queued.key_id = 1;
    rig.link(|l| l.disconnect(&s2));
    refused(rig, &queued, Unavailable::Node);

    // Reconnecting via R1 restores the live guard at the new generation; hub restart clears it again.
    let inc = meta(rig).incarnation;
    let w = welcome(rig, &hello_req("a", 1, 2, 41, s2.generation, inc));
    let s3 = crate::native::link_pg::tx::Session {
        generation: w.generation,
        ..s2.clone()
    };
    queued.expected_link_epoch = s3.generation;
    rig.restart(None).unwrap();
    // Persisted boot, open game, acked key and generation all survived restart,
    // yet no grant is allowed until the node reconnects on the new hub process.
    refused(rig, &queued, Unavailable::Node);
    let w2 = welcome(rig, &hello_req("a", 1, 2, 42, s3.generation, inc));
    queued.expected_link_epoch = w2.generation;
    assert!(matches!(
        rig.link(|l| l.grant(&queued)).unwrap(),
        GrantOutcome::Granted { .. }
    ));
}

fn heartbeat_receipt_recovery_still_enforces_attachment_sentinel<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let seated = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    let final_seat = seat_save(rig, &seated, 1, 9, true);
    let grp = group(g, 1, 1, ZERO_ID, 0x77, inc, vec![final_seat]);
    assert!(matches!(
        rig.link(|l| l.save(&s, &grp)).unwrap(),
        crate::native::link_pg::tx::save::SaveOutcome::Committed(_)
    ));
    // §R5.5: reporting attached_mgen=0 or a mismatched value on pending_final is LPRO,
    // even when final_group_id matches the committed final.
    for bad_mgen in [0, 2] {
        let mut entry = hb(&seated, Local::PendingFinal, bad_mgen);
        entry.final_group_id = [0x77; 16];
        let r = rig.link(|l| l.renew(&s, &beat(vec![entry])));
        assert!(
            matches!(r, Err(TxError::Refuse(Refusal::Lpro))),
            "mgen {bad_mgen}: {r:?}"
        );
    }
    // Reporting the stored non-zero attached_mgen still returns ReleasedByFinal.
    let mut ok = hb(&seated, Local::PendingFinal, 1);
    ok.final_group_id = [0x77; 16];
    let out = rig.link(|l| l.renew(&s, &beat(vec![ok]))).unwrap();
    assert_eq!(
        out.verdicts,
        vec![(seated.lease_id, HbVerdict::ReleasedByFinal)]
    );
}

fn taking_seats_get_the_hubs_state<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    bind(rig, "alice");
    let offer = grant(rig, &grant_req("a", g, "alice", "Iris", 1));
    let taking = |l: &Lease| beat(vec![hb(l, Local::Taking, 0)]);
    rig.link(|l| l.claim(&s, offer.lease_id, offer.lease_epoch, &[1; 16], &ATTEMPT))
        .unwrap();
    let out = rig.link(|l| l.renew(&s, &taking(&offer))).unwrap();
    assert_eq!(out.verdicts, vec![(offer.lease_id, HbVerdict::Admitting)]);
    // R2(i): the take committed but its reply was lost: the node learns it from the heartbeat.
    rig.link(|l| l.take(&s, offer.lease_id, offer.lease_epoch, &ATTEMPT, &USER, 1))
        .unwrap();
    let out = rig.link(|l| l.renew(&s, &taking(&offer))).unwrap();
    assert_eq!(
        out.verdicts,
        vec![(offer.lease_id, HbVerdict::TakeCommitted)]
    );
    // V-MGEN-0: a taking seat reports mgen 0, and the stored value stays NULL.
    assert_eq!(lease(rig, offer.lease_id).attached_mgen, None);
}

fn seats_missing_from_two_heartbeats_are_revoked<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let seated = seat(rig, &s, g, "alice", "Iris", 1);
    // Within the unlisted window a fresh take is never counted.
    let out = rig.link(|l| l.renew(&s, &beat(Vec::new()))).unwrap();
    assert!(out.unlisted_revoked.is_empty());
    assert_eq!(lease(rig, seated.lease_id).unlisted_beats, 0);
    rig.clock().advance(secs(5));
    let out = rig.link(|l| l.renew(&s, &beat(Vec::new()))).unwrap();
    assert!(out.unlisted_revoked.is_empty());
    assert_eq!(lease(rig, seated.lease_id).unlisted_beats, 1);
    // Listing it again resets the count.
    rig.link(|l| l.renew(&s, &beat(vec![hb(&seated, Local::Attached, 1)])))
        .unwrap();
    assert_eq!(lease(rig, seated.lease_id).unlisted_beats, 0);
    rig.link(|l| l.renew(&s, &beat(Vec::new()))).unwrap();
    let out = rig.link(|l| l.renew(&s, &beat(Vec::new()))).unwrap();
    assert_eq!(out.unlisted_revoked, vec![seated.lease_id]);
    assert_eq!(lease(rig, seated.lease_id).state, LeaseState::Revoked);
}

fn entitlements_are_stored_for_live_seats_only<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let seated = seat(rig, &s, g, "alice", "Iris", 1);
    let (id, epoch) = (seated.lease_id, seated.lease_epoch);
    assert_eq!(
        rig.link(|l| l.entitlements(&s, id, epoch, 9)).unwrap(),
        EntOutcome::Stored
    );
    assert_eq!(kv(rig, "realmd:entitlements:alice"), Some(b"9".to_vec()));
    assert_eq!(
        rig.link(|l| l.entitlements(&s, id, epoch + 1, 3)).unwrap(),
        EntOutcome::Lost
    );
    assert_eq!(
        rig.link(|l| l.entitlements(&s, id + 99, epoch, 3)).unwrap(),
        EntOutcome::Lost
    );
    let b = link_node(rig, "b", 2, 2, 2);
    assert_eq!(
        rig.link(|l| l.entitlements(&b, id, epoch, 3)).unwrap(),
        EntOutcome::Lost
    );
    rig.link(|l| l.abort_game(&s, g)).unwrap();
    assert_eq!(
        rig.link(|l| l.entitlements(&s, id, epoch, 3)).unwrap(),
        EntOutcome::Lost
    );
    assert_eq!(kv(rig, "realmd:entitlements:alice"), Some(b"9".to_vec()));
}

fn cancel<R: Rig>(rig: &mut R, lease: &Lease) -> bool {
    rig.link(|l| l.cancel_offer(lease.lease_id, lease.lease_epoch))
        .unwrap()
}

fn cancel_offer_ends_only_the_exact_unclaimed_offer<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    bind(rig, "alice");
    // Inside the startup window: a cancelled offer was never claimed, so it leaves no hold behind.
    let first = grant(rig, &grant_req("a", g, "alice", "Iris", 1));
    let (id, epoch) = (first.lease_id, first.lease_epoch);
    assert!(!rig.link(|l| l.cancel_offer(id, epoch + 1)).unwrap());
    assert!(!rig.link(|l| l.cancel_offer(id + 99, epoch)).unwrap());
    assert_eq!(lease(rig, id).state, LeaseState::Offered);
    assert!(cancel(rig, &first));
    let ended = lease(rig, id);
    assert_eq!(
        (ended.state, ended.end_reason),
        (LeaseState::Released, Some(2))
    );
    for scope in [first.char_scope(), first.stash_scope_key()] {
        let fence = rig.link(|l| l.read(|s| s.fence(&scope))).unwrap().unwrap();
        assert_eq!(fence.holder_lease, None);
        assert_eq!(fence.last_end_state, Some(EndState::Released));
        assert!(fence.hold_until <= meta(rig).auth_watermark);
    }
    assert!(!cancel(rig, &first), "a second cancel changes nothing");
    // The node can no longer claim what was cancelled.
    assert_eq!(
        rig.link(|l| l.claim(&s, id, epoch, &[1; 16], &ATTEMPT))
            .unwrap(),
        ClaimOutcome::Lost
    );
    // The scopes were free at once: a new offer needs no wait inside the startup window.
    let second = grant(rig, &grant_req("a", g, "alice", "Iris", 2));
    assert_eq!(second.state, LeaseState::Offered);
    assert!(cancel(rig, &second));
    // A superseded offer is another lease's business: its cancel is a no-op, and so is the successor's.
    after_startup(rig);
    let superseded = grant(rig, &grant_req("a", g, "alice", "Iris", 2));
    let third = grant(rig, &grant_req("a", g, "alice", "Iris", 2));
    assert_eq!(lease(rig, superseded.lease_id).state, LeaseState::Revoked);
    assert!(!cancel(rig, &superseded));
    assert_eq!(lease(rig, superseded.lease_id).state, LeaseState::Revoked);
    assert!(
        !rig.link(|l| l.cancel_offer(superseded.lease_id, third.lease_epoch))
            .unwrap()
    );
    assert_eq!(lease(rig, third.lease_id).state, LeaseState::Offered);
    // A claimed offer is the node's: cancelling it changes nothing, whether admitting or active.
    let nonce = [2u8; 16];
    rig.link(|l| l.claim(&s, third.lease_id, third.lease_epoch, &nonce, &ATTEMPT))
        .unwrap();
    assert!(!cancel(rig, &third));
    assert_eq!(lease(rig, third.lease_id).state, LeaseState::Admitting);
    rig.link(|l| l.take(&s, third.lease_id, third.lease_epoch, &ATTEMPT, &USER, 1))
        .unwrap();
    assert!(!cancel(rig, &third));
    assert_eq!(lease(rig, third.lease_id).state, LeaseState::Active);
    // An offer that already ran out is expired by its own path, not released.
    let s = link_node(rig, "b", 2, 2, 2);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "bob", "Rex", 37, 2);
    bind(rig, "bob");
    let late = grant(rig, &grant_req("b", g, "bob", "Rex", 3));
    rig.clock().advance(secs(31));
    assert!(!cancel(rig, &late));
    assert_eq!(lease(rig, late.lease_id).state, LeaseState::Offered);
}

fn a_character_only_grant_loads_the_character_without_the_stash<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "alice", "Iris", 37, 2);
    bind(rig, "alice");
    let req = ready(
        rig,
        &GrantReq {
            requires_stash: false,
            ..grant_req("a", g, "alice", "Iris", 1)
        },
    );
    let GrantOutcome::Granted { lease, load, .. } = rig.link(|l| l.grant(&req)).unwrap() else {
        panic!("grant refused")
    };
    assert!(!lease.requires_stash);
    assert_eq!(
        load,
        crate::native::Reply::Array(vec![
            crate::native::Reply::Bulk(b"37".to_vec()),
            crate::native::Reply::Bulk(image(b"Iris", 5)),
        ])
    );
    // The stash scope is still fenced: the character is the only thing the seat loads, not the only thing it guards.
    let fence = rig
        .link(|l| l.read(|s| s.fence(&lease.stash_scope_key())))
        .unwrap()
        .unwrap();
    assert_eq!(fence.holder_lease, Some(lease.lease_id));
}

scenarios!(
    grants_are_exclusive_and_the_same_connection_supersedes,
    grant_validates_its_request_and_the_node,
    a_hold_blocks_regrants_after_an_abnormal_end_in_the_startup_window,
    claim_and_take_are_idempotent_and_exact,
    identity_mismatch_revokes_and_accounts_may_share_an_identity,
    abort_ends_only_seats_that_never_attached,
    renew_answers_each_seat_by_the_stored_row,
    a_final_reported_without_an_attach_generation_is_a_violation,
    the_sentinel_rules_hold_even_after_the_seat_attached,
    duplicate_heartbeat_seats_are_a_protocol_violation,
    a_grant_needs_the_live_session_and_an_acknowledged_active_key,
    heartbeat_receipt_recovery_still_enforces_attachment_sentinel,
    taking_seats_get_the_hubs_state,
    seats_missing_from_two_heartbeats_are_revoked,
    entitlements_are_stored_for_live_seats_only,
    cancel_offer_ends_only_the_exact_unclaimed_offer,
    a_character_only_grant_loads_the_character_without_the_stash,
);
