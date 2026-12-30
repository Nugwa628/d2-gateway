// SPDX-License-Identifier: AGPL-3.0-or-later

//! Accounts and seats of 1.14d players, on both stores.

use std::time::Duration;

use super::rig::*;
use crate::native::{
    Reply,
    link_pg::{
        model::*,
        tx::{
            Local, Session,
            classic::*,
            hello::HeldVerdict,
            identity_ref,
            lease::{
                Busy, ClaimOutcome, DeviceTake, EntOutcome, GrantOutcome, GrantReq, HbSeat,
                HbVerdict, Heartbeat, TakeOutcome, Unavailable,
            },
            save::SaveOutcome,
        },
    },
};

const VERIFIER: [u8; 20] = [1; 20];

/// A 1.14d client that is signed in to `account`.
#[derive(Clone, Debug)]
pub(super) struct Player {
    pub account: String,
    pub identity: Id16,
    pub key: [u8; 32],
}

/// Registers the account if need be and signs in with the session key of `tag`.
pub(super) fn player<R: Rig>(rig: &mut R, account: &str, tag: u8) -> Player {
    register(rig, account);
    let identity = rig.link(|l| l.classic_sign_in(account)).unwrap();
    Player {
        account: account.to_owned(),
        identity: identity.expect("the account is banned"),
        key: [tag; 32],
    }
}

/// [`player`] on an account of the Battle.net identity [`USER`].
fn owner<R: Rig>(rig: &mut R, account: &str, tag: u8) -> Player {
    bind(rig, account);
    player(rig, account, tag)
}

pub(super) fn close<R: Rig>(rig: &mut R, account: &str) -> AccountEnded {
    rig.link(|l| l.account_close(account)).unwrap().unwrap()
}

pub(super) fn classic_req(node: &str, game: i64, who: &Player, name: &str, conn: i64) -> GrantReq {
    GrantReq {
        identity_ref: who.identity,
        ..grant_req(node, game, &who.account, name, conn)
    }
}

fn grant_classic<R: Rig>(rig: &mut R, req: &GrantReq, key: &[u8; 32]) -> GrantOutcome {
    let req = ready(rig, req);
    rig.link(|l| l.grant_classic(&req, key)).unwrap()
}

fn unavailable<R: Rig>(rig: &mut R, req: &GrantReq, key: &[u8; 32]) -> Unavailable {
    match grant_classic(rig, req, key) {
        GrantOutcome::Unavailable(why) => why,
        other => panic!("{other:?}"),
    }
}

pub(super) fn offered<R: Rig>(rig: &mut R, req: &GrantReq, key: &[u8; 32]) -> Lease {
    match grant_classic(rig, req, key) {
        GrantOutcome::Granted {
            lease, dev_menu, ..
        } => {
            assert!(!dev_menu, "a 1.14d seat never gets the dev menu");
            lease
        }
        other => panic!("grant failed: {other:?}"),
    }
}

pub(super) fn claim<R: Rig>(rig: &mut R, s: &Session, lease: &Lease, conn: u8) {
    assert_eq!(
        rig.link(|l| l.claim(s, lease.lease_id, lease.lease_epoch, &[conn; 16], &ATTEMPT))
            .unwrap(),
        ClaimOutcome::Admitting
    );
}

pub(super) fn take_req(lease: &Lease, who: &Player) -> DeviceTake {
    DeviceTake {
        lease_id: lease.lease_id,
        epoch: lease.lease_epoch,
        attempt_id: ATTEMPT,
        identity_ref: who.identity,
        device_key: who.key,
    }
}

fn take<R: Rig>(rig: &mut R, s: &Session, take: &DeviceTake) -> TakeOutcome {
    rig.link(|l| l.take_device(s, take, true)).unwrap()
}

/// An open game on an operator's node and a hero for the player.
pub(super) fn table<R: Rig>(rig: &mut R, who: &Player, name: &str) -> (Session, i64) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, &who.account, name, 37, 2);
    (s, g)
}

fn seated<R: Rig>(rig: &mut R, s: &Session, g: i64, who: &Player, name: &str) -> Lease {
    let offer = offered(rig, &classic_req(&s.node_id, g, who, name, 1), &who.key);
    claim(rig, s, &offer, 1);
    assert_eq!(take(rig, s, &take_req(&offer, who)), TakeOutcome::Active);
    lease(rig, offer.lease_id)
}

fn beat(seat: &Lease) -> Heartbeat {
    Heartbeat {
        games: Vec::new(),
        seats: vec![HbSeat {
            lease: seat.lease_id,
            epoch: seat.lease_epoch,
            local: Local::Attached,
            attached_mgen: 1,
            final_group_id: ZERO_ID,
        }],
    }
}

/// The password registration, as `CreateAccount2` runs it.
fn register<R: Rig>(rig: &mut R, account: &str) -> Reply {
    rig.link(|l| l.read(|s| register_in(s, account))).unwrap()
}

pub(super) fn register_in(
    s: &mut dyn crate::native::link_pg::store::LinkStore,
    account: &str,
) -> TxResult<Reply> {
    let cmd = [
        b"EVAL".to_vec(),
        include_bytes!("../../../realm/scripts/register.lua").to_vec(),
        b"2".to_vec(),
        format!("realmd:gateway:account:{account}").into_bytes(),
        format!("realmd:chars:{account}").into_bytes(),
        VERIFIER.to_vec(),
    ];
    s.kv(&crate::native::FenceToken::from_entitlements(), &cmd)?
        .map_err(TxError::Invalid)
}

// ---- identities, bans and closed accounts -----------------------------------

fn an_account_is_known_by_its_battle_net_identity_or_by_its_name<R: Rig>(rig: &mut R) {
    let frodo = player(rig, "frodo", 1);
    let by_name = d2_tickets::identity_ref_from_classic("frodo");
    assert_eq!(frodo.identity, by_name);
    assert_ne!(player(rig, "sam", 1).identity, by_name);
    // The D2R login of the same account gives it that identity, on 1.14d too.
    bind(rig, "frodo");
    assert_eq!(player(rig, "frodo", 1).identity, identity_ref(&USER));
    rig.link(|l| l.unbind("frodo")).unwrap();
    assert_eq!(player(rig, "frodo", 1).identity, by_name);
    // Neither sign-in left a binding or entitlements behind.
    assert_eq!(rig.link(|l| l.read(|s| s.binding("frodo"))).unwrap(), None);
    assert_eq!(kv(rig, "realmd:entitlements:frodo"), None);
}

fn a_banned_identity_neither_signs_in_nor_sits_down<R: Rig>(rig: &mut R) {
    let alice = owner(rig, "alice", 0x51);
    let frodo = player(rig, "frodo", 0x41);
    let (s, g) = table(rig, &alice, "Iris");
    seed_character(rig, "frodo", "Ring", 1, 1);
    let req = classic_req("a", g, &alice, "Iris", 1);
    let claimed = offered(rig, &req, &alice.key);
    claim(rig, &s, &claimed, 1);
    rig.link(|l| l.hub.ban(&USER));
    assert_eq!(rig.link(|l| l.classic_sign_in("alice")).unwrap(), None);
    // The seat that was on its way ends at the take.
    assert_eq!(
        take(rig, &s, &take_req(&claimed, &alice)),
        TakeOutcome::IdentityMismatch
    );
    assert_eq!(lease(rig, claimed.lease_id).state, LeaseState::Revoked);
    assert_eq!(unavailable(rig, &req, &alice.key), Unavailable::Account);
    let native = ready(rig, &grant_req("a", g, "alice", "Iris", 1));
    assert!(matches!(
        rig.link(|l| l.grant(&native)).unwrap(),
        GrantOutcome::Unavailable(Unavailable::Account)
    ));
    // Everybody else plays on.
    seated(rig, &s, g, &frodo, "Ring");
}

fn a_closed_account_is_closed_for_good<R: Rig>(rig: &mut R) {
    let before = dump(rig);
    assert_eq!(rig.link(|l| l.account_close("nobody")).unwrap(), None);
    assert_eq!(dump(rig), before);
    assert_eq!(kv(rig, "realmd:gateway:account:nobody"), None);

    let frodo = player(rig, "frodo", 0x41);
    let (_, g) = table(rig, &frodo, "Ring");
    let ended = AccountEnded {
        account_key: "frodo".into(),
        seats: Vec::new(),
        playing: 0,
    };
    for _ in 0..2 {
        assert_eq!(close(rig, "frodo"), ended);
        assert_eq!(
            kv(rig, "realmd:gateway:account:frodo").unwrap(),
            CLOSED_MARKER
        );
    }
    // The name stays taken, the hero stays stored, and nobody sits down with it.
    assert_eq!(register(rig, "frodo"), Reply::Int(0));
    assert!(kv(rig, "realmd:char:frodo:Ring").is_some());
    let req = classic_req("a", g, &frodo, "Ring", 1);
    assert_eq!(unavailable(rig, &req, &frodo.key), Unavailable::Account);
    bind(rig, "frodo");
    let native = ready(rig, &grant_req("a", g, "frodo", "Ring", 1));
    assert!(matches!(
        rig.link(|l| l.grant(&native)).unwrap(),
        GrantOutcome::Unavailable(Unavailable::Account)
    ));
}

// ---- seats ------------------------------------------------------------------

fn a_grant_checks_the_identity_in_its_own_transaction<R: Rig>(rig: &mut R) {
    let alice = owner(rig, "alice", 0x51);
    let frodo = player(rig, "frodo", 0x41);
    let (_, g) = table(rig, &alice, "Iris");
    seed_character(rig, "frodo", "Ring", 1, 1);
    rig.link(|l| l.dev_menu_grant("alice", None)).unwrap();
    let req = classic_req("a", g, &alice, "Iris", 1);
    // `ready` stages the ticket key on its first call.
    ready(rig, &req);
    let before = dump(rig);
    for forged in [
        GrantReq {
            identity_ref: frodo.identity,
            ..req.clone()
        },
        GrantReq {
            identity_ref: alice.identity,
            ..classic_req("a", g, &frodo, "Ring", 1)
        },
    ] {
        assert_eq!(unavailable(rig, &forged, &alice.key), Unavailable::Account);
    }
    assert_eq!(dump(rig), before);

    let seat = offered(rig, &req, &alice.key);
    assert!(seat.classic);
    assert_eq!(seat.device_key, Some(alice.key.to_vec()));
    assert_eq!(seat.identity_ref, alice.identity);
    assert_eq!(lease(rig, seat.lease_id), seat);
    rig.link(|l| l.cancel_offer(seat.lease_id, seat.lease_epoch))
        .unwrap();
    // The account lost its Battle.net identity after the sign-in: the player signs in again.
    rig.link(|l| l.unbind("alice")).unwrap();
    assert_eq!(unavailable(rig, &req, &alice.key), Unavailable::Account);
    bind(rig, "alice");
    // A native seat is what it always was, with its dev menu.
    let native_req = ready(rig, &grant_req("a", g, "alice", "Iris", 1));
    let GrantOutcome::Granted {
        lease: native,
        dev_menu,
        ..
    } = rig.link(|l| l.grant(&native_req)).unwrap()
    else {
        panic!("no native seat")
    };
    assert!(dev_menu && !native.classic && native.device_key.is_none());
}

fn a_player_without_battle_net_sits_on_a_community_node_too<R: Rig>(rig: &mut R) {
    let frodo = player(rig, "frodo", 0x41);
    let (enrolled, s) = link_community_node(rig, 0x31, 0x41, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "frodo", "Ring", 1, 1);
    let offer = offered(
        rig,
        &classic_req(&enrolled.node_id, g, &frodo, "Ring", 1),
        &frodo.key,
    );
    assert_eq!(offer.owner_node, enrolled.node_id);
}

fn a_seat_is_taken_with_its_own_key_only<R: Rig>(rig: &mut R) {
    let alice = owner(rig, "alice", 0x51);
    let frodo = player(rig, "frodo", 0x41);
    let (s, g) = table(rig, &alice, "Iris");
    let req = classic_req("a", g, &alice, "Iris", 1);
    let offer = |rig: &mut R| {
        rig.clock().advance(secs(130));
        let offer = offered(rig, &req, &alice.key);
        claim(rig, &s, &offer, 1);
        offer
    };
    let ended = |rig: &mut R, l: &Lease| {
        assert_eq!(lease(rig, l.lease_id).state, LeaseState::Revoked);
    };
    // The realm proof of the very owner does not take it.
    let a = offer(rig);
    let taken = rig.link(|l| l.take(&s, a.lease_id, a.lease_epoch, &ATTEMPT, &USER, 0xFF));
    assert_eq!(taken.unwrap(), TakeOutcome::IdentityMismatch);
    ended(rig, &a);
    // Another key, and another identity with the right key.
    let b = offer(rig);
    let other_key = DeviceTake {
        device_key: frodo.key,
        ..take_req(&b, &alice)
    };
    assert_eq!(take(rig, &s, &other_key), TakeOutcome::IdentityMismatch);
    ended(rig, &b);
    let c = offer(rig);
    let other_ref = DeviceTake {
        identity_ref: frodo.identity,
        ..take_req(&c, &alice)
    };
    assert_eq!(take(rig, &s, &other_ref), TakeOutcome::IdentityMismatch);
    ended(rig, &c);
    // The right one on a gateway that runs without the switch by now.
    let d = offer(rig);
    let taken = rig.link(|l| l.take_device(&s, &take_req(&d, &alice), false));
    assert_eq!(taken.unwrap(), TakeOutcome::IdentityMismatch);
    ended(rig, &d);
    // A wrong attempt is not this seat's node process: nothing ends.
    let e = offer(rig);
    let other_attempt = DeviceTake {
        attempt_id: [1; 16],
        ..take_req(&e, &alice)
    };
    assert_eq!(take(rig, &s, &other_attempt), TakeOutcome::Lost);
    assert_eq!(take(rig, &s, &take_req(&e, &alice)), TakeOutcome::Active);
    let active = lease(rig, e.lease_id);
    assert_eq!(active.state, LeaseState::Active);
    assert_eq!(active.taken_user_hash, None);
    assert!(active.taken_at.is_some());
    // The other kind of take leaves an active seat alone.
    let taken = rig.link(|l| l.take(&s, e.lease_id, e.lease_epoch, &ATTEMPT, &USER, 0xFF));
    assert_eq!(taken.unwrap(), TakeOutcome::Lost);
    assert_eq!(lease(rig, e.lease_id), active);
    // Entitlements of a node are not believed for it, and the lease goes on.
    let stored = rig.link(|l| l.entitlements(&s, e.lease_id, e.lease_epoch, 0xFF));
    assert_eq!(stored.unwrap(), EntOutcome::ClassicSeat);
    assert_eq!(kv(rig, "realmd:entitlements:alice"), None);
    assert_eq!(lease(rig, e.lease_id), active);
}

fn a_session_key_takes_no_native_seat<R: Rig>(rig: &mut R) {
    let alice = owner(rig, "alice", 0x51);
    let (s, g) = table(rig, &alice, "Iris");
    let offer = grant(rig, &grant_req("a", g, "alice", "Iris", 1));
    claim(rig, &s, &offer, 1);
    assert_eq!(
        take(rig, &s, &take_req(&offer, &alice)),
        TakeOutcome::IdentityMismatch
    );
    assert_eq!(lease(rig, offer.lease_id).state, LeaseState::Revoked);
}

fn a_closed_account_takes_nothing_but_a_repeat_is_answered<R: Rig>(rig: &mut R) {
    let frodo = player(rig, "frodo", 0x41);
    let (s, g) = table(rig, &frodo, "Ring");
    rig.clock().advance(secs(130));
    let offer = offered(rig, &classic_req("a", g, &frodo, "Ring", 1), &frodo.key);
    claim(rig, &s, &offer, 1);
    let ended = close(rig, "frodo");
    assert_eq!(ended.seats.len(), 1);
    assert_eq!(ended.seats[0].state, LeaseState::Admitting);
    assert_eq!(
        take(rig, &s, &take_req(&offer, &frodo)),
        TakeOutcome::IdentityMismatch
    );
    assert_eq!(lease(rig, offer.lease_id).state, LeaseState::Revoked);
    // Taken first and closed then: the lost answer comes again, from the row alone.
    let sam = player(rig, "sam", 0x42);
    seed_character(rig, "sam", "Rope", 1, 1);
    let seat = seated(rig, &s, g, &sam, "Rope");
    close(rig, "sam");
    for classic_seats in [true, false] {
        let again = rig.link(|l| l.take_device(&s, &take_req(&seat, &sam), classic_seats));
        assert_eq!(again.unwrap(), TakeOutcome::Active);
    }
    for wrong in [
        DeviceTake {
            device_key: frodo.key,
            ..take_req(&seat, &sam)
        },
        DeviceTake {
            identity_ref: [7; 16],
            ..take_req(&seat, &sam)
        },
    ] {
        assert_eq!(take(rig, &s, &wrong), TakeOutcome::Lost);
    }
    assert_eq!(lease(rig, seat.lease_id).state, LeaseState::Active);
}

/// Closing the account asks for the seat once and keeps every save.
fn closing_ends_a_seat_through_its_final_save<R: Rig>(rig: &mut R) {
    let frodo = player(rig, "frodo", 0x41);
    let (s, g) = table(rig, &frodo, "Ring");
    let seat = seated(rig, &s, g, &frodo, "Ring");
    assert!(rig.link(|l| l.seat_ends()).unwrap().is_empty());
    let ended = close(rig, "frodo");
    let stamped = lease(rig, seat.lease_id);
    assert_eq!(ended.seats, vec![stamped.clone()]);
    assert_eq!(
        stamped.seat_end_reason,
        Some(SeatEndReason::AccountClosed as i16)
    );
    // Closing it again does not move the time.
    rig.clock().advance(secs(10));
    assert_eq!(close(rig, "frodo").seats, vec![stamped.clone()]);
    let due = rig.link(|l| l.seat_ends()).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].reason, SeatEndReason::AccountClosed);
    assert_eq!(due[0].since, secs(10));
    // The seat still renews, and a reconnect of the node keeps it with the first time.
    let renewed = rig.link(|l| l.renew(&s, &beat(&seat))).unwrap();
    assert_eq!(renewed.verdicts, vec![(seat.lease_id, HbVerdict::Renewed)]);
    let mut hello = hello_req("a", 1, 1, 9, s.generation, meta(rig).incarnation);
    hello.held = vec![held(&seat, Local::Attached, 1)];
    let w = welcome(rig, &hello);
    assert_eq!(w.verdicts, vec![(seat.lease_id, HeldVerdict::Kept)]);
    rig.restart(None).unwrap();
    assert_eq!(lease(rig, seat.lease_id).seat_end_at, stamped.seat_end_at);
    let mut hello = hello_req("a", 1, 1, 10, w.generation, meta(rig).incarnation);
    hello.held = vec![held(&seat, Local::Attached, 1)];
    let w = welcome(rig, &hello);
    let s = Session {
        generation: w.generation,
        ..s
    };
    // The final save is taken and releases the seat.
    let inc = meta(rig).incarnation;
    let current = lease(rig, seat.lease_id);
    let last = seat_save(rig, &current, 1, 9, true);
    let saved = rig
        .link(|l| l.save(&s, &group(g, 1, 1, ZERO_ID, 0xF0, inc, vec![last])))
        .unwrap();
    assert!(matches!(saved, SaveOutcome::Committed(_)), "{saved:?}");
    assert_eq!(lease(rig, seat.lease_id).state, LeaseState::Released);
    assert!(rig.link(|l| l.seat_ends()).unwrap().is_empty());
}

fn a_hero_in_a_1_14d_seat_is_busy_for_every_client<R: Rig>(rig: &mut R) {
    let alice = owner(rig, "alice", 0x51);
    let (s, g) = table(rig, &alice, "Iris");
    seated(rig, &s, g, &alice, "Iris");
    let native = ready(rig, &grant_req("a", g, "alice", "Iris", 7));
    assert!(matches!(
        rig.link(|l| l.grant(&native)).unwrap(),
        GrantOutcome::Busy(Busy::CharacterBusy)
    ));
    assert!(matches!(
        grant_classic(rig, &classic_req("a", g, &alice, "Iris", 8), &[0x52; 32]),
        GrantOutcome::Busy(Busy::CharacterBusy)
    ));
}

fn closing_cancels_an_offer_nobody_claimed<R: Rig>(rig: &mut R) {
    let frodo = player(rig, "frodo", 0x41);
    let sam = player(rig, "sam", 0x42);
    let (_, g) = table(rig, &frodo, "Ring");
    seed_character(rig, "sam", "Rope", 1, 1);
    let offer = offered(rig, &classic_req("a", g, &frodo, "Ring", 1), &frodo.key);
    let other = offered(rig, &classic_req("a", g, &sam, "Rope", 2), &sam.key);
    let ended = close(rig, "frodo");
    // The hub still sends `SeatEnd` for it: a claim may be on its way.
    assert_eq!(ended.seats.len(), 1);
    assert_eq!(ended.seats[0].lease_id, offer.lease_id);
    assert_eq!(ended.seats[0].state, LeaseState::Released);
    assert!(ended.seats[0].seat_end_at.is_some());
    assert_eq!(lease(rig, offer.lease_id), ended.seats[0]);
    assert!(rig.link(|l| l.seat_ends()).unwrap().is_empty());
    assert_eq!(lease(rig, other.lease_id), other);
}

fn closing_lets_a_native_seat_play_on<R: Rig>(rig: &mut R) {
    let alice = owner(rig, "alice", 0x51);
    let (s, g) = table(rig, &alice, "Iris");
    let playing = seat(rig, &s, g, "alice", "Iris", 1);
    let ended = close(rig, "alice");
    assert_eq!((ended.seats.len(), ended.playing), (0, 1));
    assert_eq!(lease(rig, playing.lease_id), playing);
}

fn a_seat_is_taken_from_a_broken_node_after_the_limit<R: Rig>(rig: &mut R) {
    let frodo = player(rig, "frodo", 0x41);
    let (s, g) = table(rig, &frodo, "Ring");
    let seat = seated(rig, &s, g, &frodo, "Ring");
    let take_away = |rig: &mut R, up: u64| {
        rig.link(|l| l.seat_end_revoke(seat.lease_id, seat.lease_epoch, Some(secs(up))))
            .unwrap()
    };
    let pass = |rig: &mut R, mut left: u64| {
        while left > 0 {
            let step = left.min(20);
            rig.clock().advance(secs(step));
            rig.link(|l| l.renew(&s, &beat(&seat))).unwrap();
            left -= step;
        }
    };
    // Without a `SeatEnd` no time is long enough.
    pass(rig, 400);
    assert_eq!(take_away(rig, 400), None);
    close(rig, "frodo");
    pass(rig, 119);
    assert_eq!(take_away(rig, 400), None);
    pass(rig, 1);
    assert_eq!(take_away(rig, 29), None);
    let wrong_epoch = rig
        .link(|l| l.seat_end_revoke(seat.lease_id, seat.lease_epoch + 1, Some(secs(30))))
        .unwrap();
    assert_eq!(wrong_epoch, None);
    assert_eq!(lease(rig, seat.lease_id).state, LeaseState::Active);
    let gone = take_away(rig, 30).unwrap();
    assert_eq!(gone.state, LeaseState::Revoked);
    assert_eq!(take_away(rig, 30), None);
}

fn the_status_counts_what_an_older_gateway_would_not_know<R: Rig>(rig: &mut R) {
    let status = |rig: &mut R| rig.link(|l| l.classic_status()).unwrap();
    assert_eq!(status(rig), ClassicStatus::default());
    let frodo = player(rig, "frodo", 0x41);
    let (s, g) = table(rig, &frodo, "Ring");
    seated(rig, &s, g, &frodo, "Ring");
    // A native seat next to it does not count.
    seat(rig, &s, g, "bob", "Rook", 2);
    let counts = |leases, ending| ClassicStatus { leases, ending };
    assert_eq!(status(rig), counts(1, 0));
    close(rig, "frodo");
    assert_eq!(status(rig), counts(1, 1));
    rig.clock().advance(secs(24 * 3600));
    assert_eq!(status(rig), counts(0, 0));
}

scenarios!(
    an_account_is_known_by_its_battle_net_identity_or_by_its_name,
    a_banned_identity_neither_signs_in_nor_sits_down,
    a_closed_account_is_closed_for_good,
    a_grant_checks_the_identity_in_its_own_transaction,
    a_player_without_battle_net_sits_on_a_community_node_too,
    a_seat_is_taken_with_its_own_key_only,
    a_session_key_takes_no_native_seat,
    a_closed_account_takes_nothing_but_a_repeat_is_answered,
    closing_ends_a_seat_through_its_final_save,
    a_hero_in_a_1_14d_seat_is_busy_for_every_client,
    closing_cancels_an_offer_nobody_claimed,
    closing_lets_a_native_seat_play_on,
    a_seat_is_taken_from_a_broken_node_after_the_limit,
    the_status_counts_what_an_older_gateway_would_not_know,
);

#[test]
fn a_node_is_broken_after_120_seconds_with_a_link_or_after_300() {
    let ms = Duration::from_millis;
    for (since, up, want) in [
        (0, Some(1_000_000), false),
        (119_999, Some(1_000_000), false),
        (120_000, Some(29_999), false),
        (120_000, Some(30_000), true),
        (120_000, None, false),
        (299_999, Some(29_999), false),
        (299_999, None, false),
        (300_000, Some(0), true),
        (300_000, None, true),
    ] {
        assert_eq!(
            seat_end_overdue(ms(since), up.map(ms)),
            want,
            "{since} {up:?}"
        );
    }
}
