// SPDX-License-Identifier: AGPL-3.0-or-later

//! 1.14d seats on the node link (PRINCIPAL.md sections 7 and 9): the announcement, takes by a session key and the end of
//! one player's seat. Another player sits in the same game and loses nothing.

use d2_link::{
    SeatRecord,
    control::{ClassicSeatOffer, SeatEndReason, SeatOffer, SeatTakeDevice},
};
use d2_tickets::{Principal, SeatCapabilities, SeatGrant, SeatProofKind};

use super::*;
use crate::{
    native::link_pg::tx::{
        classic::{AccountEnded, CLOSED_MARKER},
        identity_ref,
    },
    realm::link::cli::ClassicCmd,
};

const PHONE: u8 = 0xD1;

fn ids(lease: &Lease) -> (u64, u64) {
    (
        u64::try_from(lease.lease_id).unwrap(),
        u64::try_from(lease.lease_epoch).unwrap(),
    )
}

fn claim(conn: &mut Conn, lease: &Lease, nonce: u8) {
    let (lease_id, lease_epoch) = ids(lease);
    let (flow, out) = conn.send(ControlFrame::SeatClaim {
        lease_id,
        lease_epoch,
        nonce: [nonce; 16],
        attempt_id: ATTEMPT,
    });
    assert_eq!(flow, Flow::Continue);
    assert!(
        matches!(
            &out[..],
            [ControlFrame::SeatClaimAck {
                verdict: SeatClaimVerdict::Admitting,
                ..
            }]
        ),
        "{out:?}"
    );
}

fn device_take(lease: &Lease, holder: &Player) -> SeatTakeDevice {
    let (lease_id, lease_epoch) = ids(lease);
    SeatTakeDevice {
        lease_id,
        lease_epoch,
        attempt_id: ATTEMPT,
        identity_ref: holder.identity,
        device_key: holder.key,
        negotiated_manifest: [0; 32],
    }
}

fn owner_take(lease: &Lease) -> ControlFrame {
    let (lease_id, lease_epoch) = ids(lease);
    ControlFrame::SeatTake {
        lease_id,
        lease_epoch,
        attempt_id: ATTEMPT,
        user_hash: USER,
        entitlements: 1,
        negotiated_manifest: [0; 32],
    }
}

fn verdict((flow, out): (Flow, Vec<ControlFrame>)) -> SeatTakeVerdict {
    assert_eq!(flow, Flow::Continue);
    let [ControlFrame::SeatTakeAck { verdict, .. }] = &out[..] else {
        panic!("one SeatTakeAck, not {out:?}")
    };
    *verdict
}

/// Names are unique in a realm.
fn hero_of(who: &Player) -> &'static str {
    if who.account == "alice" {
        "Phona"
    } else {
        "Iris"
    }
}

/// A node that takes 1.14d seats, one game on it and Bob, a D2R player, in that game.
struct Table {
    rig: Rig,
    node: Node,
    conn: Conn,
    game: i64,
    bob: Lease,
    beats: u64,
    /// The save groups so far.
    groups: u8,
    bob_saves: u64,
}

impl Table {
    fn new() -> Self {
        Self::on(Rig::classic())
    }

    fn on(rig: Rig) -> Self {
        let (node, conn) = up_classic(&rig, "node-a", 3, 0x11, 1);
        let game = open_game(&rig, &node, 1);
        let bob = seat(&rig, &node, game, "bob", "Ash", 9);
        conn.inbox.drain();
        Self {
            rig,
            node,
            conn,
            game,
            bob,
            beats: 0,
            groups: 0,
            bob_saves: 0,
        }
    }

    fn offer(&self, holder: &Player, conn: u8) -> Lease {
        classic_offer(
            &self.rig,
            &self.node,
            self.game,
            holder,
            hero_of(holder),
            conn,
        )
    }

    fn admitting(&mut self, holder: &Player, conn: u8) -> Lease {
        let lease = self.offer(holder, conn);
        claim(&mut self.conn, &lease, conn);
        lease
    }

    /// The holder's hero is in the game.
    fn seated(&mut self, holder: &Player, conn: u8) -> Lease {
        let lease = self.admitting(holder, conn);
        let take = ControlFrame::SeatTakeDevice(device_take(&lease, holder));
        assert_eq!(verdict(self.conn.send(take)), SeatTakeVerdict::Active);
        self.rig.lease(lease.lease_id)
    }

    /// The node keeps both seats alive for `secs` seconds, and the hub sweeps every second.
    fn run(&mut self, secs: u64, seats: &[&Lease]) -> Vec<(u64, ControlFrame)> {
        let mut heard = Vec::new();
        for second in 1..=secs {
            self.rig.secs(1);
            if second % 5 == 0 {
                self.beat(seats);
            }
            self.rig.hub.sweep().unwrap();
            heard.extend(self.heard().into_iter().map(|frame| (second, frame)));
        }
        heard
    }

    fn beat(&mut self, seats: &[&Lease]) {
        self.beats += 1;
        let attached = |lease: &&Lease| hb_seat(lease, LocalSeatState::Attached, 1, 0);
        let seats = seats.iter().map(attached).collect();
        let beat = heartbeat(self.beats, vec![(self.game, 1)], seats, 0x11);
        let (flow, out) = self.conn.send(beat);
        assert_eq!(flow, Flow::Continue);
        ack(&out);
    }

    fn heard(&self) -> Vec<ControlFrame> {
        frames(self.conn.inbox.drain())
    }

    fn close(&self, who: &Player) -> AccountEnded {
        let ended = self.rig.link(|l| l.account_close(&who.account)).unwrap();
        let ended = ended.expect("the account exists");
        self.rig.hub.end_account(&ended);
        ended
    }

    /// Save Bob at `level` and, in the same group, everybody else who is in the game: the lease, the level and whether
    /// it is the last save.
    fn save(&mut self, level: u8, others: &[(&Lease, u8, bool)]) {
        self.bob_saves += 1;
        let mut seats = vec![wire_seat(
            &self.rig,
            &self.bob,
            self.bob_saves,
            level,
            false,
        )];
        for (lease, level, last) in others {
            let next = u64::try_from(self.rig.lease(lease.lease_id).last_save_seq).unwrap() + 1;
            seats.push(wire_seat(&self.rig, lease, next, *level, *last));
        }
        let prev = match self.groups {
            0 => [0; 16],
            n => [n; 16],
        };
        self.groups += 1;
        let (seq, id) = (u64::from(self.groups), self.groups);
        let group = group_bytes(&self.rig, self.game, seq, prev, id, seats);
        self.conn.live().on_save_group(&group);
        let receipt = receipt(&self.heard());
        assert_eq!(receipt.outcome, WireOutcome::Committed, "{receipt:?}");
    }

    /// Bob is still in the running game, and what he does there is kept.
    fn bob_plays_on(&mut self, others: &[(&Lease, u8, bool)]) {
        let bob = self.rig.lease(self.bob.lease_id);
        assert_eq!((bob.state, bob.seat_end_at), (LeaseState::Active, None));
        self.save(42, others);
        assert_eq!(
            kv(&self.rig, "realmd:char:bob:Ash").unwrap(),
            image(b"Ash", 42)
        );
    }
}

fn seat_end(lease: &Lease, reason: SeatEndReason) -> ControlFrame {
    let (lease_id, lease_epoch) = ids(lease);
    ControlFrame::SeatEnd(ctl::SeatEnd {
        lease_id,
        lease_epoch,
        reason,
    })
}

fn revoked(lease: &Lease) -> ControlFrame {
    let (lease_id, lease_epoch) = ids(lease);
    ControlFrame::LeaseRevoked {
        lease_id,
        lease_epoch,
        reason: 0,
    }
}

fn seconds(heard: &[(u64, ControlFrame)], frame: &ControlFrame) -> Vec<u64> {
    let of_frame = |(second, heard): &(u64, ControlFrame)| (heard == frame).then_some(*second);
    heard.iter().filter_map(of_frame).collect()
}

// ---- the announcement ------------------------------------------------------------------------------------------------

#[test]
fn bit_15_of_a_hello_is_no_edition_and_counts_only_while_the_switch_is_on() {
    for on in [false, true] {
        let rig = Rig::with(HubConfig {
            supported_editions: 0b011,
            ..HubConfig::default()
        });
        let rig = if on {
            rig.switched_on(Default::default())
        } else {
            rig
        };
        rig.enroll("node-a", 3, 0x11);
        for (mask, welcomed) in [
            (0x8000, false),
            (0x8000 | 0b100, false),
            (0b100, false),
            (0x8000 | 0b110, true),
            (0xC000 | 0b110, true),
            (0x4000 | 0b110, true),
            (0b001, true),
        ] {
            let mut node = Node::new("node-a", 0x11, 1);
            node.editions = mask;
            rig.secs(11);
            if welcomed {
                let (_conn, _) = node.connect(&rig);
                let online = rig.hub.online_node("node-a").unwrap();
                assert_eq!(online.classic_seats, on && mask & 0x8000 != 0, "{mask:#x}");
                let class7 = on && mask & 0xC000 == 0xC000;
                assert_eq!(online.classic_class7, class7, "{mask:#x}");
            } else {
                let (flow, out) = node.open(&rig).send(node.hello(0, 9, 1, Vec::new()));
                assert_eq!(flow, Flow::Close(Close::Lref), "{mask:#x}");
                assert_eq!(refused(&out).code, code(Close::Lref));
            }
        }
    }
}

fn offer_of(lease: &Lease, holder: &Player) -> (ClassicSeatOffer, SeatRecord) {
    let (lease_id, lease_epoch) = ids(lease);
    let offer = SeatOffer {
        lease_id,
        lease_epoch,
        game_uid: u64::try_from(lease.game_uid).unwrap(),
        request_id: 1,
        offer_expires_hub_ms: 1,
        account_ref: d2_tickets::account_ref_from_key(&lease.account_key),
        identity_ref: holder.identity,
        account: lease.account_key.clone(),
        character: lease.character_name.clone(),
        edition: 3,
        mode_flags: 0,
        requires_stash: false,
        ticket_nonce_hash: [5; 32],
    };
    let grant = SeatGrant {
        principal: Principal::Classic,
        proof: SeatProofKind::SessionKey(holder.key),
        capabilities: SeatCapabilities::classic(0),
        entitlements: 0,
    };
    let record = SeatRecord {
        lease_id,
        lease_epoch,
        game_uid: offer.game_uid,
        char_rev: 1,
        char_sha256: sha256(&image(b"Iris", 5)),
        char_image: image(b"Iris", 5),
        stash: None,
    };
    (ClassicSeatOffer { offer, grant }, record)
}

#[test]
fn a_1_14d_offer_never_goes_to_a_node_that_did_not_announce_or_while_the_switch_is_off() {
    for (on, announcing) in [(false, true), (true, false), (true, true)] {
        let rig = if on { Rig::classic() } else { Rig::new() };
        let (node, conn) = if announcing {
            up_classic(&rig, "node-a", 3, 0x11, 1)
        } else {
            up(&rig, "node-a", 3, 0x11, 1)
        };
        let game = open_game(&rig, &node, 1);
        let holder = player(&rig, "frodo", PHONE);
        let lease = classic_offer(&rig, &node, game, &holder, "Iris", 1);
        conn.inbox.drain();
        let (offer, record) = offer_of(&lease, &holder);
        let sent = rig
            .hub
            .send_classic_offer("node-a", offer, record, Duration::from_millis(1));
        let out = frames(conn.inbox.drain());
        if on && announcing {
            assert_eq!(sent.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
            assert!(matches!(&out[..], [ControlFrame::ClassicSeatOffer(_)]));
        } else {
            assert_eq!(sent.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
            assert_eq!(out, []);
        }
    }
}

// ---- takes ---------------------------------------------------------------------------------------------------------

#[test]
fn a_session_key_takes_its_seat_and_a_repeated_take_is_answered_from_the_row() {
    let mut t = Table::new();
    let phone = owner(&t.rig, "alice", PHONE);
    let lease = t.seated(&phone, 1);
    assert_eq!(
        (lease.state, lease.taken_user_hash.clone()),
        (LeaseState::Active, None)
    );
    // The answer got lost, and meanwhile the account was closed: the node must not think that it lost the seat.
    t.close(&phone);
    t.heard();
    let again = ControlFrame::SeatTakeDevice(device_take(&lease, &phone));
    assert_eq!(verdict(t.conn.send(again)), SeatTakeVerdict::Active);
    t.bob_plays_on(&[]);
}

#[test]
fn every_forged_or_downgraded_take_ends_that_one_seat_and_nobody_elses() {
    type Forge = fn(&mut SeatTakeDevice);
    let forged: [(&str, Forge); 3] = [
        ("another key", |t| t.device_key = [0xEE; 32]),
        ("another identity", |t| t.identity_ref = [0xEE; 16]),
        // The owner's own identity, which a hostile node knows: right for the seat of a D2R client only.
        ("the owner's key material", |t| {
            t.device_key = USER;
            t.identity_ref = identity_ref(&USER);
        }),
    ];
    for (what, forge) in forged {
        let mut t = Table::new();
        let phone = player(&t.rig, "frodo", PHONE);
        let lease = t.admitting(&phone, 1);
        let mut take = device_take(&lease, &phone);
        forge(&mut take);
        let out = t.conn.send(ControlFrame::SeatTakeDevice(take));
        assert_eq!(verdict(out), SeatTakeVerdict::IdentityMismatch, "{what}");
        assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Revoked);
        // The seat is gone for the right take too.
        let right = ControlFrame::SeatTakeDevice(device_take(&lease, &phone));
        assert_eq!(verdict(t.conn.send(right)), SeatTakeVerdict::Lost, "{what}");
        assert_eq!(t.heard(), []);
        t.bob_plays_on(&[]);
    }

    // Today's take for a device seat, though the account is bound to that very identity.
    let mut t = Table::new();
    let phone = owner(&t.rig, "alice", PHONE);
    let lease = t.admitting(&phone, 1);
    let out = t.conn.send(owner_take(&lease));
    assert_eq!(verdict(out), SeatTakeVerdict::IdentityMismatch);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Revoked);
    assert_eq!(kv(&t.rig, "realmd:entitlements:alice").as_deref(), None);
    t.bob_plays_on(&[]);

    // The reverse: a session key for the seat of a D2R client.
    let mut t = Table::new();
    let phone = owner(&t.rig, "alice", PHONE);
    seed_character(&t.rig, "alice", "Phona");
    let session = t.node.session();
    let key_id = i16::from(t.rig.hub.active_signing_key().unwrap());
    t.rig.link(|l| l.ack_key(&session, key_id)).unwrap();
    let request = GrantReq {
        node_id: "node-a".into(),
        expected_link_epoch: session.generation,
        key_id,
        account: "alice".into(),
        character: "Phona".into(),
        stash_mode: MODE.into(),
        requires_stash: true,
        game_uid: t.game,
        offer_conn: Some(1),
        ticket_nonce_hash: sha256(&[1; 16]).to_vec(),
        identity_ref: phone.identity,
    };
    let GrantOutcome::Granted { lease, .. } = t.rig.link(|l| l.grant(&request)).unwrap() else {
        panic!("a native seat")
    };
    claim(&mut t.conn, &lease, 1);
    let out = t
        .conn
        .send(ControlFrame::SeatTakeDevice(device_take(&lease, &phone)));
    assert_eq!(verdict(out), SeatTakeVerdict::IdentityMismatch);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Revoked);
    t.bob_plays_on(&[]);
}

#[test]
fn a_take_of_a_closed_account_or_with_another_mod_build_gets_no_seat() {
    let mut t = Table::new();
    let phone = player(&t.rig, "frodo", PHONE);
    let lease = t.admitting(&phone, 1);
    t.close(&phone);
    assert_eq!(t.heard(), [seat_end(&lease, SeatEndReason::AccountClosed)]);
    let take = ControlFrame::SeatTakeDevice(device_take(&lease, &phone));
    assert_eq!(
        verdict(t.conn.send(take)),
        SeatTakeVerdict::IdentityMismatch
    );
    t.bob_plays_on(&[]);

    let rig = Rig::with(HubConfig {
        expected_manifest: Some([0; 32]),
        ..HubConfig::default()
    });
    let mut t = Table::on(rig.switched_on(Default::default()));
    let phone = player(&t.rig, "frodo", PHONE);
    let lease = t.admitting(&phone, 1);
    let take = SeatTakeDevice {
        negotiated_manifest: [8; 32],
        ..device_take(&lease, &phone)
    };
    let out = t.conn.send(ControlFrame::SeatTakeDevice(take));
    assert_eq!(verdict(out), SeatTakeVerdict::Lost);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Revoked);
    t.bob_plays_on(&[]);
}

#[test]
fn a_device_take_from_a_node_that_never_announced_is_a_protocol_error() {
    for rig in [Rig::new(), Rig::classic()] {
        let (node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
        let game = open_game(&rig, &node, 1);
        let holder = player(&rig, "frodo", PHONE);
        let lease = classic_offer(&rig, &node, game, &holder, "Iris", 1);
        conn.inbox.drain();
        claim(&mut conn, &lease, 1);
        let before = rig.lease(lease.lease_id);
        let take = ControlFrame::SeatTakeDevice(device_take(&lease, &holder));
        assert_eq!(conn.send(take), (Flow::Close(Close::Lpro), vec![]));
        assert_eq!(rig.lease(lease.lease_id), before);
    }
}

#[test]
fn without_the_switch_a_device_take_is_a_protocol_error_unless_the_node_holds_such_a_seat() {
    for which in ["a D2R seat", "another node's 1.14d seat", "no seat"] {
        let t = Table::on(Rig::new());
        let phone = player(&t.rig, "frodo", PHONE);
        let mut lease = t.bob.clone();
        let mut conn = t.conn;
        if which == "another node's 1.14d seat" {
            lease = classic_offer(&t.rig, &t.node, t.game, &phone, "Iris", 1);
            conn = up_classic(&t.rig, "node-b", 4, 0x22, 2).1;
        } else if which == "no seat" {
            lease.lease_id += 100;
        }
        conn.inbox.drain();
        let before = t.rig.dump();
        let take = ControlFrame::SeatTakeDevice(device_take(&lease, &phone));
        let said = conn.send(take);
        assert_eq!(said, (Flow::Close(Close::Lpro), vec![]), "{which}");
        assert_eq!(t.rig.dump(), before, "{which}");
    }
}

#[test]
fn a_node_can_report_entitlements_for_an_owners_proof_but_never_for_a_1_14d_seat() {
    let mut t = Table::new();
    let phone = owner(&t.rig, "alice", PHONE);
    let guest = player(&t.rig, "frodo", 0xD2);
    t.rig.seed("realmd:entitlements:alice", b"1".to_vec());
    let entitlements = |lease: &Lease| {
        let (lease_id, lease_epoch) = ids(lease);
        ControlFrame::Entitlements {
            lease_id,
            lease_epoch,
            bits: 7,
        }
    };
    for (conn, holder, stored) in [(1, phone, Some(&b"1"[..])), (2, guest, None)] {
        let account = holder.account.clone();
        let lease = t.seated(&holder, conn);
        assert_eq!(t.conn.send(entitlements(&lease)), (Flow::Continue, vec![]));
        let kept = kv(&t.rig, &format!("realmd:entitlements:{account}"));
        assert_eq!(kept.as_deref(), stored, "{account}");
        assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Active);
    }
    let bob = t.bob.clone();
    assert_eq!(t.conn.send(entitlements(&bob)).0, Flow::Continue);
    let stored = kv(&t.rig, "realmd:entitlements:bob");
    assert_eq!(stored.as_deref(), Some(&b"7"[..]));
}

#[test]
fn a_banned_player_who_is_on_the_way_in_gets_no_seat() {
    let mut t = Table::new();
    let phone = owner(&t.rig, "alice", PHONE);
    let lease = t.admitting(&phone, 1);
    t.rig.link(|l| l.hub.ban(&USER));
    let take = ControlFrame::SeatTakeDevice(device_take(&lease, &phone));
    let out = t.conn.send(take);
    assert_eq!(verdict(out), SeatTakeVerdict::IdentityMismatch);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Revoked);
}

// ---- the end of a seat -----------------------------------------------------------------------------------------------

#[test]
fn a_closing_asks_for_one_player_again_and_again_until_the_final_save_releases_the_seat() {
    let mut t = Table::new();
    let phone = player(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    assert_eq!(t.run(5, &[&lease, &bob]), []);
    assert_eq!(t.close(&phone).seats.len(), 1);
    let end = seat_end(&lease, SeatEndReason::AccountClosed);
    // At once, without waiting for a sweep.
    assert_eq!(t.heard(), std::slice::from_ref(&end));
    let heard = t.run(35, &[&lease, &bob]);
    assert_eq!(seconds(&heard, &end), [10, 20, 30]);
    assert_eq!(heard.len(), 3, "nothing but SeatEnd: {heard:?}");
    // The node lets the player go as if the connection had closed. The progress is kept.
    t.save(41, &[(&lease, 23, true)]);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Released);
    assert_eq!(
        kv(&t.rig, "realmd:char:frodo:Iris").unwrap(),
        image(b"Iris", 23)
    );
    assert_eq!(t.run(400, &[&bob]), []);
    t.bob_plays_on(&[]);
}

#[test]
fn only_a_node_that_keeps_the_seat_for_two_minutes_loses_it_and_only_that_seat() {
    let mut t = Table::new();
    let phone = player(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    t.close(&phone);
    t.heard();
    let heard = t.run(119, &[&lease, &bob]);
    let end = seat_end(&lease, SeatEndReason::AccountClosed);
    assert_eq!(seconds(&heard, &end).len(), heard.len(), "{heard:?}");
    assert_eq!(t.run(1, &[]), [(1, revoked(&lease))]);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Revoked);
    assert_eq!(t.run(30, &[&bob]), []);
    t.bob_plays_on(&[]);
}

/// The node comes back on a new link of the same boot with both seats.
fn relink(t: &mut Table, lease: &Lease) {
    relink_as(t, lease, held_lease(lease, LocalSeatState::Attached, 1, 0));
}

/// The node comes back to the hub with Bob's seat and `held`, and both live on.
fn relink_as(t: &mut Table, lease: &Lease, held: ctl::HeldLease) {
    let held = vec![held, held_lease(&t.bob, LocalSeatState::Attached, 1, 0)];
    t.node.nonce = t.node.nonce.wrapping_add(1);
    let mut conn = t.node.open(&t.rig);
    let hello = t.node.hello(t.node.generation, t.node.nonce, 1, held);
    let (flow, out) = conn.send(hello);
    assert_eq!(flow, Flow::Continue);
    let welcome = welcome(&out);
    for lease in [lease, &t.bob] {
        let told = |v: &&ctl::WelcomeVerdict| v.lease_id == ids(lease).0;
        let verdict = welcome.verdicts.iter().find(told).unwrap().verdict;
        assert_ne!(verdict, WelcomeVerdictKind::Lost);
    }
    t.node.generation = welcome.gen_;
    t.conn = conn;
}

// ---- the switch goes off while a seat lives -------------------------------------------------------------------------

impl Table {
    /// The gateway is away for ten seconds and comes back without the switch; then its node finds it again.
    fn switch_off(mut self, lease: &Lease, local: LocalSeatState) -> Self {
        drop(self.conn);
        self.rig = self.rig.restarted_without_the_switch();
        self.conn = self.node.open(&self.rig);
        self.rig.secs(10);
        let attached = u64::from(local == LocalSeatState::Attached);
        relink_as(&mut self, lease, held_lease(lease, local, attached, 0));
        assert!(!self.rig.hub.online_node("node-a").unwrap().classic_seats);
        self
    }

    /// The hero left with a final save of `level`: it is stored, and the next game with the hero starts at once.
    fn hero_is_free(&self, holder: &Player, lease: &Lease, level: u8) {
        assert_eq!(self.rig.lease(lease.lease_id).state, LeaseState::Released);
        let (account, name) = (&holder.account, hero_of(holder));
        assert_eq!(
            kv(&self.rig, &format!("realmd:char:{account}:{name}")).unwrap(),
            image(name.as_bytes(), level)
        );
        let session = self.node.session();
        let key = i16::from(self.rig.hub.active_signing_key().unwrap());
        self.rig.link(|l| l.ack_key(&session, key)).unwrap();
        let request = GrantReq {
            node_id: "node-a".into(),
            expected_link_epoch: session.generation,
            key_id: key,
            account: account.clone(),
            character: name.into(),
            stash_mode: MODE.into(),
            requires_stash: true,
            game_uid: self.game,
            offer_conn: Some(77),
            ticket_nonce_hash: sha256(&[77; 16]).to_vec(),
            identity_ref: holder.identity,
        };
        let granted = if holder.account == "alice" {
            // The owner goes on with the same hero on the PC.
            self.rig.link(|l| l.grant(&request))
        } else {
            self.rig.link(|l| l.grant_classic(&request, &holder.key))
        }
        .unwrap();
        assert!(
            matches!(granted, GrantOutcome::Granted { .. }),
            "{granted:?}"
        );
    }
}

fn guests() -> [fn(&Rig) -> Player; 2] {
    [
        |rig| player(rig, "frodo", PHONE),
        |rig| owner(rig, "alice", PHONE),
    ]
}

#[test]
fn a_seat_is_played_to_its_end_after_a_restart_without_the_switch() {
    for guest in guests() {
        let mut t = Table::new();
        let phone = guest(&t.rig);
        let lease = t.seated(&phone, 1);
        let bob = t.bob.clone();
        t.run(10, &[&lease, &bob]);
        t.save(20, &[(&lease, 20, false)]);

        t = t.switch_off(&lease, LocalSeatState::Attached);
        // Five times the life of a lease that nobody renews, and past the hold after a start.
        assert_eq!(t.run(150, &[&lease, &bob]), []);
        let now = t.rig.lease(lease.lease_id);
        assert_eq!((now.state, now.seat_end_at), (LeaseState::Active, None));
        t.save(21, &[(&lease, 21, false)]);
        // A take whose answer got lost.
        let again = ControlFrame::SeatTakeDevice(device_take(&lease, &phone));
        assert_eq!(verdict(t.conn.send(again)), SeatTakeVerdict::Active);
        // Nobody new gets in.
        let (offer, record) = offer_of(&lease, &phone);
        let sent = t
            .rig
            .hub
            .send_classic_offer("node-a", offer, record, Duration::from_millis(1));
        assert_eq!(sent.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
        assert_eq!(t.heard(), []);

        t.save(22, &[(&lease, 22, true)]);
        t.hero_is_free(&phone, &lease, 22);
        t.bob_plays_on(&[]);
    }
}

#[test]
fn a_hero_can_leave_right_after_a_restart_without_the_switch() {
    for guest in guests() {
        let mut t = Table::new();
        let phone = guest(&t.rig);
        let lease = t.seated(&phone, 1);
        t.run(5, &[&lease, &t.bob.clone()]);
        t = t.switch_off(&lease, LocalSeatState::Attached);
        t.save(30, &[(&lease, 30, true)]);
        t.hero_is_free(&phone, &lease, 30);
        t.bob_plays_on(&[]);
    }
}

#[test]
fn the_seat_of_a_closed_account_is_still_asked_to_leave_after_a_restart_without_the_switch() {
    for guest in guests() {
        let mut t = Table::new();
        let phone = guest(&t.rig);
        let lease = t.seated(&phone, 1);
        let bob = t.bob.clone();
        t.run(10, &[&lease, &bob]);
        t.close(&phone);
        let first = t.rig.lease(lease.lease_id).seat_end_at;
        assert!(first.is_some());
        t.run(15, &[&lease, &bob]);

        t = t.switch_off(&lease, LocalSeatState::Attached);
        let end = seat_end(&lease, SeatEndReason::AccountClosed);
        let heard = t.run(25, &[&lease, &bob]);
        assert_eq!(heard, [1, 11, 21].map(|at| (at, end.clone())));
        assert_eq!(t.rig.lease(lease.lease_id).seat_end_at, first);
        // Its saves are taken until it left.
        t.save(23, &[(&lease, 23, false)]);
        t.save(24, &[(&lease, 24, true)]);
        let row = t.rig.lease(lease.lease_id);
        assert_eq!(row.state, LeaseState::Released);
        let hero = format!("realmd:char:{}:{}", phone.account, hero_of(&phone));
        let name = hero_of(&phone).as_bytes();
        assert_eq!(kv(&t.rig, &hero).unwrap(), image(name, 24));
        assert_eq!(t.run(20, &[&bob]), []);
        t.bob_plays_on(&[]);
    }
}

#[test]
fn an_account_can_be_closed_while_the_switch_is_off() {
    let mut t = Table::new();
    let phone = player(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    t.run(5, &[&lease, &bob]);
    t = t.switch_off(&lease, LocalSeatState::Attached);
    t.close(&phone);
    assert_eq!(t.heard(), [seat_end(&lease, SeatEndReason::AccountClosed)]);
    t.save(25, &[(&lease, 25, true)]);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Released);
    t.bob_plays_on(&[]);
}

#[test]
fn a_node_that_keeps_such_a_seat_loses_it_by_the_same_rule_without_the_switch() {
    let mut t = Table::new();
    let phone = player(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    t.close(&phone);
    t.run(100, &[&lease, &bob]);
    t = t.switch_off(&lease, LocalSeatState::Attached);
    // 110 seconds are over; the new link still has its thirty.
    let heard = t.run(29, &[&lease, &bob]);
    assert_eq!(seconds(&heard, &revoked(&lease)), [0; 0]);
    let heard = t.run(1, &[&lease, &bob]);
    assert_eq!(seconds(&heard, &revoked(&lease)), [1]);
}

#[test]
fn a_player_on_the_way_in_is_refused_alone_when_the_switch_went_off() {
    for guest in guests() {
        let mut t = Table::new();
        let phone = guest(&t.rig);
        t.run(5, &[&t.bob.clone()]);
        let lease = t.admitting(&phone, 1);
        t = t.switch_off(&lease, LocalSeatState::Admitting);
        let take = ControlFrame::SeatTakeDevice(device_take(&lease, &phone));
        assert_eq!(
            verdict(t.conn.send(take.clone())),
            SeatTakeVerdict::IdentityMismatch
        );
        assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Revoked);
        assert_eq!(verdict(t.conn.send(take)), SeatTakeVerdict::Lost);
        assert_eq!(t.heard(), []);
        t.bob_plays_on(&[]);
    }
}

#[test]
fn a_node_that_was_away_gets_thirty_seconds_and_the_first_time_never_starts_again() {
    let mut t = Table::new();
    let phone = player(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    t.close(&phone);
    t.run(110, &[&lease, &bob]);
    relink(&mut t, &lease);
    let heard = t.run(29, &[&lease, &bob]);
    let end = seat_end(&lease, SeatEndReason::AccountClosed);
    let told = seconds(&heard, &end);
    assert!(told[0] <= 10, "the new link hears of it: {told:?}");
    assert_eq!(told.len(), heard.len(), "no LeaseRevoked yet: {heard:?}");
    assert_eq!(t.run(1, &[]), [(1, revoked(&lease))]);
    t.bob_plays_on(&[]);

    // A node that keeps coming back still has to let go after 300 seconds.
    let mut t = Table::new();
    let phone = player(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    t.close(&phone);
    for _ in 0..14 {
        let heard = t.run(20, &[&lease, &bob]);
        assert_eq!(seconds(&heard, &revoked(&lease)), [0; 0]);
        relink(&mut t, &lease);
    }
    let heard = t.run(20, &[&lease, &bob]);
    assert_eq!(seconds(&heard, &revoked(&lease)), [20]);
    t.bob_plays_on(&[]);
}

#[test]
fn an_offer_nobody_claimed_is_cancelled_and_the_node_hears_of_it_too() {
    let mut t = Table::new();
    let phone = player(&t.rig, "frodo", PHONE);
    let lease = t.offer(&phone, 1);
    t.heard();
    t.close(&phone);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Released);
    // A claim may be on its way.
    assert_eq!(t.heard(), [seat_end(&lease, SeatEndReason::AccountClosed)]);
    t.bob_plays_on(&[]);
}

#[test]
fn a_link_without_the_announcement_never_hears_of_a_seat_end() {
    let mut t = Table::new();
    let phone = player(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    // The node came back with its switch off.
    t.node.editions = 0b111;
    relink(&mut t, &lease);
    t.close(&phone);
    assert_eq!(t.heard(), []);
    assert_eq!(t.run(30, &[&lease, &bob]), []);
    t.bob_plays_on(&[(&lease, 6, false)]);
}

// ---- off equals today ------------------------------------------------------------------------------------------------

/// Every frame today's node sends, and everything it gets back, byte for byte, and what the store holds then.
fn transcript(on: bool, announcing: bool) -> (Vec<String>, String) {
    let rig = if on { Rig::classic() } else { Rig::new() };
    let mut said = Vec::new();
    rig.enroll("node-a", 3, 0x11);
    let mut node = Node::new("node-a", 0x11, 1);
    if announcing {
        node = node.announcing();
    }
    let mut conn = node.open(&rig);
    let mut send = |conn: &mut Conn, frame: ControlFrame| {
        let flow = conn.handler.on_frame(frame);
        let out: Vec<_> = conn
            .inbox
            .drain()
            .into_iter()
            .map(|out| match out {
                Outbound::Frame(frame) => format!("{:02x?}", frame.encode().unwrap()),
                Outbound::Offer { frame, record } => {
                    format!("{:02x?} {record:02x?}", frame.encode().unwrap())
                }
                other => format!("{other:?}"),
            })
            .collect();
        said.push(format!("{flow:?} {out:?}"));
    };
    let hello = node.hello(0, 2, 1, Vec::new());
    send(&mut conn, hello);
    let online = rig.hub.online_node("node-a").unwrap();
    node.generation = u64::try_from(online.generation).unwrap();
    node.incarnation = rig.incarnation();
    rig.secs(11);
    send(&mut conn, ControlFrame::GamesSnapshot { games: vec![] });
    let game = open_game(&rig, &node, 1);
    // The bytes of a real signing key differ from run to run.
    rig.link(|l| l.key_stage(1, &[7; 32])).unwrap();
    rig.link(|l| l.key_activate(1)).unwrap();
    send(&mut conn, ControlFrame::KeysAck { active_key_id: 1 });
    let granted = |conn: u8, account: &str, name: &str| {
        seed_character(&rig, account, name);
        rig.link(|l| l.bind(account, USER)).unwrap();
        let req = GrantReq {
            node_id: "node-a".into(),
            expected_link_epoch: node.session().generation,
            key_id: 1,
            account: account.into(),
            character: name.into(),
            stash_mode: MODE.into(),
            requires_stash: true,
            game_uid: game,
            offer_conn: Some(i64::from(conn)),
            ticket_nonce_hash: sha256(&[conn; 16]).to_vec(),
            identity_ref: identity_ref(&USER),
        };
        match rig.link(|l| l.grant(&req)).unwrap() {
            GrantOutcome::Granted { lease, .. } => lease,
            other => panic!("grant refused: {other:?}"),
        }
    };
    let take = |lease: &Lease, user_hash| {
        let (lease_id, lease_epoch) = ids(lease);
        ControlFrame::SeatTake {
            lease_id,
            lease_epoch,
            attempt_id: ATTEMPT,
            user_hash,
            entitlements: 3,
            negotiated_manifest: [0; 32],
        }
    };
    for (n, account, name, user) in [(1, "alice", "Iris", [0xEE; 32]), (2, "bob", "Ash", USER)] {
        let lease = granted(n, account, name);
        let (lease_id, lease_epoch) = ids(&lease);
        send(
            &mut conn,
            ControlFrame::SeatClaim {
                lease_id,
                lease_epoch,
                nonce: [n; 16],
                attempt_id: ATTEMPT,
            },
        );
        send(&mut conn, take(&lease, user));
        send(
            &mut conn,
            ControlFrame::Entitlements {
                lease_id,
                lease_epoch,
                bits: 5,
            },
        );
        let seats = vec![hb_seat(&lease, LocalSeatState::Attached, 1, 0)];
        send(
            &mut conn,
            heartbeat(u64::from(n), vec![(game, 1)], seats, 0x11),
        );
        send(
            &mut conn,
            ControlFrame::SeatAbort {
                lease_id,
                lease_epoch,
                attempt_id: ATTEMPT,
                reason: 0,
            },
        );
    }
    rig.secs(31);
    rig.hub.sweep().unwrap();
    let uid = u64::try_from(game).unwrap();
    send(&mut conn, ControlFrame::GameClosed { game_uid: uid });
    let holder = Player {
        account: "alice".into(),
        identity: identity_ref(&USER),
        key: [PHONE; 32],
    };
    let take = device_take(&rig.lease(1), &holder);
    send(&mut conn, ControlFrame::SeatTakeDevice(take));
    (said, rig.dump())
}

#[test]
fn a_gateway_without_the_switch_answers_every_node_as_it_does_today() {
    let today = transcript(false, false);
    assert!(today.0.last().unwrap().contains("Lpro"), "{:?}", today.0);
    assert_eq!(transcript(false, true), today, "a node that announces");
    // An old node notices nothing of a gateway that has it on.
    assert_eq!(transcript(true, false), today, "an old node");
}

// ---- the operator ------------------------------------------------------------------------------------------------------

fn classic_job(args: &[&str]) -> Result<ClassicCmd, String> {
    match job(args).map_err(|error| error.to_string())?.cmd {
        AdminCmd::Live(LiveCmd::Classic(cmd)) => Ok(cmd),
        other => Err(format!("{other:?}")),
    }
}

fn every_command() -> Vec<ClassicCmd> {
    let account = || "alice".to_owned();
    vec![
        ClassicCmd::AccountClose { account: account() },
        ClassicCmd::AccountUnbind { account: account() },
        ClassicCmd::Status,
    ]
}

#[test]
fn the_commands_for_1_14d_players_parse_and_bad_ones_are_refused() {
    assert!(cli::is_admin(Some(&"classic".into())));
    let every: Vec<_> = [
        &["account", "close", "--account", " Alice "][..],
        &["classic", "status"],
    ]
    .into_iter()
    .map(|args| classic_job(args).unwrap())
    .collect();
    let mut expected = every_command();
    // `account unbind` keeps the form it always had; a running gateway gets it as this one.
    expected.retain(|cmd| !matches!(cmd, ClassicCmd::AccountUnbind { .. }));
    assert_eq!(every, expected);
    for bad in [
        &["account", "close"][..],
        &["account", "close", "--account", "a b"],
        &["classic", "on"],
        &["invite", "create", "--issuer", "n"],
        &["device", "list"],
    ] {
        assert!(classic_job(bad).is_err(), "{bad:?}");
    }
    for gone in ["invite", "device"] {
        assert!(!cli::is_admin(Some(&gone.into())), "{gone}");
    }
}

#[test]
fn the_flags_of_the_invited_version_are_gone() {
    for flag in ["--classic-invited-edition3", "--classic-owner-proof-days"] {
        let mut value = || Ok("1".into());
        let known = cli::LinkArgs::default().flag(flag, &mut value).unwrap();
        assert!(!known, "{flag}");
    }
}

#[test]
fn the_flags_need_link_mode_and_the_setting_does_nothing_without_the_switch() {
    assert!(parse_link(&["--classic-seats"], true).is_err());
    assert!(parse_link(&["--realm-proof-bans", "bans"], true).is_err());
    // The setting alone is no reason to refuse a start: taking out one flag turns all of it off.
    let off = ["--classic-edition3", "off"];
    assert!(parse_link(&off, true).unwrap().is_none());
    #[cfg(feature = "quic")]
    {
        let base = [
            "--link-bind",
            "127.0.0.1:6114",
            "--link-journal-dir",
            "j",
            "--link-journal-mirror",
            "m",
            "--manifest-sha256",
            MANIFEST,
        ];
        let serve = |more: &[&str]| {
            let args = [&base, more].concat();
            parse_link(&args, true).map(|serve| serve.unwrap())
        };
        let classic = |more: &[&str]| serve(more).map(|serve| serve.classic);
        assert_eq!(classic(&[]).unwrap(), None);
        assert_eq!(classic(&off).unwrap(), None);
        let policy = |more: &[&str]| classic(more).unwrap().unwrap();
        assert!(policy(&["--classic-seats"]).edition3);
        assert!(policy(&["--classic-seats", "--classic-edition3", "on"]).edition3);
        assert!(!policy(&["--classic-seats", "--classic-edition3", "off"]).edition3);
        assert_eq!(serve(&[]).unwrap().realm_proof_bans, None);
        assert_eq!(
            serve(&["--realm-proof-bans", "bans"])
                .unwrap()
                .realm_proof_bans,
            Some("bans".into())
        );
        for bad in [
            &["--classic-seats", "--classic-seats"][..],
            &["--classic-edition3", "yes"],
            &["--classic-edition3", "on", "--classic-edition3", "on"],
            &["--realm-proof-bans"],
        ] {
            assert!(classic(bad).is_err(), "{bad:?}");
        }
    }
}

fn run(rig: &Rig, cmd: &ClassicCmd) -> Result<String, String> {
    rig.link(|l| cmd.run(l)).unwrap().map(|done| done.message)
}

#[test]
fn closing_an_account_says_what_it_reached() {
    let mut t = Table::new();
    let guest = player(&t.rig, "frodo", PHONE);
    t.seated(&guest, 1);
    let close = |account: &str| {
        let account = account.to_owned();
        run(&t.rig, &ClassicCmd::AccountClose { account })
    };
    assert_eq!(
        close("nobody").unwrap_err(),
        "nothing was changed: there is no account nobody"
    );
    let said = close("frodo").unwrap();
    assert!(said.contains("1 1.14d seat(s) told to end"), "{said}");
    assert!(!said.contains("D2R"), "{said}");
    register(&t.rig, "bob");
    let said = close("bob").unwrap();
    assert!(said.contains("0 1.14d seat(s) told to end"), "{said}");
    assert!(said.contains("1 D2R seat(s) play on"), "{said}");
}

#[test]
fn the_status_says_when_an_older_gateway_may_take_over() {
    let mut t = Table::new();
    let status = |t: &Table| run(&t.rig, &ClassicCmd::Status).unwrap();
    assert!(status(&t).contains("an older gateway may take over"));
    let phone = player(&t.rig, "frodo", PHONE);
    t.seated(&phone, 1);
    t.close(&phone);
    let said = status(&t);
    assert!(
        said.contains("live 1.14d seats: 1 (1 told to end)"),
        "{said}"
    );
    assert!(!said.contains("may take over"), "{said}");
}

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use crate::{
        host::StopHandle,
        realm::link::admin_socket::{decode, encode, send, serve},
    };

    #[test]
    fn every_command_round_trips_and_bad_requests_are_refused() {
        for cmd in every_command() {
            let cmd = LiveCmd::Classic(cmd);
            assert_eq!(decode(&encode(&cmd)), Some(cmd));
        }
        for bad in [
            r#"{"cmd":"invite-list"}"#,
            r#"{"cmd":"account-close","account":"A b"}"#,
            r#"{"cmd":"account-close"}"#,
            r#"{"cmd":"account-unbind"}"#,
        ] {
            assert_eq!(decode(&serde_json::from_str(bad).unwrap()), None, "{bad}");
        }
    }

    /// Runs `body` against the admin socket of `rig`'s hub.
    fn with_socket(rig: &Rig, body: impl FnOnce(&dyn Fn(ClassicCmd) -> Result<String, String>)) {
        let dir = tempfile::tempdir().unwrap();
        let stop = StopHandle::default();
        let server = serve(dir.path(), rig.hub.clone(), stop.clone()).unwrap();
        body(&|cmd| {
            send(dir.path(), &LiveCmd::Classic(cmd))
                .map(|said| said.expect("the gateway runs"))
                .map_err(|error| error.to_string())
        });
        stop.request_stop();
        server.join().unwrap();
    }

    #[test]
    fn a_live_closing_reaches_the_node_and_an_unbinding_leaves_the_seat_alone() {
        let mut t = Table::new();
        let guest = player(&t.rig, "frodo", PHONE);
        let phone = owner(&t.rig, "alice", 0xD2);
        let guests = t.seated(&guest, 1);
        let owners = t.seated(&phone, 2);
        with_socket(&t.rig, |ask| {
            let said = ask(ClassicCmd::AccountUnbind {
                account: "alice".into(),
            });
            assert!(said.unwrap().contains("account alice unbound"));
            assert_eq!(t.heard(), [], "a seat that is being played plays on");
            let close = |account: &str| {
                ask(ClassicCmd::AccountClose {
                    account: account.into(),
                })
            };
            assert!(close("nobody").unwrap_err().contains("no account"));
            let said = close("frodo").unwrap();
            assert!(said.contains("1 1.14d seat(s) told to end"), "{said}");
            let end = seat_end(&guests, SeatEndReason::AccountClosed);
            assert_eq!(t.heard(), [end]);
            let said = ask(ClassicCmd::Status).unwrap();
            assert!(said.contains("--classic-seats is on, 1 of 1"), "{said}");
        });
        assert_eq!(
            kv(&t.rig, "realmd:gateway:account:frodo").as_deref(),
            Some(CLOSED_MARKER)
        );
        assert_eq!(t.rig.lease(owners.lease_id).state, LeaseState::Active);
        t.bob_plays_on(&[]);
    }

    #[test]
    fn a_live_closing_reaches_the_node_also_without_the_switch() {
        let rig = Rig::new();
        let (node, conn) = up_classic(&rig, "node-a", 3, 0x11, 1);
        let game = open_game(&rig, &node, 1);
        let phone = player(&rig, "frodo", PHONE);
        let offer = classic_offer(&rig, &node, game, &phone, "Iris", 1);
        conn.inbox.drain();
        with_socket(&rig, |ask| {
            let said = ask(ClassicCmd::AccountClose {
                account: "frodo".into(),
            });
            assert!(said.is_ok(), "{said:?}");
        });
        // The offer is over, so no sweep will ever speak of it.
        assert_eq!(rig.lease(offer.lease_id).state, LeaseState::Released);
        let end = seat_end(&offer, SeatEndReason::AccountClosed);
        assert_eq!(frames(conn.inbox.drain()), [end]);
    }

    #[test]
    fn a_gateway_without_the_switch_unbinds_nobody_while_it_runs() {
        let rig = Rig::new();
        owner(&rig, "alice", PHONE);
        with_socket(&rig, |ask| {
            let before = rig.dump();
            let said = ask(ClassicCmd::AccountUnbind {
                account: "alice".into(),
            });
            let said = said.unwrap_err();
            assert!(said.contains("nothing was changed"), "{said}");
            assert_eq!(rig.dump(), before);
            let said = ask(ClassicCmd::Status).unwrap();
            assert!(said.contains("--classic-seats is off"), "{said}");
        });
    }
}

#[test]
fn a_class7_offer_is_refused_if_the_node_reconnects_without_class7() {
    let rig = Rig::classic();
    rig.enroll("node-a", 3, 0x11);
    let mut node = Node::new("node-a", 0x11, 1);
    node.editions = 0xC000 | 0b111;
    let (_conn1, _) = node.connect(&rig);
    let online = rig.hub.online_node("node-a").unwrap();
    assert!(online.classic_seats && online.classic_class7);

    let game = open_game(&rig, &node, 1);
    let holder = player(&rig, "frodo", PHONE);
    let lease = classic_offer(&rig, &node, game, &holder, "Hexer", 1);
    let (mut offer, record) = offer_of(&lease, &holder);
    offer.grant.capabilities.flags |=
        d2_tickets::SEAT_CAP_EDITION3_WITHOUT_DLC | d2_tickets::SEAT_CAP_CLASS7;

    // Node reconnects after lease grant with only 0x8000 (classic seats, no class 7).
    rig.secs(11);
    node.editions = 0x8000 | 0b111;
    let (conn2, _) = node.connect(&rig);
    conn2.inbox.drain();

    let err = rig
        .hub
        .send_classic_offer("node-a", offer, record, Duration::from_millis(1))
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(
        frames(conn2.inbox.drain()),
        [],
        "class-7 offer must not be queued on a replacement link without class-7 support"
    );
}
