// SPDX-License-Identifier: AGPL-3.0-or-later

//! 1.14d seats on the node link (PRINCIPAL.md sections 7 and 9): the announcement, takes by a device key and the end of
//! one player's seat. Another player sits in the same game and loses nothing.

use std::collections::BTreeSet;

use d2_link::{
    SeatRecord,
    control::{ClassicSeatOffer, SeatEndReason, SeatOffer, SeatTakeDevice},
};
use d2_tickets::{Principal, SeatCapabilities, SeatGrant, SeatProofKind};

use super::*;
use crate::{
    native::link_pg::tx::{
        classic::{DeviceHolder, DevicePrincipal, SeatsEnded},
        identity_ref,
        lease::ClassicSeat,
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

fn device_take(lease: &Lease, holder: &DeviceHolder) -> SeatTakeDevice {
    let (lease_id, lease_epoch) = ids(lease);
    SeatTakeDevice {
        lease_id,
        lease_epoch,
        attempt_id: ATTEMPT,
        identity_ref: holder.principal.identity_ref(),
        device_key: holder.device_key,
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
fn hero_of(holder: &DeviceHolder) -> &'static str {
    if matches!(holder.principal, DevicePrincipal::Linked { .. }) {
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

    fn offer(&self, holder: &DeviceHolder, conn: u8) -> Lease {
        classic_offer(
            &self.rig,
            &self.node,
            self.game,
            (&holder.account_key, hero_of(holder)),
            holder.principal.identity_ref(),
            &by_device(holder),
            conn,
        )
    }

    fn admitting(&mut self, holder: &DeviceHolder, conn: u8) -> Lease {
        let lease = self.offer(holder, conn);
        claim(&mut self.conn, &lease, conn);
        lease
    }

    /// The holder's hero is in the game.
    fn seated(&mut self, holder: &DeviceHolder, conn: u8) -> Lease {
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

    fn revoke(&self, holder: &DeviceHolder) -> SeatsEnded {
        let ended = self
            .rig
            .link(|l| l.device_revoke(&holder.account_key, &holder.device_ref))
            .unwrap()
            .expect("the account has this device");
        self.rig.realm().enforce(&ended);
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
            (0b001, true),
        ] {
            let mut node = Node::new("node-a", 0x11, 1);
            node.editions = mask;
            rig.secs(11);
            if welcomed {
                let (_conn, _) = node.connect(&rig);
                let online = rig.hub.online_node("node-a").unwrap();
                assert_eq!(online.classic_seats, on && mask & 0x8000 != 0, "{mask:#x}");
            } else {
                let (flow, out) = node.open(&rig).send(node.hello(0, 9, 1, Vec::new()));
                assert_eq!(flow, Flow::Close(Close::Lref), "{mask:#x}");
                assert_eq!(refused(&out).code, code(Close::Lref));
            }
        }
    }
}

fn offer_of(lease: &Lease, holder: &DeviceHolder) -> (ClassicSeatOffer, SeatRecord) {
    let (lease_id, lease_epoch) = ids(lease);
    let offer = SeatOffer {
        lease_id,
        lease_epoch,
        game_uid: u64::try_from(lease.game_uid).unwrap(),
        request_id: 1,
        offer_expires_hub_ms: 1,
        account_ref: d2_tickets::account_ref_from_key(&lease.account_key),
        identity_ref: holder.principal.identity_ref(),
        account: lease.account_key.clone(),
        character: lease.character_name.clone(),
        edition: 3,
        mode_flags: 0,
        requires_stash: false,
        ticket_nonce_hash: [5; 32],
    };
    let grant = SeatGrant {
        principal: Principal::InvitedClassic,
        proof: SeatProofKind::DeviceKey(holder.device_key),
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
        let holder = invited(&rig, "frodo", PHONE);
        let seat = by_device(&holder);
        let identity = holder.principal.identity_ref();
        let lease = classic_offer(&rig, &node, game, ("frodo", "Iris"), identity, &seat, 1);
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
fn a_device_key_takes_its_seat_and_a_repeated_take_is_answered_from_the_row() {
    let mut t = Table::new();
    let phone = linked(&t.rig, "alice", PHONE, 5);
    let lease = t.seated(&phone, 1);
    assert_eq!(
        (lease.state, lease.taken_user_hash.clone()),
        (LeaseState::Active, None)
    );
    // The answer got lost, and meanwhile the device was revoked: the node must not think that it lost the seat.
    t.revoke(&phone);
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
        let phone = invited(&t.rig, "frodo", PHONE);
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
    let phone = linked(&t.rig, "alice", PHONE, 5);
    let lease = t.admitting(&phone, 1);
    let out = t.conn.send(owner_take(&lease));
    assert_eq!(verdict(out), SeatTakeVerdict::IdentityMismatch);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Revoked);
    assert_eq!(kv(&t.rig, "realmd:entitlements:alice").as_deref(), None);
    t.bob_plays_on(&[]);

    // The reverse: a device take for a seat that the owner's own proof opens.
    let mut t = Table::new();
    let phone = linked(&t.rig, "alice", PHONE, 5);
    let realm_proof = ClassicSeat::RealmProof;
    let identity = identity_ref(&USER);
    let hero = ("alice", "Iris");
    let lease = classic_offer(&t.rig, &t.node, t.game, hero, identity, &realm_proof, 1);
    claim(&mut t.conn, &lease, 1);
    let out = t
        .conn
        .send(ControlFrame::SeatTakeDevice(device_take(&lease, &phone)));
    assert_eq!(verdict(out), SeatTakeVerdict::IdentityMismatch);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Revoked);
    t.bob_plays_on(&[]);

    // The right take of such a seat is today's.
    let mut t = Table::new();
    linked(&t.rig, "alice", PHONE, 5);
    let lease = classic_offer(&t.rig, &t.node, t.game, hero, identity, &realm_proof, 2);
    t.heard();
    claim(&mut t.conn, &lease, 2);
    assert_eq!(
        verdict(t.conn.send(owner_take(&lease))),
        SeatTakeVerdict::Active
    );
    t.bob_plays_on(&[]);
}

#[test]
fn a_take_after_the_revocation_or_with_another_mod_build_gets_no_seat() {
    let mut t = Table::new();
    let phone = invited(&t.rig, "frodo", PHONE);
    let lease = t.admitting(&phone, 1);
    t.revoke(&phone);
    assert_eq!(t.heard(), [seat_end(&lease, SeatEndReason::DeviceRevoked)]);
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
    let phone = invited(&t.rig, "frodo", PHONE);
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
        let holder = invited(&rig, "frodo", PHONE);
        let seat = by_device(&holder);
        let identity = holder.principal.identity_ref();
        let lease = classic_offer(&rig, &node, game, ("frodo", "Iris"), identity, &seat, 1);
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
    for which in ["a D2R seat", "another node's device seat", "no seat"] {
        let t = Table::on(Rig::new());
        let phone = invited(&t.rig, "frodo", PHONE);
        let mut lease = t.bob.clone();
        let mut conn = t.conn;
        if which == "another node's device seat" {
            lease = classic_offer(
                &t.rig,
                &t.node,
                t.game,
                ("frodo", "Iris"),
                phone.principal.identity_ref(),
                &by_device(&phone),
                1,
            );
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
fn a_node_can_report_entitlements_for_an_owners_proof_but_never_for_a_device_seat() {
    let mut t = Table::new();
    let phone = linked(&t.rig, "alice", PHONE, 1);
    let guest = invited(&t.rig, "frodo", 0xD2);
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
        let account = holder.account_key.clone();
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

// ---- the end of a seat -----------------------------------------------------------------------------------------------

#[test]
fn a_revocation_asks_for_one_player_again_and_again_until_the_final_save_releases_the_seat() {
    let mut t = Table::new();
    let phone = invited(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    assert_eq!(t.run(5, &[&lease, &bob]), []);
    assert_eq!(t.revoke(&phone).leases.len(), 1);
    let end = seat_end(&lease, SeatEndReason::DeviceRevoked);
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
    let phone = invited(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    t.revoke(&phone);
    t.heard();
    let heard = t.run(119, &[&lease, &bob]);
    let end = seat_end(&lease, SeatEndReason::DeviceRevoked);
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
    fn hero_is_free(&self, holder: &DeviceHolder, lease: &Lease, level: u8) {
        assert_eq!(self.rig.lease(lease.lease_id).state, LeaseState::Released);
        let (account, name) = (&holder.account_key, hero_of(holder));
        assert_eq!(
            kv(&self.rig, &format!("realmd:char:{account}:{name}")).unwrap(),
            image(name.as_bytes(), level)
        );
        let session = self.node.session();
        let key = i16::from(self.rig.hub.active_signing_key().unwrap());
        self.rig.link(|l| l.ack_key(&session, key)).unwrap();
        let mut request = GrantReq {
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
            identity_ref: holder.principal.identity_ref(),
        };
        let granted = if matches!(holder.principal, DevicePrincipal::Linked { .. }) {
            // The owner goes on with the same hero on the PC.
            request.identity_ref = identity_ref(&USER);
            self.rig.link(|l| l.grant(&request)).unwrap()
        } else {
            let seat = by_device(holder);
            let grant = self.rig.link(|l| l.grant_classic(&request, &seat));
            grant.unwrap().0
        };
        assert!(
            matches!(granted, GrantOutcome::Granted { .. }),
            "{granted:?}"
        );
    }
}

fn guests() -> [fn(&Rig) -> DeviceHolder; 2] {
    [
        |rig| invited(rig, "frodo", PHONE),
        |rig| linked(rig, "alice", PHONE, 5),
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
fn a_revoked_seat_is_still_asked_to_leave_after_a_restart_without_the_switch() {
    for guest in guests() {
        let mut t = Table::new();
        let phone = guest(&t.rig);
        let lease = t.seated(&phone, 1);
        let bob = t.bob.clone();
        t.run(10, &[&lease, &bob]);
        t.revoke(&phone);
        let first = t.rig.lease(lease.lease_id).seat_end_at;
        assert!(first.is_some());
        t.run(15, &[&lease, &bob]);

        t = t.switch_off(&lease, LocalSeatState::Attached);
        let end = seat_end(&lease, SeatEndReason::DeviceRevoked);
        let heard = t.run(25, &[&lease, &bob]);
        assert_eq!(heard, [1, 11, 21].map(|at| (at, end.clone())));
        assert_eq!(t.rig.lease(lease.lease_id).seat_end_at, first);
        // Its saves are taken until it left.
        t.save(23, &[(&lease, 23, false)]);
        t.save(24, &[(&lease, 24, true)]);
        let row = t.rig.lease(lease.lease_id);
        assert_eq!(row.state, LeaseState::Released);
        let hero = format!("realmd:char:{}:{}", phone.account_key, hero_of(&phone));
        let name = hero_of(&phone).as_bytes();
        assert_eq!(kv(&t.rig, &hero).unwrap(), image(name, 24));
        if matches!(phone.principal, DevicePrincipal::Linked { .. }) {
            t.hero_is_free(&phone, &lease, 24);
        }
        assert_eq!(t.run(20, &[&bob]), []);
        t.bob_plays_on(&[]);
    }
}

#[test]
fn a_device_can_be_revoked_while_the_switch_is_off() {
    let mut t = Table::new();
    let phone = invited(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    t.run(5, &[&lease, &bob]);
    t = t.switch_off(&lease, LocalSeatState::Attached);
    // What the operator's command stores; this gateway has no sign-ins of devices to end.
    t.rig
        .link(|l| l.device_revoke(&phone.account_key, &phone.device_ref))
        .unwrap()
        .unwrap();
    let end = seat_end(&lease, SeatEndReason::DeviceRevoked);
    assert_eq!(t.run(5, &[&lease, &bob]), [(1, end)]);
    t.save(25, &[(&lease, 25, true)]);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Released);
    t.bob_plays_on(&[]);
}

#[test]
fn a_node_that_keeps_a_revoked_seat_loses_it_by_the_same_rule_without_the_switch() {
    let mut t = Table::new();
    let phone = invited(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    t.revoke(&phone);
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
    let phone = invited(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    t.revoke(&phone);
    t.run(110, &[&lease, &bob]);
    relink(&mut t, &lease);
    let heard = t.run(29, &[&lease, &bob]);
    let end = seat_end(&lease, SeatEndReason::DeviceRevoked);
    let told = seconds(&heard, &end);
    assert!(told[0] <= 10, "the new link hears of it: {told:?}");
    assert_eq!(told.len(), heard.len(), "no LeaseRevoked yet: {heard:?}");
    assert_eq!(t.run(1, &[]), [(1, revoked(&lease))]);
    t.bob_plays_on(&[]);

    // A node that keeps coming back still has to let go after 300 seconds.
    let mut t = Table::new();
    let phone = invited(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    t.revoke(&phone);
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
    let phone = invited(&t.rig, "frodo", PHONE);
    let lease = t.offer(&phone, 1);
    t.heard();
    t.revoke(&phone);
    assert_eq!(t.rig.lease(lease.lease_id).state, LeaseState::Released);
    // A claim may be on its way.
    assert_eq!(t.heard(), [seat_end(&lease, SeatEndReason::DeviceRevoked)]);
    t.bob_plays_on(&[]);
}

#[test]
fn the_reason_names_what_was_revoked() {
    for (reason, invite) in [
        (SeatEndReason::InviteRevoked, true),
        (SeatEndReason::AccountClosed, false),
    ] {
        let mut t = Table::new();
        let phone = invited(&t.rig, "frodo", PHONE);
        let lease = t.seated(&phone, 1);
        let cmd = if invite {
            let id = t.rig.link(|l| l.invites()).unwrap()[0].invite_id;
            ClassicCmd::InviteRevoke { id }
        } else {
            ClassicCmd::AccountClose {
                account: "frodo".into(),
            }
        };
        let done = t.rig.link(|l| cmd.run(l)).unwrap().unwrap();
        t.rig.realm().enforce(&done.ended);
        assert_eq!(t.heard(), [seat_end(&lease, reason)]);
        t.bob_plays_on(&[]);
    }
}

#[test]
fn a_link_without_the_announcement_never_hears_of_a_seat_end() {
    let mut t = Table::new();
    let phone = invited(&t.rig, "frodo", PHONE);
    let lease = t.seated(&phone, 1);
    let bob = t.bob.clone();
    // The node came back with its switch off.
    t.node.editions = 0b111;
    relink(&mut t, &lease);
    t.revoke(&phone);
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
    let holder = DeviceHolder {
        account_key: "alice".into(),
        principal: DevicePrincipal::Linked {
            user_hash: USER,
            entitlements: 5,
        },
        device_key: [PHONE; 32],
        device_ref: [1; 8],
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
        ClassicCmd::InviteCreate {
            issuer: "Nóra".into(),
            days: 90,
            note: Some("a \"friend\"".into()),
            account: Some(account()),
        },
        ClassicCmd::InviteCreate {
            issuer: "n".into(),
            days: 1,
            note: None,
            account: None,
        },
        ClassicCmd::InviteList,
        ClassicCmd::InviteRevoke { id: 7 },
        ClassicCmd::DeviceList { account: None },
        ClassicCmd::DeviceList {
            account: Some(account()),
        },
        ClassicCmd::DeviceRevoke {
            account: account(),
            device: [0xA5; 8],
        },
        ClassicCmd::ConfirmRestore,
        ClassicCmd::AccountClose { account: account() },
        ClassicCmd::AccountUnbind { account: account() },
        ClassicCmd::Status,
    ]
}

#[test]
fn the_commands_for_1_14d_players_parse_and_bad_ones_are_refused() {
    for group in ["invite", "device", "classic"] {
        assert!(cli::is_admin(Some(&group.into())), "{group}");
    }
    let every: Vec<_> = [
        &[
            "invite",
            "create",
            "--issuer",
            " Nóra ",
            "--days",
            "90",
            "--note",
            "a \"friend\"",
            "--account",
            " Alice ",
        ][..],
        &["invite", "create", "--issuer", "n", "--days", "1"],
        &["invite", "list"],
        &["invite", "revoke", "--id", "7"],
        &["device", "list"],
        &["device", "list", "--account", "alice"],
        &[
            "device",
            "revoke",
            "--account",
            "alice",
            "--ref",
            "A5a5a5a5a5a5a5a5",
        ],
        &["device", "confirm-restore"],
        &["account", "close", "--account", "alice"],
        &["classic", "status"],
    ]
    .into_iter()
    .map(|args| classic_job(args).unwrap())
    .collect();
    let mut expected = every_command();
    // `account unbind` keeps the form it always had; a running gateway gets it as this one.
    expected.retain(|cmd| !matches!(cmd, ClassicCmd::AccountUnbind { .. }));
    assert_eq!(every, expected);
    let ClassicCmd::InviteCreate { days, .. } =
        classic_job(&["invite", "create", "--issuer", "n"]).unwrap()
    else {
        panic!()
    };
    assert_eq!(days, 7);
    for bad in [
        &["invite", "create"][..],
        &["invite", "create", "--issuer", " "],
        &["invite", "create", "--issuer", "a\nb"],
        &["invite", "create", "--issuer", "n", "--days", "0"],
        &["invite", "create", "--issuer", "n", "--days", "91"],
        &["invite", "create", "--issuer", "n", "--account", "a b"],
        &["invite", "revoke"],
        &["invite", "revoke", "--id", "x"],
        &["device", "revoke", "--account", "alice"],
        &["device", "revoke", "--account", "alice", "--ref", "a5a5"],
        &[
            "device",
            "revoke",
            "--account",
            "alice",
            "--ref",
            "zzzzzzzzzzzzzzzz",
        ],
        &["device", "confirm-restore", "--account", "alice"],
        &["account", "close"],
        &["classic", "on"],
    ] {
        assert!(classic_job(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_flags_need_link_mode_and_the_settings_do_nothing_without_the_switch() {
    assert!(parse_link(&["--classic-seats"], true).is_err());
    // The settings alone are no reason to refuse a start: taking out one flag turns all of it off.
    let settings = [
        "--classic-invited-edition3",
        "off",
        "--classic-owner-proof-days",
        "365",
    ];
    assert!(parse_link(&settings, true).unwrap().is_none());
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
        let classic = |more: &[&str]| {
            let args = [&base, more].concat();
            parse_link(&args, true).map(|serve| serve.unwrap().classic)
        };
        assert_eq!(classic(&[]).unwrap(), None);
        assert_eq!(classic(&settings).unwrap(), None);
        let default = classic(&["--classic-seats"]).unwrap().unwrap();
        assert!(default.invited_edition3);
        assert_eq!(default.owner_proof_max_age.as_secs(), 30 * 86_400);
        let strict = classic(&[&["--classic-seats"][..], &settings].concat());
        let strict = strict.unwrap().unwrap();
        assert!(!strict.invited_edition3);
        assert_eq!(strict.owner_proof_max_age.as_secs(), 365 * 86_400);
        for bad in [
            &["--classic-seats", "--classic-seats"][..],
            &["--classic-invited-edition3", "yes"],
            &["--classic-owner-proof-days", "0"],
            &["--classic-owner-proof-days", "366"],
            &[
                "--classic-owner-proof-days",
                "1",
                "--classic-owner-proof-days",
                "2",
            ],
        ] {
            assert!(classic(bad).is_err(), "{bad:?}");
        }
    }
}

fn run(rig: &Rig, cmd: &ClassicCmd) -> Result<String, String> {
    rig.link(|l| cmd.run(l)).unwrap().map(|done| done.message)
}

fn create_invite(account: Option<&str>) -> ClassicCmd {
    ClassicCmd::InviteCreate {
        issuer: "operator".into(),
        days: 7,
        note: None,
        account: account.map(str::to_owned),
    }
}

/// The code as the player types it, out of what the terminal showed.
fn shown_code(said: &str) -> d2_bnet::device_auth::InviteCode {
    said.lines().nth(1).unwrap().parse().unwrap()
}

#[test]
fn an_invite_code_is_shown_once_and_only_to_the_terminal() {
    let rig = Rig::new();
    let done = rig.link(|l| create_invite(None).run(l)).unwrap().unwrap();
    let code = shown_code(&done.message);
    let text = code.text();
    let log = done.log.unwrap();
    assert!(log.contains("invite 1 created"), "{log}");
    for said in [log, run(&rig, &ClassicCmd::InviteList).unwrap(), rig.dump()] {
        assert!(!said.contains(&text) && !said.contains(&text.replace('-', "")));
    }
    // It is the code that a redemption looks for.
    let invite = &rig.link(|l| l.invites()).unwrap()[0];
    assert_eq!(
        invite.code_hash,
        crate::native::link_pg::tx::classic::invite_code_hash(&code.0)
    );
    let other = run(&rig, &create_invite(None)).unwrap();
    assert_ne!(shown_code(&other).text(), text);
    assert!(run(&rig, &create_invite(Some("nobody"))).is_err());
}

#[test]
fn the_device_list_shows_every_live_device_by_its_ref_and_never_a_key() {
    let rig = Rig::new();
    let phone = linked(&rig, "alice", PHONE, 5);
    let guest = invited(&rig, "frodo", 0xD2);
    let lost = invited(&rig, "sam", 0xD3);
    let revoke = ClassicCmd::DeviceRevoke {
        account: "sam".into(),
        device: lost.device_ref,
    };
    assert!(run(&rig, &revoke).unwrap().contains("revoked"));
    let list = |account: Option<&str>| {
        let account = account.map(str::to_owned);
        run(&rig, &ClassicCmd::DeviceList { account }).unwrap()
    };
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let all = list(None);
    let rows: BTreeSet<_> = all.lines().collect();
    assert_eq!(rows.len(), 2, "{all}");
    for (holder, kind) in [(&phone, "linked"), (&guest, "invited")] {
        let start = format!(
            "{}\t{}\t{kind}\t",
            hex(&holder.device_ref),
            holder.account_key
        );
        assert!(rows.iter().any(|row| row.starts_with(&start)), "{all}");
        assert!(!all.contains(&hex(&holder.device_key)));
    }
    assert!(all.contains("2023-11-14T22:13:20Z"), "{all}");
    assert_eq!(list(Some("alice")).lines().count(), 1);
    // One account shows its revoked devices too.
    assert!(list(Some("sam")).contains("revoked"));
    assert_eq!(list(Some("nobody")), "no devices");
}

#[test]
fn the_status_says_when_an_older_gateway_may_take_over() {
    let mut t = Table::new();
    let status = |t: &Table| run(&t.rig, &ClassicCmd::Status).unwrap();
    assert!(status(&t).contains("an older gateway may take over"));
    let phone = invited(&t.rig, "frodo", PHONE);
    t.seated(&phone, 1);
    t.revoke(&phone);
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
            r#"{"cmd":"invite-create","days":7}"#,
            r#"{"cmd":"invite-create","issuer":"a","days":0}"#,
            r#"{"cmd":"invite-create","issuer":"a","days":91}"#,
            r#"{"cmd":"invite-create","issuer":"a","days":7,"account":"A b"}"#,
            r#"{"cmd":"invite-create","issuer":"a","days":7,"note":5}"#,
            r#"{"cmd":"invite-revoke","id":"1"}"#,
            r#"{"cmd":"device-list","account":7}"#,
            r#"{"cmd":"device-revoke","account":"alice","ref":"a5"}"#,
            r#"{"cmd":"device-revoke","ref":"a5a5a5a5a5a5a5a5"}"#,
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
    fn a_live_revocation_reaches_the_node_and_an_unbinding_leaves_the_seat_alone() {
        let mut t = Table::new();
        let guest = invited(&t.rig, "frodo", PHONE);
        let phone = linked(&t.rig, "alice", 0xD2, 5);
        let guests = t.seated(&guest, 1);
        let owners = t.seated(&phone, 2);
        with_socket(&t.rig, |ask| {
            let said = ask(ClassicCmd::AccountUnbind {
                account: "alice".into(),
            });
            assert!(said.unwrap().contains("account alice unbound"));
            assert_eq!(t.heard(), [], "a seat that is being played plays on");
            let revoke = |device| ClassicCmd::DeviceRevoke {
                account: "frodo".into(),
                device,
            };
            assert!(ask(revoke([0; 8])).unwrap_err().contains("has no device"));
            let said = ask(revoke(guest.device_ref)).unwrap();
            assert!(said.contains("1 seat(s) told to end"), "{said}");
            let end = seat_end(&guests, SeatEndReason::DeviceRevoked);
            assert_eq!(t.heard(), [end]);
            let said = ask(ClassicCmd::Status).unwrap();
            assert!(said.contains("--classic-seats is on, 1 of 1"), "{said}");
            let said = ask(create_invite(None)).unwrap();
            shown_code(&said);
        });
        assert_eq!(t.rig.lease(owners.lease_id).state, LeaseState::Active);
        t.bob_plays_on(&[]);
    }

    #[test]
    fn a_live_revocation_reaches_the_node_also_without_the_switch() {
        let rig = Rig::new();
        let (node, conn) = up_classic(&rig, "node-a", 3, 0x11, 1);
        let game = open_game(&rig, &node, 1);
        let phone = invited(&rig, "frodo", PHONE);
        let identity = phone.principal.identity_ref();
        let seat = by_device(&phone);
        let offer = classic_offer(&rig, &node, game, ("frodo", "Iris"), identity, &seat, 1);
        conn.inbox.drain();
        with_socket(&rig, |ask| {
            let said = ask(ClassicCmd::DeviceRevoke {
                account: "frodo".into(),
                device: phone.device_ref,
            });
            assert!(said.is_ok(), "{said:?}");
        });
        // The offer is over, so no sweep will ever speak of it.
        assert_eq!(rig.lease(offer.lease_id).state, LeaseState::Released);
        let end = seat_end(&offer, SeatEndReason::DeviceRevoked);
        assert_eq!(frames(conn.inbox.drain()), [end]);
    }

    #[test]
    fn a_gateway_without_the_switch_makes_no_invite_and_unbinds_nobody_while_it_runs() {
        let rig = Rig::new();
        linked(&rig, "alice", PHONE, 5);
        with_socket(&rig, |ask| {
            let before = rig.dump();
            for cmd in [
                create_invite(None),
                ClassicCmd::AccountUnbind {
                    account: "alice".into(),
                },
            ] {
                let said = ask(cmd).unwrap_err();
                assert!(said.contains("nothing was changed"), "{said}");
            }
            assert_eq!(rig.dump(), before);
            let said = ask(ClassicCmd::Status).unwrap();
            assert!(said.contains("--classic-seats is off"), "{said}");
        });
    }
}
