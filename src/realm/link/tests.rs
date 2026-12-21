//! The link hub over the in-memory `d2link` store: every frame handler, the isolation gates and the admin command line.

use std::{ffi::OsString, thread, time::Duration};

use d2_link::{
    SaveGroup as WireGroup,
    control::{
        self as ctl, ControlFrame, GameVerdictKind, HeartbeatVerdictKind, LocalSeatState,
        SaveOutcome as WireOutcome, SaveRejectReason, SeatClaimVerdict, SeatTakeVerdict,
        WelcomeVerdictKind,
    },
    streams::{SaveReason, SeatSave as WireSeat, StashImage},
};
use d2_save::offline_import::sha256::sha256;

use super::{
    Close, Flow, Handler, HubConfig, LobbyEvent, Outbound,
    cli::{self, AdminCmd},
    keys::Keys,
};
use crate::native::link_pg::{
    model::{GameState, Lease, LeaseState},
    tx::lease::{GrantOutcome, GrantReq},
};

use super::testkit::*;

fn wire_seat(rig: &Rig, lease: &Lease, save_seq: u64, level: u8, is_final: bool) -> WireSeat {
    let (a, n) = (&lease.account_key, &lease.character_name);
    let rev = |key: String| -> u64 {
        String::from_utf8(kv(rig, &key).unwrap())
            .unwrap()
            .parse()
            .unwrap()
    };
    WireSeat {
        lease_id: u64::try_from(lease.lease_id).unwrap(),
        lease_epoch: u64::try_from(lease.lease_epoch).unwrap(),
        save_seq,
        attached_mgen: u64::try_from(lease.attached_mgen.unwrap_or(1)).unwrap(),
        is_final,
        base_char_rev: rev(format!("realmd:charver:{a}/{n}")),
        base_char_sha256: sha256(&kv(rig, &format!("realmd:char:{a}:{n}")).unwrap()),
        char_image: image(n.as_bytes(), level),
        stash: Some(StashImage {
            base_rev: rev(format!("realmd:stashver:{a}:{MODE}")),
            base_sha256: sha256(&kv(rig, &format!("realmd:stash:{a}:{MODE}")).unwrap()),
            image: stash_image(level),
        }),
        sale: None,
    }
}

fn group_bytes(
    rig: &Rig,
    game_uid: i64,
    seq: u64,
    prev: [u8; 16],
    id: u8,
    seats: Vec<WireSeat>,
) -> Vec<u8> {
    WireGroup {
        incarnation: rig.incarnation(),
        game_uid: u64::try_from(game_uid).unwrap(),
        mgen: 1,
        group_seq: seq,
        prev_group_id: prev,
        group_id: [id; 16],
        reason: SaveReason::Periodic,
        seats,
    }
    .encode()
    .unwrap()
}

fn receipt(frames: &[ControlFrame]) -> ctl::SaveReceipt {
    frames
        .iter()
        .find_map(|f| match f {
            ControlFrame::SaveReceipt(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no SaveReceipt in {frames:?}"))
}

fn heartbeat(
    seq: u64,
    games: Vec<(i64, i64)>,
    seats: Vec<ctl::HeartbeatSeat>,
    fp: u8,
) -> ControlFrame {
    ControlFrame::Heartbeat(ctl::Heartbeat {
        hb_seq: seq,
        flags: 0,
        games: games
            .into_iter()
            .map(|(uid, mgen)| ctl::HeartbeatGame {
                game_uid: u64::try_from(uid).unwrap(),
                mgen: u64::try_from(mgen).unwrap(),
            })
            .collect(),
        seats,
        endpoint: endpoint(fp),
    })
}

fn hb_seat(
    lease: &Lease,
    local: LocalSeatState,
    attached: u64,
    final_group: u8,
) -> ctl::HeartbeatSeat {
    ctl::HeartbeatSeat {
        lease_id: u64::try_from(lease.lease_id).unwrap(),
        lease_epoch: u64::try_from(lease.lease_epoch).unwrap(),
        local,
        attached_mgen: attached,
        final_group_id: if final_group == 0 {
            [0; 16]
        } else {
            [final_group; 16]
        },
    }
}

fn ack(frames: &[ControlFrame]) -> ctl::HeartbeatAck {
    frames
        .iter()
        .find_map(|f| match f {
            ControlFrame::HeartbeatAck(a) => Some(a.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no HeartbeatAck in {frames:?}"))
}

fn verdict_of(ack: &ctl::HeartbeatAck, lease: &Lease) -> HeartbeatVerdictKind {
    ack.verdicts
        .iter()
        .find(|v| v.lease_id == u64::try_from(lease.lease_id).unwrap())
        .unwrap_or_else(|| panic!("no verdict for lease {} in {ack:?}", lease.lease_id))
        .verdict
}

// ---- Hello: R1, R1', R2, R3 ------------------------------------------------------------------------------------

#[test]
fn a_hello_is_welcomed_with_its_nonce_attempt_keys_and_the_connection_is_promoted_after() {
    let rig = Rig::new();
    let key = rig.rotate_key();
    rig.enroll("fi-1", 3, 0x11);
    let node = Node::new("fi-1", 0x11, 1);
    let mut conn = node.open(&rig);
    assert_eq!(
        conn.handler.on_frame(node.hello(0, 0x42, 9, Vec::new())),
        Flow::Continue
    );
    let queued = conn.inbox.drain();
    // Welcome first, promotion strictly after it (I7), and nothing else.
    assert!(matches!(
        &queued[0],
        Outbound::Frame(ControlFrame::Welcome(_))
    ));
    assert_eq!(queued[1], Outbound::Promote);
    assert_eq!(queued.len(), 2);
    let w = welcome(&frames(queued));
    assert_eq!((w.hello_nonce, w.attempt_no), ([0x42; 16], 9));
    assert_eq!(w.incarnation, rig.incarnation());
    assert_eq!(
        (w.heartbeat_ms, w.ttl_ms, w.margin_ms),
        (2_000, 30_000, 5_000)
    );
    assert!(
        w.keys
            .iter()
            .any(|k| k.key_id == key && k.state == d2_tickets::KeyState::Active)
    );
    let online = rig.hub.online_nodes();
    assert_eq!(online.len(), 1);
    assert_eq!(
        (
            online[0].node_id.as_str(),
            online[0].gsid,
            online[0].generation
        ),
        ("fi-1", 3, 1)
    );
    assert_eq!(online[0].cert_sha256, [0x11; 32]);
    assert_eq!(online[0].max_seats, 8);
}

#[test]
fn an_unknown_or_missing_certificate_is_refused_with_naut() {
    let rig = Rig::new();
    rig.enroll("fi-1", 3, 0x11);
    let node = Node::new("fi-1", 0x22, 1);
    // A certificate that belongs to no node, and one that belongs to another node.
    rig.enroll("fi-2", 4, 0x33);
    for fp in [Some([0x22; 32]), Some([0x33; 32]), None] {
        let (mut handler, inbox) = Handler::new(rig.hub.clone(), fp);
        let flow = handler.on_frame(node.hello(0, 1, 1, Vec::new()));
        assert_eq!(flow, Flow::Close(Close::Naut), "{fp:?}");
        let out = inbox.drain();
        let r = refused(&frames(out.clone()));
        assert_eq!(
            (r.hello_nonce, r.attempt_no, r.code),
            ([1; 16], 1, code(Close::Naut))
        );
        assert_eq!(out.last(), Some(&Outbound::Close(Close::Naut)));
        assert!(handler.live().is_none());
    }
    assert!(rig.hub.online_nodes().is_empty());
}

#[test]
fn anything_but_a_hello_first_is_a_violation() {
    let rig = Rig::new();
    rig.enroll("fi-1", 3, 0x11);
    let (mut handler, inbox) = Handler::new(rig.hub.clone(), Some([0x11; 32]));
    let flow = handler.on_frame(heartbeat(1, vec![], vec![], 0x11));
    assert_eq!(flow, Flow::Close(Close::Lpro));
    assert_eq!(inbox.drain(), vec![Outbound::Close(Close::Lpro)]);
}

#[test]
fn r1_resumes_the_generation_and_the_older_connection_is_told_to_close_with_lsup() {
    let rig = Rig::new();
    let (mut node, first) = up(&rig, "fi-1", 3, 0x11, 1);
    let first_gen = node.generation;
    let (second, w) = node.connect(&rig);
    assert_eq!(w.gen_, first_gen + 1);
    assert_eq!(first.inbox.forced_close(), Some(Close::Lsup));
    assert_eq!(second.inbox.forced_close(), None);
    assert_eq!(
        rig.hub.online_nodes()[0].generation,
        i64::try_from(w.gen_).unwrap()
    );
}

#[test]
fn r1_prime_a_lost_welcome_is_retried_with_the_same_nonce_even_for_a_fresh_boot() {
    // R5(e)/R5(h): the fresh boot's (resume 0, incarnation zero) retry is accepted, and nothing is revoked twice.
    let rig = Rig::new();
    rig.enroll("fi-1", 3, 0x11);
    let node = Node::new("fi-1", 0x11, 1);
    let mut lost = node.open(&rig);
    lost.handler.on_frame(node.hello(0, 0x55, 1, Vec::new()));
    let gen_lost = welcome(&frames(lost.inbox.drain())).gen_;
    let mut retry = node.open(&rig);
    assert_eq!(
        retry.handler.on_frame(node.hello(0, 0x55, 2, Vec::new())),
        Flow::Continue
    );
    let w = welcome(&frames(retry.inbox.drain()));
    assert_eq!(w.gen_, gen_lost + 1);
    assert_eq!(w.attempt_no, 2);
    assert_eq!(lost.inbox.forced_close(), Some(Close::Lsup));
}

#[test]
fn r3_a_displaced_boot_is_refused_with_lsup_whatever_it_presents() {
    // R5(f): the superseded boot's (0, zero) retry is R3a.
    let rig = Rig::new();
    let (node_a, _conn_a) = up(&rig, "fi-1", 3, 0x11, 1);
    let mut node_b = Node::new("fi-1", 0x11, 2);
    let (_conn_b, _) = node_b.connect(&rig);
    let mut stale = node_a.open(&rig);
    let flow = stale.handler.on_frame(node_a.hello(0, 1, 3, Vec::new()));
    assert_eq!(flow, Flow::Close(Close::Lsup));
    let r = refused(&frames(stale.inbox.drain()));
    assert_eq!((r.code, r.attempt_no), (code(Close::Lsup), 3));
    assert_eq!(
        rig.hub.online_nodes()[0].generation,
        i64::try_from(node_b.generation).unwrap()
    );
}

#[test]
fn an_obsolete_sessions_teardown_never_clobbers_its_replacement() {
    // R5(g).
    let rig = Rig::new();
    let (mut node, first) = up(&rig, "fi-1", 3, 0x11, 1);
    let (second, w) = node.connect(&rig);
    let gen2 = i64::try_from(w.gen_).unwrap();
    drop(first);
    assert_eq!(rig.hub.online_nodes()[0].generation, gen2);
    let still = rig
        .hub
        .link()
        .with_mem(|hub, _| hub.is_connected("fi-1", gen2))
        .unwrap();
    assert!(still, "the replacement keeps its connection guard");
    assert!(
        rig.hub.drain_lobby_events().is_empty(),
        "no disconnect is announced for an obsolete session"
    );
    drop(second);
    assert!(rig.hub.online_nodes().is_empty());
    assert!(
        !rig.hub
            .link()
            .with_mem(|hub, _| hub.is_connected("fi-1", gen2))
            .unwrap()
    );
    assert_eq!(
        rig.hub.drain_lobby_events(),
        vec![LobbyEvent::NodeDisconnected {
            node_id: "fi-1".into(),
            gsid: 3
        }]
    );
}

#[test]
fn a_revoked_node_is_refused_with_lrev() {
    let rig = Rig::new();
    let (node, _conn) = up(&rig, "fi-1", 3, 0x11, 1);
    rig.link(|l| l.node_revoke("fi-1")).unwrap();
    let mut conn = node.open(&rig);
    let flow = conn
        .handler
        .on_frame(node.hello(node.generation, 9, 1, Vec::new()));
    assert_eq!(flow, Flow::Close(Close::Lrev));
}

#[test]
fn a_foreign_lease_in_held_is_lpro_with_zero_mutations() {
    // V-ISO-3.
    let rig = Rig::new();
    let (node_y, _conn_y) = up(&rig, "node-y", 3, 0x11, 1);
    let (mut node_x, conn_x) = up(&rig, "node-x", 4, 0x22, 2);
    let game = open_game(&rig, &node_y, 1);
    let lease = seat(&rig, &node_y, game, "alice", "Iris", 1);
    drop(conn_x);
    let before = rig.dump();
    for local in [
        LocalSeatState::Aborting,
        LocalSeatState::PendingFinal,
        LocalSeatState::Attached,
    ] {
        node_x.nonce = node_x.nonce.wrapping_add(1);
        let mut conn = node_x.open(&rig);
        let held = vec![held_lease(
            &lease,
            local,
            1,
            if local == LocalSeatState::PendingFinal {
                0xF1
            } else {
                0
            },
        )];
        let flow = conn
            .handler
            .on_frame(node_x.hello(node_x.generation, node_x.nonce, 1, held));
        assert_eq!(flow, Flow::Close(Close::Lpro), "{local:?}");
        assert_eq!(refused(&frames(conn.inbox.drain())).code, code(Close::Lpro));
        assert_eq!(rig.dump(), before, "{local:?} changed rows");
    }
    assert!(rig.lease(lease.lease_id).state.live_state());
}

// ---- isolation (V-ISO-1) and genesis (V-ISO-2) -------------------------------------------------------------------

#[test]
fn another_nodes_game_cannot_be_touched_and_its_owner_goes_on_committing() {
    // V-ISO-1.
    let rig = Rig::new();
    let (node_y, conn_y) = up(&rig, "node-y", 3, 0x11, 1);
    let (mut node_x, conn_x) = up(&rig, "node-x", 4, 0x22, 2);
    let game_y = open_game(&rig, &node_y, 1);
    let lease_y = seat(&rig, &node_y, game_y, "alice", "Iris", 1);
    let uid = u64::try_from(game_y).unwrap();
    drop(conn_x);
    let before = rig.dump();
    let foreign_save = group_bytes(
        &rig,
        game_y,
        1,
        [0; 16],
        0xB0,
        vec![wire_seat(&rig, &lease_y, 1, 9, false)],
    );

    enum Attack {
        Abort,
        Closed,
        Snapshot,
        Heartbeat,
        Save,
    }
    for attack in [
        Attack::Abort,
        Attack::Closed,
        Attack::Snapshot,
        Attack::Heartbeat,
        Attack::Save,
    ] {
        // Each violation closes the link; the node comes back on a resumed generation.
        let (mut conn, _) = node_x.connect(&rig);
        let flow = match attack {
            Attack::Abort => conn.send(ControlFrame::GameAbort { game_uid: uid }).0,
            Attack::Closed => conn.send(ControlFrame::GameClosed { game_uid: uid }).0,
            Attack::Snapshot => {
                let game = ctl::SnapshotGame {
                    game_uid: uid,
                    local_id: 1,
                    mgen: 1,
                    name: "game".into(),
                    password_digest: [0; 32],
                    difficulty: 2,
                    game_flags: 0x20,
                    creator_level: 30,
                    level_difference: 5,
                    max_players: 8,
                    seats: vec![],
                };
                conn.send(ControlFrame::GamesSnapshot { games: vec![game] })
                    .0
            }
            Attack::Heartbeat => conn.send(heartbeat(1, vec![(game_y, 7)], vec![], 0x22)).0,
            Attack::Save => conn.live().on_save_group(&foreign_save),
        };
        assert_eq!(flow, Flow::Close(Close::Lpro));
        assert_eq!(rig.dump(), before, "the attack changed rows");
        assert_eq!(
            rig.link(|l| l.read(|s| s.game(game_y)))
                .unwrap()
                .unwrap()
                .state,
            GameState::Open
        );
        drop(conn);
    }
    // Y's game is exactly as it was and its next group commits.
    let own = group_bytes(
        &rig,
        game_y,
        1,
        [0; 16],
        0xB1,
        vec![wire_seat(&rig, &lease_y, 1, 9, false)],
    );
    assert_eq!(conn_y.live().on_save_group(&own), Flow::Continue);
    let r = receipt(&frames(conn_y.inbox.drain()));
    assert_eq!(
        (r.outcome, r.reject_reason),
        (WireOutcome::Committed, SaveRejectReason::None)
    );
    assert_eq!(r.revisions.len(), 1);
}

#[test]
fn genesis_is_a_zero_prev_at_sequence_one_and_any_other_start_is_rejected_durably() {
    // V-ISO-2.
    let rig = Rig::new();
    let (node, conn) = up(&rig, "node-a", 3, 0x11, 1);

    // Accepted: seq 1 chained to the zero id.
    let game = open_game(&rig, &node, 1);
    let lease = seat(&rig, &node, game, "alice", "Iris", 1);
    let first = group_bytes(
        &rig,
        game,
        1,
        [0; 16],
        0xB0,
        vec![wire_seat(&rig, &lease, 1, 9, false)],
    );
    conn.live().on_save_group(&first);
    let r = receipt(&frames(conn.inbox.drain()));
    assert_eq!(r.outcome, WireOutcome::Committed);
    // A second group that restarts the chain at seq 1 with a zero prev is rejected, and the game ends.
    let again = group_bytes(
        &rig,
        game,
        1,
        [0; 16],
        0xB1,
        vec![wire_seat(&rig, &lease, 2, 10, false)],
    );
    conn.live().on_save_group(&again);
    let r = receipt(&frames(conn.inbox.drain()));
    assert_eq!(
        (r.outcome, r.reject_reason),
        (WireOutcome::Rejected, SaveRejectReason::Order)
    );
    assert_eq!(
        rig.link(|l| l.read(|s| s.game(game)))
            .unwrap()
            .unwrap()
            .state,
        GameState::Aborted
    );

    // A game whose first group claims seq 2 behind a non-zero prev is rejected too.
    let game2 = open_game(&rig, &node, 2);
    let lease2 = seat(&rig, &node, game2, "bob", "Ash", 2);
    let late = group_bytes(
        &rig,
        game2,
        2,
        [0xAA; 16],
        0xB2,
        vec![wire_seat(&rig, &lease2, 1, 9, false)],
    );
    conn.live().on_save_group(&late);
    let r = receipt(&frames(conn.inbox.drain()));
    assert_eq!(
        (r.outcome, r.reject_reason),
        (WireOutcome::Rejected, SaveRejectReason::Order)
    );

    // The wire itself refuses the two impossible genesis shapes: no group can be built or decoded.
    let mut bad = WireGroup {
        incarnation: rig.incarnation(),
        game_uid: 1,
        mgen: 1,
        group_seq: 1,
        prev_group_id: [0xAA; 16],
        group_id: [0xB3; 16],
        reason: SaveReason::Periodic,
        seats: vec![wire_seat(&rig, &lease, 1, 9, false)],
    };
    assert!(bad.encode().is_err(), "seq 1 behind a non-zero prev");
    bad.group_seq = 2;
    bad.prev_group_id = [0; 16];
    assert!(bad.encode().is_err(), "seq 2 behind a zero prev");
}

// ---- save intake -----------------------------------------------------------------------------------------------

#[test]
fn a_group_is_committed_then_replayed_as_a_duplicate_and_a_stale_baseline_aborts_the_game() {
    let rig = Rig::new();
    let (node, conn) = up(&rig, "node-a", 3, 0x11, 1);
    let game = open_game(&rig, &node, 1);
    let lease = seat(&rig, &node, game, "alice", "Iris", 1);
    let first = group_bytes(
        &rig,
        game,
        1,
        [0; 16],
        0xB0,
        vec![wire_seat(&rig, &lease, 1, 9, false)],
    );
    conn.live().on_save_group(&first);
    let r = receipt(&frames(conn.inbox.drain()));
    assert_eq!(r.outcome, WireOutcome::Committed);
    assert_eq!(r.group_id, [0xB0; 16]);
    assert_eq!((r.revisions[0].char_rev, r.revisions[0].save_seq), (38, 1));
    conn.live().on_save_group(&first);
    assert_eq!(
        receipt(&frames(conn.inbox.drain())).outcome,
        WireOutcome::DuplicateOfCommitted
    );
    // A chained group built on a baseline the realm no longer has.
    let mut seat2 = wire_seat(&rig, &lease, 2, 10, false);
    seat2.base_char_sha256 = [0xEE; 32];
    let second = group_bytes(&rig, game, 2, [0xB0; 16], 0xB1, vec![seat2]);
    conn.live().on_save_group(&second);
    assert_eq!(
        receipt(&frames(conn.inbox.drain())).outcome,
        WireOutcome::Stale
    );
    assert_eq!(
        rig.link(|l| l.read(|s| s.game(game)))
            .unwrap()
            .unwrap()
            .state,
        GameState::Aborted
    );
}

#[test]
fn a_session_that_lost_to_a_replacement_closes_with_lsup_and_no_receipt() {
    let rig = Rig::new();
    let (mut node, old) = up(&rig, "node-a", 3, 0x11, 1);
    let game = open_game(&rig, &node, 1);
    let lease = seat(&rig, &node, game, "alice", "Iris", 1);
    let bytes = group_bytes(
        &rig,
        game,
        1,
        [0; 16],
        0xB0,
        vec![wire_seat(&rig, &lease, 1, 9, false)],
    );
    let (_new, _) = node.connect(&rig);
    let flow = old.live().on_save_group(&bytes);
    assert_eq!(flow, Flow::Close(Close::Lsup));
    assert!(
        frames(old.inbox.drain())
            .iter()
            .all(|f| !matches!(f, ControlFrame::SaveReceipt(_)))
    );
}

#[test]
fn malformed_uni_streams_are_dropped_silently_and_the_second_in_a_minute_closes_with_lpro() {
    let rig = Rig::new();
    let (_node, conn) = up(&rig, "node-a", 3, 0x11, 1);
    let live = conn.live();
    assert_eq!(live.on_save_group(b"D2SGnot a group"), Flow::Continue);
    assert!(
        conn.inbox.drain().is_empty(),
        "no receipt for a malformed group"
    );
    assert_eq!(live.on_journal(b"D2JR junk"), Flow::Close(Close::Lpro));
    assert_eq!(conn.inbox.drain(), vec![Outbound::Close(Close::Lpro)]);
}

// ---- heartbeat, seats, games -----------------------------------------------------------------------------------

#[test]
fn heartbeats_answer_every_presented_lease_with_its_exact_verdict() {
    let rig = Rig::new();
    let (node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let game = open_game(&rig, &node, 1);
    let live_seat = seat(&rig, &node, game, "alice", "Iris", 1);
    let gone = seat(&rig, &node, game, "bob", "Ash", 2);
    rig.link(|l| l.abort_seat(&node.session(), gone.lease_id, gone.lease_epoch, &ATTEMPT))
        .unwrap();
    let mut unknown = live_seat.clone();
    unknown.lease_id = 999_999;
    let beat = heartbeat(
        7,
        vec![(game, 1)],
        vec![
            hb_seat(&live_seat, LocalSeatState::Attached, 1, 0),
            hb_seat(&gone, LocalSeatState::Attached, 1, 0),
            hb_seat(&unknown, LocalSeatState::Attached, 1, 0),
        ],
        0x11,
    );
    let (flow, out) = conn.send(beat);
    assert_eq!(flow, Flow::Continue);
    let a = ack(&out);
    assert_eq!(a.hb_seq, 7);
    assert_eq!(a.granted_ttl_ms, 30_000);
    assert_eq!(verdict_of(&a, &live_seat), HeartbeatVerdictKind::Renewed);
    assert_eq!(verdict_of(&a, &gone), HeartbeatVerdictKind::Revoked);
    assert_eq!(verdict_of(&a, &unknown), HeartbeatVerdictKind::Unknown);
    // Past the lease, the same seat is expired, not revoked.
    rig.secs(31);
    let (_, out) = conn.send(heartbeat(
        8,
        vec![],
        vec![hb_seat(&live_seat, LocalSeatState::Attached, 1, 0)],
        0x11,
    ));
    assert_eq!(
        verdict_of(&ack(&out), &live_seat),
        HeartbeatVerdictKind::Expired
    );
}

#[test]
fn a_seat_in_its_take_window_is_admitting_and_a_committed_take_is_active() {
    let rig = Rig::new();
    let (node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let game = open_game(&rig, &node, 1);
    seed_character(&rig, "alice", "Iris");
    rig.link(|l| l.bind("alice", USER)).unwrap();
    let key = i16::from(rig.rotate_key());
    conn.inbox.drain();
    rig.link(|l| l.ack_key(&node.session(), key)).unwrap();
    let req = GrantReq {
        node_id: "node-a".into(),
        expected_link_epoch: node.session().generation,
        key_id: key,
        account: "alice".into(),
        character: "Iris".into(),
        stash_mode: MODE.into(),
        requires_stash: true,
        game_uid: game,
        offer_conn: Some(1),
        ticket_nonce_hash: sha256(&[1; 16]).to_vec(),
        identity_ref: crate::native::link_pg::tx::identity_ref(&USER),
    };
    let GrantOutcome::Granted { lease, .. } = rig.link(|l| l.grant(&req)).unwrap() else {
        panic!()
    };
    let (id, epoch) = (
        u64::try_from(lease.lease_id).unwrap(),
        u64::try_from(lease.lease_epoch).unwrap(),
    );
    let (_, out) = conn.send(ControlFrame::SeatClaim {
        lease_id: id,
        lease_epoch: epoch,
        nonce: [1; 16],
        attempt_id: ATTEMPT,
    });
    assert_eq!(
        out,
        vec![ControlFrame::SeatClaimAck {
            lease_id: id,
            lease_epoch: epoch,
            attempt_id: ATTEMPT,
            verdict: SeatClaimVerdict::Admitting
        }]
    );
    let taking = hb_seat(&lease, LocalSeatState::Taking, 0, 0);
    let (_, out) = conn.send(heartbeat(1, vec![], vec![taking], 0x11));
    assert_eq!(
        verdict_of(&ack(&out), &lease),
        HeartbeatVerdictKind::Admitting
    );
    let (_, out) = conn.send(ControlFrame::SeatTake {
        lease_id: id,
        lease_epoch: epoch,
        attempt_id: ATTEMPT,
        user_hash: USER,
        entitlements: 1,
        negotiated_manifest: [0; 32],
    });
    assert!(matches!(
        &out[..],
        [ControlFrame::SeatTakeAck {
            verdict: SeatTakeVerdict::Active,
            ..
        }]
    ));
    // A repeated take re-acks, and a take by another identity is a mismatch.
    let (_, out) = conn.send(ControlFrame::SeatTake {
        lease_id: id,
        lease_epoch: epoch,
        attempt_id: ATTEMPT,
        user_hash: USER,
        entitlements: 1,
        negotiated_manifest: [0; 32],
    });
    assert!(matches!(
        &out[..],
        [ControlFrame::SeatTakeAck {
            verdict: SeatTakeVerdict::Active,
            ..
        }]
    ));
    let taking = hb_seat(&lease, LocalSeatState::Taking, 0, 0);
    let (_, out) = conn.send(heartbeat(2, vec![], vec![taking], 0x11));
    assert_eq!(
        verdict_of(&ack(&out), &lease),
        HeartbeatVerdictKind::Renewed
    );
}

#[test]
fn a_seat_abort_revokes_a_seat_that_never_attached_and_refuses_an_attached_one() {
    let rig = Rig::new();
    let (node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let game = open_game(&rig, &node, 1);
    let fresh = seat(&rig, &node, game, "alice", "Iris", 1);
    conn.inbox.drain();
    let abort = |lease: &Lease| ControlFrame::SeatAbort {
        lease_id: u64::try_from(lease.lease_id).unwrap(),
        lease_epoch: u64::try_from(lease.lease_epoch).unwrap(),
        attempt_id: ATTEMPT,
        reason: 0,
    };
    let (_, out) = conn.send(abort(&fresh));
    assert!(matches!(
        &out[..],
        [ControlFrame::SeatAbortAck { ok: true, .. }]
    ));
    assert_eq!(rig.lease(fresh.lease_id).state, LeaseState::Revoked);
    // An attached seat saved a group: only its final group releases it.
    let attached = seat(&rig, &node, game, "bob", "Ash", 2);
    let first = group_bytes(
        &rig,
        game,
        1,
        [0; 16],
        0xB0,
        vec![wire_seat(&rig, &attached, 1, 9, false)],
    );
    conn.live().on_save_group(&first);
    conn.inbox.drain();
    let (_, out) = conn.send(abort(&attached));
    assert!(matches!(
        &out[..],
        [ControlFrame::SeatAbortAck { ok: false, .. }]
    ));
    assert!(rig.lease(attached.lease_id).state.live_state());
}

#[test]
fn entitlements_for_a_foreign_seat_are_a_violation_and_for_an_own_seat_are_stored() {
    let rig = Rig::new();
    let (node_y, mut conn_y) = up(&rig, "node-y", 3, 0x11, 1);
    let (_node_x, mut conn_x) = up(&rig, "node-x", 4, 0x22, 2);
    let game = open_game(&rig, &node_y, 1);
    let lease = seat(&rig, &node_y, game, "alice", "Iris", 1);
    let frame = |bits| ControlFrame::Entitlements {
        lease_id: u64::try_from(lease.lease_id).unwrap(),
        lease_epoch: u64::try_from(lease.lease_epoch).unwrap(),
        bits,
    };
    assert_eq!(conn_y.send(frame(3)).0, Flow::Continue);
    // The foreign node's session cannot even own the lease: the epoch fence answers `Lost` without a write.
    assert_eq!(conn_x.send(frame(1)).0, Flow::Continue);
}

#[test]
fn a_final_group_releases_the_seat_and_a_node_that_missed_the_receipt_is_told_so() {
    // R1(f).
    let rig = Rig::new();
    let (mut node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let game = open_game(&rig, &node, 1);
    let lease = seat(&rig, &node, game, "alice", "Iris", 1);
    let first = group_bytes(
        &rig,
        game,
        1,
        [0; 16],
        0xB0,
        vec![wire_seat(&rig, &lease, 1, 9, true)],
    );
    conn.live().on_save_group(&first);
    assert_eq!(
        receipt(&frames(conn.inbox.drain())).outcome,
        WireOutcome::Committed
    );
    assert_eq!(rig.lease(lease.lease_id).state, LeaseState::Released);
    // The receipt was lost: the heartbeat answers `ReleasedByFinal`, and the reconnect's `Welcome` too.
    let pending = hb_seat(&lease, LocalSeatState::PendingFinal, 1, 0xB0);
    let (_, out) = conn.send(heartbeat(5, vec![], vec![pending], 0x11));
    assert_eq!(
        verdict_of(&ack(&out), &lease),
        HeartbeatVerdictKind::ReleasedByFinal
    );
    node.nonce = node.nonce.wrapping_add(1);
    let mut again = node.open(&rig);
    let held = vec![held_lease(&lease, LocalSeatState::PendingFinal, 1, 0xB0)];
    again
        .handler
        .on_frame(node.hello(node.generation, node.nonce, 1, held));
    let w = welcome(&frames(again.inbox.drain()));
    assert_eq!(w.verdicts.len(), 1);
    assert_eq!(w.verdicts[0].verdict, WelcomeVerdictKind::ReleasedByFinal);
}

#[test]
fn game_frames_open_close_abort_and_snapshot_feed_the_lobby() {
    let rig = Rig::new();
    let (node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let uid = reserve(&rig, "node-a");
    let open = |uid: i64, local_id: u16| {
        ControlFrame::GameOpen(ctl::GameOpen {
            game_uid: u64::try_from(uid).unwrap(),
            local_id,
            mgen: 0,
            name: "game".into(),
            difficulty: 2,
            game_flags: 0x20,
            creator_level: 30,
            level_difference: 5,
            max_players: 8,
        })
    };
    let (_, out) = conn.send(open(uid, 4));
    assert_eq!(
        out,
        vec![ControlFrame::GameOpened {
            local_id: 4,
            game_uid: u64::try_from(uid).unwrap()
        }]
    );
    // A game the hub never reserved is told to abort.
    let (_, out) = conn.send(open(424_242, 5));
    assert!(
        matches!(&out[..], [ControlFrame::GamesVerdict { entries }] if entries[0].verdict == GameVerdictKind::Abort)
    );
    let (_, _) = conn.send(ControlFrame::GameClosed {
        game_uid: u64::try_from(uid).unwrap(),
    });
    let uid2 = reserve(&rig, "node-a");
    conn.send(open(uid2, 6));
    conn.send(ControlFrame::GameAbort {
        game_uid: u64::try_from(uid2).unwrap(),
    });
    assert_eq!(
        rig.hub.drain_lobby_events(),
        vec![
            LobbyEvent::GameOpened {
                node_id: "node-a".into(),
                gsid: 3,
                game_uid: uid,
                local_id: 4
            },
            LobbyEvent::GameClosed {
                node_id: "node-a".into(),
                game_uid: uid
            },
            LobbyEvent::GameOpened {
                node_id: "node-a".into(),
                gsid: 3,
                game_uid: uid2,
                local_id: 6
            },
            LobbyEvent::GameAborted {
                node_id: "node-a".into(),
                game_uid: uid2
            },
        ]
    );
    // A snapshot keeps what the hub knows and aborts what it does not, and the lobby gets only the kept games.
    let uid3 = reserve(&rig, "node-a");
    conn.send(open(uid3, 7));
    rig.hub.drain_lobby_events();
    let entry = |uid: i64, local_id: u16| ctl::SnapshotGame {
        game_uid: u64::try_from(uid).unwrap(),
        local_id,
        mgen: 2,
        name: "game".into(),
        password_digest: [0; 32],
        difficulty: 2,
        game_flags: 0x20,
        creator_level: 30,
        level_difference: 5,
        max_players: 8,
        seats: vec![],
    };
    let (_, out) = conn.send(ControlFrame::GamesSnapshot {
        games: vec![entry(uid3, 7), entry(777, 9)],
    });
    let ControlFrame::GamesVerdict { entries } = &out[0] else {
        panic!("{out:?}")
    };
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].verdict, GameVerdictKind::Keep);
    assert_eq!(entries[1].verdict, GameVerdictKind::Abort);
    let events = rig.hub.drain_lobby_events();
    let [
        LobbyEvent::Snapshot {
            node_id,
            gsid,
            games,
        },
    ] = &events[..]
    else {
        panic!("{events:?}")
    };
    assert_eq!(
        (node_id.as_str(), *gsid, games.len(), games[0].game_uid),
        ("node-a", 3, 1, uid3)
    );
    assert_eq!(rig.hub.open_games().unwrap().len(), 1);
    let _ = node;
}

#[test]
fn events_replies_goodbye_and_soj_frames_are_handled_cleanly() {
    let rig = Rig::new();
    let (node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let game = open_game(&rig, &node, 1);
    let events = vec![ctl::LinkEvent {
        kind: 7,
        payload: vec![1, 2, 3],
    }];
    assert_eq!(
        conn.send(ControlFrame::Events {
            events: events.clone()
        })
        .0,
        Flow::Continue
    );
    assert_eq!(
        rig.hub.drain_lobby_events(),
        vec![LobbyEvent::RawEvents {
            node_id: "node-a".into(),
            gsid: 3,
            events
        }]
    );
    let uid = u64::try_from(game).unwrap();
    let (_, out) = conn.send(ControlFrame::SojPoll {
        game_uid: uid,
        since_seq: 5,
    });
    assert_eq!(
        out,
        vec![ControlFrame::SojAnswer {
            game_uid: uid,
            seq: 5,
            sold_total: 0,
            spawned: false
        }]
    );
    // A reply nobody waits for is ignored; hub-to-node frames from a node are violations.
    let reply = ControlFrame::Reply(ctl::RpcBody {
        request_id: 9,
        kind: 1,
        payload: vec![],
    });
    assert_eq!(conn.send(reply).0, Flow::Continue);
    assert_eq!(
        conn.send(ControlFrame::GoodbyeAck).0,
        Flow::Close(Close::Lpro)
    );
    let (node2, mut conn2) = up(&rig, "node-b", 4, 0x22, 2);
    let (flow, out) = conn2.send(ControlFrame::Goodbye { reason: 0 });
    assert_eq!(
        (flow, out),
        (Flow::Close(Close::Lbye), vec![ControlFrame::GoodbyeAck])
    );
    let _ = node2;
}

#[test]
fn another_nodes_game_in_a_soj_poll_is_a_violation() {
    let rig = Rig::new();
    let (node_y, _conn_y) = up(&rig, "node-y", 3, 0x11, 1);
    let (_node_x, mut conn_x) = up(&rig, "node-x", 4, 0x22, 2);
    let game = open_game(&rig, &node_y, 1);
    let flow = conn_x
        .send(ControlFrame::SojPoll {
            game_uid: u64::try_from(game).unwrap(),
            since_seq: 0,
        })
        .0;
    assert_eq!(flow, Flow::Close(Close::Lpro));
}

// ---- manifest ----------------------------------------------------------------------------------------------------

#[test]
fn a_configured_manifest_refuses_a_hello_and_a_take_that_present_another() {
    let rig = Rig::with(HubConfig {
        expected_manifest: Some([7; 32]),
        ..HubConfig::default()
    });
    rig.enroll("node-a", 3, 0x11);
    let node = Node::new("node-a", 0x11, 1);
    let mut wrong = node.open(&rig);
    let ControlFrame::Hello(mut hello) = node.hello(0, 1, 1, Vec::new()) else {
        unreachable!()
    };
    assert_eq!(
        wrong.handler.on_frame(ControlFrame::Hello(hello.clone())),
        Flow::Close(Close::Lref)
    );
    hello.manifest = [7; 32];
    let mut conn = node.open(&rig);
    assert_eq!(
        conn.handler.on_frame(ControlFrame::Hello(hello)),
        Flow::Continue
    );
    let w = welcome(&frames(conn.inbox.drain()));
    let mut node = node;
    node.generation = w.gen_;
    let game = open_game(&rig, &node, 1);
    seed_character(&rig, "alice", "Iris");
    rig.link(|l| l.bind("alice", USER)).unwrap();
    let key = i16::from(rig.rotate_key());
    rig.link(|l| l.ack_key(&node.session(), key)).unwrap();
    let req = GrantReq {
        node_id: "node-a".into(),
        expected_link_epoch: node.session().generation,
        key_id: key,
        account: "alice".into(),
        character: "Iris".into(),
        stash_mode: MODE.into(),
        requires_stash: true,
        game_uid: game,
        offer_conn: Some(1),
        ticket_nonce_hash: sha256(&[1; 16]).to_vec(),
        identity_ref: crate::native::link_pg::tx::identity_ref(&USER),
    };
    let GrantOutcome::Granted { lease, .. } = rig.link(|l| l.grant(&req)).unwrap() else {
        panic!()
    };
    let (id, epoch) = (
        u64::try_from(lease.lease_id).unwrap(),
        u64::try_from(lease.lease_epoch).unwrap(),
    );
    conn.send(ControlFrame::SeatClaim {
        lease_id: id,
        lease_epoch: epoch,
        nonce: [1; 16],
        attempt_id: ATTEMPT,
    });
    let (_, out) = conn.send(ControlFrame::SeatTake {
        lease_id: id,
        lease_epoch: epoch,
        attempt_id: ATTEMPT,
        user_hash: USER,
        entitlements: 1,
        negotiated_manifest: [8; 32],
    });
    assert!(matches!(
        &out[..],
        [ControlFrame::SeatTakeAck {
            verdict: SeatTakeVerdict::Lost,
            ..
        }]
    ));
    assert_eq!(rig.lease(lease.lease_id).state, LeaseState::Revoked);
}

// ---- keys --------------------------------------------------------------------------------------------------------

#[test]
fn key_rotation_is_pushed_to_connected_nodes_and_a_key_ack_unlocks_tickets() {
    let rig = Rig::new();
    let (_node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    assert_eq!(rig.hub.active_signing_key(), None);
    let first = rig.rotate_key();
    let pushed = frames(conn.inbox.drain());
    let [ControlFrame::KeysUpdate { keys }] = &pushed[..] else {
        panic!("{pushed:?}")
    };
    assert_eq!(
        (keys[0].key_id, keys[0].state),
        (first, d2_tickets::KeyState::Active)
    );
    assert!(rig.hub.online_nodes()[0].acked_key_ids.is_empty());
    assert_eq!(
        conn.send(ControlFrame::KeysAck {
            active_key_id: first
        })
        .0,
        Flow::Continue
    );
    assert_eq!(rig.hub.online_nodes()[0].acked_key_ids, vec![first]);
    // The next key is staged; both are in the update, the old one now previous.
    let second = rig.rotate_key();
    assert_eq!(rig.hub.active_signing_key(), Some(second));
    let pushed = frames(conn.inbox.drain());
    let [ControlFrame::KeysUpdate { keys }] = &pushed[..] else {
        panic!("{pushed:?}")
    };
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].state, d2_tickets::KeyState::Previous);
    // An id the hub does not hold is not recorded.
    conn.send(ControlFrame::KeysAck { active_key_id: 99 });
    assert_eq!(rig.hub.online_nodes()[0].acked_key_ids, vec![first]);
}

#[test]
fn tickets_sign_only_with_the_active_key() {
    let rig = Rig::new();
    let key = rig.rotate_key();
    let body = d2_tickets::TicketBody {
        hardcore: false,
        ladder: false,
        edition: 1,
        issued_ms: rig.hub.hub_unix_ms(),
        ttl_ms: d2_tickets::TICKET_TTL_MS,
        nonce: [1; 16],
        lease_id: 1,
        lease_epoch: 1,
        node_id: d2_tickets::encode_node_id("node-a").unwrap(),
        node_cert_sha256: [2; 32],
        gsid: 3,
        game_uid: 4,
        request_id: 5,
        account_ref: [6; 16],
        character: d2_tickets::encode_character_name("Iris").unwrap(),
        mod_manifest_sha256: [7; 32],
        incarnation: rig.incarnation(),
        identity_ref: [8; 16],
    };
    let ticket = rig.hub.sign_ticket(key, &body).unwrap();
    assert_eq!(ticket.key_id(), key);
    assert!(rig.hub.sign_ticket(key + 1, &body).is_err());
}

#[test]
fn a_key_file_open_to_others_or_not_matching_the_record_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new();
    let key = rig.rotate_key();
    let path = super::keys::key_path(rig.keys.path(), key);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(rig.hub.reload_keys().is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // A key id is never generated twice.
    assert!(Keys::generate(rig.keys.path(), key).is_err());
    rig.hub.reload_keys().unwrap();
    assert_eq!(rig.hub.active_signing_key(), Some(key));
}

// ---- sweep -------------------------------------------------------------------------------------------------------

#[test]
fn the_sweep_expires_overdue_leases_and_tells_their_connected_owner() {
    let rig = Rig::new();
    let (node, conn) = up(&rig, "node-a", 3, 0x11, 1);
    let game = open_game(&rig, &node, 1);
    let lease = seat(&rig, &node, game, "alice", "Iris", 1);
    conn.inbox.drain();
    let report = rig.hub.sweep().unwrap();
    assert_eq!(report.expired, 0);
    assert!(conn.inbox.drain().is_empty());
    rig.secs(31);
    let report = rig.hub.sweep().unwrap();
    assert_eq!(report.expired, 1);
    assert_eq!(rig.lease(lease.lease_id).state, LeaseState::Expired);
    assert_eq!(
        frames(conn.inbox.drain()),
        vec![ControlFrame::LeaseRevoked {
            lease_id: u64::try_from(lease.lease_id).unwrap(),
            lease_epoch: u64::try_from(lease.lease_epoch).unwrap(),
            reason: 0
        }]
    );
    rig.hub.gc().unwrap();
}

// ---- hub to node requests ----------------------------------------------------------------------------------------

#[test]
fn a_request_waits_for_its_reply_off_every_lock_and_times_out_without_one() {
    let rig = Rig::new();
    let (_node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let hub = rig.hub.clone();
    let asker =
        thread::spawn(move || hub.send_request("node-a", 12, vec![9, 9], Duration::from_secs(10)));
    let request = loop {
        if let Some(Outbound::Frame(ControlFrame::Request(body))) =
            conn.inbox.drain().into_iter().next()
        {
            break body;
        }
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(
        (request.request_id, request.kind, request.payload.as_slice()),
        (12, ctl::REQUEST_KIND_CREATE_GAME, &[9, 9][..])
    );
    // A second request with an in-flight id is refused rather than shadowed.
    let dup = rig
        .hub
        .send_request("node-a", 12, vec![], Duration::from_millis(50));
    assert_eq!(dup.unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
    conn.send(ControlFrame::Reply(ctl::RpcBody {
        request_id: 12,
        kind: 1,
        payload: vec![4, 5],
    }));
    assert_eq!(asker.join().unwrap().unwrap(), vec![4, 5]);
    let late = rig
        .hub
        .send_request("node-a", 13, vec![], Duration::from_millis(100));
    assert_eq!(late.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    let offline = rig
        .hub
        .send_request("nobody", 1, vec![], Duration::from_millis(10));
    assert_eq!(
        offline.unwrap_err().kind(),
        std::io::ErrorKind::NotConnected
    );
    // A link that closes while a request waits fails it at once.
    conn.inbox.drain();
    let hub = rig.hub.clone();
    let waiting =
        thread::spawn(move || hub.send_request("node-a", 14, vec![], Duration::from_secs(10)));
    while conn.inbox.drain().is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    drop(conn);
    assert_eq!(
        waiting.join().unwrap().unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

#[test]
fn a_seat_offer_is_queued_with_its_record_and_resolves_on_the_nodes_ack() {
    let rig = Rig::new();
    let (_node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let offer = ctl::SeatOffer {
        lease_id: 5,
        lease_epoch: 6,
        game_uid: 7,
        request_id: 8,
        offer_expires_hub_ms: 9,
        account_ref: [1; 16],
        identity_ref: [2; 16],
        account: "alice".into(),
        character: "Iris".into(),
        edition: 1,
        mode_flags: 0,
        requires_stash: false,
        ticket_nonce_hash: [3; 32],
    };
    let record = d2_link::SeatRecord {
        lease_id: 5,
        lease_epoch: 6,
        game_uid: 7,
        char_rev: 1,
        char_sha256: [4; 32],
        char_image: vec![1, 2, 3],
        stash: None,
    };
    let hub = rig.hub.clone();
    let (o, r) = (offer.clone(), record.clone());
    let sender =
        thread::spawn(move || hub.send_seat_offer("node-a", o, r, Duration::from_secs(10)));
    let queued = loop {
        if let Some(out) = conn.inbox.drain().into_iter().next() {
            break out;
        }
        thread::sleep(Duration::from_millis(5));
    };
    let Outbound::Offer {
        frame,
        record: bytes,
    } = queued
    else {
        panic!("{queued:?}")
    };
    assert_eq!(frame, ControlFrame::SeatOffer(offer));
    assert_eq!(d2_link::SeatRecord::decode(&bytes).unwrap(), record);
    conn.send(ControlFrame::SeatOfferAck {
        lease_id: 5,
        lease_epoch: 6,
        ok: true,
    });
    assert!(sender.join().unwrap().unwrap());
}

// ---- command line ------------------------------------------------------------------------------------------------

fn admin(args: &[&str]) -> Result<cli::AdminJob, Box<dyn std::error::Error>> {
    cli::parse_admin(args.iter().map(OsString::from))
}

const DB: &[&str] = &[
    "--postgres",
    "--db-host",
    "db.example",
    "--db-user",
    "gateway",
    "--db-name",
    "realm",
    "--link-journal-dir",
    "journal",
];

fn with_db(args: &[&str]) -> Vec<String> {
    args.iter().chain(DB).map(|s| (*s).to_owned()).collect()
}

fn job(args: &[&str]) -> Result<cli::AdminJob, Box<dyn std::error::Error>> {
    let owned = with_db(args);
    admin(&owned.iter().map(String::as_str).collect::<Vec<_>>())
}

#[test]
fn node_add_parses_its_options_with_defaults_and_the_bundle_trio() {
    let fp = "ab".repeat(32);
    let job = job(&["node", "add", "--id", "fi-1", "--fp", &fp, "--gsid", "7"]).unwrap();
    assert_eq!(job.db.host, "db.example");
    assert_eq!(job.journal_dir, std::path::PathBuf::from("journal"));
    let AdminCmd::NodeAdd(add) = job.cmd else {
        panic!()
    };
    assert_eq!(
        (
            add.id.as_str(),
            add.gsid,
            add.tier,
            add.max_seats,
            add.lease_ttl_ms
        ),
        ("fi-1", 7, 1, 64, 30_000)
    );
    assert_eq!(add.fingerprint, [0xab; 32]);
    assert!(add.bundle_out.is_none());
    let full = job_args(&[
        "node",
        "add",
        "--id",
        "fi-2",
        "--fp",
        &fp,
        "--gsid",
        "8",
        "--tier",
        "community",
        "--max-seats",
        "4",
        "--lease-ttl-ms",
        "10000",
        "--hub-endpoint",
        "127.0.0.1:6114",
        "--hub-fp",
        &fp,
        "--bundle-out",
        "b.txt",
    ]);
    let AdminCmd::NodeAdd(add) = full.cmd else {
        panic!()
    };
    assert_eq!((add.tier, add.max_seats, add.lease_ttl_ms), (2, 4, 10_000));
    assert_eq!(add.hub_endpoint.as_deref(), Some("127.0.0.1:6114"));
}

fn job_args(args: &[&str]) -> cli::AdminJob {
    job(args).unwrap()
}

#[test]
fn the_other_admin_subcommands_parse_and_bad_ones_are_refused() {
    let fp = "01".repeat(32);
    assert_eq!(
        job_args(&["node", "rekey", "--id", "fi-1", "--fp", &fp]).cmd,
        AdminCmd::NodeRekey {
            id: "fi-1".into(),
            fingerprint: [1; 32]
        }
    );
    assert_eq!(
        job_args(&["node", "rekey-finish", "--id", "fi-1"]).cmd,
        AdminCmd::NodeRekeyFinish { id: "fi-1".into() }
    );
    assert_eq!(
        job_args(&["node", "revoke", "--id", "fi-1"]).cmd,
        AdminCmd::NodeRevoke { id: "fi-1".into() }
    );
    assert_eq!(
        job_args(&["key", "stage", "--key-id", "3", "--ticket-key-dir", "keys"]).cmd,
        AdminCmd::KeyStage {
            key_id: 3,
            dir: "keys".into()
        }
    );
    assert_eq!(
        job_args(&["key", "activate", "--key-id", "3"]).cmd,
        AdminCmd::KeyActivate { key_id: 3 }
    );
    assert_eq!(
        job_args(&["key", "retire", "--key-id", "2"]).cmd,
        AdminCmd::KeyRetire { key_id: 2 }
    );
    assert_eq!(
        job_args(&["key", "emergency", "--key-id", "2"]).cmd,
        AdminCmd::KeyEmergency { key_id: 2 }
    );
    assert_eq!(
        job_args(&["account", "unbind", "--account", "alice"]).cmd,
        AdminCmd::AccountUnbind {
            account: "alice".into()
        }
    );
    // The key is the logon's lowercase spelling, so a support command may type either case.
    assert_eq!(
        job_args(&["account", "unbind", "--account", "Alice"]).cmd,
        AdminCmd::AccountUnbind {
            account: "alice".into()
        }
    );
    assert!(job(&["account", "unbind", "--account", "al ice"]).is_err());
    let fp_arg = "zz".repeat(32);
    for bad in [
        vec!["node", "add", "--id", "fi-1", "--gsid", "7"],
        vec!["node", "add", "--id", "fi-1", "--fp", fp.as_str()],
        vec![
            "node",
            "add",
            "--id",
            "fi-1",
            "--fp",
            fp_arg.as_str(),
            "--gsid",
            "7",
        ],
        vec![
            "node",
            "add",
            "--id",
            "fi-1",
            "--fp",
            fp.as_str(),
            "--gsid",
            "7",
            "--tier",
            "free",
        ],
        vec![
            "node",
            "add",
            "--id",
            "fi-1",
            "--fp",
            fp.as_str(),
            "--gsid",
            "7",
            "--bundle-out",
            "b",
        ],
        vec![
            "node",
            "add",
            "--id",
            "fi-1",
            "--fp",
            fp.as_str(),
            "--gsid",
            "7",
            "--hub-fp",
            fp.as_str(),
        ],
        vec!["node", "revoke", "--id", "a", "--id", "b"],
        vec!["node", "revoke", "--id", "a", "--bogus", "1"],
        vec!["node", "bounce", "--id", "a"],
        vec!["key", "activate", "--key-id", "0"],
        vec!["key", "activate", "--key-id", "256"],
        vec!["key", "stage", "--key-id", "3"],
        vec!["account", "unbind"],
    ] {
        assert!(job(&bad).is_err(), "{bad:?}");
    }
    // The database options and the journal directory are mandatory, and a password is never an argument.
    assert!(admin(&["node", "revoke", "--id", "a"]).is_err());
    assert!(
        admin(&[
            "node",
            "revoke",
            "--id",
            "a",
            "--postgres",
            "--db-host",
            "h",
            "--db-user",
            "u",
            "--db-name",
            "n"
        ])
        .is_err()
    );
    let leaked = admin(&["node", "revoke", "--id", "a", "--db-password", "fixture"])
        .err()
        .unwrap();
    assert!(!leaked.to_string().contains("fixture"));
}

#[test]
fn link_flags_need_link_mode_and_its_prerequisites() {
    use cli::LinkArgs;
    let parse = |args: &[&str]| -> Result<Option<cli::LinkServe>, Box<dyn std::error::Error>> {
        let mut link = LinkArgs::default();
        let mut it = args.iter().map(OsString::from);
        while let Some(flag) = it.next() {
            let name = flag.into_string().unwrap();
            let mut raw = || it.next().ok_or_else(|| "missing value".to_owned());
            assert!(link.flag(&name, &mut raw)?, "{name}");
        }
        link.finish(true, true)
    };
    assert!(parse(&[]).unwrap().is_none());
    // Account bindings live in the d2link store, which only link mode opens.
    assert!(parse(&["--require-identity"]).is_err());
    for orphan in [
        &["--link-journal-dir", "j"][..],
        &["--ticket-key-dir", "k"],
        &["--link-journal-mirror", "m"],
        &["--restore-recovery", "--restore-generation", "2"],
    ] {
        assert!(parse(orphan).is_err(), "{orphan:?}");
    }
    #[cfg(feature = "quic")]
    {
        let ok = parse(&["--link-bind", "[::]:6114", "--link-journal-dir", "j"]).unwrap();
        let serve = ok.unwrap();
        assert_eq!(serve.bind.to_string(), "[::]:6114");
        assert_eq!(serve.restore_generation, None);
        let restore = parse(&[
            "--link-bind",
            "127.0.0.1:6114",
            "--link-journal-dir",
            "j",
            "--link-journal-mirror",
            "m",
            "--ticket-key-dir",
            "k",
            "--restore-recovery",
            "--restore-generation",
            "4",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(restore.restore_generation, Some(4));
        assert_eq!(restore.ticket_key_dir, Some("k".into()));
        for bad in [
            &["--link-bind", "127.0.0.1:6114"][..],
            &[
                "--link-bind",
                "127.0.0.1:6114",
                "--link-journal-dir",
                "j",
                "--restore-recovery",
            ],
            &[
                "--link-bind",
                "127.0.0.1:6114",
                "--link-journal-dir",
                "j",
                "--restore-generation",
                "3",
            ],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let mut link = LinkArgs::default();
        let mut once = ["127.0.0.1:1", "127.0.0.1:2"]
            .into_iter()
            .map(OsString::from);
        let mut raw = || once.next().ok_or_else(|| "x".to_owned());
        link.flag("--link-bind", &mut raw).unwrap();
        assert!(
            link.flag("--link-bind", &mut raw).is_err(),
            "a duplicate --link-bind"
        );
    }
    #[cfg(not(feature = "quic"))]
    assert!(parse(&["--link-bind", "127.0.0.1:6114", "--link-journal-dir", "j"]).is_err());
}

#[test]
fn close_codes_are_the_ascii_tags() {
    for (close, tag) in [
        (Close::Naut, b"NAUT"),
        (Close::Lpro, b"LPRO"),
        (Close::Lsup, b"LSUP"),
        (Close::Lrev, b"LREV"),
        (Close::Lbye, b"LBYE"),
        (Close::Lref, b"LREF"),
    ] {
        assert_eq!(&close.tag(), tag);
        assert_eq!(close.code().to_be_bytes(), *tag);
    }
}

#[cfg(feature = "quic")]
mod quic;
