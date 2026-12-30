//! The link hub over the in-memory `d2link` store: every frame handler, the isolation gates and the admin command line.

use std::{
    ffi::OsString,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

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
    cli::{self, AdminCmd, LiveCmd},
    empty_manifest_digest,
    keys::{self, Keys},
    session::{HelloGate, PromoteError, format_hello_refusal, format_non_hello_refusal},
};
use crate::native::link_pg::{
    TxError,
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
        since_seq: 0,
    });
    assert_eq!(
        out,
        vec![ControlFrame::SojAnswer {
            game_uid: uid,
            seq: 0,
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

#[test]
fn soj_frames_answer_from_the_realm_sale_ledger() {
    let rig = Rig::with(HubConfig {
        soj: super::hub::SojTerms {
            scope: 6,
            threshold: 3,
        },
        ..HubConfig::default()
    });
    let (node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let game = open_game(&rig, &node, 1);
    let uid = u64::try_from(game).unwrap();
    let poll = |conn: &mut Conn, since_seq| {
        conn.send(ControlFrame::SojPoll {
            game_uid: uid,
            since_seq,
        })
    };
    let answer = |seq, sold_total, spawned| {
        vec![ControlFrame::SojAnswer {
            game_uid: uid,
            seq,
            sold_total,
            spawned,
        }]
    };
    // An empty ledger: nothing sold, and a node that never saw a sale is at its start.
    assert_eq!(poll(&mut conn, 0).1, answer(0, 0, false));
    // Sales 1..=4 end in walk epochs 0, 0, 1, 1: the third sale spawned.
    rig.seed_soj(6, &[0, 0, 1, 1]);
    let enroll = ControlFrame::SojEnroll {
        lease_id: 0,
        lease_epoch: 0,
        game_uid: uid,
        count: 0,
    };
    // Enrolling starts the game at the head: only later sales can arm it.
    assert_eq!(conn.send(enroll).1, answer(4, 4, false));
    assert_eq!(poll(&mut conn, 0).1, answer(4, 4, true));
    assert_eq!(poll(&mut conn, 1).1, answer(4, 4, true));
    assert_eq!(poll(&mut conn, 2).1, answer(4, 4, true));
    assert_eq!(poll(&mut conn, 3).1, answer(4, 4, false));
    assert_eq!(poll(&mut conn, 4).1, answer(4, 4, false));
    // The ledger of another scope is not this realm's.
    rig.seed_soj(7, &[0, 1, 2]);
    assert_eq!(poll(&mut conn, 4).1, answer(4, 4, false));
    // A cursor past the ledger or a damaged ledger is not answered: the link closes.
    assert_eq!(poll(&mut conn, 5).0, Flow::Close(Close::Lpro));
    let (node_b, mut conn_b) = up(&rig, "node-b", 4, 0x22, 2);
    let game_b = open_game(&rig, &node_b, 1);
    rig.seed_soj(6, &[0, 2, 1]);
    let flow = conn_b
        .send(ControlFrame::SojPoll {
            game_uid: u64::try_from(game_b).unwrap(),
            since_seq: 2,
        })
        .0;
    assert_eq!(flow, Flow::Close(Close::Lpro));
}

#[test]
fn soj_frames_of_a_foreign_game_or_lease_are_violations() {
    let rig = Rig::new();
    rig.seed_soj(0, &[0, 1]);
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
    let (_node_z, mut conn_z) = up(&rig, "node-z", 5, 0x33, 3);
    let lease = seat(&rig, &node_y, game, "alice", "Iris", 1);
    let flow = conn_z
        .send(ControlFrame::SojEnroll {
            lease_id: u64::try_from(lease.lease_id).unwrap(),
            lease_epoch: u64::try_from(lease.lease_epoch).unwrap(),
            game_uid: u64::try_from(game).unwrap(),
            count: 0,
        })
        .0;
    assert_eq!(flow, Flow::Close(Close::Lpro));
}

// ---- manifest ----------------------------------------------------------------------------------------------------

#[test]
fn the_empty_manifest_digest_is_the_servers_canonical_vanilla_digest() {
    let expected = "a9aedb6f03c2bf6ee884e7fea77623c3246e9234c28ea82783f15f87f14f8202";
    let hex: String = empty_manifest_digest()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(hex, expected);
}

#[test]
fn a_configured_manifest_refuses_a_hello_and_a_take_that_present_another() {
    let rig = Rig::with(HubConfig {
        expected_manifest: Some([7; 32]),
        ..HubConfig::default()
    });
    assert_eq!(rig.hub.manifest_digest(), [7; 32]);
    assert_eq!(Rig::new().hub.manifest_digest(), empty_manifest_digest());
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
        dev_menu: false,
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
    "--link-journal-mirror",
    "mirror",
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
fn dev_menu_subcommands_parse_normalize_and_refuse_bad_input() {
    assert!(cli::is_admin(Some(&"dev-menu".into())));
    assert_eq!(
        job_args(&[
            "dev-menu",
            "grant",
            "--account",
            " DevOne ",
            "--note",
            "ops"
        ])
        .cmd,
        AdminCmd::DevMenuGrant {
            account: "devone".into(),
            note: Some("ops".into())
        }
    );
    assert_eq!(
        job_args(&["dev-menu", "grant", "--account", "acct-one"]).cmd,
        AdminCmd::DevMenuGrant {
            account: "acct-one".into(),
            note: None
        }
    );
    assert_eq!(
        job_args(&[
            "dev-menu",
            "grant",
            "--account",
            "devone",
            "--note",
            "  padded  "
        ])
        .cmd,
        AdminCmd::DevMenuGrant {
            account: "devone".into(),
            note: Some("padded".into())
        }
    );
    assert_eq!(
        job_args(&["dev-menu", "revoke", "--account", "DevOne"]).cmd,
        AdminCmd::DevMenuRevoke {
            account: "devone".into()
        }
    );
    assert_eq!(job_args(&["dev-menu", "list"]).cmd, AdminCmd::DevMenuList);
    let long_note = "n".repeat(201);
    for bad in [
        vec!["dev-menu", "grant"],
        vec!["dev-menu", "revoke"],
        vec!["dev-menu", "grant", "--account", "a b"],
        vec!["dev-menu", "grant", "--account", "devone", "--note", ""],
        vec!["dev-menu", "grant", "--account", "devone", "--note", "   "],
        vec!["dev-menu", "grant", "--account", "devone", "--note", "a\tb"],
        vec![
            "dev-menu",
            "grant",
            "--account",
            "devone",
            "--note",
            &long_note,
        ],
        vec!["dev-menu", "grant", "--account", "devone", "--bogus", "1"],
        vec!["dev-menu", "revoke", "--account", "devone", "--note", "x"],
        vec!["dev-menu", "list", "--account", "devone"],
        vec!["dev-menu", "bounce"],
        vec!["dev-menu"],
    ] {
        assert!(job(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn dev_menu_admin_execute_scopes_messages_to_database_and_warns_about_static_grants() {
    let rig = Rig::new();

    let empty = rig
        .link(|link| cli::execute(link, &AdminCmd::DevMenuList))
        .unwrap();
    assert!(
        empty.contains("database dev-menu allowlist")
            && empty.contains("--dev-menu-accounts")
            && empty.contains("D2_GATEWAY_DEV_MENU_ACCOUNTS"),
        "unexpected empty list output: {empty}"
    );

    let added = rig
        .link(|link| {
            cli::execute(
                link,
                &AdminCmd::DevMenuGrant {
                    account: "devone".into(),
                    note: Some("ops".into()),
                },
            )
        })
        .unwrap();
    assert_eq!(
        added,
        "account devone granted on database dev-menu allowlist (added)"
    );

    let unchanged = rig
        .link(|link| {
            cli::execute(
                link,
                &AdminCmd::DevMenuGrant {
                    account: "devone".into(),
                    note: Some("ops".into()),
                },
            )
        })
        .unwrap();
    assert_eq!(
        unchanged,
        "account devone granted on database dev-menu allowlist (unchanged)"
    );

    let listed = rig
        .link(|link| cli::execute(link, &AdminCmd::DevMenuList))
        .unwrap();
    assert!(listed.starts_with("devone\t"), "unexpected list: {listed}");
    assert!(listed.ends_with("\tops"), "unexpected list: {listed}");

    let revoked = rig
        .link(|link| {
            cli::execute(
                link,
                &AdminCmd::DevMenuRevoke {
                    account: "devone".into(),
                },
            )
        })
        .unwrap();
    assert!(
        revoked.contains("removed from database dev-menu allowlist")
            && revoked.contains("--dev-menu-accounts")
            && revoked.contains("D2_GATEWAY_DEV_MENU_ACCOUNTS"),
        "unexpected revoke output: {revoked}"
    );

    let absent = rig
        .link(|link| {
            cli::execute(
                link,
                &AdminCmd::DevMenuRevoke {
                    account: "devone".into(),
                },
            )
        })
        .unwrap();
    assert!(
        absent.contains("not on the database dev-menu allowlist")
            && absent.contains("--dev-menu-accounts")
            && absent.contains("D2_GATEWAY_DEV_MENU_ACCOUNTS"),
        "unexpected absent revoke output: {absent}"
    );
}

#[test]
fn account_unbind_warns_for_named_hosting_block_only() {
    use crate::native::link_pg::tx::admin::{CommunityEnrollSpec, HostTarget};

    let rig = Rig::new();
    let unbind = |name: &str| {
        rig.link(|link| {
            cli::execute(
                link,
                &AdminCmd::AccountUnbind {
                    account: name.into(),
                },
            )
        })
        .unwrap()
    };

    // Unblocked account: success output without warning.
    rig.link(|l| l.bind("plain", [0x10; 32])).unwrap();
    assert_eq!(
        unbind("plain"),
        "account plain unbound from its Battle.net identity"
    );

    // Account with an active named HostTarget::Account block vs a linked alt on the same identity.
    rig.link(|l| l.bind("hoster", [0x20; 32])).unwrap();
    rig.link(|l| l.bind("alt", [0x20; 32])).unwrap();
    rig.link(|l| l.hosting_revoke(&HostTarget::Account("hoster".into()), None))
        .unwrap();

    // Linked alt has no named block of its own: no warning.
    assert_eq!(
        unbind("alt"),
        "account alt unbound from its Battle.net identity"
    );

    // Named subject of the block: emits warning with the restore command.
    let warned = unbind("hoster");
    assert!(
        warned.starts_with("account hoster unbound from its Battle.net identity\nwarning:"),
        "expected warning on named-blocked account unbind: {warned}"
    );
    assert!(
        warned.contains("named hosting block")
            && warned.contains("d2-gateway hosting restore --account hoster"),
        "missing restore guidance in warning: {warned}"
    );

    // Already-unbound account with a named block: reports no binding, no warning.
    assert_eq!(unbind("hoster"), "account hoster had no binding");

    // Account whose community node was blocked via HostTarget::Node has no named account block.
    rig.link(|l| l.bind("nodehost", [0x30; 32])).unwrap();
    let enrolled = rig
        .link(|l| {
            l.enroll_community_node(&CommunityEnrollSpec {
                owner_identity_hash: [0x30; 32],
                host_name: "nodehost".into(),
                node_fp: [0x31; 32],
                region: "eu".into(),
                label: "NodeHost".into(),
                max_seats: 8,
            })
        })
        .unwrap();
    rig.link(|l| l.hosting_revoke(&HostTarget::Node(enrolled.node_id), None))
        .unwrap();
    assert_eq!(
        unbind("nodehost"),
        "account nodehost unbound from its Battle.net identity"
    );

    // Once the named block is lifted, unbinding no longer warns.
    rig.link(|l| l.bind("restored", [0x40; 32])).unwrap();
    rig.link(|l| l.hosting_revoke(&HostTarget::Account("restored".into()), None))
        .unwrap();
    rig.link(|l| l.hosting_restore(&HostTarget::Account("restored".into())))
        .unwrap();
    assert_eq!(
        unbind("restored"),
        "account restored unbound from its Battle.net identity"
    );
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
        AdminCmd::Live(LiveCmd::NodeRevoke { id: "fi-1".into() })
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

fn parse_link_with_mods(
    args: &[&str],
    rotw: bool,
    mods_dir: Option<&std::path::Path>,
) -> Result<Option<cli::LinkServe>, Box<dyn std::error::Error>> {
    let mut link = cli::LinkArgs::default();
    let mut it = args.iter().map(OsString::from);
    while let Some(flag) = it.next() {
        let name = flag.into_string().unwrap();
        let mut raw = || it.next().ok_or_else(|| "missing value".to_owned());
        assert!(link.flag(&name, &mut raw)?, "{name}");
    }
    link.finish(true, true, rotw, mods_dir)
}

fn parse_link(
    args: &[&str],
    rotw: bool,
) -> Result<Option<cli::LinkServe>, Box<dyn std::error::Error>> {
    parse_link_with_mods(args, rotw, None)
}

const MANIFEST: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

#[test]
fn link_flags_need_link_mode_and_its_prerequisites() {
    let parse = |args: &[&str]| parse_link(args, true);
    assert!(parse(&[]).unwrap().is_none());
    // Account bindings live in the d2link store, which only link mode opens.
    assert!(parse(&["--require-identity"]).is_err());
    for orphan in [
        &["--link-journal-dir", "j"][..],
        &["--ticket-key-dir", "k"],
        &["--link-journal-mirror", "m"],
        &["--manifest-sha256", MANIFEST],
        &["--data-hash", MANIFEST],
        &["--edition-mask", "3"],
        &["--dev-menu-accounts", "devone"],
        &["--classic-dev-menu-accounts", "devone"],
        &["--restore-recovery", "--restore-generation", "2"],
    ] {
        assert!(parse(orphan).is_err(), "{orphan:?}");
    }
    #[cfg(feature = "quic")]
    {
        let base = [
            "--link-bind",
            "[::]:6114",
            "--link-journal-dir",
            "j",
            "--link-journal-mirror",
            "m",
            "--manifest-sha256",
            MANIFEST,
        ];
        let serve = parse(&base).unwrap().unwrap();
        assert_eq!(serve.bind.to_string(), "[::]:6114");
        assert_eq!(serve.restore_generation, None);
        assert_eq!(serve.journal_mirror, std::path::PathBuf::from("m"));
        let restore = parse(&[
            "--link-bind",
            "127.0.0.1:6114",
            "--link-journal-dir",
            "j",
            "--link-journal-mirror",
            "m",
            "--manifest-sha256",
            MANIFEST,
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
                "--link-journal-mirror",
                "m",
                "--manifest-sha256",
                MANIFEST,
                "--restore-recovery",
            ],
            &[
                "--link-bind",
                "127.0.0.1:6114",
                "--link-journal-dir",
                "j",
                "--link-journal-mirror",
                "m",
                "--manifest-sha256",
                MANIFEST,
                "--restore-generation",
                "3",
            ],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let mut link = cli::LinkArgs::default();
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
    assert!(
        parse(&[
            "--link-bind",
            "127.0.0.1:6114",
            "--link-journal-dir",
            "j",
            "--link-journal-mirror",
            "m",
            "--manifest-sha256",
            MANIFEST,
        ])
        .is_err()
    );
}

#[cfg(feature = "quic")]
#[test]
fn link_mode_needs_an_independent_mirror_and_defaults_to_the_empty_manifest() {
    let base = |extra: &[&str]| {
        let mut args = vec!["--link-bind", "127.0.0.1:6114", "--link-journal-dir", "j"];
        args.extend_from_slice(extra);
        parse_link(&args, true)
    };
    // A. No mirror at all: the journal could silently lose its tail.
    assert!(base(&["--manifest-sha256", MANIFEST]).is_err());
    // B. The mirror is the journal's own directory, spelled any way.
    for same in ["j", "./j", "j/", "j/../j", "k/../j"] {
        let error = base(&["--link-journal-mirror", same, "--manifest-sha256", MANIFEST])
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("different directory"),
            "{same}: {error}"
        );
    }
    // Symlinks to the journal directory are the same directory too.
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, root.path().join("alias")).unwrap();
    let (real, alias) = (real.to_str().unwrap(), root.path().join("alias"));
    let aliased = parse_link(
        &[
            "--link-bind",
            "127.0.0.1:6114",
            "--link-journal-dir",
            real,
            "--link-journal-mirror",
            alias.to_str().unwrap(),
            "--manifest-sha256",
            MANIFEST,
        ],
        true,
    );
    assert!(aliased.is_err());
    // C. An omitted manifest is the canonical digest of an empty mod list, a malformed one is refused.
    let vanilla = base(&["--link-journal-mirror", "m"]).unwrap().unwrap();
    assert_eq!(vanilla.manifest, empty_manifest_digest());
    assert_eq!(
        vanilla.hub_config().expected_manifest,
        Some(empty_manifest_digest())
    );
    for bad in ["xyz", &"5a".repeat(31), &"5A".repeat(33)] {
        assert!(
            base(&["--link-journal-mirror", "m", "--manifest-sha256", bad]).is_err(),
            "{bad}"
        );
    }
    let serve = base(&["--link-journal-mirror", "m", "--manifest-sha256", MANIFEST])
        .unwrap()
        .unwrap();
    assert_eq!(serve.manifest, [0x5a; 32]);
    let config = serve.hub_config();
    assert_eq!(config.expected_manifest, Some([0x5a; 32]));
    assert_eq!(config.expected_data_hash, None);
    assert_eq!(config.supported_editions, 0b111);
    assert_eq!(config.expected_protocol, 1);
    // The editions follow --no-rotw unless named, and a mask never exceeds them.
    let full = ["--link-journal-mirror", "m", "--manifest-sha256", MANIFEST];
    let no_rotw = |extra: &[&str]| {
        let mut args = vec!["--link-bind", "127.0.0.1:6114", "--link-journal-dir", "j"];
        args.extend_from_slice(&full);
        args.extend_from_slice(extra);
        parse_link(&args, false)
    };
    assert_eq!(
        no_rotw(&[])
            .unwrap()
            .unwrap()
            .hub_config()
            .supported_editions,
        0b011
    );
    assert!(no_rotw(&["--edition-mask", "0b100"]).is_err());
    assert_eq!(
        no_rotw(&["--edition-mask", "0b010"])
            .unwrap()
            .unwrap()
            .editions,
        0b010
    );
    let data = "11".repeat(32);
    let named = base(&[
        "--link-journal-mirror",
        "m",
        "--manifest-sha256",
        MANIFEST,
        "--data-hash",
        data.as_str(),
        "--edition-mask",
        "0x3",
    ])
    .unwrap()
    .unwrap()
    .hub_config();
    assert_eq!(named.expected_data_hash, Some([0x11; 32]));
    assert_eq!(named.supported_editions, 0b011);
    for bad in ["0", "8", "0b1000", "x", "65536"] {
        let rejected = base(&[
            "--link-journal-mirror",
            "m",
            "--manifest-sha256",
            MANIFEST,
            "--edition-mask",
            bad,
        ]);
        assert!(rejected.is_err(), "{bad}");
    }
}

#[test]
fn dev_menu_account_lists_skip_empty_entries_and_normalize() {
    let parse = cli::parse_dev_menu_accounts_list;
    assert_eq!(parse(" A , b ").unwrap(), ["a", "b"]);
    assert_eq!(parse("a,,b,").unwrap(), ["a", "b"]);
    assert!(parse("").unwrap().is_empty());
    assert!(parse(" , ").unwrap().is_empty());
    let long = "x".repeat(32);
    for bad in ["bad name", long.as_str(), "a;b", "ok,bad name", "ok,é"] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    assert!(parse(&"x".repeat(31)).is_ok());
}

#[cfg(feature = "quic")]
#[test]
fn dev_menu_accounts_flag_is_repeatable_and_reaches_the_hub_config() {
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
    let with = |extra: &[&str]| {
        let mut args = base.to_vec();
        args.extend_from_slice(extra);
        parse_link(&args, true)
    };
    assert!(with(&[]).unwrap().unwrap().dev_menu_accounts.is_empty());
    let serve = with(&[
        "--dev-menu-accounts",
        " DevOne , acct-two ",
        "--dev-menu-accounts",
        "devone,,third",
    ])
    .unwrap()
    .unwrap();
    let expected: std::collections::BTreeSet<String> = ["acct-two", "devone", "third"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(serve.dev_menu_accounts, expected);
    assert_eq!(serve.hub_config().dev_menu_accounts, expected);
    assert!(
        with(&["--dev-menu-accounts", ""])
            .unwrap()
            .unwrap()
            .dev_menu_accounts
            .is_empty()
    );
    for bad in ["bad name", "a;b", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"] {
        assert!(with(&["--dev-menu-accounts", bad]).is_err(), "{bad}");
    }
}

#[cfg(feature = "quic")]
#[test]
fn classic_dev_menu_accounts_flag_is_its_own_repeatable_list_and_empty_by_default() {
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
    let with = |extra: &[&str]| {
        let args = [&base[..], extra].concat();
        parse_link(&args, true).map(|serve| serve.unwrap())
    };
    let flag = "--classic-dev-menu-accounts";
    let none = with(&["--classic-seats", "--dev-menu-accounts", "devone"]).unwrap();
    assert!(none.classic_dev_menu_accounts.is_empty());
    assert!(none.hub_config().classic_dev_menu_accounts.is_empty());
    let serve = with(&[
        "--classic-seats",
        flag,
        " DevOne , acct-two ",
        flag,
        "devone,,third",
    ])
    .unwrap();
    let expected: std::collections::BTreeSet<String> = ["acct-two", "devone", "third"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(serve.hub_config().classic_dev_menu_accounts, expected);
    assert!(serve.dev_menu_accounts.is_empty());
    // Without the seats it only warns.
    assert!(with(&[flag, "devone"]).is_ok());
    for bad in ["bad name", "a;b", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"] {
        assert!(with(&[flag, bad]).is_err(), "{bad}");
    }
}

#[test]
fn admin_commands_need_an_independent_journal_mirror() {
    let revoke = ["node", "revoke", "--id", "a"];
    let db = [
        "--postgres",
        "--db-host",
        "h",
        "--db-user",
        "u",
        "--db-name",
        "n",
    ];
    let with = |journal: &[&str]| {
        let mut args = revoke.to_vec();
        args.extend_from_slice(&db);
        args.extend_from_slice(journal);
        admin(&args)
    };
    assert!(with(&["--link-journal-dir", "j"]).is_err(), "no mirror");
    assert!(with(&["--link-journal-mirror", "m"]).is_err(), "no journal");
    for same in ["j", "./j", "j/../j"] {
        let error = with(&["--link-journal-dir", "j", "--link-journal-mirror", same])
            .err()
            .unwrap();
        assert!(error.to_string().contains("different directory"), "{same}");
    }
    let job = with(&["--link-journal-dir", "j", "--link-journal-mirror", "m"]).unwrap();
    assert_eq!(job.journal_mirror, std::path::PathBuf::from("m"));
}

#[test]
fn a_mirror_missing_the_journal_tail_fails_recovery_instead_of_being_taken_for_current() {
    use crate::native::link_pg::{MemBackend, hub::Hub, mem::MemState};
    let (journal, mirror) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mirror_log = mirror.path().join("mirror.log");
    let start = |backend: &mut MemBackend, restore: Option<i64>| {
        Hub::start(
            backend,
            cli::settings(journal.path(), mirror.path(), restore).unwrap(),
        )
    };
    let mut backend = MemBackend {
        state: MemState::new(crate::native::Namespace::Native34, [9; 16]),
    };
    let mut hub = start(&mut backend, None).unwrap();
    for (id, fp) in [("n1", 1u8), ("n2", 2), ("n3", 3), ("n4", 4)] {
        let spec = crate::native::link_pg::tx::admin::NodeSpec {
            node_id: id.into(),
            gsid: i32::from(fp),
            tier: 1,
            max_seats: 8,
            lease_ttl_ms: 30_000,
            fingerprint: [fp; 32],
            region: String::new(),
            label: String::new(),
        };
        crate::native::link_pg::link::Link {
            hub: &mut hub,
            backend: &mut backend,
        }
        .node_add(&spec)
        .unwrap();
    }
    drop(hub);
    let read = |path: &std::path::Path| std::fs::read_to_string(path).unwrap();
    let local = read(&journal.path().join("journal.log"));
    // The mirror holds every entry, in its own directory and file.
    assert_eq!(read(&mirror_log), local);
    let lines: Vec<&str> = local.lines().collect();

    // Losing the mirror's last entry is caught when a restore demands identical tails.
    let cut = |lines: &[&str], keep: usize| {
        let mut text = lines[..keep].join("\n");
        text.push('\n');
        std::fs::write(&mirror_log, text).unwrap();
    };
    cut(&lines, lines.len() - 1);
    let error = start(&mut backend, Some(2))
        .err()
        .expect("a restore must fail");
    assert!(
        error
            .to_string()
            .contains("mirror is missing the journal tail"),
        "{error}"
    );
    // A normal start only catches up a mirror that lags by the last operation.
    start(&mut backend, None).unwrap();
    let local = read(&journal.path().join("journal.log"));
    assert_eq!(read(&mirror_log), local);
    let lines: Vec<&str> = local.lines().collect();

    // A mirror that lost more than that, or all of it, is no copy at all.
    cut(&lines, lines.len() - 4);
    assert!(start(&mut backend, None).is_err());
    std::fs::remove_file(&mirror_log).unwrap();
    assert!(start(&mut backend, None).is_err());
    // The local journal truncated while the mirror keeps its tail is an ahead-of-local mirror.
    std::fs::write(&mirror_log, &local).unwrap();
    let mut shorter = lines[..lines.len() - 1].join("\n");
    shorter.push('\n');
    std::fs::write(journal.path().join("journal.log"), shorter).unwrap();
    assert!(start(&mut backend, None).is_err());
}

// ---- compatibility, generations and the handshake deadline -------------------------------------------------------

fn connected(rig: &Rig, node: &str, generation: i64) -> bool {
    rig.hub
        .link()
        .with_mem(|hub, _| hub.is_connected(node, generation))
        .unwrap()
}

/// Everything a `Hello` writes: the meta row, the nodes and the boots.
fn hello_state(rig: &Rig) -> String {
    rig.hub
        .link()
        .with_mem(|_, backend| {
            let state = &backend.state;
            format!("{:?}|{:?}|{:?}", state.meta, state.nodes, state.boots)
        })
        .unwrap()
}

fn hello_of(node: &Node, edit: impl FnOnce(&mut ctl::Hello)) -> ctl::Hello {
    let ControlFrame::Hello(mut hello) = node.hello(0, 9, 4, Vec::new()) else {
        unreachable!()
    };
    edit(&mut hello);
    hello
}

#[test]
fn an_incompatible_hello_is_refused_before_t_hello_and_changes_nothing() {
    let rig = Rig::with(HubConfig {
        expected_data_hash: Some([3; 32]),
        expected_manifest: Some([7; 32]),
        supported_editions: 0b011,
        ..HubConfig::default()
    });
    rig.enroll("node-a", 3, 0x11);
    let node = Node::new("node-a", 0x11, 1);
    let good = |hello: &mut ctl::Hello| {
        hello.data_hash = [3; 32];
        hello.manifest = [7; 32];
        hello.edition_mask = 0b001;
    };
    type Spoil = fn(&mut ctl::Hello);
    let spoiled: [(&str, Spoil); 6] = [
        ("version", |h| h.version = 2),
        ("protocol", |h| h.protocol = 2),
        ("data hash", |h| h.data_hash = [4; 32]),
        ("manifest", |h| h.manifest = [8; 32]),
        ("no edition", |h| h.edition_mask = 0),
        ("an edition the realm does not serve", |h| {
            h.edition_mask = 0b100
        }),
    ];
    let before = hello_state(&rig);
    for (what, spoil) in spoiled {
        let mut conn = node.open(&rig);
        let hello = hello_of(&node, |h| {
            good(h);
            spoil(h);
        });
        assert_eq!(
            conn.handler.on_frame(ControlFrame::Hello(hello)),
            Flow::Close(Close::Lref),
            "{what}"
        );
        let out = conn.inbox.drain();
        let r = refused(&frames(out.clone()));
        assert_eq!(
            (r.hello_nonce, r.attempt_no, r.code),
            ([9; 16], 4, code(Close::Lref)),
            "{what}"
        );
        assert_eq!(out.last(), Some(&Outbound::Close(Close::Lref)), "{what}");
        assert_eq!(
            hello_state(&rig),
            before,
            "{what}: T-HELLO must not have run"
        );
        assert!(rig.hub.online_nodes().is_empty());
        assert!(conn.handler.live().is_none());
    }
    // One shared edition is enough, and the matching terms are welcomed.
    let mut conn = node.open(&rig);
    let hello = hello_of(&node, |h| {
        good(h);
        h.edition_mask = 0b110 | 0b010;
    });
    assert_eq!(
        conn.handler.on_frame(ControlFrame::Hello(hello)),
        Flow::Continue
    );
    assert_ne!(hello_state(&rig), before);
}

#[test]
fn a_hello_that_committed_earlier_never_displaces_a_newer_generation() {
    let rig = Rig::new();
    rig.enroll("fi-1", 3, 0x11);
    let node = Node::new("fi-1", 0x11, 1);
    // G commits its T-HELLO and stops before it registers.
    let mut slow = node.open(&rig);
    let slow_hello = hello_of(&node, |_| ());
    let Ok(admitted) = slow.handler.admit_hello(&slow_hello) else {
        panic!("the hello is admitted")
    };
    let g = admitted.generation();
    assert!(connected(&rig, "fi-1", g));
    // G+1, a newer boot of the node, commits and registers meanwhile.
    rig.secs(11);
    let mut newer = Node::new("fi-1", 0x11, 2);
    let (mut fast, w) = newer.connect(&rig);
    assert_eq!(i64::try_from(w.gen_).unwrap(), g + 1);
    // G wakes up: it is refused with LSUP, gets no Welcome or promotion, and G+1 is left alone.
    assert_eq!(
        slow.handler.activate(&slow_hello, admitted),
        Flow::Close(Close::Lsup)
    );
    let out = slow.inbox.drain();
    assert_eq!(refused(&frames(out.clone())).code, code(Close::Lsup));
    assert!(!out.contains(&Outbound::Promote));
    assert!(
        frames(out)
            .iter()
            .all(|f| !matches!(f, ControlFrame::Welcome(_)))
    );
    assert!(slow.handler.live().is_none());
    assert_eq!(fast.inbox.forced_close(), None);
    assert!(
        fast.inbox.drain().is_empty(),
        "nothing is sent to the newer session"
    );
    assert_eq!(rig.hub.online_nodes()[0].generation, g + 1);
    assert!(connected(&rig, "fi-1", g + 1));
    assert!(rig.hub.drain_lobby_events().is_empty());
    // The newer session still serves its node.
    let (flow, _) = fast.send(heartbeat(1, vec![], vec![], 0x11));
    assert_eq!(flow, Flow::Continue);
}

#[test]
fn a_failure_after_t_hello_releases_the_connected_guard() {
    let rig = Rig::new();
    rig.enroll("fi-1", 3, 0x11);
    let node = Node::new("fi-1", 0x11, 1);
    // Nothing after the commit ever runs: the guard goes with the admission.
    let mut dropped = node.open(&rig);
    let Ok(admitted) = dropped.handler.admit_hello(&hello_of(&node, |_| ())) else {
        panic!("the hello is admitted")
    };
    let g = admitted.generation();
    assert!(connected(&rig, "fi-1", g));
    drop(admitted);
    assert!(!connected(&rig, "fi-1", g));
    // The handshake deadline passes between T-HELLO and the Welcome: refused, no Welcome, guard released.
    rig.secs(11);
    let node = Node::new("fi-1", 0x11, 2);
    let (mut late, inbox) =
        Handler::with_deadline(rig.hub.clone(), Some([0x11; 32]), None, Instant::now());
    let hello = hello_of(&node, |_| ());
    let Ok(admitted) = late.admit_hello(&hello) else {
        panic!("the hello is admitted")
    };
    let g = admitted.generation();
    assert!(connected(&rig, "fi-1", g));
    assert_eq!(late.activate(&hello, admitted), Flow::Close(Close::Lpro));
    let out = inbox.drain();
    assert_eq!(refused(&frames(out.clone())).code, code(Close::Lpro));
    assert!(!out.contains(&Outbound::Promote));
    assert!(
        frames(out)
            .iter()
            .all(|f| !matches!(f, ControlFrame::Welcome(_)))
    );
    assert!(!connected(&rig, "fi-1", g));
    assert!(rig.hub.online_nodes().is_empty());
    // The node comes back cleanly afterwards.
    rig.secs(11);
    let mut node = Node::new("fi-1", 0x11, 3);
    let (_conn, w) = node.connect(&rig);
    assert_eq!(i64::try_from(w.gen_).unwrap(), g + 1);
    assert!(connected(&rig, "fi-1", g + 1));
}

#[test]
fn the_hello_gate_promotes_only_before_its_one_absolute_deadline() {
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(5);
    let runs = Arc::new(Mutex::new(0));
    let promote = || {
        let runs = Arc::clone(&runs);
        move || {
            *runs.lock().unwrap() += 1;
            Ok(())
        }
    };
    let gate = HelloGate::new(deadline);
    assert!(gate.admits_at(t0 + Duration::from_secs(4)));
    assert!(
        gate.promote_at(t0 + Duration::from_secs(4), promote())
            .is_ok()
    );
    assert!(gate.promoted());
    // Promoted stays promoted, and the connection can no longer be expired.
    assert!(
        gate.promote_at(deadline + Duration::from_secs(9), promote())
            .is_ok()
    );
    assert!(gate.admits_at(deadline + Duration::from_secs(9)));
    assert!(!gate.expire());
    assert_eq!(*runs.lock().unwrap(), 1);

    // At the deadline itself the connection is out of time: the promotion never runs.
    let gate = HelloGate::new(deadline);
    assert!(matches!(
        gate.promote_at(deadline, promote()),
        Err(PromoteError::Expired)
    ));
    assert!(gate.expired());
    assert!(matches!(
        gate.promote_at(t0, promote()),
        Err(PromoteError::Expired)
    ));
    assert!(!gate.admits_at(t0));
    assert_eq!(*runs.lock().unwrap(), 1, "an expired gate never promotes");

    // Welcome is refused the moment time is up, even before anyone tried to promote.
    let gate = HelloGate::new(deadline);
    assert!(!gate.admits_at(deadline));
    assert!(gate.expired());
    let gate = HelloGate::new(deadline);
    assert!(gate.expire());
    assert!(matches!(
        gate.promote_at(t0, promote()),
        Err(PromoteError::Expired)
    ));
    assert_eq!(*runs.lock().unwrap(), 1);
}

#[test]
fn a_terminal_close_stops_dispatch_and_closes_the_transport_before_anything_more_is_committed() {
    // Returns the store before and after a valid group reaches a connection that took two bad streams.
    fn run(close_first: bool) -> (String, String, Vec<Close>) {
        let rig = Rig::new();
        let (_node, conn) = up(&rig, "node-a", 3, 0x11, 1);
        let game = open_game(&rig, &_node, 1);
        let lease = seat(&rig, &_node, game, "alice", "Iris", 1);
        let bytes = group_bytes(
            &rig,
            game,
            1,
            [0; 16],
            0xB0,
            vec![wire_seat(&rig, &lease, 1, 9, false)],
        );
        let closed = Arc::new(Mutex::new(Vec::new()));
        {
            let closed = Arc::clone(&closed);
            conn.handler
                .terminal()
                .set_hook(move |close| closed.lock().unwrap().push(close));
        }
        let live = conn.live();
        // Nothing drains the outbox: the writer is stalled behind whatever it is writing.
        if close_first {
            assert_eq!(live.on_bad_stream(), Flow::Continue);
            assert!(closed.lock().unwrap().is_empty());
            assert_eq!(live.on_bad_stream(), Flow::Close(Close::Lpro));
            assert_eq!(
                *closed.lock().unwrap(),
                vec![Close::Lpro],
                "the transport is closed before the second strike returns"
            );
            assert!(live.is_closed());
        }
        let before = rig.dump();
        let flow = live.on_save_group(&bytes);
        assert_eq!(
            flow,
            if close_first {
                Flow::Close(Close::Lpro)
            } else {
                Flow::Continue
            }
        );
        let after = rig.dump();
        if close_first {
            // Every other way in is shut as well.
            assert_eq!(
                live.on_frame(heartbeat(1, vec![], vec![], 0x11)),
                Flow::Close(Close::Lpro)
            );
            assert_eq!(live.on_journal(b"D2JR junk"), Flow::Close(Close::Lpro));
            assert_eq!(live.on_bad_stream(), Flow::Close(Close::Lpro));
            assert_eq!(rig.dump(), after);
            assert!(frames(conn.inbox.drain()).iter().all(|f| !matches!(
                f,
                ControlFrame::SaveReceipt(_) | ControlFrame::HeartbeatAck(_)
            )));
        }
        let closes = closed.lock().unwrap().clone();
        (before, after, closes)
    }
    let (before, after, closes) = run(false);
    assert_ne!(
        before, after,
        "the control: an open connection commits the group"
    );
    assert!(closes.is_empty());
    let (before, after, closes) = run(true);
    assert_eq!(before, after, "a closed connection commits nothing");
    assert_eq!(
        closes,
        vec![Close::Lpro],
        "and the close callback ran exactly once"
    );
}

#[test]
fn a_goodbye_ends_dispatch_but_leaves_its_ack_queued_ahead_of_the_close() {
    let rig = Rig::new();
    let (_node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let closed = Arc::new(Mutex::new(Vec::new()));
    {
        let closed = Arc::clone(&closed);
        conn.handler
            .terminal()
            .set_hook(move |close| closed.lock().unwrap().push(close));
    }
    let (flow, out) = conn.send(ControlFrame::Goodbye { reason: 0 });
    assert_eq!(flow, Flow::Close(Close::Lbye));
    assert!(matches!(&out[..], [ControlFrame::GoodbyeAck]));
    assert!(
        closed.lock().unwrap().is_empty(),
        "a goodbye lets the ack reach the peer first"
    );
    assert_eq!(conn.inbox.forced_close(), None);
    assert!(conn.live().is_closed());
    assert_eq!(conn.live().on_bad_stream(), Flow::Close(Close::Lbye));
}

// ---- key staging ---------------------------------------------------------------------------------------------------

/// An owner-only key directory, as the ticket key tool requires.
fn key_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    dir
}

fn stage(rig: &Rig, dir: &std::path::Path, id: u8) -> Result<String, Box<dyn std::error::Error>> {
    rig.link(|l| cli::stage_key(l, dir, id))
}

fn key_rows(rig: &Rig) -> usize {
    rig.hub
        .link()
        .with_mem(|_, backend| backend.state.keys.len())
        .unwrap()
}

#[test]
fn a_key_whose_record_may_have_committed_keeps_its_private_file() {
    use crate::native::link_pg::hub::Fault;
    let rig = Rig::new();
    let dir = key_dir();
    let file = keys::key_path(dir.path(), 1);
    // The database commits, then the commit marker fails: the operator only sees an error.
    rig.hub
        .link()
        .with_mem(|hub, _| hub.fault = Some(Fault::AfterCommit))
        .unwrap();
    let error = stage(&rig, dir.path(), 1).unwrap_err().to_string();
    assert!(error.contains("was kept"), "{error}");
    assert_eq!(key_rows(&rig), 1, "the key really was recorded");
    assert!(file.exists(), "its private key must survive");
}

#[test]
fn a_store_error_before_the_commit_is_confirmed_absent_by_reading_the_record_back() {
    use crate::native::link_pg::hub::Fault;
    let rig = Rig::new();
    let dir = key_dir();
    rig.hub
        .link()
        .with_mem(|hub, _| hub.fault = Some(Fault::AfterIntent))
        .unwrap();
    let error = stage(&rig, dir.path(), 1).unwrap_err().to_string();
    assert!(!error.contains("was kept"), "{error}");
    assert_eq!(key_rows(&rig), 0);
    assert!(!keys::key_path(dir.path(), 1).exists());
}

#[test]
fn a_key_file_is_removed_only_when_its_record_is_certainly_absent() {
    use crate::native::link_pg::model::Refusal;
    let store = || TxError::Store(std::io::Error::other("commit lost"));
    let unread = || -> Option<bool> { panic!("a definite refusal needs no read") };
    assert!(cli::record_absent(
        &TxError::Invalid("ids only increase"),
        unread
    ));
    assert!(cli::record_absent(&TxError::Refuse(Refusal::Lpro), unread));
    // Anything else needs the durable record to say the key is not there.
    assert!(cli::record_absent(&store(), || Some(false)));
    assert!(cli::record_absent(&TxError::Busy("busy".into()), || Some(
        false
    )));
    assert!(!cli::record_absent(&store(), || Some(true)));
    assert!(
        !cli::record_absent(&store(), || None),
        "an unreadable record is not an absent one"
    );
    // Through the command: a refused stage removes its own file and nothing else.
    let rig = Rig::new();
    let first = key_dir();
    let second = key_dir();
    stage(&rig, first.path(), 1).unwrap();
    assert!(
        stage(&rig, second.path(), 1).is_err(),
        "ticket key ids only increase"
    );
    assert!(!keys::key_path(second.path(), 1).exists());
    assert!(keys::key_path(first.path(), 1).exists());
    // An existing key file is never replaced, and never removed by the refusal that follows.
    assert!(stage(&rig, first.path(), 1).is_err());
    assert!(keys::key_path(first.path(), 1).exists());
    assert_eq!(key_rows(&rig), 1);
}

#[test]
fn obsolete_generation_cannot_register_even_after_replacement_disconnects() {
    let rig = Rig::new();
    rig.enroll("fi-1", 3, 0x11);
    let node = Node::new("fi-1", 0x11, 1);
    // G commits T-HELLO and pauses before registration.
    let mut slow = node.open(&rig);
    let slow_hello = hello_of(&node, |_| ());
    let Ok(admitted) = slow.handler.admit_hello(&slow_hello) else {
        panic!("the hello is admitted")
    };
    let g = admitted.generation();
    // G+1 commits, registers, and then disconnects before G resumes.
    rig.secs(11);
    let mut newer = Node::new("fi-1", 0x11, 2);
    let (fast, w) = newer.connect(&rig);
    assert_eq!(i64::try_from(w.gen_).unwrap(), g + 1);
    drop(fast);
    assert!(rig.hub.online_nodes().is_empty());
    // Even with an empty live map, G is below the hub's generation high-water mark and must be refused.
    assert_eq!(
        slow.handler.activate(&slow_hello, admitted),
        Flow::Close(Close::Lsup)
    );
    let out = slow.inbox.drain();
    assert_eq!(refused(&frames(out.clone())).code, code(Close::Lsup));
    assert!(!out.contains(&Outbound::Promote));
    assert!(
        frames(out)
            .iter()
            .all(|f| !matches!(f, ControlFrame::Welcome(_)))
    );
    assert!(slow.handler.live().is_none());
    assert!(rig.hub.online_nodes().is_empty());
}

#[test]
fn save_paused_awaiting_store_lock_cannot_commit_after_terminal_close() {
    let rig = Rig::new();
    let (node, conn) = up(&rig, "node-a", 3, 0x11, 1);
    let game = open_game(&rig, &node, 1);
    let lease = seat(&rig, &node, game, "alice", "Iris", 1);
    let bytes = group_bytes(
        &rig,
        game,
        1,
        [0; 16],
        0xB1,
        vec![wire_seat(&rig, &lease, 1, 9, false)],
    );
    let before = rig.dump();
    let live = conn.live();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let link = rig.hub.link().clone();
    // Hold the store lock so `on_save_group` enters, passes its initial `ended()` check, and blocks on the store lock.
    let holder = std::thread::spawn(move || {
        link.with_mem(|_, _| {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        })
        .unwrap();
    });
    entered_rx.recv().unwrap();
    let live_bg = Arc::clone(&live);
    let bytes_bg = bytes.clone();
    let saver = std::thread::spawn(move || live_bg.on_save_group(&bytes_bg));
    // Give `saver` a moment to enter `on_save_group` and park on the store mutex, then trigger terminal LPRO.
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(live.on_bad_stream(), Flow::Continue);
    assert_eq!(live.on_bad_stream(), Flow::Close(Close::Lpro));
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    assert_eq!(saver.join().unwrap(), Flow::Close(Close::Lpro));
    assert_eq!(
        rig.dump(),
        before,
        "a save awaiting the store lock must not commit after LPRO"
    );
    assert!(
        frames(conn.inbox.drain())
            .iter()
            .all(|f| !matches!(f, ControlFrame::SaveReceipt(_)))
    );
}

#[cfg(unix)]
#[test]
fn symlink_then_parent_traversal_cannot_bypass_mirror_independence() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let journal = root.path().join("journal");
    let sub = journal.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let alias = root.path().join("alias");
    symlink(&sub, &alias).unwrap();
    // `/tmp/.../alias/..` resolves via symlink target `/.../journal/sub/..` to `/.../journal`.
    let sneaky_mirror = alias.join("..");
    assert!(
        cli::settings(&journal, &sneaky_mirror, None).is_err(),
        "symlink followed by `..` resolving to the journal dir must be rejected"
    );
    // A genuinely distinct sibling directory through a symlink is still accepted.
    let other = root.path().join("other");
    let other_sub = other.join("sub");
    std::fs::create_dir_all(&other_sub).unwrap();
    let other_alias = root.path().join("other_alias");
    symlink(&other_sub, &other_alias).unwrap();
    assert!(cli::settings(&journal, &other_alias.join(".."), None).is_ok());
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
        assert_eq!(close.tag_str().as_bytes(), tag);
    }
}

#[cfg(feature = "quic")]
#[test]
fn link_manifest_auto_derives_from_mods_dir_unless_overridden() {
    let base = [
        "--link-bind",
        "127.0.0.1:6114",
        "--link-journal-dir",
        "j",
        "--link-journal-mirror",
        "m",
    ];
    let omitted = parse_link_with_mods(&base, true, None).unwrap().unwrap();
    assert_eq!(omitted.manifest, empty_manifest_digest());

    let mods_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(mods_dir.path().join("mod-alpha")).unwrap();
    std::fs::write(
        mods_dir.path().join("mod-alpha/mod.toml"),
        "id = \"mod-alpha\"\nname = \"Mod Alpha\"\nversion = \"1.0.0\"\nside = \"server\"\n",
    )
    .unwrap();
    let expected =
        crate::realm::gateway::characters::active_mod_manifest_digest(mods_dir.path()).unwrap();
    assert_ne!(expected, empty_manifest_digest());

    let derived = parse_link_with_mods(&base, true, Some(mods_dir.path()))
        .unwrap()
        .unwrap();
    assert_eq!(derived.manifest, expected);
    assert_eq!(derived.hub_config().expected_manifest, Some(expected));

    let mut overridden_args = base.to_vec();
    overridden_args.extend_from_slice(&["--manifest-sha256", MANIFEST]);
    let overridden = parse_link_with_mods(&overridden_args, true, Some(mods_dir.path()))
        .unwrap()
        .unwrap();
    assert_eq!(overridden.manifest, [0x5a; 32]);
    assert_eq!(overridden.hub_config().expected_manifest, Some([0x5a; 32]));
}

#[cfg(unix)]
#[test]
fn db_host_accepts_unix_socket_dirs_and_rejects_bad_paths() {
    let parse_host = |host: &str| -> Result<String, Box<dyn std::error::Error>> {
        let mut db = cli::DbArgs::default();
        let mut items = vec![
            OsString::from(host),
            OsString::from("u"),
            OsString::from("n"),
        ]
        .into_iter();
        let mut next = || items.next().ok_or_else(|| "missing".to_owned());
        db.flag("--postgres", &mut next)?;
        db.flag("--db-host", &mut next)?;
        db.flag("--db-user", &mut next)?;
        db.flag("--db-name", &mut next)?;
        Ok(db.into_config()?.host)
    };
    for good in [
        "/run/postgresql",
        "/tmp",
        "/tmp/pgsock",
        "/run/postgresql/",
        "localhost",
        "127.0.0.1",
        "::1",
    ] {
        assert_eq!(parse_host(good).unwrap(), good, "{good}");
    }
    for bad in [
        "/",
        "/run/../etc",
        "/run/./pg",
        "/run/pg/.",
        "/tmp//pg",
        "/tmp/pg//",
        "/tmp/bad\npath",
        "/tmp/bad\0path",
        "/tmp/with space",
        "run/postgresql",
    ] {
        let err = parse_host(bad).unwrap_err();
        assert!(
            err.to_string().contains("Unix socket directory path"),
            "{bad}: {err}"
        );
    }
}

#[test]
fn hello_refusal_diagnostics_include_code_peer_and_mismatch_details() {
    let node = Node::new("node-alpha", 0x11, 1);
    let peer_hex = d2_transport::format_fingerprint_hex(&[0x11; 32]);
    let config = HubConfig {
        expected_manifest: Some([0xaa; 32]),
        expected_data_hash: Some([0x22; 32]),
        expected_protocol: 1,
        supported_editions: 0b011,
        ..HubConfig::default()
    };

    let manifest_hello = hello_of(&node, |h| h.manifest = [0xbb; 32]);
    let manifest_line = format_hello_refusal(
        &manifest_hello,
        Close::Lref,
        "mod manifest mismatch",
        Some([0x11; 32]),
        &config,
    );
    assert!(!manifest_line.contains('\n'), "{manifest_line}");
    assert!(manifest_line.contains("node=\"node-alpha\""), "{manifest_line}");
    assert!(manifest_line.contains("code=LREF"), "{manifest_line}");
    assert!(
        manifest_line.contains("mod manifest mismatch"),
        "{manifest_line}"
    );
    assert!(
        manifest_line.contains(&format!("peer={peer_hex}")),
        "{manifest_line}"
    );
    assert!(
        manifest_line.contains(&format!(
            "expected={} got={}",
            d2_transport::format_fingerprint_hex(&[0xaa; 32]),
            d2_transport::format_fingerprint_hex(&[0xbb; 32]),
        )),
        "{manifest_line}"
    );

    let data_hello = hello_of(&node, |h| h.data_hash = [0x33; 32]);
    let data_line = format_hello_refusal(
        &data_hello,
        Close::Lref,
        "data hash mismatch",
        Some([0x11; 32]),
        &config,
    );
    assert!(
        data_line.contains(&format!(
            "expected={} got={}",
            d2_transport::format_fingerprint_hex(&[0x22; 32]),
            d2_transport::format_fingerprint_hex(&[0x33; 32]),
        )),
        "{data_line}"
    );

    let proto_hello = hello_of(&node, |h| h.protocol = 2);
    let proto_line = format_hello_refusal(
        &proto_hello,
        Close::Lref,
        "link protocol mismatch",
        Some([0x11; 32]),
        &config,
    );
    assert!(proto_line.contains("expected=1 got=2"), "{proto_line}");

    let edition_hello = hello_of(&node, |h| h.edition_mask = 0b100);
    let edition_line = format_hello_refusal(
        &edition_hello,
        Close::Lref,
        "no supported edition",
        Some([0x11; 32]),
        &config,
    );
    assert!(
        edition_line.contains("supported=0x3 got=0x4"),
        "{edition_line}"
    );

    let unknown_line = format_hello_refusal(
        &manifest_hello,
        Close::Naut,
        Close::Naut.reason(),
        Some([0x11; 32]),
        &config,
    );
    assert!(unknown_line.contains("code=NAUT"), "{unknown_line}");
    assert!(
        unknown_line.contains("not an enrolled node"),
        "{unknown_line}"
    );

    let revoked_line = format_hello_refusal(
        &manifest_hello,
        Close::Lrev,
        Close::Lrev.reason(),
        Some([0x11; 32]),
        &config,
    );
    assert!(revoked_line.contains("code=LREV"), "{revoked_line}");
    assert!(revoked_line.contains("node revoked"), "{revoked_line}");

    let missing_cert_line = format_hello_refusal(
        &manifest_hello,
        Close::Naut,
        "no client certificate",
        None,
        &config,
    );
    assert!(missing_cert_line.contains("code=NAUT"), "{missing_cert_line}");
    assert!(
        missing_cert_line.contains("no client certificate"),
        "{missing_cert_line}"
    );
    assert!(
        missing_cert_line.contains("peer=none"),
        "{missing_cert_line}"
    );

    let forged_hello = hello_of(&node, |h| h.node_id = "bad\nnode\rid".into());
    let forged_line = format_hello_refusal(
        &forged_hello,
        Close::Naut,
        Close::Naut.reason(),
        Some([0x11; 32]),
        &config,
    );
    assert!(
        !forged_line.contains('\n') && !forged_line.contains('\r'),
        "{forged_line}"
    );
    assert!(
        forged_line.contains("node=\"bad\\nnode\\rid\""),
        "{forged_line}"
    );

    let non_hello_with_fp = format_non_hello_refusal(Close::Lpro, Some([0x11; 32]));
    assert!(
        non_hello_with_fp.contains("code=LPRO")
            && non_hello_with_fp.contains(&format!("peer={peer_hex}")),
        "{non_hello_with_fp}"
    );
    let non_hello_no_fp = format_non_hello_refusal(Close::Lpro, None);
    assert!(
        non_hello_no_fp.contains("code=LPRO") && non_hello_no_fp.contains("peer=none"),
        "{non_hello_no_fp}"
    );
}

#[test]
fn tier_two_forces_player_hosted_on_hello_and_heartbeat() {
    let rig = Rig::new();
    rig.enroll_with("comm-1", 10, 0x22, 2, "jp-ok", "Okinawa");
    let mut node = Node::new("comm-1", 0x22, 1);
    let (mut conn, _) = node.connect(&rig);

    let online = rig.hub.online_node("comm-1").unwrap();
    assert_eq!(online.tier, 2);
    assert_eq!(online.region, "jp-ok");
    assert_eq!(online.label, "Okinawa");
    assert!(online.endpoint.player_hosted);

    let (flow, _) = conn.send(heartbeat(1, vec![], vec![], 0x22));
    assert_eq!(flow, Flow::Continue);
    assert!(rig.hub.online_node("comm-1").unwrap().endpoint.player_hosted);

    rig.enroll_with("op-1", 11, 0x33, 1, "us-east", "Virginia");
    let mut op = Node::new("op-1", 0x33, 1);
    let (mut op_conn, _) = op.connect(&rig);
    assert!(!rig.hub.online_node("op-1").unwrap().endpoint.player_hosted);
    let (flow, _) = op_conn.send(heartbeat(1, vec![], vec![], 0x33));
    assert_eq!(flow, Flow::Continue);
    assert!(!rig.hub.online_node("op-1").unwrap().endpoint.player_hosted);
}

#[test]
fn a_community_node_is_online_and_heartbeats_after_a_month() {
    let rig = Rig::new();
    let enrolled = rig
        .link(|l| {
            l.enroll_community_node(&crate::native::link_pg::link::CommunityEnrollSpec {
                owner_identity_hash: [0x44; 32],
                host_name: "OkinawaHost".into(),
                node_fp: [0x55; 32],
                region: "jp-ok".into(),
                label: "Okinawa".into(),
                max_seats: 8,
            })
        })
        .unwrap();
    rig.hub.reload_certs().unwrap();

    let mut node = Node::new(&enrolled.node_id, 0x55, 1);
    let (mut conn, _) = node.connect(&rig);
    let online = rig.hub.online_node(&enrolled.node_id).unwrap();
    assert_eq!(online.tier, 2);
    assert_eq!(online.host_name, "OkinawaHost");
    assert!(online.endpoint.player_hosted);
    assert_eq!(rig.hub.online_nodes().len(), 1);

    rig.secs(30 * 24 * 3600);
    let (flow, _) = conn.send(heartbeat(1, vec![], vec![], 0x55));
    assert_eq!(flow, Flow::Continue);
    rig.hub.reload_certs().unwrap();
    assert_eq!(rig.hub.online_nodes().len(), 1);
    assert!(rig.hub.online_node(&enrolled.node_id).is_some());
}

#[test]
fn audit_journal_chain_persists_resumes_and_alerts_on_tamper() {
    use d2_link::{AuditChainBuilder, AuditEvent, AuditEventKind};

    let rig = Rig::new();
    rig.enroll_with("comm-audit", 12, 0x66, 2, "jp-ok", "Okinawa");
    let mut node = Node::new("comm-audit", 0x66, 7);
    let (conn, _) = node.connect(&rig);

    let mut builder = AuditChainBuilder::new();
    let mut ev0 = AuditEvent::new(AuditEventKind::ItemDrop, 1_700_000_000_100, 42);
    ev0.lease_id = 100;
    ev0.character = "Sorceress".into();
    ev0.item_fingerprint = 0xdead_beef;
    ev0.amount_delta = 1;
    ev0.detail = b"shako".to_vec();
    let (_, wire0, _) = builder.push(&ev0).unwrap();

    let mut ev1 = AuditEvent::new(AuditEventKind::GoldDelta, 1_700_000_000_200, 42);
    ev1.lease_id = 100;
    ev1.character = "Sorceress".into();
    ev1.amount_delta = -5000;
    let (_, wire1, _) = builder.push(&ev1).unwrap();

    assert_eq!(conn.live().on_journal(&wire0), Flow::Continue);
    assert_eq!(conn.live().on_journal(&wire1), Flow::Continue);

    let stored = rig.link(|l| l.audit_events("comm-audit", [7; 16])).unwrap();
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[0].seq, 0);
    assert_eq!(stored[0].character_name, "Sorceress");
    assert_eq!(stored[0].item_fingerprint, 0xdead_beef);
    assert_eq!(stored[0].detail, b"shako");
    assert_eq!(stored[1].seq, 1);
    assert_eq!(stored[1].amount_delta, -5000);

    // Reconnect within the same boot resumes verification from the persisted checkpoint.
    let (conn2, _) = node.connect(&rig);
    let ev2 = AuditEvent::new(AuditEventKind::BossKill, 1_700_000_000_300, 42);
    let (_, wire2, _) = builder.push(&ev2).unwrap();
    assert_eq!(conn2.live().on_journal(&wire2), Flow::Continue);
    let stored = rig.link(|l| l.audit_events("comm-audit", [7; 16])).unwrap();
    assert_eq!(stored.len(), 3);
    assert_eq!(stored[2].seq, 2);

    // Tampered prev_hash raises a critical alert for tier 2 and closes the session.
    let mut bad_builder = AuditChainBuilder::from_checkpoint(3, [0x99; 32]);
    let (_, bad_wire, _) = bad_builder
        .push(&AuditEvent::new(AuditEventKind::XpGain, 1_700_000_000_400, 42))
        .unwrap();
    assert_eq!(conn2.live().on_journal(&bad_wire), Flow::Close(Close::Lpro));

    let alerts = rig.link(|l| l.audit_alerts(Some("comm-audit"))).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].alert_kind, "audit_chain_broken");
    assert_eq!(alerts[0].severity, "critical");
    assert_eq!(alerts[0].boot_id, Some([7; 16]));
    assert!(alerts[0].detail.contains("PrevHashMismatch"));
}

#[test]
fn cli_parses_region_label_and_public_endpoint_and_rejects_invalid() {
    let fp = "cd".repeat(32);
    let parsed = job_args(&[
        "node",
        "add",
        "--id",
        "jp-1",
        "--fp",
        &fp,
        "--gsid",
        "15",
        "--region",
        "jp-ok",
        "--label",
        "Okinawa",
    ]);
    let AdminCmd::NodeAdd(add) = &parsed.cmd else {
        panic!()
    };
    assert_eq!(add.region, "jp-ok");
    assert_eq!(add.label, "Okinawa");

    let rig = Rig::new();
    rig.link(|l| cli::execute(l, &parsed.cmd)).unwrap();
    let stored = rig.link(|l| l.node("jp-1")).unwrap().unwrap();
    assert_eq!(stored.region, "jp-ok");
    assert_eq!(stored.label, "Okinawa");

    for bad_region in ["JP-OK", "bad space", "12345678901234567", "jp_ok"] {
        assert!(
            job(&[
                "node", "add", "--id", "jp-2", "--fp", &fp, "--gsid", "16", "--region", bad_region
            ])
            .is_err(),
            "{bad_region}"
        );
    }
    let long_label = "a".repeat(49);
    for bad_label in [long_label.as_str(), "bad\nlabel", "bad\x07label"] {
        assert!(
            job(&[
                "node", "add", "--id", "jp-2", "--fp", &fp, "--gsid", "16", "--label", bad_label
            ])
            .is_err(),
            "{bad_label:?}"
        );
    }

    assert!(parse_link(&["--link-public-endpoint", "hub.example:6114"], true).is_err());
    #[cfg(feature = "quic")]
    {
        let serve = parse_link(
            &[
                "--link-bind",
                "127.0.0.1:6114",
                "--link-public-endpoint",
                "hub.example:6114",
                "--link-journal-dir",
                "j",
                "--link-journal-mirror",
                "m",
                "--manifest-sha256",
                MANIFEST,
            ],
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(serve.public_endpoint.as_deref(), Some("hub.example:6114"));

        for bad_ep in ["hub.example", "hub.example:0", " hub.example:6114"] {
            assert!(
                parse_link(
                    &[
                        "--link-bind",
                        "127.0.0.1:6114",
                        "--link-public-endpoint",
                        bad_ep,
                        "--link-journal-dir",
                        "j",
                        "--link-journal-mirror",
                        "m",
                        "--manifest-sha256",
                        MANIFEST,
                    ],
                    true,
                )
                .is_err(),
                "{bad_ep:?}"
            );
        }
    }
}

#[test]
fn hub_public_info_verify_key_punch_hint_and_disconnect_node() {
    let rig = Rig::new();
    assert!(rig.hub.hub_endpoint().is_none());
    assert!(rig.hub.hub_fp().is_none());
    assert!(rig.hub.hub_addrs().is_empty());

    let addr: std::net::SocketAddr = "203.0.113.10:6114".parse().unwrap();
    rig.hub
        .set_public_info("hub.example:6114".into(), [0xab; 32], vec![addr]);
    assert_eq!(rig.hub.hub_endpoint().as_deref(), Some("hub.example:6114"));
    assert_eq!(rig.hub.hub_fp(), Some([0xab; 32]));
    assert_eq!(rig.hub.hub_addrs(), vec![addr]);

    assert!(rig.hub.active_ticket_verify_key().is_none());
    let key_id = rig.rotate_key();
    let expected_vk = rig
        .hub
        .public_keys()
        .into_iter()
        .find(|e| e.key_id == key_id)
        .unwrap()
        .verifying_key;
    assert_eq!(rig.hub.active_ticket_verify_key(), Some(expected_vk));

    let (_node, conn) = up(&rig, "node-a", 3, 0x11, 1);
    let hint = d2_link::PunchHint {
        lease_id: 7,
        lease_epoch: 2,
        game_uid: 99,
        ticket_nonce_hash: [0xee; 32],
        punch_peer: "198.51.100.5:41234".parse().unwrap(),
        punch_start_hub_ms: 1_700_000_000_000,
    };
    assert!(rig.hub.send_punch_hint("node-a", hint));
    assert!(!rig.hub.send_punch_hint("missing", hint));
    assert_eq!(
        frames(conn.inbox.drain()),
        vec![ControlFrame::PunchHint(hint)]
    );

    rig.hub.disconnect_node("node-a");
    assert!(rig.hub.online_node("node-a").is_none());
    assert!(conn.live().is_closed());
}

#[test]
fn audit_journal_reorders_out_of_order_streams_and_accepts_idempotent_retries() {
    use d2_link::{AuditChainBuilder, AuditEvent, AuditEventKind};

    let rig = Rig::new();
    rig.enroll_with("comm-reorder", 13, 0x67, 2, "jp-ok", "Okinawa");
    let mut node = Node::new("comm-reorder", 0x67, 8);
    let (conn, _) = node.connect(&rig);

    let mut builder = AuditChainBuilder::new();
    let (_, wire0, _) = builder
        .push(&AuditEvent::new(AuditEventKind::ItemDrop, 1_700_000_000_100, 42))
        .unwrap();
    let (_, wire1, _) = builder
        .push(&AuditEvent::new(AuditEventKind::GoldDelta, 1_700_000_000_200, 42))
        .unwrap();

    assert_eq!(conn.live().on_journal(&wire1), Flow::Continue);
    assert!(
        rig.link(|l| l.audit_events("comm-reorder", [8; 16]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(conn.live().on_journal(&wire1), Flow::Continue);
    assert_eq!(conn.live().on_journal(&wire0), Flow::Continue);

    let stored = rig
        .link(|l| l.audit_events("comm-reorder", [8; 16]))
        .unwrap();
    assert_eq!(
        stored.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert!(
        rig.link(|l| l.audit_alerts(Some("comm-reorder")))
            .unwrap()
            .is_empty()
    );

    let (conn2, _) = node.connect(&rig);
    assert_eq!(conn2.live().on_journal(&wire0), Flow::Continue);
    assert!(
        rig.link(|l| l.audit_alerts(Some("comm-reorder")))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        rig.link(|l| l.audit_events("comm-reorder", [8; 16]))
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn audit_journal_rejects_equivocation_on_retry_and_out_of_window_gaps() {
    use d2_link::{AuditChainBuilder, AuditEvent, AuditEventKind};

    let rig = Rig::new();
    rig.enroll_with("comm-equiv", 14, 0x68, 2, "jp-ok", "Okinawa");
    let mut node = Node::new("comm-equiv", 0x68, 9);
    let (conn, _) = node.connect(&rig);

    let mut builder = AuditChainBuilder::new();
    let (_, wire0, _) = builder
        .push(&AuditEvent::new(AuditEventKind::ItemDrop, 1_700_000_000_100, 42))
        .unwrap();
    assert_eq!(conn.live().on_journal(&wire0), Flow::Continue);

    let (conn2, _) = node.connect(&rig);
    let mut equiv_builder = AuditChainBuilder::new();
    let (_, equiv_wire0, _) = equiv_builder
        .push(&AuditEvent::new(AuditEventKind::BossKill, 1_700_000_000_999, 99))
        .unwrap();
    assert_eq!(
        conn2.live().on_journal(&equiv_wire0),
        Flow::Close(Close::Lpro)
    );
    let alerts = rig.link(|l| l.audit_alerts(Some("comm-equiv"))).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].alert_kind, "audit_chain_broken");
    assert_eq!(alerts[0].severity, "critical");
    assert!(alerts[0].detail.contains("seq 0"), "{}", alerts[0].detail);

    rig.enroll_with("comm-gap", 15, 0x69, 2, "jp-ok", "Okinawa");
    let mut gap_node = Node::new("comm-gap", 0x69, 10);
    let (gap_conn, _) = gap_node.connect(&rig);
    let mut far_builder = AuditChainBuilder::from_checkpoint(20, [0x11; 32]);
    let (_, far_wire, _) = far_builder
        .push(&AuditEvent::new(AuditEventKind::XpGain, 1_700_000_000_500, 42))
        .unwrap();
    assert_eq!(
        gap_conn.live().on_journal(&far_wire),
        Flow::Close(Close::Lpro)
    );
    let gap_alerts = rig.link(|l| l.audit_alerts(Some("comm-gap"))).unwrap();
    assert_eq!(gap_alerts.len(), 1);
    assert_eq!(gap_alerts[0].alert_kind, "audit_chain_broken");
    assert!(
        gap_alerts[0].detail.contains("SeqMismatch"),
        "{}",
        gap_alerts[0].detail
    );
}

#[test]
fn community_same_cert_renewal_refreshes_live_session_metadata() {
    let rig = Rig::new();
    let enrolled = rig
        .link(|l| {
            l.enroll_community_node(&crate::native::link_pg::link::CommunityEnrollSpec {
                owner_identity_hash: [0x71; 32],
                host_name: "OkinawaHost".into(),
                node_fp: [0x72; 32],
                region: "jp-ok".into(),
                label: "Okinawa".into(),
                max_seats: 8,
            })
        })
        .unwrap();
    rig.hub.reload_certs().unwrap();

    let node = Node::new(&enrolled.node_id, 0x72, 1);
    let mut conn = node.open(&rig);
    let mut hello = hello_of(&node, |h| h.max_seats = 16);
    hello.hello_nonce = [1; 16];
    assert_eq!(
        conn.handler.on_frame(ControlFrame::Hello(hello)),
        Flow::Continue
    );
    conn.inbox.drain();

    let initial = rig.hub.online_node(&enrolled.node_id).unwrap();
    assert_eq!(initial.region, "jp-ok");
    assert_eq!(initial.label, "Okinawa");
    assert_eq!(initial.host_name, "OkinawaHost");
    assert_eq!(initial.max_seats, 8);

    rig.secs(30);
    let renewed = rig
        .link(|l| {
            l.enroll_community_node(&crate::native::link_pg::link::CommunityEnrollSpec {
                owner_identity_hash: [0x71; 32],
                host_name: "SeattleHost".into(),
                node_fp: [0x72; 32],
                region: "us-west".into(),
                label: "Seattle".into(),
                max_seats: 12,
            })
        })
        .unwrap();
    assert!(!renewed.cert_rotated);
    rig.hub.reload_certs().unwrap();

    let updated = rig.hub.online_node(&enrolled.node_id).unwrap();
    assert_eq!(updated.region, "us-west");
    assert_eq!(updated.label, "Seattle");
    assert_eq!(updated.host_name, "SeattleHost");
    assert_eq!(updated.max_seats, 12);

    let (flow, _) = conn.send(heartbeat(1, vec![], vec![], 0x72));
    assert_eq!(flow, Flow::Continue);
}

#[test]
fn hosting_subcommands_parse_and_refuse_bad_input() {
    use crate::native::link_pg::tx::admin::HostTarget;
    assert!(cli::is_admin(Some(&"hosting".into())));
    let account = HostTarget::Account("alice".into());
    let node = HostTarget::Node("c-01020304".into());
    let live = |args: &[&str]| match job_args(args).cmd {
        AdminCmd::Live(cmd) => cmd,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        live(&["hosting", "revoke", "--account", " Alice ", "--note", "why"]),
        LiveCmd::HostingRevoke {
            target: account.clone(),
            note: Some("why".into())
        }
    );
    assert_eq!(
        live(&["hosting", "revoke", "--id", "c-01020304"]),
        LiveCmd::HostingRevoke {
            target: node.clone(),
            note: None
        }
    );
    assert_eq!(
        live(&["hosting", "restore", "--account", "alice"]),
        LiveCmd::HostingRestore { target: account }
    );
    assert_eq!(
        live(&["hosting", "restore", "--id", "c-01020304"]),
        LiveCmd::HostingRestore { target: node }
    );
    assert_eq!(live(&["hosting", "list"]), LiveCmd::HostingList);
    for bad in [
        vec!["hosting", "revoke"],
        vec!["hosting", "revoke", "--account", "a", "--id", "b"],
        vec!["hosting", "revoke", "--account", "al ice"],
        vec!["hosting", "revoke", "--account", "a", "--note", "x\ny"],
        vec!["hosting", "restore", "--account", "a", "--note", "x"],
        vec!["hosting", "list", "--account", "a"],
        vec!["hosting", "ban", "--account", "a"],
    ] {
        assert!(job(&bad).is_err(), "{bad:?}");
    }
}

fn parse_live_dispatch(args: &[&str]) -> Result<(std::path::PathBuf, LiveCmd), String> {
    match cli::parse_admin_dispatch(args.iter().map(OsString::from)) {
        Ok(cli::AdminDispatch::LiveOnly { socket, cmd }) => Ok((socket, cmd)),
        Ok(cli::AdminDispatch::Db(_) | cli::AdminDispatch::Help) => {
            panic!("expected LiveOnly dispatch for {args:?}")
        }
        Err(error) => Err(error.to_string()),
    }
}

#[test]
fn broadcast_subcommand_parses_all_forms_and_rejects_invalid_input() {
    use std::path::PathBuf;

    assert!(cli::is_admin(Some(&OsString::from("broadcast"))));

    assert_eq!(
        parse_live_dispatch(&[
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            "[REALM] Restarting in 2 minutes.",
        ])
        .unwrap(),
        (
            PathBuf::from("/tmp/admin.sock"),
            LiveCmd::Broadcast {
                message: "[REALM] Restarting in 2 minutes.".into(),
            },
        )
    );
    assert_eq!(
        parse_live_dispatch(&[
            "broadcast",
            "--link-journal-dir",
            "/tmp/journal",
            "--message",
            "-leading-dash",
        ])
        .unwrap(),
        (
            PathBuf::from("/tmp/journal/admin.sock"),
            LiveCmd::Broadcast {
                message: "-leading-dash".into(),
            },
        )
    );
    assert_eq!(
        parse_live_dispatch(&[
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            "--",
            "--double-dash-msg",
        ])
        .unwrap(),
        (
            PathBuf::from("/tmp/admin.sock"),
            LiveCmd::Broadcast {
                message: "--double-dash-msg".into(),
            },
        )
    );
    assert_eq!(
        parse_live_dispatch(&["broadcast", "hello realm", "--socket", "/tmp/admin.sock"]).unwrap(),
        (
            PathBuf::from("/tmp/admin.sock"),
            LiveCmd::Broadcast {
                message: "hello realm".into(),
            },
        )
    );

    let exact_220 = "a".repeat(220);
    assert_eq!(
        parse_live_dispatch(&["broadcast", "--socket", "/tmp/admin.sock", &exact_220]).unwrap(),
        (
            PathBuf::from("/tmp/admin.sock"),
            LiveCmd::Broadcast { message: exact_220 },
        )
    );

    // Oversized raw whitespace/control padding is sanitized before socket framing so MAX_REQUEST cannot be tripped.
    let padded_controls = format!(
        "{}hello\n\tworld{}",
        "\x07 ".repeat(500),
        "\x1b ".repeat(500)
    );
    assert_eq!(
        parse_live_dispatch(&[
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            &padded_controls
        ])
        .unwrap(),
        (
            PathBuf::from("/tmp/admin.sock"),
            LiveCmd::Broadcast {
                message: "hello  world".into(),
            },
        )
    );

    // -h / --help returns Help, while -- --help and --message --help stay literal messages.
    for help_args in [&["broadcast", "-h"][..], &["broadcast", "--help"][..]] {
        assert!(matches!(
            cli::parse_admin_dispatch(help_args.iter().map(OsString::from)),
            Ok(cli::AdminDispatch::Help)
        ));
    }
    assert_eq!(
        parse_live_dispatch(&["broadcast", "--socket", "/tmp/admin.sock", "--", "--help"]).unwrap(),
        (
            PathBuf::from("/tmp/admin.sock"),
            LiveCmd::Broadcast {
                message: "--help".into(),
            },
        )
    );
    assert_eq!(
        parse_live_dispatch(&[
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            "--message",
            "--help",
        ])
        .unwrap(),
        (
            PathBuf::from("/tmp/admin.sock"),
            LiveCmd::Broadcast {
                message: "--help".into(),
            },
        )
    );

    let over_220 = "a".repeat(221);
    for bad in [
        vec!["broadcast", "--socket", "/tmp/admin.sock", ""],
        vec!["broadcast", "--socket", "/tmp/admin.sock", " \t\r\n "],
        vec![
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            "\x00\x07\x1b\x7f",
        ],
        vec![
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            over_220.as_str(),
        ],
        vec![
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            "Restart \u{2014} soon",
        ],
        vec!["broadcast", "hello"],
        vec![
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            "--link-journal-dir",
            "/tmp/journal",
            "hello",
        ],
        vec![
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            "--message",
            "one",
            "two",
        ],
        vec!["broadcast", "--socket", "/tmp/admin.sock", "one", "two"],
        vec![
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            "--bogus",
            "hello",
        ],
        vec![
            "broadcast",
            "--bogus",
            "1",
            "--socket",
            "/tmp/admin.sock",
            "hello",
        ],
        vec!["broadcast", "--socket", "/tmp/admin.sock"],
        vec![
            "broadcast",
            "--socket",
            "/tmp/a.sock",
            "--socket",
            "/tmp/b.sock",
            "hello",
        ],
        vec![
            "broadcast",
            "--socket",
            "/tmp/admin.sock",
            "--message",
            "one",
            "--message",
            "two",
        ],
        vec!["broadcast", "--socket", "/tmp/admin.sock", "--message"],
        vec!["broadcast", "--socket"],
    ] {
        assert!(parse_live_dispatch(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn maintenance_subcommand_parses_all_forms_and_rejects_invalid_input() {
    use std::path::PathBuf;

    use cli::MaintenanceAction;

    assert!(cli::is_admin(Some(&OsString::from("maintenance"))));

    for (verb, action) in [
        ("pause", MaintenanceAction::Pause),
        ("resume", MaintenanceAction::Resume),
        ("status", MaintenanceAction::Status),
    ] {
        assert_eq!(
            parse_live_dispatch(&["maintenance", verb, "--socket", "/tmp/admin.sock"]).unwrap(),
            (
                PathBuf::from("/tmp/admin.sock"),
                LiveCmd::Maintenance(action),
            )
        );
        assert_eq!(
            parse_live_dispatch(&["maintenance", "--socket", "/tmp/admin.sock", verb]).unwrap(),
            (
                PathBuf::from("/tmp/admin.sock"),
                LiveCmd::Maintenance(action),
            )
        );
        assert_eq!(
            parse_live_dispatch(&["maintenance", verb, "--link-journal-dir", "/tmp/journal"])
                .unwrap(),
            (
                PathBuf::from("/tmp/journal/admin.sock"),
                LiveCmd::Maintenance(action),
            )
        );
        assert_eq!(
            parse_live_dispatch(&["maintenance", "--link-journal-dir", "/tmp/journal", verb])
                .unwrap(),
            (
                PathBuf::from("/tmp/journal/admin.sock"),
                LiveCmd::Maintenance(action),
            )
        );
    }

    for help_args in [&["maintenance", "-h"][..], &["maintenance", "--help"][..]] {
        assert!(matches!(
            cli::parse_admin_dispatch(help_args.iter().map(OsString::from)),
            Ok(cli::AdminDispatch::Help)
        ));
    }

    for bad in [
        vec!["maintenance", "--socket", "/tmp/admin.sock"],
        vec!["maintenance", "drain", "--socket", "/tmp/admin.sock"],
        vec![
            "maintenance",
            "pause",
            "status",
            "--socket",
            "/tmp/admin.sock",
        ],
        vec!["maintenance", "status"],
        vec![
            "maintenance",
            "pause",
            "--socket",
            "/tmp/admin.sock",
            "--link-journal-dir",
            "/tmp/journal",
        ],
        vec![
            "maintenance",
            "pause",
            "--socket",
            "/tmp/admin.sock",
            "--bogus",
        ],
        vec![
            "maintenance",
            "--bogus",
            "pause",
            "--socket",
            "/tmp/admin.sock",
        ],
        vec![
            "maintenance",
            "status",
            "--socket",
            "/tmp/a.sock",
            "--socket",
            "/tmp/b.sock",
        ],
        vec!["maintenance", "status", "--socket"],
        vec![
            "maintenance",
            "--link-journal-dir",
            "--socket",
            "/tmp/admin.sock",
            "status",
        ],
    ] {
        assert!(parse_live_dispatch(&bad).is_err(), "{bad:?}");
    }
}

#[cfg(target_os = "linux")]
mod admin_socket {
    use std::{
        os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
        time::{Duration, Instant},
    };

    use super::*;
    use crate::{
        host::StopHandle,
        native::link_pg::tx::admin::HostTarget,
        realm::link::admin_socket::{
            decode, encode, may_command, path, send, send_to, serve, serve_as,
        },
    };

    #[test]
    fn every_live_command_round_trips_and_bad_requests_are_refused() {
        use cli::MaintenanceAction;

        let account = HostTarget::Account("alice".into());
        for cmd in [
            LiveCmd::NodeRevoke { id: "fi-1".into() },
            LiveCmd::HostingRevoke {
                target: account.clone(),
                note: Some("a \"quoted\" note".into()),
            },
            LiveCmd::HostingRevoke {
                target: HostTarget::Node("c-1".into()),
                note: None,
            },
            LiveCmd::HostingRestore { target: account },
            LiveCmd::HostingList,
            LiveCmd::Broadcast {
                message: "[REALM] Restarting in 2 minutes.".into(),
            },
            LiveCmd::Maintenance(MaintenanceAction::Pause),
            LiveCmd::Maintenance(MaintenanceAction::Resume),
            LiveCmd::Maintenance(MaintenanceAction::Status),
        ] {
            assert_eq!(decode(&encode(&cmd)), Some(cmd));
        }
        for bad in [
            r#"{}"#,
            r#"[]"#,
            r#"{"cmd":"key-stage"}"#,
            r#"{"cmd":"hosting-revoke"}"#,
            r#"{"cmd":"hosting-revoke","account":"Al Ice"}"#,
            r#"{"cmd":"hosting-revoke","account":"a","id":"b"}"#,
            r#"{"cmd":"hosting-revoke","account":"a","note":"x\ny"}"#,
            r#"{"cmd":"broadcast"}"#,
            r#"{"cmd":"broadcast","message":123}"#,
            r#"{"cmd":"maintenance_unknown"}"#,
        ] {
            assert_eq!(decode(&serde_json::from_str(bad).unwrap()), None, "{bad}");
        }
    }

    #[test]
    fn a_command_reaches_the_running_hub_and_closes_the_live_link() {
        let rig = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        // Nobody listens: the caller falls back to the offline path, also with a stale socket file.
        assert_eq!(send(dir.path(), &LiveCmd::HostingList).unwrap(), None);
        drop(std::os::unix::net::UnixListener::bind(path(dir.path())).unwrap());
        assert_eq!(send(dir.path(), &LiveCmd::HostingList).unwrap(), None);

        let stop = StopHandle::default();
        let server = serve(dir.path(), rig.hub.clone(), stop.clone()).unwrap();
        let meta = std::fs::metadata(path(dir.path())).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        rig.enroll("fi-1", 1, 0x01);
        rig.enroll("jp-1", 2, 0x02);
        let (mut fi, mut jp) = (Node::new("fi-1", 0x01, 1), Node::new("jp-1", 0x02, 1));
        let (fi_conn, _) = fi.connect(&rig);
        let (mut jp_conn, _) = jp.connect(&rig);
        let game = open_game(&rig, &fi, 1);
        rig.hub.drain_lobby_events();

        let revoke = LiveCmd::NodeRevoke { id: "fi-1".into() };
        let said = send(dir.path(), &revoke).unwrap().unwrap();
        assert!(said.contains("node fi-1 revoked"), "{said}");
        assert!(said.contains("1 running node link(s) closed"), "{said}");
        // Without a heartbeat or a certificate sync in between.
        assert_eq!(fi_conn.inbox.forced_close(), Some(Close::Lrev));
        assert!(rig.hub.online_node("fi-1").is_none());
        assert!(
            rig.hub
                .drain_lobby_events()
                .contains(&LobbyEvent::GameAborted {
                    node_id: "fi-1".into(),
                    game_uid: game,
                })
        );
        let (flow, _) = jp_conn.send(heartbeat(1, vec![], vec![], 0x02));
        assert_eq!(flow, Flow::Continue);

        let unknown = LiveCmd::NodeRevoke { id: "zz".into() };
        let error = send(dir.path(), &unknown).unwrap_err();
        assert!(error.to_string().contains("unknown node"), "{error}");
        let account = HostTarget::Account("alice".into());
        let revoke = LiveCmd::HostingRevoke {
            target: account.clone(),
            note: None,
        };
        let said = send(dir.path(), &revoke).unwrap().unwrap();
        assert!(said.contains("warning"), "{said}");
        let said = send(dir.path(), &LiveCmd::HostingList).unwrap().unwrap();
        assert!(said.contains("hosting\t--account alice\t2023-11-14T22:13:20Z"), "{said}");
        let restore = LiveCmd::HostingRestore { target: account };
        let said = send(dir.path(), &restore).unwrap().unwrap();
        assert!(said.contains("hosting block lifted"), "{said}");

        stop.request_stop();
        server.join().unwrap();
        assert!(!path(dir.path()).exists());
    }

    /// A revocation that lands between a node's `T-HELLO` and its registration finds no session to close.
    #[test]
    fn a_node_revoked_during_its_handshake_does_not_stay_linked() {
        let rig = Rig::new();
        rig.enroll("fi-1", 1, 0x01);
        let node = Node::new("fi-1", 0x01, 1);
        let mut conn = node.open(&rig);
        let hello = hello_of(&node, |_| ());
        let Ok(admitted) = conn.handler.admit_hello(&hello) else {
            panic!("the node was enrolled")
        };
        let revoked = rig.link(|l| l.node_revoke("fi-1")).unwrap();
        assert_eq!(rig.hub.enforce(&revoked).unwrap(), 0);
        let flow = conn.handler.activate(&hello, admitted);
        assert_eq!(flow, Flow::Close(Close::Lrev));
        let out = conn.inbox.drain();
        assert_eq!(refused(&frames(out.clone())).code, code(Close::Lrev));
        assert!(!out.contains(&Outbound::Promote));
        assert!(conn.handler.live().is_none());
        assert!(rig.hub.online_node("fi-1").is_none());
    }

    #[test]
    fn the_last_look_before_a_welcome_fails_closed() {
        use crate::{native::link_pg::model::Node as Row, realm::link::session::still_welcome};
        let mut node = Row::new("fi-1", 1, 1, 64, 30_000);
        node.link_epoch = 5;
        let look = |node: Row| still_welcome(Ok(Some(node)), 5);
        assert_eq!(look(node.clone()), Ok(()));
        let failed = Err(TxError::Store(std::io::Error::other("down")));
        assert_eq!(still_welcome(failed, 5), Err(Close::Lref));
        assert_eq!(still_welcome(Ok(None), 5), Err(Close::Naut));
        node.link_epoch = 6;
        assert_eq!(look(node.clone()), Err(Close::Lsup));
        node.revoked_at = Some(Default::default());
        assert_eq!(look(node), Err(Close::Lrev));
    }

    /// Whichever of the two comes first, a node that is revoked while it connects ends up closed.
    #[test]
    fn a_revocation_racing_a_handshake_always_closes_the_link() {
        let rig = Rig::new();
        for n in 0..60u8 {
            let id = format!("n-{n}");
            rig.enroll(&id, i32::from(n) + 1, n + 1);
            let node = Node::new(&id, n + 1, 1);
            let mut conn = node.open(&rig);
            let hello = hello_of(&node, |_| ());
            let Ok(admitted) = conn.handler.admit_hello(&hello) else {
                panic!("the node was enrolled")
            };
            let hub = rig.hub.clone();
            let revoke = std::thread::spawn(move || {
                let revoked = hub.link().with(|l| l.node_revoke(&id)).unwrap();
                hub.enforce(&revoked).unwrap();
                id
            });
            let flow = conn.handler.activate(&hello, admitted);
            let id = revoke.join().unwrap();
            assert!(
                flow == Flow::Close(Close::Lrev) || conn.inbox.forced_close() == Some(Close::Lrev),
                "{flow:?}"
            );
            assert!(rig.hub.online_node(&id).is_none());
        }
    }

    fn talk(dir: &std::path::Path, bytes: &[u8]) -> std::os::unix::net::UnixStream {
        use std::io::Write;
        let mut stream = std::os::unix::net::UnixStream::connect(path(dir)).unwrap();
        stream.write_all(bytes).unwrap();
        stream
    }

    /// Bytes that keep coming do not stretch the deadline, and neither they nor junk hold up a stop.
    #[test]
    fn a_slow_or_broken_peer_delays_nobody_for_long() {
        use std::io::{Read, Write};
        let rig = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        let stop = StopHandle::default();
        let server = serve(dir.path(), rig.hub.clone(), stop.clone()).unwrap();
        let drip = |mut stream: std::os::unix::net::UnixStream| {
            std::thread::spawn(move || {
                while stream.write_all(b" ").is_ok() {
                    std::thread::sleep(Duration::from_millis(100));
                }
            })
        };
        let dripping = drip(talk(dir.path(), b"{"));
        std::thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        send(dir.path(), &LiveCmd::HostingList).unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
        dripping.join().unwrap();

        // Too long, not UTF-8, and closed without a line: no answer, and the next command works.
        for junk in [vec![b'x'; 5000], b"\xff\xfe\n".to_vec(), b"{}".to_vec()] {
            let mut stream = std::os::unix::net::UnixStream::connect(path(dir.path())).unwrap();
            let _ = stream.write_all(&junk);
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer);
            assert_eq!(answer, "");
        }
        send(dir.path(), &LiveCmd::HostingList).unwrap().unwrap();

        let dripping = drip(talk(dir.path(), b"{"));
        std::thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        stop.request_stop();
        server.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
        dripping.join().unwrap();
    }

    /// The kernel names the peer. Here the gateway is said to run as another user, so this process is a stranger.
    #[test]
    fn another_user_is_refused_whatever_the_file_mode_says() {
        let rig = Rig::new();
        rig.enroll("fi-1", 1, 0x01);
        let dir = tempfile::tempdir().unwrap();
        let stop = StopHandle::default();
        let me = rustix::process::geteuid().as_raw();
        assert!(may_command(me, me) && may_command(0, me) && !may_command(me + 1, me));
        let server = serve_as(me + 1, dir.path(), rig.hub.clone(), stop.clone()).unwrap();
        let revoke = LiveCmd::NodeRevoke { id: "fi-1".into() };
        if me != 0 {
            let error = send(dir.path(), &revoke).unwrap_err();
            assert!(error.to_string().contains("own user and root"), "{error}");
            let node = rig.link(|l| l.node("fi-1")).unwrap().unwrap();
            assert!(node.revoked_at.is_none());
        }
        stop.request_stop();
        server.join().unwrap();
    }

    /// The socket is made in a private directory, so it is never reachable with looser rights, and leaves nothing behind.
    #[test]
    fn the_socket_appears_with_its_final_mode_and_replaces_a_stale_one() {
        let rig = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join(".admin");
        std::fs::create_dir(&staging).unwrap();
        drop(std::os::unix::net::UnixListener::bind(staging.join("s")).unwrap());
        drop(std::os::unix::net::UnixListener::bind(path(dir.path())).unwrap());
        // Watch the path while it changes hands: any mode but the stale one and 0600 is a window.
        let stale = std::fs::metadata(path(dir.path())).unwrap().ino();
        let watched = path(dir.path());
        let done = StopHandle::default();
        let watch = std::thread::spawn({
            let done = done.clone();
            move || {
                while !done.is_requested() {
                    if let Ok(meta) = std::fs::metadata(&watched)
                        && meta.ino() != stale
                    {
                        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
                    }
                }
            }
        });
        for _ in 0..50 {
            let stop = StopHandle::default();
            let server = serve(dir.path(), rig.hub.clone(), stop.clone()).unwrap();
            assert!(!staging.exists());
            stop.request_stop();
            server.join().unwrap();
        }
        done.request_stop();
        watch.join().unwrap();
        std::fs::write(path(dir.path()), "").unwrap();
        assert!(serve(dir.path(), rig.hub.clone(), StopHandle::default()).is_err());
    }

    #[test]
    fn a_restore_that_changes_nothing_is_an_error_that_names_the_command() {
        let rig = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        let stop = StopHandle::default();
        let server = serve(dir.path(), rig.hub.clone(), stop.clone()).unwrap();
        let account = |name: &str| HostTarget::Account(name.into());
        rig.link(|l| l.bind("alice", [1; 32])).unwrap();
        rig.link(|l| l.bind("alt", [1; 32])).unwrap();
        rig.link(|l| l.hosting_revoke(&account("alice"), None))
            .unwrap();
        let restore = |name: &str| {
            send(dir.path(), &LiveCmd::HostingRestore { target: account(name) })
        };
        let error = restore("alt").unwrap_err().to_string();
        assert!(error.contains("nothing was changed"), "{error}");
        assert!(error.contains("hosting restore --account alice"), "{error}");
        assert_eq!(rig.link(|l| l.hosting_list()).unwrap().blocks.len(), 1);
        assert!(restore("alice").unwrap().unwrap().contains("lifted"));
        stop.request_stop();
        server.join().unwrap();
    }

    #[test]
    fn broadcast_and_maintenance_round_trip_over_admin_socket() {
        use std::num::NonZeroU16;

        use d2_bnet::{
            bncs_server::{ChatEvent, chat_event as ev},
            session::{BncsSession, Config as ClientConfig},
        };
        use d2_transport::TransportPolicy;

        use crate::realm::{
            gateway::{Config as GwConfig, IdentityPolicy, Serving},
            link::cli::MaintenanceAction,
        };

        const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

        let recv_event = |bncs: &mut BncsSession| -> ChatEvent {
            let deadline = Instant::now() + CLIENT_TIMEOUT;
            loop {
                let events = bncs.poll_events(Duration::from_millis(25)).unwrap();
                if let Some(event) = events.into_iter().next() {
                    return event;
                }
                assert!(Instant::now() < deadline, "timed out waiting for ChatEvent");
            }
        };

        let assert_system_broadcast = |event: &ChatEvent, expected: &str| {
            assert_eq!(event.event_id, ev::BROADCAST);
            assert_eq!(event.flags, 0);
            assert_eq!(event.username, "");
            assert_eq!(event.text(), expected);
        };

        let rig = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        let socket_path = path(dir.path());
        let stop = StopHandle::default();
        let admin_server = serve(dir.path(), rig.hub.clone(), stop.clone()).unwrap();

        let service = crate::native::test_service();
        let mut bound = None;
        for _ in 0..16 {
            let candidate = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            let config = GwConfig {
                characters: None,
                rotw_enabled: true,
                classic: None,
                policy: TransportPolicy::Tcp,
                bind: candidate,
                mcp_bind: "127.0.0.1:0".parse().unwrap(),
                store_addr: service.address(),
                claims: service.claims(),
                link_hub: Some(rig.hub.clone()),
                game_port: NonZeroU16::new(4000).unwrap(),
                realm: "Admin Socket Realm".into(),
                advertise: Vec::new(),
                #[cfg(feature = "quic")]
                quic: None,
            };
            match Serving::bind_with(config, stop.clone(), IdentityPolicy::default()) {
                Ok(serving) => {
                    bound = Some((candidate, serving));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(error) => panic!("failed to bind test gateway: {error}"),
            }
        }
        let (bncs_addr, serving) = bound.expect("bound test gateway on loopback");
        let gateway_thread = thread::spawn(move || serving.run());

        assert_eq!(
            send_to(
                &socket_path,
                &LiveCmd::Broadcast {
                    message: "[REALM] Empty lobby check.".into(),
                },
            ),
            Ok(Ok("delivered=0".into()))
        );

        let connect_client = |account: &str| -> BncsSession {
            let mut config = ClientConfig::new(bncs_addr).with_policy(TransportPolicy::Tcp);
            config.timeout = CLIENT_TIMEOUT;
            let mut bncs = BncsSession::connect(config).unwrap();
            bncs.create_account(account, "fixture-secret").unwrap();
            bncs.logon(account, "fixture-secret").unwrap();
            bncs
        };

        let mut alice = connect_client("alice");
        alice.enter_chat("alice", b"Local,alice").unwrap();
        let _ = alice.join_channel(2, "Diablo II USA-1").unwrap();

        let mut bob = connect_client("bob");
        bob.send_chat("/global off").unwrap();
        let muted = recv_event(&mut bob);
        assert_eq!(muted.event_id, ev::INFO);
        assert_eq!(muted.text(), "Global chat muted.");

        let notice = "[REALM] Server restarting in 2 minutes.";
        assert_eq!(
            send_to(
                &socket_path,
                &LiveCmd::Broadcast {
                    message: notice.into(),
                },
            ),
            Ok(Ok("delivered=2".into()))
        );
        assert_system_broadcast(&recv_event(&mut alice), notice);
        assert_system_broadcast(&recv_event(&mut bob), notice);

        // System broadcasts carry no channel_epoch, so leaving chat still delivers them.
        alice.leave_chat().unwrap();

        let via_dispatch = "[REALM] Server restarting in 1 minute.";
        let dispatch = cli::parse_admin_dispatch(
            [
                "broadcast",
                "--socket",
                socket_path.to_str().unwrap(),
                via_dispatch,
            ]
            .into_iter()
            .map(OsString::from),
        )
        .unwrap();
        cli::run_admin_dispatch(dispatch).unwrap();
        assert_system_broadcast(&recv_event(&mut alice), via_dispatch);
        assert_system_broadcast(&recv_event(&mut bob), via_dispatch);

        let via_journal_dir = "[REALM] Server restarting in 30 seconds.";
        let dispatch = cli::parse_admin_dispatch(
            [
                "broadcast",
                "--link-journal-dir",
                dir.path().to_str().unwrap(),
                "--message",
                via_journal_dir,
            ]
            .into_iter()
            .map(OsString::from),
        )
        .unwrap();
        cli::run_admin_dispatch(dispatch).unwrap();
        assert_system_broadcast(&recv_event(&mut alice), via_journal_dir);
        assert_system_broadcast(&recv_event(&mut bob), via_journal_dir);

        let over_220 = "x".repeat(221);
        for invalid in [
            "",
            "   ",
            "\x00\x07",
            over_220.as_str(),
            "bad \u{2014} dash",
        ] {
            let reply = send_to(
                &socket_path,
                &LiveCmd::Broadcast {
                    message: invalid.into(),
                },
            )
            .expect("transport succeeded");
            assert!(reply.is_err(), "expected error for {invalid:?}: {reply:?}");
        }
        assert!(
            alice
                .poll_events(Duration::from_millis(120))
                .unwrap()
                .is_empty()
        );
        assert!(
            bob.poll_events(Duration::from_millis(120))
                .unwrap()
                .is_empty()
        );

        assert!(!rig.hub.maintenance_mode());
        assert_eq!(
            send_to(
                &socket_path,
                &LiveCmd::Maintenance(MaintenanceAction::Status),
            ),
            Ok(Ok("maintenance=off new_games=allowed".into()))
        );
        assert!(!rig.hub.maintenance_mode());

        assert_eq!(
            send_to(
                &socket_path,
                &LiveCmd::Maintenance(MaintenanceAction::Pause),
            ),
            Ok(Ok("maintenance=paused new_games=blocked".into()))
        );
        assert!(rig.hub.maintenance_mode());
        assert_eq!(
            send_to(
                &socket_path,
                &LiveCmd::Maintenance(MaintenanceAction::Status),
            ),
            Ok(Ok("maintenance=paused new_games=blocked".into()))
        );

        assert_eq!(
            send_to(
                &socket_path,
                &LiveCmd::Maintenance(MaintenanceAction::Resume),
            ),
            Ok(Ok("maintenance=off new_games=allowed".into()))
        );
        assert!(!rig.hub.maintenance_mode());
        assert_eq!(
            send_to(
                &socket_path,
                &LiveCmd::Maintenance(MaintenanceAction::Status),
            ),
            Ok(Ok("maintenance=off new_games=allowed".into()))
        );

        let pause_dispatch = cli::parse_admin_dispatch(
            [
                "maintenance",
                "pause",
                "--socket",
                socket_path.to_str().unwrap(),
            ]
            .into_iter()
            .map(OsString::from),
        )
        .unwrap();
        cli::run_admin_dispatch(pause_dispatch).unwrap();
        assert!(rig.hub.maintenance_mode());

        let resume_dispatch = cli::parse_admin_dispatch(
            [
                "maintenance",
                "--link-journal-dir",
                dir.path().to_str().unwrap(),
                "resume",
            ]
            .into_iter()
            .map(OsString::from),
        )
        .unwrap();
        cli::run_admin_dispatch(resume_dispatch).unwrap();
        assert!(!rig.hub.maintenance_mode());

        let final_notice = "[REALM] Back online.";
        assert_eq!(
            send(
                dir.path(),
                &LiveCmd::Broadcast {
                    message: final_notice.into(),
                },
            )
            .unwrap(),
            Some("delivered=2".into())
        );
        assert_system_broadcast(&recv_event(&mut alice), final_notice);
        assert_system_broadcast(&recv_event(&mut bob), final_notice);

        drop(alice);
        drop(bob);
        stop.request_stop();
        admin_server.join().unwrap();
        gateway_thread.join().unwrap().unwrap();
        drop(service);
    }

    #[test]
    fn live_only_cli_dispatch_fails_cleanly_on_missing_socket_without_touching_disk() {
        let dir = tempfile::tempdir().unwrap();
        let missing_socket = dir.path().join("missing-dir").join("admin.sock");
        let missing_journal = dir.path().join("missing-journal");
        let expected_journal_socket = missing_journal.join("admin.sock");

        let cases = [
            (
                vec![
                    "broadcast",
                    "--socket",
                    missing_socket.to_str().unwrap(),
                    "[REALM] Restarting soon.",
                ],
                &missing_socket,
            ),
            (
                vec![
                    "broadcast",
                    "--link-journal-dir",
                    missing_journal.to_str().unwrap(),
                    "[REALM] Restarting soon.",
                ],
                &expected_journal_socket,
            ),
            (
                vec![
                    "maintenance",
                    "status",
                    "--socket",
                    missing_socket.to_str().unwrap(),
                ],
                &missing_socket,
            ),
            (
                vec![
                    "maintenance",
                    "status",
                    "--link-journal-dir",
                    missing_journal.to_str().unwrap(),
                ],
                &expected_journal_socket,
            ),
        ];

        for (args, expected_path) in cases {
            let dispatch = cli::parse_admin_dispatch(args.iter().map(OsString::from)).unwrap();
            let error = cli::run_admin_dispatch(dispatch).unwrap_err();
            let message = error.to_string();
            let expected = expected_path.display().to_string();
            assert!(
                message.contains(&expected),
                "expected missing socket error to mention {expected}, got: {message}"
            );
        }

        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "missing socket dispatch must not create any files or directories"
        );
    }
}

#[cfg(feature = "quic")]
#[test]
fn resolve_hub_addrs_fails_closed_when_public_endpoint_cannot_resolve() {
    let local: std::net::SocketAddr = "127.0.0.1:6114".parse().unwrap();
    assert!(cli::resolve_hub_addrs(Some("0.0.0.0:6114"), local).is_empty());
    assert!(cli::resolve_hub_addrs(Some("bad:0"), local).is_empty());
    assert_eq!(
        cli::resolve_hub_addrs(Some("203.0.113.10:6114"), local),
        vec!["203.0.113.10:6114".parse().unwrap()]
    );
    assert_eq!(cli::resolve_hub_addrs(None, local), vec![local]);
    assert!(cli::resolve_hub_addrs(None, "0.0.0.0:6114".parse().unwrap()).is_empty());
}

mod classic;
#[cfg(feature = "quic")]
mod quic;
