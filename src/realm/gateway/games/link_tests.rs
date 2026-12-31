//! Link-mode lobby over the in-memory `d2link` store: V-LOBBY-1/2/3, the split exchange and join-ticket minting.

use std::{
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

use d2_link::{
    OFFER_TTL_MS,
    control::{self as ctl, ControlFrame, LinkEvent, SeatOffer},
};
use d2_tickets::{VerifyContext, verify_ticket};

use super::{
    link::{RESERVATION_TTL, pack_flags, unpack_flags, usable_candidates},
    *,
};
use crate::{
    native::link_pg::{
        model::{GameState, Lease, LeaseState},
        tx::{
            games::{OpenOutcome, ReserveOutcome, ReserveReq},
            identity_ref,
        },
    },
    realm::{
        VOUCH_LIFETIME,
        gateway::bncs::{Principal, VerifiedIdentity},
        link::{
            Flow, Outbound, empty_manifest_digest,
            testkit::{
                Conn, Node, Rig, Sim, USER, frames, image, lock, seed_character, stash_image, up,
                welcome,
            },
        },
        wire::{self, Membership},
    },
};
use d2_save::d2r::game_version;

mod classic;

const ADVERTISED: &str = "203.0.113.7";

fn hero() -> Selected {
    Selected {
        account: "alice".into(),
        name: "Iris".into(),
        class: 1,
        level: 5,
        flags: flags::EXPANSION | flags::HARDCORE | flags::LADDER,
        edition: d2_save::d2r::game_version::WARLOCK,
        max_difficulty: 2,
        revision: 37,
        terror: None,
    }
}

fn create_req(name: &str, password: &str) -> mc::CreateGame {
    mc::CreateGame {
        request_id: 41,
        difficulty: difficulty::NORMAL,
        unknown: 1,
        level_difference: 5,
        max_players: 8,
        game_name: name.into(),
        password: password.into(),
        description: "arena".into(),
    }
}

fn join_req(name: &str, password: &str) -> mc::JoinGame {
    mc::JoinGame {
        request_id: 52,
        game_name: name.into(),
        password: password.into(),
    }
}

fn identity() -> VerifiedIdentity {
    VerifiedIdentity {
        user_hash: USER,
        entitlements: 7,
    }
}

fn seat(conn: u64) -> Seat {
    Seat {
        principal: Principal::Owner(identity().into()),
        conn: Some(conn),
        peer_addr: None,
        alt_peer_addr: None,
    }
}

fn linked_games(rig: &Rig) -> Games {
    linked_games_in(rig, Namespace::Native34)
}

fn linked_games_in(rig: &Rig, namespace: Namespace) -> Games {
    let mut games = Games::for_namespace("127.0.0.1:1".parse().unwrap(), 4000, namespace);
    games.set_policy(TransportPolicy::QuicOnly);
    games.allow_advertised(ADVERTISED.parse().unwrap());
    games.attach_link(rig.hub.clone()).unwrap();
    games
}

struct World {
    rig: Rig,
    node: Node,
    sim: Sim,
    games: Arc<Mutex<Games>>,
    key: u8,
}

/// One node up with its key acknowledged, one bound account with a seeded character, and a lobby following the hub.
fn lobby(namespace: Namespace) -> (Rig, Node, Conn, Arc<Mutex<Games>>, u8) {
    lobby_on(Rig::new(), namespace)
}

fn lobby_on(rig: Rig, namespace: Namespace) -> (Rig, Node, Conn, Arc<Mutex<Games>>, u8) {
    // The link store speaks the namespace of the realm it fronts.
    rig.hub
        .link()
        .with_mem(|_, backend| backend.state.namespace = namespace)
        .unwrap();
    let (node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let key = rig.rotate_key();
    conn.send(ControlFrame::KeysAck { active_key_id: key });
    seed_character(&rig, "alice", "Iris");
    rig.link(|l| l.bind("alice", USER)).unwrap();
    let games = Arc::new(Mutex::new(linked_games_in(&rig, namespace)));
    (rig, node, conn, games, key)
}

fn world() -> World {
    world_on(Rig::new())
}

fn world_on(rig: Rig) -> World {
    let (rig, node, conn, games, key) = lobby_on(rig, Namespace::Native34);
    World {
        rig,
        node,
        sim: Sim::start(conn),
        games,
        key,
    }
}

impl World {
    fn create(&self, name: &str, password: &str) -> ms::CreateGame {
        Access::Shared(&self.games)
            .create(&hero(), &create_req(name, password), None, true, true)
            .unwrap()
    }

    fn create_sized(&self, name: &str, max_players: u8) -> ms::CreateGame {
        let request = mc::CreateGame {
            max_players,
            ..create_req(name, "")
        };
        Access::Shared(&self.games)
            .create(&hero(), &request, None, true, true)
            .unwrap()
    }

    /// The cancelled or live state of the lease the node was offered `index`-th.
    fn offered_lease(&self, index: usize) -> Lease {
        let id = lock(&self.sim.seen).offers[index].0.lease_id;
        self.rig.lease(i64::try_from(id).unwrap())
    }

    fn join(&self, name: &str, password: &str, seat: &Seat) -> Joined {
        Access::Shared(&self.games)
            .join(&hero(), &join_req(name, password), true, true, seat)
            .unwrap()
    }

    fn leases(&self) -> usize {
        self.rig
            .link(|l| l.read(|s| s.live_leases_for(&["alice".to_owned()], &["iris".to_owned()])))
            .unwrap()
            .len()
    }
}

// ---- V-LOBBY-1 ------------------------------------------------------------------------------------------------------

struct Spec {
    name: String,
    password: Option<&'static str>,
    difficulty: i16,
    flags: u32,
    level: i16,
    level_difference: i16,
    max_players: i16,
}

fn specs(node: &str) -> Vec<Spec> {
    let mixes: [(u16, u8); 5] = [
        (flags::EXPANSION, game_version::WARLOCK),
        (flags::EXPANSION | flags::HARDCORE, game_version::WARLOCK),
        (flags::EXPANSION | flags::LADDER, game_version::EXPANSION),
        (flags::LADDER | flags::HARDCORE, game_version::CLASSIC),
        (
            flags::EXPANSION | flags::HARDCORE | flags::LADDER,
            game_version::WARLOCK,
        ),
    ];
    mixes
        .iter()
        .enumerate()
        .map(|(i, &(character_flags, edition))| Spec {
            name: format!("{node}-g{i}"),
            password: (i % 2 == 0).then_some(["alpha", "bravo", "charlie"][i / 2]),
            difficulty: i16::try_from(i % 3).unwrap(),
            flags: pack_flags(character_flags, edition, false),
            level: 10 + i16::try_from(i).unwrap() * 7,
            level_difference: 3 + i16::try_from(i).unwrap(),
            max_players: 2 + i16::try_from(i).unwrap(),
        })
        .collect()
}

/// The gateway's `T-GAME-RESERVE` for `spec` on `node_id`.
fn reserve_for(rig: &Rig, node_id: &str, spec: &Spec) -> i64 {
    let reserved = rig
        .link(|l| {
            l.reserve_game(&ReserveReq {
                node_id: node_id.to_owned(),
                name: spec.name.clone(),
                password: spec.password.map(str::to_owned),
                difficulty: spec.difficulty,
                game_flags: i32::try_from(spec.flags).unwrap(),
                creator_level: spec.level,
                level_difference: spec.level_difference,
                max_players: spec.max_players,
            })
        })
        .unwrap();
    let ReserveOutcome::Reserved { game_uid, .. } = reserved else {
        panic!("{reserved:?}")
    };
    game_uid
}

/// The node's `GameOpen` for a reserved `spec`.
fn open_frame(spec: &Spec, game_uid: i64, local_id: u16) -> ControlFrame {
    ControlFrame::GameOpen(ctl::GameOpen {
        game_uid: u64::try_from(game_uid).unwrap(),
        local_id,
        mgen: 0,
        name: spec.name.clone(),
        difficulty: u8::try_from(spec.difficulty).unwrap(),
        game_flags: spec.flags,
        creator_level: u8::try_from(spec.level).unwrap(),
        level_difference: u8::try_from(spec.level_difference).unwrap(),
        max_players: u8::try_from(spec.max_players).unwrap(),
    })
}

/// Reserve and open `spec` on `node` straight in the store, as a gateway and its node would have.
fn open_spec(rig: &Rig, node: &Node, spec: &Spec, local_id: i32) -> i64 {
    let game_uid = reserve_for(rig, &node.id, spec);
    let opened = rig
        .link(|l| l.open_game(&node.session(), game_uid, local_id))
        .unwrap();
    assert_eq!(opened, OpenOutcome::Opened);
    game_uid
}

fn lobby_names(games: &Games) -> Vec<String> {
    let mut names: Vec<String> = games
        .games
        .values()
        .map(|game| game.settings.game_name.clone())
        .collect();
    names.sort();
    names
}

#[test]
fn a_restarted_gateway_rebuilds_three_nodes_of_games_and_checks_passwords_by_digest() {
    let rig = Rig::new();
    let mut nodes: Vec<(Node, Conn)> = [
        ("node-a", 1, 0x11),
        ("node-b", 2, 0x12),
        ("node-c", 3, 0x13),
    ]
    .into_iter()
    .map(|(id, gsid, fp)| up(&rig, id, gsid, fp, 1))
    .collect();
    let mut expected = Vec::new();
    for (node, _) in &nodes {
        for (i, spec) in specs(&node.id).into_iter().enumerate() {
            let uid = open_spec(&rig, node, &spec, i32::try_from(i).unwrap() + 1);
            expected.push((uid, node.id.clone(), i32::try_from(i).unwrap() + 1, spec));
        }
    }
    let games = linked_games(&rig);
    assert_eq!(games.games.len(), 15);
    for (uid, node_id, local_id, spec) in &expected {
        let handle = games
            .handle_of(*uid)
            .expect("every open game is in the lobby");
        let game = &games.games[&handle];
        let link = game.link.as_ref().unwrap();
        assert_eq!(
            (link.node_id.as_str(), i32::from(link.local_id)),
            (node_id.as_str(), *local_id)
        );
        assert_eq!(game.settings.game_name, spec.name);
        assert_eq!(
            (
                i16::from(game.difficulty),
                i16::from(game.level),
                i16::from(game.settings.level_difference),
                i16::from(game.settings.max_players)
            ),
            (
                spec.difficulty,
                spec.level,
                spec.level_difference,
                spec.max_players
            )
        );
        let (character_flags, edition) = unpack_flags(i32::try_from(spec.flags).unwrap());
        assert_eq!((game.flags, game.edition), (character_flags, edition));
        // The password is the stored digest, never the text.
        assert_eq!(game.passworded(), spec.password.is_some());
        assert!(game.settings.password.is_empty());
        if let Some(password) = spec.password {
            let stored = rig
                .link(|l| l.read(|s| s.game(*uid)))
                .unwrap()
                .unwrap()
                .password_digest;
            assert_eq!(
                stored.as_deref(),
                Some(&d2_link::game_password_digest(u64::try_from(*uid).unwrap(), password)[..])
            );
            assert!(link.password_matches(password));
            assert!(!link.password_matches("wrong"));
            assert!(!link.password_matches(""));
        } else {
            assert!(link.password_matches(""));
            assert!(!link.password_matches("anything"));
        }
    }
    // Joining checks the password against the digest before the mode.
    let mut mate = hero();
    mate.flags = flags::EXPANSION;
    mate.level = 10;
    let protected = games.find("node-a-g0").unwrap();
    assert_eq!(
        games.games[&protected].authorize(&mate, "alpha", games.max_level()),
        Ok(())
    );
    assert_eq!(
        games.games[&protected].authorize(&mate, "wrong", games.max_level()),
        Err(result::JOIN_WRONG_PASSWORD)
    );
    assert_eq!(
        games.games[&protected].authorize(&mate, "", games.max_level()),
        Err(result::JOIN_WRONG_PASSWORD)
    );
    let mut games = games;
    // Only unprotected games a joiner may enter are listed.
    let mut hardcore = hero();
    hardcore.flags = flags::EXPANSION | flags::HARDCORE;
    hardcore.level = 17;
    let listed = games.list(
        &hardcore,
        &mc::GameList {
            request_id: 1,
            filter: difficulty::NIGHTMARE,
            search: String::new(),
            ..Default::default()
        },
    );
    let mut names: Vec<_> = listed.iter().filter_map(|e| e.game_name.clone()).collect();
    names.sort();
    assert_eq!(names, ["node-a-g1", "node-b-g1", "node-c-g1"]);

    // The gateway restarts: the same rows rebuild the same lobby.
    let before = lobby_names(&games);
    let mut again = linked_games(&rig);
    assert_eq!(lobby_names(&again), before);

    // R2: node-a restarts with a new boot, so its old games retire and their local ids are free again.
    let (_, old_conn) = nodes.remove(0);
    drop(old_conn);
    rig.secs(11);
    let mut reborn = Node::new("node-a", 0x11, 2);
    let (mut conn, _) = reborn.connect(&rig);
    let (_, verdict) = conn.send(ControlFrame::GamesSnapshot { games: Vec::new() });
    assert!(matches!(&verdict[..], [ControlFrame::GamesVerdict { entries }] if entries.is_empty()));
    let fresh = Spec {
        name: "node-a-reborn".into(),
        password: Some("delta"),
        ..specs("node-a").remove(0)
    };
    let uid = reserve_for(&rig, &reborn.id, &fresh);
    conn.send(open_frame(&fresh, uid, 1));
    again.tick().unwrap();
    let names = lobby_names(&again);
    assert_eq!(names.len(), 11, "{names:?}");
    assert!(names.contains(&"node-a-reborn".to_owned()));
    assert!(names.iter().all(|name| !name.starts_with("node-a-g")));
    let handle = again.handle_of(uid).unwrap();
    assert_eq!(again.games[&handle].link.as_ref().unwrap().local_id, 1);
    assert!(again.games[&handle].passworded());
    // The other nodes' games are untouched.
    assert_eq!(
        names.iter().filter(|n| n.starts_with("node-b-g")).count(),
        5
    );
    assert_eq!(
        names.iter().filter(|n| n.starts_with("node-c-g")).count(),
        5
    );
}

#[test]
fn a_snapshot_replaces_one_nodes_games_and_keeps_the_population_of_those_that_persist() {
    let rig = Rig::new();
    let (node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let first = specs("node-a").remove(1);
    let uid = open_spec(&rig, &node, &first, 1);
    let mut games = linked_games(&rig);
    let handle = games.handle_of(uid).unwrap();
    // A node's population report reaches the game it numbers.
    let enter = wire::encode_game_info(1, 1, Membership::Enter, 1, "Iris", "alice", 5, 1);
    conn.send(ControlFrame::Events {
        events: vec![LinkEvent {
            kind: 3,
            payload: enter,
        }],
    });
    games.tick().unwrap();
    assert_eq!(games.games[&handle].players, 1);
    assert_eq!(games.games[&handle].details().players, ["Iris"]);
    // A reconnect snapshot keeps that population and drops what the hub no longer keeps.
    let snapshot = |uid: i64, local: u16| ctl::SnapshotGame {
        game_uid: u64::try_from(uid).unwrap(),
        local_id: local,
        mgen: 1,
        name: first.name.clone(),
        password_digest: [0; 32],
        difficulty: u8::try_from(first.difficulty).unwrap(),
        game_flags: first.flags,
        creator_level: u8::try_from(first.level).unwrap(),
        level_difference: u8::try_from(first.level_difference).unwrap(),
        max_players: u8::try_from(first.max_players).unwrap(),
        seats: Vec::new(),
    };
    let (_, out) = conn.send(ControlFrame::GamesSnapshot {
        games: vec![snapshot(uid, 1), snapshot(9_999, 2)],
    });
    assert_eq!(out.len(), 1);
    games.tick().unwrap();
    assert_eq!(games.games.len(), 1);
    assert_eq!(games.games[&handle].players, 1);
    // The hub refused the unknown game, so the snapshot event never carried it.
    assert!(games.handle_of(9_999).is_none());
    // A close from the node removes it.
    conn.send(ControlFrame::GameClosed {
        game_uid: u64::try_from(uid).unwrap(),
    });
    games.tick().unwrap();
    assert!(games.games.is_empty());
}

/// A node's report that was committed before its revocation can reach the lobby after it.
#[test]
fn a_late_snapshot_of_a_revoked_node_does_not_keep_a_game_name() {
    let rig = Rig::new();
    let (node, _conn) = up(&rig, "node-a", 3, 0x11, 1);
    let uid = crate::realm::link::testkit::open_game(&rig, &node, 1);
    let row = rig.hub.open_games().unwrap().remove(0);
    let mut games = linked_games(&rig);
    games.tick().unwrap();
    assert!(games.find(&row.name).is_some());
    let revoked = rig.link(|l| l.node_revoke("node-a")).unwrap();
    rig.hub.enforce(&revoked).unwrap();
    rig.hub
        .push_lobby(crate::realm::link::LobbyEvent::Snapshot {
            node_id: "node-a".into(),
            gsid: 3,
            games: vec![crate::native::link_pg::tx::games::SnapshotEntry {
                game_uid: uid,
                local_id: 1,
                mgen: 1,
                name: row.name.clone(),
                password_digest: None,
                difficulty: row.difficulty,
                game_flags: row.game_flags,
                creator_level: row.creator_level,
                level_difference: row.level_difference,
                max_players: row.max_players,
            }],
        });
    games.tick().unwrap();
    assert!(games.find(&row.name).is_none());
    assert!(games.games.is_empty());
}

// ---- V-LOBBY-2 and V-LOBBY-3 ---------------------------------------------------------------------------------------

#[test]
fn a_passworded_create_stores_its_digest_opens_on_the_nodes_word_and_joins_by_digest() {
    let mut w = world();
    let created = w.create("Arena", "swordfish");
    assert_eq!((created.result, created.request_id), (result::OK, 41));
    let request = {
        let seen = lock(&w.sim.seen);
        assert_eq!(seen.creates.len(), 1);
        seen.creates[0].clone()
    };
    assert!(
        request.password_present,
        "the node learns only that a password exists"
    );
    let uid = i64::try_from(request.game_uid).unwrap();
    let row = w.rig.link(|l| l.read(|s| s.game(uid))).unwrap().unwrap();
    assert_eq!(row.state, GameState::Open);
    assert_eq!(row.local_id, Some(i32::from(created.game_token)));
    assert_eq!(
        row.password_digest.as_deref(),
        Some(&d2_link::game_password_digest(request.game_uid, "swordfish")[..])
    );
    // The lobby holds the game the node opened, without the password text.
    let games = lock(&w.games);
    let handle = games.find("arena").unwrap();
    assert_eq!(games.games[&handle].settings.description, "arena");
    assert!(games.games[&handle].passworded());
    drop(games);
    // Join checks the digest: the wrong password is refused before any seat or grant exists.
    let refused = w.join("Arena", "swordfish ", &seat(7));
    assert_eq!(refused.reply.result, result::JOIN_WRONG_PASSWORD);
    assert!(refused.endpoint.is_none());
    assert_eq!(w.leases(), 0);
    let joined = w.join("Arena", "swordfish", &seat(7));
    assert_eq!(joined.reply.result, result::OK);
    // An R1 reconnect GamesSnapshot carrying [0; 32] (the node only knows password_present) must
    // preserve the hub lobby's password digest rather than clearing it.
    let snap = ctl::SnapshotGame {
        game_uid: request.game_uid,
        local_id: created.game_token,
        mgen: 1,
        name: "Arena".into(),
        password_digest: [0; 32],
        difficulty: request.difficulty,
        game_flags: request.game_flags,
        creator_level: request.creator_level,
        level_difference: request.level_difference,
        max_players: request.max_players,
        seats: Vec::new(),
    };
    let (_, out) = {
        let mut conn = w.sim.finish();
        let res = conn.send(ControlFrame::GamesSnapshot { games: vec![snap] });
        w.sim = Sim::start(conn);
        res
    };
    assert_eq!(out.len(), 1);
    lock(&w.games).tick().unwrap();
    {
        let games = lock(&w.games);
        let handle = games.find("arena").unwrap();
        assert!(games.games[&handle].passworded());
    }
    let mut rival = hero();
    rival.account = "bob".into();
    rival.name = "Nova".into();
    seed_character(&w.rig, "bob", "Nova");
    w.rig.link(|l| l.bind("bob", [0xbb; 32])).unwrap();
    let rival_seat = Seat {
        principal: Principal::Owner(
            VerifiedIdentity {
                user_hash: [0xbb; 32],
                entitlements: 7,
            }
            .into(),
        ),
        conn: Some(8),
        peer_addr: None,
        alt_peer_addr: None,
    };
    let empty_pw = Access::Shared(&w.games)
        .join(&rival, &join_req("Arena", ""), true, true, &rival_seat)
        .unwrap();
    assert_eq!(empty_pw.reply.result, result::JOIN_WRONG_PASSWORD);
    let wrong_pw = Access::Shared(&w.games)
        .join(
            &rival,
            &join_req("Arena", "swordfish "),
            true,
            true,
            &rival_seat,
        )
        .unwrap();
    assert_eq!(wrong_pw.reply.result, result::JOIN_WRONG_PASSWORD);
    let right_pw = Access::Shared(&w.games)
        .join(
            &rival,
            &join_req("Arena", "swordfish"),
            true,
            true,
            &rival_seat,
        )
        .unwrap();
    assert_eq!(right_pw.reply.result, result::OK);
    // A second create of the same name is refused while the first exists.
    assert_eq!(w.create("ARENA", "").result, result::GAME_EXISTS);
}

#[test]
fn an_unopened_reservation_expires_and_a_late_or_second_open_is_refused() {
    let rig = Rig::new();
    let (node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let spec = &specs("node-a")[0];
    let reserve = || reserve_for(&rig, "node-a", spec);
    let open_frame = |uid, local_id| open_frame(spec, uid, local_id);
    let state = |uid: i64| {
        rig.link(|l| l.read(|s| s.game(uid)))
            .unwrap()
            .unwrap()
            .state
    };
    // The unopened reservation lapses at the sweep and becomes aborted.
    let lapsed = reserve();
    assert_eq!(state(lapsed), GameState::Reserved);
    rig.secs(60);
    rig.hub.sweep().unwrap();
    assert_eq!(state(lapsed), GameState::Aborted);
    // A late GameOpen is refused with an abort verdict, and the lobby never hears of it.
    let (_, out) = conn.send(open_frame(lapsed, 4));
    assert!(matches!(&out[..], [ControlFrame::GamesVerdict { entries }]
        if entries[0].verdict == ctl::GameVerdictKind::Abort));
    assert!(rig.hub.drain_lobby_events().is_empty());
    // A second GameOpen for the same reservation is refused too, and the first stays open.
    let live = reserve();
    let (_, out) = conn.send(open_frame(live, 5));
    assert!(matches!(&out[..], [ControlFrame::GameOpened { .. }]));
    let (_, out) = conn.send(open_frame(live, 6));
    assert!(matches!(&out[..], [ControlFrame::GamesVerdict { entries }]
        if entries[0].verdict == ctl::GameVerdictKind::Abort));
    let row = rig.link(|l| l.read(|s| s.game(live))).unwrap().unwrap();
    assert_eq!((row.state, row.local_id), (GameState::Open, Some(5)));
    // The lobby follows: one game, opened once.
    let mut games = linked_games(&rig);
    assert_eq!(games.games.len(), 1);
    games.tick().unwrap();
    assert_eq!(games.games.len(), 1);
    let _ = node;
}

#[test]
fn a_create_the_node_never_confirms_fails_and_leaves_an_expiring_reservation() {
    let w = world();
    lock(&w.sim.script).open = false;
    let started = std::time::Instant::now();
    let created = w.create("Ghost", "");
    assert_eq!(created.result, DOWN);
    assert!(started.elapsed() >= CONTROL_TIMEOUT);
    let uid = i64::try_from(lock(&w.sim.seen).creates[0].game_uid).unwrap();
    let state = |uid: i64| {
        w.rig
            .link(|l| l.read(|s| s.game(uid)))
            .unwrap()
            .unwrap()
            .state
    };
    assert_eq!(state(uid), GameState::Reserved);
    // Nothing of the failed create stays in the lobby, and its name and owner are free again.
    assert!(lock(&w.games).games.is_empty());
    assert!(lock(&w.games).link_creating().next().is_none());
    w.rig.secs(60);
    w.rig.hub.sweep().unwrap();
    assert_eq!(state(uid), GameState::Aborted);
    lock(&w.sim.script).open = true;
    assert_eq!(w.create("Ghost", "").result, result::OK);
}

// ---- the split exchange --------------------------------------------------------------------------------------------

#[test]
fn a_create_in_flight_never_holds_the_lobby_lock() {
    let w = world();
    let (arrived_tx, arrived) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    {
        let mut script = lock(&w.sim.script);
        script.arrived = Some(arrived_tx);
        script.gate = Some(gate);
    }
    let games = w.games.clone();
    let creating = thread::spawn(move || {
        Access::Shared(&games)
            .create(&hero(), &create_req("Arena", ""), None, true, true)
            .unwrap()
    });
    assert_eq!(arrived.recv_timeout(Duration::from_secs(10)), Ok("create"));
    // The node holds its answer; the lobby is free to everyone else, and the name is already claimed.
    {
        let mut guard = w
            .games
            .try_lock()
            .expect("the lobby lock is free while the node works");
        assert!(guard.tick().is_ok());
        assert_eq!(guard.link_creating().count(), 1);
        assert!(guard.account_busy("alice").unwrap());
    }
    let other = {
        let mut rival = hero();
        rival.account = "bob".into();
        rival.name = "Rival".into();
        Access::Shared(&w.games)
            .create(&rival, &create_req("arena", ""), None, true, true)
            .unwrap()
    };
    assert_eq!(other.result, result::GAME_EXISTS);
    release.send(()).unwrap();
    assert_eq!(creating.join().unwrap().result, result::OK);
    assert!(lock(&w.games).link_creating().next().is_none());
}

#[test]
fn a_seat_offer_in_flight_never_holds_the_lobby_lock_and_the_seat_counts_meanwhile() {
    let w = world();
    assert_eq!(w.create("Arena", "").result, result::OK);
    let (arrived_tx, arrived) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    {
        let mut script = lock(&w.sim.script);
        script.arrived = Some(arrived_tx);
        script.gate = Some(gate);
    }
    let games = w.games.clone();
    let joining = thread::spawn(move || {
        Access::Shared(&games)
            .join(&hero(), &join_req("Arena", ""), true, true, &seat(7))
            .unwrap()
    });
    assert_eq!(arrived.recv_timeout(Duration::from_secs(10)), Ok("offer"));
    {
        let mut guard = w
            .games
            .try_lock()
            .expect("the lobby lock is free while the offer is out");
        assert!(guard.tick().is_ok());
        // The seat is held for the joiner while the node has not answered, as an attempt of its own.
        assert!(guard.account_busy("alice").unwrap());
        let handle = guard.find("arena").unwrap();
        let game = &guard.games[&handle];
        assert_eq!((game.pending.len(), game.held_seats()), (0, 1));
    }
    release.send(()).unwrap();
    assert_eq!(joining.join().unwrap().reply.result, result::OK);
    // The ticket's seat stays reserved until the offer's own deadline.
    let guard = lock(&w.games);
    let handle = guard.find("arena").unwrap();
    let game = &guard.games[&handle];
    assert_eq!((game.pending.len(), game.held_seats()), (1, 1));
    assert_eq!(game.link.as_ref().unwrap().attempt_owners().count(), 0);
}

// ---- tickets --------------------------------------------------------------------------------------------------------

#[test]
fn a_join_mints_a_ticket_the_node_verifies_with_the_lease_it_was_granted() {
    let w = world();
    assert_eq!(w.create("Arena", "swordfish").result, result::OK);
    let joined = w.join("Arena", "swordfish", &seat(7));
    assert_eq!(joined.reply.result, result::OK);
    let endpoint = joined.endpoint.expect("the 0xE4 precedes the answer");
    assert_eq!(endpoint.request_id, 52);
    assert_eq!(joined.reply.request_id, 52);
    assert_eq!(
        endpoint.candidates,
        vec![
            format!("{ADVERTISED}:4000")
                .parse::<std::net::SocketAddr>()
                .unwrap()
        ]
    );
    assert_eq!(endpoint.node_cert_sha256, [0x11; 32]);
    assert_eq!(endpoint.reach, JoinReach::Direct);
    assert_eq!(joined.reply.game_token, 1);
    assert_eq!(endpoint.ticket.len(), 280);

    // The node checks the signature and every binding of its own.
    let incarnation = w.rig.incarnation();
    let now = w.rig.hub.hub_unix_ms();
    let context = VerifyContext::new(
        d2_tickets::encode_node_id("node-a").unwrap(),
        [0x11; 32],
        3,
        incarnation,
        now,
    );
    let ticket = verify_ticket(&endpoint.ticket, &w.rig.verifier(), &context).unwrap();
    assert_eq!(ticket.key_id(), w.key);
    let body = ticket.body();
    let lease = w.rig.lease(i64::try_from(body.lease_id).unwrap());
    assert_eq!(body.lease_epoch, u64::try_from(lease.lease_epoch).unwrap());
    assert_eq!(
        (lease.state, lease.offer_conn),
        (LeaseState::Offered, Some(7))
    );
    assert_eq!(
        (
            lease.account_key.as_str(),
            lease.character_name.as_str(),
            lease.owner_node.as_str()
        ),
        ("alice", "Iris", "node-a")
    );
    assert!(lease.requires_stash);
    assert_eq!(lease.game_uid, i64::try_from(body.game_uid).unwrap());
    // The account is spelled one way in the binding, the lease and the ticket.
    assert!(
        w.rig
            .link(|l| l.read(|s| s.binding("alice")))
            .unwrap()
            .is_some()
    );
    assert_eq!(
        body.account_ref,
        d2_tickets::account_ref_from_key(&lease.account_key)
    );
    assert_eq!(body.identity_ref, identity_ref(&USER));
    assert_eq!(
        body.identity_ref,
        d2_tickets::identity_ref_from_user_hash(&USER)
    );
    assert_eq!(lease.identity_ref, body.identity_ref.to_vec());
    assert_eq!(lease.ticket_nonce_hash, body.nonce_hash().to_vec());
    assert_eq!(body.character_name().unwrap(), "Iris");
    assert_eq!(body.request_id, 52);
    assert_eq!((body.hardcore, body.ladder, body.edition), (true, true, 3));
    assert_eq!(body.incarnation, incarnation);
    assert_eq!(body.mod_manifest_sha256, empty_manifest_digest());
    assert_eq!(body.ttl_ms, d2_tickets::TICKET_TTL_MS);

    // The node was offered the same seat with the character and stash it will load.
    let seen = lock(&w.sim.seen);
    let [(offer, record)] = &seen.offers[..] else {
        panic!("one seat offer")
    };
    assert_eq!(
        (
            offer.lease_id,
            offer.lease_epoch,
            offer.game_uid,
            offer.request_id
        ),
        (body.lease_id, body.lease_epoch, body.game_uid, 52)
    );
    assert_eq!(
        (offer.account.as_str(), offer.character.as_str()),
        ("alice", "Iris")
    );
    assert_eq!(offer.ticket_nonce_hash, body.nonce_hash());
    assert_eq!(
        (offer.account_ref, offer.identity_ref),
        (body.account_ref, body.identity_ref)
    );
    assert!(offer.requires_stash);
    assert_eq!(offer.edition, 3);
    assert_eq!(
        offer.mode_flags,
        d2_tickets::FLAG_HARDCORE | d2_tickets::FLAG_LADDER
    );
    assert_eq!(record.char_rev, 37);
    assert_eq!(record.char_image, image(b"Iris", 5));
    assert_eq!(
        record.char_sha256,
        crate::native::sha256::sha256(&record.char_image)
    );
    let stash = record.stash.as_ref().unwrap();
    assert_eq!(stash.0, 2);
    assert_eq!(stash.2, stash_image(1));
    assert_eq!(stash.1, crate::native::sha256::sha256(&stash.2));
    assert!(offer.offer_expires_hub_ms > now);
}

#[test]
fn a_retry_on_the_same_connection_replaces_its_unclaimed_offer() {
    let w = world();
    assert_eq!(w.create("Arena", "").result, result::OK);
    // Past the startup window, where a revoked offer would hold its scopes (R5.2).
    w.rig.secs(130);
    assert_eq!(w.join("Arena", "", &seat(7)).reply.result, result::OK);
    let first = w.offered_lease(0);
    assert_eq!(first.state, LeaseState::Offered);
    let joined = w.join("Arena", "", &seat(7));
    assert_eq!(joined.reply.result, result::OK);
    assert_eq!(w.offered_lease(0).state, LeaseState::Revoked);
    assert_eq!(w.offered_lease(1).state, LeaseState::Offered);
    // One seat, held by the newest ticket.
    let guard = lock(&w.games);
    let handle = guard.find("arena").unwrap();
    assert_eq!(guard.games[&handle].pending.len(), 1);
    assert_eq!(guard.games[&handle].held_seats(), 1);
}

// ---- failed offers, reservations and recycled handles ----------------------------------------------------------------

#[test]
fn an_offer_the_node_refuses_is_cancelled_so_a_fresh_join_needs_no_wait() {
    let w = world();
    assert_eq!(w.create("Arena", "").result, result::OK);
    lock(&w.sim.script).ack = false;
    let refused = w.join("Arena", "", &seat(7));
    assert_eq!(refused.reply.result, DOWN);
    assert!(refused.endpoint.is_none());
    // The exact offered lease ended at once, still inside the startup window, and nothing holds the character.
    assert_eq!(w.offered_lease(0).state, LeaseState::Released);
    assert_eq!(w.leases(), 0);
    assert!(!lock(&w.games).account_busy("alice").unwrap());
    lock(&w.sim.script).ack = true;
    let joined = w.join("Arena", "", &seat(8));
    assert_eq!(joined.reply.result, result::OK);
    assert_eq!(w.offered_lease(1).state, LeaseState::Offered);
}

#[test]
fn a_seat_whose_character_cannot_be_loaded_cancels_its_grant_before_any_offer() {
    let w = world();
    assert_eq!(w.create("Arena", "").result, result::OK);
    w.rig
        .hub
        .link()
        .with_mem(|_, backend| {
            backend
                .state
                .db
                .remove(b"realmd:char:alice:Iris".as_slice())
        })
        .unwrap();
    let refused = w.join("Arena", "", &seat(7));
    assert_eq!(refused.reply.result, result::CHAR_NOT_FOUND);
    assert!(refused.endpoint.is_none());
    assert!(lock(&w.sim.seen).offers.is_empty());
    assert_eq!(w.leases(), 0);
    assert!(!lock(&w.games).account_busy("alice").unwrap());
    seed_character(&w.rig, "alice", "Iris");
    assert_eq!(w.join("Arena", "", &seat(8)).reply.result, result::OK);
}

#[test]
fn a_ticket_that_cannot_be_signed_cancels_the_offer_the_node_acknowledged() {
    let w = world();
    assert_eq!(w.create("Arena", "").result, result::OK);
    let (arrived_tx, arrived) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    {
        let mut script = lock(&w.sim.script);
        script.arrived = Some(arrived_tx);
        script.gate = Some(gate);
    }
    let games = w.games.clone();
    let joining = thread::spawn(move || {
        Access::Shared(&games)
            .join(&hero(), &join_req("Arena", ""), true, true, &seat(7))
            .unwrap()
    });
    assert_eq!(arrived.recv_timeout(Duration::from_secs(10)), Ok("offer"));
    // A new active key means the one the plan chose can no longer sign.
    assert_ne!(w.rig.rotate_key(), w.key);
    release.send(()).unwrap();
    let refused = joining.join().unwrap();
    assert_eq!(refused.reply.result, DOWN);
    assert!(refused.endpoint.is_none());
    assert_eq!(w.offered_lease(0).state, LeaseState::Released);
    assert_eq!(w.leases(), 0);
    assert!(!lock(&w.games).account_busy("alice").unwrap());
}

/// The node's `SeatOffer`, as it arrives on the test's own connection.
fn next_offer(conn: &mut Conn) -> SeatOffer {
    loop {
        match conn.inbox.recv(Duration::from_secs(10)) {
            Ok(Outbound::Offer {
                frame: ControlFrame::SeatOffer(offer),
                ..
            }) => return offer,
            Ok(_) => {}
            Err(_) => panic!("the node was never offered a seat"),
        }
    }
}

fn open_for_hero(
    rig: &Rig,
    conn: &mut Conn,
    node: &str,
    name: &str,
    local_id: u16,
    max: i16,
) -> i64 {
    let hero = hero();
    let spec = Spec {
        name: name.into(),
        password: None,
        difficulty: 0,
        flags: pack_flags(hero.flags, hero.edition, false),
        level: 5,
        level_difference: 5,
        max_players: max,
    };
    let uid = reserve_for(rig, node, &spec);
    conn.send(open_frame(&spec, uid, local_id));
    uid
}

#[test]
fn a_join_cannot_commit_to_a_game_that_took_over_its_handle() {
    let (rig, _node, mut conn, games, _key) = lobby(Namespace::Native34);
    let (_other, mut other_conn) = up(&rig, "node-b", 4, 0x12, 1);
    let uid_a = open_for_hero(&rig, &mut conn, "node-a", "Arena", 1, 8);
    lock(&games).tick().unwrap();
    let handle = lock(&games).handle_of(uid_a).unwrap();
    let joining = {
        let games = games.clone();
        thread::spawn(move || {
            Access::Shared(&games)
                .join(&hero(), &join_req("Arena", ""), true, true, &seat(7))
                .unwrap()
        })
    };
    let offer = next_offer(&mut conn);
    // The node's population stream ends game A while its offer is out, and game B takes the freed handle.
    let closed = wire::encode_close_game(1, 1);
    conn.send(ControlFrame::Events {
        events: vec![LinkEvent {
            kind: 3,
            payload: closed,
        }],
    });
    let uid_b = open_for_hero(&rig, &mut other_conn, "node-b", "Other", 1, 8);
    {
        let mut guard = lock(&games);
        guard.tick().unwrap();
        assert_eq!(guard.handle_of(uid_b), Some(handle));
        assert!(guard.handle_of(uid_a).is_none());
    }
    conn.send(ControlFrame::SeatOfferAck {
        lease_id: offer.lease_id,
        lease_epoch: offer.lease_epoch,
        ok: true,
    });
    let refused = joining.join().unwrap();
    assert_eq!(refused.reply.result, result::JOIN_NO_SUCH_GAME);
    assert!(
        refused.endpoint.is_none(),
        "no ticket for a game that is gone"
    );
    // Game B is untouched, and the orphaned offer is released.
    let guard = lock(&games);
    let game_b = &guard.games[&handle];
    assert_eq!(game_b.link.as_ref().unwrap().local_id, 1);
    assert_eq!(game_b.settings.game_name, "Other");
    assert_eq!((game_b.pending.len(), game_b.held_seats()), (0, 0));
    assert_eq!(game_b.link.as_ref().unwrap().attempt_owners().count(), 0);
    assert!(!guard.owners().any(|who| who.account == "alice"));
    drop(guard);
    let lease = rig.lease(i64::try_from(offer.lease_id).unwrap());
    assert_eq!(lease.state, LeaseState::Released);
    assert_eq!(
        rig.link(|l| l.read(|s| s.live_leases_for(&["alice".to_owned()], &["iris".to_owned()])))
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn a_failed_retry_leaves_the_seat_an_earlier_ticket_holds() {
    let w = world();
    assert_eq!(w.create_sized("Solo", 1).result, result::OK);
    assert_eq!(w.join("Solo", "", &seat(7)).reply.result, result::OK);
    let first = w.offered_lease(0);
    // A retry from another connection is refused by the grant, before it replaces anything.
    assert_eq!(
        w.join("Solo", "", &seat(8)).reply.result,
        result::LOGON_FAILED
    );
    {
        let guard = lock(&w.games);
        let handle = guard.find("solo").unwrap();
        let game = &guard.games[&handle];
        assert_eq!((game.pending.len(), game.held_seats()), (1, 1));
        assert_eq!(game.link.as_ref().unwrap().attempt_owners().count(), 0);
        assert!(game.pending[0].0 == hero().identity());
    }
    assert_eq!(w.offered_lease(0).state, LeaseState::Offered);
    assert_eq!(first.lease_id, w.offered_lease(0).lease_id);
    // The slot is still the first ticket's: nobody else can take it.
    let mut rival = hero();
    rival.account = "bob".into();
    rival.name = "Rival".into();
    let full = Access::Shared(&w.games)
        .join(&rival, &join_req("Solo", ""), true, true, &seat(9))
        .unwrap();
    assert_eq!(full.reply.result, result::JOIN_GAME_FULL);
}

#[test]
fn a_reserved_seat_lasts_as_long_as_the_offer_it_was_granted_with() {
    assert_eq!(RESERVATION_TTL, Duration::from_millis(OFFER_TTL_MS.into()));
    assert!(RESERVATION_TTL < VOUCH_LIFETIME);
    let w = world();
    assert_eq!(w.create_sized("Solo", 1).result, result::OK);
    let before = Instant::now();
    assert_eq!(w.join("Solo", "", &seat(7)).reply.result, result::OK);
    let after = Instant::now();
    let handle = lock(&w.games).find("solo").unwrap();
    let expires = lock(&w.games).games[&handle].pending[0].1.unwrap();
    // The deadline is the grant's, never the vouch lifetime's.
    assert!(expires > before + RESERVATION_TTL);
    assert!(expires <= after + RESERVATION_TTL);
    assert!(lock(&w.games).account_busy("alice").unwrap());
    // When it lapses, the game's only seat and the account are both free again.
    lock(&w.games)
        .games
        .get_mut(&handle)
        .unwrap()
        .pending
        .iter_mut()
        .for_each(|(_, expires)| *expires = Some(before));
    let mut guard = lock(&w.games);
    assert!(!guard.account_busy("alice").unwrap());
    assert!(!guard.name_busy("Iris").unwrap());
    assert!(!guard.games[&handle].full());
}

#[test]
fn a_legacy_realm_joins_a_character_only_seat_with_a_signed_ticket() {
    let (rig, node, conn, games, key) = lobby(Namespace::Legacy);
    let sim = Sim::start(conn);
    let mut legacy_hero = hero();
    legacy_hero.edition = game_version::EXPANSION;
    let created = Access::Shared(&games)
        .create(&legacy_hero, &create_req("Arena", ""), None, true, true)
        .unwrap();
    assert_eq!(created.result, result::OK);
    let joined = Access::Shared(&games)
        .join(&legacy_hero, &join_req("Arena", ""), true, true, &seat(7))
        .unwrap();
    assert_eq!(joined.reply.result, result::OK);
    let endpoint = joined.endpoint.expect("the 0xE4 precedes the answer");
    assert_eq!(endpoint.ticket.len(), 280);
    let context = VerifyContext::new(
        d2_tickets::encode_node_id("node-a").unwrap(),
        [0x11; 32],
        3,
        rig.incarnation(),
        rig.hub.hub_unix_ms(),
    );
    let ticket = verify_ticket(&endpoint.ticket, &rig.verifier(), &context).unwrap();
    assert_eq!(ticket.key_id(), key);
    let body = ticket.body();
    assert_eq!(body.edition, game_version::EXPANSION);
    let lease = rig.lease(i64::try_from(body.lease_id).unwrap());
    assert_eq!(lease.state, LeaseState::Offered);
    assert!(!lease.requires_stash);
    // The node is offered the character and revision the legacy realm keys hold, and no stash block.
    let seen = lock(&sim.seen);
    let [(offer, record)] = &seen.offers[..] else {
        panic!("one seat offer")
    };
    assert!(!offer.requires_stash);
    assert_eq!(offer.lease_id, body.lease_id);
    assert_eq!(record.char_rev, 37);
    assert_eq!(record.char_image, image(b"Iris", 5));
    assert_eq!(
        record.char_sha256,
        crate::native::sha256::sha256(&record.char_image)
    );
    assert!(record.stash.is_none());
    drop(seen);
    let _ = node;
}

#[test]
fn tickets_are_refused_without_an_identity_an_acknowledged_key_or_a_live_node() {
    // No verified identity on the connection: nothing is granted.
    let w = world();
    assert_eq!(w.create("Arena", "").result, result::OK);
    let anonymous = Seat {
        principal: Principal::Unverified,
        conn: Some(7),
        peer_addr: None,
        alt_peer_addr: None,
    };
    let refused = w.join("Arena", "", &anonymous);
    assert_eq!(refused.reply.result, result::LOGON_FAILED);
    assert!(refused.endpoint.is_none());
    assert_eq!(w.leases(), 0);
    assert!(lock(&w.sim.seen).offers.is_empty());
    assert!(
        lock(&w.games)
            .games
            .values()
            .all(|game| game.pending.is_empty())
    );

    // A newly active key the node has not acknowledged cannot sign for it.
    let next = w.rig.rotate_key();
    assert_ne!(next, w.key);
    let refused = w.join("Arena", "", &seat(7));
    assert_eq!(refused.reply.result, DOWN);
    assert_eq!(w.leases(), 0);
    // Nor can a game be created there.
    assert_eq!(w.create("Second", "").result, DOWN);

    // A node that is gone offers nothing, and a join of its game fails without a grant.
    let mut w = world();
    assert_eq!(w.create("Arena", "").result, result::OK);
    let conn = w.sim.finish();
    drop(conn);
    let refused = Access::Shared(&w.games)
        .join(&hero(), &join_req("Arena", ""), true, true, &seat(7))
        .unwrap();
    assert_eq!(refused.reply.result, DOWN);
    assert_eq!(w.leases(), 0);
    let listed = Access::Shared(&w.games)
        .list(
            &hero(),
            &mc::GameList {
                request_id: 3,
                filter: difficulty::NORMAL,
                search: String::new(),
                ..Default::default()
            },
            true,
        )
        .unwrap();
    assert_eq!(
        listed.len(),
        1,
        "only the list terminator remains: {listed:?}"
    );
    let _ = w.node;
}

#[test]
fn a_join_needs_a_quic_lobby_a_known_game_and_a_character_nobody_holds() {
    let w = world();
    assert_eq!(w.create("Arena", "").result, result::OK);
    // A TCP lobby cannot receive a ticket.
    let plain = Access::Shared(&w.games)
        .join(&hero(), &join_req("Arena", ""), true, false, &seat(7))
        .unwrap();
    assert_eq!(plain.reply.result, DOWN);
    // An unknown game name is simply absent.
    assert_eq!(
        w.join("Nowhere", "", &seat(7)).reply.result,
        result::JOIN_NO_SUCH_GAME
    );
    // The same owner joining twice from two connections is a conflict, not a second lease.
    assert_eq!(w.join("Arena", "", &seat(7)).reply.result, result::OK);
    assert_eq!(
        w.join("Arena", "", &seat(8)).reply.result,
        result::LOGON_FAILED,
        "another connection cannot take the seat the first one holds"
    );
    let mut alias = hero();
    alias.account = "other".into();
    let clash = Access::Shared(&w.games)
        .join(&alias, &join_req("Arena", ""), true, true, &seat(9))
        .unwrap();
    assert_eq!(
        clash.reply.result,
        result::LOGON_FAILED,
        "the character name is held"
    );
}

#[test]
fn a_failed_same_connection_retry_clears_its_superseded_predecessor_reservation() {
    let mut w = world();
    // Leave the real-time startup window so same-connection supersession commits cleanly.
    w.rig.secs(130);
    assert_eq!(w.create_sized("Solo", 1).result, result::OK);
    // First JOIN on connection 7 reserves the game's only seat.
    assert_eq!(w.join("Solo", "", &seat(7)).reply.result, result::OK);
    // A GamesSnapshot rebuild between the first JOIN and the failed retry must preserve reservation ownership.
    let open = w.rig.hub.open_games().unwrap();
    let row = open.iter().find(|g| g.name == "Solo").unwrap();
    let mut conn = w.sim.finish();
    conn.send(ControlFrame::GamesSnapshot {
        games: vec![ctl::SnapshotGame {
            game_uid: u64::try_from(row.game_uid).unwrap(),
            local_id: u16::try_from(row.local_id.unwrap()).unwrap(),
            mgen: u64::try_from(row.membership_gen).unwrap(),
            name: row.name.clone(),
            password_digest: [0; 32],
            difficulty: u8::try_from(row.difficulty).unwrap(),
            game_flags: u32::try_from(row.game_flags).unwrap(),
            creator_level: u8::try_from(row.creator_level).unwrap(),
            level_difference: u8::try_from(row.level_difference).unwrap(),
            max_players: u8::try_from(row.max_players).unwrap(),
            seats: Vec::new(),
        }],
    });
    let sim = Sim::start(conn);
    lock(&w.games).tick().unwrap();
    // Retry on the SAME connection 7, but the node rejects the replacement SeatOffer.
    // T-GRANT already revoked the predecessor lease, and cancel_offer releases the replacement.
    lock(&sim.script).ack = false;
    let retry = Access::Shared(&w.games)
        .join(&hero(), &join_req("Solo", ""), true, true, &seat(7))
        .unwrap();
    assert_eq!(retry.reply.result, DOWN);
    assert!(retry.endpoint.is_none());
    lock(&sim.script).ack = true;
    // The predecessor reservation must NOT remain as a phantom slot: a second player can now join.
    assert!(!lock(&w.games).account_busy("alice").unwrap());
    let mut rival = hero();
    rival.account = "bob".into();
    rival.name = "Rival".into();
    seed_character(&w.rig, "bob", "Rival");
    w.rig.link(|l| l.bind("bob", [0xbb; 32])).unwrap();
    let rival_seat = Seat {
        principal: Principal::Owner(
            VerifiedIdentity {
                user_hash: [0xbb; 32],
                entitlements: 7,
            }
            .into(),
        ),
        conn: Some(9),
        peer_addr: None,
        alt_peer_addr: None,
    };
    let joined = Access::Shared(&w.games)
        .join(&rival, &join_req("Solo", ""), true, true, &rival_seat)
        .unwrap();
    assert_eq!(joined.reply.result, result::OK);
    assert!(joined.endpoint.is_some());
    drop(sim);
}

#[test]
fn a_same_connection_retry_blocked_by_startup_hold_keeps_the_predecessor_offer_live() {
    // Stay inside the real-time startup window (do NOT advance past 130s).
    let w = world();
    assert_eq!(w.create_sized("Solo", 1).result, result::OK);
    // First JOIN on connection 7 succeeds and creates an Offered lease.
    assert_eq!(w.join("Solo", "", &seat(7)).reply.result, result::OK);
    let first = w.offered_lease(0);
    assert_eq!(first.state, LeaseState::Offered);
    // Same-connection retry during startup hits the startup hold and is refused atomically:
    // the predecessor lease stays Offered (NOT revoked) and the lobby reservation stays valid.
    let retry = w.join("Solo", "", &seat(7));
    assert_eq!(retry.reply.result, result::LOGON_FAILED);
    assert!(retry.endpoint.is_none());
    assert_eq!(
        w.rig.lease(first.lease_id).state,
        LeaseState::Offered,
        "a refused retry must roll back supersession so the first offer remains live"
    );
    assert!(lock(&w.games).account_busy("alice").unwrap());
    let mut rival = hero();
    rival.account = "bob".into();
    rival.name = "Rival".into();
    let full = Access::Shared(&w.games)
        .join(&rival, &join_req("Solo", ""), true, true, &seat(9))
        .unwrap();
    assert_eq!(full.reply.result, result::JOIN_GAME_FULL);
}

#[test]
fn a_lobby_reservation_tracks_remaining_authoritative_offer_ttl_and_rejects_expired_offers() {
    let w = world();
    // Leave the real-time startup window so the Case 2 same-connection retry commits T-GRANT.
    w.rig.secs(130);
    assert_eq!(w.create_sized("Solo", 1).result, result::OK);

    // Case 1: 12s elapse on the authoritative hub clock while the offer is in flight;
    // the lobby reservation must receive only the remaining ~18s, not a fresh 30s.
    let (arrived_tx, arrived_rx) = mpsc::channel();
    let (gate_tx, gate_rx) = mpsc::channel();
    {
        let mut script = lock(&w.sim.script);
        script.arrived = Some(arrived_tx);
        script.gate = Some(gate_rx);
    }
    let games = Arc::clone(&w.games);
    let joiner = thread::spawn(move || {
        Access::Shared(&games)
            .join(&hero(), &join_req("Solo", ""), true, true, &seat(7))
            .unwrap()
    });
    assert_eq!(arrived_rx.recv_timeout(Duration::from_secs(5)), Ok("offer"));
    w.rig.secs(12);
    let before_commit = Instant::now();
    gate_tx.send(()).unwrap();
    let joined = joiner.join().unwrap();
    let after_commit = Instant::now();
    assert_eq!(joined.reply.result, result::OK);
    let handle = lock(&w.games).find("solo").unwrap();
    let expires = lock(&w.games).games[&handle].pending[0].1.unwrap();
    assert!(
        expires <= after_commit + Duration::from_secs(18),
        "reservation must reflect remaining 18s authoritative TTL, not a fresh 30s"
    );
    assert!(
        expires >= before_commit + Duration::from_secs(17),
        "reservation should retain the remaining ~18s lifetime"
    );

    // Case 2: 31s elapse (> OFFER_TTL_MS) while a same-connection retry is in flight;
    // the already-expired offer is refused before delivery and cancelled cleanly.
    let (arrived_tx, arrived_rx) = mpsc::channel();
    let (gate_tx, gate_rx) = mpsc::channel();
    {
        let mut script = lock(&w.sim.script);
        script.arrived = Some(arrived_tx);
        script.gate = Some(gate_rx);
    }
    let games = Arc::clone(&w.games);
    let joiner = thread::spawn(move || {
        Access::Shared(&games)
            .join(&hero(), &join_req("Solo", ""), true, true, &seat(7))
            .unwrap()
    });
    assert_eq!(arrived_rx.recv_timeout(Duration::from_secs(5)), Ok("offer"));
    w.rig.secs(31);
    gate_tx.send(()).unwrap();
    let expired = joiner.join().unwrap();
    assert_eq!(expired.reply.result, DOWN);
    assert!(expired.endpoint.is_none());
    assert!(!lock(&w.games).account_busy("alice").unwrap());
}

#[test]
fn tickets_carry_the_hub_manifest_digest_and_incarnation() {
    let rig = Rig::with(crate::realm::link::HubConfig {
        expected_manifest: Some([0x5a; 32]),
        ..Default::default()
    });
    assert_eq!(rig.hub.manifest_digest(), [0x5a; 32]);
    assert_eq!(Rig::new().hub.manifest_digest(), empty_manifest_digest());
    assert_eq!(rig.hub.incarnation().unwrap(), rig.incarnation());
}

// ---- dev menu ticket flag -------------------------------------------------------------------------------------------

/// The `dev_menu` bit of the verified ticket the join of "alice" minted.
fn joined_dev_menu(w: &World) -> bool {
    assert_eq!(w.create("Arena", "swordfish").result, result::OK);
    let joined = w.join("Arena", "swordfish", &seat(7));
    assert_eq!(joined.reply.result, result::OK);
    let endpoint = joined.endpoint.expect("the 0xE4 precedes the answer");
    let context = VerifyContext::new(
        d2_tickets::encode_node_id("node-a").unwrap(),
        [0x11; 32],
        3,
        w.rig.incarnation(),
        w.rig.hub.hub_unix_ms(),
    );
    verify_ticket(&endpoint.ticket, &w.rig.verifier(), &context)
        .unwrap()
        .body()
        .dev_menu
}

fn listed(accounts: &[&str]) -> Rig {
    Rig::with(crate::realm::link::HubConfig {
        dev_menu_accounts: accounts.iter().map(|a| (*a).to_owned()).collect(),
        ..Default::default()
    })
}

#[test]
fn a_join_by_an_account_in_neither_list_mints_no_dev_menu_ticket() {
    assert!(!joined_dev_menu(&world()));
}

#[test]
fn a_store_granted_account_mints_a_dev_menu_ticket() {
    let w = world();
    w.rig.link(|l| l.dev_menu_grant("alice", None)).unwrap();
    assert!(joined_dev_menu(&w));
}

#[test]
fn an_account_on_the_static_list_mints_a_dev_menu_ticket() {
    assert!(joined_dev_menu(&world_on(listed(&["alice"]))));
}

#[test]
fn another_listed_account_does_not_widen_the_dev_menu() {
    let w = world_on(listed(&["devone"]));
    w.rig.link(|l| l.dev_menu_grant("acct-one", None)).unwrap();
    assert!(!joined_dev_menu(&w));
}

#[test]
fn a_revoked_account_mints_no_dev_menu_ticket() {
    let w = world();
    w.rig.link(|l| l.dev_menu_grant("alice", None)).unwrap();
    assert!(w.rig.link(|l| l.dev_menu_revoke("alice")).unwrap());
    assert!(!joined_dev_menu(&w));
}

// ---- remote node endpoint candidate validation ----------------------------------------------------------------------

fn endpoint_with(candidates: &[&str]) -> GsEndpoint {
    GsEndpoint {
        player_hosted: false,
        candidates: candidates.iter().map(|s| s.parse().unwrap()).collect(),
        node_cert_sha256: [0x11; 32],
    }
}

fn up_with_candidates(
    rig: &Rig,
    id: &str,
    gsid: i32,
    fp: u8,
    boot: u8,
    candidates: Vec<SocketAddr>,
) -> (Node, Conn) {
    rig.enroll(id, gsid, fp);
    let mut node = Node::new(id, fp, boot);
    node.nonce = node.nonce.wrapping_add(1);
    let mut conn = node.open(rig);
    let ControlFrame::Hello(mut hello) = node.hello(node.generation, node.nonce, 1, Vec::new())
    else {
        panic!("expected Hello");
    };
    hello.endpoint.candidates = candidates;
    assert_eq!(
        conn.handler.on_frame(ControlFrame::Hello(hello)),
        Flow::Continue
    );
    let w = welcome(&frames(conn.inbox.drain()));
    node.generation = w.gen_;
    node.incarnation = w.incarnation;
    rig.secs(11);
    (node, conn)
}

#[test]
fn is_local_dev_bind_distinguishes_local_and_private_binds_from_unspecified_and_public() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    for ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(127, 255, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 31, 255, 254)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254)),
        "fc00::1".parse().unwrap(),
        "fd00::1".parse().unwrap(),
        IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::new(192, 168, 1, 10).to_ipv6_mapped()),
    ] {
        assert!(is_local_dev_bind(ip), "expected local dev bind for {ip}");
    }
    for ip in [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V4(Ipv4Addr::new(100, 63, 255, 255)),
        IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
        "2001:db8::1".parse().unwrap(),
        "fe80::1".parse().unwrap(),
        IpAddr::V6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped()),
    ] {
        assert!(!is_local_dev_bind(ip), "expected non-local bind for {ip}");
    }
}

#[test]
fn usable_candidates_accepts_remote_public_ipv4_ipv6_and_dual_stack_without_advertise() {
    use std::net::Ipv4Addr;

    for addr in [
        SocketAddr::from((Ipv4Addr::new(198, 51, 100, 10), 4000)),
        SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 4000)),
        SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), 4000)),
    ] {
        let ep = GsEndpoint {
            candidates: vec![addr],
            node_cert_sha256: [0x11; 32],
            player_hosted: false,
        };
        assert_eq!(
            usable_candidates(&ep, &[], false),
            Some(ep.candidates.clone()),
            "public IPv4 {addr} must be accepted without advertise or allow_local"
        );
    }
    for addr in ["[2001:db8::42]:4000", "[240b:10::1]:4000"] {
        let ep = endpoint_with(&[addr]);
        assert_eq!(
            usable_candidates(&ep, &[], false),
            Some(ep.candidates.clone()),
            "global IPv6 {addr} must be accepted without advertise or allow_local"
        );
    }
    let dual = endpoint_with(&["198.51.100.10:4000", "[2001:db8::42]:4000"]);
    assert_eq!(
        usable_candidates(&dual, &[], false),
        Some(dual.candidates.clone())
    );
}

#[test]
fn usable_candidates_gates_local_and_private_ranges_on_allow_local_or_advertised() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    for addr in [
        SocketAddr::from((Ipv4Addr::LOCALHOST, 4000)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 4000)),
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 4000)),
        SocketAddr::from((Ipv4Addr::new(172, 16, 0, 5), 4000)),
        SocketAddr::from((Ipv4Addr::new(192, 168, 1, 5), 4000)),
        SocketAddr::from((Ipv4Addr::new(100, 64, 0, 1), 4000)),
        "[fc00::1]:4000".parse().unwrap(),
        "[fd00::1]:4000".parse().unwrap(),
    ] {
        let ep = GsEndpoint {
            candidates: vec![addr],
            node_cert_sha256: [0x11; 32],
            player_hosted: false,
        };
        let ip = ep.candidates[0].ip();
        assert_eq!(
            usable_candidates(&ep, &[], false),
            None,
            "local/private {addr} must be rejected when allow_local=false and not advertised"
        );
        assert_eq!(
            usable_candidates(&ep, &[], true),
            Some(ep.candidates.clone()),
            "local/private {addr} must be accepted when allow_local=true"
        );
        assert_eq!(
            usable_candidates(&ep, &[ip], false),
            Some(ep.candidates.clone()),
            "local/private {addr} must be accepted when explicitly advertised"
        );
    }
}

#[test]
fn usable_candidates_always_rejects_invalid_special_mapped_and_malformed_candidate_sets() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    for addr in [
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 4000)),
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 4000)),
        SocketAddr::from((Ipv4Addr::new(0, 1, 2, 3), 4000)),
        SocketAddr::from((Ipv4Addr::new(224, 0, 0, 1), 4000)),
        "[ff02::1]:4000".parse().unwrap(),
        SocketAddr::from((Ipv4Addr::new(169, 254, 1, 1), 4000)),
        "[fe80::1]:4000".parse().unwrap(),
        SocketAddr::from((Ipv4Addr::BROADCAST, 4000)),
        SocketAddr::from((Ipv4Addr::new(240, 0, 0, 1), 4000)),
        SocketAddr::from((Ipv4Addr::new(192, 0, 0, 1), 4000)),
        SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 4000)),
        SocketAddr::from((Ipv4Addr::new(198, 19, 255, 254), 4000)),
        SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped(), 4000)),
        SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 4000)),
        "[fec0::1]:4000".parse().unwrap(),
        "[::2]:4000".parse().unwrap(),
        "[100::1]:4000".parse().unwrap(),
        "[1000::1]:4000".parse().unwrap(),
        SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), 0)),
    ] {
        let ep = GsEndpoint {
            candidates: vec![addr],
            node_cert_sha256: [0x11; 32],
            player_hosted: false,
        };
        let ip = ep.candidates[0].ip();
        assert_eq!(
            usable_candidates(&ep, &[ip], true),
            None,
            "{addr} must always be rejected even with allow_local=true and advertised"
        );
    }

    assert_eq!(usable_candidates(&endpoint_with(&[]), &[], true), None);

    let too_many = endpoint_with(&[
        "198.51.100.1:4000",
        "198.51.100.2:4000",
        "198.51.100.3:4000",
        "198.51.100.4:4000",
        "198.51.100.5:4000",
    ]);
    assert_eq!(usable_candidates(&too_many, &[], true), None);

    let mixed_private = GsEndpoint {
        candidates: vec![
            SocketAddr::from((Ipv4Addr::new(198, 51, 100, 10), 4000)),
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 4000)),
        ],
        node_cert_sha256: [0x11; 32],
        player_hosted: false,
    };
    assert_eq!(usable_candidates(&mixed_private, &[], false), None);
    assert_eq!(
        usable_candidates(&mixed_private, &[], true),
        Some(mixed_private.candidates.clone())
    );

    let mixed_invalid = GsEndpoint {
        candidates: vec![
            SocketAddr::from((Ipv4Addr::new(198, 51, 100, 10), 4000)),
            SocketAddr::from((Ipv4Addr::new(169, 254, 1, 1), 4000)),
        ],
        node_cert_sha256: [0x11; 32],
        player_hosted: false,
    };
    assert_eq!(usable_candidates(&mixed_invalid, &[], true), None);
}

#[test]
fn linked_gateway_offers_remote_public_dual_stack_node_and_excludes_unallowed_private_node() {
    use std::net::Ipv4Addr;

    let rig = Rig::new();
    rig.hub
        .link()
        .with_mem(|_, backend| backend.state.namespace = Namespace::Native34)
        .unwrap();
    let key = rig.rotate_key();
    seed_character(&rig, "alice", "Iris");
    rig.link(|l| l.bind("alice", USER)).unwrap();

    let lan_candidates: Vec<SocketAddr> =
        vec![SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 4000))];
    let (_lan_node, mut lan_conn) =
        up_with_candidates(&rig, "node-lan", 10, 0x21, 1, lan_candidates.clone());
    lan_conn.send(ControlFrame::KeysAck { active_key_id: key });
    let mut lan_sim = Sim::start(lan_conn);

    // Gateway has empty `--advertise` and default `allow_local_nodes == false`.
    let mut games = Games::for_namespace("127.0.0.1:1".parse().unwrap(), 4000, Namespace::Native34);
    games.set_policy(TransportPolicy::QuicOnly);
    games.attach_link(rig.hub.clone()).unwrap();
    let games = Arc::new(Mutex::new(games));

    assert!(lock(&games).reachable_nodes().unwrap().is_empty());
    assert_eq!(
        Access::Shared(&games)
            .create(&hero(), &create_req("LanOnly", ""), None, true, true)
            .unwrap()
            .result,
        DOWN
    );
    assert!(lock(&lan_sim.seen).creates.is_empty());

    let pub_candidates: Vec<SocketAddr> = vec![
        "198.51.100.10:4000".parse().unwrap(),
        "[2001:db8::42]:4000".parse().unwrap(),
    ];
    let (_pub_node, mut pub_conn) =
        up_with_candidates(&rig, "node-pub", 11, 0x22, 1, pub_candidates.clone());
    pub_conn.send(ControlFrame::KeysAck { active_key_id: key });
    let mut pub_sim = Sim::start(pub_conn);

    let reachable = lock(&games).reachable_nodes().unwrap();
    assert!(reachable.contains("node-pub"));
    assert!(!reachable.contains("node-lan"));

    let created = Access::Shared(&games)
        .create(&hero(), &create_req("RemotePub", ""), None, true, true)
        .unwrap();
    assert_eq!(created.result, result::OK);
    assert!(lock(&lan_sim.seen).creates.is_empty());
    assert_eq!(lock(&pub_sim.seen).creates.len(), 1);

    let joined = Access::Shared(&games)
        .join(&hero(), &join_req("RemotePub", ""), true, true, &seat(7))
        .unwrap();
    assert_eq!(joined.reply.result, result::OK);
    assert_eq!(
        joined.reply.game_server_ip,
        Ipv4::from(Ipv4Addr::new(198, 51, 100, 10))
    );
    let endpoint = joined
        .endpoint
        .expect("0xE4 endpoint for remote public node");
    assert_eq!(endpoint.candidates, pub_candidates);
    assert_eq!(endpoint.node_cert_sha256, [0x22; 32]);

    // Enabling dev-mode local nodes makes the RFC1918 node usable for create and join.
    lock(&games).set_allow_local_nodes(true);
    let reachable_with_local = lock(&games).reachable_nodes().unwrap();
    assert!(reachable_with_local.contains("node-lan"));
    assert!(reachable_with_local.contains("node-pub"));

    let mut bob = hero();
    bob.account = "bob".into();
    bob.name = "Nova".into();
    seed_character(&rig, "bob", "Nova");
    rig.link(|l| l.bind("bob", [0xbb; 32])).unwrap();
    let bob_seat = Seat {
        principal: Principal::Owner(
            VerifiedIdentity {
                user_hash: [0xbb; 32],
                entitlements: 7,
            }
            .into(),
        ),
        conn: Some(8),
        peer_addr: None,
        alt_peer_addr: None,
    };
    let lan_created = Access::Shared(&games)
        .create(&bob, &create_req("LanGame", ""), None, true, true)
        .unwrap();
    assert_eq!(lan_created.result, result::OK);
    assert_eq!(lock(&lan_sim.seen).creates.len(), 1);
    let lan_joined = Access::Shared(&games)
        .join(&bob, &join_req("LanGame", ""), true, true, &bob_seat)
        .unwrap();
    assert_eq!(lan_joined.reply.result, result::OK);
    let lan_endpoint = lan_joined
        .endpoint
        .expect("0xE4 endpoint for dev-mode local node");
    assert_eq!(lan_endpoint.candidates, lan_candidates);
    assert_eq!(lan_endpoint.node_cert_sha256, [0x21; 32]);

    let _ = pub_sim.finish();
    let _ = lan_sim.finish();
}

// ---- 0xE5 region catalog, opt-in scheduler & D7 PunchHint ----------------------------------------------------------

#[derive(Default)]
struct PunchSeen {
    creates: Vec<d2_link::control::CreateGameRequest>,
    offers: Vec<(SeatOffer, d2_link::SeatRecord)>,
    punch_hints: Vec<d2_link::PunchHint>,
}

struct PunchSim {
    stop: Arc<std::sync::atomic::AtomicBool>,
    seen: Arc<Mutex<PunchSeen>>,
    thread: Option<thread::JoinHandle<Conn>>,
}

impl PunchSim {
    fn start(mut conn: Conn) -> Self {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(PunchSeen::default()));
        let thread = {
            let (stop, seen) = (stop.clone(), seen.clone());
            thread::spawn(move || {
                let mut next_local: u16 = 1;
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    let Ok(out) = conn.inbox.recv(Duration::from_millis(10)) else {
                        continue;
                    };
                    match out {
                        Outbound::Frame(ControlFrame::Request(body)) => {
                            let req =
                                d2_link::control::CreateGameRequest::decode_payload(&body.payload)
                                    .unwrap();
                            lock(&seen).creates.push(req.clone());
                            let local = next_local;
                            next_local += 1;
                            let _ = conn.handler.on_frame(ControlFrame::GameOpen(ctl::GameOpen {
                                game_uid: req.game_uid,
                                local_id: local,
                                mgen: 0,
                                name: req.name,
                                difficulty: req.difficulty,
                                game_flags: req.game_flags,
                                creator_level: req.creator_level,
                                level_difference: req.level_difference,
                                max_players: req.max_players,
                            }));
                            let _ = conn.handler.on_frame(ControlFrame::Reply(ctl::RpcBody {
                                request_id: body.request_id,
                                kind: ctl::REQUEST_KIND_CREATE_GAME,
                                payload: Vec::new(),
                            }));
                        }
                        Outbound::Offer {
                            frame: ControlFrame::SeatOffer(offer),
                            record,
                        } => {
                            let decoded = d2_link::SeatRecord::decode(&record).unwrap();
                            lock(&seen).offers.push((offer.clone(), decoded));
                            let _ = conn.handler.on_frame(ControlFrame::SeatOfferAck {
                                lease_id: offer.lease_id,
                                lease_epoch: offer.lease_epoch,
                                ok: true,
                            });
                        }
                        Outbound::Frame(ControlFrame::PunchHint(hint)) => {
                            lock(&seen).punch_hints.push(hint);
                        }
                        _ => {}
                    }
                }
                conn
            })
        };
        Self {
            stop,
            seen,
            thread: Some(thread),
        }
    }

    fn finish(&mut self) -> Conn {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let conn = self.thread.take().unwrap().join().unwrap();
        for out in conn.inbox.drain() {
            if let Outbound::Frame(ControlFrame::PunchHint(hint)) = out {
                lock(&self.seen).punch_hints.push(hint);
            }
        }
        conn
    }
}

#[allow(clippy::too_many_arguments)]
fn up_official(
    rig: &Rig,
    id: &str,
    gsid: i32,
    fp: u8,
    region: &str,
    label: &str,
    candidates: Vec<SocketAddr>,
    observed_addr: Option<SocketAddr>,
    key: u8,
) -> (Node, Conn) {
    rig.enroll_with(id, gsid, fp, 1, region, label);
    let mut node = Node::new(id, fp, 1);
    node.nonce = node.nonce.wrapping_add(1);
    let (handler, inbox) = crate::realm::link::Handler::with_deadline(
        rig.hub.clone(),
        Some([fp; 32]),
        observed_addr,
        Instant::now() + Duration::from_secs(10),
    );
    let mut conn = Conn { handler, inbox };
    let ControlFrame::Hello(mut hello) = node.hello(node.generation, node.nonce, 1, Vec::new())
    else {
        panic!("expected Hello");
    };
    hello.endpoint.candidates = candidates;
    assert_eq!(
        conn.handler.on_frame(ControlFrame::Hello(hello)),
        Flow::Continue
    );
    let w = welcome(&frames(conn.inbox.drain()));
    node.generation = w.gen_;
    node.incarnation = w.incarnation;
    conn.send(ControlFrame::KeysAck { active_key_id: key });
    rig.secs(11);
    (node, conn)
}

#[allow(clippy::too_many_arguments)]
fn up_community(
    rig: &Rig,
    owner_tag: u8,
    host_name: &str,
    fp: u8,
    region: &str,
    label: &str,
    max_seats: u16,
    candidates: Vec<SocketAddr>,
    observed_addr: Option<SocketAddr>,
    key: u8,
) -> (Node, Conn) {
    use crate::native::link_pg::tx::admin::CommunityEnrollSpec;
    let enrolled = rig
        .link(|l| {
            l.enroll_community_node(&CommunityEnrollSpec {
                owner_identity_hash: [owner_tag; 32],
                host_name: host_name.to_owned(),
                node_fp: [fp; 32],
                region: region.to_owned(),
                label: label.to_owned(),
                max_seats,
            })
        })
        .unwrap();
    rig.hub.reload_certs().unwrap();
    let mut node = Node::new(&enrolled.node_id, fp, 1);
    node.nonce = node.nonce.wrapping_add(1);
    let (handler, inbox) = crate::realm::link::Handler::with_deadline(
        rig.hub.clone(),
        Some([fp; 32]),
        observed_addr,
        Instant::now() + Duration::from_secs(10),
    );
    let mut conn = Conn { handler, inbox };
    let ControlFrame::Hello(mut hello) = node.hello(node.generation, node.nonce, 1, Vec::new())
    else {
        panic!("expected Hello");
    };
    hello.max_seats = max_seats;
    hello.endpoint.player_hosted = false;
    hello.endpoint.candidates = candidates;
    assert_eq!(
        conn.handler.on_frame(ControlFrame::Hello(hello)),
        Flow::Continue
    );
    let w = welcome(&frames(conn.inbox.drain()));
    node.generation = w.gen_;
    node.incarnation = w.incarnation;
    conn.send(ControlFrame::KeysAck { active_key_id: key });
    rig.secs(11);
    (node, conn)
}

#[test]
fn regions_catalog_groups_official_regions_and_lists_distinct_community_hosts() {
    let legacy = Games::new("127.0.0.1:1".parse().unwrap(), 4000);
    assert!(legacy.regions_catalog().is_none());

    let rig = Rig::new();
    let key = rig.rotate_key();
    let games = Arc::new(Mutex::new(linked_games(&rig)));
    assert_eq!(lock(&games).regions_catalog(), Some(Vec::new()));

    let (_fi1, fi1_conn) = up_official(
        &rig,
        "fi-1",
        10,
        0x31,
        "eu-fi",
        "Finland\x07",
        vec!["198.51.100.11:4000".parse().unwrap()],
        None,
        key,
    );
    let (_fi2, fi2_conn) = up_official(
        &rig,
        "fi-2",
        11,
        0x32,
        "eu-fi",
        "Finland Backup",
        vec!["198.51.100.12:4000".parse().unwrap()],
        None,
        key,
    );
    let (_jp1, jp1_conn) = up_official(
        &rig,
        "jp-1",
        12,
        0x33,
        "jp-ok",
        "Okinawa",
        vec!["198.51.100.21:4000".parse().unwrap()],
        None,
        key,
    );
    let (comm_a, comm_a_conn) = up_community(
        &rig,
        0xA1,
        "AliceHost",
        0x41,
        "eu-fi",
        "Alice EU",
        6,
        vec!["198.51.100.31:4001".parse().unwrap()],
        None,
        key,
    );
    let (comm_b, comm_b_conn) = up_community(
        &rig,
        0xB2,
        "BobHost",
        0x42,
        "eu-fi",
        "Bob EU",
        12,
        vec!["198.51.100.32:4002".parse().unwrap()],
        None,
        key,
    );
    let mut sims = [
        PunchSim::start(fi1_conn),
        PunchSim::start(fi2_conn),
        PunchSim::start(jp1_conn),
        PunchSim::start(comm_a_conn),
        PunchSim::start(comm_b_conn),
    ];

    let catalog = lock(&games).regions_catalog().unwrap();
    assert_eq!(catalog.len(), 4);
    assert_eq!(catalog[0].region_id, "eu-fi");
    assert_eq!(catalog[0].label, "Finland");
    assert_eq!(catalog[0].tier, ms::REGION_TIER_OFFICIAL);
    assert!(!catalog[0].player_hosted);
    assert!(catalog[0].host_name.is_empty());
    assert_eq!(catalog[0].free_seats, 16);
    assert_eq!(
        catalog[0].probe_addrs,
        vec![
            "198.51.100.11:4000".parse().unwrap(),
            "198.51.100.12:4000".parse().unwrap()
        ]
    );

    assert_eq!(catalog[1].region_id, "jp-ok");
    assert_eq!(catalog[1].label, "Okinawa");
    assert_eq!(catalog[1].tier, ms::REGION_TIER_OFFICIAL);
    assert_eq!(catalog[1].free_seats, 8);

    // Community nodes appear after official regions, distinct per node_id, sorted by free_seats desc.
    assert_eq!(catalog[2].region_id, comm_b.id);
    assert_eq!(catalog[2].tier, ms::REGION_TIER_COMMUNITY);
    assert!(catalog[2].player_hosted);
    assert_eq!(catalog[2].host_name, "BobHost");
    assert_eq!(catalog[2].free_seats, 12);

    assert_eq!(catalog[3].region_id, comm_a.id);
    assert_eq!(catalog[3].tier, ms::REGION_TIER_COMMUNITY);
    assert!(catalog[3].player_hosted);
    assert_eq!(catalog[3].host_name, "AliceHost");
    assert_eq!(catalog[3].free_seats, 6);

    let wire = ms::McpServer::RealmRegions(ms::RealmRegions::RegionsCatalog {
        regions: catalog.clone(),
    })
    .encode_body()
    .unwrap();
    assert_eq!(
        ms::McpServer::decode(mc::REALM_REGIONS_ID, &wire).unwrap(),
        ms::McpServer::RealmRegions(ms::RealmRegions::RegionsCatalog { regions: catalog })
    );

    for sim in &mut sims {
        let _ = sim.finish();
    }
}

#[test]
fn auto_scheduler_picks_lowest_rtt_official_region_and_strictly_excludes_community() {
    let rig = Rig::new();
    let key = rig.rotate_key();
    seed_character(&rig, "alice", "Iris");
    rig.link(|l| l.bind("alice", USER)).unwrap();

    let (_fi, fi_conn) = up_official(
        &rig,
        "fi-1",
        10,
        0x31,
        "eu-fi",
        "Finland",
        vec!["198.51.100.11:4000".parse().unwrap()],
        None,
        key,
    );
    let (_jp, jp_conn) = up_official(
        &rig,
        "jp-1",
        11,
        0x32,
        "jp-ok",
        "Okinawa",
        vec!["198.51.100.21:4000".parse().unwrap()],
        None,
        key,
    );
    let (comm, comm_conn) = up_community(
        &rig,
        0xC1,
        "FastComm",
        0x41,
        "jp-ok",
        "Fast Community",
        8,
        vec!["198.51.100.31:4001".parse().unwrap()],
        None,
        key,
    );
    let mut fi_sim = PunchSim::start(fi_conn);
    let mut jp_sim = PunchSim::start(jp_conn);
    let mut comm_sim = PunchSim::start(comm_conn);

    let games = Arc::new(Mutex::new(linked_games(&rig)));
    let pref = CreatePreference {
        preferred_region: None,
        allow_community: true,
        client_rtts: vec![
            (comm.id.clone(), 1),
            ("jp-ok".into(), 22),
            ("eu-fi".into(), 190),
        ],
    };
    let created = Access::Shared(&games)
        .create_with_preference(
            &hero(),
            &create_req("FastAuto", ""),
            None,
            true,
            true,
            &pref,
        )
        .unwrap();
    assert_eq!(created.result, result::OK);
    assert_eq!(lock(&jp_sim.seen).creates.len(), 1);
    assert!(lock(&fi_sim.seen).creates.is_empty());
    assert!(lock(&comm_sim.seen).creates.is_empty());

    // Even when only a community node is online, Auto MUST refuse rather than schedule onto tier 2.
    let _ = fi_sim.finish();
    let _ = jp_sim.finish();
    let mut bob = hero();
    bob.account = "bob".into();
    bob.name = "Nova".into();
    let refused = Access::Shared(&games)
        .create_with_preference(&bob, &create_req("NoCommAuto", ""), None, true, true, &pref)
        .unwrap();
    assert_eq!(refused.result, DOWN);
    assert!(lock(&comm_sim.seen).creates.is_empty());

    let _ = comm_sim.finish();
}

#[test]
fn explicit_region_selection_enforces_allow_community_and_never_silently_falls_back() {
    let rig = Rig::new();
    let key = rig.rotate_key();
    seed_character(&rig, "alice", "Iris");
    rig.link(|l| l.bind("alice", USER)).unwrap();

    let (_fi, fi_conn) = up_official(
        &rig,
        "fi-1",
        10,
        0x31,
        "eu-fi",
        "Finland",
        vec!["198.51.100.11:4000".parse().unwrap()],
        None,
        key,
    );
    let (comm, comm_conn) = up_community(
        &rig,
        0xC2,
        "AliceHost",
        0x42,
        "eu-fi",
        "Alice EU",
        8,
        vec!["198.51.100.32:4001".parse().unwrap()],
        None,
        key,
    );
    let mut fi_sim = PunchSim::start(fi_conn);
    let mut comm_sim = PunchSim::start(comm_conn);
    let games = Arc::new(Mutex::new(linked_games(&rig)));

    // Community node refused when allow_community == false.
    let denied_comm = CreatePreference {
        preferred_region: Some(comm.id.clone()),
        allow_community: false,
        client_rtts: Vec::new(),
    };
    assert_eq!(
        Access::Shared(&games)
            .create_with_preference(
                &hero(),
                &create_req("NoOptIn", ""),
                None,
                true,
                true,
                &denied_comm
            )
            .unwrap()
            .result,
        DOWN
    );
    assert!(lock(&fi_sim.seen).creates.is_empty());
    assert!(lock(&comm_sim.seen).creates.is_empty());

    // Unknown/unavailable region refuses cleanly without falling back to eu-fi.
    let missing_region = CreatePreference {
        preferred_region: Some("us-west".into()),
        allow_community: true,
        client_rtts: Vec::new(),
    };
    assert_eq!(
        Access::Shared(&games)
            .create_with_preference(
                &hero(),
                &create_req("NoFallback", ""),
                None,
                true,
                true,
                &missing_region
            )
            .unwrap()
            .result,
        DOWN
    );
    assert!(lock(&fi_sim.seen).creates.is_empty());
    assert!(lock(&comm_sim.seen).creates.is_empty());

    // Opt-in community creation routes to the community node and forces player_hosted = true.
    let allow_comm = CreatePreference {
        preferred_region: Some(comm.id.clone()),
        allow_community: true,
        client_rtts: Vec::new(),
    };
    let created = Access::Shared(&games)
        .create_with_preference(
            &hero(),
            &create_req("CommGame", ""),
            None,
            true,
            true,
            &allow_comm,
        )
        .unwrap();
    assert_eq!(created.result, result::OK);
    assert_eq!(lock(&comm_sim.seen).creates.len(), 1);
    assert!(lock(&fi_sim.seen).creates.is_empty());

    let joined = Access::Shared(&games)
        .join(&hero(), &join_req("CommGame", ""), true, true, &seat(7))
        .unwrap();
    assert_eq!(joined.reply.result, result::OK);
    let ep = joined.endpoint.unwrap();
    assert!(ep.player_hosted);

    let meta = lock(&games).game_region_meta(&["CommGame"]);
    assert_eq!(
        meta,
        vec![ms::GameRegionMeta {
            game_name: "CommGame".into(),
            region_id: "eu-fi".into(),
            player_hosted: true,
            host_name: "AliceHost".into(),
        }]
    );

    let _ = fi_sim.finish();
    let _ = comm_sim.finish();
}

#[test]
fn explicit_official_region_prefers_official_node_over_idle_community_node() {
    let rig = Rig::new();
    let key = rig.rotate_key();
    seed_character(&rig, "alice", "Iris");
    rig.link(|l| l.bind("alice", USER)).unwrap();
    seed_character(&rig, "bob", "Nova");
    rig.link(|l| l.bind("bob", [0xBB; 32])).unwrap();

    let (fi, fi_conn) = up_official(
        &rig,
        "fi-1",
        10,
        0x31,
        "eu-fi",
        "Finland",
        vec!["198.51.100.11:4000".parse().unwrap()],
        None,
        key,
    );
    let (comm, comm_conn) = up_community(
        &rig,
        0xC4,
        "HijackHost",
        0x44,
        "eu-fi",
        "Idle Community",
        8,
        vec!["198.51.100.34:4001".parse().unwrap()],
        None,
        key,
    );
    assert!(comm.id < fi.id, "expected {} < {}", comm.id, fi.id);

    let mut fi_sim = PunchSim::start(fi_conn);
    let mut comm_sim = PunchSim::start(comm_conn);
    let games = Arc::new(Mutex::new(linked_games(&rig)));

    let official_only = CreatePreference {
        preferred_region: Some("eu-fi".into()),
        allow_community: false,
        client_rtts: Vec::new(),
    };
    let seeded = Access::Shared(&games)
        .create_with_preference(
            &hero(),
            &create_req("SeedLoad", ""),
            None,
            true,
            true,
            &official_only,
        )
        .unwrap();
    assert_eq!(seeded.result, result::OK);
    let joined = Access::Shared(&games)
        .join(&hero(), &join_req("SeedLoad", ""), true, true, &seat(7))
        .unwrap();
    assert_eq!(joined.reply.result, result::OK);
    {
        let guard = lock(&games);
        let handle = guard.find("SeedLoad").unwrap();
        assert_eq!(guard.games[&handle].held_seats(), 1);
    }

    let mut bob = hero();
    bob.account = "bob".into();
    bob.name = "Nova".into();
    let allow_comm = CreatePreference {
        preferred_region: Some("eu-fi".into()),
        allow_community: true,
        client_rtts: Vec::new(),
    };
    let placed = Access::Shared(&games)
        .create_with_preference(
            &bob,
            &create_req("OfficialWins", ""),
            None,
            true,
            true,
            &allow_comm,
        )
        .unwrap();
    assert_eq!(placed.result, result::OK);
    assert_eq!(lock(&fi_sim.seen).creates.len(), 2);
    assert!(lock(&comm_sim.seen).creates.is_empty());

    let meta = lock(&games).game_region_meta(&["OfficialWins"]);
    assert_eq!(
        meta,
        vec![ms::GameRegionMeta {
            game_name: "OfficialWins".into(),
            region_id: "eu-fi".into(),
            player_hosted: false,
            host_name: String::new(),
        }]
    );

    let _ = fi_sim.finish();
    let _ = comm_sim.finish();
}

#[test]
fn join_emits_punch_hint_for_community_and_reflexive_ipv4_nodes_only() {
    let rig = Rig::new();
    let key = rig.rotate_key();
    let mk_player = |account: &str, name: &str, user_byte: u8| {
        seed_character(&rig, account, name);
        rig.link(|l| l.bind(account, [user_byte; 32])).unwrap();
        let mut h = hero();
        h.account = account.into();
        h.name = name.into();
        h
    };
    let alice = mk_player("alice", "Iris", 0x77);
    let bob = mk_player("bob", "Nova", 0x78);
    let carol = mk_player("carol", "Vex", 0x79);
    let dave = mk_player("dave", "Tal", 0x7A);

    let advertised_addr: SocketAddr = format!("{ADVERTISED}:4000").parse().unwrap();
    let reflexive_addr: SocketAddr = "198.51.100.88:4000".parse().unwrap();
    let comm_addr: SocketAddr = "198.51.100.99:4001".parse().unwrap();
    let client_addr: SocketAddr = "198.51.100.42:51820".parse().unwrap();

    let (_direct_node, direct_conn) = up_official(
        &rig,
        "fi-direct",
        10,
        0x31,
        "eu-fi",
        "Finland Direct",
        vec![advertised_addr],
        Some(advertised_addr),
        key,
    );
    let (_refl_node, refl_conn) = up_official(
        &rig,
        "jp-refl",
        11,
        0x32,
        "jp-ok",
        "Okinawa Reflexive",
        vec![reflexive_addr],
        Some(reflexive_addr),
        key,
    );
    let (comm_node, comm_conn) = up_community(
        &rig,
        0xC3,
        "PunchHost",
        0x43,
        "eu-fi",
        "Punch Comm",
        8,
        vec![comm_addr],
        Some(comm_addr),
        key,
    );
    let comm_gsid = rig.hub.online_node(&comm_node.id).unwrap().gsid as u32;
    let mut direct_sim = PunchSim::start(direct_conn);
    let mut refl_sim = PunchSim::start(refl_conn);
    let mut comm_sim = PunchSim::start(comm_conn);

    let games = Arc::new(Mutex::new(linked_games(&rig)));
    let mk_seat = |user_byte: u8, conn: u64, peer_addr: Option<SocketAddr>| Seat {
        principal: Principal::Owner(
            VerifiedIdentity {
                user_hash: [user_byte; 32],
                entitlements: 7,
            }
            .into(),
        ),
        conn: Some(conn),
        peer_addr,
        alt_peer_addr: None,
    };

    // 1. Community tier-2 node emits 0x0093 PunchHint with SHA-256(ticket.nonce) and JoinReach::Punch.
    let comm_pref = CreatePreference {
        preferred_region: Some(comm_node.id.clone()),
        allow_community: true,
        client_rtts: Vec::new(),
    };
    assert_eq!(
        Access::Shared(&games)
            .create_with_preference(
                &alice,
                &create_req("PunchComm", ""),
                None,
                true,
                true,
                &comm_pref
            )
            .unwrap()
            .result,
        result::OK
    );
    let joined_comm = Access::Shared(&games)
        .join(
            &alice,
            &join_req("PunchComm", ""),
            true,
            true,
            &mk_seat(0x77, 11, Some(client_addr)),
        )
        .unwrap();
    assert_eq!(joined_comm.reply.result, result::OK);
    let ep_comm = joined_comm.endpoint.unwrap();
    assert_eq!(ep_comm.reach, JoinReach::Punch);
    assert!(ep_comm.player_hosted);
    let ctx_comm = VerifyContext::new(
        d2_tickets::encode_node_id(&comm_node.id).unwrap(),
        [0x43; 32],
        comm_gsid,
        rig.incarnation(),
        rig.hub.hub_unix_ms(),
    );
    let ticket_comm = verify_ticket(&ep_comm.ticket, &rig.verifier(), &ctx_comm).unwrap();
    let body_comm = ticket_comm.body();
    let expected_hash = crate::native::sha256::sha256(&body_comm.nonce);
    let expected_start_ms = rig.hub.hub_unix_ms() + 100;

    // 2. Community tier-2 node with unknown client UDP port stays JoinReach::Direct (no extra PunchHint).
    let joined_no_port = Access::Shared(&games)
        .join(
            &dave,
            &join_req("PunchComm", ""),
            true,
            true,
            &mk_seat(0x7A, 14, None),
        )
        .unwrap();
    assert_eq!(joined_no_port.reply.result, result::OK);
    let ep_no_port = joined_no_port.endpoint.unwrap();
    assert_eq!(ep_no_port.reach, JoinReach::Direct);
    assert!(ep_no_port.player_hosted);

    // 3. Tier-1 node with unadvertised reflexive IPv4 candidate emits PunchHint + JoinReach::Punch.
    let refl_pref = CreatePreference {
        preferred_region: Some("jp-ok".into()),
        allow_community: false,
        client_rtts: Vec::new(),
    };
    assert_eq!(
        Access::Shared(&games)
            .create_with_preference(
                &bob,
                &create_req("PunchRefl", ""),
                None,
                true,
                true,
                &refl_pref
            )
            .unwrap()
            .result,
        result::OK
    );
    let joined_refl = Access::Shared(&games)
        .join(
            &bob,
            &join_req("PunchRefl", ""),
            true,
            true,
            &mk_seat(0x78, 12, Some(client_addr)),
        )
        .unwrap();
    assert_eq!(joined_refl.reply.result, result::OK);
    let ep_refl = joined_refl.endpoint.unwrap();
    assert_eq!(ep_refl.reach, JoinReach::Punch);
    assert!(!ep_refl.player_hosted);

    // 4. Official directly-advertised tier-1 node stays JoinReach::Direct with NO PunchHint.
    let direct_pref = CreatePreference {
        preferred_region: Some("eu-fi".into()),
        allow_community: false,
        client_rtts: Vec::new(),
    };
    assert_eq!(
        Access::Shared(&games)
            .create_with_preference(
                &carol,
                &create_req("DirectRun", ""),
                None,
                true,
                true,
                &direct_pref
            )
            .unwrap()
            .result,
        result::OK
    );
    let joined_direct = Access::Shared(&games)
        .join(
            &carol,
            &join_req("DirectRun", ""),
            true,
            true,
            &mk_seat(0x79, 13, Some(client_addr)),
        )
        .unwrap();
    assert_eq!(joined_direct.reply.result, result::OK);
    let ep_direct = joined_direct.endpoint.unwrap();
    assert_eq!(ep_direct.reach, JoinReach::Direct);
    assert!(!ep_direct.player_hosted);

    // Finish sims so all queued PunchHint frames are deterministically drained before asserting.
    let _ = comm_sim.finish();
    let _ = refl_sim.finish();
    let _ = direct_sim.finish();

    let comm_hints = lock(&comm_sim.seen).punch_hints.clone();
    assert_eq!(comm_hints.len(), 1);
    let hint = comm_hints[0];
    assert_eq!(hint.lease_id, body_comm.lease_id);
    assert_eq!(hint.lease_epoch, body_comm.lease_epoch);
    assert_eq!(hint.game_uid, body_comm.game_uid);
    assert_eq!(hint.ticket_nonce_hash, expected_hash);
    assert_ne!(&hint.ticket_nonce_hash[..16], &body_comm.nonce[..]);
    assert_eq!(hint.punch_peer, client_addr);
    assert_eq!(hint.punch_start_hub_ms, expected_start_ms);
    assert!(ControlFrame::PunchHint(hint).encode().is_ok());

    let refl_hints = lock(&refl_sim.seen).punch_hints.clone();
    assert_eq!(refl_hints.len(), 1);
    assert_eq!(refl_hints[0].punch_peer, client_addr);

    assert!(lock(&direct_sim.seen).punch_hints.is_empty());
}

#[test]
fn join_punch_and_candidate_priority_cover_official_ipv6_dual_stack_community_and_mismatch() {
    let rig = Rig::new();
    let key = rig.rotate_key();
    let mk_player = |account: &str, name: &str, user_byte: u8| {
        seed_character(&rig, account, name);
        rig.link(|l| l.bind(account, [user_byte; 32])).unwrap();
        let mut h = hero();
        h.account = account.into();
        h.name = name.into();
        h
    };
    let alice = mk_player("alice", "Iris", 0x61);
    let bob = mk_player("bob", "Nova", 0x62);
    let carol = mk_player("carol", "Vex", 0x63);
    let dave = mk_player("dave", "Tal", 0x64);
    let erin = mk_player("erin", "Lyra", 0x65);
    let frank = mk_player("frank", "Orin", 0x66);
    let grace = mk_player("grace", "Nyx", 0x67);
    let heidi = mk_player("heidi", "Kira", 0x68);
    let ivan = mk_player("ivan", "Zed", 0x69);

    let adv_v4: SocketAddr = format!("{ADVERTISED}:4000").parse().unwrap();
    let adv_v6: SocketAddr = "[2001:db8:1::7]:4000".parse().unwrap();
    let adv_v4_ephem: SocketAddr = format!("{ADVERTISED}:55555").parse().unwrap();

    let v6_c1: SocketAddr = "[2001:db8:2::1]:4000".parse().unwrap();
    let v6_c2: SocketAddr = "[2001:db8:2::2]:4000".parse().unwrap();
    let v6_c3: SocketAddr = "[2001:db8:2::3]:4000".parse().unwrap();
    let v6_c4: SocketAddr = "[2001:db8:2::4]:4000".parse().unwrap();
    let v6_live: SocketAddr = "[2001:db8:2::99]:45678".parse().unwrap();

    let dual_v4: SocketAddr = "198.51.100.70:4000".parse().unwrap();
    let dual_v6_stable: SocketAddr = "[2001:db8:3::10]:4000".parse().unwrap();
    let dual_v6_live: SocketAddr = "[2001:db8:3::88]:46789".parse().unwrap();

    let v4_only: SocketAddr = "198.51.100.80:4000".parse().unwrap();
    let comm_v4: SocketAddr = "198.51.100.90:4001".parse().unwrap();
    let comm_v6: SocketAddr = "[2001:db8:4::90]:4001".parse().unwrap();

    let client_v4: SocketAddr = "198.51.100.42:51820".parse().unwrap();
    let client_v6: SocketAddr = "[2001:db8:9::42]:51820".parse().unwrap();

    // Official directly-advertised dual-stack node (both v4 and v6 advertised).
    let (_direct, direct_conn) = up_official(
        &rig,
        "fi-direct-ds",
        20,
        0x51,
        "eu-fi",
        "Finland Direct",
        vec![adv_v4, adv_v6],
        Some(adv_v4_ephem),
        key,
    );
    // Official tier-1 IPv6-only residential node with 4 candidates and a distinct live observed_addr.
    let (_v6_full, v6_full_conn) = up_official(
        &rig,
        "jp-v6-full",
        21,
        0x52,
        "jp-v6",
        "Tokyo IPv6",
        vec![v6_c1, v6_c2, v6_c3, v6_c4],
        Some(v6_live),
        key,
    );
    // Official tier-1 dual-stack residential node ([v4, v6_stable]) with observed_addr = v6_live.
    let (_dual, dual_conn) = up_official(
        &rig,
        "jp-dual",
        22,
        0x53,
        "jp-ds",
        "Okinawa Dual",
        vec![dual_v4, dual_v6_stable],
        Some(dual_v6_live),
        key,
    );
    // Official tier-1 IPv4-only node (for IPv6 client family-mismatch check).
    let (_v4_node, v4_conn) = up_official(
        &rig,
        "us-v4-only",
        23,
        0x54,
        "us-v4",
        "US IPv4",
        vec![v4_only],
        Some(v4_only),
        key,
    );
    // Community tier-2 dual-stack node (both IPv4 and IPv6 clients must punch).
    let (comm, comm_conn) = up_community(
        &rig,
        0xC5,
        "DualComm",
        0x55,
        "eu-fi",
        "Dual Comm",
        8,
        vec![comm_v4, comm_v6],
        Some(comm_v6),
        key,
    );

    let mut direct_sim = PunchSim::start(direct_conn);
    let mut v6_full_sim = PunchSim::start(v6_full_conn);
    let mut dual_sim = PunchSim::start(dual_conn);
    let mut v4_sim = PunchSim::start(v4_conn);
    let mut comm_sim = PunchSim::start(comm_conn);

    let mut g = linked_games(&rig);
    g.allow_advertised(adv_v6.ip());
    let games = Arc::new(Mutex::new(g));

    let mk_seat = |user_byte: u8, conn: u64, peer_addr: Option<SocketAddr>| Seat {
        principal: Principal::Owner(
            VerifiedIdentity {
                user_hash: [user_byte; 32],
                entitlements: 7,
            }
            .into(),
        ),
        conn: Some(conn),
        peer_addr,
        alt_peer_addr: None,
    };
    let mk_game = |player: &Selected, name: &str, region: &str, allow_community: bool| {
        let pref = CreatePreference {
            preferred_region: Some(region.into()),
            allow_community,
            client_rtts: Vec::new(),
        };
        assert_eq!(
            Access::Shared(&games)
                .create_with_preference(player, &create_req(name, ""), None, true, true, &pref)
                .unwrap()
                .result,
            result::OK
        );
    };

    // 1. Official tier-1 IPv6 node with 4 candidates prioritizes observed_addr at index 0 and emits PunchHint.
    mk_game(&alice, "V6Full", "jp-v6", false);
    let j_v6 = Access::Shared(&games)
        .join(
            &alice,
            &join_req("V6Full", ""),
            true,
            true,
            &mk_seat(0x61, 101, Some(client_v6)),
        )
        .unwrap();
    assert_eq!(j_v6.reply.result, result::OK);
    let ep_v6 = j_v6.endpoint.unwrap();
    assert_eq!(ep_v6.reach, JoinReach::Punch);
    assert!(!ep_v6.player_hosted);
    assert_eq!(ep_v6.candidates, vec![v6_live, v6_c1, v6_c2, v6_c3]);

    // 2. Family mismatch: IPv4 client joining IPv6-only official node -> Direct, zero PunchHints.
    let j_v4_on_v6 = Access::Shared(&games)
        .join(
            &bob,
            &join_req("V6Full", ""),
            true,
            true,
            &mk_seat(0x62, 102, Some(client_v4)),
        )
        .unwrap();
    assert_eq!(j_v4_on_v6.reply.result, result::OK);
    assert_eq!(j_v4_on_v6.endpoint.unwrap().reach, JoinReach::Direct);

    // 3. Dual-stack official tier-1 node + IPv6 client puts v6_live first, preserves v4, emits PunchHint.
    mk_game(&carol, "DualGame", "jp-ds", false);
    let j_dual = Access::Shared(&games)
        .join(
            &carol,
            &join_req("DualGame", ""),
            true,
            true,
            &mk_seat(0x63, 103, Some(client_v6)),
        )
        .unwrap();
    assert_eq!(j_dual.reply.result, result::OK);
    let ep_dual = j_dual.endpoint.unwrap();
    assert_eq!(ep_dual.reach, JoinReach::Punch);
    assert!(!ep_dual.player_hosted);
    assert_eq!(
        ep_dual.candidates,
        vec![dual_v6_live, dual_v6_stable, dual_v4]
    );

    // 4. Family mismatch: IPv6 client joining IPv4-only node -> Direct, zero PunchHints.
    mk_game(&dave, "V4Only", "us-v4", false);
    let j_v6_on_v4 = Access::Shared(&games)
        .join(
            &dave,
            &join_req("V4Only", ""),
            true,
            true,
            &mk_seat(0x64, 104, Some(client_v6)),
        )
        .unwrap();
    assert_eq!(j_v6_on_v4.reply.result, result::OK);
    assert_eq!(j_v6_on_v4.endpoint.unwrap().reach, JoinReach::Direct);

    // 5. Directly-advertised dual-stack official node stays Direct with zero PunchHints for both IPv4 & IPv6.
    mk_game(&erin, "DirectDS", "eu-fi", false);
    let j_dir_v4 = Access::Shared(&games)
        .join(
            &erin,
            &join_req("DirectDS", ""),
            true,
            true,
            &mk_seat(0x65, 105, Some(client_v4)),
        )
        .unwrap();
    assert_eq!(j_dir_v4.reply.result, result::OK);
    let ep_dir_v4 = j_dir_v4.endpoint.unwrap();
    assert_eq!(ep_dir_v4.reach, JoinReach::Direct);
    assert_eq!(ep_dir_v4.candidates, vec![adv_v4, adv_v6]);

    let j_dir_v6 = Access::Shared(&games)
        .join(
            &frank,
            &join_req("DirectDS", ""),
            true,
            true,
            &mk_seat(0x66, 106, Some(client_v6)),
        )
        .unwrap();
    assert_eq!(j_dir_v6.reply.result, result::OK);
    let ep_dir_v6 = j_dir_v6.endpoint.unwrap();
    assert_eq!(ep_dir_v6.reach, JoinReach::Direct);
    assert_eq!(ep_dir_v6.candidates, vec![adv_v6, adv_v4]);

    // 6. Community tier-2 node punches for both IPv4 and IPv6 clients with matching family first.
    mk_game(&grace, "CommDS", &comm.id, true);
    let j_comm_v4 = Access::Shared(&games)
        .join(
            &grace,
            &join_req("CommDS", ""),
            true,
            true,
            &mk_seat(0x67, 107, Some(client_v4)),
        )
        .unwrap();
    assert_eq!(j_comm_v4.reply.result, result::OK);
    let ep_comm_v4 = j_comm_v4.endpoint.unwrap();
    assert_eq!(ep_comm_v4.reach, JoinReach::Punch);
    assert_eq!(ep_comm_v4.candidates, vec![comm_v4, comm_v6]);

    let j_comm_v6 = Access::Shared(&games)
        .join(
            &heidi,
            &join_req("CommDS", ""),
            true,
            true,
            &mk_seat(0x68, 108, Some(client_v6)),
        )
        .unwrap();
    assert_eq!(j_comm_v6.reply.result, result::OK);
    let ep_comm_v6 = j_comm_v6.endpoint.unwrap();
    assert_eq!(ep_comm_v6.reach, JoinReach::Punch);
    assert_eq!(ep_comm_v6.candidates, vec![comm_v6, comm_v4]);

    // 7. Unknown client port stays Direct on non-direct official node.
    let j_no_port = Access::Shared(&games)
        .join(
            &ivan,
            &join_req("DualGame", ""),
            true,
            true,
            &mk_seat(0x69, 109, None),
        )
        .unwrap();
    assert_eq!(j_no_port.reply.result, result::OK);
    assert_eq!(j_no_port.endpoint.unwrap().reach, JoinReach::Direct);

    let _ = direct_sim.finish();
    let _ = v6_full_sim.finish();
    let _ = dual_sim.finish();
    let _ = v4_sim.finish();
    let _ = comm_sim.finish();

    assert!(lock(&direct_sim.seen).punch_hints.is_empty());
    let v6_hints = lock(&v6_full_sim.seen).punch_hints.clone();
    assert_eq!(v6_hints.len(), 1);
    assert_eq!(v6_hints[0].punch_peer, client_v6);
    let dual_hints = lock(&dual_sim.seen).punch_hints.clone();
    assert_eq!(dual_hints.len(), 1);
    assert_eq!(dual_hints[0].punch_peer, client_v6);
    assert!(lock(&v4_sim.seen).punch_hints.is_empty());
    let comm_hints = lock(&comm_sim.seen).punch_hints.clone();
    assert_eq!(comm_hints.len(), 2);
    assert_eq!(comm_hints[0].punch_peer, client_v4);
    assert_eq!(comm_hints[1].punch_peer, client_v6);
}

#[test]
fn refresh_observed_addr_updates_online_node_heartbeat_ack_and_join_candidate_priority() {
    let rig = Rig::new();
    let key = rig.rotate_key();
    seed_character(&rig, "alice", "Iris");
    rig.link(|l| l.bind("alice", USER)).unwrap();

    let stable_v6: SocketAddr = "[2001:db8:5::10]:4000".parse().unwrap();
    let initial_obs: SocketAddr = "[2001:db8:5::11]:41000".parse().unwrap();
    let migrated_obs: SocketAddr = "[2001:db8:5::22]:42000".parse().unwrap();
    let client_v6: SocketAddr = "[2001:db8:9::55]:51820".parse().unwrap();

    let (_node, mut conn) = up_official(
        &rig,
        "jp-mig",
        25,
        0x59,
        "jp-mig",
        "Migrate Test",
        vec![stable_v6],
        Some(initial_obs),
        key,
    );
    assert_eq!(
        rig.hub.online_node("jp-mig").unwrap().observed_addr,
        Some(initial_obs)
    );

    conn.handler.refresh_observed_addr(Some(migrated_obs));
    assert_eq!(
        rig.hub.online_node("jp-mig").unwrap().observed_addr,
        Some(migrated_obs)
    );
    let ep = GsEndpoint {
        candidates: vec![stable_v6],
        node_cert_sha256: [0x59; 32],
        player_hosted: false,
    };
    let (flow, replies) = conn.send(ControlFrame::Heartbeat(ctl::Heartbeat {
        hb_seq: 1,
        flags: 0,
        games: Vec::new(),
        seats: Vec::new(),
        endpoint: ep,
    }));
    assert_eq!(flow, Flow::Continue);
    let ack = replies
        .into_iter()
        .find_map(|f| match f {
            ControlFrame::HeartbeatAck(ack) => Some(ack),
            _ => None,
        })
        .expect("HeartbeatAck after migration");
    assert_eq!(ack.observed_addr, Some(migrated_obs));

    let mut sim = PunchSim::start(conn);
    let games = Arc::new(Mutex::new(linked_games(&rig)));
    let pref = CreatePreference {
        preferred_region: Some("jp-mig".into()),
        allow_community: false,
        client_rtts: Vec::new(),
    };
    assert_eq!(
        Access::Shared(&games)
            .create_with_preference(&hero(), &create_req("MigGame", ""), None, true, true, &pref)
            .unwrap()
            .result,
        result::OK
    );
    let joined = Access::Shared(&games)
        .join(
            &hero(),
            &join_req("MigGame", ""),
            true,
            true,
            &Seat {
                principal: Principal::Owner(identity().into()),
                conn: Some(200),
                peer_addr: Some(client_v6),
                alt_peer_addr: None,
            },
        )
        .unwrap();
    assert_eq!(joined.reply.result, result::OK);
    let joined_ep = joined.endpoint.unwrap();
    assert_eq!(joined_ep.reach, JoinReach::Punch);
    assert_eq!(joined_ep.candidates, vec![migrated_obs, stable_v6]);

    let _ = sim.finish();
    let hints = lock(&sim.seen).punch_hints.clone();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].punch_peer, client_v6);
}

#[test]
fn cross_family_alt_peer_addr_matrix_selects_matching_family_and_preserves_direct() {
    let rig = Rig::new();
    let key = rig.rotate_key();
    let mk_hero = |account: &str, name: &str, user_byte: u8| {
        seed_character(&rig, account, name);
        rig.link(|l| l.bind(account, [user_byte; 32])).unwrap();
        let mut h = hero();
        h.account = account.into();
        h.name = name.into();
        h
    };
    let alice = mk_hero("alice", "Alice", 0x71);
    let bob = mk_hero("bob", "Bob", 0x72);
    let carol = mk_hero("carol", "Carol", 0x73);
    let dave = mk_hero("dave", "Dave", 0x74);
    let erin = mk_hero("erin", "Erin", 0x75);

    let comm_v4: SocketAddr = "198.51.100.91:4001".parse().unwrap();
    let ds_v6: SocketAddr = "[2001:db8:6::10]:4000".parse().unwrap();
    let ds_v4: SocketAddr = "198.51.100.92:4000".parse().unwrap();
    let direct_v4: SocketAddr = format!("{ADVERTISED}:4000").parse().unwrap();
    let v6_only: SocketAddr = "[2001:db8:6::20]:4000".parse().unwrap();

    let client_v6: SocketAddr = "[2001:db8:9::61]:51820".parse().unwrap();
    let client_v4: SocketAddr = "198.51.100.61:51821".parse().unwrap();
    let v4_only_client: SocketAddr = "198.51.100.62:51822".parse().unwrap();

    let (comm, comm_conn) = up_community(
        &rig,
        0xD1,
        "OcHost",
        0x61,
        "oc-v4",
        "Oceania V4",
        8,
        vec![comm_v4],
        Some(comm_v4),
        key,
    );
    let (_ds, ds_conn) = up_official(
        &rig,
        "official-ds",
        30,
        0x62,
        "jp-ds",
        "Dual Stack Official",
        vec![ds_v6, ds_v4],
        Some(ds_v6),
        key,
    );
    let (_direct, direct_conn) = up_official(
        &rig,
        "fi-1",
        31,
        0x63,
        "eu-fi",
        "Finland Direct",
        vec![direct_v4],
        Some(direct_v4),
        key,
    );
    let (_v6_node, v6_conn) = up_official(
        &rig,
        "official-v6",
        32,
        0x64,
        "jp-v6",
        "IPv6 Official",
        vec![v6_only],
        Some(v6_only),
        key,
    );

    let mut comm_sim = PunchSim::start(comm_conn);
    let mut ds_sim = PunchSim::start(ds_conn);
    let mut direct_sim = PunchSim::start(direct_conn);
    let mut v6_sim = PunchSim::start(v6_conn);

    let games = Arc::new(Mutex::new(linked_games(&rig)));
    let mk_seat = |user_byte: u8,
                   conn: u64,
                   peer_addr: Option<SocketAddr>,
                   alt_peer_addr: Option<SocketAddr>| Seat {
        principal: Principal::Owner(
            VerifiedIdentity {
                user_hash: [user_byte; 32],
                entitlements: 7,
            }
            .into(),
        ),
        conn: Some(conn),
        peer_addr,
        alt_peer_addr,
    };
    let mk_game = |player: &Selected, name: &str, region: &str, allow_community: bool| {
        let pref = CreatePreference {
            preferred_region: Some(region.into()),
            allow_community,
            client_rtts: Vec::new(),
        };
        assert_eq!(
            Access::Shared(&games)
                .create_with_preference(player, &create_req(name, ""), None, true, true, &pref)
                .unwrap()
                .result,
            result::OK
        );
    };

    // 1. Dual-stack IPv6-connected client (alt = V4) joining IPv4-only community node -> punches V4.
    mk_game(&alice, "CommV4", &comm.id, true);
    let j_comm = Access::Shared(&games)
        .join(
            &alice,
            &join_req("CommV4", ""),
            true,
            true,
            &mk_seat(0x71, 301, Some(client_v6), Some(client_v4)),
        )
        .unwrap();
    assert_eq!(j_comm.reply.result, result::OK);
    let ep_comm = j_comm.endpoint.unwrap();
    assert_eq!(ep_comm.reach, JoinReach::Punch);
    assert!(ep_comm.player_hosted);
    assert_eq!(ep_comm.candidates, vec![comm_v4]);

    // 2. Dual-stack IPv6-connected client (alt = V4) joining dual-stack official node -> prefers primary V6.
    mk_game(&bob, "DualOff", "jp-ds", false);
    let j_ds_v6 = Access::Shared(&games)
        .join(
            &bob,
            &join_req("DualOff", ""),
            true,
            true,
            &mk_seat(0x72, 302, Some(client_v6), Some(client_v4)),
        )
        .unwrap();
    assert_eq!(j_ds_v6.reply.result, result::OK);
    let ep_ds_v6 = j_ds_v6.endpoint.unwrap();
    assert_eq!(ep_ds_v6.reach, JoinReach::Punch);
    assert!(!ep_ds_v6.player_hosted);
    assert_eq!(ep_ds_v6.candidates, vec![ds_v6, ds_v4]);

    // 3. IPv4-only client (alt = None) joining dual-stack official node -> reorders [V4, V6] and punches V4.
    let j_ds_v4 = Access::Shared(&games)
        .join(
            &carol,
            &join_req("DualOff", ""),
            true,
            true,
            &mk_seat(0x73, 303, Some(v4_only_client), None),
        )
        .unwrap();
    assert_eq!(j_ds_v4.reply.result, result::OK);
    let ep_ds_v4 = j_ds_v4.endpoint.unwrap();
    assert_eq!(ep_ds_v4.reach, JoinReach::Punch);
    assert_eq!(ep_ds_v4.candidates, vec![ds_v4, ds_v6]);

    // 4. Directly-advertised official IPv4 node joined by IPv6-connected client (alt = V4) -> stays Direct.
    mk_game(&dave, "DirectV4", "eu-fi", false);
    let j_direct = Access::Shared(&games)
        .join(
            &dave,
            &join_req("DirectV4", ""),
            true,
            true,
            &mk_seat(0x74, 304, Some(client_v6), Some(client_v4)),
        )
        .unwrap();
    assert_eq!(j_direct.reply.result, result::OK);
    let ep_direct = j_direct.endpoint.unwrap();
    assert_eq!(ep_direct.reach, JoinReach::Direct);
    assert_eq!(ep_direct.candidates, vec![direct_v4]);

    // 5. Dual-stack IPv4-connected client (alt = V6) joining IPv6-only official node -> punches V6.
    mk_game(&erin, "OnlyV6", "jp-v6", false);
    let j_v6 = Access::Shared(&games)
        .join(
            &erin,
            &join_req("OnlyV6", ""),
            true,
            true,
            &mk_seat(0x75, 305, Some(client_v4), Some(client_v6)),
        )
        .unwrap();
    assert_eq!(j_v6.reply.result, result::OK);
    let ep_v6 = j_v6.endpoint.unwrap();
    assert_eq!(ep_v6.reach, JoinReach::Punch);
    assert_eq!(ep_v6.candidates, vec![v6_only]);

    let _ = comm_sim.finish();
    let _ = ds_sim.finish();
    let _ = direct_sim.finish();
    let _ = v6_sim.finish();

    let comm_hints = lock(&comm_sim.seen).punch_hints.clone();
    assert_eq!(comm_hints.len(), 1);
    assert_eq!(comm_hints[0].punch_peer, client_v4);

    let ds_hints = lock(&ds_sim.seen).punch_hints.clone();
    assert_eq!(ds_hints.len(), 2);
    assert_eq!(ds_hints[0].punch_peer, client_v6);
    assert_eq!(ds_hints[1].punch_peer, v4_only_client);

    assert!(lock(&direct_sim.seen).punch_hints.is_empty());

    let v6_hints = lock(&v6_sim.seen).punch_hints.clone();
    assert_eq!(v6_hints.len(), 1);
    assert_eq!(v6_hints[0].punch_peer, client_v6);
}

#[test]
fn link_mode_allows_extended_levels_and_releases_non_empty_game_seat_on_leave() {
    use d2_save::d2r::{DEFAULT_VERSION, EXTENDED_VERSION};
    use crate::realm::gateway::characters::max_level_for_save_version;

    let (rig, node, conn, games, _key) = lobby(Namespace::Native34);
    let mut sim = Sim::start(conn);
    let mut leader = hero();
    leader.level = 120;
    let mut req = create_req("HighLvl", "");
    req.max_players = 2;
    req.level_difference = 60;

    // Vanilla cap (99) refuses level 120 create with CHAR_NOT_FOUND.
    assert_eq!(
        lock(&games).max_level(),
        max_level_for_save_version(DEFAULT_VERSION)
    );
    let refused = Access::Shared(&games)
        .create(&leader, &req, None, true, true)
        .unwrap();
    assert_eq!(refused.result, result::CHAR_NOT_FOUND);

    // Extended cap (127) admits create, join, ENTER, PRESENT and LEAVE while another seat stays.
    lock(&games).set_max_level(max_level_for_save_version(EXTENDED_VERSION));
    let created = Access::Shared(&games)
        .create(&leader, &req, None, true, true)
        .unwrap();
    assert_eq!(created.result, result::OK);
    let local_id = created.game_token;

    let mut guest = Selected {
        account: "guest".into(),
        name: "MidLvl".into(),
        level: 60,
        ..hero()
    };
    let listed = Access::Shared(&games)
        .list(
            &guest,
            &mc::GameList {
                request_id: 1,
                filter: req.difficulty,
                search: String::new(),
            },
            true,
        )
        .unwrap();
    assert!(listed.iter().any(|g| g.game_name.as_deref() == Some("HighLvl")));

    let enter_leader = wire::encode_game_info(
        1,
        local_id,
        wire::Membership::Enter,
        1,
        &leader.name,
        &leader.account,
        120,
        1,
    );
    let enter_guest = wire::encode_game_info(
        2,
        local_id,
        wire::Membership::Enter,
        2,
        &guest.name,
        &guest.account,
        60,
        1,
    );
    let leave_leader = wire::encode_game_info(
        3,
        local_id,
        wire::Membership::Leave,
        1,
        &leader.name,
        &leader.account,
        120,
        1,
    );
    {
        let mut g = lock(&games);
        g.node_event(&node.id, &enter_leader);
        g.node_event(&node.id, &enter_guest);
        assert!(g.name_busy(&leader.name).unwrap());
        let details = g
            .info_ex(
                &guest,
                &mc::GameInfo {
                    request_id: 2,
                    game_name: "HighLvl".into(),
                },
                true,
            )
            .details
            .unwrap();
        assert_eq!(details.level, 120);
        assert_eq!(details.levels[0], 120);
        g.node_event(&node.id, &leave_leader);
        assert!(!g.name_busy(&leader.name).unwrap());
        assert!(g.name_busy(&guest.name).unwrap());
    }
    guest.level = 128;
    let over = Access::Shared(&games)
        .join(
            &guest,
            &join_req("HighLvl", ""),
            true,
            true,
            &seat(1),
        )
        .unwrap();
    assert_eq!(over.reply.result, result::CHAR_NOT_FOUND);
    let _ = sim.finish();
    let _ = rig;
}
