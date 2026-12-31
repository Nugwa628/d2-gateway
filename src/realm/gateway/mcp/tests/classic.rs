// SPDX-License-Identifier: AGPL-3.0-or-later

//! Heroes and games of 1.14d players over MCP: class 7 is not theirs, edition 3 has rules of its own, and nothing of an
//! ended sign-in goes through.

use std::sync::mpsc;

use d2_link::control::ControlFrame;
use d2_save::d2r::game_version;
use d2_tickets::{SEAT_CHANNELS_KNOWN, SEAT_TICKET_LEN};
use d2_transport::{ConnId, TransportPolicy};

use super::*;
use crate::{
    native::Namespace,
    realm::{
        gateway::{
            bncs::{ClassicPolicy, ClassicSession, Principal, VerifiedIdentity},
            roster::native34_tests::{factory, fixture_encoder, inspect, native},
        },
        link::testkit::{
            Player, Rig, Sim, USER, image_as, lock, owner, player, seed_character_as, up_classic,
        },
    },
};

#[cfg(unix)]
mod helper;

const IRIS: &str = "Iris";
const LOCK: &str = "Lock";

/// A verdict that needs no helper process.
fn native_verdict<T>(verdict: Option<T>) -> io::Result<Option<T>> {
    Ok(verdict)
}

/// A session on a native realm whose lobby follows `rig`'s hub.
fn realm(rig: &Rig) -> (Peer, Box<dyn std::any::Any>) {
    let service = crate::native::test_service_for(Namespace::Native34);
    (realm_at(rig, service.address()), Box::new(service))
}

fn realm_at(rig: &Rig, address: SocketAddr) -> Peer {
    let mut peer = Peer::new(address);
    peer.store = Store::for_namespace(address, Namespace::Native34);
    let mut games = games::Games::for_namespace(address, 4000, Namespace::Native34);
    games.set_policy(TransportPolicy::QuicOnly);
    games.allow_advertised("203.0.113.7".parse().unwrap());
    games.attach_link(rig.hub.clone()).unwrap();
    peer.games = Mutex::new(games);
    peer.session.profile = native(Some(fixture_encoder));
    peer.session.rotw_enabled = true;
    peer.session.origin = Some(Origin {
        conn: ConnId(7),
        peer: [127, 0, 0, 1].into(),
        peer_port: 0,
        limits: Arc::default(),
    });
    peer
}

fn identity() -> VerifiedIdentity {
    VerifiedIdentity {
        user_hash: USER,
        entitlements: 5,
    }
}

fn classic(player: Player) -> Principal {
    Principal::Classic(ClassicSession {
        session_key: player.key,
        channels: SEAT_CHANNELS_KNOWN,
        class7: false,
        identity_ref: player.identity,
        gate: Arc::default(),
    })
}

impl Peer {
    fn plays_as(&mut self, account: &str, who: &Principal) {
        self.signed_in(account);
        let lobby = self.session.lobby.as_mut().unwrap();
        lobby.principal = who.clone();
        lobby.quic = Some(Arc::default());
    }

    fn makes(&mut self, name: &str, class: u8, flags: u16) -> u32 {
        let request = mc::CharCreate {
            name: name.into(),
            character_class: class.into(),
            flags: mc::char_flags::EXPANSION | flags,
        };
        let Server::CharCreate(reply) = self.one(request) else {
            panic!("a CharCreate answer")
        };
        reply.result
    }

    fn picks(&mut self, name: &str) -> u32 {
        let Server::CharLogon(reply) = self.one(mc::CharLogon { name: name.into() }) else {
            panic!("a CharLogon answer")
        };
        reply.result
    }

    fn deletes(&mut self, name: &str) -> u32 {
        let request = mc::CharDelete {
            request_id: 3,
            name: name.into(),
        };
        let Server::CharDelete(reply) = self.one(request) else {
            panic!("a CharDelete answer")
        };
        reply.result
    }

    /// Every hero of the account with the number of its last save.
    fn heroes(&mut self, account: &str) -> Vec<(String, u64)> {
        let heroes = self.session.profile.entries(&mut self.store, account);
        let mut heroes: Vec<_> = heroes
            .unwrap()
            .into_iter()
            .map(|hero| (hero.name, hero.revision))
            .collect();
        heroes.sort();
        heroes
    }
}

fn create_game() -> mc::CreateGame {
    mc::CreateGame {
        request_id: 61,
        game_name: "Arena".into(),
        max_players: 8,
        difficulty: mc::difficulty::NORMAL,
        ..Default::default()
    }
}

#[test]
fn a_1_14d_player_sees_a_warlock_in_the_list_and_can_do_nothing_with_it() {
    let rig = Rig::classic();
    let phone = classic(owner(&rig, "alice", 0xD1));
    let (mut peer, _service) = realm(&rig);
    let pc = Principal::Owner(identity().into());
    peer.plays_as("alice", &pc);
    assert_eq!(peer.makes(LOCK, 7, roster::FLAG_ROTW), result::OK);
    assert_eq!(peer.makes(IRIS, 1, 0), result::OK);
    let heroes = peer.heroes("alice");
    assert_eq!(heroes.len(), 2);
    {
        let who = &phone;
        peer.plays_as("alice", who);
        for flags in [0, roster::FLAG_ROTW] {
            assert_eq!(peer.makes("Second", 7, flags), result::CHAR_INVALID_NAME);
        }
        assert!(matches!(
            peer.one(mc::CharList2 { requested: 64 }),
            Server::CharList2(list) if list.total == 2
        ));
        assert_eq!(peer.picks(LOCK), result::LOGON_FAILED, "{who:?}");
        assert!(peer.session.lobby.as_ref().unwrap().selection.is_none());
        for name in [LOCK, "LOCK"] {
            assert_eq!(peer.deletes(name), result::CHAR_DELETE_NOT_FOUND);
        }
        assert_eq!(peer.heroes("alice"), heroes);
        assert_eq!(peer.picks(IRIS), result::OK, "{who:?}");
    }
    // A hero that was picked before is looked at again when a game starts.
    peer.plays_as("alice", &pc);
    assert_eq!(peer.picks(LOCK), result::OK);
    peer.session.lobby.as_mut().unwrap().principal = phone;
    assert!(matches!(
        peer.one(create_game()),
        Server::CreateGame(reply) if reply.result == result::LOGON_FAILED
    ));
    peer.plays_as("alice", &pc);
    assert_eq!(peer.deletes(LOCK), result::OK);
}

fn with_class7(mut who: Principal) -> Principal {
    let Principal::Classic(classic) = &mut who else {
        panic!("a 1.14d client")
    };
    classic.class7 = true;
    who
}

#[test]
fn a_class7_session_creates_and_selects_a_warlock() {
    let rig = Rig::classic();
    let guest = with_class7(classic(player(&rig, "frodo", 0xD1)));
    let (mut peer, _service) = realm(&rig);
    peer.plays_as("frodo", &guest);
    assert_eq!(peer.makes(LOCK, 7, roster::FLAG_ROTW), result::OK);
    assert_eq!(peer.picks(LOCK), result::OK);
    assert!(peer.session.lobby.as_ref().unwrap().selection.is_some());
    // The selection holds when it is looked at again.
    let lobby = peer.session.lobby.as_mut().unwrap();
    let selected = lobby
        .refresh(&mut peer.store, peer.session.profile)
        .unwrap();
    assert_eq!(selected.ok().map(|hero| hero.class), Some(7));
    assert_eq!(peer.deletes(LOCK), result::OK);
}

#[test]
fn refused_edition_is_0x7a() {
    let rig = Rig::new().switched_on(ClassicPolicy {
        edition3: false,
        ..ClassicPolicy::default()
    });
    let guest = classic(player(&rig, "frodo", 0xD1));
    let (mut peer, _service) = realm(&rig);
    peer.plays_as("frodo", &guest);
    for (class, flags) in [(1, roster::FLAG_ROTW), (7, roster::FLAG_ROTW), (7, 0)] {
        assert_eq!(peer.makes("Three", class, flags), 0x7a, "{class} {flags}");
    }
    assert!(peer.heroes("frodo").is_empty());
    assert_eq!(peer.makes("Two", 1, 0), result::OK);
    // A D2R client keeps its own code.
    peer.session.rotw_enabled = false;
    peer.plays_as("alice", &Principal::Owner(identity().into()));
    assert_eq!(
        peer.makes("Three", 1, roster::FLAG_ROTW),
        result::CHAR_INVALID_NAME
    );
}

#[test]
fn edition_3_is_open_to_a_1_14d_player_by_the_operators_word_alone() {
    let policy = |edition3| ClassicPolicy {
        edition3,
        ..ClassicPolicy::default()
    };
    let (dlc, none) = (5, 1);
    type Who = fn(&Rig) -> Principal;
    let guest: Who = |rig| classic(player(rig, "frodo", 0xD1));
    let phone: Who = |rig| classic(owner(rig, "alice", 0xD1));
    let pc: Who = |_| Principal::Owner(identity().into());
    // Who, the terms, what the account's record says, and whether edition 3 is open.
    for (n, (who, policy, stored, open)) in [
        (guest, Some(policy(true)), None, true),
        (guest, Some(policy(false)), None, false),
        (guest, None, None, false),
        // What the D2R client of the account proved changes nothing.
        (phone, Some(policy(true)), Some(none), true),
        (phone, Some(policy(false)), Some(dlc), false),
        // Nor do the terms change anything for a D2R client.
        (pc, Some(policy(false)), Some(dlc), true),
        (pc, Some(policy(true)), Some(none), false),
    ]
    .into_iter()
    .enumerate()
    {
        let rig = Rig::new();
        let rig = match policy {
            Some(policy) => rig.switched_on(policy),
            None => rig,
        };
        let account = if n < 3 { "frodo" } else { "alice" };
        let who = who(&rig);
        let (mut peer, _service) = realm(&rig);
        if let Some(mask) = stored {
            peer.store.set_account_entitlements(account, mask).unwrap();
        }
        peer.plays_as(account, &who);
        let refused = if matches!(who, Principal::Classic(_)) {
            result::LOGON_FAILED
        } else {
            result::CHAR_INVALID_NAME
        };
        let expected = if open { result::OK } else { refused };
        assert_eq!(peer.makes("Three", 1, roster::FLAG_ROTW), expected, "{n}");
        assert_eq!(peer.makes("Two", 1, 0), result::OK, "{n}");
        // The operator can keep all of edition 3 off the realm.
        peer.session.rotw_enabled = false;
        let closed = peer.makes("Four", 1, roster::FLAG_ROTW);
        assert_eq!(closed, refused, "{n}");
    }
}

#[test]
fn with_edition_3_off_a_1_14d_player_plays_no_edition_3_hero_that_is_there_already() {
    for (edition3, expected) in [(true, result::OK), (false, result::LOGON_FAILED)] {
        let rig = Rig::new().switched_on(ClassicPolicy {
            edition3,
            ..ClassicPolicy::default()
        });
        let (_node, mut conn) = up_classic(&rig, "node-a", 3, 0x11, 1);
        let key = rig.rotate_key();
        conn.send(ControlFrame::KeysAck { active_key_id: key });
        let _sim = Sim::start(conn);
        let phone = classic(owner(&rig, "alice", 0xD1));
        let (mut peer, _service) = realm(&rig);
        // Made on D2R, which also makes the game.
        peer.store.set_account_entitlements("alice", 5).unwrap();
        peer.plays_as("alice", &Principal::Owner(identity().into()));
        assert_eq!(peer.makes(IRIS, 1, roster::FLAG_ROTW), result::OK);
        let image = image_as(IRIS.as_bytes(), 1, game_version::WARLOCK, 0);
        seed_character_as(&rig, "alice", IRIS, "e3:sc", image);
        assert_eq!(peer.picks(IRIS), result::OK);
        let game = |peer: &mut Peer, name: &str| {
            let request = mc::CreateGame {
                game_name: name.into(),
                ..create_game()
            };
            let Server::CreateGame(reply) = peer.one(request) else {
                panic!("a CreateGame answer")
            };
            reply.result
        };
        assert_eq!(game(&mut peer, "Arena"), result::OK);
        peer.plays_as("alice", &phone);
        assert_eq!(peer.picks(IRIS), result::OK);
        assert_eq!(game(&mut peer, "Second"), expected);
        peer.plays_as("alice", &phone);
        assert_eq!(peer.picks(IRIS), result::OK);
        let join = mc::JoinGame {
            request_id: 63,
            game_name: "Arena".into(),
            password: String::new(),
        };
        let replies = peer.send(join).unwrap();
        let Some(Server::JoinGame(reply)) = replies.last() else {
            panic!("a JoinGame answer")
        };
        assert_eq!(reply.result, expected);
    }
}

#[test]
fn an_ended_sign_in_changes_no_hero_and_starts_no_game() {
    let rig = Rig::classic();
    let guest = classic(player(&rig, "frodo", 0xD1));
    let (mut peer, _service) = realm(&rig);
    peer.plays_as("frodo", &guest);
    assert_eq!(peer.makes(IRIS, 1, 0), result::OK);
    assert_eq!(peer.picks(IRIS), result::OK);
    let heroes = peer.heroes("frodo");
    guest.gate().unwrap().close();
    let messages: [Client; 5] = [
        mc::CharCreate {
            name: "Second".into(),
            character_class: 1,
            flags: mc::char_flags::EXPANSION,
        }
        .into(),
        mc::CharDelete {
            request_id: 3,
            name: IRIS.into(),
        }
        .into(),
        mc::CharLogon { name: IRIS.into() }.into(),
        mc::CharList2 { requested: 64 }.into(),
        eligibility(1),
    ];
    for message in messages {
        let what = format!("{message:?}");
        let error = peer.send(message).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{what}");
    }
    assert!(matches!(
        peer.one(create_game()),
        Server::CreateGame(reply) if reply.result == result::LOGON_FAILED
    ));
    assert_eq!(peer.heroes("frodo"), heroes);
}

#[test]
fn whoever_ends_a_sign_in_waits_for_the_change_under_way() {
    let rig = Rig::classic();
    let guest = classic(player(&rig, "frodo", 0xD1));
    let gate = guest.gate().unwrap().clone();
    let (mut peer, _service) = realm(&rig);
    peer.plays_as("frodo", &guest);
    let (making_tx, making) = mpsc::channel();
    let (go, wait) = mpsc::channel::<()>();
    let (making_tx, wait) = (Mutex::new(making_tx), Mutex::new(wait));
    let starter = move |request: &mc::CharCreate, edition, now| {
        making_tx.lock().unwrap().send(()).unwrap();
        wait.lock().unwrap().recv().unwrap();
        native_verdict(factory(request, edition, now))
    };
    let starter: &'static roster::Starter<'static> = Box::leak(Box::new(starter));
    peer.session.profile = roster::Profile::Native34 {
        inspect: &|bytes| native_verdict(inspect(bytes)),
        starter: Some(starter),
        encode_d2r: Some(fixture_encoder),
        expected_save_version: d2_save::d2r::DEFAULT_VERSION,
    };
    let ending = std::thread::spawn(move || {
        making.recv_timeout(Duration::from_secs(10)).unwrap();
        gate.close();
        let (done, settled) = mpsc::channel();
        let settling = std::thread::spawn(move || {
            gate.settle();
            done.send(()).unwrap();
        });
        let early = settled.recv_timeout(Duration::from_millis(200)).is_ok();
        go.send(()).unwrap();
        settling.join().unwrap();
        early
    });
    assert_eq!(peer.makes(IRIS, 1, 0), result::OK);
    assert!(!ending.join().unwrap(), "the change was still under way");
    assert_eq!(peer.heroes("frodo").len(), 1);
    assert!(peer.send(mc::CharLogon { name: IRIS.into() }).is_err());
}

#[test]
fn a_player_with_a_name_and_a_password_makes_and_joins_a_linked_game_with_a_1_14d_ticket() {
    let rig = Rig::classic();
    let (_node, mut conn) = up_classic(&rig, "node-a", 3, 0x11, 1);
    let key = rig.rotate_key();
    conn.send(ControlFrame::KeysAck { active_key_id: key });
    let sim = Sim::start(conn);
    let guest = classic(player(&rig, "frodo", 0xD1));
    let (mut peer, _service) = realm(&rig);
    peer.plays_as("frodo", &guest);
    assert_eq!(peer.makes(IRIS, 1, 0), result::OK);
    assert_eq!(peer.picks(IRIS), result::OK);
    // The in-memory hub has a store of its own.
    let image = image_as(IRIS.as_bytes(), 1, game_version::EXPANSION, 0);
    seed_character_as(&rig, "frodo", IRIS, "e2:sc", image);
    assert!(matches!(
        peer.one(create_game()),
        Server::CreateGame(reply) if reply.result == result::OK
    ));
    let join = mc::JoinGame {
        request_id: 63,
        game_name: "Arena".into(),
        password: String::new(),
    };
    let replies: [Server; 2] = peer.send(join).unwrap().try_into().unwrap();
    let [Server::JoinGameEndpoint(endpoint), Server::JoinGame(reply)] = replies else {
        panic!("the 0xE4 precedes the join answer")
    };
    assert_eq!(reply.result, result::OK);
    assert_eq!(endpoint.ticket.len(), SEAT_TICKET_LEN);
    let seen = lock(&sim.seen);
    assert_eq!((seen.offers.len(), seen.classic_offers.len()), (0, 1));
}
