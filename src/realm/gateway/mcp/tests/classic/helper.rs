// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rosters whose saves a helper process inspects: a busy or failing helper says nothing about the heroes.

use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Barrier, OnceLock},
    thread,
};

use super::*;
use crate::realm::gateway::characters::Provider;

/// A helper that knows only the hero of [`hero`]. The files next to it make it slow, stuck or fail.
struct Helper {
    dir: tempfile::TempDir,
    provider: Provider,
}

impl Helper {
    fn new(slot_wait: Duration) -> &'static Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("helper.sh");
        let script = r#"#!/bin/sh
dir="${0%/*}"
cat >/dev/null
: >"$dir/started.$$"
[ ! -e "$dir/slow" ] || sleep 0.1
while [ -e "$dir/stuck" ]; do sleep 0.02; done
[ ! -e "$dir/killed" ] || kill -9 $$
[ ! -e "$dir/silent" ] || exit 0
[ ! -e "$dir/garbled" ] || { echo oops; exit 0; }
[ ! -e "$dir/refused" ] || exit 1
echo '{"version":105,"edition":2,"name":"Iris","class":1,"level":1,"flags":32,"progression":0,"max_difficulty":0,"act":0,"appearance":[1,1,1,1,1,1,1,1,1,1,1],"colors":[1,1,1,1,1,1,1,1,1,1,1]}'
"#;
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let provider = Provider::new(path, dir.path().join("data")).with_slot_wait(slot_wait);
        Box::leak(Box::new(Self { dir, provider }))
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn set(&self, mode: &str) {
        std::fs::write(self.file(mode), "").unwrap();
    }

    fn unset(&self, mode: &str) {
        std::fs::remove_file(self.file(mode)).unwrap();
    }

    fn started(&self) -> usize {
        let files = std::fs::read_dir(self.dir.path()).unwrap();
        files
            .filter(|file| {
                let name = file.as_ref().unwrap().file_name();
                name.to_str().unwrap().starts_with("started.")
            })
            .count()
    }

    fn profile(&'static self) -> roster::Profile<'static> {
        roster::Profile::Native34 {
            inspect: Box::leak(Box::new(|bytes: &[u8]| self.provider.inspect(bytes))),
            starter: None,
            encode_d2r: Some(fixture_encoder),
            expected_save_version: d2_save::d2r::DEFAULT_VERSION,
        }
    }
}

/// The hero is made without the helper, which inspects it from then on.
fn hero(rig: &Rig, helper: &'static Helper) -> (Peer, impl Fn() -> Store) {
    let service = crate::native::test_service_for(Namespace::Native34);
    let mut peer = realm_at(rig, service.address());
    peer.plays_as("alice", &classic(owner(rig, "alice", 0xD1)));
    assert_eq!(peer.makes(IRIS, 1, 0), result::OK);
    peer.session.profile = helper.profile();
    (peer, move || {
        Store::for_namespace(service.address(), Namespace::Native34)
    })
}

fn until(done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_burst_of_reads_waits_for_the_helper_and_every_one_is_complete() {
    const READS: usize = 12;
    let rig = Rig::classic();
    let helper = Helper::new(Duration::from_secs(30));
    let (_peer, store) = hero(&rig, helper);
    helper.set("slow");
    let start = Barrier::new(READS);
    let rows: Vec<_> = thread::scope(|scope| {
        let reads: Vec<_> = (0..READS)
            .map(|_| {
                let (mut store, start) = (store(), &start);
                scope.spawn(move || {
                    start.wait();
                    let list = helper.profile().entries(&mut store, "alice");
                    list.map(|heroes| heroes.len()).map_err(|e| e.to_string())
                })
            })
            .collect();
        reads.into_iter().map(|read| read.join().unwrap()).collect()
    });
    assert_eq!(rows, vec![Ok(1); READS]);
    assert_eq!(helper.started(), READS);
}

#[test]
fn a_helper_that_stays_busy_is_an_error_and_not_an_empty_list() {
    let rig = Rig::classic();
    let helper = Helper::new(Duration::from_millis(200));
    let (mut peer, store) = hero(&rig, helper);
    helper.set("stuck");
    thread::scope(|scope| {
        let holders: Vec<_> = (0..4)
            .map(|_| {
                let mut store = store();
                scope.spawn(move || helper.profile().entries(&mut store, "alice").unwrap().len())
            })
            .collect();
        until(|| helper.started() == 4);
        let list = peer.send(mc::CharList2 { requested: 8 });
        let picked = peer.picks(IRIS);
        let deleted = peer.send(mc::CharDelete {
            request_id: 3,
            name: IRIS.into(),
        });
        helper.unset("stuck");
        assert_eq!(list.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(picked, result::LOGON_FAILED);
        assert_eq!(deleted.unwrap_err().kind(), io::ErrorKind::TimedOut);
        for holder in holders {
            assert_eq!(holder.join().unwrap(), 1);
        }
    });
    assert_eq!(peer.heroes("alice").len(), 1);
    assert_eq!(peer.picks(IRIS), result::OK);
}

#[test]
fn a_failing_helper_is_an_error_and_only_its_refusal_hides_a_hero() {
    let rig = Rig::classic();
    let helper = Helper::new(Duration::from_secs(10));
    let (mut peer, _store) = hero(&rig, helper);
    for failure in ["killed", "silent", "garbled"] {
        helper.set(failure);
        let list = peer.send(mc::CharList2 { requested: 8 });
        assert!(list.is_err(), "{failure}");
        helper.unset(failure);
    }
    helper.set("refused");
    assert!(peer.heroes("alice").is_empty());
}

#[test]
fn the_selected_hero_outlives_a_failure_of_the_helper() {
    let rig = Rig::classic();
    let (_node, mut conn) = up_classic(&rig, "node-a", 3, 0x11, 1);
    let key = rig.rotate_key();
    conn.send(ControlFrame::KeysAck { active_key_id: key });
    let _sim = Sim::start(conn);
    let helper = Helper::new(Duration::from_secs(10));
    let (mut peer, _store) = hero(&rig, helper);
    let image = image_as(IRIS.as_bytes(), 1, game_version::EXPANSION, 0);
    seed_character_as(&rig, "alice", IRIS, "e2:sc", image);
    assert_eq!(peer.picks(IRIS), result::OK);
    helper.set("killed");
    let create = |peer: &mut Peer| {
        let Server::CreateGame(reply) = peer.one(create_game()) else {
            panic!("a CreateGame answer")
        };
        reply.result
    };
    assert_eq!(create(&mut peer), result::GAME_SERVERS_DOWN);
    helper.unset("killed");
    assert_eq!(create(&mut peer), result::OK);
    // A verdict still ends it.
    helper.set("refused");
    assert_eq!(create(&mut peer), result::CHAR_NOT_FOUND);
    helper.unset("refused");
    assert_eq!(create(&mut peer), result::LOGON_FAILED);
}

#[test]
fn nobody_waits_for_the_helper_with_the_games_locked() {
    static GAMES: OnceLock<Mutex<games::Games>> = OnceLock::new();
    let service = crate::native::test_service_for(Namespace::Native34);
    let games = || {
        GAMES.get_or_init(|| {
            Mutex::new(games::Games::for_namespace(
                service.address(),
                4000,
                Namespace::Native34,
            ))
        })
    };
    games();
    static CALLS: Mutex<Vec<bool>> = Mutex::new(Vec::new());
    let called = || {
        let free = GAMES.get().unwrap().try_lock().is_ok();
        CALLS.lock().unwrap().push(free);
    };
    let mut peer = Peer::new(service.address());
    peer.store = Store::for_namespace(service.address(), Namespace::Native34);
    peer.session.profile = roster::Profile::Native34 {
        inspect: Box::leak(Box::new(move |bytes: &[u8]| {
            called();
            native_verdict(inspect(bytes))
        })),
        starter: Some(Box::leak(Box::new(
            move |request: &mc::CharCreate, edition, now| {
                called();
                native_verdict(factory(request, edition, now))
            },
        ))),
        encode_d2r: Some(fixture_encoder),
        expected_save_version: d2_save::d2r::DEFAULT_VERSION,
    };
    let rig = Rig::classic();
    peer.plays_as("alice", &classic(owner(&rig, "alice", 0xD1)));
    let requests: [(&str, Client); 9] = [
        (
            "create",
            mc::CharCreate {
                name: IRIS.into(),
                character_class: 1,
                flags: mc::char_flags::EXPANSION,
            }
            .into(),
        ),
        ("list", mc::CharList2 { requested: 8 }.into()),
        ("eligibility", eligibility(1)),
        ("logon", mc::CharLogon { name: IRIS.into() }.into()),
        ("terror", terror_create(2, true)),
        ("game", create_game().into()),
        (
            "join",
            mc::JoinGame {
                request_id: 5,
                game_name: "Arena".into(),
                password: String::new(),
            }
            .into(),
        ),
        (
            "games",
            mc::GameList {
                request_id: 6,
                ..Default::default()
            }
            .into(),
        ),
        (
            "delete",
            mc::CharDelete {
                request_id: 7,
                name: IRIS.into(),
            }
            .into(),
        ),
    ];
    for (what, request) in requests {
        let _ = peer
            .session
            .handle(request, &mut peer.store, &peer.tickets, games(), &peer.chat);
        let calls = std::mem::take(&mut *CALLS.lock().unwrap());
        assert!(!calls.is_empty(), "{what} asks the helper");
        assert!(calls.iter().all(|&free| free), "{what}");
    }
    assert!(peer.heroes("alice").is_empty());
}
