//! The RESP fence boundary, the PostgreSQL session lock and the `d2link` schema lifecycle.

use std::{
    collections::BTreeSet,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use super::rig::*;
use crate::native::{
    Backend, Db, Engine, FenceToken, FencingMode, LinkHandle, Namespace, Reply, Storage, Value,
    dispatch,
    fence::Access,
    link_pg::{
        MemBackend, clock::ManualClock, hub::Hub, journal::MemMirror, link::Link, mem::MemState,
        model::*,
    },
    pg::{Fixture, Pg},
};

fn cmd(parts: &[&str]) -> Vec<Bytes> {
    parts.iter().map(|part| part.as_bytes().to_vec()).collect()
}

fn memory_engine(mode: FencingMode) -> Engine {
    let mut engine = Engine::new(Storage::Memory(Db::new()), Namespace::Native34);
    engine.fencing = mode;
    engine
}

#[test]
fn off_keeps_every_phase_one_write_open() {
    let mut engine = memory_engine(FencingMode::Off);
    for write in [
        cmd(&["SET", "realmd:charowner:x", "v"]),
        cmd(&["SADD", "realmd:chars:alice", "Iris"]),
        cmd(&["SET", "realmd:dirty", "1"]),
        cmd(&["SET", "realmd:entitlements:alice", "5"]),
    ] {
        assert!(engine.execute(&write).is_ok(), "{write:?}");
    }
}

#[test]
fn required_denies_fenced_and_unclassified_writes_by_default() {
    let mut engine = memory_engine(FencingMode::Required);
    // V-PG-10: even a key family no transaction writes today is refused, `charowner` included.
    for write in [
        cmd(&["SET", "realmd:charowner:x", "v"]),
        cmd(&["SADD", "realmd:chars:alice", "Iris"]),
        cmd(&["SET", "realmd:dirty", "1"]),
        cmd(&["SET", "realmd:entitlements:alice", "5"]),
        cmd(&["INCR", "realmd:charver:alice/Iris"]),
        cmd(&["SET", "realmd:soj:4", "x"]),
    ] {
        assert_eq!(
            engine.execute(&write),
            Err("fenced key requires a fence token"),
            "{write:?}"
        );
    }
    // A command the classifier does not know is never let through, whatever it names.
    assert_eq!(
        engine.execute(&cmd(&["DEL", "realmd:gs:a"])),
        Err("unclassified command refused under fencing")
    );
    // Reads and writes outside the fenced families are untouched.
    assert_eq!(
        engine.execute(&cmd(&["GET", "realmd:charowner:x"])),
        Ok(Reply::Nil)
    );
    assert_eq!(
        engine.execute(&cmd(&["GET", "realmd:char:a:b"])),
        Ok(Reply::Nil)
    );
    assert!(
        engine
            .execute(&cmd(&["RPUSH", "realmd:gsq:a", "x"]))
            .is_ok()
    );
    // Nothing the refused writes named was created.
    assert_eq!(
        engine.execute(&cmd(&["GET", "realmd:dirty"])),
        Ok(Reply::Nil)
    );
}

#[test]
fn a_token_opens_the_fence_for_its_own_transaction() {
    let mut engine = memory_engine(FencingMode::Required);
    let token = FenceToken::from_entitlements();
    let write = cmd(&["SET", "realmd:entitlements:alice", "5"]);
    assert!(engine.execute_fenced(&write, &token).is_ok());
    assert_eq!(
        engine.execute(&cmd(&["GET", "realmd:entitlements:alice"])),
        Ok(Reply::Bulk(b"5".to_vec()))
    );
    // The same write without the token is still refused afterwards.
    assert_eq!(
        engine.execute(&write),
        Err("fenced key requires a fence token")
    );
}

#[test]
fn the_classifier_knows_every_command_the_realm_runs() {
    let pair = |op: &str| {
        let mut command = cmd(&[op]);
        command.resize(15, Vec::new());
        command
    };
    for op in ["D2PAIR.SAVE1", "D2PAIR.SAVE2", "D2PAIR.SOJ1", "D2PAIR.SOJ2"] {
        assert_eq!(dispatch::access(&pair(op)), Access::Write, "{op}");
    }
    assert_eq!(dispatch::access(&cmd(&["D2PAIR.LOAD1"])), Access::Read);
    for op in ["GET", "MGET", "SISMEMBER", "SMEMBERS", "HGET", "HMGET"] {
        assert_eq!(dispatch::access(&cmd(&[op, "k"])), Access::Read, "{op}");
    }
    for op in [
        "SET", "INCR", "SADD", "SREM", "RPUSH", "LPOP", "LTRIM", "EXPIRE",
    ] {
        assert_eq!(dispatch::access(&cmd(&[op, "k"])), Access::Write, "{op}");
    }
    for op in ["DEL", "HSET", "FLUSHALL", "EVAL", ""] {
        assert_eq!(dispatch::access(&cmd(&[op])), Access::Unknown, "{op:?}");
    }
    assert_eq!(dispatch::access(&[]), Access::Unknown);
}

// ---- live PostgreSQL ------------------------------------------------------

/// A rig whose hub runs inside a real `Engine`, so the RESP surface and the link share one session.
struct EngineRig {
    engine: Arc<Mutex<Engine>>,
    handle: LinkHandle,
    _fixture: Fixture,
    clock: ManualClock,
    mirror: MemMirror,
    dir: tempfile::TempDir,
}

impl EngineRig {
    fn new() -> Self {
        let fixture = Fixture::new();
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(T0);
        let mirror = MemMirror::default();
        let mut engine =
            Engine::open(Backend::Postgres(fixture.config()), Namespace::Native34).unwrap();
        engine
            .start_link(settings(dir.path(), &mirror, &clock, None))
            .unwrap();
        assert_eq!(engine.fencing, FencingMode::Required);
        let engine = Arc::new(Mutex::new(engine));
        let handle = LinkHandle::Postgres(Arc::downgrade(&engine));
        Self {
            engine,
            handle,
            _fixture: fixture,
            clock,
            mirror,
            dir,
        }
    }

    fn run(&self, command: &[&str]) -> Result<Reply, &'static str> {
        self.engine.lock().unwrap().execute(&cmd(command))
    }
}

impl Rig for EngineRig {
    fn link<T>(&mut self, body: impl FnOnce(&mut Link<'_>) -> T) -> T {
        self.handle.with(|link| Ok(body(link))).unwrap()
    }

    fn clock(&self) -> ManualClock {
        self.clock.clone()
    }

    fn seed(&mut self, key: &[u8], value: Value) {
        let key = key.to_vec();
        let mut engine = self.engine.lock().unwrap();
        let Storage::Postgres(pg) = &mut engine.storage else {
            panic!("the engine runs on PostgreSQL");
        };
        pg.execute(&BTreeSet::from([&key]), |db| {
            db.insert(key.clone(), value);
            Ok(Reply::Ok)
        })
        .unwrap()
        .unwrap();
    }

    fn restart(&mut self, _restore: Option<i64>) -> io::Result<()> {
        Err(io::Error::other("the engine rig does not restart"))
    }

    fn back_up(&mut self) {
        unimplemented!("no restore scenario runs on the engine")
    }

    fn put_back(&mut self) {
        unimplemented!("no restore scenario runs on the engine")
    }

    fn mirror(&self) -> MemMirror {
        self.mirror.clone()
    }

    fn dir(&self) -> PathBuf {
        self.dir.path().to_owned()
    }

    fn live(&self) -> bool {
        true
    }
}

const FENCED: &str = "fenced key requires a fence token";

fn register(account: &str) -> Vec<Vec<u8>> {
    let mut command = vec![
        b"EVAL".to_vec(),
        include_bytes!("../../../realm/scripts/register.lua").to_vec(),
        b"2".to_vec(),
        format!("realmd:gateway:account:{account}").into_bytes(),
        format!("realmd:chars:{account}").into_bytes(),
    ];
    command.push(vec![1; 20]);
    command
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn the_resp_surface_is_fenced_and_the_gateway_fence_follows_the_leases() {
    let mut rig = EngineRig::new();
    // V-PG-10 on the live engine: direct writes of every fenced family are refused.
    assert_eq!(rig.run(&["SET", "realmd:charowner:x", "v"]), Err(FENCED));
    assert_eq!(
        rig.run(&["SADD", "realmd:chars:nobody", "Iris"]),
        Err(FENCED)
    );
    assert_eq!(rig.run(&["SET", "realmd:dirty", "1"]), Err(FENCED));
    assert_eq!(rig.run(&["GET", "realmd:charowner:x"]), Ok(Reply::Nil));
    // An account no lease covers registers through the gateway fence.
    let free = register("newbie");
    assert_eq!(rig.engine.lock().unwrap().execute(&free), Ok(Reply::Int(1)));
    // While a live lease covers `alice`, the same kind of gateway write is refused whole.
    let s = link_node(&mut rig, "a", 1, 1, 1);
    let g = open_game(&mut rig, &s, 1);
    let lease = seat(&mut rig, &s, g, "alice", "Iris", 1);
    let held = register("alice");
    let char_before = kv(&mut rig, "realmd:char:alice:Iris");
    assert_eq!(
        rig.engine.lock().unwrap().execute(&held),
        Err("character or stash held by a live lease")
    );
    assert_eq!(kv(&mut rig, "realmd:char:alice:Iris"), char_before);
    // The same fence token path serves T-SAVE: a save through the hub still works.
    let inc = meta(&mut rig).incarnation;
    let one = seat_save(&mut rig, &lease, 1, 9, true);
    let fin = group(g, 1, 1, ZERO_ID, 0xF0, inc, vec![one]);
    assert!(matches!(
        rig.link(|l| l.save(&s, &fin)).unwrap(),
        crate::native::link_pg::tx::save::SaveOutcome::Committed(_)
    ));
    // Released at once and without a hold, the account is open to the gateway again.
    assert_eq!(rig.engine.lock().unwrap().execute(&held), Ok(Reply::Int(0)));
}

fn raw(fixture: &Fixture) -> postgres::Client {
    let config = fixture.config();
    postgres::Config::new()
        .host(&config.host)
        .port(config.port)
        .user(&config.user)
        .dbname(&config.database)
        .connect(postgres::NoTls)
        .unwrap()
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn the_hub_session_lock_the_migration_and_the_version_gate() {
    let fixture = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let (clock, mirror) = (ManualClock::new(T0), MemMirror::default());
    let mut first = Pg::open(fixture.config(), Namespace::Native34).unwrap();
    first
        .start_link(settings(dir.path(), &mirror, &clock, None))
        .unwrap();
    // D7-A: one hub only: a second session cannot take `pg_try_advisory_lock('D2GW', 2)`.
    let other = tempfile::tempdir().unwrap();
    let mut second = Pg::open(fixture.config(), Namespace::Native34).unwrap();
    let error = second
        .start_link(settings(other.path(), &MemMirror::default(), &clock, None))
        .unwrap_err();
    assert!(error.to_string().contains("session lock"), "{error}");
    let mut admin = raw(&fixture);
    let incarnation: Vec<u8> = admin
        .query_one("SELECT incarnation FROM d2link.meta", &[])
        .unwrap()
        .get(0);
    // Closing the first session frees the lock; the migration is then idempotent.
    drop(first);
    second
        .start_link(settings(other.path(), &MemMirror::default(), &clock, None))
        .unwrap();
    let again: Vec<u8> = admin
        .query_one("SELECT incarnation FROM d2link.meta", &[])
        .unwrap()
        .get(0);
    assert_eq!(again, incarnation);
    let tables: i64 = admin
        .query_one(
            "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'd2link'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(
        tables as usize,
        crate::native::link_pg::schema::ddl()
            .matches("CREATE TABLE")
            .count()
    );
    // A newer schema than this gateway knows is refused, and nothing is changed.
    drop(second);
    admin
        .batch_execute("UPDATE d2link.meta SET version = 2")
        .unwrap();
    let mut third = Pg::open(fixture.config(), Namespace::Native34).unwrap();
    let error = third
        .start_link(settings(dir.path(), &MemMirror::default(), &clock, None))
        .unwrap_err();
    assert!(error.to_string().contains("newer"), "{error}");
    let version: i32 = admin
        .query_one("SELECT version FROM d2link.meta", &[])
        .unwrap()
        .get(0);
    assert_eq!(version, 2);
}

/// A database from before enrollments stopped expiring: the upgrade clears the expiry and loses nothing else.
#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn the_migration_clears_old_enrollment_expiries() {
    let fixture = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let (clock, mirror) = (ManualClock::new(T0), MemMirror::default());
    let open = || Pg::open(fixture.config(), Namespace::Native34).unwrap();
    let start = |pg: &mut Pg| {
        pg.start_link(settings(dir.path(), &mirror, &clock, None))
            .unwrap();
    };
    let mut pg = open();
    start(&mut pg);
    let spec = community_spec(0x31, 0x41, "us-east", "Community", "host");
    let enrolled = pg
        .with_link(|l| l.enroll_community_node(&spec))
        .unwrap();
    let before = pg.with_link(|l| l.node(&enrolled.node_id)).unwrap();
    drop(pg);
    let mut admin = raw(&fixture);
    let finite = |admin: &mut postgres::Client| -> i64 {
        admin
            .query_one(
                "SELECT count(*) FROM d2link.nodes WHERE expires_at IS NOT NULL",
                &[],
            )
            .unwrap()
            .get(0)
    };
    assert_eq!(finite(&mut admin), 0, "a new enrollment has no expiry");
    // As the old gateway left it, long past its expiry and without the new table.
    admin
        .batch_execute(
            "UPDATE d2link.nodes SET expires_at = '2023-11-15 22:13:20+00' WHERE tier = 2;
             DROP TABLE d2link.hosting_blocks",
        )
        .unwrap();
    clock.advance(secs(30 * 24 * 3600));
    for _ in 0..2 {
        let mut pg = open();
        start(&mut pg);
        assert_eq!(finite(&mut admin), 0);
        assert_eq!(pg.with_link(|l| l.node(&enrolled.node_id)).unwrap(), before);
        assert_eq!(pg.with_link(|l| l.certs()).unwrap().len(), 1);
    }
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn a_database_with_d2link_but_no_profile_is_refused() {
    let fixture = Fixture::new();
    raw(&fixture).batch_execute("CREATE SCHEMA d2link").unwrap();
    let error = Pg::open(fixture.config(), Namespace::Native34)
        .err()
        .expect("refused");
    assert!(error.to_string().contains("d2link"), "{error}");
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn link_mode_runs_on_the_legacy_profile() {
    let fixture = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let mut legacy = crate::native::open_link_admin(
        fixture.config(),
        Namespace::Legacy,
        settings(
            dir.path(),
            &MemMirror::default(),
            &ManualClock::new(T0),
            None,
        ),
    )
    .unwrap();
    assert!(legacy.with_link(|link| link.read(|_| Ok(()))).is_ok());
}

#[test]
fn a_memory_handle_runs_link_transactions_and_exposes_its_state() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new(T0);
    let mut backend = MemBackend {
        state: MemState::new(Namespace::Native34, [9; 16]),
    };
    let hub = Hub::start(
        &mut backend,
        settings(dir.path(), &MemMirror::default(), &clock, None),
    )
    .unwrap();
    let handle = LinkHandle::in_memory(hub, backend);
    assert!(handle.is_active());
    handle.with(|link| link.read(|_| Ok(()))).unwrap();
    let nodes = handle.with_mem(|_hub, backend| backend.state.nodes.len());
    assert_eq!(nodes, Some(0));
}

#[test]
fn a_handle_outside_link_mode_is_inactive_and_refuses_transactions() {
    let handle = LinkHandle::default();
    assert!(!handle.is_active());
    assert!(handle.with_mem(|_, _| ()).is_none());
    assert!(matches!(
        handle.with(|link| link.read(|_| Ok(()))),
        Err(TxError::Invalid(_))
    ));
}
