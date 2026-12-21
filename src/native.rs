//! Serialized realm store. Each request works on a private copy of its declared
//! keys. A durable transaction must finish before any of its effects are visible.

mod commands;
pub(crate) mod disk;
mod dispatch;
mod fence;
pub(crate) mod link_pg;
pub(crate) mod listener;
pub(crate) mod migrate;
mod pair;
pub(crate) mod pg;
mod resp;
mod roster;
pub(crate) mod sha256;
mod soj;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{Mutex, Weak},
    time::Instant,
};

use disk::Disk;
pub(crate) use fence::{FenceToken, FencingMode, GatewayFence};
pub(crate) use listener::StoreHandle;

pub(crate) type Bytes = Vec<u8>;
pub(crate) type Db = BTreeMap<Bytes, Value>;
pub(crate) type Expiry = BTreeMap<Bytes, Instant>;
type Result<T> = std::result::Result<T, &'static str>;

/// A save hit a revision or sale counter limit: retriable by the hub, never a verdict on the game.
pub(crate) fn counter_exhausted(error: &str) -> bool {
    [
        pair::REVISION_OVERFLOW,
        roster::REVISION_OVERFLOW,
        soj::SALE_EXHAUSTED,
    ]
    .contains(&error)
}

// The variant order is part of the on-disk format.
#[derive(Clone, Debug, PartialEq, Eq, bincode::Encode, bincode::Decode)]
pub(crate) enum Value {
    Blob(Bytes),
    Set(BTreeSet<Bytes>),
    List(VecDeque<Bytes>),
    Hash(BTreeMap<Bytes, Bytes>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Ok,
    Int(i64),
    Bulk(Bytes),
    Nil,
    Array(Vec<Reply>),
}

fn number(bytes: &[u8]) -> Result<i64> {
    const INVALID: &str = "invalid realm integer";
    if bytes.starts_with(b"+") || bytes.starts_with(b"-0") || (bytes.len() > 1 && bytes[0] == b'0')
    {
        return Err(INVALID);
    }
    std::str::from_utf8(bytes)
        .map_err(|_| INVALID)?
        .parse()
        .map_err(|_| INVALID)
}

fn blob<'a>(db: &'a Db, key: &[u8]) -> Result<Option<&'a [u8]>> {
    match db.get(key) {
        Some(Value::Blob(bytes)) => Ok(Some(bytes)),
        None => Ok(None),
        _ => Err("wrong realm value type"),
    }
}

fn members<'a>(db: &'a Db, key: &[u8]) -> Result<Option<&'a BTreeSet<Bytes>>> {
    match db.get(key) {
        Some(Value::Set(set)) => Ok(Some(set)),
        None => Ok(None),
        _ => Err("wrong realm value type"),
    }
}

fn index(db: &mut Db, key: &[u8], member: &[u8], add: bool) -> Result<bool> {
    if add {
        let Value::Set(set) = db
            .entry(key.to_vec())
            .or_insert_with(|| Value::Set(BTreeSet::new()))
        else {
            return Err("wrong realm value type");
        };
        return Ok(set.insert(member.to_vec()));
    }
    let Some(value) = db.get_mut(key) else {
        return Ok(false);
    };
    let Value::Set(set) = value else {
        return Err("wrong realm value type");
    };
    let removed = set.remove(member);
    if set.is_empty() {
        db.remove(key);
    }
    Ok(removed)
}

fn stash_key(key: &[u8]) -> bool {
    key.starts_with(b"realmd:stash:") || key.starts_with(b"realmd:stashver:")
}

// Only realm records survive a restart. New session and routing keys default
// to memory, including grants, host traffic and the gateway sequence.
fn persistent(key: &[u8]) -> bool {
    stash_key(key)
        || key == b"realmd:dirty"
        || key.starts_with(b"realmd:gateway:account:")
        || key.starts_with(b"realmd:chars:")
        || key.starts_with(b"realmd:charowner:")
        || key.starts_with(b"realmd:char:")
        || key.starts_with(b"realmd:charver:")
        || key.starts_with(b"realmd:entitlements:")
        || key.starts_with(b"realmd:soj:")
}

// This identity belongs to the whole database, outside the mutable realm keyspace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Namespace {
    Legacy,
    Native34,
}

impl Namespace {
    // The upper bound is exclusive, including in the roster snapshot script.
    pub(crate) const fn save_lengths(self) -> std::ops::Range<usize> {
        match self {
            Self::Legacy => 0x30..0x4000,
            Self::Native34 => 1..1_048_576,
        }
    }

    fn marker(self) -> &'static [u8] {
        match self {
            Self::Legacy => b"legacy",
            Self::Native34 => b"native34",
        }
    }

    fn verify(self, marker: &[u8]) -> io::Result<()> {
        if marker != self.marker() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown or mismatched realm profile, use a dedicated database for each profile",
            ));
        }
        Ok(())
    }

    fn check_unmarked(self, nonempty: bool) -> io::Result<()> {
        if nonempty && self != Self::Legacy {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unmarked nonempty realm belongs to Legacy, Native34 requires a dedicated database",
            ));
        }
        Ok(())
    }
}

pub(crate) enum Backend {
    Local(PathBuf),
    Postgres(pg::Config),
}

pub(crate) fn start(
    address: SocketAddr,
    backend: Backend,
    namespace: Namespace,
    expected_save_version: u32,
) -> io::Result<listener::Service> {
    listener::Service::start(
        address,
        Engine::open_with_save_version(backend, namespace, expected_save_version)?,
    )
}

/// Start the store in `d2link` mode: hub lock, migration, journal recovery and the RESP fence.
pub(crate) fn start_link(
    config: pg::Config,
    namespace: Namespace,
    expected_save_version: u32,
    settings: link_pg::hub::Settings,
) -> io::Result<listener::Service> {
    let mut engine =
        Engine::open_with_save_version(Backend::Postgres(config), namespace, expected_save_version)?;
    engine.start_link(settings)?;
    Ok(listener::Service::start_in_process(engine))
}

/// Open the realm database for an offline admin command: takes the hub session lock like `start_link`.
// Called by the admin CLI lane.
#[allow(dead_code)]
pub(crate) fn open_link_admin(
    config: pg::Config,
    namespace: Namespace,
    settings: link_pg::hub::Settings,
) -> io::Result<pg::Pg> {
    let mut pg = pg::Pg::open(config, namespace)?;
    pg.start_link(settings)?;
    Ok(pg)
}

#[cfg(test)]
pub(crate) fn test_service() -> listener::Service {
    test_service_for(Namespace::Legacy)
}

#[cfg(test)]
pub(crate) fn test_service_for(namespace: Namespace) -> listener::Service {
    let engine = Engine::new(Storage::Memory(Db::new()), namespace);
    listener::Service::start(([127, 0, 0, 1], 0).into(), engine).unwrap()
}

#[cfg(test)]
pub(crate) fn test_in_process_service(namespace: Namespace) -> listener::Service {
    let engine = Engine::new(Storage::Memory(Db::new()), namespace);
    listener::Service::start_in_process(engine)
}

const FAILED: &str = "native store persistence failed";

// The listener owns the connection and its session locks. A surviving claim
// handle must neither keep that session alive nor silently open a new one.
#[derive(Clone, Default)]
pub(crate) struct Claims(Option<Weak<Mutex<Engine>>>);

impl Claims {
    pub(crate) fn try_claim(&self, account: &str) -> io::Result<bool> {
        self.with_session(true, |pg| pg.try_claim(account))
    }

    pub(crate) fn release(&self, account: &str) -> io::Result<()> {
        self.with_session((), |pg| pg.release(account))
    }

    fn with_session<T>(
        &self,
        local: T,
        op: impl FnOnce(&mut pg::Pg) -> io::Result<T>,
    ) -> io::Result<T> {
        let Some(engine) = &self.0 else {
            return Ok(local);
        };
        let engine = engine.upgrade().ok_or_else(|| io::Error::other(FAILED))?;
        let mut engine = engine.lock().map_err(|_| io::Error::other(FAILED))?;
        if engine.failed {
            return Err(io::Error::other(FAILED));
        }
        let Storage::Postgres(pg) = &mut engine.storage else {
            return Err(io::Error::other(FAILED));
        };
        let result = op(pg);
        if result.is_err() {
            engine.failed = true;
        }
        result
    }
}

/// An in-memory `d2link` store with its hub, for deterministic tests with virtual clocks.
#[cfg(test)]
pub(crate) struct MemLink {
    pub hub: link_pg::hub::Hub,
    pub backend: link_pg::MemBackend,
}

/// The seam the link hub uses to run `d2link` transactions: the store's PostgreSQL session, or memory in tests.
#[derive(Clone, Default)]
#[allow(dead_code)]
pub(crate) enum LinkHandle {
    /// Not in link mode.
    #[default]
    None,
    Postgres(Weak<Mutex<Engine>>),
    #[cfg(test)]
    Memory(std::sync::Arc<Mutex<MemLink>>),
}

impl LinkHandle {
    #[allow(dead_code)] // called by the node and admin lanes
    pub(crate) fn is_active(&self) -> bool {
        match self {
            Self::None => false,
            Self::Postgres(engine) => engine.strong_count() > 0,
            #[cfg(test)]
            Self::Memory(_) => true,
        }
    }

    #[cfg(test)]
    pub(crate) fn in_memory(hub: link_pg::hub::Hub, backend: link_pg::MemBackend) -> Self {
        Self::Memory(std::sync::Arc::new(Mutex::new(MemLink { hub, backend })))
    }

    /// Inspect or drive the in-memory hub and backend; `None` when this is not a memory handle.
    #[cfg(test)]
    pub(crate) fn with_mem<T>(
        &self,
        f: impl FnOnce(&mut link_pg::hub::Hub, &mut link_pg::MemBackend) -> T,
    ) -> Option<T> {
        let Self::Memory(mem) = self else {
            return None;
        };
        let mut mem = mem
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let MemLink { hub, backend } = &mut *mem;
        Some(f(hub, backend))
    }

    #[allow(dead_code)] // called by the link hub lane
    pub(crate) fn with<T>(
        &self,
        body: impl FnOnce(&mut link_pg::link::Link<'_>) -> link_pg::TxResult<T>,
    ) -> link_pg::TxResult<T> {
        use link_pg::TxError;
        let store = || TxError::Store(io::Error::other(FAILED));
        let engine = match self {
            Self::None => return Err(TxError::Invalid("link mode is not running")),
            #[cfg(test)]
            Self::Memory(mem) => {
                let mut mem = mem.lock().map_err(|_| store())?;
                let MemLink { hub, backend } = &mut *mem;
                return body(&mut link_pg::link::Link { hub, backend });
            }
            Self::Postgres(engine) => engine.upgrade().ok_or_else(store)?,
        };
        let mut engine = engine.lock().map_err(|_| store())?;
        if engine.failed {
            return Err(store());
        }
        let Storage::Postgres(pg) = &mut engine.storage else {
            return Err(store());
        };
        let result = pg.with_link(body);
        // The durable outcome of a failed commit is unknown: stop serving.
        if matches!(result, Err(TxError::Store(_))) {
            engine.failed = true;
        }
        result
    }
}

enum Storage {
    Local {
        disk: Disk,
        records: Db,
    },
    Postgres(Box<pg::Pg>),
    #[cfg(test)]
    Memory(Db),
}

impl Storage {
    // Both backends give the operation a private snapshot of just its declared
    // persistent keys. Only the single-owner redb backend caches these records.
    #[cfg(test)]
    fn execute(
        &mut self,
        keys: &BTreeSet<&Bytes>,
        op: impl FnOnce(&mut Db) -> Result<Reply>,
    ) -> io::Result<Result<Reply>> {
        self.execute_guarded(keys, None, op)
    }

    // A gateway-class write on PostgreSQL checks its lease scopes in the same transaction.
    fn execute_guarded(
        &mut self,
        keys: &BTreeSet<&Bytes>,
        scopes: Option<&fence::GatewayScopes>,
        op: impl FnOnce(&mut Db) -> Result<Reply>,
    ) -> io::Result<Result<Reply>> {
        if keys.is_empty() {
            return Ok(op(&mut Db::new()));
        }
        let (records, disk) = match self {
            Self::Postgres(pg) => {
                return match scopes {
                    Some(scopes) => pg.execute_gateway(keys, scopes, op),
                    None => pg.execute(keys, op),
                };
            }
            _ if scopes.is_some() => return Ok(Err("gateway fence needs the PostgreSQL store")),
            Self::Local { disk, records } => (records, Some(disk)),
            #[cfg(test)]
            Self::Memory(records) => (records, None),
        };
        let mut staged = Db::new();
        for &key in keys {
            if let Some(value) = records.get(key) {
                staged.insert(key.clone(), value.clone());
            }
        }
        let reply = match op(&mut staged) {
            Ok(reply) => reply,
            Err(error) => return Ok(Err(error)),
        };
        let removed: Vec<_> = keys
            .iter()
            .copied()
            .filter(|&key| records.contains_key(key) && !staged.contains_key(key))
            .cloned()
            .collect();
        staged.retain(|key, value| keys.contains(key) && records.get(key) != Some(value));
        if let Some(disk) = disk
            && (!staged.is_empty() || !removed.is_empty())
        {
            disk.commit(&staged, &removed)?;
        }
        records.extend(staged);
        for key in removed {
            records.remove(&key);
        }
        Ok(Ok(reply))
    }
}

pub(crate) struct Engine {
    namespace: Namespace,
    expected_save_version: u32,
    fencing: FencingMode,
    storage: Storage,
    temporary: Db,
    expiry: Expiry,
    // Reclaim abandoned queues and replies even when their keys are never read again.
    deadlines: BTreeSet<(Instant, Bytes)>,
    failed: bool,
}

impl Engine {
    #[cfg(test)]
    fn open(backend: Backend, namespace: Namespace) -> io::Result<Self> {
        Self::open_with_save_version(backend, namespace, d2_save::d2r::DEFAULT_VERSION)
    }

    fn open_with_save_version(
        backend: Backend,
        namespace: Namespace,
        expected_save_version: u32,
    ) -> io::Result<Self> {
        let storage = match backend {
            Backend::Local(path) => {
                let (disk, records) = Disk::open(&path, namespace)?;
                Storage::Local { disk, records }
            }
            Backend::Postgres(config) => Storage::Postgres(Box::new(
                pg::Pg::open_with_save_version(config, namespace, expected_save_version)?,
            )),
        };
        Ok(Self::new_with_save_version(
            storage,
            namespace,
            expected_save_version,
        ))
    }

    #[cfg(test)]
    fn memory() -> Self {
        Self::new(Storage::Memory(Db::new()), Namespace::Legacy)
    }

    #[cfg(test)]
    fn new(storage: Storage, namespace: Namespace) -> Self {
        Self::new_with_save_version(storage, namespace, d2_save::d2r::DEFAULT_VERSION)
    }

    fn new_with_save_version(
        storage: Storage,
        namespace: Namespace,
        expected_save_version: u32,
    ) -> Self {
        Self {
            namespace,
            expected_save_version,
            fencing: FencingMode::Off,
            storage,
            temporary: Db::new(),
            expiry: Expiry::new(),
            deadlines: BTreeSet::new(),
            failed: false,
        }
    }

    fn expire(&mut self, now: Instant) {
        while self
            .deadlines
            .first()
            .is_some_and(|(deadline, _)| *deadline <= now)
        {
            let (_, key) = self.deadlines.pop_first().unwrap();
            self.expiry.remove(&key);
            self.temporary.remove(&key);
        }
    }

    /// Start `d2link` mode on the PostgreSQL session. Fencing becomes `Required`.
    fn start_link(&mut self, settings: link_pg::hub::Settings) -> io::Result<()> {
        let Storage::Postgres(pg) = &mut self.storage else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "link mode requires the PostgreSQL backend",
            ));
        };
        pg.start_link(settings)?;
        self.fencing = FencingMode::Required;
        Ok(())
    }

    fn execute(&mut self, cmd: &[Bytes]) -> Result<Reply> {
        self.run(cmd, None)
    }

    /// A request from an authorized fencing path carries its token.
    #[allow(dead_code)] // called by the link hub lane
    fn execute_fenced(&mut self, cmd: &[Bytes], token: &FenceToken) -> Result<Reply> {
        self.run(cmd, Some(token))
    }

    fn run(&mut self, cmd: &[Bytes], token: Option<&FenceToken>) -> Result<Reply> {
        if self.failed {
            return Err(FAILED);
        }
        let keys = dispatch::keys(cmd, self.namespace)?;
        if keys
            .clone()
            .any(|key| !(key.starts_with(b"realmd:") || key.starts_with(b"gs-endpoint:")))
        {
            return Err("key outside realm namespace");
        }
        let eval_args = dispatch::eval_args(cmd)?;
        let admission = fence::admit(
            self.fencing,
            token,
            dispatch::access(cmd),
            keys.clone(),
            eval_args,
        )?;
        let scopes = match &admission {
            fence::Admission::Gateway(scopes) => Some(scopes),
            fence::Admission::Open => None,
        };
        self.expire(Instant::now());
        let (durable, temporary): (BTreeSet<_>, BTreeSet<_>) =
            keys.partition(|key| persistent(key));
        let mut pending = Db::new();
        let mut expiry = Expiry::new();
        let result = self.storage.execute_guarded(&durable, scopes, |staged| {
            for &key in &temporary {
                if let Some(value) = self.temporary.get(key) {
                    staged.insert(key.clone(), value.clone());
                }
                if let Some(&deadline) = self.expiry.get(key) {
                    expiry.insert(key.clone(), deadline);
                }
            }
            let reply = dispatch::apply(
                staged,
                &mut expiry,
                cmd,
                self.namespace,
                self.expected_save_version,
            )?;
            if expiry.keys().any(|key| persistent(key)) {
                return Err("persistent realm key cannot expire");
            }
            // Return only durable rows to the backend. Keep volatile changes
            // private until the transaction has actually committed.
            for &key in &temporary {
                if let Some((key, value)) = staged.remove_entry(key) {
                    pending.insert(key, value);
                }
            }
            Ok(reply)
        });
        let reply = result.map_err(|_| {
            // The durable outcome or session ownership is now uncertain.
            self.failed = true;
            FAILED
        })??;
        for key in temporary {
            if let Some((key, value)) = pending.remove_entry(key) {
                self.temporary.insert(key, value);
            } else {
                self.temporary.remove(key);
            }
            if self.expiry.get(key) != expiry.get(key) {
                if let Some(old) = self.expiry.remove(key) {
                    self.deadlines.remove(&(old, key.clone()));
                }
                if let Some(new) = expiry.remove(key) {
                    self.expiry.insert(key.clone(), new);
                    self.deadlines.insert((new, key.clone()));
                }
            }
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &[u8] = b"realmd:gs:a";
    const QUEUE: &[u8] = b"realmd:gsq:a";
    const REPLY: &[u8] = b"realmd:gsreply:1";
    const GRANTS: &[u8] = b"realmd:gateway:grants";

    fn run(engine: &mut Engine, args: &[&[u8]]) -> Result<Reply> {
        engine.execute(&args.iter().map(|arg| arg.to_vec()).collect::<Vec<_>>())
    }

    fn enqueue(engine: &mut Engine, index: &[u8], grant: &[u8]) -> Result<Reply> {
        run(
            engine,
            &[
                b"EVAL",
                include_bytes!("realm/scripts/enqueue.lua"),
                b"4",
                HOST,
                QUEUE,
                REPLY,
                index,
                b"alive",
                b"packet",
                b"30000",
                grant,
            ],
        )
    }

    #[test]
    fn canonical_signed_integers_only() {
        for n in [i64::MIN, -1, 0, 1, i64::MAX] {
            assert_eq!(number(n.to_string().as_bytes()), Ok(n));
        }
        for invalid in [
            b"".as_slice(),
            b"-",
            b"+1",
            b"-0",
            b"00",
            b"01",
            b"-01",
            b" 1",
            b"1\n",
            b"1\xff",
            b"9223372036854775808",
            b"-9223372036854775809",
        ] {
            assert!(number(invalid).is_err());
        }
    }

    #[test]
    fn namespace_checks_cover_all_keys_but_leave_payloads_binary() {
        let mut engine = Engine::memory();
        let data = b"realmd:char:user:name";
        let bytes = &b"\0\xff\r\n".repeat(12);
        assert_eq!(run(&mut engine, &[b"SET", data, bytes]), Ok(Reply::Ok));
        assert!(run(&mut engine, &[b"MGET", data, b"realmdX"]).is_err());
        assert!(
            run(
                &mut engine,
                &[
                    b"EVAL",
                    include_bytes!("realm/scripts/register.lua"),
                    b"2",
                    b"realmd:gateway:account:user",
                    b"foreign",
                    bytes
                ]
            )
            .is_err()
        );
        assert!(run(&mut engine, &[b"SET", data, b"new", b"PX", b"30000"]).is_err());
        assert_eq!(
            run(&mut engine, &[b"GET", b"realmd:gateway:account:user"]),
            Ok(Reply::Nil)
        );
        assert!(engine.expiry.is_empty());
        assert_eq!(
            run(&mut engine, &[b"GET", data]),
            Ok(Reply::Bulk(bytes.to_vec()))
        );
    }

    #[test]
    fn malformed_stored_images_are_hidden_from_host_loads() {
        let data = b"realmd:char:alice:Hero";
        let revision = b"realmd:charver:alice/Hero";
        for (namespace, len) in [
            (Namespace::Legacy, 47),
            (Namespace::Legacy, 16_384),
            (Namespace::Native34, 0),
            (Namespace::Native34, 1_048_576),
        ] {
            let records = Db::from([(data.to_vec(), Value::Blob(vec![0; len]))]);
            let mut engine = Engine::new(Storage::Memory(records), namespace);
            assert_eq!(run(&mut engine, &[b"GET", data]), Ok(Reply::Nil));
            assert_eq!(
                run(&mut engine, &[b"MGET", revision, data]),
                Ok(Reply::Array(vec![Reply::Nil, Reply::Nil]))
            );
        }
    }

    #[test]
    fn failed_script_discards_earlier_writes() {
        let mut engine = Engine::memory();
        let revision = b"realmd:charver:user/name";
        // Aliasing an initially missing roster with the revision causes SADD
        // to fail only after the transaction has written the new revision.
        assert!(
            run(
                &mut engine,
                &[
                    b"EVAL",
                    include_bytes!("realm/scripts/change.lua"),
                    b"5",
                    revision,
                    b"realmd:char:user:name",
                    REPLY,
                    revision,
                    b"realmd:dirty",
                    b"user/name",
                    b"name",
                    b"10",
                    &[0xff; 48],
                ]
            )
            .is_err()
        );
        assert!(engine.temporary.is_empty());
        assert_eq!(
            run(&mut engine, &[b"MGET", revision, b"realmd:char:user:name"]),
            Ok(Reply::Array(vec![Reply::Nil, Reply::Nil]))
        );
    }

    #[test]
    fn deadlines_are_replaced_cancelled_and_reclaimed_without_sleeping() {
        let mut engine = Engine::memory();
        run(&mut engine, &[b"SET", HOST, b"alive", b"PX", b"90000"]).unwrap();
        let first = engine.expiry[HOST];
        run(&mut engine, &[b"SET", HOST, b"alive", b"PX", b"180000"]).unwrap();
        assert_eq!(engine.deadlines.len(), 1);
        engine.expire(first);
        assert!(engine.temporary.contains_key(HOST));
        run(&mut engine, &[b"SET", HOST, b"alive"]).unwrap();
        assert!(engine.deadlines.is_empty());
        assert!(engine.expiry.is_empty());
        run(&mut engine, &[b"SET", REPLY, b"old", b"PX", b"30000"]).unwrap();
        let deadline = engine.expiry[REPLY];
        engine.expire(deadline);
        assert_eq!(run(&mut engine, &[b"GET", REPLY]), Ok(Reply::Nil));
        assert!(engine.temporary.contains_key(HOST));
        assert!(engine.expiry.is_empty());
    }

    #[test]
    fn native_stash_records_survive_reopen_and_reject_generic_mutations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let image = b"realmd:stash:a:0".to_vec();
        let version = b"realmd:stashver:a:0".to_vec();
        let mut engine = Engine::open(Backend::Local(path.clone()), Namespace::Native34).unwrap();
        let keys = BTreeSet::from([&image, &version]);
        assert!(keys.iter().all(|key| persistent(key)));
        let expected = Db::from([
            (image.clone(), Value::Blob(vec![5; 1_048_575])),
            (version.clone(), Value::Blob(b"1".to_vec())),
        ]);
        engine
            .storage
            .execute(&keys, |db| {
                db.extend(expected.clone());
                Ok(Reply::Ok)
            })
            .unwrap()
            .unwrap();
        drop(engine);
        let mut engine = Engine::open(Backend::Local(path.clone()), Namespace::Native34).unwrap();
        for key in keys {
            assert!(run(&mut engine, &[b"SET", key, b"2"]).is_err());
            assert!(run(&mut engine, &[b"INCR", key]).is_err());
            assert!(
                run(
                    &mut engine,
                    &[
                        b"EVAL",
                        include_bytes!("realm/scripts/register.lua"),
                        b"2",
                        key,
                        b"realmd:chars:a",
                        &[0; 20]
                    ]
                )
                .is_err()
            );
            assert_eq!(
                run(&mut engine, &[b"GET", key]),
                Ok(Reply::Bulk(blob(&expected, key).unwrap().unwrap().to_vec()))
            );
            assert!(run(&mut Engine::memory(), &[b"GET", key]).is_err());
        }
        drop(engine);
        assert_eq!(Disk::open(&path, Namespace::Native34).unwrap().1, expected);
    }

    #[test]
    fn reads_no_ops_and_unrelated_writes_do_not_flush_unchanged_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let mut engine = Engine::open(Backend::Local(path.clone()), Namespace::Legacy).unwrap();
        // Seed an in-memory sentinel so even an identical rewrite is observable on disk.
        let key = b"realmd:charowner:sentinel";
        let Storage::Local { records, .. } = &mut engine.storage else {
            unreachable!();
        };
        records.insert(key.to_vec(), Value::Blob(b"value".to_vec()));
        assert_eq!(
            run(&mut engine, &[b"GET", key]),
            Ok(Reply::Bulk(b"value".to_vec()))
        );
        assert_eq!(run(&mut engine, &[b"SET", key, b"value"]), Ok(Reply::Ok));
        let rev = b"realmd:charver:user/name";
        assert_eq!(run(&mut engine, &[b"INCR", rev]), Ok(Reply::Int(1)));
        drop(engine);
        assert_eq!(
            Disk::open(&path, Namespace::Legacy).unwrap().1,
            Db::from([(rev.to_vec(), Value::Blob(b"1".to_vec()))])
        );
    }

    #[test]
    fn start_checks_the_profile_before_binding_the_listener() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        drop(Engine::open(Backend::Local(path.clone()), Namespace::Native34).unwrap());
        let invalid_address = ([0, 0, 0, 0], 0).into();
        let Err(error) = start(
            invalid_address,
            Backend::Local(path.clone()),
            Namespace::Legacy,
            d2_save::d2r::DEFAULT_VERSION,
        ) else {
            panic!("unexpected listener");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        drop(Engine::open(Backend::Local(path), Namespace::Native34).unwrap());
    }

    #[test]
    fn restart_drops_grants_counter_and_host_traffic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let mut engine = Engine::open(Backend::Local(path.clone()), Namespace::Legacy).unwrap();
        let seq = b"realmd:gateway:seq";
        assert_eq!(run(&mut engine, &[b"INCR", seq]), Ok(Reply::Int(1)));
        run(&mut engine, &[b"SADD", b"realmd:gs", b"a"]).unwrap();
        run(&mut engine, &[b"SET", HOST, b"alive", b"PX", b"90000"]).unwrap();
        assert_eq!(enqueue(&mut engine, GRANTS, b"seat"), Ok(Reply::Int(1)));
        run(&mut engine, &[b"SET", REPLY, b"reply", b"PX", b"30000"]).unwrap();
        run(&mut engine, &[b"RPUSH", b"realmd:gsev", b"event"]).unwrap();
        assert_eq!(engine.temporary.len(), 7);
        assert_eq!(
            run(&mut engine, &[b"SISMEMBER", GRANTS, b"seat"]),
            Ok(Reply::Int(1))
        );
        drop(engine);

        let mut engine = Engine::open(Backend::Local(path), Namespace::Legacy).unwrap();
        assert!(engine.temporary.is_empty());
        assert!(engine.expiry.is_empty());
        assert_eq!(run(&mut engine, &[b"INCR", seq]), Ok(Reply::Int(1)));
        assert_eq!(
            run(&mut engine, &[b"SREM", GRANTS, b"seat"]),
            Ok(Reply::Int(0))
        );
        assert_eq!(run(&mut engine, &[b"LPOP", QUEUE]), Ok(Reply::Nil));
    }

    #[test]
    fn mixed_commit_publishes_queue_and_only_persists_the_durable_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let mut engine = Engine::open(Backend::Local(path.clone()), Namespace::Legacy).unwrap();
        run(&mut engine, &[b"SET", HOST, b"alive", b"PX", b"90000"]).unwrap();
        // Substitute a persistent index for the grant set to exercise both
        // sides of a single transaction through the ordinary dispatch path.
        let dirty = b"realmd:dirty";
        assert_eq!(
            enqueue(&mut engine, dirty, b"alice/Hero"),
            Ok(Reply::Int(1))
        );
        assert!(engine.expiry.contains_key(QUEUE));
        assert_eq!(
            run(&mut engine, &[b"LPOP", QUEUE]),
            Ok(Reply::Bulk(b"packet".to_vec()))
        );
        assert!(!engine.expiry.contains_key(QUEUE));
        drop(engine);
        assert_eq!(
            Disk::open(&path, Namespace::Legacy).unwrap().1,
            Db::from([(dirty.to_vec(), Value::Set([b"alice/Hero".to_vec()].into()))])
        );
    }

    #[test]
    fn failed_mixed_commit_never_queues_a_game_and_disables_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let mut engine = Engine::open(Backend::Local(path.clone()), Namespace::Legacy).unwrap();
        run(&mut engine, &[b"SET", HOST, b"alive", b"PX", b"90000"]).unwrap();
        // Exercise the real disk encoder's size limit, bypassing RESP framing.
        assert_eq!(
            enqueue(&mut engine, b"realmd:dirty", &vec![0; 16 * 1024 * 1024]),
            Err(FAILED)
        );
        assert!(!engine.temporary.contains_key(QUEUE));
        assert!(!engine.expiry.contains_key(QUEUE));
        assert_eq!(engine.deadlines.len(), 1);
        assert_eq!(run(&mut engine, &[b"GET", HOST]), Err(FAILED));
        assert_eq!(run(&mut engine, &[b"GET", b"realmd:dirty"]), Err(FAILED));
        drop(engine);
        assert!(Disk::open(&path, Namespace::Legacy).unwrap().1.is_empty());
    }

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn postgres_mixed_failure_latches_commands_and_claims_on_the_same_session() {
        let fixture = pg::Fixture::new();
        let service = start(
            ([127, 0, 0, 1], 0).into(),
            Backend::Postgres(fixture.config()),
            Namespace::Legacy,
            d2_save::d2r::DEFAULT_VERSION,
        )
        .unwrap();
        let claims = service.claims();
        let engine = claims.0.as_ref().unwrap().upgrade().unwrap();
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).unwrap();
        let account = format!("mixed{:016x}", u64::from_be_bytes(nonce));
        let index = format!("realmd:chars:{account}");
        // A rejected command rolls back without invalidating the session.
        {
            let mut store = engine.lock().unwrap();
            assert_eq!(
                run(
                    &mut store,
                    &[b"SET", index.as_bytes(), b"x", b"PX", b"30000"]
                ),
                Err("persistent realm key cannot expire")
            );
            assert_eq!(run(&mut store, &[b"GET", index.as_bytes()]), Ok(Reply::Nil));
        }
        assert!(claims.try_claim(&account).unwrap());
        {
            let mut store = engine.lock().unwrap();
            run(&mut store, &[b"SET", HOST, b"alive", b"PX", b"90000"]).unwrap();
            assert_eq!(
                enqueue(&mut store, index.as_bytes(), &vec![0; 16 * 1024 * 1024]),
                Err(FAILED)
            );
            assert!(!store.temporary.contains_key(QUEUE));
            assert!(!store.expiry.contains_key(QUEUE));
            assert_eq!(run(&mut store, &[b"GET", HOST]), Err(FAILED));
        }
        assert!(claims.clone().try_claim(&account).is_err());
        assert!(claims.release(&account).is_err());
        drop(engine);
        drop(service);
        assert!(claims.try_claim(&account).is_err());
    }

    #[test]
    fn fenced_gateway_scripts_with_foreign_keys_are_refused_before_any_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine =
            Engine::open(Backend::Local(dir.path().join("store")), Namespace::Legacy).unwrap();
        run(&mut engine, &[b"SET", b"realmd:entitlements:alice", b"7"]).unwrap();
        engine.fencing = FencingMode::Required;
        let register = include_bytes!("realm/scripts/register.lua").as_slice();
        let change = include_bytes!("realm/scripts/change.lua").as_slice();
        let refused = "malformed gateway keys refused under fencing";
        // The fenced entitlements record, or another account's keys, in any slot of either script.
        for keys in [
            [
                b"realmd:entitlements:alice".as_slice(),
                b"realmd:chars:alice",
            ],
            [
                b"realmd:gateway:account:alice",
                b"realmd:entitlements:alice",
            ],
            [b"realmd:gateway:account:bob", b"realmd:chars:alice"],
        ] {
            let cmd = [
                b"EVAL".as_slice(),
                register,
                b"2",
                keys[0],
                keys[1],
                b"verifier",
            ];
            assert_eq!(run(&mut engine, &cmd), Err(refused), "{keys:?}");
        }
        let valid = [
            b"realmd:charver:alice/Hero".as_slice(),
            b"realmd:char:alice:Hero",
            b"realmd:charowner:hero",
            b"realmd:chars:alice",
            b"realmd:dirty",
        ];
        for slot in 0..valid.len() {
            let mut keys = valid;
            keys[slot] = b"realmd:entitlements:alice";
            let mut cmd = vec![b"EVAL".as_slice(), change, b"5"];
            cmd.extend(keys);
            cmd.extend([b"alice/Hero".as_slice(), b"Hero", b"10", b"image"]);
            assert_eq!(run(&mut engine, &cmd), Err(refused), "slot {slot}");
        }
        // Canonical keys for a free character must not smuggle another character's member or name in ARGV.
        for bad_args in [
            [b"bob/Leased".as_slice(), b"Hero", b"10", b"image"],
            [b"alice/Hero".as_slice(), b"Leased", b"10", b"image"],
        ] {
            let mut cmd = vec![b"EVAL".as_slice(), change, b"5"];
            cmd.extend(valid);
            cmd.extend(bad_args);
            assert_eq!(run(&mut engine, &cmd), Err(refused));
        }
        // A well-formed change request passes validation and then needs the PostgreSQL store's lease check.
        let mut ok_change = vec![b"EVAL".as_slice(), change, b"5"];
        ok_change.extend(valid);
        ok_change.extend([b"alice/Hero".as_slice(), b"Hero", b"10", b"image"]);
        assert_eq!(
            run(&mut engine, &ok_change),
            Err("gateway fence needs the PostgreSQL store")
        );
        // A well-formed request passes validation and then needs the PostgreSQL store's lease check.
        let cmd = [
            b"EVAL".as_slice(),
            register,
            b"2",
            b"realmd:gateway:account:alice",
            b"realmd:chars:alice",
            b"verifier",
        ];
        assert_eq!(
            run(&mut engine, &cmd),
            Err("gateway fence needs the PostgreSQL store")
        );
        engine.fencing = FencingMode::Off;
        assert_eq!(
            run(&mut engine, &[b"GET", b"realmd:entitlements:alice"]),
            Ok(Reply::Bulk(b"7".to_vec()))
        );
    }

    #[test]
    fn counter_limits_are_told_apart_from_other_realm_failures() {
        for error in [
            super::pair::REVISION_OVERFLOW,
            super::roster::REVISION_OVERFLOW,
            super::soj::SALE_EXHAUSTED,
        ] {
            assert!(counter_exhausted(error), "{error}");
        }
        assert!(!counter_exhausted("invalid character save length"));
        assert!(!counter_exhausted("integer overflow"));
    }

    #[test]
    fn restart_preserves_account_ownership_roster_and_dirty_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let mut engine = Engine::open(Backend::Local(path.clone()), Namespace::Legacy).unwrap();
        let account = b"realmd:gateway:account:alice";
        let owner = b"realmd:charowner:hero";
        let roster = b"realmd:chars:alice";
        let dirty = b"realmd:dirty";
        run(&mut engine, &[b"SET", account, b"verifier"]).unwrap();
        run(&mut engine, &[b"SET", owner, b"alice/Hero"]).unwrap();
        run(&mut engine, &[b"SADD", roster, b"Hero"]).unwrap();
        run(&mut engine, &[b"SADD", dirty, b"alice/Hero"]).unwrap();
        drop(engine);
        let mut engine = Engine::open(Backend::Local(path), Namespace::Legacy).unwrap();
        assert_eq!(
            run(&mut engine, &[b"MGET", account, owner]),
            Ok(Reply::Array(vec![
                Reply::Bulk(b"verifier".to_vec()),
                Reply::Bulk(b"alice/Hero".to_vec()),
            ]))
        );
        assert_eq!(
            run(&mut engine, &[b"SISMEMBER", roster, b"Hero"]),
            Ok(Reply::Int(1))
        );
        assert_eq!(
            run(&mut engine, &[b"SISMEMBER", dirty, b"alice/Hero"]),
            Ok(Reply::Int(1))
        );
    }

    #[test]
    fn sale_and_character_commit_together_and_retry_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("realm.redb");
        let mut engine = Engine::open(Backend::Local(path.clone()), Namespace::Legacy).unwrap();
        let image = b"realmd:char:alice:Hero";
        let rev = b"realmd:charver:alice/Hero";
        let ledger = b"realmd:soj:6";
        let before = &b"before\0\r\n".repeat(6);
        let after = &b"after\xff".repeat(8);
        let request: &[&[u8]] = &[
            b"EVAL",
            super::dispatch::SAVE_SALE.as_slice(),
            b"5",
            image,
            rev,
            b"realmd:chars:alice",
            b"realmd:dirty",
            ledger,
            b"0",
            b"Hero",
            b"alice/Hero",
            after,
            before,
            b"1",
            b"id:00000000000000000000000000000001",
            b"1",
            b"1",
        ];
        assert_eq!(run(&mut engine, request), Ok(Reply::Nil));
        assert_eq!(
            run(&mut engine, &[b"HGET", ledger, b"head"]),
            Ok(Reply::Nil)
        );
        run(&mut engine, &[b"SET", image, before]).unwrap();
        assert_eq!(run(&mut engine, request), Ok(Reply::Bulk(b"1".to_vec())));
        drop(engine);

        let mut engine = Engine::open(Backend::Local(path), Namespace::Legacy).unwrap();
        assert_eq!(run(&mut engine, request), Ok(Reply::Bulk(b"1".to_vec())));
        assert_eq!(
            run(&mut engine, &[b"HGET", ledger, b"head"]),
            Ok(Reply::Bulk(b"1:1".to_vec()))
        );
        assert_eq!(
            run(&mut engine, &[b"HMGET", ledger, b"1", b"2"]),
            Ok(Reply::Array(vec![Reply::Bulk(b"1".to_vec()), Reply::Nil]))
        );
        assert_eq!(
            run(&mut engine, &[b"MGET", rev, image]),
            Ok(Reply::Array(vec![
                Reply::Bulk(b"1".to_vec()),
                Reply::Bulk(after.to_vec())
            ]))
        );
    }
}
