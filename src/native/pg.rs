//! Shared durable records and session ownership on one PostgreSQL connection.
//! Never reconnect here. Losing the session also loses every account lock.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::PathBuf,
};

use postgres::{Client, IsolationLevel, NoTls, Transaction};
use sha1::{Digest, Sha1};

use super::{
    Bytes, Db, Namespace, Reply,
    disk::{decode, encode},
    fence::GatewayScopes,
    link_pg::{
        self, TxError, TxResult,
        hub::{Backend, Hub, Settings},
        sql::PgStore,
        store::LinkStore,
    },
};

pub(crate) struct Config {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub database: String,
    pub password_file: Option<PathBuf>,
}

pub(crate) struct Pg {
    client: Client,
    namespace: Namespace,
    expected_save_version: u32,
    // PostgreSQL permits the same session to take a lock repeatedly. Track
    // the actual lock ID as well as its owner so even a collision fails closed.
    claims: BTreeMap<i64, String>,
    // Present once `d2link` mode is running on this same session.
    hub: Option<Box<Hub>>,
}

// The hub session lock lives in the same two-int space as the transaction lock.
const XACT_LOCK: (i32, i32) = (i32::from_be_bytes(*b"D2GW"), 1);
const HUB_LOCK: (i32, i32) = (i32::from_be_bytes(*b"D2GW"), 2);

// Server error details can contain a failing row, including a login verifier.
pub(super) fn storage_error(error: postgres::Error) -> io::Error {
    match error.code() {
        Some(code) => io::Error::other(format!("PostgreSQL store error ({})", code.code())),
        None => io::Error::other("PostgreSQL store connection or protocol error"),
    }
}

pub(super) fn connect_client(config: &Config) -> io::Result<Client> {
    let mut options = postgres::Config::new();
    options
        .host(&config.host)
        .port(config.port)
        .user(&config.user)
        .dbname(&config.database);
    if let Some(path) = &config.password_file {
        let mut password = fs::read(path)?;
        if password.last() == Some(&b'\n') {
            password.pop();
            if password.last() == Some(&b'\r') {
                password.pop();
            }
        }
        options.password(password);
    }
    options.connect(NoTls).map_err(storage_error)
}

pub(super) fn try_hub_lock(client: &mut Client) -> io::Result<bool> {
    client
        .query_one(
            "SELECT pg_catalog.pg_try_advisory_lock($1, $2)",
            &[&HUB_LOCK.0, &HUB_LOCK.1],
        )
        .map_err(storage_error)?
        .try_get(0)
        .map_err(storage_error)
}

pub(super) fn xact_lock(tx: &mut Transaction<'_>) -> io::Result<()> {
    tx.query_one(
        "SELECT pg_catalog.pg_advisory_xact_lock($1, $2)",
        &[&XACT_LOCK.0, &XACT_LOCK.1],
    )
    .map_err(storage_error)?;
    tx.batch_execute("SET LOCAL row_security = off")
        .map_err(storage_error)?;
    Ok(())
}

pub(super) fn read_existing_profile(tx: &mut Transaction<'_>) -> io::Result<Option<Namespace>> {
    let guarded: bool = tx
        .query_one(
            "SELECT pg_catalog.to_regclass('public.d2_gateway_profile_v1') IS NOT NULL",
            &[],
        )
        .map_err(storage_error)?
        .try_get(0)
        .map_err(storage_error)?;
    if !guarded {
        return Ok(None);
    }
    let rows = tx
        .query(
            "SELECT singleton, profile FROM public.d2_gateway_profile_v1",
            &[],
        )
        .map_err(storage_error)?;
    if rows.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid realm profile table",
        ));
    }
    if !rows[0].try_get::<_, bool>(0).map_err(storage_error)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid realm profile row",
        ));
    }
    let marker: &[u8] = rows[0].try_get(1).map_err(storage_error)?;
    match marker {
        b"legacy" => Ok(Some(Namespace::Legacy)),
        b"native34" => Ok(Some(Namespace::Native34)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown realm profile marker",
        )),
    }
}

fn transaction(client: &mut Client) -> io::Result<Transaction<'_>> {
    // The lock statement may wait for a writer. Take a new snapshot in the
    // subsequent SELECT, even if the server defaults to repeatable read.
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .map_err(storage_error)?;
    // The two-int lock space is disjoint from the bigint account locks.
    tx.query_one(
        "SELECT pg_catalog.pg_advisory_xact_lock($1, $2)",
        &[&XACT_LOCK.0, &XACT_LOCK.1],
    )
    .map_err(storage_error)?;
    Ok(tx)
}

fn account_lock(account: &str) -> i64 {
    // Stable across processes and releases. This is a lock ID, not a verifier.
    let digest = Sha1::new()
        .chain_update(b"d2-gateway.account.v1\0")
        .chain_update(account.as_bytes())
        .finalize();
    i64::from_be_bytes(digest[..8].try_into().unwrap())
}

const CREATE_VALUES: &str = "CREATE TABLE IF NOT EXISTS public.d2_gateway_values_v1 (
    k bytea PRIMARY KEY,
    v bytea NOT NULL
)";

// Run under the same database-wide transaction lock as all value mutations.
// An existing marker table must contain exactly one valid row. Only a missing
// table denotes a pre-profile store. Never repair, update or upsert a marker.
pub(super) fn bind_profile(tx: &mut Transaction<'_>, namespace: Namespace) -> io::Result<()> {
    tx.batch_execute("SET LOCAL row_security = off")
        .map_err(storage_error)?;
    let guarded: bool = tx
        .query_one(
            "SELECT pg_catalog.to_regclass('public.d2_gateway_profile_v1') IS NOT NULL",
            &[],
        )
        .map_err(storage_error)?
        .try_get(0)
        .map_err(storage_error)?;
    if guarded {
        let row = tx
            .query_one(
                "SELECT singleton, profile FROM public.d2_gateway_profile_v1",
                &[],
            )
            .map_err(storage_error)?;
        if !row.try_get::<_, bool>(0).map_err(storage_error)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid realm profile row",
            ));
        }
        namespace.verify(row.try_get(1).map_err(storage_error)?)?;
        // A missing values table in a marked realm is damage, not a fresh realm.
        tx.batch_execute("SELECT k, v FROM public.d2_gateway_values_v1 LIMIT 0")
            .map_err(storage_error)?;
        return Ok(());
    }

    // A `d2link` schema without a profile marker means the marker was lost.
    link_pg::schema::refuse_orphan_schema(tx)?;
    tx.batch_execute(CREATE_VALUES).map_err(storage_error)?;
    let nonempty: bool = tx
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM public.d2_gateway_values_v1)",
            &[],
        )
        .map_err(storage_error)?
        .try_get(0)
        .map_err(storage_error)?;
    namespace.check_unmarked(nonempty)?;
    if namespace == Namespace::Native34 {
        // Check the database, not just tables visible on this role's search path.
        let shared: bool = tx
            .query_one(
                "SELECT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_class c
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE c.relkind IN ('r', 'p', 'f', 'm')
                   AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                   AND n.nspname !~ '^pg_'
                   AND c.oid <> 'public.d2_gateway_values_v1'::pg_catalog.regclass
             )",
                &[],
            )
            .map_err(storage_error)?
            .try_get(0)
            .map_err(storage_error)?;
        if shared {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native34 requires a dedicated database",
            ));
        }
    }
    tx.batch_execute(
        "CREATE TABLE public.d2_gateway_profile_v1 (
            singleton boolean PRIMARY KEY CHECK (singleton),
            profile bytea NOT NULL
        )",
    )
    .map_err(storage_error)?;
    tx.execute(
        "INSERT INTO public.d2_gateway_profile_v1 (singleton, profile) VALUES (true, $1)",
        &[&namespace.marker()],
    )
    .map_err(storage_error)?;
    Ok(())
}

impl Pg {
    pub(super) fn open(config: Config, namespace: Namespace) -> io::Result<Self> {
        Self::open_with_save_version(config, namespace, d2_save::d2r::DEFAULT_VERSION)
    }

    pub(super) fn open_with_save_version(
        config: Config,
        namespace: Namespace,
        expected_save_version: u32,
    ) -> io::Result<Self> {
        let mut client = connect_client(&config)?;
        // Serialize first-time schema creation with all other gateways too.
        let mut tx = transaction(&mut client)?;
        bind_profile(&mut tx, namespace)?;
        tx.commit().map_err(storage_error)?;
        Ok(Self {
            client,
            namespace,
            expected_save_version,
            claims: BTreeMap::new(),
            hub: None,
        })
    }

    pub(super) fn execute(
        &mut self,
        keys: &BTreeSet<&Bytes>,
        op: impl FnOnce(&mut Db) -> super::Result<Reply>,
    ) -> io::Result<super::Result<Reply>> {
        let mut tx = transaction(&mut self.client)?;
        let outcome = run_keys(&mut tx, keys, op);
        finish(tx, outcome)
    }

    /// A gateway-class write: the `GatewayFence` lease check and the write share one transaction.
    pub(super) fn execute_gateway(
        &mut self,
        keys: &BTreeSet<&Bytes>,
        scopes: &GatewayScopes,
        op: impl FnOnce(&mut Db) -> super::Result<Reply>,
    ) -> io::Result<super::Result<Reply>> {
        let Some(hub) = self.hub.as_mut() else {
            return Ok(Err("gateway fence needs the link hub"));
        };
        let hub_now = hub.auth_now()?;
        let mut tx = transaction(&mut self.client)?;
        let verdict = {
            let mut store = PgStore {
                tx: &mut tx,
                namespace: self.namespace,
                expected_save_version: self.expected_save_version,
            };
            store
                .auth_tick(hub_now)
                .and_then(|now| link_pg::link::gateway_fence(&mut store, now, scopes))
        };
        match verdict {
            Ok(Ok(_token)) => {
                let outcome = run_keys(&mut tx, keys, op);
                finish(tx, outcome)
            }
            Ok(Err(reason)) => {
                tx.rollback().map_err(storage_error)?;
                Ok(Err(reason))
            }
            Err(error) => Err(link_error(error)),
        }
    }

    /// Take the single-hub session lock, migrate `d2link` and start the hub.
    pub(crate) fn start_link(&mut self, settings: Settings) -> io::Result<()> {
        if self.hub.is_some() {
            return Err(io::Error::other("link mode is already running"));
        }
        let acquired = try_hub_lock(&mut self.client)?;
        if !acquired {
            return Err(io::Error::other(
                "another hub instance holds the session lock",
            ));
        }
        let mut incarnation = [0; 16];
        getrandom::fill(&mut incarnation).map_err(|e| io::Error::other(e.to_string()))?;
        let mut tx = transaction(&mut self.client)?;
        link_pg::schema::migrate(&mut tx, incarnation)?;
        tx.commit().map_err(storage_error)?;
        let mut backend = PgBackend {
            client: &mut self.client,
            namespace: self.namespace,
            expected_save_version: self.expected_save_version,
        };
        self.hub = Some(Box::new(Hub::start(&mut backend, settings)?));
        Ok(())
    }

    /// Stop the hub and start it again on the same session, as a process restart would.
    #[cfg(test)]
    pub(super) fn restart_link(&mut self, settings: Settings) -> io::Result<()> {
        self.hub = None;
        self.start_link(settings)
    }

    /// Run link transactions on this session. A store failure poisons the caller.
    pub(crate) fn with_link<T>(
        &mut self,
        body: impl FnOnce(&mut link_pg::link::Link<'_>) -> TxResult<T>,
    ) -> TxResult<T> {
        let Some(hub) = self.hub.as_mut() else {
            return Err(TxError::Invalid("link mode is not running"));
        };
        let mut backend = PgBackend {
            client: &mut self.client,
            namespace: self.namespace,
            expected_save_version: self.expected_save_version,
        };
        body(&mut link_pg::link::Link {
            hub,
            backend: &mut backend,
        })
    }

    pub(super) fn try_claim(&mut self, account: &str) -> io::Result<bool> {
        let account = account.to_ascii_lowercase();
        let id = account_lock(&account);
        if self.claims.contains_key(&id) {
            return Ok(false);
        }
        let acquired: bool = self
            .client
            .query_one("SELECT pg_catalog.pg_try_advisory_lock($1::bigint)", &[&id])
            .map_err(storage_error)?
            .try_get(0)
            .map_err(storage_error)?;
        if acquired {
            self.claims.insert(id, account);
        }
        Ok(acquired)
    }

    pub(super) fn release(&mut self, account: &str) -> io::Result<()> {
        let account = account.to_ascii_lowercase();
        let id = account_lock(&account);
        if self.claims.get(&id) != Some(&account) {
            return Ok(());
        }
        let released: bool = self
            .client
            .query_one("SELECT pg_catalog.pg_advisory_unlock($1::bigint)", &[&id])
            .map_err(storage_error)?
            .try_get(0)
            .map_err(storage_error)?;
        if !released {
            return Err(io::Error::other("PostgreSQL account lock lost"));
        }
        self.claims.remove(&id);
        Ok(())
    }
}

fn link_error(error: TxError) -> io::Error {
    match error {
        TxError::Store(error) => error,
        other => io::Error::other(other.to_string()),
    }
}

/// Load the declared keys, run `op` on a private copy and write back what changed.
pub(super) fn run_keys(
    tx: &mut Transaction<'_>,
    keys: &BTreeSet<&Bytes>,
    op: impl FnOnce(&mut Db) -> super::Result<Reply>,
) -> io::Result<super::Result<Reply>> {
    let requested: Vec<_> = keys.iter().map(|key| key.as_slice()).collect();
    let mut original = Db::new();
    for row in tx
        .query(
            "SELECT k, v FROM public.d2_gateway_values_v1 WHERE k = ANY($1::bytea[])",
            &[&requested],
        )
        .map_err(storage_error)?
    {
        let key: Bytes = row.try_get(0).map_err(storage_error)?;
        let bytes: &[u8] = row.try_get(1).map_err(storage_error)?;
        let value = decode(bytes)?;
        if encode(&value)? != bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "noncanonical native store value",
            ));
        }
        original.insert(key, value);
    }

    let mut staged = original.clone();
    let reply = match op(&mut staged) {
        Ok(reply) => reply,
        Err(error) => return Ok(Err(error)),
    };
    // Only declared durable keys may cross the storage boundary.
    for &key in keys {
        let value = staged.get(key);
        if value == original.get(key) {
            continue;
        }
        if let Some(value) = value {
            let bytes = encode(value)?;
            // Match redb's allocation budget on the read path.
            decode(&bytes)?;
            tx.execute(
                "INSERT INTO public.d2_gateway_values_v1 (k, v) VALUES ($1, $2)
                 ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v",
                &[key, &bytes],
            )
            .map_err(storage_error)?;
        } else {
            tx.execute(
                "DELETE FROM public.d2_gateway_values_v1 WHERE k = $1",
                &[key],
            )
            .map_err(storage_error)?;
        }
    }
    Ok(Ok(reply))
}

/// Commit after a successful run, roll back after a rejected one.
fn finish(
    tx: Transaction<'_>,
    outcome: io::Result<super::Result<Reply>>,
) -> io::Result<super::Result<Reply>> {
    let outcome = outcome?;
    if outcome.is_ok() {
        tx.commit().map_err(storage_error)?;
    } else {
        tx.rollback().map_err(storage_error)?;
    }
    Ok(outcome)
}

/// One link transaction on the engine's session, under the global transaction lock.
pub(super) struct PgBackend<'a> {
    pub client: &'a mut Client,
    pub namespace: Namespace,
    pub expected_save_version: u32,
}

impl Backend for PgBackend<'_> {
    fn transact(
        &mut self,
        body: &mut dyn FnMut(&mut dyn LinkStore) -> TxResult<()>,
    ) -> TxResult<()> {
        let mut tx = transaction(self.client).map_err(TxError::Store)?;
        let result = {
            let mut store = PgStore {
                tx: &mut tx,
                namespace: self.namespace,
                expected_save_version: self.expected_save_version,
            };
            body(&mut store)
        };
        match result {
            Ok(()) => tx.commit().map_err(|e| TxError::Store(storage_error(e))),
            Err(error) => {
                tx.rollback()
                    .map_err(|e| TxError::Store(storage_error(e)))?;
                Err(error)
            }
        }
    }
}

// Each test owns a newly created database. The maintenance connection is only
// used for CREATE/DROP and never opens a realm in the administrator's database.
#[cfg(test)]
pub(crate) struct Fixture {
    admin: Client,
    host: String,
    port: u16,
    name: String,
}

#[cfg(test)]
impl Fixture {
    pub(crate) fn new() -> Self {
        let host =
            std::env::var("D2_GATEWAY_TEST_PG_HOST").unwrap_or_else(|_| "127.0.0.1".into());
        let port = std::env::var("D2_GATEWAY_TEST_PG_PORT")
            .expect("set D2_GATEWAY_TEST_PG_PORT to a disposable local PostgreSQL port")
            .parse::<std::num::NonZeroU16>()
            .unwrap()
            .get();
        let mut admin = postgres::Config::new()
            .host(&host)
            .port(port)
            .user("postgres")
            .dbname("postgres")
            .connect(NoTls)
            .unwrap();
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let name = format!("d2gw_test_{:032x}", u128::from_be_bytes(nonce));
        // No IF NOT EXISTS. On a collision no guard is constructed or dropped.
        admin
            .batch_execute(&format!("CREATE DATABASE {name} TEMPLATE template0"))
            .unwrap();
        Self {
            admin,
            host,
            port,
            name,
        }
    }

    pub(crate) fn config(&self) -> Config {
        Config {
            host: self.host.clone(),
            port: self.port,
            user: "postgres".into(),
            database: self.name.clone(),
            password_file: None,
        }
    }

    fn legacy(&self) -> Pg {
        Pg::open(self.config(), Namespace::Legacy).unwrap()
    }

    pub(super) fn raw(&self) -> Client {
        postgres::Config::new()
            .host(&self.host)
            .port(self.port)
            .user("postgres")
            .dbname(&self.name)
            .connect(NoTls)
            .unwrap()
    }
}

#[cfg(test)]
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = self
            .admin
            .batch_execute(&format!("DROP DATABASE {}", self.name))
        {
            if std::thread::panicking() {
                eprintln!("cleanup of {} failed: {error}", self.name);
            } else {
                panic!("cleanup of {} failed: {error}", self.name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::Value;
    use std::time::{Duration, Instant};

    fn unique() -> String {
        let mut bytes = [0; 8];
        getrandom::fill(&mut bytes).unwrap();
        format!("pgtest{:016x}", u64::from_be_bytes(bytes))
    }

    fn version(pg: &mut Pg, key: &Bytes) -> String {
        pg.client
            .query_one(
                "SELECT xmin::text FROM public.d2_gateway_values_v1 WHERE k = $1",
                &[key],
            )
            .map_err(storage_error)
            .unwrap()
            .get(0)
    }

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn unmarked_records_are_legacy_only_and_survive_restart() {
        let fixture = Fixture::new();
        let mut raw = fixture.raw();
        raw.batch_execute(CREATE_VALUES).unwrap();
        let key = b"realmd:char:alice:Hero".to_vec();
        let value = Value::Blob(vec![0, 255, 13, 10]);
        let encoded = encode(&value).unwrap();
        raw.execute(
            "INSERT INTO public.d2_gateway_values_v1 (k, v) VALUES ($1, $2)",
            &[&key, &encoded],
        )
        .unwrap();
        assert!(Pg::open(fixture.config(), Namespace::Native34).is_err());
        assert!(
            raw.query_one(
                "SELECT pg_catalog.to_regclass('public.d2_gateway_profile_v1') IS NULL",
                &[],
            )
            .unwrap()
            .get::<_, bool>(0)
        );
        drop(fixture.legacy());
        assert!(Pg::open(fixture.config(), Namespace::Native34).is_err());
        let mut pg = fixture.legacy();
        pg.execute(&BTreeSet::from([&key]), |db| {
            assert_eq!(db.get(&key), Some(&value));
            Ok(Reply::Ok)
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            raw.query_one(
                "SELECT v FROM public.d2_gateway_values_v1 WHERE k = $1",
                &[&key],
            )
            .unwrap()
            .get::<_, Bytes>(0),
            encoded
        );
    }

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn native34_rejects_an_unrelated_database_without_creating_tables() {
        let fixture = Fixture::new();
        let mut raw = fixture.raw();
        raw.batch_execute(
            "CREATE SCHEMA other; CREATE TABLE other.data (id integer);
            INSERT INTO other.data VALUES (123)",
        )
        .unwrap();
        assert!(Pg::open(fixture.config(), Namespace::Native34).is_err());
        let row = raw
            .query_one(
                "SELECT id, pg_catalog.to_regclass('public.d2_gateway_values_v1') IS NULL,
                pg_catalog.to_regclass('public.d2_gateway_profile_v1') IS NULL FROM other.data",
                &[],
            )
            .unwrap();
        assert_eq!(row.get::<_, i32>(0), 123);
        assert!(row.get::<_, bool>(1));
        assert!(row.get::<_, bool>(2));
    }

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn empty_restart_is_bound_to_the_first_profile() {
        for (first, other) in [
            (Namespace::Legacy, Namespace::Native34),
            (Namespace::Native34, Namespace::Legacy),
        ] {
            let fixture = Fixture::new();
            fixture.raw().batch_execute(CREATE_VALUES).unwrap();
            let pg = Pg::open(fixture.config(), first).unwrap();
            assert!(Pg::open(fixture.config(), other).is_err());
            drop(pg);
            assert!(Pg::open(fixture.config(), other).is_err());
            drop(Pg::open(fixture.config(), first).unwrap());
        }
    }

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn simultaneous_first_opens_choose_exactly_one_profile() {
        let fixture = Fixture::new();
        let barrier = std::sync::Barrier::new(2);
        let open = |config, namespace| {
            barrier.wait();
            Pg::open(config, namespace).map(drop)
        };
        let legacy = fixture.config();
        let native = fixture.config();
        let (legacy, native) = std::thread::scope(|scope| {
            let other = scope.spawn(|| open(legacy, Namespace::Legacy));
            let native = open(native, Namespace::Native34);
            (other.join().unwrap(), native)
        });
        let (winner, loser, error) = match (legacy, native) {
            (Ok(()), Err(error)) => (Namespace::Legacy, Namespace::Native34, error),
            (Err(error), Ok(())) => (Namespace::Native34, Namespace::Legacy, error),
            result => panic!("unexpected first-open results {result:?}"),
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        drop(Pg::open(fixture.config(), winner).unwrap());
        assert!(Pg::open(fixture.config(), loser).is_err());
    }

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn missing_or_unknown_marker_row_never_reinitializes() {
        let fixture = Fixture::new();
        let mut raw = fixture.raw();
        raw.batch_execute(CREATE_VALUES).unwrap();
        raw.batch_execute(
            "CREATE TABLE public.d2_gateway_profile_v1 (singleton boolean, profile bytea)",
        )
        .unwrap();
        for row in [None, Some(b"future".as_slice()), Some(b"legacy".as_slice())] {
            if let Some(marker) = row {
                raw.execute(
                    "INSERT INTO public.d2_gateway_profile_v1 VALUES (true, $1)",
                    &[&marker],
                )
                .unwrap();
            }
            for namespace in [Namespace::Legacy, Namespace::Native34] {
                assert!(Pg::open(fixture.config(), namespace).is_err());
            }
        }
        let rows = raw
            .query(
                "SELECT profile FROM public.d2_gateway_profile_v1 ORDER BY profile",
                &[],
            )
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get::<_, &[u8]>(0), b"future");
        assert_eq!(rows[1].get::<_, &[u8]>(0), b"legacy");
    }

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn sessions_reload_only_declared_keys_and_write_only_changes() {
        let fixture = Fixture::new();
        let mut a = fixture.legacy();
        let mut b = fixture.legacy();
        let prefix = format!("realmd:{}", unique());
        let key = [prefix.as_bytes(), b"\0\xff"].concat();
        let other = format!("{prefix}:other").into_bytes();
        let both = BTreeSet::from([&key, &other]);
        let blob = Value::Blob(vec![0, 255, 13, 10]);
        a.execute(&both, |db| {
            assert!(db.is_empty());
            db.insert(key.clone(), blob.clone());
            db.insert(other.clone(), Value::Set([vec![0], vec![255]].into()));
            Ok(Reply::Ok)
        })
        .unwrap()
        .unwrap();
        let before = version(&mut a, &key);
        b.execute(&BTreeSet::from([&key]), |db| {
            assert_eq!(db.len(), 1);
            assert_eq!(db.get(&key), Some(&blob));
            db.insert(other.clone(), Value::Blob(vec![]));
            Ok(Reply::Nil)
        })
        .unwrap()
        .unwrap();
        b.execute(&both, |db| {
            assert!(matches!(db.remove(&other), Some(Value::Set(_))));
            Ok(Reply::Ok)
        })
        .unwrap()
        .unwrap();
        assert_eq!(before, version(&mut a, &key));
        a.execute(&both, |db| {
            assert_eq!(db.remove(&key), Some(blob));
            assert!(db.is_empty());
            Ok(Reply::Ok)
        })
        .unwrap()
        .unwrap();
    }

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn domain_rejection_and_late_storage_failure_both_roll_back() {
        let fixture = Fixture::new();
        let mut a = fixture.legacy();
        let mut b = fixture.legacy();
        let prefix = format!("realmd:{}", unique());
        let first = format!("{prefix}:1").into_bytes();
        let last = format!("{prefix}:2").into_bytes();
        let keys = BTreeSet::from([&first, &last]);
        let rejected = a.execute(&keys, |db| {
            db.insert(first.clone(), Value::Blob(vec![1]));
            Err("rejected")
        });
        assert_eq!(rejected.unwrap(), Err("rejected"));
        let failed = a.execute(&keys, |db| {
            assert!(db.is_empty());
            db.insert(first.clone(), Value::Blob(vec![2]));
            db.insert(last.clone(), Value::Blob(vec![0; 16 * 1024 * 1024]));
            Ok(Reply::Ok)
        });
        assert!(failed.is_err());
        b.execute(&keys, |db| {
            assert!(db.is_empty());
            Ok(Reply::Nil)
        })
        .unwrap()
        .unwrap();
    }

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn concurrent_sessions_preserve_both_increments() {
        let key = format!("realmd:{}", unique()).into_bytes();
        let keys = BTreeSet::from([&key]);
        let fixture = Fixture::new();
        let mut a = fixture.legacy();
        let mut b = fixture.legacy();
        let start = std::sync::Barrier::new(2);
        let increment = |pg: &mut Pg| {
            start.wait();
            pg.execute(&keys, |db| {
                let value = db.entry(key.clone()).or_insert(Value::Blob(vec![0]));
                let Value::Blob(bytes) = value else { panic!() };
                std::thread::sleep(Duration::from_millis(25));
                bytes[0] += 1;
                Ok(Reply::Ok)
            })
            .unwrap()
            .unwrap();
        };
        std::thread::scope(|scope| {
            scope.spawn(|| increment(&mut a));
            increment(&mut b);
        });
        a.execute(&keys, |db| {
            assert_eq!(db.remove(&key), Some(Value::Blob(vec![2])));
            Ok(Reply::Ok)
        })
        .unwrap()
        .unwrap();
    }

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn account_claims_are_exclusive_until_unlock_or_disconnect() {
        let fixture = Fixture::new();
        let mut a = fixture.legacy();
        let mut b = fixture.legacy();
        let name = unique();
        let upper = name.to_ascii_uppercase();
        assert!(a.try_claim(&name).unwrap());
        assert!(!a.try_claim(&upper).unwrap());
        assert!(!b.try_claim(&upper).unwrap());
        assert!(b.try_claim(&unique()).unwrap());
        a.execute(&BTreeSet::new(), |_| Ok(Reply::Ok))
            .unwrap()
            .unwrap();
        assert!(!b.try_claim(&name).unwrap());
        a.release(&upper).unwrap();
        assert!(b.try_claim(&name).unwrap());
        drop(b);
        // The server can observe socket closure just after the client drops.
        let deadline = Instant::now() + Duration::from_secs(3);
        while !a.try_claim(&upper).unwrap() {
            assert!(
                Instant::now() < deadline,
                "session lock survived disconnect"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        a.release(&name).unwrap();
    }
}
