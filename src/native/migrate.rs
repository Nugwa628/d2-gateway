use std::{
    collections::BTreeMap,
    fs::{File, TryLockError},
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{Mutex, RwLock},
};

use postgres::IsolationLevel;
use redb::{
    Database, DatabaseError, ReadableTable, ReadableTableMetadata, StorageBackend, StorageError,
    TableError, TableHandle,
};

use super::{
    Namespace,
    disk::{self, PROFILE, VALUES},
    link_pg, persistent, pg,
};

const OVERLAY_PAGE: usize = 4096;
const QUERY_CHUNK_SIZE: usize = 1000;
const REDB_CACHE_BYTES: usize = 32 * 1024 * 1024;

pub(crate) struct MigrateOptions {
    pub(crate) database: PathBuf,
    pub(crate) postgres: crate::native::pg::Config,
    pub(crate) dry_run: bool,
    pub(crate) overwrite: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MigrateReport {
    pub(crate) dry_run: bool,
    pub(crate) profile: Option<crate::native::Namespace>,
    pub(crate) total_rows: usize,
    pub(crate) accounts: usize,
    pub(crate) characters: usize,
    pub(crate) shared_stashes: usize,
    pub(crate) other_rows: usize,
    pub(crate) skipped_volatile: usize,
    pub(crate) total_bytes: u64,
    pub(crate) inserted: usize,
    pub(crate) unchanged: usize,
    pub(crate) overwritten: usize,
    pub(crate) conflicts: usize,
}

impl MigrateReport {
    pub(crate) fn format_summary(&self) -> String {
        let mode = if self.dry_run { "dry-run" } else { "committed" };
        let profile = match self.profile {
            Some(Namespace::Legacy) => "legacy",
            Some(Namespace::Native34) => "native34",
            None => "empty",
        };
        format!(
            "migrate-redb-to-pg ({mode})\n\
             profile: {profile}\n\
             source_rows: {} (accounts={}, characters={}, shared_stashes={}, other={})\n\
             skipped_volatile: {}\n\
             total_bytes: {}\n\
             result: inserted={}, unchanged={}, overwritten={}, conflicts={}",
            self.total_rows,
            self.accounts,
            self.characters,
            self.shared_stashes,
            self.other_rows,
            self.skipped_volatile,
            self.total_bytes,
            self.inserted,
            self.unchanged,
            self.overwritten,
            self.conflicts,
        )
    }
}

#[derive(Debug)]
struct RedbSnapshot {
    profile: Option<Namespace>,
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    total_rows: usize,
    accounts: usize,
    characters: usize,
    shared_stashes: usize,
    other_rows: usize,
    skipped_volatile: usize,
    total_bytes: u64,
}

#[derive(Debug)]
struct OverlayState {
    len: u64,
    base_len: u64,
    pages: BTreeMap<u64, [u8; OVERLAY_PAGE]>,
}

// redb 2.6 writes recovery/allocator metadata on open and drop; absorb writes in RAM so the source file stays read-only.
#[derive(Debug)]
struct ReadOnlyOverlayBackend {
    file: Mutex<File>,
    state: RwLock<OverlayState>,
}

impl ReadOnlyOverlayBackend {
    fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source redb path is not a regular file",
            ));
        }
        file.try_lock_shared().map_err(|error| match error {
            TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                "source redb database is currently open by another process",
            ),
            TryLockError::Error(err) => err,
        })?;
        // Sample length only after acquiring the shared lock so a concurrent writer
        // that just exited cannot leave us with a stale pre-commit file length.
        let len = file.metadata()?.len();
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "source redb database file is empty",
            ));
        }
        Ok(Self {
            file: Mutex::new(file),
            state: RwLock::new(OverlayState {
                len,
                base_len: len,
                pages: BTreeMap::new(),
            }),
        })
    }

    fn read_from_file(&self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
        let mut file = self
            .file
            .lock()
            .map_err(|_| io::Error::other("redb reader lock poisoned"))?;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(dst)
    }

    fn load_base_page(&self, page_idx: u64, base_len: u64) -> io::Result<[u8; OVERLAY_PAGE]> {
        let mut page = [0u8; OVERLAY_PAGE];
        let start = page_idx
            .checked_mul(OVERLAY_PAGE as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "redb offset overflow"))?;
        if start < base_len {
            let to_read = (base_len - start).min(OVERLAY_PAGE as u64) as usize;
            self.read_from_file(start, &mut page[..to_read])?;
        }
        Ok(page)
    }
}

impl StorageBackend for ReadOnlyOverlayBackend {
    fn len(&self) -> Result<u64, io::Error> {
        Ok(self
            .state
            .read()
            .map_err(|_| io::Error::other("redb overlay lock poisoned"))?
            .len)
    }

    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, io::Error> {
        let state = self
            .state
            .read()
            .map_err(|_| io::Error::other("redb overlay lock poisoned"))?;
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "redb read overflow"))?;
        if end > state.len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "redb read past end of file",
            ));
        }
        let mut buf = vec![0u8; len];
        if len == 0 {
            return Ok(buf);
        }
        if state.pages.is_empty() && end <= state.base_len {
            self.read_from_file(offset, &mut buf)?;
            return Ok(buf);
        }
        let mut pos = 0usize;
        while pos < len {
            let cur = offset + pos as u64;
            let page_idx = cur / OVERLAY_PAGE as u64;
            let in_page = (cur % OVERLAY_PAGE as u64) as usize;
            let take = (OVERLAY_PAGE - in_page).min(len - pos);
            if let Some(page) = state.pages.get(&page_idx) {
                buf[pos..pos + take].copy_from_slice(&page[in_page..in_page + take]);
            } else if cur < state.base_len {
                let avail = (state.base_len - cur).min(take as u64) as usize;
                self.read_from_file(cur, &mut buf[pos..pos + avail])?;
            }
            pos += take;
        }
        Ok(buf)
    }

    fn set_len(&self, new_len: u64) -> Result<(), io::Error> {
        let mut state = self
            .state
            .write()
            .map_err(|_| io::Error::other("redb overlay lock poisoned"))?;
        if new_len < state.len {
            state.base_len = state.base_len.min(new_len);
            let last_page = new_len / OVERLAY_PAGE as u64;
            let tail = (new_len % OVERLAY_PAGE as u64) as usize;
            state
                .pages
                .retain(|&idx, _| idx < last_page || (idx == last_page && tail > 0));
            if tail > 0
                && let Some(page) = state.pages.get_mut(&last_page)
            {
                page[tail..].fill(0);
            }
        }
        state.len = new_len;
        Ok(())
    }

    fn sync_data(&self, _eventual: bool) -> Result<(), io::Error> {
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), io::Error> {
        let mut state = self
            .state
            .write()
            .map_err(|_| io::Error::other("redb overlay lock poisoned"))?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "redb write overflow"))?;
        let mut pos = 0usize;
        while pos < data.len() {
            let cur = offset + pos as u64;
            let page_idx = cur / OVERLAY_PAGE as u64;
            let in_page = (cur % OVERLAY_PAGE as u64) as usize;
            let take = (OVERLAY_PAGE - in_page).min(data.len() - pos);
            if !state.pages.contains_key(&page_idx) {
                let page = self.load_base_page(page_idx, state.base_len)?;
                state.pages.insert(page_idx, page);
            }
            let page = state.pages.get_mut(&page_idx).unwrap();
            page[in_page..in_page + take].copy_from_slice(&data[pos..pos + take]);
            pos += take;
        }
        if !data.is_empty() && end > state.len {
            state.len = end;
        }
        Ok(())
    }
}

fn map_redb_open_error(error: DatabaseError) -> io::Error {
    match error {
        DatabaseError::Storage(StorageError::Io(err)) => err,
        DatabaseError::Storage(StorageError::Corrupted(msg)) => {
            io::Error::new(io::ErrorKind::InvalidData, msg)
        }
        other => io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to open source redb database: {other}"),
        ),
    }
}

fn read_redb_snapshot(path: &Path) -> io::Result<RedbSnapshot> {
    let backend = ReadOnlyOverlayBackend::open(path)?;
    let database = Database::builder()
        .set_cache_size(REDB_CACHE_BYTES)
        .create_with_backend(backend)
        .map_err(map_redb_open_error)?;
    let tx = database.begin_read().map_err(io::Error::other)?;

    if tx
        .list_multimap_tables()
        .map_err(io::Error::other)?
        .next()
        .is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected multimap table in source redb database",
        ));
    }
    for handle in tx.list_tables().map_err(io::Error::other)? {
        let name = handle.name();
        if name != VALUES.name() && name != PROFILE.name() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected table in source redb database",
            ));
        }
    }

    let mut profile = match tx.open_table(PROFILE) {
        Ok(table) => {
            let (1, Some(marker)) = (
                table.len().map_err(io::Error::other)?,
                table.get(0).map_err(io::Error::other)?,
            ) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid realm profile table",
                ));
            };
            match marker.value() {
                b"legacy" => Some(Namespace::Legacy),
                b"native34" => Some(Namespace::Native34),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown realm profile marker",
                    ));
                }
            }
        }
        Err(TableError::TableDoesNotExist(_)) => None,
        Err(error) => return Err(io::Error::other(error)),
    };

    let values_table = match tx.open_table(VALUES) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing values table in source redb database",
            ));
        }
        Err(error) => return Err(io::Error::other(error)),
    };

    let mut rows = BTreeMap::new();
    let mut total_rows = 0usize;
    let mut accounts = 0usize;
    let mut characters = 0usize;
    let mut shared_stashes = 0usize;
    let mut other_rows = 0usize;
    let mut skipped_volatile = 0usize;
    let mut total_bytes = 0u64;

    if profile.is_none() && !values_table.is_empty().map_err(io::Error::other)? {
        profile = Some(Namespace::Legacy);
    }
    for entry in values_table.iter().map_err(io::Error::other)? {
        let (key_guard, val_guard) = entry.map_err(io::Error::other)?;
        let k = key_guard.value();
        let v = val_guard.value();
        if !k.starts_with(b"realmd:") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid persistent realm key",
            ));
        }
        if !persistent(k) {
            skipped_volatile += 1;
            continue;
        }
        let decoded = disk::decode(v)?;
        if disk::encode(&decoded)? != v {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "noncanonical native store value",
            ));
        }
        if k.starts_with(b"realmd:gateway:account:") {
            accounts += 1;
        } else if k.starts_with(b"realmd:char:") {
            characters += 1;
        } else if k.starts_with(b"realmd:stash:") {
            shared_stashes += 1;
        } else {
            other_rows += 1;
        }
        total_rows += 1;
        total_bytes += (k.len() + v.len()) as u64;
        rows.insert(k.to_vec(), v.to_vec());
    }

    Ok(RedbSnapshot {
        profile,
        rows,
        total_rows,
        accounts,
        characters,
        shared_stashes,
        other_rows,
        skipped_volatile,
        total_bytes,
    })
}

fn profile_label(namespace: Namespace) -> &'static str {
    match namespace {
        Namespace::Legacy => "legacy",
        Namespace::Native34 => "native34",
    }
}

fn table_exists(tx: &mut postgres::Transaction<'_>, qualified_name: &str) -> io::Result<bool> {
    tx.query_one(
        "SELECT pg_catalog.to_regclass($1) IS NOT NULL",
        &[&qualified_name],
    )
    .map_err(pg::storage_error)?
    .try_get(0)
    .map_err(pg::storage_error)
}

pub(crate) fn migrate_redb_to_pg(options: &MigrateOptions) -> io::Result<MigrateReport> {
    let snapshot = read_redb_snapshot(&options.database)?;
    let mut client = pg::connect_client(&options.postgres)?;
    if !pg::try_hub_lock(&mut client)? {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "target PostgreSQL database is held by a running d2-gateway hub",
        ));
    }

    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .map_err(pg::storage_error)?;
    pg::xact_lock(&mut tx)?;

    let values_table_exists = match pg::read_existing_profile(&mut tx)? {
        Some(pg_profile) => {
            if let Some(src_profile) = snapshot.profile
                && pg_profile != src_profile
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "profile mismatch: source redb is {} but target PostgreSQL is {}",
                        profile_label(src_profile),
                        profile_label(pg_profile)
                    ),
                ));
            }
            tx.batch_execute("SELECT k, v FROM public.d2_gateway_values_v1 LIMIT 0")
                .map_err(pg::storage_error)?;
            true
        }
        None => {
            link_pg::schema::refuse_orphan_schema(&mut tx)?;
            if !options.dry_run {
                if let Some(src_profile) = snapshot.profile {
                    pg::bind_profile(&mut tx, src_profile)?;
                    true
                } else {
                    table_exists(&mut tx, "public.d2_gateway_values_v1")?
                }
            } else {
                let exists = table_exists(&mut tx, "public.d2_gateway_values_v1")?;
                if snapshot.profile == Some(Namespace::Native34) {
                    if exists {
                        let nonempty: bool = tx
                            .query_one(
                                "SELECT EXISTS (SELECT 1 FROM public.d2_gateway_values_v1)",
                                &[],
                            )
                            .map_err(pg::storage_error)?
                            .try_get(0)
                            .map_err(pg::storage_error)?;
                        Namespace::Native34.check_unmarked(nonempty)?;
                    }
                    let shared: bool = tx
                        .query_one(
                            "SELECT EXISTS (
                             SELECT 1 FROM pg_catalog.pg_class c
                             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                             WHERE c.relkind IN ('r', 'p', 'f', 'm')
                               AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                               AND n.nspname !~ '^pg_'
                               AND c.oid IS DISTINCT FROM pg_catalog.to_regclass('public.d2_gateway_values_v1')
                         )",
                            &[],
                        )
                        .map_err(pg::storage_error)?
                        .try_get(0)
                        .map_err(pg::storage_error)?;
                    if shared {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Native34 requires a dedicated database",
                        ));
                    }
                }
                exists
            }
        }
    };

    let mut existing = BTreeMap::<Vec<u8>, Vec<u8>>::new();
    if values_table_exists && !snapshot.rows.is_empty() {
        let keys: Vec<&[u8]> = snapshot.rows.keys().map(Vec::as_slice).collect();
        for chunk in keys.chunks(QUERY_CHUNK_SIZE) {
            for row in tx
                .query(
                    "SELECT k, v FROM public.d2_gateway_values_v1 WHERE k = ANY($1::bytea[])",
                    &[&chunk],
                )
                .map_err(pg::storage_error)?
            {
                let k: Vec<u8> = row.try_get(0).map_err(pg::storage_error)?;
                let v: Vec<u8> = row.try_get(1).map_err(pg::storage_error)?;
                existing.insert(k, v);
            }
        }
    }

    let mut to_insert: Vec<(&[u8], &[u8])> = Vec::new();
    let mut to_update: Vec<(&[u8], &[u8])> = Vec::new();
    let mut inserted = 0usize;
    let mut unchanged = 0usize;
    let mut overwritten = 0usize;
    let mut conflicts = 0usize;

    for (k, v) in &snapshot.rows {
        match existing.get(k) {
            None => {
                inserted += 1;
                to_insert.push((k.as_slice(), v.as_slice()));
            }
            Some(pg_v) if pg_v == v => {
                unchanged += 1;
            }
            Some(_) => {
                if options.overwrite {
                    overwritten += 1;
                    to_update.push((k.as_slice(), v.as_slice()));
                } else {
                    conflicts += 1;
                }
            }
        }
    }

    let report = MigrateReport {
        dry_run: options.dry_run,
        profile: snapshot.profile,
        total_rows: snapshot.total_rows,
        accounts: snapshot.accounts,
        characters: snapshot.characters,
        shared_stashes: snapshot.shared_stashes,
        other_rows: snapshot.other_rows,
        skipped_volatile: snapshot.skipped_volatile,
        total_bytes: snapshot.total_bytes,
        inserted,
        unchanged,
        overwritten,
        conflicts,
    };

    if options.dry_run {
        tx.rollback().map_err(pg::storage_error)?;
        return Ok(report);
    }

    if conflicts > 0 && !options.overwrite {
        tx.rollback().map_err(pg::storage_error)?;
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "migration aborted: {conflicts} conflicting key(s) in target PostgreSQL (re-run with --overwrite to replace)"
            ),
        ));
    }

    if !to_insert.is_empty() {
        let insert_stmt = tx
            .prepare("INSERT INTO public.d2_gateway_values_v1 (k, v) VALUES ($1, $2)")
            .map_err(pg::storage_error)?;
        for (k, v) in to_insert {
            tx.execute(&insert_stmt, &[&k, &v])
                .map_err(pg::storage_error)?;
        }
    }

    if !to_update.is_empty() {
        let update_stmt = tx
            .prepare("UPDATE public.d2_gateway_values_v1 SET v = $2 WHERE k = $1")
            .map_err(pg::storage_error)?;
        for (k, v) in to_update {
            tx.execute(&update_stmt, &[&k, &v])
                .map_err(pg::storage_error)?;
        }
    }

    tx.commit().map_err(pg::storage_error)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use d2_save::{
        d2r::{EXTENDED_VERSION, game_version},
        layout::d2r_head::{D2rHead, HeaderLadder, Params, Reader},
        save_header::{MAGIC, checksum},
    };
    use redb::{MultimapTableDefinition, TableDefinition};

    use super::*;
    use crate::native::{Db, Reply, Value, disk::Disk, sha256::sha256};

    fn extended_save_fixture(name: &str) -> Vec<u8> {
        let mut blank = vec![0u8; 403 + 298 + 80 + 52];
        blank[..4].copy_from_slice(&MAGIC);
        blank[4..8].copy_from_slice(&EXTENDED_VERSION.to_le_bytes());
        blank[403..407].copy_from_slice(b"Woo!");
        blank[701..703].copy_from_slice(b"WS");
        blank[781..783].copy_from_slice(&[1, 119]);
        let mut head = D2rHead::read(&mut Reader::new(&blank), &Params {}).unwrap();
        let HeaderLadder::LadderV104(ladder) = &mut head.header.ladder else {
            panic!("expected v104+ ladder header");
        };
        ladder.game_version = game_version::EXPANSION;
        head.header.preview_name[..name.len()].copy_from_slice(name.as_bytes());
        head.header.class = 1;
        head.header.level = 120;
        head.trailing = b"gf\0".to_vec();
        head.header.size = head.encode().len() as u32;
        head.header.checksum = checksum(&head.encode());
        head.encode()
    }

    struct SampleFixture {
        path: PathBuf,
        account_value: Value,
        char_save: Vec<u8>,
        stash_bytes: Vec<u8>,
    }

    fn build_native34_redb(dir: &Path) -> SampleFixture {
        let path = dir.join("realm.redb");
        let (mut disk, empty) = Disk::open(&path, Namespace::Native34).unwrap();
        assert!(empty.is_empty());

        let account_value = Value::Hash(BTreeMap::from([
            (b"salt".to_vec(), vec![0x11; 32]),
            (b"verifier".to_vec(), b"secret-verifier-sentinel".to_vec()),
        ]));
        let char_save = extended_save_fixture("River");
        let stash_bytes = vec![0x5a; 256];

        let records = Db::from([
            (b"realmd:gateway:account:alice".to_vec(), account_value.clone()),
            (b"realmd:char:alice:River".to_vec(), Value::Blob(char_save.clone())),
            (b"realmd:chars:alice".to_vec(), Value::Set([b"River".to_vec()].into())),
            (b"realmd:charowner:river".to_vec(), Value::Blob(b"alice".to_vec())),
            (b"realmd:charver:alice/River".to_vec(), Value::Blob(b"1".to_vec())),
            (b"realmd:dirty".to_vec(), Value::Set([b"alice/River".to_vec()].into())),
            (b"realmd:stash:alice:0".to_vec(), Value::Blob(stash_bytes.clone())),
            (b"realmd:stashver:alice:0".to_vec(), Value::Blob(b"1".to_vec())),
            (b"realmd:entitlements:alice".to_vec(), Value::Blob(b"1".to_vec())),
            (b"realmd:soj:counter".to_vec(), Value::Blob(b"42".to_vec())),
            (b"realmd:gs:1".to_vec(), Value::Blob(b"alive".to_vec())),
        ]);
        disk.commit(&records, &[]).unwrap();
        drop(disk);

        SampleFixture {
            path,
            account_value,
            char_save,
            stash_bytes,
        }
    }

    #[test]
    fn snapshot_counts_categories_skips_volatile_preserves_extended_save_and_source_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let sample = build_native34_redb(dir.path());
        let before_bytes = std::fs::read(&sample.path).unwrap();
        let before_digest = sha256(&before_bytes);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sample.path, std::fs::Permissions::from_mode(0o400)).unwrap();
        }

        let snapshot = read_redb_snapshot(&sample.path).unwrap();
        assert_eq!(snapshot.profile, Some(Namespace::Native34));
        assert_eq!(snapshot.accounts, 1);
        assert_eq!(snapshot.characters, 1);
        assert_eq!(snapshot.shared_stashes, 1);
        assert_eq!(snapshot.other_rows, 7);
        assert_eq!(snapshot.total_rows, 10);
        assert_eq!(snapshot.skipped_volatile, 1);
        assert!(!snapshot.rows.contains_key(b"realmd:gs:1".as_slice()));

        let char_encoded = snapshot.rows.get(b"realmd:char:alice:River".as_slice()).unwrap();
        let Value::Blob(loaded_save) = disk::decode(char_encoded).unwrap() else {
            panic!("expected Blob value for character save");
        };
        assert_eq!(loaded_save, sample.char_save);
        let parsed = D2rHead::read(&mut Reader::new(&loaded_save), &Params {}).unwrap();
        assert_eq!(parsed.header.version, EXTENDED_VERSION);

        let expected_bytes: u64 = snapshot
            .rows
            .iter()
            .map(|(k, v)| (k.len() + v.len()) as u64)
            .sum();
        assert_eq!(snapshot.total_bytes, expected_bytes);

        let after_bytes = std::fs::read(&sample.path).unwrap();
        assert_eq!(sha256(&after_bytes), before_digest);
        assert_eq!(after_bytes, before_bytes);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sample.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn snapshot_infers_legacy_or_empty_for_unmarked_stores() {
        let dir = tempfile::tempdir().unwrap();

        let empty_path = dir.path().join("empty.redb");
        let db = Database::create(&empty_path).unwrap();
        let tx = db.begin_write().unwrap();
        tx.open_table(VALUES).unwrap();
        tx.commit().unwrap();
        drop(db);
        let empty_snap = read_redb_snapshot(&empty_path).unwrap();
        assert_eq!(empty_snap.profile, None);
        assert_eq!(empty_snap.total_rows, 0);

        let legacy_path = dir.path().join("legacy_volatile_only.redb");
        let db = Database::create(&legacy_path).unwrap();
        let tx = db.begin_write().unwrap();
        {
            let mut table = tx.open_table(VALUES).unwrap();
            let encoded = disk::encode(&Value::Blob(b"1".to_vec())).unwrap();
            table
                .insert(b"realmd:gs:1".as_slice(), encoded.as_slice())
                .unwrap();
        }
        tx.commit().unwrap();
        drop(db);
        let legacy_snap = read_redb_snapshot(&legacy_path).unwrap();
        assert_eq!(legacy_snap.profile, Some(Namespace::Legacy));
        assert_eq!(legacy_snap.total_rows, 0);
        assert_eq!(legacy_snap.skipped_volatile, 1);
    }

    #[test]
    fn snapshot_rejects_missing_corrupt_noncanonical_unknown_tables_and_locked_files() {
        let dir = tempfile::tempdir().unwrap();

        let missing = dir.path().join("does-not-exist.redb");
        assert_eq!(
            read_redb_snapshot(&missing).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!missing.exists());

        assert_eq!(
            read_redb_snapshot(dir.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let empty_file = dir.path().join("zero.redb");
        std::fs::write(&empty_file, b"").unwrap();
        assert_eq!(
            read_redb_snapshot(&empty_file).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let corrupt_bincode = dir.path().join("corrupt.redb");
        let (disk, _) = Disk::open(&corrupt_bincode, Namespace::Native34).unwrap();
        drop(disk);
        {
            let db = Database::open(&corrupt_bincode).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(VALUES)
                .unwrap()
                .insert(b"realmd:soj:bad".as_slice(), [0xffu8].as_slice())
                .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            read_redb_snapshot(&corrupt_bincode).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let noncanonical = dir.path().join("noncanonical.redb");
        let (disk, _) = Disk::open(&noncanonical, Namespace::Native34).unwrap();
        drop(disk);
        {
            let mut dup = disk::encode(&Value::Set([vec![1], vec![2]].into())).unwrap();
            *dup.last_mut().unwrap() = 1;
            let db = Database::open(&noncanonical).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(VALUES)
                .unwrap()
                .insert(b"realmd:dirty".as_slice(), dup.as_slice())
                .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            read_redb_snapshot(&noncanonical).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let foreign_key = dir.path().join("foreign_key.redb");
        let (disk, _) = Disk::open(&foreign_key, Namespace::Native34).unwrap();
        drop(disk);
        {
            let encoded = disk::encode(&Value::Blob(vec![1])).unwrap();
            let db = Database::open(&foreign_key).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(VALUES)
                .unwrap()
                .insert(b"other:key".as_slice(), encoded.as_slice())
                .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            read_redb_snapshot(&foreign_key).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let unknown_table = dir.path().join("unknown_table.redb");
        let (disk, _) = Disk::open(&unknown_table, Namespace::Native34).unwrap();
        drop(disk);
        {
            let db = Database::open(&unknown_table).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(TableDefinition::<u8, u8>::new("unrelated"))
                .unwrap()
                .insert(0, 1)
                .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            read_redb_snapshot(&unknown_table).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let unknown_multimap = dir.path().join("unknown_multimap.redb");
        let (disk, _) = Disk::open(&unknown_multimap, Namespace::Native34).unwrap();
        drop(disk);
        {
            let db = Database::open(&unknown_multimap).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_multimap_table(MultimapTableDefinition::<u8, u8>::new("extra_mm"))
                .unwrap()
                .insert(0, 1)
                .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            read_redb_snapshot(&unknown_multimap).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        for (i, rows) in [
            vec![],
            vec![(0u8, b"future".as_slice())],
            vec![(1u8, b"native34".as_slice())],
            vec![(0u8, b"legacy".as_slice()), (1u8, b"native34".as_slice())],
        ]
        .into_iter()
        .enumerate()
        {
            let bad_profile = dir.path().join(format!("bad_profile_{i}.redb"));
            let db = Database::create(&bad_profile).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(VALUES).unwrap();
            {
                let mut profile = tx.open_table(PROFILE).unwrap();
                for (id, value) in rows {
                    profile.insert(id, value).unwrap();
                }
            }
            tx.commit().unwrap();
            drop(db);
            assert_eq!(
                read_redb_snapshot(&bad_profile).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }

        let locked_path = dir.path().join("locked.redb");
        let (live_disk, _) = Disk::open(&locked_path, Namespace::Native34).unwrap();
        assert_eq!(
            read_redb_snapshot(&locked_path).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(live_disk);

        // Foreign empty redb (missing VALUES) must fail closed.
        let foreign_empty = dir.path().join("foreign_empty.redb");
        drop(Database::create(&foreign_empty).unwrap());
        assert_eq!(
            read_redb_snapshot(&foreign_empty).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Damaged redb with PROFILE but no VALUES must fail closed (never bind PG profile).
        let profile_only = dir.path().join("profile_only.redb");
        {
            let db = Database::create(&profile_only).unwrap();
            let tx = db.begin_write().unwrap();
            tx.open_table(PROFILE)
                .unwrap()
                .insert(0u8, b"native34".as_slice())
                .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            read_redb_snapshot(&profile_only).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn format_summary_omits_secrets_and_identities() {
        let report = MigrateReport {
            dry_run: true,
            profile: Some(Namespace::Native34),
            total_rows: 10,
            accounts: 1,
            characters: 1,
            shared_stashes: 1,
            other_rows: 7,
            skipped_volatile: 1,
            total_bytes: 2048,
            inserted: 8,
            unchanged: 1,
            overwritten: 0,
            conflicts: 1,
        };
        let summary = report.format_summary();
        assert!(summary.contains("dry-run"));
        assert!(summary.contains("native34"));
        assert!(summary.contains("accounts=1"));
        assert!(summary.contains("characters=1"));
        assert!(summary.contains("shared_stashes=1"));
        assert!(summary.contains("other=7"));
        assert!(summary.contains("skipped_volatile: 1"));
        assert!(summary.contains("total_bytes: 2048"));
        assert!(summary.contains("inserted=8"));
        assert!(summary.contains("unchanged=1"));
        assert!(summary.contains("overwritten=0"));
        assert!(summary.contains("conflicts=1"));
        assert!(!summary.contains("alice"));
        assert!(!summary.contains("River"));
        assert!(!summary.contains("secret-verifier-sentinel"));
    }

    #[test]
    #[ignore = "requires a disposable local D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn pg_migrate_dry_run_commit_idempotent_conflict_overwrite_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let sample = build_native34_redb(dir.path());
        let source_digest = sha256(&std::fs::read(&sample.path).unwrap());
        let fixture = pg::Fixture::new();

        let dry = migrate_redb_to_pg(&MigrateOptions {
            database: sample.path.clone(),
            postgres: fixture.config(),
            dry_run: true,
            overwrite: false,
        })
        .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.profile, Some(Namespace::Native34));
        assert_eq!(dry.total_rows, 10);
        assert_eq!(dry.accounts, 1);
        assert_eq!(dry.characters, 1);
        assert_eq!(dry.shared_stashes, 1);
        assert_eq!(dry.other_rows, 7);
        assert_eq!(dry.skipped_volatile, 1);
        assert_eq!(dry.inserted, 10);
        assert_eq!(dry.unchanged, 0);
        assert_eq!(dry.overwritten, 0);
        assert_eq!(dry.conflicts, 0);

        let mut raw = fixture.raw();
        let row = raw
            .query_one(
                "SELECT pg_catalog.to_regclass('public.d2_gateway_values_v1') IS NULL,
                        pg_catalog.to_regclass('public.d2_gateway_profile_v1') IS NULL",
                &[],
            )
            .unwrap();
        assert!(row.get::<_, bool>(0));
        assert!(row.get::<_, bool>(1));

        let committed = migrate_redb_to_pg(&MigrateOptions {
            database: sample.path.clone(),
            postgres: fixture.config(),
            dry_run: false,
            overwrite: false,
        })
        .unwrap();
        assert!(!committed.dry_run);
        assert_eq!(committed.inserted, 10);
        assert_eq!(committed.unchanged, 0);
        assert_eq!(committed.overwritten, 0);
        assert_eq!(committed.conflicts, 0);

        let idempotent = migrate_redb_to_pg(&MigrateOptions {
            database: sample.path.clone(),
            postgres: fixture.config(),
            dry_run: false,
            overwrite: false,
        })
        .unwrap();
        assert_eq!(idempotent.inserted, 0);
        assert_eq!(idempotent.unchanged, 10);
        assert_eq!(idempotent.overwritten, 0);
        assert_eq!(idempotent.conflicts, 0);

        let mutated = disk::encode(&Value::Blob(b"999".to_vec())).unwrap();
        raw.execute(
            "UPDATE public.d2_gateway_values_v1 SET v = $2 WHERE k = $1",
            &[&b"realmd:soj:counter".as_slice(), &mutated.as_slice()],
        )
        .unwrap();
        raw.execute(
            "DELETE FROM public.d2_gateway_values_v1 WHERE k = $1",
            &[&b"realmd:entitlements:alice".as_slice()],
        )
        .unwrap();

        let dry_conflict = migrate_redb_to_pg(&MigrateOptions {
            database: sample.path.clone(),
            postgres: fixture.config(),
            dry_run: true,
            overwrite: false,
        })
        .unwrap();
        assert_eq!(dry_conflict.inserted, 1);
        assert_eq!(dry_conflict.unchanged, 8);
        assert_eq!(dry_conflict.overwritten, 0);
        assert_eq!(dry_conflict.conflicts, 1);

        let abort_err = migrate_redb_to_pg(&MigrateOptions {
            database: sample.path.clone(),
            postgres: fixture.config(),
            dry_run: false,
            overwrite: false,
        })
        .unwrap_err();
        assert_eq!(abort_err.kind(), io::ErrorKind::AlreadyExists);

        assert!(
            raw.query_opt(
                "SELECT v FROM public.d2_gateway_values_v1 WHERE k = $1",
                &[&b"realmd:entitlements:alice".as_slice()],
            )
            .unwrap()
            .is_none()
        );
        let still_mutated: Vec<u8> = raw
            .query_one(
                "SELECT v FROM public.d2_gateway_values_v1 WHERE k = $1",
                &[&b"realmd:soj:counter".as_slice()],
            )
            .unwrap()
            .get(0);
        assert_eq!(still_mutated, mutated);

        let overwritten = migrate_redb_to_pg(&MigrateOptions {
            database: sample.path.clone(),
            postgres: fixture.config(),
            dry_run: false,
            overwrite: true,
        })
        .unwrap();
        assert_eq!(overwritten.inserted, 1);
        assert_eq!(overwritten.unchanged, 8);
        assert_eq!(overwritten.overwritten, 1);
        assert_eq!(overwritten.conflicts, 0);

        let mut pg_store = pg::Pg::open_with_save_version(
            fixture.config(),
            Namespace::Native34,
            EXTENDED_VERSION,
        )
        .unwrap();
        let acct_key = b"realmd:gateway:account:alice".to_vec();
        let char_key = b"realmd:char:alice:River".to_vec();
        let stash_key = b"realmd:stash:alice:0".to_vec();
        let keys = BTreeSet::from([&acct_key, &char_key, &stash_key]);
        pg_store
            .execute(&keys, |db| {
                assert_eq!(db.get(&acct_key), Some(&sample.account_value));
                assert_eq!(db.get(&char_key), Some(&Value::Blob(sample.char_save.clone())));
                assert_eq!(
                    db.get(&stash_key),
                    Some(&Value::Blob(sample.stash_bytes.clone()))
                );
                Ok(Reply::Ok)
            })
            .unwrap()
            .unwrap();

        assert_eq!(sha256(&std::fs::read(&sample.path).unwrap()), source_digest);
    }

    #[test]
    #[ignore = "requires a disposable local D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn pg_migrate_rejects_profile_mismatch_and_active_hub_lock() {
        let dir = tempfile::tempdir().unwrap();
        let sample = build_native34_redb(dir.path());
        let fixture = pg::Fixture::new();

        drop(pg::Pg::open(fixture.config(), Namespace::Legacy).unwrap());
        let mismatch = migrate_redb_to_pg(&MigrateOptions {
            database: sample.path.clone(),
            postgres: fixture.config(),
            dry_run: false,
            overwrite: true,
        })
        .unwrap_err();
        assert_eq!(mismatch.kind(), io::ErrorKind::InvalidData);

        let fixture2 = pg::Fixture::new();
        let mut lock_holder = pg::connect_client(&fixture2.config()).unwrap();
        assert!(pg::try_hub_lock(&mut lock_holder).unwrap());
        let blocked = migrate_redb_to_pg(&MigrateOptions {
            database: sample.path,
            postgres: fixture2.config(),
            dry_run: true,
            overwrite: false,
        })
        .unwrap_err();
        assert_eq!(blocked.kind(), io::ErrorKind::WouldBlock);
        drop(lock_holder);
    }
}
