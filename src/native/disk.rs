use std::{fs::OpenOptions, io, path::Path};

use redb::{
    Database, Durability, ReadableTable, ReadableTableMetadata, TableDefinition, TableError,
    WriteTransaction,
};

use super::{Bytes, Db, Namespace, Value, persistent};

// The table version covers both the Value variant order and the bincode configuration.
pub(crate) const VALUES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("d2-gateway.values.v1");
pub(crate) const PROFILE: TableDefinition<u8, &[u8]> = TableDefinition::new("d2-gateway.profile.v1");
const MAX_VALUE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) struct Disk {
    database: Database,
}

// Bincode's configuration limit applies to decoding. Bound the writer too.
struct Encoded(Bytes);

impl io::Write for Encoded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_VALUE_BYTES - self.0.len() {
            return Err(io::Error::other("native store value exceeds size limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn encode(value: &Value) -> io::Result<Bytes> {
    let mut encoded = Encoded(Vec::new());
    bincode::encode_into_std_write(value, &mut encoded, bincode::config::standard())
        .map_err(io::Error::other)?;
    Ok(encoded.0)
}

pub(crate) fn decode(bytes: &[u8]) -> io::Result<Value> {
    if bytes.len() > MAX_VALUE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native store value exceeds size limit",
        ));
    }
    let config = bincode::config::standard().with_limit::<MAX_VALUE_BYTES>();
    let (value, used) = bincode::decode_from_slice(bytes, config)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if used != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in native store value",
        ));
    }
    Ok(value)
}

fn initialize_profile(tx: &WriteTransaction, namespace: Namespace) -> io::Result<()> {
    let mut profile = tx.open_table(PROFILE).map_err(io::Error::other)?;
    profile
        .insert(0, namespace.marker())
        .map_err(io::Error::other)?;
    Ok(())
}

impl Disk {
    pub(crate) fn open(path: &Path, namespace: Namespace) -> io::Result<(Self, Db)> {
        // Only the creator may initialize the table. Opening a foreign database
        // or a truncated file must never silently start a new realm.
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let database = match options.open(path) {
            Ok(file) => {
                let database = Database::builder()
                    .create_file(file)
                    .map_err(io::Error::other)?;
                let mut tx = database.begin_write().map_err(io::Error::other)?;
                tx.set_durability(Durability::Immediate);
                tx.open_table(VALUES).map_err(io::Error::other)?;
                initialize_profile(&tx, namespace)?;
                tx.commit().map_err(io::Error::other)?;
                #[cfg(unix)]
                {
                    let parent = path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    std::fs::File::open(parent)?.sync_all()?;
                }
                return Ok((Self { database }, Db::new()));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                Database::open(path).map_err(io::Error::other)?
            }
            Err(error) => return Err(error),
        };

        let mut db = Db::new();
        let mut obsolete = Vec::new();
        let tx = database.begin_read().map_err(io::Error::other)?;
        let table = tx.open_table(VALUES).map_err(io::Error::other)?;
        let unmarked = match tx.open_table(PROFILE) {
            Ok(profile) => {
                let (1, Some(marker)) = (
                    profile.len().map_err(io::Error::other)?,
                    profile.get(0).map_err(io::Error::other)?,
                ) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid realm profile table",
                    ));
                };
                namespace.verify(marker.value())?;
                false
            }
            Err(TableError::TableDoesNotExist(_)) => {
                // Even a store containing only obsolete sessions is a Legacy store.
                namespace.check_unmarked(!table.is_empty().map_err(io::Error::other)?)?;
                if namespace == Namespace::Native34
                    && (tx.list_tables().map_err(io::Error::other)?.count() != 1
                        || tx
                            .list_multimap_tables()
                            .map_err(io::Error::other)?
                            .next()
                            .is_some())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Native34 requires a dedicated database",
                    ));
                }
                true
            }
            Err(error) => return Err(io::Error::other(error)),
        };
        for entry in table.iter().map_err(io::Error::other)? {
            let (key, bytes) = entry.map_err(io::Error::other)?;
            if !key.value().starts_with(b"realmd:") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid persistent realm key",
                ));
            }
            // Older gateways wrote grants and the sequence here. Never load
            // session data, even temporarily, into the new realm.
            if !persistent(key.value()) {
                obsolete.push(key.value().to_vec());
                continue;
            }
            let value = decode(bytes.value())?;
            // Decoding into a set or map can silently merge duplicate entries.
            if encode(&value)? != bytes.value() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "noncanonical native store value",
                ));
            }
            db.insert(key.value().to_vec(), value);
        }
        drop(table);
        drop(tx);
        // redb holds the exclusive file lock across validation and migration.
        // Commit the marker and cleanup together only after validating every row.
        if unmarked || !obsolete.is_empty() {
            let mut tx = database.begin_write().map_err(io::Error::other)?;
            tx.set_durability(Durability::Immediate);
            if unmarked {
                initialize_profile(&tx, namespace)?;
            }
            {
                let mut table = tx.open_table(VALUES).map_err(io::Error::other)?;
                for key in obsolete {
                    table.remove(key.as_slice()).map_err(io::Error::other)?;
                }
            }
            tx.commit().map_err(io::Error::other)?;
        }
        Ok((Self { database }, db))
    }

    pub(crate) fn commit(&mut self, changes: &Db, removed: &[Bytes]) -> io::Result<()> {
        let mut tx = self.database.begin_write().map_err(io::Error::other)?;
        tx.set_durability(Durability::Immediate);
        {
            let mut table = tx.open_table(VALUES).map_err(io::Error::other)?;
            for key in removed {
                table.remove(key.as_slice()).map_err(io::Error::other)?;
            }
            for (key, value) in changes {
                let bytes = encode(value)?;
                // The decoder also budgets collection allocations. Even a small
                // encoding can exceed that budget with many short members.
                decode(&bytes)?;
                table
                    .insert(key.as_slice(), bytes.as_slice())
                    .map_err(io::Error::other)?;
            }
        }
        tx.commit().map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: u8) -> Bytes {
        [b"realmd:char:alice:".as_slice(), &[id, 255]].concat()
    }

    #[test]
    fn restart_preserves_binary_data_and_applies_only_the_delta() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let (mut disk, empty) = Disk::open(&path, Namespace::Legacy).unwrap();
        assert!(empty.is_empty());
        let mut expected = Db::from([
            (key(0), Value::Blob(vec![255, 0, 1])),
            (key(1), Value::Set([vec![0], vec![255]].into())),
            (key(2), Value::List([vec![1], vec![], vec![1]].into())),
            (key(3), Value::Hash([(vec![255], vec![0])].into())),
        ]);
        disk.commit(&expected, &[]).unwrap();
        drop(disk);

        let (mut disk, loaded) = Disk::open(&path, Namespace::Legacy).unwrap();
        assert_eq!(loaded, expected);
        let changes = Db::from([(key(1), Value::Blob(vec![5]))]);
        disk.commit(&changes, &[key(2), key(99)]).unwrap();
        expected.extend(changes);
        expected.remove(&key(2));
        drop(disk);
        assert_eq!(Disk::open(&path, Namespace::Legacy).unwrap().1, expected);
    }

    // Construct the exact pre-marker layout without going through the new open path.
    fn unmarked(path: &Path, records: &Db) {
        let database = Database::create(path).unwrap();
        Disk { database }.commit(records, &[]).unwrap();
    }

    #[test]
    fn empty_restart_is_bound_to_the_first_profile() {
        for (first, other) in [
            (Namespace::Legacy, Namespace::Native34),
            (Namespace::Native34, Namespace::Legacy),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("store");
            assert!(Disk::open(&path, first).unwrap().1.is_empty());
            assert!(Disk::open(&path, other).is_err());
            assert!(Disk::open(&path, first).unwrap().1.is_empty());
        }
    }

    #[test]
    fn empty_unmarked_store_can_be_claimed_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        unmarked(&path, &Db::new());
        let (mut disk, _) = Disk::open(&path, Namespace::Native34).unwrap();
        let data = Db::from([(key(1), Value::Blob(vec![0, 255]))]);
        disk.commit(&data, &[]).unwrap();
        drop(disk);
        assert!(Disk::open(&path, Namespace::Legacy).is_err());
        assert_eq!(Disk::open(&path, Namespace::Native34).unwrap().1, data);
    }

    #[test]
    fn native34_does_not_claim_a_database_with_other_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        unmarked(&path, &Db::new());
        {
            let database = Database::open(&path).unwrap();
            let tx = database.begin_write().unwrap();
            tx.open_table(TableDefinition::<u8, u8>::new("unrelated"))
                .unwrap()
                .insert(0, 1)
                .unwrap();
            tx.commit().unwrap();
        }
        assert!(Disk::open(&path, Namespace::Native34).is_err());
    }

    #[test]
    fn invalid_or_missing_profile_row_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        for (i, rows) in [
            vec![],
            vec![(0u8, b"future".as_slice())],
            vec![(1, b"legacy".as_slice())],
            vec![(0, b"legacy".as_slice()), (1, b"native34".as_slice())],
        ]
        .into_iter()
        .enumerate()
        {
            let path = dir.path().join(i.to_string());
            let database = Database::create(&path).unwrap();
            let tx = database.begin_write().unwrap();
            tx.open_table(VALUES).unwrap();
            {
                let mut profile = tx.open_table(PROFILE).unwrap();
                for (id, value) in rows {
                    profile.insert(id, value).unwrap();
                }
            }
            tx.commit().unwrap();
            drop(database);
            assert!(Disk::open(&path, Namespace::Legacy).is_err());
            assert!(Disk::open(&path, Namespace::Native34).is_err());
        }
    }

    #[test]
    fn obsolete_only_store_is_still_legacy_after_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let seq = b"realmd:gateway:seq".to_vec();
        unmarked(&path, &Db::from([(seq, Value::Blob(vec![1]))]));
        assert!(Disk::open(&path, Namespace::Native34).is_err());
        assert!(Disk::open(&path, Namespace::Legacy).unwrap().1.is_empty());
        assert!(Disk::open(&path, Namespace::Native34).is_err());
    }

    #[test]
    fn migration_removes_legacy_traffic_and_preserves_durable_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let durable = Db::from([(key(1), Value::Blob(vec![0, 255]))]);
        let mut legacy = durable.clone();
        let stale: &[&[u8]] = &[
            b"realmd:gateway:grants",
            b"realmd:gateway:seq",
            b"realmd:gs",
            b"realmd:gs:1",
            b"realmd:gsq:1",
            b"realmd:gsreply:1",
            b"realmd:gsev",
        ];
        for &key in stale {
            legacy.insert(key.to_vec(), Value::Blob(b"stale".to_vec()));
        }
        unmarked(&path, &legacy);

        assert!(Disk::open(&path, Namespace::Native34).is_err());
        {
            let database = Database::open(&path).unwrap();
            let tx = database.begin_read().unwrap();
            assert!(matches!(
                tx.open_table(PROFILE),
                Err(TableError::TableDoesNotExist(_))
            ));
            assert_eq!(
                tx.open_table(VALUES).unwrap().len().unwrap(),
                legacy.len() as u64
            );
        }
        assert_eq!(Disk::open(&path, Namespace::Legacy).unwrap().1, durable);
        assert!(Disk::open(&path, Namespace::Native34).is_err());
        let (disk, loaded) = Disk::open(&path, Namespace::Legacy).unwrap();
        assert_eq!(loaded, durable);
        let tx = disk.database.begin_read().unwrap();
        let table = tx.open_table(VALUES).unwrap();
        for &key in stale {
            assert!(table.get(key).unwrap().is_none());
        }
    }

    #[test]
    fn invalid_namespace_aborts_migration_without_removing_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let seq = b"realmd:gateway:seq".as_slice();
        let legacy = Db::from([
            (seq.to_vec(), Value::Blob(b"12".to_vec())),
            (b"unrelated".to_vec(), Value::Blob(vec![])),
        ]);
        unmarked(&path, &legacy);
        assert!(Disk::open(&path, Namespace::Legacy).is_err());
        let database = Database::open(&path).unwrap();
        let tx = database.begin_read().unwrap();
        assert!(matches!(
            tx.open_table(PROFILE),
            Err(TableError::TableDoesNotExist(_))
        ));
        assert!(tx.open_table(VALUES).unwrap().get(seq).unwrap().is_some());
    }

    #[test]
    fn second_open_requires_the_first_handle_to_close() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let (disk, _) = Disk::open(&path, Namespace::Legacy).unwrap();
        assert!(Disk::open(&path, Namespace::Legacy).is_err());
        drop(disk);
        assert!(Disk::open(&path, Namespace::Legacy).unwrap().1.is_empty());
    }

    #[test]
    fn failed_batch_rolls_back_deletions_and_earlier_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let (mut disk, _) = Disk::open(&path, Namespace::Legacy).unwrap();
        let initial = Db::from([(key(1), Value::Blob(vec![1]))]);
        disk.commit(&initial, &[]).unwrap();
        let changes = Db::from([
            (key(2), Value::Blob(vec![2])),
            (key(3), Value::Blob(vec![0; MAX_VALUE_BYTES])),
        ]);
        assert!(disk.commit(&changes, &[key(1)]).is_err());
        drop(disk);
        assert_eq!(Disk::open(&path, Namespace::Legacy).unwrap().1, initial);
    }

    #[test]
    fn rejects_empty_invalid_and_foreign_databases() {
        let dir = tempfile::tempdir().unwrap();
        for bytes in [b"".as_slice(), b"invalid format"] {
            let path = dir.path().join(bytes.len().to_string());
            std::fs::write(&path, bytes).unwrap();
            assert!(Disk::open(&path, Namespace::Legacy).is_err());
            assert_eq!(std::fs::read(path).unwrap(), bytes);
        }
        let path = dir.path().join("foreign");
        drop(Database::create(&path).unwrap());
        assert!(Disk::open(&path, Namespace::Legacy).is_err());
    }

    #[test]
    fn rejects_malformed_trailing_and_duplicate_value_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let mut trailing = encode(&Value::Blob(vec![1])).unwrap();
        trailing.push(0);
        let mut duplicate = encode(&Value::Set([vec![1], vec![2]].into())).unwrap();
        *duplicate.last_mut().unwrap() = 1;
        for (i, bytes) in [vec![255], trailing, duplicate].into_iter().enumerate() {
            let path = dir.path().join(i.to_string());
            let (disk, _) = Disk::open(&path, Namespace::Legacy).unwrap();
            let tx = disk.database.begin_write().unwrap();
            tx.open_table(VALUES)
                .unwrap()
                .insert(key(1).as_slice(), bytes.as_slice())
                .unwrap();
            tx.commit().unwrap();
            drop(disk);
            assert!(Disk::open(&path, Namespace::Legacy).is_err());
        }
        // Blob followed by a u64 length far above the allocation budget.
        assert!(decode(&[0, 253, 255, 255, 255, 255, 255, 255, 255, 255]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn new_store_has_no_group_or_other_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let (_disk, _) = Disk::open(&path, Namespace::Legacy).unwrap();
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o077,
            0
        );
    }
}
