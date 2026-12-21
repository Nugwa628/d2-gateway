//! Native transactions for gateway registration, character selection and game-host saves.

use super::{Bytes, Db, Namespace, Reply, Result, Value, blob, index, members, number};

const ARITY: &str = "wrong number of script keys or arguments";

pub(super) fn register(db: &mut Db, keys: &[Bytes], args: &[Bytes]) -> Result<Reply> {
    let ([account, roster], [verifier]) = (keys, args) else {
        return Err(ARITY);
    };
    // A legacy roster without a verifier must never be claimed by registering.
    if db.contains_key(roster) || db.contains_key(account) {
        return Ok(Reply::Int(0));
    }
    db.insert(account.clone(), Value::Blob(verifier.clone()));
    Ok(Reply::Int(1))
}

pub(super) fn names(db: &mut Db, keys: &[Bytes], args: &[Bytes]) -> Result<Reply> {
    let ([roster], [limit]) = (keys, args) else {
        return Err(ARITY);
    };
    let entries = members(db, roster)?;
    if entries.map_or(0, |set| set.len()) as i64 > number(limit)? {
        return Err("oversized character roster");
    }
    Ok(Reply::Array(
        entries
            .into_iter()
            .flatten()
            .cloned()
            .map(Reply::Bulk)
            .collect(),
    ))
}

pub(super) fn snapshot(
    db: &mut Db,
    keys: &[Bytes],
    args: &[Bytes],
    namespace: Namespace,
) -> Result<Reply> {
    let ([roster, records @ ..], [account, max, names @ ..]) = (keys, args) else {
        return Err(ARITY);
    };
    let (records, remainder) = records.as_chunks::<3>();
    if !remainder.is_empty() || records.len() != names.len() {
        return Err(ARITY);
    }
    let entries = members(db, roster)?;
    if entries.map_or(0, |set| set.len()) != names.len() {
        return Ok(Reply::Nil);
    }
    let mut lengths = namespace.save_lengths();
    lengths.end = lengths.end.min(usize::try_from(number(max)?).unwrap_or(0));
    let mut rows = Vec::with_capacity(names.len());
    for (name, record) in names.iter().zip(records) {
        if !entries.is_some_and(|set| set.contains(name)) {
            return Ok(Reply::Nil);
        }
        rows.push(snapshot_row(db, record, account, name, &lengths)?);
    }
    Ok(Reply::Array(rows))
}

// Missing reservations are valid on older records. Hide a conflicting or
// oversized record without changing the order of the other rows.
fn snapshot_row(
    db: &Db,
    [revision, data, owner]: &[Bytes; 3],
    account: &[u8],
    name: &[u8],
    lengths: &std::ops::Range<usize>,
) -> Result<Reply> {
    let hidden = || Reply::Array(vec![Reply::Nil, Reply::Nil]);
    if let Some(member) = blob(db, owner)?
        && member
            .strip_prefix(account)
            .and_then(|s| s.strip_prefix(b"/"))
            != Some(name)
    {
        return Ok(hidden());
    }
    let version = blob(db, revision)?;
    if version.is_some_and(|v| v.len() > 19) {
        return Ok(hidden());
    }
    let image = blob(db, data)?;
    if !lengths.contains(&image.map_or(0, <[u8]>::len)) {
        return Ok(hidden());
    }
    Ok(Reply::Array(
        [version, image]
            .map(|v| v.map_or(Reply::Nil, |bytes| Reply::Bulk(bytes.to_vec())))
            .into(),
    ))
}

// Compare the original decimal bytes first. Only a successful mutation needs
// the signed integer conversion and overflow check of INCR.
pub(super) const REVISION_OVERFLOW: &str = "character revision overflow";

fn next_revision(current: &[u8]) -> Result<Bytes> {
    let next = number(current)?.checked_add(1).ok_or(REVISION_OVERFLOW)?;
    Ok(next.to_string().into_bytes())
}

pub(super) fn change(db: &mut Db, keys: &[Bytes], args: &[Bytes]) -> Result<Reply> {
    let ([revision, data, owner, roster, dirty], [member, name, limit, image, tail @ ..]) =
        (keys, args)
    else {
        return Err(ARITY);
    };
    let expected = match tail {
        [] => None,
        [version] => Some(version),
        _ => return Err(ARITY),
    };
    let current = blob(db, revision)?.unwrap_or(b"0");
    if current != b"0"
        && (current.is_empty()
            || current.starts_with(b"0")
            || !current.iter().all(u8::is_ascii_digit))
    {
        return Err("invalid character revision");
    }
    let reservation = blob(db, owner)?;
    if let Some(expected) = expected {
        if reservation.is_some_and(|v| v != member.as_slice())
            || !members(db, roster)?.is_some_and(|set| set.contains(name))
            || current != expected.as_slice()
            || blob(db, data)? != Some(image.as_slice())
        {
            return Ok(Reply::Int(0));
        }
    } else {
        if reservation.is_some() || db.contains_key(data) {
            return Ok(Reply::Int(0));
        }
        let entries = members(db, roster)?;
        if entries.map_or(0, |set| set.len()) as i64 >= number(limit)?
            || entries
                .into_iter()
                .flatten()
                .any(|entry| entry.eq_ignore_ascii_case(name))
        {
            return Ok(Reply::Int(0));
        }
    }
    members(db, dirty).map_err(|_| "invalid dirty index type")?;
    // Retain the incremented revision even when deleting. Reusing the same
    // name and starter image must not make an old game host's save valid.
    let next = next_revision(current)?;
    db.insert(revision.clone(), Value::Blob(next));
    let create = expected.is_none();
    if create {
        db.insert(data.clone(), Value::Blob(image.clone()));
        db.insert(owner.clone(), Value::Blob(member.clone()));
    } else {
        db.remove(data);
        db.remove(owner);
    }
    index(db, roster, name, create)?;
    index(db, dirty, member, create)?;
    Ok(Reply::Int(1))
}

pub(super) fn save(db: &mut Db, keys: &[Bytes], args: &[Bytes]) -> Result<Reply> {
    let ([data, revision, roster, dirty], [expected, name, member, image, original]) = (keys, args)
    else {
        return Err(ARITY);
    };
    let current = blob(db, revision)?.unwrap_or(b"0");
    if current != expected.as_slice() || blob(db, data)? != Some(original.as_slice()) {
        return Ok(Reply::Nil);
    }
    for key in [roster, dirty] {
        members(db, key).map_err(|_| "invalid character save index type")?;
    }
    let next = next_revision(current)?;
    db.insert(revision.clone(), Value::Blob(next.clone()));
    db.insert(data.clone(), Value::Blob(image.clone()));
    index(db, roster, name, true)?;
    index(db, dirty, member, true)?;
    Ok(Reply::Bulk(next))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REV: &[u8] = b"realmd:charver:alice/Rook";
    const DATA: &[u8] = b"realmd:char:alice:Rook";
    const OWNER: &[u8] = b"realmd:charowner:rook";
    const ROSTER: &[u8] = b"realmd:chars:alice";
    const DIRTY: &[u8] = b"realmd:dirty";
    const MEMBER: &[u8] = b"alice/Rook";
    const NAME: &[u8] = b"Rook";
    const START: &[u8] = b"\0\xff\r\n";

    fn bytes<const N: usize>(parts: [&[u8]; N]) -> [Bytes; N] {
        parts.map(<[u8]>::to_vec)
    }

    #[test]
    fn register_preserves_verifiers_and_unclaimed_rosters() -> Result<()> {
        let mut db = Db::new();
        let keys = bytes([b"realmd:gateway:account:alice", ROSTER]);
        let verifier = [vec![0xff; 20]];
        index(&mut db, ROSTER, NAME, true)?;
        assert_eq!(register(&mut db, &keys, &verifier)?, Reply::Int(0));
        assert!(!db.contains_key(&keys[0]));
        index(&mut db, ROSTER, NAME, false)?;
        assert_eq!(register(&mut db, &keys, &verifier)?, Reply::Int(1));
        assert_eq!(register(&mut db, &keys, &[vec![0; 20]])?, Reply::Int(0));
        assert_eq!(blob(&db, &keys[0])?, Some(verifier[0].as_slice()));
        Ok(())
    }

    #[test]
    fn roster_bounds_membership_and_snapshot_visibility() -> Result<()> {
        let mut db = Db::new();
        let keys = bytes([ROSTER, REV, DATA, OWNER]);
        let args = bytes([b"alice", b"5", NAME]);
        let hidden = Reply::Array(vec![Reply::Array(vec![Reply::Nil, Reply::Nil])]);
        assert_eq!(
            names(&mut db, &keys[..1], &bytes([b"1"]))?,
            Reply::Array(vec![])
        );
        assert_eq!(
            snapshot(&mut db, &keys, &args, Namespace::Native34)?,
            Reply::Nil
        );
        index(&mut db, ROSTER, NAME, true)?;
        assert_eq!(
            names(&mut db, &keys[..1], &bytes([b"1"]))?,
            Reply::Array(vec![Reply::Bulk(NAME.to_vec())])
        );
        assert!(names(&mut db, &keys[..1], &bytes([b"0"])).is_err());
        assert_eq!(
            snapshot(
                &mut db,
                &keys,
                &bytes([b"alice", b"5", b"Other"]),
                Namespace::Native34
            )?,
            Reply::Nil
        );

        db.insert(DATA.to_vec(), Value::Blob(START.to_vec()));
        assert_eq!(
            snapshot(&mut db, &keys, &args, Namespace::Native34)?,
            Reply::Array(vec![Reply::Array(vec![
                Reply::Nil,
                Reply::Bulk(START.to_vec())
            ])])
        );
        assert_eq!(
            snapshot(
                &mut db,
                &keys,
                &bytes([b"alice", b"4", NAME]),
                Namespace::Native34
            )?,
            hidden
        );
        db.insert(REV.to_vec(), Value::Blob(vec![b'1'; 20]));
        assert_eq!(
            snapshot(&mut db, &keys, &args, Namespace::Native34)?,
            hidden
        );
        db.insert(REV.to_vec(), Value::Blob(vec![b'1'; 19]));
        db.insert(OWNER.to_vec(), Value::Blob(b"bob/Rook".to_vec()));
        assert_eq!(
            snapshot(&mut db, &keys, &args, Namespace::Native34)?,
            hidden
        );
        db.insert(OWNER.to_vec(), Value::Blob(MEMBER.to_vec()));
        assert_eq!(
            snapshot(&mut db, &keys, &args, Namespace::Native34)?,
            Reply::Array(vec![Reply::Array(vec![
                Reply::Bulk(vec![b'1'; 19]),
                Reply::Bulk(START.to_vec())
            ])])
        );
        Ok(())
    }

    #[test]
    fn snapshot_cannot_expand_namespace_limits() -> Result<()> {
        let mut db = Db::new();
        index(&mut db, ROSTER, NAME, true)?;
        let keys = bytes([ROSTER, REV, DATA, OWNER]);
        let args = bytes([b"alice", b"9999999", NAME]);
        let hidden = Reply::Array(vec![Reply::Array(vec![Reply::Nil, Reply::Nil])]);
        for (namespace, len) in [
            (Namespace::Legacy, 47),
            (Namespace::Legacy, 16_384),
            (Namespace::Native34, 0),
            (Namespace::Native34, 1_048_576),
        ] {
            db.insert(DATA.to_vec(), Value::Blob(vec![0; len]));
            assert_eq!(snapshot(&mut db, &keys, &args, namespace)?, hidden);
        }
        Ok(())
    }

    #[test]
    fn snapshot_keeps_requested_order_and_hides_only_the_conflicting_row() -> Result<()> {
        let mut db = Db::new();
        index(&mut db, ROSTER, b"Ash", true)?;
        index(&mut db, ROSTER, NAME, true)?;
        db.insert(DATA.to_vec(), Value::Blob(START.to_vec()));
        let keys = bytes([
            ROSTER,
            REV,
            DATA,
            OWNER,
            b"realmd:charver:alice/Ash",
            b"realmd:char:alice:Ash",
            b"realmd:charowner:ash",
        ]);
        db.insert(keys[5].clone(), Value::Blob(b"other".to_vec()));
        db.insert(keys[6].clone(), Value::Blob(b"bob/Ash".to_vec()));
        let args = bytes([b"alice", b"16", NAME, b"Ash"]);
        assert_eq!(
            snapshot(&mut db, &keys, &args, Namespace::Native34)?,
            Reply::Array(vec![
                Reply::Array(vec![Reply::Nil, Reply::Bulk(START.to_vec())]),
                Reply::Array(vec![Reply::Nil, Reply::Nil]),
            ])
        );
        assert!(snapshot(&mut db, &keys[..6], &args, Namespace::Native34).is_err());
        Ok(())
    }

    #[test]
    fn creation_checks_capacity_case_and_reservations() -> Result<()> {
        let mut db = Db::new();
        let keys = bytes([REV, DATA, OWNER, ROSTER, DIRTY]);
        let create = bytes([MEMBER, NAME, b"1", START]);
        index(&mut db, ROSTER, b"Other", true)?;
        assert_eq!(change(&mut db, &keys, &create)?, Reply::Int(0));
        index(&mut db, ROSTER, b"Other", false)?;
        index(&mut db, ROSTER, b"ROOK", true)?;
        assert_eq!(
            change(&mut db, &keys, &bytes([MEMBER, NAME, b"2", START]))?,
            Reply::Int(0)
        );
        index(&mut db, ROSTER, b"ROOK", false)?;
        db.insert(OWNER.to_vec(), Value::Blob(b"bob/Rook".to_vec()));
        assert_eq!(change(&mut db, &keys, &create)?, Reply::Int(0));
        db.remove(OWNER);
        db.insert(DATA.to_vec(), Value::Blob(START.to_vec()));
        assert_eq!(change(&mut db, &keys, &create)?, Reply::Int(0));
        assert_eq!(db.len(), 1);
        Ok(())
    }

    #[test]
    fn deletion_and_identical_recreation_fence_an_old_host() -> Result<()> {
        let mut db = Db::new();
        let keys = bytes([REV, DATA, OWNER, ROSTER, DIRTY]);
        let create = bytes([MEMBER, NAME, b"1", START]);
        let delete = bytes([MEMBER, NAME, b"1", START, b"1"]);
        assert_eq!(change(&mut db, &keys, &create)?, Reply::Int(1));
        assert_eq!(blob(&db, OWNER)?, Some(MEMBER));
        assert!(members(&db, DIRTY)?.unwrap().contains(MEMBER));
        let before = db.clone();
        for stale in [
            bytes([MEMBER, NAME, b"1", START, b"0"]),
            bytes([MEMBER, NAME, b"1", b"different", b"1"]),
            bytes([b"bob/Rook", NAME, b"1", START, b"1"]),
            bytes([MEMBER, b"Other", b"1", START, b"1"]),
        ] {
            assert_eq!(change(&mut db, &keys, &stale)?, Reply::Int(0));
            assert_eq!(db, before);
        }
        assert_eq!(change(&mut db, &keys, &delete)?, Reply::Int(1));
        assert_eq!(db, Db::from([(REV.to_vec(), Value::Blob(b"2".to_vec()))]));
        assert_eq!(change(&mut db, &keys, &create)?, Reply::Int(1));
        assert_eq!(blob(&db, REV)?, Some(b"3".as_slice()));
        let before = db.clone();
        let host = bytes([DATA, REV, ROSTER, DIRTY]);
        let delayed = bytes([b"1", NAME, MEMBER, b"new", START]);
        assert_eq!(save(&mut db, &host, &delayed)?, Reply::Nil);
        assert_eq!(db, before);
        Ok(())
    }

    #[test]
    fn host_save_checks_exact_image_and_revision_and_indexes_the_result() -> Result<()> {
        let mut db = Db::new();
        let keys = bytes([DATA, REV, ROSTER, DIRTY]);
        let first = bytes([b"0", NAME, MEMBER, b"second", START]);
        assert_eq!(save(&mut db, &keys, &first)?, Reply::Nil);
        db.insert(DATA.to_vec(), Value::Blob(START.to_vec()));
        assert_eq!(save(&mut db, &keys, &first)?, Reply::Bulk(b"1".to_vec()));
        assert_eq!(blob(&db, DATA)?, Some(b"second".as_slice()));
        assert!(members(&db, ROSTER)?.unwrap().contains(NAME));
        assert!(members(&db, DIRTY)?.unwrap().contains(MEMBER));
        assert!(!db.contains_key(OWNER));

        let high = b"9007199254740993";
        db.insert(REV.to_vec(), Value::Blob(high.to_vec()));
        let before = db.clone();
        for stale in [
            bytes([b"9007199254740992", NAME, MEMBER, START, b"second"]),
            bytes([high, NAME, MEMBER, START, b"wrong"]),
        ] {
            assert_eq!(save(&mut db, &keys, &stale)?, Reply::Nil);
            assert_eq!(db, before);
        }
        let valid = bytes([high, NAME, MEMBER, START, b"second"]);
        assert_eq!(
            save(&mut db, &keys, &valid)?,
            Reply::Bulk(b"9007199254740994".to_vec())
        );
        assert_eq!(blob(&db, REV)?, Some(b"9007199254740994".as_slice()));
        assert_eq!(blob(&db, DATA)?, Some(START));
        // The game host did not create an owner record.
        let delete = bytes([MEMBER, NAME, b"1", START, b"9007199254740994"]);
        assert_eq!(
            change(&mut db, &bytes([REV, DATA, OWNER, ROSTER, DIRTY]), &delete)?,
            Reply::Int(1)
        );
        assert_eq!(blob(&db, REV)?, Some(b"9007199254740995".as_slice()));
        Ok(())
    }

    #[test]
    fn invalid_indexes_and_revisions_fail_before_writing() {
        let keys = bytes([REV, DATA, OWNER, ROSTER, DIRTY]);
        let host = bytes([DATA, REV, ROSTER, DIRTY]);
        for (key, value, version) in [
            (DIRTY, b"wrong".as_slice(), b"0".as_slice()),
            (ROSTER, b"wrong", b"0"),
            (REV, b"01", b"01"),
            (REV, b"9223372036854775807", b"9223372036854775807"),
        ] {
            let mut db = Db::from([(key.to_vec(), Value::Blob(value.to_vec()))]);
            let before = db.clone();
            assert!(change(&mut db, &keys, &bytes([MEMBER, NAME, b"1", START])).is_err());
            assert_eq!(db, before);
            db.insert(DATA.to_vec(), Value::Blob(START.to_vec()));
            let before = db.clone();
            assert!(
                save(
                    &mut db,
                    &host,
                    &bytes([version, NAME, MEMBER, b"new", START])
                )
                .is_err()
            );
            assert_eq!(db, before);
        }
    }
}
