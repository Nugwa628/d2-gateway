//! The realm protocol sends transaction bodies as byte strings. Match the complete
//! request against known versions and execute only the corresponding Rust operation.
//! The embedded store never runs supplied code.

use super::{
    Bytes, Db, Expiry, Namespace, Reply, Result, commands,
    fence::{Access, GatewayOp},
    number, pair, roster, soj, stash_key,
};
use std::{ops::Range, sync::LazyLock};

macro_rules! script {
    ($name:literal) => {
        include_bytes!(concat!("../realm/scripts/", $name, ".lua")).as_slice()
    };
}

pub(super) static SAVE_SALE: LazyLock<Bytes> = LazyLock::new(|| {
    [
        b"local function save_character()\n".as_slice(),
        script!("save_character"),
        b"end\n",
        script!("sale"),
    ]
    .concat()
});

fn transaction(parts: &[Bytes]) -> Result<(&[Bytes], &[Bytes])> {
    let [count, body @ ..] = parts else {
        return Err("missing transaction length");
    };
    let n = usize::try_from(number(count)?).map_err(|_| "invalid key count")?;
    body.split_at_checked(n).ok_or("truncated transaction")
}

fn pair_arity(op: &[u8]) -> Option<usize> {
    match op {
        b"D2PAIR.LOAD1" => Some(5),
        b"D2PAIR.SAVE1" | b"D2PAIR.SAVE2" => Some(15),
        b"D2PAIR.SOJ1" | b"D2PAIR.SOJ2" => Some(19),
        _ => None,
    }
}

fn pair_request(prefix: &[Bytes], count: usize, namespace: Namespace) -> Result<bool> {
    let Some(op) = prefix.first().map(Vec::as_slice) else {
        return Ok(false);
    };
    let Some(arity) = pair_arity(op) else {
        return Ok(false);
    };
    if arity != count {
        return Err("invalid pair command or namespace");
    }
    if namespace == Namespace::Native34 {
        return Ok(true);
    }
    if matches!(op, b"D2PAIR.SAVE2" | b"D2PAIR.SOJ2")
        && prefix.get(10).is_none_or(|rev| rev.is_empty())
    {
        return Ok(true);
    }
    Err("invalid pair command or namespace")
}

// Zero-based positions in the full RESP array. All identifying fields precede
// the images, so framing and direct engine calls can share the same check.
// The combined sale puts its fifth key before the two save arguments.
fn save_slots(prefix: &[Bytes], count: usize, namespace: Namespace) -> Result<Range<usize>> {
    if pair_request(prefix, count, namespace)? {
        if count == 5 || prefix.len() < 7 {
            return Ok(0..0);
        }
        if !prefix[1].starts_with(b"realmd:char:")
            || !prefix[2].starts_with(b"realmd:charver:")
            || !prefix[3].starts_with(b"realmd:chars:")
            || prefix[4] != b"realmd:dirty"
            || !prefix[5].starts_with(b"realmd:stash:")
            || !prefix[6].starts_with(b"realmd:stashver:")
        {
            return Err("invalid pair save keys");
        }
        return Ok(11..15);
    }
    let (data, slots) = match prefix {
        [op, key, ..] if op == b"SET" && count == 3 && key.starts_with(b"realmd:char:") => {
            return Ok(2..3);
        }
        [op, script, n, first, second, ..] if op == b"EVAL" => {
            match (count, n.as_slice(), script.as_slice()) {
                (12 | 13, b"5", s) if s == script!("change") => (second, 11..12),
                (12, b"4", s) if s == script!("save_character") => (first, 10..12),
                (17, b"5", s) if s == SAVE_SALE.as_slice() => (first, 11..13),
                _ => return Ok(0..0),
            }
        }
        _ => return Ok(0..0),
    };
    if !data.starts_with(b"realmd:char:") {
        return Err("invalid character data key");
    }
    Ok(slots)
}

pub(super) fn save_bounds(
    prefix: &[Bytes],
    count: usize,
    namespace: Namespace,
) -> Result<Option<Range<usize>>> {
    let slot = prefix.len();
    Ok(save_slots(prefix, count, namespace)?
        .contains(&slot)
        .then(|| image_bounds(prefix, slot, namespace)))
}

fn image_bounds(prefix: &[Bytes], slot: usize, namespace: Namespace) -> Range<usize> {
    if matches!(
        prefix.first().map(Vec::as_slice),
        Some(b"D2PAIR.SAVE2" | b"D2PAIR.SOJ2")
    ) {
        // An empty stash revision means a character-only save.
        let stashless = prefix[10].is_empty();
        return match slot {
            12 => 32..33,
            13 if stashless => 0..1,
            14 if stashless || prefix[10] == b"0" => 0..1,
            14 => 32..33,
            _ => namespace.save_lengths(),
        };
    }
    // Only the fourth pair image can represent an absent prior record.
    if slot == 14 && prefix[10] == b"0" {
        return 0..1;
    }
    namespace.save_lengths()
}

/// Classify a request for the fencing boundary. Unknown shapes are never reads.
pub(super) fn access(cmd: &[Bytes]) -> Access {
    let Some((op, rest)) = cmd.split_first() else {
        return Access::Unknown;
    };
    match op.as_slice() {
        b"GET" | b"MGET" | b"SISMEMBER" | b"SMEMBERS" | b"HGET" | b"HMGET" | b"D2PAIR.LOAD1" => {
            Access::Read
        }
        b"SET" | b"INCR" | b"SADD" | b"SREM" | b"RPUSH" | b"LPOP" | b"LTRIM" | b"EXPIRE"
        | b"D2PAIR.SAVE1" | b"D2PAIR.SOJ1" | b"D2PAIR.SAVE2" | b"D2PAIR.SOJ2" => Access::Write,
        b"EVAL" => match rest.first().map(Vec::as_slice) {
            Some(s) if s == script!("names") || s == script!("snapshot") => Access::Read,
            Some(s) if s == script!("register") => Access::Gateway(GatewayOp::Register),
            Some(s) if s == script!("change") => Access::Gateway(GatewayOp::Change),
            Some(s)
                if s == script!("save_character")
                    || s == SAVE_SALE.as_slice()
                    || s == script!("load_grants")
                    || s == script!("heartbeat")
                    || s == script!("enqueue")
                    || s == script!("endpoint") =>
            {
                Access::Write
            }
            _ => Access::Unknown,
        },
        _ => Access::Unknown,
    }
}

/// Extract the `ARGV` slice of an `EVAL` command; non-`EVAL` commands have none.
pub(super) fn eval_args(cmd: &[Bytes]) -> Result<&[Bytes]> {
    match cmd {
        [op, _script, rest @ ..] if op == b"EVAL" => Ok(transaction(rest)?.1),
        _ => Ok(&[]),
    }
}

/// Declare the complete read/write set before the store starts the transaction.
pub(super) fn keys(
    cmd: &[Bytes],
    namespace: Namespace,
) -> Result<impl Iterator<Item = &Bytes> + Clone> {
    let [op, args @ ..] = cmd else {
        return Err("missing operation");
    };
    if pair_request(cmd, cmd.len(), namespace)? {
        let end = if op == b"D2PAIR.LOAD1"
            || (namespace == Namespace::Legacy
                && matches!(op.as_slice(), b"D2PAIR.SAVE2" | b"D2PAIR.SOJ2"))
        {
            5
        } else {
            7
        };
        return Ok(cmd[1..end].iter().chain(cmd.get(15)));
    }
    let declared = match op.as_slice() {
        b"EVAL" => {
            let keys = transaction(args.get(1..).ok_or("missing script")?)?.0;
            // Bound the staged read set before copying any large records.
            if keys.len() > 1 + 3 * d2_bnet::mcp_server::MAX_CHARACTER_ACTS {
                return Err("too many transaction keys");
            }
            Ok(keys)
        }
        b"MGET" if args.len() == 2 => Ok(args),
        b"MGET" => Err("invalid load arguments"),
        _ => args.get(..1).ok_or("missing key"),
    }?;
    if declared.iter().any(|key| stash_key(key))
        && (namespace != Namespace::Native34 || !matches!(op.as_slice(), b"GET" | b"MGET"))
    {
        return Err("reserved stash key");
    }
    Ok(declared.iter().chain(None))
}

pub(super) fn apply(
    db: &mut Db,
    expiry: &mut Expiry,
    cmd: &[Bytes],
    namespace: Namespace,
    expected_save_version: u32,
) -> Result<Reply> {
    for slot in save_slots(cmd, cmd.len(), namespace)? {
        if !image_bounds(cmd, slot, namespace).contains(&cmd[slot].len()) {
            return Err("invalid character save length");
        }
    }
    let [op, script, parts @ ..] = cmd else {
        return Err("missing key");
    };
    if pair_request(cmd, cmd.len(), namespace)? {
        return pair::apply_in(db, cmd, namespace, expected_save_version);
    }
    if op != b"EVAL" {
        return commands::command(db, expiry, cmd, namespace);
    }
    let (keys, args) = transaction(parts)?;
    match script.as_slice() {
        s if s == script!("register") => roster::register(db, keys, args),
        s if s == script!("names") => roster::names(db, keys, args),
        s if s == script!("snapshot") => roster::snapshot(db, keys, args, namespace),
        s if s == script!("change") => roster::change(db, keys, args),
        s if s == script!("save_character") => roster::save(db, keys, args),
        s if s == script!("load_grants") => commands::grants(db, expiry, keys, args),
        s if s == script!("heartbeat") => commands::heartbeat(db, expiry, keys, args),
        s if s == script!("enqueue") => commands::enqueue(db, expiry, keys, args),
        s if s == script!("endpoint") => commands::endpoint(db, expiry, keys, args),
        s if s == SAVE_SALE.as_slice() => soj::sale(db, keys, args, true),
        _ => Err("unknown realm transaction"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::resp;
    use d2_save::d2r::DEFAULT_VERSION;
    use std::io::{self, Write};

    fn frame(count: usize, prefix: &[Bytes]) -> Bytes {
        let mut data = format!("*{count}\r\n").into_bytes();
        for arg in prefix {
            write!(data, "${}\r\n", arg.len()).unwrap();
            data.extend_from_slice(arg);
            data.extend_from_slice(b"\r\n");
        }
        data
    }

    fn rejects_header(namespace: Namespace, count: usize, prefix: &[Bytes], length: usize) {
        let mut data = frame(count, prefix);
        write!(data, "${length}\r\nunread").unwrap();
        let mut input = data.as_slice();
        assert_eq!(
            resp::command(&mut input, namespace).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(input.ends_with(b"unread"));
    }

    #[test]
    fn save_slots_limit_both_images_before_reading_or_committing() {
        let data = b"realmd:char:alice:Hero".to_vec();
        let mut change = vec![
            b"EVAL".to_vec(),
            script!("change").to_vec(),
            b"5".to_vec(),
            b"realmd:charver:alice/Hero".to_vec(),
            data.clone(),
        ];
        change.resize(12, b"realmd:x".to_vec());
        let mut delete = change.clone();
        delete.push(b"1".to_vec());
        let mut save = vec![
            b"EVAL".to_vec(),
            script!("save_character").to_vec(),
            b"4".to_vec(),
            data.clone(),
        ];
        save.resize(12, b"realmd:x".to_vec());
        let mut sale = vec![
            b"EVAL".to_vec(),
            SAVE_SALE.to_vec(),
            b"5".to_vec(),
            data.clone(),
        ];
        sale.resize(17, b"realmd:x".to_vec());
        let set = vec![b"SET".to_vec(), data, vec![]];
        for (mut cmd, slots) in [
            (set, 2..3),
            (change, 11..12),
            (delete, 11..12),
            (save, 10..12),
            (sale, 11..13),
        ] {
            for (namespace, min, max) in [
                (Namespace::Legacy, 48, 16_383),
                (Namespace::Native34, 1, 1_048_575),
            ] {
                for len in [min, max] {
                    for slot in slots.clone() {
                        cmd[slot] = vec![0xff; len];
                    }
                    let data = frame(cmd.len(), &cmd);
                    assert_eq!(resp::command(&mut data.as_slice(), namespace).unwrap(), cmd);
                }
                for slot in slots.clone() {
                    for invalid in [min - 1, max + 1] {
                        rejects_header(namespace, cmd.len(), &cmd[..slot], invalid);
                        cmd[slot].resize(invalid, 0);
                        let mut db = Db::new();
                        assert_eq!(
                            apply(&mut db, &mut Expiry::new(), &cmd, namespace, DEFAULT_VERSION),
                            Err("invalid character save length")
                        );
                        assert!(db.is_empty());
                        cmd[slot].resize(min, 0);
                    }
                }
            }
        }
    }

    #[test]
    fn native_bulk_exception_excludes_metadata_and_unknown_commands() {
        let native = Namespace::Native34;
        let mut cmd = vec![
            b"EVAL".to_vec(),
            script!("save_character").to_vec(),
            b"4".to_vec(),
            b"realmd:char:alice:Hero".to_vec(),
        ];
        cmd.resize(10, b"realmd:x".to_vec());
        rejects_header(native, 12, &cmd[..9], 65_537);
        rejects_header(native, 13, &cmd, 65_537);
        cmd[1].push(b' ');
        rejects_header(native, 12, &cmd, 65_537);
        for op in [b"SET".as_slice(), b"RPUSH"] {
            rejects_header(native, 3, &[op.to_vec(), b"realmd:gsev".to_vec()], 65_537);
        }
    }

    fn pair_save(sale: bool) -> Vec<Bytes> {
        let mut cmd = vec![
            b"D2PAIR.SAVE1".to_vec(),
            b"realmd:char:a:Hero".to_vec(),
            b"realmd:charver:a/Hero".to_vec(),
            b"realmd:chars:a".to_vec(),
            b"realmd:dirty".to_vec(),
            b"realmd:stash:a:0".to_vec(),
            b"realmd:stashver:a:0".to_vec(),
            b"1".to_vec(),
            b"Hero".to_vec(),
            b"a/Hero".to_vec(),
            b"1".to_vec(),
        ];
        cmd.resize(15, vec![1]);
        if sale {
            cmd[0] = b"D2PAIR.SOJ1".to_vec();
            cmd.extend([
                b"realmd:soj:6".to_vec(),
                b"sale".to_vec(),
                b"1".to_vec(),
                b"2".to_vec(),
            ]);
        }
        cmd
    }

    #[test]
    fn v2_pair_frames_use_digest_slots_and_optional_stash_slots() {
        let native = Namespace::Native34;
        let mut save = pair_save(false);
        save[0] = b"D2PAIR.SAVE2".to_vec();
        assert_eq!(image_bounds(&save, 12, native), 32..33);
        // A stash revision above zero needs a digest of the stash it replaces.
        assert_eq!(image_bounds(&save, 14, native), 32..33);
        assert_eq!(image_bounds(&save, 13, native), native.save_lengths());
        assert_eq!(image_bounds(&save, 11, native), native.save_lengths());
        // A first stash and a character-only save have no baseline there.
        save[10] = b"0".to_vec();
        assert_eq!(image_bounds(&save, 14, native), 0..1);
        save[10] = Vec::new();
        assert_eq!(image_bounds(&save, 13, native), 0..1);
        assert_eq!(image_bounds(&save, 14, native), 0..1);
        // SAVE1 keeps the full images.
        let v1 = pair_save(false);
        assert_eq!(image_bounds(&v1, 12, native), native.save_lengths());
        let mut sale = pair_save(true);
        sale[0] = b"D2PAIR.SOJ2".to_vec();
        assert_eq!(image_bounds(&sale, 12, native), 32..33);
        assert_eq!(pair_arity(b"D2PAIR.SAVE2"), Some(15));
        assert_eq!(pair_arity(b"D2PAIR.SOJ2"), Some(19));
    }

    #[test]
    fn legacy_stashless_v2_save_commits_without_touching_stash_keys() {
        let legacy = Namespace::Legacy;
        let orig = vec![0xaa; 64];
        let next = vec![0xbb; 80];
        let mut db = Db::new();
        db.insert(
            b"realmd:char:alice:Hero".to_vec(),
            super::super::Value::Blob(orig.clone()),
        );
        db.insert(
            b"realmd:charver:alice/Hero".to_vec(),
            super::super::Value::Blob(b"1".to_vec()),
        );
        let digest = super::super::sha256::sha256(&orig).to_vec();
        let cmd = vec![
            b"D2PAIR.SAVE2".to_vec(),
            b"realmd:char:alice:Hero".to_vec(),
            b"realmd:charver:alice/Hero".to_vec(),
            b"realmd:chars:alice".to_vec(),
            b"realmd:dirty".to_vec(),
            b"realmd:stash:alice:sc".to_vec(),
            b"realmd:stashver:alice:sc".to_vec(),
            b"1".to_vec(),
            b"Hero".to_vec(),
            b"alice/Hero".to_vec(),
            Vec::new(),
            next.clone(),
            digest,
            Vec::new(),
            Vec::new(),
        ];
        // Keys omit stash slots on Legacy, while stashful SAVE2 is still refused.
        assert!(keys(&cmd, legacy).unwrap().eq(&cmd[1..5]));
        let reply = apply(&mut db, &mut Expiry::new(), &cmd, legacy, DEFAULT_VERSION).unwrap();
        assert_eq!(
            reply,
            Reply::Array(vec![Reply::Bulk(b"2".to_vec()), Reply::Nil])
        );
        assert_eq!(
            db.get(b"realmd:char:alice:Hero".as_slice()),
            Some(&super::super::Value::Blob(next))
        );
        assert!(!db.contains_key(b"realmd:stash:alice:sc".as_slice()));
        let mut with_stash = cmd;
        with_stash[10] = b"0".to_vec();
        with_stash[13] = vec![0xcc; 64];
        assert!(keys(&with_stash, legacy).is_err());
        assert!(apply(&mut db, &mut Expiry::new(), &with_stash, legacy, DEFAULT_VERSION).is_err());
    }

    #[test]
    fn pair_keys_and_arity_are_native_only() {
        let native = Namespace::Native34;
        let save = pair_save(false);
        let sale = pair_save(true);
        let load = vec![
            b"D2PAIR.LOAD1".to_vec(),
            save[2].clone(),
            save[1].clone(),
            save[6].clone(),
            save[5].clone(),
        ];
        assert!(keys(&load, native).unwrap().eq(&load[1..]));
        assert!(keys(&save, native).unwrap().eq(&save[1..7]));
        assert!(
            keys(&sale, native)
                .unwrap()
                .eq(sale[1..7].iter().chain([&sale[15]]))
        );
        for mut cmd in [load, save, sale] {
            assert!(keys(&cmd, Namespace::Legacy).is_err());
            assert!(
                apply(
                    &mut Db::new(),
                    &mut Expiry::new(),
                    &cmd,
                    Namespace::Legacy,
                    DEFAULT_VERSION
                )
                .is_err()
            );
            assert!(keys(&cmd[..cmd.len() - 1], native).is_err());
            cmd.push(vec![]);
            assert!(keys(&cmd, native).is_err());
        }
    }

    #[test]
    fn pair_framing_limits_all_four_images_and_only_those_images() {
        let native = Namespace::Native34;
        for sale in [false, true] {
            let mut cmd = pair_save(sale);
            cmd[11..15].fill(vec![7; 1_048_575]);
            assert_eq!(
                resp::command(&mut frame(cmd.len(), &cmd).as_slice(), native).unwrap(),
                cmd
            );
            cmd[11..15].fill(vec![1]);
            for slot in 11..15 {
                for len in [0, 1_048_576] {
                    rejects_header(native, cmd.len(), &cmd[..slot], len);
                    cmd[slot].resize(len, 0);
                    assert_eq!(
                        apply(&mut Db::new(), &mut Expiry::new(), &cmd, native, DEFAULT_VERSION),
                        Err("invalid character save length")
                    );
                    cmd[slot].resize(1, 0);
                }
            }
            rejects_header(native, cmd.len(), &cmd[..10], 65_537);
            if sale {
                rejects_header(native, cmd.len(), &cmd[..15], 65_537);
            }
            rejects_header(Namespace::Legacy, cmd.len(), &cmd[..11], 65_537);
            rejects_header(native, cmd.len() + 1, &cmd[..11], 65_537);
            for slot in 0..7 {
                let mut bad = cmd[..11].to_vec();
                bad[slot][0] = b'?';
                rejects_header(native, cmd.len(), &bad, 65_537);
            }
            cmd[10] = b"0".to_vec();
            rejects_header(native, cmd.len(), &cmd[..14], 1);
            cmd[14].clear();
            assert_eq!(
                resp::command(&mut frame(cmd.len(), &cmd).as_slice(), native).unwrap(),
                cmd
            );
        }
    }

    #[test]
    fn only_exact_transactions_can_change_records() {
        let mut db = Db::new();
        let mut expiry = Expiry::new();
        let mut cmd = [
            b"EVAL".to_vec(),
            script!("register").to_vec(),
            b"2".to_vec(),
            b"realmd:gateway:account:hero".to_vec(),
            b"realmd:chars:hero".to_vec(),
            vec![1; 20],
        ];
        assert!(keys(&cmd, Namespace::Legacy).unwrap().eq(&cmd[3..5]));
        cmd[1].push(b' ');
        assert!(apply(&mut db, &mut expiry, &cmd, Namespace::Legacy, DEFAULT_VERSION).is_err());
        assert!(db.is_empty());
        cmd[1].pop();
        assert_eq!(
            apply(&mut db, &mut expiry, &cmd, Namespace::Legacy, DEFAULT_VERSION),
            Ok(Reply::Int(1))
        );
        assert_eq!(
            apply(&mut db, &mut expiry, &cmd, Namespace::Legacy, DEFAULT_VERSION),
            Ok(Reply::Int(0))
        );
        for invalid in ["4", "-1", "9223372036854775808"] {
            cmd[2] = invalid.as_bytes().to_vec();
            assert!(keys(&cmd, Namespace::Legacy).is_err());
        }
    }
}
