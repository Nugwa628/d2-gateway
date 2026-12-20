//! Ordinary realm store requests and the three game discovery/queue transactions.
//! The caller has already checked key namespaces and pruned expired entries.

use std::time::{Duration, Instant, UNIX_EPOCH};

use super::{Bytes, Db, Expiry, Namespace, Reply, Result, Value, blob, index, members, number};

const ARITY: &str = "wrong number of script keys or arguments";
const TYPE: &str = "wrong realm value type";

pub(super) fn command(
    db: &mut Db,
    expiry: &mut Expiry,
    cmd: &[Bytes],
    namespace: Namespace,
) -> Result<Reply> {
    let Some((name, args)) = cmd.split_first() else {
        return Err("empty command");
    };
    let read = |key: &Bytes| -> Result<Reply> {
        let Some(bytes) = blob(db, key)? else {
            return Ok(Reply::Nil);
        };
        if key.starts_with(b"realmd:char:") && !namespace.save_lengths().contains(&bytes.len()) {
            return Ok(Reply::Nil);
        }
        Ok(Reply::Bulk(bytes.to_vec()))
    };
    match (name.as_slice(), args) {
        (b"GET", [key]) => read(key),
        (b"MGET", [version, data]) => {
            // MGET returns nil for non-strings as well as missing keys.
            Ok(Reply::Array(vec![
                read(version).unwrap_or(Reply::Nil),
                read(data).unwrap_or(Reply::Nil),
            ]))
        }
        (b"SET", [key, value]) => {
            db.insert(key.clone(), Value::Blob(value.clone()));
            expiry.remove(key);
            Ok(Reply::Ok)
        }
        (b"SET", [key, value, unit, ttl]) if unit.eq_ignore_ascii_case(b"PX") => {
            let until = deadline(number(ttl)?)?;
            db.insert(key.clone(), Value::Blob(value.clone()));
            expiry.insert(key.clone(), until);
            Ok(Reply::Ok)
        }
        (b"INCR", [key]) => {
            let next = number(blob(db, key)?.unwrap_or(b"0"))?
                .checked_add(1)
                .ok_or("integer overflow")?;
            db.insert(key.clone(), Value::Blob(next.to_string().into_bytes()));
            Ok(Reply::Int(next))
        }
        (b"SADD" | b"SREM", [key, member]) => {
            let changed = index(db, key, member, name == b"SADD")?;
            if !db.contains_key(key) {
                expiry.remove(key);
            }
            Ok(Reply::Int(i64::from(changed)))
        }
        (b"SISMEMBER", [key, member]) => {
            let found = members(db, key)?.is_some_and(|set| set.contains(member));
            Ok(Reply::Int(i64::from(found)))
        }
        (b"SMEMBERS", [key]) => list_members(db, key, i64::MAX),
        (b"HGET", [key, _]) | (b"HMGET", [key, _, ..]) => {
            let hash = match db.get(key) {
                Some(Value::Hash(hash)) => Some(hash),
                None => None,
                _ => return Err(TYPE),
            };
            let field = |key: &Bytes| {
                hash.and_then(|h| h.get(key))
                    .cloned()
                    .map_or(Reply::Nil, Reply::Bulk)
            };
            if name == b"HGET" {
                Ok(field(&args[1]))
            } else {
                Ok(Reply::Array(args[1..].iter().map(field).collect()))
            }
        }
        (b"RPUSH", [key, packets @ ..]) if !packets.is_empty() => {
            let Value::List(queue) = db
                .entry(key.clone())
                .or_insert_with(|| Value::List(Default::default()))
            else {
                return Err(TYPE);
            };
            queue.extend(packets.iter().cloned());
            Ok(Reply::Int(queue.len() as i64))
        }
        (b"LPOP", [key]) => {
            let Some(value) = db.get_mut(key) else {
                return Ok(Reply::Nil);
            };
            let Value::List(queue) = value else {
                return Err(TYPE);
            };
            let packet = queue.pop_front();
            if queue.is_empty() {
                remove(db, expiry, key);
            }
            Ok(packet.map_or(Reply::Nil, Reply::Bulk))
        }
        (b"LTRIM", [key, start, stop]) => trim(db, expiry, key, number(start)?, number(stop)?),
        (b"EXPIRE", [key, seconds]) => {
            let seconds = number(seconds)?;
            if !db.contains_key(key) {
                return Ok(Reply::Int(0));
            }
            if seconds <= 0 {
                remove(db, expiry, key);
            } else {
                let ms = seconds.checked_mul(1000).ok_or("expiry overflow")?;
                expiry.insert(key.clone(), deadline(ms)?);
            }
            Ok(Reply::Int(1))
        }
        _ => Err("unsupported realm command or arguments"),
    }
}

fn get(db: &Db, key: &[u8]) -> Result<Reply> {
    Ok(blob(db, key)?.map_or(Reply::Nil, |bytes| Reply::Bulk(bytes.to_vec())))
}

fn remove(db: &mut Db, expiry: &mut Expiry, key: &[u8]) {
    db.remove(key);
    expiry.remove(key);
}

fn trim(db: &mut Db, expiry: &mut Expiry, key: &[u8], start: i64, stop: i64) -> Result<Reply> {
    let Some(value) = db.get_mut(key) else {
        return Ok(Reply::Ok);
    };
    let Value::List(queue) = value else {
        return Err(TYPE);
    };
    // Negative offsets count from the original tail. The stop is inclusive.
    let len = queue.len() as i64;
    let offset = |n: i64| if n < 0 { len + n } else { n };
    let end = offset(stop).saturating_add(1).clamp(0, len);
    let begin = offset(start).clamp(0, end);
    queue.truncate(end as usize);
    queue.drain(..begin as usize);
    if queue.is_empty() {
        remove(db, expiry, key);
    }
    Ok(Reply::Ok)
}

fn deadline(ms: i64) -> Result<Instant> {
    if ms <= 0 {
        return Err("invalid expiry");
    }
    // The wire expiry must fit an absolute signed millisecond timestamp,
    // even on platforms whose monotonic clock can represent a later date.
    let now_ms = UNIX_EPOCH.elapsed().unwrap_or_default().as_millis();
    if now_ms + ms as u128 > i64::MAX as u128 {
        return Err("expiry overflow");
    }
    Instant::now()
        .checked_add(Duration::from_millis(ms as u64))
        .ok_or("expiry overflow")
}

// A persistent registration cannot substitute for a host with positive PTTL.
fn live(expiry: &Expiry, host: &[u8]) -> bool {
    expiry
        .get(host)
        .is_some_and(|until| until.saturating_duration_since(Instant::now()).as_millis() > 0)
}

pub(super) fn heartbeat(
    db: &mut Db,
    expiry: &mut Expiry,
    keys: &[Bytes],
    args: &[Bytes],
) -> Result<Reply> {
    let ([host], []) = (keys, args) else {
        return Err(ARITY);
    };
    if live(expiry, host) {
        get(db, host)
    } else {
        Ok(Reply::Nil)
    }
}

pub(super) fn endpoint(
    db: &mut Db,
    expiry: &mut Expiry,
    keys: &[Bytes],
    args: &[Bytes],
) -> Result<Reply> {
    let ([endpoint], []) = (keys, args) else {
        return Err(ARITY);
    };
    if !endpoint.starts_with(b"gs-endpoint:") {
        return Err("invalid endpoint key");
    }
    if live(expiry, endpoint) {
        get(db, endpoint)
    } else {
        Ok(Reply::Nil)
    }
}

pub(super) fn enqueue(
    db: &mut Db,
    expiry: &mut Expiry,
    keys: &[Bytes],
    args: &[Bytes],
) -> Result<Reply> {
    let ([host, queue, reply, grants], [expected, request, ttl, grant]) = (keys, args) else {
        return Err(ARITY);
    };
    if blob(db, host)? != Some(expected.as_slice())
        || !live(expiry, host)
        || db.contains_key(queue)
        || db.contains_key(reply)
    {
        return Ok(Reply::Int(0));
    }
    let until = deadline(number(ttl)?)?;
    if !grant.is_empty() {
        if grants == queue {
            return Err(TYPE);
        }
        index(db, grants, grant, true)?;
    }
    db.insert(queue.clone(), Value::List([request.clone()].into()));
    expiry.insert(queue.clone(), until);
    Ok(Reply::Int(1))
}

pub(super) fn grants(
    db: &mut Db,
    _expiry: &mut Expiry,
    keys: &[Bytes],
    args: &[Bytes],
) -> Result<Reply> {
    let ([key], [limit]) = (keys, args) else {
        return Err(ARITY);
    };
    list_members(db, key, number(limit)?)
}

fn list_members(db: &Db, key: &[u8], limit: i64) -> Result<Reply> {
    let set = members(db, key)?;
    if set.map_or(0, |entries| entries.len()) as i64 > limit {
        return Err("oversized gateway grant set");
    }
    Ok(Reply::Array(
        set.into_iter()
            .flatten()
            .cloned()
            .map(Reply::Bulk)
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Reply::{Array, Bulk, Int, Nil};

    fn bytes<const N: usize>(parts: [&[u8]; N]) -> [Bytes; N] {
        parts.map(<[u8]>::to_vec)
    }

    #[derive(Default)]
    struct Store {
        db: Db,
        expiry: Expiry,
    }

    impl Store {
        fn run<const N: usize>(&mut self, args: [&[u8]; N]) -> Result<Reply> {
            command(
                &mut self.db,
                &mut self.expiry,
                &bytes(args),
                Namespace::Legacy,
            )
        }
    }

    #[test]
    fn binary_load_counter_and_replacement_expiry() -> Result<()> {
        let mut s = Store::default();
        let image = b"\xff\0\r\n";
        assert_eq!(s.run([b"GET", b"v"])?, Nil);
        assert_eq!(s.run([b"SET", b"data", image])?, Reply::Ok);
        assert_eq!(
            s.run([b"MGET", b"v", b"data"])?,
            Array(vec![Nil, Bulk(image.to_vec())])
        );
        assert_eq!(s.run([b"INCR", b"v"])?, Int(1));
        s.run([b"SET", b"v", b"9007199254740992", b"PX", b"90000"])?;
        let until = s.expiry[b"v".as_slice()];
        assert_eq!(s.run([b"INCR", b"v"])?, Int(9007199254740993));
        assert_eq!(s.expiry[b"v".as_slice()], until);
        assert_eq!(s.run([b"GET", b"v"])?, Bulk(b"9007199254740993".to_vec()));
        s.run([b"SET", b"v", b"9223372036854775807"])?;
        assert!(s.expiry.is_empty());
        assert!(s.run([b"INCR", b"v"]).is_err());
        assert_eq!(
            s.run([b"GET", b"v"])?,
            Bulk(b"9223372036854775807".to_vec())
        );
        Ok(())
    }

    #[test]
    fn membership_counts_and_last_removal() -> Result<()> {
        let mut s = Store::default();
        assert_eq!(s.run([b"SADD", b"gs", b"7"])?, Int(1));
        assert_eq!(s.run([b"SADD", b"gs", b"7"])?, Int(0));
        assert_eq!(s.run([b"SISMEMBER", b"gs", b"7"])?, Int(1));
        assert_eq!(
            s.run([b"SMEMBERS", b"gs"])?,
            Array(vec![Bulk(b"7".to_vec())])
        );
        assert!(s.run([b"GET", b"gs"]).is_err());
        assert_eq!(s.run([b"MGET", b"gs", b"x"])?, Array(vec![Nil, Nil]));
        s.run([b"EXPIRE", b"gs", b"30"])?;
        assert_eq!(s.run([b"SREM", b"gs", b"7"])?, Int(1));
        assert_eq!(s.run([b"SREM", b"gs", b"7"])?, Int(0));
        assert!(s.db.is_empty() && s.expiry.is_empty());
        Ok(())
    }

    #[test]
    fn hash_reads_keep_missing_and_repeated_fields_in_order() -> Result<()> {
        let mut s = Store::default();
        assert_eq!(s.run([b"HGET", b"h", b"head"])?, Nil);
        assert_eq!(s.run([b"HMGET", b"h", b"1"])?, Array(vec![Nil]));
        let head = b"1:0".to_vec();
        s.db.insert(
            b"h".to_vec(),
            Value::Hash([(b"head".to_vec(), head.clone())].into()),
        );
        assert_eq!(s.run([b"HGET", b"h", b"head"])?, Bulk(head.clone()));
        assert_eq!(
            s.run([b"HMGET", b"h", b"head", b"2", b"head"])?,
            Array(vec![Bulk(head.clone()), Nil, Bulk(head)])
        );
        s.run([b"SET", b"h", b"bad"])?;
        assert!(s.run([b"HGET", b"h", b"head"]).is_err());
        Ok(())
    }

    #[test]
    fn event_window_preserves_order_and_removes_empty_lists() -> Result<()> {
        let mut s = Store::default();
        assert_eq!(s.run([b"EXPIRE", b"q", b"3600"])?, Int(0));
        assert_eq!(s.run([b"RPUSH", b"q", b"a", b"b", b"c"])?, Int(3));
        let before = Instant::now();
        assert_eq!(s.run([b"EXPIRE", b"q", b"3600"])?, Int(1));
        let until = s.expiry[b"q".as_slice()];
        assert!(until >= before + Duration::from_secs(3600));
        assert_eq!(s.run([b"LTRIM", b"q", b"-2", b"-1"])?, Reply::Ok);
        assert_eq!(s.run([b"LPOP", b"q"])?, Bulk(b"b".to_vec()));
        assert_eq!(s.expiry[b"q".as_slice()], until);
        assert_eq!(s.run([b"LPOP", b"q"])?, Bulk(b"c".to_vec()));
        assert_eq!(s.run([b"LPOP", b"q"])?, Nil);
        assert!(s.db.is_empty() && s.expiry.is_empty());
        s.run([b"RPUSH", b"q", b"a", b"b"])?;
        s.run([b"EXPIRE", b"q", b"1"])?;
        s.run([b"LTRIM", b"q", b"0", b"-3"])?;
        assert!(s.db.is_empty() && s.expiry.is_empty());
        s.run([b"SET", b"q", b"value", b"PX", b"100"])?;
        assert_eq!(s.run([b"EXPIRE", b"q", b"0"])?, Int(1));
        assert!(s.db.is_empty() && s.expiry.is_empty());
        Ok(())
    }

    #[test]
    fn enqueue_requires_a_live_matching_host_and_vacant_queue_and_reply() -> Result<()> {
        let mut s = Store::default();
        let keys = bytes([b"host", b"q", b"reply", b"grants"]);
        let args = bytes([b"live", b"\0\xff", b"5000", b"seat"]);
        let attempt = |s: &mut Store| enqueue(&mut s.db, &mut s.expiry, &keys, &args);
        let lookup = |s: &mut Store| heartbeat(&mut s.db, &mut s.expiry, &keys[..1], &[]);
        s.run([b"SET", b"host", b"live"])?;
        assert_eq!(lookup(&mut s)?, Nil);
        assert_eq!(attempt(&mut s)?, Int(0));
        s.expiry.insert(keys[0].clone(), Instant::now());
        assert_eq!(lookup(&mut s)?, Nil);
        assert_eq!(attempt(&mut s)?, Int(0));
        s.run([b"SET", b"host", b"other", b"PX", b"90000"])?;
        assert_eq!(attempt(&mut s)?, Int(0));
        s.run([b"SET", b"host", b"live", b"PX", b"90000"])?;
        assert_eq!(lookup(&mut s)?, Bulk(args[0].clone()));
        s.run([b"SET", b"reply", b"late"])?;
        assert_eq!(attempt(&mut s)?, Int(0));
        s.run([b"EXPIRE", b"reply", b"0"])?;
        assert!(!s.db.contains_key(&keys[1]) && !s.db.contains_key(&keys[3]));

        let before = Instant::now();
        assert_eq!(attempt(&mut s)?, Int(1));
        let until = s.expiry[&keys[1]];
        assert!(
            (before + Duration::from_secs(5)..=Instant::now() + Duration::from_secs(5))
                .contains(&until)
        );
        assert_eq!(attempt(&mut s)?, Int(0));
        assert_eq!(s.expiry[&keys[1]], until);
        assert_eq!(s.run([b"LPOP", b"q"])?, Bulk(args[1].clone()));
        assert!(!s.expiry.contains_key(&keys[1]));
        assert!(grants(&mut s.db, &mut s.expiry, &keys[3..], &bytes([b"0"])).is_err());
        assert_eq!(
            grants(&mut s.db, &mut s.expiry, &keys[3..], &bytes([b"1"]))?,
            Array(vec![Bulk(args[3].clone())])
        );
        s.run([b"SREM", b"grants", b"seat"])?;
        let create = bytes([b"live", b"create", b"5000", b""]);
        assert_eq!(enqueue(&mut s.db, &mut s.expiry, &keys, &create)?, Int(1));
        assert!(!s.db.contains_key(&keys[3]));
        Ok(())
    }

    #[test]
    fn malformed_requests_fail_without_writes() -> Result<()> {
        let mut s = Store::default();
        s.run([b"SET", b"k", b"x", b"PX", b"90000"])?;
        let original = (s.db.clone(), s.expiry.clone());
        assert!(s.run([]).is_err());
        assert!(s.run([b"EVAL", b"k"]).is_err());
        assert!(s.run([b"DEL", b"k"]).is_err());
        assert!(s.run([b"SET", b"k", b"y", b"EX", b"5"]).is_err());
        assert!(s.run([b"SET", b"k", b"y", b"PX", b"0"]).is_err());
        assert!(
            s.run([b"SET", b"k", b"y", b"PX", b"9223372036854775807"])
                .is_err()
        );
        assert!(s.run([b"EXPIRE", b"k", b"9223372036854775807"]).is_err());
        assert!(s.run([b"INCR", b"k"]).is_err());
        assert!(s.run([b"RPUSH", b"k"]).is_err());
        assert!(s.run([b"RPUSH", b"k", b"item"]).is_err());
        assert!(s.run([b"LTRIM", b"q", b"01", b"-1"]).is_err());
        assert!(s.run([b"HMGET", b"k"]).is_err());
        let keys = bytes([b"k", b"q", b"reply", b"g"]);
        let args = bytes([b"x", b"join", b"invalid", b"seat"]);
        assert!(enqueue(&mut s.db, &mut s.expiry, &keys, &args).is_err());
        assert!(enqueue(&mut s.db, &mut s.expiry, &keys[..3], &args).is_err());
        assert!(heartbeat(&mut s.db, &mut s.expiry, &keys[..1], &args).is_err());
        assert!(grants(&mut s.db, &mut s.expiry, &keys[3..], &[]).is_err());
        assert_eq!((s.db, s.expiry), original);
        Ok(())
    }
}
