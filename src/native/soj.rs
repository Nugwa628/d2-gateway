//! Native implementation of the realm's standalone and save-backed SoJ sales.

use std::collections::BTreeMap;

use sha1::{Digest, Sha1};

use super::{Bytes, Db, Reply, Result, Value, blob, number, roster};

pub(super) const SALE_EXHAUSTED: &str = "sale counter exhausted";

#[cfg(test)]
mod store_tests;

type Ledger = BTreeMap<Bytes, Bytes>;

fn counter(bytes: &[u8]) -> Option<u32> {
    u32::try_from(number(bytes).ok()?).ok()
}

fn pair(bytes: &[u8]) -> Option<(u32, u32)> {
    let colon = bytes.iter().position(|&b| b == b':')?;
    Some((counter(&bytes[..colon])?, counter(&bytes[colon + 1..])?))
}

fn recorded(ledger: &Ledger, sold: u32, epoch: u32) -> bool {
    ledger.get(sold.to_string().as_bytes()).map(Vec::as_slice) == Some(epoch.to_string().as_bytes())
}

#[derive(Default)]
struct Head {
    sold: u32,
    epoch: u32,
    progress: u32,
    target: u32,
}

impl Head {
    fn read(ledger: &Ledger) -> Result<Self> {
        if ledger.is_empty() {
            return Ok(Self::default());
        }
        let head = ledger.get(b"head".as_slice()).ok_or("missing sale head")?;
        let (sold, epoch) = pair(head).ok_or("invalid sale ledger")?;
        let (progress, target) = ledger
            .get(b"cycle".as_slice())
            .and_then(|cycle| pair(cycle))
            .ok_or("invalid sale ledger")?;
        if sold == 0
            || !recorded(ledger, sold, epoch)
            || (progress == 0 && target != 0)
            || (progress > 0 && progress >= target)
        {
            return Err("invalid sale ledger");
        }
        Ok(Self {
            sold,
            epoch,
            progress,
            target,
        })
    }

    fn advance(&mut self, weight: u32, proposal: u32) -> Result<()> {
        self.sold = self.sold.checked_add(1).ok_or(SALE_EXHAUSTED)?;
        if self.target == 0 {
            self.target = proposal;
        }
        // Finish the old cycle first. Only the excess uses this sale's proposal.
        let remaining = self.target - self.progress;
        if weight < remaining {
            self.progress += weight;
        } else {
            let excess = weight - remaining;
            self.epoch = self
                .epoch
                .checked_add(1 + excess / proposal)
                .ok_or(SALE_EXHAUSTED)?;
            self.progress = excess % proposal;
            self.target = if self.progress == 0 { 0 } else { proposal };
        }
        Ok(())
    }
}

/// Validate a sale ledger with the exact rules used by writers and return `(sold, epoch)`.
pub(crate) fn validate_head(ledger: &Ledger) -> Result<(u32, u32)> {
    let head = Head::read(ledger)?;
    Ok((head.sold, head.epoch))
}

/// Return the walk epoch recorded for sale `since` (`0` is before the first sale).
pub(crate) fn sale_epoch(ledger: &Ledger, sold: u32, epoch: u32, since: u32) -> Result<u32> {
    match since {
        0 => Ok(0),
        _ if since == sold => Ok(epoch),
        _ => ledger
            .get(since.to_string().as_bytes())
            .and_then(|bytes| counter(bytes))
            .filter(|&then| then <= epoch)
            .ok_or("invalid sale ledger"),
    }
}

fn fingerprint(args: &[Bytes], receipt: &[u8]) -> Bytes {
    // Redis hashes the lowercase hex of each binary image, original first.
    let mut digest = Sha1::new();
    digest.update(&args[2]);
    digest.update(b":");
    digest.update(&args[0]);
    digest.update(format!(
        ":{:x}:{:x}:",
        Sha1::digest(&args[4]),
        Sha1::digest(&args[3])
    ));
    digest.update(receipt);
    format!("{:x}", digest.finalize()).into_bytes()
}

pub(super) fn sale(db: &mut Db, keys: &[Bytes], args: &[Bytes], with_save: bool) -> Result<Reply> {
    sale_inner(db, keys, args, with_save, None)
}

pub(super) struct Paired<'a> {
    pub tag: &'static [u8],
    pub retry: bool,
    // Digest-based pairs verify the stored original themselves and pass it on.
    pub current: Option<&'a [u8]>,
}

pub(super) fn paired_sale(
    db: &mut Db,
    cmd: &[Bytes],
    next: &Bytes,
    paired: Paired,
) -> Result<Reply> {
    let keys = [1usize, 2, 3, 4, 15].map(|i| cmd[i].clone());
    let args = [
        cmd[7].clone(),
        cmd[8].clone(),
        cmd[9].clone(),
        cmd[11].clone(),
        cmd[12].clone(),
        next.clone(),
        cmd[16].clone(),
        cmd[17].clone(),
        cmd[18].clone(),
    ];
    // Domain-separate from legacy save receipts. Length prefixes keep arbitrary
    // binary stash contents unambiguous, including an initially absent stash.
    let mut digest = Sha1::new();
    digest.update(paired.tag);
    for i in [5usize, 10, 14, 13, 15] {
        digest.update((cmd[i].len() as u64).to_le_bytes());
        digest.update(&cmd[i]);
    }
    let binding = format!("pair:{:x}:", digest.finalize());
    sale_inner(db, &keys, &args, true, Some((binding.as_bytes(), paired)))
}

fn sale_inner(
    db: &mut Db,
    keys: &[Bytes],
    args: &[Bytes],
    with_save: bool,
    paired: Option<(&[u8], Paired)>,
) -> Result<Reply> {
    let (key, id, weight, threshold) = match (with_save, keys, args) {
        (false, [key], [id, weight, threshold])
        | (true, [_, _, _, _, key], [_, _, _, _, _, _, id, weight, threshold]) => {
            (key, id, weight, threshold)
        }
        _ => return Err("invalid sale arguments"),
    };
    // Keep receipt IDs disjoint from the other hash fields, even on malformed requests.
    if id.is_empty()
        || matches!(id.as_slice(), b"head" | b"cycle")
        || id.starts_with(b"save:")
        || id.iter().all(u8::is_ascii_digit)
        || (with_save && keys[..4].contains(key))
    {
        return Err("invalid sale arguments");
    }
    let weight = counter(weight)
        .filter(|&n| n > 0)
        .ok_or("invalid sale weight")?;
    let threshold = counter(threshold)
        .filter(|&n| n > 0)
        .ok_or("invalid sale threshold")?;
    let terms = format!("{weight}:{threshold}:");
    let empty = Ledger::new();
    let ledger = match db.get(key) {
        Some(Value::Hash(fields)) => fields,
        Some(_) => return Err("invalid sale ledger type"),
        None => &empty,
    };
    let receipt = ledger.get(id);
    if let Some((_, paired)) = &paired
        && paired.retry != receipt.is_some()
    {
        return Ok(Reply::Nil);
    }
    let bound = |receipt: &[u8]| {
        let save = fingerprint(args, receipt);
        match &paired {
            Some((prefix, _)) => [prefix, save.as_slice()].concat(),
            None => save,
        }
    };
    if !with_save && let Some(receipt) = receipt {
        let cursor = receipt
            .strip_prefix(terms.as_bytes())
            .ok_or("conflicting sale")?;
        return Ok(Reply::Bulk(cursor.to_vec()));
    }

    let mut head = Head::read(ledger)?;
    let binding = [b"save:".as_slice(), id].concat();
    if with_save {
        let revision = blob(db, &keys[1])?;
        if let Some(receipt) = receipt {
            let Some(cursor) = receipt.strip_prefix(terms.as_bytes()) else {
                return Ok(Reply::Nil);
            };
            if revision != Some(args[5].as_slice())
                || ledger.get(&binding) != Some(&bound(receipt))
                || blob(db, &keys[0])? != Some(args[3].as_slice())
            {
                return Ok(Reply::Nil);
            }
            let (n, epoch) = pair(cursor).ok_or("invalid sale receipt")?;
            if n == 0 || n > head.sold || epoch > head.epoch || !recorded(ledger, n, epoch) {
                return Err("invalid sale receipt");
            }
            return Ok(Reply::Bulk(args[5].clone()));
        }
    }
    if ledger.contains_key(&binding) {
        return Err("missing sale receipt");
    }
    head.advance(weight, threshold)?;
    let sequence = head.sold.to_string().into_bytes();
    if ledger.contains_key(&sequence) {
        return Err("sale sequence already exists");
    }

    let cursor = format!("{}:{}", head.sold, head.epoch).into_bytes();
    let receipt = [terms.as_bytes(), &cursor].concat();
    let result = if with_save {
        let mut save_args = args[..5].to_vec();
        if let Some((
            _,
            Paired {
                current: Some(image),
                ..
            },
        )) = &paired
        {
            save_args[4] = image.to_vec();
        }
        match roster::save(db, &keys[..4], &save_args)? {
            saved @ Reply::Bulk(_) => saved,
            other => return Ok(other),
        }
    } else {
        Reply::Bulk(cursor.clone())
    };

    let Value::Hash(ledger) = db
        .entry(key.clone())
        .or_insert_with(|| Value::Hash(Ledger::new()))
    else {
        return Err("invalid sale ledger type");
    };
    if with_save {
        ledger.insert(binding, bound(&receipt));
    }
    ledger.insert(b"head".to_vec(), cursor);
    ledger.insert(
        b"cycle".to_vec(),
        format!("{}:{}", head.progress, head.target).into_bytes(),
    );
    ledger.insert(id.clone(), receipt);
    ledger.insert(sequence, head.epoch.to_string().into_bytes());
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"realmd:soj:4";

    fn submit(db: &mut Db, id: u128, weight: u32, threshold: u32) -> Result<Reply> {
        let args = [
            format!("id:{id:032x}").into_bytes(),
            weight.to_string().into_bytes(),
            threshold.to_string().into_bytes(),
        ];
        sale(db, &[KEY.to_vec()], &args, false)
    }

    fn fields(db: &mut Db) -> &mut Ledger {
        let Some(Value::Hash(fields)) = db.get_mut(KEY) else {
            panic!("expected sale ledger");
        };
        fields
    }

    #[test]
    fn unfinished_cycles_keep_their_target_and_retries_keep_their_cursor() {
        let mut db = Db::new();
        for (id, weight, threshold, cursor, cycle) in [
            (1, 2, 5, "1:0", "2:5"),
            (2, 1, 1, "2:0", "3:5"),
            (3, 9, 3, "3:3", "1:3"),
            (4, 2, 7, "4:4", "0:0"),
        ] {
            assert_eq!(
                submit(&mut db, id, weight, threshold),
                Ok(Reply::Bulk(cursor.as_bytes().to_vec()))
            );
            let ledger = fields(&mut db);
            assert_eq!(ledger[b"head".as_slice()], cursor.as_bytes());
            assert_eq!(ledger[b"cycle".as_slice()], cycle.as_bytes());
        }
        let before = db.clone();
        assert_eq!(submit(&mut db, 1, 2, 5), Ok(Reply::Bulk(b"1:0".to_vec())));
        assert_eq!(submit(&mut db, 1, 3, 5), Err("conflicting sale"));
        assert_eq!(submit(&mut db, 1, 2, 6), Err("conflicting sale"));
        assert_eq!(db, before);
    }

    fn seller() -> (Db, [Bytes; 5], [Bytes; 9]) {
        let keys = [
            b"realmd:char:acct:Seller".to_vec(),
            b"realmd:charver:acct/Seller".to_vec(),
            b"realmd:chars:acct".to_vec(),
            b"realmd:dirty".to_vec(),
            KEY.to_vec(),
        ];
        let args = [
            b"9007199254740992".to_vec(),
            b"Seller".to_vec(),
            b"acct/Seller".to_vec(),
            vec![0xff; 64],
            vec![0; 48],
            b"9007199254740993".to_vec(),
            b"id:00000000000000000000000000000001".to_vec(),
            b"2".to_vec(),
            b"3".to_vec(),
        ];
        let db = Db::from([
            (keys[0].clone(), Value::Blob(args[4].clone())),
            (keys[1].clone(), Value::Blob(args[0].clone())),
        ]);
        (db, keys, args)
    }

    #[test]
    fn save_retry_checks_the_bound_images_seller_revision_and_history() {
        let (mut db, keys, args) = seller();
        let saved = Ok(Reply::Bulk(args[5].clone()));
        assert_eq!(sale(&mut db, &keys, &args, true), saved);
        assert_eq!(db[&keys[0]], Value::Blob(args[3].clone()));
        assert_eq!(db[&keys[1]], Value::Blob(args[5].clone()));
        let binding = [b"save:".as_slice(), &args[6]].concat();
        assert_eq!(
            fields(&mut db)[&binding],
            b"4aac6a49de2679242ffb6c443a3ff7cc2f1133aa"
        );
        assert_eq!(submit(&mut db, 2, 1, 1), Ok(Reply::Bulk(b"2:1".to_vec())));
        let before = db.clone();
        assert_eq!(sale(&mut db, &keys, &args, true), saved);
        assert_eq!(submit(&mut db, 1, 2, 3), Ok(Reply::Bulk(b"1:0".to_vec())));
        for i in [0, 2, 3, 4, 5, 6, 7, 8] {
            let mut changed = args.clone();
            changed[i].push(b'1');
            assert_eq!(
                sale(&mut db, &keys, &changed, true),
                Ok(Reply::Nil),
                "arg {i}"
            );
        }
        assert_eq!(db, before);
        for key in &keys[..2] {
            let mut newer = db.clone();
            newer.insert(key.clone(), Value::Blob(b"newer".to_vec()));
            assert_eq!(sale(&mut newer, &keys, &args, true), Ok(Reply::Nil));
        }
        fields(&mut db).remove(b"1".as_slice());
        assert_eq!(
            sale(&mut db, &keys, &args, true),
            Err("invalid sale receipt")
        );
        fields(&mut db).remove(&args[6]);
        assert_eq!(
            sale(&mut db, &keys, &args, true),
            Err("missing sale receipt")
        );
    }

    #[test]
    fn unversioned_identical_save_consumes_one_revision() {
        let (mut db, keys, mut args) = seller();
        db.remove(&keys[1]);
        args[0] = b"0".to_vec();
        args[5] = b"1".to_vec();
        args[3] = args[4].clone();
        for _ in 0..2 {
            assert_eq!(
                sale(&mut db, &keys, &args, true),
                Ok(Reply::Bulk(b"1".to_vec()))
            );
        }
        let before = db.clone();
        args[6] = format!("id:{:032x}", 2).into_bytes();
        assert_eq!(sale(&mut db, &keys, &args, true), Ok(Reply::Nil));
        assert_eq!(db, before);
    }

    #[test]
    fn rejected_saves_never_create_a_ledger() {
        let (mut db, keys, args) = seller();
        for i in [0, 4] {
            let mut stale = args.clone();
            stale[i].push(b'1');
            let before = db.clone();
            assert_eq!(sale(&mut db, &keys, &stale, true), Ok(Reply::Nil));
            assert_eq!(db, before);
        }
        db.insert(keys[2].clone(), Value::Blob(vec![]));
        let before = db.clone();
        assert!(sale(&mut db, &keys, &args, true).is_err());
        assert_eq!(db, before);
    }

    #[test]
    fn bad_arguments_and_corrupt_ledgers_do_not_write() {
        let (mut db, keys, args) = seller();
        let before = db.clone();
        assert!(sale(&mut db, &[], &[], false).is_err());
        assert!(sale(&mut db, &keys, &args[..8], true).is_err());
        for (index, bad) in [
            (6, "head"),
            (7, "0"),
            (7, "01"),
            (8, "0"),
            (8, "4294967296"),
            (8, "-1"),
        ] {
            let mut invalid = args.clone();
            invalid[index] = bad.as_bytes().to_vec();
            assert!(sale(&mut db, &keys, &invalid, true).is_err());
        }
        assert_eq!(db, before);
        submit(&mut db, 2, 1, 3).unwrap();
        let mut missing = db.clone();
        fields(&mut missing).remove(b"head".as_slice());
        assert_eq!(
            sale(&mut missing, &keys, &args, true),
            Err("missing sale head")
        );
        let mut wrong_type = db.clone();
        wrong_type.insert(KEY.to_vec(), Value::Blob(vec![]));
        assert_eq!(
            sale(&mut wrong_type, &keys, &args, true),
            Err("invalid sale ledger type")
        );
        for (field, value) in [
            ("head", "01:0"),
            ("head", "1:0:1"),
            ("head", "0:0"),
            ("cycle", "0:2"),
            ("cycle", "2:2"),
            ("cycle", "2:4294967296"),
            ("1", "1"),
            ("2", "0"),
        ] {
            let mut corrupt = db.clone();
            fields(&mut corrupt).insert(field.as_bytes().to_vec(), value.as_bytes().to_vec());
            let before = corrupt.clone();
            assert!(
                sale(&mut corrupt, &keys, &args, true).is_err(),
                "{field}={value}"
            );
            assert_eq!(corrupt, before);
        }
    }

    #[test]
    fn combined_weight_can_exceed_u32_without_overflowing_the_epoch() {
        let mut db = Db::new();
        submit(&mut db, 1, u32::MAX - 1, u32::MAX).unwrap();
        assert_eq!(
            submit(&mut db, 2, u32::MAX, 1),
            Ok(Reply::Bulk(b"2:4294967295".to_vec()))
        );
        assert_eq!(fields(&mut db)[b"cycle".as_slice()], b"0:0");
    }

    #[test]
    fn counter_limits_are_checked_before_saving() {
        let (mut db, keys, args) = seller();
        submit(&mut db, 2, u32::MAX, 1).unwrap();
        let before = db.clone();
        assert_eq!(submit(&mut db, 3, 1, 1), Err(SALE_EXHAUSTED));
        assert_eq!(db, before);
        submit(&mut db, 3, 1, 2).unwrap();
        let before = db.clone();
        assert_eq!(sale(&mut db, &keys, &args, true), Err(SALE_EXHAUSTED));
        assert_eq!(db, before);
        let ledger = fields(&mut db);
        ledger.insert(b"head".to_vec(), b"4294967295:1".to_vec());
        ledger.insert(b"4294967295".to_vec(), b"1".to_vec());
        let before = db.clone();
        assert_eq!(sale(&mut db, &keys, &args, true), Err(SALE_EXHAUSTED));
        assert_eq!(db, before);
    }
}
