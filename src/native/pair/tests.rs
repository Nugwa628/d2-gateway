use super::*;
use d2_save::{
    d2r::{DEFAULT_VERSION, EXTENDED_VERSION},
    save_header::MAGIC,
};

fn image_for_version(version: u32, edition: u8, flags: u16, level: u8) -> Bytes {
    let mut blank = vec![0; 403 + 298 + 80 + 52];
    blank[..4].copy_from_slice(&MAGIC);
    blank[4..8].copy_from_slice(&version.to_le_bytes());
    blank[403..407].copy_from_slice(b"Woo!");
    blank[701..703].copy_from_slice(b"WS");
    blank[781..783].copy_from_slice(&[1, 119]);
    let mut head = D2rHead::read(&mut Reader::new(&blank), &Params {}).unwrap();
    let HeaderLadder::LadderV104(ladder) = &mut head.header.ladder else {
        panic!()
    };
    ladder.game_version = edition;
    head.header.preview_name[..4].copy_from_slice(b"Iris");
    head.header.status = flags as u8;
    head.header.level = level;
    head.trailing = b"gf\0".to_vec();
    head.header.size = head.encode().len() as u32;
    head.header.checksum = checksum(&head.encode());
    head.encode()
}

fn image_for(edition: u8, flags: u16, level: u8) -> Bytes {
    image_for_version(DEFAULT_VERSION, edition, flags, level)
}

fn image(flags: u16, level: u8) -> Bytes {
    image_for(game_version::WARLOCK, flags, level)
}

fn fixture() -> (Db, Vec<Bytes>) {
    let flags = char_flags::HARDCORE | char_flags::LADDER;
    let mut cmd = [
        "D2PAIR.SAVE1",
        "realmd:char:Alice:Iris",
        "realmd:charver:Alice/Iris",
        "realmd:chars:Alice",
        "realmd:dirty",
        "realmd:stash:alice:hcl",
        "realmd:stashver:alice:hcl",
        "37",
        "Iris",
        "Alice/Iris",
        "2",
    ]
    .map(|s| s.as_bytes().to_vec())
    .to_vec();
    cmd.extend([image(flags, 8), image(flags, 7), vec![0, 255], vec![1, 0]]);
    let db = Db::from(
        [(1usize, 12usize), (2, 7), (5, 14), (6, 10)]
            .map(|(key, value)| (cmd[key].clone(), Value::Blob(cmd[value].clone()))),
    );
    (db, cmd)
}

fn load_cmd(cmd: &[Bytes]) -> Vec<Bytes> {
    let mut load = vec![b"D2PAIR.LOAD1".to_vec()];
    load.extend([2usize, 1, 6, 5].map(|i| cmd[i].clone()));
    load
}

fn saved() -> Result<Reply> {
    Ok(Reply::Array(vec![
        Reply::Bulk(b"38".to_vec()),
        Reply::Bulk(b"3".to_vec()),
    ]))
}

#[test]
fn load_hides_deleted_character_and_rejects_torn_stash() {
    let (mut db, cmd) = fixture();
    let load = load_cmd(&cmd);
    assert_eq!(
        apply(&mut db, &load),
        Ok(Reply::Array(
            [7usize, 12, 10, 14]
                .map(|i| Reply::Bulk(cmd[i].clone()))
                .into()
        ))
    );
    for i in [5, 6] {
        let mut torn = db.clone();
        torn.remove(&cmd[i]);
        let before = torn.clone();
        assert!(apply(&mut torn, &load).is_err());
        assert!(apply(&mut torn, &cmd).is_err());
        assert_eq!(torn, before);
    }
    db.remove(&cmd[1]);
    assert_eq!(apply(&mut db, &load), Ok(Reply::Array(vec![Reply::Nil; 4])));
    assert_eq!(apply(&mut db, &cmd), Ok(Reply::Nil));
}

#[test]
fn first_stash_and_unversioned_character_are_fenced() {
    let (mut db, mut cmd) = fixture();
    for i in [2, 5, 6] {
        db.remove(&cmd[i]);
    }
    let load = load_cmd(&cmd);
    assert_eq!(
        apply(&mut db, &load),
        Ok(Reply::Array(vec![
            Reply::Nil,
            Reply::Bulk(cmd[12].clone()),
            Reply::Nil,
            Reply::Nil
        ]))
    );
    cmd[7] = b"0".to_vec();
    cmd[10] = b"0".to_vec();
    assert!(apply(&mut db, &cmd).is_err());
    cmd[14].clear();
    for _ in 0..2 {
        assert_eq!(
            apply(&mut db, &cmd),
            Ok(Reply::Array(vec![Reply::Bulk(b"1".to_vec()); 2]))
        );
    }
    assert_eq!(db[&cmd[5]], Value::Blob(cmd[13].clone()));
}

#[test]
fn unchanged_images_still_advance_both_and_index_once() {
    let (mut db, mut cmd) = fixture();
    cmd[11] = cmd[12].clone();
    cmd[13] = cmd[14].clone();
    assert_eq!(apply(&mut db, &cmd), saved());
    let after = db.clone();
    assert_eq!(apply(&mut db, &cmd), saved());
    assert_eq!(db, after);
    for (i, v) in [(2, "38"), (6, "3")] {
        assert_eq!(db[&cmd[i]], Value::Blob(v.as_bytes().to_vec()));
    }
    for (i, j) in [(3, 8), (4, 9)] {
        assert!(
            super::super::members(&db, &cmd[i])
                .unwrap()
                .unwrap()
                .contains(&cmd[j])
        );
    }
}

#[test]
fn rejects_aliases_malformed_images_and_bad_revisions_without_writes() {
    let (mut db, cmd) = fixture();
    let before = db.clone();
    for i in [1, 2, 3, 4, 5, 6, 8, 9, 11, 12] {
        let mut bad = cmd.clone();
        bad[i].push(b'x');
        assert!(apply(&mut db, &bad).is_err(), "field {i}");
    }
    for i in [7, 10] {
        for v in ["-1", "01", "9223372036854775807"] {
            let mut bad = cmd.clone();
            bad[i] = v.as_bytes().to_vec();
            assert!(apply(&mut db, &bad).is_err());
        }
    }
    for i in [13, 14] {
        for n in [0, 1_048_576] {
            let mut bad = cmd.clone();
            bad[i] = vec![0; n];
            assert!(apply(&mut db, &bad).is_err());
        }
    }
    for (edition, prefix) in [
        (game_version::CLASSIC, "e1:"),
        (game_version::EXPANSION, "e2:"),
        (game_version::WARLOCK, ""),
    ] {
        for (flags, suffix) in [(0, "sc"), (4, "hc"), (64, "scl"), (68, "hcl")] {
            let expected = format!("{prefix}{suffix}");
            assert_eq!(
                mode(&image_for(edition, flags, 1), b"Iris", DEFAULT_VERSION).unwrap(),
                expected.as_bytes()
            );
        }
    }
    for bad_edition in [0u8, 4] {
        assert_eq!(
            mode(&image_for(bad_edition, 0, 1), b"Iris", DEFAULT_VERSION),
            Err(BAD_IMAGE)
        );
    }
    let mut bad = cmd.clone();
    bad[11] = image(0, 8);
    assert!(apply(&mut db, &bad).is_err());
    let mut cross_edition = cmd.clone();
    cross_edition[11] = image_for(
        game_version::EXPANSION,
        char_flags::HARDCORE | char_flags::LADDER,
        8,
    );
    assert!(apply(&mut db, &cross_edition).is_err());
    assert_eq!(db, before);
}

#[test]
fn separates_edition_1_2_and_3_stashes_atomically() {
    let mut db = Db::new();
    for (edition, suffix, payload) in [
        (game_version::CLASSIC, "e1:sc", b"classic".as_slice()),
        (game_version::EXPANSION, "e2:sc", b"expansion".as_slice()),
        (game_version::WARLOCK, "sc", b"rotw".as_slice()),
    ] {
        let initial = image_for(edition, 0, 1);
        let next = image_for(edition, 0, 2);
        let char_key = b"realmd:char:Alice:Iris".to_vec();
        let ver_key = b"realmd:charver:Alice/Iris".to_vec();
        db.insert(char_key.clone(), Value::Blob(initial.clone()));
        db.insert(ver_key.clone(), Value::Blob(b"0".to_vec()));
        let stash_key = format!("realmd:stash:alice:{suffix}").into_bytes();
        let stash_ver = format!("realmd:stashver:alice:{suffix}").into_bytes();
        let cmd = vec![
            b"D2PAIR.SAVE1".to_vec(),
            char_key,
            ver_key,
            b"realmd:chars:Alice".to_vec(),
            b"realmd:dirty".to_vec(),
            stash_key.clone(),
            stash_ver.clone(),
            b"0".to_vec(),
            b"Iris".to_vec(),
            b"Alice/Iris".to_vec(),
            b"0".to_vec(),
            next,
            initial,
            payload.to_vec(),
            Vec::new(),
        ];
        assert_eq!(
            apply(&mut db, &cmd),
            Ok(Reply::Array(vec![
                Reply::Bulk(b"1".to_vec()),
                Reply::Bulk(b"1".to_vec()),
            ]))
        );
        assert_eq!(db[&stash_key], Value::Blob(payload.to_vec()));
        // Mismatched edition key must be rejected for this character.
        let wrong_suffix = if edition == game_version::WARLOCK {
            "e2:sc"
        } else {
            "sc"
        };
        let wrong_load = vec![
            b"D2PAIR.LOAD1".to_vec(),
            b"realmd:charver:Alice/Iris".to_vec(),
            b"realmd:char:Alice:Iris".to_vec(),
            format!("realmd:stashver:alice:{wrong_suffix}").into_bytes(),
            format!("realmd:stash:alice:{wrong_suffix}").into_bytes(),
        ];
        assert_eq!(apply(&mut db, &wrong_load), Err(BAD_KEYS));
    }
    assert_eq!(
        db[b"realmd:stash:alice:e1:sc".as_slice()],
        Value::Blob(b"classic".to_vec())
    );
    assert_eq!(
        db[b"realmd:stash:alice:e2:sc".as_slice()],
        Value::Blob(b"expansion".to_vec())
    );
    assert_eq!(
        db[b"realmd:stash:alice:sc".as_slice()],
        Value::Blob(b"rotw".to_vec())
    );
}

#[test]
fn paired_sale_binds_both_images_and_never_partially_commits() {
    let (mut db, mut cmd) = fixture();
    cmd[0] = b"D2PAIR.SOJ1".to_vec();
    cmd.extend(["realmd:soj:4", "id:one", "2", "3"].map(|s| s.as_bytes().to_vec()));
    for i in [1, 2, 5, 6] {
        let mut stale = db.clone();
        stale.insert(cmd[i].clone(), Value::Blob(b"8".to_vec()));
        let before = stale.clone();
        assert_eq!(apply(&mut stale, &cmd), Ok(Reply::Nil));
        assert_eq!(stale, before);
    }
    for i in [3, 4, 15] {
        let mut wrong = db.clone();
        wrong.insert(cmd[i].clone(), Value::Blob(vec![]));
        let before = wrong.clone();
        assert!(apply(&mut wrong, &cmd).is_err());
        assert_eq!(wrong, before);
    }
    assert_eq!(apply(&mut db, &cmd), saved());
    let after = db.clone();
    assert_eq!(apply(&mut db, &cmd), saved());
    let Value::Hash(ledger) = &db[&cmd[15]] else {
        panic!()
    };
    assert_eq!(ledger[b"head".as_slice()], b"1:0");
    for i in [13, 14, 16, 17, 18] {
        let mut changed = cmd.clone();
        changed[i].push(b'1');
        assert_eq!(apply(&mut db, &changed), Ok(Reply::Nil));
    }
    assert_eq!(db, after);
    // Even matching successor images cannot make this receipt cover a
    // different stash transition.
    cmd[13].push(7);
    db.insert(cmd[5].clone(), Value::Blob(cmd[13].clone()));
    let before = db.clone();
    assert_eq!(apply(&mut db, &cmd), Ok(Reply::Nil));
    assert_eq!(db, before);
}

/// The SAVE1 command's v2 twin: SHA-256 baselines in slots 12 and 14.
fn v2(cmd: &[Bytes], tag: &[u8]) -> Vec<Bytes> {
    let mut cmd = cmd.to_vec();
    cmd[0] = tag.to_vec();
    cmd[12] = sha256(&cmd[12]).to_vec();
    cmd[14] = sha256(&cmd[14]).to_vec();
    cmd
}

#[test]
fn save2_has_the_effect_of_save1_with_digest_baselines() {
    let (db, cmd) = fixture();
    let (mut one, mut two) = (db.clone(), db);
    assert_eq!(apply(&mut one, &cmd), saved());
    let cmd2 = v2(&cmd, b"D2PAIR.SAVE2");
    assert_eq!(apply(&mut two, &cmd2), saved());
    assert_eq!(one, two);
    // A retry of the committed save answers the same and writes nothing.
    assert_eq!(apply(&mut two, &cmd2), saved());
    assert_eq!(one, two);
}

#[test]
fn save2_is_stale_on_any_baseline_mismatch_and_writes_nothing() {
    let (db, cmd) = fixture();
    let cmd2 = v2(&cmd, b"D2PAIR.SAVE2");
    for slot in [7, 10, 12, 14] {
        let mut changed = cmd2.clone();
        changed[slot][0] ^= 1;
        let mut stale = db.clone();
        let before = stale.clone();
        assert_eq!(apply(&mut stale, &changed), Ok(Reply::Nil), "slot {slot}");
        assert_eq!(stale, before);
    }
    // The stored character is not the one the digest was taken of.
    let mut other = db.clone();
    other.insert(
        cmd[1].clone(),
        Value::Blob(image(char_flags::HARDCORE | char_flags::LADDER, 9)),
    );
    let before = other.clone();
    assert_eq!(apply(&mut other, &cmd2), Ok(Reply::Nil));
    assert_eq!(other, before);
}

#[test]
fn save2_without_a_stash_revision_saves_the_character_alone() {
    let (mut db, cmd) = fixture();
    let mut alone = v2(&cmd, b"D2PAIR.SAVE2");
    alone[10] = Vec::new();
    alone[13] = Vec::new();
    alone[14] = Vec::new();
    let stash = (db[&cmd[5]].clone(), db[&cmd[6]].clone());
    assert_eq!(
        apply(&mut db, &alone),
        Ok(Reply::Array(vec![Reply::Bulk(b"38".to_vec()), Reply::Nil]))
    );
    assert_eq!((db[&cmd[5]].clone(), db[&cmd[6]].clone()), stash);
    assert_eq!(db[&cmd[2]], Value::Blob(b"38".to_vec()));
    // The stash slots must then all be empty.
    for slot in [13, 14] {
        let mut mixed = alone.clone();
        mixed[slot] = vec![1; 32];
        assert!(apply(&mut db, &mixed).is_err(), "slot {slot}");
    }
}

#[test]
fn save2_first_stash_has_no_baseline_digest() {
    let (mut db, cmd) = fixture();
    for i in [5, 6] {
        db.remove(&cmd[i]);
    }
    let mut first = v2(&cmd, b"D2PAIR.SAVE2");
    first[10] = b"0".to_vec();
    first[14] = Vec::new();
    let mut with_digest = first.clone();
    with_digest[14] = vec![7; 32];
    assert!(apply(&mut db.clone(), &with_digest).is_err());
    assert_eq!(
        apply(&mut db, &first),
        Ok(Reply::Array(vec![
            Reply::Bulk(b"38".to_vec()),
            Reply::Bulk(b"1".to_vec())
        ]))
    );
    assert_eq!(db[&cmd[5]], Value::Blob(cmd[13].clone()));
    // A stash revision above zero needs its digest.
    let (mut db, cmd) = fixture();
    let mut missing = v2(&cmd, b"D2PAIR.SAVE2");
    missing[14] = Vec::new();
    assert!(apply(&mut db, &missing).is_err());
}

#[test]
fn save2_checks_arity_and_digest_lengths() {
    let (mut db, cmd) = fixture();
    let cmd2 = v2(&cmd, b"D2PAIR.SAVE2");
    let before = db.clone();
    assert!(apply(&mut db, &cmd2[..14]).is_err());
    for slot in [12, 14] {
        let mut short = cmd2.clone();
        short[slot].pop();
        assert!(apply(&mut db, &short).is_err(), "slot {slot}");
    }
    let mut full_image = cmd2.clone();
    full_image[12] = cmd[12].clone();
    assert!(apply(&mut db, &full_image).is_err());
    assert_eq!(db, before);
}

#[test]
fn soj2_binds_the_sale_to_the_digest_checked_character() {
    let (mut db, mut cmd) = fixture();
    cmd.extend(["realmd:soj:4", "id:one", "2", "3"].map(|s| s.as_bytes().to_vec()));
    let cmd2 = v2(&cmd, b"D2PAIR.SOJ2");
    for slot in [7, 10, 12, 14] {
        let mut changed = cmd2.clone();
        changed[slot][0] ^= 1;
        let mut stale = db.clone();
        let before = stale.clone();
        assert_eq!(apply(&mut stale, &changed), Ok(Reply::Nil), "slot {slot}");
        assert_eq!(stale, before);
    }
    assert_eq!(apply(&mut db, &cmd2), saved());
    let after = db.clone();
    assert_eq!(apply(&mut db, &cmd2), saved());
    assert_eq!(db, after);
    let Value::Hash(ledger) = &db[&cmd2[15]] else {
        panic!()
    };
    assert_eq!(ledger[b"head".as_slice()], b"1:0");
    // A SOJ1 receipt cannot be replayed as a SOJ2 one for another sale.
    let mut other = cmd2.clone();
    other[16] = b"id:two".to_vec();
    assert_eq!(apply(&mut db, &other), Ok(Reply::Nil));
    assert_eq!(db, after);
}

#[test]
fn extended_save_version_accepts_extended_and_rejects_cross_version() {
    let flags = char_flags::HARDCORE | char_flags::LADDER;
    for (edition, prefix) in [
        (game_version::CLASSIC, "e1:"),
        (game_version::EXPANSION, "e2:"),
        (game_version::WARLOCK, ""),
    ] {
        let ext_img = image_for_version(EXTENDED_VERSION, edition, flags, 120);
        let v105_img = image_for_version(DEFAULT_VERSION, edition, flags, 80);
        assert_eq!(
            mode(&ext_img, b"Iris", EXTENDED_VERSION).unwrap(),
            format!("{prefix}hcl").as_bytes()
        );
        // Cross-version rejection in both directions.
        assert_eq!(mode(&v105_img, b"Iris", EXTENDED_VERSION), Err(BAD_IMAGE));
        assert_eq!(mode(&ext_img, b"Iris", DEFAULT_VERSION), Err(BAD_IMAGE));
    }

    let (mut db, mut cmd) = fixture();
    let ext_before = image_for_version(EXTENDED_VERSION, game_version::EXPANSION, flags, 100);
    let ext_after = image_for_version(EXTENDED_VERSION, game_version::EXPANSION, flags, 101);
    cmd[5] = b"realmd:stash:alice:e2:hcl".to_vec();
    cmd[6] = b"realmd:stashver:alice:e2:hcl".to_vec();
    cmd[11] = ext_after.clone();
    cmd[12] = ext_before.clone();
    db.remove(b"realmd:stash:alice:hcl".as_slice());
    db.remove(b"realmd:stashver:alice:hcl".as_slice());
    db.insert(cmd[1].clone(), Value::Blob(ext_before.clone()));
    db.insert(cmd[5].clone(), Value::Blob(cmd[14].clone()));
    db.insert(cmd[6].clone(), Value::Blob(cmd[10].clone()));

    // Extended realm accepts LOAD1, SAVE1, SAVE2, and SOJ2 for EXTENDED_VERSION images.
    let load = load_cmd(&cmd);
    assert!(apply_with_version(&mut db, &load, EXTENDED_VERSION).is_ok());
    assert_eq!(apply(&mut db, &load), Err(BAD_IMAGE));

    let cmd2 = v2(&cmd, b"D2PAIR.SAVE2");
    assert_eq!(apply(&mut db.clone(), &cmd2), Err(BAD_IMAGE));
    assert_eq!(
        apply_with_version(&mut db, &cmd2, EXTENDED_VERSION),
        saved()
    );

    // A v105 update on an extended realm is rejected without mutating the store.
    let mut mixed = cmd2.clone();
    mixed[7] = b"38".to_vec();
    mixed[10] = b"3".to_vec();
    mixed[11] = image_for_version(DEFAULT_VERSION, game_version::EXPANSION, flags, 80);
    mixed[12] = sha256(&ext_after).to_vec();
    mixed[14] = sha256(&cmd[13]).to_vec();
    let before = db.clone();
    assert_eq!(
        apply_with_version(&mut db, &mixed, EXTENDED_VERSION),
        Err(BAD_IMAGE)
    );
    assert_eq!(db, before);
}
