use super::*;
use crate::native::Namespace;
use d2_bnet::statstring::parse_character;
use d2_save::{
    char_stats::{BaseColumns, CharStat, SaveTables, StatColumns},
    d2r::{DEFAULT_VERSION, D2rSave, EXTENDED_VERSION, game_version},
    layout::{
        d2r_head::{self as dh, HeaderLadder},
        d2r_item_lists::{DemonSection, ExpansionTail},
    },
};
use d2_tables::DataProfile;
use std::net::SocketAddr;

// Synthetic fixtures have no items or non-terminator stats. Never use these
// empty tables or the fixture factory as a production initialization path.
struct Empty;
impl SaveTables for Empty {
    fn base(&self, _: [u8; 4]) -> Option<BaseColumns> {
        None
    }
    fn stat(&self, _: u16) -> Option<StatColumns> {
        None
    }
}

struct EmptyExtended;
impl SaveTables for EmptyExtended {
    fn base(&self, _: [u8; 4]) -> Option<BaseColumns> {
        None
    }
    fn stat(&self, _: u16) -> Option<StatColumns> {
        None
    }
    fn data_profile(&self) -> DataProfile {
        DataProfile::D2r34Extended
    }
}

fn request(name: &str, class: u32) -> mc::CharCreate {
    mc::CharCreate {
        name: name.into(),
        character_class: class,
        flags: char_flags::EXPANSION | char_flags::LADDER,
    }
}

fn fixture_with_version_and_edition(
    request: &mc::CharCreate,
    version: u32,
    edition: u8,
) -> D2rSave {
    let mut save = D2rSave::default();
    let mut blank = [0; 403];
    blank[..4].copy_from_slice(&MAGIC);
    blank[4..8].copy_from_slice(&version.to_le_bytes());
    let h = &mut save.head.header;
    *h = dh::Header::read(&mut dh::Reader::new(&blank), &dh::Params {}).unwrap();
    let HeaderLadder::LadderV104(ladder) = &mut h.ladder else {
        panic!()
    };
    ladder.game_version = edition;
    h.class = request.character_class as u8;
    h.status = (request.flags & !(char_flags::EXPANSION | native34::FLAG_ROTW)) as u8;
    h.stats = 16;
    h.skills = 30;
    h.level = 1;
    h.town[0] = 0x80;
    h.component[0] = 7;
    h.comp_color[0] = 2;
    h.preview_name[..request.name.len()].copy_from_slice(request.name.as_bytes());
    save.head.quests = dh::Quests {
        version: 6,
        size: 298,
        records: vec![dh::QuestRecord { words: vec![0; 48] }; 3],
    };
    save.head.waypoints = dh::Waypoints {
        unk_02: 1,
        size: 80,
        records: vec![
            dh::WaypointRecord {
                history: vec![0; 8],
                ..Default::default()
            };
            3
        ],
    };
    save.head.intro = dh::PlayerIntro {
        size: 52,
        quest_intro: vec![vec![0; 8]; 3],
        npc_intro: vec![vec![0; 8]; 3],
    };
    save.stats.stats.push(CharStat {
        id: if version == EXTENDED_VERSION {
            DataProfile::D2r34Extended.stat_id_terminator()
        } else {
            511
        },
        ..Default::default()
    });
    save.skills.ranks = vec![0; 30];
    if edition != game_version::CLASSIC {
        save.items.tail = Some(ExpansionTail {
            demon: (edition == game_version::WARLOCK).then(|| DemonSection {
                section_version: 1,
                ..Default::default()
            }),
            ..Default::default()
        });
    }
    save
}

fn fixture_with_edition(request: &mc::CharCreate, edition: u8) -> D2rSave {
    fixture_with_version_and_edition(request, DEFAULT_VERSION, edition)
}

fn fixture(request: &mc::CharCreate) -> D2rSave {
    fixture_with_edition(request, game_version::WARLOCK)
}

pub(in crate::realm::gateway) fn factory(request: &mc::CharCreate, edition: u8, _: u32) -> Option<Vec<u8>> {
    fixture_with_edition(request, edition)
        .encode_native(&Empty)
        .ok()
}

fn factory_extended(request: &mc::CharCreate, edition: u8, _: u32) -> Option<Vec<u8>> {
    fixture_with_version_and_edition(request, EXTENDED_VERSION, edition)
        .encode_extended(&EmptyExtended)
        .ok()
}

fn inspect_save(save: D2rSave) -> Option<Inspected> {
    let h = &save.head.header;
    let expansion = save.game_version() != game_version::CLASSIC;
    let acts = if expansion { 5 } else { 4 };
    Some(Inspected {
        version: save.version(),
        edition: save.game_version(),
        name: save.name(),
        class: save.class(),
        level: save.level(),
        flags: u16::from(h.status) | if expansion { char_flags::EXPANSION } else { 0 },
        progression: h.progression,
        max_difficulty: (h.progression / acts).min(2),
        act: confirmed_act(&h.town),
        appearance: *h.component.first_chunk()?,
        colors: *h.comp_color.first_chunk()?,
    })
}

pub(in crate::realm::gateway) fn inspect(bytes: &[u8]) -> Option<Inspected> {
    inspect_save(D2rSave::parse_native(bytes, &Empty).ok()?)
}

fn inspect_extended(bytes: &[u8]) -> Option<Inspected> {
    inspect_save(D2rSave::parse_extended(bytes, &EmptyExtended).ok()?)
}

// Stand-in for a class-aware encoder. Exercise the public decoder's documented
// class + 1 field without requiring a newer protocol crate to run these tests.
pub(in crate::realm::gateway) fn fixture_encoder(summary: &CharacterSummary, count: u16) -> WireResult<CBytes> {
    let mut base = summary.clone();
    base.class = 0;
    let mut encoded = encode_character(&base, count)?;
    encoded.0[13] = summary.class + 1;
    Ok(encoded)
}

pub(in crate::realm::gateway) fn native(encode_d2r: Option<Encoder>) -> Profile<'static> {
    Profile::Native34 {
        inspect: &|bytes| Ok(inspect(bytes)),
        starter: Some(&|request, edition, now| Ok(factory(request, edition, now))),
        encode_d2r,
        expected_save_version: DEFAULT_VERSION,
    }
}

fn native_extended(encode_d2r: Option<Encoder>) -> Profile<'static> {
    Profile::Native34 {
        inspect: &|bytes| Ok(inspect_extended(bytes)),
        starter: Some(&|request, edition, now| Ok(factory_extended(request, edition, now))),
        encode_d2r,
        expected_save_version: EXTENDED_VERSION,
    }
}

#[test]
fn native_creation_requires_expansion_supported_class_and_verified_starter() {
    let profile = native(Some(fixture_encoder));
    let mut store =
        Store::for_namespace(SocketAddr::from(([127, 0, 0, 1], 0)), Namespace::Native34);
    let reject = |p: Profile<'_>, store: &mut Store, req: &mc::CharCreate| {
        assert_eq!(
            p.create(store, "Owner", req).unwrap().result,
            result::CHAR_INVALID_NAME
        );
    };
    for (class, flags) in [(5, 0), (7, 0), (8, 32), (u32::MAX, 32), (1, 40), (1, 0x120)] {
        let mut req = request("River", class);
        req.flags = flags;
        reject(profile, &mut store, &req);
    }
    // Classic (edition 1) classes 0..=4 without EXPANSION are accepted on Native34.
    let classic_req = mc::CharCreate {
        name: "Classic".into(),
        character_class: 4,
        flags: 0,
    };
    assert_eq!(
        profile.target_edition(&classic_req, false),
        Some(game_version::CLASSIC)
    );
    assert!(profile.starter_image(&classic_req, game_version::CLASSIC, 1).unwrap().is_some());
    // Without ROTW_DLC, Warlock (class 7) is refused and Expansion creates edition 2.
    assert_eq!(
        profile.target_edition(&request("River", 7), false),
        None
    );
    assert_eq!(
        profile.target_edition(&request("River", 6), false),
        Some(game_version::EXPANSION)
    );
    let req = request("River", 7);
    reject(Profile::Legacy, &mut store, &req);
    reject(native(None), &mut store, &req);
    let wrong_encoder: Encoder = |summary, count| {
        let mut wrong = summary.clone();
        wrong.class = 1;
        encode_character(&wrong, count)
    };
    reject(native(Some(wrong_encoder)), &mut store, &req);
    let wrong_class = |_: &mc::CharCreate, ed, _: u32| Ok(factory(&request("River", 6), ed, 0));
    let wrong_name = |_: &mc::CharCreate, ed, _: u32| Ok(factory(&request("Other", 7), ed, 0));
    let wrong_flags = |req: &mc::CharCreate, ed, _: u32| {
        let mut save = fixture_with_edition(req, ed);
        save.head.header.status |= char_flags::HARDCORE as u8;
        Ok(save.encode_native(&Empty).ok())
    };
    let failed = |_: &mc::CharCreate, _: u8, _: u32| Ok(None);
    let factories: [Option<&Starter<'_>>; 5] = [
        None,
        Some(&failed),
        Some(&wrong_class),
        Some(&wrong_name),
        Some(&wrong_flags),
    ];
    for starter in factories {
        reject(
            Profile::Native34 {
                inspect: &|bytes| Ok(inspect(bytes)),
                starter,
                encode_d2r: Some(fixture_encoder),
                expected_save_version: DEFAULT_VERSION,
            },
            &mut store,
            &req,
        );
    }
    for class in 0..=7 {
        let req = request("River", class);
        assert!(profile.accepts(&req));
        assert_eq!(
            profile.starter_image(&req, game_version::WARLOCK, 1).unwrap().unwrap(),
            factory(&req, game_version::WARLOCK, 1).unwrap()
        );
    }
}

#[test]
fn native_baal_requires_the_matching_bank_and_unlocked_difficulty() {
    let mut image = fixture(&request("River", 1));
    for record in &mut image.head.quests.records {
        record.words[39] = 0xffff;
        record.words[41] = 0xffff;
    }
    for (words, expected) in [
        ([0, 0x7ffe, 0], [false; 3]),
        ([1, 0, 0], [true, false, false]),
        ([0, 0x8000, 0], [false, true, false]),
        ([0, 0, 0x8001], [false, false, true]),
        ([0x8000, 0x7ffe, 1], [true, false, true]),
        ([0xffff, 1, 0x8000], [true; 3]),
    ] {
        for (record, word) in image.head.quests.records.iter_mut().zip(words) {
            record.words[40] = word;
        }
        for (progression, unlocked) in [(0, 1), (5, 2), (10, 3)] {
            image.head.header.progression = progression;
            let save = LoadedCharacter {
                bytes: image.encode_native(&Empty).unwrap(),
                version: 17,
            };
            let hero = native(None).read_character("river", &save).unwrap().unwrap();
            assert_eq!(hero.native_baal, Some(expected));
            let mut allowed = expected;
            allowed[unlocked..].fill(false);
            assert_eq!(hero.native_terror_difficulties(), Some(allowed));
        }
    }
}

#[test]
fn native_inspection_rejects_bad_envelopes_wrong_editions_and_inconsistent_rows() {
    let req = request("River", 1);
    let profile = native(None);
    let mut image = fixture(&req);
    image.head.quests.records[0].words[40] = 1;
    let mut save = LoadedCharacter {
        bytes: image.encode_native(&Empty).unwrap(),
        version: 17,
    };
    assert!(Profile::Legacy.read_character("River", &save).unwrap().is_none());
    assert!(profile.read_character("Other", &save).unwrap().is_none());
    assert_eq!(
        profile
            .read_character("river", &save).unwrap()
            .unwrap()
            .native_terror_difficulties(),
        Some([true, false, false])
    );
    let row = inspect(&save.bytes).unwrap();
    let unknown_act = |_: &[u8]| {
        Ok(Some(Inspected {
            act: None,
            ..row.clone()
        }))
    };
    assert_eq!(
        native34::character("River", &save, &unknown_act, None, DEFAULT_VERSION)
            .unwrap()
            .unwrap()
            .act,
        None
    );
    for invalid in [
        Inspected {
            version: 104,
            ..row.clone()
        },
        Inspected {
            edition: 2,
            ..row.clone()
        },
        Inspected {
            name: "Other".into(),
            ..row.clone()
        },
        Inspected {
            class: 6,
            ..row.clone()
        },
        Inspected {
            level: 2,
            ..row.clone()
        },
        Inspected {
            flags: 0,
            ..row.clone()
        },
        Inspected {
            flags: row.flags | 0x100,
            ..row.clone()
        },
        Inspected {
            progression: 32,
            ..row.clone()
        },
        Inspected {
            act: Some(5),
            ..row.clone()
        },
        Inspected {
            max_difficulty: 3,
            ..row.clone()
        },
    ] {
        assert!(
            native34::character("River", &save, &|_| Ok(Some(invalid.clone())), None, DEFAULT_VERSION)
                .unwrap()
                .is_none()
        );
    }
    assert!(native34::character("River", &save, &|_| Ok(None), None, DEFAULT_VERSION).unwrap().is_none());
    let mut other = fixture(&req);
    let HeaderLadder::LadderV104(ladder) = &mut other.head.header.ladder else {
        panic!()
    };
    ladder.game_version = game_version::EXPANSION;
    other.items.tail.as_mut().unwrap().demon = None;
    save.bytes = other.encode_native(&Empty).unwrap();
    // Valid Expansion (edition 2) character is accepted with edition 2.
    assert_eq!(
        profile.read_character("River", &save).unwrap().unwrap().edition,
        game_version::EXPANSION
    );
    // Warlock (class 7) patched into an Expansion (edition 2) image is rejected.
    let mut head = dh::D2rHead::read(&mut dh::Reader::new(&save.bytes), &dh::Params {}).unwrap();
    head.header.class = native34::WARLOCK;
    let mut patched = head.encode();
    let sum = checksum(&patched);
    patched[12..16].copy_from_slice(&sum.to_le_bytes());
    save.bytes = patched;
    assert!(profile.read_character("River", &save).unwrap().is_none());
    save.bytes = starter(&req, 0);
    assert!(profile.read_character("River", &save).unwrap().is_none());
    save.bytes = image.encode_native(&Empty).unwrap();
    save.bytes[12] ^= 1;
    assert!(profile.read_character("River", &save).unwrap().is_none());
    save.bytes.pop();
    let len = save.bytes.len() as u32;
    save.bytes[8..12].copy_from_slice(&len.to_le_bytes());
    let sum = checksum(&save.bytes);
    save.bytes[12..16].copy_from_slice(&sum.to_le_bytes());
    assert!(profile.read_character("River", &save).unwrap().is_none());
}

#[test]
fn native_roster_checks_length_before_inspection() {
    // The synthetic tail exercises framing, not table-dependent validation.
    let mut image = factory(&request("River", 1), game_version::WARLOCK, 0).unwrap();
    let row = inspect(&image).unwrap();
    for len in [1_048_575usize, 1_048_576] {
        image.resize(len, 0);
        image[8..12].copy_from_slice(&(len as u32).to_le_bytes());
        let sum = checksum(&image);
        image[12..16].copy_from_slice(&sum.to_le_bytes());
        let save = LoadedCharacter {
            bytes: image,
            version: 1,
        };
        let inspect = |bytes: &[u8]| {
            assert_eq!(bytes.len(), 1_048_575);
            Ok(Some(row.clone()))
        };
        assert_eq!(
            native34::character("River", &save, &inspect, None, DEFAULT_VERSION).unwrap().is_some(),
            len == 1_048_575
        );
        image = save.bytes;
    }
}

#[test]
fn native_roster_preserves_ownership_profile_and_revision_fences() -> io::Result<()> {
    let service = crate::native::test_service_for(Namespace::Native34);
    let mut store = Store::for_namespace(service.address(), Namespace::Native34);
    let profile = native(Some(fixture_encoder));
    let req = request("River", 7);
    let select = mc::CharLogon {
        name: "RIVER".into(),
    };
    let remove = mc::CharDelete {
        request_id: 23,
        name: select.name.clone(),
    };
    assert_eq!(
        profile.create(&mut store, "Owner", &req)?.result,
        result::OK
    );
    let original = store.load_character(b"Owner", b"River")?.unwrap();
    assert_eq!(original.bytes, factory(&req, game_version::WARLOCK, 0).unwrap());
    for (p, account) in [
        (profile, "Other"),
        (native(None), "Owner"),
        (Profile::Legacy, "Owner"),
    ] {
        assert!(p.entries(&mut store, account)?.is_empty());
        assert_eq!(
            p.logon(&mut store, account, &select)?.0.result,
            result::CHAR_NOT_FOUND
        );
        assert_eq!(
            p.delete(&mut store, account, &remove)?.result,
            result::CHAR_DELETE_NOT_FOUND
        );
    }
    let initial = profile.logon(&mut store, "Owner", &select)?.1.unwrap();
    assert_eq!(initial.native_terror_difficulties(), Some([false; 3]));
    let mut advanced = fixture(&req);
    advanced.head.quests.records[0].words[40] = 1;
    advanced.head.quests.records[2].words[40] = 0x8000;
    let h = &mut advanced.head.header;
    h.level = 72;
    h.progression = 10;
    h.town = vec![0, 0, 0x84];
    let updated = advanced.encode_native(&Empty).unwrap();
    store.save_character(
        b"Owner",
        b"River",
        original.version,
        &original.bytes,
        &updated,
    )?;
    let hero = profile.logon(&mut store, "Owner", &select)?.1.unwrap();
    assert_eq!(
        (hero.revision, hero.act, hero.max_difficulty),
        (original.version + 1, Some(4), 2)
    );
    assert_eq!(hero.flags, req.flags);
    let eligible = Some([true, false, true]);
    assert_eq!(hero.native_terror_difficulties(), eligible);
    assert_eq!(
        profile.entries(&mut store, "Owner")?[0].native_terror_difficulties(),
        eligible
    );
    assert!(profile.entries(&mut store, "Other")?.is_empty());
    assert!(profile.logon(&mut store, "Other", &select)?.1.is_none());
    let list = profile.list2(&mut store, "Owner", &mc::CharList2 { requested: 8 })?;
    assert_eq!(list.total, 1);
    let entry = &list.characters[0];
    let summary = parse_character(entry.statstring.as_slice()).unwrap();
    assert_eq!(
        (summary.class, summary.level, summary.title_progression()),
        (7, 72, 10)
    );
    assert_eq!((summary.appearance[0], summary.colors[0]), (7, 2));
    assert!(summary.expansion() && summary.ladder());
    assert_ne!(summary.flags & native34::FLAG_ROTW, 0);
    let old = profile.list(&mut store, "Owner", &mc::CharList { requested: 1 })?;
    assert_eq!(old.characters[0].statstring, entry.statstring);
    assert!(!store.change_roster(
        "Owner",
        "River",
        MAX_CHARACTER_ACTS,
        &original.bytes,
        Some(original.version)
    )?);
    advanced.head.header.status |= (char_flags::DEAD | char_flags::HARDCORE) as u8;
    let dead = advanced.encode_native(&Empty).unwrap();
    store.save_character(b"Owner", b"River", hero.revision, &updated, &dead)?;
    assert_eq!(
        profile.entries(&mut store, "Owner")?[0].native_terror_difficulties(),
        None
    );
    assert_eq!(
        profile.logon(&mut store, "Owner", &select)?.0.result,
        result::DEAD_HARDCORE
    );
    assert_eq!(
        profile.delete(&mut store, "Owner", &remove)?.result,
        result::OK
    );
    assert!(store.load_character(b"Owner", b"River")?.is_none());
    assert!(profile.logon(&mut store, "Owner", &select)?.1.is_none());
    assert_eq!(
        profile.create(&mut store, "Other", &req)?.result,
        result::OK
    );
    let replacement = profile.logon(&mut store, "Other", &select)?.1.unwrap();
    assert_eq!(replacement.native_terror_difficulties(), Some([false; 3]));
    assert!(profile.logon(&mut store, "Owner", &select)?.1.is_none());
    Ok(())
}

#[test]
fn native_charlist2_statstring_distinguishes_all_three_editions() -> io::Result<()> {
    let service = crate::native::test_service_for(Namespace::Native34);
    let mut store = Store::for_namespace(service.address(), Namespace::Native34);
    let profile = native(Some(fixture_encoder));

    let classic_req = mc::CharCreate {
        name: "ClassicOne".into(),
        character_class: 1,
        flags: 0,
    };
    let expansion_req = mc::CharCreate {
        name: "ExpanTwo".into(),
        character_class: 1,
        flags: char_flags::EXPANSION,
    };
    let rotw_req = mc::CharCreate {
        name: "RotwThree".into(),
        character_class: 1,
        flags: char_flags::EXPANSION | native34::FLAG_ROTW,
    };
    // An account WITH rotw_allowed=true can explicitly create all 3 editions.
    assert_eq!(
        profile
            .create_with_entitlement(&mut store, "Owner", &classic_req, true)?
            .result,
        result::OK
    );
    assert_eq!(
        profile
            .create_with_entitlement(&mut store, "Owner", &expansion_req, true)?
            .result,
        result::OK
    );
    assert_eq!(
        profile
            .create_with_entitlement(&mut store, "Owner", &rotw_req, true)?
            .result,
        result::OK
    );

    let list = profile.list2(&mut store, "Owner", &mc::CharList2 { requested: 8 })?;
    assert_eq!(list.total, 3);
    let by_name = |name: &str| {
        let entry = list
            .characters
            .iter()
            .find(|c| c.name == name)
            .expect("listed character");
        parse_character(entry.statstring.as_slice()).expect("valid statstring")
    };
    let s1 = by_name("ClassicOne");
    let s2 = by_name("ExpanTwo");
    let s3 = by_name("RotwThree");
    assert!(!s1.expansion() && (s1.flags & native34::FLAG_ROTW == 0));
    assert!(s2.expansion() && (s2.flags & native34::FLAG_ROTW == 0));
    assert!(s3.expansion() && (s3.flags & native34::FLAG_ROTW != 0));
    Ok(())
}

#[test]
fn native_charcreate_explicit_three_editions_with_and_without_rotw_entitlement() -> io::Result<()> {
    let service = crate::native::test_service_for(Namespace::Native34);
    let mut store = Store::for_namespace(service.address(), Namespace::Native34);
    let with_d2r = native(Some(fixture_encoder));
    let no_d2r = native(None);

    let req = |class, flags| mc::CharCreate {
        name: "Hero".into(),
        character_class: class,
        flags,
    };

    // Classic (!EXPANSION && !FLAG_ROTW): classes 0..=4 -> CLASSIC (1), 5..=7 -> None.
    for rotw_allowed in [false, true] {
        for class in 0..=4 {
            assert_eq!(
                with_d2r.target_edition(&req(class, 0), rotw_allowed),
                Some(game_version::CLASSIC)
            );
        }
        for class in 5..=7 {
            assert_eq!(with_d2r.target_edition(&req(class, 0), rotw_allowed), None);
        }
        // Invalid combo: !EXPANSION && FLAG_ROTW is always refused.
        for class in 0..=7 {
            assert_eq!(
                with_d2r.target_edition(&req(class, native34::FLAG_ROTW), rotw_allowed),
                None
            );
        }
    }

    // Explicit Expansion (EXPANSION && !FLAG_ROTW): classes 0..=6 -> EXPANSION (2) even when rotw_allowed=true!
    for rotw_allowed in [false, true] {
        for class in 0..=6 {
            assert_eq!(
                with_d2r.target_edition(&req(class, char_flags::EXPANSION), rotw_allowed),
                Some(game_version::EXPANSION)
            );
        }
    }
    // Backwards compat: Warlock (class 7) + EXPANSION without FLAG_ROTW -> WARLOCK when rotw_allowed && encode_d2r.
    assert_eq!(
        with_d2r.target_edition(&req(7, char_flags::EXPANSION), true),
        Some(game_version::WARLOCK)
    );
    assert_eq!(
        with_d2r.target_edition(&req(7, char_flags::EXPANSION), false),
        None
    );
    assert_eq!(
        no_d2r.target_edition(&req(7, char_flags::EXPANSION), true),
        None
    );

    // Explicit RotW (EXPANSION && FLAG_ROTW): requires rotw_allowed, classes 0..=7 -> WARLOCK (class 7 needs encode_d2r).
    let rotw_flags = char_flags::EXPANSION | native34::FLAG_ROTW;
    for class in 0..=6 {
        assert_eq!(
            with_d2r.target_edition(&req(class, rotw_flags), true),
            Some(game_version::WARLOCK)
        );
        assert_eq!(
            no_d2r.target_edition(&req(class, rotw_flags), true),
            Some(game_version::WARLOCK)
        );
        assert_eq!(
            with_d2r.target_edition(&req(class, rotw_flags), false),
            None
        );
    }
    assert_eq!(
        with_d2r.target_edition(&req(7, rotw_flags), true),
        Some(game_version::WARLOCK)
    );
    assert_eq!(no_d2r.target_edition(&req(7, rotw_flags), true), None);
    assert_eq!(with_d2r.target_edition(&req(7, rotw_flags), false), None);
    assert_eq!(with_d2r.target_edition(&req(8, rotw_flags), true), None);

    // Legacy realm always refuses FLAG_ROTW.
    assert_eq!(Profile::Legacy.target_edition(&req(1, rotw_flags), true), None);
    assert_eq!(
        Profile::Legacy
            .create_with_entitlement(&mut store, "Owner", &req(1, rotw_flags), true)?
            .result,
        result::CHAR_INVALID_NAME
    );

    // End-to-end creation with HC + Ladder + FLAG_ROTW stores hero without FLAG_ROTW in hero.flags
    // and lists it with FLAG_ROTW on CHARLIST2.
    let hc_rotw = mc::CharCreate {
        name: "HcRotw".into(),
        character_class: 1,
        flags: char_flags::EXPANSION
            | char_flags::HARDCORE
            | char_flags::LADDER
            | native34::FLAG_ROTW,
    };
    assert_eq!(
        with_d2r
            .create_with_entitlement(&mut store, "Owner", &hc_rotw, false)?
            .result,
        result::CHAR_INVALID_NAME
    );
    assert_eq!(
        with_d2r
            .create_with_entitlement(&mut store, "Owner", &hc_rotw, true)?
            .result,
        result::OK
    );
    let hero = with_d2r
        .logon(&mut store, "Owner", &mc::CharLogon { name: "HcRotw".into() })?
        .1
        .unwrap();
    assert_eq!(hero.edition, game_version::WARLOCK);
    assert_eq!(
        hero.flags,
        char_flags::EXPANSION | char_flags::HARDCORE | char_flags::LADDER
    );
    assert_ne!(hero.summary.flags & native34::FLAG_ROTW, 0);
    Ok(())
}

#[test]
fn native_extended_save_version_accepts_extended_and_rejects_vanilla() -> io::Result<()> {
    let service = crate::native::test_service_for(Namespace::Native34);
    let mut store = Store::for_namespace(service.address(), Namespace::Native34);
    let ext_profile = native_extended(Some(fixture_encoder));
    let vanilla_profile = native(Some(fixture_encoder));

    let req = mc::CharCreate {
        name: "ExtHero".into(),
        character_class: 1,
        flags: char_flags::EXPANSION | char_flags::LADDER,
    };
    assert_eq!(
        ext_profile
            .create_with_entitlement(&mut store, "Owner", &req, true)?
            .result,
        result::OK
    );

    // Extended profile reads the extended save; vanilla profile refuses it.
    let loaded = store.load_character(b"Owner", b"ExtHero")?.unwrap();
    let hero = ext_profile.read_character("ExtHero", &loaded).unwrap().unwrap();
    assert_eq!(hero.edition, game_version::EXPANSION);
    assert!(vanilla_profile.read_character("ExtHero", &loaded).unwrap().is_none());

    // Extended saves support levels up to 127 (e.g. level 120).
    let mut high_level =
        fixture_with_version_and_edition(&req, EXTENDED_VERSION, game_version::EXPANSION);
    high_level.head.header.level = 120;
    let high_bytes = high_level.encode_extended(&EmptyExtended).unwrap();
    let high_save = LoadedCharacter {
        bytes: high_bytes,
        version: 2,
    };
    assert_eq!(
        ext_profile.read_character("ExtHero", &high_save).unwrap().unwrap().level,
        120
    );

    // Vanilla v105 save is refused on the extended profile.
    let v105_bytes = factory(&req, game_version::EXPANSION, 0).unwrap();
    let v105_save = LoadedCharacter {
        bytes: v105_bytes,
        version: 3,
    };
    assert!(ext_profile.read_character("ExtHero", &v105_save).unwrap().is_none());
    assert!(vanilla_profile.read_character("ExtHero", &v105_save).unwrap().is_some());
    Ok(())
}
