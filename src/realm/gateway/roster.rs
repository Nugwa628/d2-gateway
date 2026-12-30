//! MCP character selection. The authenticated session supplies the account for
//! every operation. Only the account index supplies names for existing saves.

mod native34;
#[cfg(test)]
pub(super) mod native34_tests;

pub(super) use native34::{FLAG_ROTW, WARLOCK};

use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use d2_bnet::{
    mcp_client::{self as mc, char_flags, class},
    mcp_server::{self as ms, MAX_CHARACTER_ACTS, result},
    statstring::{CharacterSummary, encode_character},
    wire::{CBytes, WireResult},
};
use d2_save::{
    layout::head,
    save_header::{HEADER_LEN, MAGIC, SaveHeader, VERSION, checksum},
    save_sections::SKILL_COUNT,
};

use crate::realm::{
    store::{LoadedCharacter, Store},
    wire::valid_identity,
};

const NEW: u8 = 1;
const MODES: u16 = char_flags::HARDCORE | char_flags::EXPANSION | char_flags::LADDER;

/// The server supplies a complete save for `(request, edition, now)` or declines creation. An error is no verdict.
pub(in crate::realm) type Starter<'a> =
    dyn Fn(&mc::CharCreate, u8, u32) -> io::Result<Option<Vec<u8>>> + Sync + 'a;

/// Successful table-aware inspection of the exact bytes supplied by the gateway.
#[derive(Clone, Debug)]
pub(in crate::realm) struct Inspected {
    pub(in crate::realm) version: u32,
    pub(in crate::realm) edition: u8,
    pub(in crate::realm) name: String,
    pub(in crate::realm) class: u8,
    pub(in crate::realm) level: u8,
    pub(in crate::realm) flags: u16,
    pub(in crate::realm) progression: u8,
    pub(in crate::realm) max_difficulty: u8,
    pub(in crate::realm) act: Option<u8>,
    pub(in crate::realm) appearance: [u8; 11],
    pub(in crate::realm) colors: [u8; 11],
}

/// `None` refuses the save. An error is no verdict. Both this and `Starter` may wait: never call them with a lock held.
pub(in crate::realm) type Inspector<'a> =
    dyn Fn(&[u8]) -> io::Result<Option<Inspected>> + Sync + 'a;
pub(in crate::realm) type Encoder = fn(&CharacterSummary, u16) -> WireResult<CBytes>;

/// Chosen by the realm, never inferred from requests or saved bytes. Use a separate
/// store namespace for each profile, including name reservations and revisions.
#[derive(Clone, Copy)]
pub(in crate::realm) enum Profile<'a> {
    Legacy,
    Native34 {
        inspect: &'a Inspector<'a>,
        starter: Option<&'a Starter<'a>>,
        /// Supply the D2R encoder only when the realm supports class 7 end to end.
        encode_d2r: Option<Encoder>,
        expected_save_version: u32,
    },
}

#[derive(Debug)]
pub(super) struct Character {
    pub(super) name: String,
    pub(super) level: u8,
    pub(super) flags: u16,
    pub(super) edition: u8,
    pub(super) max_difficulty: u8,
    pub(super) act: Option<u8>,
    pub(super) revision: u64,
    native_baal: Option<[bool; 3]>,
    pub(super) summary: CharacterSummary,
}

impl Character {
    /// Normal, Nightmare, Hell for this roster revision only. Use a fresh
    /// authenticated logon and check the selection revision before creation.
    pub(super) fn native_terror_difficulties(&self) -> Option<[bool; 3]> {
        let baal = self.native_baal?;
        if self.max_difficulty > 2 || (self.summary.hardcore() && self.summary.dead()) {
            return None;
        }
        Some(std::array::from_fn(|i| {
            i <= usize::from(self.max_difficulty) && baal[i]
        }))
    }
}

fn valid_class(class_id: u32, flags: u16) -> bool {
    class_id <= class::BARBARIAN
        || (flags & char_flags::EXPANSION != 0 && class_id <= class::ASSASSIN)
}

fn starter(request: &mc::CharCreate, now: u32) -> Vec<u8> {
    // Let the save layout size the fixed arrays, including unused header fields.
    let mut blank = [0; HEADER_LEN];
    blank[..4].copy_from_slice(&MAGIC);
    let mut header = head::Header::read(&mut head::Reader::new(&blank), &head::Params {})
        .expect("fixed v96 header");
    header.version = VERSION;
    header.size = HEADER_LEN as u32;
    header.name[..request.name.len()].copy_from_slice(request.name.as_bytes());
    header.status = NEW | request.flags as u8;
    header.class = request.character_class as u8;
    header.stats = 0x10;
    header.skills = SKILL_COUNT as u8;
    header.level = 1;
    header.create_time = now;
    header.last_time = now;
    header.play_time = u32::MAX;
    header.town[0] = 0x80;
    for key in &mut header.skill_keys {
        key.skill = u16::MAX;
    }
    for selection in &mut header.selected_skills {
        selection.skill = u16::MAX;
    }
    header.component.fill(0xff);
    header.comp_color.fill(0xff);
    let mut writer = head::Writer::default();
    header.write(&mut writer);
    let mut bytes = writer.finish();
    let sum = checksum(&bytes);
    bytes[12..16].copy_from_slice(&sum.to_le_bytes());
    bytes
}

fn confirmed_act(saved_acts: &[u8]) -> Option<u8> {
    let mut marked = saved_acts.iter().copied().filter(|byte| byte & 0x80 != 0);
    let act = marked.next()? & 0x7f;
    (act <= 4 && marked.next().is_none()).then_some(act)
}

fn character(name: &str, save: &LoadedCharacter) -> Option<Character> {
    let header = SaveHeader::parse(&save.bytes).ok()?;
    let flags = u16::from(header.status) & (MODES | char_flags::DEAD);
    if !header.name.eq_ignore_ascii_case(name.as_bytes())
        || !valid_class(u32::from(header.class_id), flags)
        || (save.bytes.len() == HEADER_LEN) != (header.status & NEW != 0)
    {
        return None;
    }
    let layout = head::Header::read(&mut head::Reader::new(&save.bytes), &head::Params {}).ok()?;
    let level = header.level.max(1);
    let acts = if flags & char_flags::EXPANSION != 0 {
        5
    } else {
        4
    };
    let edition = if flags & char_flags::EXPANSION != 0 {
        d2_save::d2r::game_version::EXPANSION
    } else {
        d2_save::d2r::game_version::CLASSIC
    };
    Some(Character {
        name: name.into(),
        level,
        flags,
        edition,
        max_difficulty: (header.progression / acts).min(2),
        act: confirmed_act(&header.saved_acts),
        revision: save.version,
        native_baal: None,
        summary: CharacterSummary {
            class: header.class_id,
            level,
            flags: flags | (u16::from(header.progression) << 8),
            appearance: *layout.component.first_chunk()?,
            colors: *layout.comp_color.first_chunk()?,
            ..CharacterSummary::default()
        },
    })
}

// Legacy fixtures exercise the v96 branch directly.
#[cfg(test)]
pub(super) fn create(
    store: &mut Store,
    account: &str,
    request: &mc::CharCreate,
) -> io::Result<ms::CharCreate> {
    Profile::Legacy.create(store, account, request)
}

#[cfg(test)]
pub(super) fn entries(store: &mut Store, account: &str) -> io::Result<Vec<Character>> {
    Profile::Legacy.entries(store, account)
}

#[cfg(test)]
pub(super) fn delete(
    store: &mut Store,
    account: &str,
    request: &mc::CharDelete,
) -> io::Result<ms::CharDelete> {
    Profile::Legacy.delete(store, account, request)
}

#[cfg(test)]
pub(super) fn logon(
    store: &mut Store,
    account: &str,
    request: &mc::CharLogon,
) -> io::Result<(ms::CharLogon, Option<Character>)> {
    Profile::Legacy.logon(store, account, request)
}

#[cfg(test)]
pub(super) fn list2(
    store: &mut Store,
    account: &str,
    request: &mc::CharList2,
) -> io::Result<ms::CharList2> {
    Profile::Legacy.list2(store, account, request)
}

#[cfg(test)]
pub(super) fn list(
    store: &mut Store,
    account: &str,
    request: &mc::CharList,
) -> io::Result<ms::CharList> {
    Profile::Legacy.list(store, account, request)
}

/// Store the save of [`Profile::new_character`].
pub(super) fn add(
    store: &mut Store,
    account: &str,
    name: &str,
    image: &[u8],
) -> io::Result<ms::CharCreate> {
    let created = store.change_roster(account, name, MAX_CHARACTER_ACTS, image, None)?;
    Ok(ms::CharCreate {
        result: if created {
            result::OK
        } else {
            result::CHAR_EXISTS
        },
    })
}

/// Delete what [`Profile::find`] found; `false` when it has changed since.
pub(super) fn remove(
    store: &mut Store,
    account: &str,
    hero: &Character,
    save: &LoadedCharacter,
) -> io::Result<bool> {
    store.change_roster(
        account,
        &hero.name,
        MAX_CHARACTER_ACTS,
        &save.bytes,
        Some(save.version),
    )
}

/// Whether the store still has the character as it was found.
pub(super) fn unchanged(
    store: &mut Store,
    account: &str,
    name: &str,
    revision: u64,
) -> io::Result<bool> {
    Ok(store
        .roster(account, MAX_CHARACTER_ACTS)?
        .iter()
        .any(|(row_name, save)| row_name == name && save.version == revision))
}

impl Profile<'_> {
    fn target_edition(self, request: &mc::CharCreate, rotw_allowed: bool) -> Option<u8> {
        use d2_save::d2r::game_version;
        let expansion = request.flags & char_flags::EXPANSION != 0;
        let rotw = request.flags & native34::FLAG_ROTW != 0;
        match self {
            Self::Legacy => {
                (!rotw && valid_class(request.character_class, request.flags)).then_some(
                    if expansion {
                        game_version::EXPANSION
                    } else {
                        game_version::CLASSIC
                    },
                )
            }
            Self::Native34 { encode_d2r, .. } => match (expansion, rotw) {
                (false, false) => {
                    (request.character_class <= class::BARBARIAN).then_some(game_version::CLASSIC)
                }
                (false, true) => None,
                (true, true) => (rotw_allowed
                    && (request.character_class <= class::ASSASSIN
                        || (encode_d2r.is_some()
                            && request.character_class == u32::from(native34::WARLOCK))))
                .then_some(game_version::WARLOCK),
                (true, false) => {
                    if request.character_class == u32::from(native34::WARLOCK) {
                        // Backwards compat for clients that send Warlock + EXPANSION without FLAG_ROTW.
                        (rotw_allowed && encode_d2r.is_some()).then_some(game_version::WARLOCK)
                    } else if request.character_class <= class::ASSASSIN {
                        Some(game_version::EXPANSION)
                    } else {
                        None
                    }
                }
            },
        }
    }

    #[cfg(test)]
    fn accepts(self, request: &mc::CharCreate) -> bool {
        self.target_edition(request, true).is_some()
    }

    fn starter_image(
        self,
        request: &mc::CharCreate,
        edition: u8,
        now: u32,
    ) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Legacy => Ok(Some(starter(request, now))),
            Self::Native34 { starter, .. } => {
                let Some(starter) = starter else {
                    return Ok(None);
                };
                let Some(bytes) = starter(request, edition, now)? else {
                    return Ok(None);
                };
                let image = LoadedCharacter { bytes, version: 0 };
                let Some(hero) = self.read_character(&request.name, &image)? else {
                    return Ok(None);
                };
                Ok((u32::from(hero.summary.class) == request.character_class
                    && hero.flags == (request.flags & !native34::FLAG_ROTW)
                    && hero.edition == edition
                    && hero.level == 1
                    && hero.summary.title_progression() == 0
                    && hero.max_difficulty == 0
                    && hero.act.is_none_or(|act| act == 0))
                .then_some(image.bytes))
            }
        }
    }

    fn read_character(self, name: &str, save: &LoadedCharacter) -> io::Result<Option<Character>> {
        match self {
            Self::Legacy => Ok(character(name, save)),
            Self::Native34 {
                inspect,
                encode_d2r,
                expected_save_version,
                ..
            } => native34::character(name, save, inspect, encode_d2r, expected_save_version),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn create(
        self,
        store: &mut Store,
        account: &str,
        request: &mc::CharCreate,
    ) -> io::Result<ms::CharCreate> {
        self.create_with_entitlement(store, account, request, true)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn create_with_entitlement(
        self,
        store: &mut Store,
        account: &str,
        request: &mc::CharCreate,
        rotw_allowed: bool,
    ) -> io::Result<ms::CharCreate> {
        match self.new_character(account, request, rotw_allowed)? {
            Some(image) => add(store, account, &request.name, &image),
            None => Ok(ms::CharCreate {
                result: result::CHAR_INVALID_NAME,
            }),
        }
    }

    /// The save for [`add`], or `None` when the request is refused.
    pub(super) fn new_character(
        self,
        account: &str,
        request: &mc::CharCreate,
        rotw_allowed: bool,
    ) -> io::Result<Option<Vec<u8>>> {
        let Some(edition) = self.target_edition(request, rotw_allowed) else {
            return Ok(None);
        };
        let allowed_flags = match self {
            Self::Legacy => MODES,
            Self::Native34 { .. } => MODES | native34::FLAG_ROTW,
        };
        if !valid_identity(account.as_bytes(), request.name.as_bytes())
            || request.flags & !allowed_flags != 0
        {
            return Ok(None);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let now = u32::try_from(now.as_secs()).map_err(io::Error::other)?;
        self.starter_image(request, edition, now)
    }

    pub(super) fn entries(self, store: &mut Store, account: &str) -> io::Result<Vec<Character>> {
        store
            .roster(account, MAX_CHARACTER_ACTS)?
            .into_iter()
            .filter_map(|(name, save)| self.read_character(&name, &save).transpose())
            .collect()
    }

    #[cfg(test)]
    pub(super) fn delete(
        self,
        store: &mut Store,
        account: &str,
        request: &mc::CharDelete,
    ) -> io::Result<ms::CharDelete> {
        let deleted = match self.find(store, account, &request.name)? {
            Some((hero, save)) => remove(store, account, &hero, &save)?,
            None => false,
        };
        Ok(ms::CharDelete {
            request_id: request.request_id,
            result: if deleted {
                result::OK
            } else {
                result::CHAR_DELETE_NOT_FOUND
            },
        })
    }

    /// One character of the account and its save. Only this one is inspected.
    pub(super) fn find(
        self,
        store: &mut Store,
        account: &str,
        name: &str,
    ) -> io::Result<Option<(Character, LoadedCharacter)>> {
        let Some((name, save)) = store
            .roster(account, MAX_CHARACTER_ACTS)?
            .into_iter()
            .find(|(row_name, _)| row_name.eq_ignore_ascii_case(name))
        else {
            return Ok(None);
        };
        Ok(self.read_character(&name, &save)?.map(|hero| (hero, save)))
    }

    pub(super) fn logon(
        self,
        store: &mut Store,
        account: &str,
        request: &mc::CharLogon,
    ) -> io::Result<(ms::CharLogon, Option<Character>)> {
        let Some((character, _)) = self.find(store, account, &request.name)? else {
            return Ok((
                ms::CharLogon {
                    result: result::CHAR_NOT_FOUND,
                },
                None,
            ));
        };
        if character.summary.hardcore() && character.summary.dead() {
            return Ok((
                ms::CharLogon {
                    result: result::DEAD_HARDCORE,
                },
                None,
            ));
        }
        Ok((ms::CharLogon { result: result::OK }, Some(character)))
    }

    pub(super) fn character_statstring(
        self,
        summary: &CharacterSummary,
        total: u16,
    ) -> io::Result<CBytes> {
        match self {
            Self::Native34 { encode_d2r, .. } => native34::statstring(summary, total, encode_d2r),
            Self::Legacy => encode_character(summary, total).map_err(io::Error::other),
        }
    }

    pub(super) fn character_statstring_for(
        self,
        store: &mut Store,
        account: &str,
        name: &str,
    ) -> io::Result<Option<(String, Vec<u8>)>> {
        let Some((hero, _)) = self.find(store, account, name)? else {
            return Ok(None);
        };
        let blob = self.character_statstring(&hero.summary, 1)?.0;
        Ok(Some((hero.name, blob)))
    }

    pub(super) fn list2(
        self,
        store: &mut Store,
        account: &str,
        request: &mc::CharList2,
    ) -> io::Result<ms::CharList2> {
        let roster = self.entries(store, account)?;
        let requested = u16::try_from(request.requested).unwrap_or(u16::MAX);
        let total = roster.len() as u16;
        let mut characters = Vec::new();
        for character in roster.into_iter().take(usize::from(requested)) {
            characters.push(ms::Character2 {
                expiration: u32::MAX,
                name: character.name,
                statstring: self.character_statstring(&character.summary, total)?,
            });
        }
        Ok(ms::CharList2 {
            requested,
            total: u32::from(total),
            characters,
        })
    }

    pub(super) fn list(
        self,
        store: &mut Store,
        account: &str,
        request: &mc::CharList,
    ) -> io::Result<ms::CharList> {
        let reply = self.list2(
            store,
            account,
            &mc::CharList2 {
                requested: request.requested,
            },
        )?;
        Ok(ms::CharList {
            requested: reply.requested,
            total: reply.total,
            characters: reply
                .characters
                .into_iter()
                .map(|entry| ms::Character {
                    name: entry.name,
                    statstring: entry.statstring,
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::store::SaveOutcome;
    use d2_bnet::statstring::parse_character;
    use d2_save::save_sections::initialize_empty_v96_save;
    use std::net::SocketAddr;

    fn sorceress(name: &str) -> mc::CharCreate {
        mc::CharCreate {
            character_class: class::SORCERESS,
            flags: char_flags::EXPANSION | char_flags::LADDER,
            name: name.into(),
        }
    }

    fn seal(bytes: &mut [u8]) {
        let sum = checksum(bytes);
        bytes[12..16].copy_from_slice(&sum.to_le_bytes());
    }

    fn full_save(fresh: &[u8]) -> Vec<u8> {
        let mut bytes = initialize_empty_v96_save(fresh, &[], &[0; SKILL_COUNT], |_| None).unwrap();
        bytes[0x25] = 10;
        bytes[0x2b] = 72;
        bytes[0x88] = 7;
        bytes[0x98] = 2;
        bytes[0xa8..0xab].copy_from_slice(&[0, 0, 0x84]);
        seal(&mut bytes);
        bytes
    }

    #[test]
    fn starter_and_full_save_use_the_same_checked_character_identity() {
        let mut save = LoadedCharacter {
            version: 7,
            bytes: starter(&sorceress("River"), 123),
        };
        assert_eq!(save.bytes.len(), HEADER_LEN);
        let parsed = SaveHeader::parse(&save.bytes).unwrap();
        assert_eq!((parsed.class_id, parsed.status, parsed.level), (1, 0x61, 1));
        let initial = character("River", &save).unwrap();
        assert_eq!((initial.act, initial.max_difficulty), (Some(0), 0));
        assert_eq!(initial.flags, 0x60);
        assert_eq!(initial.native_terror_difficulties(), None);
        assert!(character("Other", &save).is_none());
        save.bytes = full_save(&save.bytes);
        let hero = character("River", &save).unwrap();
        assert_eq!(
            (hero.act, hero.max_difficulty, hero.revision),
            (Some(4), 2, 7)
        );
        assert_eq!(hero.native_terror_difficulties(), None);
        let blob = encode_character(&hero.summary, 1).unwrap();
        assert_eq!(blob.0[30], 1);
        let summary = parse_character(blob.as_slice()).unwrap();
        assert_eq!(
            (summary.class, summary.level, summary.title_progression()),
            (1, 72, 10)
        );
        assert_eq!((summary.appearance[0], summary.colors[0]), (7, 2));
        save.bytes[0x2b] ^= 1;
        assert!(character("River", &save).is_none());
    }

    #[test]
    fn only_a_single_marked_in_range_act_is_confirmed() {
        let fresh = starter(&sorceress("River"), 0);
        let mut header = SaveHeader::parse(&fresh).unwrap();
        for (acts, expected) in [
            ([0x80, 0, 0], Some(0)),
            ([2, 0x83, 4], Some(3)),
            ([0, 0, 0x84], Some(4)),
            ([0, 0, 0], None),
            ([1, 2, 3], None),
            ([0x80, 0x80, 0], None),
            ([0x81, 0, 0x82], None),
            ([0, 0x85, 0], None),
            ([0, 0, 0xff], None),
        ] {
            header.saved_acts = acts;
            assert_eq!(confirmed_act(&header.saved_acts), expected);
        }
    }

    #[test]
    fn invalid_creation_requests_are_rejected_before_storage() {
        let mut store = Store::new(SocketAddr::from(([127, 0, 0, 1], 0)));
        for (name, class, flags) in [
            ("", 0, 0),
            ("Name/Other", 0, 0),
            ("abcdefghijklmnop", 0, 0),
            ("River", class::DRUID, char_flags::CLASSIC),
            ("River", 7, char_flags::EXPANSION),
            ("River", 0, char_flags::DEAD),
            ("River", 0, 0x100),
        ] {
            let request = mc::CharCreate {
                name: name.into(),
                character_class: class,
                flags,
            };
            assert_eq!(
                create(&mut store, "Fixture", &request).unwrap().result,
                result::CHAR_INVALID_NAME
            );
        }
    }

    #[test]
    fn local_account_roster_isolates_owners_and_fences_old_games_after_recreation() -> io::Result<()>
    {
        let store = crate::native::test_service();
        check_account_roster_isolates_owners_and_fences_old_games_after_recreation(store.address())
    }

    fn check_account_roster_isolates_owners_and_fences_old_games_after_recreation(
        address: SocketAddr,
    ) -> io::Result<()> {
        let mut store = Store::new(address);
        let mut game = Store::new(address);
        let id = std::process::id();
        let account = format!("RosterOne{id}");
        let other = format!("RosterTwo{id}");
        let name = format!("River{id:x}");
        let second = format!("Vale{id:x}");
        let select = mc::CharLogon {
            name: name.to_ascii_uppercase(),
        };
        let remove = mc::CharDelete {
            request_id: 23,
            name: select.name.clone(),
        };
        let ask = mc::CharList2 { requested: 1 };
        assert_eq!(
            create(&mut store, &account, &sorceress(&name))?.result,
            result::OK
        );
        assert_eq!(
            create(&mut store, &account, &sorceress(&second))?.result,
            result::OK
        );
        assert_eq!(
            create(&mut store, &other, &sorceress(&select.name))?.result,
            result::CHAR_EXISTS
        );
        assert!(entries(&mut store, &other)?.is_empty());
        assert_eq!(
            logon(&mut store, &other, &select)?.0.result,
            result::CHAR_NOT_FOUND
        );
        assert_eq!(
            delete(&mut store, &other, &remove)?,
            ms::CharDelete {
                request_id: 23,
                result: result::CHAR_DELETE_NOT_FOUND,
            }
        );
        let first = list2(&mut store, &account, &ask)?;
        assert_eq!((first.total, first.characters.len()), (2, 1));
        assert_eq!(first.characters[0].name, name);
        assert_eq!(first.characters[0].expiration, u32::MAX);
        let old = list(&mut store, &account, &mc::CharList { requested: 8 })?;
        assert_eq!(old.characters.len(), 2);
        assert_eq!(old.characters[0].statstring, first.characters[0].statstring);

        let (a, n) = (account.as_bytes(), name.as_bytes());
        let fresh = game.load_character(a, n)?.unwrap();
        let full = full_save(&fresh.bytes);
        assert_eq!(
            game.save_character(a, n, fresh.version, &fresh.bytes, &full)?,
            SaveOutcome::Stored(fresh.version + 1)
        );
        assert!(!store.change_roster(
            &account,
            &name,
            MAX_CHARACTER_ACTS,
            &fresh.bytes,
            Some(fresh.version)
        )?);
        let selected = logon(&mut store, &account, &select)?.1.unwrap();
        assert_eq!(selected.name, name);
        assert_eq!((selected.level, selected.act), (72, Some(4)));
        assert_eq!(selected.revision, fresh.version + 1);
        assert_eq!(delete(&mut store, &account, &remove)?.result, result::OK);
        assert!(game.load_character(a, n)?.is_none());
        // Recreate with byte-identical data to isolate the revision fence.
        assert!(store.change_roster(&account, &name, MAX_CHARACTER_ACTS, &fresh.bytes, None)?);
        assert_eq!(
            game.save_character(a, n, fresh.version, &fresh.bytes, &full)?,
            SaveOutcome::Stale
        );
        let recreated = game.load_character(a, n)?.unwrap();
        assert!(recreated.version > selected.revision);
        assert_eq!(recreated.bytes, fresh.bytes);
        assert_eq!(delete(&mut store, &account, &remove)?.result, result::OK);
        assert_eq!(
            create(&mut store, &other, &sorceress(&name))?.result,
            result::OK
        );
        assert_eq!(
            delete(&mut store, &account, &remove)?.result,
            result::CHAR_DELETE_NOT_FOUND
        );
        assert_eq!(delete(&mut store, &other, &remove)?.result, result::OK);
        let remove_second = mc::CharDelete {
            name: second,
            ..remove
        };
        assert_eq!(
            delete(&mut store, &account, &remove_second)?.result,
            result::OK
        );
        Ok(())
    }
}
