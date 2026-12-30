//! One MCP connection keeps its ticket's account across character selection and
//! game returns. Only character logon can establish a selection.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

use d2_bnet::{
    mcp_client::{self as mc, McpClient as Client},
    mcp_server::{self as ms, McpServer as Server, result},
};

use super::{
    bncs, characters, chat, games,
    limits::{Limits, Origin},
    lock_games, roster,
};
use crate::{native::link_pg::tx::classic::DevicePrincipal, realm::store::Store};
#[cfg(feature = "quic")]
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const CREATE_PREF_TTL: Duration = Duration::from_secs(30);
#[cfg(feature = "quic")]
const ALT_PEER_ADDR_TTL: Duration = Duration::from_secs(300);

/// Entitlement bit matching `bnet_crypt_vm::ROTW_DLC`.
const ROTW_DLC_ENTITLEMENT: u32 = 4;

pub(super) struct Session<'a> {
    profile: roster::Profile<'a>,
    rotw_enabled: bool,
    lobby: Option<Lobby>,
    origin: Option<Origin>,
    #[cfg(feature = "quic")]
    reach_echo_key: Option<[u8; 32]>,
    #[cfg(feature = "quic")]
    alt_peer_addr: Option<(SocketAddr, Instant)>,
    create_pref: CreatePrefSlot,
    maintenance_mode: Arc<AtomicBool>,
}

struct PendingCreatePref {
    request_id: u16,
    preferred_region: Option<String>,
    allow_community: bool,
    client_rtts: Vec<(String, u16)>,
    created_at: Instant,
}

#[derive(Default)]
struct CreatePrefSlot(Option<PendingCreatePref>);

impl CreatePrefSlot {
    fn clear(&mut self) {
        self.0 = None;
    }

    fn set(&mut self, pref: PendingCreatePref) {
        self.0 = Some(pref);
    }

    fn take(&mut self, request_id: u16) -> games::CreatePreference {
        let Some(pref) = self.0.take() else {
            return games::CreatePreference::default();
        };
        if pref.created_at.elapsed() > CREATE_PREF_TTL || pref.request_id != request_id {
            return games::CreatePreference::default();
        }
        games::CreatePreference {
            preferred_region: pref.preferred_region,
            allow_community: pref.allow_community,
            client_rtts: pref.client_rtts,
        }
    }
}

struct Lobby {
    account: Arc<str>,
    // Who had signed in when the startup ticket was issued.
    principal: bncs::Principal,
    // Set on a QUIC stream: game joins carry their 0xE4 endpoint and requests are rate limited.
    quic: Option<Arc<Limits>>,
    listed: bool,
    terror: TerrorState,
    selection: Option<Selection>,
}

#[derive(Default)]
struct TerrorState {
    listed_names: Option<BTreeSet<String>>,
    confirmed: BTreeMap<String, (u64, u8)>,
    // Never evict a nonce and make a delayed CREATE actionable again.
    creates: BTreeSet<u32>,
}

fn terror_mask(banks: Option<[bool; 3]>) -> u8 {
    let [normal, nightmare, hell] = banks.unwrap_or_default();
    u8::from(normal) | (u8::from(nightmare) << 1) | (u8::from(hell) << 2)
}

impl TerrorState {
    fn invalidate(&mut self) {
        self.listed_names = None;
        self.confirmed.clear();
    }

    fn list(&mut self, list: &ms::CharList2) {
        self.invalidate();
        if list.characters.len() <= 64 && list.characters.len() as u32 == list.total {
            let names: BTreeSet<_> = list
                .characters
                .iter()
                .map(|row| row.name.to_ascii_lowercase())
                .collect();
            if names.len() == list.characters.len() {
                self.listed_names = Some(names);
            }
        }
    }

    fn confirm(
        &mut self,
        rows: impl IntoIterator<Item = (String, u64, u8)>,
    ) -> Option<Vec<ms::TerrorCharacter>> {
        self.confirmed.clear();
        let mut missing = self.listed_names.clone()?;
        let mut confirmed = BTreeMap::new();
        let mut characters = Vec::new();
        for (name, revision, mask) in rows {
            if !missing.remove(&name.to_ascii_lowercase()) {
                return None;
            }
            confirmed.insert(name.clone(), (revision, mask));
            characters.push(ms::TerrorCharacter { name, mask });
        }
        if !missing.is_empty() {
            return None;
        }
        self.confirmed = confirmed;
        Some(characters)
    }

    fn reserve(&mut self, nonce: u32) -> bool {
        // Bound memory per connection. Reconnect after exhaustion.
        self.creates.len() < 4096 && self.creates.insert(nonce)
    }

    fn matches(&self, hero: &games::Selected) -> bool {
        self.confirmed.get(&hero.name) == Some(&(hero.revision, terror_mask(hero.terror)))
    }
}

struct Selection {
    name: String,
    revision: u64,
    handoff: Option<Arc<()>>,
}

// One gateway owns the lobby. A long game can commit several checkpoints
// between MCP requests. Remember which handoff may span those revisions, and
// revoke it when any connection replaces the name. The session owns the token,
// so dropped sockets leave no live grants. Changes are serialized with Games.
type Handoffs = BTreeMap<String, Weak<()>>;
static HANDOFFS: Mutex<Handoffs> = Mutex::new(BTreeMap::new());

fn handoffs() -> io::Result<MutexGuard<'static, Handoffs>> {
    HANDOFFS
        .lock()
        .map_err(|_| io::Error::other("gateway handoffs unavailable"))
}

impl Selection {
    fn joined(&mut self) -> io::Result<()> {
        let token = Arc::new(());
        let mut active = handoffs()?;
        active.retain(|_, entry| entry.strong_count() != 0);
        active.insert(self.name.to_ascii_lowercase(), Arc::downgrade(&token));
        self.handoff = Some(token);
        Ok(())
    }

    fn accepts(&self, revision: u64) -> io::Result<bool> {
        match revision.checked_sub(self.revision) {
            None => Ok(false),
            // One write cannot include both a deletion and a recreation.
            Some(0..=1) => Ok(true),
            Some(_) => {
                let Some(token) = &self.handoff else {
                    return Ok(false);
                };
                Ok(handoffs()?
                    .get(&self.name.to_ascii_lowercase())
                    .is_some_and(|entry| entry.ptr_eq(&Arc::downgrade(token))))
            }
        }
    }
}

impl<'a> Session<'a> {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn new(profile: roster::Profile<'a>) -> Self {
        Self::with_rotw_enabled(profile, true)
    }

    pub(super) fn with_rotw_enabled(profile: roster::Profile<'a>, rotw_enabled: bool) -> Self {
        Self {
            profile,
            rotw_enabled,
            lobby: None,
            origin: None,
            #[cfg(feature = "quic")]
            reach_echo_key: None,
            #[cfg(feature = "quic")]
            alt_peer_addr: None,
            create_pref: CreatePrefSlot::default(),
            maintenance_mode: Arc::new(AtomicBool::new(false)),
        }
    }

    /// A session on one MCP stream of a QUIC connection; its startup ticket must come from that connection's BNCS.
    pub(super) fn quic(profile: roster::Profile<'a>, rotw_enabled: bool, origin: Origin) -> Self {
        Self {
            origin: Some(origin),
            ..Self::with_rotw_enabled(profile, rotw_enabled)
        }
    }

    #[cfg(feature = "quic")]
    pub(super) fn with_reach_echo_key(mut self, key: [u8; 32]) -> Self {
        self.reach_echo_key = Some(key);
        self
    }

    pub(super) fn with_maintenance_mode(mut self, maintenance_mode: Arc<AtomicBool>) -> Self {
        self.maintenance_mode = maintenance_mode;
        self
    }

    fn account_rotw_allowed(
        profile: roster::Profile<'_>,
        rotw_enabled: bool,
        store: &mut Store,
        account: &str,
    ) -> io::Result<bool> {
        if !rotw_enabled {
            return Ok(false);
        }
        if !matches!(profile, roster::Profile::Native34 { .. }) {
            return Ok(true);
        }
        Ok(store
            .account_entitlements(account)?
            .is_none_or(|mask| mask & ROTW_DLC_ENTITLEMENT != 0))
    }

    /// Whether `who` may have heroes and games of Reign of the Warlock.
    fn rotw_allowed(
        profile: roster::Profile<'_>,
        rotw_enabled: bool,
        store: &mut Store,
        games: &Mutex<games::Games>,
        account: &str,
        who: &bncs::Principal,
    ) -> io::Result<bool> {
        match who {
            bncs::Principal::Unverified
            | bncs::Principal::Owner(_)
            | bncs::Principal::ClassicOwner { .. } => {
                Self::account_rotw_allowed(profile, rotw_enabled, store, account)
            }
            bncs::Principal::Device(device) => Ok(rotw_enabled
                && match device.holder.principal {
                    // What the owner's last proof showed, as in the ticket. An account without a record says nothing.
                    DevicePrincipal::Linked { entitlements, .. } => {
                        entitlements & ROTW_DLC_ENTITLEMENT != 0
                    }
                    DevicePrincipal::Invited { .. } => lock_games(games)?
                        .classic_policy()
                        .is_some_and(|policy| policy.invited_edition3),
                }),
        }
    }

    /// Whether the device sign-in of the open lobby was ended from outside.
    pub(super) fn ended(&self) -> bool {
        self.lobby
            .as_ref()
            .and_then(|lobby| lobby.principal.gate())
            .is_some_and(|gate| gate.is_closed())
    }

    /// The verified Battle.net identity of the open lobby, if any.
    #[cfg(test)]
    pub(super) fn identity(&self) -> Option<bncs::VerifiedIdentity> {
        self.lobby.as_ref()?.principal.verified().copied()
    }

    pub(super) fn handle(
        &mut self,
        message: Client,
        store: &mut Store,
        tickets: &bncs::Tickets,
        games: &Mutex<games::Games>,
        chat: &chat::ChatHub,
    ) -> io::Result<Vec<Server>> {
        if let Client::Startup(request) = message {
            // A second startup cannot switch the connection to another account
            // or leave a previous selection usable after a failed handoff.
            self.create_pref.clear();
            #[cfg(feature = "quic")]
            {
                self.alt_peer_addr = None;
            }
            let conn = self.origin.as_ref().map(|origin| origin.conn);
            let result = if self.lobby.take().is_none()
                && let Some(ticket) = tickets.consume(&request, conn)
            {
                self.lobby = Some(Lobby {
                    account: ticket.account,
                    principal: ticket.principal,
                    quic: self.origin.as_ref().map(|origin| origin.limits.clone()),
                    listed: false,
                    terror: TerrorState::default(),
                    selection: None,
                });
                result::OK
            } else {
                result::STARTUP_REALM_UNAVAILABLE
            };
            let mut replies = vec![ms::Startup { result }.into()];
            if result == result::OK {
                let mut held = lock_games(games)?;
                if held.is_linked() {
                    let _ = held.tick();
                }
                if let Some(regions) = held.regions_catalog() {
                    replies.push(Server::RealmRegions(ms::RealmRegions::RegionsCatalog {
                        regions,
                    }));
                }
            }
            return Ok(replies);
        }

        #[cfg(feature = "quic")]
        let alt_peer_addr = self
            .alt_peer_addr
            .filter(|(_, recorded_at)| recorded_at.elapsed() <= ALT_PEER_ADDR_TTL)
            .map(|(addr, _)| addr);
        #[cfg(not(feature = "quic"))]
        let alt_peer_addr = None;
        let lobby = self.lobby.as_mut().ok_or_else(invalid_request)?;
        let seat = games::Seat {
            principal: lobby.principal.clone(),
            conn: self.origin.as_ref().map(|origin| origin.conn.0),
            peer_addr: self.origin.as_ref().and_then(Origin::peer_addr),
            alt_peer_addr,
        };
        let profile = self.profile;
        let rotw_enabled = self.rotw_enabled;
        // Whoever ends a device's sign-in waits for this change. A game waits for its node, so it asks the gate itself.
        let _change = match seat.principal.gate() {
            Some(gate) if !asks_node(&message) => Some(gate.enter().ok_or_else(signed_out)?),
            Some(_) | None => None,
        };
        let account = &lobby.account;
        let reply: Server = match message {
            Client::Motd(_) => ms::Motd {
                unknown: 0,
                text: "Welcome to the local realm.".into(),
            }
            .into(),
            Client::CharList(request) => profile.list(store, account, &request)?.into(),
            Client::CharList2(request) => {
                let list = profile.list2(store, account, &request)?;
                lobby.listed = true;
                if matches!(profile, roster::Profile::Native34 { .. }) {
                    lobby.terror.list(&list);
                }
                list.into()
            }
            Client::TerrorZones(request) => {
                if !matches!(profile, roster::Profile::Native34 { .. }) {
                    return Ok(Vec::new());
                }
                let pref = match &request {
                    mc::TerrorZones::Create { game, .. } => self.create_pref.take(game.request_id),
                    mc::TerrorZones::Eligibility { .. } => games::CreatePreference::default(),
                };
                if let mc::TerrorZones::Create { nonce, game, .. } = &request
                    && self.maintenance_mode.load(Ordering::Acquire)
                {
                    return Ok(vec![Server::TerrorZones(ms::TerrorZones::Create {
                        nonce: *nonce,
                        game: ms::CreateGame {
                            request_id: game.request_id,
                            game_token: 0,
                            unknown: 0,
                            result: result::GAME_SERVERS_DOWN,
                        },
                    })]);
                }
                let rotw_allowed = Self::rotw_allowed(
                    profile,
                    rotw_enabled,
                    store,
                    games,
                    account,
                    &lobby.principal,
                )?;
                Server::TerrorZones(lobby.terror_request(
                    request,
                    store,
                    games,
                    profile,
                    rotw_allowed,
                    &pref,
                )?)
            }
            Client::CharacterActs(request)
                if lobby.listed && request.version == mc::CHARACTER_ACTS_VERSION =>
            {
                // Changes since the list are possible. Report current records by
                // name, never infer an act from the character's progression.
                let characters = profile
                    .entries(store, account)?
                    .into_iter()
                    .map(|hero| ms::CharacterAct {
                        name: hero.name,
                        act: hero.act,
                    })
                    .collect();
                ms::CharacterActs {
                    version: request.version,
                    nonce: request.nonce,
                    characters,
                }
                .into()
            }
            Client::CharCreate(request) => {
                let rotw_allowed = Self::rotw_allowed(
                    profile,
                    rotw_enabled,
                    store,
                    games,
                    account,
                    &lobby.principal,
                )?;
                let refused = |result| ms::CharCreate { result };
                let warlock = request.character_class == u32::from(roster::WARLOCK);
                let image = if lobby.principal.classic() && warlock {
                    Err(refused(result::CHAR_INVALID_NAME))
                } else if lock_games(games)?.name_busy(&request.name)? {
                    Err(refused(result::CHAR_EXISTS))
                } else {
                    profile
                        .new_character(account, &request, rotw_allowed)?
                        .ok_or(refused(result::CHAR_INVALID_NAME))
                };
                let mut games = lock_games(games)?;
                let created = match image {
                    // The name may have come into a game since.
                    Ok(_) if games.name_busy(&request.name)? => refused(result::CHAR_EXISTS),
                    Ok(image) => roster::add(store, account, &request.name, &image)?,
                    Err(refusal) => refusal,
                };
                if created.result == result::OK {
                    lobby.terror.invalidate();
                    handoffs()?.remove(&request.name.to_ascii_lowercase());
                }
                created.into()
            }
            Client::CharDelete(request) => {
                let found = profile
                    .find(store, account, &request.name)?
                    .filter(|(hero, _)| lobby.plays(hero));
                let mut games = lock_games(games)?;
                let gone = match &found {
                    Some((hero, save)) => {
                        !games.name_busy(&request.name)?
                            && roster::remove(store, account, hero, save)?
                    }
                    None => false,
                };
                let deleted = ms::CharDelete {
                    request_id: request.request_id,
                    result: if gone {
                        result::OK
                    } else {
                        result::CHAR_DELETE_NOT_FOUND
                    },
                };
                if deleted.result == result::OK {
                    lobby.terror.invalidate();
                    handoffs()?.remove(&request.name.to_ascii_lowercase());
                    if lobby
                        .selection
                        .as_ref()
                        .is_some_and(|s| s.name.eq_ignore_ascii_case(&request.name))
                    {
                        lobby.selection = None;
                    }
                    drop(games);
                    chat.clear_character_if_matches(account, &request.name);
                }
                deleted.into()
            }
            Client::CharLogon(request) => {
                lobby.selection = None;
                let (mut reply, mut hero) = match profile.logon(store, account, &request) {
                    Err(error) if characters::is_unavailable(&error) => {
                        eprintln!("{error}");
                        let result = result::LOGON_FAILED;
                        (ms::CharLogon { result }, None)
                    }
                    answer => answer?,
                };
                if hero.as_ref().is_some_and(|hero| !lobby.plays(hero)) {
                    reply.result = result::LOGON_FAILED;
                    hero = None;
                }
                match hero {
                    Some(hero) => {
                        let blob = profile.character_statstring(&hero.summary, 1)?.0;
                        chat.set_character(account, hero.name.clone(), Some(blob));
                        lobby.selection = Some(Selection {
                            name: hero.name,
                            revision: hero.revision,
                            handoff: None,
                        });
                    }
                    None => chat.clear_character(account),
                }
                reply.into()
            }
            Client::RealmRegions(request) => match request {
                mc::RealmRegions::RequestCatalog => {
                    let mut held = lock_games(games)?;
                    if held.is_linked() {
                        let _ = held.tick();
                    }
                    let regions = held.regions_catalog().unwrap_or_default();
                    Server::RealmRegions(ms::RealmRegions::RegionsCatalog { regions })
                }
                mc::RealmRegions::CreateGamePreference {
                    request_id,
                    preferred_region,
                    allow_community,
                    client_rtts,
                } => {
                    self.create_pref.set(PendingCreatePref {
                        request_id,
                        preferred_region,
                        allow_community,
                        client_rtts,
                        created_at: Instant::now(),
                    });
                    return Ok(Vec::new());
                }
                mc::RealmRegions::AltReachAddr {
                    observed_addr,
                    issued_unix_secs,
                    hmac,
                } => {
                    #[cfg(feature = "quic")]
                    if let Some(key) = self.reach_echo_key {
                        let addr =
                            d2_transport::udp::canonical_addr(SocketAddr::from(observed_addr));
                        let primary = self
                            .origin
                            .as_ref()
                            .and_then(Origin::peer_addr)
                            .map(d2_transport::udp::canonical_addr);
                        let alt_family = primary.is_none_or(|p| p.is_ipv6() != addr.is_ipv6());
                        let valid_addr = addr.port() != 0
                            && !addr.ip().is_unspecified()
                            && d2_transport::udp::validate_endpoint_ip(addr.ip()).is_ok();
                        let now_unix_secs = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let att = d2_transport::quic::ReachEchoAttestation {
                            observed_addr: addr,
                            issued_unix_secs,
                            hmac,
                        };
                        if alt_family
                            && valid_addr
                            && d2_transport::quic::verify_echo_attestation(
                                &key,
                                &att,
                                now_unix_secs,
                                d2_transport::quic::ECHO_DEFAULT_MAX_AGE_SECS,
                                d2_transport::quic::ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS,
                            )
                        {
                            self.alt_peer_addr = Some((addr, Instant::now()));
                        }
                    }
                    #[cfg(not(feature = "quic"))]
                    let _ = (observed_addr, issued_unix_secs, hmac);
                    return Ok(Vec::new());
                }
            },
            Client::GameList(_)
            | Client::GameInfo(_)
            | Client::CreateGame(_)
            | Client::JoinGame(_) => {
                let pref = match &message {
                    Client::CreateGame(request) => self.create_pref.take(request.request_id),
                    _ => games::CreatePreference::default(),
                };
                if let Client::CreateGame(request) = &message
                    && self.maintenance_mode.load(Ordering::Acquire)
                {
                    return Ok(vec![
                        ms::CreateGame {
                            request_id: request.request_id,
                            game_token: 0,
                            unknown: 0,
                            result: result::GAME_SERVERS_DOWN,
                        }
                        .into(),
                    ]);
                }
                let rotw_allowed = Self::rotw_allowed(
                    profile,
                    rotw_enabled,
                    store,
                    games,
                    account,
                    &lobby.principal,
                )?;
                return lobby.game(message, store, games, profile, rotw_allowed, &seat, &pref);
            }
            Client::CharUpgrade(_) => ms::CharUpgrade {
                result: result::CHAR_NOT_FOUND,
            }
            .into(),
            Client::RequestLadderData(request) => ms::LadderChunk {
                ladder_type: request.ladder_type,
                ..Default::default()
            }
            .into(),
            Client::CancelGameCreate(_) | Client::CharRank(_) | Client::Other { .. } => {
                return Ok(Vec::new());
            }
            _ => return Err(invalid_request()),
        };
        Ok(vec![reply])
    }
}

impl Lobby {
    /// The 1.14d client has no class 7. Such a hero stays in the list and is left alone.
    fn plays(&self, hero: &roster::Character) -> bool {
        !(self.principal.classic() && hero.summary.class == roster::WARLOCK)
    }

    fn terror_request(
        &mut self,
        request: mc::TerrorZones,
        store: &mut Store,
        games: &Mutex<games::Games>,
        profile: roster::Profile<'_>,
        rotw_allowed: bool,
        pref: &games::CreatePreference,
    ) -> io::Result<ms::TerrorZones> {
        Ok(match request {
            mc::TerrorZones::Eligibility { nonce } => {
                self.terror.confirmed.clear();
                let rows = if self.terror.listed_names.is_some() {
                    match profile.entries(store, &self.account) {
                        Err(error) if characters::is_unavailable(&error) => {
                            eprintln!("{error}");
                            None
                        }
                        roster => self.terror.confirm(roster?.into_iter().map(|hero| {
                            let mask = terror_mask(hero.native_terror_difficulties());
                            (hero.name, hero.revision, mask)
                        })),
                    }
                } else {
                    None
                };
                ms::TerrorZones::Eligibility {
                    nonce,
                    result: if rows.is_some() {
                        result::OK
                    } else {
                        result::LOGON_FAILED
                    },
                    characters: rows.unwrap_or_default(),
                }
            }
            mc::TerrorZones::Create {
                nonce,
                enabled,
                game,
            } => {
                let refused = |result| ms::CreateGame {
                    request_id: game.request_id,
                    result,
                    ..Default::default()
                };
                // Consume before refresh, including failed attempts. A replay after
                // selection, roster refresh or an ambiguous backend timeout must fail.
                let game = if self.terror.reserve(nonce) && !self.terror.confirmed.is_empty() {
                    if self.limited(Limits::create_game) {
                        return Ok(ms::TerrorZones::Create {
                            nonce,
                            game: refused(result::GAME_SERVERS_DOWN),
                        });
                    }
                    let selected = self.refresh(store, profile)?;
                    let mut held = local_games(games)?;
                    let mut games = access(games, &mut held);
                    match still_selected(store, &games, selected)? {
                        Ok(hero) if self.terror.matches(&hero) => games.create_as(
                            &self.principal,
                            &hero,
                            &game,
                            Some(enabled),
                            rotw_allowed,
                            self.quic.is_some(),
                            pref,
                        )?,
                        Ok(_) => refused(result::LOGON_FAILED),
                        Err(error) => refused(error),
                    }
                } else {
                    refused(result::LOGON_FAILED)
                };
                ms::TerrorZones::Create { nonce, game }
            }
        })
    }

    /// True when this QUIC session's account has used up the bucket `take` draws from.
    fn limited(&self, take: fn(&Limits, &str) -> bool) -> bool {
        self.quic
            .as_ref()
            .is_some_and(|limits| !take(limits, &self.account))
    }

    /// The selected hero as the store has it now. Only a verdict ends the selection, never an error. May wait for a
    /// helper process, so no lock may be held.
    fn refresh(
        &mut self,
        store: &mut Store,
        profile: roster::Profile<'_>,
    ) -> io::Result<Result<games::Selected, u32>> {
        let Some(selection) = &self.selection else {
            return Ok(Err(result::LOGON_FAILED));
        };
        let request = mc::CharLogon {
            name: selection.name.clone(),
        };
        let (reply, hero) = match profile.logon(store, &self.account, &request) {
            Err(error) if characters::is_unavailable(&error) => {
                eprintln!("{error}");
                return Ok(Err(result::GAME_SERVERS_DOWN));
            }
            answer => answer?,
        };
        let verdict = match hero {
            None => Err(reply.result),
            Some(hero) if !self.plays(&hero) => Err(result::LOGON_FAILED),
            Some(hero) if hero.name != selection.name || !selection.accepts(hero.revision)? => {
                Err(result::CHAR_NOT_FOUND)
            }
            Some(hero) => Ok(hero),
        };
        let hero = match verdict {
            Ok(hero) => hero,
            Err(refusal) => {
                self.selection = None;
                return Ok(Err(refusal));
            }
        };
        if let Some(selection) = &mut self.selection {
            selection.revision = hero.revision;
        }
        Ok(Ok(games::Selected {
            account: self.account.to_string(),
            revision: hero.revision,
            terror: hero.native_terror_difficulties(),
            name: hero.name,
            level: hero.level,
            flags: hero.flags,
            edition: hero.edition,
            max_difficulty: hero.max_difficulty,
        }))
    }

    fn game(
        &mut self,
        message: Client,
        store: &mut Store,
        games: &Mutex<games::Games>,
        profile: roster::Profile<'_>,
        rotw_allowed: bool,
        seat: &games::Seat,
        pref: &games::CreatePreference,
    ) -> io::Result<Vec<Server>> {
        match &message {
            Client::CreateGame(request) if self.limited(Limits::create_game) => {
                return Ok(vec![
                    ms::CreateGame {
                        request_id: request.request_id,
                        result: result::GAME_SERVERS_DOWN,
                        ..Default::default()
                    }
                    .into(),
                ]);
            }
            Client::JoinGame(request) if self.limited(Limits::join_game) => {
                return Ok(vec![
                    ms::JoinGame {
                        request_id: request.request_id,
                        result: result::GAME_SERVERS_DOWN,
                        ..Default::default()
                    }
                    .into(),
                ]);
            }
            _ => {}
        }
        let selected = self.refresh(store, profile)?;
        let mut held = local_games(games)?;
        let mut games = access(games, &mut held);
        let selected = still_selected(store, &games, selected)?;
        let reply: Server = match message {
            Client::GameList(request) => {
                let list = match selected {
                    Ok(hero) => games.list(&hero, &request, self.quic.is_some())?,
                    Err(_) => vec![ms::GameList {
                        request_id: request.request_id,
                        status: ms::GAME_LIST_END,
                        ..Default::default()
                    }],
                };
                let entries = {
                    let listed_names: Vec<&str> = list
                        .iter()
                        .filter_map(|entry| entry.game_name.as_deref())
                        .collect();
                    if listed_names.is_empty() {
                        Vec::new()
                    } else {
                        games.game_region_meta(&listed_names)?
                    }
                };
                let mut replies: Vec<Server> = list.into_iter().map(Server::from).collect();
                if !entries.is_empty() {
                    replies.push(Server::RealmRegions(ms::RealmRegions::GameMeta { entries }));
                }
                return Ok(replies);
            }
            Client::GameInfo(request) => match selected {
                Ok(hero) => games.info(&hero, &request, self.quic.is_some())?,
                Err(_) => ms::GameInfo {
                    request_id: request.request_id,
                    status: ms::GAME_INFO_NONE,
                    padding: vec![0; 8],
                    ..Default::default()
                },
            }
            .into(),
            Client::CreateGame(request) => match selected {
                Ok(hero) => games.create_as(
                    &self.principal,
                    &hero,
                    &request,
                    None,
                    rotw_allowed,
                    self.quic.is_some(),
                    pref,
                )?,
                Err(result) => ms::CreateGame {
                    request_id: request.request_id,
                    result,
                    ..Default::default()
                },
            }
            .into(),
            Client::JoinGame(request) => {
                let joined = match selected {
                    Ok(hero) => {
                        let gate = seat.principal.gate().cloned();
                        let joined =
                            games.join(&hero, &request, rotw_allowed, self.quic.is_some(), seat)?;
                        if joined.reply.result == result::OK {
                            // The sign-in may have ended since the game let the seat go.
                            let _change = match &gate {
                                Some(gate) => Some(gate.enter().ok_or_else(signed_out)?),
                                None => None,
                            };
                            self.selection
                                .as_mut()
                                .expect("refreshed selection")
                                .joined()?;
                        }
                        joined
                    }
                    Err(result) => games::Joined::refused(ms::JoinGame {
                        request_id: request.request_id,
                        result,
                        ..Default::default()
                    }),
                };
                // The endpoint precedes the answer it belongs to, with the same request id.
                return Ok(joined
                    .endpoint
                    .map(Server::from)
                    .into_iter()
                    .chain([joined.reply.into()])
                    .collect());
            }
            _ => return Err(invalid_request()),
        };
        Ok(vec![reply])
    }
}

/// The lobby for a whole request, or `None` in link mode, which never holds it across a node round trip.
fn local_games(games: &Mutex<games::Games>) -> io::Result<Option<MutexGuard<'_, games::Games>>> {
    let held = lock_games(games)?;
    Ok((!held.is_linked()).then_some(held))
}

fn access<'a>(
    games: &'a Mutex<games::Games>,
    held: &'a mut Option<MutexGuard<'_, games::Games>>,
) -> games::Access<'a> {
    match held {
        Some(held) => games::Access::Held(held),
        None => games::Access::Shared(games),
    }
}

/// The hero was read before the lock. A local game has no lease that would notice a change since; a linked one has.
fn still_selected(
    store: &mut Store,
    games: &games::Access<'_>,
    selected: Result<games::Selected, u32>,
) -> io::Result<Result<games::Selected, u32>> {
    Ok(match (games, selected) {
        (games::Access::Held(_), Ok(hero))
            if !roster::unchanged(store, &hero.account, &hero.name, hero.revision)? =>
        {
            Err(result::GAME_SERVERS_DOWN)
        }
        (_, selected) => selected,
    })
}

/// A request that waits for a node, which must never hold up the end of a sign-in.
fn asks_node(message: &Client) -> bool {
    matches!(
        message,
        Client::CreateGame(_)
            | Client::JoinGame(_)
            | Client::TerrorZones(mc::TerrorZones::Create { .. })
    )
}

fn signed_out() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "the sign-in has ended")
}

fn invalid_request() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unexpected MCP request")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::store::SaveOutcome;
    use d2_save::{
        save_header::checksum,
        save_sections::{SKILL_COUNT, initialize_empty_v96_save},
    };
    use std::net::SocketAddr;

    mod classic;
    mod link;

    struct Peer {
        session: Session<'static>,
        store: Store,
        tickets: bncs::Tickets,
        games: Mutex<games::Games>,
        chat: chat::ChatHub,
    }

    impl Peer {
        fn new(address: SocketAddr) -> Self {
            Self {
                session: Session::new(roster::Profile::Legacy),
                store: Store::new(address),
                tickets: bncs::Tickets::default(),
                games: Mutex::new(games::Games::new(address, 4000)),
                chat: chat::ChatHub::default(),
            }
        }

        fn signed_in(&mut self, account: &str) {
            self.session.lobby = Some(Lobby {
                account: account.into(),
                principal: bncs::Principal::Unverified,
                quic: None,
                listed: false,
                terror: TerrorState::default(),
                selection: None,
            });
        }

        fn send(&mut self, message: impl Into<Client>) -> io::Result<Vec<Server>> {
            self.session.handle(
                message.into(),
                &mut self.store,
                &self.tickets,
                &self.games,
                &self.chat,
            )
        }

        fn one(&mut self, message: impl Into<Client>) -> Server {
            let [reply]: [Server; 1] = self.send(message).unwrap().try_into().unwrap();
            reply
        }
    }

    fn acts(nonce: u32) -> mc::CharacterActs {
        mc::CharacterActs {
            version: mc::CHARACTER_ACTS_VERSION,
            nonce,
        }
    }

    fn single_act(name: &str, nonce: u32, act: Option<u8>) -> Server {
        Server::CharacterActs(ms::CharacterActs {
            version: mc::CHARACTER_ACTS_VERSION,
            nonce,
            characters: vec![ms::CharacterAct {
                name: name.into(),
                act,
            }],
        })
    }

    fn eligibility(nonce: u32) -> Client {
        Client::TerrorZones(mc::TerrorZones::Eligibility { nonce })
    }

    fn terror_create(nonce: u32, enabled: bool) -> Client {
        Client::TerrorZones(mc::TerrorZones::Create {
            nonce,
            enabled,
            game: mc::CreateGame {
                request_id: 731,
                ..Default::default()
            },
        })
    }

    #[test]
    fn terror_legacy_ignores_both_operations_even_after_listing() {
        let mut peer = Peer::new(([127, 0, 0, 1], 0).into());
        peer.signed_in("Owner");
        peer.session.lobby.as_mut().unwrap().listed = true;
        for message in [
            eligibility(1),
            terror_create(2, false),
            terror_create(3, true),
        ] {
            assert!(peer.send(message).unwrap().is_empty());
        }
        assert!(
            peer.session
                .lobby
                .as_ref()
                .unwrap()
                .terror
                .creates
                .is_empty()
        );
    }

    #[test]
    fn terror_native_requires_complete_list_and_selection_and_echoes_failures() {
        use crate::native::Namespace;
        let service = crate::native::test_service_for(Namespace::Native34);
        let mut peer = Peer::new(service.address());
        peer.store = Store::for_namespace(service.address(), Namespace::Native34);
        peer.games = Mutex::new(games::Games::for_namespace(
            service.address(),
            4000,
            Namespace::Native34,
        ));
        peer.session.profile = roster::Profile::Native34 {
            inspect: &|_| Ok(None),
            starter: None,
            encode_d2r: None,
            expected_save_version: d2_save::d2r::DEFAULT_VERSION,
        };
        assert!(peer.send(eligibility(1)).is_err());
        peer.signed_in("Owner");
        assert!(matches!(peer.one(eligibility(2)),
            Server::TerrorZones(ms::TerrorZones::Eligibility { nonce: 2, result, characters })
                if result != result::OK && characters.is_empty()));
        assert!(
            matches!(peer.one(mc::CharList2 { requested: 64 }), Server::CharList2(list) if list.total == 0)
        );
        assert!(matches!(peer.one(eligibility(3)),
            Server::TerrorZones(ms::TerrorZones::Eligibility { nonce: 3, result, characters })
                if result == result::OK && characters.is_empty()));
        for enabled in [true, false] {
            assert!(matches!(peer.one(terror_create(4, enabled)),
                Server::TerrorZones(ms::TerrorZones::Create { nonce: 4, game })
                    if game.request_id == 731 && game.game_token == 0 && game.result != result::OK));
        }

        // Verified store entitlements gate ROTW_DLC per account on Native34.
        peer.store.set_account_entitlements("Owner", 1).unwrap();
        assert!(
            !Session::account_rotw_allowed(peer.session.profile, true, &mut peer.store, "Owner",)
                .unwrap()
        );
        peer.store.set_account_entitlements("Owner", 1 | 4).unwrap();
        assert!(
            Session::account_rotw_allowed(peer.session.profile, true, &mut peer.store, "Owner",)
                .unwrap()
        );
        assert!(
            !Session::account_rotw_allowed(peer.session.profile, false, &mut peer.store, "Owner",)
                .unwrap()
        );
    }

    #[test]
    fn terror_confirmation_is_exact_and_replays_survive_invalidation() {
        let mut state = TerrorState::default();
        for mask in 0u8..8 {
            assert_eq!(
                terror_mask(Some(std::array::from_fn(|i| mask & (1 << i) != 0))),
                mask
            );
        }
        assert_eq!(terror_mask(None), 0);
        let list = |names: &[&str], total| ms::CharList2 {
            requested: 64,
            total,
            characters: names
                .iter()
                .map(|name| ms::Character2 {
                    expiration: u32::MAX,
                    name: (*name).into(),
                    statstring: d2_bnet::wire::CBytes(Vec::new()),
                })
                .collect(),
        };
        state.list(&list(&["Hero"], 2));
        assert!(state.listed_names.is_none());
        state.list(&list(&["Hero", "HERO"], 2));
        assert!(state.listed_names.is_none());
        state.list(&list(&["Hero", "Other"], 2));
        let row = || ("Hero".to_string(), 9, 5);
        assert!(state.confirm([row()]).is_none());
        assert!(state.confirm([row(), ("HERO".into(), 10, 0)]).is_none());
        let reply = state.confirm([row(), ("Other".into(), 10, 0)]).unwrap();
        assert_eq!(
            (reply[0].name.as_str(), reply[0].mask, reply[1].mask),
            ("Hero", 5, 0)
        );
        let mut hero = games::Selected {
            name: "Hero".into(),
            account: "Owner".into(),
            level: 80,
            flags: mc::char_flags::EXPANSION,
            edition: d2_save::d2r::game_version::WARLOCK,
            max_difficulty: 2,
            revision: 9,
            terror: Some([true, false, true]),
        };
        assert!(state.matches(&hero));
        hero.revision += 1;
        assert!(!state.matches(&hero));
        hero.revision -= 1;
        hero.terror = Some([true, false, false]);
        assert!(!state.matches(&hero));
        assert!(state.reserve(7));
        assert!(state.reserve(8));
        assert!(!state.reserve(7));
        assert!(state.confirm([row(), ("New".into(), 10, 0)]).is_none());
        assert!(state.confirmed.is_empty());
        state.invalidate();
        assert!(!state.reserve(8));
    }

    #[test]
    fn native_session_never_falls_back_to_legacy_saves_or_starters() {
        let service = crate::native::test_service();
        let mut peer = Peer::new(service.address());
        peer.signed_in("BridgeOwner");
        let name = "BridgeHero";
        let create = mc::CharCreate {
            name: name.into(),
            character_class: mc::class::AMAZON,
            flags: mc::char_flags::EXPANSION,
        };
        assert!(
            matches!(peer.one(create.clone()), Server::CharCreate(r) if r.result == result::OK)
        );
        let logon = mc::CharLogon { name: name.into() };
        assert!(matches!(peer.one(logon.clone()), Server::CharLogon(r) if r.result == result::OK));

        // Simulate a misplaced legacy record and selection. Even the refresh
        // before game creation must use the native inspector.
        peer.session.profile = roster::Profile::Native34 {
            inspect: &|_| Ok(None),
            starter: Some(&|_, _, _| Ok(None)),
            encode_d2r: Some(d2_bnet::statstring::encode_character_d2r),
            expected_save_version: d2_save::d2r::DEFAULT_VERSION,
        };
        peer.games = Mutex::new(games::Games::for_namespace(
            service.address(),
            4000,
            crate::native::Namespace::Native34,
        ));
        assert!(matches!(peer.one(mc::CreateGame::default()),
            Server::CreateGame(r) if r.result == result::CHAR_NOT_FOUND));
        assert!(peer.session.lobby.as_ref().unwrap().selection.is_none());
        assert!(
            matches!(peer.one(mc::CharList { requested: 8 }), Server::CharList(r) if r.total == 0)
        );
        assert!(
            matches!(peer.one(mc::CharList2 { requested: 8 }), Server::CharList2(r) if r.total == 0)
        );
        assert!(matches!(peer.one(acts(1)), Server::CharacterActs(r) if r.characters.is_empty()));
        assert!(
            matches!(peer.one(logon.clone()), Server::CharLogon(r) if r.result == result::CHAR_NOT_FOUND)
        );
        assert!(
            matches!(peer.one(mc::CharDelete { request_id: 1, name: name.into() }),
            Server::CharDelete(r) if r.result == result::CHAR_DELETE_NOT_FOUND)
        );
        assert!(
            matches!(peer.one(mc::CharCreate { name: "OtherHero".into(), ..create }),
            Server::CharCreate(r) if r.result != result::OK)
        );
        let mut legacy = Peer::new(service.address());
        legacy.signed_in("BridgeOwner");
        assert!(matches!(legacy.one(logon), Server::CharLogon(r) if r.result == result::OK));
    }

    #[test]
    fn local_character_acts_follow_only_committed_saves() -> io::Result<()> {
        let store = crate::native::test_service();
        check_character_acts_follow_only_committed_saves(store.address())
    }

    fn check_character_acts_follow_only_committed_saves(address: SocketAddr) -> io::Result<()> {
        fn snapshot(baseline: &[u8], acts: [u8; 3]) -> Vec<u8> {
            let mut bytes = baseline.to_vec();
            bytes[0xa8..0xab].copy_from_slice(&acts);
            let sum = checksum(&bytes);
            bytes[12..16].copy_from_slice(&sum.to_le_bytes());
            bytes
        }

        let mut game = Store::new(address);
        let mut peer = Peer::new(address);
        let account = format!("ActOwner{}", std::process::id());
        let name = format!("Travel{:x}", std::process::id());
        let (a, n) = (account.as_bytes(), name.as_bytes());
        let create = mc::CharCreate {
            name: name.clone(),
            character_class: mc::class::AMAZON,
            flags: mc::char_flags::EXPANSION,
        };
        let delete = mc::CharDelete {
            request_id: 7,
            name: name.clone(),
        };
        peer.signed_in(&account);
        let created = Server::CharCreate(ms::CharCreate { result: result::OK });
        assert_eq!(peer.one(create.clone()), created);
        assert!(matches!(
            peer.one(mc::CharList2 { requested: 8 }),
            Server::CharList2(list) if list.total == 1
        ));
        assert_eq!(peer.one(acts(1)), single_act(&name, 1, Some(0)));

        // Model an imported save with three marked towns. Only the game knows
        // which difficulty it is loading. The lobby must leave the act unknown.
        let fresh = game.load_character(a, n)?.unwrap();
        let mut full =
            initialize_empty_v96_save(&fresh.bytes, &[], &[0; SKILL_COUNT], |_| None).unwrap();
        full[0x25] = 10;
        let legacy = snapshot(&full, [0x83, 0x80, 0x84]);
        assert_eq!(
            game.save_character(a, n, fresh.version, &fresh.bytes, &legacy)?,
            SaveOutcome::Stored(fresh.version + 1)
        );
        assert_eq!(peer.one(acts(2)), single_act(&name, 2, None));

        let old = game.load_character(a, n)?.unwrap();
        let before = snapshot(&old.bytes, [0, 0x80, 0]);
        let after = snapshot(&old.bytes, [0, 0x81, 0]);
        assert_eq!(peer.one(acts(3)), single_act(&name, 3, None));
        assert_eq!(
            game.save_character(a, n, old.version, &old.bytes, &after)?,
            SaveOutcome::Stored(old.version + 1)
        );
        assert_eq!(peer.one(acts(4)), single_act(&name, 4, Some(1)));

        // A delayed Act I checkpoint cannot undo travel, even if one of the
        // two comparisons happens to match the committed record.
        for (revision, bytes) in [(old.version, &after), (old.version + 1, &old.bytes)] {
            assert_eq!(
                game.save_character(a, n, revision, bytes, &before)?,
                SaveOutcome::Stale
            );
        }
        assert_eq!(peer.one(acts(5)), single_act(&name, 5, Some(1)));
        let committed = game.load_character(a, n)?.unwrap();
        assert_eq!(committed.version, old.version + 1);
        assert_eq!(committed.bytes, after);

        assert!(
            matches!(peer.one(delete.clone()), Server::CharDelete(r) if r.result == result::OK)
        );
        assert!(matches!(peer.one(acts(6)), Server::CharacterActs(r) if r.characters.is_empty()));
        assert_eq!(peer.one(create), created);
        let recreated = game.load_character(a, n)?.unwrap();
        assert_eq!(recreated.version, committed.version + 2);
        assert_eq!(
            game.save_character(a, n, old.version, &old.bytes, &after)?,
            SaveOutcome::Stale
        );
        assert_eq!(peer.one(acts(7)), single_act(&name, 7, Some(0)));
        assert!(matches!(peer.one(delete), Server::CharDelete(r) if r.result == result::OK));
        Ok(())
    }

    #[test]
    fn only_the_current_handoff_can_span_multiple_checkpoints() -> io::Result<()> {
        let selection = || Selection {
            name: "Checkpoint".into(),
            revision: 12,
            handoff: None,
        };
        let mut first = selection();
        assert!(!first.accepts(11)?);
        assert!(first.accepts(12)?);
        assert!(first.accepts(13)?);
        assert!(!first.accepts(14)?);
        first.joined()?;
        assert!(first.accepts(15)?);
        let mut next = selection();
        next.joined()?;
        assert!(!first.accepts(15)?);
        assert!(next.accepts(15)?);
        Ok(())
    }

    #[test]
    fn startup_failure_and_out_of_order_requests_never_expose_the_roster() {
        let mut peer = Peer::new(([127, 0, 0, 1], 0).into());
        let refused = ms::Startup {
            result: result::STARTUP_REALM_UNAVAILABLE,
        };
        assert!(peer.send(mc::CharList2 { requested: 8 }).is_err());
        assert_eq!(
            peer.one(mc::Startup::default()),
            Server::from(refused.clone())
        );
        assert!(peer.send(acts(1)).is_err());
        assert!(peer.send(mc::CharLogon::default()).is_err());
        peer.signed_in("Fixture");
        assert!(peer.send(acts(2)).is_err());
        assert!(matches!(peer.one(mc::Motd {}), Server::Motd(m) if !m.text.is_empty()));
        assert!(peer.send(mc::CancelGameCreate {}).unwrap().is_empty());
        assert_eq!(peer.one(mc::Startup::default()), Server::from(refused));
        assert!(peer.send(mc::Motd {}).is_err());
    }

    #[test]
    fn quic_game_requests_are_limited_per_account_across_streams() {
        use d2_transport::limits::{RATE_CREATE_GAME_PER_ACCOUNT, RATE_JOIN_GAME_PER_ACCOUNT};
        let limits = Arc::new(Limits::default());
        let mut peers = ["Fixture", "fixture"].map(|account| {
            let mut peer = Peer::new(([127, 0, 0, 1], 0).into());
            peer.signed_in(account);
            peer.session.lobby.as_mut().unwrap().quic = Some(limits.clone());
            peer
        });
        let creates = RATE_CREATE_GAME_PER_ACCOUNT.burst as usize;
        let joins = RATE_JOIN_GAME_PER_ACCOUNT.burst as usize;
        let create = |request_id| mc::CreateGame {
            request_id,
            ..Default::default()
        };
        let join = |request_id| mc::JoinGame {
            request_id,
            ..Default::default()
        };
        let create_result = |peer: &mut Peer, request_id| match peer.one(create(request_id)) {
            Server::CreateGame(reply) => (reply.request_id, reply.result),
            other => panic!("{other:?}"),
        };
        let join_result = |peer: &mut Peer, request_id| match peer.one(join(request_id)) {
            Server::JoinGame(reply) => (reply.request_id, reply.result),
            other => panic!("{other:?}"),
        };
        // Within the burst a request reaches character selection, which refuses it as unselected.
        for id in 0..creates {
            let peer = &mut peers[id % 2];
            assert_eq!(
                create_result(peer, id as u16),
                (id as u16, result::LOGON_FAILED)
            );
        }
        assert_eq!(
            create_result(&mut peers[0], 99),
            (99, result::GAME_SERVERS_DOWN)
        );
        assert_eq!(
            create_result(&mut peers[1], 98),
            (98, result::GAME_SERVERS_DOWN)
        );
        for id in 0..joins {
            assert_eq!(
                join_result(&mut peers[id % 2], id as u16),
                (id as u16, result::LOGON_FAILED)
            );
        }
        assert_eq!(
            join_result(&mut peers[1], 97),
            (97, result::GAME_SERVERS_DOWN)
        );
        // TCP lobbies are not limited.
        let mut tcp = Peer::new(([127, 0, 0, 1], 0).into());
        tcp.signed_in("Fixture");
        for id in 0..=creates {
            assert_eq!(create_result(&mut tcp, id as u16).1, result::LOGON_FAILED);
        }
    }

    #[test]
    fn unselected_game_requests_are_correlated_and_never_grant_a_ticket() {
        let mut peer = Peer::new(([127, 0, 0, 1], 0).into());
        peer.signed_in("Fixture");
        let request_id = 55;
        let list = peer.one(mc::GameList {
            request_id,
            ..Default::default()
        });
        assert!(matches!(list, Server::GameList(r) if r.request_id == request_id && r.is_end()));
        let info = peer.one(mc::GameInfo {
            request_id,
            ..Default::default()
        });
        assert!(
            matches!(info, Server::GameInfo(r) if r.request_id == request_id
            && r.status == ms::GAME_INFO_NONE && r.details.is_none())
        );
        assert_eq!(
            peer.one(mc::CreateGame {
                request_id,
                ..Default::default()
            }),
            Server::CreateGame(ms::CreateGame {
                request_id,
                result: result::LOGON_FAILED,
                ..Default::default()
            })
        );
        assert_eq!(
            peer.one(mc::JoinGame {
                request_id,
                ..Default::default()
            }),
            Server::JoinGame(ms::JoinGame {
                request_id,
                result: result::LOGON_FAILED,
                ..Default::default()
            })
        );
    }

    #[test]
    fn local_gateway_restart_keeps_live_owners_until_close_then_allows_id_reuse() -> io::Result<()>
    {
        let store = crate::native::test_service();
        check_gateway_restart_keeps_live_owners_until_close_then_allows_id_reuse(store.address())
    }

    fn check_gateway_restart_keeps_live_owners_until_close_then_allows_id_reuse(
        address: SocketAddr,
    ) -> io::Result<()> {
        use crate::realm::{
            CONTROL_POLL,
            wire::{self, DecodedRequest, Membership},
        };
        use d2_realm::control::{GsRecord, encode_gs_record};
        use std::{
            thread,
            time::{Duration, Instant},
        };

        let gsid = 0x1a_2c;
        let id = 734;
        let mut backend = Store::new(address);
        let mut host = GsRecord {
            ip: [127, 0, 0, 1],
            game_port: 59874,
            maxgame: 1,
            live: 0,
            full: 0,
            labels: Vec::new(),
        };
        let name = format!("Gate{:x}", std::process::id());
        let create = mc::CharCreate {
            name: name.clone(),
            character_class: mc::class::AMAZON,
            flags: mc::char_flags::EXPANSION,
        };
        let delete = mc::CharDelete {
            request_id: 17,
            name: name.to_ascii_lowercase(),
        };
        let blocked = Server::CharDelete(ms::CharDelete {
            request_id: 17,
            result: result::CHAR_DELETE_NOT_FOUND,
        });
        for account in ["OldOwner", "NewOwner"] {
            backend.put_heartbeat(gsid, &encode_gs_record(&host))?;
            let mut peer = Peer::new(address);
            peer.games = Mutex::new(games::Games::new(address, host.game_port));
            peer.signed_in(account);
            assert!(matches!(peer.one(create.clone()), Server::CharCreate(r) if r.result == 0));
            assert!(matches!(peer.one(mc::CharLogon { name: name.clone() }),
                Server::CharLogon(r) if r.result == 0));

            let worker = thread::spawn(move || -> io::Result<_> {
                for is_create in [true, false] {
                    let deadline = Instant::now() + Duration::from_secs(10);
                    let frame = loop {
                        if let Some(frame) = backend.pop_request(gsid)? {
                            break frame;
                        }
                        assert!(Instant::now() < deadline);
                        thread::sleep(CONTROL_POLL);
                    };
                    let DecodedRequest::Request(req) = wire::decode_request(&frame)? else {
                        panic!("expected gateway control request");
                    };
                    if is_create {
                        host.live = 1;
                        host.full = 1;
                        backend.put_heartbeat(gsid, &encode_gs_record(&host))?;
                    } else {
                        let wire::RequestKind::Join(join) = &req.kind else {
                            panic!()
                        };
                        assert_eq!(join.account, account);
                        assert_eq!(join.game_id, id);
                    }
                    backend.put_reply(req.seqno, &req.reply(0, id))?;
                }
                Ok((backend, host))
            });
            let game = mc::CreateGame {
                game_name: "Return".into(),
                max_players: 1,
                difficulty: mc::difficulty::NORMAL,
                ..Default::default()
            };
            assert!(matches!(peer.one(game), Server::CreateGame(r) if r.result == 0));
            let join = mc::JoinGame {
                game_name: "Return".into(),
                ..Default::default()
            };
            assert!(
                matches!(peer.one(join), Server::JoinGame(r) if r.result == 0 && r.game_token == id)
            );
            (backend, host) = worker.join().unwrap()?;
            assert_eq!(peer.one(delete.clone()), blocked);
            if account == "OldOwner" {
                backend.push_events(&[&wire::encode_game_info(
                    1,
                    id,
                    Membership::Enter,
                    1,
                    &name,
                    account,
                    1,
                    0,
                )])?;
                peer.games.lock().unwrap().tick()?;
            }
            drop(peer);

            // The first game already consumed ENTER. The second still has
            // an unclaimed vouch and must ignore a leave for the old owner.
            let mut restarted = Peer::new(address);
            restarted.signed_in(account);
            assert_eq!(restarted.one(delete.clone()), blocked);
            if account == "OldOwner" {
                backend.push_events(&[&wire::encode_close_game(2, id)])?;
            } else {
                backend.push_events(&[&wire::encode_game_info(
                    2,
                    id,
                    Membership::Leave,
                    0,
                    &name,
                    "OldOwner",
                    1,
                    0,
                )])?;
                assert_eq!(restarted.one(delete.clone()), blocked);
                host.live = 0;
                backend.put_heartbeat(gsid, &encode_gs_record(&host))?;
            }
            assert!(
                matches!(restarted.one(delete.clone()), Server::CharDelete(r) if r.result == 0)
            );
            host.live = 0;
            host.full = 0;
        }
        host.full = 1;
        backend.put_heartbeat(gsid, &encode_gs_record(&host))
    }

    #[test]
    fn local_roster_acts_and_return_recheck_the_selected_save_across_connections() -> io::Result<()>
    {
        let store = crate::native::test_service();
        check_roster_acts_and_return_recheck_the_selected_save_across_connections(store.address())
    }

    fn check_roster_acts_and_return_recheck_the_selected_save_across_connections(
        address: SocketAddr,
    ) -> io::Result<()> {
        let mut peer = Peer::new(address);
        let account = format!("Mcp{}", std::process::id());
        let name = format!("Lake{:x}", std::process::id());
        let create = mc::CharCreate {
            name: name.clone(),
            character_class: mc::class::AMAZON,
            flags: mc::char_flags::EXPANSION,
        };
        let logon = mc::CharLogon {
            name: name.to_ascii_lowercase(),
        };
        let delete = mc::CharDelete {
            request_id: 12,
            name: logon.name.clone(),
        };
        peer.signed_in(&account);
        assert_eq!(
            peer.one(create.clone()),
            Server::CharCreate(ms::CharCreate { result: result::OK })
        );
        let old = peer.one(mc::CharList { requested: 8 });
        assert!(peer.send(acts(0)).is_err());
        let list = peer.one(mc::CharList2 { requested: 8 });
        let (Server::CharList(old), Server::CharList2(list)) = (old, list) else {
            panic!("expected both list formats");
        };
        assert_eq!(list.total, 1);
        assert_eq!(old.characters[0].statstring, list.characters[0].statstring);
        assert_eq!(peer.one(acts(1)), single_act(&name, 1, Some(0)));
        let selected = Server::CharLogon(ms::CharLogon { result: result::OK });
        assert_eq!(peer.one(logon.clone()), selected);

        // Simulate the handoff and two committed saves before the next MCP request.
        let lobby = peer.session.lobby.as_mut().unwrap();
        lobby.selection.as_mut().unwrap().joined()?;
        let (a, n) = (account.as_bytes(), name.as_bytes());
        let fresh = peer.store.load_character(a, n)?.unwrap();
        let full =
            initialize_empty_v96_save(&fresh.bytes, &[], &[0; SKILL_COUNT], |_| None).unwrap();
        assert_eq!(
            peer.store
                .save_character(a, n, fresh.version, &fresh.bytes, &full)?,
            SaveOutcome::Stored(fresh.version + 1)
        );
        let mut updated = full.clone();
        updated[0x2b] = 45;
        updated[0xa8] = 0x83;
        let sum = checksum(&updated);
        updated[12..16].copy_from_slice(&sum.to_le_bytes());
        assert_eq!(
            peer.store
                .save_character(a, n, fresh.version + 1, &full, &updated)?,
            SaveOutcome::Stored(fresh.version + 2)
        );
        let hero = lobby
            .refresh(&mut peer.store, peer.session.profile)?
            .unwrap();
        assert_eq!(
            (&hero.account, &hero.name, hero.level),
            (&account, &name, 45)
        );
        assert_eq!(
            lobby.selection.as_ref().unwrap().revision,
            fresh.version + 2
        );
        assert_eq!(peer.one(acts(2)), single_act(&name, 2, Some(3)));

        // Deleting and recreating an identical name also advances twice.
        let mut other = Peer::new(address);
        other.signed_in(&account);
        assert_eq!(
            other.one(delete.clone()),
            Server::CharDelete(ms::CharDelete {
                request_id: 12,
                result: result::OK,
            })
        );
        assert_eq!(
            other.one(create),
            Server::CharCreate(ms::CharCreate { result: result::OK })
        );
        let join = peer.one(mc::JoinGame {
            request_id: 27,
            ..Default::default()
        });
        assert!(matches!(join, Server::JoinGame(r) if r.request_id == 27
            && r.result == result::CHAR_NOT_FOUND && r.game_token == 0));
        assert_eq!(peer.one(logon.clone()), selected);
        assert!(
            matches!(peer.one(mc::CharLogon::default()), Server::CharLogon(r)
            if r.result == result::CHAR_NOT_FOUND)
        );
        assert!(peer.session.lobby.as_ref().unwrap().selection.is_none());
        assert_eq!(peer.one(logon), selected);
        assert!(matches!(peer.one(delete), Server::CharDelete(r) if r.result == result::OK));
        assert!(peer.session.lobby.as_ref().unwrap().selection.is_none());
        Ok(())
    }

    #[test]
    fn maintenance_mode_blocks_create_game_and_allows_after_resume() {
        use crate::{
            native::Namespace,
            realm::link::testkit::{Rig, Sim, USER, image_as, lock, seed_character_as, up},
        };
        use d2_link::control::ControlFrame;
        use d2_save::d2r::game_version;
        use d2_transport::{ConnId, TransportPolicy};

        let rig = Rig::new();
        let (_node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
        let key = rig.rotate_key();
        conn.send(ControlFrame::KeysAck { active_key_id: key });
        let mut sim = Sim::start(conn);
        rig.link(|l| l.bind("alice", USER)).unwrap();

        let service = crate::native::test_service();
        let mut peer = Peer::new(service.address());
        peer.session = peer
            .session
            .with_maintenance_mode(rig.hub.maintenance_flag());
        let mut games = games::Games::for_namespace(service.address(), 4000, Namespace::Native34);
        games.set_policy(TransportPolicy::QuicOnly);
        games.allow_advertised("203.0.113.7".parse().unwrap());
        games.attach_link(rig.hub.clone()).unwrap();
        peer.games = Mutex::new(games);
        peer.signed_in("alice");
        peer.session.origin = Some(Origin {
            conn: ConnId(7),
            peer: [127, 0, 0, 1].into(),
            peer_port: 0,
            limits: Arc::new(Limits::default()),
        });
        let lobby = peer.session.lobby.as_mut().unwrap();
        lobby.quic = Some(Arc::new(Limits::default()));
        lobby.principal = bncs::Principal::Owner(
            bncs::VerifiedIdentity {
                user_hash: USER,
                entitlements: 7,
            }
            .into(),
        );

        let name = "Hero";
        assert!(matches!(
            peer.one(mc::CharCreate {
                name: name.into(),
                character_class: mc::class::AMAZON,
                flags: mc::char_flags::EXPANSION,
            }),
            Server::CharCreate(r) if r.result == result::OK
        ));
        assert!(matches!(
            peer.one(mc::CharLogon { name: name.into() }),
            Server::CharLogon(r) if r.result == result::OK
        ));
        seed_character_as(
            &rig,
            "alice",
            name,
            "e2:sc",
            image_as(name.as_bytes(), 1, game_version::EXPANSION, 0),
        );

        assert!(matches!(
            peer.one(mc::CreateGame {
                request_id: 40,
                game_name: "Existing".into(),
                max_players: 8,
                difficulty: mc::difficulty::NORMAL,
                ..Default::default()
            }),
            Server::CreateGame(r) if r.request_id == 40 && r.result == result::OK
        ));
        assert_eq!(lock(&sim.seen).creates.len(), 1);

        rig.hub.set_maintenance_mode(true);
        assert_eq!(
            peer.one(mc::CreateGame {
                request_id: 41,
                game_name: "Blocked".into(),
                max_players: 8,
                difficulty: mc::difficulty::NORMAL,
                ..Default::default()
            }),
            Server::CreateGame(ms::CreateGame {
                request_id: 41,
                game_token: 0,
                unknown: 0,
                result: result::GAME_SERVERS_DOWN,
            })
        );
        assert_eq!(lock(&sim.seen).creates.len(), 1);

        let list_replies = peer
            .send(mc::GameList {
                request_id: 42,
                filter: mc::difficulty::NORMAL,
                search: String::new(),
                ..Default::default()
            })
            .unwrap();
        assert!(list_replies.iter().any(|reply| {
            matches!(
                reply,
                Server::GameList(g)
                    if g.request_id == 42 && g.game_name.as_deref() == Some("Existing")
            )
        }));

        rig.hub.set_maintenance_mode(false);
        assert!(matches!(
            peer.one(mc::CreateGame {
                request_id: 43,
                game_name: "AfterResume".into(),
                max_players: 8,
                difficulty: mc::difficulty::NORMAL,
                ..Default::default()
            }),
            Server::CreateGame(r) if r.request_id == 43 && r.result == result::OK
        ));
        assert_eq!(lock(&sim.seen).creates.len(), 2);

        rig.hub.set_maintenance_mode(true);
        let join_replies = peer
            .send(mc::JoinGame {
                request_id: 44,
                game_name: "Existing".into(),
                password: String::new(),
            })
            .unwrap();
        assert!(matches!(
            join_replies.as_slice(),
            [Server::JoinGameEndpoint(ep), Server::JoinGame(r)]
                if ep.request_id == 44 && r.request_id == 44 && r.result == result::OK
        ));

        sim.finish();
    }

    #[test]
    fn maintenance_mode_blocks_terror_zones_create_and_allows_after_resume() {
        use crate::{
            native::Namespace,
            realm::link::testkit::{Rig, Sim, USER, image_as, lock, up},
        };
        use d2_link::control::ControlFrame;
        use d2_save::{
            d2r::{DEFAULT_VERSION, game_version},
            layout::d2r_head::{D2rHead, HeaderLadder, Params, Reader},
        };
        use d2_transport::{ConnId, TransportPolicy};

        fn tz_starter(req: &mc::CharCreate, edition: u8, _: u32) -> Option<Vec<u8>> {
            let status = (req.flags & !(mc::char_flags::EXPANSION | roster::FLAG_ROTW)) as u8;
            let raw = image_as(req.name.as_bytes(), 1, edition, status);
            let mut head = D2rHead::read(&mut Reader::new(&raw), &Params {}).ok()?;
            head.header.version = DEFAULT_VERSION;
            head.header.class = req.character_class as u8;
            head.quests.records[0].words[40] = 0x8001;
            head.header.size = head.encode().len() as u32;
            head.header.checksum = 0;
            head.header.checksum = checksum(&head.encode());
            Some(head.encode())
        }

        fn tz_inspect(bytes: &[u8]) -> Option<roster::Inspected> {
            let head = D2rHead::read(&mut Reader::new(bytes), &Params {}).ok()?;
            let HeaderLadder::LadderV104(ladder) = &head.header.ladder else {
                return None;
            };
            let name_end = head
                .header
                .preview_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(head.header.preview_name.len());
            let name = std::str::from_utf8(&head.header.preview_name[..name_end])
                .ok()?
                .to_owned();
            let expansion = ladder.game_version != game_version::CLASSIC;
            let flags = (if expansion {
                mc::char_flags::EXPANSION
            } else {
                0
            }) | (u16::from(head.header.status)
                & (mc::char_flags::HARDCORE
                    | mc::char_flags::EXPANSION
                    | mc::char_flags::LADDER
                    | mc::char_flags::DEAD));
            Some(roster::Inspected {
                version: head.header.version,
                edition: ladder.game_version,
                name,
                class: head.header.class,
                level: head.header.level,
                flags,
                progression: head.header.progression & 0x1f,
                max_difficulty: 0,
                act: Some(0),
                appearance: [0xff; 11],
                colors: [0xff; 11],
            })
        }

        let rig = Rig::new();
        let (_node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
        let key = rig.rotate_key();
        conn.send(ControlFrame::KeysAck { active_key_id: key });
        let mut sim = Sim::start(conn);
        rig.link(|l| l.bind("alice", USER)).unwrap();

        let service = crate::native::test_service_for(Namespace::Native34);
        let mut peer = Peer::new(service.address());
        peer.store = Store::for_namespace(service.address(), Namespace::Native34);
        peer.session = peer
            .session
            .with_maintenance_mode(rig.hub.maintenance_flag());
        peer.session.profile = roster::Profile::Native34 {
            inspect: &|bytes| Ok(tz_inspect(bytes)),
            starter: Some(&|request, edition, now| Ok(tz_starter(request, edition, now))),
            encode_d2r: Some(d2_bnet::statstring::encode_character_d2r),
            expected_save_version: DEFAULT_VERSION,
        };
        let mut games = games::Games::for_namespace(service.address(), 4000, Namespace::Native34);
        games.set_policy(TransportPolicy::QuicOnly);
        games.allow_advertised("203.0.113.7".parse().unwrap());
        games.attach_link(rig.hub.clone()).unwrap();
        peer.games = Mutex::new(games);
        peer.signed_in("alice");
        peer.session.origin = Some(Origin {
            conn: ConnId(8),
            peer: [127, 0, 0, 1].into(),
            peer_port: 0,
            limits: Arc::new(Limits::default()),
        });
        let lobby = peer.session.lobby.as_mut().unwrap();
        lobby.quic = Some(Arc::new(Limits::default()));
        lobby.principal = bncs::Principal::Owner(
            bncs::VerifiedIdentity {
                user_hash: USER,
                entitlements: 7,
            }
            .into(),
        );

        let name = "TzHero";
        assert!(matches!(
            peer.one(mc::CharCreate {
                name: name.into(),
                character_class: mc::class::AMAZON,
                flags: mc::char_flags::EXPANSION,
            }),
            Server::CharCreate(r) if r.result == result::OK
        ));
        assert!(matches!(
            peer.one(mc::CharList2 { requested: 64 }),
            Server::CharList2(list) if list.total == 1
        ));
        assert!(matches!(
            peer.one(eligibility(1)),
            Server::TerrorZones(ms::TerrorZones::Eligibility {
                nonce: 1,
                result,
                characters,
            }) if result == result::OK && characters.len() == 1 && characters[0].mask == 1
        ));
        assert!(matches!(
            peer.one(mc::CharLogon { name: name.into() }),
            Server::CharLogon(r) if r.result == result::OK
        ));

        rig.hub.set_maintenance_mode(true);
        assert_eq!(
            peer.one(Client::TerrorZones(mc::TerrorZones::Create {
                nonce: 2,
                enabled: true,
                game: mc::CreateGame {
                    request_id: 731,
                    game_name: "TzBlocked".into(),
                    max_players: 8,
                    difficulty: mc::difficulty::NORMAL,
                    ..Default::default()
                },
            })),
            Server::TerrorZones(ms::TerrorZones::Create {
                nonce: 2,
                game: ms::CreateGame {
                    request_id: 731,
                    game_token: 0,
                    unknown: 0,
                    result: result::GAME_SERVERS_DOWN,
                },
            })
        );
        assert!(lock(&sim.seen).creates.is_empty());

        assert!(matches!(
            peer.one(eligibility(3)),
            Server::TerrorZones(ms::TerrorZones::Eligibility {
                nonce: 3,
                result,
                characters,
            }) if result == result::OK && characters.len() == 1
        ));

        rig.hub.set_maintenance_mode(false);
        assert!(matches!(
            peer.one(Client::TerrorZones(mc::TerrorZones::Create {
                nonce: 4,
                enabled: true,
                game: mc::CreateGame {
                    request_id: 732,
                    game_name: "TzAllowed".into(),
                    max_players: 8,
                    difficulty: mc::difficulty::NORMAL,
                    ..Default::default()
                },
            })),
            Server::TerrorZones(ms::TerrorZones::Create { nonce: 4, game })
                if game.request_id == 732 && game.result == result::OK
        ));
        assert_eq!(lock(&sim.seen).creates.len(), 1);

        sim.finish();
    }
}
