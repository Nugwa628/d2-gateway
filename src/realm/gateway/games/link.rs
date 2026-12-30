//! Link mode: the lobby is rebuilt from `d2link.games` and the node reports, a game is created by reserving
//! its `game_uid` first, and a join is a `T-GRANT`, a `SeatOffer` and a signed ticket. Nothing that waits
//! on a node holds the `Games` mutex: each exchange locks to plan, runs unlocked, then locks to commit.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use d2_bnet::{
    mcp_client::{self as mc, char_flags as flags, difficulty},
    mcp_server::{self as ms, result},
    wire::Ipv4,
};
use d2_link::{
    OFFER_TTL_MS, PunchHint, SeatRecord,
    control::{ClassicSeatOffer, CreateGameRequest, LinkEvent, SeatOffer},
};
use d2_realm::control::{GsControl, GsEndpoint};
use d2_save::d2r::game_version;
use d2_tickets::{
    FLAG_HARDCORE, FLAG_LADDER, SEAT_CAP_EDITION3_WITHOUT_DLC, SeatCapabilities, SeatGrant,
    SeatProofKind, SeatTicketBody, TICKET_TTL_MS, TicketBody, account_ref_from_key,
    encode_character_name, encode_node_id, generate_nonce, identity_ref_from_user_hash, nonce_hash,
};
use d2_transport::{
    JoinReach,
    udp::{canonical_addr, validate_endpoint_ip},
};
use subtle::ConstantTimeEq;

use super::{
    CONTROL_POLL, CONTROL_TIMEOUT, DOWN, Decision, Game, Games, Joined, Selected, conflicts,
    create_request, is_local_or_private,
};
use crate::{
    native::{
        Namespace, Reply,
        link_pg::{
            model::{self, GameState, Lease},
            tx::{
                classic::{DeviceHolder, DevicePrincipal},
                games::{ReserveOutcome, ReserveReq, SnapshotEntry},
                lease::{ClassicSeat, GrantOutcome, GrantReq, Unavailable},
            },
        },
        sha256::sha256,
    },
    realm::{
        RealmIdentity,
        gateway::{
            bncs::{ClassicPolicy, Principal, SessionGate},
            lock_games,
        },
        link::{LinkHub, LobbyEvent, OnlineNode},
    },
};

/// The lobby flags a node echoes: the character flags that decide who may join, then the edition.
const FLAG_MASK: u16 = flags::HARDCORE | flags::LADDER | flags::EXPANSION;
const EDITION_SHIFT: u32 = 16;
/// Set when the creator asked for terror zones (a Native34 `0xE3` create).
const GAME_FLAG_TERROR: u32 = 1 << 24;
const MAX_ENDPOINT_CANDIDATES: usize = 4;
const MAX_HANDLE: u16 = u16::MAX - 1;
/// A reserved seat lives exactly as long as the offer it was granted with.
pub(super) const RESERVATION_TTL: Duration = Duration::from_millis(OFFER_TTL_MS as u64);

pub(super) fn pack_flags(character_flags: u16, edition: u8, terror: bool) -> u32 {
    u32::from(character_flags & FLAG_MASK)
        | u32::from(edition) << EDITION_SHIFT
        | if terror { GAME_FLAG_TERROR } else { 0 }
}

pub(super) fn unpack_flags(game_flags: i32) -> (u16, u8) {
    let bits = u32::try_from(game_flags).unwrap_or_default();
    (
        u16::try_from(bits & u32::from(FLAG_MASK)).unwrap_or_default(),
        u8::try_from((bits >> EDITION_SHIFT) & 0xff).unwrap_or_default(),
    )
}

fn uid(game_uid: i64) -> u64 {
    u64::try_from(game_uid).unwrap_or_default()
}

/// The stash suffix the realm keys use for a character's edition and mode (`e1:hcl`, `e2:sc`, `scl`, ...).
fn stash_mode(edition: u8, character_flags: u16) -> String {
    let hardcore = character_flags & flags::HARDCORE != 0;
    let ladder = character_flags & flags::LADDER != 0;
    let mode = match (hardcore, ladder) {
        (false, false) => "sc",
        (true, false) => "hc",
        (false, true) => "scl",
        (true, true) => "hcl",
    };
    match edition {
        game_version::CLASSIC => format!("e1:{mode}"),
        game_version::EXPANSION => format!("e2:{mode}"),
        _ => mode.to_owned(),
    }
}

fn candidate_ip_allowed(ip: IpAddr, advertised: &[IpAddr], allow_local: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_unspecified()
                || octets[0] == 0
                || v4.is_multicast()
                || v4.is_broadcast()
                || octets[0] >= 240
                || v4.is_link_local()
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
            {
                return false;
            }
            if is_local_or_private(ip) {
                allow_local || advertised.contains(&ip)
            } else {
                true
            }
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if v6.to_ipv4_mapped().is_some()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xffc0) == 0xfec0
            {
                return false;
            }
            if is_local_or_private(ip) {
                allow_local || advertised.contains(&ip)
            } else {
                (segs[0] & 0xe000) == 0x2000
            }
        }
    }
}

/// A node's published endpoint when every candidate is a valid public address or an allowed local/advertised address.
pub(super) fn usable_candidates(
    endpoint: &GsEndpoint,
    advertised: &[IpAddr],
    allow_local: bool,
) -> Option<Vec<SocketAddr>> {
    (!endpoint.candidates.is_empty()
        && endpoint.candidates.len() <= MAX_ENDPOINT_CANDIDATES
        && endpoint.candidates.iter().all(|addr| {
            addr.port() != 0 && candidate_ip_allowed(addr.ip(), advertised, allow_local)
        }))
    .then(|| endpoint.candidates.clone())
}

fn prioritize_observed_candidate(candidates: &mut Vec<SocketAddr>, obs: SocketAddr) {
    let obs_v6 = obs.is_ipv6();
    let first_same = candidates
        .iter()
        .position(|&c| canonical_addr(c).is_ipv6() == obs_v6);
    if let Some(existing) = candidates.iter().position(|&c| canonical_addr(c) == obs) {
        let target = first_same.unwrap_or(existing);
        candidates.remove(existing);
        candidates.insert(target, obs);
        return;
    }
    if candidates.len() >= MAX_ENDPOINT_CANDIDATES {
        let evict = candidates
            .iter()
            .rposition(|&c| canonical_addr(c).is_ipv6() == obs_v6)
            .unwrap_or(candidates.len() - 1);
        candidates.remove(evict);
    }
    let target = candidates
        .iter()
        .position(|&c| canonical_addr(c).is_ipv6() == obs_v6)
        .unwrap_or(0);
    candidates.insert(target, obs);
}

/// What the lobby remembers of a link-mode game besides its settings.
pub(super) struct LinkGame {
    game_uid: i64,
    pub(super) node_id: String,
    pub(super) local_id: u16,
    region_id: String,
    player_hosted: bool,
    host_name: String,
    digest: Option<[u8; 32]>,
    attempts: Vec<Attempt>,
    /// The durable offered `(lease_id, lease_epoch)` backing each reserved seat on this game.
    reservations: Vec<(RealmIdentity, u64, u64)>,
}

/// Optional `0xE5` region preference attached to a game creation request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::realm::gateway) struct CreatePreference {
    pub preferred_region: Option<String>,
    pub allow_community: bool,
    pub client_rtts: Vec<(String, u16)>,
}

fn sanitize_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

fn sanitize_label(raw: &str, fallback: &str) -> String {
    let clean = sanitize_text(raw.trim(), ms::MAX_REGION_LABEL_LEN);
    if clean.is_empty() {
        sanitize_text(fallback, ms::MAX_REGION_LABEL_LEN)
    } else {
        clean
    }
}

fn sanitize_host_name(raw: &str) -> String {
    sanitize_text(raw.trim(), ms::MAX_HOST_NAME_LEN)
}

fn effective_region_id(node: &OnlineNode) -> Option<String> {
    if mc::is_valid_region_id(&node.region) {
        Some(node.region.clone())
    } else if mc::is_valid_region_id(&node.node_id) {
        Some(node.node_id.clone())
    } else {
        None
    }
}

fn node_game_meta(node: Option<&OnlineNode>, node_id: &str) -> (String, bool, String) {
    match node {
        Some(node) if node.tier == ms::REGION_TIER_COMMUNITY => (
            effective_region_id(node).unwrap_or_default(),
            true,
            sanitize_host_name(&node.host_name),
        ),
        Some(node) => (
            effective_region_id(node).unwrap_or_default(),
            false,
            String::new(),
        ),
        None => (
            mc::is_valid_region_id(node_id)
                .then(|| node_id.to_owned())
                .unwrap_or_default(),
            false,
            String::new(),
        ),
    }
}

/// A join in flight toward this game: its own slot, apart from the seat reservation an earlier ticket holds.
struct Attempt {
    reservation_id: u64,
    owner: RealmIdentity,
}

impl LinkGame {
    pub(super) fn attempt_owners(&self) -> impl Iterator<Item = &RealmIdentity> {
        self.attempts.iter().map(|attempt| &attempt.owner)
    }

    /// Drop reservation metadata whose pending seat has expired or entered the game.
    pub(super) fn retain_reservations(&mut self, pending: &[(RealmIdentity, Option<Instant>)]) {
        self.reservations
            .retain(|(owner, _, _)| pending.iter().any(|(who, _)| who == owner));
    }

    /// Joiners with an offer in flight and no reservation yet: each takes one seat, however many connections retry.
    pub(super) fn unreserved_attempts(
        &self,
        pending: &[(RealmIdentity, Option<Instant>)],
    ) -> usize {
        let mut owners: Vec<&RealmIdentity> = Vec::new();
        for owner in self.attempt_owners() {
            if !owners.contains(&owner) && !pending.iter().any(|(who, _)| who == owner) {
                owners.push(owner);
            }
        }
        owners.len()
    }

    pub(super) fn passworded(&self) -> bool {
        self.digest.is_some()
    }

    /// The join password is checked by recomputing the stored digest; a game without one takes none.
    pub(super) fn password_matches(&self, password: &str) -> bool {
        match &self.digest {
            None => password.is_empty(),
            Some(stored) => {
                let given = d2_link::game_password_digest(uid(self.game_uid), password);
                stored.ct_eq(&given).into()
            }
        }
    }
}

struct Creating {
    name: String,
    owner: RealmIdentity,
}

/// The hub the lobby follows, and what the lobby has in flight toward it.
pub(super) struct LinkState {
    hub: LinkHub,
    loaded: bool,
    next_request: u16,
    next_reservation: u64,
    creating: Vec<Creating>,
}

impl LinkState {
    fn new(hub: LinkHub) -> Self {
        Self {
            hub,
            loaded: false,
            next_request: 0,
            next_reservation: 0,
            creating: Vec::new(),
        }
    }

    fn reservation_id(&mut self) -> u64 {
        self.next_reservation += 1;
        self.next_reservation
    }

    fn request_id(&mut self) -> u16 {
        self.next_request = self.next_request.wrapping_add(1).max(1);
        self.next_request
    }
}

/// One game as `d2link.games` and a node's snapshot describe it.
struct Meta {
    game_uid: i64,
    node_id: String,
    local_id: u16,
    name: String,
    digest: Option<[u8; 32]>,
    difficulty: u8,
    game_flags: i32,
    creator_level: u8,
    level_difference: u8,
    max_players: u8,
}

impl Meta {
    fn of_row(row: &model::Game) -> Option<Self> {
        Some(Self {
            game_uid: row.game_uid,
            node_id: row.node_id.clone(),
            local_id: u16::try_from(row.local_id?).ok()?,
            name: row.name.clone(),
            digest: digest(row.password_digest.as_deref())?,
            difficulty: u8::try_from(row.difficulty).ok()?,
            game_flags: row.game_flags,
            creator_level: u8::try_from(row.creator_level).ok()?,
            level_difference: u8::try_from(row.level_difference).ok()?,
            max_players: u8::try_from(row.max_players).ok()?,
        })
    }

    fn of_entry(node_id: &str, entry: &SnapshotEntry) -> Option<Self> {
        Some(Self {
            game_uid: entry.game_uid,
            node_id: node_id.to_owned(),
            local_id: u16::try_from(entry.local_id).ok()?,
            name: entry.name.clone(),
            digest: digest(entry.password_digest.as_deref())?,
            difficulty: u8::try_from(entry.difficulty).ok()?,
            game_flags: entry.game_flags,
            creator_level: u8::try_from(entry.creator_level).ok()?,
            level_difference: u8::try_from(entry.level_difference).ok()?,
            max_players: u8::try_from(entry.max_players).ok()?,
        })
    }

    fn lobby_game(self, description: String) -> Option<Game> {
        let (character_flags, edition) = unpack_flags(self.game_flags);
        let wire_difficulty = match self.difficulty {
            0 => difficulty::NORMAL,
            1 => difficulty::NIGHTMARE,
            2 => difficulty::HELL,
            _ => return None,
        };
        Some(Game {
            gsid: 0,
            ip: Ipv4Addr::UNSPECIFIED,
            settings: mc::CreateGame {
                request_id: 0,
                difficulty: wire_difficulty,
                unknown: 1,
                level_difference: self.level_difference,
                max_players: self.max_players,
                game_name: self.name,
                password: String::new(),
                description,
            },
            flags: character_flags,
            edition,
            difficulty: self.difficulty,
            level: self.creator_level,
            created: Instant::now(),
            players: 0,
            members: Vec::new(),
            pending: Vec::new(),
            last_event: 0,
            link: Some(LinkGame {
                game_uid: self.game_uid,
                node_id: self.node_id,
                local_id: self.local_id,
                region_id: String::new(),
                player_hosted: false,
                host_name: String::new(),
                digest: self.digest,
                attempts: Vec::new(),
                reservations: Vec::new(),
            }),
        })
    }
}

/// Whether `who` may play on `node`: a 1.14d client needs one that takes its seats, an invited player one of the operator.
fn fits(node: &OnlineNode, who: &Principal) -> Decision<()> {
    if who.classic() && !node.classic_seats {
        return Err(DOWN);
    }
    let invited = match who {
        Principal::Unverified | Principal::Owner(_) | Principal::ClassicOwner { .. } => false,
        Principal::Device(device) => match device.holder.principal {
            DevicePrincipal::Linked { .. } => false,
            DevicePrincipal::Invited { .. } => true,
        },
    };
    if invited && node.tier != ms::REGION_TIER_OFFICIAL {
        return Err(result::LOGON_FAILED);
    }
    Ok(())
}

/// Asked under the lobby lock: a device whose sign-in was ended starts nothing and is handed nothing.
fn signed_in(gate: Option<&Arc<SessionGate>>) -> Decision<()> {
    if gate.is_some_and(|gate| gate.is_closed()) {
        return Err(result::LOGON_FAILED);
    }
    Ok(())
}

/// `None` is a malformed digest; `Some(None)` is a game without a password.
fn digest(stored: Option<&[u8]>) -> Option<Option<[u8; 32]>> {
    match stored {
        None => Some(None),
        Some(bytes) => Some(Some(bytes.try_into().ok()?)),
    }
}

fn other(error: impl ToString) -> io::Error {
    io::Error::other(error.to_string())
}

impl Games {
    /// Follow `hub`: the lobby is rebuilt from `d2link.games` now and kept current from the node reports.
    pub(in crate::realm::gateway) fn attach_link(&mut self, hub: LinkHub) -> io::Result<()> {
        self.link = Some(LinkState::new(hub));
        self.link_tick()
    }

    pub(in crate::realm::gateway) fn is_linked(&self) -> bool {
        self.link.is_some()
    }

    /// The operator's terms for 1.14d players; `None` while the switch is off.
    pub(in crate::realm::gateway) fn classic_policy(&self) -> Option<ClassicPolicy> {
        self.link.as_ref()?.hub.classic_policy()
    }

    fn hub(&self) -> Option<LinkHub> {
        self.link.as_ref().map(|link| link.hub.clone())
    }

    /// Resync after a failed read, apply the nodes' reports in order, and drop expired seat reservations.
    pub(super) fn link_tick(&mut self) -> io::Result<()> {
        let Some(hub) = self.hub() else {
            return Ok(());
        };
        if self.link.as_ref().is_some_and(|link| !link.loaded) {
            self.rebuild(&hub)?;
        }
        for event in hub.drain_lobby_events() {
            self.apply(&hub, event);
        }
        let now = Instant::now();
        for game in self.games.values_mut() {
            game.pending
                .retain(|(_, expires)| expires.is_none_or(|expires| now < expires));
            if let Some(link) = game.link.as_mut() {
                link.retain_reservations(&game.pending);
            }
        }
        Ok(())
    }

    /// The lobby is exactly the open games of `d2link.games`, each node's population kept where the game persists.
    fn rebuild(&mut self, hub: &LinkHub) -> io::Result<()> {
        let rows = hub.open_games().map_err(other)?;
        let mut by_node: BTreeMap<String, Vec<Meta>> = self
            .games
            .values()
            .filter_map(|game| game.link.as_ref())
            .map(|link| (link.node_id.clone(), Vec::new()))
            .collect();
        for meta in rows.iter().filter_map(Meta::of_row) {
            by_node.entry(meta.node_id.clone()).or_default().push(meta);
        }
        for (node_id, metas) in by_node {
            self.replace_node(&node_id, metas);
        }
        if let Some(link) = self.link.as_mut() {
            link.loaded = true;
        }
        Ok(())
    }

    /// Make `metas` the whole of `node_id`'s lobby: games that persist keep their population and handle, the rest retire.
    fn replace_node(&mut self, node_id: &str, metas: Vec<Meta>) {
        let mut old: BTreeMap<i64, (u16, Game)> = BTreeMap::new();
        let handles: Vec<u16> = self
            .games
            .iter()
            .filter(|(_, game)| game.link.as_ref().is_some_and(|l| l.node_id == node_id))
            .map(|(&handle, _)| handle)
            .collect();
        for handle in handles {
            if let Some(game) = self.games.remove(&handle)
                && let Some(link) = &game.link
            {
                old.insert(link.game_uid, (handle, game));
            }
        }
        let online = self.hub().and_then(|hub| hub.online_node(node_id));
        let (region_id, player_hosted, host_name) = node_game_meta(online.as_ref(), node_id);
        let mut fresh = Vec::new();
        for meta in metas {
            match old.remove(&meta.game_uid) {
                Some((handle, kept)) => {
                    let description = kept.settings.description.clone();
                    if let Some(mut game) = meta.lobby_game(description) {
                        game.created = kept.created;
                        game.players = kept.players;
                        game.members = kept.members;
                        game.pending = kept.pending;
                        game.last_event = kept.last_event;
                        if let (Some(link), Some(kept)) = (game.link.as_mut(), kept.link) {
                            if online.is_some() {
                                link.region_id = region_id.clone();
                                link.player_hosted = player_hosted;
                                link.host_name = host_name.clone();
                            } else {
                                link.region_id = kept.region_id;
                                link.player_hosted = kept.player_hosted;
                                link.host_name = kept.host_name;
                            }
                            link.attempts = kept.attempts;
                            link.reservations = kept.reservations;
                            link.retain_reservations(&game.pending);
                        }
                        self.games.insert(handle, game);
                    }
                }
                None => fresh.push(meta),
            }
        }
        for meta in fresh {
            self.insert_new(meta, String::new());
        }
    }

    pub(super) fn handle_of(&self, game_uid: i64) -> Option<u16> {
        self.games.iter().find_map(|(&handle, game)| {
            game.link
                .as_ref()
                .is_some_and(|link| link.game_uid == game_uid)
                .then_some(handle)
        })
    }

    fn handle_at(&self, node_id: &str, local_id: u16) -> Option<u16> {
        self.games.iter().find_map(|(&handle, game)| {
            game.link
                .as_ref()
                .is_some_and(|link| link.node_id == node_id && link.local_id == local_id)
                .then_some(handle)
        })
    }

    /// A node's own game id when it is free in the lobby, otherwise the lowest free one.
    fn free_handle(&self, local_id: u16) -> Option<u16> {
        let free = |handle: &u16| !self.games.contains_key(handle);
        Some(local_id)
            .filter(|handle| (1..=MAX_HANDLE).contains(handle) && free(handle))
            .or_else(|| (1..=MAX_HANDLE).find(free))
    }

    fn insert_new(&mut self, meta: Meta, description: String) -> Option<u16> {
        if let Some(handle) = self.handle_of(meta.game_uid) {
            return Some(handle);
        }
        let online = self.hub().and_then(|hub| hub.online_node(&meta.node_id));
        let (region_id, player_hosted, host_name) = node_game_meta(online.as_ref(), &meta.node_id);
        let handle = self.free_handle(meta.local_id)?;
        let mut game = meta.lobby_game(description)?;
        if let Some(link) = game.link.as_mut() {
            link.region_id = region_id;
            link.player_hosted = player_hosted;
            link.host_name = host_name;
        }
        self.games.insert(handle, game);
        Some(handle)
    }

    /// The game row `game_uid` as `d2link.games` holds it open.
    fn open_row(hub: &LinkHub, game_uid: i64) -> io::Result<Option<Meta>> {
        Ok(hub
            .open_games()
            .map_err(other)?
            .iter()
            .filter(|row| row.game_uid == game_uid && row.state == GameState::Open)
            .find_map(Meta::of_row))
    }

    fn apply(&mut self, hub: &LinkHub, event: LobbyEvent) {
        match event {
            LobbyEvent::Snapshot { node_id, games, .. } => {
                // A revocation may have retired these games after the report was committed.
                let Ok(open) = hub.open_games() else {
                    return self.mark_unloaded();
                };
                let open: BTreeSet<i64> = open.iter().map(|row| row.game_uid).collect();
                let metas = games
                    .iter()
                    .filter(|entry| open.contains(&entry.game_uid))
                    .filter_map(|entry| Meta::of_entry(&node_id, entry))
                    .collect();
                self.replace_node(&node_id, metas);
            }
            LobbyEvent::GameOpened { game_uid, .. } => {
                if self.handle_of(game_uid).is_none() {
                    match Self::open_row(hub, game_uid) {
                        Ok(Some(meta)) => {
                            self.insert_new(meta, String::new());
                        }
                        Ok(None) => {}
                        // The next tick rebuilds from the store, which is the whole truth.
                        Err(_) => self.mark_unloaded(),
                    }
                }
            }
            LobbyEvent::GameClosed { game_uid, .. } | LobbyEvent::GameAborted { game_uid, .. } => {
                if let Some(handle) = self.handle_of(game_uid) {
                    self.games.remove(&handle);
                }
            }
            LobbyEvent::NodeDisconnected { .. } => {}
            LobbyEvent::RawEvents {
                node_id, events, ..
            } => {
                for LinkEvent { payload, .. } in events {
                    self.node_event(&node_id, &payload);
                }
            }
        }
    }

    fn mark_unloaded(&mut self) {
        if let Some(link) = self.link.as_mut() {
            link.loaded = false;
        }
    }

    /// A population update or close from a node, for the game that node numbers `gameid`.
    pub(super) fn node_event(&mut self, node_id: &str, frame: &[u8]) {
        let Some((packet, id)) = self.game_event(frame) else {
            return;
        };
        let Some(handle) = self.handle_at(node_id, id) else {
            return;
        };
        let Some(game) = self.games.get_mut(&handle) else {
            return;
        };
        if packet.seqno <= game.last_event {
            return;
        }
        if matches!(packet.body, GsControl::CloseGame { .. }) {
            self.games.remove(&handle);
        } else if game.update(packet.body, self.max_level) {
            game.last_event = packet.seqno;
        }
    }

    /// The nodes whose games the lobby may offer: online, with an endpoint the operator allows.
    pub(super) fn reachable_nodes(&self) -> Option<BTreeSet<String>> {
        let link = self.link.as_ref()?;
        Some(
            link.hub
                .online_nodes()
                .into_iter()
                .filter(|node| {
                    usable_candidates(&node.endpoint, &self.advertised, self.allow_local_nodes)
                        .is_some()
                })
                .map(|node| node.node_id)
                .collect(),
        )
    }

    pub(super) fn offered(game: &Game, reachable: Option<&BTreeSet<String>>) -> bool {
        match (&game.link, reachable) {
            (Some(link), Some(nodes)) => nodes.contains(&link.node_id),
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    pub(super) fn link_creating(&self) -> impl Iterator<Item = &RealmIdentity> {
        self.link
            .iter()
            .flat_map(|link| link.creating.iter().map(|creating| &creating.owner))
    }

    /// Current `0xE5` region catalog when link mode is active (`None` in legacy/RESP mode).
    pub(in crate::realm::gateway) fn regions_catalog(&self) -> Option<Vec<ms::RegionBucket>> {
        let link = self.link.as_ref()?;
        let hub = &link.hub;
        let active_key = hub.active_signing_key();
        let mut games_by_node: BTreeMap<&str, usize> = BTreeMap::new();
        let mut seats_by_node: BTreeMap<&str, usize> = BTreeMap::new();
        for game in self.games.values() {
            if let Some(link) = &game.link {
                *games_by_node.entry(&link.node_id).or_default() += 1;
                *seats_by_node.entry(&link.node_id).or_default() += game.held_seats();
            }
        }
        struct OfficialAcc {
            label: Option<String>,
            probe_addrs: Vec<SocketAddr>,
            active_games: u16,
            free_seats: u16,
        }
        let mut official: BTreeMap<String, OfficialAcc> = BTreeMap::new();
        let mut community: Vec<ms::RegionBucket> = Vec::new();
        for node in hub.online_nodes() {
            if active_key.is_some_and(|key_id| !node.acked_key_ids.contains(&key_id)) {
                continue;
            }
            let Some(candidates) =
                usable_candidates(&node.endpoint, &self.advertised, self.allow_local_nodes)
            else {
                continue;
            };
            let active_games = u16::try_from(
                games_by_node
                    .get(node.node_id.as_str())
                    .copied()
                    .unwrap_or(0),
            )
            .unwrap_or(u16::MAX);
            let used = seats_by_node
                .get(node.node_id.as_str())
                .copied()
                .unwrap_or(0);
            let free_seats =
                u16::try_from(usize::from(node.max_seats).saturating_sub(used)).unwrap_or(u16::MAX);
            match node.tier {
                ms::REGION_TIER_OFFICIAL => {
                    let Some(region_id) = effective_region_id(&node) else {
                        continue;
                    };
                    let entry = official.entry(region_id).or_insert_with(|| OfficialAcc {
                        label: None,
                        probe_addrs: Vec::new(),
                        active_games: 0,
                        free_seats: 0,
                    });
                    if entry.label.is_none() {
                        let clean = sanitize_text(node.label.trim(), ms::MAX_REGION_LABEL_LEN);
                        if !clean.is_empty() {
                            entry.label = Some(clean);
                        }
                    }
                    entry.active_games = entry.active_games.saturating_add(active_games);
                    entry.free_seats = entry.free_seats.saturating_add(free_seats);
                    for addr in candidates.into_iter().map(canonical_addr) {
                        if entry.probe_addrs.len() >= ms::MAX_REGION_PROBE_ADDRS {
                            break;
                        }
                        if !entry.probe_addrs.contains(&addr) {
                            entry.probe_addrs.push(addr);
                        }
                    }
                }
                ms::REGION_TIER_COMMUNITY => {
                    if !mc::is_valid_region_id(&node.node_id) {
                        continue;
                    }
                    let mut probe_addrs = Vec::new();
                    for addr in candidates.into_iter().map(canonical_addr) {
                        if probe_addrs.len() >= ms::MAX_REGION_PROBE_ADDRS {
                            break;
                        }
                        if !probe_addrs.contains(&addr) {
                            probe_addrs.push(addr);
                        }
                    }
                    community.push(ms::RegionBucket {
                        region_id: node.node_id.clone(),
                        label: sanitize_label(&node.label, &node.node_id),
                        tier: ms::REGION_TIER_COMMUNITY,
                        player_hosted: true,
                        host_name: sanitize_host_name(&node.host_name),
                        probe_addrs,
                        active_games,
                        free_seats,
                    });
                }
                _ => {}
            }
        }
        let mut buckets: Vec<ms::RegionBucket> = official
            .into_iter()
            .map(|(region_id, acc)| ms::RegionBucket {
                label: acc.label.unwrap_or_else(|| region_id.clone()),
                region_id,
                tier: ms::REGION_TIER_OFFICIAL,
                player_hosted: false,
                host_name: String::new(),
                probe_addrs: acc.probe_addrs,
                active_games: acc.active_games,
                free_seats: acc.free_seats,
            })
            .collect();
        community.sort_by(|a, b| {
            (Reverse(a.free_seats), &a.region_id).cmp(&(Reverse(b.free_seats), &b.region_id))
        });
        buckets.extend(community);
        buckets.truncate(ms::MAX_REGION_CATALOG_ENTRIES);
        Some(buckets)
    }

    /// Per-game `0xE5` region/host metadata for the given listed game names.
    pub(in crate::realm::gateway) fn game_region_meta(
        &self,
        listed_names: &[&str],
    ) -> Vec<ms::GameRegionMeta> {
        let mut entries = Vec::new();
        for &name in listed_names {
            if entries.len() >= ms::MAX_GAME_META_ENTRIES {
                break;
            }
            let Some(handle) = self.find(name) else {
                continue;
            };
            let game = &self.games[&handle];
            let Some(link) = &game.link else {
                continue;
            };
            let game_name = sanitize_text(&game.settings.game_name, ms::MAX_GAME_NAME_LEN);
            if game_name.is_empty() {
                continue;
            }
            let region_id = if mc::is_valid_region_id(&link.region_id) {
                link.region_id.clone()
            } else {
                String::new()
            };
            entries.push(ms::GameRegionMeta {
                game_name,
                region_id,
                player_hosted: link.player_hosted,
                host_name: sanitize_host_name(&link.host_name),
            });
        }
        entries
    }

    // ---- create ----------------------------------------------------------------------------------------------------

    /// Nodes that can take a new game of `who`, honoring `0xE5` region preference and opt-in community rules.
    fn create_targets(
        &self,
        hub: &LinkHub,
        pref: &CreatePreference,
        who: &Principal,
    ) -> Vec<OnlineNode> {
        let Some(key_id) = hub.active_signing_key() else {
            return Vec::new();
        };
        let mut load: BTreeMap<&str, usize> = BTreeMap::new();
        for game in self.games.values() {
            if let Some(link) = &game.link {
                *load.entry(&link.node_id).or_default() += game.held_seats();
            }
        }
        let eligible = hub
            .online_nodes()
            .into_iter()
            .filter(|node| node.acked_key_ids.contains(&key_id) && fits(node, who).is_ok())
            .filter(|node| {
                usable_candidates(&node.endpoint, &self.advertised, self.allow_local_nodes)
                    .is_some()
            })
            .map(|node| (load.get(node.node_id.as_str()).copied().unwrap_or(0), node))
            .filter(|(used, node)| *used < usize::from(node.max_seats));

        if let Some(target) = pref.preferred_region.as_deref() {
            let mut nodes: Vec<(usize, OnlineNode)> = eligible
                .filter(|(_, node)| match node.tier {
                    ms::REGION_TIER_COMMUNITY => {
                        pref.allow_community && (node.node_id == target || node.region == target)
                    }
                    ms::REGION_TIER_OFFICIAL => node.region == target || node.node_id == target,
                    _ => false,
                })
                .collect();
            nodes.sort_by(|a, b| (a.1.tier, a.0, &a.1.node_id).cmp(&(b.1.tier, b.0, &b.1.node_id)));
            return nodes.into_iter().map(|(_, node)| node).collect();
        }

        // Auto scheduling is restricted strictly to official tier 1 nodes.
        let mut nodes: Vec<(u16, usize, OnlineNode)> = eligible
            .filter(|(_, node)| node.tier == ms::REGION_TIER_OFFICIAL)
            .map(|(used, node)| {
                let rtt_ms = effective_region_id(&node)
                    .and_then(|rtt_key| {
                        pref.client_rtts
                            .iter()
                            .find_map(|(id, rtt)| (*id == rtt_key).then_some(*rtt))
                    })
                    .unwrap_or(u16::MAX);
                (rtt_ms, used, node)
            })
            .collect();
        nodes.sort_by(|a, b| (a.0, a.1, &a.2.node_id).cmp(&(b.0, b.1, &b.2.node_id)));
        nodes.into_iter().map(|(_, _, node)| node).collect()
    }

    fn create_begin(
        &mut self,
        selected: &Selected,
        request: &mc::CreateGame,
        choice: Option<bool>,
        rotw_allowed: bool,
        pref: &CreatePreference,
        who: &Principal,
    ) -> Decision<CreatePlan> {
        let (difficulty, _) = create_request(
            self.namespace,
            selected,
            request,
            choice,
            rotw_allowed,
            self.max_level,
        )?;
        self.tick().map_err(|_| DOWN)?;
        signed_in(who.gate())?;
        let hub = self.hub().ok_or(DOWN)?;
        let name_key = request.game_name.to_ascii_lowercase();
        let creating = self
            .link
            .as_ref()
            .is_some_and(|link| link.creating.iter().any(|c| c.name == name_key));
        if creating || self.find(&request.game_name).is_some() {
            return Err(result::GAME_EXISTS);
        }
        let owner = selected.identity();
        if self.owners().any(|who| conflicts(who, &owner)) {
            return Err(result::LOGON_FAILED);
        }
        let nodes = self.create_targets(&hub, pref, who);
        if nodes.is_empty() {
            return Err(DOWN);
        }
        let link = self.link.as_mut().ok_or(DOWN)?;
        let request_id = link.request_id();
        link.creating.push(Creating {
            name: name_key.clone(),
            owner,
        });
        let password = (!request.password.is_empty()).then(|| request.password.clone());
        Ok(CreatePlan {
            hub,
            name_key,
            description: request.description.clone(),
            request_id,
            nodes,
            gate: who.gate().cloned(),
            reserve: ReserveReq {
                node_id: String::new(),
                name: request.game_name.clone(),
                password,
                difficulty: i16::from(difficulty),
                game_flags: i32::try_from(pack_flags(
                    selected.flags,
                    selected.edition,
                    choice == Some(true),
                ))
                .unwrap_or_default(),
                creator_level: i16::from(selected.level),
                level_difference: i16::from(request.level_difference),
                max_players: i16::from(request.max_players),
            },
        })
    }

    /// The reserved game is in the lobby once the node confirmed it; the in-flight name and owner are released either way.
    fn create_commit(
        &mut self,
        plan: &CreatePlan,
        ran: Decision<(i64, OnlineNode)>,
    ) -> Decision<u16> {
        if let Some(link) = self.link.as_mut() {
            link.creating.retain(|c| c.name != plan.name_key);
        }
        let (game_uid, chosen) = ran?;
        self.tick().map_err(|_| DOWN)?;
        signed_in(plan.gate.as_ref())?;
        let handle = match self.handle_of(game_uid) {
            Some(handle) => handle,
            None => {
                let meta = Self::open_row(&plan.hub, game_uid)
                    .map_err(|_| DOWN)?
                    .ok_or(DOWN)?;
                self.insert_new(meta, plan.description.clone())
                    .ok_or(DOWN)?
            }
        };
        let (region_id, player_hosted, host_name) = node_game_meta(Some(&chosen), &chosen.node_id);
        let game = self.games.get_mut(&handle).ok_or(DOWN)?;
        game.settings.description.clone_from(&plan.description);
        let link = game.link.as_mut().ok_or(DOWN)?;
        link.region_id = region_id;
        link.player_hosted = player_hosted;
        link.host_name = host_name;
        Ok(link.local_id)
    }

    // ---- join ------------------------------------------------------------------------------------------------------

    fn check_link_seat(&self, id: u16, owner: &RealmIdentity) -> Decision<()> {
        let mut refresh = false;
        for (&other, game) in &self.games {
            if game
                .members
                .iter()
                .any(|member| conflicts(&member.owner, owner))
            {
                return Err(result::LOGON_FAILED);
            }
            let reserved = game.pending.iter().map(|(who, _)| who);
            let offering = game.link.iter().flat_map(LinkGame::attempt_owners);
            for who in reserved.chain(offering).filter(|who| conflicts(who, owner)) {
                // Only the exact owner may renew its own unanswered offer to the same game.
                if other != id || who != owner {
                    return Err(result::LOGON_FAILED);
                }
                refresh = true;
            }
        }
        if self.link_creating().any(|who| conflicts(who, owner)) {
            return Err(result::LOGON_FAILED);
        }
        if !refresh && self.games[&id].full() {
            return Err(result::JOIN_GAME_FULL);
        }
        Ok(())
    }

    fn join_begin(
        &mut self,
        selected: &Selected,
        request: &mc::JoinGame,
        rotw_allowed: bool,
        seat: &Seat,
    ) -> Decision<JoinPlan> {
        self.tick().map_err(|_| DOWN)?;
        signed_in(seat.principal.gate())?;
        let hub = self.hub().ok_or(DOWN)?;
        let handle = self
            .find(&request.game_name)
            .ok_or(result::JOIN_NO_SUCH_GAME)?;
        let game = &self.games[&handle];
        let link = game.link.as_ref().ok_or(result::JOIN_NO_SUCH_GAME)?;
        if !rotw_allowed
            && (selected.edition == game_version::WARLOCK || game.edition == game_version::WARLOCK)
        {
            return Err(result::LOGON_FAILED);
        }
        game.authorize(selected, &request.password, self.max_level)?;
        let owner = selected.identity();
        self.check_link_seat(handle, &owner)?;
        let sitter = Sitter::of(&seat.principal, hub.classic_policy())?;
        let key_id = hub.active_signing_key().ok_or(DOWN)?;
        let node = hub.online_node(&link.node_id).ok_or(DOWN)?;
        if !node.acked_key_ids.contains(&key_id) {
            return Err(DOWN);
        }
        fits(&node, &seat.principal)?;
        let mut candidates =
            usable_candidates(&node.endpoint, &self.advertised, self.allow_local_nodes)
                .ok_or(DOWN)?;
        let valid_peer = |addr: Option<SocketAddr>| {
            addr.map(canonical_addr).filter(|addr| {
                addr.port() != 0
                    && !addr.ip().is_unspecified()
                    && validate_endpoint_ip(addr.ip()).is_ok()
            })
        };
        let valid_primary = valid_peer(seat.peer_addr);
        let valid_alt = valid_peer(seat.alt_peer_addr);
        let node_observed = node
            .observed_addr
            .map(canonical_addr)
            .filter(|addr| {
                addr.port() != 0
                    && candidate_ip_allowed(addr.ip(), &self.advertised, self.allow_local_nodes)
            })
            .filter(|addr| {
                !is_local_or_private(addr.ip())
                    || candidates.iter().all(|c| is_local_or_private(c.ip()))
            });
        let is_direct_family = |is_v6: bool, cands: &[SocketAddr]| {
            node.tier != ms::REGION_TIER_COMMUNITY
                && cands.iter().any(|&c| {
                    let c = canonical_addr(c);
                    c.is_ipv6() == is_v6 && self.advertised.contains(&c.ip())
                })
        };
        if let Some(obs) = node_observed
            && !is_direct_family(obs.is_ipv6(), &candidates)
        {
            prioritize_observed_candidate(&mut candidates, obs);
        }
        let has_family = |is_v6: bool| {
            candidates
                .iter()
                .any(|&c| canonical_addr(c).is_ipv6() == is_v6)
        };
        let chosen_client = valid_primary
            .filter(|addr| has_family(addr.is_ipv6()))
            .or_else(|| valid_alt.filter(|addr| has_family(addr.is_ipv6())));
        let punch_peer = if let Some(client_addr) = chosen_client {
            let want_v6 = client_addr.is_ipv6();
            candidates.sort_by_key(|c| canonical_addr(*c).is_ipv6() != want_v6);
            (!is_direct_family(want_v6, &candidates)).then_some(client_addr)
        } else {
            None
        };
        let game_uid = link.game_uid;
        let local_id = link.local_id;
        let (edition, character_flags) = (game.edition, game.flags);
        let state = self.link.as_mut().ok_or(DOWN)?;
        let reservation_id = state.reservation_id();
        let plan = JoinPlan {
            hub,
            request_id: request.request_id,
            handle,
            owner: owner.clone(),
            game_uid,
            reservation_id,
            local_id,
            edition,
            character_flags,
            requires_stash: matches!(self.namespace, Namespace::Native34),
            key_id,
            node,
            candidates,
            sitter,
            gate: seat.principal.gate().cloned(),
            punch_peer,
        };
        // The seat counts against the game while the offer is in flight, beside any reservation an earlier ticket holds.
        self.games
            .get_mut(&handle)
            .and_then(|game| game.link.as_mut())
            .ok_or(result::JOIN_NO_SUCH_GAME)?
            .attempts
            .push(Attempt {
                reservation_id,
                owner,
            });
        Ok(plan)
    }

    /// Settle the attempt: the seat is reserved for the offer's remaining authoritative lifetime,
    /// replacing the joiner's older reservation only while the very game that was offered still holds
    /// this attempt. If a same-connection retry superseded a predecessor lease before failing, that
    /// superseded predecessor reservation is removed so no phantom reservation remains.
    fn join_commit(
        &mut self,
        plan: &JoinPlan,
        minted: &Result<Offered, MintFail>,
    ) -> Decision<Joined> {
        let ticket = match minted {
            Ok(offered) => self
                .tick()
                .map_err(|_| DOWN)
                .and_then(|()| signed_in(plan.gate.as_ref()))
                .map(|()| offered),
            Err(fail) => Err(fail.code),
        };
        let superseded = match minted {
            Ok(offered) => offered.superseded.as_slice(),
            Err(fail) => fail.superseded.as_slice(),
        };
        let settled = self
            .games
            .get_mut(&plan.handle)
            .and_then(|game| game.link.as_mut())
            .is_some_and(|link| {
                let before = link.attempts.len();
                link.attempts
                    .retain(|attempt| attempt.reservation_id != plan.reservation_id);
                link.attempts.len() != before
            });
        // Any predecessor lease that T-GRANT already revoked is unusable even if the retry failed
        // or the offer expired before delivery: clear its lobby reservation across all games.
        if !superseded.is_empty() {
            for game in self.games.values_mut() {
                let Some(link) = game.link.as_mut() else {
                    continue;
                };
                let mut cleared = Vec::new();
                link.reservations.retain(|(owner, lease_id, _)| {
                    let drop_it = i64::try_from(*lease_id)
                        .ok()
                        .is_some_and(|id| superseded.contains(&id));
                    if drop_it {
                        cleared.push(owner.clone());
                    }
                    !drop_it
                });
                if !cleared.is_empty() {
                    game.pending.retain(|(owner, _)| !cleared.contains(owner));
                }
            }
        }
        let offered = ticket?;
        if !settled {
            return Err(result::JOIN_NO_SUCH_GAME);
        }
        // Derive the remaining lifetime from the authoritative lease deadline and hub clock;
        // refuse an offer that already expired during load/ack/sign before delivery.
        let now = plan.hub.auth_now().ok_or(DOWN)?;
        let remaining_us = offered.expires_at.0.saturating_sub(now.0);
        if remaining_us <= 0 {
            return Err(DOWN);
        }
        let remaining =
            Duration::from_micros(u64::try_from(remaining_us).unwrap_or(0)).min(RESERVATION_TTL);
        let game = self
            .games
            .get_mut(&plan.handle)
            .ok_or(result::JOIN_NO_SUCH_GAME)?;
        game.reserve(plan.owner.clone(), Some(Instant::now() + remaining));
        if let Some(link) = game.link.as_mut() {
            link.reservations
                .retain(|(owner, _, _)| owner != &plan.owner);
            link.reservations
                .push((plan.owner.clone(), offered.lease_id, offered.lease_epoch));
        }
        let reach = if let Some(punch_peer) = plan.punch_peer {
            let hint = PunchHint {
                lease_id: offered.lease_id,
                lease_epoch: offered.lease_epoch,
                game_uid: uid(plan.game_uid),
                ticket_nonce_hash: offered.ticket_nonce_hash,
                punch_peer,
                punch_start_hub_ms: plan.hub.hub_unix_ms().saturating_add(100),
            };
            if plan.hub.send_punch_hint(&plan.node.node_id, hint) {
                JoinReach::Punch
            } else {
                JoinReach::Direct
            }
        } else {
            JoinReach::Direct
        };
        Ok(plan.answer(offered.ticket.clone(), reach))
    }
}

struct CreatePlan {
    hub: LinkHub,
    name_key: String,
    description: String,
    request_id: u16,
    nodes: Vec<OnlineNode>,
    /// The sign-in of the device that asked.
    gate: Option<Arc<SessionGate>>,
    reserve: ReserveReq,
}

impl CreatePlan {
    /// Reserve the `game_uid`, ask the node to create it, and wait for the node's `GameOpen` to commit; no lock is held.
    fn run(&self) -> Decision<(i64, OnlineNode)> {
        for node in &self.nodes {
            let reserved = self.hub.link().with(|l| {
                l.reserve_game(&ReserveReq {
                    node_id: node.node_id.clone(),
                    ..self.reserve.clone()
                })
            });
            let game_uid = match reserved {
                Ok(ReserveOutcome::Reserved { game_uid, .. }) => game_uid,
                Ok(ReserveOutcome::NodeUnavailable) => continue,
                Err(_) => return Err(DOWN),
            };
            let payload = CreateGameRequest {
                game_uid: uid(game_uid),
                name: self.reserve.name.clone(),
                difficulty: u8::try_from(self.reserve.difficulty).map_err(|_| DOWN)?,
                game_flags: u32::try_from(self.reserve.game_flags).map_err(|_| DOWN)?,
                creator_level: u8::try_from(self.reserve.creator_level).map_err(|_| DOWN)?,
                level_difference: u8::try_from(self.reserve.level_difference).map_err(|_| DOWN)?,
                max_players: u8::try_from(self.reserve.max_players).map_err(|_| DOWN)?,
                password_present: self.reserve.password.is_some(),
            }
            .encode_payload()
            .map_err(|_| DOWN)?;
            match self
                .hub
                .send_request(&node.node_id, self.request_id, payload, CONTROL_TIMEOUT)
            {
                Ok(reply) => match refusal(&reply) {
                    Some(0) | None => {}
                    Some(2) => return Err(result::GAME_EXISTS),
                    // A definite capacity refusal: another node may take it.
                    Some(3) => continue,
                    Some(_) => return Err(DOWN),
                },
                // Nothing reached the node, so another one may be asked.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotConnected | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                // A timed-out create may still have opened a game: never retry elsewhere.
                Err(_) => return Err(DOWN),
            }
            return self.await_open(game_uid).map(|uid| (uid, node.clone()));
        }
        Err(DOWN)
    }

    /// The reservation is open once `T-GAME-OPEN` committed; one that is aborted or never confirmed fails the create.
    fn await_open(&self, game_uid: i64) -> Decision<i64> {
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        loop {
            match self.hub.link().with(|l| l.read(|s| s.game(game_uid))) {
                Ok(Some(row)) if row.state == GameState::Open => return Ok(game_uid),
                Ok(Some(row)) if row.state != GameState::Reserved => return Err(DOWN),
                Ok(_) => {}
                Err(_) => return Err(DOWN),
            }
            if Instant::now() >= deadline {
                return Err(DOWN);
            }
            thread::sleep(CONTROL_POLL);
        }
    }
}

/// The result code of a node's reply when it is a realm `GameReply`; any other payload is only an acknowledgement.
fn refusal(reply: &[u8]) -> Option<u32> {
    use d2_realm::control::{Dialect, decode_gs_control};
    match decode_gs_control(reply, false, Dialect::Realmd).ok()?.body {
        GsControl::GameReply { result, .. } => Some(result),
        _ => None,
    }
}

/// What a join needs from the connection that asks, besides the character.
pub(in crate::realm::gateway) struct Seat {
    /// Who signed in on this connection.
    pub principal: Principal,
    /// The connection's id: a retry on the same connection supersedes its own unclaimed offer.
    pub conn: Option<u64>,
    /// Client's observed QUIC UDP socket address when known, for D7 hole-punch coordination.
    pub peer_addr: Option<SocketAddr>,
    /// Client's HMAC-attested alternate-family UDP socket address from `0xE5 kind 2`, if any.
    pub alt_peer_addr: Option<SocketAddr>,
}

/// Who takes the seat, and the form it is offered in. A 1.14d client has no way to the native form.
enum Sitter {
    /// The verified Battle.net identity of this very connection.
    Native { identity_ref: [u8; 16] },
    Classic {
        seat: ClassicSeat,
        identity_ref: [u8; 16],
        capabilities: SeatCapabilities,
    },
}

impl Sitter {
    fn of(who: &Principal, policy: Option<ClassicPolicy>) -> Decision<Self> {
        let policy = || policy.ok_or(result::LOGON_FAILED);
        Ok(match who {
            Principal::Unverified => return Err(result::LOGON_FAILED),
            Principal::Owner(owner) => Self::Native {
                identity_ref: identity_ref_from_user_hash(&owner.identity.user_hash),
            },
            Principal::ClassicOwner { owner, channels } => Self::Classic {
                seat: ClassicSeat::RealmProof,
                identity_ref: identity_ref_from_user_hash(&owner.identity.user_hash),
                capabilities: SeatCapabilities::classic(policy()?.channels & channels),
            },
            Principal::Device(device) => {
                let policy = policy()?;
                let mut capabilities = SeatCapabilities::classic(policy.channels & device.channels);
                match device.holder.principal {
                    DevicePrincipal::Linked { .. } => {}
                    DevicePrincipal::Invited { .. } => {
                        if policy.invited_edition3 {
                            capabilities.flags |= SEAT_CAP_EDITION3_WITHOUT_DLC;
                        }
                    }
                }
                Self::Classic {
                    seat: ClassicSeat::Device {
                        key: device.holder.device_key,
                        proof_max_age: policy.owner_proof_max_age,
                    },
                    identity_ref: device.holder.principal.identity_ref(),
                    capabilities,
                }
            }
        })
    }

    fn identity_ref(&self) -> [u8; 16] {
        match self {
            Self::Native { identity_ref } | Self::Classic { identity_ref, .. } => *identity_ref,
        }
    }

    /// The signed limits of the seat; `None` is a native seat. `holder` is what the store said about the device as it
    /// granted the lease.
    fn grant(&self, holder: Option<DeviceHolder>) -> Decision<Option<SeatGrant>> {
        let Self::Classic {
            seat, capabilities, ..
        } = self
        else {
            return Ok(None);
        };
        let (principal, proof, entitlements) = match (seat, holder) {
            (ClassicSeat::RealmProof, None) => {
                (d2_tickets::Principal::Owner, SeatProofKind::RealmProof, 0)
            }
            (ClassicSeat::Device { key, .. }, Some(holder)) if holder.device_key == *key => {
                let proof = SeatProofKind::DeviceKey(*key);
                match holder.principal {
                    DevicePrincipal::Linked { entitlements, .. } => {
                        (d2_tickets::Principal::Owner, proof, entitlements)
                    }
                    DevicePrincipal::Invited { .. } => {
                        (d2_tickets::Principal::InvitedClassic, proof, 0)
                    }
                }
            }
            _ => return Err(DOWN),
        };
        Ok(Some(SeatGrant {
            principal,
            proof,
            capabilities: *capabilities,
            entitlements,
        }))
    }
}

struct JoinPlan {
    hub: LinkHub,
    request_id: u16,
    handle: u16,
    owner: RealmIdentity,
    game_uid: i64,
    /// This attempt's slot on the game, unique across the lobby's life.
    reservation_id: u64,
    local_id: u16,
    edition: u8,
    character_flags: u16,
    /// A Native34 seat carries the account stash with its character; a legacy one is character-only.
    requires_stash: bool,
    key_id: u8,
    node: OnlineNode,
    candidates: Vec<SocketAddr>,
    sitter: Sitter,
    /// The sign-in of the device that asked.
    gate: Option<Arc<SessionGate>>,
    punch_peer: Option<SocketAddr>,
}

/// What a ticket allows beyond the seat itself. A 1.14d seat has no developer menu.
enum Limits {
    Native { dev_menu: bool },
    Classic(SeatGrant),
}

/// A seat the node acknowledged and the ticket signed for it.
struct Offered {
    ticket: Vec<u8>,
    lease_id: u64,
    lease_epoch: u64,
    ticket_nonce_hash: [u8; 32],
    /// Authoritative offer deadline from `T-GRANT` (hub authorization clock).
    expires_at: crate::native::link_pg::model::Ts,
    /// Predecessor `offered` lease IDs of the same connection revoked by `T-GRANT`.
    superseded: Vec<i64>,
}

/// A failed mint attempt, carrying any predecessor lease IDs already revoked by `T-GRANT`.
struct MintFail {
    code: u32,
    superseded: Vec<i64>,
}

impl MintFail {
    fn pre_grant(code: u32) -> Self {
        Self {
            code,
            superseded: Vec::new(),
        }
    }
}

impl JoinPlan {
    /// `T-GRANT`, the `SeatOffer` with its `D2SR`, then the signed ticket; no lock is held.
    /// Any failure after the grant cancels that exact offer, so a fresh connection need not wait out its expiry.
    fn mint(&self, hero: &Selected, conn: Option<u64>) -> Result<Offered, MintFail> {
        let hub = &self.hub;
        // The generation and the acknowledged key are re-read: the link may have turned over since the plan.
        let node = hub
            .online_node(&self.node.node_id)
            .ok_or_else(|| MintFail::pre_grant(DOWN))?;
        if hub.active_signing_key() != Some(self.key_id)
            || !node.acked_key_ids.contains(&self.key_id)
        {
            return Err(MintFail::pre_grant(DOWN));
        }
        if matches!(self.sitter, Sitter::Classic { .. }) && !node.classic_seats {
            return Err(MintFail::pre_grant(DOWN));
        }
        let nonce = generate_nonce().map_err(|_| MintFail::pre_grant(DOWN))?;
        let identity_ref = self.sitter.identity_ref();
        let request = GrantReq {
            node_id: node.node_id.clone(),
            expected_link_epoch: node.generation,
            key_id: i16::from(self.key_id),
            account: hero.account.clone(),
            character: hero.name.clone(),
            stash_mode: stash_mode(self.edition, self.character_flags),
            requires_stash: self.requires_stash,
            game_uid: self.game_uid,
            offer_conn: conn.and_then(|conn| i64::try_from(conn).ok()),
            ticket_nonce_hash: nonce_hash(&nonce).to_vec(),
            identity_ref,
        };
        let granted = hub.link().with(|l| match &self.sitter {
            Sitter::Native { .. } => l.grant(&request).map(|granted| (granted, None)),
            Sitter::Classic { seat, .. } => l.grant_classic(&request, seat),
        });
        let (granted, holder) = match granted {
            Ok((granted, holder)) => (Ok(granted), holder),
            Err(error) => (Err(error), None),
        };
        let (lease, load, superseded, dev_menu) = match granted {
            Ok(GrantOutcome::Granted {
                lease,
                load,
                superseded,
                dev_menu,
            }) => (lease, load, superseded, dev_menu),
            Ok(GrantOutcome::Busy(_)) => return Err(MintFail::pre_grant(result::LOGON_FAILED)),
            Ok(GrantOutcome::Unavailable(Unavailable::Game)) => {
                return Err(MintFail::pre_grant(result::JOIN_NO_SUCH_GAME));
            }
            Ok(GrantOutcome::Unavailable(Unavailable::Request)) => {
                return Err(MintFail::pre_grant(result::CHAR_NOT_FOUND));
            }
            Ok(GrantOutcome::Unavailable(Unavailable::Device(_))) => {
                return Err(MintFail::pre_grant(result::LOGON_FAILED));
            }
            Ok(GrantOutcome::Unavailable(Unavailable::Node | Unavailable::Key)) | Err(_) => {
                return Err(MintFail::pre_grant(DOWN));
            }
        };
        let (lease_id, lease_epoch) = (uid(lease.lease_id), uid(lease.lease_epoch));
        let expires_at = lease.expires_at;
        let ticket_nonce_hash = sha256(&nonce);
        let signed = self.sitter.grant(holder).and_then(|grant| {
            let limits = match grant {
                None => Limits::Native {
                    dev_menu: dev_menu || hub.dev_menu_listed(&hero.account),
                },
                Some(grant) => Limits::Classic(grant),
            };
            self.offer_and_sign(hero, &node, &lease, &load, nonce, limits)
        });
        match signed {
            Ok(ticket) => Ok(Offered {
                ticket,
                lease_id,
                lease_epoch,
                ticket_nonce_hash,
                expires_at,
                superseded,
            }),
            Err(code) => {
                self.cancel(lease_id, lease_epoch);
                Err(MintFail { code, superseded })
            }
        }
    }

    fn offer_and_sign(
        &self,
        hero: &Selected,
        node: &OnlineNode,
        lease: &Lease,
        load: &Reply,
        nonce: [u8; 16],
        limits: Limits,
    ) -> Decision<Vec<u8>> {
        let hub = &self.hub;
        let identity_ref = self.sitter.identity_ref();
        let record = seat_record(lease, load).ok_or(result::CHAR_NOT_FOUND)?;
        let (lease_id, lease_epoch) = (uid(lease.lease_id), uid(lease.lease_epoch));
        let mode_flags = (u8::from(self.character_flags & flags::HARDCORE != 0) * FLAG_HARDCORE)
            | (u8::from(self.character_flags & flags::LADDER != 0) * FLAG_LADDER);
        let account_ref = account_ref_from_key(&hero.account);
        let offer = SeatOffer {
            lease_id,
            lease_epoch,
            game_uid: uid(self.game_uid),
            request_id: self.request_id,
            offer_expires_hub_ms: u64::try_from(lease.expires_at.0 / 1000).unwrap_or_default(),
            account_ref,
            identity_ref,
            account: hero.account.clone(),
            character: hero.name.clone(),
            edition: self.edition,
            mode_flags,
            requires_stash: self.requires_stash,
            ticket_nonce_hash: nonce_hash(&nonce),
        };
        let node_id = &node.node_id;
        let taken = match &limits {
            Limits::Native { .. } => hub.send_seat_offer(node_id, offer, record, CONTROL_TIMEOUT),
            Limits::Classic(grant) => {
                let offer = ClassicSeatOffer {
                    offer,
                    grant: *grant,
                };
                hub.send_classic_offer(node_id, offer, record, CONTROL_TIMEOUT)
            }
        };
        if !matches!(taken, Ok(true)) {
            return Err(DOWN);
        }
        let body = TicketBody {
            hardcore: mode_flags & FLAG_HARDCORE != 0,
            ladder: mode_flags & FLAG_LADDER != 0,
            edition: self.edition,
            issued_ms: hub.hub_unix_ms(),
            ttl_ms: TICKET_TTL_MS,
            nonce,
            lease_id,
            lease_epoch,
            node_id: encode_node_id(&node.node_id).map_err(|_| DOWN)?,
            node_cert_sha256: node.cert_sha256,
            gsid: u32::try_from(node.gsid).map_err(|_| DOWN)?,
            game_uid: uid(self.game_uid),
            request_id: self.request_id,
            account_ref,
            character: encode_character_name(&hero.name).map_err(|_| DOWN)?,
            mod_manifest_sha256: hub.manifest_digest(),
            incarnation: hub.incarnation().map_err(|_| DOWN)?,
            identity_ref,
            dev_menu: matches!(limits, Limits::Native { dev_menu: true }),
        };
        match limits {
            Limits::Native { .. } => hub
                .sign_ticket(self.key_id, &body)
                .map(|ticket| ticket.to_vec()),
            Limits::Classic(grant) => hub
                .sign_seat_ticket(
                    self.key_id,
                    &SeatTicketBody {
                        ticket: body,
                        grant,
                    },
                )
                .map(|ticket| ticket.to_vec()),
        }
        .map_err(|_| DOWN)
    }

    /// Release an offer whose ticket will never be handed out; a node that claimed it meanwhile keeps it (`false`).
    fn cancel(&self, lease_id: u64, lease_epoch: u64) {
        let (Ok(lease_id), Ok(lease_epoch)) = (i64::try_from(lease_id), i64::try_from(lease_epoch))
        else {
            return;
        };
        // A cancel that cannot run leaves the offer to expire at its own deadline.
        let _ = self
            .hub
            .link()
            .with(|l| l.cancel_offer(lease_id, lease_epoch));
    }

    /// The join answer, with the node's endpoint and the ticket that precede it on the lobby stream.
    fn answer(&self, ticket: Vec<u8>, reach: JoinReach) -> Joined {
        let request_id = self.request_id;
        let first_v4 = self.candidates.iter().find_map(|addr| match addr {
            SocketAddr::V4(addr) => Some(*addr.ip()),
            SocketAddr::V6(_) => None,
        });
        let mut endpoint = ms::JoinGameEndpoint::new(
            request_id,
            self.candidates.clone(),
            self.node.cert_sha256,
            reach,
        );
        endpoint.player_hosted =
            self.node.tier == ms::REGION_TIER_COMMUNITY || self.node.endpoint.player_hosted;
        endpoint.ticket = ticket;
        Joined {
            reply: ms::JoinGame {
                request_id,
                game_token: self.local_id,
                unknown: 0,
                game_server_ip: Ipv4::from(first_v4.unwrap_or(Ipv4Addr::UNSPECIFIED)),
                game_hash: 0,
                result: result::OK,
            },
            endpoint: Some(endpoint),
        }
    }
}

/// `D2SR` from the grant's load reply: a Native34 seat `[character revision, image, stash revision, stash image]`,
/// a legacy seat `[character revision, image]` with no stash block.
fn seat_record(lease: &Lease, load: &Reply) -> Option<SeatRecord> {
    let Reply::Array(items) = load else {
        return None;
    };
    let revision = |reply: &Reply| match reply {
        Reply::Bulk(bytes) => std::str::from_utf8(bytes).ok()?.parse::<u64>().ok(),
        Reply::Nil => Some(0),
        _ => None,
    };
    let (version, image, stash) = match (lease.requires_stash, items.as_slice()) {
        (true, [version, image, stamp, data]) => {
            // An account without a stash yet starts one from revision zero.
            let stash = match (stamp, data) {
                (Reply::Bulk(_), Reply::Bulk(data)) => {
                    (revision(stamp)?, sha256(data), data.clone())
                }
                _ => (0, [0; 32], Vec::new()),
            };
            (version, image, Some(stash))
        }
        (false, [version, image]) => (version, image, None),
        _ => return None,
    };
    let Reply::Bulk(image) = image else {
        return None;
    };
    Some(SeatRecord {
        lease_id: uid(lease.lease_id),
        lease_epoch: uid(lease.lease_epoch),
        game_uid: uid(lease.game_uid),
        char_rev: revision(version)?,
        char_sha256: sha256(image),
        char_image: image.clone(),
        stash,
    })
}

/// The lobby as one request sees it: held for the whole call (local backends), or locked per step (link mode).
pub(in crate::realm::gateway) enum Access<'a> {
    Held(&'a mut Games),
    Shared(&'a Mutex<Games>),
}

impl Access<'_> {
    pub(in crate::realm::gateway) fn list(
        &mut self,
        hero: &Selected,
        request: &mc::GameList,
        quic: bool,
    ) -> io::Result<Vec<ms::GameList>> {
        Ok(match self {
            Self::Held(games) => games.list_ex(hero, request, quic),
            Self::Shared(games) => lock_games(games)?.list_ex(hero, request, quic),
        })
    }

    pub(in crate::realm::gateway) fn info(
        &mut self,
        hero: &Selected,
        request: &mc::GameInfo,
        quic: bool,
    ) -> io::Result<ms::GameInfo> {
        Ok(match self {
            Self::Held(games) => games.info_ex(hero, request, quic),
            Self::Shared(games) => lock_games(games)?.info_ex(hero, request, quic),
        })
    }

    pub(in crate::realm::gateway) fn game_region_meta(
        &mut self,
        listed_names: &[&str],
    ) -> io::Result<Vec<ms::GameRegionMeta>> {
        Ok(match self {
            Self::Held(_) => Vec::new(),
            Self::Shared(games) => lock_games(games)?.game_region_meta(listed_names),
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::realm::gateway) fn create(
        &mut self,
        hero: &Selected,
        request: &mc::CreateGame,
        choice: Option<bool>,
        rotw_allowed: bool,
        quic: bool,
    ) -> io::Result<ms::CreateGame> {
        self.create_with_preference(
            hero,
            request,
            choice,
            rotw_allowed,
            quic,
            &CreatePreference::default(),
        )
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::realm::gateway) fn create_with_preference(
        &mut self,
        hero: &Selected,
        request: &mc::CreateGame,
        choice: Option<bool>,
        rotw_allowed: bool,
        quic: bool,
        pref: &CreatePreference,
    ) -> io::Result<ms::CreateGame> {
        let who = &Principal::Unverified;
        self.create_as(who, hero, request, choice, rotw_allowed, quic, pref)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::realm::gateway) fn create_as(
        &mut self,
        who: &Principal,
        hero: &Selected,
        request: &mc::CreateGame,
        choice: Option<bool>,
        rotw_allowed: bool,
        quic: bool,
        pref: &CreatePreference,
    ) -> io::Result<ms::CreateGame> {
        let reply = |result, game_token| ms::CreateGame {
            request_id: request.request_id,
            game_token,
            unknown: 0,
            result,
        };
        let games = match self {
            // Hosts without a link know no 1.14d seat with signed limits.
            Self::Held(_) if who.classic() => return Ok(reply(DOWN, 0)),
            Self::Held(games) => {
                return Ok(games.create_ex(hero, request, choice, rotw_allowed, quic));
            }
            Self::Shared(games) => games,
        };
        let planned =
            lock_games(games)?.create_begin(hero, request, choice, rotw_allowed, pref, who);
        let plan = match planned {
            Ok(plan) => plan,
            Err(code) => return Ok(reply(code, 0)),
        };
        let ran = plan.run();
        let committed = lock_games(games)?.create_commit(&plan, ran);
        Ok(match committed {
            Ok(local_id) => reply(result::OK, local_id),
            Err(code) => reply(code, 0),
        })
    }

    pub(in crate::realm::gateway) fn join(
        &mut self,
        hero: &Selected,
        request: &mc::JoinGame,
        rotw_allowed: bool,
        quic: bool,
        seat: &Seat,
    ) -> io::Result<Joined> {
        let refused = |code| {
            Joined::refused(ms::JoinGame {
                request_id: request.request_id,
                result: code,
                ..Default::default()
            })
        };
        let games = match self {
            Self::Held(_) if seat.principal.classic() => return Ok(refused(DOWN)),
            Self::Held(games) => return Ok(games.join_ex(hero, request, rotw_allowed, quic)),
            Self::Shared(games) => games,
        };
        // A ticket travels in the QUIC lobby's `0xE4`; there is no other way to hand it over.
        if !quic {
            return Ok(refused(DOWN));
        }
        let planned = lock_games(games)?.join_begin(hero, request, rotw_allowed, seat);
        let plan = match planned {
            Ok(plan) => plan,
            Err(code) => return Ok(refused(code)),
        };
        let minted = plan.mint(hero, seat.conn);
        let committed = lock_games(games)?.join_commit(&plan, &minted);
        // A ticket the lobby refuses is never handed out: its offer ends now, not at its expiry.
        if let (Err(_), Ok(offered)) = (&committed, &minted) {
            plan.cancel(offered.lease_id, offered.lease_epoch);
        }
        Ok(committed.unwrap_or_else(refused))
    }
}
