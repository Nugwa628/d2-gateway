//! One gateway owns the in-memory lobby and consumes the realm event list. Backends
//! must have disjoint game ID ranges because membership and close carry no GSID.

#[cfg(test)]
use std::net::SocketAddr;
use std::{
    collections::{BTreeMap, HashSet, btree_map::Entry},
    io,
    net::{IpAddr, Ipv4Addr},
    thread,
    time::{Duration, Instant},
};

use d2_bnet::{
    mcp_client::{self as mc, char_flags as flags, difficulty},
    mcp_server::{self as ms, result},
    wire::{Ipv4, text_bytes},
};
use d2_realm::control::{
    ControlPacket, Dialect, GsControl, GsEndpoint, GsRecord, Strings, decode_gs_control,
    decode_gs_endpoint, decode_gs_record, encode_gs_control, encode_gs_record,
};
use d2_tables::profile::VANILLA_MAX_CHARACTER_LEVEL;
use d2_transport::{JoinReach, TransportPolicy, udp::canonical_ip};

use crate::native::Namespace;
use crate::realm::{CONTROL_POLL, MAX_REALM_SEATS, RealmIdentity, Store, VOUCH_LIFETIME, wire};

mod link;
#[cfg(test)]
mod link_tests;

pub(super) use link::{Access, CreatePreference, Seat};
use link::{LinkGame, LinkState};

const CREATE: u16 = 0x20;
const JOIN: u16 = 0x21;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const DOWN: u32 = result::GAME_SERVERS_DOWN;
type Decision<T> = Result<T, u32>;

/// Supplied by character logon from the authenticated account and its selected save.
/// The MCP game requests have no authority to name the owner, character or mode.
#[derive(Clone)]
pub(super) struct Selected {
    pub account: String,
    pub name: String,
    pub class: u8,
    pub level: u8,
    pub flags: u16,
    pub edition: u8,
    pub max_difficulty: u8,
    pub revision: u64,
    pub terror: Option<[bool; 3]>,
}

impl Selected {
    fn identity(&self) -> RealmIdentity {
        RealmIdentity {
            account: self.account.clone(),
            character: self.name.clone(),
        }
    }

    fn eligible(&self, difficulty: u8, max_level: u8) -> Decision<()> {
        if !wire::valid_identity(self.account.as_bytes(), self.name.as_bytes())
            || !(1..=max_level).contains(&self.level)
            || self.max_difficulty > 2
        {
            return Err(result::CHAR_NOT_FOUND);
        }
        if self.flags & flags::HARDCORE != 0 && self.flags & flags::DEAD != 0 {
            return Err(result::DEAD_HARDCORE);
        }
        if self.max_difficulty < difficulty {
            return Err(if difficulty == 1 {
                result::JOIN_NIGHTMARE
            } else {
                result::JOIN_HELL
            });
        }
        Ok(())
    }
}

struct Member {
    owner: RealmIdentity,
    class: u8,
    level: u8,
}

// A direct vouch can outlive the gateway that requested it. Keep only the
// identity fence in the store. A recovered grant has no trustworthy expiration:
// it may already be attached, even if ENTER has fallen off the event list.
struct Grant {
    gsid: u32,
    id: u16,
    owner: RealmIdentity,
    released: bool,
}

impl Grant {
    fn matches(&self, gsid: u32, id: u16, owner: &RealmIdentity) -> bool {
        self.gsid == gsid && self.id == id && &self.owner == owner
    }

    fn record(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.gsid, self.id, self.owner.account, self.owner.character
        )
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut fields = std::str::from_utf8(bytes).ok()?.split(':');
        let gsid = fields.next()?.parse().ok()?;
        let id = fields.next()?.parse().ok()?;
        let account = fields.next()?;
        let character = fields.next()?;
        if gsid == 0
            || matches!(id, 0 | u16::MAX)
            || !wire::valid_identity(account.as_bytes(), character.as_bytes())
        {
            return None;
        }
        let grant = Self {
            gsid,
            id,
            owner: RealmIdentity {
                account: account.into(),
                character: character.into(),
            },
            released: false,
        };
        (grant.record().as_bytes() == bytes).then_some(grant)
    }
}

struct Game {
    gsid: u32,
    ip: Ipv4Addr,
    settings: mc::CreateGame,
    flags: u16,
    edition: u8,
    difficulty: u8,
    level: u8,
    created: Instant,
    players: u8,
    members: Vec<Member>,
    pending: Vec<(RealmIdentity, Option<Instant>)>,
    last_event: u32,
    // Set on a link-mode game: the node holds it, and its password is a stored digest.
    link: Option<LinkGame>,
}

impl Game {
    fn new(
        gsid: u32,
        ip: Ipv4Addr,
        selected: &Selected,
        settings: &mc::CreateGame,
        difficulty: u8,
    ) -> Self {
        Self {
            gsid,
            ip,
            settings: settings.clone(),
            flags: selected.flags,
            edition: selected.edition,
            difficulty,
            level: selected.level,
            created: Instant::now(),
            players: 0,
            members: Vec::new(),
            pending: Vec::new(),
            last_event: 0,
            link: None,
        }
    }

    fn eligible(&self, selected: &Selected, max_level: u8) -> Decision<()> {
        selected.eligible(self.difficulty, max_level)?;
        let diff = self.flags ^ selected.flags;
        if diff & flags::EXPANSION != 0 {
            return Err(if self.flags & flags::EXPANSION != 0 {
                result::JOIN_CLASSIC_TO_EXPANSION
            } else {
                result::JOIN_EXPANSION_TO_CLASSIC
            });
        }
        if diff & flags::HARDCORE != 0 {
            return Err(result::JOIN_WRONG_TYPE);
        }
        if diff & flags::LADDER != 0 {
            return Err(result::JOIN_LADDER_MISMATCH);
        }
        // Not JOIN_WRONG_TYPE: clients show that one as a Hardcore mismatch.
        if self.edition != selected.edition {
            return Err(result::LOGON_FAILED);
        }
        if self.level.abs_diff(selected.level) > self.settings.level_difference {
            return Err(result::JOIN_LEVEL);
        }
        Ok(())
    }

    /// Seats in play, reserved by a ticket, or still being offered to a joiner without a reservation yet.
    fn held_seats(&self) -> usize {
        let offering = self
            .link
            .as_ref()
            .map_or(0, |link| link.unreserved_attempts(&self.pending));
        usize::from(self.players) + self.pending.len() + offering
    }

    fn full(&self) -> bool {
        self.held_seats() >= usize::from(self.settings.max_players)
    }

    fn visible(&self, selected: &Selected, max_level: u8) -> bool {
        !self.passworded() && self.eligible(selected, max_level).is_ok()
    }

    fn passworded(&self) -> bool {
        match &self.link {
            Some(link) => link.passworded(),
            None => !self.settings.password.is_empty(),
        }
    }

    fn authorize(&self, selected: &Selected, password: &str, max_level: u8) -> Decision<()> {
        let right = match &self.link {
            Some(link) => link.password_matches(password),
            None => password == self.settings.password,
        };
        if !right {
            return Err(result::JOIN_WRONG_PASSWORD);
        }
        self.eligible(selected, max_level)
    }

    fn details(&self) -> ms::GameDetails {
        let mut details = ms::GameDetails {
            uptime: self.created.elapsed().as_secs().min(u64::from(u32::MAX)) as u32,
            level: self.level,
            level_difference: self.settings.level_difference,
            max_players: self.settings.max_players,
            description: self.settings.description.clone(),
            ..Default::default()
        };
        for (index, member) in self.members.iter().enumerate() {
            details.players.push(member.owner.character.clone());
            details.classes[index] = member.class;
            details.levels[index] = member.level;
        }
        details
    }

    fn reserve(&mut self, owner: RealmIdentity, expires: Option<Instant>) {
        self.pending.retain(|(who, _)| *who != owner);
        self.pending.push((owner, expires));
    }

    fn update(&mut self, body: GsControl, max_level: u8) -> bool {
        let GsControl::UpdateGameInfo {
            flag,
            players: Some(players),
            charclass,
            charlevel,
            tail,
            ..
        } = body
        else {
            return false;
        };
        if !tail.terminated || players > u32::from(self.settings.max_players) {
            return false;
        }
        if flag == 0 {
            if !matches!(tail.items.as_slice(), [name] if name.is_empty()) {
                return false;
            }
        } else {
            let [name, account] = tail.items.as_slice() else {
                return false;
            };
            if !matches!(flag, 1..=3)
                || !wire::valid_identity(account, name)
                || !(1..=u32::from(max_level)).contains(&charlevel)
            {
                return false;
            }
            let owner = RealmIdentity {
                character: tail.text(0),
                account: tail.text(1),
            };
            let existing = self.members.iter().position(|member| member.owner == owner);
            if flag == 2 {
                if let Some(index) = existing {
                    self.members.remove(index);
                }
            } else {
                let member = Member {
                    owner: owner.clone(),
                    class: charclass as u8,
                    level: charlevel as u8,
                };
                if let Some(index) = existing {
                    self.members[index] = member;
                } else if self.members.len() < usize::from(self.settings.max_players) {
                    self.members.push(member);
                } else {
                    return false;
                }
            }
            self.pending.retain(|(who, _)| *who != owner);
            if let Some(link) = self.link.as_mut() {
                link.retain_reservations(&self.pending);
            }
        }
        // A population notification normally precedes ENTER/LEAVE. Never add the
        // delta twice, and never count a PRESENT refresh as another player.
        self.players = players as u8;
        if players == 0 {
            self.members.clear();
        }
        true
    }
}

/// A join answer, with the QUIC endpoint that must precede it on a QUIC lobby stream.
pub(super) struct Joined {
    pub reply: ms::JoinGame,
    pub endpoint: Option<ms::JoinGameEndpoint>,
}

impl Joined {
    pub(super) fn refused(reply: ms::JoinGame) -> Self {
        Self {
            reply,
            endpoint: None,
        }
    }
}

/// Loopback and the operator's `--advertise` list are the only addresses a host may publish.
fn address_allowed(advertised: &[IpAddr], ip: IpAddr) -> bool {
    let ip = canonical_ip(ip);
    ip.is_loopback() || advertised.contains(&ip)
}

fn is_local_or_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback() || v4.is_private() || (a == 100 && (b & 0xc0) == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

pub(super) fn is_local_dev_bind(ip: IpAddr) -> bool {
    is_local_or_private(canonical_ip(ip))
}

/// The host's `gs-endpoint` record when it is present, strictly decoded, and every candidate is allowed.
/// A malformed or oversized record counts as absent; only a store failure is an error.
fn load_endpoint(
    store: &mut Store,
    advertised: &[IpAddr],
    gsid: u32,
) -> io::Result<Option<GsEndpoint>> {
    let bytes = match store.gateway_endpoint(gsid) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => return Ok(None),
        Err(error) => return Err(error),
    };
    Ok(decode_gs_endpoint(&bytes).ok().filter(|endpoint| {
        endpoint
            .candidates
            .iter()
            .all(|addr| addr.port() != 0 && address_allowed(advertised, addr.ip()))
    }))
}

pub(super) struct Games {
    namespace: Namespace,
    max_level: u8,
    store: Store,
    port: u16,
    advertised: Vec<IpAddr>,
    allow_local_nodes: bool,
    policy: TransportPolicy,
    games: BTreeMap<u16, Game>,
    grants: BTreeMap<String, Grant>,
    /// Seats that a test puts into a game.
    #[cfg(test)]
    pub(super) seated: Vec<RealmIdentity>,
    loaded: bool,
    link: Option<LinkState>,
}

impl Games {
    #[cfg(test)]
    pub(super) fn new(store_addr: SocketAddr, game_port: u16) -> Self {
        Self::for_namespace(store_addr, game_port, Namespace::Legacy)
    }

    #[cfg(test)]
    pub(super) fn for_namespace(
        store_addr: SocketAddr,
        game_port: u16,
        namespace: Namespace,
    ) -> Self {
        Self::with_store(
            Store::for_namespace(store_addr, namespace),
            game_port,
            namespace,
        )
    }

    pub(super) fn with_store(store: Store, game_port: u16, namespace: Namespace) -> Self {
        Self {
            namespace,
            max_level: VANILLA_MAX_CHARACTER_LEVEL,
            store,
            port: game_port,
            advertised: Vec::new(),
            allow_local_nodes: false,
            policy: TransportPolicy::Tcp,
            games: BTreeMap::new(),
            grants: BTreeMap::new(),
            #[cfg(test)]
            seated: Vec::new(),
            loaded: false,
            link: None,
        }
    }

    pub(super) fn set_max_level(&mut self, max_level: u8) {
        self.max_level = max_level;
    }

    #[cfg(test)]
    pub(super) fn max_level(&self) -> u8 {
        self.max_level
    }

    /// MCP carries only the IP. Publish the backend's loopback or explicitly
    /// configured address, on the shared game port, only after a successful JOIN.
    pub(super) fn allow_advertised(&mut self, ip: IpAddr) {
        let ip = canonical_ip(ip);
        if !self.advertised.contains(&ip) {
            self.advertised.push(ip);
        }
    }

    pub(super) fn set_allow_local_nodes(&mut self, allow: bool) {
        self.allow_local_nodes = allow;
    }

    /// Under quic-only a host is offered only with a valid `gs-endpoint`; otherwise it serves TCP as before.
    pub(super) fn set_policy(&mut self, policy: TransportPolicy) {
        self.policy = policy;
    }

    fn accepts(&self, record: &GsRecord) -> bool {
        let ip = Ipv4Addr::from(record.ip);
        record.game_port != 0
            && (self.policy.require_quic() || record.game_port == self.port)
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && address_allowed(&self.advertised, ip.into())
            && record.maxgame > 0
            && record.live <= record.maxgame
            && record.full <= 1
    }

    fn heartbeat(&mut self, gsid: u32) -> io::Result<Option<GsRecord>> {
        Ok(self
            .store
            .gateway_heartbeat(gsid)?
            .and_then(|bytes| decode_gs_record(&bytes).ok())
            .filter(|record| self.accepts(record)))
    }

    pub(super) fn tick(&mut self) -> io::Result<()> {
        if self.link.is_some() {
            return self.link_tick();
        }
        if !self.loaded {
            let mut grants = BTreeMap::new();
            for record in self.store.gateway_grants()? {
                let grant = Grant::parse(&record)
                    .ok_or_else(|| io::Error::other("invalid gateway grant"))?;
                let key = grant.owner.character.to_ascii_lowercase();
                if grants.insert(key, grant).is_some() {
                    return Err(io::Error::other("duplicate gateway grant"));
                }
            }
            self.grants = grants;
            self.loaded = true;
        }
        // Bound each pass even when the producer keeps filling the trimmed list.
        for _ in 0..=4096 {
            let Some(frame) = self.store.gateway_event()? else {
                return self.refresh();
            };
            self.event(&frame);
        }
        Err(io::Error::other("realm events still pending"))
    }

    fn refresh(&mut self) -> io::Result<()> {
        let mut active = BTreeMap::new();
        let ids = self
            .games
            .values()
            .map(|game| game.gsid)
            .chain(self.grants.values().map(|grant| grant.gsid));
        for gsid in ids {
            if let Entry::Vacant(slot) = active.entry(gsid) {
                // Changing the gateway's advertised address or port does not
                // end an existing direct session on an otherwise live host.
                let record = self
                    .store
                    .gateway_heartbeat(gsid)?
                    .map(|bytes| decode_gs_record(&bytes))
                    .transpose()?
                    .filter(|r| r.live > 0);
                let mut endpoint = record
                    .as_ref()
                    .filter(|r| self.accepts(r))
                    .map(|r| Ipv4Addr::from(r.ip));
                if endpoint.is_some()
                    && self.policy.require_quic()
                    && load_endpoint(&mut self.store, &self.advertised, gsid)?.is_none()
                {
                    endpoint = None;
                }
                slot.insert((record.is_some(), endpoint));
            }
        }
        let now = Instant::now();
        for grant in self.grants.values_mut() {
            let (live, _) = active[&grant.gsid];
            if !live {
                grant.released = true;
            }
        }
        let grants = &mut self.grants;
        self.games.retain(|&id, game| {
            game.pending.retain(|(owner, expires)| {
                if expires.is_none_or(|expires| now < expires) {
                    return true;
                }
                if let Some(grant) = grants.get_mut(&owner.character.to_ascii_lowercase())
                    && grant.matches(game.gsid, id, owner)
                {
                    grant.released = true;
                }
                false
            });
            if let Some(link) = game.link.as_mut() {
                link.retain_reservations(&game.pending);
            }
            let (_, endpoint) = active[&game.gsid];
            endpoint == Some(game.ip)
        });
        self.release_grants()
    }

    fn release_grants(&mut self) -> io::Result<()> {
        // SREM is idempotent. Retry after an interrupted write before
        // permitting the name to be issued again.
        for grant in self.grants.values().filter(|grant| grant.released) {
            self.store.gateway_release(grant.record().as_bytes())?;
        }
        self.grants.retain(|_, grant| !grant.released);
        Ok(())
    }

    // A grant can survive a gateway restart without a corresponding lobby game.
    // Local seats also count independently, including an unanswered JOIN.
    fn owners(&self) -> impl Iterator<Item = &RealmIdentity> {
        let owners = self
            .grants
            .values()
            .map(|grant| &grant.owner)
            .chain(self.games.values().flat_map(|game| {
                game.members
                    .iter()
                    .map(|member| &member.owner)
                    .chain(game.pending.iter().map(|(owner, _)| owner))
                    .chain(game.link.iter().flat_map(LinkGame::attempt_owners))
            }))
            .chain(self.link_creating());
        #[cfg(test)]
        let owners = owners.chain(&self.seated);
        owners
    }

    // Called with the registry still locked after a successful periodic tick.
    // Batch the check instead of draining the event queue once per account.
    pub(super) fn busy_accounts(&self) -> HashSet<String> {
        self.owners()
            .map(|owner| owner.account.to_ascii_lowercase())
            .collect()
    }

    pub(super) fn account_busy(&mut self, account: &str) -> io::Result<bool> {
        self.tick()?;
        Ok(self
            .owners()
            .any(|owner| owner.account.eq_ignore_ascii_case(account)))
    }

    pub(super) fn name_busy(&mut self, name: &str) -> io::Result<bool> {
        self.tick()?;
        Ok(self
            .owners()
            .any(|owner| owner.character.eq_ignore_ascii_case(name)))
    }

    /// A realm event frame about one game: decoded, with a population update's class already checked.
    fn game_event(&self, frame: &[u8]) -> Option<(ControlPacket<GsControl>, u16)> {
        let packet = decode_gs_control(frame, false, Dialect::Realmd).ok()?;
        // Validate membership before either updating a game or retiring a
        // recovered grant. Population-only notifications carry no class.
        let max_class = match self.namespace {
            Namespace::Legacy => mc::class::ASSASSIN,
            Namespace::Native34 => 7,
        };
        let gameid = match &packet.body {
            GsControl::UpdateGameInfo {
                flag,
                charclass,
                charlevel,
                ..
            } if *flag != 0
                && (*charclass > max_class
                    || !(1..=u32::from(self.max_level)).contains(charlevel)) =>
            {
                return None;
            }
            GsControl::UpdateGameInfo { gameid, .. }
            | GsControl::CloseGame {
                reserved: Some(0),
                gameid,
            } => *gameid,
            _ => return None,
        };
        let id = u16::try_from(gameid).ok()?;
        Some((packet, id))
    }

    fn event(&mut self, frame: &[u8]) {
        let Some((packet, id)) = self.game_event(frame) else {
            return;
        };
        let game = self.games.get_mut(&id);
        if packet.seqno <= game.as_ref().map_or(0, |g| g.last_event) {
            return;
        }
        if matches!(packet.body, GsControl::CloseGame { .. }) {
            self.games.remove(&id);
            for grant in self.grants.values_mut().filter(|grant| grant.id == id) {
                grant.released = true;
            }
            return;
        }
        // After a restart the settings and population are unknown. Only an
        // exact LEAVE or a CLOSE can retire a recovered identity from events.
        let leaving = match &packet.body {
            GsControl::UpdateGameInfo {
                flag: 2,
                players: Some(players),
                charlevel,
                tail,
                ..
            } if tail.terminated
                && *players <= MAX_REALM_SEATS as u32
                && (1..=u32::from(self.max_level)).contains(charlevel)
                && tail.items.len() == 2 =>
            {
                self.grants
                    .get_mut(&tail.text(0).to_ascii_lowercase())
                    .filter(|grant| {
                        grant.id == id
                            && grant.owner.character.as_bytes() == tail.items[0].as_slice()
                            && grant.owner.account.as_bytes() == tail.items[1].as_slice()
                    })
            }
            _ => None,
        };
        if let Some(game) = game {
            if !game.update(packet.body, self.max_level) {
                return;
            }
            game.last_event = packet.seqno;
        }
        if let Some(grant) = leaving {
            grant.released = true;
        }
    }

    fn find(&self, name: &str) -> Option<u16> {
        self.games.iter().find_map(|(&id, game)| {
            game.settings
                .game_name
                .eq_ignore_ascii_case(name)
                .then_some(id)
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn create(
        &mut self,
        selected: &Selected,
        request: &mc::CreateGame,
    ) -> ms::CreateGame {
        self.create_with_choice_and_entitlement(selected, request, None, true)
    }

    pub(super) fn create_with_choice_and_entitlement(
        &mut self,
        selected: &Selected,
        request: &mc::CreateGame,
        choice: Option<bool>,
        rotw_allowed: bool,
    ) -> ms::CreateGame {
        self.create_ex(selected, request, choice, rotw_allowed, false)
    }

    /// `quic` creates require a valid `gs-endpoint` even under `TransportPolicy::Dual`.
    pub(super) fn create_ex(
        &mut self,
        selected: &Selected,
        request: &mc::CreateGame,
        choice: Option<bool>,
        rotw_allowed: bool,
        quic: bool,
    ) -> ms::CreateGame {
        let (game_token, result) =
            match self.try_create(selected, request, choice, rotw_allowed, quic) {
                Ok(id) => (id, result::OK),
                Err(error) => (0, error),
            };
        ms::CreateGame {
            request_id: request.request_id,
            game_token,
            unknown: 0,
            result,
        }
    }

    fn try_create(
        &mut self,
        selected: &Selected,
        request: &mc::CreateGame,
        choice: Option<bool>,
        rotw_allowed: bool,
        quic: bool,
    ) -> Decision<u16> {
        let (difficulty, body) = create_request(
            self.namespace,
            selected,
            request,
            choice,
            rotw_allowed,
            self.max_level,
        )?;
        self.tick().map_err(|_| DOWN)?;
        if self.find(&request.game_name).is_some() {
            return Err(result::GAME_EXISTS);
        }
        let owner = selected.identity();
        if self.owners().any(|who| conflicts(who, &owner)) {
            return Err(result::LOGON_FAILED);
        }
        for gsid in self.store.gateway_hosts().map_err(|_| DOWN)? {
            let Some(host) = self.heartbeat(gsid).map_err(|_| DOWN)? else {
                continue;
            };
            if host.full != 0 || host.live >= host.maxgame {
                continue;
            }
            if (quic || self.policy.require_quic())
                && load_endpoint(&mut self.store, &self.advertised, gsid)
                    .map_err(|_| DOWN)?
                    .is_none()
            {
                continue;
            }
            // Retry another host only after a definite capacity refusal. A timed-out
            // CREATE might already have allocated the name and game on this one.
            let (code, id) = self.exchange(gsid, &host, body.clone(), None)?;
            match code {
                0 => {}
                2 => return Err(result::GAME_EXISTS),
                3 => continue,
                _ => return Err(DOWN),
            }
            // Events have no GSID or creation number. A new CREATE cannot
            // adopt an older game's outstanding grants just by reusing its ID.
            if self.grants.values().any(|grant| grant.id == id) {
                return Err(DOWN);
            }
            let Entry::Vacant(slot) = self.games.entry(id) else {
                return Err(DOWN);
            };
            slot.insert(Game::new(
                gsid,
                host.ip.into(),
                selected,
                request,
                difficulty,
            ));
            self.tick().map_err(|_| DOWN)?;
            return self.games.contains_key(&id).then_some(id).ok_or(DOWN);
        }
        Err(DOWN)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn join(&mut self, selected: &Selected, request: &mc::JoinGame) -> ms::JoinGame {
        self.join_with_entitlement(selected, request, true)
    }

    pub(super) fn join_with_entitlement(
        &mut self,
        selected: &Selected,
        request: &mc::JoinGame,
        rotw_allowed: bool,
    ) -> ms::JoinGame {
        self.join_ex(selected, request, rotw_allowed, false).reply
    }

    /// `quic` joins also return the host's validated endpoint as the `0xE4` that precedes the answer.
    pub(super) fn join_ex(
        &mut self,
        selected: &Selected,
        request: &mc::JoinGame,
        rotw_allowed: bool,
        quic: bool,
    ) -> Joined {
        let (game_token, game_server_ip, result, endpoint) =
            match self.try_join(selected, request, rotw_allowed, quic) {
                Ok((id, ip, endpoint)) => (id, Ipv4::from(ip), result::OK, endpoint),
                Err(error) => (0, Ipv4::default(), error, None),
            };
        let endpoint = endpoint.map(|endpoint| {
            let mut message = ms::JoinGameEndpoint::new(
                request.request_id,
                endpoint.candidates,
                endpoint.node_cert_sha256,
                JoinReach::Direct,
            );
            message.player_hosted = endpoint.player_hosted;
            message
        });
        Joined {
            reply: ms::JoinGame {
                request_id: request.request_id,
                game_token,
                unknown: 0,
                game_server_ip,
                game_hash: 0,
                result,
            },
            endpoint,
        }
    }

    fn try_join(
        &mut self,
        selected: &Selected,
        request: &mc::JoinGame,
        rotw_allowed: bool,
        quic: bool,
    ) -> Decision<(u16, Ipv4Addr, Option<GsEndpoint>)> {
        self.tick().map_err(|_| DOWN)?;
        let id = self
            .find(&request.game_name)
            .ok_or(result::JOIN_NO_SUCH_GAME)?;
        let game = &self.games[&id];
        if matches!(self.namespace, Namespace::Native34)
            && !rotw_allowed
            && (selected.edition == d2_save::d2r::game_version::WARLOCK
                || game.edition == d2_save::d2r::game_version::WARLOCK)
        {
            return Err(result::LOGON_FAILED);
        }
        game.authorize(selected, &request.password, self.max_level)?;
        let owner = selected.identity();
        self.check_seat(id, &owner)?;
        let (gsid, ip) = (game.gsid, game.ip);
        let host = self
            .heartbeat(gsid)
            .map_err(|_| DOWN)?
            .filter(|r| r.ip == ip.octets() && r.live > 0)
            .ok_or(DOWN)?;
        // A host without a valid endpoint is not offered to QUIC. Decide before any seat or grant exists.
        let endpoint = if quic {
            let loaded =
                load_endpoint(&mut self.store, &self.advertised, gsid).map_err(|_| DOWN)?;
            Some(loaded.ok_or(DOWN)?)
        } else {
            None
        };
        let key = owner.character.to_ascii_lowercase();
        let fresh = !self.grants.contains_key(&key);
        let grant = fresh.then(|| Grant {
            gsid,
            id,
            owner: owner.clone(),
            released: false,
        });
        // A full host can still vouch for a seat in a game it already owns.
        let (code, _) = match self.exchange(gsid, &host, join_request(id, &owner), grant) {
            Ok(reply) => reply,
            Err(error) => {
                // A lost enqueue acknowledgement leaves the write uncertain until
                // reload. Keep the seat even then: a delayed JOIN may still arrive.
                // An unanswered renewal may also have extended the old deadline.
                if !self.loaded || self.grants.contains_key(&key) {
                    self.games
                        .get_mut(&id)
                        .expect("selected game")
                        .reserve(owner, None);
                }
                return Err(error);
            }
        };
        // A refused retry may have raced attachment of the original grant.
        if code != 0 && fresh {
            self.grants.get_mut(&key).expect("new grant").released = true;
            self.release_grants().map_err(|_| DOWN)?;
        }
        match code {
            0 => {}
            2 => return Err(result::JOIN_GAME_FULL),
            _ => return Err(result::JOIN_NO_SUCH_GAME),
        }
        self.games
            .get_mut(&id)
            .expect("selected game")
            .reserve(owner, Some(Instant::now() + VOUCH_LIFETIME));
        self.tick().map_err(|_| DOWN)?;
        self.games
            .contains_key(&id)
            .then_some((id, ip, endpoint))
            .ok_or(result::JOIN_NO_SUCH_GAME)
    }

    fn check_seat(&self, id: u16, owner: &RealmIdentity) -> Decision<()> {
        let target = &self.games[&id];
        let mut granted = false;
        for grant in self
            .grants
            .values()
            .filter(|grant| conflicts(&grant.owner, owner))
        {
            if grant.released || !grant.matches(target.gsid, id, owner) {
                return Err(result::LOGON_FAILED);
            }
            granted = true;
        }
        let mut refresh = false;
        // A direct game logon names the character but carries no account. A retry
        // may only renew the exact owner's unclaimed grant to the very same game.
        for (&other, game) in &self.games {
            if game
                .members
                .iter()
                .any(|member| conflicts(&member.owner, owner))
            {
                return Err(result::LOGON_FAILED);
            }
            for (who, _) in &game.pending {
                if conflicts(who, owner) {
                    if other != id || who != owner {
                        return Err(result::LOGON_FAILED);
                    }
                    refresh = true;
                }
            }
        }
        // A recovered grant alone may already be attached. A local reservation
        // alone cannot establish that the durable identity fence exists.
        if granted != refresh {
            return Err(result::LOGON_FAILED);
        }
        if !refresh && target.full() {
            return Err(result::JOIN_GAME_FULL);
        }
        Ok(())
    }

    fn exchange(
        &mut self,
        gsid: u32,
        host: &GsRecord,
        body: GsControl,
        grant: Option<Grant>,
    ) -> Decision<(u32, u16)> {
        let (packet_type, expected) = match &body {
            GsControl::CreateGameReq { .. } => (CREATE, None),
            GsControl::JoinGameReq { gameid, .. } => (JOIN, Some(*gameid)),
            _ => return Err(DOWN),
        };
        let seqno = self.store.gateway_sequence().map_err(|_| DOWN)?;
        let frame = encode_gs_control(&ControlPacket {
            packet_type,
            seqno,
            body,
        });
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        match self.store.gateway_request(
            gsid,
            seqno,
            &encode_gs_record(host),
            &frame,
            CONTROL_TIMEOUT,
            grant.as_ref().map(Grant::record).as_deref(),
        ) {
            Ok(true) => {
                if let Some(grant) = grant {
                    self.grants
                        .insert(grant.owner.character.to_ascii_lowercase(), grant);
                }
            }
            Ok(false) => return Err(DOWN),
            Err(_) => {
                // The store may have queued the JOIN before losing the response.
                self.loaded = false;
                return Err(DOWN);
            }
        }
        let reply = loop {
            if Instant::now() >= deadline {
                return Err(DOWN);
            }
            if let Some(frame) = self.store.gateway_reply(seqno).map_err(|_| DOWN)? {
                break decode_reply(&frame, seqno, expected)?;
            }
            thread::sleep(CONTROL_POLL);
        };
        // CREATE is acknowledged just before the first nonempty heartbeat.
        // Both operations recheck liveness and drain CLOSE in tick before returning.
        if packet_type == CREATE && reply.0 == 0 && host.live == 0 {
            while Instant::now() < deadline {
                let current = self.heartbeat(gsid).map_err(|_| DOWN)?.ok_or(DOWN)?;
                if current.ip != host.ip || (current.live == 0 && current.full != 0) {
                    return Err(DOWN);
                }
                if current.live > 0 {
                    break;
                }
                thread::sleep(CONTROL_POLL);
            }
        }
        (Instant::now() < deadline).then_some(reply).ok_or(DOWN)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn list(
        &mut self,
        selected: &Selected,
        request: &mc::GameList,
    ) -> Vec<ms::GameList> {
        self.list_ex(selected, request, false)
    }

    pub(super) fn list_ex(
        &mut self,
        selected: &Selected,
        request: &mc::GameList,
        quic: bool,
    ) -> Vec<ms::GameList> {
        let mut entries = Vec::new();
        if self.tick().is_ok() {
            let search = request.search.to_ascii_lowercase();
            let mut quic_hosts: BTreeMap<u32, bool> = BTreeMap::new();
            let check_endpoint = quic && !self.policy.require_quic();
            let reachable = self.reachable_nodes();
            for (&id, game) in &self.games {
                if Self::offered(game, reachable.as_ref())
                    && game.visible(selected, self.max_level)
                    && !game.full()
                    && request.filter == game.settings.difficulty
                    && game
                        .settings
                        .game_name
                        .to_ascii_lowercase()
                        .contains(&search)
                {
                    if check_endpoint && game.link.is_none() {
                        let ok = *quic_hosts.entry(game.gsid).or_insert_with(|| {
                            load_endpoint(&mut self.store, &self.advertised, game.gsid)
                                .ok()
                                .flatten()
                                .is_some()
                        });
                        if !ok {
                            continue;
                        }
                    }
                    entries.push(ms::GameList {
                        request_id: request.request_id,
                        index: id.into(),
                        players: game.players,
                        status: id.into(),
                        game_name: Some(game.settings.game_name.clone()),
                        description: Some(game.settings.description.clone()),
                    });
                }
            }
        }
        entries.push(ms::GameList {
            request_id: request.request_id,
            status: ms::GAME_LIST_END,
            ..Default::default()
        });
        entries
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn info(&mut self, selected: &Selected, request: &mc::GameInfo) -> ms::GameInfo {
        self.info_ex(selected, request, false)
    }

    pub(super) fn info_ex(
        &mut self,
        selected: &Selected,
        request: &mc::GameInfo,
        quic: bool,
    ) -> ms::GameInfo {
        if self.tick().is_ok()
            && let Some(id) = self.find(&request.game_name)
            && Self::offered(&self.games[&id], self.reachable_nodes().as_ref())
            && self.games[&id].visible(selected, self.max_level)
            && (!quic
                || self.policy.require_quic()
                || load_endpoint(&mut self.store, &self.advertised, self.games[&id].gsid)
                    .ok()
                    .flatten()
                    .is_some())
        {
            ms::GameInfo {
                request_id: request.request_id,
                status: id.into(),
                details: Some(self.games[&id].details()),
                padding: Vec::new(),
            }
        } else {
            ms::GameInfo {
                request_id: request.request_id,
                status: ms::GAME_INFO_NONE,
                details: None,
                padding: vec![0; 8],
            }
        }
    }
}

fn conflicts(a: &RealmIdentity, b: &RealmIdentity) -> bool {
    a.account.eq_ignore_ascii_case(&b.account) || a.character.eq_ignore_ascii_case(&b.character)
}

fn create_request(
    namespace: Namespace,
    selected: &Selected,
    request: &mc::CreateGame,
    choice: Option<bool>,
    rotw_allowed: bool,
    max_level: u8,
) -> Decision<(u8, GsControl)> {
    use d2_save::d2r::game_version;
    let difficulty = match request.difficulty {
        difficulty::NORMAL => 0,
        difficulty::NIGHTMARE => 1,
        difficulty::HELL => 2,
        _ => return Err(result::GAME_INVALID_NAME),
    };
    selected.eligible(difficulty, max_level)?;
    if choice.is_some() && !matches!(namespace, Namespace::Native34) {
        return Err(result::LOGON_FAILED);
    }
    if choice == Some(true)
        && !selected
            .terror
            .is_some_and(|banks| banks[usize::from(difficulty)])
    {
        return Err(result::LOGON_FAILED);
    }
    let password =
        text_bytes(&request.password, "password").map_err(|_| result::GAME_INVALID_NAME)?;
    let description =
        text_bytes(&request.description, "description").map_err(|_| result::GAME_INVALID_NAME)?;
    let name = request.game_name.as_bytes();
    if !(1..=15).contains(&name.len())
        || !name.iter().all(|b| (0x20..=0x7e).contains(b))
        || password.len() > 16
        || description.len() > 32
        || !(1..=MAX_REALM_SEATS).contains(&usize::from(request.max_players))
    {
        return Err(result::GAME_INVALID_NAME);
    }
    let mut items = vec![name.to_vec(), password, description];
    if matches!(namespace, Namespace::Native34) {
        let expansion = selected.flags & flags::EXPANSION != 0;
        let edition = match selected.edition {
            game_version::CLASSIC if !expansion => game_version::CLASSIC,
            game_version::EXPANSION if expansion => game_version::EXPANSION,
            game_version::WARLOCK if expansion => {
                if !rotw_allowed {
                    return Err(result::LOGON_FAILED);
                }
                game_version::WARLOCK
            }
            _ => return Err(result::LOGON_FAILED),
        };
        let tz = if expansion && choice == Some(true) {
            b"1"
        } else {
            b"0"
        };
        let edition_str: &[u8] = match edition {
            game_version::CLASSIC => b"1",
            game_version::EXPANSION => b"2",
            _ => b"3",
        };
        // Founder fields and edition come from the refreshed selection. Ordinary MCP defaults TZ off.
        items.extend([
            selected.name.as_bytes().to_vec(),
            selected.account.as_bytes().to_vec(),
            tz.to_vec(),
            edition_str.to_vec(),
        ]);
    }
    let enabled = |flag: u16| u8::from(selected.flags & flag != 0);
    Ok((
        difficulty,
        GsControl::CreateGameReq {
            ladder: enabled(flags::LADDER),
            expansion: enabled(flags::EXPANSION),
            difficulty,
            hardcore: enabled(flags::HARDCORE),
            tail: Strings {
                items,
                terminated: true,
            },
        },
    ))
}

fn join_request(id: u16, owner: &RealmIdentity) -> GsControl {
    GsControl::JoinGameReq {
        gameid: id.into(),
        token: id.into(),
        tail: Strings {
            items: vec![
                owner.character.as_bytes().to_vec(),
                owner.account.as_bytes().to_vec(),
                Vec::new(),
            ],
            terminated: true,
        },
    }
}

fn decode_reply(frame: &[u8], seq: u32, expected: Option<u32>) -> Decision<(u32, u16)> {
    let packet = decode_gs_control(frame, false, Dialect::Realmd).map_err(|_| DOWN)?;
    let GsControl::GameReply { result, gameid } = packet.body else {
        return Err(DOWN);
    };
    let id = u16::try_from(gameid).map_err(|_| DOWN)?;
    let correlated = match expected {
        Some(wanted) => packet.packet_type == JOIN && wanted == gameid,
        None => packet.packet_type == CREATE && (result == 0 || id == 0),
    };
    if !correlated || packet.seqno != seq || (result == 0 && matches!(id, 0 | u16::MAX)) {
        return Err(DOWN);
    }
    Ok((result, id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::wire::{DecodedRequest, Membership, RequestKind};

    fn selected() -> Selected {
        Selected {
            account: "Example".into(),
            name: "Hero".into(),
            class: 1,
            flags: flags::EXPANSION | flags::LADDER,
            edition: d2_save::d2r::game_version::WARLOCK,
            level: 48,
            max_difficulty: 1,
            revision: 12,
            terror: None,
        }
    }

    fn create() -> mc::CreateGame {
        mc::CreateGame {
            request_id: 7,
            game_name: "Round".into(),
            password: String::new(),
            description: "Café".into(),
            max_players: 1,
            level_difference: 5,
            difficulty: difficulty::NIGHTMARE,
            unknown: 1,
        }
    }

    fn host() -> GsRecord {
        GsRecord {
            ip: Ipv4Addr::LOCALHOST.octets(),
            game_port: 59873,
            maxgame: 1,
            live: 0,
            full: 0,
            labels: Vec::new(),
        }
    }

    #[test]
    fn create_checks_mode_difficulty_and_wire_limits() {
        let mut hero = selected();
        let mut request = create();
        let (_, body) = create_request(
            Namespace::Legacy,
            &hero,
            &request,
            None,
            true,
            VANILLA_MAX_CHARACTER_LEVEL,
        )
        .unwrap();
        let bytes = encode_gs_control(&ControlPacket {
            packet_type: CREATE,
            seqno: 42,
            body,
        });
        let DecodedRequest::Request(request_packet) = wire::decode_request(&bytes).unwrap() else {
            panic!()
        };
        let RequestKind::Create(game) = request_packet.kind else {
            panic!()
        };
        assert!(game.expansion && game.ladder && !game.hardcore);
        assert_eq!(game.difficulty, 1);
        assert_eq!(game.description, b"Caf\xe9");
        hero.flags |= flags::DEAD;
        assert!(
            create_request(
                Namespace::Legacy,
                &hero,
                &request,
                None,
                true,
                VANILLA_MAX_CHARACTER_LEVEL,
            )
            .is_ok()
        );
        hero.flags |= flags::HARDCORE;
        assert_eq!(
            create_request(
                Namespace::Legacy,
                &hero,
                &request,
                None,
                true,
                VANILLA_MAX_CHARACTER_LEVEL,
            ),
            Err(result::DEAD_HARDCORE)
        );
        request.difficulty = difficulty::HELL;
        assert_eq!(
            create_request(
                Namespace::Legacy,
                &selected(),
                &request,
                None,
                true,
                VANILLA_MAX_CHARACTER_LEVEL,
            ),
            Err(result::JOIN_HELL)
        );
        request.difficulty = 0x3000;
        assert!(
            create_request(
                Namespace::Legacy,
                &selected(),
                &request,
                None,
                true,
                VANILLA_MAX_CHARACTER_LEVEL,
            )
            .is_err()
        );
        request = create();
        request.max_players = 9;
        assert!(
            create_request(
                Namespace::Legacy,
                &selected(),
                &request,
                None,
                true,
                VANILLA_MAX_CHARACTER_LEVEL,
            )
            .is_err()
        );
        request.max_players = 1;
        request.password = "a".repeat(17);
        assert!(
            create_request(
                Namespace::Legacy,
                &selected(),
                &request,
                None,
                true,
                VANILLA_MAX_CHARACTER_LEVEL,
            )
            .is_err()
        );
        request.password.clear();
        request.game_name = "bad\0name".into();
        assert!(
            create_request(
                Namespace::Legacy,
                &selected(),
                &request,
                None,
                true,
                VANILLA_MAX_CHARACTER_LEVEL,
            )
            .is_err()
        );
    }

    #[test]
    fn only_native_create_appends_the_selected_owner_zone_and_edition() {
        let mut hero = selected();
        let mut request = create();
        request.password = "Secret".into();
        let mut expected = vec![b"Round".to_vec(), b"Secret".to_vec(), b"Caf\xe9".to_vec()];
        for namespace in [Namespace::Legacy, Namespace::Native34] {
            let (_, body) = create_request(
                namespace,
                &hero,
                &request,
                None,
                true,
                VANILLA_MAX_CHARACTER_LEVEL,
            )
            .unwrap();
            let frame = encode_gs_control(&ControlPacket {
                packet_type: CREATE,
                seqno: 42,
                body,
            });
            let packet = decode_gs_control(&frame, true, Dialect::Realmd).unwrap();
            let GsControl::CreateGameReq {
                expansion, tail, ..
            } = packet.body
            else {
                panic!("expected create request");
            };
            assert_eq!(expansion, 1);
            assert!(tail.terminated);
            if matches!(namespace, Namespace::Native34) {
                expected.extend([
                    b"Hero".to_vec(),
                    b"Example".to_vec(),
                    b"0".to_vec(),
                    b"3".to_vec(),
                ]);
            }
            assert_eq!(tail.items, expected);
        }
        // Without ROTW_DLC, RotW (edition 3) game creation is refused, while Classic (1)
        // and Expansion (2) remain allowed on the native realm.
        assert_eq!(
            create_request(
                Namespace::Native34,
                &hero,
                &request,
                None,
                false,
                VANILLA_MAX_CHARACTER_LEVEL,
            ),
            Err(result::LOGON_FAILED)
        );
        hero.edition = d2_save::d2r::game_version::EXPANSION;
        let (_, body) = create_request(
            Namespace::Native34,
            &hero,
            &request,
            None,
            false,
            VANILLA_MAX_CHARACTER_LEVEL,
        )
        .unwrap();
        let GsControl::CreateGameReq { tail, .. } = body else {
            panic!()
        };
        assert_eq!(tail.items.last().map(Vec::as_slice), Some(b"2".as_slice()));

        hero.flags &= !flags::EXPANSION;
        hero.edition = d2_save::d2r::game_version::CLASSIC;
        assert!(
            create_request(
                Namespace::Legacy,
                &hero,
                &request,
                None,
                true,
                VANILLA_MAX_CHARACTER_LEVEL,
            )
            .is_ok()
        );
        let (_, body) = create_request(
            Namespace::Native34,
            &hero,
            &request,
            None,
            false,
            VANILLA_MAX_CHARACTER_LEVEL,
        )
        .unwrap();
        let GsControl::CreateGameReq {
            expansion, tail, ..
        } = body
        else {
            panic!()
        };
        assert_eq!(expansion, 0);
        assert_eq!(tail.items.last().map(Vec::as_slice), Some(b"1".as_slice()));
    }

    #[test]
    fn terror_create_checks_namespace_bank_and_founder_before_exchange() {
        let mut hero = selected();
        let mut request = create();
        for choice in [Some(false), Some(true)] {
            assert!(
                create_request(
                    Namespace::Legacy,
                    &hero,
                    &request,
                    choice,
                    true,
                    VANILLA_MAX_CHARACTER_LEVEL,
                )
                .is_err()
            );
        }
        let native = |hero: &Selected, request: &mc::CreateGame, choice| {
            create_request(
                Namespace::Native34,
                hero,
                request,
                choice,
                true,
                VANILLA_MAX_CHARACTER_LEVEL,
            )
        };
        assert!(native(&hero, &request, Some(true)).is_err());
        hero.terror = Some([true, false, true]);
        assert!(native(&hero, &request, Some(true)).is_err());
        request.difficulty = difficulty::HELL;
        assert_eq!(native(&hero, &request, Some(true)), Err(result::JOIN_HELL));
        request.difficulty = 0x3000;
        assert!(native(&hero, &request, Some(true)).is_err());
        hero.max_difficulty = 2;
        for (index, difficulty) in [difficulty::NORMAL, difficulty::NIGHTMARE, difficulty::HELL]
            .into_iter()
            .enumerate()
        {
            request.difficulty = difficulty;
            let mut banks = [false; 3];
            banks[index] = true;
            hero.terror = Some(banks);
            for (choice, expected) in [(None, b"0"), (Some(false), b"0"), (Some(true), b"1")] {
                let (d, body) = native(&hero, &request, choice).unwrap();
                assert_eq!(usize::from(d), index);
                let frame = encode_gs_control(&ControlPacket {
                    packet_type: CREATE,
                    seqno: 42,
                    body,
                });
                let packet = decode_gs_control(&frame, true, Dialect::Realmd).unwrap();
                let GsControl::CreateGameReq { tail, .. } = packet.body else {
                    panic!()
                };
                assert!(tail.terminated);
                assert_eq!(
                    &tail.items[3..],
                    &[
                        b"Hero".to_vec(),
                        b"Example".to_vec(),
                        expected.to_vec(),
                        b"3".to_vec()
                    ]
                );
            }
        }
    }

    #[test]
    fn class_seven_membership_and_recovered_leaves_are_native_only() {
        let hero = selected();
        for (namespace, admitted) in [(Namespace::Legacy, false), (Namespace::Native34, true)] {
            let mut games = Games::for_namespace(([127, 0, 0, 1], 0).into(), 4000, namespace);
            games
                .games
                .insert(12, Game::new(1, Ipv4Addr::LOCALHOST, &hero, &create(), 1));
            let update = |seq, kind, players, class| {
                wire::encode_game_info(seq, 12, kind, players, &hero.name, &hero.account, 48, class)
            };
            games.event(&update(1, Membership::Enter, 1, 8));
            assert!(games.games[&12].members.is_empty());
            games.event(&update(2, Membership::Enter, 1, 7));
            assert_eq!(games.games[&12].members.len(), usize::from(admitted));
            if admitted {
                assert_eq!(games.games[&12].details().classes[0], 7);
            }
            games.games.clear();
            games
                .grants
                .insert("hero".into(), Grant::parse(b"1:12:Example:Hero").unwrap());
            games.event(&update(3, Membership::Leave, 0, 8));
            assert!(!games.grants["hero"].released);
            games.event(&update(4, Membership::Leave, 0, 7));
            assert_eq!(games.grants["hero"].released, admitted);
        }
    }

    #[test]
    fn private_games_check_the_password_and_selected_save_before_join() {
        let mut settings = create();
        settings.password = "RoundPass".into();
        let game = Game::new(1, Ipv4Addr::LOCALHOST, &selected(), &settings, 1);
        let mut other = selected();
        assert!(!game.visible(&other, VANILLA_MAX_CHARACTER_LEVEL));
        assert_eq!(
            game.authorize(&other, "roundpass", VANILLA_MAX_CHARACTER_LEVEL),
            Err(result::JOIN_WRONG_PASSWORD)
        );
        assert_eq!(
            game.authorize(&other, "RoundPass", VANILLA_MAX_CHARACTER_LEVEL),
            Ok(())
        );
        for (toggle, failure) in [
            (flags::LADDER, result::JOIN_LADDER_MISMATCH),
            (flags::HARDCORE, result::JOIN_WRONG_TYPE),
            (flags::EXPANSION, result::JOIN_CLASSIC_TO_EXPANSION),
        ] {
            other.flags = selected().flags ^ toggle;
            assert_eq!(
                game.authorize(&other, "RoundPass", VANILLA_MAX_CHARACTER_LEVEL),
                Err(failure)
            );
        }
        other = selected();
        other.max_difficulty = 0;
        assert_eq!(
            game.eligible(&other, VANILLA_MAX_CHARACTER_LEVEL),
            Err(result::JOIN_NIGHTMARE)
        );
        other.max_difficulty = 1;
        other.level += 5;
        assert!(game.eligible(&other, VANILLA_MAX_CHARACTER_LEVEL).is_ok());
        other.level += 1;
        assert_eq!(
            game.eligible(&other, VANILLA_MAX_CHARACTER_LEVEL),
            Err(result::JOIN_LEVEL)
        );
    }

    #[test]
    fn an_edition_mismatch_is_not_reported_as_a_hardcore_mismatch() {
        use d2_save::d2r::game_version::{CLASSIC, EXPANSION, WARLOCK};
        let max = VANILLA_MAX_CHARACTER_LEVEL;
        let hero = |edition, flags| Selected {
            edition,
            flags,
            ..selected()
        };
        let game = |host: &Selected| Game::new(1, Ipv4Addr::LOCALHOST, host, &create(), 1);
        let base = flags::EXPANSION | flags::LADDER;
        for (host, joiner) in [(WARLOCK, EXPANSION), (EXPANSION, WARLOCK)] {
            let game = game(&hero(host, base));
            let same = hero(host, base);
            assert_eq!(game.eligible(&same, max), Ok(()));
            assert!(game.visible(&same, max));
            let other = hero(joiner, base);
            assert_eq!(game.eligible(&other, max), Err(result::LOGON_FAILED));
            assert_eq!(game.authorize(&other, "", max), Err(result::LOGON_FAILED));
            assert!(!game.visible(&other, max));
            for edition in [host, joiner] {
                assert_eq!(
                    game.eligible(&hero(edition, base ^ flags::HARDCORE), max),
                    Err(result::JOIN_WRONG_TYPE)
                );
                assert_eq!(
                    game.eligible(&hero(edition, base ^ flags::LADDER), max),
                    Err(result::JOIN_LADDER_MISMATCH)
                );
            }
        }
        for edition in [EXPANSION, WARLOCK] {
            let classic = hero(CLASSIC, base ^ flags::EXPANSION);
            let expansion = hero(edition, base);
            assert_eq!(
                game(&expansion).eligible(&classic, max),
                Err(result::JOIN_CLASSIC_TO_EXPANSION)
            );
            assert_eq!(
                game(&classic).eligible(&expansion, max),
                Err(result::JOIN_EXPANSION_TO_CLASSIC)
            );
        }
    }

    #[test]
    fn replies_must_match_direction_sequence_kind_and_backend_id() {
        let reply = |packet_type, gameid| {
            encode_gs_control(&ControlPacket {
                packet_type,
                seqno: 17,
                body: GsControl::GameReply { result: 0, gameid },
            })
        };
        let join = reply(JOIN, 33);
        assert_eq!(decode_reply(&join, 17, Some(33)), Ok((0, 33)));
        assert!(decode_reply(&join, 17, Some(34)).is_err());
        assert!(decode_reply(&join, 18, Some(33)).is_err());
        assert!(decode_reply(&join, 17, None).is_err());
        assert!(decode_reply(&join[1..], 17, Some(33)).is_err());
        for id in [0, 65535, 65536] {
            assert!(decode_reply(&reply(CREATE, id), 17, None).is_err());
        }
        assert_eq!(decode_reply(&reply(CREATE, 33), 17, None), Ok((0, 33)));
    }

    #[test]
    fn presence_updates_the_reported_level_and_leave_removes_the_member() {
        let mut games = Games::new("127.0.0.1:1".parse().unwrap(), host().game_port);
        let hero = selected();
        let id = 13;
        games
            .games
            .insert(id, Game::new(1, Ipv4Addr::LOCALHOST, &hero, &create(), 1));
        let member = |seq, kind, players, level| {
            wire::encode_game_info(seq, id, kind, players, &hero.name, &hero.account, level, 1)
        };
        games.event(&member(1, Membership::Enter, 1, u32::from(hero.level)));
        games.event(&member(2, Membership::Present, 1, 0));
        assert_eq!(games.games[&id].details().levels[0], 48);
        games.event(&member(3, Membership::Present, 1, 49));
        let details = games.games[&id].details();
        assert_eq!(details.players, ["Hero"]);
        assert_eq!((details.classes[0], details.levels[0]), (1, 49));
        games.event(&member(4, Membership::Leave, 0, 100));
        assert_eq!(games.games[&id].details().players, ["Hero"]);
        games.event(&member(5, Membership::Leave, 0, 50));
        assert!(games.games[&id].details().players.is_empty());
    }

    #[test]
    fn extended_max_level_admits_create_join_membership_and_recovered_leaves() {
        use crate::realm::gateway::characters::max_level_for_save_version;
        use d2_save::d2r::{DEFAULT_VERSION, EXTENDED_VERSION};
        use d2_tables::profile::{EXTENDED_MAX_CHARACTER_LEVEL, VANILLA_MAX_CHARACTER_LEVEL};

        let vanilla = max_level_for_save_version(DEFAULT_VERSION);
        let extended = max_level_for_save_version(EXTENDED_VERSION);
        assert_eq!(
            (vanilla, extended),
            (VANILLA_MAX_CHARACTER_LEVEL, EXTENDED_MAX_CHARACTER_LEVEL)
        );

        let mut creator = selected();
        creator.level = 120;
        let mut settings = create();
        settings.max_players = 2;
        settings.level_difference = 60;

        assert_eq!(
            create_request(Namespace::Native34, &creator, &settings, None, true, vanilla),
            Err(result::CHAR_NOT_FOUND)
        );
        assert!(
            create_request(Namespace::Native34, &creator, &settings, None, true, extended).is_ok()
        );
        let mut over_cap = creator.clone();
        over_cap.level = extended + 1;
        assert_eq!(
            create_request(Namespace::Native34, &over_cap, &settings, None, true, extended),
            Err(result::CHAR_NOT_FOUND)
        );

        let game = Game::new(1, Ipv4Addr::LOCALHOST, &creator, &settings, 1);
        let mut joiner = selected();
        joiner.account = "Guest".into();
        joiner.name = "Sidekick".into();
        joiner.level = 60;
        assert!(game.visible(&creator, extended));
        assert!(!game.visible(&creator, vanilla));
        assert!(game.eligible(&joiner, extended).is_ok());
        joiner.level = 59;
        assert_eq!(game.eligible(&joiner, extended), Err(result::JOIN_LEVEL));

        let mut games =
            Games::for_namespace("127.0.0.1:1".parse().unwrap(), host().game_port, Namespace::Native34);
        games.set_max_level(extended);
        let id = 14;
        games.games.insert(id, game);
        games
            .grants
            .insert("hero".into(), Grant::parse(b"1:14:Example:Hero").unwrap());
        let event = |seq, kind, players, level| {
            wire::encode_game_info(seq, id, kind, players, &creator.name, &creator.account, level, 1)
        };
        games.event(&event(1, Membership::Enter, 1, 120));
        let details = games.games[&id].details();
        assert_eq!(details.players, ["Hero"]);
        assert_eq!((details.level, details.levels[0]), (120, 120));
        games.event(&event(2, Membership::Present, 1, u32::from(extended) + 1));
        assert_eq!(games.games[&id].details().levels[0], 120);
        games.event(&event(3, Membership::Present, 1, u32::from(extended)));
        assert_eq!(games.games[&id].details().levels[0], extended);
        games.event(&event(4, Membership::Leave, 0, u32::from(extended) + 1));
        assert_eq!(games.games[&id].details().players, ["Hero"]);
        assert!(!games.grants["hero"].released);
        games.event(&event(5, Membership::Leave, 0, 120));
        assert!(games.games[&id].details().players.is_empty());
        assert!(games.grants["hero"].released);

        // Recovered grant without an in-memory game also retires on level 120 LEAVE.
        games.games.clear();
        games
            .grants
            .insert("hero".into(), Grant::parse(b"1:14:Example:Hero").unwrap());
        games.event(&event(6, Membership::Leave, 0, u32::from(extended) + 1));
        assert!(!games.grants["hero"].released);
        games.event(&event(7, Membership::Leave, 0, 120));
        assert!(games.grants["hero"].released);
    }

    #[test]
    fn recovered_grants_preserve_exact_identity_and_do_not_create_games() {
        let mut games = Games::new("127.0.0.1:1".parse().unwrap(), host().game_port);
        for invalid in [
            "0:12:Example:Hero",
            "1:65535:Example:Hero",
            "1:012:Example:Hero",
            "1:12:Example:Hero:Other",
            "1:12:Example:Bad/Name",
        ] {
            assert!(Grant::parse(invalid.as_bytes()).is_none());
        }
        let grant = Grant::parse(b"1:12:Example:Hero").unwrap();
        games.grants.insert("hero".into(), grant);
        let owner = selected().identity();
        let leave = |id, account| {
            wire::encode_game_info(17, id, Membership::Leave, 0, "Hero", account, 48, 1)
        };
        games.event(&leave(12, "Other"));
        games.event(&leave(13, "Example"));
        assert!(!games.grants["hero"].released);
        assert!(games.games.is_empty());
        games.games.insert(
            13,
            Game::new(1, Ipv4Addr::LOCALHOST, &selected(), &create(), 1),
        );
        assert_eq!(games.check_seat(13, &owner), Err(result::LOGON_FAILED));
        let mut other = owner.clone();
        other.account = "Other".into();
        other.character.make_ascii_lowercase();
        assert_eq!(games.check_seat(13, &other), Err(result::LOGON_FAILED));
        other.account = "EXAMPLE".into();
        other.character = "Next".into();
        assert_eq!(games.check_seat(13, &other), Err(result::LOGON_FAILED));
        games.event(&leave(12, "Example"));
        assert!(games.grants["hero"].released);
    }

    #[test]
    fn local_pending_and_active_seats_block_both_identities_without_a_grant() -> io::Result<()> {
        let store = crate::native::test_service();
        let mut backend = Store::new(store.address());
        let mut record = host();
        record.maxgame = 2;
        record.live = 2;
        backend.put_heartbeat(1, &encode_gs_record(&record))?;
        let mut games = Games::new(store.address(), record.game_port);
        let hero = selected();
        for (id, name) in [(12, "First"), (13, "Second")] {
            let mut settings = create();
            settings.game_name = name.into();
            games
                .games
                .insert(id, Game::new(1, Ipv4Addr::LOCALHOST, &hero, &settings, 1));
        }
        let check_blocked = |games: &mut Games| -> io::Result<()> {
            assert!(games.account_busy("eXample")?);
            assert_eq!(games.busy_accounts(), HashSet::from(["example".into()]));
            assert!(games.name_busy("HERO")?);
            assert!(!games.account_busy("Other")?);
            assert!(games.grants.is_empty());
            for (account, name) in [("EXAMPLE", "Next"), ("Other", "hero")] {
                let mut other = hero.clone();
                other.account = account.into();
                other.name = name.into();
                assert_eq!(games.create(&other, &create()).result, result::LOGON_FAILED);
                for name in ["First", "Second"] {
                    let join = mc::JoinGame {
                        game_name: name.into(),
                        ..Default::default()
                    };
                    assert_eq!(games.join(&other, &join).result, result::LOGON_FAILED);
                }
            }
            Ok(())
        };
        // Model a lost enqueue acknowledgement followed by an empty grant reload.
        games
            .games
            .get_mut(&12)
            .unwrap()
            .reserve(hero.identity(), None);
        check_blocked(&mut games)?;
        assert_eq!(
            games.check_seat(12, &hero.identity()),
            Err(result::LOGON_FAILED)
        );
        let member = |seq, kind, players| {
            wire::encode_game_info(seq, 12, kind, players, "Hero", "Example", 48, 1)
        };
        backend.push_events(&[&member(1, Membership::Enter, 1)])?;
        check_blocked(&mut games)?;
        assert!(games.games[&12].pending.is_empty());
        backend.push_events(&[&member(2, Membership::Leave, 0)])?;
        assert!(!games.account_busy("EXAMPLE")?);
        assert!(games.busy_accounts().is_empty());
        assert!(!games.name_busy("hero")?);
        assert_eq!(games.check_seat(13, &hero.identity()), Ok(()));
        Ok(())
    }

    #[test]
    fn local_recovered_join_fences_account_and_character_until_close() -> io::Result<()> {
        let store = crate::native::test_service();
        let mut backend = Store::new(store.address());
        let mut record = host();
        record.live = 1;
        let heartbeat = encode_gs_record(&record);
        backend.put_heartbeat(1, &heartbeat)?;
        let hero = selected();
        let seqno = backend.gateway_sequence()?;
        let frame = encode_gs_control(&ControlPacket {
            packet_type: JOIN,
            seqno,
            body: join_request(12, &hero.identity()),
        });
        assert!(backend.gateway_request(
            1,
            seqno,
            &heartbeat,
            &frame,
            CONTROL_TIMEOUT,
            Some("1:12:Example:Hero")
        )?);
        assert_eq!(backend.pop_request(1)?, Some(frame));
        // The gateway exited before seeing a reply. No local seat survived.
        let mut games = Games::new(store.address(), record.game_port);
        assert!(games.account_busy("EXAMPLE")?);
        assert!(games.name_busy("hero")?);
        assert!(games.games.is_empty());
        let mut other = hero.clone();
        other.name = "Next".into();
        other.account.make_ascii_lowercase();
        assert_eq!(games.create(&other, &create()).result, result::LOGON_FAILED);
        // Expiring a stale reservation in a different game cannot release this grant.
        let mut game = Game::new(1, Ipv4Addr::LOCALHOST, &hero, &create(), 1);
        game.reserve(hero.identity(), Some(Instant::now()));
        games.games.insert(13, game);
        assert!(games.account_busy("example")?);
        assert!(games.games[&13].pending.is_empty());
        assert_eq!(
            games.check_seat(13, &other.identity()),
            Err(result::LOGON_FAILED)
        );
        backend.push_events(&[&wire::encode_close_game(1, 12)])?;
        assert!(!games.account_busy("example")?);
        assert!(!games.name_busy("HERO")?);
        assert_eq!(games.check_seat(13, &other.identity()), Ok(()));
        assert!(backend.gateway_grants()?.is_empty());
        Ok(())
    }

    #[test]
    fn only_publish_an_operator_selected_direct_endpoint() {
        let mut host = host();
        let mut games = Games::new("127.0.0.1:1".parse().unwrap(), host.game_port);
        assert!(games.accepts(&host));
        host.ip = [192, 0, 2, 1];
        assert!(!games.accepts(&host));
        games.allow_advertised(host.ip.into());
        assert!(games.accepts(&host));
        host.game_port += 1;
        assert!(!games.accepts(&host));
        host.game_port -= 1;
        host.live = 2;
        assert!(!games.accepts(&host));
    }

    #[test]
    fn gateway_tracks_direct_grants_population_and_close() {
        let service = crate::native::test_service();
        let addr = service.address();
        check_gateway_tracks_direct_grants_population_and_close(addr)
    }

    fn check_gateway_tracks_direct_grants_population_and_close(addr: SocketAddr) {
        let gsid = 0x1a_2b;
        let id = 733;
        let mut record = host();
        let mut backend = Store::new(addr);
        backend
            .put_heartbeat(gsid, &encode_gs_record(&record))
            .unwrap();
        let mut games = Games::new(addr, record.game_port);
        let hero = selected();
        let worker = thread::spawn(move || {
            for create in [true, false, false] {
                let deadline = Instant::now() + CONTROL_TIMEOUT + CONTROL_TIMEOUT;
                let frame = loop {
                    if let Some(frame) = backend.pop_request(gsid).unwrap() {
                        break frame;
                    }
                    assert!(Instant::now() < deadline);
                    thread::sleep(CONTROL_POLL);
                };
                let DecodedRequest::Request(req) = wire::decode_request(&frame).unwrap() else {
                    panic!()
                };
                match &req.kind {
                    RequestKind::Create(game) => {
                        assert!(create);
                        assert_eq!(game.game_name, "Round");
                    }
                    RequestKind::Join(join) => {
                        assert!(!create);
                        assert_eq!((join.game_id, join.token), (id, id));
                        assert_eq!(join.account, "Example");
                        assert_eq!(join.character, "Hero");
                    }
                }
                backend.put_reply(req.seqno, &req.reply(0, id)).unwrap();
                if create {
                    record.live = 1;
                    record.full = 1;
                    backend
                        .put_heartbeat(gsid, &encode_gs_record(&record))
                        .unwrap();
                }
            }
            (backend, record)
        });
        let response = games.create(&hero, &create());
        assert_eq!(
            (response.request_id, response.result, response.game_token),
            (7, 0, id)
        );
        assert_eq!(games.create(&hero, &create()).result, result::GAME_EXISTS);
        let mut search = mc::GameList {
            request_id: 8,
            filter: difficulty::NORMAL,
            search: "OUN".into(),
        };
        assert!(games.list(&hero, &search)[0].is_end());
        search.filter = difficulty::NIGHTMARE;
        let entries = games.list(&hero, &search);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].game_name.as_deref(), Some("Round"));
        assert!(entries[1].is_end());
        let mut join = mc::JoinGame {
            request_id: 9,
            game_name: "round".into(),
            password: "wrong".into(),
        };
        let refused = games.join(&hero, &join);
        assert_eq!(refused.result, result::JOIN_WRONG_PASSWORD);
        assert_eq!(
            (refused.game_token, refused.game_server_ip),
            (0, Ipv4::default())
        );
        join.password.clear();
        let grant = games.join(&hero, &join);
        assert_eq!(
            (
                grant.request_id,
                grant.result,
                grant.game_token,
                grant.game_hash
            ),
            (9, 0, id, 0)
        );
        assert_eq!(grant.game_server_ip.addr(), Ipv4Addr::LOCALHOST);
        assert!(games.account_busy("EXAMPLE").unwrap());
        // Renewing the same unclaimed seat works even in a one-player game.
        assert_eq!(games.join(&hero, &join).result, result::OK);
        assert_eq!(games.games[&id].pending.len(), 1);
        let (mut backend, mut record) = worker.join().unwrap();
        let mut alternate = hero.clone();
        alternate.account.make_ascii_lowercase();
        alternate.name = "Next".into();
        assert_eq!(games.join(&alternate, &join).result, result::LOGON_FAILED);
        alternate.name = "HERO".into();
        assert_eq!(games.join(&alternate, &join).result, result::LOGON_FAILED);
        let mut other = selected();
        other.account = "Another".into();
        assert_eq!(games.join(&other, &join).result, result::LOGON_FAILED);
        other.name = "Next".into();
        assert_eq!(games.join(&other, &join).result, result::JOIN_GAME_FULL);
        let info = mc::GameInfo {
            request_id: 10,
            game_name: "ROUND".into(),
        };
        assert!(games.info(&hero, &info).details.unwrap().players.is_empty());
        let member = |seq, kind, players| {
            wire::encode_game_info(seq, id, kind, players, "Hero", "Example", 48, 1)
        };
        backend
            .push_events(&[
                &wire::encode_population_update(1, id, 1),
                &member(2, Membership::Enter, 1),
                &member(3, Membership::Present, 1),
                &member(2, Membership::Leave, 0),
            ])
            .unwrap();
        let details = games.info(&hero, &info).details.unwrap();
        assert_eq!(details.players, ["Hero"]);
        assert_eq!((details.classes[0], details.levels[0]), (1, 48));
        assert!(games.games[&id].pending.is_empty());
        assert!(games.account_busy("example").unwrap());
        assert_eq!(games.join(&hero, &join).result, result::LOGON_FAILED);
        backend
            .push_events(&[&member(4, Membership::Leave, 0)])
            .unwrap();
        assert!(games.info(&hero, &info).details.unwrap().players.is_empty());
        assert!(!games.account_busy("Example").unwrap());
        assert!(!games.name_busy("Hero").unwrap());
        assert_eq!(games.check_seat(id, &hero.identity()), Ok(()));
        backend
            .push_events(&[&wire::encode_close_game(5, id)])
            .unwrap();
        let gone = games.info(&hero, &info);
        assert_eq!(gone.status, ms::GAME_INFO_NONE);
        assert_eq!(gone.padding, [0; 8]);
        assert_eq!(games.join(&hero, &join).result, result::JOIN_NO_SUCH_GAME);
        record.live = 0;
        backend
            .put_heartbeat(gsid, &encode_gs_record(&record))
            .unwrap();
    }

    mod endpoints {
        use super::*;
        use d2_realm::control::{GS_ENDPOINT_MAX_BYTES, encode_gs_endpoint};

        const GSID: u32 = 0x77;
        const FINGERPRINT: [u8; 32] = [0x5a; 32];

        fn encoded(candidates: &[&str], player_hosted: bool) -> Vec<u8> {
            encode_gs_endpoint(&GsEndpoint {
                player_hosted,
                candidates: candidates.iter().map(|c| c.parse().unwrap()).collect(),
                node_cert_sha256: FINGERPRINT,
            })
            .unwrap()
        }

        fn raw(version: u8, flags: u8, entries: &[(u8, [u8; 16], u16)]) -> Vec<u8> {
            let mut out = vec![version, flags, entries.len() as u8];
            for (family, address, port) in entries {
                out.push(*family);
                out.extend_from_slice(address);
                out.extend_from_slice(&port.to_be_bytes());
            }
            out.extend_from_slice(&FINGERPRINT);
            out
        }

        fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> (u8, [u8; 16], u16) {
            let mut address = [0; 16];
            address[..4].copy_from_slice(&[a, b, c, d]);
            (4, address, port)
        }

        fn load(store: &mut Store, advertised: &[IpAddr]) -> Option<GsEndpoint> {
            load_endpoint(store, advertised, GSID).unwrap()
        }

        #[test]
        fn maximal_record_fits_and_the_heartbeat_stays_untouched() {
            let service = crate::native::test_service();
            let mut store = Store::new(service.address());
            let candidates = [
                "[2001:db8:1::1]:4000",
                "[2001:db8:2::2]:4001",
                "[2001:db8:3::3]:4002",
                "[2001:db8:4::4]:4003",
            ];
            let bytes = encoded(&candidates, true);
            assert_eq!(bytes.len(), 3 + 4 * 19 + 32);
            assert!(bytes.len() <= 111 && bytes.len() <= GS_ENDPOINT_MAX_BYTES);
            let heartbeat = encode_gs_record(&host());
            assert!((15..=111).contains(&heartbeat.len()));
            store
                .put_heartbeat_with_endpoint(GSID, &heartbeat, &bytes)
                .unwrap();
            assert_eq!(store.gateway_heartbeat(GSID).unwrap().unwrap(), heartbeat);
            let allowed: Vec<IpAddr> = candidates
                .iter()
                .map(|c| c.parse::<SocketAddr>().unwrap().ip())
                .collect();
            let endpoint = load(&mut store, &allowed).unwrap();
            assert!(endpoint.player_hosted);
            assert_eq!(endpoint.candidates.len(), 4);
            assert_eq!(endpoint.node_cert_sha256, FINGERPRINT);
            // One candidate outside the operator's list rejects the whole record.
            assert_eq!(load(&mut store, &allowed[..3]), None);
            assert_eq!(load(&mut store, &[]), None);
            // Events, heartbeat and endpoint travel in one round trip.
            let event = wire::encode_population_update(1, 5, 0);
            store
                .push_events_and_heartbeat_with_endpoint(&[&event], GSID, &heartbeat, &bytes)
                .unwrap();
            assert_eq!(store.gateway_event().unwrap(), Some(event));
            assert!(load(&mut store, &allowed).is_some());
        }

        #[test]
        fn loopback_is_always_allowed_and_other_addresses_need_the_list() {
            let service = crate::native::test_service();
            let mut store = Store::new(service.address());
            let heartbeat = encode_gs_record(&host());
            let put = |store: &mut Store, bytes: &[u8]| {
                store
                    .put_heartbeat_with_endpoint(GSID, &heartbeat, bytes)
                    .unwrap();
            };
            put(
                &mut store,
                &encoded(&["127.0.0.1:4000", "[::1]:4000"], false),
            );
            assert_eq!(load(&mut store, &[]).unwrap().candidates.len(), 2);
            put(&mut store, &encoded(&["192.0.2.9:4000"], false));
            assert_eq!(load(&mut store, &[]), None);
            assert!(load(&mut store, &["192.0.2.9".parse().unwrap()]).is_some());
            // A mapped list entry is canonical IPv4.
            let mut games = Games::new(service.address(), 4000);
            games.allow_advertised("::ffff:192.0.2.9".parse().unwrap());
            assert!(load(&mut store, &games.advertised).is_some());
        }

        #[test]
        fn missing_malformed_duplicate_and_noncanonical_records_are_absent() {
            let service = crate::native::test_service();
            let mut store = Store::new(service.address());
            let heartbeat = encode_gs_record(&host());
            assert_eq!(load(&mut store, &[]), None);
            let good = raw(1, 0, &[v4(127, 0, 0, 1, 4000)]);
            let mut mapped = [0; 16];
            mapped[10] = 0xff;
            mapped[11] = 0xff;
            mapped[12..].copy_from_slice(&[127, 0, 0, 1]);
            let mut trailing = good.clone();
            trailing.push(0);
            let mut oversize = good.clone();
            oversize.resize(GS_ENDPOINT_MAX_BYTES + 1, 0);
            let cases: Vec<(&str, Vec<u8>)> = vec![
                ("version", raw(2, 0, &[v4(127, 0, 0, 1, 4000)])),
                ("reserved flag", raw(1, 2, &[v4(127, 0, 0, 1, 4000)])),
                ("no candidates", raw(1, 0, &[])),
                (
                    "five candidates",
                    raw(
                        1,
                        0,
                        &(1..=5).map(|i| v4(127, 0, 0, i, 4000)).collect::<Vec<_>>(),
                    ),
                ),
                (
                    "duplicate",
                    raw(1, 0, &[v4(127, 0, 0, 1, 4000), v4(127, 0, 0, 1, 4000)]),
                ),
                ("mapped IPv4 as IPv6", raw(1, 0, &[(6, mapped, 4000)])),
                ("unknown family", raw(1, 0, &[(5, [0; 16], 4000)])),
                ("trailing byte", trailing),
                ("truncated", good[..good.len() - 1].to_vec()),
                ("zero port", raw(1, 0, &[v4(127, 0, 0, 1, 0)])),
                ("oversize", oversize),
                ("empty", Vec::new()),
            ];
            for (name, bytes) in cases {
                store
                    .put_heartbeat_with_endpoint(GSID, &heartbeat, &bytes)
                    .unwrap();
                assert_eq!(load(&mut store, &[]), None, "{name}");
            }
            // The store connection survives an oversized reply and the good record is readable again.
            store
                .put_heartbeat_with_endpoint(GSID, &heartbeat, &good)
                .unwrap();
            assert!(load(&mut store, &[]).is_some());
        }

        #[test]
        fn endpoint_records_expire_like_the_heartbeat_and_stay_in_their_namespace() {
            let service = crate::native::test_service();
            let mut store = Store::new(service.address());
            let key = d2_realm::control::gs_endpoint_key(GSID);
            let bytes = encoded(&["127.0.0.1:4000"], false);
            let ok = crate::realm::store::read_ok;
            // A record without a lifetime is not live.
            store
                .command(&[b"SET", key.as_bytes(), &bytes], ok)
                .unwrap();
            assert_eq!(store.gateway_endpoint(GSID).unwrap(), None);
            store
                .command(&[b"SET", key.as_bytes(), &bytes, b"PX", b"150"], ok)
                .unwrap();
            assert_eq!(store.gateway_endpoint(GSID).unwrap(), Some(bytes));
            thread::sleep(Duration::from_millis(300));
            assert_eq!(store.gateway_endpoint(GSID).unwrap(), None);
            for key in [&b"other:1"[..], b"gs-endpoint", b"realmd"] {
                assert!(
                    store.command(&[b"SET", key, b"v"], ok).is_err(),
                    "{}",
                    String::from_utf8_lossy(key)
                );
            }
        }

        struct Host {
            gsid: u32,
            backend: Store,
            record: GsRecord,
            endpoint: Vec<u8>,
        }

        impl Host {
            fn start(addr: SocketAddr, endpoint: Option<Vec<u8>>) -> Self {
                Self::start_with_gsid(addr, GSID, endpoint)
            }

            fn start_with_gsid(addr: SocketAddr, gsid: u32, endpoint: Option<Vec<u8>>) -> Self {
                let mut host = Self {
                    gsid,
                    backend: Store::new(addr),
                    record: host(),
                    endpoint: endpoint.clone().unwrap_or_default(),
                };
                match endpoint {
                    Some(bytes) => host.publish(&bytes),
                    None => host
                        .backend
                        .put_heartbeat(gsid, &encode_gs_record(&host.record))
                        .unwrap(),
                }
                host
            }

            fn publish(&mut self, endpoint: &[u8]) {
                self.endpoint = endpoint.to_vec();
                if self.endpoint.is_empty() {
                    self.backend
                        .put_heartbeat(self.gsid, &encode_gs_record(&self.record))
                        .unwrap();
                } else {
                    self.backend
                        .put_heartbeat_with_endpoint(
                            self.gsid,
                            &encode_gs_record(&self.record),
                            &self.endpoint,
                        )
                        .unwrap();
                }
            }

            /// Answers the next `requests` control requests the way a live game host does.
            fn serve(mut self, id: u16, requests: Vec<bool>) -> thread::JoinHandle<Self> {
                thread::spawn(move || {
                    for create in requests {
                        let deadline = Instant::now() + CONTROL_TIMEOUT;
                        let frame = loop {
                            if let Some(frame) = self.backend.pop_request(self.gsid).unwrap() {
                                break frame;
                            }
                            assert!(Instant::now() < deadline);
                            thread::sleep(CONTROL_POLL);
                        };
                        let DecodedRequest::Request(req) = wire::decode_request(&frame).unwrap()
                        else {
                            panic!()
                        };
                        assert_eq!(matches!(req.kind, RequestKind::Create(_)), create);
                        self.backend
                            .put_reply(req.seqno, &req.reply(0, id))
                            .unwrap();
                        if create {
                            self.record.live = 1;
                            self.record.full = 1;
                            let endpoint = self.endpoint.clone();
                            self.publish(&endpoint);
                        }
                    }
                    self
                })
            }
        }

        fn quic_games(addr: SocketAddr, policy: TransportPolicy) -> Games {
            let mut games = Games::new(addr, host().game_port);
            games.set_policy(policy);
            games
        }

        #[test]
        fn quic_join_answers_with_the_endpoint_of_the_same_request() {
            let service = crate::native::test_service();
            let bytes = encoded(&["127.0.0.1:59873", "[::1]:59873"], true);
            let host = Host::start(service.address(), Some(bytes));
            let worker = host.serve(901, vec![true, false, false]);
            let mut games = quic_games(service.address(), TransportPolicy::Dual);
            let hero = selected();
            assert_eq!(games.create(&hero, &create()).result, result::OK);
            let mut join = mc::JoinGame {
                request_id: 33,
                game_name: "Round".into(),
                password: String::new(),
            };
            let tcp = games.join_ex(&hero, &join, true, false);
            assert_eq!((tcp.reply.result, tcp.reply.game_token), (result::OK, 901));
            assert!(tcp.endpoint.is_none());
            join.request_id = 34;
            let quic = games.join_ex(&hero, &join, true, true);
            assert_eq!((quic.reply.request_id, quic.reply.result), (34, result::OK));
            let endpoint = quic.endpoint.unwrap();
            assert_eq!(endpoint.request_id, 34);
            assert_eq!(
                endpoint.candidates,
                [
                    "127.0.0.1:59873".parse::<SocketAddr>().unwrap(),
                    "[::1]:59873".parse().unwrap()
                ]
            );
            assert_eq!(endpoint.node_cert_sha256, FINGERPRINT);
            assert_eq!(endpoint.reach, JoinReach::Direct);
            assert!(endpoint.ticket.is_empty() && endpoint.player_hosted && !endpoint.reissue);
            let mut host = worker.join().unwrap();
            // A bad record stops QUIC joins before any seat is touched, while TCP joins carry on.
            host.publish(&raw(
                1,
                0,
                &[v4(127, 0, 0, 1, 4000), v4(127, 0, 0, 1, 4000)],
            ));
            join.request_id = 35;
            let refused = games.join_ex(&hero, &join, true, true);
            assert_eq!(refused.reply.result, DOWN);
            assert!(refused.endpoint.is_none());
            let worker = host.serve(901, vec![false]);
            join.request_id = 36;
            assert_eq!(
                games.join_ex(&hero, &join, true, false).reply.result,
                result::OK
            );
            worker.join().unwrap();
        }

        #[test]
        fn quic_only_offers_a_host_only_with_a_valid_endpoint() {
            let service = crate::native::test_service();
            let mut host = Host::start(service.address(), None);
            let mut games = quic_games(service.address(), TransportPolicy::QuicOnly);
            let hero = selected();
            assert_eq!(games.create(&hero, &create()).result, DOWN);
            host.publish(&raw(1, 0, &[v4(192, 0, 2, 7, 4000)]));
            assert_eq!(games.create(&hero, &create()).result, DOWN);
            host.publish(&encoded(&["127.0.0.1:59873"], false));
            let worker = host.serve(902, vec![true]);
            assert_eq!(games.create(&hero, &create()).result, result::OK);
            let mut host = worker.join().unwrap();
            let search = mc::GameList {
                request_id: 8,
                filter: difficulty::NIGHTMARE,
                search: String::new(),
            };
            assert_eq!(games.list(&hero, &search).len(), 2);
            // The host's endpoint goes bad: its game disappears from the lobby.
            host.publish(&[1, 0, 0]);
            let entries = games.list(&hero, &search);
            assert!(entries.len() == 1 && entries[0].is_end());
            let join = mc::JoinGame {
                request_id: 3,
                game_name: "Round".into(),
                password: String::new(),
            };
            assert_eq!(games.join(&hero, &join).result, result::JOIN_NO_SUCH_GAME);
        }

        #[test]
        fn tcp_policy_ignores_the_endpoint_record() {
            let service = crate::native::test_service();
            let host = Host::start(service.address(), None);
            let mut games = quic_games(service.address(), TransportPolicy::Tcp);
            let worker = host.serve(903, vec![true, false]);
            let hero = selected();
            assert_eq!(games.create(&hero, &create()).result, result::OK);
            let join = mc::JoinGame {
                request_id: 4,
                game_name: "Round".into(),
                password: String::new(),
            };
            let joined = games.join_ex(&hero, &join, true, false);
            assert_eq!(joined.reply.result, result::OK);
            assert!(joined.endpoint.is_none());
            worker.join().unwrap();
        }

        #[test]
        fn quic_only_accepts_ephemeral_node_port_while_tcp_requires_game_port() {
            let service = crate::native::test_service();
            let mut host = Host::start(service.address(), None);
            host.record.game_port = 47442;
            host.publish(&encoded(&["127.0.0.1:47442", "[::1]:47442"], false));
            // TCP mode still requires the heartbeat port to match --game-port.
            let mut tcp_games = quic_games(service.address(), TransportPolicy::Tcp);
            assert_eq!(tcp_games.create(&selected(), &create()).result, DOWN);
            // QuicOnly uses the candidate ports carried in gs-endpoint / 0xE4.
            let mut games = quic_games(service.address(), TransportPolicy::QuicOnly);
            let worker = host.serve(904, vec![true, false]);
            let hero = selected();
            assert_eq!(games.create(&hero, &create()).result, result::OK);
            let join = mc::JoinGame {
                request_id: 41,
                game_name: "Round".into(),
                password: String::new(),
            };
            let joined = games.join_ex(&hero, &join, true, true);
            assert_eq!(joined.reply.result, result::OK);
            assert_eq!(
                joined.endpoint.unwrap().candidates,
                [
                    "127.0.0.1:47442".parse::<SocketAddr>().unwrap(),
                    "[::1]:47442".parse().unwrap(),
                ]
            );
            worker.join().unwrap();
        }

        #[test]
        fn dual_policy_filters_endpointless_hosts_for_quic_create_and_list() {
            let service = crate::native::test_service();
            let tcp_host = Host::start_with_gsid(service.address(), 0x21, None);
            let mut games = quic_games(service.address(), TransportPolicy::Dual);
            let hero = selected();

            // Only an endpoint-less node exists: QUIC create is refused, TCP create succeeds.
            let mut tcp_create = create();
            tcp_create.game_name = "TcpOnlyGame".into();
            assert_eq!(
                games.create_ex(&hero, &tcp_create, None, true, true).result,
                DOWN
            );
            let tcp_worker = tcp_host.serve(910, vec![true]);
            assert_eq!(
                games
                    .create_ex(&hero, &tcp_create, None, true, false)
                    .result,
                result::OK
            );
            tcp_worker.join().unwrap();

            let search = mc::GameList {
                request_id: 9,
                filter: difficulty::NIGHTMARE,
                search: String::new(),
            };
            let tcp_list = games.list_ex(&hero, &search, false);
            assert_eq!(tcp_list.len(), 2);
            let quic_list = games.list_ex(&hero, &search, true);
            assert!(quic_list.len() == 1 && quic_list[0].is_end());

            // Adding a QUIC-capable host allows QUIC create, list, and join while skipping the TCP-only host.
            let quic_host = Host::start_with_gsid(
                service.address(),
                0x22,
                Some(encoded(&["127.0.0.1:59873"], false)),
            );
            let quic_worker = quic_host.serve(911, vec![true, false]);
            let mut quic_create = create();
            quic_create.game_name = "QuicReadyGame".into();
            assert_eq!(
                games
                    .create_ex(&hero, &quic_create, None, true, true)
                    .result,
                result::OK
            );
            let quic_list = games.list_ex(&hero, &search, true);
            assert_eq!(quic_list.len(), 2);
            assert_eq!(quic_list[0].game_name.as_deref(), Some("QuicReadyGame"));
            let joined = games.join_ex(
                &hero,
                &mc::JoinGame {
                    request_id: 42,
                    game_name: "QuicReadyGame".into(),
                    password: String::new(),
                },
                true,
                true,
            );
            assert_eq!(joined.reply.result, result::OK);
            assert!(joined.endpoint.is_some());
            quic_worker.join().unwrap();
        }
    }
}
