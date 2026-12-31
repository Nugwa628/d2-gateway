//! `LinkHub`: the live node sessions, the lobby event queue, request waiters, ticket keys and the maintenance sweep.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use d2_link::SeatRecord;
use d2_link::control::{
    ClassicSeatOffer, ControlFrame, LinkEvent, PunchHint, REQUEST_KIND_CREATE_GAME, RpcBody,
    SeatEnd, SeatEndReason, SeatOffer,
};
use d2_realm::GsEndpoint;
use d2_tickets::{SeatTicketBody, SignedSeatTicket, SignedTicket, TicketBody, TicketError};

use super::{
    keys::Keys,
    session::{Close, LiveSession, Outbound},
};
use crate::{
    host::StopHandle,
    native::{
        LinkHandle,
        link_pg::{
            TxError, TxResult,
            model::{Game, Id16, Lease, Node, Ts},
            tx::{
                admin::Revoked,
                classic::{AccountEnded, SeatEndDue, age, seat_end_overdue},
                games::SnapshotEntry,
                hello::SweepReport,
            },
        },
        sha256::sha256,
    },
    realm::gateway::{ClassicPolicy, SignIns, chat::ChatHub},
};

/// Why a swept or revoked lease is announced to its owner node (`LeaseRevoked.reason`).
pub(crate) const REVOKE_EXPIRED: u8 = 0;

const LOBBY_QUEUE_LIMIT: usize = 16_384;
const SWEEP_EVERY: Duration = Duration::from_secs(1);
const GC_EVERY: Duration = Duration::from_secs(3600);
const CERT_SYNC_EVERY: Duration = Duration::from_secs(10);
const MAINTENANCE_TICK: Duration = Duration::from_millis(250);
/// How often a node hears `SeatEnd` for a seat it still holds.
const SEAT_END_EVERY: Duration = Duration::from_secs(10);

/// How a sale block on a `D2SG` seat maps onto the realm's sale ledger (the wire carries only id and count).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SojTerms {
    pub scope: u32,
    pub threshold: u32,
}

/// `d2-server-game`'s canonical digest of a vanilla (empty) mod list: `SHA-256("d2-mod-manifest/v1\0" || 0u16_le)`.
pub(crate) fn empty_manifest_digest() -> [u8; 32] {
    sha256(&[b"d2-mod-manifest/v1\0".as_slice(), &0u16.to_le_bytes()].concat())
}

/// The native editions a node can host, as `1 << (edition - 1)`: classic, expansion and Reign of the Warlock.
pub(crate) const EDITIONS_ALL: u16 = 0b111;
/// Every native edition but Reign of the Warlock.
pub(crate) const EDITIONS_NO_ROTW: u16 = 0b011;

#[derive(Clone, Debug)]
pub(crate) struct HubConfig {
    pub heartbeat_ms: u32,
    /// Stream 0 and a valid `Hello` must arrive, the `Welcome` be written and the connection promoted, within this.
    pub hello_deadline: Duration,
    /// The link protocol a `Hello` must present.
    pub expected_protocol: u32,
    /// The realm's data hash: a `Hello` presenting another one is refused (unchecked when `None`).
    pub expected_data_hash: Option<[u8; 32]>,
    /// The realm's mod manifest digest: a `Hello` or `SeatTake` presenting another one is refused.
    pub expected_manifest: Option<[u8; 32]>,
    /// The editions the realm serves: a `Hello` must offer at least one of them.
    pub supported_editions: u16,
    pub soj: SojTerms,
    pub ingest_per_node: usize,
    pub ingest_total: usize,
    /// Accounts the operator allows to use the dev menu in addition to `d2link.dev_menu_accounts` (canonical keys).
    pub dev_menu_accounts: BTreeSet<String>,
    /// The only accounts whose 1.14d seats may get the `dev-menu` channel (canonical keys).
    pub classic_dev_menu_accounts: BTreeSet<String>,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            heartbeat_ms: d2_link::HEARTBEAT_INTERVAL_MS,
            hello_deadline: Duration::from_secs(10),
            expected_protocol: u32::from(d2_link::LINK_PROTOCOL_VERSION),
            expected_data_hash: None,
            expected_manifest: None,
            supported_editions: EDITIONS_ALL,
            soj: SojTerms {
                scope: 0,
                threshold: 1,
            },
            ingest_per_node: 2,
            ingest_total: 8,
            dev_menu_accounts: BTreeSet::new(),
            classic_dev_menu_accounts: BTreeSet::new(),
        }
    }
}

impl HubConfig {
    /// Why a `Hello` cannot join this realm, checked before anything is committed.
    pub(super) fn compatible(&self, hello: &d2_link::control::Hello) -> Result<(), &'static str> {
        if hello.version != d2_link::LINK_PROTOCOL_VERSION {
            return Err("link version mismatch");
        }
        if hello.protocol != self.expected_protocol {
            return Err("link protocol mismatch");
        }
        if self
            .expected_data_hash
            .is_some_and(|expected| expected != hello.data_hash)
        {
            return Err("data hash mismatch");
        }
        if self
            .expected_manifest
            .is_some_and(|expected| expected != hello.manifest)
        {
            return Err("mod manifest mismatch");
        }
        if hello.editions() & self.supported_editions == 0 {
            return Err("no supported edition");
        }
        Ok(())
    }
}

/// What the gateway lobby learns from the nodes, in arrival order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LobbyEvent {
    /// A node's authenticated report after (re)connecting: the games the hub kept.
    Snapshot {
        node_id: String,
        gsid: i32,
        games: Vec<SnapshotEntry>,
    },
    GameOpened {
        node_id: String,
        gsid: i32,
        game_uid: i64,
        local_id: i32,
    },
    GameClosed {
        node_id: String,
        game_uid: i64,
    },
    GameAborted {
        node_id: String,
        game_uid: i64,
    },
    NodeDisconnected {
        node_id: String,
        gsid: i32,
    },
    RawEvents {
        node_id: String,
        gsid: i32,
        events: Vec<LinkEvent>,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct OnlineNode {
    pub node_id: String,
    pub gsid: i32,
    pub generation: i64,
    pub max_seats: u16,
    pub endpoint: GsEndpoint,
    pub cert_sha256: [u8; 32],
    pub acked_key_ids: Vec<u8>,
    pub tier: u8,
    pub region: String,
    pub label: String,
    pub host_name: String,
    pub observed_addr: Option<SocketAddr>,
    /// It announced the forms of a 1.14d seat, and this gateway has them switched on.
    pub classic_seats: bool,
    /// `classic_seats`, and a 1.14d seat of class 7 is understood.
    pub classic_class7: bool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

enum SlotState<T> {
    Pending,
    Done(T),
    Closed,
}

/// One reply a caller waits for.
pub(super) struct Slot<T> {
    state: Mutex<SlotState<T>>,
    ready: Condvar,
}

impl<T> Slot<T> {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SlotState::Pending),
            ready: Condvar::new(),
        })
    }

    fn finish(&self, next: SlotState<T>) {
        let mut state = lock(&self.state);
        if matches!(*state, SlotState::Pending) {
            *state = next;
            self.ready.notify_all();
        }
    }

    fn wait(&self, timeout: Duration) -> io::Result<T> {
        let deadline = Instant::now() + timeout;
        let mut state = lock(&self.state);
        loop {
            match std::mem::replace(&mut *state, SlotState::Pending) {
                SlotState::Done(value) => return Ok(value),
                SlotState::Closed => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "the node link closed before the reply",
                    ));
                }
                SlotState::Pending => {}
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the node did not answer in time",
                ));
            };
            state = self
                .ready
                .wait_timeout(state, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }
}

type RpcKey = (String, i64, u64);
type OfferKey = (String, i64, i64, i64);

#[derive(Default)]
struct Waiters {
    rpc: BTreeMap<RpcKey, Arc<Slot<Vec<u8>>>>,
    offers: BTreeMap<OfferKey, Arc<Slot<bool>>>,
}

#[derive(Default)]
struct PermitState {
    total: usize,
    nodes: BTreeMap<String, usize>,
}

/// Bounded ingest of uni streams: a stream is read only while its node and the hub have a permit.
pub(crate) struct Permits {
    per_node: usize,
    total: usize,
    state: Mutex<PermitState>,
    freed: Condvar,
}

impl Permits {
    fn new(per_node: usize, total: usize) -> Arc<Self> {
        Arc::new(Self {
            per_node: per_node.max(1),
            total: total.max(1),
            state: Mutex::default(),
            freed: Condvar::new(),
        })
    }

    pub(crate) fn acquire(self: &Arc<Self>, node_id: &str, wait: Duration) -> Option<IngestPermit> {
        let deadline = Instant::now() + wait;
        let mut state = lock(&self.state);
        loop {
            let held = state.nodes.get(node_id).copied().unwrap_or(0);
            if state.total < self.total && held < self.per_node {
                state.total += 1;
                *state.nodes.entry(node_id.to_owned()).or_default() += 1;
                return Some(IngestPermit {
                    permits: Arc::clone(self),
                    node_id: node_id.to_owned(),
                });
            }
            let left = deadline.checked_duration_since(Instant::now())?;
            state = self
                .freed
                .wait_timeout(state, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }
}

pub(crate) struct IngestPermit {
    permits: Arc<Permits>,
    node_id: String,
}

impl Drop for IngestPermit {
    fn drop(&mut self) {
        let mut state = lock(&self.permits.state);
        state.total -= 1;
        if let Some(held) = state.nodes.get_mut(&self.node_id) {
            *held -= 1;
            if *held == 0 {
                state.nodes.remove(&self.node_id);
            }
        }
        drop(state);
        self.permits.freed.notify_all();
    }
}

#[derive(Default)]
struct LiveSessions {
    active: BTreeMap<String, Arc<LiveSession>>,
    /// Highest generation ever registered for each node in this hub's lifetime; never cleared on unregister.
    highest_gen: BTreeMap<String, i64>,
}

#[derive(Clone, Debug, Default)]
struct PublicInfo {
    endpoint: Option<String>,
    fp: Option<[u8; 32]>,
    addrs: Vec<SocketAddr>,
}

struct Inner {
    link: LinkHandle,
    config: HubConfig,
    key_dir: Option<PathBuf>,
    keys: RwLock<Keys>,
    public: RwLock<PublicInfo>,
    live: Mutex<LiveSessions>,
    lobby: Mutex<VecDeque<LobbyEvent>>,
    waiters: Mutex<Waiters>,
    permits: Arc<Permits>,
    /// Held from reading the certificates to installing them, so an older read never replaces a newer one.
    cert_sync: Mutex<()>,
    reach_echo_key: [u8; 32],
    chat: ChatHub,
    maintenance_mode: Arc<AtomicBool>,
    sign_ins: SignIns,
    /// What `--classic-seats` allows. Without it no new 1.14d seat is given out and the old ones play to their end.
    classic: OnceLock<ClassicPolicy>,
    /// The link generation that got the last `SeatEnd` for a lease and epoch, and when.
    seat_ends_told: Mutex<BTreeMap<(i64, i64), (i64, Ts)>>,
    #[cfg(feature = "quic")]
    allowlist: d2_transport::quic::NodeCertAllowlist,
}

/// The hub's shared state: clones are handles to the same hub.
#[derive(Clone)]
pub(crate) struct LinkHub(Arc<Inner>);

impl LinkHub {
    pub(crate) fn new(
        link: LinkHandle,
        key_dir: Option<PathBuf>,
        config: HubConfig,
    ) -> io::Result<Self> {
        let mut reach_echo_key = [0u8; 32];
        getrandom::fill(&mut reach_echo_key)
            .map_err(|_| io::Error::other("reach echo randomness unavailable"))?;
        let hub = Self(Arc::new(Inner {
            permits: Permits::new(config.ingest_per_node, config.ingest_total),
            link,
            config,
            key_dir,
            keys: RwLock::new(Keys::empty()),
            public: RwLock::new(PublicInfo::default()),
            live: Mutex::default(),
            lobby: Mutex::default(),
            waiters: Mutex::default(),
            cert_sync: Mutex::default(),
            reach_echo_key,
            chat: ChatHub::default(),
            maintenance_mode: Arc::new(AtomicBool::new(false)),
            sign_ins: SignIns::default(),
            classic: OnceLock::new(),
            seat_ends_told: Mutex::default(),
            #[cfg(feature = "quic")]
            allowlist: d2_transport::quic::NodeCertAllowlist::new(),
        }));
        hub.reload_keys_quiet()?;
        hub.reload_certs().map_err(store_error)?;
        Ok(hub)
    }

    pub(crate) fn reach_echo_key(&self) -> [u8; 32] {
        self.0.reach_echo_key
    }

    pub(crate) fn link(&self) -> &LinkHandle {
        &self.0.link
    }

    pub(super) fn config(&self) -> &HubConfig {
        &self.0.config
    }

    pub(crate) fn permits(&self) -> &Arc<Permits> {
        &self.0.permits
    }

    pub(crate) fn chat(&self) -> &ChatHub {
        &self.0.chat
    }

    pub(crate) fn maintenance_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0.maintenance_mode)
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn maintenance_mode(&self) -> bool {
        self.0.maintenance_mode.load(Ordering::Acquire)
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn set_maintenance_mode(&self, paused: bool) -> bool {
        self.0.maintenance_mode.swap(paused, Ordering::AcqRel)
    }

    #[cfg(feature = "quic")]
    pub(crate) fn allowlist(&self) -> d2_transport::quic::NodeCertAllowlist {
        self.0.allowlist.clone()
    }

    /// The sign-ins of the gateway's lobby, which the end of an account closes.
    pub(crate) fn sign_ins(&self) -> &SignIns {
        &self.0.sign_ins
    }

    /// Switch the 1.14d seats on, once, before the gateway takes players.
    pub(crate) fn attach_classic(&self, policy: ClassicPolicy) -> io::Result<()> {
        self.0
            .classic
            .set(policy)
            .map_err(|_| io::Error::other("the 1.14d seats of this hub are on already"))
    }

    /// The operator's terms for 1.14d seats; `None` while the switch is off.
    pub(crate) fn classic_policy(&self) -> Option<ClassicPolicy> {
        self.0.classic.get().copied()
    }

    /// Ends the sign-ins, then the 1.14d seats, of a stored end. Never call it with games or tickets locked.
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn end_account(&self, ended: &AccountEnded) {
        self.0.sign_ins.end(&ended.account_key);
        self.end_seats(&ended.seats);
    }

    /// The hub's authorization clock in Unix microseconds, if the link store is reachable.
    pub(crate) fn auth_now(&self) -> Option<crate::native::link_pg::model::Ts> {
        self.0
            .link
            .with(|l| l.hub.auth_now().map_err(TxError::Store))
            .ok()
    }

    /// The hub's authorization clock in Unix milliseconds: what `Welcome`, acks and tickets are stamped with.
    pub(crate) fn hub_unix_ms(&self) -> u64 {
        let now = self.auth_now().map_or(0, |ts| ts.0);
        u64::try_from(now / 1000).unwrap_or(0)
    }

    /// The fence margin `Welcome` tells nodes, from the hub's policy.
    pub(super) fn margin_ms(&self) -> u32 {
        let margin = self
            .0
            .link
            .with(|l| Ok(l.hub.policy.margin))
            .unwrap_or(Duration::ZERO);
        u32::try_from(margin.as_millis()).unwrap_or(u32::MAX)
    }

    pub(crate) fn online_nodes(&self) -> Vec<OnlineNode> {
        lock(&self.0.live)
            .active
            .values()
            .map(|s| s.online())
            .collect()
    }

    pub(crate) fn online_node(&self, node_id: &str) -> Option<OnlineNode> {
        self.session(node_id).map(|live| live.online())
    }

    pub(crate) fn set_public_info(&self, endpoint: String, fp: [u8; 32], addrs: Vec<SocketAddr>) {
        let mut info = self
            .0
            .public
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        info.endpoint = Some(endpoint);
        info.fp = Some(fp);
        info.addrs = addrs;
    }

    pub(crate) fn hub_endpoint(&self) -> Option<String> {
        self.0
            .public
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .endpoint
            .clone()
    }

    pub(crate) fn hub_fp(&self) -> Option<[u8; 32]> {
        self.0
            .public
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fp
    }

    pub(crate) fn hub_addrs(&self) -> Vec<SocketAddr> {
        self.0
            .public
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .addrs
            .clone()
    }

    /// Whether the operator's static list allows `account_key` the dev menu.
    pub(crate) fn dev_menu_listed(&self, account_key: &str) -> bool {
        self.0
            .config
            .dev_menu_accounts
            .contains(account_key.trim().to_ascii_lowercase().as_str())
    }

    /// Whether the operator's list allows a 1.14d seat of `account_key` the dev menu.
    pub(crate) fn classic_dev_menu_listed(&self, account_key: &str) -> bool {
        self.0
            .config
            .classic_dev_menu_accounts
            .contains(account_key.trim().to_ascii_lowercase().as_str())
    }

    /// The realm's mod manifest digest, which join tickets carry (the empty mod list's when none is configured).
    pub(crate) fn manifest_digest(&self) -> [u8; 32] {
        self.0
            .config
            .expected_manifest
            .unwrap_or_else(empty_manifest_digest)
    }

    /// The realm incarnation: every node and ticket of this hub generation names it.
    pub(crate) fn incarnation(&self) -> TxResult<Id16> {
        self.0
            .link
            .with(|l| l.read(|s| s.meta()))
            .map(|meta| meta.incarnation)
    }

    pub(super) fn session(&self, node_id: &str) -> Option<Arc<LiveSession>> {
        lock(&self.0.live).active.get(node_id).cloned()
    }

    pub(crate) fn open_games(&self) -> TxResult<Vec<Game>> {
        self.0.link.with(|l| l.open_games())
    }

    /// Re-read the certificates of every enrolled, unrevoked node into the live mTLS allowlist.
    pub(crate) fn reload_certs(&self) -> TxResult<()> {
        let _sync = lock(&self.0.cert_sync);
        let (certs, nodes) = self.0.link.with(|l| Ok((l.certs()?, l.nodes()?)))?;
        #[cfg(feature = "quic")]
        self.0.allowlist.replace(certs.iter().map(|cert| cert.fp));
        let allowed: BTreeSet<(&str, [u8; 32])> = certs
            .iter()
            .map(|cert| (cert.node_id.as_str(), cert.fp))
            .collect();
        let by_id: BTreeMap<&str, &Node> = nodes
            .iter()
            .map(|node| (node.node_id.as_str(), node))
            .collect();
        let (stale, active): (Vec<Arc<LiveSession>>, Vec<Arc<LiveSession>>) = {
            let sessions = lock(&self.0.live);
            let mut stale = Vec::new();
            let mut active = Vec::new();
            for live in sessions.active.values() {
                if allowed.contains(&(live.node_id(), live.cert_sha256())) {
                    active.push(Arc::clone(live));
                } else {
                    stale.push(Arc::clone(live));
                }
            }
            (stale, active)
        };
        for live in stale {
            live.force_close(Close::Lrev);
        }
        for live in active {
            if let Some(node) = by_id.get(live.node_id()) {
                live.update_meta(node);
            }
        }
        Ok(())
    }

    pub(crate) fn drain_lobby_events(&self) -> Vec<LobbyEvent> {
        lock(&self.0.lobby).drain(..).collect()
    }

    pub(in crate::realm) fn push_lobby(&self, event: LobbyEvent) {
        let mut queue = lock(&self.0.lobby);
        if queue.len() >= LOBBY_QUEUE_LIMIT {
            queue.pop_front();
        }
        queue.push_back(event);
    }

    // ---- ticket keys -------------------------------------------------------------------------------------------

    pub(crate) fn active_signing_key(&self) -> Option<u8> {
        self.read_keys().active_key_id()
    }

    pub(crate) fn sign_ticket(
        &self,
        key_id: u8,
        body: &TicketBody,
    ) -> Result<SignedTicket, TicketError> {
        self.read_keys().sign(key_id, body)
    }

    /// The ticket of a 1.14d seat.
    pub(crate) fn sign_seat_ticket(
        &self,
        key_id: u8,
        body: &SeatTicketBody,
    ) -> Result<SignedSeatTicket, TicketError> {
        self.read_keys().sign_seat(key_id, body)
    }

    pub(crate) fn public_keys(&self) -> Vec<d2_tickets::PublicKeyEntry> {
        self.read_keys().public_entries().to_vec()
    }

    pub(crate) fn active_ticket_verify_key(&self) -> Option<[u8; 32]> {
        let keys = self.read_keys();
        let active_id = keys.active_key_id()?;
        keys.public_entries()
            .iter()
            .find(|entry| entry.key_id == active_id)
            .map(|entry| entry.verifying_key)
    }

    fn read_keys(&self) -> std::sync::RwLockReadGuard<'_, Keys> {
        self.0
            .keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn reload_keys_quiet(&self) -> io::Result<()> {
        let rows = self
            .0
            .link
            .with(|l| l.read(|s| s.ticket_keys()))
            .map_err(store_error)?;
        let keys = match &self.0.key_dir {
            Some(dir) => Keys::load(&rows, dir)?,
            None if rows.is_empty() => Keys::empty(),
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ticket keys are recorded: --ticket-key-dir is required",
                ));
            }
        };
        *self
            .0
            .keys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = keys;
        Ok(())
    }

    /// Re-read the recorded keys and files, then push the new public set to every connected node.
    #[cfg(test)]
    pub(crate) fn reload_keys(&self) -> io::Result<()> {
        self.reload_keys_quiet()?;
        self.broadcast_keys_update();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn broadcast_keys_update(&self) {
        let keys = self.public_keys();
        let sessions: Vec<_> = lock(&self.0.live).active.values().cloned().collect();
        for session in sessions {
            session.try_send(ControlFrame::KeysUpdate { keys: keys.clone() });
        }
    }

    // ---- sessions ----------------------------------------------------------------------------------------------

    /// Make `live` the node's session and run `activate` (queueing its `Welcome`) in the same step.
    ///
    /// A session of an older generation never displaces a newer one: it is rejected with `LSUP`, nothing is sent to
    /// anyone and `activate` does not run. An `Err` from `activate`, which runs under the session lock, registers nothing. An older registered session is told to close with `LSUP`, outside any lock.
    pub(super) fn register(
        &self,
        live: &Arc<LiveSession>,
        activate: impl FnOnce() -> Result<(), Close>,
    ) -> Result<(), Close> {
        let previous = {
            let mut sessions = lock(&self.0.live);
            let node_id = live.node_id();
            if sessions
                .active
                .get(node_id)
                .is_some_and(|current| current.generation() >= live.generation())
                || sessions
                    .highest_gen
                    .get(node_id)
                    .is_some_and(|&high| high >= live.generation())
            {
                return Err(Close::Lsup);
            }
            activate()?;
            sessions
                .highest_gen
                .insert(node_id.to_owned(), live.generation());
            sessions.active.insert(node_id.to_owned(), Arc::clone(live))
        };
        if let Some(previous) = previous {
            previous.supersede();
        }
        Ok(())
    }

    /// Drop `live` from the map only while it is still the node's current session (R5(g)).
    pub(super) fn unregister(&self, live: &LiveSession) {
        let removed = {
            let mut sessions = lock(&self.0.live);
            match sessions.active.get(live.node_id()) {
                Some(current) if std::ptr::eq(Arc::as_ptr(current), live) => {
                    sessions.active.remove(live.node_id())
                }
                _ => None,
            }
        };
        self.close_waiters(live.node_id(), live.generation());
        if removed.is_some() {
            self.push_lobby(LobbyEvent::NodeDisconnected {
                node_id: live.node_id().to_owned(),
                gsid: live.gsid(),
            });
        }
    }

    fn close_waiters(&self, node_id: &str, generation: i64) {
        let mut waiters = lock(&self.0.waiters);
        waiters.rpc.retain(|(node, gen_, _), slot| {
            let ours = node == node_id && *gen_ == generation;
            if ours {
                slot.finish(SlotState::Closed);
            }
            !ours
        });
        waiters.offers.retain(|(node, gen_, ..), slot| {
            let ours = node == node_id && *gen_ == generation;
            if ours {
                slot.finish(SlotState::Closed);
            }
            !ours
        });
    }

    pub(super) fn complete_rpc(
        &self,
        node_id: &str,
        generation: i64,
        request_id: u64,
        reply: Vec<u8>,
    ) {
        let slot = lock(&self.0.waiters)
            .rpc
            .get(&(node_id.to_owned(), generation, request_id))
            .cloned();
        if let Some(slot) = slot {
            slot.finish(SlotState::Done(reply));
        }
    }

    pub(super) fn complete_offer(
        &self,
        node_id: &str,
        generation: i64,
        lease: i64,
        epoch: i64,
        ok: bool,
    ) {
        let slot = lock(&self.0.waiters)
            .offers
            .get(&(node_id.to_owned(), generation, lease, epoch))
            .cloned();
        if let Some(slot) = slot {
            slot.finish(SlotState::Done(ok));
        }
    }

    // ---- hub to node -------------------------------------------------------------------------------------------

    fn online(&self, node_id: &str) -> io::Result<Arc<LiveSession>> {
        self.session(node_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the node has no live link"))
    }

    /// A control RPC to a node, waited for off every lock the caller holds; the payload is a `CreateGameRequest`.
    pub(crate) fn send_request(
        &self,
        node_id: &str,
        request_id: u16,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> io::Result<Vec<u8>> {
        let live = self.online(node_id)?;
        let key = (node_id.to_owned(), live.generation(), u64::from(request_id));
        let slot = Slot::new();
        {
            let mut waiters = lock(&self.0.waiters);
            if waiters.rpc.contains_key(&key) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "that request id is already in flight",
                ));
            }
            waiters.rpc.insert(key.clone(), Arc::clone(&slot));
        }
        let frame = ControlFrame::Request(RpcBody {
            request_id: u64::from(request_id),
            kind: REQUEST_KIND_CREATE_GAME,
            payload,
        });
        let result = if live.try_send(frame) {
            slot.wait(timeout)
        } else {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the node link is backed up",
            ))
        };
        lock(&self.0.waiters).rpc.remove(&key);
        result
    }

    /// `SeatOffer` then its `D2SR` record; `Ok(true)` when the node acknowledged the offer.
    pub(crate) fn send_seat_offer(
        &self,
        node_id: &str,
        offer: SeatOffer,
        record: SeatRecord,
        timeout: Duration,
    ) -> io::Result<bool> {
        let live = self.online(node_id)?;
        let seat = (offer.lease_id, offer.lease_epoch);
        self.offer(&live, seat, ControlFrame::SeatOffer(offer), record, timeout)
    }

    /// [`LinkHub::send_seat_offer`] for a 1.14d seat, only to a node that takes them on its present link.
    pub(crate) fn send_classic_offer(
        &self,
        node_id: &str,
        offer: ClassicSeatOffer,
        record: SeatRecord,
        timeout: Duration,
    ) -> io::Result<bool> {
        let live = self.online(node_id)?;
        if !live.classic_seats() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the node takes no 1.14d seats",
            ));
        }
        if offer.grant.capabilities.flags & d2_tickets::SEAT_CAP_CLASS7 != 0
            && !live.classic_class7()
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the node takes no class 7 1.14d seats",
            ));
        }
        let seat = (offer.offer.lease_id, offer.offer.lease_epoch);
        self.offer(
            &live,
            seat,
            ControlFrame::ClassicSeatOffer(offer),
            record,
            timeout,
        )
    }

    fn offer(
        &self,
        live: &LiveSession,
        (lease, epoch): (u64, u64),
        frame: ControlFrame,
        record: SeatRecord,
        timeout: Duration,
    ) -> io::Result<bool> {
        let record = record
            .encode()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        let lease = i64::try_from(lease).unwrap_or(i64::MAX);
        let epoch = i64::try_from(epoch).unwrap_or(i64::MAX);
        let key = (live.node_id().to_owned(), live.generation(), lease, epoch);
        let slot = Slot::new();
        {
            let mut waiters = lock(&self.0.waiters);
            if waiters.offers.contains_key(&key) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "that seat offer is already in flight",
                ));
            }
            waiters.offers.insert(key.clone(), Arc::clone(&slot));
        }
        let queued = live.try_push(Outbound::Offer { frame, record });
        let result = if queued {
            slot.wait(timeout)
        } else {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the node link is backed up",
            ))
        };
        lock(&self.0.waiters).offers.remove(&key);
        result
    }

    pub(crate) fn send_punch_hint(&self, node_id: &str, hint: PunchHint) -> bool {
        self.session(node_id)
            .is_some_and(|live| live.try_send(ControlFrame::PunchHint(hint)))
    }

    /// Close the node's link with `LREV`; `false` when it had none.
    pub(crate) fn disconnect_node(&self, node_id: &str) -> bool {
        let live = self.session(node_id);
        if let Some(live) = &live {
            live.force_close(Close::Lrev);
        }
        live.is_some()
    }

    /// Carry a committed revocation out on this running hub: close the links, take the games off the lobby
    /// and drop the certificates. Returns how many links were closed.
    pub(crate) fn enforce(&self, revoked: &Revoked) -> TxResult<usize> {
        let closed = revoked
            .nodes
            .iter()
            .filter(|node_id| self.disconnect_node(node_id))
            .count();
        for (node_id, game_uid) in &revoked.games {
            self.push_lobby(LobbyEvent::GameAborted {
                node_id: node_id.clone(),
                game_uid: *game_uid,
            });
        }
        self.reload_certs()?;
        Ok(closed)
    }

    /// Tell the lease's owner it is gone, if that owner's current session is the one that held it.
    pub(crate) fn notify_lease_revoked(&self, lease: &Lease, reason: u8) {
        let Some(live) = self.session(&lease.owner_node) else {
            return;
        };
        if live.generation() == lease.link_epoch {
            live.try_send(ControlFrame::LeaseRevoked {
                lease_id: super::convert::uint(lease.lease_id),
                lease_epoch: super::convert::uint(lease.lease_epoch),
                reason,
            });
        }
    }

    /// The link that holds `lease` now, if its node is up with it.
    fn holder(&self, lease: &Lease) -> Option<Arc<LiveSession>> {
        self.session(&lease.owner_node)
            .filter(|live| live.generation() == lease.link_epoch)
    }

    /// Ask the node to let these players go, at once. The sweep repeats it while a seat lives.
    #[cfg(any(test, target_os = "linux"))]
    fn end_seats(&self, leases: &[Lease]) {
        let Some(now) = self.auth_now() else {
            return;
        };
        for lease in leases {
            let reason = lease
                .seat_end_reason
                .and_then(|code| u8::try_from(code).ok())
                .and_then(|code| SeatEndReason::from_code(code).ok());
            if let (Some(reason), Some(live)) = (reason, self.holder(lease)) {
                self.send_seat_end(&live, lease, reason, now);
            }
        }
    }

    fn send_seat_end(&self, live: &LiveSession, lease: &Lease, reason: SeatEndReason, now: Ts) {
        let end = SeatEnd {
            lease_id: super::convert::uint(lease.lease_id),
            lease_epoch: super::convert::uint(lease.lease_epoch),
            reason,
        };
        if lease.classic && live.announced_classic() && live.try_send(ControlFrame::SeatEnd(end)) {
            lock(&self.0.seat_ends_told).insert(
                (lease.lease_id, lease.lease_epoch),
                (live.generation(), now),
            );
        }
    }

    /// Remind the nodes of the seats they still have to end, and take a seat from a node that had its chance.
    fn sweep_seat_ends(&self) -> TxResult<()> {
        let (now, due) = self.0.link.with(|l| {
            let due = l.seat_ends()?;
            Ok((l.hub.auth_now().map_err(TxError::Store)?, due))
        })?;
        lock(&self.0.seat_ends_told).retain(|&(id, epoch), _| {
            due.iter()
                .any(|end| (end.lease.lease_id, end.lease.lease_epoch) == (id, epoch))
        });
        for SeatEndDue {
            lease,
            reason,
            since,
        } in due
        {
            let live = self.holder(&lease);
            let link_up = live.as_ref().and_then(|live| live.up_for(now));
            if seat_end_overdue(since, link_up) {
                let ended = self
                    .0
                    .link
                    .with(|l| l.seat_end_revoke(lease.lease_id, lease.lease_epoch, link_up))?;
                if let Some(ended) = ended {
                    eprintln!(
                        "link node {} did not end seat {} in time, it is revoked",
                        ended.owner_node, ended.lease_id
                    );
                    self.notify_lease_revoked(&ended, REVOKE_EXPIRED);
                }
                continue;
            }
            let Some(live) = live else {
                continue;
            };
            let told = lock(&self.0.seat_ends_told)
                .get(&(lease.lease_id, lease.lease_epoch))
                .copied();
            let again = told.is_none_or(|(generation, at)| {
                generation != live.generation() || age(now, at) >= SEAT_END_EVERY
            });
            if again {
                self.send_seat_end(&live, &lease, reason, now);
            }
        }
        Ok(())
    }

    // ---- maintenance -------------------------------------------------------------------------------------------

    /// One sweep: expire overdue leases and reservations, and tell the owning nodes.
    pub(crate) fn sweep(&self) -> TxResult<SweepReport> {
        let (report, ended) = self.0.link.with(|l| l.sweep())?;
        for lease in &ended {
            self.notify_lease_revoked(lease, REVOKE_EXPIRED);
        }
        self.sweep_seat_ends()?;
        Ok(report)
    }

    pub(crate) fn gc(&self) -> TxResult<()> {
        self.0.link.with(|l| l.gc()).map(drop)
    }

    /// The sweeper, collector and certificate syncer; it ends with `stop`.
    pub(crate) fn spawn_maintenance(&self, stop: StopHandle) -> io::Result<JoinHandle<()>> {
        let hub = self.clone();
        thread::Builder::new()
            .name("link-maintenance".into())
            .spawn(move || {
                let mut last = (Instant::now(), Instant::now(), Instant::now());
                while !stop.is_requested() {
                    thread::sleep(MAINTENANCE_TICK);
                    let now = Instant::now();
                    if now.duration_since(last.0) >= SWEEP_EVERY {
                        last.0 = now;
                        report("sweep", hub.sweep().map(drop));
                    }
                    if now.duration_since(last.1) >= CERT_SYNC_EVERY {
                        last.1 = now;
                        report("certificate sync", hub.reload_certs());
                    }
                    if now.duration_since(last.2) >= GC_EVERY {
                        last.2 = now;
                        report("collection", hub.gc());
                    }
                }
            })
    }
}

fn report(what: &str, result: TxResult<()>) {
    if let Err(error) = result {
        eprintln!("link {what} failed: {error}");
    }
}

pub(super) fn store_error(error: TxError) -> io::Error {
    match error {
        TxError::Store(error) => error,
        other => io::Error::other(other.to_string()),
    }
}
