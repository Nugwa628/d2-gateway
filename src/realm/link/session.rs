//! One node connection: the `Hello` handshake, then every control frame and uni-stream record as a `d2link` transaction.
//!
//! The handler is transport-free: it returns what to close with and queues every reply on an ordered outbox.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    time::{Duration, Instant},
};

use d2_link::{
    AuditChainError, AuditChainVerifier, JournalRecord, LinkError, LinkResult,
    SaveGroup as WireGroup,
    control::{
        self as ctl, ControlFrame, GameVerdict, GameVerdictKind, SeatClaimVerdict, SeatTakeVerdict,
    },
};
use d2_realm::GsEndpoint;
use subtle::ConstantTimeEq;

use super::{
    convert::{self, uint},
    hub::{HubConfig, LinkHub, LobbyEvent, OnlineNode},
};
use crate::native::link_pg::{
    TxError, TxResult,
    link::Link,
    model::{AuditAlertRow, AuditEventRow, Id16, Node, Refusal, Ts, refuse},
    tx::{
        Session,
        classic::age,
        games::{CloseOutcome, GameVerdict as StoredVerdict, OpenOutcome},
        hello::{HelloOutcome, Welcome},
        lease::{AbortOutcome, ClaimOutcome, DeviceTake, EntOutcome, KeyAckOutcome, TakeOutcome},
        owns,
        soj::{self, SojPosition},
    },
};

/// Two malformed or reset uni streams inside this window end the link.
const STRIKE_WINDOW: Duration = Duration::from_secs(60);
const STRIKES_TO_CLOSE: usize = 2;
const OUTBOUND_DEPTH: usize = 256;
const MAX_JOURNAL_REORDER: usize = 8;

/// The 32-bit ASCII close tags (`d2_transport::quic::LINK_*_ERROR_CODE`), usable without the `quic` feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Close {
    Naut,
    Lpro,
    Lsup,
    Lrev,
    Lbye,
    Lref,
}

impl Close {
    pub(crate) const fn tag(self) -> [u8; 4] {
        match self {
            Self::Naut => *b"NAUT",
            Self::Lpro => *b"LPRO",
            Self::Lsup => *b"LSUP",
            Self::Lrev => *b"LREV",
            Self::Lbye => *b"LBYE",
            Self::Lref => *b"LREF",
        }
    }

    pub(crate) const fn tag_str(self) -> &'static str {
        match self {
            Self::Naut => "NAUT",
            Self::Lpro => "LPRO",
            Self::Lsup => "LSUP",
            Self::Lrev => "LREV",
            Self::Lbye => "LBYE",
            Self::Lref => "LREF",
        }
    }

    pub(crate) const fn code(self) -> u32 {
        u32::from_be_bytes(self.tag())
    }

    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Naut => "not an enrolled node",
            Self::Lpro => "link protocol violation",
            Self::Lsup => "link superseded",
            Self::Lrev => "node revoked",
            Self::Lbye => "goodbye",
            Self::Lref => "link refused",
        }
    }

    fn of(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Naut => Self::Naut,
            Refusal::Lpro => Self::Lpro,
            Refusal::Lsup => Self::Lsup,
            Refusal::Lrev => Self::Lrev,
            Refusal::Rate => Self::Lref,
        }
    }
}

/// Whether the connection goes on after a frame or record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    Continue,
    Close(Close),
}

/// What the writer side of a connection does next, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outbound {
    Frame(ControlFrame),
    /// A `SeatOffer` control frame, then its encoded `D2SR` on a hub-opened uni stream.
    Offer {
        frame: ControlFrame,
        record: Vec<u8>,
    },
    /// Raise the connection's credit: queued right after `Welcome`, so it runs once `Welcome` is written.
    Promote,
    Close(Close),
    /// Look at the forced close.
    Wake,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

type CloseHook = Arc<dyn Fn(Close) + Send + Sync>;

#[derive(Default)]
struct TerminalState {
    closing: Option<Close>,
    forced: Option<Close>,
    hook: Option<CloseHook>,
}

/// The terminal state of one connection, shared by its control reader, writer and uni-stream tasks.
#[derive(Default)]
pub(crate) struct Terminal(Mutex<TerminalState>);

impl Terminal {
    /// The transport's close callback, run synchronously by [`Terminal::interrupt`].
    pub(crate) fn set_hook(&self, hook: impl Fn(Close) + Send + Sync + 'static) {
        lock(&self.0).hook = Some(Arc::new(hook));
    }

    /// The close that ended the connection's dispatch, if any: no frame or stream is handled after it.
    pub(crate) fn closing(&self) -> Option<Close> {
        lock(&self.0).closing
    }

    /// The close that skips whatever is still queued, if any.
    pub(crate) fn forced(&self) -> Option<Close> {
        lock(&self.0).forced
    }

    /// Stop dispatching, but let the queued replies reach the peer first (a goodbye).
    fn mark(&self, close: Close) {
        lock(&self.0).closing.get_or_insert(close);
    }

    /// Stop dispatching and close the transport right now, ahead of anything queued.
    pub(crate) fn interrupt(&self, close: Close) {
        let hook = {
            let mut state = lock(&self.0);
            state.closing.get_or_insert(close);
            if state.forced.is_some() {
                return;
            }
            state.forced = Some(close);
            state.hook.clone()
        };
        if let Some(hook) = hook {
            hook(close);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateState {
    Pending,
    Promoted,
    Expired,
}

/// Why a connection could not be promoted.
#[derive(Debug)]
pub(crate) enum PromoteError {
    Expired,
    Failed,
}

/// The single absolute deadline of the handshake: `T-HELLO`, the `Welcome` write and the promotion all end at it.
pub(crate) struct HelloGate {
    deadline: Instant,
    state: Mutex<GateState>,
}

impl HelloGate {
    pub(crate) fn new(deadline: Instant) -> Arc<Self> {
        Arc::new(Self {
            deadline,
            state: Mutex::new(GateState::Pending),
        })
    }

    /// What is left of the handshake; zero once the deadline has passed.
    pub(crate) fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Whether `Welcome` may still be queued or written: promoted already, or pending before the deadline.
    pub(crate) fn admits(&self) -> bool {
        self.admits_at(Instant::now())
    }

    pub(super) fn admits_at(&self, now: Instant) -> bool {
        let mut state = lock(&self.state);
        match *state {
            GateState::Promoted => true,
            GateState::Expired => false,
            GateState::Pending if now >= self.deadline => {
                *state = GateState::Expired;
                false
            }
            GateState::Pending => true,
        }
    }

    /// Run `promote` only while the gate is pending before its deadline; it is never run once expired.
    pub(crate) fn promote(
        &self,
        promote: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), PromoteError> {
        self.promote_at(Instant::now(), promote)
    }

    pub(super) fn promote_at(
        &self,
        now: Instant,
        promote: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), PromoteError> {
        let mut state = lock(&self.state);
        match *state {
            GateState::Promoted => return Ok(()),
            GateState::Expired => return Err(PromoteError::Expired),
            GateState::Pending if now >= self.deadline => {
                *state = GateState::Expired;
                return Err(PromoteError::Expired);
            }
            GateState::Pending => {}
        }
        promote().map_err(|_| PromoteError::Failed)?;
        *state = GateState::Promoted;
        Ok(())
    }

    /// Give up waiting for the promotion; `false` when the connection was promoted after all.
    pub(crate) fn expire(&self) -> bool {
        let mut state = lock(&self.state);
        if *state == GateState::Promoted {
            return false;
        }
        *state = GateState::Expired;
        true
    }

    #[cfg(test)]
    pub(crate) fn expired(&self) -> bool {
        *lock(&self.state) == GateState::Expired
    }

    #[cfg(test)]
    pub(crate) fn promoted(&self) -> bool {
        *lock(&self.state) == GateState::Promoted
    }
}

/// The queueing end of a connection, shared by its handler and the hub.
#[derive(Clone)]
pub(crate) struct Outbox {
    queue: SyncSender<Outbound>,
    terminal: Arc<Terminal>,
}

impl Outbox {
    /// In order; waits for room, so only the connection's own threads call it.
    fn push(&self, out: Outbound) {
        let _ = self.queue.send(out);
    }

    /// For the hub's threads: never waits, reports whether it was queued.
    pub(super) fn try_push(&self, out: Outbound) -> bool {
        self.queue.try_send(out).is_ok()
    }

    /// An immediate close that skips whatever is still queued (a superseded link).
    fn force_close(&self, close: Close) {
        self.terminal.interrupt(close);
        let _ = self.queue.try_send(Outbound::Wake);
    }
}

/// The writer end: what the transport drains.
pub(crate) struct Inbox {
    queue: Receiver<Outbound>,
    terminal: Arc<Terminal>,
}

impl Inbox {
    pub(crate) fn recv(&self, wait: Duration) -> Result<Outbound, RecvTimeoutError> {
        self.queue.recv_timeout(wait)
    }

    pub(crate) fn forced_close(&self) -> Option<Close> {
        self.terminal.forced()
    }

    pub(crate) fn terminal(&self) -> &Arc<Terminal> {
        &self.terminal
    }

    /// Everything queued right now, without waiting.
    #[cfg(test)]
    pub(crate) fn drain(&self) -> Vec<Outbound> {
        self.queue.try_iter().collect()
    }
}

fn outbox() -> (Outbox, Inbox) {
    let (queue, rx) = mpsc::sync_channel(OUTBOUND_DEPTH);
    let terminal = Arc::new(Terminal::default());
    (
        Outbox {
            queue,
            terminal: Arc::clone(&terminal),
        },
        Inbox {
            queue: rx,
            terminal,
        },
    )
}

/// Releases the hub's connection guard of one generation, on whichever path the session ends (a no-op once obsolete).
struct DisconnectGuard {
    hub: LinkHub,
    session: Session,
    released: AtomicBool,
}

impl DisconnectGuard {
    fn new(hub: LinkHub, session: Session) -> Self {
        Self {
            hub,
            session,
            released: AtomicBool::new(false),
        }
    }

    fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            let _ = self.hub.link().with(|l| {
                l.disconnect(&self.session);
                Ok(())
            });
        }
    }
}

impl Drop for DisconnectGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn normalize_endpoint(mut endpoint: GsEndpoint, tier: u8) -> GsEndpoint {
    if tier == 2 {
        endpoint.player_hosted = true;
    }
    endpoint
}

#[derive(Clone)]
struct NodeMeta {
    region: String,
    label: String,
    host_name: String,
    max_seats: u16,
}

struct AuditState {
    verifier: AuditChainVerifier,
    pending: BTreeMap<u64, (JournalRecord, [u8; 32])>,
}

enum AuditStepErr {
    Chain(String),
    Persist(TxError),
}

/// A welcomed node link: shared by the control loop and the uni-stream workers, registered with the hub.
pub(crate) struct LiveSession {
    hub: LinkHub,
    session: Session,
    boot_id: Id16,
    gsid: i32,
    tier: u8,
    hello_max_seats: u16,
    meta: Mutex<NodeMeta>,
    observed_addr: Mutex<Option<SocketAddr>>,
    cert_sha256: [u8; 32],
    /// Bit 15 of its `Hello`.
    announced_classic: bool,
    /// Bits 15 and 14 of its `Hello`.
    announced_class7: bool,
    /// When this link was welcomed, on the hub's clock.
    up_since: Option<Ts>,
    endpoint: Mutex<GsEndpoint>,
    acked: Mutex<BTreeSet<u8>>,
    audit: Mutex<AuditState>,
    outbox: Outbox,
    strikes: Mutex<VecDeque<Instant>>,
    guard: DisconnectGuard,
    torn_down: AtomicBool,
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        self.teardown();
    }
}

impl LiveSession {
    pub(super) fn node_id(&self) -> &str {
        &self.session.node_id
    }

    pub(super) fn generation(&self) -> i64 {
        self.session.generation
    }

    pub(super) fn gsid(&self) -> i32 {
        self.gsid
    }

    pub(super) fn cert_sha256(&self) -> [u8; 32] {
        self.cert_sha256
    }

    /// Whether the node knows the forms of a 1.14d seat.
    pub(super) fn announced_classic(&self) -> bool {
        self.announced_classic
    }

    /// Whether a new 1.14d seat may go to this node: both sides have them switched on.
    pub(super) fn classic_seats(&self) -> bool {
        self.announced_classic && self.hub.classic_policy().is_some()
    }

    /// Whether a new class-7 1.14d seat may go to this node on its present link.
    pub(super) fn classic_class7(&self) -> bool {
        self.classic_seats() && self.announced_class7
    }

    pub(super) fn up_for(&self, now: Ts) -> Option<Duration> {
        self.up_since.map(|since| age(now, since))
    }

    pub(super) fn update_meta(&self, node: &Node) {
        let mut meta = lock(&self.meta);
        meta.region = node.region.clone();
        meta.label = node.label.clone();
        meta.host_name = node.host_name.clone();
        meta.max_seats = self
            .hello_max_seats
            .min(u16::try_from(node.max_seats).unwrap_or(u16::MAX));
    }

    pub(crate) fn update_observed_addr(&self, addr: SocketAddr) {
        *lock(&self.observed_addr) = Some(addr);
    }

    pub(super) fn online(&self) -> OnlineNode {
        let meta = lock(&self.meta).clone();
        OnlineNode {
            node_id: self.session.node_id.clone(),
            gsid: self.gsid,
            generation: self.session.generation,
            max_seats: meta.max_seats,
            endpoint: lock(&self.endpoint).clone(),
            cert_sha256: self.cert_sha256,
            acked_key_ids: lock(&self.acked).iter().copied().collect(),
            tier: self.tier,
            region: meta.region,
            label: meta.label,
            host_name: meta.host_name,
            observed_addr: *lock(&self.observed_addr),
            classic_seats: self.classic_seats(),
            classic_class7: self.classic_seats() && self.announced_class7,
        }
    }

    pub(super) fn supersede(&self) {
        self.outbox.force_close(Close::Lsup);
    }

    pub(super) fn force_close(&self, close: Close) {
        self.outbox.force_close(close);
        self.teardown();
    }

    pub(super) fn try_send(&self, frame: ControlFrame) -> bool {
        self.outbox.try_push(Outbound::Frame(frame))
    }

    pub(super) fn try_push(&self, out: Outbound) -> bool {
        self.outbox.try_push(out)
    }

    fn send(&self, frame: ControlFrame) {
        self.outbox.push(Outbound::Frame(frame));
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.outbox.terminal.closing().is_some()
    }

    /// A terminal close: dispatch stops and the transport closes now, before this returns; the queue only mirrors it.
    fn close(&self, close: Close) -> Flow {
        self.outbox.terminal.interrupt(close);
        let _ = self.outbox.try_push(Outbound::Close(close));
        Flow::Close(close)
    }

    /// A goodbye: dispatch stops, and the replies queued before it still reach the peer.
    fn close_gracefully(&self, close: Close) -> Flow {
        self.outbox.terminal.mark(close);
        self.outbox.push(Outbound::Close(close));
        Flow::Close(close)
    }

    /// `Flow::Close` when the connection already ended: nothing more is dispatched or committed.
    fn ended(&self) -> Option<Flow> {
        self.outbox.terminal.closing().map(Flow::Close)
    }

    fn tx<T>(&self, body: impl FnOnce(&mut Link<'_>) -> TxResult<T>) -> TxResult<T> {
        self.hub.link().with(|link| {
            // Recheck terminal state inside the store-locked boundary so a frame or save
            // that paused during decode or while waiting on the store lock cannot commit after close.
            if self.outbox.terminal.closing().is_some() {
                return Err(TxError::Invalid("link session closed"));
            }
            body(link)
        })
    }

    /// A refused or failed transaction: a violation closes the link, a busy store only skips the reply.
    fn fail(&self, error: TxError) -> Flow {
        if let Some(ended) = self.ended() {
            return ended;
        }
        match error {
            TxError::Refuse(refusal) => self.close(Close::of(refusal)),
            TxError::Busy(_) | TxError::SeqExhausted(_) => Flow::Continue,
            TxError::Invalid(_) => self.close(Close::Lpro),
            TxError::Store(error) => {
                eprintln!("link store failure on node {}: {error}", self.node_id());
                self.close(Close::Lref)
            }
        }
    }

    /// Run `body`; on a transaction error close or skip, otherwise let `then` queue the reply.
    fn answer<T>(&self, result: TxResult<T>, then: impl FnOnce(T)) -> Flow {
        match result {
            Ok(value) => {
                then(value);
                Flow::Continue
            }
            Err(error) => self.fail(error),
        }
    }

    pub(crate) fn on_frame(&self, frame: ControlFrame) -> Flow {
        if let Some(ended) = self.ended() {
            return ended;
        }
        macro_rules! int {
            ($value:expr) => {
                match convert::int($value) {
                    Ok(value) => value,
                    Err(violation) => {
                        eprintln!(
                            "link node {} violated the protocol: {}",
                            self.node_id(),
                            violation.0
                        );
                        return self.close(Close::Lpro);
                    }
                }
            };
        }
        let node = || self.node_id().to_owned();
        match frame {
            ControlFrame::Heartbeat(beat) => {
                *lock(&self.endpoint) = normalize_endpoint(beat.endpoint.clone(), self.tier);
                let Ok(req) = convert::heartbeat(&beat) else {
                    return self.close(Close::Lpro);
                };
                let result = self.tx(|l| l.renew(&self.session, &req));
                self.answer(result, |out| {
                    let mut verdicts: Vec<_> = out
                        .verdicts
                        .iter()
                        .map(|&(lease, verdict)| ctl::HeartbeatVerdict {
                            lease_id: uint(lease),
                            verdict: convert::heartbeat_verdict(verdict),
                        })
                        .collect();
                    verdicts.extend(out.unlisted_revoked.iter().map(|&lease| {
                        ctl::HeartbeatVerdict {
                            lease_id: uint(lease),
                            verdict: ctl::HeartbeatVerdictKind::Revoked,
                        }
                    }));
                    self.send(ControlFrame::HeartbeatAck(ctl::HeartbeatAck {
                        hb_seq: beat.hb_seq,
                        hub_unix_ms: self.hub.hub_unix_ms(),
                        granted_ttl_ms: u32::try_from(out.granted_ttl_ms).unwrap_or(0),
                        verdicts,
                        observed_addr: *lock(&self.observed_addr),
                    }));
                })
            }
            ControlFrame::GamesSnapshot { games } => {
                let Ok(entries) = convert::snapshot_entries(&games) else {
                    return self.close(Close::Lpro);
                };
                let result = self.tx(|l| l.games_snapshot(&self.session, &entries));
                self.answer(result, |out| {
                    let verdict_of = |game_uid: i64| {
                        out.verdicts
                            .iter()
                            .find(|(uid, _)| *uid == game_uid)
                            .map(|(_, verdict)| *verdict)
                    };
                    let reply = entries
                        .iter()
                        .map(|e| GameVerdict {
                            local_id: u16::try_from(e.local_id).unwrap_or(0),
                            game_uid: uint(e.game_uid),
                            verdict: match verdict_of(e.game_uid) {
                                Some(StoredVerdict::Keep) => GameVerdictKind::Keep,
                                _ => GameVerdictKind::Abort,
                            },
                        })
                        .collect();
                    self.send(ControlFrame::GamesVerdict { entries: reply });
                    self.hub.push_lobby(LobbyEvent::Snapshot {
                        node_id: node(),
                        gsid: self.gsid,
                        games: out.kept,
                    });
                    for &game_uid in &out.missing {
                        self.hub.push_lobby(LobbyEvent::GameAborted {
                            node_id: node(),
                            game_uid,
                        });
                    }
                })
            }
            ControlFrame::GameOpen(open) => {
                let game_uid = int!(open.game_uid);
                let local_id = i32::from(open.local_id);
                let result = self.tx(|l| l.open_game(&self.session, game_uid, local_id));
                self.answer(result, |out| match out {
                    OpenOutcome::Opened => {
                        self.send(ControlFrame::GameOpened {
                            local_id: open.local_id,
                            game_uid: open.game_uid,
                        });
                        self.hub.push_lobby(LobbyEvent::GameOpened {
                            node_id: node(),
                            gsid: self.gsid,
                            game_uid,
                            local_id,
                        });
                    }
                    OpenOutcome::Abort => self.send(ControlFrame::GamesVerdict {
                        entries: vec![GameVerdict {
                            local_id: open.local_id,
                            game_uid: open.game_uid,
                            verdict: GameVerdictKind::Abort,
                        }],
                    }),
                })
            }
            ControlFrame::GameClosed { game_uid } => {
                let uid = int!(game_uid);
                let result = self.tx(|l| l.close_game(&self.session, uid));
                self.answer(result, |out| {
                    if out == CloseOutcome::Closed {
                        self.hub.push_lobby(LobbyEvent::GameClosed {
                            node_id: node(),
                            game_uid: uid,
                        });
                    }
                })
            }
            ControlFrame::GameAbort { game_uid } => {
                let uid = int!(game_uid);
                let result = self.tx(|l| l.abort_game(&self.session, uid));
                self.answer(result, |_| {
                    self.hub.push_lobby(LobbyEvent::GameAborted {
                        node_id: node(),
                        game_uid: uid,
                    });
                })
            }
            ControlFrame::SeatClaim {
                lease_id,
                lease_epoch,
                nonce,
                attempt_id,
            } => {
                let (lease, epoch) = (int!(lease_id), int!(lease_epoch));
                let result = self.tx(|l| l.claim(&self.session, lease, epoch, &nonce, &attempt_id));
                self.answer(result, |out| {
                    self.send(ControlFrame::SeatClaimAck {
                        lease_id,
                        lease_epoch,
                        attempt_id,
                        verdict: match out {
                            ClaimOutcome::Admitting => SeatClaimVerdict::Admitting,
                            ClaimOutcome::Lost => SeatClaimVerdict::Lost,
                        },
                    });
                })
            }
            ControlFrame::SeatTake {
                lease_id,
                lease_epoch,
                attempt_id,
                user_hash,
                entitlements,
                negotiated_manifest,
            } => {
                let (lease, epoch) = (int!(lease_id), int!(lease_epoch));
                let ack = |verdict| ControlFrame::SeatTakeAck {
                    lease_id,
                    lease_epoch,
                    attempt_id,
                    verdict,
                };
                self.take_seat(lease, epoch, &attempt_id, &negotiated_manifest, ack, |l| {
                    l.take(
                        &self.session,
                        lease,
                        epoch,
                        &attempt_id,
                        &user_hash,
                        entitlements,
                    )
                })
            }
            ControlFrame::SeatTakeDevice(take) => {
                let (lease, epoch) = (int!(take.lease_id), int!(take.lease_epoch));
                let classic_seats = self.hub.classic_policy().is_some();
                if !self.announced_classic {
                    return self.close(Close::Lpro);
                }
                if !classic_seats {
                    // Closing the link over a seat from before the switch went off would hit every player of the node.
                    match self.tx(|l| l.read(|s| s.lease(lease))) {
                        Ok(Some(row)) if row.owner_node == self.node_id() && row.classic => {}
                        Ok(_) => return self.close(Close::Lpro),
                        Err(error) => return self.fail(error),
                    }
                }
                let ack = |verdict| ControlFrame::SeatTakeAck {
                    lease_id: take.lease_id,
                    lease_epoch: take.lease_epoch,
                    attempt_id: take.attempt_id,
                    verdict,
                };
                let request = DeviceTake {
                    lease_id: lease,
                    epoch,
                    attempt_id: take.attempt_id,
                    identity_ref: take.identity_ref,
                    device_key: take.device_key,
                };
                let manifest = &take.negotiated_manifest;
                self.take_seat(lease, epoch, &take.attempt_id, manifest, ack, |l| {
                    l.take_device(&self.session, &request, classic_seats)
                })
            }
            ControlFrame::SeatAbort {
                lease_id,
                lease_epoch,
                attempt_id,
                reason: _,
            } => {
                let (lease, epoch) = (int!(lease_id), int!(lease_epoch));
                let result = self.tx(|l| l.abort_seat(&self.session, lease, epoch, &attempt_id));
                self.answer(result, |out| {
                    self.send(ControlFrame::SeatAbortAck {
                        lease_id,
                        lease_epoch,
                        attempt_id,
                        ok: out != AbortOutcome::Rejected,
                    });
                })
            }
            ControlFrame::SeatOfferAck {
                lease_id,
                lease_epoch,
                ok,
            } => {
                let (lease, epoch) = (int!(lease_id), int!(lease_epoch));
                self.hub
                    .complete_offer(self.node_id(), self.generation(), lease, epoch, ok);
                Flow::Continue
            }
            ControlFrame::Entitlements {
                lease_id,
                lease_epoch,
                bits,
            } => {
                let (lease, epoch) = (int!(lease_id), int!(lease_epoch));
                let result = self.tx(|l| l.entitlements(&self.session, lease, epoch, bits));
                // A seat that is already gone has nothing to store: there is no reply frame.
                self.answer(result, |out| {
                    if out == EntOutcome::ClassicSeat {
                        eprintln!(
                            "link node {} reported entitlements for the 1.14d seat {lease}, not stored",
                            self.node_id()
                        );
                    }
                })
            }
            ControlFrame::Events { events } => {
                self.hub.push_lobby(LobbyEvent::RawEvents {
                    node_id: node(),
                    gsid: self.gsid,
                    events,
                });
                Flow::Continue
            }
            ControlFrame::Reply(body) => {
                self.hub.complete_rpc(
                    self.node_id(),
                    self.generation(),
                    body.request_id,
                    body.payload,
                );
                Flow::Continue
            }
            ControlFrame::SojEnroll {
                lease_id, game_uid, ..
            } => {
                let lease = int!(lease_id);
                let scope = self.hub.config().soj.scope;
                let result = self.tx(|l| {
                    l.read(|s| match s.lease(lease)? {
                        Some(row) if row.owner_node != self.node_id() => refuse(Refusal::Lpro),
                        _ => soj::t_soj_enroll(s, scope),
                    })
                });
                self.answer(result, |position| self.soj_answer(game_uid, position))
            }
            ControlFrame::SojPoll {
                game_uid,
                since_seq,
            } => {
                let (uid, since) = (int!(game_uid), int!(since_seq));
                let scope = self.hub.config().soj.scope;
                let result = self.tx(|l| {
                    l.read(|s| match s.game(uid)? {
                        Some(game) if !owns(&game, &self.session) => refuse(Refusal::Lpro),
                        _ => soj::t_soj_poll(s, scope, since),
                    })
                });
                self.answer(result, |position| self.soj_answer(game_uid, position))
            }
            ControlFrame::KeysAck { active_key_id } => {
                let result = self.tx(|l| l.ack_key(&self.session, i16::from(active_key_id)));
                self.answer(result, |out| {
                    if out == KeyAckOutcome::Acked {
                        lock(&self.acked).insert(active_key_id);
                    }
                })
            }
            ControlFrame::Goodbye { .. } => {
                self.send(ControlFrame::GoodbyeAck);
                self.close_gracefully(Close::Lbye)
            }
            // Hub-to-node frames, a second `Hello` and the rest of the node-only gaps.
            ControlFrame::Hello(_)
            | ControlFrame::Welcome(_)
            | ControlFrame::Refused(_)
            | ControlFrame::GamesVerdict { .. }
            | ControlFrame::GameOpened { .. }
            | ControlFrame::HeartbeatAck(_)
            | ControlFrame::Request(_)
            | ControlFrame::SeatOffer(_)
            | ControlFrame::ClassicSeatOffer(_)
            | ControlFrame::SeatClaimAck { .. }
            | ControlFrame::SeatTakeAck { .. }
            | ControlFrame::SeatAbortAck { .. }
            | ControlFrame::SaveReceipt(_)
            | ControlFrame::LeaseRevoked { .. }
            | ControlFrame::SeatEnd(_)
            | ControlFrame::SojAnswer { .. }
            | ControlFrame::KeysUpdate { .. }
            | ControlFrame::Drain { .. }
            | ControlFrame::PunchHint(_)
            | ControlFrame::GoodbyeAck => self.close(Close::Lpro),
        }
    }

    /// Answer a take. A player on another mod build never gets the seat.
    fn take_seat(
        &self,
        lease: i64,
        epoch: i64,
        attempt_id: &Id16,
        negotiated_manifest: &[u8; 32],
        ack: impl Fn(SeatTakeVerdict) -> ControlFrame,
        take: impl FnOnce(&mut Link<'_>) -> TxResult<TakeOutcome>,
    ) -> Flow {
        if self
            .hub
            .config()
            .expected_manifest
            .is_some_and(|expected| expected != *negotiated_manifest)
        {
            let aborted = self.tx(|l| l.abort_seat(&self.session, lease, epoch, attempt_id));
            if let Err(error @ TxError::Refuse(_)) = aborted {
                return self.fail(error);
            }
            self.send(ack(SeatTakeVerdict::Lost));
            return Flow::Continue;
        }
        let result = self.tx(take);
        self.answer(result, |out| {
            self.send(ack(match out {
                TakeOutcome::Active => SeatTakeVerdict::Active,
                TakeOutcome::Lost => SeatTakeVerdict::Lost,
                TakeOutcome::IdentityMismatch => SeatTakeVerdict::IdentityMismatch,
            }));
        })
    }

    /// The realm's sale ledger as the node reads it: `seq` is the sale number the answer covers.
    fn soj_answer(&self, game_uid: u64, position: SojPosition) {
        self.send(ControlFrame::SojAnswer {
            game_uid,
            seq: u64::from(position.sold),
            sold_total: u64::from(position.sold),
            spawned: position.spawned,
        });
    }

    /// One `D2SG` uni stream: strict decode, `T-SAVE`, then the receipt on the control stream.
    pub(crate) fn on_save_group(&self, bytes: &[u8]) -> Flow {
        if let Some(ended) = self.ended() {
            return ended;
        }
        let requires_stash = |lease_id: u64| -> LinkResult<bool> {
            let id = i64::try_from(lease_id).map_err(|_| LinkError::Protocol("lease id"))?;
            let row = self
                .tx(|l| l.read(|s| s.lease(id)))
                .map_err(|error| LinkError::Io(std::io::Error::other(error.to_string())))?;
            // An unknown lease is rejected durably by T-SAVE, not here.
            Ok(row.is_some_and(|lease| lease.requires_stash))
        };
        let Ok((group, digest)) = WireGroup::decode_with_digest(bytes, requires_stash) else {
            if let Some(ended) = self.ended() {
                return ended;
            }
            return self.on_bad_stream();
        };
        if let Some(ended) = self.ended() {
            return ended;
        }
        let Ok(save) = convert::save_group(&group, digest, self.hub.config().soj) else {
            return self.close(Close::Lpro);
        };
        match self.tx(|l| l.save(&self.session, &save)) {
            Ok(outcome) => {
                if let Some(ended) = self.ended() {
                    return ended;
                }
                self.send(ControlFrame::SaveReceipt(convert::receipt(
                    group.group_id,
                    &outcome,
                )));
                Flow::Continue
            }
            Err(TxError::Busy(_)) => {
                if let Some(ended) = self.ended() {
                    return ended;
                }
                self.send(ControlFrame::SaveReceipt(convert::receipt(
                    group.group_id,
                    &crate::native::link_pg::tx::save::SaveOutcome::Busy,
                )));
                Flow::Continue
            }
            Err(error) => self.fail(error),
        }
    }

    fn fail_audit_chain(&self, detail: String) -> Flow {
        eprintln!(
            "d2-gateway: link audit chain violation from node {} (tier {}): {detail}",
            self.node_id(),
            self.tier
        );
        let alert = AuditAlertRow {
            alert_id: 0,
            node_id: self.node_id().to_owned(),
            boot_id: Some(self.boot_id),
            game_uid: None,
            account: None,
            character_name: None,
            alert_kind: "audit_chain_broken".to_owned(),
            severity: if self.tier == 2 {
                "critical".to_owned()
            } else {
                "warn".to_owned()
            },
            detail,
            created_at: Ts::default(),
        };
        let _ = self.tx(|l| l.record_audit_alert(&alert));
        self.close(Close::Lpro)
    }

    fn verify_and_persist_audit(
        &self,
        verifier: &mut AuditChainVerifier,
        record: &JournalRecord,
        digest: [u8; 32],
    ) -> Result<(), AuditStepErr> {
        let verified = verifier
            .verify_decoded(record, digest)
            .map_err(|err| AuditStepErr::Chain(format!("{err:?}")))?;
        let row = AuditEventRow {
            node_id: self.node_id().to_owned(),
            boot_id: self.boot_id,
            seq: verified.seq,
            prev_hash: verified.prev_hash,
            event_hash: verified.event_hash,
            record_digest: verified.record_digest,
            kind: verified.event.kind.code(),
            hub_unix_ms: verified.event.hub_unix_ms,
            game_uid: verified.event.game_uid,
            lease_id: verified.event.lease_id,
            account_ref: verified.event.account_ref,
            character_name: verified.event.character,
            item_fingerprint: verified.event.item_fingerprint,
            amount_delta: verified.event.amount_delta,
            detail: verified.event.detail,
            recorded_at: Ts::default(),
        };
        self.tx(|l| l.record_audit_event(&row))
            .map_err(AuditStepErr::Persist)
    }

    /// Verify and persist one D10 `D2JR` audit journal record; a chain violation raises an alert and closes.
    pub(crate) fn on_journal(&self, bytes: &[u8]) -> Flow {
        if let Some(ended) = self.ended() {
            return ended;
        }
        let (record, digest) = match JournalRecord::decode_with_digest(bytes) {
            Ok(decoded) => decoded,
            Err(err) => return self.fail_audit_chain(format!("{:?}", AuditChainError::Wire(err))),
        };
        let mut state = lock(&self.audit);
        if let Some(ended) = self.ended() {
            return ended;
        }
        let expected = state.verifier.next_seq();
        if record.seq < expected {
            match self.tx(|l| l.audit_event(self.node_id(), self.boot_id, record.seq)) {
                Ok(Some(existing)) if bool::from(existing.record_digest.ct_eq(&digest)) => {
                    return Flow::Continue;
                }
                Ok(_) => {
                    drop(state);
                    return self.fail_audit_chain(format!(
                        "equivocation or missing record at seq {}",
                        record.seq
                    ));
                }
                Err(error) => {
                    drop(state);
                    if let Some(ended) = self.ended() {
                        return ended;
                    }
                    eprintln!(
                        "d2-gateway: link audit event lookup failure on node {}: {error}",
                        self.node_id()
                    );
                    return self.close(Close::Lref);
                }
            }
        }
        if record.seq > expected {
            if record.seq - expected > MAX_JOURNAL_REORDER as u64 {
                let err = AuditChainError::SeqMismatch {
                    expected,
                    got: record.seq,
                };
                drop(state);
                return self.fail_audit_chain(format!("{err:?}"));
            }
            if let Some((_, existing_digest)) = state.pending.get(&record.seq) {
                if bool::from(existing_digest.ct_eq(&digest)) {
                    return Flow::Continue;
                }
                drop(state);
                return self.fail_audit_chain(format!(
                    "equivocation in pending buffer at seq {}",
                    record.seq
                ));
            }
            state.pending.insert(record.seq, (record, digest));
            return Flow::Continue;
        }
        let mut step = self.verify_and_persist_audit(&mut state.verifier, &record, digest);
        while step.is_ok() {
            let next = state.verifier.next_seq();
            let Some((next_rec, next_dig)) = state.pending.remove(&next) else {
                break;
            };
            step = self.verify_and_persist_audit(&mut state.verifier, &next_rec, next_dig);
        }
        match step {
            Ok(()) => Flow::Continue,
            Err(AuditStepErr::Chain(detail)) => {
                drop(state);
                self.fail_audit_chain(detail)
            }
            Err(AuditStepErr::Persist(error)) => {
                drop(state);
                if let Some(ended) = self.ended() {
                    return ended;
                }
                eprintln!(
                    "d2-gateway: link audit event persist failure on node {}: {error}",
                    self.node_id()
                );
                self.close(Close::Lref)
            }
        }
    }

    /// A malformed or reset uni stream is dropped without a receipt; the second inside a minute ends the link.
    pub(crate) fn on_bad_stream(&self) -> Flow {
        if let Some(ended) = self.ended() {
            return ended;
        }
        let now = Instant::now();
        let mut strikes = lock(&self.strikes);
        strikes.retain(|at| now.duration_since(*at) < STRIKE_WINDOW);
        strikes.push_back(now);
        let over = strikes.len() >= STRIKES_TO_CLOSE;
        drop(strikes);
        if over {
            self.close(Close::Lpro)
        } else {
            Flow::Continue
        }
    }

    /// Every exit path: free the hub's connection guard and leave the live map only if still the current session.
    pub(crate) fn teardown(&self) {
        if self.torn_down.swap(true, Ordering::AcqRel) {
            return;
        }
        self.guard.release();
        self.hub.unregister(self);
    }
}

/// A `Hello` whose `T-HELLO` committed: the connection guard is held until a [`LiveSession`] takes it over.
pub(super) struct Admitted {
    guard: DisconnectGuard,
    generation: i64,
    welcome: Welcome,
}

impl Admitted {
    #[cfg(test)]
    pub(super) fn generation(&self) -> i64 {
        self.generation
    }
}

/// Whether the node whose `T-HELLO` committed `generation` may still be welcomed. A store failure means no.
pub(super) fn still_welcome(node: TxResult<Option<Node>>, generation: i64) -> Result<(), Close> {
    match node {
        Ok(Some(node)) if node.revoked_at.is_some() => Err(Close::Lrev),
        // Revoked and restored in between, or a newer `Hello` of this node was accepted.
        Ok(Some(node)) if node.link_epoch != generation => Err(Close::Lsup),
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(Close::Naut),
        Err(_) => Err(Close::Lref),
    }
}

/// The handshake half of a connection: it owns the connection's outbox until `Welcome` makes a [`LiveSession`].
pub(crate) struct Handler {
    hub: LinkHub,
    fingerprint: Option<[u8; 32]>,
    observed_addr: Option<SocketAddr>,
    outbox: Outbox,
    gate: Arc<HelloGate>,
    live: Option<Arc<LiveSession>>,
}

fn format_peer_fp(fingerprint: Option<[u8; 32]>) -> String {
    match fingerprint {
        Some(fp) => d2_transport::format_fingerprint_hex(&fp),
        None => "none".to_owned(),
    }
}

pub(super) fn format_non_hello_refusal(close: Close, fingerprint: Option<[u8; 32]>) -> String {
    format!(
        "link refused before hello: code={} reason=\"unexpected frame before hello\" peer={}",
        close.tag_str(),
        format_peer_fp(fingerprint),
    )
}

pub(super) fn format_hello_refusal(
    hello: &ctl::Hello,
    close: Close,
    why: &str,
    fingerprint: Option<[u8; 32]>,
    config: &HubConfig,
) -> String {
    let peer = format_peer_fp(fingerprint);
    let code = close.tag_str();
    let detail = match why {
        "mod manifest mismatch" => config.expected_manifest.map(|expected| {
            format!(
                " expected={} got={}",
                d2_transport::format_fingerprint_hex(&expected),
                d2_transport::format_fingerprint_hex(&hello.manifest),
            )
        }),
        "data hash mismatch" => config.expected_data_hash.map(|expected| {
            format!(
                " expected={} got={}",
                d2_transport::format_fingerprint_hex(&expected),
                d2_transport::format_fingerprint_hex(&hello.data_hash),
            )
        }),
        "link protocol mismatch" => Some(format!(
            " expected={} got={}",
            config.expected_protocol, hello.protocol,
        )),
        "link version mismatch" => Some(format!(
            " expected={} got={}",
            d2_link::LINK_PROTOCOL_VERSION,
            hello.version,
        )),
        "no supported edition" => Some(format!(
            " supported=0x{:x} got=0x{:x}",
            config.supported_editions, hello.edition_mask,
        )),
        _ => None,
    };
    let detail = detail.as_deref().unwrap_or("");
    format!(
        "link hello refused: node={:?} code={code} reason={why:?} peer={peer}{detail}",
        hello.node_id,
    )
}

impl Handler {
    /// A handler whose `Hello` deadline starts now; `fingerprint` is the mTLS peer certificate's SHA-256 (`None`: no certificate).
    #[cfg(test)]
    pub(crate) fn new(hub: LinkHub, fingerprint: Option<[u8; 32]>) -> (Self, Inbox) {
        let deadline = Instant::now() + hub.config().hello_deadline;
        Self::with_deadline(hub, fingerprint, None, deadline)
    }

    /// As [`Handler::new`], with the peer's reflexive address and the connection's absolute `Hello` deadline.
    pub(crate) fn with_deadline(
        hub: LinkHub,
        fingerprint: Option<[u8; 32]>,
        observed_addr: Option<SocketAddr>,
        deadline: Instant,
    ) -> (Self, Inbox) {
        let (outbox, inbox) = outbox();
        (
            Self {
                hub,
                fingerprint,
                observed_addr,
                outbox,
                gate: HelloGate::new(deadline),
                live: None,
            },
            inbox,
        )
    }

    pub(crate) fn gate(&self) -> &Arc<HelloGate> {
        &self.gate
    }

    pub(crate) fn terminal(&self) -> &Arc<Terminal> {
        &self.outbox.terminal
    }

    /// Queue a close behind everything already queued; the connection's writer performs it.
    pub(crate) fn end(&self, close: Close) {
        self.outbox.terminal.mark(close);
        self.outbox.push(Outbound::Close(close));
    }

    /// Close the transport right now, ahead of anything queued.
    pub(crate) fn terminate(&self, close: Close) {
        self.outbox.terminal.interrupt(close);
    }

    pub(crate) fn live(&self) -> Option<&Arc<LiveSession>> {
        self.live.as_ref()
    }

    pub(crate) fn refresh_observed_addr(&mut self, addr: Option<SocketAddr>) {
        let Some(addr) = addr else {
            return;
        };
        self.observed_addr = Some(addr);
        if let Some(live) = &self.live {
            live.update_observed_addr(addr);
        }
    }

    pub(crate) fn on_frame(&mut self, frame: ControlFrame) -> Flow {
        match (&self.live, frame) {
            (None, ControlFrame::Hello(hello)) => self.hello(&hello),
            (None, _) => {
                eprintln!(
                    "{}",
                    format_non_hello_refusal(Close::Lpro, self.fingerprint)
                );
                self.refuse_unwelcomed(Close::Lpro)
            }
            (Some(live), frame) => live.on_frame(frame),
        }
    }

    fn refuse_unwelcomed(&self, close: Close) -> Flow {
        self.end(close);
        Flow::Close(close)
    }

    fn refuse(&self, hello: &ctl::Hello, close: Close, why: &str) -> Flow {
        eprintln!(
            "{}",
            format_hello_refusal(hello, close, why, self.fingerprint, self.hub.config())
        );
        self.outbox
            .push(Outbound::Frame(ControlFrame::Refused(ctl::Refused {
                hello_nonce: hello.hello_nonce,
                attempt_no: hello.attempt_no,
                code: close.code(),
                reason: why.to_owned(),
            })));
        self.refuse_unwelcomed(close)
    }

    fn hello(&mut self, hello: &ctl::Hello) -> Flow {
        match self.admit_hello(hello) {
            Ok(admitted) => self.activate(hello, admitted),
            Err(flow) => flow,
        }
    }

    /// Everything up to and including `T-HELLO`: a refusal here has changed nothing in the store.
    pub(super) fn admit_hello(&mut self, hello: &ctl::Hello) -> Result<Admitted, Flow> {
        let Some(fingerprint) = self.fingerprint else {
            return Err(self.refuse(hello, Close::Naut, "no client certificate"));
        };
        if let Err(why) = self.hub.config().compatible(hello) {
            return Err(self.refuse(hello, Close::Lref, why));
        }
        let Ok(req) = convert::hello_req(hello, fingerprint) else {
            return Err(self.refuse(hello, Close::Lpro, "malformed hello"));
        };
        match self.hub.link().with(|l| l.hello(&req)) {
            Ok(HelloOutcome::Welcome(welcome)) => Ok(Admitted {
                // Installed before anything else can fail: every exit past this point releases the guard.
                guard: DisconnectGuard::new(
                    self.hub.clone(),
                    Session {
                        node_id: hello.node_id.clone(),
                        generation: welcome.generation,
                        boot_id: hello.boot_id.to_vec(),
                    },
                ),
                generation: welcome.generation,
                welcome,
            }),
            Ok(HelloOutcome::Refused(refusal)) => {
                Err(self.refuse(hello, Close::of(refusal), Close::of(refusal).reason()))
            }
            Err(TxError::Store(error)) => {
                eprintln!("link store failure during hello: {error}");
                Err(self.refuse(hello, Close::Lref, "hub store unavailable"))
            }
            Err(_) => Err(self.refuse(hello, Close::Lref, "hub busy")),
        }
    }

    /// Make the committed `Hello` a live session, or refuse it; `admitted` is released on every refusal.
    pub(super) fn activate(&mut self, hello: &ctl::Hello, admitted: Admitted) -> Flow {
        let Some(fingerprint) = self.fingerprint else {
            return self.refuse(hello, Close::Naut, "no client certificate");
        };
        let read = self.hub.link().with(|l| {
            l.read(|s| {
                let node = s.node(&hello.node_id)?;
                let mut acked = BTreeSet::new();
                for key in s.ticket_keys()? {
                    if s.key_acked(&hello.node_id, key.key_id)?
                        && let Ok(id) = u8::try_from(key.key_id)
                    {
                        acked.insert(id);
                    }
                }
                let latest_audit = s.latest_audit_event(&hello.node_id, hello.boot_id)?;
                Ok((node, acked, latest_audit))
            })
        });
        let Ok((Some(node), acked, latest_audit)) = read else {
            return self.refuse(hello, Close::Lref, "hub store unavailable");
        };
        if !self.gate.admits() {
            return self.refuse(hello, Close::Lpro, "hello deadline passed");
        }
        let tier = u8::try_from(node.tier).unwrap_or(1);
        let audit_verifier = match latest_audit {
            Some(last) => {
                AuditChainVerifier::from_checkpoint(last.seq.saturating_add(1), last.record_digest)
            }
            None => AuditChainVerifier::new(),
        };
        let Admitted {
            guard,
            generation,
            welcome,
        } = admitted;
        let max_seats = hello
            .max_seats
            .min(u16::try_from(node.max_seats).unwrap_or(u16::MAX));
        let live = Arc::new(LiveSession {
            hub: self.hub.clone(),
            session: guard.session.clone(),
            boot_id: hello.boot_id,
            gsid: node.gsid,
            tier,
            hello_max_seats: hello.max_seats,
            meta: Mutex::new(NodeMeta {
                region: node.region,
                label: node.label,
                host_name: node.host_name,
                max_seats,
            }),
            observed_addr: Mutex::new(self.observed_addr),
            cert_sha256: fingerprint,
            announced_classic: hello.accepts_classic_seats(),
            announced_class7: hello.accepts_classic_class7(),
            up_since: self.hub.auth_now(),
            endpoint: Mutex::new(normalize_endpoint(hello.endpoint.clone(), tier)),
            acked: Mutex::new(acked),
            audit: Mutex::new(AuditState {
                verifier: audit_verifier,
                pending: BTreeMap::new(),
            }),
            outbox: self.outbox.clone(),
            strikes: Mutex::new(VecDeque::new()),
            guard,
            torn_down: AtomicBool::new(false),
        });
        let frame = ControlFrame::Welcome(ctl::Welcome {
            hello_nonce: hello.hello_nonce,
            attempt_no: hello.attempt_no,
            gen_: uint(generation),
            incarnation: welcome.incarnation,
            hub_unix_ms: self.hub.hub_unix_ms(),
            heartbeat_ms: self.hub.config().heartbeat_ms,
            ttl_ms: u32::try_from(node.lease_ttl_ms).unwrap_or(0),
            margin_ms: self.hub.margin_ms(),
            keys: self.hub.public_keys(),
            verdicts: convert::welcome_verdicts(&welcome.verdicts),
            observed_addr: self.observed_addr,
        });
        // `Welcome` is queued as the session becomes visible, so nothing the hub pushes can overtake it.
        let outbox = self.outbox.clone();
        // The last look at the store happens under the session lock. A revocation that commits before it is seen here,
        // and one that commits after it finds the registered session, because closing a link takes the same lock.
        let registered = self.hub.register(&live, || {
            still_welcome(self.hub.link().with(|l| l.node(&hello.node_id)), generation)?;
            outbox.push(Outbound::Frame(frame));
            outbox.push(Outbound::Promote);
            Ok(())
        });
        if let Err(close) = registered {
            return self.refuse(hello, close, close.reason());
        }
        self.live = Some(live);
        Flow::Continue
    }
}

impl Drop for Handler {
    fn drop(&mut self) {
        if let Some(live) = &self.live {
            live.teardown();
        }
    }
}
