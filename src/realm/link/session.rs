//! One node connection: the `Hello` handshake, then every control frame and uni-stream record as a `d2link` transaction.
//!
//! The handler is transport-free: it returns what to close with and queues every reply on an ordered outbox.

use std::{
    collections::{BTreeSet, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    time::{Duration, Instant},
};

use d2_link::{
    LinkError, LinkResult, SaveGroup as WireGroup,
    control::{
        self as ctl, ControlFrame, GameVerdict, GameVerdictKind, SeatClaimVerdict, SeatTakeVerdict,
    },
    streams::JournalRecord,
};
use d2_realm::GsEndpoint;

use super::{
    convert::{self, uint},
    hub::{LinkHub, LobbyEvent, OnlineNode},
};
use crate::native::link_pg::{
    TxError, TxResult,
    link::Link,
    model::Refusal,
    tx::{
        Session,
        games::{CloseOutcome, GameVerdict as StoredVerdict, OpenOutcome},
        hello::HelloOutcome,
        lease::{AbortOutcome, ClaimOutcome, KeyAckOutcome, TakeOutcome},
        owns,
    },
};

/// Two malformed or reset uni streams inside this window end the link.
const STRIKE_WINDOW: Duration = Duration::from_secs(60);
const STRIKES_TO_CLOSE: usize = 2;
const OUTBOUND_DEPTH: usize = 256;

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

/// The queueing end of a connection, shared by its handler and the hub.
#[derive(Clone)]
pub(crate) struct Outbox {
    queue: SyncSender<Outbound>,
    forced: Arc<Mutex<Option<Close>>>,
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
        lock(&self.forced).get_or_insert(close);
        let _ = self.queue.try_send(Outbound::Wake);
    }
}

/// The writer end: what the transport drains.
pub(crate) struct Inbox {
    queue: Receiver<Outbound>,
    forced: Arc<Mutex<Option<Close>>>,
}

impl Inbox {
    pub(crate) fn recv(&self, wait: Duration) -> Result<Outbound, RecvTimeoutError> {
        self.queue.recv_timeout(wait)
    }

    pub(crate) fn forced_close(&self) -> Option<Close> {
        *lock(&self.forced)
    }

    /// Everything queued right now, without waiting.
    #[cfg(test)]
    pub(crate) fn drain(&self) -> Vec<Outbound> {
        self.queue.try_iter().collect()
    }
}

fn outbox() -> (Outbox, Inbox) {
    let (queue, rx) = mpsc::sync_channel(OUTBOUND_DEPTH);
    let forced = Arc::new(Mutex::new(None));
    (
        Outbox {
            queue,
            forced: Arc::clone(&forced),
        },
        Inbox { queue: rx, forced },
    )
}

/// A welcomed node link: shared by the control loop and the uni-stream workers, registered with the hub.
pub(crate) struct LiveSession {
    hub: LinkHub,
    session: Session,
    gsid: i32,
    max_seats: u16,
    cert_sha256: [u8; 32],
    endpoint: Mutex<GsEndpoint>,
    acked: Mutex<BTreeSet<u8>>,
    outbox: Outbox,
    strikes: Mutex<VecDeque<Instant>>,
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

    pub(super) fn online(&self) -> OnlineNode {
        OnlineNode {
            node_id: self.session.node_id.clone(),
            gsid: self.gsid,
            generation: self.session.generation,
            max_seats: self.max_seats,
            endpoint: lock(&self.endpoint).clone(),
            cert_sha256: self.cert_sha256,
            acked_key_ids: lock(&self.acked).iter().copied().collect(),
        }
    }

    pub(super) fn supersede(&self) {
        self.outbox.force_close(Close::Lsup);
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

    fn close(&self, close: Close) -> Flow {
        self.outbox.push(Outbound::Close(close));
        Flow::Close(close)
    }

    fn tx<T>(&self, body: impl FnOnce(&mut Link<'_>) -> TxResult<T>) -> TxResult<T> {
        self.hub.link().with(body)
    }

    /// A refused or failed transaction: a violation closes the link, a busy store only skips the reply.
    fn fail(&self, error: TxError) -> Flow {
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
                *lock(&self.endpoint) = beat.endpoint.clone();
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
                    let kept = entries
                        .iter()
                        .filter(|e| verdict_of(e.game_uid) == Some(StoredVerdict::Keep))
                        .cloned()
                        .collect();
                    self.hub.push_lobby(LobbyEvent::Snapshot {
                        node_id: node(),
                        gsid: self.gsid,
                        games: kept,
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
                if self
                    .hub
                    .config()
                    .expected_manifest
                    .is_some_and(|expected| expected != negotiated_manifest)
                {
                    // A player on another mod build never takes the seat.
                    let aborted =
                        self.tx(|l| l.abort_seat(&self.session, lease, epoch, &attempt_id));
                    if let Err(error @ TxError::Refuse(_)) = aborted {
                        return self.fail(error);
                    }
                    self.send(ack(SeatTakeVerdict::Lost));
                    return Flow::Continue;
                }
                let result = self.tx(|l| {
                    l.take(
                        &self.session,
                        lease,
                        epoch,
                        &attempt_id,
                        &user_hash,
                        entitlements,
                    )
                });
                self.answer(result, |out| {
                    self.send(ack(match out {
                        TakeOutcome::Active => SeatTakeVerdict::Active,
                        TakeOutcome::Lost => SeatTakeVerdict::Lost,
                        TakeOutcome::IdentityMismatch => SeatTakeVerdict::IdentityMismatch,
                    }));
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
                self.answer(result, |_| ())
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
                match self.tx(|l| l.read(|s| s.lease(lease))) {
                    Ok(Some(row)) if row.owner_node != self.node_id() => self.close(Close::Lpro),
                    other => self.answer(other, |_| self.soj_answer(game_uid, 0)),
                }
            }
            ControlFrame::SojPoll {
                game_uid,
                since_seq,
            } => {
                let uid = int!(game_uid);
                let row = self.tx(|l| l.read(|s| s.game(uid)));
                match row {
                    Ok(Some(game)) if !owns(&game, &self.session) => self.close(Close::Lpro),
                    other => self.answer(other, |_| self.soj_answer(game_uid, since_seq)),
                }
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
                self.close(Close::Lbye)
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
            | ControlFrame::SeatClaimAck { .. }
            | ControlFrame::SeatTakeAck { .. }
            | ControlFrame::SeatAbortAck { .. }
            | ControlFrame::SaveReceipt(_)
            | ControlFrame::LeaseRevoked { .. }
            | ControlFrame::SojAnswer { .. }
            | ControlFrame::KeysUpdate { .. }
            | ControlFrame::Drain { .. }
            | ControlFrame::GoodbyeAck => self.close(Close::Lpro),
        }
    }

    /// The realm's sale ledger is not on the link yet: a node is told nothing has sold or spawned.
    fn soj_answer(&self, game_uid: u64, seq: u64) {
        self.send(ControlFrame::SojAnswer {
            game_uid,
            seq,
            sold_total: 0,
            spawned: false,
        });
    }

    /// One `D2SG` uni stream: strict decode, `T-SAVE`, then the receipt on the control stream.
    pub(crate) fn on_save_group(&self, bytes: &[u8]) -> Flow {
        let requires_stash = |lease_id: u64| -> LinkResult<bool> {
            let id = i64::try_from(lease_id).map_err(|_| LinkError::Protocol("lease id"))?;
            let row = self
                .tx(|l| l.read(|s| s.lease(id)))
                .map_err(|error| LinkError::Io(std::io::Error::other(error.to_string())))?;
            // An unknown lease is rejected durably by T-SAVE, not here.
            Ok(row.is_some_and(|lease| lease.requires_stash))
        };
        let Ok((group, digest)) = WireGroup::decode_with_digest(bytes, requires_stash) else {
            return self.on_bad_stream();
        };
        let Ok(save) = convert::save_group(&group, digest, self.hub.config().soj) else {
            return self.close(Close::Lpro);
        };
        match self.tx(|l| l.save(&self.session, &save)) {
            Ok(outcome) => {
                self.send(ControlFrame::SaveReceipt(convert::receipt(
                    group.group_id,
                    &outcome,
                )));
                Flow::Continue
            }
            Err(TxError::Busy(_)) => {
                self.send(ControlFrame::SaveReceipt(convert::receipt(
                    group.group_id,
                    &crate::native::link_pg::tx::save::SaveOutcome::Busy,
                )));
                Flow::Continue
            }
            Err(error) => self.fail(error),
        }
    }

    /// One `D2JR` stream: checked and accepted, kept nowhere yet.
    pub(crate) fn on_journal(&self, bytes: &[u8]) -> Flow {
        match JournalRecord::decode(bytes) {
            Ok(_) => Flow::Continue,
            Err(_) => self.on_bad_stream(),
        }
    }

    /// A malformed or reset uni stream is dropped without a receipt; the second inside a minute ends the link.
    pub(crate) fn on_bad_stream(&self) -> Flow {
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
        let _ = self.tx(|l| {
            l.disconnect(&self.session);
            Ok(())
        });
        self.hub.unregister(self);
    }
}

/// The handshake half of a connection: it owns the connection's outbox until `Welcome` makes a [`LiveSession`].
pub(crate) struct Handler {
    hub: LinkHub,
    fingerprint: Option<[u8; 32]>,
    outbox: Outbox,
    live: Option<Arc<LiveSession>>,
}

impl Handler {
    /// `fingerprint` is the mTLS peer certificate's SHA-256, `None` when the transport saw no certificate.
    pub(crate) fn new(hub: LinkHub, fingerprint: Option<[u8; 32]>) -> (Self, Inbox) {
        let (outbox, inbox) = outbox();
        (
            Self {
                hub,
                fingerprint,
                outbox,
                live: None,
            },
            inbox,
        )
    }

    /// Queue a close behind everything already queued; the connection's writer performs it.
    pub(crate) fn end(&self, close: Close) {
        self.outbox.push(Outbound::Close(close));
    }

    pub(crate) fn live(&self) -> Option<&Arc<LiveSession>> {
        self.live.as_ref()
    }

    pub(crate) fn on_frame(&mut self, frame: ControlFrame) -> Flow {
        match (&self.live, frame) {
            (None, ControlFrame::Hello(hello)) => self.hello(&hello),
            (None, _) => self.refuse_unwelcomed(Close::Lpro),
            (Some(live), frame) => live.on_frame(frame),
        }
    }

    fn refuse_unwelcomed(&self, close: Close) -> Flow {
        self.outbox.push(Outbound::Close(close));
        Flow::Close(close)
    }

    fn refuse(&self, hello: &ctl::Hello, close: Close, why: &str) -> Flow {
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
        let Some(fingerprint) = self.fingerprint else {
            return self.refuse(hello, Close::Naut, "no client certificate");
        };
        if self
            .hub
            .config()
            .expected_manifest
            .is_some_and(|expected| expected != hello.manifest)
        {
            return self.refuse(hello, Close::Lref, "mod manifest mismatch");
        }
        let Ok(req) = convert::hello_req(hello, fingerprint) else {
            return self.refuse(hello, Close::Lpro, "malformed hello");
        };
        match self.hub.link().with(|l| l.hello(&req)) {
            Ok(HelloOutcome::Welcome(welcome)) => self.welcomed(hello, fingerprint, &welcome),
            Ok(HelloOutcome::Refused(refusal)) => {
                self.refuse(hello, Close::of(refusal), Close::of(refusal).reason())
            }
            Err(TxError::Store(error)) => {
                eprintln!("link store failure during hello: {error}");
                self.refuse(hello, Close::Lref, "hub store unavailable")
            }
            Err(_) => self.refuse(hello, Close::Lref, "hub busy"),
        }
    }

    fn welcomed(
        &mut self,
        hello: &ctl::Hello,
        fingerprint: [u8; 32],
        welcome: &crate::native::link_pg::tx::hello::Welcome,
    ) -> Flow {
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
                Ok((node, acked))
            })
        });
        let Ok((Some(node), acked)) = read else {
            return self.refuse(hello, Close::Lref, "hub store unavailable");
        };
        let live = Arc::new(LiveSession {
            hub: self.hub.clone(),
            session: Session {
                node_id: hello.node_id.clone(),
                generation: welcome.generation,
                boot_id: hello.boot_id.to_vec(),
            },
            gsid: node.gsid,
            max_seats: hello
                .max_seats
                .min(u16::try_from(node.max_seats).unwrap_or(u16::MAX)),
            cert_sha256: fingerprint,
            endpoint: Mutex::new(hello.endpoint.clone()),
            acked: Mutex::new(acked),
            outbox: self.outbox.clone(),
            strikes: Mutex::new(VecDeque::new()),
            torn_down: AtomicBool::new(false),
        });
        // `Welcome` is queued before the session is visible, so nothing the hub pushes can overtake it.
        self.outbox
            .push(Outbound::Frame(ControlFrame::Welcome(ctl::Welcome {
                hello_nonce: hello.hello_nonce,
                attempt_no: hello.attempt_no,
                gen_: uint(welcome.generation),
                incarnation: welcome.incarnation,
                hub_unix_ms: self.hub.hub_unix_ms(),
                heartbeat_ms: self.hub.config().heartbeat_ms,
                ttl_ms: u32::try_from(node.lease_ttl_ms).unwrap_or(0),
                margin_ms: self.hub.margin_ms(),
                keys: self.hub.public_keys(),
                verdicts: convert::welcome_verdicts(&welcome.verdicts),
            })));
        self.outbox.push(Outbound::Promote);
        self.hub.register(&live);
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
