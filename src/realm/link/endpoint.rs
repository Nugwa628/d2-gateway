//! The dedicated `udp/6114` node endpoint: `d2-node/1` only, mandatory mTLS, a `Hello` deadline and bounded uni-stream ingest.

use std::{
    io::{self, Read},
    net::SocketAddr,
    sync::{Arc, mpsc},
    thread::{self, JoinHandle, Scope},
    time::{Duration, Instant},
};

use d2_link::{
    LinkError, MAGIC_JOURNAL, MAGIC_SAVE_GROUP, MAX_JOURNAL_LEN, MAX_SAVE_GROUP_LEN,
    control::ControlFrame, read_control_frame, write_control_frame,
};
use d2_transport::quic::{
    Identity, QuicConn, QuicEndpoint, QuicListener, QuicRecvStream, QuicStream,
    ServerEndpointConfig,
};

use super::{
    hub::LinkHub,
    session::{Close, Flow, Handler, HelloGate, Inbox, LiveSession, Outbound, PromoteError},
};
use crate::host::StopHandle;

const MAX_CONNECTIONS: usize = 64;
/// Authenticated-but-unwelcomed connections: per client certificate and in total.
pub(crate) const UNWELCOMED_PER_FINGERPRINT: usize = 1;
pub(crate) const UNWELCOMED_TOTAL: usize = 8;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_DRAIN: Duration = Duration::from_secs(2);
const WRITER_TICK: Duration = Duration::from_millis(100);
const INGEST_DEADLINE: Duration = Duration::from_secs(120);
const OFFER_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const OFFER_DRAIN: Duration = Duration::from_secs(30);

pub(crate) struct Endpoint {
    endpoint: Arc<QuicEndpoint>,
    listener: QuicListener,
    hub: LinkHub,
}

impl Endpoint {
    /// Bind `d2-node/1` (no ping ALPN) with the hub's live certificate allowlist.
    pub(crate) fn bind(
        bind: SocketAddr,
        identity: Identity,
        threads: usize,
        hub: &LinkHub,
    ) -> io::Result<Self> {
        let mut config = ServerEndpointConfig::node(bind, identity, hub.allowlist());
        config.worker_threads = threads;
        config.max_unwelcomed_per_fingerprint = UNWELCOMED_PER_FINGERPRINT;
        config.max_unwelcomed_total = UNWELCOMED_TOTAL;
        let (endpoint, listener) = QuicEndpoint::server(config)?;
        endpoint.enable_reach_echo(hub.reach_echo_key());
        Ok(Self {
            endpoint,
            listener,
            hub: hub.clone(),
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> d2_transport::quic::ServerStats {
        self.endpoint.server_stats()
    }

    /// Accept node connections until `stop`; each runs on its own worker.
    pub(crate) fn serve(&self, stop: &StopHandle) -> io::Result<()> {
        self.listener.set_nonblocking(true)?;
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let result = loop {
            if stop.is_requested() {
                break Ok(());
            }
            workers.retain(|worker| !worker.is_finished());
            match self.listener.accept_conn() {
                Ok(conn) if workers.len() >= MAX_CONNECTIONS => {
                    conn.close(Close::Lref.code(), b"hub busy");
                }
                Ok(conn) => {
                    let hub = self.hub.clone();
                    let worker = thread::Builder::new()
                        .name("link-node".into())
                        .spawn(move || serve_connection(&hub, &conn));
                    match worker {
                        Ok(worker) => workers.push(worker),
                        Err(error) => break Err(error),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => break Err(error),
            }
        };
        self.endpoint.close();
        for worker in workers {
            let _ = worker.join();
        }
        result
    }
}

fn close_with(conn: &QuicConn, close: Close) {
    conn.close(close.code(), close.reason().as_bytes());
}

/// Reads against one overall deadline, so a client dripping bytes cannot stretch it.
struct Until<'a> {
    stream: &'a mut QuicStream,
    deadline: Instant,
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "hello deadline"))?;
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

fn sanitize_observed_addr(addr: SocketAddr) -> Option<SocketAddr> {
    let addr = d2_transport::udp::canonical_addr(addr);
    if addr.port() != 0
        && !addr.ip().is_unspecified()
        && d2_transport::udp::validate_endpoint_ip(addr.ip()).is_ok()
    {
        Some(addr)
    } else {
        None
    }
}

fn serve_connection(hub: &LinkHub, conn: &QuicConn) {
    let hello_deadline = Instant::now() + hub.config().hello_deadline;
    let Some(fingerprint) = conn.peer_fingerprint() else {
        return close_with(conn, Close::Naut);
    };
    let peer_addr = sanitize_observed_addr(conn.remote_address());
    let Ok(mut stream) = conn.accept_bi() else {
        return;
    };
    if stream.stream_id() != 0 {
        return close_with(conn, Close::Lpro);
    }
    let hello = match read_control_frame(&mut Until {
        stream: &mut stream,
        deadline: hello_deadline,
    }) {
        Ok(hello @ ControlFrame::Hello(_)) => hello,
        Ok(_) => return close_with(conn, Close::Lpro),
        Err(LinkError::Protocol(_)) => return close_with(conn, Close::Lpro),
        Err(LinkError::Io(error)) if error.kind() == io::ErrorKind::TimedOut => {
            return close_with(conn, Close::Lpro);
        }
        Err(_) => return,
    };
    let Ok(writer_stream) = stream.try_clone() else {
        return close_with(conn, Close::Lref);
    };
    let (mut handler, inbox) =
        Handler::with_deadline(hub.clone(), Some(fingerprint), peer_addr, hello_deadline);
    let closer = conn.clone();
    handler
        .terminal()
        .set_hook(move |close| close_with(&closer, close));
    let gate = Arc::clone(handler.gate());
    let (promoted_tx, promoted_rx) = mpsc::channel();
    thread::scope(|scope| {
        let writer = thread::Builder::new()
            .name("link-node-writer".into())
            .spawn_scoped(scope, {
                let gate = Arc::clone(&gate);
                move || write_loop(conn, writer_stream, &inbox, &gate, &promoted_tx)
            });
        if writer.is_err() {
            return close_with(conn, Close::Lref);
        }
        if handler.on_frame(hello) != Flow::Continue {
            return;
        }
        let Some(live) = handler.live().cloned() else {
            return;
        };
        let promoted = promoted_rx.recv_timeout(gate.remaining()).is_ok();
        if !promoted && gate.expire() {
            handler.terminate(Close::Lpro);
            return;
        }
        let ingest = thread::Builder::new()
            .name("link-node-ingest".into())
            .spawn_scoped(scope, move || ingest_loop(scope, hub, conn, &live));
        if ingest.is_err() {
            handler.terminate(Close::Lref);
            return;
        }
        let _ = stream.set_read_timeout(None);
        control_loop(conn, &mut handler, &mut stream);
        handler.end(Close::Lbye);
    });
}

/// Every control frame after `Welcome`; any wire violation closes with `LPRO`.
fn control_loop(conn: &QuicConn, handler: &mut Handler, stream: &mut QuicStream) {
    loop {
        match read_control_frame(stream) {
            Ok(frame) => {
                handler.refresh_observed_addr(sanitize_observed_addr(conn.remote_address()));
                if handler.on_frame(frame) != Flow::Continue {
                    return;
                }
            }
            Err(LinkError::Protocol(_)) => {
                handler.terminate(Close::Lpro);
                return;
            }
            Err(_) => return,
        }
    }
}

fn write_frame(stream: &mut QuicStream, frame: &ControlFrame) -> io::Result<()> {
    use std::io::Write;
    write_control_frame(stream, frame).map_err(|error| match error {
        LinkError::Io(error) => error,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    })?;
    stream.flush()
}

fn send_record(conn: &QuicConn, record: &[u8]) -> io::Result<()> {
    let mut uni = conn.open_uni(OFFER_OPEN_TIMEOUT)?;
    uni.set_write_timeout(Some(WRITE_TIMEOUT));
    uni.write_all(record)?;
    uni.finish_and_drain(OFFER_DRAIN)
}

/// `Welcome` goes out only before the `Hello` deadline, and its write cannot run past it.
fn write_welcome(
    stream: &mut QuicStream,
    gate: &HelloGate,
    frame: &ControlFrame,
) -> Result<(), Close> {
    if !gate.admits() {
        return Err(Close::Lpro);
    }
    let window = gate
        .remaining()
        .min(WRITE_TIMEOUT)
        .max(Duration::from_millis(1));
    stream
        .set_write_timeout(Some(window))
        .map_err(|_| Close::Lref)?;
    let written = write_frame(stream, frame);
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    written.map_err(|_| {
        if gate.admits() {
            Close::Lref
        } else {
            Close::Lpro
        }
    })
}

/// Drains the outbox in order. `Promote` follows `Welcome`, so credit is raised only once `Welcome` is written.
fn write_loop(
    conn: &QuicConn,
    mut stream: QuicStream,
    inbox: &Inbox,
    gate: &HelloGate,
    promoted: &mpsc::Sender<()>,
) {
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    loop {
        if let Some(close) = inbox.forced_close() {
            return close_with(conn, close);
        }
        if conn.is_closed() {
            return;
        }
        let failed = match inbox.recv(WRITER_TICK) {
            Ok(Outbound::Frame(frame @ ControlFrame::Welcome(_))) => {
                match write_welcome(&mut stream, gate, &frame) {
                    Ok(()) => false,
                    Err(close) => return inbox.terminal().interrupt(close),
                }
            }
            Ok(Outbound::Frame(frame)) => write_frame(&mut stream, &frame).is_err(),
            Ok(Outbound::Offer { frame, record }) => {
                write_frame(&mut stream, &frame).is_err() || send_record(conn, &record).is_err()
            }
            Ok(Outbound::Promote) => match gate.promote(|| conn.promote_authenticated_node()) {
                Ok(()) => {
                    let _ = promoted.send(());
                    false
                }
                Err(PromoteError::Expired) => return inbox.terminal().interrupt(Close::Lpro),
                Err(PromoteError::Failed) => true,
            },
            Ok(Outbound::Close(close)) => {
                // Whatever was queued before the close reaches the peer first.
                let _ = stream.finish_and_drain(CLOSE_DRAIN);
                return close_with(conn, close);
            }
            Ok(Outbound::Wake) | Err(mpsc::RecvTimeoutError::Timeout) => false,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
        if failed {
            return close_with(conn, Close::Lref);
        }
    }
}

/// Accept uni streams, each read under a permit: 2 per node and 8 in total.
fn ingest_loop<'scope, 'env>(
    scope: &'scope Scope<'scope, 'env>,
    hub: &'env LinkHub,
    conn: &'env QuicConn,
    live: &Arc<LiveSession>,
) {
    while !live.is_closed() {
        let Ok(recv) = conn.accept_uni() else {
            return;
        };
        // Unread, the stream's data holds the sender back through QUIC flow control.
        let permit = loop {
            if conn.is_closed() || live.is_closed() {
                return;
            }
            if let Some(permit) = hub.permits().acquire(live.node_id(), WRITER_TICK) {
                break permit;
            }
        };
        let live = Arc::clone(live);
        let _ = thread::Builder::new()
            .name("link-node-uni".into())
            .spawn_scoped(scope, move || {
                ingest_stream(&live, recv);
                drop(permit);
            });
    }
}

fn ingest_stream(live: &LiveSession, mut recv: QuicRecvStream) {
    let Ok(bytes) = recv.read_to_end(MAX_SAVE_GROUP_LEN, INGEST_DEADLINE) else {
        live.on_bad_stream();
        return;
    };
    if live.is_closed() {
        return;
    }
    match bytes.get(..4) {
        Some(magic) if magic == MAGIC_SAVE_GROUP => live.on_save_group(&bytes),
        Some(magic) if magic == MAGIC_JOURNAL && bytes.len() <= MAX_JOURNAL_LEN => {
            live.on_journal(&bytes)
        }
        _ => live.on_bad_stream(),
    };
}
