//! The QUIC lobby: BNCS on stream 0 for the connection's life, then one MCP stream at a time on 4, 8, 12 and so on.

use std::{
    io,
    net::{Shutdown, SocketAddr},
    sync::Arc,
    thread::{self, JoinHandle},
    time::Duration,
};

use d2_transport::{
    format_fingerprint_hex,
    quic::{
        ALPN_GATEWAY, ALPN_PING, CongestionControl, Identity, LISTENER_BUSY_ERROR_CODE, QuicConn,
        QuicEndpoint, QuicListener, STREAM_ROLE_ERROR_CODE, ServerEndpointConfig,
    },
};

use super::{Gateway, MAX_CONNECTIONS, Protocol, limits::Origin};

/// Consecutive rate-limited MCP reopen attempts before closing the connection.
const MAX_CONSECUTIVE_MCP_REOPEN_REJECTIONS: u32 = 16;

/// The gateway's own TLS identity and the QUIC runtime knobs.
pub struct QuicConfig {
    pub identity: Identity,
    pub threads: usize,
    pub congestion: CongestionControl,
}

pub(super) struct Server {
    endpoint: Arc<QuicEndpoint>,
    listener: QuicListener,
    fingerprint: [u8; 32],
}

impl Server {
    pub(super) fn bind(
        bind: SocketAddr,
        config: &QuicConfig,
        reach_echo_key: [u8; 32],
    ) -> io::Result<Self> {
        let alpns = vec![ALPN_GATEWAY.to_vec(), ALPN_PING.to_vec()];
        let mut server = ServerEndpointConfig::new(bind, config.identity.clone(), alpns);
        server.worker_threads = config.threads;
        server.congestion = config.congestion;
        server.max_incoming = ServerEndpointConfig::DEFAULT_MAX_INCOMING;
        server.max_concurrent_handshakes = ServerEndpointConfig::DEFAULT_MAX_CONCURRENT_HANDSHAKES;
        server.retry_per_sec = ServerEndpointConfig::DEFAULT_RETRY_PER_SEC;
        server.watchdog_rebind = false;
        let (endpoint, listener) = QuicEndpoint::server(server)?;
        endpoint.enable_reach_echo(reach_echo_key);
        Ok(Self {
            endpoint,
            listener,
            fingerprint: config.identity.fingerprint(),
        })
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// The SHA-256 of the gateway's leaf certificate, which a pinned dev client checks.
    #[cfg(test)]
    pub(super) fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// `ADDR FINGERPRINT_HEX`: where the listener is bound and the leaf certificate's fingerprint.
    pub(super) fn describe(&self) -> io::Result<String> {
        Ok(format!(
            "{} {}",
            self.local_addr()?,
            format_fingerprint_hex(&self.fingerprint)
        ))
    }

    pub(super) fn accept(&self, shared: &Arc<Gateway>) -> io::Result<()> {
        self.listener.set_nonblocking(true)?;
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let result = loop {
            if shared.stop.is_requested() {
                break Ok(());
            }
            let mut i = 0;
            while i < workers.len() {
                if workers[i].is_finished() {
                    if workers.swap_remove(i).join().is_err() {
                        eprintln!("gateway connection worker terminated unexpectedly");
                    }
                } else {
                    i += 1;
                }
            }
            match self.listener.accept_conn() {
                Ok(conn) if workers.len() >= MAX_CONNECTIONS => {
                    conn.close(LISTENER_BUSY_ERROR_CODE, b"gateway busy");
                }
                Ok(conn) => {
                    let shared = shared.clone();
                    let worker = thread::Builder::new()
                        .name("lobby-quic".into())
                        .spawn(move || serve_connection(&shared, &conn));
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
        shared.stop.request_stop();
        self.endpoint.close();
        for worker in workers {
            let _ = worker.join();
        }
        result
    }
}

/// Serves one connection until it closes. Stream 0 is BNCS; when it ends the connection closes.
fn serve_connection(gateway: &Arc<Gateway>, conn: &QuicConn) {
    let Ok(first) = conn.accept_bi() else {
        return;
    };
    if first.stream_id() != 0 {
        conn.close(STREAM_ROLE_ERROR_CODE, b"BNCS must use stream 0");
        return;
    }
    let conn_id = conn.conn_id();
    // The address only seeds the one-time address buckets. Identity is the ConnId.
    let remote = d2_transport::udp::canonical_addr(conn.remote_address());
    let origin = Origin {
        conn: conn_id,
        peer: remote.ip(),
        peer_port: remote.port(),
        limits: gateway.limits.clone(),
    };
    thread::scope(|scope| {
        let bncs = {
            let (origin, conn) = (origin.clone(), conn.clone());
            thread::Builder::new()
                .name("lobby-bncs".into())
                .spawn_scoped(scope, move || {
                    // A rejected frame closes only this connection. Never log peer input.
                    let _ = gateway.session(first.into(), Protocol::Bncs, Some(origin));
                    conn.close(0, b"BNCS ended");
                })
        };
        if bncs.is_err() {
            conn.close(0, b"gateway out of threads");
            return;
        }
        // The transport admits one MCP stream at a time and resets any other with MCP_BUSY.
        let mut mcp_opened = false;
        let mut mcp_reopen_rejections = 0u32;
        while let Ok(stream) = conn.accept_bi() {
            if mcp_opened && !gateway.limits.mcp_reopen(conn_id) {
                let _ = stream.shutdown(Shutdown::Both);
                mcp_reopen_rejections += 1;
                if mcp_reopen_rejections >= MAX_CONSECUTIVE_MCP_REOPEN_REJECTIONS {
                    conn.close(STREAM_ROLE_ERROR_CODE, b"too many MCP reopens");
                    break;
                }
                continue;
            }
            mcp_opened = true;
            mcp_reopen_rejections = 0;
            let origin = origin.clone();
            let spawned = thread::Builder::new()
                .name("lobby-mcp".into())
                .spawn_scoped(scope, move || {
                    // The stream drops with the session so the next MCP stream may open.
                    let _ = gateway.session(stream.into(), Protocol::Mcp, Some(origin));
                });
            if spawned.is_err() {
                conn.close(0, b"gateway out of threads");
                break;
            }
        }
    });
}
