//! The `:6114` endpoint over loopback QUIC with real mutual TLS: admission, the `Hello` deadline, ingest and supersede.

use std::{
    io,
    net::SocketAddr,
    sync::{Arc, mpsc},
    thread::{self, JoinHandle},
    time::Duration,
};

use d2_link::{control::ControlFrame, read_control_frame, write_control_frame};
use d2_transport::{
    ServerTrust,
    quic::{ALPN_PING, ClientEndpointConfig, Identity, QuicConn, QuicEndpoint, QuicStream},
};

use super::{Node, Rig, WireOutcome, endpoint, group_bytes, open_game, seat, wire_seat};
use crate::native::link_pg::tx::admin::NodeSpec;
use crate::{
    host::StopHandle,
    realm::link::{Close, HubConfig, endpoint::Endpoint},
};

const WAIT: Duration = Duration::from_secs(10);

/// A hub with its `:6114` endpoint bound to loopback and served on a thread.
struct Net {
    rig: Rig,
    addr: SocketAddr,
    trust: ServerTrust,
    endpoint: Arc<Endpoint>,
    stop: StopHandle,
    server: Option<JoinHandle<()>>,
}

impl Net {
    fn new() -> Self {
        Self::with_deadline(Duration::from_millis(600))
    }

    fn with_deadline(hello_deadline: Duration) -> Self {
        Self::with_bind("127.0.0.1:0".parse().unwrap(), hello_deadline)
    }

    fn with_bind(bind: SocketAddr, hello_deadline: Duration) -> Self {
        let rig = Rig::with(HubConfig {
            hello_deadline,
            ..HubConfig::default()
        });
        let identity = Identity::generate_self_signed(&["hub.test".to_owned()]).unwrap();
        let trust = ServerTrust::Pinned {
            fingerprint: identity.fingerprint(),
        };
        let endpoint = Arc::new(Endpoint::bind(bind, identity, 1, &rig.hub).unwrap());
        let addr = endpoint.local_addr().unwrap();
        let stop = StopHandle::default();
        let server = {
            let (endpoint, stop) = (Arc::clone(&endpoint), stop.clone());
            thread::spawn(move || endpoint.serve(&stop).unwrap())
        };
        Self {
            rig,
            addr,
            trust,
            endpoint,
            stop,
            server: Some(server),
        }
    }

    fn client(&self) -> Arc<QuicEndpoint> {
        let bind_addr = if self.addr.is_ipv6() {
            "[::1]:0".parse().unwrap()
        } else {
            "127.0.0.1:0".parse().unwrap()
        };
        QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some(bind_addr),
            connect_timeout: WAIT,
            ..ClientEndpointConfig::default()
        })
        .unwrap()
    }

    /// Enroll a node under its real certificate fingerprint and let the live allowlist see it.
    fn enroll(&self, id: &str, gsid: i32, identity: &Identity) {
        self.rig
            .link(|l| {
                l.node_add(&NodeSpec {
                    node_id: id.to_owned(),
                    gsid,
                    tier: 1,
                    max_seats: 64,
                    lease_ttl_ms: 30_000,
                    fingerprint: identity.fingerprint(),
                    region: String::new(),
                    label: String::new(),
                })
            })
            .unwrap();
        self.rig.hub.reload_certs().unwrap();
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        self.stop.request_stop();
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
    }
}

/// One node process: its certificate, its client endpoint and its connection to the hub.
struct Peer {
    identity: Identity,
    node: Node,
    quic: Arc<QuicEndpoint>,
}

impl Peer {
    fn new(net: &Net, id: &str, boot: u8) -> Self {
        let identity = Identity::generate_self_signed(&[id.to_owned()]).unwrap();
        Self {
            node: Node::new(id, 0, boot),
            identity,
            quic: net.client(),
        }
    }

    fn dial(&self, net: &Net) -> io::Result<QuicConn> {
        self.quic.connect_node(net.addr, &net.trust, &self.identity)
    }

    fn hello(&self, nonce: u8) -> ControlFrame {
        let ControlFrame::Hello(mut hello) =
            self.node.hello(self.node.generation, nonce, 1, Vec::new())
        else {
            unreachable!()
        };
        let mut presented = endpoint(0);
        presented.node_cert_sha256 = self.identity.fingerprint();
        hello.endpoint = presented;
        ControlFrame::Hello(hello)
    }

    /// Dial, send `Hello` on stream 0 and read the answer.
    fn greet(&self, net: &Net, nonce: u8) -> (QuicConn, QuicStream, ControlFrame) {
        let conn = self.dial(net).unwrap();
        let mut stream = conn.open_bi().unwrap();
        send(&mut stream, &self.hello(nonce)).unwrap();
        let answer = next_frame(&mut stream).unwrap();
        (conn, stream, answer)
    }

    /// The first answer to a `Hello`, or the error an admission refusal shows as.
    fn try_greet(&self, net: &Net, nonce: u8) -> io::Result<ControlFrame> {
        let conn = self.dial(net)?;
        let mut stream = conn.open_bi()?;
        send(&mut stream, &self.hello(nonce))?;
        next_frame(&mut stream)
    }

    /// Greet, require a `Welcome`, and adopt its generation and incarnation.
    fn join(&mut self, net: &Net, nonce: u8) -> (QuicConn, QuicStream) {
        let (conn, stream, answer) = self.greet(net, nonce);
        let ControlFrame::Welcome(welcome) = answer else {
            panic!("expected Welcome, got {answer:?}");
        };
        self.node.generation = welcome.gen_;
        self.node.incarnation = welcome.incarnation;
        (conn, stream)
    }
}

fn send(stream: &mut QuicStream, frame: &ControlFrame) -> io::Result<()> {
    use std::io::Write;
    write_control_frame(stream, frame).map_err(|error| match error {
        d2_link::LinkError::Io(error) => error,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    })?;
    stream.flush()
}

fn next_frame(stream: &mut QuicStream) -> io::Result<ControlFrame> {
    stream.set_read_timeout(Some(WAIT))?;
    read_control_frame(stream).map_err(|error| match error {
        d2_link::LinkError::Io(error) => error,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    })
}

/// Frames until the connection or stream ends, or `want` accepts one.
fn until<T>(stream: &mut QuicStream, mut want: impl FnMut(ControlFrame) -> Option<T>) -> Option<T> {
    while let Ok(frame) = next_frame(stream) {
        if let Some(found) = want(frame) {
            return Some(found);
        }
    }
    None
}

fn sends_uni(conn: &QuicConn, bytes: &[u8]) {
    let mut uni = conn.open_uni(WAIT).unwrap();
    uni.write_all(bytes).unwrap();
    uni.finish_and_drain(WAIT).unwrap();
}

/// Reads until the control stream ends, then waits (bounded) for the hub's application close code.
fn closed_with(conn: &QuicConn, stream: &mut QuicStream) -> Option<u32> {
    while next_frame(stream).is_ok() {}
    let end = std::time::Instant::now() + WAIT;
    loop {
        if let Some(code) = conn.close_code() {
            return Some(code);
        }
        if std::time::Instant::now() >= end {
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn the_ping_alpn_is_not_served_on_the_node_port() {
    let net = Net::new();
    let probe = net.client();
    assert!(
        probe
            .ping(net.addr, &net.trust, Duration::from_secs(2))
            .is_err()
    );
    // Nothing but the node ALPN is offered, so a ping-ALPN dial cannot even negotiate.
    let dialed = probe.connect_timeout(net.addr, ALPN_PING, &net.trust, None, WAIT);
    assert!(dialed.is_err());
    assert_eq!(net.endpoint.stats().pings, 0);
}

#[test]
fn an_unknown_certificate_cannot_complete_a_hello() {
    let net = Net::new();
    let stranger = Peer::new(&net, "stranger", 1);
    // TLS 1.3 may finish the client side first, so what matters is that no Welcome ever arrives.
    let outcome = stranger.try_greet(&net, 1);
    assert!(outcome.is_err(), "an unlisted certificate got {outcome:?}");
}

#[test]
fn a_revoked_node_loses_its_admission_when_the_allowlist_reloads() {
    let net = Net::new();
    let mut peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    let (_conn, _stream) = peer.join(&net, 1);
    net.rig.link(|l| l.node_revoke("node-a")).unwrap();
    net.rig.hub.reload_certs().unwrap();
    let again = Peer::new(&net, "node-a", 2);
    let outcome = again.try_greet(&net, 2);
    assert!(outcome.is_err(), "a revoked certificate got {outcome:?}");
}

#[test]
fn a_connection_that_never_finishes_its_hello_is_closed_with_lpro_and_never_promoted() {
    let net = Net::new();
    let peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    let conn = peer.dial(&net).unwrap();
    let mut stream = conn.open_bi().unwrap();
    {
        use std::io::Write;
        // Two bytes of a header, then silence.
        stream.write_all(&[0, 0]).unwrap();
        stream.flush().unwrap();
    }
    assert_eq!(closed_with(&conn, &mut stream), Some(Close::Lpro.code()));
    assert!(net.rig.hub.online_nodes().is_empty());
    assert_eq!(net.endpoint.stats().unwelcomed, 0);
}

#[test]
fn a_mutually_authenticated_hello_is_welcomed_promoted_and_its_save_group_is_receipted() {
    let net = Net::new();
    let mut peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    let (conn, mut stream) = peer.join(&net, 1);
    assert_eq!(net.rig.hub.online_nodes().len(), 1);
    let game = open_game(&net.rig, &peer.node, 1);
    let lease = seat(&net.rig, &peer.node, game, "alice", "Iris", 1);
    let bytes = group_bytes(
        &net.rig,
        game,
        1,
        [0; 16],
        0xB0,
        vec![wire_seat(&net.rig, &lease, 1, 9, false)],
    );
    sends_uni(&conn, &bytes);
    let got = until(&mut stream, |frame| match frame {
        ControlFrame::SaveReceipt(r) => Some(r),
        _ => None,
    })
    .expect("a SaveReceipt on the control stream");
    assert_eq!(got.outcome, WireOutcome::Committed);
    assert_eq!(got.group_id, [0xB0; 16]);
    assert_eq!(net.endpoint.stats().unwelcomed, 0);
}

#[test]
fn a_second_malformed_stream_inside_a_minute_closes_the_connection_with_lpro() {
    let net = Net::new();
    let mut peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    let (conn, mut stream) = peer.join(&net, 1);
    sends_uni(&conn, b"D2SG not a group");
    assert!(
        !conn.is_closed(),
        "one malformed stream is dropped silently"
    );
    sends_uni(&conn, b"zzzz not a magic");
    assert_eq!(closed_with(&conn, &mut stream), Some(Close::Lpro.code()));
}

#[test]
fn a_second_connection_of_the_same_certificate_while_unwelcomed_is_refused() {
    let net = Net::new();
    let peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    // The first connection is authenticated but sends no Hello yet, so it stays unwelcomed.
    let first = peer.dial(&net).unwrap();
    let _first_stream = first.open_bi().unwrap();
    let second = peer.try_greet(&net, 2);
    assert!(
        second.is_err(),
        "the cap should refuse the second connection, got {second:?}"
    );
    let stats = net.endpoint.stats();
    assert!(stats.unwelcomed_refused >= 1, "{stats:?}");
}

#[test]
fn a_newer_connection_of_the_same_node_supersedes_the_older_with_lsup() {
    let net = Net::new();
    let mut peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    let (old_conn, mut old_stream) = peer.join(&net, 1);
    // R1: the same boot resumes its generation on a new connection.
    let (new_conn, _new_stream) = peer.join(&net, 2);
    assert_eq!(
        closed_with(&old_conn, &mut old_stream),
        Some(Close::Lsup.code())
    );
    assert!(!new_conn.is_closed());
    assert_eq!(net.rig.hub.online_nodes().len(), 1);
}

#[test]
fn a_hello_whose_welcome_comes_after_the_deadline_is_closed_with_lpro_and_never_promoted() {
    let deadline = Duration::from_millis(600);
    let net = Net::with_deadline(deadline);
    let peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    // The store is busy past the deadline: a valid Hello arrives in time, but T-HELLO cannot finish.
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let hub = net.rig.hub.clone();
    let holder = thread::spawn(move || {
        hub.link().with(|_| {
            held_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(WAIT);
            Ok(())
        })
    });
    held_rx.recv().unwrap();
    let conn = peer.dial(&net).unwrap();
    let mut stream = conn.open_bi().unwrap();
    send(&mut stream, &peer.hello(1)).unwrap();
    thread::sleep(deadline + Duration::from_millis(400));
    release_tx.send(()).unwrap();
    holder.join().unwrap().unwrap();
    assert_eq!(closed_with(&conn, &mut stream), Some(Close::Lpro.code()));
    assert!(net.rig.hub.online_nodes().is_empty(), "never welcomed");
    let connected = net
        .rig
        .hub
        .link()
        .with_mem(|hub, _| hub.is_connected("node-a", 1))
        .unwrap();
    assert!(!connected, "the connected guard is released");
}

#[test]
fn nothing_is_committed_after_a_terminal_close_even_for_a_valid_group() {
    let net = Net::new();
    let mut peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    let (conn, mut stream) = peer.join(&net, 1);
    let game = open_game(&net.rig, &peer.node, 1);
    let lease = seat(&net.rig, &peer.node, game, "alice", "Iris", 1);
    let bytes = group_bytes(
        &net.rig,
        game,
        1,
        [0; 16],
        0xB0,
        vec![wire_seat(&net.rig, &lease, 1, 9, false)],
    );
    let before = net.rig.dump();
    sends_uni(&conn, b"D2SG not a group");
    sends_uni(&conn, b"zzzz not a magic");
    assert_eq!(closed_with(&conn, &mut stream), Some(Close::Lpro.code()));
    // The connection is gone: a valid group sent now reaches nobody and commits nothing.
    let sent = conn
        .open_uni(Duration::from_millis(300))
        .and_then(|mut uni| {
            uni.write_all(&bytes)?;
            uni.finish_and_drain(Duration::from_millis(300))
        });
    assert!(sent.is_err());
    thread::sleep(Duration::from_millis(200));
    assert_eq!(net.rig.dump(), before);
}

#[test]
fn welcome_and_heartbeat_ack_echo_observed_peer_address() {
    let net = Net::new();
    let peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    let (_conn, mut stream, answer) = peer.greet(&net, 1);
    let ControlFrame::Welcome(welcome) = answer else {
        panic!("expected Welcome, got {answer:?}");
    };
    let observed = welcome.observed_addr.expect("Welcome echoes observed_addr");
    assert_eq!(
        observed.ip(),
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    );
    assert_ne!(observed.port(), 0);
    assert_eq!(
        net.rig.hub.online_node("node-a").unwrap().observed_addr,
        Some(observed)
    );

    let mut ep = endpoint(0);
    ep.node_cert_sha256 = peer.identity.fingerprint();
    send(
        &mut stream,
        &ControlFrame::Heartbeat(d2_link::control::Heartbeat {
            hb_seq: 1,
            flags: 0,
            games: Vec::new(),
            seats: Vec::new(),
            endpoint: ep,
        }),
    )
    .unwrap();
    let ack = until(&mut stream, |frame| match frame {
        ControlFrame::HeartbeatAck(ack) => Some(ack),
        _ => None,
    })
    .expect("HeartbeatAck on control stream");
    assert_eq!(ack.observed_addr, Some(observed));
}

#[test]
fn send_punch_hint_delivers_frame_over_live_quic() {
    let net = Net::new();
    let mut peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    let (_conn, mut stream) = peer.join(&net, 1);
    let hint = d2_link::PunchHint {
        lease_id: 42,
        lease_epoch: 1,
        game_uid: 77,
        ticket_nonce_hash: [0x5a; 32],
        punch_peer: "198.51.100.9:51234".parse().unwrap(),
        punch_start_hub_ms: 1_700_000_000_500,
    };
    assert!(net.rig.hub.send_punch_hint("node-a", hint));
    let got = until(&mut stream, |frame| match frame {
        ControlFrame::PunchHint(h) => Some(h),
        _ => None,
    })
    .expect("PunchHint delivered over QUIC");
    assert_eq!(got, hint);
}

#[test]
fn ipv6_official_node_receives_observed_addr_and_ipv6_punch_hint_over_live_quic() {
    let net = Net::with_bind("[::1]:0".parse().unwrap(), Duration::from_millis(600));
    let peer = Peer::new(&net, "node-v6", 1);
    net.enroll("node-v6", 4, &peer.identity);
    let (_conn, mut stream, answer) = peer.greet(&net, 1);
    let ControlFrame::Welcome(welcome) = answer else {
        panic!("expected Welcome, got {answer:?}");
    };
    let observed = welcome
        .observed_addr
        .expect("Welcome echoes IPv6 observed_addr");
    assert_eq!(
        observed.ip(),
        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    );
    assert_ne!(observed.port(), 0);
    assert_eq!(
        net.rig.hub.online_node("node-v6").unwrap().observed_addr,
        Some(observed)
    );

    let mut ep = endpoint(0);
    ep.candidates = vec!["[2001:db8::10]:4000".parse().unwrap()];
    ep.node_cert_sha256 = peer.identity.fingerprint();
    send(
        &mut stream,
        &ControlFrame::Heartbeat(d2_link::control::Heartbeat {
            hb_seq: 1,
            flags: 0,
            games: Vec::new(),
            seats: Vec::new(),
            endpoint: ep,
        }),
    )
    .unwrap();
    let ack = until(&mut stream, |frame| match frame {
        ControlFrame::HeartbeatAck(ack) => Some(ack),
        _ => None,
    })
    .expect("HeartbeatAck on IPv6 control stream");
    assert_eq!(ack.observed_addr, Some(observed));

    let hint = d2_link::PunchHint {
        lease_id: 99,
        lease_epoch: 2,
        game_uid: 123,
        ticket_nonce_hash: [0xa5; 32],
        punch_peer: "[2001:db8::42]:51820".parse().unwrap(),
        punch_start_hub_ms: 1_700_000_000_900,
    };
    assert!(net.rig.hub.send_punch_hint("node-v6", hint));
    let got = until(&mut stream, |frame| match frame {
        ControlFrame::PunchHint(h) => Some(h),
        _ => None,
    })
    .expect("IPv6 PunchHint delivered over live QUIC");
    assert_eq!(got, hint);
}

#[test]
fn reload_certs_disconnects_active_revoked_quic_session() {
    let net = Net::new();
    let mut peer = Peer::new(&net, "node-a", 1);
    net.enroll("node-a", 3, &peer.identity);
    let (conn, mut stream) = peer.join(&net, 1);
    assert_eq!(net.rig.hub.online_nodes().len(), 1);
    net.rig.link(|l| l.node_revoke("node-a")).unwrap();
    net.rig.hub.reload_certs().unwrap();
    assert_eq!(closed_with(&conn, &mut stream), Some(Close::Lrev.code()));
    assert!(net.rig.hub.online_nodes().is_empty());
}

#[test]
#[cfg_attr(feature = "rig-proof", ignore = "binds the wildcard address")]
fn link_endpoint_answers_dual_stack_d2rc_echo_probes_and_shares_key_with_gateway() {
    use crate::realm::gateway::{Config as GwConfig, IdentityPolicy, QuicConfig, Serving};
    use d2_transport::TransportPolicy;
    use d2_transport::quic::{
        CongestionControl, ECHO_DEFAULT_MAX_AGE_SECS, ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS,
        verify_echo_attestation,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::num::NonZeroU16;
    use std::time::{SystemTime, UNIX_EPOCH};

    let net = Net::with_bind("[::]:0".parse().unwrap(), Duration::from_millis(600));
    let port = net.addr.port();

    let v6_client = QuicEndpoint::client(ClientEndpointConfig {
        bind_addr: Some("[::1]:0".parse().unwrap()),
        ..ClientEndpointConfig::default()
    })
    .unwrap();
    let v4_client = QuicEndpoint::client(ClientEndpointConfig {
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        ..ClientEndpointConfig::default()
    })
    .unwrap();

    let att_v6 = v6_client
        .probe_reach_echo(
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            Duration::from_secs(2),
        )
        .unwrap();
    let att_v4 = v4_client
        .probe_reach_echo(
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Duration::from_secs(2),
        )
        .unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let hub_key = net.rig.hub.reach_echo_key();
    assert_eq!(att_v6.observed_addr, v6_client.local_addr().unwrap());
    assert_eq!(att_v4.observed_addr, v4_client.local_addr().unwrap());
    assert!(verify_echo_attestation(
        &hub_key,
        &att_v6,
        now,
        ECHO_DEFAULT_MAX_AGE_SECS,
        ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS,
    ));
    assert!(verify_echo_attestation(
        &hub_key,
        &att_v4,
        now,
        ECHO_DEFAULT_MAX_AGE_SECS,
        ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS,
    ));

    // A gateway attached to the same LinkHub reuses its reach_echo_key so :6112 and :6114 verify each other's attestations.
    let service = crate::native::test_service();
    let gw_config = GwConfig {
        characters: None,
        rotw_enabled: true,
        classic: None,
        policy: TransportPolicy::QuicOnly,
        bind: "[::]:0".parse().unwrap(),
        mcp_bind: "127.0.0.1:0".parse().unwrap(),
        store_addr: service.address(),
        claims: service.claims(),
        link_hub: Some(net.rig.hub.clone()),
        game_port: NonZeroU16::new(4000).unwrap(),
        realm: "SharedEcho".into(),
        advertise: Vec::new(),
        quic: Some(QuicConfig {
            identity: Identity::generate_self_signed(&["gw.test".into()]).unwrap(),
            threads: 1,
            congestion: CongestionControl::Cubic,
        }),
    };
    let gw_stop = StopHandle::default();
    let serving = Serving::bind_with(gw_config, gw_stop, IdentityPolicy::default()).unwrap();
    assert_eq!(serving.reach_echo_key(), hub_key);
    assert!(verify_echo_attestation(
        &serving.reach_echo_key(),
        &att_v4,
        now,
        ECHO_DEFAULT_MAX_AGE_SECS,
        ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS,
    ));
}
