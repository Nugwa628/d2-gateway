//! The QUIC lobby end to end: a gateway on a loopback UDP port and d2-bnet's own QUIC client.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU16,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use d2_bnet::{
    mcp_client::{char_flags, class},
    mcp_server::result,
    session::{BncsSession, Config as ClientConfig, McpSession, NewGame, RealmError, RealmTicket},
};
use d2_realm::control::{GsEndpoint, GsRecord, encode_gs_endpoint, encode_gs_record};
use d2_transport::{
    JoinReach, ServerTrust, TransportPolicy,
    quic::{CongestionControl, Identity},
};

use super::{Config, QuicConfig, Serving};
use crate::{
    host::StopHandle,
    realm::{
        CONTROL_POLL,
        store::Store,
        wire::{self, DecodedRequest, RequestKind},
    },
};

const REALM: &str = "Quic Realm";
const GAME_PORT: u16 = 4000;
const TIMEOUT: Duration = Duration::from_secs(10);
const NODE_FINGERPRINT: [u8; 32] = [0x6b; 32];

struct Lobby {
    // Keeps the native store alive for the gateway.
    _service: Box<dyn std::any::Any>,
    store: SocketAddr,
    addr: SocketAddr,
    fingerprint: [u8; 32],
    stop: StopHandle,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Lobby {
    fn start() -> Self {
        Self::with_advertise(Vec::new())
    }

    fn with_advertise(advertise: Vec<IpAddr>) -> Self {
        let service = crate::native::test_service();
        let store = service.address();
        let config = Config {
            characters: None,
            rotw_enabled: true,
            policy: TransportPolicy::QuicOnly,
            bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            store_addr: store,
            claims: service.claims(),
            link_hub: None,
            game_port: NonZeroU16::new(GAME_PORT).unwrap(),
            realm: REALM.into(),
            advertise,
            quic: Some(QuicConfig {
                identity: Identity::generate_self_signed(&["gateway.test".into()]).unwrap(),
                threads: 1,
                congestion: CongestionControl::Cubic,
            }),
        };
        let stop = StopHandle::default();
        let serving = Serving::bind(config, stop.clone()).unwrap();
        let (addr, fingerprint) = {
            let quic = serving.quic();
            (quic.local_addr().unwrap(), quic.fingerprint())
        };
        Self {
            _service: Box::new(service),
            store,
            addr,
            fingerprint,
            stop,
            thread: Some(thread::spawn(move || serving.run())),
        }
    }

    fn client(&self) -> ClientConfig {
        let mut config = ClientConfig::new(self.addr)
            .with_policy(TransportPolicy::QuicOnly)
            .with_trust(ServerTrust::Pinned {
                fingerprint: self.fingerprint,
            });
        config.timeout = TIMEOUT;
        config
    }
}

impl Drop for Lobby {
    fn drop(&mut self) {
        self.stop.request_stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn login(lobby: &Lobby, name: &str) -> BncsSession {
    let mut bncs = BncsSession::connect(lobby.client()).unwrap();
    assert!(bncs.is_quic());
    bncs.create_account(name, "fixture-secret").unwrap();
    bncs.logon(name, "fixture-secret").unwrap();
    bncs
}

/// A realm ticket from this BNCS; retries while the previous MCP stream's lease is still clearing.
fn ticket(bncs: &mut BncsSession) -> RealmTicket {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match bncs.logon_realm(REALM) {
            Ok(ticket) => return ticket,
            Err(RealmError::Refused { .. }) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("realm ticket: {error:?}"),
        }
    }
}

fn open_mcp(bncs: &BncsSession, ticket: &RealmTicket) -> (McpSession, u64) {
    let stream = bncs.quic_conn().unwrap().open_bi().unwrap();
    let id = stream.stream_id();
    (
        McpSession::connect_stream(stream, ticket, bncs.config()).unwrap(),
        id,
    )
}

#[test]
fn bncs_keeps_stream_zero_and_mcp_reopens_on_the_next_stream_of_the_same_connection() {
    let lobby = Lobby::start();
    let mut bncs = login(&lobby, "roles1");
    let first = ticket(&mut bncs);
    // The classic ticket's TCP address is a placeholder: MCP rides the same connection.
    assert_eq!(first.address, "0.0.0.0:0".parse().unwrap());
    let (mut mcp, id) = open_mcp(&bncs, &first);
    assert_eq!(id, 4);
    assert!(mcp.char_list2(8).unwrap().is_empty());
    drop(mcp);
    let second = ticket(&mut bncs);
    let (mut mcp, id) = open_mcp(&bncs, &second);
    assert_eq!(id, 8);
    assert!(mcp.char_list2(8).unwrap().is_empty());
    drop(mcp);
    let third = ticket(&mut bncs);
    let (_, id) = open_mcp(&bncs, &third);
    assert_eq!(id, 12);
    // BNCS still answers on stream 0 of the connection that carried every MCP stream.
    bncs.ping().unwrap();
    assert!(!bncs.quic_conn().unwrap().is_closed());
}

#[test]
fn a_concurrent_second_mcp_stream_is_busy_and_the_connection_survives() {
    let lobby = Lobby::start();
    let mut host = Host::new(lobby.store);
    host.heartbeat(&node_endpoint(&["127.0.0.1:4000"]));
    let mut bncs = login(&lobby, "busy1");
    let granted = ticket(&mut bncs);
    let (mut mcp, id) = open_mcp(&bncs, &granted);
    assert_eq!(id, 4);
    mcp.char_create(class::PALADIN, char_flags::EXPANSION, "BusyHero")
        .unwrap();
    mcp.char_logon("BusyHero").unwrap();
    // A silent host keeps the MCP session in its create exchange: the credit returns, the MCP slot does not.
    mcp.begin_create_game(&NewGame::normal("Stuck", ""))
        .unwrap();
    drop(mcp);
    let busy = bncs.quic_conn().unwrap().open_bi().unwrap();
    assert_eq!(busy.stream_id(), 8);
    let error = McpSession::connect_stream(busy, &granted, bncs.config()).err();
    assert!(
        error.is_some(),
        "a second active MCP stream must be refused"
    );
    bncs.ping().unwrap();
    assert!(!bncs.quic_conn().unwrap().is_closed());
}

#[test]
fn a_ticket_from_another_connection_is_refused_and_stays_valid_for_its_own() {
    let lobby = Lobby::start();
    let mut alice = login(&lobby, "alice1");
    let bob = login(&lobby, "bobby1");
    let alices = ticket(&mut alice);
    let error = McpSession::connect_via(&bob, &alices).err().unwrap();
    assert!(
        matches!(
            error,
            RealmError::Refused { code, .. } if code == result::STARTUP_REALM_UNAVAILABLE
        ),
        "{error:?}"
    );
    let (mut mcp, _) = open_mcp(&alice, &alices);
    assert!(mcp.char_list2(8).unwrap().is_empty());
}

#[test]
fn mcp_reopens_are_limited_per_connection_without_closing_it() {
    let lobby = Lobby::start();
    let mut bncs = login(&lobby, "churn1");
    let mut opened = 0;
    for _ in 0..9 {
        let granted = ticket(&mut bncs);
        match McpSession::connect_via(&bncs, &granted) {
            Ok(mcp) => {
                opened += 1;
                drop(mcp);
            }
            Err(_) => break,
        }
    }
    // 1 initial MCP stream (stream 4) + 6 reopens (streams 8..28); 7th reopen is refused.
    assert_eq!(opened, 7);
    bncs.ping().unwrap();
    assert!(!bncs.quic_conn().unwrap().is_closed());
}

#[test]
fn repeated_rate_limited_mcp_reopens_close_the_connection() {
    use d2_transport::quic::STREAM_ROLE_ERROR_CODE;
    use std::io::{Read, Write};

    let lobby = Lobby::start();
    let mut bncs = login(&lobby, "churn2");
    for _ in 0..7 {
        let granted = ticket(&mut bncs);
        let mcp = McpSession::connect_via(&bncs, &granted).unwrap();
        drop(mcp);
    }
    let conn = bncs.quic_conn().unwrap().clone();
    let mut close_error = None;
    for _ in 0..20 {
        let mut stream = match conn.open_bi() {
            Ok(stream) => stream,
            Err(error) => {
                close_error = Some(error.to_string());
                break;
            }
        };
        let _ = stream.set_read_timeout(Some(TIMEOUT));
        if let Err(error) = stream.write_all(&[0x01]) {
            close_error = Some(error.to_string());
            break;
        }
        let mut sink = [0u8; 16];
        match stream.read(&mut sink) {
            Ok(_) => {}
            Err(error) => {
                let text = error.to_string();
                if text.contains(&format!("(code {STREAM_ROLE_ERROR_CODE})")) {
                    close_error = Some(text);
                    break;
                }
            }
        }
    }
    let error = close_error.unwrap_or_else(|| {
        let deadline = Instant::now() + TIMEOUT;
        while !conn.is_closed() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        conn.accept_bi()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    });
    assert!(
        error.contains(&format!("(code {STREAM_ROLE_ERROR_CODE})")),
        "expected STREAM_ROLE_ERROR_CODE ({STREAM_ROLE_ERROR_CODE}), got: {error}"
    );
    assert!(conn.is_closed());
}

struct Host {
    store: Store,
    record: GsRecord,
}

impl Host {
    const GSID: u32 = 0x31;

    fn new(addr: SocketAddr) -> Self {
        Self {
            store: Store::new(addr),
            record: GsRecord {
                ip: [127, 0, 0, 1],
                game_port: GAME_PORT,
                maxgame: 8,
                live: 0,
                full: 0,
                labels: Vec::new(),
            },
        }
    }

    fn heartbeat(&mut self, endpoint: &[u8]) {
        self.store
            .put_heartbeat_with_endpoint(Self::GSID, &encode_gs_record(&self.record), endpoint)
            .unwrap();
    }

    /// Answers one CREATE and one JOIN, then returns.
    fn serve(mut self, endpoint: Vec<u8>) -> JoinHandle<()> {
        thread::spawn(move || {
            for create in [true, false] {
                let deadline = Instant::now() + TIMEOUT;
                let frame = loop {
                    if let Some(frame) = self.store.pop_request(Self::GSID).unwrap() {
                        break frame;
                    }
                    assert!(Instant::now() < deadline, "no request from the gateway");
                    thread::sleep(CONTROL_POLL);
                };
                let DecodedRequest::Request(request) = wire::decode_request(&frame).unwrap() else {
                    panic!()
                };
                assert_eq!(matches!(request.kind, RequestKind::Create(_)), create);
                self.store
                    .put_reply(request.seqno, &request.reply(0, 731))
                    .unwrap();
                if create {
                    self.record.live = 1;
                    self.record.full = 1;
                    self.heartbeat(&endpoint);
                }
            }
        })
    }
}

fn node_endpoint(candidates: &[&str]) -> Vec<u8> {
    encode_gs_endpoint(&GsEndpoint {
        player_hosted: false,
        candidates: candidates.iter().map(|c| c.parse().unwrap()).collect(),
        node_cert_sha256: NODE_FINGERPRINT,
    })
    .unwrap()
}

#[test]
fn quic_join_carries_the_validated_endpoint_before_the_answer() {
    let lobby = Lobby::start();
    let mut host = Host::new(lobby.store);
    let mut bncs = login(&lobby, "joiner1");
    let granted = ticket(&mut bncs);
    let (mut mcp, _) = open_mcp(&bncs, &granted);
    mcp.char_create(class::PALADIN, char_flags::EXPANSION, "QuicHero")
        .unwrap();
    mcp.char_logon("QuicHero").unwrap();
    let game = NewGame::normal("Round", "");
    let refused = |error: RealmError| {
        assert!(
            matches!(&error, RealmError::Refused { code, .. } if *code == result::GAME_SERVERS_DOWN),
            "{error:?}"
        );
    };
    // A host with no endpoint, a malformed one, or an unlisted address is not offered at all.
    host.store
        .put_heartbeat(Host::GSID, &encode_gs_record(&host.record))
        .unwrap();
    refused(mcp.create_game(&game).unwrap_err());
    host.heartbeat(&[1, 0, 9]);
    refused(mcp.create_game(&game).unwrap_err());
    host.heartbeat(&node_endpoint(&["203.0.113.9:4000"]));
    refused(mcp.create_game(&game).unwrap_err());

    let endpoint = node_endpoint(&["127.0.0.1:4000", "[::1]:4000"]);
    host.heartbeat(&endpoint);
    let worker = host.serve(endpoint);
    assert_eq!(mcp.create_game(&game).unwrap().result, result::OK);
    let (_, join) = mcp.join_game_with_endpoint("Round", "").unwrap();
    let join = join.expect("a QUIC join returns its 0xE4 endpoint");
    assert_eq!(
        join.candidates,
        [
            "127.0.0.1:4000".parse::<SocketAddr>().unwrap(),
            "[::1]:4000".parse().unwrap()
        ]
    );
    assert_eq!(join.node_fp, NODE_FINGERPRINT);
    assert_eq!(join.reach, JoinReach::Direct);
    assert_eq!(join.ticket, None);
    assert!(!join.player_hosted);
    worker.join().unwrap();
}

#[test]
fn an_operator_listed_address_is_offered() {
    let listed: IpAddr = "203.0.113.9".parse().unwrap();
    let lobby = Lobby::with_advertise(vec![listed]);
    let mut host = Host::new(lobby.store);
    let mut bncs = login(&lobby, "listed1");
    let granted = ticket(&mut bncs);
    let (mut mcp, _) = open_mcp(&bncs, &granted);
    mcp.char_create(class::PALADIN, char_flags::EXPANSION, "ListedHero")
        .unwrap();
    mcp.char_logon("ListedHero").unwrap();
    let endpoint = node_endpoint(&["203.0.113.9:4000"]);
    host.heartbeat(&endpoint);
    let worker = host.serve(endpoint);
    assert_eq!(
        mcp.create_game(&NewGame::normal("Listed", ""))
            .unwrap()
            .result,
        result::OK
    );
    let (_, join) = mcp.join_game_with_endpoint("Listed", "").unwrap();
    assert_eq!(
        join.unwrap().candidates,
        ["203.0.113.9:4000".parse::<SocketAddr>().unwrap()]
    );
    worker.join().unwrap();
}
