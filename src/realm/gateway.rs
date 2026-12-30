//! A single realm gateway owns the lobby listeners and the game event queue.
//! Game traffic connects directly to a registered server after a successful grant.

mod bncs;
pub(crate) mod characters;
pub(crate) mod chat;
#[cfg(test)]
mod chat_tests;
mod games;
#[cfg(test)]
mod identity_tests;
mod limits;
mod mcp;
#[cfg(feature = "quic")]
mod quic;
#[cfg(all(test, feature = "quic"))]
mod quic_tests;
mod roster;

use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener},
    num::NonZeroU16,
    sync::{Arc, Mutex, MutexGuard, atomic::AtomicBool},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use super::store::Store;
use crate::{
    host::StopHandle,
    native::{LinkHandle, Namespace, StoreHandle},
    realm::link::LinkHub,
};
use d2_bnet::{
    bncs_client::BncsClient,
    bncs_server::BncsServer,
    device_auth::DEVICE_AUTH_ID,
    frame::{PROTOCOL_BNCS, bncs_frame, mcp_frame, split_bncs, split_mcp},
    mcp_client::McpClient,
    wire::WireError,
};
use d2_transport::{
    PeerStream, TransportPolicy,
    udp::{check_bind_addr, validate_endpoint_ip},
};

const MAX_CONNECTIONS: usize = 256;
const INCOMPLETE_TIMEOUT: Duration = Duration::from_secs(30);
// A final reply on a QUIC stream must reach the peer before the stream is dropped.
const FINAL_DRAIN: Duration = Duration::from_secs(2);

pub(crate) use bncs::{ClassicPolicy, SignIns};
#[cfg(feature = "quic")]
pub use quic::QuicConfig;
#[cfg(feature = "quic")]
type QuicServer = quic::Server;
#[cfg(not(feature = "quic"))]
type QuicServer = std::convert::Infallible;

pub struct Config {
    pub(crate) characters: Option<Arc<characters::Provider>>,
    pub rotw_enabled: bool,
    /// What 1.14d clients may do; `None` is a gateway that does not know them.
    pub(crate) classic: Option<bncs::ClassicPolicy>,
    pub policy: TransportPolicy,
    pub bind: SocketAddr,
    /// The TCP realm listener; unused under `QuicOnly`.
    pub mcp_bind: SocketAddr,
    pub store_addr: SocketAddr,
    pub claims: crate::native::Claims,
    /// Link mode: the hub whose nodes host the games. Without it the games live on the RESP-registered hosts.
    pub(crate) link_hub: Option<LinkHub>,
    pub game_port: NonZeroU16,
    pub realm: String,
    /// The operator's allow-list of game host addresses (loopback is always allowed).
    pub advertise: Vec<IpAddr>,
    #[cfg(feature = "quic")]
    pub quic: Option<QuicConfig>,
}

impl Config {
    pub(crate) fn namespace(&self) -> Namespace {
        if self.characters.is_some() {
            Namespace::Native34
        } else {
            Namespace::Legacy
        }
    }

    pub(crate) fn expected_save_version(&self) -> u32 {
        self.characters.as_deref().map_or(
            d2_save::d2r::DEFAULT_VERSION,
            characters::Provider::expected_save_version,
        )
    }

    /// The IPv4 address the TCP realm ticket names.
    fn advertise_v4(&self) -> Option<Ipv4Addr> {
        self.advertise.iter().find_map(|ip| match ip {
            IpAddr::V4(ip) => Some(*ip),
            IpAddr::V6(_) => None,
        })
    }

    fn tcp_binds(&self) -> io::Result<(SocketAddrV4, SocketAddrV4)> {
        let (SocketAddr::V4(bind), SocketAddr::V4(mcp)) = (self.bind, self.mcp_bind) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP gateway listeners must be IPv4",
            ));
        };
        Ok((bind, mcp))
    }

    fn validate(&self) -> io::Result<()> {
        if self.policy.allows_tcp() {
            let (bind, mcp) = self.tcp_binds()?;
            if self.advertise_v4().is_none() && !(bind.ip().is_loopback() && mcp.ip().is_loopback())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "non-loopback gateway listeners require --advertise IPV4",
                ));
            }
        }
        if self.policy.allows_quic() {
            #[cfg(not(feature = "quic"))]
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this build has no QUIC support (rebuild with --features quic)",
            ));
            #[cfg(feature = "quic")]
            if self.quic.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the QUIC listener requires a TLS identity",
                ));
            }
        }
        validate_endpoint_ip(self.bind.ip())?;
        for ip in &self.advertise {
            validate_endpoint_ip(*ip)?;
            if ip.is_unspecified() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected a unicast gateway address",
                ));
            }
        }
        if !(1..=31).contains(&self.realm.len())
            || self.realm.trim().is_empty()
            || self.realm.contains(',')
            || !self
                .realm
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "realm name must consist of 1 through 31 printable ASCII characters without commas",
            ));
        }
        Ok(())
    }
}

struct Gateway {
    namespace: Namespace,
    characters: Option<Arc<characters::Provider>>,
    rotw_enabled: bool,
    store_addr: SocketAddr,
    store_handle: Option<StoreHandle>,
    realm: String,
    // The TCP realm ticket's address; a placeholder when the lobby is QUIC only.
    mcp: SocketAddrV4,
    tickets: bncs::Tickets,
    games: Mutex<games::Games>,
    limits: Arc<limits::Limits>,
    chat: chat::ChatHub,
    maintenance_mode: Arc<AtomicBool>,
    // Some under a required Battle.net identity: every logon then proves it on its own connection.
    identity: Option<Arc<bncs::IdentityVerifier>>,
    // The `d2link` store that holds the account bindings.
    link: LinkHandle,
    enroll: Option<bncs::EnrollContext>,
    // Some when the realm takes 1.14d clients.
    classic: Option<ClassicPolicy>,
    sign_ins: SignIns,
    liveness: bncs::LivenessConfig,
    #[cfg(feature = "quic")]
    reach_echo_key: [u8; 32],
    stop: StopHandle,
}

/// How a gateway verifies and binds Battle.net identities; the default asks for none.
#[derive(Default)]
pub(crate) struct IdentityPolicy {
    verifier: Option<Arc<bncs::IdentityVerifier>>,
    link: LinkHandle,
}

impl IdentityPolicy {
    /// Every logon must prove a Battle.net identity with the bundled `bnet-crypt-vm`, and the proof binds in `link`.
    pub(crate) fn required(link: LinkHandle) -> io::Result<Self> {
        Ok(Self {
            verifier: Some(Arc::new(bncs::IdentityVerifier::embedded()?)),
            link,
        })
    }

    #[cfg(test)]
    fn with_verifier(verifier: bncs::IdentityVerifier, link: LinkHandle) -> Self {
        Self {
            verifier: Some(Arc::new(verifier)),
            link,
        }
    }
}

#[derive(Clone, Copy)]
enum Protocol {
    Bncs,
    Mcp,
}

fn malformed(error: WireError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn write_bncs(stream: &mut PeerStream, replies: Vec<BncsServer>) -> io::Result<()> {
    for reply in replies {
        let body = reply.encode_body().map_err(malformed)?;
        stream.write_all(&bncs_frame(reply.id(), &body).map_err(malformed)?)?;
    }
    Ok(())
}

fn lock_games(games: &Mutex<games::Games>) -> io::Result<MutexGuard<'_, games::Games>> {
    games
        .lock()
        .map_err(|_| io::Error::other("gateway games unavailable"))
}

fn is_peer_gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
    )
}

impl Gateway {
    /// Runs one lobby stream to its end; a QUIC stream is drained unless the peer is already gone.
    fn session(
        &self,
        mut stream: PeerStream,
        protocol: Protocol,
        origin: Option<limits::Origin>,
    ) -> io::Result<()> {
        let result = self.serve_stream(&mut stream, protocol, origin);
        // Only bypass draining on watchdog timeout or confirmed transport loss so a reply written
        // before a protocol error in the same read still flushes cleanly.
        let peer_gone = result.as_ref().is_err_and(is_peer_gone);
        if !peer_gone && stream.is_quic() {
            let _ = stream.finish_and_drain(FINAL_DRAIN);
        }
        result
    }

    fn serve_stream(
        &self,
        stream: &mut PeerStream,
        protocol: Protocol,
        origin: Option<limits::Origin>,
    ) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let read_timeout = match protocol {
            Protocol::Bncs => Duration::from_millis(50),
            Protocol::Mcp => Duration::from_millis(250),
        };
        stream.set_read_timeout(Some(read_timeout))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut store = match &self.store_handle {
            Some(handle) => Store::in_process(handle.clone(), self.namespace),
            None => Store::for_namespace(self.store_addr, self.namespace),
        };
        let (inspect, starter);
        let profile = if let Some(provider) = self.characters.as_deref() {
            inspect = move |bytes: &[u8]| provider.inspect(bytes);
            starter = move |request: &d2_bnet::mcp_client::CharCreate, edition, unix| {
                provider.starter(request, edition, unix)
            };
            roster::Profile::Native34 {
                inspect: &inspect,
                starter: Some(&starter),
                encode_d2r: Some(d2_bnet::statstring::encode_character_d2r),
                expected_save_version: provider.expected_save_version(),
            }
        } else {
            roster::Profile::Legacy
        };
        let mut bncs = match &origin {
            Some(origin) => bncs::Session::quic(origin.clone()).with_chat(self.chat.clone()),
            None => bncs::Session::with_runtime(self.limits.clone(), self.chat.clone()),
        }
        .with_profile(profile)
        .with_liveness(self.liveness);
        if let Some(verifier) = self.identity.as_deref() {
            bncs = bncs.requiring_identity(bncs::IdentityGate {
                exporter: stream.channel_binding(),
                verifier,
                link: &self.link,
            });
        }
        if let Some(enroll) = self.enroll.as_ref() {
            bncs = bncs.with_enroll(enroll);
        }
        bncs = bncs
            .with_sign_ins(self.sign_ins.clone())
            .with_classic(self.classic);
        let mut mcp = match origin {
            Some(origin) => {
                let session = mcp::Session::quic(profile, self.rotw_enabled, origin);
                #[cfg(feature = "quic")]
                let session = session.with_reach_echo_key(self.reach_echo_key);
                session
            }
            None => mcp::Session::with_rotw_enabled(profile, self.rotw_enabled),
        }
        .with_maintenance_mode(Arc::clone(&self.maintenance_mode));
        let mut pending = Vec::new();
        let mut block = [0; 4096];
        let mut selector = true;
        let mut started = Some(Instant::now());
        while !self.stop.is_requested() {
            if started.is_some_and(|time| time.elapsed() >= INCOMPLETE_TIMEOUT) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "incomplete lobby frame",
                ));
            }
            // A sign-in may end while its connections are idle.
            if match protocol {
                Protocol::Bncs => bncs.ended(),
                Protocol::Mcp => mcp.ended(),
            } {
                return Ok(());
            }
            // An idle connection that skipped its identity proof ends at the deadline.
            if matches!(protocol, Protocol::Bncs) {
                if let Some(step) = bncs.expire() {
                    write_bncs(stream, step.replies)?;
                    return Ok(());
                }
                let outbox = bncs.drain_outbox();
                if !outbox.is_empty() {
                    write_bncs(stream, outbox)?;
                }
                match bncs.liveness_step(Instant::now()) {
                    bncs::LivenessAction::Idle => {}
                    bncs::LivenessAction::SendPing(ping) => {
                        write_bncs(stream, vec![ping.into()])?;
                    }
                    bncs::LivenessAction::TimedOut => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "lobby peer unresponsive",
                        ));
                    }
                }
            }
            let size = match stream.read(&mut block) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let mut input = &block[..size];
            if selector {
                input = input.strip_prefix(&[PROTOCOL_BNCS]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid lobby protocol")
                })?;
                selector = false;
            }
            started.get_or_insert_with(Instant::now);
            pending.extend_from_slice(input);
            let mut consumed = 0;
            while !self.stop.is_requested() {
                let frame = match protocol {
                    Protocol::Bncs => split_bncs(&pending[consumed..]),
                    Protocol::Mcp => split_mcp(&pending[consumed..]),
                }
                .map_err(malformed)?;
                let Some(frame) = frame else { break };
                consumed += frame.size;
                match protocol {
                    Protocol::Bncs => {
                        // Without 1.14d clients this message is an unknown one, whatever is in it.
                        let request = if frame.id == DEVICE_AUTH_ID && self.classic.is_none() {
                            BncsClient::Other {
                                id: frame.id,
                                body: frame.body.to_vec(),
                            }
                        } else {
                            BncsClient::decode(frame.id, frame.body).map_err(malformed)?
                        };
                        let step = bncs.handle(
                            request,
                            &mut store,
                            &self.tickets,
                            &self.games,
                            &self.realm,
                            self.mcp,
                        )?;
                        write_bncs(stream, step.replies)?;
                        if step.close {
                            return Ok(());
                        }
                        let outbox = bncs.drain_outbox();
                        if !outbox.is_empty() {
                            write_bncs(stream, outbox)?;
                        }
                    }
                    Protocol::Mcp => {
                        // It may have ended while this stream waited for the request.
                        if mcp.ended() {
                            return Ok(());
                        }
                        let request = McpClient::decode(frame.id, frame.body).map_err(malformed)?;
                        let replies = mcp.handle(
                            request,
                            &mut store,
                            &self.tickets,
                            &self.games,
                            &self.chat,
                        )?;
                        // Nor does an ended sign-in hear an answer that was on its way.
                        if mcp.ended() {
                            return Ok(());
                        }
                        for reply in replies {
                            let body = reply.encode_body().map_err(malformed)?;
                            stream.write_all(&mcp_frame(reply.id(), &body).map_err(malformed)?)?;
                        }
                    }
                }
            }
            // Both splitters bound a complete frame to u16::MAX. An idle lobby may
            // stay connected while its player is active in a game on another socket.
            if consumed > 0 {
                pending.drain(..consumed);
                started = (!pending.is_empty()).then(Instant::now);
            }
        }
        Ok(())
    }
}

fn accept(
    shared: &Arc<Gateway>,
    listeners: [(TcpListener, Protocol); 2],
    workers: &mut Vec<JoinHandle<()>>,
) -> io::Result<()> {
    while !shared.stop.is_requested() {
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
        for (listener, protocol) in &listeners {
            // Give each listener a turn even when the other has an accept backlog.
            for _ in 0..16 {
                let (stream, _) = match listener.accept() {
                    Ok(peer) => peer,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                if workers.len() >= MAX_CONNECTIONS {
                    continue;
                }
                let shared = shared.clone();
                let protocol = *protocol;
                workers.push(thread::Builder::new().name("lobby".into()).spawn(move || {
                    // A rejected frame closes only the offending connection. Never log
                    // account names, proofs, ticket contents or other peer input.
                    let _ = shared.session(stream.into(), protocol, None);
                })?);
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[cfg(feature = "quic")]
fn run_quic(shared: &Arc<Gateway>, server: &QuicServer) -> io::Result<()> {
    server.accept(shared)
}

#[cfg(not(feature = "quic"))]
fn run_quic(_: &Arc<Gateway>, server: &QuicServer) -> io::Result<()> {
    match *server {}
}

pub(crate) fn serve(config: Config, stop: StopHandle, identity: IdentityPolicy) -> io::Result<()> {
    Serving::bind_with(config, stop, identity)?.run()
}

pub(crate) fn serve_with_store(
    config: Config,
    stop: StopHandle,
    identity: IdentityPolicy,
    store_handle: Option<StoreHandle>,
) -> io::Result<()> {
    Serving::bind_with_store(config, stop, identity, store_handle)?.run()
}

/// A gateway with its listeners bound and not yet accepting.
pub(crate) struct Serving {
    shared: Arc<Gateway>,
    tcp: Option<(TcpListener, TcpListener)>,
    quic: Option<QuicServer>,
}

impl Serving {
    #[cfg(all(test, feature = "quic"))]
    pub(crate) fn bind(config: Config, stop: StopHandle) -> io::Result<Self> {
        Self::bind_with(config, stop, IdentityPolicy::default())
    }

    pub(crate) fn bind_with(
        config: Config,
        stop: StopHandle,
        identity: IdentityPolicy,
    ) -> io::Result<Self> {
        Self::bind_with_store(config, stop, identity, None)
    }

    pub(crate) fn bind_with_store(
        config: Config,
        stop: StopHandle,
        identity: IdentityPolicy,
        store_handle: Option<StoreHandle>,
    ) -> io::Result<Self> {
        config.validate()?;
        let tcp = if config.policy.allows_tcp() {
            let (bind, mcp) = config.tcp_binds()?;
            check_bind_addr(bind.into())?;
            check_bind_addr(mcp.into())?;
            let bncs = TcpListener::bind(bind)?;
            let mcp = TcpListener::bind(mcp)?;
            bncs.set_nonblocking(true)?;
            mcp.set_nonblocking(true)?;
            Some((bncs, mcp))
        } else {
            None
        };
        #[cfg(feature = "quic")]
        let reach_echo_key = match &config.link_hub {
            Some(hub) => hub.reach_echo_key(),
            None => {
                let mut key = [0u8; 32];
                getrandom::fill(&mut key)
                    .map_err(|_| io::Error::other("reach echo randomness unavailable"))?;
                key
            }
        };
        #[cfg(feature = "quic")]
        let quic = match (config.policy.allows_quic(), &config.quic) {
            (true, Some(quic)) => Some(quic::Server::bind(config.bind, quic, reach_echo_key)?),
            _ => None,
        };
        #[cfg(not(feature = "quic"))]
        let quic: Option<QuicServer> = None;
        let mut address = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        if let Some((_, mcp)) = &tcp {
            address = config.tcp_binds()?.1;
            address.set_port(mcp.local_addr()?.port());
            if let Some(ip) = config.advertise_v4() {
                address.set_ip(ip);
            }
        }
        let games_store = match &store_handle {
            Some(handle) => Store::in_process(handle.clone(), config.namespace()),
            None => Store::for_namespace(config.store_addr, config.namespace()),
        };
        let mut games =
            games::Games::with_store(games_store, config.game_port.get(), config.namespace());
        games.set_max_level(characters::max_level_for_save_version(
            config.expected_save_version(),
        ));
        games.set_policy(config.policy);
        games.set_allow_local_nodes(games::is_local_dev_bind(config.bind.ip()));
        for ip in &config.advertise {
            games.allow_advertised(*ip);
        }
        let enroll = config
            .link_hub
            .as_ref()
            .map(|hub| bncs::EnrollContext::new(hub.clone()));
        let (chat, maintenance_mode) = match config.link_hub.as_ref() {
            Some(hub) => (hub.chat().clone(), hub.maintenance_flag()),
            None => (chat::ChatHub::default(), Arc::new(AtomicBool::new(false))),
        };
        if let Some(hub) = &config.link_hub {
            games.attach_link(hub.clone())?;
        }
        if let (Some(policy), Some(hub)) = (config.classic, &config.link_hub) {
            hub.attach_classic(policy)?;
        }
        let shared = Arc::new(Gateway {
            namespace: config.namespace(),
            characters: config.characters,
            rotw_enabled: config.rotw_enabled,
            store_addr: config.store_addr,
            store_handle,
            realm: config.realm,
            mcp: address,
            tickets: bncs::Tickets::new(config.claims)
                .requiring_identity(identity.verifier.is_some()),
            games: Mutex::new(games),
            limits: Arc::default(),
            chat,
            maintenance_mode,
            identity: identity.verifier,
            link: identity.link,
            enroll,
            classic: config.classic,
            sign_ins: config
                .link_hub
                .as_ref()
                .map(|hub| hub.sign_ins().clone())
                .unwrap_or_default(),
            liveness: bncs::LivenessConfig::default(),
            #[cfg(feature = "quic")]
            reach_echo_key,
            stop,
        });
        Ok(Self { shared, tcp, quic })
    }

    #[cfg(all(test, feature = "quic"))]
    fn quic(&self) -> &QuicServer {
        self.quic.as_ref().expect("QUIC listener")
    }

    #[cfg(all(test, feature = "quic"))]
    pub(crate) fn reach_echo_key(&self) -> [u8; 32] {
        self.shared.reach_echo_key
    }

    #[cfg(test)]
    pub(super) fn chat_hub(&self) -> chat::ChatHub {
        self.shared.chat.clone()
    }

    #[cfg(test)]
    pub(super) fn maintenance_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shared.maintenance_mode)
    }

    #[cfg(test)]
    pub(super) fn games_max_level(&self) -> u8 {
        self.shared.games.lock().unwrap().max_level()
    }

    pub(crate) fn run(self) -> io::Result<()> {
        let Self { shared, tcp, quic } = self;
        let mut workers = Vec::new();
        let events = shared.clone();
        let ticker = thread::Builder::new()
            .name("realm-events".into())
            .spawn(move || {
                let mut offline = false;
                while !events.stop.is_requested() {
                    let Ok(games) = events.games.lock() else {
                        events.stop.request_stop();
                        break;
                    };
                    let failed = events.tickets.reconcile(games).is_err();
                    if failed && !offline {
                        eprintln!(
                            "gateway cannot update its game registry or account claims, retrying"
                        );
                    }
                    offline = failed;
                    thread::park_timeout(Duration::from_secs(1));
                }
            })?;
        let result = (|| {
            if let Some((bncs, mcp)) = &tcp {
                writeln!(
                    io::stdout(),
                    "gateway listening {} {}",
                    bncs.local_addr()?,
                    mcp.local_addr()?
                )?;
            }
            #[cfg(feature = "quic")]
            if let Some(server) = &quic {
                writeln!(
                    io::stdout(),
                    "gateway quic listening {}",
                    server.describe()?
                )?;
            }
            io::stdout().flush()?;
            match (tcp, &quic) {
                (Some((bncs, mcp)), None) => accept(
                    &shared,
                    [(bncs, Protocol::Bncs), (mcp, Protocol::Mcp)],
                    &mut workers,
                ),
                (None, Some(server)) => run_quic(&shared, server),
                (Some((bncs, mcp)), Some(server)) => thread::scope(|scope| {
                    let quic = scope.spawn(|| run_quic(&shared, server));
                    let tcp = accept(
                        &shared,
                        [(bncs, Protocol::Bncs), (mcp, Protocol::Mcp)],
                        &mut workers,
                    );
                    shared.stop.request_stop();
                    let quic = quic
                        .join()
                        .map_err(|_| io::Error::other("gateway QUIC acceptor failed"))?;
                    tcp.and(quic)
                }),
                (None, None) => Err(io::Error::other("gateway has no listener")),
            }
        })();
        shared.stop.request_stop();
        ticker.thread().unpark();
        for worker in workers {
            let _ = worker.join();
        }
        ticker
            .join()
            .map_err(|_| io::Error::other("gateway event worker failed"))?;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(realm: &str) -> Config {
        Config {
            characters: None,
            rotw_enabled: true,
            classic: None,
            policy: TransportPolicy::Tcp,
            bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            store_addr: "127.0.0.1:6379".parse().unwrap(),
            claims: crate::native::Claims::default(),
            link_hub: None,
            game_port: NonZeroU16::new(4000).unwrap(),
            realm: realm.into(),
            advertise: Vec::new(),
            #[cfg(feature = "quic")]
            quic: None,
        }
    }

    #[test]
    fn config_validate_rejects_commas_in_realm_name() {
        assert!(test_config("Local Realm").validate().is_ok());
        let err = test_config("Local,Realm").validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn serving_shares_chat_and_maintenance_flag_with_link_hub() {
        use std::sync::atomic::Ordering;

        let standalone = Serving::bind_with(
            test_config("Local Realm"),
            StopHandle::default(),
            IdentityPolicy::default(),
        )
        .unwrap();
        assert!(!standalone.maintenance_flag().load(Ordering::Acquire));
        let (_standalone_seat, standalone_rx, _) = standalone.chat_hub().register("solo");
        assert_eq!(standalone.chat_hub().broadcast_system("Standalone test"), 1);
        assert!(standalone_rx.try_recv().is_ok());

        let rig = crate::realm::link::testkit::Rig::new();
        let mut linked_config = test_config("Linked Realm");
        linked_config.link_hub = Some(rig.hub.clone());
        let linked = Serving::bind_with(
            linked_config,
            StopHandle::default(),
            IdentityPolicy::default(),
        )
        .unwrap();
        assert!(Arc::ptr_eq(
            &linked.maintenance_flag(),
            &rig.hub.maintenance_flag()
        ));
        assert!(!linked.maintenance_flag().load(Ordering::Acquire));
        rig.hub.set_maintenance_mode(true);
        assert!(linked.maintenance_flag().load(Ordering::Acquire));
        rig.hub.set_maintenance_mode(false);
        assert!(!linked.maintenance_flag().load(Ordering::Acquire));

        let (_linked_seat, linked_rx, _) = linked.chat_hub().register("alice");
        assert_eq!(rig.hub.chat().broadcast_system("Server restarting"), 1);
        assert!(linked_rx.try_recv().is_ok());
    }

    #[test]
    fn serving_wires_game_max_level_from_expected_save_version() {
        use std::path::PathBuf;
        use d2_save::d2r::{DEFAULT_VERSION, EXTENDED_VERSION};
        use d2_tables::profile::{EXTENDED_MAX_CHARACTER_LEVEL, VANILLA_MAX_CHARACTER_LEVEL};

        let legacy = Serving::bind_with(
            test_config("Legacy Realm"),
            StopHandle::default(),
            IdentityPolicy::default(),
        )
        .unwrap();
        assert_eq!(legacy.games_max_level(), VANILLA_MAX_CHARACTER_LEVEL);

        for (save_version, expected) in [
            (DEFAULT_VERSION, VANILLA_MAX_CHARACTER_LEVEL),
            (EXTENDED_VERSION, EXTENDED_MAX_CHARACTER_LEVEL),
        ] {
            let mut config = test_config("Native Realm");
            config.characters = Some(Arc::new(characters::Provider::with_mods_dir(
                PathBuf::from("d2-server"),
                PathBuf::from("data"),
                None,
                save_version,
            )));
            let serving =
                Serving::bind_with(config, StopHandle::default(), IdentityPolicy::default())
                    .unwrap();
            assert_eq!(serving.games_max_level(), expected);
        }
    }
}
