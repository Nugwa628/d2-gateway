use std::{
    io,
    net::SocketAddr,
    num::NonZeroU16,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use d2_bnet::{
    bncs_server::{ChatEvent, chat_event as ev},
    mcp_client::{char_flags, class},
    session::{BncsSession, Config as ClientConfig, McpSession},
};
use d2_transport::TransportPolicy;

use super::{Config, IdentityPolicy, Serving, chat::GLOBAL_CHAT_EVENT_FLAG};
use crate::host::StopHandle;

const REALM: &str = "Global Chat Realm";
const TIMEOUT: Duration = Duration::from_secs(10);

struct TestGateway {
    _service: Box<dyn std::any::Any>,
    bncs_addr: SocketAddr,
    stop: StopHandle,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl TestGateway {
    fn start() -> Self {
        let service = crate::native::test_service();
        let config = Config {
            characters: None,
            rotw_enabled: true,
            policy: TransportPolicy::Tcp,
            bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            store_addr: service.address(),
            claims: service.claims(),
            link_hub: None,
            game_port: NonZeroU16::new(4000).unwrap(),
            realm: REALM.into(),
            advertise: Vec::new(),
            #[cfg(feature = "quic")]
            quic: None,
        };
        let stop = StopHandle::default();
        let serving = Serving::bind_with(config, stop.clone(), IdentityPolicy::default()).unwrap();
        let bncs_addr = serving.tcp.as_ref().unwrap().0.local_addr().unwrap();
        Self {
            _service: Box::new(service),
            bncs_addr,
            stop,
            thread: Some(thread::spawn(move || serving.run())),
        }
    }

    fn login_with_hero(&self, account: &str, hero: &str) -> (BncsSession, McpSession) {
        let mut config = ClientConfig::new(self.bncs_addr).with_policy(TransportPolicy::Tcp);
        config.timeout = TIMEOUT;
        let mut bncs = BncsSession::connect(config).unwrap();
        bncs.create_account(account, "fixture-secret").unwrap();
        bncs.logon(account, "fixture-secret").unwrap();
        let ticket = bncs.logon_realm(REALM).unwrap();
        let mut mcp = McpSession::connect(&ticket, bncs.config()).unwrap();
        mcp.char_create(class::PALADIN, char_flags::EXPANSION, hero)
            .unwrap();
        mcp.char_logon(hero).unwrap();
        (bncs, mcp)
    }
}

impl Drop for TestGateway {
    fn drop(&mut self) {
        self.stop.request_stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn recv_event(bncs: &mut BncsSession, timeout: Duration) -> ChatEvent {
    let deadline = Instant::now() + timeout;
    loop {
        let events = bncs.poll_events(Duration::from_millis(25)).unwrap();
        if let Some(event) = events.into_iter().next() {
            return event;
        }
        assert!(Instant::now() < deadline, "timed out waiting for ChatEvent");
    }
}

fn assert_global(event: &ChatEvent, sender: &str, msg: &str) {
    assert_eq!(event.event_id, ev::BROADCAST);
    assert_eq!(event.flags, GLOBAL_CHAT_EVENT_FLAG);
    assert_eq!(event.username, sender);
    assert_eq!(event.text(), format!("[Global] {sender}: {msg}"));
}

#[test]
fn global_chat_broadcasts_across_ingame_private_and_lobby_sessions_and_supports_toggles() {
    let gateway = TestGateway::start();

    let (mut player_a, _mcp_a) = gateway.login_with_hero("alice", "HeroA");
    player_a.enter_chat("HeroA", b"Local,HeroA").unwrap();
    player_a.leave_chat().unwrap();
    player_a.notify_join("GameA", "").unwrap();

    // PlayPrivate-style session: never sends EnterChat or JoinChannel.
    let (mut player_b, _mcp_b) = gateway.login_with_hero("bob", "HeroB");

    // Lobby session with a mismatched EnterChat username to verify MCP authority.
    let (mut player_c, mut mcp_c) = gateway.login_with_hero("carol", "HeroC");
    player_c
        .enter_chat("SpoofName", b"Local,SpoofName")
        .unwrap();
    let _ = player_c.join_channel(2, "Diablo II USA-1").unwrap();

    player_a.send_chat("/g hello realm").unwrap();
    assert_global(&recv_event(&mut player_a, TIMEOUT), "HeroA", "hello realm");
    assert_global(&recv_event(&mut player_b, TIMEOUT), "HeroA", "hello realm");
    assert_global(&recv_event(&mut player_c, TIMEOUT), "HeroA", "hello realm");

    player_b.send_chat("/global from private").unwrap();
    assert_global(&recv_event(&mut player_b, TIMEOUT), "HeroB", "from private");
    assert_global(&recv_event(&mut player_a, TIMEOUT), "HeroB", "from private");
    assert_global(&recv_event(&mut player_c, TIMEOUT), "HeroB", "from private");

    player_c.send_chat("/all from lobby").unwrap();
    assert_global(&recv_event(&mut player_c, TIMEOUT), "HeroC", "from lobby");
    assert_global(&recv_event(&mut player_a, TIMEOUT), "HeroC", "from lobby");
    assert_global(&recv_event(&mut player_b, TIMEOUT), "HeroC", "from lobby");

    // Player B mutes global chat.
    player_b.send_chat("/global off").unwrap();
    let muted = recv_event(&mut player_b, TIMEOUT);
    assert_eq!(muted.event_id, ev::INFO);
    assert_eq!(muted.text(), "Global chat muted.");

    player_a.send_chat("/g while bob muted").unwrap();
    assert_global(
        &recv_event(&mut player_a, TIMEOUT),
        "HeroA",
        "while bob muted",
    );
    assert_global(
        &recv_event(&mut player_c, TIMEOUT),
        "HeroA",
        "while bob muted",
    );
    assert!(
        player_b
            .poll_events(Duration::from_millis(180))
            .unwrap()
            .is_empty()
    );

    // Muted player attempting to send gets reminder and does not broadcast.
    player_b.send_chat("/g test").unwrap();
    let reminder = recv_event(&mut player_b, TIMEOUT);
    assert_eq!(reminder.event_id, ev::INFO);
    assert_eq!(
        reminder.text(),
        "Global chat is muted. Use /global on to enable it."
    );
    assert!(
        player_a
            .poll_events(Duration::from_millis(180))
            .unwrap()
            .is_empty()
    );

    // Player B re-enables global chat.
    player_b.send_chat("/global on").unwrap();
    let enabled = recv_event(&mut player_b, TIMEOUT);
    assert_eq!(enabled.event_id, ev::INFO);
    assert_eq!(enabled.text(), "Global chat enabled.");

    player_a.send_chat("/g welcome back").unwrap();
    assert_global(&recv_event(&mut player_a, TIMEOUT), "HeroA", "welcome back");
    assert_global(&recv_event(&mut player_b, TIMEOUT), "HeroA", "welcome back");
    assert_global(&recv_event(&mut player_c, TIMEOUT), "HeroA", "welcome back");

    // Help command returns INFO listing /g <msg> and /global on|off.
    player_c.send_chat("/help").unwrap();
    let help = recv_event(&mut player_c, TIMEOUT);
    assert_eq!(help.event_id, ev::INFO);
    assert!(help.text().contains("/g <msg>"));
    assert!(help.text().contains("/global on|off"));

    // Failed CharLogon clears stale character back to account name.
    assert!(mcp_c.char_logon("DoesNotExist").is_err());
    player_c.send_chat("/g after failed logon").unwrap();
    assert_global(
        &recv_event(&mut player_c, TIMEOUT),
        "carol",
        "after failed logon",
    );
    assert_global(
        &recv_event(&mut player_a, TIMEOUT),
        "carol",
        "after failed logon",
    );
    assert_global(
        &recv_event(&mut player_b, TIMEOUT),
        "carol",
        "after failed logon",
    );

    // Re-selecting HeroC restores character name; deleting it falls back to account name.
    mcp_c.char_logon("HeroC").unwrap();
    player_c.send_chat("/g restored").unwrap();
    assert_global(&recv_event(&mut player_c, TIMEOUT), "HeroC", "restored");
    assert_global(&recv_event(&mut player_a, TIMEOUT), "HeroC", "restored");
    assert_global(&recv_event(&mut player_b, TIMEOUT), "HeroC", "restored");

    mcp_c.char_delete("HeroC").unwrap();
    player_c.send_chat("/g after delete").unwrap();
    assert_global(&recv_event(&mut player_c, TIMEOUT), "carol", "after delete");
    assert_global(&recv_event(&mut player_a, TIMEOUT), "carol", "after delete");
    assert_global(&recv_event(&mut player_b, TIMEOUT), "carol", "after delete");
}

#[test]
fn tcp_global_chat_rate_limits_sixth_command_and_cleans_up_on_disconnect() {
    let gateway = TestGateway::start();
    let (mut sender, _mcp_s) = gateway.login_with_hero("spammer", "HeroS");
    let (mut listener, _mcp_l) = gateway.login_with_hero("listener", "HeroL");

    for i in 0..5 {
        let msg = format!("burst {i}");
        sender.send_chat(&format!("/g {msg}")).unwrap();
        assert_global(&recv_event(&mut sender, TIMEOUT), "HeroS", &msg);
        assert_global(&recv_event(&mut listener, TIMEOUT), "HeroS", &msg);
    }

    sender.send_chat("/g burst 5").unwrap();
    let limited = recv_event(&mut sender, TIMEOUT);
    assert_eq!(limited.event_id, ev::ERROR);
    assert_eq!(limited.text(), "You are sending messages too quickly.");
    assert!(
        listener
            .poll_events(Duration::from_millis(180))
            .unwrap()
            .is_empty()
    );

    // Disconnecting a peer cleans up its subscription without affecting remaining peers.
    drop(sender);
    listener.send_chat("/g solo").unwrap();
    assert_global(&recv_event(&mut listener, TIMEOUT), "HeroL", "solo");
}

#[cfg(feature = "quic")]
#[test]
fn quic_global_chat_delivers_between_sessions_with_mcp_character_names() {
    use d2_transport::{
        ServerTrust,
        quic::{CongestionControl, Identity},
    };

    let service = crate::native::test_service();
    let config = Config {
        characters: None,
        rotw_enabled: true,
        policy: TransportPolicy::QuicOnly,
        bind: "127.0.0.1:0".parse().unwrap(),
        mcp_bind: "127.0.0.1:0".parse().unwrap(),
        store_addr: service.address(),
        claims: service.claims(),
        link_hub: None,
        game_port: NonZeroU16::new(4000).unwrap(),
        realm: REALM.into(),
        advertise: Vec::new(),
        quic: Some(super::QuicConfig {
            identity: Identity::generate_self_signed(&["gateway.test".into()]).unwrap(),
            threads: 1,
            congestion: CongestionControl::Cubic,
        }),
    };
    let stop = StopHandle::default();
    let serving = Serving::bind_with(config, stop.clone(), IdentityPolicy::default()).unwrap();
    let (addr, fingerprint) = {
        let quic = serving.quic.as_ref().unwrap();
        (quic.local_addr().unwrap(), quic.fingerprint())
    };
    let worker = thread::spawn(move || serving.run());

    let connect = |account: &str, hero: &str| {
        let mut cfg = ClientConfig::new(addr)
            .with_policy(TransportPolicy::QuicOnly)
            .with_trust(ServerTrust::Pinned { fingerprint });
        cfg.timeout = TIMEOUT;
        let mut bncs = BncsSession::connect(cfg).unwrap();
        bncs.create_account(account, "fixture-secret").unwrap();
        bncs.logon(account, "fixture-secret").unwrap();
        let ticket = bncs.logon_realm(REALM).unwrap();
        let mut mcp = McpSession::connect_via(&bncs, &ticket).unwrap();
        mcp.char_create(class::PALADIN, char_flags::EXPANSION, hero)
            .unwrap();
        mcp.char_logon(hero).unwrap();
        (bncs, mcp)
    };

    let (mut q1, _m1) = connect("qalice", "QuicA");
    let (mut q2, _m2) = connect("qbob", "QuicB");
    q1.send_chat("/g quic hello").unwrap();
    assert_global(&recv_event(&mut q1, TIMEOUT), "QuicA", "quic hello");
    assert_global(&recv_event(&mut q2, TIMEOUT), "QuicA", "quic hello");

    drop((q1, _m1, q2, _m2));
    stop.request_stop();
    let _ = worker.join();
}
