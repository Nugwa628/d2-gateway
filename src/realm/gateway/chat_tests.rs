use std::{
    io,
    net::SocketAddr,
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use d2_bnet::{
    bncs_server::{ChatEvent, chat_event as ev},
    mcp_client::{char_flags, class},
    mcp_server::result,
    session::{BncsSession, Config as ClientConfig, McpSession, NewGame, RealmError},
};
use d2_realm::control::{GsRecord, encode_gs_record};
use d2_transport::TransportPolicy;

use super::{
    Config, IdentityPolicy, Serving,
    chat::{ChatHub, GLOBAL_CHAT_EVENT_FLAG},
};
use crate::{
    host::StopHandle,
    realm::{
        CONTROL_POLL,
        store::Store,
        wire::{self, DecodedRequest, RequestKind},
    },
};

const REALM: &str = "Global Chat Realm";
const TIMEOUT: Duration = Duration::from_secs(10);

struct TestGateway {
    _service: Box<dyn std::any::Any>,
    store_addr: SocketAddr,
    bncs_addr: SocketAddr,
    chat: ChatHub,
    maintenance: Arc<AtomicBool>,
    stop: StopHandle,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl TestGateway {
    fn start() -> Self {
        let service = crate::native::test_service();
        let store_addr = service.address();
        let config = Config {
            characters: None,
            rotw_enabled: true,
            classic: None,
            policy: TransportPolicy::Tcp,
            bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            store_addr,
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
        let chat = serving.chat_hub();
        let maintenance = serving.maintenance_flag();
        Self {
            _service: Box::new(service),
            store_addr,
            bncs_addr,
            chat,
            maintenance,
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

fn assert_system_broadcast(event: &ChatEvent, expected: &str) {
    assert_eq!(event.event_id, ev::BROADCAST);
    assert_eq!(event.flags, 0);
    assert_eq!(event.flags & GLOBAL_CHAT_EVENT_FLAG, 0);
    assert_eq!(event.username, "");
    assert_eq!(event.text.0, expected.as_bytes());
}

#[derive(Debug, Clone, Copy)]
enum ExpectedHostOp {
    Create(&'static str, u16),
    Join(u16),
}

struct MockHost {
    store: Store,
    record: GsRecord,
}

impl MockHost {
    const GSID: u32 = 0x31;

    fn new(addr: SocketAddr) -> Self {
        let mut host = Self {
            store: Store::new(addr),
            record: GsRecord {
                ip: [127, 0, 0, 1],
                game_port: 4000,
                maxgame: 8,
                live: 0,
                full: 0,
                labels: Vec::new(),
            },
        };
        host.heartbeat();
        host
    }

    fn heartbeat(&mut self) {
        self.store
            .put_heartbeat(Self::GSID, &encode_gs_record(&self.record))
            .unwrap();
    }

    fn serve(mut self, expected: &'static [ExpectedHostOp], stop: StopHandle) -> JoinHandle<()> {
        thread::spawn(move || {
            for &op in expected {
                let deadline = Instant::now() + TIMEOUT;
                let frame = loop {
                    if let Some(frame) = self.store.pop_request(Self::GSID).unwrap() {
                        break frame;
                    }
                    assert!(
                        !stop.is_requested() && Instant::now() < deadline,
                        "timed out waiting for host request {op:?}"
                    );
                    thread::sleep(CONTROL_POLL);
                };
                let DecodedRequest::Request(request) = wire::decode_request(&frame).unwrap() else {
                    panic!("unexpected host control frame");
                };
                match (&request.kind, op) {
                    (RequestKind::Create(create), ExpectedHostOp::Create(name, game_id)) => {
                        assert_eq!(create.game_name, name);
                        // Publish live > 0 before replying so the post-create tick retains the game.
                        self.record.live += 1;
                        self.heartbeat();
                        self.store
                            .put_reply(request.seqno, &request.reply(0, game_id))
                            .unwrap();
                    }
                    (RequestKind::Join(join), ExpectedHostOp::Join(game_id)) => {
                        assert_eq!(join.game_id, game_id);
                        self.store
                            .put_reply(request.seqno, &request.reply(0, game_id))
                            .unwrap();
                    }
                    (actual, expected) => {
                        panic!("unexpected host request {actual:?}, expected {expected:?}");
                    }
                }
            }
        })
    }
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
    let entered_c = player_c
        .enter_chat("SpoofName", b"Local,SpoofName")
        .unwrap();
    assert_eq!(entered_c.unique_name, "HeroC*carol");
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

#[test]
fn system_broadcast_reaches_lobby_public_ingame_private_ingame_and_muted_sessions() {
    let gateway = TestGateway::start();

    let (mut lobby, _mcp_lobby) = gateway.login_with_hero("syslobby", "LobbyHero");
    lobby.enter_chat("LobbyHero", b"Local,LobbyHero").unwrap();
    let _ = lobby.join_channel(2, "Diablo II USA-1").unwrap();

    let (mut muted, _mcp_muted) = gateway.login_with_hero("sysmuted", "MutedHero");
    muted.enter_chat("MutedHero", b"Local,MutedHero").unwrap();
    let _ = muted.join_channel(2, "Diablo II USA-1").unwrap();
    assert_eq!(recv_event(&mut lobby, TIMEOUT).event_id, ev::JOIN);
    muted.send_chat("/global off").unwrap();
    let muted_ack = recv_event(&mut muted, TIMEOUT);
    assert_eq!(muted_ack.event_id, ev::INFO);
    assert_eq!(muted_ack.text(), "Global chat muted.");

    let (mut public_ingame, _mcp_public) = gateway.login_with_hero("syspublic", "PublicHero");
    public_ingame
        .enter_chat("PublicHero", b"Local,PublicHero")
        .unwrap();
    public_ingame.leave_chat().unwrap();
    public_ingame.notify_join("PublicGame", "").unwrap();
    public_ingame.ping().unwrap();

    let (mut private_ingame, _mcp_private) = gateway.login_with_hero("sysprivate", "PrivateHero");
    private_ingame.notify_join("PrivateGame", "").unwrap();
    private_ingame.ping().unwrap();

    lobby.send_chat("/g mute check").unwrap();
    assert_global(&recv_event(&mut lobby, TIMEOUT), "LobbyHero", "mute check");
    assert_global(
        &recv_event(&mut public_ingame, TIMEOUT),
        "LobbyHero",
        "mute check",
    );
    assert_global(
        &recv_event(&mut private_ingame, TIMEOUT),
        "LobbyHero",
        "mute check",
    );
    assert!(
        muted
            .poll_events(Duration::from_millis(180))
            .unwrap()
            .is_empty()
    );

    let notice = "[REALM] Server restarting for an update in 2 minutes. Please finish up and save your progress.";
    assert_eq!(gateway.chat.broadcast_system(notice), 4);
    assert_system_broadcast(&recv_event(&mut lobby, TIMEOUT), notice);
    assert_system_broadcast(&recv_event(&mut muted, TIMEOUT), notice);
    assert_system_broadcast(&recv_event(&mut public_ingame, TIMEOUT), notice);
    assert_system_broadcast(&recv_event(&mut private_ingame, TIMEOUT), notice);
}

#[test]
fn maintenance_mode_blocks_new_create_game_over_live_mcp_while_join_and_broadcast_work() {
    let gateway = TestGateway::start();
    let host = MockHost::new(gateway.store_addr).serve(
        &[
            ExpectedHostOp::Create("ExistingGame", 731),
            ExpectedHostOp::Join(731),
            ExpectedHostOp::Create("ResumedGame", 732),
        ],
        gateway.stop.clone(),
    );

    let (mut creator_bncs, mut creator_mcp) =
        gateway.login_with_hero("maintcreator", "CreatorHero");
    let (mut joiner_bncs, mut joiner_mcp) = gateway.login_with_hero("maintjoiner", "JoinerHero");

    let created = creator_mcp
        .create_game(&NewGame::normal("ExistingGame", ""))
        .unwrap();
    assert_eq!(created.result, result::OK);
    assert_eq!(created.game_token, 731);

    gateway.maintenance.store(true, Ordering::Release);

    let blocked = creator_mcp
        .create_game(&NewGame::normal("BlockedGame", ""))
        .unwrap_err();
    assert!(
        matches!(&blocked, RealmError::Refused { code, .. } if *code == result::GAME_SERVERS_DOWN),
        "{blocked:?}"
    );

    let listed = joiner_mcp.game_list("").unwrap();
    assert!(
        listed
            .iter()
            .any(|game| game.game_name.as_deref() == Some("ExistingGame")),
        "{listed:?}"
    );

    let joined = joiner_mcp.join_game("ExistingGame", "").unwrap();
    assert_eq!(joined.game_name, "ExistingGame");
    assert_eq!(joined.game_token, 731);

    let notice = "[REALM] New games are paused while the realm prepares to restart.";
    assert_eq!(gateway.chat.broadcast_system(notice), 2);
    assert_system_broadcast(&recv_event(&mut creator_bncs, TIMEOUT), notice);
    assert_system_broadcast(&recv_event(&mut joiner_bncs, TIMEOUT), notice);

    gateway.maintenance.store(false, Ordering::Release);

    let resumed = creator_mcp
        .create_game(&NewGame::normal("ResumedGame", ""))
        .unwrap();
    assert_eq!(resumed.result, result::OK);
    assert_eq!(resumed.game_token, 732);

    host.join().unwrap();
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
        classic: None,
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

#[cfg(feature = "quic")]
#[test]
fn quic_lobby_channel_presence_and_statstrings_end_to_end() {
    use d2_bnet::statstring::parse_chat;
    use d2_transport::{
        ServerTrust,
        quic::{CongestionControl, Identity},
    };

    let service = crate::native::test_service();
    let config = Config {
        characters: None,
        rotw_enabled: true,
        classic: None,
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

    let connect = |account: &str, hero: &str, char_class: u32, flags: u16| {
        let mut cfg = ClientConfig::new(addr)
            .with_policy(TransportPolicy::QuicOnly)
            .with_trust(ServerTrust::Pinned { fingerprint });
        cfg.timeout = TIMEOUT;
        let mut bncs = BncsSession::connect(cfg).unwrap();
        bncs.create_account(account, "fixture-secret").unwrap();
        bncs.logon(account, "fixture-secret").unwrap();
        let ticket = bncs.logon_realm(REALM).unwrap();
        let mut mcp = McpSession::connect_via(&bncs, &ticket).unwrap();
        mcp.char_create(char_class, flags, hero).unwrap();
        mcp.char_logon(hero).unwrap();
        (bncs, mcp)
    };

    let (mut q1, _m1) = connect(
        "qlobby1",
        "PaladinQ",
        class::PALADIN,
        char_flags::EXPANSION | char_flags::LADDER,
    );
    let (mut q2, _m2) = connect("qlobby2", "SorcQ", class::SORCERESS, char_flags::CLASSIC);

    let enter1 = q1.enter_chat("PaladinQ", b"").unwrap();
    assert_eq!(enter1.unique_name, "PaladinQ*qlobby1");
    let parsed1 = parse_chat(&enter1.statstring.0).expect("valid P1 statstring");
    assert_eq!(parsed1.product, *b"PX2D");
    assert_eq!(parsed1.realm.as_deref(), Some(REALM));
    assert_eq!(parsed1.character.as_deref(), Some("PaladinQ"));
    let s1 = parsed1.summary.expect("P1 summary");
    assert_eq!(u32::from(s1.class), class::PALADIN);
    assert_eq!(s1.level, 1);
    assert!(s1.expansion() && s1.ladder());

    let p1_events = q1.join_channel(2, "Diablo II USA-1").unwrap();
    assert_eq!(p1_events.len(), 2);
    assert_eq!(p1_events[0].event_id, ev::CHANNEL);
    assert_eq!(p1_events[0].text(), "Diablo II USA-1");
    assert_eq!(p1_events[1].event_id, ev::SHOW_USER);
    assert_eq!(p1_events[1].username, "PaladinQ*qlobby1");
    assert_eq!(p1_events[1].text, enter1.statstring);

    let enter2 = q2.enter_chat("SorcQ", b"").unwrap();
    assert_eq!(enter2.unique_name, "SorcQ*qlobby2");
    let p2_events = q2.join_channel(2, "Diablo II USA-1").unwrap();
    assert_eq!(p2_events.len(), 3);
    assert_eq!(p2_events[0].event_id, ev::CHANNEL);
    assert_eq!(p2_events[1].event_id, ev::SHOW_USER);
    assert_eq!(p2_events[1].username, "PaladinQ*qlobby1");
    assert_eq!(p2_events[1].text, enter1.statstring);
    assert_eq!(p2_events[2].event_id, ev::SHOW_USER);
    assert_eq!(p2_events[2].username, "SorcQ*qlobby2");
    assert_eq!(p2_events[2].text, enter2.statstring);
    let s2 = parse_chat(&p2_events[2].text.0).unwrap().summary.unwrap();
    assert_eq!(u32::from(s2.class), class::SORCERESS);
    assert!(!s2.expansion());

    let p1_saw_join = recv_event(&mut q1, TIMEOUT);
    assert_eq!(p1_saw_join.event_id, ev::JOIN);
    assert_eq!(p1_saw_join.username, "SorcQ*qlobby2");
    assert_eq!(p1_saw_join.text, enter2.statstring);

    q2.notify_join("GameOne", "").unwrap();
    let p1_saw_leave = recv_event(&mut q1, TIMEOUT);
    assert_eq!(p1_saw_leave.event_id, ev::LEAVE);
    assert_eq!(p1_saw_leave.username, "SorcQ*qlobby2");

    let _ = q2.enter_chat("SorcQ", b"").unwrap();
    let _ = q2.join_channel(2, "Diablo II USA-1").unwrap();
    let p1_saw_rejoin = recv_event(&mut q1, TIMEOUT);
    assert_eq!(p1_saw_rejoin.event_id, ev::JOIN);
    assert_eq!(p1_saw_rejoin.username, "SorcQ*qlobby2");

    drop((q2, _m2));
    let p1_saw_drop = recv_event(&mut q1, TIMEOUT);
    assert_eq!(p1_saw_drop.event_id, ev::LEAVE);
    assert_eq!(p1_saw_drop.username, "SorcQ*qlobby2");

    let final_roster = q1.join_channel(2, "Diablo II USA-1").unwrap();
    assert_eq!(final_roster.len(), 2);
    assert_eq!(final_roster[1].event_id, ev::SHOW_USER);
    assert_eq!(final_roster[1].username, "PaladinQ*qlobby1");

    drop((q1, _m1));
    stop.request_stop();
    let _ = worker.join();
}

#[cfg(all(unix, feature = "quic"))]
#[test]
fn quic_native34_rotw_warlock_and_classic_channel_presence() {
    use std::os::unix::fs::PermissionsExt;

    use d2_bnet::statstring::parse_chat;
    use d2_save::{
        d2r::{DEFAULT_VERSION, game_version},
        layout::d2r_head::{D2rHead, HeaderLadder, Params, Reader},
        save_header::{MAGIC, checksum},
    };
    use d2_transport::{
        ServerTrust,
        quic::{CongestionControl, Identity},
    };

    fn sealed_native_head(edition: u8, name: &str, char_class: u8, status: u8) -> Vec<u8> {
        let mut blank = vec![0; 403 + 298 + 80 + 52];
        blank[..4].copy_from_slice(&MAGIC);
        blank[4..8].copy_from_slice(&DEFAULT_VERSION.to_le_bytes());
        blank[403..407].copy_from_slice(b"Woo!");
        blank[701..703].copy_from_slice(b"WS");
        blank[781..783].copy_from_slice(&[1, 119]);
        let mut head = D2rHead::read(&mut Reader::new(&blank), &Params {}).unwrap();
        let HeaderLadder::LadderV104(ladder) = &mut head.header.ladder else {
            panic!()
        };
        ladder.game_version = edition;
        head.header.preview_name[..name.len()].copy_from_slice(name.as_bytes());
        head.header.class = char_class;
        head.header.status = status;
        head.header.level = 1;
        head.header.town[0] = 0x80;
        head.trailing = b"gf\0".to_vec();
        head.header.size = head.encode().len() as u32;
        head.header.checksum = checksum(&head.encode());
        head.encode()
    }

    let dir = tempfile::tempdir().unwrap();
    let warlock_path = dir.path().join("WarlockQ.d2s");
    let classic_path = dir.path().join("ClassicQ.d2s");
    std::fs::write(
        &warlock_path,
        sealed_native_head(
            game_version::WARLOCK,
            "WarlockQ",
            7,
            char_flags::LADDER as u8,
        ),
    )
    .unwrap();
    std::fs::write(
        &classic_path,
        sealed_native_head(game_version::CLASSIC, "ClassicQ", 1, 0),
    )
    .unwrap();

    let helper = dir.path().join("mock-server.sh");
    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         op=\"$1\"\n\
         if [ \"$op\" = \"create-realm-character\" ]; then\n\
           if LC_ALL=C grep -q '\"WarlockQ\"'; then\n\
             cat \"{}\"\n\
           else\n\
             cat \"{}\"\n\
           fi\n\
         elif [ \"$op\" = \"inspect-realm-character\" ]; then\n\
           if LC_ALL=C grep -aq \"WarlockQ\"; then\n\
             printf '{{\"version\":{},\"edition\":3,\"name\":\"WarlockQ\",\"class\":7,\"level\":1,\"flags\":96,\"progression\":0,\"max_difficulty\":0,\"act\":0,\"appearance\":[1,2,3,4,5,6,7,8,9,10,11],\"colors\":[11,10,9,8,7,6,5,4,3,2,1]}}\\n'\n\
           else\n\
             printf '{{\"version\":{},\"edition\":1,\"name\":\"ClassicQ\",\"class\":1,\"level\":1,\"flags\":0,\"progression\":0,\"max_difficulty\":0,\"act\":0,\"appearance\":[2,2,2,2,2,2,2,2,2,2,2],\"colors\":[3,3,3,3,3,3,3,3,3,3,3]}}\\n'\n\
           fi\n\
         else\n\
           exit 4\n\
         fi\n",
        warlock_path.display(),
        classic_path.display(),
        DEFAULT_VERSION,
        DEFAULT_VERSION,
    );
    std::fs::write(&helper, script).unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

    let service = crate::native::test_service_for(crate::native::Namespace::Native34);
    let provider = std::sync::Arc::new(super::characters::Provider::new(
        helper,
        dir.path().join("data"),
    ));
    let config = Config {
        characters: Some(provider),
        rotw_enabled: true,
        classic: None,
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

    let connect = |account: &str, hero: &str, char_class: u32, flags: u16| {
        let mut cfg = ClientConfig::new(addr)
            .with_policy(TransportPolicy::QuicOnly)
            .with_trust(ServerTrust::Pinned { fingerprint });
        cfg.timeout = TIMEOUT;
        let mut bncs = BncsSession::connect(cfg).unwrap();
        bncs.create_account(account, "fixture-secret").unwrap();
        bncs.logon(account, "fixture-secret").unwrap();
        let ticket = bncs.logon_realm(REALM).unwrap();
        let mut mcp = McpSession::connect_via(&bncs, &ticket).unwrap();
        mcp.char_create(char_class, flags, hero).unwrap();
        mcp.char_logon(hero).unwrap();
        (bncs, mcp)
    };

    let (mut q1, _m1) = connect(
        "nwarlock",
        "WarlockQ",
        7,
        char_flags::EXPANSION | super::roster::FLAG_ROTW | char_flags::LADDER,
    );
    let (mut q2, _m2) = connect(
        "nclassic",
        "ClassicQ",
        class::SORCERESS,
        char_flags::CLASSIC,
    );

    let enter1 = q1.enter_chat("WarlockQ", b"").unwrap();
    let p1_events = q1.join_channel(2, "Diablo II USA-1").unwrap();
    assert_eq!(p1_events.len(), 2);
    let w_parsed = parse_chat(&p1_events[1].text.0).expect("Warlock SHOW_USER statstring");
    assert_eq!(w_parsed.product, *b"PX2D");
    assert_eq!(w_parsed.realm.as_deref(), Some(REALM));
    assert_eq!(w_parsed.character.as_deref(), Some("WarlockQ"));
    let w_sum = w_parsed.summary.expect("Warlock summary");
    assert_eq!(w_sum.class, 7);
    assert_eq!(w_sum.level, 1);
    assert!(w_sum.expansion() && w_sum.ladder());
    assert_ne!(w_sum.flags & super::roster::FLAG_ROTW, 0);
    assert_eq!(w_sum.appearance, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    assert_eq!(w_sum.colors, [11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);

    let enter2 = q2.enter_chat("ClassicQ", b"").unwrap();
    let p2_events = q2.join_channel(2, "Diablo II USA-1").unwrap();
    assert_eq!(p2_events.len(), 3);
    assert_eq!(p2_events[1].username, "WarlockQ*nwarlock");
    assert_eq!(p2_events[1].text, enter1.statstring);
    assert_eq!(p2_events[2].username, "ClassicQ*nclassic");
    assert_eq!(p2_events[2].text, enter2.statstring);
    let c_parsed = parse_chat(&p2_events[2].text.0).expect("Classic SHOW_USER statstring");
    let c_sum = c_parsed.summary.expect("Classic summary");
    assert_eq!(u32::from(c_sum.class), class::SORCERESS);
    assert!(!c_sum.expansion());
    assert_eq!(c_sum.flags & super::roster::FLAG_ROTW, 0);
    assert_eq!(c_sum.appearance, [2; 11]);
    assert_eq!(c_sum.colors, [3; 11]);

    let p1_join = recv_event(&mut q1, TIMEOUT);
    assert_eq!(p1_join.event_id, ev::JOIN);
    assert_eq!(p1_join.username, "ClassicQ*nclassic");
    assert_eq!(p1_join.text, enter2.statstring);

    q2.notify_join("RotwGame", "").unwrap();
    let p1_leave = recv_event(&mut q1, TIMEOUT);
    assert_eq!(p1_leave.event_id, ev::LEAVE);
    assert_eq!(p1_leave.username, "ClassicQ*nclassic");

    drop((q1, _m1, q2, _m2));
    stop.request_stop();
    let _ = worker.join();
}
