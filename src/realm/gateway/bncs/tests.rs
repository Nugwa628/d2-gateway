use std::net::SocketAddr;

use super::*;

mod classic;
mod identity;

const REALM: &str = "Local D2";
const CLIENT: u32 = 0x1234_5678;
const VERIFIER: [u8; 20] = [0x5a; 20];

struct Peer {
    session: Session<'static>,
    store: Store,
    tickets: Arc<Tickets>,
    games: Arc<Mutex<games::Games>>,
}

impl Peer {
    fn new(store_addr: SocketAddr) -> Self {
        Self {
            session: Session::new(),
            store: Store::new(store_addr),
            tickets: Arc::default(),
            games: Arc::new(Mutex::new(games::Games::new(store_addr, 4000))),
        }
    }

    fn send(&mut self, message: impl Into<Client>) -> io::Result<Vec<Server>> {
        self.step(message).map(|step| {
            assert!(!step.close);
            step.replies
        })
    }

    fn step(&mut self, message: impl Into<Client>) -> io::Result<Step> {
        self.session.handle(
            message.into(),
            &mut self.store,
            &self.tickets,
            &self.games,
            REALM,
            "127.0.0.1:6100".parse().unwrap(),
        )
    }

    fn one(&mut self, message: impl Into<Client>) -> Server {
        let [reply]: [Server; 1] = self.send(message).unwrap().try_into().unwrap();
        reply
    }

    fn challenge(&mut self, info: bc::AuthInfo) -> (u32, bc::AuthCheck) {
        let Server::AuthInfo(challenge) = self.one(info) else {
            panic!()
        };
        assert_eq!(challenge.logon_type, 0);
        let answer =
            hash::modern_check_revision(&challenge.value_string.0, hash::CLASSIC_VERSION).unwrap();
        (
            challenge.server_token,
            bc::AuthCheck::modern(CLIENT, &answer, "local").unwrap(),
        )
    }

    fn connect(&mut self) -> u32 {
        self.connect_product(bc::PRODUCT_D2XP)
    }

    fn connect_product(&mut self, product: u32) -> u32 {
        let info = bc::AuthInfo {
            product,
            ..bc::AuthInfo::classic_lod()
        };
        let (server, check) = self.challenge(info);
        let Server::AuthCheck(result) = self.one(check) else {
            panic!()
        };
        assert_eq!(result.result, 0);
        server
    }

    fn register(&mut self, name: &str, password_hash: [u8; 20]) -> u32 {
        let Server::CreateAccount2(reply) = self.one(bc::CreateAccount2 {
            account: name.into(),
            password_hash,
        }) else {
            panic!()
        };
        reply.status
    }

    fn logon(&mut self, name: &str, server: u32, verifier: &[u8; 20]) -> u32 {
        let Server::LogonResponse2(reply) = self.one(bc::LogonResponse2 {
            account: name.into(),
            client_token: CLIENT,
            server_token: server,
            password_proof: hash::password_proof(CLIENT, server, verifier),
        }) else {
            panic!()
        };
        reply.status
    }

    fn realm(&mut self, server: u32, title: &str) -> bs::LogonRealmEx {
        let Server::LogonRealmEx(reply) = self.one(bc::LogonRealmEx {
            client_token: CLIENT,
            realm_password_hash: hash::realm_password_proof(CLIENT, server),
            realm_title: title.into(),
        }) else {
            panic!()
        };
        reply
    }
}

#[test]
fn revision_and_account_proof_gate_realm_access() {
    let mut peer = Peer::new("127.0.0.1:0".parse().unwrap());
    assert!(peer.send(bc::KeepAlive {}).unwrap().is_empty());
    assert_eq!(
        peer.one(bc::Ping { cookie: 17 }),
        Server::Ping(bs::Ping { cookie: 17 })
    );
    assert!(peer.send(bc::CreateAccount2::default()).is_err());
    let mut info = bc::AuthInfo::classic_lod();
    info.version_byte += 1;
    let (_, check) = peer.challenge(info);
    let Server::AuthCheck(reply) = peer.one(check) else {
        panic!()
    };
    assert_ne!(reply.result, 0);
    let (_, mut check) = peer.challenge(bc::AuthInfo::classic_lod());
    check.exe_info.0[0] ^= 1;
    let Server::AuthCheck(reply) = peer.one(check) else {
        panic!()
    };
    assert_ne!(reply.result, 0);
    assert!(peer.send(bc::LogonResponse2::default()).is_err());

    let server = peer.connect();
    assert_eq!(
        peer.register("", VERIFIER),
        bs::account_create::NAME_TOO_SHORT
    );
    for name in ["who:else", "a/b", "one two", "é", &"a".repeat(32)] {
        assert_eq!(
            peer.register(name, VERIFIER),
            bs::account_create::INVALID_CHARACTERS
        );
    }
    assert_eq!(
        peer.logon("local", server ^ 1, &VERIFIER),
        bs::logon::WRONG_PASSWORD
    );
    let Server::LogonResponse2(reply) = peer.one(bc::LogonResponse2 {
        account: "local".into(),
        client_token: CLIENT ^ 1,
        server_token: server,
        password_proof: hash::password_proof(CLIENT ^ 1, server, &VERIFIER),
    }) else {
        panic!()
    };
    assert_eq!(reply.status, bs::logon::WRONG_PASSWORD);
    let reply = peer.realm(server, REALM);
    assert_eq!(reply.mcp_status, bs::realm_logon::FAILED);
    assert!(reply.ticket.is_none());
    assert!(peer.send(bc::EnterChat::default()).is_err());
}

#[test]
fn concurrent_proofs_share_one_account_until_both_sockets_leave() {
    let store = crate::native::test_service();
    let mut first = Peer::new(store.address());
    let mut second = Peer {
        tickets: first.tickets.clone(),
        games: first.games.clone(),
        ..Peer::new(store.address())
    };
    let a = first.connect();
    let b = second.connect();
    assert_eq!(first.register("Local", VERIFIER), bs::account_create::OK);
    let start = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let attempt = scope.spawn(|| {
            start.wait();
            first.logon("LOCAL", a, &VERIFIER)
        });
        start.wait();
        let other = second.logon("local", b, &VERIFIER);
        (attempt.join().unwrap(), other)
    });
    let (mut owner, server, mut other, retry) = match results {
        (bs::logon::OK, bs::logon::CLOSED) => (first, a, second, b),
        (bs::logon::CLOSED, bs::logon::OK) => (second, b, first, a),
        _ => panic!("unexpected logon results {results:?}"),
    };
    assert!(other.realm(retry, REALM).ticket.is_none());
    assert_eq!(
        other.logon("local", retry, &[0; 20]),
        bs::logon::WRONG_PASSWORD
    );
    let startup = owner.realm(server, REALM).startup(true).unwrap();
    drop(owner);
    let lobby = other.tickets.consume(&startup, None).unwrap();
    assert_eq!(&*lobby.account, "local");
    assert_eq!(other.logon("Local", retry, &VERIFIER), bs::logon::CLOSED);
    drop(lobby);
    assert_eq!(other.logon("Local", retry, &VERIFIER), bs::logon::OK);
}

#[test]
fn independent_lobbies_cannot_share_a_case_variant_character() {
    use crate::realm::gateway::mcp;
    use d2_bnet::{
        mcp_client::{self as mc, McpClient},
        mcp_server::{McpServer, result},
    };

    let service = crate::native::test_service();
    let connect = |account: &str| {
        let mut peer = Peer::new(service.address());
        let server = peer.connect();
        assert_eq!(peer.register(account, VERIFIER), bs::account_create::OK);
        assert_eq!(peer.logon(account, server, &VERIFIER), bs::logon::OK);
        let startup = peer.realm(server, REALM).startup(true).unwrap();
        let mut lobby = mcp::Session::new(crate::realm::gateway::roster::Profile::Legacy);
        let mut send = move |request: McpClient| {
            let [reply]: [McpServer; 1] = lobby
                .handle(
                    request,
                    &mut peer.store,
                    &peer.tickets,
                    &peer.games,
                    &chat::ChatHub::default(),
                )
                .unwrap()
                .try_into()
                .unwrap();
            reply
        };
        assert!(matches!(send(startup.into()), McpServer::Startup(r) if r.result == result::OK));
        send
    };
    let mut first = connect("first");
    let mut other = connect("other");
    let create = |name: &str| mc::CharCreate {
        name: name.into(),
        character_class: mc::class::AMAZON,
        flags: mc::char_flags::EXPANSION,
    };
    let select = mc::CharLogon {
        name: "LOCKHERO".into(),
    };
    assert!(
        matches!(first(create("LockHero").into()), McpServer::CharCreate(r) if r.result == result::OK)
    );
    assert!(
        matches!(first(select.clone().into()), McpServer::CharLogon(r) if r.result == result::OK)
    );
    assert!(
        matches!(other(create("lockhero").into()), McpServer::CharCreate(r) if r.result == result::CHAR_EXISTS)
    );
    assert!(
        matches!(other(select.into()), McpServer::CharLogon(r) if r.result == result::CHAR_NOT_FOUND)
    );
}

#[test]
fn admission_requires_a_healthy_registry_and_no_persisted_game_grant() -> io::Result<()> {
    use crate::realm::store::read_count;
    use d2_realm::control::{GsRecord, encode_gs_record};

    let store = crate::native::test_service();
    let mut peer = Peer::new(store.address());
    let server = peer.connect();
    assert_eq!(peer.register("local", VERIFIER), bs::account_create::OK);

    let grants = b"realmd:gateway:grants";
    peer.store
        .command(&[b"SADD", grants, b"invalid"], read_count)?;
    assert_eq!(peer.logon("local", server, &VERIFIER), bs::logon::CLOSED);
    assert!(peer.realm(server, REALM).ticket.is_none());
    peer.store.gateway_release(b"invalid")?;

    let mut host = GsRecord {
        ip: [127, 0, 0, 1],
        game_port: 4000,
        maxgame: 1,
        live: 1,
        full: 0,
        labels: Vec::new(),
    };
    peer.store.put_heartbeat(7, &encode_gs_record(&host))?;
    peer.store
        .command(&[b"SADD", grants, b"7:1:Local:Hero"], read_count)?;
    assert_eq!(peer.logon("LOCAL", server, &VERIFIER), bs::logon::CLOSED);
    assert!(peer.realm(server, REALM).ticket.is_none());
    host.live = 0;
    peer.store.put_heartbeat(7, &encode_gs_record(&host))?;
    assert_eq!(peer.logon("local", server, &VERIFIER), bs::logon::OK);
    Ok(())
}

#[test]
fn signed_in_session_reopens_mcp_and_chat_after_a_game() {
    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    let server = 0x1010;
    let BncsLease { account, liveness } = peer.tickets.reserve("local".into()).unwrap().unwrap();
    let (seat, outbox, channel_epoch) = peer.session.chat.register(&account);
    peer.session.phase = Phase::SignedIn {
        tokens: Tokens {
            client: CLIENT,
            server,
        },
        account,
        chat: None,
        seat,
        outbox,
        channel_epoch,
        principal: Principal::Unverified,
        heartbeat: Heartbeat::new(liveness),
    };
    let Server::NewsInfo(news) = peer.one(bc::NewsInfo::default()) else {
        panic!()
    };
    assert_eq!(news.entries[0].timestamp, 0);
    let Server::QueryRealms2(list) = peer.one(bc::QueryRealms2 {}) else {
        panic!()
    };
    assert_eq!(list.realms[0].title, REALM);
    assert_eq!(
        peer.realm(server, "missing").mcp_status,
        bs::realm_logon::UNAVAILABLE
    );
    assert_eq!(
        peer.realm(server ^ 1, REALM).mcp_status,
        bs::realm_logon::FAILED
    );
    for include_name in [true, false] {
        let reply = peer.realm(server, REALM);
        let ticket = reply.ticket.as_ref().unwrap();
        assert!(ticket.ip_address.addr().is_loopback());
        assert_eq!(ticket.port.0, 6100);
        let startup = reply.startup(include_name).unwrap();
        let lobby = peer.tickets.consume(&startup, None).unwrap();
        assert_eq!(&*lobby.account, "local");
        assert!(peer.tickets.consume(&startup, None).is_none());
        assert_eq!(
            peer.realm(server, REALM).mcp_status,
            bs::realm_logon::UNAVAILABLE
        );

        let Server::EnterChat(entered) = peer.one(bc::EnterChat {
            username: "Hero".into(),
            statstring: CBytes(b"Local D2,Hero".to_vec()),
        }) else {
            panic!()
        };
        assert_eq!(entered.unique_name, "*local");
        assert_eq!(entered.statstring, CBytes(b"PX2D".to_vec()));
        let Server::ChannelList(list) = peer.one(bc::GetChannelList::default()) else {
            panic!()
        };
        let join = bc::JoinChannel {
            channel: list.channels[0].clone(),
            flags: 2,
        };
        let events = peer.send(join.clone()).unwrap();
        let [Server::ChatEvent(channel), Server::ChatEvent(member)] = events.as_slice() else {
            panic!()
        };
        assert_eq!(channel.event_id, bs::chat_event::CHANNEL);
        assert_eq!(channel.text(), join.channel);
        assert_eq!(member.event_id, bs::chat_event::SHOW_USER);
        assert_eq!(member.username, entered.unique_name);
        assert_eq!(member.text, entered.statstring);
        assert!(peer.send(bc::LeaveChat {}).unwrap().is_empty());
        assert!(peer.send(bc::NotifyJoin::default()).unwrap().is_empty());
        drop(lobby);
        assert!(peer.tickets.reserve("local".into()).unwrap().is_none());
        assert!(peer.send(bc::LeaveGame {}).unwrap().is_empty());
        assert!(peer.send(join).is_err());
    }
}

#[test]
fn surviving_bncs_cannot_replace_mcp_during_direct_play() -> io::Result<()> {
    use crate::realm::{store::read_count, wire};
    use d2_realm::control::{GsRecord, encode_gs_record};

    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    let server = 0x1010;
    let BncsLease { account, liveness } = peer.tickets.reserve("local".into())?.unwrap();
    let address = "127.0.0.1:6100".parse().unwrap();
    let startup = peer
        .tickets
        .issue(&account, CLIENT, address, None, None)?
        .startup(true)
        .unwrap();
    let lobby = peer.tickets.consume(&startup, None).unwrap();
    let (seat, outbox, channel_epoch) = peer.session.chat.register(&account);
    peer.session.phase = Phase::SignedIn {
        tokens: Tokens {
            client: CLIENT,
            server,
        },
        account,
        chat: None,
        seat,
        outbox,
        channel_epoch,
        principal: Principal::Unverified,
        heartbeat: Heartbeat::new(liveness),
    };
    let host = GsRecord {
        ip: [127, 0, 0, 1],
        game_port: 4000,
        maxgame: 1,
        live: 1,
        full: 0,
        labels: Vec::new(),
    };
    peer.store.put_heartbeat(7, &encode_gs_record(&host))?;
    peer.store.command(
        &[b"SADD", b"realmd:gateway:grants", b"7:1:Local:Hero"],
        read_count,
    )?;
    drop(lobby);
    assert_eq!(
        peer.realm(server, REALM).mcp_status,
        bs::realm_logon::UNAVAILABLE
    );
    peer.store.push_events(&[&wire::encode_close_game(1, 1)])?;
    assert!(peer.realm(server, REALM).ticket.is_some());
    Ok(())
}

#[test]
fn registration_is_canonical_persistent_and_cannot_claim_an_existing_roster() {
    let service = crate::native::test_service();
    let addr = service.address();
    check_registration_is_canonical_persistent_and_cannot_claim_an_existing_roster(addr)
}

fn check_registration_is_canonical_persistent_and_cannot_claim_an_existing_roster(
    address: SocketAddr,
) {
    let name = format!("Fixture_7-{:08x}", random_word().unwrap());
    let canonical = name.to_ascii_lowercase();
    let mut first = Peer::new(address);
    let server = first.connect();
    assert_eq!(first.logon(&name, server, &VERIFIER), bs::logon::NO_ACCOUNT);
    assert_eq!(first.register(&name, VERIFIER), bs::account_create::OK);
    assert_eq!(
        first.register(&canonical, [1; 20]),
        bs::account_create::EXISTS
    );
    assert_eq!(
        first.logon(&name, server, &[1; 20]),
        bs::logon::WRONG_PASSWORD
    );
    assert!(first.realm(server, REALM).ticket.is_none());
    assert_eq!(first.logon(&name, server, &VERIFIER), bs::logon::OK);
    drop(first);

    let mut next = Peer::new(address);
    let server = next.connect();
    let orphan = format!("{canonical}_old");
    let roster = format!("realmd:chars:{orphan}");
    next.store
        .command(
            &[b"SADD", roster.as_bytes(), b"Hero"],
            crate::realm::store::read_count,
        )
        .unwrap();
    assert_eq!(next.register(&orphan, VERIFIER), bs::account_create::EXISTS);
    assert_eq!(
        next.logon(&orphan, server, &VERIFIER),
        bs::logon::NO_ACCOUNT
    );
    assert_eq!(
        next.logon(&name.to_ascii_uppercase(), server, &VERIFIER),
        bs::logon::OK
    );
    let startup = next.realm(server, REALM).startup(true).unwrap();
    assert_eq!(
        next.tickets
            .consume(&startup, None)
            .map(|t| t.account)
            .as_deref(),
        Some(canonical.as_str())
    );
}

mod quic {
    use super::*;
    use crate::realm::gateway::limits::{Limits, Origin};
    use d2_transport::ConnId;

    const WRONG: [u8; 20] = [0; 20];

    impl Peer {
        pub(super) fn quic(store: SocketAddr, limits: &Arc<Limits>, ip: &str) -> Self {
            let origin = Origin {
                conn: ConnId::next(),
                peer: ip.parse().unwrap(),
                peer_port: 0,
                limits: limits.clone(),
            };
            Self {
                session: Session::quic(origin),
                ..Self::new(store)
            }
        }
    }

    #[test]
    fn logon_charges_the_address_once_then_the_connection_and_account() {
        let service = crate::native::test_service();
        let limits = Arc::new(Limits::default());
        let mut first = Peer::quic(service.address(), &limits, "198.51.100.9");
        let server = first.connect();
        assert_eq!(first.register("local", VERIFIER), bs::account_create::OK);
        let statuses: Vec<u32> = (0..7)
            .map(|_| first.logon("local", server, &WRONG))
            .collect();
        assert_eq!(statuses[..5], [bs::logon::WRONG_PASSWORD; 5]);
        assert_eq!(statuses[5..], [bs::logon::CLOSED; 2]);
        // Six requests cost the address one token, so nine more connections still fit the ten.
        for index in 0..9 {
            let mut peer = Peer::quic(service.address(), &limits, "::ffff:198.51.100.9");
            let server = peer.connect();
            let status = peer.logon(&format!("nobody{index}"), server, &WRONG);
            assert_eq!(status, bs::logon::NO_ACCOUNT, "connection {index}");
        }
        let mut late = Peer::quic(service.address(), &limits, "198.51.100.9");
        let server = late.connect();
        assert_eq!(late.logon("nobody", server, &WRONG), bs::logon::CLOSED);
        // The refusal sticks to the connection even when a token has come back since.
        assert_eq!(late.logon("other", server, &WRONG), bs::logon::CLOSED);
        let mut elsewhere = Peer::quic(service.address(), &limits, "198.51.100.10");
        let server = elsewhere.connect();
        assert_eq!(
            elsewhere.logon("nobody", server, &WRONG),
            bs::logon::NO_ACCOUNT
        );
    }

    #[test]
    fn logon_is_limited_per_account_across_connections() {
        let service = crate::native::test_service();
        let limits = Arc::new(Limits::default());
        let statuses: Vec<u32> = (1..=11)
            .map(|index| {
                let mut peer =
                    Peer::quic(service.address(), &limits, &format!("198.51.100.{index}"));
                let server = peer.connect();
                peer.logon("Shared", server, &WRONG)
            })
            .collect();
        assert_eq!(statuses[..10], [bs::logon::NO_ACCOUNT; 10]);
        assert_eq!(statuses[10], bs::logon::CLOSED);
    }

    /// Tries to register one name after the other and counts how many the limits let through.
    fn registered(peer: &mut Peer, names: impl IntoIterator<Item = String>) -> usize {
        names
            .into_iter()
            .map(|name| peer.register(&name, VERIFIER))
            .inspect(|status| {
                assert!(matches!(
                    *status,
                    bs::account_create::OK | bs::account_create::STILL_BEING_CREATED
                ));
            })
            .filter(|status| *status == bs::account_create::OK)
            .count()
    }

    #[test]
    fn every_registration_of_one_connection_charges_its_address() {
        let service = crate::native::test_service();
        let limits = Arc::new(Limits::default());
        let connect = |ip: &str| {
            let mut peer = Peer::quic(service.address(), &limits, ip);
            peer.connect();
            peer
        };
        let mut first = connect("2001:db8:5:6::1");
        let burst = registered(&mut first, (0..6).map(|n| format!("alpha{n}")));
        assert_eq!(burst, 3);
        // Another host in the same /64 shares the address bucket, which that burst emptied.
        let mut second = connect("2001:db8:5:6::2");
        assert_eq!(registered(&mut second, ["bravo1".into()]), 0);
        let mut elsewhere = connect("2001:db8:7:6::2");
        assert_eq!(registered(&mut elsewhere, ["charlie1".into()]), 1);
        // A refused registration never reaches the store.
        let mut check = Peer::new(service.address());
        check.connect();
        assert_eq!(check.register("bravo1", VERIFIER), bs::account_create::OK);
    }

    /// Registers from a new /64 each time.
    fn rotate(tries: u16, net: impl Fn(u16) -> [u16; 2]) -> usize {
        let service = crate::native::test_service();
        let limits = Arc::new(Limits::default());
        (0..tries)
            .map(|n| {
                let [c, d] = net(n);
                let ip = format!("2001:db8:{c:x}:{d:x}::1");
                let mut peer = Peer::quic(service.address(), &limits, &ip);
                peer.connect();
                registered(&mut peer, [format!("name{n}")])
            })
            .sum()
    }

    #[test]
    fn registrations_from_all_over_one_ipv6_56_share_a_limit() {
        // A few come back while a slow machine is still counting.
        let through = rotate(120, |n| [1, n]);
        assert!((60..90).contains(&through), "{through}");
    }

    #[test]
    fn registrations_from_all_over_one_ipv6_48_share_a_limit() {
        let through = rotate(256, |n| [1, n << 8]);
        assert!((200..240).contains(&through), "{through}");
    }

    #[test]
    fn chat_lines_are_limited_per_account() {
        let service = crate::native::test_service();
        let limits = Arc::new(Limits::default());
        let mut peer = Peer::quic(service.address(), &limits, "198.51.100.77");
        let BncsLease { account, liveness } = peer.tickets.reserve("talker".into()).unwrap().unwrap();
        let (seat, outbox, channel_epoch) = peer.session.chat.register(&account);
        peer.session.phase = Phase::SignedIn {
            tokens: Tokens {
                client: CLIENT,
                server: 7,
            },
            account,
            chat: None,
            seat,
            outbox,
            channel_epoch,
            principal: Principal::Unverified,
            heartbeat: Heartbeat::new(liveness),
        };
        let line = || bc::ChatCommand {
            text: "hello".into(),
        };
        for _ in 0..5 {
            assert!(peer.send(line()).unwrap().is_empty());
        }
        let replies = peer.send(line()).unwrap();
        let [Server::ChatEvent(event)] = replies.as_slice() else {
            panic!("expected a chat error")
        };
        assert_eq!(event.event_id, bs::chat_event::ERROR);
        // The same account on another connection shares the bucket.
        let mut other = Peer::quic(service.address(), &limits, "198.51.100.78");
        let BncsLease { account, liveness } = other.tickets.reserve("Talker".into()).unwrap().unwrap();
        let (seat, outbox, channel_epoch) = other.session.chat.register(&account);
        other.session.phase = Phase::SignedIn {
            tokens: Tokens {
                client: CLIENT,
                server: 7,
            },
            account,
            chat: None,
            seat,
            outbox,
            channel_epoch,
            principal: Principal::Unverified,
            heartbeat: Heartbeat::new(liveness),
        };
        assert_eq!(other.send(line()).unwrap().len(), 1);
    }

    #[test]
    fn quic_tickets_name_the_connection_that_asked_for_them() {
        let service = crate::native::test_service();
        let limits = Arc::new(Limits::default());
        let mut peer = Peer::quic(service.address(), &limits, "198.51.100.5");
        let conn = peer.session.origin.as_ref().unwrap().conn;
        let server = peer.connect();
        assert_eq!(peer.register("local", VERIFIER), bs::account_create::OK);
        assert_eq!(peer.logon("local", server, &VERIFIER), bs::logon::OK);
        let startup = peer.realm(server, REALM).startup(true).unwrap();
        assert!(peer.tickets.consume(&startup, None).is_none());
        assert!(peer.tickets.consume(&startup, Some(ConnId::next())).is_none());
        let lobby = peer.tickets.consume(&startup, Some(conn)).unwrap();
        assert_eq!(&*lobby.account, "local");
    }
}

#[test]
fn enter_chat_builds_authoritative_statstrings_for_classic_expansion_and_rotw_warlock() {
    use crate::native::Namespace;
    use crate::realm::gateway::mcp;
    use d2_bnet::{
        mcp_client::{self as mc, McpClient, char_flags, class},
        mcp_server::{McpServer, result},
        statstring::{encode_character_d2r, parse_chat},
    };
    use d2_save::{
        char_stats::{BaseColumns, CharStat, SaveTables, StatColumns},
        d2r::{DEFAULT_VERSION, D2rSave, game_version},
        layout::{
            d2r_head::{self as dh, HeaderLadder},
            d2r_item_lists::{DemonSection, ExpansionTail},
        },
        save_header::MAGIC,
    };

    struct EmptyTables;
    impl SaveTables for EmptyTables {
        fn base(&self, _: [u8; 4]) -> Option<BaseColumns> {
            None
        }
        fn stat(&self, _: u16) -> Option<StatColumns> {
            None
        }
    }

    let legacy_service = crate::native::test_service();
    for (account, product, expected_tag, hero_name, char_class, flags) in [
        (
            "classic_dv",
            bc::PRODUCT_D2DV,
            *b"VD2D",
            "ClassicDv",
            class::AMAZON,
            char_flags::CLASSIC,
        ),
        (
            "classic_xp",
            bc::PRODUCT_D2XP,
            *b"PX2D",
            "ClassicXp",
            class::SORCERESS,
            char_flags::CLASSIC,
        ),
        (
            "exp_xp",
            bc::PRODUCT_D2XP,
            *b"PX2D",
            "ExpHero",
            class::PALADIN,
            char_flags::EXPANSION | char_flags::LADDER,
        ),
    ] {
        let chat = chat::ChatHub::default();
        let mut peer = Peer::new(legacy_service.address());
        peer.session = Session::new()
            .with_chat(chat.clone())
            .with_profile(roster::Profile::Legacy);
        let server = peer.connect_product(product);
        assert_eq!(peer.register(account, VERIFIER), bs::account_create::OK);
        assert_eq!(peer.logon(account, server, &VERIFIER), bs::logon::OK);
        let startup = peer.realm(server, REALM).startup(true).unwrap();

        let mut lobby = mcp::Session::new(roster::Profile::Legacy);
        let send_mcp = |lobby: &mut mcp::Session<'_>, peer: &mut Peer, req: McpClient| {
            lobby
                .handle(req, &mut peer.store, &peer.tickets, &peer.games, &chat)
                .unwrap()
        };
        assert!(matches!(
            send_mcp(&mut lobby, &mut peer, startup.into()).as_slice(),
            [McpServer::Startup(r)] if r.result == result::OK
        ));
        assert!(matches!(
            send_mcp(
                &mut lobby,
                &mut peer,
                mc::CharCreate {
                    name: hero_name.into(),
                    character_class: char_class,
                    flags,
                }
                .into()
            )
            .as_slice(),
            [McpServer::CharCreate(r)] if r.result == result::OK
        ));
        assert!(matches!(
            send_mcp(
                &mut lobby,
                &mut peer,
                mc::CharLogon {
                    name: hero_name.to_ascii_lowercase(),
                }
                .into()
            )
            .as_slice(),
            [McpServer::CharLogon(r)] if r.result == result::OK
        ));

        let Server::EnterChat(entered) = peer.one(bc::EnterChat {
            username: String::new(),
            statstring: CBytes::default(),
        }) else {
            panic!("expected EnterChat")
        };
        assert_eq!(entered.unique_name, format!("{hero_name}*{account}"));
        let parsed = parse_chat(&entered.statstring.0).expect("valid chat statstring");
        assert_eq!(parsed.product, expected_tag);
        assert_eq!(parsed.realm.as_deref(), Some(REALM));
        assert_eq!(parsed.character.as_deref(), Some(hero_name));
        let summary = parsed.summary.expect("character summary");
        assert_eq!(u32::from(summary.class), char_class);
        assert_eq!(summary.level, 1);
        assert_eq!(summary.expansion(), flags & char_flags::EXPANSION != 0);
        assert_eq!(summary.ladder(), flags & char_flags::LADDER != 0);
        assert_eq!(summary.appearance, [0xff; 11]);
        assert_eq!(summary.colors, [0xff; 11]);
    }

    fn build_native_save(req: &mc::CharCreate, edition: u8) -> Vec<u8> {
        let mut save = D2rSave::default();
        let mut blank = [0; 403];
        blank[..4].copy_from_slice(&MAGIC);
        blank[4..8].copy_from_slice(&DEFAULT_VERSION.to_le_bytes());
        let h = &mut save.head.header;
        *h = dh::Header::read(&mut dh::Reader::new(&blank), &dh::Params {}).unwrap();
        let HeaderLadder::LadderV104(ladder) = &mut h.ladder else {
            panic!()
        };
        ladder.game_version = edition;
        h.class = req.character_class as u8;
        h.status = (req.flags & !(char_flags::EXPANSION | roster::FLAG_ROTW)) as u8;
        h.stats = 16;
        h.skills = 30;
        h.level = 1;
        h.town[0] = 0x80;
        h.component = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, 0, 0, 0];
        h.comp_color = vec![11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 0, 0, 0];
        h.preview_name[..req.name.len()].copy_from_slice(req.name.as_bytes());
        save.head.quests = dh::Quests {
            version: 6,
            size: 298,
            records: vec![dh::QuestRecord { words: vec![0; 48] }; 3],
        };
        save.head.waypoints = dh::Waypoints {
            unk_02: 1,
            size: 80,
            records: vec![
                dh::WaypointRecord {
                    history: vec![0; 8],
                    ..Default::default()
                };
                3
            ],
        };
        save.head.intro = dh::PlayerIntro {
            size: 52,
            quest_intro: vec![vec![0; 8]; 3],
            npc_intro: vec![vec![0; 8]; 3],
        };
        save.stats.stats.push(CharStat {
            id: 511,
            ..Default::default()
        });
        save.skills.ranks = vec![0; 30];
        if edition != game_version::CLASSIC {
            save.items.tail = Some(ExpansionTail {
                demon: (edition == game_version::WARLOCK).then(|| DemonSection {
                    section_version: 1,
                    ..Default::default()
                }),
                ..Default::default()
            });
        }
        save.encode_native(&EmptyTables).unwrap()
    }

    fn inspect_native(bytes: &[u8]) -> Option<roster::Inspected> {
        let save = D2rSave::parse_native(bytes, &EmptyTables).ok()?;
        let h = &save.head.header;
        let expansion = save.game_version() != game_version::CLASSIC;
        let acts = if expansion { 5 } else { 4 };
        Some(roster::Inspected {
            version: save.version(),
            edition: save.game_version(),
            name: save.name(),
            class: save.class(),
            level: save.level(),
            flags: u16::from(h.status) | if expansion { char_flags::EXPANSION } else { 0 },
            progression: h.progression,
            max_difficulty: (h.progression / acts).min(2),
            act: Some(0),
            appearance: *h.component.first_chunk()?,
            colors: *h.comp_color.first_chunk()?,
        })
    }

    let starter_fn = |req: &mc::CharCreate, edition: u8, _: u32| Ok(Some(build_native_save(req, edition)));
    let profile = roster::Profile::Native34 {
        inspect: &|bytes| Ok(inspect_native(bytes)),
        starter: Some(&starter_fn),
        encode_d2r: Some(encode_character_d2r),
        expected_save_version: DEFAULT_VERSION,
    };

    let native_service = crate::native::test_service_for(Namespace::Native34);
    let chat = chat::ChatHub::default();
    let mut store = Store::for_namespace(native_service.address(), Namespace::Native34);
    let tickets = Arc::new(Tickets::default());
    let games = Arc::new(Mutex::new(games::Games::for_namespace(
        native_service.address(),
        4000,
        Namespace::Native34,
    )));
    let mut session = Session::new().with_chat(chat.clone()).with_profile(profile);

    let send_bncs = |session: &mut Session<'_>, store: &mut Store, msg: Client| -> Server {
        let step = session
            .handle(msg, store, &tickets, &games, REALM, "127.0.0.1:6100".parse().unwrap())
            .unwrap();
        assert!(!step.close);
        let [reply]: [Server; 1] = step.replies.try_into().unwrap();
        reply
    };
    let Server::AuthInfo(challenge) = send_bncs(&mut session, &mut store, bc::AuthInfo::classic_lod().into()) else {
        panic!()
    };
    let answer = hash::modern_check_revision(&challenge.value_string.0, hash::CLASSIC_VERSION).unwrap();
    let Server::AuthCheck(check) = send_bncs(
        &mut session,
        &mut store,
        bc::AuthCheck::modern(CLIENT, &answer, "local").unwrap().into(),
    ) else {
        panic!()
    };
    assert_eq!(check.result, 0);
    let Server::CreateAccount2(created) = send_bncs(
        &mut session,
        &mut store,
        bc::CreateAccount2 {
            account: "warlockacc".into(),
            password_hash: VERIFIER,
        }
        .into(),
    ) else {
        panic!()
    };
    assert_eq!(created.status, bs::account_create::OK);
    let Server::LogonResponse2(logged) = send_bncs(
        &mut session,
        &mut store,
        bc::LogonResponse2 {
            account: "warlockacc".into(),
            client_token: CLIENT,
            server_token: challenge.server_token,
            password_proof: hash::password_proof(CLIENT, challenge.server_token, &VERIFIER),
        }
        .into(),
    ) else {
        panic!()
    };
    assert_eq!(logged.status, bs::logon::OK);
    let Server::LogonRealmEx(realm_reply) = send_bncs(
        &mut session,
        &mut store,
        bc::LogonRealmEx {
            client_token: CLIENT,
            realm_password_hash: hash::realm_password_proof(CLIENT, challenge.server_token),
            realm_title: REALM.into(),
        }
        .into(),
    ) else {
        panic!()
    };
    let startup = realm_reply.startup(true).unwrap();

    let mut lobby = mcp::Session::new(profile);
    assert!(matches!(
        lobby.handle(startup.into(), &mut store, &tickets, &games, &chat).unwrap().as_slice(),
        [McpServer::Startup(r)] if r.result == result::OK
    ));
    let warlock_req = mc::CharCreate {
        name: "WarlockHero".into(),
        character_class: 7,
        flags: char_flags::EXPANSION | roster::FLAG_ROTW | char_flags::LADDER,
    };
    assert!(matches!(
        lobby.handle(warlock_req.into(), &mut store, &tickets, &games, &chat).unwrap().as_slice(),
        [McpServer::CharCreate(r)] if r.result == result::OK
    ));
    assert!(matches!(
        lobby
            .handle(
                mc::CharLogon {
                    name: "WarlockHero".into(),
                }
                .into(),
                &mut store,
                &tickets,
                &games,
                &chat,
            )
            .unwrap()
            .as_slice(),
        [McpServer::CharLogon(r)] if r.result == result::OK
    ));

    let Server::EnterChat(entered) = send_bncs(
        &mut session,
        &mut store,
        bc::EnterChat {
            username: "warlockhero".into(),
            statstring: CBytes(b"ignored-client-blob".to_vec()),
        }
        .into(),
    ) else {
        panic!()
    };
    assert_eq!(entered.unique_name, "WarlockHero*warlockacc");
    let parsed = parse_chat(&entered.statstring.0).expect("valid Warlock chat statstring");
    assert_eq!(parsed.product, *b"PX2D");
    assert_eq!(parsed.realm.as_deref(), Some(REALM));
    assert_eq!(parsed.character.as_deref(), Some("WarlockHero"));
    let summary = parsed.summary.expect("Warlock summary");
    assert_eq!(summary.class, 7);
    assert_eq!(summary.level, 1);
    assert!(summary.expansion());
    assert!(summary.ladder());
    assert_ne!(summary.flags & roster::FLAG_ROTW, 0);
    assert_eq!(summary.appearance, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    assert_eq!(summary.colors, [11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
}

#[test]
fn enter_chat_refreshes_statstring_after_store_save_update() {
    use crate::realm::{gateway::mcp, store::SaveOutcome};
    use d2_bnet::{
        mcp_client::{self as mc, char_flags, class},
        mcp_server::{McpServer, result},
        statstring::parse_chat,
    };
    use d2_save::{
        save_header::checksum,
        save_sections::{SKILL_COUNT, initialize_empty_v96_save},
    };

    let service = crate::native::test_service();
    let chat = chat::ChatHub::default();
    let mut peer = Peer::new(service.address());
    peer.session = Session::new()
        .with_chat(chat.clone())
        .with_profile(roster::Profile::Legacy);
    let server = peer.connect();
    assert_eq!(peer.register("refresher", VERIFIER), bs::account_create::OK);
    assert_eq!(peer.logon("refresher", server, &VERIFIER), bs::logon::OK);
    let startup = peer.realm(server, REALM).startup(true).unwrap();

    let mut lobby = mcp::Session::new(roster::Profile::Legacy);
    assert!(matches!(
        lobby
            .handle(startup.into(), &mut peer.store, &peer.tickets, &peer.games, &chat)
            .unwrap()
            .as_slice(),
        [McpServer::Startup(r)] if r.result == result::OK
    ));
    assert!(matches!(
        lobby
            .handle(
                mc::CharCreate {
                    name: "River".into(),
                    character_class: class::SORCERESS,
                    flags: char_flags::EXPANSION | char_flags::LADDER,
                }
                .into(),
                &mut peer.store,
                &peer.tickets,
                &peer.games,
                &chat,
            )
            .unwrap()
            .as_slice(),
        [McpServer::CharCreate(r)] if r.result == result::OK
    ));
    assert!(matches!(
        lobby
            .handle(
                mc::CharLogon {
                    name: "River".into(),
                }
                .into(),
                &mut peer.store,
                &peer.tickets,
                &peer.games,
                &chat,
            )
            .unwrap()
            .as_slice(),
        [McpServer::CharLogon(r)] if r.result == result::OK
    ));

    let Server::EnterChat(before) = peer.one(bc::EnterChat {
        username: "River".into(),
        statstring: CBytes::default(),
    }) else {
        panic!()
    };
    let parsed_before = parse_chat(&before.statstring.0).unwrap();
    assert_eq!(parsed_before.summary.as_ref().unwrap().level, 1);

    let loaded = peer.store.load_character(b"refresher", b"River").unwrap().unwrap();
    let mut updated =
        initialize_empty_v96_save(&loaded.bytes, &[], &[0; SKILL_COUNT], |_| None).unwrap();
    updated[0x25] = 10;
    updated[0x2b] = 72;
    updated[0x88] = 7;
    updated[0x98] = 2;
    let sum = checksum(&updated);
    updated[12..16].copy_from_slice(&sum.to_le_bytes());
    assert_eq!(
        peer.store
            .save_character(b"refresher", b"River", loaded.version, &loaded.bytes, &updated)
            .unwrap(),
        SaveOutcome::Stored(loaded.version + 1)
    );

    let Server::EnterChat(after) = peer.one(bc::EnterChat {
        username: "River".into(),
        statstring: CBytes::default(),
    }) else {
        panic!()
    };
    let parsed_after = parse_chat(&after.statstring.0).unwrap();
    let summary = parsed_after.summary.unwrap();
    assert_eq!(summary.level, 72);
    assert_eq!(summary.title_progression(), 10);
    assert_eq!(summary.appearance[0], 7);
    assert_eq!(summary.colors[0], 2);
}

#[test]
fn bncs_multi_user_channel_presence_join_leave_notify_join_and_drop() {
    use crate::realm::gateway::mcp;
    use d2_bnet::{
        bncs_server::chat_event as ev,
        mcp_client::{self as mc, char_flags, class},
        mcp_server::{McpServer, result},
        statstring::parse_chat,
    };

    let service = crate::native::test_service();
    let chat = chat::ChatHub::default();
    let tickets = Arc::new(Tickets::default());
    let games = Arc::new(Mutex::new(games::Games::new(service.address(), 4000)));

    let make_peer = |account: &str, hero: &str, char_class: u32, flags: u16| -> (Peer, mcp::Session<'static>) {
        let mut peer = Peer {
            session: Session::new()
                .with_chat(chat.clone())
                .with_profile(roster::Profile::Legacy),
            store: Store::new(service.address()),
            tickets: tickets.clone(),
            games: games.clone(),
        };
        let server = peer.connect();
        assert_eq!(peer.register(account, VERIFIER), bs::account_create::OK);
        assert_eq!(peer.logon(account, server, &VERIFIER), bs::logon::OK);
        let startup = peer.realm(server, REALM).startup(true).unwrap();
        let mut lobby = mcp::Session::new(roster::Profile::Legacy);
        assert!(matches!(
            lobby.handle(startup.into(), &mut peer.store, &peer.tickets, &peer.games, &chat).unwrap().as_slice(),
            [McpServer::Startup(r)] if r.result == result::OK
        ));
        assert!(matches!(
            lobby
                .handle(
                    mc::CharCreate {
                        name: hero.into(),
                        character_class: char_class,
                        flags,
                    }
                    .into(),
                    &mut peer.store,
                    &peer.tickets,
                    &peer.games,
                    &chat,
                )
                .unwrap()
                .as_slice(),
            [McpServer::CharCreate(r)] if r.result == result::OK
        ));
        assert!(matches!(
            lobby
                .handle(
                    mc::CharLogon { name: hero.into() }.into(),
                    &mut peer.store,
                    &peer.tickets,
                    &peer.games,
                    &chat,
                )
                .unwrap()
                .as_slice(),
            [McpServer::CharLogon(r)] if r.result == result::OK
        ));
        (peer, lobby)
    };

    let (mut alice, _mcp_a) = make_peer("alice", "PaladinA", class::PALADIN, char_flags::EXPANSION);
    let (mut bob, _mcp_b) = make_peer("bob", "SorcB", class::SORCERESS, char_flags::CLASSIC);

    let Server::EnterChat(enter_a) = alice.one(bc::EnterChat::default()) else {
        panic!()
    };
    let join_a = alice
        .send(bc::JoinChannel {
            flags: 2,
            channel: CHANNEL.into(),
        })
        .unwrap();
    let [Server::ChatEvent(ch_a), Server::ChatEvent(show_a)] = join_a.as_slice() else {
        panic!("expected CHANNEL + SHOW_USER for Alice")
    };
    assert_eq!(ch_a.event_id, ev::CHANNEL);
    assert_eq!(show_a.event_id, ev::SHOW_USER);
    assert_eq!(show_a.username, enter_a.unique_name);

    let Server::EnterChat(enter_b) = bob.one(bc::EnterChat::default()) else {
        panic!()
    };
    let join_b = bob
        .send(bc::JoinChannel {
            flags: 2,
            channel: CHANNEL.into(),
        })
        .unwrap();
    let [Server::ChatEvent(ch_b), Server::ChatEvent(show_b1), Server::ChatEvent(show_b2)] =
        join_b.as_slice()
    else {
        panic!("expected CHANNEL + 2 SHOW_USER events for Bob")
    };
    assert_eq!(ch_b.event_id, ev::CHANNEL);
    assert_eq!(show_b1.username, enter_a.unique_name);
    assert_eq!(show_b2.username, enter_b.unique_name);
    let bob_summary = parse_chat(&show_b2.text.0).unwrap().summary.unwrap();
    assert_eq!(u32::from(bob_summary.class), class::SORCERESS);
    assert!(!bob_summary.expansion());

    let out_a = alice.session.drain_outbox();
    let [Server::ChatEvent(joined_b)] = out_a.as_slice() else {
        panic!("expected EID_JOIN for Bob")
    };
    assert_eq!(joined_b.event_id, ev::JOIN);
    assert_eq!(joined_b.username, enter_b.unique_name);
    assert_eq!(joined_b.text, enter_b.statstring);

    assert!(bob.send(bc::NotifyJoin::default()).unwrap().is_empty());
    let out_a = alice.session.drain_outbox();
    let [Server::ChatEvent(left_b)] = out_a.as_slice() else {
        panic!("expected EID_LEAVE after NotifyJoin")
    };
    assert_eq!(left_b.event_id, ev::LEAVE);
    assert_eq!(left_b.username, enter_b.unique_name);

    let _ = bob.one(bc::EnterChat::default());
    let _ = bob
        .send(bc::JoinChannel {
            flags: 2,
            channel: CHANNEL.into(),
        })
        .unwrap();
    let out_a = alice.session.drain_outbox();
    assert_eq!(out_a.len(), 1);
    assert!(matches!(&out_a[0], Server::ChatEvent(e) if e.event_id == ev::JOIN));

    assert!(bob.send(bc::LeaveChat {}).unwrap().is_empty());
    let out_a = alice.session.drain_outbox();
    assert!(matches!(out_a.as_slice(), [Server::ChatEvent(e)] if e.event_id == ev::LEAVE));

    let _ = bob.one(bc::EnterChat::default());
    let _ = bob
        .send(bc::JoinChannel {
            flags: 2,
            channel: CHANNEL.into(),
        })
        .unwrap();
    let _ = alice.session.drain_outbox();
    drop(bob);
    let out_a = alice.session.drain_outbox();
    let [Server::ChatEvent(drop_leave)] = out_a.as_slice() else {
        panic!("expected EID_LEAVE on session drop")
    };
    assert_eq!(drop_leave.event_id, ev::LEAVE);
    assert_eq!(drop_leave.username, enter_b.unique_name);

    let rejoin_a = alice
        .send(bc::JoinChannel {
            flags: 2,
            channel: CHANNEL.into(),
        })
        .unwrap();
    assert_eq!(rejoin_a.len(), 2);
}

#[test]
fn drain_outbox_drops_stale_channel_events_on_switch_leave_notify_and_reenter_while_keeping_global()
{
    use crate::realm::gateway::mcp;
    use d2_bnet::{
        bncs_server::chat_event as ev,
        mcp_client::{self as mc, char_flags, class},
        mcp_server::{McpServer, result},
    };

    let service = crate::native::test_service();
    let chat = chat::ChatHub::default();
    let tickets = Arc::new(Tickets::default());
    let games = Arc::new(Mutex::new(games::Games::new(service.address(), 4000)));

    let make_peer = |account: &str, hero: &str| -> (Peer, mcp::Session<'static>) {
        let mut peer = Peer {
            session: Session::new()
                .with_chat(chat.clone())
                .with_profile(roster::Profile::Legacy),
            store: Store::new(service.address()),
            tickets: tickets.clone(),
            games: games.clone(),
        };
        let server = peer.connect();
        assert_eq!(peer.register(account, VERIFIER), bs::account_create::OK);
        assert_eq!(peer.logon(account, server, &VERIFIER), bs::logon::OK);
        let startup = peer.realm(server, REALM).startup(true).unwrap();
        let mut lobby = mcp::Session::new(roster::Profile::Legacy);
        assert!(matches!(
            lobby.handle(startup.into(), &mut peer.store, &peer.tickets, &peer.games, &chat).unwrap().as_slice(),
            [McpServer::Startup(r)] if r.result == result::OK
        ));
        assert!(matches!(
            lobby
                .handle(
                    mc::CharCreate {
                        name: hero.into(),
                        character_class: class::PALADIN,
                        flags: char_flags::EXPANSION,
                    }
                    .into(),
                    &mut peer.store,
                    &peer.tickets,
                    &peer.games,
                    &chat,
                )
                .unwrap()
                .as_slice(),
            [McpServer::CharCreate(r)] if r.result == result::OK
        ));
        assert!(matches!(
            lobby
                .handle(
                    mc::CharLogon { name: hero.into() }.into(),
                    &mut peer.store,
                    &peer.tickets,
                    &peer.games,
                    &chat,
                )
                .unwrap()
                .as_slice(),
            [McpServer::CharLogon(r)] if r.result == result::OK
        ));
        (peer, lobby)
    };

    let (mut alice, _mcp_a) = make_peer("alice_ep", "AliceEp");
    let (mut bob, _mcp_b) = make_peer("bob_ep", "BobEp");

    let _ = alice.one(bc::EnterChat::default());
    let _ = bob.one(bc::EnterChat::default());
    let _ = alice
        .send(bc::JoinChannel {
            flags: 2,
            channel: "ChannelOne".into(),
        })
        .unwrap();

    let _ = bob
        .send(bc::JoinChannel {
            flags: 2,
            channel: "ChannelOne".into(),
        })
        .unwrap();
    let _ = bob
        .send(bc::ChatCommand {
            text: "/g keep me".into(),
        })
        .unwrap();
    let switched = alice
        .send(bc::JoinChannel {
            flags: 2,
            channel: "ChannelTwo".into(),
        })
        .unwrap();
    assert_eq!(switched.len(), 2);
    let drained = alice.session.drain_outbox();
    let [Server::ChatEvent(global)] = drained.as_slice() else {
        panic!("expected only global broadcast after channel switch, got {drained:?}")
    };
    assert_eq!(global.event_id, ev::BROADCAST);
    assert_eq!(global.text(), "[Global] BobEp: keep me");

    for action in ["leave", "notify", "reenter"] {
        let _ = alice.one(bc::EnterChat::default());
        let _ = alice
            .send(bc::JoinChannel {
                flags: 2,
                channel: "RoomX".into(),
            })
            .unwrap();
        let _ = alice.session.drain_outbox();
        let _ = bob
            .send(bc::JoinChannel {
                flags: 2,
                channel: "RoomX".into(),
            })
            .unwrap();
        match action {
            "leave" => {
                assert!(alice.send(bc::LeaveChat {}).unwrap().is_empty());
            }
            "notify" => {
                assert!(alice.send(bc::NotifyJoin::default()).unwrap().is_empty());
            }
            "reenter" => {
                let _ = alice.one(bc::EnterChat::default());
            }
            _ => unreachable!(),
        }
        assert!(
            alice.session.drain_outbox().is_empty(),
            "stale EID_JOIN must be dropped after {action}"
        );
        let _ = bob.send(bc::LeaveChat {}).unwrap();
        let _ = bob.one(bc::EnterChat::default());
    }
}

#[test]
fn enter_chat_is_server_authoritative_and_clears_deleted_character() {
    use crate::realm::gateway::mcp;
    use d2_bnet::{
        bncs_server::chat_event as ev,
        mcp_client::{self as mc, char_flags, class},
        mcp_server::{McpServer, result},
        statstring::parse_chat,
    };

    let service = crate::native::test_service();
    let chat = chat::ChatHub::default();
    let mut peer = Peer::new(service.address());
    peer.session = Session::new()
        .with_chat(chat.clone())
        .with_profile(roster::Profile::Legacy);
    let server = peer.connect_product(bc::PRODUCT_D2DV);
    assert_eq!(peer.register("authuser", VERIFIER), bs::account_create::OK);
    assert_eq!(peer.logon("authuser", server, &VERIFIER), bs::logon::OK);

    assert!(
        peer.send(bc::EnterChat {
            username: "bad/name".into(),
            statstring: CBytes::default(),
        })
        .is_err()
    );

    let forged = b"PX2DFakeRealm,SpoofHero,\x81\x80\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x04\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x63\xa0\x80\x80\x80\xff\xff\xff".to_vec();
    let Server::EnterChat(no_char) = peer.one(bc::EnterChat {
        username: "SpoofHero".into(),
        statstring: CBytes(forged.clone()),
    }) else {
        panic!()
    };
    assert_eq!(no_char.unique_name, "*authuser");
    assert_eq!(no_char.statstring, CBytes(b"VD2D".to_vec()));

    let startup = peer.realm(server, REALM).startup(true).unwrap();
    let mut lobby = mcp::Session::new(roster::Profile::Legacy);
    assert!(matches!(
        lobby.handle(startup.into(), &mut peer.store, &peer.tickets, &peer.games, &chat).unwrap().as_slice(),
        [McpServer::Startup(r)] if r.result == result::OK
    ));
    assert!(matches!(
        lobby
            .handle(
                mc::CharCreate {
                    name: "RealHero".into(),
                    character_class: class::AMAZON,
                    flags: char_flags::CLASSIC,
                }
                .into(),
                &mut peer.store,
                &peer.tickets,
                &peer.games,
                &chat,
            )
            .unwrap()
            .as_slice(),
        [McpServer::CharCreate(r)] if r.result == result::OK
    ));
    assert!(matches!(
        lobby
            .handle(
                mc::CharLogon {
                    name: "RealHero".into(),
                }
                .into(),
                &mut peer.store,
                &peer.tickets,
                &peer.games,
                &chat,
            )
            .unwrap()
            .as_slice(),
        [McpServer::CharLogon(r)] if r.result == result::OK
    ));

    let Server::EnterChat(with_char) = peer.one(bc::EnterChat {
        username: "SpoofHero".into(),
        statstring: CBytes(forged),
    }) else {
        panic!()
    };
    assert_eq!(with_char.unique_name, "RealHero*authuser");
    let parsed = parse_chat(&with_char.statstring.0).unwrap();
    assert_eq!(parsed.product, *b"VD2D");
    assert_eq!(parsed.realm.as_deref(), Some(REALM));
    assert_eq!(parsed.character.as_deref(), Some("RealHero"));
    assert_eq!(u32::from(parsed.summary.unwrap().class), class::AMAZON);

    let join = peer
        .send(bc::JoinChannel {
            flags: 2,
            channel: CHANNEL.into(),
        })
        .unwrap();
    let [Server::ChatEvent(_), Server::ChatEvent(show)] = join.as_slice() else {
        panic!()
    };
    assert_eq!(show.event_id, ev::SHOW_USER);
    assert_eq!(show.username, "RealHero*authuser");
    assert_eq!(show.text, with_char.statstring);

    assert_eq!(
        roster::Profile::Legacy
            .delete(
                &mut peer.store,
                "authuser",
                &mc::CharDelete {
                    request_id: 1,
                    name: "RealHero".into(),
                },
            )
            .unwrap()
            .result,
        result::OK
    );

    let Server::EnterChat(after_delete) = peer.one(bc::EnterChat {
        username: "RealHero".into(),
        statstring: CBytes::default(),
    }) else {
        panic!()
    };
    assert_eq!(after_delete.unique_name, "*authuser");
    assert_eq!(after_delete.statstring, CBytes(b"VD2D".to_vec()));
}

#[test]
fn join_channel_rejects_whitespace_only_names_while_empty_uses_default() {
    use d2_bnet::bncs_server::chat_event as ev;

    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    let server = peer.connect();
    assert_eq!(peer.register("chuser", VERIFIER), bs::account_create::OK);
    assert_eq!(peer.logon("chuser", server, &VERIFIER), bs::logon::OK);
    let _ = peer.one(bc::EnterChat::default());

    for blank in [" ", "   ", "\t"] {
        let replies = peer
            .send(bc::JoinChannel {
                flags: 2,
                channel: blank.into(),
            })
            .unwrap();
        let [Server::ChatEvent(event)] = replies.as_slice() else {
            panic!("expected single CHANNEL_DOES_NOT_EXIST for {blank:?}")
        };
        assert_eq!(event.event_id, ev::CHANNEL_DOES_NOT_EXIST);
    }

    let default_join = peer
        .send(bc::JoinChannel {
            flags: 2,
            channel: String::new(),
        })
        .unwrap();
    let [Server::ChatEvent(ch), Server::ChatEvent(show)] = default_join.as_slice() else {
        panic!("expected CHANNEL + SHOW_USER for empty default channel")
    };
    assert_eq!(ch.event_id, ev::CHANNEL);
    assert_eq!(ch.text(), CHANNEL);
    assert_eq!(show.event_id, ev::SHOW_USER);
}

/// Signs `name` in on `peer`.
fn sign_in(peer: &mut Peer, name: &str) {
    let server = peer.connect();
    assert_eq!(peer.register(name, VERIFIER), bs::account_create::OK);
    assert_eq!(peer.logon(name, server, &VERIFIER), bs::logon::OK);
}

fn pinged(action: LivenessAction) -> u32 {
    let LivenessAction::SendPing(ping) = action else {
        panic!("expected a server ping")
    };
    assert_ne!(ping.cookie, 0);
    ping.cookie
}

fn idle(action: LivenessAction) -> bool {
    matches!(action, LivenessAction::Idle)
}

fn liveness(peer: &Peer) -> Arc<SessionLiveness> {
    let Phase::SignedIn { heartbeat, .. } = &peer.session.phase else {
        panic!("not signed in")
    };
    heartbeat.liveness.clone()
}

#[test]
fn a_silent_session_is_pinged_and_its_pong_is_consumed() {
    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    let interval = LivenessConfig::default().ping_interval;
    assert!(idle(peer.session.liveness_step(Instant::now() + interval)));
    let before = Instant::now();
    sign_in(&mut peer, "local");
    assert!(idle(
        peer.session
            .liveness_step(before + interval - Duration::from_millis(1))
    ));
    let due = Instant::now() + interval;
    let first = pinged(peer.session.liveness_step(due));
    assert!(idle(peer.session.liveness_step(due)));
    let before = Instant::now();
    assert!(peer.send(bc::Ping { cookie: first }).unwrap().is_empty());
    assert!(idle(
        peer.session
            .liveness_step(before + interval - Duration::from_millis(1))
    ));
    let second = pinged(peer.session.liveness_step(Instant::now() + interval));
    assert_ne!(first, second);
}

#[test]
fn a_ping_of_the_client_is_still_echoed_and_counts_as_life() {
    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    sign_in(&mut peer, "local");
    let config = LivenessConfig::default();
    let due = Instant::now() + config.ping_interval;
    let server = pinged(peer.session.liveness_step(due));
    let cookie = server ^ 0x55;
    assert_eq!(
        peer.one(bc::Ping { cookie }),
        Server::Ping(bs::Ping { cookie })
    );
    // The pong that follows is still taken, and the earlier ping can no longer time out.
    assert!(peer.send(bc::Ping { cookie: server }).unwrap().is_empty());
    assert_ne!(
        server,
        pinged(peer.session.liveness_step(due + config.ping_timeout))
    );
    assert!(!liveness(&peer).is_dead());
}

#[test]
fn a_pong_that_follows_another_frame_is_not_bounced_back() {
    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    sign_in(&mut peer, "local");
    let config = LivenessConfig::default();
    let due = Instant::now() + config.ping_interval;
    let cookie = pinged(peer.session.liveness_step(due));
    assert!(peer.send(bc::KeepAlive {}).unwrap().is_empty());
    assert!(idle(peer.session.liveness_step(
        due + config.ping_timeout - config.ping_interval
    )));
    assert!(peer.send(bc::Ping { cookie }).unwrap().is_empty());
    // Only once: the cookie is an ordinary one afterwards.
    assert_eq!(peer.send(bc::Ping { cookie }).unwrap().len(), 1);
}

#[test]
fn multiple_delayed_pongs_across_intervening_activity_are_consumed_without_looping() {
    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    sign_in(&mut peer, "local");
    let interval = LivenessConfig::default().ping_interval;
    let mut cookies = Vec::new();
    for _ in 0..3 {
        let c = pinged(peer.session.liveness_step(Instant::now() + interval));
        cookies.push(c);
        // Intervening client traffic clears pending_ping before the pong arrives.
        assert!(peer.send(bc::KeepAlive {}).unwrap().is_empty());
    }
    // Older delayed pongs arriving after newer probes must all be consumed once (never echoed).
    for &c in &cookies {
        assert!(peer.send(bc::Ping { cookie: c }).unwrap().is_empty());
    }
    // Once consumed, any subsequent Ping with that cookie is treated as a client-initiated ping.
    assert_eq!(
        peer.one(bc::Ping { cookie: cookies[0] }),
        Server::Ping(bs::Ping { cookie: cookies[0] })
    );
    // Bounded storage: sending more than MAX_REMEMBERED_PROBES drops only the oldest cookie.
    let mut overflow = Vec::new();
    for _ in 0..=MAX_REMEMBERED_PROBES {
        let c = pinged(peer.session.liveness_step(Instant::now() + interval));
        overflow.push(c);
        assert!(peer.send(bc::KeepAlive {}).unwrap().is_empty());
    }
    assert_eq!(
        peer.one(bc::Ping { cookie: overflow[0] }),
        Server::Ping(bs::Ping { cookie: overflow[0] })
    );
    for &c in &overflow[1..] {
        assert!(peer.send(bc::Ping { cookie: c }).unwrap().is_empty());
    }
}

#[test]
fn an_unanswered_ping_ends_the_sign_in() {
    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    sign_in(&mut peer, "local");
    let config = LivenessConfig::default();
    let liveness = liveness(&peer);
    let due = Instant::now() + config.ping_interval;
    pinged(peer.session.liveness_step(due));
    let late = due + config.ping_timeout;
    assert!(idle(
        peer.session.liveness_step(late - Duration::from_millis(1))
    ));
    assert!(!liveness.is_dead());
    assert!(matches!(
        peer.session.liveness_step(late),
        LivenessAction::TimedOut
    ));
    assert!(liveness.is_dead());
}

#[test]
fn a_contended_logon_brings_the_ping_forward_but_not_past_the_cooldown() {
    let service = crate::native::test_service();
    let mut holder = Peer::new(service.address());
    let before = Instant::now();
    sign_in(&mut holder, "local");
    let signed_in = Instant::now();
    let mut other = Peer {
        tickets: holder.tickets.clone(),
        games: holder.games.clone(),
        ..Peer::new(service.address())
    };
    let server = other.connect();
    let cooldown = LivenessConfig::default().probe_cooldown;
    let mut contend = || assert_eq!(other.logon("local", server, &VERIFIER), bs::logon::CLOSED);
    assert!(idle(holder.session.liveness_step(signed_in + cooldown)));
    contend();
    // A logon right after the sign-in waits out the cooldown, and the request is kept until then.
    assert!(idle(
        holder
            .session
            .liveness_step(before + cooldown - Duration::from_millis(1))
    ));
    let cookie = pinged(holder.session.liveness_step(signed_in + cooldown));
    // A logon while that ping is out asks for nothing more.
    contend();
    assert!(idle(holder.session.liveness_step(signed_in + cooldown)));
    let before = Instant::now();
    assert!(holder.send(bc::Ping { cookie }).unwrap().is_empty());
    assert!(idle(
        holder.session.liveness_step(Instant::now() + cooldown)
    ));
    for _ in 0..3 {
        contend();
    }
    assert!(idle(
        holder
            .session
            .liveness_step(before + cooldown - Duration::from_millis(1))
    ));
    assert_ne!(
        cookie,
        pinged(holder.session.liveness_step(Instant::now() + cooldown))
    );
    assert!(!liveness(&holder).is_dead());
}
