use std::net::SocketAddr;

use super::*;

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
        let (server, check) = self.challenge(bc::AuthInfo::classic_lod());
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
    let account = peer.tickets.reserve("local".into()).unwrap().unwrap();
    let (seat, outbox) = peer.session.chat.register(&account);
    peer.session.phase = Phase::SignedIn {
        tokens: Tokens {
            client: CLIENT,
            server,
        },
        account,
        chat: None,
        seat,
        outbox,
        identity: None,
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
        assert_eq!(peer.tickets.consume(&startup, None), None);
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
        assert_eq!(entered.unique_name, "Hero*local");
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
    let account = peer.tickets.reserve("local".into())?.unwrap();
    let address = "127.0.0.1:6100".parse().unwrap();
    let startup = peer
        .tickets
        .issue(&account, CLIENT, address, None, None)?
        .startup(true)
        .unwrap();
    let lobby = peer.tickets.consume(&startup, None).unwrap();
    let (seat, outbox) = peer.session.chat.register(&account);
    peer.session.phase = Phase::SignedIn {
        tokens: Tokens {
            client: CLIENT,
            server,
        },
        account,
        chat: None,
        seat,
        outbox,
        identity: None,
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

    #[test]
    fn register_charges_the_address_once_per_connection() {
        let service = crate::native::test_service();
        let limits = Arc::new(Limits::default());
        let ip = "2001:db8:5:6::1";
        let mut first = Peer::quic(service.address(), &limits, ip);
        first.connect();
        for name in ["alpha1", "alpha2", "alpha3"] {
            assert_eq!(
                first.register(name, VERIFIER),
                bs::account_create::OK,
                "{name}"
            );
        }
        // Further registrations on the same connection hit the per-connection cap without
        // charging the address bucket again.
        assert_eq!(
            first.register("alpha4", VERIFIER),
            bs::account_create::STILL_BEING_CREATED
        );
        for name in ["bravo1", "charlie1"] {
            // Another host in the same /64 shares the address bucket.
            let mut peer = Peer::quic(service.address(), &limits, "2001:db8:5:6::2");
            peer.connect();
            assert_eq!(
                peer.register(name, VERIFIER),
                bs::account_create::OK,
                "{name}"
            );
        }
        let mut refused = Peer::quic(service.address(), &limits, ip);
        refused.connect();
        for name in ["delta1", "delta2"] {
            assert_eq!(
                refused.register(name, VERIFIER),
                bs::account_create::STILL_BEING_CREATED
            );
        }
        // Registrations that never reach the store leave no account behind.
        let mut check = Peer::new(service.address());
        check.connect();
        assert_eq!(check.register("delta1", VERIFIER), bs::account_create::OK);
    }

    #[test]
    fn chat_lines_are_limited_per_account() {
        let service = crate::native::test_service();
        let limits = Arc::new(Limits::default());
        let mut peer = Peer::quic(service.address(), &limits, "198.51.100.77");
        let account = peer.tickets.reserve("talker".into()).unwrap().unwrap();
        let (seat, outbox) = peer.session.chat.register(&account);
        peer.session.phase = Phase::SignedIn {
            tokens: Tokens {
                client: CLIENT,
                server: 7,
            },
            account,
            chat: None,
            seat,
            outbox,
            identity: None,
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
        let account = other.tickets.reserve("Talker".into()).unwrap().unwrap();
        let (seat, outbox) = other.session.chat.register(&account);
        other.session.phase = Phase::SignedIn {
            tokens: Tokens {
                client: CLIENT,
                server: 7,
            },
            account,
            chat: None,
            seat,
            outbox,
            identity: None,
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
        assert_eq!(peer.tickets.consume(&startup, None), None);
        assert_eq!(peer.tickets.consume(&startup, Some(ConnId::next())), None);
        let lobby = peer.tickets.consume(&startup, Some(conn)).unwrap();
        assert_eq!(&*lobby.account, "local");
    }
}
