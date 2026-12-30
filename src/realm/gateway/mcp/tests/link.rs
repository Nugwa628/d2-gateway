//! A whole link-mode MCP session: a verified identity creates and joins a game through the in-memory d2link hub.

use super::*;
use crate::{
    native::Namespace,
    realm::link::testkit::{Rig, Sim, USER, image_as, lock, seed_character_as, up},
};
use d2_link::control::{ControlFrame, SeatOffer};
use d2_save::d2r::game_version;
use d2_tickets::{VerifyContext, encode_node_id, verify_ticket};
use d2_transport::{ConnId, JoinReach, TransportPolicy};

const ADVERTISED: &str = "203.0.113.7";
const CONN: u64 = 7;

#[test]
fn a_verified_quic_session_creates_and_joins_a_linked_game_and_receives_a_ticket_the_node_verifies()
{
    let rig = Rig::new();
    let (_node, mut conn) = up(&rig, "node-a", 3, 0x11, 1);
    let key = rig.rotate_key();
    conn.send(ControlFrame::KeysAck { active_key_id: key });
    let sim = Sim::start(conn);
    rig.link(|l| l.bind("alice", USER)).unwrap();

    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    let mut games = games::Games::for_namespace(service.address(), 4000, Namespace::Native34);
    games.set_policy(TransportPolicy::QuicOnly);
    games.allow_advertised(ADVERTISED.parse().unwrap());
    games.attach_link(rig.hub.clone()).unwrap();
    peer.games = Mutex::new(games);
    peer.signed_in("alice");
    peer.session.origin = Some(Origin {
        conn: ConnId(CONN),
        peer: [127, 0, 0, 1].into(),
        peer_port: 0,
        limits: Arc::new(Limits::default()),
    });
    let lobby = peer.session.lobby.as_mut().unwrap();
    lobby.quic = Some(Arc::new(Limits::default()));
    lobby.principal = bncs::Principal::Owner(
        bncs::VerifiedIdentity {
            user_hash: USER,
            entitlements: 7,
        }
        .into(),
    );

    let name = "Iris";
    assert!(matches!(
        peer.one(mc::CharCreate {
            name: name.into(),
            character_class: mc::class::AMAZON,
            flags: mc::char_flags::EXPANSION,
        }),
        Server::CharCreate(r) if r.result == result::OK
    ));
    assert!(matches!(
        peer.one(mc::CharLogon { name: name.into() }),
        Server::CharLogon(r) if r.result == result::OK
    ));
    seed_character_as(
        &rig,
        "alice",
        name,
        "e2:sc",
        image_as(name.as_bytes(), 1, game_version::EXPANSION, 0),
    );

    let create = mc::CreateGame {
        request_id: 61,
        game_name: "Arena".into(),
        password: "swordfish".into(),
        max_players: 8,
        difficulty: mc::difficulty::NORMAL,
        ..Default::default()
    };
    assert!(
        matches!(peer.one(create), Server::CreateGame(r) if r.request_id == 61 && r.result == result::OK)
    );

    let wrong = mc::JoinGame {
        request_id: 62,
        game_name: "Arena".into(),
        password: "nope".into(),
    };
    assert!(
        matches!(peer.one(wrong), Server::JoinGame(r) if r.request_id == 62 && r.result != result::OK)
    );
    assert!(lock(&sim.seen).offers.is_empty());

    let join = mc::JoinGame {
        request_id: 63,
        game_name: "Arena".into(),
        password: "swordfish".into(),
    };
    let replies: [Server; 2] = peer.send(join).unwrap().try_into().unwrap();
    let [Server::JoinGameEndpoint(endpoint), Server::JoinGame(reply)] = replies else {
        panic!("the 0xE4 precedes the join answer")
    };
    assert_eq!(
        (endpoint.request_id, reply.request_id, reply.result),
        (63, 63, result::OK)
    );
    assert_eq!(endpoint.reach, JoinReach::Direct);
    assert_eq!(endpoint.node_cert_sha256, [0x11; 32]);
    assert_eq!(endpoint.ticket.len(), 280);

    let context = VerifyContext::new(
        encode_node_id("node-a").unwrap(),
        [0x11; 32],
        3,
        rig.incarnation(),
        rig.hub.hub_unix_ms(),
    );
    let ticket = verify_ticket(&endpoint.ticket, &rig.verifier(), &context).unwrap();
    let body = ticket.body();
    assert_eq!(
        (body.request_id, body.character_name().unwrap()),
        (63, name)
    );
    assert_eq!(
        body.identity_ref,
        d2_tickets::identity_ref_from_user_hash(&USER)
    );
    assert_eq!(body.account_ref, d2_tickets::account_ref_from_key("alice"));
    let seen = lock(&sim.seen);
    let [
        (
            SeatOffer {
                lease_id,
                request_id,
                ..
            },
            _,
        ),
    ] = &seen.offers[..]
    else {
        panic!("one seat offer")
    };
    assert_eq!((*lease_id, *request_id), (body.lease_id, 63));
}

fn issue_startup_ticket(
    peer: &mut Peer,
    account: &str,
    origin: Option<Origin>,
) -> (bncs::Session<'static>, mc::Startup) {
    use d2_bnet::{
        bncs_client::{self as bc, BncsClient},
        bncs_server::BncsServer,
        hash,
    };
    let mut bncs = match origin {
        Some(origin) => bncs::Session::quic(origin),
        None => bncs::Session::new(),
    };
    let mcp_addr: std::net::SocketAddrV4 = "127.0.0.1:6113".parse().unwrap();
    let send_bncs = |bncs: &mut bncs::Session, msg: BncsClient, peer: &mut Peer| {
        bncs.handle(
            msg,
            &mut peer.store,
            &peer.tickets,
            &peer.games,
            "Local",
            mcp_addr,
        )
        .unwrap()
        .replies
    };
    let replies = send_bncs(
        &mut bncs,
        BncsClient::AuthInfo(bc::AuthInfo::classic_lod()),
        peer,
    );
    let challenge = replies
        .into_iter()
        .find_map(|r| match r {
            BncsServer::AuthInfo(info) => Some(info),
            _ => None,
        })
        .unwrap();
    let server_token = challenge.server_token;
    let client_token = 0x1122_3344;
    let answer =
        hash::modern_check_revision(&challenge.value_string.0, hash::CLASSIC_VERSION).unwrap();
    let _ = send_bncs(
        &mut bncs,
        BncsClient::AuthCheck(bc::AuthCheck::modern(client_token, &answer, "local").unwrap()),
        peer,
    );
    let verifier = [0x55u8; 20];
    let _ = send_bncs(
        &mut bncs,
        BncsClient::CreateAccount2(bc::CreateAccount2 {
            password_hash: verifier,
            account: account.into(),
        }),
        peer,
    );
    let _ = send_bncs(
        &mut bncs,
        BncsClient::LogonResponse2(bc::LogonResponse2 {
            client_token,
            server_token,
            password_proof: hash::password_proof(client_token, server_token, &verifier),
            account: account.into(),
        }),
        peer,
    );
    let replies = send_bncs(
        &mut bncs,
        BncsClient::LogonRealmEx(bc::LogonRealmEx {
            client_token,
            realm_password_hash: hash::realm_password_proof(client_token, server_token),
            realm_title: "Local".into(),
        }),
        peer,
    );
    let logon = replies
        .into_iter()
        .find_map(|r| match r {
            BncsServer::LogonRealmEx(reply) => Some(reply),
            _ => None,
        })
        .unwrap();
    let ticket = logon.ticket.expect("realm logon ticket");
    let startup = mc::Startup {
        mcp_cookie: logon.mcp_cookie,
        mcp_status: logon.mcp_status,
        chunk1: ticket.chunk1,
        chunk2: ticket.chunk2,
        unique_name: None,
    };
    (bncs, startup)
}

#[test]
fn mcp_startup_in_link_mode_unconditionally_pushes_regions_catalog_even_when_empty() {
    let service = crate::native::test_service();

    // Non-link (legacy/RESP) mode returns ONLY Startup.
    let mut legacy_peer = Peer::new(service.address());
    let (_bncs_legacy, startup) = issue_startup_ticket(&mut legacy_peer, "LegacyAcct", None);
    let replies = legacy_peer.send(startup).unwrap();
    assert_eq!(
        replies,
        vec![Server::Startup(ms::Startup { result: result::OK })]
    );

    // Link mode with 0 online nodes unconditionally pushes Startup + empty RegionsCatalog.
    let rig = Rig::new();
    let key = rig.rotate_key();
    let mut empty_peer = Peer::new(service.address());
    let mut games = games::Games::for_namespace(service.address(), 4000, Namespace::Native34);
    games.set_policy(TransportPolicy::QuicOnly);
    games.allow_advertised(ADVERTISED.parse().unwrap());
    games.attach_link(rig.hub.clone()).unwrap();
    empty_peer.games = Mutex::new(games);
    let (_bncs_empty, startup) = issue_startup_ticket(&mut empty_peer, "EmptyLink", None);
    let replies = empty_peer.send(startup).unwrap();
    assert_eq!(
        replies,
        vec![
            Server::Startup(ms::Startup { result: result::OK }),
            Server::RealmRegions(ms::RealmRegions::RegionsCatalog {
                regions: Vec::new(),
            }),
        ]
    );

    // Link mode with populated official node pushes Startup + non-empty RegionsCatalog.
    rig.enroll_with("fi-1", 10, 0x31, 1, "eu-fi", "Finland");
    let mut node = crate::realm::link::testkit::Node::new("fi-1", 0x31, 1);
    let (mut conn, _) = node.connect(&rig);
    conn.send(ControlFrame::KeysAck { active_key_id: key });
    let mut populated_peer = Peer::new(service.address());
    let mut games2 = games::Games::for_namespace(service.address(), 4000, Namespace::Native34);
    games2.set_policy(TransportPolicy::QuicOnly);
    games2.allow_advertised(ADVERTISED.parse().unwrap());
    games2.attach_link(rig.hub.clone()).unwrap();
    populated_peer.games = Mutex::new(games2);
    let (_bncs_pop, startup) = issue_startup_ticket(&mut populated_peer, "PopLink", None);
    let replies = populated_peer.send(startup).unwrap();
    assert_eq!(replies.len(), 2);
    assert_eq!(
        replies[0],
        Server::Startup(ms::Startup { result: result::OK })
    );
    let Server::RealmRegions(ms::RealmRegions::RegionsCatalog { regions }) = &replies[1] else {
        panic!("expected RegionsCatalog, got {:?}", replies[1]);
    };
    assert_eq!(regions.len(), 1);
    assert_eq!(regions[0].region_id, "eu-fi");
    assert_eq!(regions[0].label, "Finland");
}

#[test]
fn mcp_realm_regions_request_catalog_create_pref_stale_isolation_and_game_list_meta() {
    use crate::native::link_pg::tx::admin::CommunityEnrollSpec;
    use crate::realm::link::testkit::{Node, frames, welcome};
    use std::time::{Duration, Instant};

    let rig = Rig::new();
    let key = rig.rotate_key();
    rig.link(|l| l.bind("alice", USER)).unwrap();

    // Bring up official eu-fi, official jp-ok, and a community tier-2 host.
    rig.enroll_with("fi-1", 10, 0x31, 1, "eu-fi", "Finland");
    let mut fi_node = Node::new("fi-1", 0x31, 1);
    let (mut fi_conn, _) = fi_node.connect(&rig);
    fi_conn.send(ControlFrame::KeysAck { active_key_id: key });
    let mut fi_sim = Sim::start(fi_conn);

    rig.enroll_with("jp-1", 11, 0x32, 1, "jp-ok", "Okinawa");
    let mut jp_node = Node::new("jp-1", 0x32, 1);
    let (mut jp_conn, _) = jp_node.connect(&rig);
    jp_conn.send(ControlFrame::KeysAck { active_key_id: key });
    let mut jp_sim = Sim::start(jp_conn);

    let enrolled = rig
        .link(|l| {
            l.enroll_community_node(&CommunityEnrollSpec {
                owner_identity_hash: [0xC9; 32],
                host_name: "AliceHost".into(),
                node_fp: [0x44; 32],
                region: "eu-fi".into(),
                label: "Alice EU".into(),
                max_seats: 8,
            })
        })
        .unwrap();
    rig.hub.reload_certs().unwrap();
    let mut comm_node = Node::new(&enrolled.node_id, 0x44, 1);
    let (handler, inbox) = crate::realm::link::Handler::with_deadline(
        rig.hub.clone(),
        Some([0x44; 32]),
        Some("198.51.100.77:4001".parse().unwrap()),
        Instant::now() + Duration::from_secs(10),
    );
    let mut comm_conn = crate::realm::link::testkit::Conn { handler, inbox };
    let ControlFrame::Hello(mut hello) = comm_node.hello(0, 2, 1, Vec::new()) else {
        panic!("expected Hello");
    };
    hello.endpoint.candidates = vec!["198.51.100.77:4001".parse().unwrap()];
    comm_conn.handler.on_frame(ControlFrame::Hello(hello));
    let w = welcome(&frames(comm_conn.inbox.drain()));
    comm_node.generation = w.gen_;
    comm_node.incarnation = w.incarnation;
    comm_conn.send(ControlFrame::KeysAck { active_key_id: key });
    let mut comm_sim = Sim::start(comm_conn);

    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    let mut games = games::Games::for_namespace(service.address(), 4000, Namespace::Native34);
    games.set_policy(TransportPolicy::QuicOnly);
    games.allow_advertised(ADVERTISED.parse().unwrap());
    games.attach_link(rig.hub.clone()).unwrap();
    peer.games = Mutex::new(games);

    // Unauthenticated 0xE5 RequestCatalog is rejected.
    assert!(
        peer.send(mc::RealmRegions::RequestCatalog).is_err(),
        "0xE5 must require an open MCP lobby"
    );

    peer.signed_in("alice");
    peer.session.origin = Some(Origin {
        conn: ConnId(CONN),
        peer: "198.51.100.42".parse().unwrap(),
        peer_port: 51820,
        limits: Arc::new(Limits::default()),
    });
    let lobby = peer.session.lobby.as_mut().unwrap();
    lobby.quic = Some(Arc::new(Limits::default()));
    lobby.principal = bncs::Principal::Owner(
        bncs::VerifiedIdentity {
            user_hash: USER,
            entitlements: 7,
        }
        .into(),
    );

    // RequestCatalog returns official + community buckets.
    let Server::RealmRegions(ms::RealmRegions::RegionsCatalog { regions }) =
        peer.one(mc::RealmRegions::RequestCatalog)
    else {
        panic!("expected RegionsCatalog");
    };
    assert_eq!(regions.len(), 3);
    assert_eq!(regions[0].region_id, "eu-fi");
    assert_eq!(regions[1].region_id, "jp-ok");
    assert_eq!(regions[2].region_id, enrolled.node_id);
    assert!(regions[2].player_hosted);
    assert_eq!(regions[2].host_name, "AliceHost");

    let name = "Iris";
    assert!(matches!(
        peer.one(mc::CharCreate {
            name: name.into(),
            character_class: mc::class::AMAZON,
            flags: mc::char_flags::EXPANSION,
        }),
        Server::CharCreate(r) if r.result == result::OK
    ));
    assert!(matches!(
        peer.one(mc::CharLogon { name: name.into() }),
        Server::CharLogon(r) if r.result == result::OK
    ));
    seed_character_as(
        &rig,
        "alice",
        name,
        "e2:sc",
        image_as(name.as_bytes(), 1, game_version::EXPANSION, 0),
    );

    // Mismatched request_id clears stale pref and does NOT route to jp-ok (defaults to Auto -> fi-1).
    assert!(
        peer.send(mc::RealmRegions::CreateGamePreference {
            request_id: 70,
            preferred_region: Some("jp-ok".into()),
            allow_community: false,
            client_rtts: Vec::new(),
        })
        .unwrap()
        .is_empty()
    );
    assert!(matches!(
        peer.one(mc::CreateGame {
            request_id: 71,
            game_name: "AutoFallback".into(),
            max_players: 8,
            difficulty: mc::difficulty::NORMAL,
            ..Default::default()
        }),
        Server::CreateGame(r) if r.request_id == 71 && r.result == result::OK
    ));
    assert_eq!(lock(&fi_sim.seen).creates.len(), 1);
    assert!(lock(&jp_sim.seen).creates.is_empty());

    // Subsequent create reusing request_id 70 must NOT see the already-consumed pref.
    assert!(matches!(
        peer.one(mc::CreateGame {
            request_id: 70,
            game_name: "NoLeak".into(),
            max_players: 8,
            difficulty: mc::difficulty::NORMAL,
            ..Default::default()
        }),
        Server::CreateGame(r) if r.request_id == 70 && r.result == result::OK
    ));
    assert_eq!(lock(&fi_sim.seen).creates.len(), 2);
    assert!(lock(&jp_sim.seen).creates.is_empty());

    // Matching request_id with explicit community opt-in routes to community node.
    assert!(
        peer.send(mc::RealmRegions::CreateGamePreference {
            request_id: 80,
            preferred_region: Some(enrolled.node_id.clone()),
            allow_community: true,
            client_rtts: Vec::new(),
        })
        .unwrap()
        .is_empty()
    );
    assert!(matches!(
        peer.one(mc::CreateGame {
            request_id: 80,
            game_name: "CommRun".into(),
            max_players: 8,
            difficulty: mc::difficulty::NORMAL,
            ..Default::default()
        }),
        Server::CreateGame(r) if r.request_id == 80 && r.result == result::OK
    ));
    assert_eq!(lock(&comm_sim.seen).creates.len(), 1);

    // 0x05 GameList appends 0xE5 GameMeta for all listed games and encodes cleanly on the wire.
    let list_replies = peer
        .send(mc::GameList {
            request_id: 90,
            filter: mc::difficulty::NORMAL,
            search: String::new(),
            ..Default::default()
        })
        .unwrap();
    let Some(Server::RealmRegions(ms::RealmRegions::GameMeta { entries })) = list_replies.last()
    else {
        panic!("expected trailing GameMeta, got {list_replies:?}");
    };
    let wire = Server::RealmRegions(ms::RealmRegions::GameMeta {
        entries: entries.clone(),
    })
    .encode_body()
    .unwrap();
    assert_eq!(
        Server::decode(mc::REALM_REGIONS_ID, &wire).unwrap(),
        Server::RealmRegions(ms::RealmRegions::GameMeta {
            entries: entries.clone(),
        })
    );
    let comm_meta = entries
        .iter()
        .find(|e| e.game_name == "CommRun")
        .expect("CommRun in GameMeta");
    assert_eq!(comm_meta.region_id, "eu-fi");
    assert!(comm_meta.player_hosted);
    assert_eq!(comm_meta.host_name, "AliceHost");
    let official_meta = entries
        .iter()
        .find(|e| e.game_name == "AutoFallback")
        .expect("AutoFallback in GameMeta");
    assert_eq!(official_meta.region_id, "eu-fi");
    assert!(!official_meta.player_hosted);
    assert!(official_meta.host_name.is_empty());

    // Joining the community game from a peer with a known UDP port returns JoinReach::Punch.
    let replies: [Server; 2] = peer
        .send(mc::JoinGame {
            request_id: 91,
            game_name: "CommRun".into(),
            password: String::new(),
        })
        .unwrap()
        .try_into()
        .unwrap();
    let [Server::JoinGameEndpoint(endpoint), Server::JoinGame(reply)] = replies else {
        panic!("expected JoinGameEndpoint + JoinGame");
    };
    assert_eq!(reply.result, result::OK);
    assert_eq!(endpoint.reach, JoinReach::Punch);
    assert!(endpoint.player_hosted);

    let _ = fi_sim.finish();
    let _ = jp_sim.finish();
    let _ = comm_sim.finish();
}

#[cfg(feature = "quic")]
#[test]
fn mcp_alt_reach_addr_verifies_hmac_rejects_spoof_and_triggers_cross_family_punch() {
    use crate::native::link_pg::tx::admin::CommunityEnrollSpec;
    use crate::realm::link::testkit::{Node, frames, welcome};
    use d2_bnet::wire::SockAddr;
    use d2_transport::quic::{
        ECHO_DEFAULT_MAX_AGE_SECS, ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS, compute_echo_hmac,
    };
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    let rig = Rig::new();
    let key = rig.rotate_key();
    rig.link(|l| l.bind("alice", USER)).unwrap();

    let comm_v4: SocketAddr = "198.51.100.88:4001".parse().unwrap();
    let enrolled = rig
        .link(|l| {
            l.enroll_community_node(&CommunityEnrollSpec {
                owner_identity_hash: [0xCA; 32],
                host_name: "V4CommHost".into(),
                node_fp: [0x45; 32],
                region: "eu-fi".into(),
                label: "V4 Comm".into(),
                max_seats: 8,
            })
        })
        .unwrap();
    rig.hub.reload_certs().unwrap();
    let mut comm_node = Node::new(&enrolled.node_id, 0x45, 1);
    let (handler, inbox) = crate::realm::link::Handler::with_deadline(
        rig.hub.clone(),
        Some([0x45; 32]),
        Some(comm_v4),
        Instant::now() + Duration::from_secs(10),
    );
    let mut comm_conn = crate::realm::link::testkit::Conn { handler, inbox };
    let ControlFrame::Hello(mut hello) = comm_node.hello(0, 2, 1, Vec::new()) else {
        panic!("expected Hello");
    };
    hello.endpoint.candidates = vec![comm_v4];
    comm_conn.handler.on_frame(ControlFrame::Hello(hello));
    let w = welcome(&frames(comm_conn.inbox.drain()));
    comm_node.generation = w.gen_;
    comm_node.incarnation = w.incarnation;
    comm_conn.send(ControlFrame::KeysAck { active_key_id: key });
    let mut comm_sim = Sim::start(comm_conn);

    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    let mut games = games::Games::for_namespace(service.address(), 4000, Namespace::Native34);
    games.set_policy(TransportPolicy::QuicOnly);
    games.allow_advertised(ADVERTISED.parse().unwrap());
    games.attach_link(rig.hub.clone()).unwrap();
    peer.games = Mutex::new(games);

    let echo_key = rig.hub.reach_echo_key();
    peer.signed_in("alice");
    peer.session.origin = Some(Origin {
        conn: ConnId(CONN),
        peer: "2001:db8:9::42".parse().unwrap(),
        peer_port: 51820,
        limits: Arc::new(Limits::default()),
    });
    peer.session.reach_echo_key = Some(echo_key);
    let lobby = peer.session.lobby.as_mut().unwrap();
    lobby.quic = Some(Arc::new(Limits::default()));
    lobby.principal = bncs::Principal::Owner(
        bncs::VerifiedIdentity {
            user_hash: USER,
            entitlements: 7,
        }
        .into(),
    );

    let name = "Iris";
    assert!(matches!(
        peer.one(mc::CharCreate {
            name: name.into(),
            character_class: mc::class::AMAZON,
            flags: mc::char_flags::EXPANSION,
        }),
        Server::CharCreate(r) if r.result == result::OK
    ));
    assert!(matches!(
        peer.one(mc::CharLogon { name: name.into() }),
        Server::CharLogon(r) if r.result == result::OK
    ));
    seed_character_as(
        &rig,
        "alice",
        name,
        "e2:sc",
        image_as(name.as_bytes(), 1, game_version::EXPANSION, 0),
    );
    assert!(
        peer.send(mc::RealmRegions::CreateGamePreference {
            request_id: 100,
            preferred_region: Some(enrolled.node_id.clone()),
            allow_community: true,
            client_rtts: Vec::new(),
        })
        .unwrap()
        .is_empty()
    );
    assert!(matches!(
        peer.one(mc::CreateGame {
            request_id: 100,
            game_name: "CrossV4".into(),
            max_players: 8,
            difficulty: mc::difficulty::NORMAL,
            ..Default::default()
        }),
        Server::CreateGame(r) if r.request_id == 100 && r.result == result::OK
    ));
    // Advance past the hub startup hold so same-connection retries supersede prior offers.
    rig.secs(130);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let client_v4: SocketAddr = "198.51.100.42:51821".parse().unwrap();
    let other_v6: SocketAddr = "[2001:db8:9::99]:51822".parse().unwrap();

    // Tampered HMAC, wrong key, expired (>120s), future (>10s), and same-family IPv6 are all ignored.
    let mut tampered = compute_echo_hmac(&echo_key, client_v4, now).unwrap();
    tampered[0] ^= 0x01;
    let wrong_key_hmac = compute_echo_hmac(&[0x55; 32], client_v4, now).unwrap();
    let expired_ts = now.saturating_sub(ECHO_DEFAULT_MAX_AGE_SECS + 1);
    let expired_hmac = compute_echo_hmac(&echo_key, client_v4, expired_ts).unwrap();
    let future_ts = now.saturating_add(ECHO_DEFAULT_MAX_FUTURE_SKEW_SECS + 1);
    let future_hmac = compute_echo_hmac(&echo_key, client_v4, future_ts).unwrap();
    let same_family_hmac = compute_echo_hmac(&echo_key, other_v6, now).unwrap();

    for rejected in [
        mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr::from(client_v4),
            issued_unix_secs: now,
            hmac: tampered,
        },
        mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr::from(client_v4),
            issued_unix_secs: now,
            hmac: wrong_key_hmac,
        },
        mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr::from(client_v4),
            issued_unix_secs: expired_ts,
            hmac: expired_hmac,
        },
        mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr::from(client_v4),
            issued_unix_secs: future_ts,
            hmac: future_hmac,
        },
        mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr::from(other_v6),
            issued_unix_secs: now,
            hmac: same_family_hmac,
        },
    ] {
        assert!(peer.send(rejected).unwrap().is_empty());
        assert!(peer.session.alt_peer_addr.is_none());
    }

    // Without a valid alternate IPv4 attestation, IPv6 client joining IPv4-only node stays Direct.
    let replies: [Server; 2] = peer
        .send(mc::JoinGame {
            request_id: 101,
            game_name: "CrossV4".into(),
            password: String::new(),
        })
        .unwrap()
        .try_into()
        .unwrap();
    let [Server::JoinGameEndpoint(ep_before), Server::JoinGame(reply_before)] = replies else {
        panic!("expected JoinGameEndpoint + JoinGame");
    };
    assert_eq!(reply_before.result, result::OK);
    assert_eq!(ep_before.reach, JoinReach::Direct);

    // Valid HMAC-attested IPv4 address registers alt_peer_addr and triggers IPv4 PunchHint.
    let valid_hmac = compute_echo_hmac(&echo_key, client_v4, now).unwrap();
    assert!(
        peer.send(mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr::from(client_v4),
            issued_unix_secs: now,
            hmac: valid_hmac,
        })
        .unwrap()
        .is_empty()
    );
    assert_eq!(peer.session.alt_peer_addr.map(|(a, _)| a), Some(client_v4));

    // A subsequent spoofed attestation does not overwrite the stored valid address.
    assert!(
        peer.send(mc::RealmRegions::AltReachAddr {
            observed_addr: SockAddr::from("198.51.100.99:44444".parse::<SocketAddr>().unwrap()),
            issued_unix_secs: now,
            hmac: tampered,
        })
        .unwrap()
        .is_empty()
    );
    assert_eq!(peer.session.alt_peer_addr.map(|(a, _)| a), Some(client_v4));

    let replies: [Server; 2] = peer
        .send(mc::JoinGame {
            request_id: 102,
            game_name: "CrossV4".into(),
            password: String::new(),
        })
        .unwrap()
        .try_into()
        .unwrap();
    let [Server::JoinGameEndpoint(ep_after), Server::JoinGame(reply_after)] = replies else {
        panic!("expected JoinGameEndpoint + JoinGame");
    };
    assert_eq!(reply_after.result, result::OK);
    assert_eq!(ep_after.reach, JoinReach::Punch);
    assert_eq!(ep_after.candidates, vec![comm_v4]);

    // Expired session alt_peer_addr (beyond ALT_PEER_ADDR_TTL) stops emitting PunchHint.
    peer.session.alt_peer_addr = Some((
        client_v4,
        Instant::now() - ALT_PEER_ADDR_TTL - Duration::from_secs(1),
    ));
    let replies: [Server; 2] = peer
        .send(mc::JoinGame {
            request_id: 103,
            game_name: "CrossV4".into(),
            password: String::new(),
        })
        .unwrap()
        .try_into()
        .unwrap();
    let [Server::JoinGameEndpoint(ep_stale), Server::JoinGame(reply_stale)] = replies else {
        panic!("expected JoinGameEndpoint + JoinGame");
    };
    assert_eq!(reply_stale.result, result::OK);
    assert_eq!(ep_stale.reach, JoinReach::Direct);

    let _ = comm_sim.finish();
    let hints = lock(&comm_sim.seen).punch_hints.clone();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].punch_peer, client_v4);
}
