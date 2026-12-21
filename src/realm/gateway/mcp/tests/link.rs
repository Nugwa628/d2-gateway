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
        limits: Arc::new(Limits::default()),
    });
    let lobby = peer.session.lobby.as_mut().unwrap();
    lobby.quic = Some(Arc::new(Limits::default()));
    lobby.identity = Some(bncs::VerifiedIdentity {
        user_hash: USER,
        entitlements: 7,
    });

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
