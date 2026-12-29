//! The 0xE6 identity gate: V-ID-1, V-ID-2 and the binding races of R6(e).

use std::sync::Barrier;

use super::*;
use crate::native::LinkHandle;
use d2_bnet::mcp_server::{McpServer, result};
use fake::{FakeVm, memory_link, present};

pub(super) const EXPORTER: [u8; 32] = [0xE1; 32];
const OTHER_EXPORTER: [u8; 32] = [0xE2; 32];
pub(super) const ALICE: [u8; 32] = [0xA1; 32];
pub(super) const BOB: [u8; 32] = [0xB2; 32];
pub(super) const ENTITLEMENTS: u32 = 5;

pub(super) fn code(step: &Step) -> RealmIdentityResult {
    let [Server::RealmIdentityProof(bs::RealmIdentityProof::Result { code })] = &step.replies[..]
    else {
        panic!("expected one 0xE6 verdict")
    };
    *code
}

/// One realm: a store, an in-memory `d2link`, and the fake VM; every connection of a test shares them.
struct World {
    _service: Box<dyn std::any::Any>,
    store: SocketAddr,
    link: &'static LinkHandle,
    verifier: &'static IdentityVerifier,
    _dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let service = crate::native::test_service();
        let store = service.address();
        let (link, dir) = memory_link();
        Self {
            _service: Box::new(service),
            store,
            link: Box::leak(Box::new(link)),
            verifier: Box::leak(Box::new(IdentityVerifier::with_backend(FakeVm))),
            _dir: dir,
        }
    }

    /// A connection to the gateway whose TLS exporter is `exporter`; `None` is a TCP connection.
    fn peer(&self, exporter: Option<[u8; 32]>) -> Peer {
        Peer {
            session: Session::new().requiring_identity(IdentityGate {
                exporter,
                verifier: self.verifier,
                link: self.link,
            }),
            tickets: Arc::new(Tickets::default().requiring_identity(true)),
            ..Peer::new(self.store)
        }
    }

    fn binding(&self, account: &str) -> Option<[u8; 32]> {
        let account = account.to_owned();
        self.link
            .with(|link| link.read(|s| s.binding(&account)))
            .unwrap()
            .map(|bound| bound.user_hash)
    }
}

impl Peer {
    /// Registers `account`, logs on and returns the 0xE6 challenge's nonce.
    pub(super) fn awaiting(&mut self, account: &str) -> Vec<u8> {
        let server = self.connect();
        let _ = self.register(account, VERIFIER);
        let replies = self
            .send(bc::LogonResponse2 {
                account: account.into(),
                client_token: CLIENT,
                server_token: server,
                password_proof: hash::password_proof(CLIENT, server, &VERIFIER),
            })
            .unwrap();
        let [
            Server::LogonResponse2(reply),
            Server::RealmIdentityProof(bs::RealmIdentityProof::Challenge { challenge }),
        ] = &replies[..]
        else {
            panic!("expected the logon reply and the challenge")
        };
        assert_eq!((reply.status, challenge.len()), (bs::logon::OK, 32));
        assert!(matches!(self.session.phase, Phase::AwaitingIdentity { .. }));
        challenge.clone()
    }

    pub(super) fn prove(&mut self, nonce: &[u8], exporter: [u8; 32], user: [u8; 32]) -> io::Result<Step> {
        self.step(present(nonce, exporter, user, ENTITLEMENTS))
    }

    pub(super) fn pending(&self) -> usize {
        self.tickets.pending_len()
    }
}

#[test]
fn a_proof_bound_to_this_connection_binds_the_account_and_unlocks_the_realm() {
    let world = World::new();
    let mut peer = world.peer(Some(EXPORTER));
    let nonce = peer.awaiting("alice");
    assert_eq!(world.binding("alice"), None);
    let step = peer.prove(&nonce, EXPORTER, ALICE).unwrap();
    assert!(!step.close);
    assert_eq!(code(&step), RealmIdentityResult::Ok);
    assert_eq!(world.binding("alice"), Some(ALICE));

    let Server::QueryRealms2(realms) = peer.one(bc::QueryRealms2::default()) else {
        panic!()
    };
    assert_eq!(realms.realms.len(), 1);
    let server = match peer.session.phase {
        Phase::SignedIn { tokens, .. } => tokens.server,
        _ => panic!("signed in"),
    };
    let startup = peer.realm(server, REALM).startup(true).unwrap();
    let verified = VerifiedIdentity {
        user_hash: ALICE,
        entitlements: ENTITLEMENTS,
    };

    // The startup on the lobby connection receives the verified identity.
    let mut lobby =
        crate::realm::gateway::mcp::Session::new(crate::realm::gateway::roster::Profile::Legacy);
    let replies = lobby
        .handle(
            startup.into(),
            &mut peer.store,
            &peer.tickets,
            &peer.games,
            &chat::ChatHub::default(),
        )
        .unwrap();
    let started = match &replies[..] {
        [McpServer::Startup(started)]
        | [
            McpServer::Startup(started),
            McpServer::RealmRegions(d2_bnet::mcp_server::RealmRegions::RegionsCatalog { .. }),
        ] => started,
        _ => panic!("unexpected startup replies: {replies:?}"),
    };
    assert_eq!(started.result, result::OK);
    assert_eq!(lobby.identity(), Some(verified));
}

#[test]
fn a_proof_for_another_connections_exporter_is_refused_and_closes() {
    let world = World::new();
    let mut peer = world.peer(Some(EXPORTER));
    let nonce = peer.awaiting("alice");
    let step = peer.prove(&nonce, OTHER_EXPORTER, ALICE).unwrap();
    assert!(step.close);
    assert_eq!(code(&step), RealmIdentityResult::BadProof);
    assert_eq!(world.binding("alice"), None);
    assert!(peer.send(bc::QueryRealms2::default()).is_err());
    assert!(peer.send(bc::KeepAlive {}).is_err());
    assert_eq!(peer.pending(), 0);
}

#[test]
fn a_replayed_proof_is_refused_on_a_second_connection() {
    let world = World::new();
    let mut first = world.peer(Some(EXPORTER));
    let nonce = first.awaiting("alice");
    let presented = present(&nonce, EXPORTER, ALICE, ENTITLEMENTS);
    assert_eq!(
        code(&first.step(presented.clone()).unwrap()),
        RealmIdentityResult::Ok
    );

    // Even on the same exporter, the second challenge has a fresh nonce.
    let mut second = world.peer(Some(EXPORTER));
    second.awaiting("bobby");
    let step = second.step(presented).unwrap();
    assert!(step.close);
    assert_eq!(code(&step), RealmIdentityResult::BadProof);
    assert_eq!(world.binding("bobby"), None);
    assert_eq!(second.pending(), 0);
}

#[test]
fn a_proof_is_spent_by_its_first_attempt() {
    let world = World::new();
    let mut peer = world.peer(Some(EXPORTER));
    let nonce = peer.awaiting("alice");
    let step = peer.prove(&nonce, EXPORTER, ALICE).unwrap();
    assert_eq!(code(&step), RealmIdentityResult::Ok);
    // The connection is signed in: a second 0xE6 is a protocol error, not a retry.
    assert!(peer.prove(&nonce, EXPORTER, ALICE).is_err());
}

#[test]
fn an_unanswered_challenge_expires_and_closes() {
    let world = World::new();
    let age = |peer: &mut Peer| match &mut peer.session.phase {
        Phase::AwaitingIdentity { deadline, .. } => *deadline = Instant::now(),
        _ => panic!("awaiting identity"),
    };

    // An idle connection ends at the phase deadline.
    let mut idle = world.peer(Some(EXPORTER));
    idle.awaiting("alice");
    assert!(idle.session.expire().is_none());
    age(&mut idle);
    let step = idle.session.expire().unwrap();
    assert!(step.close);
    assert_eq!(code(&step), RealmIdentityResult::Expired);
    assert!(idle.session.expire().is_none());
    assert!(idle.send(bc::QueryRealms2::default()).is_err());

    // A proof that arrives after the deadline is not even checked.
    let mut late = world.peer(Some(EXPORTER));
    let nonce = late.awaiting("bobby");
    age(&mut late);
    let step = late.prove(&nonce, EXPORTER, BOB).unwrap();
    assert!(step.close);
    assert_eq!(code(&step), RealmIdentityResult::Expired);
    assert_eq!(world.binding("bobby"), None);

    // The VM's own challenge lifetime ends too.
    let mut stale = world.peer(Some(EXPORTER));
    let nonce = stale.awaiting("carol");
    let Phase::AwaitingIdentity { pending, .. } = &mut stale.session.phase else {
        panic!()
    };
    pending.expire();
    let step = stale.prove(&nonce, EXPORTER, ALICE).unwrap();
    assert_eq!(code(&step), RealmIdentityResult::Expired);
    assert_eq!(world.binding("carol"), None);
}

#[test]
fn any_other_request_while_awaiting_the_proof_closes_without_a_reply() {
    let world = World::new();
    let server_of = |peer: &Peer| match &peer.session.phase {
        Phase::AwaitingIdentity { tokens, .. } => tokens.server,
        _ => panic!("awaiting identity"),
    };
    let requests = |server: u32| -> Vec<Client> {
        vec![
            bc::KeepAlive {}.into(),
            bc::Ping { cookie: 1 }.into(),
            bc::QueryRealms2::default().into(),
            bc::NewsInfo::default().into(),
            bc::LogonRealmEx {
                client_token: CLIENT,
                realm_password_hash: hash::realm_password_proof(CLIENT, server),
                realm_title: REALM.into(),
            }
            .into(),
            bc::EnterChat::default().into(),
            bc::GetChannelList::default().into(),
            bc::FriendsList::default().into(),
            bc::LeaveGame::default().into(),
            bc::CreateAccount2::default().into(),
            bc::LogonResponse2::default().into(),
        ]
    };
    for index in 0..requests(0).len() {
        let mut peer = world.peer(Some(EXPORTER));
        peer.awaiting("alice");
        let message = requests(server_of(&peer)).swap_remove(index);
        assert!(peer.step(message).is_err(), "request {index}");
        assert!(matches!(peer.session.phase, Phase::Closed));
        assert_eq!(peer.pending(), 0);
    }
}

#[test]
fn pipelined_realm_requests_before_the_proof_issue_nothing() {
    let world = World::new();
    let mut peer = world.peer(Some(EXPORTER));
    let nonce = peer.awaiting("alice");
    let server = match &peer.session.phase {
        Phase::AwaitingIdentity { tokens, .. } => tokens.server,
        _ => panic!(),
    };
    // The frames a client pipelines after the logon, in the order the gateway reads them.
    let pipeline: Vec<Client> = vec![
        bc::QueryRealms2::default().into(),
        bc::LogonRealmEx {
            client_token: CLIENT,
            realm_password_hash: hash::realm_password_proof(CLIENT, server),
            realm_title: REALM.into(),
        }
        .into(),
        present(&nonce, EXPORTER, ALICE, ENTITLEMENTS).into(),
    ];
    let mut replies = 0;
    for message in pipeline {
        match peer.step(message) {
            Ok(step) => replies += step.replies.len(),
            Err(_) => break,
        }
    }
    assert_eq!(
        replies, 0,
        "nothing is answered once the first frame closes"
    );
    assert_eq!(peer.pending(), 0);
    assert_eq!(world.binding("alice"), None);
    assert!(matches!(peer.session.phase, Phase::Closed));
}

#[test]
fn an_account_binds_to_one_identity_and_an_identity_may_bind_several_accounts() {
    let world = World::new();
    let mut alice = world.peer(Some(EXPORTER));
    let nonce = alice.awaiting("alice");
    assert_eq!(
        code(&alice.prove(&nonce, EXPORTER, ALICE).unwrap()),
        RealmIdentityResult::Ok
    );

    // D13-A: a second account of the same identity binds too.
    let mut second = world.peer(Some(OTHER_EXPORTER));
    let nonce = second.awaiting("alice2");
    assert_eq!(
        code(&second.prove(&nonce, OTHER_EXPORTER, ALICE).unwrap()),
        RealmIdentityResult::Ok
    );
    assert_eq!(world.binding("alice2"), Some(ALICE));

    // The same account again with its identity is fine; with another identity it is refused.
    let mut again = world.peer(Some(EXPORTER));
    let nonce = again.awaiting("alice");
    assert_eq!(
        code(&again.prove(&nonce, EXPORTER, ALICE).unwrap()),
        RealmIdentityResult::Ok
    );
    let mut intruder = world.peer(Some(EXPORTER));
    let nonce = intruder.awaiting("alice");
    let step = intruder.prove(&nonce, EXPORTER, BOB).unwrap();
    assert!(step.close);
    assert_eq!(code(&step), RealmIdentityResult::BoundToAnotherIdentity);
    assert_eq!(world.binding("alice"), Some(ALICE));
    assert!(intruder.send(bc::QueryRealms2::default()).is_err());
    assert_eq!(intruder.pending(), 0);
}

#[test]
fn concurrent_logons_of_one_unbound_account_bind_exactly_one_identity() {
    let world = World::new();
    for round in 0..8 {
        let account = format!("racer{round}");
        let mut a = world.peer(Some(EXPORTER));
        let mut b = world.peer(Some(OTHER_EXPORTER));
        let nonce_a = a.awaiting(&account);
        let nonce_b = b.awaiting(&account);
        let start = Barrier::new(2);
        let (result_a, result_b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                start.wait();
                a.prove(&nonce_a, EXPORTER, ALICE).unwrap()
            });
            let b = scope.spawn(|| {
                start.wait();
                b.prove(&nonce_b, OTHER_EXPORTER, BOB).unwrap()
            });
            (a.join().unwrap(), b.join().unwrap())
        });
        let mut verdicts = [code(&result_a), code(&result_b)];
        verdicts.sort_by_key(|code| code.as_u32());
        assert_eq!(
            verdicts,
            [
                RealmIdentityResult::Ok,
                RealmIdentityResult::BoundToAnotherIdentity
            ]
        );
        let winner = if code(&result_a) == RealmIdentityResult::Ok {
            ALICE
        } else {
            BOB
        };
        assert_eq!(world.binding(&account), Some(winner));
    }
}

#[test]
fn a_store_failure_closes_without_signing_in() {
    let world = World::new();
    let mut peer = world.peer(Some(EXPORTER));
    let nonce = peer.awaiting("alice");
    let down = LinkHandle::default();
    peer.session.identity.as_mut().unwrap().link = Box::leak(Box::new(down));
    assert!(peer.prove(&nonce, EXPORTER, ALICE).is_err());
    assert!(matches!(peer.session.phase, Phase::Closed));
    assert_eq!(peer.pending(), 0);
    assert_eq!(world.binding("alice"), None);
}

#[test]
fn a_connection_without_a_tls_exporter_cannot_log_on_when_an_identity_is_required() {
    let world = World::new();
    let mut peer = world.peer(None);
    let server = peer.connect();
    assert_eq!(peer.register("alice", VERIFIER), bs::account_create::OK);
    assert_eq!(peer.logon("alice", server, &VERIFIER), bs::logon::CLOSED);
    assert!(matches!(peer.session.phase, Phase::Checked(_)));
    assert!(peer.send(bc::QueryRealms2::default()).is_err());
}

#[test]
fn the_proof_message_is_declined_when_no_identity_is_required_and_a_protocol_error_before_logon() {
    let service = crate::native::test_service();
    let mut peer = Peer::new(service.address());
    let proof = || present(&[0; 32], EXPORTER, ALICE, 0);
    assert!(peer.step(proof()).is_err());
    let server = peer.connect();
    assert_eq!(peer.register("alice", VERIFIER), bs::account_create::OK);
    assert!(peer.step(proof()).is_err());
    assert_eq!(peer.logon("alice", server, &VERIFIER), bs::logon::OK);
    let step = peer.step(proof()).unwrap();
    assert!(!step.close);
    assert_eq!(code(&step), RealmIdentityResult::NotRequired);
    let Server::QueryRealms2(_) = peer.one(bc::QueryRealms2::default()) else {
        panic!()
    };
}

mod enroll_tests {
    use d2_bnet::bncs_server::EnrollCommunityNodeError;
    use d2_link::LinkBundle;

    use super::*;
    use crate::realm::{
        gateway::limits::Limits,
        link::{HubConfig, testkit::Rig},
    };

    const MANIFEST: [u8; 32] = [0x42; 32];
    const HUB_FP: [u8; 32] = [0x99; 32];

    struct EnrollWorld {
        _service: Box<dyn std::any::Any>,
        store: SocketAddr,
        rig: Rig,
        verifier: &'static IdentityVerifier,
        enroll: &'static EnrollContext,
        limits: Arc<Limits>,
    }

    impl EnrollWorld {
        fn new() -> Self {
            let service = crate::native::test_service();
            let store = service.address();
            let rig = Rig::with(HubConfig {
                expected_manifest: Some(MANIFEST),
                ..HubConfig::default()
            });
            rig.rotate_key();
            let addr: SocketAddr = "203.0.113.10:6114".parse().unwrap();
            rig.hub
                .set_public_info("hub.example:6114".into(), HUB_FP, vec![addr]);
            let enroll = Box::leak(Box::new(EnrollContext::new(rig.hub.clone())));
            Self {
                _service: Box::new(service),
                store,
                rig,
                verifier: Box::leak(Box::new(IdentityVerifier::with_backend(FakeVm))),
                enroll,
                limits: Arc::new(Limits::default()),
            }
        }

        fn quic_peer(&self, exporter: [u8; 32], with_enroll: bool) -> Peer {
            let link: &'static LinkHandle = Box::leak(Box::new(self.rig.hub.link().clone()));
            let mut peer = Peer::quic(self.store, &self.limits, "198.51.100.40");
            peer.session = peer.session.requiring_identity(IdentityGate {
                exporter: Some(exporter),
                verifier: self.verifier,
                link,
            });
            if with_enroll {
                peer.session = peer.session.with_enroll(self.enroll);
            }
            peer.tickets = Arc::new(Tickets::default().requiring_identity(true));
            peer
        }

        fn signed_in(&self, account: &str, user: [u8; 32], exporter: [u8; 32]) -> Peer {
            let mut peer = self.quic_peer(exporter, true);
            let nonce = peer.awaiting(account);
            let step = peer.prove(&nonce, exporter, user).unwrap();
            assert!(!step.close);
            assert_eq!(code(&step), RealmIdentityResult::Ok);
            peer
        }
    }

    fn req(fp: [u8; 32]) -> bc::EnrollCommunityNode {
        bc::EnrollCommunityNode {
            node_fp: fp,
            region: "us-east".into(),
            label: "Alice Node".into(),
            max_seats: 16,
            mod_manifest_sha256: MANIFEST,
        }
    }

    fn send_enroll(peer: &mut Peer, request: bc::EnrollCommunityNode) -> bs::EnrollCommunityNode {
        let Server::EnrollCommunityNode(reply) = peer.one(request) else {
            panic!("expected 0xE7 EnrollCommunityNode reply")
        };
        reply
    }

    #[test]
    fn enroll_requires_quic_and_verified_identity() {
        let world = EnrollWorld::new();
        let fp = [0x11; 32];

        // Connected and Checked phases return IdentityRequired without closing.
        let mut pre = world.quic_peer(EXPORTER, true);
        assert!(matches!(
            send_enroll(&mut pre, req(fp)),
            bs::EnrollCommunityNode::Err {
                code: EnrollCommunityNodeError::IdentityRequired,
                ..
            }
        ));
        let nonce = pre.awaiting("alice");
        // AwaitingIdentity also returns IdentityRequired without closing so 0xE6 can still succeed.
        assert!(matches!(
            send_enroll(&mut pre, req(fp)),
            bs::EnrollCommunityNode::Err {
                code: EnrollCommunityNodeError::IdentityRequired,
                ..
            }
        ));
        let step = pre.prove(&nonce, EXPORTER, ALICE).unwrap();
        assert_eq!(code(&step), RealmIdentityResult::Ok);

        // Signed in without 0xE6 proof returns IdentityRequired.
        let mut no_id = Peer::quic(world.store, &world.limits, "198.51.100.41");
        no_id.session = no_id.session.with_enroll(world.enroll);
        let server = no_id.connect();
        assert_eq!(no_id.register("plain", VERIFIER), bs::account_create::OK);
        assert_eq!(no_id.logon("plain", server, &VERIFIER), bs::logon::OK);
        assert!(matches!(
            send_enroll(&mut no_id, req(fp)),
            bs::EnrollCommunityNode::Err {
                code: EnrollCommunityNodeError::IdentityRequired,
                ..
            }
        ));

        // Signed in with 0xE6 identity but no QUIC origin returns IdentityRequired.
        let link: &'static LinkHandle = Box::leak(Box::new(world.rig.hub.link().clone()));
        let mut tcp = Peer {
            session: Session::new()
                .requiring_identity(IdentityGate {
                    exporter: Some(OTHER_EXPORTER),
                    verifier: world.verifier,
                    link,
                })
                .with_enroll(world.enroll),
            tickets: Arc::new(Tickets::default().requiring_identity(true)),
            ..Peer::new(world.store)
        };
        let nonce = tcp.awaiting("tcpuser");
        assert_eq!(
            code(&tcp.prove(&nonce, OTHER_EXPORTER, BOB).unwrap()),
            RealmIdentityResult::Ok
        );
        assert!(matches!(
            send_enroll(&mut tcp, req(fp)),
            bs::EnrollCommunityNode::Err {
                code: EnrollCommunityNodeError::IdentityRequired,
                ..
            }
        ));

        // Signed in over QUIC with 0xE6 when enrollment is disabled returns Disabled.
        let mut disabled = world.quic_peer(OTHER_EXPORTER, false);
        let nonce = disabled.awaiting("noctx");
        assert_eq!(
            code(&disabled.prove(&nonce, OTHER_EXPORTER, BOB).unwrap()),
            RealmIdentityResult::Ok
        );
        assert!(matches!(
            send_enroll(&mut disabled, req(fp)),
            bs::EnrollCommunityNode::Err {
                code: EnrollCommunityNodeError::Disabled,
                ..
            }
        ));
    }

    #[test]
    fn enroll_validates_manifest_region_label_seats_and_clamps_max_seats() {
        let world = EnrollWorld::new();
        let mut peer = world.signed_in("alice", ALICE, EXPORTER);

        let mut bad_manifest = req([0x21; 32]);
        bad_manifest.mod_manifest_sha256 = [0x99; 32];
        assert!(matches!(
            send_enroll(&mut peer, bad_manifest),
            bs::EnrollCommunityNode::Err {
                code: EnrollCommunityNodeError::ManifestMismatch,
                ..
            }
        ));

        for region in ["", "US-EAST", "us_east", "a".repeat(17).as_str()] {
            let mut bad = req([0x21; 32]);
            bad.region = region.into();
            assert!(
                matches!(
                    send_enroll(&mut peer, bad),
                    bs::EnrollCommunityNode::Err {
                        code: EnrollCommunityNodeError::InvalidRegion,
                        ..
                    }
                ),
                "region {region:?}"
            );
        }

        for label in ["", "   ", "\nNode", "Bad\x07Label", &"x".repeat(49)] {
            let mut bad = req([0x21; 32]);
            bad.label = label.into();
            assert!(
                matches!(
                    send_enroll(&mut peer, bad),
                    bs::EnrollCommunityNode::Err {
                        code: EnrollCommunityNodeError::InvalidLabel,
                        ..
                    }
                ),
                "label {label:?}"
            );
        }

        let mut zero_seats = req([0x21; 32]);
        zero_seats.max_seats = 0;
        assert!(matches!(
            send_enroll(&mut peer, zero_seats),
            bs::EnrollCommunityNode::Err {
                code: EnrollCommunityNodeError::InvalidMaxSeats,
                ..
            }
        ));

        assert!(matches!(
            send_enroll(&mut peer, req([0u8; 32])),
            bs::EnrollCommunityNode::Err {
                code: EnrollCommunityNodeError::InternalError,
                ..
            }
        ));

        // Oversized max_seats clamps to 64 and label trims cleanly.
        let mut clamped = req([0x21; 32]);
        clamped.label = "  My Node  ".into();
        clamped.max_seats = 200;
        let bs::EnrollCommunityNode::Ok {
            node_id,
            gsid,
            expires_at_unix,
            hub_endpoint,
            hub_fp,
            ticket_verify_key,
            bundle,
        } = send_enroll(&mut peer, clamped)
        else {
            panic!("expected Ok enrollment")
        };
        assert!(gsid > 0);
        assert_eq!(hub_endpoint, "hub.example:6114");
        assert_eq!(hub_fp, HUB_FP);
        assert_eq!(
            ticket_verify_key,
            world.rig.hub.active_ticket_verify_key().unwrap()
        );
        // "Never" on the wire: launcher 1.1.0 would re-enroll in a loop on 0.
        assert_eq!(expires_at_unix, u64::MAX);
        let parsed = LinkBundle::decode_text(&bundle).unwrap();
        assert_eq!(parsed.node_id, node_id);
        assert_eq!(parsed.gsid, u32::from(gsid));
        assert_eq!(parsed.hub_cert_sha256, HUB_FP);
        assert_eq!(parsed.node_cert_sha256, [0x21; 32]);

        let stored = world.rig.link(|l| l.node(&node_id)).unwrap().unwrap();
        assert_eq!(stored.tier, 2);
        assert_eq!(stored.max_seats, 64);
        assert_eq!(stored.region, "us-east");
        assert_eq!(stored.label, "My Node");
        assert_eq!(stored.host_name, "alice");
    }

    #[test]
    fn enroll_renews_rotates_cert_without_duplicating_node_and_rate_limits() {
        let world = EnrollWorld::new();
        let mut alice = world.signed_in("alice", ALICE, EXPORTER);

        let bs::EnrollCommunityNode::Ok {
            node_id: first_id,
            gsid: first_gsid,
            expires_at_unix: first_exp,
            ..
        } = send_enroll(&mut alice, req([0x31; 32]))
        else {
            panic!("expected first enrollment to succeed")
        };

        world.rig.secs(3600);
        let bs::EnrollCommunityNode::Ok {
            node_id: second_id,
            gsid: second_gsid,
            expires_at_unix: second_exp,
            bundle,
            ..
        } = send_enroll(&mut alice, req([0x32; 32]))
        else {
            panic!("expected renewal/rotation to succeed")
        };
        assert_eq!(second_id, first_id);
        assert_eq!(second_gsid, first_gsid);
        assert_eq!((first_exp, second_exp), (u64::MAX, u64::MAX));
        assert_eq!(
            LinkBundle::decode_text(&bundle).unwrap().node_cert_sha256,
            [0x32; 32]
        );
        let nodes = world.rig.link(|l| l.nodes()).unwrap();
        assert_eq!(nodes.len(), 1);
        let certs = world.rig.link(|l| l.certs()).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].fp, [0x32; 32]);

        // Another identity cannot claim Alice's enrolled fingerprint.
        let mut bob = world.signed_in("bobby", BOB, OTHER_EXPORTER);
        assert!(matches!(
            send_enroll(&mut bob, req([0x32; 32])),
            bs::EnrollCommunityNode::Err {
                code: EnrollCommunityNodeError::NodeLimitReached,
                ..
            }
        ));

        // Alice already used 2 of 5 burst enrollments; 3 more succeed and the 6th is rate limited.
        for fp_byte in [0x33, 0x34, 0x35] {
            assert!(matches!(
                send_enroll(&mut alice, req([fp_byte; 32])),
                bs::EnrollCommunityNode::Ok { .. }
            ));
        }
        assert!(matches!(
            send_enroll(&mut alice, req([0x36; 32])),
            bs::EnrollCommunityNode::Err {
                code: EnrollCommunityNodeError::RateLimited,
                ..
            }
        ));

        // Bob has an independent rate bucket and succeeds with a fresh fingerprint.
        assert!(matches!(
            send_enroll(&mut bob, req([0x41; 32])),
            bs::EnrollCommunityNode::Ok { .. }
        ));
    }

    #[test]
    fn enroll_rejects_revoked_community_node_as_account_banned() {
        let world = EnrollWorld::new();
        let mut alice = world.signed_in("alice", ALICE, EXPORTER);

        let bs::EnrollCommunityNode::Ok { node_id, .. } = send_enroll(&mut alice, req([0x51; 32]))
        else {
            panic!("expected initial enrollment to succeed")
        };
        world.rig.link(|l| l.node_revoke(&node_id)).unwrap();
        let revoked_at = world
            .rig
            .link(|l| l.node(&node_id))
            .unwrap()
            .unwrap()
            .revoked_at;
        assert!(revoked_at.is_some());
        assert!(world.rig.link(|l| l.certs()).unwrap().is_empty());

        let reply = send_enroll(&mut alice, req([0x52; 32]));
        assert!(
            matches!(
                reply,
                bs::EnrollCommunityNode::Err {
                    code: EnrollCommunityNodeError::AccountBanned,
                    ..
                }
            ),
            "expected AccountBanned, got {reply:?}"
        );
        let stored = world.rig.link(|l| l.node(&node_id)).unwrap().unwrap();
        assert_eq!(stored.revoked_at, revoked_at);
        assert!(world.rig.link(|l| l.certs()).unwrap().is_empty());
    }

    /// A session that signed in before the revocation gets no node either, whatever certificate or account it uses.
    #[test]
    fn enroll_rejects_a_host_whose_hosting_is_revoked_until_it_is_restored() {
        use crate::native::link_pg::tx::admin::HostTarget;

        let world = EnrollWorld::new();
        let mut alice = world.signed_in("alice", ALICE, EXPORTER);
        let mut alt = world.signed_in("AliceAlt", ALICE, OTHER_EXPORTER);
        let target = HostTarget::Account("alice".into());
        world
            .rig
            .link(|l| l.hosting_revoke(&target, Some("cheating")))
            .unwrap();
        for peer in [&mut alice, &mut alt] {
            let reply = send_enroll(peer, req([0x61; 32]));
            assert!(
                matches!(
                    &reply,
                    bs::EnrollCommunityNode::Err {
                        code: EnrollCommunityNodeError::AccountBanned,
                        message,
                    } if message == "community hosting is revoked for this account"
                ),
                "expected AccountBanned, got {reply:?}"
            );
        }
        assert!(world.rig.link(|l| l.nodes()).unwrap().is_empty());
        world
            .rig
            .link(|l| l.hosting_restore(&target))
            .unwrap();
        assert!(matches!(
            send_enroll(&mut alice, req([0x61; 32])),
            bs::EnrollCommunityNode::Ok { .. }
        ));
    }

    /// The first logon of an account that was barred before it was bound drops the node its owner already runs.
    #[test]
    fn a_logon_to_a_barred_account_closes_the_running_node_of_its_identity() {
        use crate::{
            native::link_pg::tx::admin::HostTarget,
            realm::link::{Close, Flow, testkit::Node},
        };

        let world = EnrollWorld::new();
        let mut alt = world.signed_in("alt", ALICE, EXPORTER);
        let bs::EnrollCommunityNode::Ok { node_id, .. } = send_enroll(&mut alt, req([0x61; 32]))
        else {
            panic!("expected the alt to enroll")
        };
        let node = Node::new(&node_id, 0x61, 1);
        let mut conn = node.open(&world.rig);
        let d2_link::control::ControlFrame::Hello(mut hello) = node.hello(0, 1, 1, Vec::new())
        else {
            panic!("a hello")
        };
        hello.manifest = MANIFEST;
        let hello = d2_link::control::ControlFrame::Hello(hello);
        assert_eq!(conn.handler.on_frame(hello), Flow::Continue);
        let target = HostTarget::Account("alice".into());
        world
            .rig
            .link(|l| l.hosting_revoke(&target, None))
            .unwrap();
        world.rig.hub.reload_certs().unwrap();
        assert!(world.rig.hub.online_node(&node_id).is_some());

        world.signed_in("alice", ALICE, OTHER_EXPORTER);
        assert_eq!(conn.inbox.forced_close(), Some(Close::Lrev));
        assert!(world.rig.hub.online_node(&node_id).is_none());
        assert!(world.rig.link(|l| l.certs()).unwrap().is_empty());
    }

    #[cfg(feature = "quic")]
    #[test]
    fn enroll_live_reloads_certs_and_tier2_node_links_immediately() {
        use std::time::Duration;

        use d2_link::{
            control::{self as ctl, ControlFrame},
            read_control_frame, write_control_frame,
        };
        use d2_realm::GsEndpoint;
        use d2_transport::{
            ServerTrust,
            quic::{ClientEndpointConfig, Identity, QuicEndpoint},
        };

        use crate::{host::StopHandle, realm::link::endpoint::Endpoint};

        let world = EnrollWorld::new();
        let hub_identity = Identity::generate_self_signed(&["hub.test".to_owned()]).unwrap();
        let hub_fp = hub_identity.fingerprint();
        let endpoint = Arc::new(
            Endpoint::bind(
                "127.0.0.1:0".parse().unwrap(),
                hub_identity,
                1,
                &world.rig.hub,
            )
            .unwrap(),
        );
        let addr = endpoint.local_addr().unwrap();
        world
            .rig
            .hub
            .set_public_info(addr.to_string(), hub_fp, vec![addr]);
        let stop = StopHandle::default();
        let server = {
            let (endpoint, stop) = (Arc::clone(&endpoint), stop.clone());
            std::thread::spawn(move || endpoint.serve(&stop).unwrap())
        };

        let mut peer = world.signed_in("alice", ALICE, EXPORTER);
        let node_id_cert = Identity::generate_self_signed(&["community-1".to_owned()]).unwrap();
        let reply = send_enroll(
            &mut peer,
            bc::EnrollCommunityNode {
                node_fp: node_id_cert.fingerprint(),
                region: "eu-west".into(),
                label: "Alice EU".into(),
                max_seats: 8,
                mod_manifest_sha256: MANIFEST,
            },
        );
        // Verify wire round-trip of the 0xE7 reply.
        let frame = Server::from(reply.clone());
        let encoded = frame.encode_body().unwrap();
        let decoded = Server::decode(bs::ENROLL_COMMUNITY_NODE_ID, &encoded).unwrap();
        assert_eq!(decoded, frame);

        let bs::EnrollCommunityNode::Ok {
            node_id,
            gsid,
            hub_endpoint,
            hub_fp: got_hub_fp,
            ticket_verify_key,
            bundle,
            ..
        } = reply
        else {
            panic!("expected Ok enrollment")
        };
        assert!(gsid > 0);
        assert_eq!(hub_endpoint, addr.to_string());
        assert_eq!(got_hub_fp, hub_fp);
        assert_eq!(
            ticket_verify_key,
            world.rig.hub.active_ticket_verify_key().unwrap()
        );
        let parsed = LinkBundle::decode_text(&bundle).unwrap();
        assert_eq!(parsed.node_id, node_id);
        assert_eq!(parsed.hub_addrs, vec![addr]);

        let client = QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            connect_timeout: Duration::from_secs(10),
            ..ClientEndpointConfig::default()
        })
        .unwrap();
        let trust = ServerTrust::Pinned {
            fingerprint: parsed.hub_cert_sha256,
        };
        let conn = client
            .connect_node(parsed.hub_addrs[0], &trust, &node_id_cert)
            .unwrap();
        let mut stream = conn.open_bi().unwrap();
        let hello = ControlFrame::Hello(ctl::Hello {
            version: d2_link::LINK_PROTOCOL_VERSION,
            node_id: parsed.node_id.clone(),
            build: "test".into(),
            boot_id: [0x11; 16],
            hello_nonce: [0x22; 16],
            attempt_no: 1,
            resume_gen: 0,
            incarnation: [0; 16],
            protocol: u32::from(d2_link::LINK_PROTOCOL_VERSION),
            data_hash: [0; 32],
            manifest: MANIFEST,
            edition_mask: 0b111,
            max_seats: 8,
            endpoint: GsEndpoint {
                player_hosted: true,
                candidates: vec!["203.0.113.20:4000".parse().unwrap()],
                node_cert_sha256: node_id_cert.fingerprint(),
            },
            held: Vec::new(),
        });
        write_control_frame(&mut stream, &hello).unwrap();
        let answer = read_control_frame(&mut stream).unwrap();
        assert!(matches!(answer, ControlFrame::Welcome(_)), "{answer:?}");

        let online = world.rig.hub.online_nodes();
        assert_eq!(online.len(), 1);
        assert_eq!(online[0].node_id, node_id);
        assert_eq!(online[0].tier, 2);
        assert_eq!(online[0].region, "eu-west");
        assert_eq!(online[0].label, "Alice EU");
        assert_eq!(online[0].host_name, "alice");
        assert_eq!(online[0].max_seats, 8);

        // Rotating the certificate via re-enrollment replaces the live allowlist immediately.
        let rotated_cert = Identity::generate_self_signed(&["community-2".to_owned()]).unwrap();
        let bs::EnrollCommunityNode::Ok {
            node_id: rotated_id,
            ..
        } = send_enroll(
            &mut peer,
            bc::EnrollCommunityNode {
                node_fp: rotated_cert.fingerprint(),
                region: "eu-west".into(),
                label: "Alice EU".into(),
                max_seats: 8,
                mod_manifest_sha256: MANIFEST,
            },
        )
        else {
            panic!("expected rotated enrollment Ok")
        };
        assert_eq!(rotated_id, node_id);
        // Old cert session is disconnected and can no longer pass mTLS admission.
        assert!(read_control_frame(&mut stream).is_err());
        world.rig.secs(60);

        let conn2 = client
            .connect_node(parsed.hub_addrs[0], &trust, &rotated_cert)
            .unwrap();
        let mut stream2 = conn2.open_bi().unwrap();
        let hello2 = ControlFrame::Hello(ctl::Hello {
            version: d2_link::LINK_PROTOCOL_VERSION,
            node_id: rotated_id,
            build: "test".into(),
            boot_id: [0x33; 16],
            hello_nonce: [0x44; 16],
            attempt_no: 1,
            resume_gen: 0,
            incarnation: [0; 16],
            protocol: u32::from(d2_link::LINK_PROTOCOL_VERSION),
            data_hash: [0; 32],
            manifest: MANIFEST,
            edition_mask: 0b111,
            max_seats: 8,
            endpoint: GsEndpoint {
                player_hosted: true,
                candidates: vec!["203.0.113.20:4000".parse().unwrap()],
                node_cert_sha256: rotated_cert.fingerprint(),
            },
            held: Vec::new(),
        });
        write_control_frame(&mut stream2, &hello2).unwrap();
        let answer2 = read_control_frame(&mut stream2).unwrap();
        assert!(matches!(answer2, ControlFrame::Welcome(_)), "{answer2:?}");

        drop(stream);
        drop(conn);
        drop(stream2);
        drop(conn2);
        stop.request_stop();
        server.join().unwrap();
    }
}
