//! The 0xE6 identity gate: V-ID-1, V-ID-2 and the binding races of R6(e).

use std::sync::Barrier;

use super::*;
use crate::native::LinkHandle;
use d2_bnet::mcp_server::{McpServer, result};
use fake::{FakeVm, memory_link, present};

const EXPORTER: [u8; 32] = [0xE1; 32];
const OTHER_EXPORTER: [u8; 32] = [0xE2; 32];
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB2; 32];
const ENTITLEMENTS: u32 = 5;

fn code(step: &Step) -> RealmIdentityResult {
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
    fn awaiting(&mut self, account: &str) -> Vec<u8> {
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

    fn prove(&mut self, nonce: &[u8], exporter: [u8; 32], user: [u8; 32]) -> io::Result<Step> {
        self.step(present(nonce, exporter, user, ENTITLEMENTS))
    }

    fn pending(&self) -> usize {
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
    let [McpServer::Startup(started)] = &replies[..] else {
        panic!()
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
