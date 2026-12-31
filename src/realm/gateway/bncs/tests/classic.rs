// SPDX-License-Identifier: AGPL-3.0-or-later

//! `0xE8`: how a 1.14d connection announces itself and binds its key, and its sign-in with a name and a password.

use std::{
    net::IpAddr,
    sync::atomic::{AtomicU8, Ordering as Atomic},
    thread,
    time::Duration,
};

use d2_bnet::{
    device_auth::{
        DeviceRefusal as Refusal, DeviceReply, DeviceRequest, FORM_CLASS7, FORM_SEAT_TICKETS_V2,
    },
    mcp_client::Startup,
};
use d2_tickets::{
    ProofBinding, SessionKey, identity_ref_from_classic, identity_ref_from_user_hash,
};
use d2_transport::ConnId;

use super::{
    identity::{ALICE, BOB, EXPORTER, code},
    *,
};
use crate::{
    native::{LinkHandle, link_pg::tx::classic::CLOSED_MARKER},
    realm::{
        RealmIdentity,
        link::{
            cli::ClassicCmd,
            testkit::{Rig, register},
        },
    },
};
use fake::FakeVm;

const IN_USE: &str = "Account already in use.";
const TOO_MANY: &str = "Too many logon attempts. Try again later.";

/// One realm with the switch on, whose connections share accounts, games and limits.
struct World {
    _service: Box<dyn std::any::Any>,
    store: SocketAddr,
    rig: &'static Rig,
    verifier: &'static IdentityVerifier,
    limits: Arc<Limits>,
    tickets: Arc<Tickets>,
    games: Arc<Mutex<games::Games>>,
    next_ip: AtomicU8,
}

impl World {
    fn new() -> Self {
        let service = crate::native::test_service();
        let store = service.address();
        Self {
            _service: Box::new(service),
            store,
            rig: Box::leak(Box::new(Rig::classic())),
            verifier: Box::leak(Box::new(IdentityVerifier::with_backend(FakeVm))),
            limits: Arc::default(),
            tickets: Arc::new(Tickets::default().requiring_identity(true)),
            games: Arc::new(Mutex::new(games::Games::new(store, 4000))),
            next_ip: AtomicU8::new(1),
        }
    }

    /// A new QUIC connection from an address of its own.
    fn peer(&self, exporter: [u8; 32]) -> Peer {
        let host = self.next_ip.fetch_add(1, Atomic::Relaxed);
        self.peer_from(exporter, IpAddr::from([198, 51, 100, host]))
    }

    fn peer_from(&self, exporter: [u8; 32], ip: IpAddr) -> Peer {
        let mut peer = self.peer_without_the_switch(exporter, ip);
        peer.session = peer.session.with_classic(self.rig.hub.classic_policy());
        peer
    }

    fn peer_without_the_switch(&self, exporter: [u8; 32], ip: IpAddr) -> Peer {
        Peer {
            session: Session::quic(Origin {
                conn: ConnId::next(),
                peer: ip,
                peer_port: 0,
                limits: self.limits.clone(),
            })
            .with_sign_ins(self.rig.hub.sign_ins().clone())
            .requiring_identity(IdentityGate {
                exporter: Some(exporter),
                verifier: self.verifier,
                link: self.rig.hub.link(),
            }),
            store: Store::new(self.store),
            tickets: self.tickets.clone(),
            games: self.games.clone(),
        }
    }

    /// A D2R client that signed in to `account` with her password and `0xE6`.
    fn d2r(&self, account: &str, user: [u8; 32]) -> Peer {
        let mut pc = self.peer(EXPORTER);
        let nonce = pc.awaiting(account);
        let step = pc.prove(&nonce, EXPORTER, user).unwrap();
        assert_eq!(code(&step), RealmIdentityResult::Ok);
        pc
    }

    fn announced(&self, exporter: [u8; 32]) -> Classic {
        let mut peer = self.peer(exporter);
        let server = peer.connect();
        let nonce = peer.announce();
        Classic {
            peer,
            server,
            exporter,
            nonce,
        }
    }

    fn bound(&self, tag: u8) -> Classic {
        let mut client = self.announced([tag; 32]);
        assert_eq!(client.bind(&key(tag)), DeviceReply::Bound);
        client
    }

    /// A 1.14d client that is signed in to `account`, which it registered if need be.
    fn classic(&self, account: &str, tag: u8) -> Classic {
        let mut client = self.bound(tag);
        let created = client.peer.register(account, VERIFIER);
        assert!(matches!(
            created,
            bs::account_create::OK | bs::account_create::EXISTS
        ));
        assert_eq!(client.logon(account), (bs::logon::OK, None));
        client
    }

    fn seat(&self, account: &str) {
        self.games.lock().unwrap().seated.push(RealmIdentity {
            account: account.into(),
            character: "Hero".into(),
        });
    }

    fn unseat(&self) {
        self.games.lock().unwrap().seated.clear();
    }

    /// What closing the account stores. The lobby's store and the link are two databases here and one in a realm.
    fn mark_closed(&self, account: &str) {
        let login = format!("realmd:gateway:account:{account}");
        Store::new(self.store)
            .command(
                &[b"SET", login.as_bytes(), CLOSED_MARKER],
                crate::realm::store::read_ok,
            )
            .unwrap();
    }

    fn close(&self, account: &str) {
        register(self.rig, account);
        let account = account.to_owned();
        let said = self.rig.admin(ClassicCmd::AccountClose { account });
        assert!(said.unwrap().contains("closed"));
    }

    fn binding(&self, account: &str) -> bool {
        self.rig
            .link(|l| l.read(|s| s.binding(account)))
            .unwrap()
            .is_some()
    }
}

fn key(seed: u8) -> SessionKey {
    SessionKey::from_seed(&[seed; 32])
}

fn bind_request(key: &SessionKey) -> DeviceRequest {
    DeviceRequest::ClassicBind {
        session_key: key.public(),
        signature: [0; 64],
    }
}

fn announce(forms: u32) -> DeviceRequest {
    DeviceRequest::Announce {
        forms,
        mod_channels: u32::MAX,
    }
}

fn every_request() -> [DeviceRequest; 2] {
    [announce(FORM_SEAT_TICKETS_V2), bind_request(&key(1))]
}

fn reply(step: Step) -> DeviceReply {
    let [reply]: [Server; 1] = step.replies.try_into().unwrap();
    let Server::DeviceAuth(reply) = reply else {
        panic!("expected a 0xE8 reply")
    };
    reply
}

fn reason(reply: &DeviceReply) -> Refusal {
    let DeviceReply::Refused { reason, .. } = reply else {
        panic!("expected a refusal, got {reply:?}")
    };
    *reason
}

impl Peer {
    fn announce(&mut self) -> [u8; 32] {
        let step = self.step(announce(u32::MAX)).unwrap();
        assert!(!step.close);
        let DeviceReply::Announced {
            forms,
            mod_channels,
            nonce,
        } = reply(step)
        else {
            panic!("expected the nonce")
        };
        assert_eq!(forms, FORM_SEAT_TICKETS_V2 | FORM_CLASS7);
        assert_eq!(mod_channels, ClassicPolicy::default().channels);
        nonce
    }

    fn try_logon(&mut self, account: &str, server: u32) -> io::Result<Vec<Server>> {
        self.send(bc::LogonResponse2 {
            account: account.into(),
            client_token: CLIENT,
            server_token: server,
            password_proof: hash::password_proof(CLIENT, server, &VERIFIER),
        })
    }

    fn server_token(&self) -> u32 {
        match &self.session.phase {
            Phase::SignedIn { tokens, .. } => tokens.server,
            _ => panic!("signed in"),
        }
    }

    /// The startup of the realm ticket, if the realm logon gave one.
    fn ticket(&mut self) -> Option<Startup> {
        let server = self.server_token();
        let reply = self.realm(server, REALM);
        reply.ticket.is_some().then(|| reply.startup(true).unwrap())
    }

    fn redeems(&self, startup: &Startup) -> Option<Principal> {
        let conn = self.session.origin.as_ref().map(|origin| origin.conn);
        self.tickets
            .consume(startup, conn)
            .map(|ticket| ticket.principal)
    }
}

/// An announced connection that keeps the nonces like a client.
struct Classic {
    peer: Peer,
    server: u32,
    exporter: [u8; 32],
    nonce: [u8; 32],
}

impl Classic {
    fn sign(&self, request: DeviceRequest, key: &SessionKey) -> DeviceRequest {
        let binding = ProofBinding {
            exporter: self.exporter,
            nonce: self.nonce,
        };
        request
            .signed(|part| key.sign_classic_bind(&binding, part))
            .unwrap()
    }

    fn send(&mut self, request: DeviceRequest) -> DeviceReply {
        let step = self.peer.step(request).unwrap();
        let close = step.close;
        let reply = reply(step);
        if let DeviceReply::Refused { next_nonce, .. } = &reply {
            assert_eq!(next_nonce.is_none(), close);
            if let Some(next) = next_nonce {
                assert_ne!(*next, self.nonce);
                self.nonce = *next;
            }
        }
        reply
    }

    fn bind(&mut self, key: &SessionKey) -> DeviceReply {
        let signed = self.sign(bind_request(key), key);
        self.send(signed)
    }

    /// The only reply to a logon: no `0xE6` challenge ever comes with it.
    fn logon(&mut self, account: &str) -> (u32, Option<String>) {
        let replies = self.peer.try_logon(account, self.server).unwrap();
        let [Server::LogonResponse2(reply)] = &replies[..] else {
            panic!("expected the logon reply alone")
        };
        let info = reply.info.as_ref().map(ToString::to_string);
        (reply.status, info)
    }

    fn refused(&mut self, account: &str) -> String {
        let (status, info) = self.logon(account);
        assert_eq!(status, bs::logon::CLOSED);
        info.expect("the client tells the refusals apart by it")
    }
}

fn enrolment() -> bc::EnrollCommunityNode {
    bc::EnrollCommunityNode {
        node_fp: [1; 32],
        region: "us-east".into(),
        label: "Node".into(),
        max_seats: 8,
        mod_manifest_sha256: [0; 32],
    }
}

fn unbind() -> ClassicCmd {
    ClassicCmd::AccountUnbind {
        account: "alice".into(),
    }
}

// ---- 0xE8 -------------------------------------------------------------------

#[test]
fn without_the_switch_every_classic_message_is_an_unknown_message() {
    let world = World::new();
    let unknown = || Client::Other {
        id: 0xE8,
        body: vec![1, 0],
    };
    let mut host = 0;
    let mut peer = || {
        host += 1;
        world.peer_without_the_switch(EXPORTER, IpAddr::from([203, 0, 113, host]))
    };
    for request in every_request() {
        for message in [Client::from(request), unknown()] {
            assert!(peer().step(message.clone()).is_err(), "connected");
            let mut checked = peer();
            checked.connect();
            assert!(checked.step(message).is_err(), "checked");
        }
    }
    let mut waiting = peer();
    waiting.awaiting("bobby");
    assert!(waiting.step(announce(1)).is_err());
    let mut signed = peer();
    let nonce = signed.awaiting("alice");
    signed.prove(&nonce, EXPORTER, ALICE).unwrap();
    for request in every_request() {
        assert!(signed.send(request).unwrap().is_empty(), "ignored");
    }
    assert!(signed.send(unknown()).unwrap().is_empty());
    assert!(signed.ticket().is_some());
}

#[test]
fn an_announcement_comes_once_after_the_check_and_before_any_login() {
    let world = World::new();
    assert!(world.peer(EXPORTER).step(announce(1)).is_err(), "too early");

    let mut twice = world.announced(EXPORTER);
    assert!(twice.peer.step(announce(1)).is_err());

    let mut late = world.peer(EXPORTER);
    let server = late.connect();
    assert_eq!(
        late.logon("nobody", server, &VERIFIER),
        bs::logon::NO_ACCOUNT
    );
    assert!(late.step(announce(1)).is_err());

    // A client that knows no seat tickets of version 2, and one that can sign nothing for want of a TLS exporter.
    let mut stranger = world.peer(EXPORTER);
    let mut tcp = world.peer(EXPORTER);
    tcp.session.identity.as_mut().unwrap().exporter = None;
    for (peer, forms) in [(&mut stranger, !FORM_SEAT_TICKETS_V2), (&mut tcp, u32::MAX)] {
        peer.connect();
        let step = peer.step(announce(forms)).unwrap();
        assert!(step.close);
        assert_eq!(
            reply(step),
            DeviceReply::Refused {
                reason: Refusal::Disabled,
                next_nonce: None
            }
        );
        assert!(peer.step(bc::KeepAlive {}).is_err());
    }

    // Nothing signed goes before the announcement.
    let mut peer = world.peer(EXPORTER);
    peer.connect();
    assert!(peer.step(bind_request(&key(1))).is_err());
}

#[test]
fn an_announced_connection_without_a_bound_key_signs_nobody_in() {
    let world = World::new();
    drop(world.classic("alice", 1));
    let create = || bc::CreateAccount2 {
        account: "mallory".into(),
        password_hash: VERIFIER,
    };
    for bad_proof in [false, true] {
        let client = || {
            let mut client = world.announced([2; 32]);
            if bad_proof {
                let forged = client.sign(bind_request(&key(2)), &key(3));
                assert_eq!(reason(&client.send(forged)), Refusal::BadProof);
            }
            client
        };
        assert!(client().peer.step(create()).is_err());
        let mut second = client();
        let server = second.server;
        // Neither a sign-in nor the `0xE6` of a D2R client.
        assert!(second.peer.try_logon("alice", server).is_err());
        assert!(matches!(second.peer.session.phase, Phase::Checked(_)));
        let proof = fake::present(&[0; 32], [2; 32], ALICE, 5);
        assert!(client().peer.step(proof).is_err());
    }
    let mut other = world.bound(3);
    assert_eq!(other.logon("mallory").0, bs::logon::NO_ACCOUNT);
}

#[test]
fn a_signature_counts_once_for_one_connection_and_its_own_key() {
    let world = World::new();
    let mut client = world.announced([1; 32]);
    let signed = client.sign(bind_request(&key(1)), &key(1));

    // Relayed to another connection.
    let mut thief = world.announced([2; 32]);
    assert_eq!(reason(&thief.send(signed.clone())), Refusal::BadProof);
    // Another key under the same signature.
    let DeviceRequest::ClassicBind { signature, .. } = &signed else {
        panic!("a bind")
    };
    let forged = DeviceRequest::ClassicBind {
        session_key: key(2).public(),
        signature: *signature,
    };
    assert_eq!(reason(&client.send(forged)), Refusal::BadProof);
    // The nonce went with that attempt, so the good request is a replay now.
    assert_eq!(reason(&client.send(signed)), Refusal::BadProof);
    // The nonce of the refusal is good for a new one.
    assert_eq!(client.bind(&key(1)), DeviceReply::Bound);
}

#[test]
fn a_bound_connection_stays_with_its_key_and_never_becomes_a_d2r_one() {
    let world = World::new();
    let proof = || fake::present(&[0; 32], [1; 32], ALICE, 5);
    let again = |client: &mut Classic| {
        assert_eq!(reason(&client.bind(&key(2))), Refusal::NotAllowed);
        assert!(client.peer.step(bc::KeepAlive {}).is_err(), "closed");
    };
    again(&mut world.bound(1));
    assert!(world.bound(1).peer.step(proof()).is_err());

    let mut client = world.classic("guest", 1);
    assert!(client.peer.step(proof()).is_err());
    let Server::EnrollCommunityNode(bs::EnrollCommunityNode::Err { code, .. }) =
        client.peer.one(enrolment())
    else {
        panic!("expected a refusal")
    };
    assert_eq!(code, bs::EnrollCommunityNodeError::IdentityRequired);
    again(&mut client);
}

#[test]
fn between_the_password_and_the_proof_no_classic_message_is_taken() {
    for request in every_request() {
        let world = World::new();
        let mut waiting = world.peer(EXPORTER);
        waiting.awaiting("alice");
        assert!(waiting.step(request).is_err());
    }
}

#[test]
fn a_client_that_never_announces_itself_signs_in_as_before() {
    let world = World::new();
    let mut alice = world.d2r("alice", ALICE);
    assert!(world.binding("alice"));
    let startup = alice.ticket().unwrap();
    let Some(Principal::Owner(owner)) = alice.redeems(&startup) else {
        panic!("a D2R client")
    };
    assert_eq!(owner.identity.user_hash, ALICE);
    // It is too late for the other way in, and nobody answers.
    for request in every_request() {
        assert!(world.d2r("bobby", BOB).step(request).is_err());
    }
}

#[test]
fn bad_signatures_end_the_connection_and_then_the_address() {
    let world = World::new();
    let ip = IpAddr::from([192, 0, 2, 1]);
    let mut answers = Vec::new();
    for connection in 1..=3u8 {
        let mut peer = world.peer_from([connection; 32], ip);
        let server = peer.connect();
        let step = peer.step(announce(1)).unwrap();
        let DeviceReply::Announced { nonce, .. } = reply(step) else {
            break;
        };
        let mut client = Classic {
            peer,
            server,
            exporter: [connection; 32],
            nonce,
        };
        loop {
            let forged = client.sign(bind_request(&key(1)), &key(2));
            let answer = reason(&client.send(forged));
            answers.push(answer);
            if answer == Refusal::RateLimited {
                assert!(client.peer.step(bc::KeepAlive {}).is_err(), "closed");
                break;
            }
            assert_eq!(answer, Refusal::BadProof);
        }
    }
    let tries = answers.iter().filter(|a| **a == Refusal::BadProof).count();
    assert!((4..10).contains(&tries), "{answers:?}");
    let mut late = world.peer_from([9; 32], ip);
    late.connect();
    let step = late.step(announce(1)).unwrap();
    assert!(step.close);
    assert_eq!(
        reply(step),
        DeviceReply::Refused {
            reason: Refusal::RateLimited,
            next_nonce: None
        }
    );
}

// ---- names and passwords ----------------------------------------------------

#[test]
fn a_name_and_a_password_are_enough_without_any_battle_net_identity() {
    let world = World::new();
    let mut client = world.bound(1);
    for name in ["", "a b"] {
        assert!(
            !matches!(
                client.peer.register(name, VERIFIER),
                bs::account_create::OK
                    | bs::account_create::EXISTS
                    | bs::account_create::STILL_BEING_CREATED
            ),
            "{name:?}"
        );
    }
    assert_eq!(
        client.peer.register("Guest", VERIFIER),
        bs::account_create::OK
    );
    assert_eq!(client.logon("nobody"), (bs::logon::NO_ACCOUNT, None));
    let server = client.server;
    assert_eq!(
        client.peer.logon("guest", server, &[0; 20]),
        bs::logon::WRONG_PASSWORD
    );
    assert_eq!(client.logon("guest"), (bs::logon::OK, None));
    let startup = client.peer.ticket().unwrap();
    let Some(Principal::Classic(classic)) = client.peer.redeems(&startup) else {
        panic!("a 1.14d client")
    };
    assert_eq!(classic.session_key, key(1).public());
    assert_eq!(classic.channels, ClassicPolicy::default().channels);
    assert_eq!(classic.identity_ref, identity_ref_from_classic("guest"));
    // Nothing of an identity was written down.
    assert!(!world.binding("guest"));
}

#[test]
fn a_name_that_exists_is_answered_with_status_4_and_no_text() {
    let world = World::new();
    drop(world.classic("guest", 1));
    world.mark_closed("closed");
    for name in ["guest", "GUEST", "closed"] {
        let reply = world.bound(2).peer.one(bc::CreateAccount2 {
            account: name.into(),
            password_hash: VERIFIER,
        });
        let Server::CreateAccount2(reply) = reply else {
            panic!("expected the answer")
        };
        assert_eq!((reply.status, reply.suggestion), (4, None), "{name}");
    }
}

#[test]
fn one_account_is_in_use_by_one_client_of_either_kind() {
    let world = World::new();
    let alice = world.d2r("alice", ALICE);
    assert_eq!(world.bound(1).refused("alice"), IN_USE);
    drop(alice);
    // The same account has the owner's identity on 1.14d too.
    let mut client = world.classic("alice", 1);
    let startup = client.peer.ticket().unwrap();
    let Some(Principal::Classic(classic)) = client.peer.redeems(&startup) else {
        panic!("a 1.14d client")
    };
    assert_eq!(classic.identity_ref, identity_ref_from_user_hash(&ALICE));
    assert_eq!(world.bound(2).refused("Alice"), IN_USE);
    let mut pc = world.peer(EXPORTER);
    let server = pc.connect();
    let replies = pc.try_logon("alice", server).unwrap();
    let [Server::LogonResponse2(reply)] = &replies[..] else {
        panic!("expected the refusal alone")
    };
    assert_eq!(reply.status, bs::logon::CLOSED);
    assert_eq!(
        reply.info.as_ref().map(ToString::to_string).as_deref(),
        Some(IN_USE)
    );
    // Nobody was thrown out for it.
    assert!(!client.peer.session.ended());
    drop(client);
    // A hero in a game holds the account as well.
    world.seat("alice");
    assert_eq!(world.bound(3).refused("alice"), IN_USE);
    world.unseat();
    drop(world.d2r("alice", ALICE));
}

#[test]
fn too_many_logons_are_told_so() {
    let world = World::new();
    let mut client = world.bound(1);
    let mut last = client.logon("nobody");
    for _ in 0..10 {
        if last.0 != bs::logon::NO_ACCOUNT {
            break;
        }
        last = client.logon("nobody");
    }
    assert_eq!(last, (bs::logon::CLOSED, Some(TOO_MANY.into())));
}

#[test]
fn a_realm_that_cannot_ask_its_store_says_so() {
    let world = World::new();
    let mut client = world.bound(1);
    client.peer.register("guest", VERIFIER);
    client.peer.session.identity.as_mut().unwrap().link = Box::leak(Box::new(LinkHandle::None));
    assert_eq!(client.refused("guest"), "Realm temporarily unavailable.");
}

// ---- bans, closed and unbound accounts --------------------------------------

#[test]
fn a_banned_player_is_told_so_and_everybody_else_plays() {
    let world = World::new();
    drop(world.d2r("alice", ALICE));
    drop(world.classic("alice", 1));
    world.rig.link(|l| l.hub.ban(&ALICE));
    assert_eq!(world.bound(1).refused("alice"), "Account banned.");
    drop(world.classic("guest", 2));
}

#[test]
fn a_closed_account_is_told_so_after_no_other_question() {
    let world = World::new();
    drop(world.classic("guest", 1));
    world.mark_closed("guest");
    let mut client = world.bound(1);
    assert_eq!(client.refused("guest"), "Account closed.");
    // Whatever the password is, and for a D2R client too, before any `0xE6`.
    let mut pc = world.peer(EXPORTER);
    let server = pc.connect();
    let replies = pc.try_logon("guest", server).unwrap();
    let [Server::LogonResponse2(reply)] = &replies[..] else {
        panic!("expected the refusal alone")
    };
    assert_eq!(
        reply.info.as_ref().map(ToString::to_string).as_deref(),
        Some("Account closed.")
    );
}

/// What an older gateway makes of the marker after a rollback: no login, and a name that is taken.
#[test]
fn the_marker_of_a_closed_account_is_no_password_for_an_older_gateway() {
    assert_ne!(CLOSED_MARKER.len(), VERIFIER.len());
    let world = World::new();
    world.mark_closed("guest");
    let mut old = Peer::new(world.store);
    old.connect();
    assert_eq!(old.register("guest", VERIFIER), bs::account_create::EXISTS);
}

#[test]
fn closing_an_account_ends_its_sessions_and_its_ticket_and_no_other() {
    let world = World::new();
    let sign_ins: [fn(&World) -> Peer; 2] = [
        |world| world.d2r("alice", ALICE),
        |world| world.classic("alice", 1).peer,
    ];
    let other = world.classic("guest", 2);
    for sign_in in sign_ins {
        let mut alice = sign_in(&world);
        let startup = alice.ticket().unwrap();
        assert!(!alice.session.ended());
        world.close("alice");
        assert!(alice.session.ended());
        assert!(alice.redeems(&startup).is_none(), "the ticket is void");
        assert!(alice.step(bc::Ping { cookie: 1 }).is_err());
    }
    assert!(!other.peer.session.ended());
}

#[test]
fn closing_an_account_ends_its_realm_session() {
    use crate::realm::gateway::{mcp, roster::Profile};
    let world = World::new();
    let mut client = world.classic("guest", 1).peer;
    let startup = client.ticket().unwrap();
    let origin = client.session.origin.clone().unwrap();
    let mut lobby = mcp::Session::quic(Profile::Legacy, true, origin);
    let chat = chat::ChatHub::default();
    let mut ask = |lobby: &mut mcp::Session, request: d2_bnet::mcp_client::McpClient| {
        lobby.handle(
            request,
            &mut client.store,
            &client.tickets,
            &client.games,
            &chat,
        )
    };
    assert!(ask(&mut lobby, startup.into()).is_ok() && !lobby.ended());
    world.close("guest");
    assert!(lobby.ended());
    let create = d2_bnet::mcp_client::CharCreate {
        name: "Late".into(),
        character_class: 1,
        flags: 0x20,
    };
    let late = ask(&mut lobby, create.into());
    assert_eq!(late.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
}

/// Closed after the password was read and before the sign-in is done.
#[test]
fn a_closing_in_the_middle_of_a_sign_in_wins() {
    let world = World::new();
    drop(world.classic("guest", 1));
    let mut client = world.bound(2);
    thread::scope(|scope| {
        // The sign-in stops here, after the store let the password pass.
        let games = world.games.lock().unwrap();
        let signing_in = scope.spawn(move || {
            let answer = client.logon("guest");
            (client, answer)
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while world.tickets.reserve("guest".into()).unwrap().is_some() {
            assert!(Instant::now() < deadline, "the sign-in never came this far");
            thread::sleep(Duration::from_millis(1));
        }
        world.close("guest");
        drop(games);
        let (client, answer) = signing_in.join().unwrap();
        assert_eq!(answer, (bs::logon::CLOSED, Some("Account closed.".into())));
        assert!(matches!(client.peer.session.phase, Phase::Checked(_)));
    });
}

#[test]
fn a_live_unbinding_ends_the_sign_ins_and_the_next_owner_moves_in() {
    let world = World::new();
    let mut alice = world.d2r("alice", ALICE);
    let startup = alice.ticket().unwrap();
    assert!(world.rig.admin(unbind()).unwrap().contains("unbound"));
    assert!(alice.session.ended());
    assert!(alice.redeems(&startup).is_none());
    drop(alice);
    let mut client = world.classic("alice", 1);
    let startup = client.peer.ticket().unwrap();
    let Some(Principal::Classic(classic)) = client.peer.redeems(&startup) else {
        panic!("a 1.14d client")
    };
    assert_eq!(classic.identity_ref, identity_ref_from_classic("alice"));
    drop(client);
    drop(world.d2r("alice", BOB));
}

// ---- class 7 --------------------------------------------------------------------------------------------------------

/// The forms a new connection is answered, the exact body of that answer, and the class 7 its session ends up with.
fn announces(policy: ClassicPolicy, forms: u32) -> (u32, Vec<u8>, bool) {
    let world = World::new();
    let mut peer = world.peer(EXPORTER);
    peer.session = peer.session.with_classic(Some(policy));
    let server = peer.connect();
    let step = peer.step(announce(forms)).unwrap();
    let body = step.replies[0].encode_body().unwrap();
    let DeviceReply::Announced { forms, nonce, .. } = reply(step) else {
        panic!("expected the nonce")
    };
    let mut client = Classic {
        peer,
        server,
        exporter: EXPORTER,
        nonce,
    };
    assert_eq!(client.bind(&key(1)), DeviceReply::Bound);
    assert_eq!(
        client.peer.register("guest", VERIFIER),
        bs::account_create::OK
    );
    assert_eq!(client.logon("guest"), (bs::logon::OK, None));
    let startup = client.peer.ticket().unwrap();
    let Some(Principal::Classic(classic)) = client.peer.redeems(&startup) else {
        panic!("a 1.14d client")
    };
    (forms, body, classic.class7)
}

#[test]
fn class7_is_echoed_only_when_asked() {
    let policy = ClassicPolicy::default();
    let both = FORM_SEAT_TICKETS_V2 | FORM_CLASS7;
    for (asked, echoed) in [(both, both), (u32::MAX, both), (!FORM_CLASS7, 1)] {
        let (forms, _, class7) = announces(policy, asked);
        assert_eq!((forms, class7), (echoed, echoed == both), "{asked:#x}");
    }
    // Class 7 is nothing without the tickets it goes with.
    let world = World::new();
    let mut peer = world.peer(EXPORTER);
    peer.connect();
    let step = peer.step(announce(FORM_CLASS7)).unwrap();
    assert_eq!(reason(&reply(step)), Refusal::Disabled);
}

#[test]
fn class7_is_not_echoed_with_edition3_off() {
    let policy = ClassicPolicy {
        edition3: false,
        ..ClassicPolicy::default()
    };
    let (forms, _, class7) = announces(policy, FORM_SEAT_TICKETS_V2 | FORM_CLASS7);
    assert_eq!((forms, class7), (FORM_SEAT_TICKETS_V2, false));
}

#[test]
fn an_old_client_gets_the_old_answer() {
    let policy = ClassicPolicy::default();
    let (_, body, class7) = announces(policy, FORM_SEAT_TICKETS_V2);
    // Version, kind, forms 1, the channels, then the 32 bytes of the nonce.
    let head = [&[1, 0x80, 1, 0, 0, 0][..], &policy.channels.to_le_bytes()].concat();
    assert_eq!(body[..head.len()], head[..]);
    assert_eq!(body.len(), head.len() + 32);
    assert!(!class7);
}

// ---- the lobby --------------------------------------------------------------

/// `0x1C` as `BnSend.cpp` writes it after a game was made: five numbers, the name, the password and an empty text.
fn advert() -> Client {
    let body = [&[0; 20][..], b"Arena\0", b"\0", b"\0"].concat();
    let advert = Client::decode(0x1C, &body).unwrap();
    assert!(matches!(&advert, Client::StartAdvEx3(sent) if sent.game_name == "Arena"));
    advert
}

fn profile_request(keys: usize) -> bc::ReadUserData {
    bc::ReadUserData {
        request_id: 1,
        accounts: vec!["alice".into()],
        keys: vec!["profile\\sex".into(); keys],
    }
}

fn lobby_messages() -> [Client; 4] {
    [
        advert(),
        bc::CheckAd::default().into(),
        profile_request(3).into(),
        bc::WriteUserData::default().into(),
    ]
}

#[test]
fn the_lobby_of_a_1_14d_client_stays_open_after_it_made_a_game() {
    let world = World::new();
    let mut peer = world.classic("alice", 1).peer;
    let reply = peer.one(advert());
    assert_eq!(reply, bs::StartAdvEx3 { status: 0 }.into());
    assert_eq!(reply.encode_body().unwrap(), [0; 4]);
    assert!(peer.send(bc::CheckAd::default()).unwrap().is_empty());
    assert!(peer.send(bc::WriteUserData::default()).unwrap().is_empty());
    let Server::ReadUserData(profile) = peer.one(profile_request(3)) else {
        panic!("expected the profile")
    };
    assert_eq!(
        (profile.num_accounts, profile.num_keys, profile.request_id),
        (1, 3, 1)
    );
    assert_eq!(profile.values, [""; 3]);
    // The answer never grows with the product of two counts.
    assert!(peer.send(profile_request(65)).is_err());
    assert!(matches!(peer.one(bc::Ping { cookie: 5 }), Server::Ping(_)));
    assert!(matches!(
        peer.one(bc::EnterChat::default()),
        Server::EnterChat(_)
    ));
    let startup = peer.ticket().expect("a ticket for the realm");
    assert!(peer.redeems(&startup).is_some());
}

#[test]
fn only_a_signed_in_1_14d_client_gets_an_answer_to_its_lobby_messages() {
    let world = World::new();
    for (host, message) in lobby_messages().into_iter().enumerate() {
        // The switch is off, or on and a D2R client signed in.
        let ip = IpAddr::from([203, 0, 113, host as u8]);
        let mut off = world.peer_without_the_switch(EXPORTER, ip);
        let nonce = off.awaiting("alice");
        off.prove(&nonce, EXPORTER, ALICE).unwrap();
        assert!(off.step(message.clone()).is_err(), "{message:?}");
        drop(off);
        let mut on = world.d2r("alice", ALICE);
        assert!(on.step(message.clone()).is_err(), "{message:?}");

        // Bound, but not signed in.
        assert!(world.bound(1).peer.step(message).is_err());
    }
}
