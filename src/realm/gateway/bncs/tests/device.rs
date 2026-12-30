// SPDX-License-Identifier: AGPL-3.0-or-later

//! `0xE8`: device sign-ins, link codes, revocation and the owner's takeover (PRINCIPAL.md sections 5, 8 and 9).

use std::{
    net::IpAddr,
    sync::{
        Barrier,
        atomic::{AtomicU8, Ordering as Atomic},
        mpsc,
    },
    thread,
    time::Duration,
};

use d2_bnet::{
    device_auth::{
        DeviceRefusal as Refusal, DeviceReply, DeviceRequest, InviteCode, LinkCode, SignedInAs,
        TypedCode,
    },
    mcp_client::Startup,
};
use d2_tickets::{DeviceKey, ProofBinding};
use d2_transport::ConnId;

use super::{
    identity::{ALICE, BOB, EXPORTER, code},
    *,
};
use crate::{
    native::{
        LinkHandle,
        link_pg::{
            model::{Lease, LeaseState, Ts},
            tx::classic::{INVITED_MARKER, InviteCreated, InviteSpec, invite_code_hash},
        },
    },
    realm::RealmIdentity,
};
use fake::{FakeVm, memory_link};

mod unbind;

/// One realm with the switch on. Its connections share accounts, games, codes and limits.
struct World {
    _service: Box<dyn std::any::Any>,
    _link: Box<dyn std::any::Any>,
    store: SocketAddr,
    link: &'static LinkHandle,
    verifier: &'static IdentityVerifier,
    classic: &'static ClassicRealm,
    limits: Arc<Limits>,
    tickets: Arc<Tickets>,
    games: Arc<Mutex<games::Games>>,
    next_ip: AtomicU8,
}

impl World {
    fn new() -> Self {
        let (link, dir) = memory_link();
        let classic = ClassicRealm::new(ClassicPolicy::default());
        Self::over(
            Box::leak(Box::new(link)),
            Box::leak(Box::new(classic)),
            Box::new(dir),
        )
    }

    fn over(
        link: &'static LinkHandle,
        classic: &'static ClassicRealm,
        keep: Box<dyn std::any::Any>,
    ) -> Self {
        let service = crate::native::test_service();
        let store = service.address();
        Self {
            _service: Box::new(service),
            _link: keep,
            store,
            link,
            verifier: Box::leak(Box::new(IdentityVerifier::with_backend(FakeVm))),
            classic,
            limits: Arc::default(),
            tickets: Arc::new(Tickets::default().requiring_identity(true)),
            games: Arc::new(Mutex::new(games::Games::new(store, 4000))),
            next_ip: AtomicU8::new(1),
        }
    }

    /// A new QUIC connection from an address of its own.
    fn peer(&self, exporter: [u8; 32]) -> Peer {
        let host = self.next_ip.fetch_add(1, Atomic::Relaxed);
        let mut peer = self.peer_from(exporter, IpAddr::from([198, 51, 100, host]));
        peer.session = peer.session.with_classic(self.classic);
        peer
    }

    /// The same without the switch.
    fn peer_from(&self, exporter: [u8; 32], ip: IpAddr) -> Peer {
        Peer {
            session: Session::quic(Origin {
                conn: ConnId::next(),
                peer: ip,
                peer_port: 0,
                limits: self.limits.clone(),
            })
            .requiring_identity(IdentityGate {
                exporter: Some(exporter),
                verifier: self.verifier,
                link: self.link,
            }),
            store: Store::new(self.store),
            tickets: self.tickets.clone(),
            games: self.games.clone(),
        }
    }

    fn invite(&self, code: u8, for_account: Option<&str>) -> InviteCode {
        let spec = InviteSpec {
            code_hash: invite_code_hash(&[code; 10]),
            issuer: "operator".into(),
            note: None,
            ttl: Duration::from_secs(3600),
            for_account: for_account.map(Into::into),
        };
        let created = self.link.with(|link| link.invite_create(&spec)).unwrap();
        assert!(matches!(created, InviteCreated::Created(_)));
        TypedCode([code; 10])
    }

    /// Alice's PC, signed in with her password and `0xE6`.
    fn alice(&self) -> Peer {
        let mut pc = self.peer(EXPORTER);
        let nonce = pc.awaiting("alice");
        let step = pc.prove(&nonce, EXPORTER, ALICE).unwrap();
        assert_eq!(code(&step), RealmIdentityResult::Ok);
        pc
    }

    /// A phone that Alice linked and that is signed in; her PC has left.
    fn linked_phone(&self, key: &DeviceKey) -> Phone {
        let mut pc = self.alice();
        let link_code = pc.link_start();
        drop(pc);
        let mut phone = self.phone([0x71; 32]);
        assert_eq!(
            phone.claim(link_code, key),
            signed_in(SignedInAs::Owner, "alice")
        );
        phone
    }

    fn phone(&self, exporter: [u8; 32]) -> Phone {
        let mut peer = self.peer(exporter);
        peer.connect();
        let nonce = peer.announce();
        Phone {
            peer,
            exporter,
            nonce,
        }
    }

    fn seat(&self, account: &str) {
        self.games.lock().unwrap().seated.push(RealmIdentity {
            account: account.into(),
            character: "Hero".into(),
        });
    }

    /// A seat that only the store knows, as after a restart of the gateway. It expires `left` microseconds from now.
    fn stored_seat(&self, account: &str, device: Option<&DeviceKey>, left: i64) {
        let row = |now: Ts| Lease {
            lease_id: 1,
            account_key: account.into(),
            character_key: "hero".into(),
            character_name: "Hero".into(),
            stash_scope: format!("{account}:hcl"),
            requires_stash: true,
            owner_node: "node-a".into(),
            lease_epoch: 1,
            link_epoch: 1,
            game_uid: 1,
            offer_conn: Some(1),
            ticket_nonce_hash: vec![1; 32],
            identity_ref: vec![1; 16],
            attempt_id: None,
            taken_user_hash: None,
            state: LeaseState::Active,
            attached_mgen: None,
            final_group_id: None,
            last_save_seq: 0,
            taken_at: Some(now),
            unlisted_beats: 0,
            expires_at: Ts(now.0 + left),
            created_at: now,
            ended_at: None,
            end_reason: None,
            classic: device.is_some(),
            device_key: device.map(|key| key.public().to_vec()),
            seat_end_at: None,
            seat_end_reason: None,
        };
        let put = self.link.with(|link| {
            let now = link.hub.auth_now().unwrap();
            link.read(|s| s.put_lease(&row(now)))
        });
        put.unwrap();
    }

    fn unseat(&self) {
        self.games.lock().unwrap().seated.clear();
    }
}

fn signed_in(principal: SignedInAs, account: &str) -> DeviceReply {
    DeviceReply::SignedIn {
        principal,
        account: account.into(),
    }
}

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn redeem(code: InviteCode, account: &str, key: &DeviceKey) -> DeviceRequest {
    DeviceRequest::Redeem {
        code,
        account: account.into(),
        device_key: key.public(),
        label: "Pocket".into(),
        signature: [0; 64],
    }
}

fn login(key: &DeviceKey) -> DeviceRequest {
    DeviceRequest::Login {
        device_key: key.public(),
        signature: [0; 64],
    }
}

fn announce(forms: u32) -> DeviceRequest {
    DeviceRequest::Announce {
        forms,
        mod_channels: u32::MAX,
    }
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
    fn device(&mut self, request: DeviceRequest) -> DeviceReply {
        let step = self.step(request).unwrap();
        assert!(!step.close);
        reply(step)
    }

    fn announce(&mut self) -> [u8; 32] {
        let DeviceReply::Announced { forms: 1, nonce } = self.device(announce(u32::MAX)) else {
            panic!("expected the nonce")
        };
        nonce
    }

    fn link_start(&mut self) -> LinkCode {
        let DeviceReply::LinkCode { code, seconds_left } = self.device(DeviceRequest::LinkStart)
        else {
            panic!("expected a code")
        };
        assert_eq!(seconds_left, 600);
        code
    }

    fn server_token(&self) -> u32 {
        match &self.session.phase {
            Phase::SignedIn { tokens, .. } | Phase::Managing { tokens, .. } => tokens.server,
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

fn enrolment() -> bc::EnrollCommunityNode {
    bc::EnrollCommunityNode {
        node_fp: [1; 32],
        region: "us-east".into(),
        label: "Node".into(),
        max_seats: 8,
        mod_manifest_sha256: [0; 32],
    }
}

/// An announced connection that keeps the nonces like a client.
struct Phone {
    peer: Peer,
    exporter: [u8; 32],
    nonce: [u8; 32],
}

impl Phone {
    fn sign(&self, request: DeviceRequest, key: &DeviceKey) -> DeviceRequest {
        let binding = ProofBinding {
            exporter: self.exporter,
            nonce: self.nonce,
        };
        request
            .signed(|part| key.sign_login(&binding, part))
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

    fn ask(&mut self, request: DeviceRequest, key: &DeviceKey) -> DeviceReply {
        let signed = self.sign(request, key);
        self.send(signed)
    }

    fn claim(&mut self, code: LinkCode, key: &DeviceKey) -> DeviceReply {
        let request = DeviceRequest::LinkClaim {
            code,
            device_key: key.public(),
            label: "Pocket".into(),
            signature: [0; 64],
        };
        self.ask(request, key)
    }
}

fn every_request() -> Vec<DeviceRequest> {
    let key = key(1);
    vec![
        announce(1),
        redeem(TypedCode([1; 10]), "guest", &key),
        login(&key),
        DeviceRequest::LinkClaim {
            code: TypedCode([1; 5]),
            device_key: key.public(),
            label: String::new(),
            signature: [0; 64],
        },
        DeviceRequest::LinkStart,
        DeviceRequest::ListDevices,
        DeviceRequest::RevokeDevice { device: [1; 8] },
    ]
}

#[test]
fn without_the_switch_every_device_message_is_an_unknown_message() {
    let world = World::new();
    let unknown = || Client::Other {
        id: 0xE8,
        body: vec![1, 0],
    };
    let mut host = 0;
    let mut peer = || {
        host += 1;
        world.peer_from(EXPORTER, IpAddr::from([203, 0, 113, host]))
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
    // Nothing of this was written down either.
    let proof = world
        .link
        .with(|link| link.read(|s| s.owner_proof("alice")));
    assert!(proof.unwrap().is_none());
}

#[test]
fn an_announcement_comes_once_after_the_check_and_before_any_login() {
    let world = World::new();
    assert!(world.peer(EXPORTER).step(announce(1)).is_err(), "too early");

    let mut twice = world.phone(EXPORTER);
    assert!(twice.peer.step(announce(1)).is_err());

    let mut late = world.peer(EXPORTER);
    let server = late.connect();
    assert_eq!(
        late.logon("nobody", server, &VERIFIER),
        bs::logon::NO_ACCOUNT
    );
    assert!(late.step(announce(1)).is_err());

    let mut stranger = world.peer(EXPORTER);
    stranger.connect();
    let step = stranger.step(announce(!1)).unwrap();
    assert!(step.close);
    assert_eq!(
        reply(step),
        DeviceReply::Refused {
            reason: Refusal::Disabled,
            next_nonce: None
        }
    );
    assert!(stranger.step(bc::KeepAlive {}).is_err());

    // Without a TLS exporter nothing can be signed.
    let mut tcp = world.peer(EXPORTER);
    tcp.session.identity.as_mut().unwrap().exporter = None;
    tcp.connect();
    let step = tcp.step(announce(1)).unwrap();
    assert!(step.close);
    assert_eq!(reason(&reply(step)), Refusal::Disabled);

    // Nothing signed goes before the announcement.
    for request in every_request().into_iter().skip(1) {
        let mut peer = world.peer(EXPORTER);
        peer.connect();
        assert!(peer.step(request).is_err());
    }
}

#[test]
fn an_invite_makes_one_account_and_its_key_is_the_login() {
    let world = World::new();
    let invite = world.invite(7, None);
    let mut phone = world.phone([1; 32]);
    let first = phone.ask(redeem(invite, "Guest", &key(1)), &key(1));
    assert_eq!(first, signed_in(SignedInAs::InvitedClassic, "guest"));
    let startup = phone.peer.ticket().unwrap();
    let Some(Principal::Device(session)) = phone.peer.redeems(&startup) else {
        panic!("the lobby knows the device")
    };
    assert_eq!(session.holder.account_key, "guest");
    assert_eq!(session.channels, d2_tickets::SEAT_CHANNELS_KNOWN);
    // An invited player can't manage anything.
    for request in every_request().into_iter().skip(4) {
        assert_eq!(reason(&phone.peer.device(request)), Refusal::NotAllowed);
    }
    drop(phone);

    let mut second = world.phone([2; 32]);
    let refused = second.ask(redeem(invite, "other", &key(2)), &key(2));
    assert_eq!(reason(&refused), Refusal::BadCode);
    let unknown = second.ask(login(&key(2)), &key(2));
    assert_eq!(reason(&unknown), Refusal::UnknownDevice);
    let back = second.ask(login(&key(1)), &key(1));
    assert_eq!(back, signed_in(SignedInAs::InvitedClassic, "guest"));
    // While it is signed in, a second sign-in waits.
    let mut third = world.phone([3; 32]);
    let busy = third.ask(login(&key(1)), &key(1));
    assert_eq!(reason(&busy), Refusal::AccountInUse);
}

#[test]
fn a_refused_invite_is_not_used_up_and_the_next_nonce_allows_another_name() {
    let world = World::new();
    let mut phone = world.phone([1; 32]);
    let first = world.invite(7, None);
    phone.ask(redeem(first, "guest", &key(1)), &key(1));
    let invite = world.invite(8, None);
    let mut other = world.phone([2; 32]);
    let taken = other.ask(redeem(invite, "GUEST", &key(2)), &key(2));
    assert_eq!(reason(&taken), Refusal::AccountNameTaken);
    let used_key = other.ask(redeem(invite, "guest2", &key(1)), &key(1));
    assert_eq!(reason(&used_key), Refusal::NotAllowed);
    let bad_name = other.ask(redeem(invite, "g:uest", &key(2)), &key(2));
    assert_eq!(reason(&bad_name), Refusal::InvalidName);
    let good = other.ask(redeem(invite, "guest2", &key(2)), &key(2));
    assert_eq!(good, signed_in(SignedInAs::InvitedClassic, "guest2"));
}

#[test]
fn a_signature_counts_once_for_one_connection_and_exactly_what_it_covers() {
    let world = World::new();
    let invite = world.invite(7, None);
    let mut phone = world.phone([1; 32]);
    let signed = phone.sign(redeem(invite, "guest", &key(1)), &key(1));

    // Relayed to another connection.
    let mut thief = world.phone([2; 32]);
    assert_eq!(reason(&thief.send(signed.clone())), Refusal::BadProof);
    // Another account name under the same signature.
    let mut forged = signed.clone();
    if let DeviceRequest::Redeem { account, .. } = &mut forged {
        *account = "thief".into();
    }
    assert_eq!(reason(&phone.send(forged)), Refusal::BadProof);
    // The nonce went with that attempt, so the good request is a replay now.
    assert_eq!(reason(&phone.send(signed)), Refusal::BadProof);
    // Signed by another key than the one it names.
    let other_key = phone.ask(redeem(invite, "guest", &key(1)), &key(2));
    assert_eq!(reason(&other_key), Refusal::BadProof);
    // A bad proof says nothing about the code.
    let nonsense = phone.sign(redeem(TypedCode([9; 10]), "guest", &key(1)), &key(2));
    assert_eq!(reason(&phone.send(nonsense)), Refusal::BadProof);

    let mut fresh = world.phone([3; 32]);
    let good = fresh.sign(redeem(invite, "guest", &key(1)), &key(1));
    assert_eq!(
        fresh.send(good),
        signed_in(SignedInAs::InvitedClassic, "guest")
    );
}

#[test]
fn guessing_codes_ends_the_connection_and_then_the_address() {
    let world = World::new();
    let ip = IpAddr::from([192, 0, 2, 1]);
    let phone = |exporter| {
        let mut peer = world.peer_from(exporter, ip);
        peer.session = peer.session.with_classic(world.classic);
        peer.connect();
        let nonce = peer.announce();
        Phone {
            peer,
            exporter,
            nonce,
        }
    };
    let mut answers = Vec::new();
    for connection in 1..=3u8 {
        let mut phone = phone([connection; 32]);
        for guess in 0.. {
            let code = TypedCode([guess; 10]);
            let answer =
                reason(&phone.ask(redeem(code, "guest", &key(guess + 1)), &key(guess + 1)));
            answers.push(answer);
            if answer == Refusal::RateLimited {
                assert!(phone.peer.step(bc::KeepAlive {}).is_err(), "closed");
                break;
            }
            assert_eq!(answer, Refusal::BadCode);
        }
    }
    let tries = answers.iter().filter(|a| **a == Refusal::BadCode).count();
    // Two connections with 5 each would be 10; the refused ones count for the address as well.
    assert!((5..10).contains(&tries), "{answers:?}");
    assert_eq!(answers.last(), Some(&Refusal::RateLimited));
}

#[test]
fn a_bad_signature_never_counts_against_the_key_it_names() {
    let world = World::new();
    let invite = world.invite(7, None);
    drop({
        let mut phone = world.phone([1; 32]);
        phone.ask(redeem(invite, "guest", &key(1)), &key(1));
        phone
    });
    // Strangers know the public key. They can't lock its holder out.
    for connection in 0..6u8 {
        let mut stranger = world.phone([0x40 + connection; 32]);
        for _ in 0..4 {
            let refused = stranger.ask(login(&key(1)), &key(2));
            assert_eq!(reason(&refused), Refusal::BadProof);
        }
    }
    let mut phone = world.phone([2; 32]);
    let back = phone.ask(login(&key(1)), &key(1));
    assert_eq!(back, signed_in(SignedInAs::InvitedClassic, "guest"));
}

#[test]
fn one_key_signs_in_only_so_often_wherever_it_comes_from() {
    let world = World::new();
    drop(world.linked_phone(&key(1)));
    let answers: Vec<_> = (0..14u8)
        .map(|n| world.phone([n; 32]).ask(login(&key(1)), &key(1)))
        .collect();
    let welcome = signed_in(SignedInAs::Owner, "alice");
    let good = answers.iter().filter(|a| **a == welcome).count();
    // Its LinkClaim was the first of the ten.
    assert!((9..12).contains(&good), "{answers:?}");
    assert_eq!(reason(answers.last().unwrap()), Refusal::RateLimited);
}

#[test]
fn between_the_password_and_the_proof_no_device_message_is_taken() {
    for request in every_request() {
        let world = World::new();
        let mut waiting = world.peer(EXPORTER);
        waiting.awaiting("alice");
        assert!(waiting.step(request).is_err());
    }
}

#[test]
fn a_link_code_links_one_device_while_the_owner_stays_signed_in() {
    let world = World::new();
    let mut pc = world.alice();
    let old = pc.link_start();
    let link_code = pc.link_start();
    let mut phone = world.phone([0x71; 32]);
    assert_eq!(reason(&phone.claim(old, &key(1))), Refusal::BadCode);
    // It is linked now, only the sign-in waits for the PC.
    let linked = phone.claim(link_code, &key(1));
    assert_eq!(reason(&linked), Refusal::AccountInUse);
    let mut second = world.phone([0x72; 32]);
    assert_eq!(reason(&second.claim(link_code, &key(2))), Refusal::BadCode);

    let DeviceReply::Devices { devices } = pc.device(DeviceRequest::ListDevices) else {
        panic!("expected the list")
    };
    let [device] = &devices[..] else {
        panic!("one device")
    };
    assert_eq!(device.device, d2_tickets::device_ref(&key(1).public()));
    assert_eq!(device.label, "Pocket");
    assert_eq!(device.linked_at, 1_700_000_000);

    drop(pc);
    let back = phone.ask(login(&key(1)), &key(1));
    assert_eq!(back, signed_in(SignedInAs::Owner, "alice"));
    // The linked phone is no owner: it links and revokes nothing.
    for request in every_request().into_iter().skip(4) {
        assert_eq!(reason(&phone.peer.device(request)), Refusal::NotAllowed);
    }
    let Phase::SignedIn { principal, .. } = &phone.peer.session.phase else {
        panic!("signed in")
    };
    assert!(principal.classic() && principal.host().is_none());
}

#[test]
fn a_refused_claim_gives_the_link_code_back() {
    let world = World::new();
    let invite = world.invite(7, None);
    drop({
        let mut phone = world.phone([1; 32]);
        phone.ask(redeem(invite, "guest", &key(1)), &key(1));
        phone
    });
    let mut pc = world.alice();
    let link_code = pc.link_start();
    let mut phone = world.phone([0x71; 32]);
    assert_eq!(
        reason(&phone.claim(link_code, &key(1))),
        Refusal::NotAllowed,
        "a key belongs to one account"
    );
    assert_eq!(
        reason(&phone.claim(link_code, &key(2))),
        Refusal::AccountInUse
    );
}

#[test]
fn a_link_code_does_not_outlive_the_binding_it_was_made_under() {
    let world = World::new();
    let mut pc = world.alice();
    let link_code = pc.link_start();
    drop(pc);
    world.link.with(|link| link.unbind("alice")).unwrap();
    // The operator gave the account to somebody else.
    let mut next = world.peer([9; 32]);
    let nonce = next.awaiting("alice");
    let step = next.prove(&nonce, [9; 32], BOB).unwrap();
    assert_eq!(code(&step), RealmIdentityResult::Ok);
    let mut phone = world.phone([0x71; 32]);
    assert_eq!(reason(&phone.claim(link_code, &key(1))), Refusal::BadCode);
}

#[test]
fn of_two_claims_of_one_code_at_once_one_links() {
    let world = World::new();
    let mut pc = world.alice();
    let link_code = pc.link_start();
    let barrier = Barrier::new(2);
    let answers: Vec<Refusal> = thread::scope(|scope| {
        let claims: Vec<_> = [1u8, 2]
            .map(|seed| {
                let mut phone = world.phone([0x70 + seed; 32]);
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    reason(&phone.claim(link_code, &key(seed)))
                })
            })
            .into_iter()
            .collect();
        claims.into_iter().map(|t| t.join().unwrap()).collect()
    });
    for expected in [Refusal::AccountInUse, Refusal::BadCode] {
        assert_eq!(answers.iter().filter(|a| **a == expected).count(), 1);
    }
}

#[test]
fn codes_expire_and_are_forgotten_and_never_come_back() {
    let codes = super::super::device::LinkCodes::default();
    let start = Instant::now();
    let (first, second) = (TypedCode([1; 5]), TypedCode([2; 5]));
    let alice = || Some(("alice".to_owned(), ALICE));
    assert!(codes.show("alice", ALICE, first, start));
    assert!(
        !codes.show("bobby", BOB, first, start),
        "one code, one account"
    );
    let end = start + Duration::from_secs(600);
    let last = end - Duration::from_millis(1);
    assert_eq!(codes.take(&first, end), None);
    assert_eq!(codes.take(&first, last), alice());
    assert_eq!(codes.take(&first, last), None, "being decided");
    codes.decide("alice", &first, false);
    assert_eq!(codes.take(&first, last), alice());
    // A new code or another binding came in the meantime: the refusal brings nothing back.
    assert!(codes.show("alice", ALICE, second, last));
    codes.decide("alice", &first, false);
    assert_eq!(codes.take(&first, last), None);
    assert_eq!(codes.take(&second, last), alice());
    codes.decide("alice", &first, false);
    assert_eq!(codes.take(&second, last), None, "still being decided");
    codes.forget("alice");
    codes.decide("alice", &second, false);
    assert_eq!(codes.take(&second, last), None);
}

#[test]
fn an_announced_owner_is_a_1_14d_player_and_hosts_nothing() {
    let world = World::new();
    let mut pc = classic_owner(&world);
    let startup = pc.ticket().unwrap();
    assert!(matches!(
        pc.redeems(&startup),
        Some(Principal::ClassicOwner { .. })
    ));
    let Server::EnrollCommunityNode(bs::EnrollCommunityNode::Err { code, .. }) =
        pc.one(enrolment())
    else {
        panic!("expected a refusal")
    };
    assert_eq!(code, bs::EnrollCommunityNodeError::IdentityRequired);
    // The owner's own files are a proof on this connection, so this player may link a phone.
    pc.link_start();
}

#[test]
fn the_marker_of_an_invited_account_is_no_password() {
    let world = World::new();
    let mut store = Store::new(world.store);
    store
        .command(
            &[b"SET", b"realmd:gateway:account:guest", INVITED_MARKER],
            crate::realm::store::read_ok,
        )
        .unwrap();
    let mut peer = world.peer(EXPORTER);
    let server = peer.connect();
    assert_eq!(peer.register("Guest", VERIFIER), bs::account_create::EXISTS);
    let mut padded = [0; 20];
    padded[..INVITED_MARKER.len()].copy_from_slice(INVITED_MARKER);
    for verifier in [VERIFIER, padded] {
        assert_eq!(
            peer.logon("guest", server, &verifier),
            bs::logon::WRONG_PASSWORD
        );
    }
}

#[test]
fn the_owner_takes_the_account_over_from_an_idle_phone() {
    let world = World::new();
    let mut phone = world.linked_phone(&key(1));
    let startup = phone.peer.ticket().unwrap();
    // A wrong password changes nothing for the phone.
    let mut stranger = world.peer([9; 32]);
    let server = stranger.connect();
    assert_eq!(
        stranger.logon("alice", server, &[1; 20]),
        bs::logon::WRONG_PASSWORD
    );
    // Neither does a password without the proof, nor a proof of somebody else.
    let mut half = world.peer([9; 32]);
    let nonce = half.awaiting("alice");
    assert!(!phone.peer.session.ended());
    let step = half.prove(&nonce, [9; 32], BOB).unwrap();
    assert_eq!(code(&step), RealmIdentityResult::BoundToAnotherIdentity);
    assert!(!phone.peer.session.ended());

    let mut pc = world.alice();
    assert!(phone.peer.session.ended());
    assert!(phone.peer.redeems(&startup).is_none(), "its ticket is void");
    assert!(phone.peer.step(bc::KeepAlive {}).is_err());
    assert!(pc.ticket().is_some());
}

#[test]
fn while_the_phone_plays_its_owner_can_only_manage_it() {
    let world = World::new();
    let phone = world.linked_phone(&key(1));
    world.seat("alice");
    let mut pc = world.alice();
    assert!(matches!(pc.session.phase, Phase::Managing { .. }));
    assert!(!phone.peer.session.ended(), "the phone plays on");
    assert_eq!(pc.pending(), 0);

    assert!(pc.send(bc::KeepAlive {}).unwrap().is_empty());
    assert!(matches!(pc.one(bc::Ping { cookie: 3 }), Server::Ping(_)));
    assert_eq!(
        reason(&pc.device(DeviceRequest::LinkStart)),
        Refusal::AccountInUse
    );
    for chat in [
        Client::from(bc::EnterChat::default()),
        bc::JoinChannel::default().into(),
        bc::ChatCommand::default().into(),
        bc::FriendsList::default().into(),
    ] {
        assert!(pc.send(chat).unwrap().is_empty());
    }
    assert!(matches!(
        pc.one(enrolment()),
        Server::EnrollCommunityNode(bs::EnrollCommunityNode::Err { .. })
    ));
    assert!(pc.ticket().is_none(), "still in the game");
    assert!(!phone.peer.session.ended());

    // The phone left its game by itself: the next realm logon wins, and the phone's session ends before it.
    world.unseat();
    assert!(pc.ticket().is_some());
    assert!(phone.peer.session.ended());
    assert!(matches!(pc.session.phase, Phase::SignedIn { .. }));
}

#[test]
fn a_seat_from_before_a_restart_still_holds_the_account() {
    let world = World::new();
    drop(world.linked_phone(&key(1)));
    // The games of the new process know nothing of it.
    world.stored_seat("alice", Some(&key(1)), 60_000_000);
    let mut phone = world.phone([0x72; 32]);
    let refused = phone.ask(login(&key(1)), &key(1));
    assert_eq!(reason(&refused), Refusal::AccountInUse);
    let mut pc = world.alice();
    assert!(matches!(pc.session.phase, Phase::Managing { .. }));
    assert!(pc.ticket().is_none());
    // One that ran out holds nothing, also before the sweep has seen it.
    world.stored_seat("alice", Some(&key(1)), 0);
    assert!(pc.ticket().is_some());
    drop(pc);
    let back = phone.ask(login(&key(1)), &key(1));
    assert_eq!(back, signed_in(SignedInAs::Owner, "alice"));
}

#[test]
fn a_d2r_seat_from_before_a_restart_keeps_its_owner_out_no_more_than_today() {
    let world = World::new();
    drop(world.linked_phone(&key(1)));
    world.stored_seat("alice", None, 60_000_000);
    let mut pc = world.alice();
    assert!(matches!(pc.session.phase, Phase::SignedIn { .. }));
    assert!(pc.ticket().is_some());
}

#[test]
fn of_two_managing_owners_one_wins() {
    let world = World::new();
    let _phone = world.linked_phone(&key(1));
    world.seat("alice");
    let owners = [world.alice(), world.alice()];
    world.unseat();
    let barrier = Barrier::new(2);
    let tickets = thread::scope(|scope| {
        owners
            .map(|mut pc| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let won = pc.ticket().is_some();
                    // Both stay connected until both have tried.
                    barrier.wait();
                    won
                })
            })
            .map(|t| t.join().unwrap())
    });
    assert_eq!(tickets.iter().filter(|won| **won).count(), 1);
}

#[test]
fn an_owner_session_is_not_taken_over() {
    let world = World::new();
    let _pc = world.alice();
    let mut second = world.peer([9; 32]);
    let server = second.connect();
    assert_eq!(
        second.logon("alice", server, &VERIFIER),
        bs::logon::CLOSED,
        "today's answer"
    );
}

#[test]
fn a_revocation_ends_the_session_its_ticket_and_the_key() {
    let world = World::new();
    let mut phone = world.linked_phone(&key(1));
    let startup = phone.peer.ticket().unwrap();
    world.seat("alice");
    let mut pc = world.alice();
    let device = d2_tickets::device_ref(&key(1).public());
    let unknown = pc.device(DeviceRequest::RevokeDevice { device: [9; 8] });
    assert_eq!(reason(&unknown), Refusal::UnknownDevice);
    assert!(!phone.peer.session.ended());
    let revoked = pc.device(DeviceRequest::RevokeDevice { device });
    assert_eq!(revoked, DeviceReply::DeviceRevoked { device });
    assert!(phone.peer.session.ended());
    assert!(phone.peer.redeems(&startup).is_none());
    assert!(phone.peer.step(bc::QueryRealms2::default()).is_err());
    let DeviceReply::Devices { devices } = pc.device(DeviceRequest::ListDevices) else {
        panic!("expected the list")
    };
    assert!(devices.is_empty());

    world.unseat();
    drop((pc, phone));
    let mut again = world.phone([0x73; 32]);
    let refused = again.ask(login(&key(1)), &key(1));
    assert_eq!(reason(&refused), Refusal::UnknownDevice);
}

#[test]
fn a_revocation_in_the_middle_of_a_sign_in_wins() {
    let world = World::new();
    drop(world.linked_phone(&key(1)));
    let mut phone = world.phone([0x72; 32]);
    let device = || {
        let devices = world.link.with(|link| link.devices("alice")).unwrap();
        devices.into_iter().next().unwrap()
    };
    let mut unused = device();
    unused.last_used_at = Ts(0);
    let put = world
        .link
        .with(|link| link.read(|s| s.update_device(&unused)));
    put.unwrap();
    thread::scope(|scope| {
        // The sign-in stops here after the store said yes.
        let games = world.games.lock().unwrap();
        let answer = scope.spawn(move || {
            let answer = phone.ask(login(&key(1)), &key(1));
            (
                answer,
                matches!(phone.peer.session.phase, Phase::SignedIn { .. }),
            )
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while device().last_used_at == Ts(0) {
            assert!(std::time::Instant::now() < deadline, "no sign-in");
            thread::sleep(Duration::from_millis(1));
        }
        let ended = world
            .link
            .with(|link| link.device_revoke("alice", &unused.device_ref));
        world.classic.enforce(&ended.unwrap().unwrap());
        drop(games);
        let (answer, inside) = answer.join().unwrap();
        assert_eq!(reason(&answer), Refusal::UnknownDevice);
        assert!(!inside);
    });
    assert!(matches!(
        world.alice().session.phase,
        Phase::SignedIn { .. }
    ));
}

#[test]
fn a_revocation_waits_for_the_change_under_way() {
    let world = World::new();
    let phone = world.linked_phone(&key(1));
    world.seat("alice");
    let mut pc = world.alice();
    let Phase::SignedIn { principal, .. } = &phone.peer.session.phase else {
        panic!("signed in")
    };
    let gate = principal.gate().unwrap().clone();
    let change = gate.enter().unwrap();
    let (done, answered) = mpsc::channel();
    thread::scope(|scope| {
        scope.spawn(move || {
            let device = d2_tickets::device_ref(&key(1).public());
            done.send(pc.device(DeviceRequest::RevokeDevice { device }))
                .unwrap();
        });
        let early = answered.recv_timeout(Duration::from_millis(200));
        assert!(early.is_err(), "answered during a change");
        assert!(gate.enter().is_none(), "nothing new starts meanwhile");
        drop(change);
        let answer = answered.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(matches!(answer, DeviceReply::DeviceRevoked { .. }));
    });
}

#[test]
fn a_new_key_for_an_invited_account_replaces_the_old_one_at_once() {
    let world = World::new();
    let invite = world.invite(7, None);
    let mut lost = world.phone([1; 32]);
    lost.ask(redeem(invite, "guest", &key(1)), &key(1));
    let again = world.invite(8, Some("guest"));
    let mut found = world.phone([2; 32]);
    // The old phone is even in a game: a Redeem never says that the account is in use.
    world.seat("guest");
    let answer = found.ask(redeem(again, "guest", &key(2)), &key(2));
    assert_eq!(answer, signed_in(SignedInAs::InvitedClassic, "guest"));
    assert!(lost.peer.session.ended());
    assert!(found.peer.ticket().is_none(), "the old seat ends first");
    world.unseat();
    assert!(found.peer.ticket().is_some());
}

/// Alice at a 1.14d client with her own D2R files.
fn classic_owner(world: &World) -> Peer {
    let mut peer = world.peer(EXPORTER);
    let server = peer.connect();
    peer.announce();
    let _ = peer.register("alice", VERIFIER);
    let replies = peer.send(bc::LogonResponse2 {
        account: "alice".into(),
        client_token: CLIENT,
        server_token: server,
        password_proof: hash::password_proof(CLIENT, server, &VERIFIER),
    });
    let Ok(
        [
            _,
            Server::RealmIdentityProof(bs::RealmIdentityProof::Challenge { challenge }),
        ],
    ) = replies.as_deref()
    else {
        panic!("expected the challenge")
    };
    let step = peer.prove(challenge, EXPORTER, ALICE).unwrap();
    assert_eq!(code(&step), RealmIdentityResult::Ok);
    peer
}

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
    let seats: [fn(&World) -> Peer; 2] = [classic_owner, |world| world.linked_phone(&key(1)).peer];
    for sign_in in seats {
        let mut peer = sign_in(&world);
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
}

#[test]
fn only_a_signed_in_1_14d_client_gets_an_answer_to_its_lobby_messages() {
    let world = World::new();
    for message in lobby_messages() {
        // The switch is off, or on and a D2R client signed in.
        let mut off = world.peer_from(EXPORTER, IpAddr::from([203, 0, 113, 1]));
        let nonce = off.awaiting("alice");
        off.prove(&nonce, EXPORTER, ALICE).unwrap();
        assert!(off.step(message.clone()).is_err(), "{message:?}");
        drop(off);
        assert!(world.alice().step(message.clone()).is_err(), "{message:?}");

        // Announced, but not signed in.
        let mut early = world.phone(EXPORTER);
        assert!(early.peer.step(message).is_err());
    }

    let _phone = world.linked_phone(&key(1));
    world.seat("alice");
    let mut managing = classic_owner(&world);
    assert!(matches!(managing.session.phase, Phase::Managing { .. }));
    for message in lobby_messages() {
        assert!(managing.send(message).unwrap().is_empty());
    }
}
