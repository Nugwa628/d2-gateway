// SPDX-License-Identifier: AGPL-3.0-or-later

//! An owner whose account was unbound while the connection was open: nothing of the next owner is theirs.

use super::*;
use crate::realm::link::{cli::ClassicCmd, testkit::Rig};

const EVE: [u8; 32] = [0xEE; 32];

impl World {
    /// The same realm behind a hub, so that the operator's commands reach it like over the admin socket.
    fn with_operator() -> (Self, &'static Rig) {
        let rig: &'static Rig = Box::leak(Box::new(Rig::classic()));
        (Self::over(rig.hub.link(), rig.realm(), Box::new(())), rig)
    }

    /// Only the store hears of it, as if the end of the sessions were still to come.
    fn unbind_in_the_store(&self) {
        self.link.with(|link| link.unbind("alice")).unwrap();
    }

    /// Bob proves his identity on the account and links `key`. His PC leaves, his phone stays signed in.
    fn bob_moves_in(&self, key: &DeviceKey) -> Phone {
        let mut pc = self.peer([9; 32]);
        let nonce = pc.awaiting("alice");
        let step = pc.prove(&nonce, [9; 32], BOB).unwrap();
        assert_eq!(code(&step), RealmIdentityResult::Ok);
        let link_code = pc.link_start();
        drop(pc);
        let mut phone = self.phone([0x7B; 32]);
        assert_eq!(
            phone.claim(link_code, key),
            signed_in(SignedInAs::Owner, "alice")
        );
        phone
    }

    /// Alice manages her phone, which is in a game.
    fn managing_alice(&self) -> Peer {
        let _phone = self.linked_phone(&key(1));
        self.seat("alice");
        let pc = self.alice();
        assert!(matches!(pc.session.phase, Phase::Managing { .. }));
        self.unseat();
        pc
    }

    fn live_devices(&self) -> usize {
        let devices = self.link.with(|link| link.devices("alice")).unwrap();
        devices.iter().filter(|d| d.revoked_at.is_none()).count()
    }
}

fn unbind() -> ClassicCmd {
    ClassicCmd::AccountUnbind {
        account: "alice".into(),
    }
}

fn owner_requests() -> [DeviceRequest; 3] {
    [
        DeviceRequest::LinkStart,
        DeviceRequest::ListDevices,
        DeviceRequest::RevokeDevice {
            device: d2_tickets::device_ref(&key(2).public()),
        },
    ]
}

fn realm_logon(peer: &mut Peer) -> Step {
    let server = peer.server_token();
    peer.step(bc::LogonRealmEx {
        client_token: CLIENT,
        realm_password_hash: hash::realm_password_proof(CLIENT, server),
        realm_title: REALM.into(),
    })
    .unwrap()
}

fn refused_for_good(peer: &mut Peer, request: DeviceRequest) {
    let what = format!("{request:?}");
    let step = peer.step(request).unwrap();
    assert!(step.close, "{what}");
    assert_eq!(
        reply(step),
        DeviceReply::Refused {
            reason: Refusal::NotAllowed,
            next_nonce: None
        },
        "{what}"
    );
    assert!(peer.step(bc::KeepAlive {}).is_err(), "{what}");
}

#[test]
fn a_managing_owner_without_the_binding_reaches_nothing_of_the_next_owner() {
    for request in owner_requests() {
        let world = World::new();
        let mut alice = world.managing_alice();
        world.unbind_in_the_store();
        let phone = world.bob_moves_in(&key(2));
        refused_for_good(&mut alice, request);
        assert!(!phone.peer.session.ended());
        assert_eq!(world.live_devices(), 1);
    }
}

#[test]
fn a_managing_owner_without_the_binding_takes_nothing_over() {
    for rebound in [false, true] {
        let world = World::new();
        let mut alice = world.managing_alice();
        world.unbind_in_the_store();
        let phone = rebound.then(|| world.bob_moves_in(&key(2)));
        let step = realm_logon(&mut alice);
        assert!(step.close);
        let [Server::LogonRealmEx(answer)] = &step.replies[..] else {
            panic!("expected the realm logon answer")
        };
        assert!(answer.ticket.is_none() && answer.mcp_status != 0);
        assert!(alice.step(bc::KeepAlive {}).is_err());
        assert!(phone.is_none_or(|phone| !phone.peer.session.ended()));
    }
}

#[test]
fn a_signed_in_owner_without_the_binding_manages_nothing() {
    for request in owner_requests() {
        for rebound in [false, true] {
            let world = World::new();
            drop(world.linked_phone(&key(1)));
            let mut alice = world.alice();
            world.unbind_in_the_store();
            if rebound {
                world.link.with(|link| link.bind("alice", BOB)).unwrap();
            }
            refused_for_good(&mut alice, request.clone());
        }
    }
}

#[test]
fn a_live_unbinding_ends_the_owner_who_is_signed_in() {
    let sign_ins: [fn(&World) -> Peer; 2] = [World::alice, classic_owner];
    for sign_in in sign_ins {
        let (world, rig) = World::with_operator();
        let mut alice = sign_in(&world);
        let startup = alice.ticket().unwrap();
        assert!(!alice.session.ended());
        assert!(rig.admin(unbind()).unwrap().contains("unbound"));
        assert!(alice.session.ended());
        assert!(alice.redeems(&startup).is_none(), "the ticket is void");
        assert!(alice.step(DeviceRequest::LinkStart).is_err());
        drop(alice);
        world.bob_moves_in(&key(2));
    }
}

#[test]
fn a_live_unbinding_ends_the_realm_session_of_the_owner() {
    use crate::realm::gateway::{mcp, roster::Profile};
    let (world, rig) = World::with_operator();
    let mut alice = world.alice();
    let startup = alice.ticket().unwrap();
    let mut lobby =
        mcp::Session::quic(Profile::Legacy, true, alice.session.origin.clone().unwrap());
    let chat = chat::ChatHub::default();
    let started = lobby.handle(
        startup.into(),
        &mut alice.store,
        &alice.tickets,
        &alice.games,
        &chat,
    );
    assert!(started.is_ok() && !lobby.ended());
    rig.admin(unbind()).unwrap();
    assert!(lobby.ended());
    let create = d2_bnet::mcp_client::CharCreate {
        name: "Late".into(),
        character_class: 1,
        flags: 0x20,
    };
    let late = lobby.handle(
        create.into(),
        &mut alice.store,
        &alice.tickets,
        &alice.games,
        &chat,
    );
    assert_eq!(late.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
}

#[test]
fn a_live_unbinding_ends_the_owner_who_is_managing_and_spares_other_accounts() {
    let (world, rig) = World::with_operator();
    let mut alice = world.managing_alice();
    let mut other = world.peer([5; 32]);
    let nonce = other.awaiting("eve");
    let step = other.prove(&nonce, [5; 32], EVE).unwrap();
    assert_eq!(code(&step), RealmIdentityResult::Ok);
    rig.admin(unbind()).unwrap();
    assert!(alice.session.ended());
    let phone = world.bob_moves_in(&key(2));
    for request in owner_requests() {
        assert!(alice.step(request).is_err());
    }
    assert!(!phone.peer.session.ended() && !other.session.ended());
    other.link_start();
}

#[test]
fn a_live_unbinding_forgets_the_link_code() {
    let (world, rig) = World::with_operator();
    let link_code = world.alice().link_start();
    rig.admin(unbind()).unwrap();
    let mut phone = world.phone([0x71; 32]);
    assert_eq!(reason(&phone.claim(link_code, &key(1))), Refusal::BadCode);
}

#[test]
fn an_unbinding_in_the_middle_of_a_sign_in_wins() {
    let (world, rig) = World::with_operator();
    let _phone = world.linked_phone(&key(1));
    let mut alice = world.peer(EXPORTER);
    let nonce = alice.awaiting("alice");
    rig.clock.advance(Duration::from_secs(1));
    let proved = || rig.link(|l| l.read(|s| s.owner_proof("alice"))).unwrap();
    let before = proved();
    let bound = || rig.link(|l| l.read(|s| s.binding("alice"))).unwrap();
    let wait = |done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
    };
    thread::scope(|scope| {
        // The sign-in stops here after the store said that the account is hers.
        let games = world.games.lock().unwrap();
        let alice = scope.spawn(move || {
            let _ = alice.prove(&nonce, EXPORTER, ALICE);
            alice
        });
        wait(&|| proved() != before);
        let unbinding = scope.spawn(|| rig.admin(unbind()).unwrap());
        wait(&|| bound().is_none());
        drop(games);
        unbinding.join().unwrap();
        let alice = alice.join().unwrap();
        assert!(alice.session.ended() || matches!(alice.session.phase, Phase::Closed));
    });
}

#[test]
fn the_list_leaves_out_what_an_older_gateway_did_not_revoke() {
    let (world, rig) = World::with_operator();
    drop(world.linked_phone(&key(1)));
    // An older gateway only takes the binding away.
    rig.clock.advance(Duration::from_secs(1));
    rig.link(|l| l.read(|s| s.delete_binding("alice"))).unwrap();
    drop(world.bob_moves_in(&key(2)));
    assert_eq!(world.live_devices(), 2);
    let mut bob = world.peer([9; 32]);
    let nonce = bob.awaiting("alice");
    bob.prove(&nonce, [9; 32], BOB).unwrap();
    let DeviceReply::Devices { devices } = bob.device(DeviceRequest::ListDevices) else {
        panic!("expected the list")
    };
    let refs: Vec<_> = devices.iter().map(|device| device.device).collect();
    assert_eq!(refs, [d2_tickets::device_ref(&key(2).public())]);
    // What the owner can't see can't be asked about either.
    let device = d2_tickets::device_ref(&key(1).public());
    let hidden = bob.device(DeviceRequest::RevokeDevice { device });
    assert_eq!(reason(&hidden), Refusal::UnknownDevice);
    assert_eq!(world.live_devices(), 2);
}

#[test]
fn without_the_switch_an_owner_session_has_no_gate() {
    let world = World::new();
    let mut alice = world.peer_from(EXPORTER, IpAddr::from([203, 0, 113, 1]));
    let nonce = alice.awaiting("alice");
    alice.prove(&nonce, EXPORTER, ALICE).unwrap();
    world.unbind_in_the_store();
    world.classic.enforce(&Default::default());
    assert!(!alice.session.ended());
    let startup = alice.ticket().unwrap();
    assert!(alice.redeems(&startup).unwrap().gate().is_none());
}
