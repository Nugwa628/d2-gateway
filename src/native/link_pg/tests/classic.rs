// SPDX-License-Identifier: AGPL-3.0-or-later

//! Invited accounts and linked devices of 1.14d players, on both stores.

use std::time::Duration;

use super::rig::*;
use crate::native::{
    Reply,
    link_pg::{
        model::*,
        tx::{
            Local, Session,
            admin::{BindOutcome, UnbindOutcome},
            classic::*,
            hello::HeldVerdict,
            identity_ref,
            lease::{
                Busy, ClaimOutcome, ClassicSeat, DeviceTake, EntOutcome, GrantOutcome, GrantReq,
                HbSeat, HbVerdict, Heartbeat, TakeOutcome, Unavailable,
            },
            save::SaveOutcome,
        },
    },
};

const DAY: Duration = Duration::from_secs(24 * 3600);
pub(super) const MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);
const US: Duration = Duration::from_micros(1);
const PC: [u8; 32] = USER;

pub(super) fn key(tag: u8) -> DeviceKey {
    [tag; 32]
}

fn spec(code: u8) -> InviteSpec {
    InviteSpec {
        code_hash: invite_code_hash(&[code; 10]),
        issuer: "operator".into(),
        note: Some("for a friend".into()),
        ttl: 7 * DAY,
        for_account: None,
    }
}

pub(super) fn invite<R: Rig>(rig: &mut R, code: u8) -> Invite {
    invite_for(rig, code, None)
}

fn invite_for<R: Rig>(rig: &mut R, code: u8, account: Option<&str>) -> Invite {
    let spec = InviteSpec {
        for_account: account.map(str::to_owned),
        ..spec(code)
    };
    match rig.link(|l| l.invite_create(&spec)).unwrap() {
        InviteCreated::Created(invite) => invite,
        other => panic!("no invite: {other:?}"),
    }
}

pub(super) fn redeem_req(code: u8, account: &str, device: u8) -> RedeemReq {
    RedeemReq {
        code_hash: invite_code_hash(&[code; 10]),
        account: account.to_owned(),
        device_key: key(device),
        label: "Pixel".into(),
        principal_id: [code; 16],
    }
}

pub(super) fn redeem<R: Rig>(
    rig: &mut R,
    code: u8,
    account: &str,
    device: u8,
) -> Result<Redeemed, ClassicRefusal> {
    let req = redeem_req(code, account, device);
    rig.link(|l| l.redeem(&req)).unwrap()
}

fn invited<R: Rig>(rig: &mut R, code: u8, account: &str, device: u8) -> DeviceHolder {
    invite(rig, code);
    redeem(rig, code, account, device).unwrap().holder
}

fn sign_in<R: Rig>(rig: &mut R, device: u8) -> Result<DeviceHolder, ClassicRefusal> {
    rig.link(|l| l.device_sign_in(&key(device), MAX_AGE))
        .unwrap()
}

fn prove<R: Rig>(rig: &mut R, account: &str, entitlements: u32) {
    assert!(
        rig.link(|l| l.record_owner_proof(account, PC, entitlements))
            .unwrap()
    );
}

pub(super) fn link_device<R: Rig>(
    rig: &mut R,
    account: &str,
    device: u8,
) -> Result<DeviceHolder, ClassicRefusal> {
    let binding = rig.link(|l| l.read(|s| s.binding(account))).unwrap();
    let owner = binding.map_or(PC, |b| b.user_hash);
    rig.link(|l| l.device_link(account, &owner, key(device), "Phone", MAX_AGE))
        .unwrap()
}

pub(super) fn linked<R: Rig>(rig: &mut R, account: &str, device: u8) -> DeviceHolder {
    bind(rig, account);
    prove(rig, account, 5);
    link_device(rig, account, device).unwrap()
}

fn revoke<R: Rig>(rig: &mut R, holder: &DeviceHolder) -> Option<SeatsEnded> {
    rig.link(|l| l.device_revoke(&holder.account_key, &holder.device_ref))
        .unwrap()
}

pub(super) fn device_seat(holder: &DeviceHolder) -> ClassicSeat {
    ClassicSeat::Device {
        key: holder.device_key,
        proof_max_age: MAX_AGE,
    }
}

pub(super) fn device_req(
    node: &str,
    game: i64,
    holder: &DeviceHolder,
    name: &str,
    conn: i64,
) -> GrantReq {
    GrantReq {
        identity_ref: holder.principal.identity_ref(),
        ..grant_req(node, game, &holder.account_key, name, conn)
    }
}

fn grant_classic<R: Rig>(rig: &mut R, req: &GrantReq, seat: &ClassicSeat) -> GrantOutcome {
    let req = ready(rig, req);
    rig.link(|l| l.grant_classic(&req, seat)).unwrap().0
}

pub(super) fn offered<R: Rig>(rig: &mut R, req: &GrantReq, seat: &ClassicSeat) -> Lease {
    match grant_classic(rig, req, seat) {
        GrantOutcome::Granted {
            lease, dev_menu, ..
        } => {
            assert!(!dev_menu, "a 1.14d seat never gets the dev menu");
            lease
        }
        other => panic!("grant failed: {other:?}"),
    }
}

pub(super) fn claim<R: Rig>(rig: &mut R, s: &Session, lease: &Lease, conn: u8) {
    assert_eq!(
        rig.link(|l| l.claim(s, lease.lease_id, lease.lease_epoch, &[conn; 16], &ATTEMPT))
            .unwrap(),
        ClaimOutcome::Admitting
    );
}

pub(super) fn take_req(lease: &Lease, holder: &DeviceHolder) -> DeviceTake {
    DeviceTake {
        lease_id: lease.lease_id,
        epoch: lease.lease_epoch,
        attempt_id: ATTEMPT,
        identity_ref: holder.principal.identity_ref(),
        device_key: holder.device_key,
    }
}

fn take_device<R: Rig>(rig: &mut R, s: &Session, take: &DeviceTake) -> TakeOutcome {
    rig.link(|l| l.take_device(s, take, Some(MAX_AGE))).unwrap()
}

/// An open game on an operator's node and a hero for the holder.
pub(super) fn table<R: Rig>(rig: &mut R, holder: &DeviceHolder, name: &str) -> (Session, i64) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, &holder.account_key, name, 37, 2);
    (s, g)
}

fn seated<R: Rig>(rig: &mut R, s: &Session, g: i64, holder: &DeviceHolder, name: &str) -> Lease {
    let req = device_req(&s.node_id, g, holder, name, 1);
    let offer = offered(rig, &req, &device_seat(holder));
    claim(rig, s, &offer, 1);
    assert_eq!(
        take_device(rig, s, &take_req(&offer, holder)),
        TakeOutcome::Active
    );
    lease(rig, offer.lease_id)
}

/// Today's password registration, as `CreateAccount2` runs it.
fn register<R: Rig>(rig: &mut R, account: &str) -> Reply {
    rig.link(|l| l.read(|s| register_in(s, account))).unwrap()
}

pub(super) fn register_in(
    s: &mut dyn crate::native::link_pg::store::LinkStore,
    account: &str,
) -> TxResult<Reply> {
    let cmd = [
        b"EVAL".to_vec(),
        include_bytes!("../../../realm/scripts/register.lua").to_vec(),
        b"2".to_vec(),
        format!("realmd:gateway:account:{account}").into_bytes(),
        format!("realmd:chars:{account}").into_bytes(),
        vec![1; 20],
    ];
    s.kv(&crate::native::FenceToken::from_entitlements(), &cmd)?
        .map_err(TxError::Invalid)
}

// ---- invites and redemption -------------------------------------------------

fn an_invite_makes_one_account_and_is_used_up<R: Rig>(rig: &mut R) {
    let made = invite(rig, 1);
    let first = redeem(rig, 1, "Frodo", 0x41).unwrap();
    let holder = first.holder;
    assert_eq!(holder.account_key, "frodo");
    assert_eq!(
        holder.principal,
        DevicePrincipal::Invited {
            principal_id: [1; 16]
        }
    );
    assert_eq!(first.replaced, SeatsEnded::default());
    // The identity of an invited player lives in a domain of its own.
    assert_ne!(holder.principal.identity_ref(), identity_ref(&[1; 32]));
    // The login record is there and no password verifier.
    let marker = kv(rig, "realmd:gateway:account:frodo").unwrap();
    assert_eq!(marker, INVITED_MARKER);
    assert_ne!(marker.len(), 20);
    assert_eq!(kv(rig, "realmd:entitlements:frodo"), None);
    let row = rig.link(|l| l.invites()).unwrap().remove(0);
    assert_eq!(row.invite_id, made.invite_id);
    assert_eq!(row.redeemed_by.as_deref(), Some("frodo"));
    assert!(row.redeemed_at.is_some());
    // Used up, for another name and another key too.
    assert_eq!(redeem(rig, 1, "sam", 0x42), Err(ClassicRefusal::BadCode));
    assert_eq!(redeem(rig, 1, "frodo", 0x41), Err(ClassicRefusal::BadCode));
    // The key is the login.
    rig.clock().advance(secs(5));
    assert_eq!(sign_in(rig, 0x41), Ok(holder));
    let device = rig.link(|l| l.devices("frodo")).unwrap().remove(0);
    assert_eq!(device.last_used_at, device.linked_at.plus(secs(5)));
    assert_eq!(device.user_hash, None);
    // The account can't become an owner's.
    assert_eq!(
        rig.link(|l| l.bind("frodo", PC)).unwrap(),
        BindOutcome::BoundToAnother
    );
}

fn an_expired_or_revoked_invite_is_a_bad_code<R: Rig>(rig: &mut R) {
    let start = invite(rig, 1).created_at;
    invite(rig, 2);
    let voided = invite(rig, 3);
    assert_eq!(
        rig.link(|l| l.invite_revoke(voided.invite_id)).unwrap(),
        InviteRevoked::Voided
    );
    assert_eq!(
        rig.link(|l| l.invite_revoke(voided.invite_id)).unwrap(),
        InviteRevoked::AlreadyRevoked
    );
    assert_eq!(
        rig.link(|l| l.invite_revoke(99)).unwrap(),
        InviteRevoked::Unknown
    );
    let bad = Err(ClassicRefusal::BadCode);
    assert_eq!(redeem(rig, 3, "sam", 0x43), bad);
    assert_eq!(redeem(rig, 77, "sam", 0x43), bad);
    // The last microsecond is good, the moment of expiry is not.
    let edge = start.plus(7 * DAY);
    let now = rig.link(|l| l.hub.auth_now()).unwrap();
    rig.clock()
        .advance(Duration::from_micros((edge.0 - now.0) as u64) - US);
    assert!(redeem(rig, 1, "frodo", 0x41).is_ok());
    rig.clock().advance(US);
    assert_eq!(redeem(rig, 2, "sam", 0x42), bad);
}

fn a_refused_redemption_changes_nothing<R: Rig>(rig: &mut R) {
    invited(rig, 1, "frodo", 0x41);
    assert_eq!(register(rig, "pass"), Reply::Int(1));
    seed_character(rig, "hero", "Iris", 1, 1);
    bind(rig, "bound");
    invite(rig, 2);
    invite_for(rig, 3, Some("frodo"));
    let before = dump(rig);
    for (code, name, device, why) in [
        (9, "sam", 0x50, ClassicRefusal::BadCode),
        // Without a good code nobody learns whether a name exists.
        (9, "frodo", 0x50, ClassicRefusal::BadCode),
        (2, "", 0x50, ClassicRefusal::InvalidName),
        (2, "sixteen-letters-", 0x50, ClassicRefusal::InvalidName),
        (2, "a b", 0x50, ClassicRefusal::InvalidName),
        (2, "a:b", 0x50, ClassicRefusal::InvalidName),
        (2, "Frodo", 0x50, ClassicRefusal::AccountNameTaken),
        (2, "pass", 0x50, ClassicRefusal::AccountNameTaken),
        // Characters without a login, and a binding without one.
        (2, "hero", 0x50, ClassicRefusal::AccountNameTaken),
        (2, "bound", 0x50, ClassicRefusal::AccountNameTaken),
        (2, "sam", 0x41, ClassicRefusal::NotAllowed),
        // A new key for frodo goes to frodo, and never to a used key.
        (3, "sam", 0x50, ClassicRefusal::InvalidName),
        (3, "frodo", 0x41, ClassicRefusal::NotAllowed),
    ] {
        assert_eq!(redeem(rig, code, name, device), Err(why), "{code} {name}");
        assert_eq!(dump(rig), before, "{code} {name} {why:?}");
    }
    // The code is still good after all of that, and so is a name of 15 characters.
    assert!(redeem(rig, 2, "fifteen-letters", 0x50).is_ok());
}

fn a_password_account_and_an_invited_one_share_the_names<R: Rig>(rig: &mut R) {
    invited(rig, 1, "frodo", 0x41);
    assert_eq!(register(rig, "frodo"), Reply::Int(0));
    assert_eq!(
        kv(rig, "realmd:gateway:account:frodo").unwrap(),
        INVITED_MARKER
    );
    // The name stays taken when the account is closed.
    rig.link(|l| l.invited_account_close("frodo"))
        .unwrap()
        .unwrap();
    assert_eq!(register(rig, "frodo"), Reply::Int(0));
    invite(rig, 2);
    assert_eq!(
        redeem(rig, 2, "frodo", 0x42),
        Err(ClassicRefusal::AccountNameTaken)
    );
}

fn a_new_key_keeps_the_player_and_ends_the_old_one<R: Rig>(rig: &mut R) {
    let old = invited(rig, 1, "frodo", 0x41);
    let (s, g) = table(rig, &old, "Ring");
    let seat = seated(rig, &s, g, &old, "Ring");
    let second = invite_for(rig, 2, Some("frodo"));
    let new = redeem(rig, 2, "FRODO", 0x42).unwrap();
    assert_eq!(new.holder.principal, old.principal);
    assert_eq!(new.replaced.devices, vec![key(0x41)]);
    assert_eq!(new.replaced.leases.len(), 1);
    assert_eq!(new.replaced.leases[0].lease_id, seat.lease_id);
    assert_eq!(
        lease(rig, seat.lease_id).seat_end_reason,
        Some(SeatEndReason::DeviceRevoked as i16)
    );
    assert_eq!(sign_in(rig, 0x41), Err(ClassicRefusal::UnknownDevice));
    assert_eq!(sign_in(rig, 0x42), Ok(new.holder.clone()));
    // Revoking this invite would hit the account it did not make.
    let before = dump(rig);
    assert_eq!(
        rig.link(|l| l.invite_revoke(second.invite_id)).unwrap(),
        InviteRevoked::NewKeyOf {
            account_key: "frodo".into()
        }
    );
    assert_eq!(dump(rig), before);
    // Such an invite needs an open invited account.
    let ask = |rig: &mut R, name: &str| {
        let spec = InviteSpec {
            for_account: Some(name.into()),
            ..spec(9)
        };
        rig.link(|l| l.invite_create(&spec)).unwrap()
    };
    assert_eq!(ask(rig, "nobody"), InviteCreated::NoSuchAccount);
    invite_for(rig, 3, Some("frodo"));
    rig.link(|l| l.invited_account_close("frodo")).unwrap();
    assert_eq!(ask(rig, "frodo"), InviteCreated::AccountClosed);
    assert_eq!(redeem(rig, 3, "frodo", 0x43), Err(ClassicRefusal::Banned));
}

fn an_invite_is_checked_before_it_is_stored<R: Rig>(rig: &mut R) {
    let before = dump(rig);
    for bad in [
        InviteSpec {
            issuer: String::new(),
            ..spec(1)
        },
        InviteSpec {
            issuer: "a\nb".into(),
            ..spec(1)
        },
        InviteSpec {
            note: Some("x".repeat(201)),
            ..spec(1)
        },
        InviteSpec {
            ttl: Duration::ZERO,
            ..spec(1)
        },
        InviteSpec {
            ttl: 90 * DAY + US,
            ..spec(1)
        },
    ] {
        assert!(rig.link(|l| l.invite_create(&bad)).is_err(), "{bad:?}");
    }
    assert_eq!(dump(rig), before);
}

// ---- linked devices ---------------------------------------------------------

fn linking_needs_a_bound_owner_with_a_fresh_proof<R: Rig>(rig: &mut R) {
    let stale = Err(ClassicRefusal::OwnerProofStale);
    assert_eq!(link_device(rig, "alice", 0x51), stale);
    // A proof of an identity the account is not bound to is not recorded.
    assert!(!rig.link(|l| l.record_owner_proof("alice", PC, 5)).unwrap());
    bind(rig, "alice");
    assert!(
        !rig.link(|l| l.record_owner_proof("alice", [1; 32], 5))
            .unwrap()
    );
    assert_eq!(link_device(rig, "alice", 0x51), stale);
    prove(rig, "alice", 5);
    rig.clock().advance(MAX_AGE);
    let holder = link_device(rig, "alice", 0x51).unwrap();
    assert_eq!(
        holder.principal,
        DevicePrincipal::Linked {
            user_hash: PC,
            entitlements: 5
        }
    );
    assert_eq!(holder.principal.identity_ref(), identity_ref(&PC));
    assert_eq!(sign_in(rig, 0x51), Ok(holder));
    // One microsecond more than the limit.
    rig.clock().advance(US);
    assert_eq!(link_device(rig, "alice", 0x52), stale);
    assert_eq!(sign_in(rig, 0x51), Err(ClassicRefusal::OwnerProofStale));
    // The owner proves it again, with other entitlements.
    prove(rig, "alice", 1);
    assert_eq!(
        sign_in(rig, 0x51).unwrap().principal,
        DevicePrincipal::Linked {
            user_hash: PC,
            entitlements: 1
        }
    );
}

fn a_key_is_used_once_and_an_account_has_sixteen<R: Rig>(rig: &mut R) {
    let first = linked(rig, "alice", 1);
    for tag in 2..=16 {
        link_device(rig, "alice", tag).unwrap();
    }
    assert_eq!(
        link_device(rig, "alice", 17),
        Err(ClassicRefusal::TooManyDevices)
    );
    assert_eq!(revoke(rig, &first).unwrap().devices, vec![key(1)]);
    // The revoked key never comes back, on this account or on another one.
    let no = Err(ClassicRefusal::NotAllowed);
    assert_eq!(link_device(rig, "alice", 1), no);
    bind(rig, "bob");
    prove(rig, "bob", 5);
    assert_eq!(link_device(rig, "bob", 1), no);
    assert_eq!(link_device(rig, "bob", 2), no);
    invite(rig, 1);
    assert_eq!(
        redeem(rig, 1, "frodo", 1).map(drop),
        Err(ClassicRefusal::NotAllowed)
    );
    assert!(link_device(rig, "alice", 17).is_ok());
    // A device answers to its own account only.
    assert_eq!(
        rig.link(|l| l.device_revoke("bob", &first.device_ref))
            .unwrap(),
        None
    );
}

fn an_unbound_account_starts_without_the_devices_of_its_last_owner<R: Rig>(rig: &mut R) {
    for device in 0..MAX_DEVICES as u8 {
        linked(rig, "alice", 0x70 + device);
    }
    let invited = invited(rig, 1, "frodo", 0x41);
    rig.link(|l| l.unbind("alice")).unwrap();
    let live = rig.link(|l| l.read(|s| s.live_devices())).unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].device_key, invited.device_key);
    assert!(
        rig.link(|l| l.devices("alice"))
            .unwrap()
            .iter()
            .all(|d| d.revoked_at.is_some())
    );
    // The same identity within the same microsecond: no key comes back, and there is room for new ones.
    bind(rig, "alice");
    prove(rig, "alice", 5);
    assert_eq!(sign_in(rig, 0x70), Err(ClassicRefusal::UnknownDevice));
    assert_eq!(
        link_device(rig, "alice", 0x70),
        Err(ClassicRefusal::NotAllowed)
    );
    assert!(link_device(rig, "alice", 0x60).is_ok());
}

/// What an older gateway leaves behind when it unbinds the account and another identity binds it.
pub(super) fn rebound_by_an_older_gateway<R: Rig>(rig: &mut R, account: &str, user_hash: [u8; 32]) {
    rig.clock().advance(secs(1));
    rig.link(|l| l.read(|s| s.delete_binding(account))).unwrap();
    rig.link(|l| l.bind(account, user_hash)).unwrap();
    assert!(
        rig.link(|l| l.record_owner_proof(account, user_hash, 5))
            .unwrap()
    );
}

fn devices_of_an_earlier_binding_do_not_count<R: Rig>(rig: &mut R) {
    for (n, user_hash) in [(0, [9; 32]), (1, PC)] {
        // First of somebody else, then of the same identity before it bound the account again.
        let account = ["alice", "carol"][n];
        for tag in 0..MAX_DEVICES as u8 {
            linked(rig, account, 0x20 + 0x10 * n as u8 + tag);
        }
        rebound_by_an_older_gateway(rig, account, user_hash);
        let devices = rig.link(|l| l.devices(account)).unwrap();
        assert_eq!(devices.len(), MAX_DEVICES);
        assert!(devices.iter().all(|d| d.revoked_at.is_none()));
        for tag in 0..MAX_DEVICES as u8 {
            let linked = link_device(rig, account, 0x80 + 0x20 * n as u8 + tag);
            assert!(linked.is_ok(), "{account} {tag} {linked:?}");
        }
        assert_eq!(
            link_device(rig, account, 0x9F + 0x20 * n as u8),
            Err(ClassicRefusal::TooManyDevices)
        );
    }
}

fn an_unbinding_leaves_a_seat_alone_until_the_device_is_revoked<R: Rig>(rig: &mut R) {
    let holder = linked(rig, "alice", 0x51);
    let (s, g) = table(rig, &holder, "Iris");
    let seat = seated(rig, &s, g, &holder, "Iris");
    rig.link(|l| l.unbind("alice")).unwrap();
    assert_eq!(lease(rig, seat.lease_id), seat);
    let ended = revoke(rig, &holder).unwrap();
    assert_eq!(ended.leases[0].lease_id, seat.lease_id);
    assert!(lease(rig, seat.lease_id).seat_end_at.is_some());
}

fn unbinding_ends_a_device_for_good<R: Rig>(rig: &mut R) {
    let gone = Err(ClassicRefusal::UnknownDevice);
    // Bound to someone else within the same microsecond: only the identity tells.
    linked(rig, "carol", 0x61);
    rig.link(|l| l.unbind("carol")).unwrap();
    rig.link(|l| l.bind("carol", [9; 32])).unwrap();
    assert_eq!(sign_in(rig, 0x61), gone);
    let holder = linked(rig, "alice", 0x51);
    rig.clock().advance(secs(1));
    assert!(matches!(
        rig.link(|l| l.unbind("alice")).unwrap(),
        UnbindOutcome::Unbound { .. }
    ));
    assert_eq!(sign_in(rig, 0x51), gone);
    // Bound to someone else, and bound to the same identity again.
    rig.link(|l| l.bind("alice", [9; 32])).unwrap();
    assert_eq!(sign_in(rig, 0x51), gone);
    rig.link(|l| l.unbind("alice")).unwrap();
    bind(rig, "alice");
    prove(rig, "alice", 5);
    assert_eq!(sign_in(rig, 0x51), gone);
    let (s, g) = table(rig, &holder, "Iris");
    let _ = s;
    assert!(matches!(
        grant_classic(
            rig,
            &device_req("a", g, &holder, "Iris", 1),
            &device_seat(&holder)
        ),
        GrantOutcome::Unavailable(Unavailable::Device(ClassicRefusal::UnknownDevice))
    ));
}

// ---- seats ------------------------------------------------------------------

fn a_grant_checks_the_device_in_its_own_transaction<R: Rig>(rig: &mut R) {
    let holder = linked(rig, "alice", 0x51);
    let guest = invited(rig, 1, "frodo", 0x41);
    let (_, g) = table(rig, &holder, "Iris");
    seed_character(rig, "frodo", "Ring", 1, 1);
    rig.link(|l| l.dev_menu_grant("alice", None)).unwrap();
    let req = device_req("a", g, &holder, "Iris", 1);
    let why = |outcome| match outcome {
        GrantOutcome::Unavailable(why) => why,
        other => panic!("{other:?}"),
    };
    let before = dump(rig);
    // Another account's device, another identity, and a key nobody knows.
    let other = GrantReq {
        identity_ref: holder.principal.identity_ref(),
        ..grant_req("a", g, "frodo", "Ring", 1)
    };
    assert_eq!(
        why(grant_classic(rig, &other, &device_seat(&holder))),
        Unavailable::Request
    );
    let forged = GrantReq {
        identity_ref: guest.principal.identity_ref(),
        ..req.clone()
    };
    assert_eq!(
        why(grant_classic(rig, &forged, &device_seat(&holder))),
        Unavailable::Request
    );
    let unknown = ClassicSeat::Device {
        key: key(0x77),
        proof_max_age: MAX_AGE,
    };
    assert_eq!(
        why(grant_classic(rig, &req, &unknown)),
        Unavailable::Device(ClassicRefusal::UnknownDevice)
    );
    // An invited account has no realm proof to sit down with.
    assert_eq!(
        why(grant_classic(
            rig,
            &device_req("a", g, &guest, "Ring", 1),
            &ClassicSeat::RealmProof
        )),
        Unavailable::Request
    );
    // `ready` stages the ticket key on its first call, which the dump does not show.
    assert_eq!(dump(rig), before);

    let ready_req = ready(rig, &req);
    let (outcome, who) = rig
        .link(|l| l.grant_classic(&ready_req, &device_seat(&holder)))
        .unwrap();
    assert_eq!(who, Some(holder.clone()));
    let GrantOutcome::Granted {
        lease: seat,
        dev_menu,
        ..
    } = outcome
    else {
        panic!("{outcome:?}")
    };
    assert!(seat.classic && !dev_menu);
    assert_eq!(seat.device_key, Some(key(0x51).to_vec()));
    assert_eq!(lease(rig, seat.lease_id), seat);
    rig.link(|l| l.cancel_offer(seat.lease_id, seat.lease_epoch))
        .unwrap();
    // The owner's own files: a 1.14d seat with the realm proof.
    let own = offered(rig, &req, &ClassicSeat::RealmProof);
    assert!(own.classic && own.device_key.is_none());
    rig.link(|l| l.cancel_offer(own.lease_id, own.lease_epoch))
        .unwrap();
    // A native seat is what it always was, with its dev menu.
    let native_req = ready(rig, &req);
    let GrantOutcome::Granted {
        lease: native,
        dev_menu,
        ..
    } = rig.link(|l| l.grant(&native_req)).unwrap()
    else {
        panic!("no native seat")
    };
    assert!(dev_menu && !native.classic && native.device_key.is_none());
}

fn a_grant_refuses_a_device_that_is_no_longer_valid<R: Rig>(rig: &mut R) {
    let holder = linked(rig, "alice", 0x51);
    let guest = invited(rig, 1, "frodo", 0x41);
    let (_, g) = table(rig, &holder, "Iris");
    seed_character(rig, "frodo", "Ring", 1, 1);
    let refused = |rig: &mut R, h: &DeviceHolder, name: &str| {
        // A long wait may have cost the node its session; the device is judged first.
        match grant_classic(rig, &device_req("a", g, h, name, 1), &device_seat(h)) {
            GrantOutcome::Unavailable(Unavailable::Device(why)) => why,
            other => panic!("{other:?}"),
        }
    };
    rig.link(|l| l.invited_account_close("frodo")).unwrap();
    assert_eq!(refused(rig, &guest, "Ring"), ClassicRefusal::Banned);
    revoke(rig, &holder).unwrap();
    assert_eq!(refused(rig, &holder, "Iris"), ClassicRefusal::UnknownDevice);
    let second = link_device(rig, "alice", 0x52).unwrap();
    rig.clock().advance(MAX_AGE + US);
    assert_eq!(
        refused(rig, &second, "Iris"),
        ClassicRefusal::OwnerProofStale
    );
}

fn an_invited_player_sits_on_the_operators_nodes_only<R: Rig>(rig: &mut R) {
    let guest = invited(rig, 1, "frodo", 0x41);
    let holder = linked(rig, "alice", 0x51);
    let (enrolled, s) = link_community_node(rig, 0x31, 0x41, 1);
    let g = open_game(rig, &s, 1);
    seed_character(rig, "frodo", "Ring", 1, 1);
    seed_character(rig, "alice", "Iris", 1, 1);
    let node = enrolled.node_id;
    assert!(matches!(
        grant_classic(
            rig,
            &device_req(&node, g, &guest, "Ring", 1),
            &device_seat(&guest)
        ),
        GrantOutcome::Unavailable(Unavailable::Node)
    ));
    offered(
        rig,
        &device_req(&node, g, &holder, "Iris", 2),
        &device_seat(&holder),
    );
}

fn a_device_seat_is_taken_with_its_own_key_only<R: Rig>(rig: &mut R) {
    let holder = linked(rig, "alice", 0x51);
    let guest = invited(rig, 1, "frodo", 0x41);
    let (s, g) = table(rig, &holder, "Iris");
    let req = device_req("a", g, &holder, "Iris", 1);
    let offer = |rig: &mut R| {
        rig.clock().advance(secs(130));
        let offer = offered(rig, &req, &device_seat(&holder));
        claim(rig, &s, &offer, 1);
        offer
    };
    let ended = |rig: &mut R, l: &Lease| {
        assert_eq!(lease(rig, l.lease_id).state, LeaseState::Revoked);
    };
    // The realm proof of the very owner does not take it.
    let a = offer(rig);
    let taken = rig.link(|l| l.take(&s, a.lease_id, a.lease_epoch, &ATTEMPT, &PC, 0xFF));
    assert_eq!(taken.unwrap(), TakeOutcome::IdentityMismatch);
    ended(rig, &a);
    assert_eq!(kv(rig, "realmd:entitlements:alice"), None);
    // Another key, and another identity with the right key.
    let b = offer(rig);
    let other_key = DeviceTake {
        device_key: guest.device_key,
        ..take_req(&b, &holder)
    };
    assert_eq!(
        take_device(rig, &s, &other_key),
        TakeOutcome::IdentityMismatch
    );
    ended(rig, &b);
    let c = offer(rig);
    let other_ref = DeviceTake {
        identity_ref: guest.principal.identity_ref(),
        ..take_req(&c, &holder)
    };
    assert_eq!(
        take_device(rig, &s, &other_ref),
        TakeOutcome::IdentityMismatch
    );
    ended(rig, &c);
    // A wrong attempt is not this seat's node process: nothing ends.
    let d = offer(rig);
    let other_attempt = DeviceTake {
        attempt_id: [1; 16],
        ..take_req(&d, &holder)
    };
    assert_eq!(take_device(rig, &s, &other_attempt), TakeOutcome::Lost);
    assert_eq!(
        take_device(rig, &s, &take_req(&d, &holder)),
        TakeOutcome::Active
    );
    let active = lease(rig, d.lease_id);
    assert_eq!(active.state, LeaseState::Active);
    assert_eq!(active.taken_user_hash, None);
    assert!(active.taken_at.is_some());
    // The other kind of take leaves an active seat alone.
    let taken = rig.link(|l| l.take(&s, d.lease_id, d.lease_epoch, &ATTEMPT, &PC, 0xFF));
    assert_eq!(taken.unwrap(), TakeOutcome::Lost);
    assert_eq!(lease(rig, d.lease_id), active);
    // Entitlements of a node are not believed for it, and the lease goes on.
    let stored = rig.link(|l| l.entitlements(&s, d.lease_id, d.lease_epoch, 0xFF));
    assert_eq!(stored.unwrap(), EntOutcome::DeviceSeat);
    assert_eq!(kv(rig, "realmd:entitlements:alice"), None);
    assert_eq!(lease(rig, d.lease_id), active);
}

fn a_device_key_takes_no_owner_seat<R: Rig>(rig: &mut R) {
    let holder = linked(rig, "alice", 0x51);
    let (s, g) = table(rig, &holder, "Iris");
    let req = device_req("a", g, &holder, "Iris", 1);
    let offer = offered(rig, &req, &ClassicSeat::RealmProof);
    claim(rig, &s, &offer, 1);
    assert_eq!(
        take_device(rig, &s, &take_req(&offer, &holder)),
        TakeOutcome::IdentityMismatch
    );
    assert_eq!(lease(rig, offer.lease_id).state, LeaseState::Revoked);
    // The owner's own proof takes a 1.14d seat as it takes a native one.
    rig.clock().advance(secs(130));
    let offer = offered(rig, &req, &ClassicSeat::RealmProof);
    activate(rig, &s, &offer, 1);
    assert!(kv(rig, "realmd:entitlements:alice").is_some());
}

fn a_revoked_device_takes_nothing_but_a_repeat_is_answered<R: Rig>(rig: &mut R) {
    let holder = linked(rig, "alice", 0x51);
    let (s, g) = table(rig, &holder, "Iris");
    rig.clock().advance(secs(130));
    let offer = offered(
        rig,
        &device_req("a", g, &holder, "Iris", 1),
        &device_seat(&holder),
    );
    claim(rig, &s, &offer, 1);
    let ended = revoke(rig, &holder).unwrap();
    assert_eq!(ended.leases.len(), 1);
    assert_eq!(ended.leases[0].state, LeaseState::Admitting);
    assert_eq!(
        take_device(rig, &s, &take_req(&offer, &holder)),
        TakeOutcome::IdentityMismatch
    );
    assert_eq!(lease(rig, offer.lease_id).state, LeaseState::Revoked);
    // Taken first and revoked then: the lost answer comes again, from the row alone.
    rig.clock().advance(secs(130));
    let second = link_device(rig, "alice", 0x52).unwrap();
    let seat = seated(rig, &s, g, &second, "Iris");
    revoke(rig, &second).unwrap();
    assert_eq!(
        take_device(rig, &s, &take_req(&seat, &second)),
        TakeOutcome::Active
    );
    let wrong = DeviceTake {
        device_key: holder.device_key,
        ..take_req(&seat, &second)
    };
    assert_eq!(take_device(rig, &s, &wrong), TakeOutcome::Lost);
    let wrong = DeviceTake {
        identity_ref: [7; 16],
        ..take_req(&seat, &second)
    };
    assert_eq!(take_device(rig, &s, &wrong), TakeOutcome::Lost);
    assert_eq!(lease(rig, seat.lease_id).state, LeaseState::Active);
}

/// Each way a player loses the right to play asks for the seat once, with its own reason, and keeps every save.
fn revoking_ends_a_seat_through_its_final_save<R: Rig>(rig: &mut R) {
    let guest = invited(rig, 1, "frodo", 0x41);
    let (s, g) = table(rig, &guest, "Ring");
    let seat = seated(rig, &s, g, &guest, "Ring");
    let beat = |mgen| Heartbeat {
        games: Vec::new(),
        seats: vec![HbSeat {
            lease: seat.lease_id,
            epoch: seat.lease_epoch,
            local: Local::Attached,
            attached_mgen: mgen,
            final_group_id: ZERO_ID,
        }],
    };
    assert!(rig.link(|l| l.seat_ends()).unwrap().is_empty());
    let id = rig.link(|l| l.invites()).unwrap()[0].invite_id;
    let InviteRevoked::AccountClosed { account_key, ended } =
        rig.link(|l| l.invite_revoke(id)).unwrap()
    else {
        panic!("the account stays open")
    };
    assert_eq!(account_key, "frodo");
    assert_eq!(ended.devices, vec![key(0x41)]);
    let stamped = lease(rig, seat.lease_id);
    assert_eq!(ended.leases, vec![stamped.clone()]);
    assert_eq!(
        stamped.seat_end_reason,
        Some(SeatEndReason::InviteRevoked as i16)
    );
    assert_eq!(sign_in(rig, 0x41), Err(ClassicRefusal::Banned));
    // Another reason later moves neither the time nor the reason.
    rig.clock().advance(secs(10));
    let again = rig
        .link(|l| l.invited_account_close("frodo"))
        .unwrap()
        .unwrap();
    assert_eq!(again.leases, vec![stamped.clone()]);
    assert_eq!(revoke(rig, &guest).unwrap().leases, vec![stamped.clone()]);
    let account = rig.link(|l| l.invited_account("frodo")).unwrap().unwrap();
    assert_eq!(account.close_reason, Some(2));
    let due = rig.link(|l| l.seat_ends()).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].reason, SeatEndReason::InviteRevoked);
    assert_eq!(due[0].since, secs(10));
    // The seat still renews, and a reconnect of the node keeps it with the first time.
    let renewed = rig.link(|l| l.renew(&s, &beat(1))).unwrap();
    assert_eq!(renewed.verdicts, vec![(seat.lease_id, HbVerdict::Renewed)]);
    let mut hello = hello_req("a", 1, 1, 9, s.generation, meta(rig).incarnation);
    hello.held = vec![held(&seat, Local::Attached, 1)];
    let w = welcome(rig, &hello);
    assert_eq!(w.verdicts, vec![(seat.lease_id, HeldVerdict::Kept)]);
    let s = Session {
        generation: w.generation,
        ..s
    };
    rig.restart(None).unwrap();
    assert_eq!(lease(rig, seat.lease_id).seat_end_at, stamped.seat_end_at);
    // Nobody starts a second game with the hero meanwhile.
    let mut native = ready(rig, &grant_req("a", g, "frodo", "Ring", 7));
    native.expected_link_epoch = w.generation;
    let mut hello = hello_req("a", 1, 1, 10, w.generation, meta(rig).incarnation);
    hello.held = vec![held(&seat, Local::Attached, 1)];
    let w = welcome(rig, &hello);
    native.expected_link_epoch = w.generation;
    let s = Session {
        generation: w.generation,
        ..s
    };
    assert!(matches!(
        rig.link(|l| l.grant(&native)).unwrap(),
        GrantOutcome::Busy(Busy::CharacterBusy)
    ));
    // The final save is taken and releases the seat.
    let inc = meta(rig).incarnation;
    let current = lease(rig, seat.lease_id);
    let last = seat_save(rig, &current, 1, 9, true);
    let saved = rig
        .link(|l| l.save(&s, &group(g, 1, 1, ZERO_ID, 0xF0, inc, vec![last])))
        .unwrap();
    assert!(matches!(saved, SaveOutcome::Committed(_)), "{saved:?}");
    assert_eq!(lease(rig, seat.lease_id).state, LeaseState::Released);
    assert!(rig.link(|l| l.seat_ends()).unwrap().is_empty());
}

fn revoking_cancels_an_offer_nobody_claimed<R: Rig>(rig: &mut R) {
    let holder = linked(rig, "alice", 0x51);
    let other = link_device(rig, "alice", 0x52).unwrap();
    let (_, g) = table(rig, &holder, "Iris");
    let req = device_req("a", g, &holder, "Iris", 1);
    let offer = offered(rig, &req, &device_seat(&holder));
    // The other device of the account has no seat to lose.
    assert!(revoke(rig, &other).unwrap().leases.is_empty());
    assert_eq!(lease(rig, offer.lease_id), offer);
    let ended = revoke(rig, &holder).unwrap();
    assert_eq!(ended.leases.len(), 1);
    // The hub still sends `SeatEnd` for it: a claim may be on its way.
    assert_eq!(ended.leases[0].state, LeaseState::Released);
    assert!(ended.leases[0].seat_end_at.is_some());
    assert_eq!(lease(rig, offer.lease_id), ended.leases[0]);
    assert!(rig.link(|l| l.seat_ends()).unwrap().is_empty());
    // Released without a hold: the owner can play at once.
    offered(rig, &req, &ClassicSeat::RealmProof);
}

fn a_seat_is_taken_from_a_broken_node_after_the_limit<R: Rig>(rig: &mut R) {
    let holder = linked(rig, "alice", 0x51);
    let (s, g) = table(rig, &holder, "Iris");
    let seat = seated(rig, &s, g, &holder, "Iris");
    let take_away = |rig: &mut R, up: u64| {
        rig.link(|l| l.seat_end_revoke(seat.lease_id, seat.lease_epoch, Some(secs(up))))
            .unwrap()
    };
    let beat = Heartbeat {
        games: Vec::new(),
        seats: vec![HbSeat {
            lease: seat.lease_id,
            epoch: seat.lease_epoch,
            local: Local::Attached,
            attached_mgen: 1,
            final_group_id: ZERO_ID,
        }],
    };
    let pass = |rig: &mut R, mut left: u64| {
        while left > 0 {
            let step = left.min(20);
            rig.clock().advance(secs(step));
            rig.link(|l| l.renew(&s, &beat)).unwrap();
            left -= step;
        }
    };
    // Without a `SeatEnd` no time is long enough.
    pass(rig, 400);
    assert_eq!(take_away(rig, 400), None);
    revoke(rig, &holder).unwrap();
    pass(rig, 119);
    assert_eq!(take_away(rig, 400), None);
    pass(rig, 1);
    assert_eq!(take_away(rig, 29), None);
    let wrong_epoch = rig
        .link(|l| l.seat_end_revoke(seat.lease_id, seat.lease_epoch + 1, Some(secs(30))))
        .unwrap();
    assert_eq!(wrong_epoch, None);
    assert_eq!(lease(rig, seat.lease_id).state, LeaseState::Active);
    let gone = take_away(rig, 30).unwrap();
    assert_eq!(gone.state, LeaseState::Revoked);
    assert_eq!(take_away(rig, 30), None);
}

// ---- restore and status -----------------------------------------------------

fn a_restore_holds_every_device_until_it_is_confirmed<R: Rig>(rig: &mut R) {
    invited(rig, 1, "frodo", 0x41);
    let holder = linked(rig, "alice", 0x51);
    invite(rig, 2);
    rig.back_up();
    // After the backup: a revocation and a redemption that the restore forgets.
    revoke(rig, &holder).unwrap();
    redeem(rig, 2, "sam", 0x42).unwrap();
    rig.put_back();
    rig.restart(Some(1)).unwrap();
    let held = ClassicRefusal::Unavailable;
    assert_eq!(sign_in(rig, 0x41), Err(held));
    assert_eq!(sign_in(rig, 0x51), Err(held));
    assert_eq!(redeem(rig, 2, "sam", 0x42).map(drop), Err(held));
    assert_eq!(link_device(rig, "alice", 0x53), Err(held));
    let (s, g) = table(rig, &holder, "Iris");
    let req = device_req("a", g, &holder, "Iris", 1);
    assert!(matches!(
        grant_classic(rig, &req, &device_seat(&holder)),
        GrantOutcome::Unavailable(Unavailable::Device(ClassicRefusal::Unavailable))
    ));
    // D2R owners play as always.
    rig.clock().advance(secs(130));
    let native = grant(rig, &grant_req("a", g, "alice", "Iris", 1));
    activate(rig, &s, &native, 1);
    // The operator looks through the list, revokes and confirms. A second restart does not lift the hold.
    rig.restart(None).unwrap();
    let status = rig.link(|l| l.classic_status()).unwrap();
    assert!(status.restore_hold);
    assert_eq!((status.open_invites, status.devices), (0, 2));
    revoke(rig, &holder).unwrap();
    assert!(rig.link(|l| l.confirm_restore()).unwrap());
    assert!(!rig.link(|l| l.confirm_restore()).unwrap());
    assert!(sign_in(rig, 0x41).is_ok());
    assert_eq!(sign_in(rig, 0x51), Err(ClassicRefusal::UnknownDevice));
    assert_eq!(
        redeem(rig, 2, "sam", 0x42).map(drop),
        Err(ClassicRefusal::BadCode)
    );
}

fn a_restore_leaves_a_realm_without_devices_alone<R: Rig>(rig: &mut R) {
    bind(rig, "alice");
    rig.back_up();
    rig.put_back();
    rig.restart(Some(1)).unwrap();
    assert!(!rig.link(|l| l.classic_status()).unwrap().restore_hold);
    prove(rig, "alice", 5);
    assert!(link_device(rig, "alice", 0x51).is_ok());
}

fn the_status_counts_what_an_older_gateway_would_not_know<R: Rig>(rig: &mut R) {
    assert_eq!(
        rig.link(|l| l.classic_status()).unwrap(),
        ClassicStatus::default()
    );
    let holder = linked(rig, "alice", 0x51);
    invited(rig, 1, "frodo", 0x41);
    invite(rig, 2);
    let (s, g) = table(rig, &holder, "Iris");
    seated(rig, &s, g, &holder, "Iris");
    // A native seat next to it does not count.
    seat(rig, &s, g, "bob", "Rook", 2);
    let mut want = ClassicStatus {
        restore_hold: false,
        open_invites: 1,
        devices: 2,
        leases: 1,
        ending: 0,
    };
    assert_eq!(rig.link(|l| l.classic_status()).unwrap(), want);
    revoke(rig, &holder).unwrap();
    want.devices = 1;
    want.ending = 1;
    assert_eq!(rig.link(|l| l.classic_status()).unwrap(), want);
    rig.clock().advance(7 * DAY);
    want.open_invites = 0;
    want.leases = 0;
    want.ending = 0;
    assert_eq!(rig.link(|l| l.classic_status()).unwrap(), want);
}

scenarios!(
    an_invite_makes_one_account_and_is_used_up,
    an_expired_or_revoked_invite_is_a_bad_code,
    a_refused_redemption_changes_nothing,
    a_password_account_and_an_invited_one_share_the_names,
    a_new_key_keeps_the_player_and_ends_the_old_one,
    an_invite_is_checked_before_it_is_stored,
    linking_needs_a_bound_owner_with_a_fresh_proof,
    a_key_is_used_once_and_an_account_has_sixteen,
    unbinding_ends_a_device_for_good,
    an_unbound_account_starts_without_the_devices_of_its_last_owner,
    devices_of_an_earlier_binding_do_not_count,
    an_unbinding_leaves_a_seat_alone_until_the_device_is_revoked,
    a_grant_checks_the_device_in_its_own_transaction,
    a_grant_refuses_a_device_that_is_no_longer_valid,
    an_invited_player_sits_on_the_operators_nodes_only,
    a_device_seat_is_taken_with_its_own_key_only,
    a_device_key_takes_no_owner_seat,
    a_revoked_device_takes_nothing_but_a_repeat_is_answered,
    revoking_ends_a_seat_through_its_final_save,
    revoking_cancels_an_offer_nobody_claimed,
    a_seat_is_taken_from_a_broken_node_after_the_limit,
    a_restore_holds_every_device_until_it_is_confirmed,
    a_restore_leaves_a_realm_without_devices_alone,
    the_status_counts_what_an_older_gateway_would_not_know,
);

#[test]
fn a_node_is_broken_after_120_seconds_with_a_link_or_after_300() {
    let ms = Duration::from_millis;
    for (since, up, want) in [
        (0, Some(1_000_000), false),
        (119_999, Some(1_000_000), false),
        (120_000, Some(29_999), false),
        (120_000, Some(30_000), true),
        (120_000, None, false),
        (299_999, Some(29_999), false),
        (299_999, None, false),
        (300_000, Some(0), true),
        (300_000, None, true),
    ] {
        assert_eq!(
            seat_end_overdue(ms(since), up.map(ms)),
            want,
            "{since} {up:?}"
        );
    }
}
