// SPDX-License-Identifier: AGPL-3.0-or-later

//! Invites and devices on PostgreSQL alone: two sessions at once, the constraints, and databases of an older gateway.

use std::{
    collections::BTreeMap,
    sync::{Arc, Barrier, mpsc},
    thread,
    time::{Duration, Instant},
};

use super::{classic::*, rig::*};
use crate::native::{
    LinkHandle, Namespace, Reply,
    link_pg::{
        MemBackend,
        clock::ManualClock,
        hub::{Backend, Hub},
        journal::MemMirror,
        mem::MemState,
        model::*,
        store::LinkStore,
        tx::{
            Ctx, NoIntents, Policy,
            classic::*,
            lease::{GrantOutcome, TakeOutcome, Unavailable, t_grant_classic, t_take_device},
        },
    },
    pg::PgBackend,
};

type Body<'a, T> = Box<dyn Fn(&mut dyn LinkStore, &mut Ctx<'_>) -> TxResult<T> + Send + 'a>;

/// One transaction on a session of its own, as a second gateway process would run it.
fn transact<T>(
    mut client: postgres::Client,
    now: Ts,
    live_sessions: &BTreeMap<String, i64>,
    mut body: impl FnMut(&mut dyn LinkStore, &mut Ctx<'_>) -> TxResult<T>,
) -> TxResult<T> {
    let mut backend = PgBackend {
        client: &mut client,
        namespace: Namespace::Native34,
        expected_save_version: d2_save::d2r::DEFAULT_VERSION,
    };
    let mut out = None;
    backend.transact(&mut |s| {
        let now = s.auth_tick(now)?;
        let mut ctx = Ctx {
            now,
            policy: &Policy::REMOTE,
            startup_active: false,
            startup_auth_end: Ts::MIN,
            live_sessions,
            intents: &mut NoIntents,
        };
        out = Some(body(s, &mut ctx)?);
        Ok(())
    })?;
    Ok(out.expect("the body ran"))
}

/// Run both at once: `first` commits only when PostgreSQL shows `second` waiting for it.
fn race<A: Send, B: Send>(rig: &mut PgRig, first: Body<'_, A>, second: Body<'_, B>) -> (A, B) {
    let now = rig.link(|l| l.hub.auth_now()).unwrap();
    let nodes = rig.link(|l| l.nodes()).unwrap();
    let live: BTreeMap<String, i64> = nodes
        .into_iter()
        .map(|n| (n.node_id, n.link_epoch))
        .collect();
    let (one, two, mut watch) = (rig.raw(), rig.raw(), rig.raw());
    let (started, begin) = mpsc::channel();
    thread::scope(|scope| {
        let live = &live;
        let a = scope.spawn(move || {
            transact(one, now, live, |s, ctx| {
                let out = first(s, ctx)?;
                started.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(20);
                loop {
                    let waiting: i64 = watch
                        .query_one(
                            "SELECT count(*) FROM pg_catalog.pg_stat_activity
                             WHERE datname = current_database() AND wait_event_type = 'Lock'",
                            &[],
                        )
                        .unwrap()
                        .get(0);
                    if waiting > 0 {
                        return Ok(out);
                    }
                    assert!(Instant::now() < deadline, "the second session never waited");
                    thread::sleep(Duration::from_millis(5));
                }
            })
        });
        let b = scope.spawn(move || {
            begin.recv().unwrap();
            transact(two, now, live, |s, ctx| second(s, ctx))
        });
        (a.join().unwrap().unwrap(), b.join().unwrap().unwrap())
    })
}

fn redeeming<'a>(
    code: u8,
    account: &str,
    device: u8,
) -> Body<'a, Result<Redeemed, ClassicRefusal>> {
    let req = redeem_req(code, account, device);
    Box::new(move |s, ctx| t_redeem(s, ctx, &req))
}

fn registering<'a>(account: &str) -> Body<'a, Reply> {
    let account = account.to_owned();
    Box::new(move |s, _| register_in(s, &account))
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn two_redemptions_at_once_have_one_winner() {
    let mut rig = PgRig::new();
    for code in 1..=5 {
        invite(&mut rig, code);
    }
    // One code, two players.
    let (a, b) = race(
        &mut rig,
        redeeming(1, "frodo", 0x41),
        redeeming(1, "sam", 0x42),
    );
    assert!(a.is_ok());
    assert_eq!(b, Err(ClassicRefusal::BadCode));
    assert_eq!(kv(&mut rig, "realmd:gateway:account:sam"), None);
    // Two codes, one name.
    let (a, b) = race(
        &mut rig,
        redeeming(2, "pippin", 0x43),
        redeeming(3, "Pippin", 0x44),
    );
    assert!(a.is_ok());
    assert_eq!(b, Err(ClassicRefusal::AccountNameTaken));
    // Two codes, one key.
    let (a, b) = race(
        &mut rig,
        redeeming(3, "merry", 0x45),
        redeeming(4, "gimli", 0x45),
    );
    assert!(a.is_ok());
    assert_eq!(b, Err(ClassicRefusal::NotAllowed));
    assert_eq!(kv(&mut rig, "realmd:gateway:account:gimli"), None);
    // The losers used nothing up.
    assert!(redeem(&mut rig, 4, "gimli", 0x46).is_ok());
    assert_eq!(rig.link(|l| l.classic_status()).unwrap().open_invites, 1);
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn a_redemption_and_a_registration_at_once_have_one_winner() {
    let mut rig = PgRig::new();
    invite(&mut rig, 1);
    invite(&mut rig, 2);
    let (a, b) = race(&mut rig, redeeming(1, "frodo", 0x41), registering("frodo"));
    assert!(a.is_ok());
    assert_eq!(b, Reply::Int(0));
    assert_eq!(
        kv(&mut rig, "realmd:gateway:account:frodo").unwrap(),
        INVITED_MARKER
    );
    let (a, b) = race(&mut rig, registering("sam"), redeeming(2, "sam", 0x42));
    assert_eq!(a, Reply::Int(1));
    assert_eq!(b, Err(ClassicRefusal::AccountNameTaken));
    assert_eq!(
        kv(&mut rig, "realmd:gateway:account:sam").unwrap(),
        vec![1; 20]
    );
    assert_eq!(rig.link(|l| l.invited_account("sam")).unwrap(), None);
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn a_redemption_meets_the_revocation_of_its_invite() {
    let mut rig = PgRig::new();
    let [first, second] = [1, 2].map(|code| invite(&mut rig, code).invite_id);
    let revoking = |id: i64| -> Body<'static, InviteRevoked> {
        Box::new(move |s, ctx| t_invite_revoke(s, ctx, id))
    };
    let (_, refused) = race(&mut rig, revoking(first), redeeming(1, "frodo", 0x41));
    assert_eq!(refused, Err(ClassicRefusal::BadCode));
    assert_eq!(kv(&mut rig, "realmd:gateway:account:frodo"), None);
    // The other way round the revocation finds the new account and closes it.
    let (redeemed, _) = race(&mut rig, redeeming(2, "sam", 0x42), revoking(second));
    let key = redeemed.unwrap().holder.device_key;
    let sign_in = rig.link(|l| l.device_sign_in(&key, MAX_AGE)).unwrap();
    assert_eq!(sign_in, Err(ClassicRefusal::Banned));
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn a_revocation_meets_a_grant_and_a_take() {
    let mut rig = PgRig::new();
    let holder = linked(&mut rig, "alice", 0x51);
    let (s, g) = table(&mut rig, &holder, "Iris");
    let grant_for = |rig: &mut PgRig, holder: &DeviceHolder| -> Body<'static, GrantOutcome> {
        let req = ready(rig, &device_req("a", g, holder, "Iris", 1));
        let seat = device_seat(holder);
        Box::new(move |s, ctx| Ok(t_grant_classic(s, ctx, &req, &seat)?.0))
    };
    let revoke_of = |holder: &DeviceHolder| -> Body<'static, Option<SeatsEnded>> {
        let (account, device) = (holder.account_key.clone(), holder.device_ref);
        Box::new(move |s, ctx| t_device_revoke(s, ctx, &account, &device))
    };
    // The grant first: the revocation finds the offer and cancels it.
    let granting = grant_for(&mut rig, &holder);
    let (outcome, ended) = race(&mut rig, granting, revoke_of(&holder));
    let GrantOutcome::Granted { lease: offer, .. } = outcome else {
        panic!("{outcome:?}")
    };
    let ended = ended.unwrap();
    assert_eq!(ended.leases[0].lease_id, offer.lease_id);
    assert_eq!(lease(&mut rig, offer.lease_id).state, LeaseState::Released);
    // The revocation first: no seat.
    let holder = link_device(&mut rig, "alice", 0x52).unwrap();
    let granting = grant_for(&mut rig, &holder);
    let (_, outcome) = race(&mut rig, revoke_of(&holder), granting);
    assert!(matches!(
        outcome,
        GrantOutcome::Unavailable(Unavailable::Device(ClassicRefusal::UnknownDevice))
    ));
    // The same for a claimed seat that is about to be taken.
    let mut state_after = |device: u8, take_first: bool| {
        // Out of the startup window, in which a revoked seat holds its hero back.
        rig.clock().advance(secs(130));
        let holder = link_device(&mut rig, "alice", device).unwrap();
        let req = device_req("a", g, &holder, "Iris", 1);
        let offer = offered(&mut rig, &req, &device_seat(&holder));
        claim(&mut rig, &s, &offer, 1);
        let (take, session) = (take_req(&offer, &holder), s.clone());
        let taking: Body<'static, TakeOutcome> =
            Box::new(move |s, ctx| t_take_device(s, ctx, &session, &take, Some(MAX_AGE)));
        let (taken, ended) = if take_first {
            race(&mut rig, taking, revoke_of(&holder))
        } else {
            let (ended, taken) = race(&mut rig, revoke_of(&holder), taking);
            (taken, ended)
        };
        assert_eq!(ended.unwrap().leases.len(), 1);
        (taken, lease(&mut rig, offer.lease_id))
    };
    let (taken, row) = state_after(0x53, false);
    assert_eq!(taken, TakeOutcome::IdentityMismatch);
    assert_eq!(row.state, LeaseState::Revoked);
    let (taken, row) = state_after(0x54, true);
    assert_eq!(taken, TakeOutcome::Active);
    assert_eq!(row.state, LeaseState::Active);
    assert!(row.seat_end_at.is_some());
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn two_links_at_once_stay_within_sixteen() {
    let mut rig = PgRig::new();
    linked(&mut rig, "alice", 1);
    for tag in 2..=15 {
        link_device(&mut rig, "alice", tag).unwrap();
    }
    let linking = |tag: u8| -> Body<'static, Result<DeviceHolder, ClassicRefusal>> {
        Box::new(move |s, ctx| t_device_link(s, ctx, "alice", &USER, key(tag), "Phone", MAX_AGE))
    };
    let (a, b) = race(&mut rig, linking(16), linking(17));
    assert!(a.is_ok());
    assert_eq!(b, Err(ClassicRefusal::TooManyDevices));
}

/// The memory store behind the handle that every gateway thread shares.
#[test]
fn many_redemptions_of_one_code_in_memory_have_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let mut backend = MemBackend {
        state: MemState::new(Namespace::Native34, [9; 16]),
    };
    let hub = Hub::start(
        &mut backend,
        settings(
            dir.path(),
            &MemMirror::default(),
            &ManualClock::new(T0),
            None,
        ),
    )
    .unwrap();
    let handle = LinkHandle::in_memory(hub, backend);
    let spec = InviteSpec {
        code_hash: redeem_req(1, "", 0).code_hash,
        issuer: "operator".into(),
        note: None,
        ttl: secs(60),
        for_account: None,
    };
    handle.with(|l| l.invite_create(&spec)).unwrap();
    let gate = Arc::new(Barrier::new(8));
    let players: Vec<_> = (0..8u8)
        .map(|n| {
            let (handle, gate) = (handle.clone(), gate.clone());
            thread::spawn(move || {
                let req = redeem_req(1, &format!("player{n}"), 0x40 + n);
                gate.wait();
                handle.with(|l| l.redeem(&req)).unwrap()
            })
        })
        .collect();
    let results: Vec<_> = players.into_iter().map(|p| p.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(
        results
            .iter()
            .all(|r| matches!(r, Ok(_) | Err(ClassicRefusal::BadCode)))
    );
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn the_database_itself_refuses_broken_rows() {
    let mut rig = PgRig::new();
    let holder = linked(&mut rig, "alice", 0x51);
    let (_, g) = table(&mut rig, &holder, "Iris");
    let req = device_req("a", g, &holder, "Iris", 1);
    offered(&mut rig, &req, &device_seat(&holder));
    invite(&mut rig, 1);
    redeem(&mut rig, 1, "frodo", 0x41).unwrap();
    invite(&mut rig, 2);
    let mut db = rig.raw();
    let invite = |cols: &str, vals: &str| {
        format!(
            "INSERT INTO d2link.invites (code_hash, issuer, created_at, expires_at{cols})
             VALUES (decode(repeat('07', 32), 'hex'), 'x', now(), now() + interval '1 day'{vals})"
        )
    };
    let device = |key: &str, device_ref: &str, rest: &str| {
        format!(
            "INSERT INTO d2link.devices (device_key, device_ref, account_key, label, linked_at, last_used_at)
             VALUES (decode(repeat('{key}', 32), 'hex'), decode(repeat('{device_ref}', 8), 'hex'), {rest}, now(), now())"
        )
    };
    for sql in [
        // A code twice, a hash of another size, an expiry in the past, half a redemption, another account's redemption.
        "INSERT INTO d2link.invites (code_hash, issuer, created_at, expires_at)
         SELECT code_hash, 'x', now(), now() + interval '1 day' FROM d2link.invites LIMIT 1".into(),
        "UPDATE d2link.invites SET code_hash = '\\x01'".into(),
        "UPDATE d2link.invites SET expires_at = created_at".into(),
        invite(", redeemed_at", ", now()"),
        invite(", redeemed_by", ", 'sam'"),
        invite(", for_account, redeemed_at, redeemed_by", ", 'frodo', now(), 'sam'"),
        invite(", for_account", ", 'Frodo'"),
        invite(", note", ", ''"),
        // One principal for two accounts, an account without its invite, a closing without a reason.
        "INSERT INTO d2link.invited_accounts (account_key, principal_id, invite_id, created_at)
         SELECT 'sam', principal_id, invite_id, now() FROM d2link.invited_accounts".into(),
        "INSERT INTO d2link.invited_accounts (account_key, principal_id, invite_id, created_at)
         VALUES ('sam', decode(repeat('07', 16), 'hex'), 999, now())".into(),
        "UPDATE d2link.invited_accounts SET closed_at = now()".into(),
        "UPDATE d2link.invited_accounts SET closed_at = now(), close_reason = 1".into(),
        // A key or a ref twice, sizes, and a name that is not canonical.
        device("51", "07", "'bob', 'x'"),
        "INSERT INTO d2link.devices (device_key, device_ref, account_key, label, linked_at, last_used_at)
         SELECT decode(repeat('07', 32), 'hex'), device_ref, 'bob', 'x', now(), now()
         FROM d2link.devices LIMIT 1".into(),
        device("07", "07", "'Bob', 'x'"),
        device("07", "07", "'bob', repeat('x', 33)"),
        "UPDATE d2link.devices SET user_hash = '\\x01'".into(),
        "UPDATE d2link.owner_proofs SET entitlements = -1".into(),
        "INSERT INTO d2link.classic_state VALUES (false, true)".into(),
        // A device key or an end only on a 1.14d seat, and an end always with its reason.
        "UPDATE d2link.leases SET classic = NULL".into(),
        "UPDATE d2link.leases SET device_key = '\\x01'".into(),
        "UPDATE d2link.leases SET classic = NULL, device_key = NULL, seat_end_at = now(), seat_end_reason = 1".into(),
        "UPDATE d2link.leases SET seat_end_at = now()".into(),
        "UPDATE d2link.leases SET seat_end_reason = 1".into(),
        "UPDATE d2link.leases SET seat_end_at = now(), seat_end_reason = 4".into(),
    ] {
        let sql: String = sql;
        let error = db.batch_execute(&sql).expect_err(&sql);
        let code = error.code().map(|c| c.code().to_owned()).unwrap_or_default();
        assert!(code.starts_with("23"), "{code}: {sql}");
    }
    // The same statements with good values pass, so the refusals above are about the values.
    for sql in [
        invite(
            ", for_account, redeemed_at, redeemed_by",
            ", 'frodo', now(), 'frodo'",
        ),
        device("07", "07", "'bob', 'x'"),
        "UPDATE d2link.leases SET seat_end_at = now(), seat_end_reason = 3".into(),
    ] {
        db.batch_execute(&sql).unwrap();
    }
}

/// The lease columns a gateway from before the 1.14d seats names in every statement.
const OLD_LEASE_COLUMNS: &str = "account_key, character_key, character_name, stash_scope, requires_stash, owner_node,
    lease_epoch, link_epoch, game_uid, offer_conn, ticket_nonce_hash, identity_ref, attempt_id, taken_user_hash,
    state, attached_mgen, final_group_id, last_save_seq, taken_at, unlisted_beats, expires_at, created_at, ended_at,
    end_reason";

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn a_database_moves_to_the_new_gateway_and_back() {
    let mut rig = PgRig::new();
    let s = link_node(&mut rig, "a", 1, 1, 1);
    let g = open_game(&mut rig, &s, 1);
    let native = seat(&mut rig, &s, g, "alice", "Iris", 1);
    // As the old gateway left it: neither the tables nor the columns.
    rig.raw()
        .batch_execute(
            "DROP TABLE d2link.classic_state, d2link.invited_accounts, d2link.invites, d2link.devices,
                        d2link.owner_proofs;
             ALTER TABLE d2link.leases DROP COLUMN device_key, DROP COLUMN seat_end_at,
                        DROP COLUMN seat_end_reason, DROP COLUMN classic",
        )
        .unwrap();
    for _ in 0..2 {
        rig.restart(None).unwrap();
        assert_eq!(lease(&mut rig, native.lease_id), native);
        assert_eq!(
            rig.link(|l| l.classic_status()).unwrap(),
            ClassicStatus::default()
        );
    }
    // An older gateway refuses a higher version, so it has to stay.
    assert_eq!(meta(&mut rig).version, 1);
    // A 1.14d seat, then a row as the old gateway writes and changes it.
    let holder = linked(&mut rig, "bob", 0x51);
    seed_character(&mut rig, "bob", "Rook", 1, 1);
    let s = link_node(&mut rig, "b", 2, 2, 2);
    let g = open_game(&mut rig, &s, 1);
    let request = device_req("b", g, &holder, "Rook", 2);
    let classic = offered(&mut rig, &request, &device_seat(&holder));
    rig.link(|l| l.cancel_offer(classic.lease_id, classic.lease_epoch))
        .unwrap();
    rig.raw()
        .batch_execute(&format!(
            "INSERT INTO d2link.leases (lease_id, {OLD_LEASE_COLUMNS})
             SELECT 900000, {OLD_LEASE_COLUMNS} FROM d2link.leases WHERE lease_id = {id};
             UPDATE d2link.leases SET ({OLD_LEASE_COLUMNS}) = ROW ({OLD_LEASE_COLUMNS})",
            id = classic.lease_id
        ))
        .unwrap();
    let old = lease(&mut rig, 900_000);
    assert!(!old.classic && old.device_key.is_none() && old.seat_end_at.is_none());
    assert!(lease(&mut rig, classic.lease_id).classic);
    assert_eq!(lease(&mut rig, native.lease_id), native);
}
