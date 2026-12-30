// SPDX-License-Identifier: AGPL-3.0-or-later

//! 1.14d seats on PostgreSQL alone: two sessions at once, the constraints, and databases of an older gateway.

use std::{
    collections::BTreeMap,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use super::{classic::*, rig::*};
use crate::native::{
    Namespace, Reply,
    link_pg::{
        bans::Bans,
        hub::Backend,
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
            bans: &Bans::default(),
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

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn a_registration_never_reopens_a_closed_account() {
    let mut rig = PgRig::new();
    player(&mut rig, "frodo", 0x41);
    let closing: Body<'_, Option<AccountEnded>> =
        Box::new(|s, ctx| t_account_close(s, ctx, "frodo"));
    let registering: Body<'_, Reply> = Box::new(|s, _| register_in(s, "frodo"));
    let (ended, registered) = race(&mut rig, closing, registering);
    assert!(ended.is_some());
    assert_eq!(registered, Reply::Int(0));
    assert_eq!(
        kv(&mut rig, "realmd:gateway:account:frodo").unwrap(),
        CLOSED_MARKER
    );
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn a_closing_meets_a_grant_and_a_take() {
    let mut rig = PgRig::new();
    let first = player(&mut rig, "acc0", 0x40);
    let (s, g) = table(&mut rig, &first, "Hero0");
    let mut players = vec![first];
    for n in 1..4u8 {
        let who = player(&mut rig, &format!("acc{n}"), 0x40 + n);
        seed_character(&mut rig, &who.account, &format!("Hero{n}"), 1, 1);
        players.push(who);
    }
    let closing = |n: usize| -> Body<'static, Option<AccountEnded>> {
        let account = players[n].account.clone();
        Box::new(move |s, ctx| t_account_close(s, ctx, &account))
    };
    let granting = |rig: &mut PgRig, n: usize| -> Body<'static, GrantOutcome> {
        let who = players[n].clone();
        let req = ready(rig, &classic_req("a", g, &who, &format!("Hero{n}"), 1));
        Box::new(move |s, ctx| t_grant_classic(s, ctx, &req, &who.key))
    };
    // The grant first: the closing finds the offer and cancels it.
    let grant = granting(&mut rig, 0);
    let (outcome, ended) = race(&mut rig, grant, closing(0));
    let GrantOutcome::Granted { lease: offer, .. } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(ended.unwrap().seats[0].lease_id, offer.lease_id);
    assert_eq!(lease(&mut rig, offer.lease_id).state, LeaseState::Released);
    // The closing first: no seat.
    let grant = granting(&mut rig, 1);
    let (_, outcome) = race(&mut rig, closing(1), grant);
    assert!(matches!(
        outcome,
        GrantOutcome::Unavailable(Unavailable::Account)
    ));
    // The same for a claimed seat that is about to be taken.
    let mut state_after = |n: usize, take_first: bool| {
        let who = &players[n];
        let req = classic_req("a", g, who, &format!("Hero{n}"), 1);
        let offer = offered(&mut rig, &req, &who.key);
        claim(&mut rig, &s, &offer, 1);
        let (take, session) = (take_req(&offer, who), s.clone());
        let taking: Body<'static, TakeOutcome> =
            Box::new(move |s, ctx| t_take_device(s, ctx, &session, &take, true));
        let (taken, ended) = if take_first {
            race(&mut rig, taking, closing(n))
        } else {
            let (ended, taken) = race(&mut rig, closing(n), taking);
            (taken, ended)
        };
        assert_eq!(ended.unwrap().seats.len(), 1);
        (taken, lease(&mut rig, offer.lease_id))
    };
    let (taken, row) = state_after(2, false);
    assert_eq!(taken, TakeOutcome::IdentityMismatch);
    assert_eq!(row.state, LeaseState::Revoked);
    let (taken, row) = state_after(3, true);
    assert_eq!(taken, TakeOutcome::Active);
    assert_eq!(row.state, LeaseState::Active);
    assert!(row.seat_end_at.is_some());
}

#[test]
#[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
fn the_database_itself_refuses_broken_seats() {
    let mut rig = PgRig::new();
    let frodo = player(&mut rig, "frodo", 0x51);
    let (_, g) = table(&mut rig, &frodo, "Ring");
    offered(
        &mut rig,
        &classic_req("a", g, &frodo, "Ring", 1),
        &frodo.key,
    );
    let mut db = rig.raw();
    // A session key or an end only on a 1.14d seat, and an end always with its reason.
    for set in [
        "classic = NULL",
        "device_key = '\\x01'",
        "classic = NULL, device_key = NULL, seat_end_at = now(), seat_end_reason = 3",
        "seat_end_at = now()",
        "seat_end_reason = 3",
        "seat_end_at = now(), seat_end_reason = 1",
        "seat_end_at = now(), seat_end_reason = 4",
    ] {
        let error = db
            .batch_execute(&format!("UPDATE d2link.leases SET {set}"))
            .expect_err(set);
        let code = error
            .code()
            .map(|c| c.code().to_owned())
            .unwrap_or_default();
        assert!(code.starts_with("23"), "{code}: {set}");
    }
    db.batch_execute("UPDATE d2link.leases SET seat_end_at = now(), seat_end_reason = 3")
        .unwrap();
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
    // As the old gateway left it: without the columns.
    rig.raw()
        .batch_execute(
            "ALTER TABLE d2link.leases DROP COLUMN device_key, DROP COLUMN seat_end_at,
                        DROP COLUMN seat_end_reason, DROP COLUMN classic",
        )
        .unwrap();
    let tables = |rig: &PgRig| -> Vec<String> {
        rig.raw()
            .query(
                "SELECT tablename::text FROM pg_tables WHERE schemaname = 'd2link' ORDER BY 1",
                &[],
            )
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect()
    };
    let old_tables = tables(&rig);
    for _ in 0..2 {
        rig.restart(None).unwrap();
        assert_eq!(tables(&rig), old_tables);
        assert_eq!(lease(&mut rig, native.lease_id), native);
        assert_eq!(
            rig.link(|l| l.classic_status()).unwrap(),
            ClassicStatus::default()
        );
    }
    // An older gateway refuses a higher version, so it has to stay.
    assert_eq!(meta(&mut rig).version, 1);
    // A 1.14d seat, then a row as the old gateway writes and changes it.
    let bob = player(&mut rig, "bob", 0x51);
    seed_character(&mut rig, "bob", "Rook", 1, 1);
    let s = link_node(&mut rig, "b", 2, 2, 2);
    let g = open_game(&mut rig, &s, 1);
    let request = classic_req("b", g, &bob, "Rook", 2);
    let classic = offered(&mut rig, &request, &bob.key);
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
