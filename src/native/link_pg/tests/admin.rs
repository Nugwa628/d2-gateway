//! Node enrollment and rekey, the ticket-key lifecycle and the account bindings.

use super::rig::*;
use crate::native::link_pg::{
    model::*,
    tx::{
        admin::{
            BindOutcome, DevMenuGrant, HOSTING_REVOKED, HostTarget, HostingRestored, NODE_REVOKED,
            Revoked, UnbindOutcome,
        },
        hello::HelloOutcome,
        lease::GrantOutcome,
    },
};

fn journal_len<R: Rig>(rig: &mut R) -> usize {
    rig.link(|l| l.hub.journal().chain().entries.len())
}

fn invalid<T: std::fmt::Debug>(result: TxResult<T>) {
    assert!(matches!(result, Err(TxError::Invalid(_))), "{result:?}");
}

fn enrollment_is_validated_before_anything_is_journaled<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    let good = journal_len(rig);
    assert_eq!(good, 2);
    let bad: [(&str, i32, i16, i32, i32, u8); 8] = [
        ("Bad", 2, 1, 64, 30_000, 2),
        ("", 2, 1, 64, 30_000, 2),
        ("b", 0, 1, 64, 30_000, 2),
        ("b", 2, 3, 64, 30_000, 2),
        ("b", 2, 1, 0, 30_000, 2),
        ("b", 2, 1, 513, 30_000, 2),
        ("b", 2, 1, 64, 4_999, 2),
        // The fingerprint of a, under another id.
        ("b", 2, 1, 64, 30_000, 1),
    ];
    for (id, gsid, tier, seats, ttl, fp) in bad {
        let mut spec = node_spec(id, gsid, fp);
        (spec.tier, spec.max_seats, spec.lease_ttl_ms) = (tier, seats, ttl);
        invalid(rig.link(|l| l.node_add(&spec)));
    }
    invalid(rig.link(|l| l.node_add(&node_spec("a", 5, 9))));
    assert_eq!(journal_len(rig), good);
    // A conflict the database finds (the gsid is unique) ends the intent, which is aborted.
    invalid(rig.link(|l| l.node_add(&node_spec("c", 1, 3))));
    assert_eq!(journal_len(rig), good + 2);
    let last = rig.link(|l| l.hub.journal().chain().entries.last().map(|e| e.kind));
    assert_eq!(last, Some(crate::native::link_pg::journal::Kind::Abort));
    assert!(rig.link(|l| l.read(|s| s.node("c"))).unwrap().is_none());
    assert_eq!(meta(rig).journal_seq, 1);
}

fn rekey_accepts_both_keys_until_it_is_finished<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seat(rig, &s, g, "alice", "Iris", 1);
    rig.link(|l| l.node_rekey("a", [2; 32])).unwrap();
    let certs = rig.link(|l| l.read(|s| s.certs("a"))).unwrap();
    assert_eq!(certs.len(), 2);
    assert_eq!(
        certs.iter().find(|c| c.fp == [1; 32]).unwrap().role,
        CertRole::Previous
    );
    assert_eq!(
        certs.iter().find(|c| c.fp == [2; 32]).unwrap().role,
        CertRole::Current
    );
    // Only one rekey at a time, and no key may serve two nodes.
    invalid(rig.link(|l| l.node_rekey("a", [3; 32])));
    invalid(rig.link(|l| l.node_rekey("zz", [3; 32])));
    // The node can still say hello with either key.
    let inc = meta(rig).incarnation;
    let hello = |rig: &mut R, fp: u8, boot: u8| {
        rig.clock().advance(secs(11));
        let req = hello_req("a", fp, boot, boot, 0, ZERO_ID);
        rig.link(|l| l.hello(&req)).unwrap()
    };
    assert!(matches!(hello(rig, 1, 5), HelloOutcome::Welcome(_)));
    assert!(matches!(hello(rig, 2, 6), HelloOutcome::Welcome(_)));
    // Finishing drops the old key and bumps the generation, displacing the old session.
    let before = rig
        .link(|l| l.read(|s| s.node("a")))
        .unwrap()
        .unwrap()
        .link_epoch;
    rig.link(|l| l.node_rekey_finish("a")).unwrap();
    let after = rig
        .link(|l| l.read(|s| s.node("a")))
        .unwrap()
        .unwrap()
        .link_epoch;
    assert!(after > before);
    assert_eq!(rig.link(|l| l.read(|s| s.certs("a"))).unwrap().len(), 1);
    assert!(matches!(
        hello(rig, 1, 7),
        HelloOutcome::Refused(Refusal::Naut)
    ));
    let again = hello_req("a", 2, 6, 9, after, inc);
    assert!(matches!(
        rig.link(|l| l.hello(&again)).unwrap(),
        HelloOutcome::Refused(Refusal::Lsup) | HelloOutcome::Welcome(_)
    ));
    invalid(rig.link(|l| l.node_rekey_finish("a")));
}

fn revoking_a_node_ends_its_seats_and_its_hellos<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let seated = seat(rig, &s, g, "alice", "Iris", 1);
    let before = rig
        .link(|l| l.read(|s| s.node("a")))
        .unwrap()
        .unwrap()
        .link_epoch;
    assert_eq!(
        rig.link(|l| l.node_revoke("a")).unwrap(),
        Revoked {
            nodes: vec!["a".into()],
            games: vec![("a".into(), g)],
            leases: vec![seated.lease_id],
        }
    );
    assert_eq!(game(rig, g).state, GameState::Retired);
    let node = rig.link(|l| l.read(|s| s.node("a"))).unwrap().unwrap();
    assert!(node.revoked_at.is_some() && node.link_epoch > before);
    assert_eq!(lease(rig, seated.lease_id).state, LeaseState::Revoked);
    // The old session is refused as revoked, a new hello as unauthorized for the node.
    let r = rig.link(|l| l.open_game(&s, g, 2));
    assert!(matches!(r, Err(TxError::Refuse(Refusal::Lrev))), "{r:?}");
    rig.clock().advance(secs(11));
    let req = hello_req("a", 1, 9, 9, 0, ZERO_ID);
    assert!(matches!(
        rig.link(|l| l.hello(&req)).unwrap(),
        HelloOutcome::Refused(Refusal::Lrev)
    ));
    invalid(rig.link(|l| l.node_revoke("zz")));
    // Revoking again changes no deadline and revokes nothing more.
    let again = rig.link(|l| l.node_revoke("a")).unwrap();
    assert!(again.leases.is_empty() && again.games.is_empty());
}

fn the_key_lifecycle_only_moves_forward<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let key = |rig: &mut R, id: i16| {
        rig.link(|l| l.read(|s| s.ticket_keys()))
            .unwrap()
            .into_iter()
            .find(|k| k.key_id == id)
            .map(|k| k.state)
    };
    invalid(rig.link(|l| l.key_stage(1, &[])));
    rig.link(|l| l.key_stage(1, &[5; 32])).unwrap();
    assert_eq!(key(rig, 1), Some(KeyState::Next));
    invalid(rig.link(|l| l.key_stage(1, &[6; 32])));
    invalid(rig.link(|l| l.key_retire(1)));
    rig.link(|l| l.key_activate(1)).unwrap();
    rig.link(|l| l.key_stage(2, &[6; 32])).unwrap();
    invalid(rig.link(|l| l.key_activate(9)));
    rig.link(|l| l.key_activate(2)).unwrap();
    assert_eq!(
        (key(rig, 1), key(rig, 2)),
        (Some(KeyState::Previous), Some(KeyState::Active))
    );
    rig.link(|l| l.key_retire(1)).unwrap();
    assert_eq!(key(rig, 1), Some(KeyState::Retired));
    assert_eq!(meta(rig).max_key_id, 2);
    // An emergency marks the key compromised and revokes offers, never a seat already taken.
    seed_character(rig, "bob", "Bo", 37, 2);
    bind(rig, "bob");
    rig.clock().advance(secs(130));
    let taken = seat(rig, &s, g, "alice", "Iris", 1);
    let offered = grant(rig, &grant_req("a", g, "bob", "Bo", 2));
    rig.link(|l| l.key_emergency(2)).unwrap();
    assert_eq!(key(rig, 2), Some(KeyState::Compromised));
    assert_eq!(lease(rig, offered.lease_id).state, LeaseState::Revoked);
    assert_eq!(lease(rig, taken.lease_id).state, LeaseState::Active);
    invalid(rig.link(|l| l.key_retire(2)));
    invalid(rig.link(|l| l.key_emergency(9)));
}

fn bindings_are_journaled_once<R: Rig>(rig: &mut R) {
    let start = journal_len(rig);
    assert_eq!(
        rig.link(|l| l.bind("alice", USER)).unwrap(),
        BindOutcome::Bound(Revoked::default())
    );
    assert_eq!(journal_len(rig), start + 2);
    // D13-A: a second account of the same identity, and idempotent repeats, add nothing new.
    assert_eq!(
        rig.link(|l| l.bind("alice", USER)).unwrap(),
        BindOutcome::AlreadyBound
    );
    assert_eq!(
        rig.link(|l| l.bind("alice", [1; 32])).unwrap(),
        BindOutcome::BoundToAnother
    );
    assert_eq!(journal_len(rig), start + 2);
    assert_eq!(
        rig.link(|l| l.bind("bob", USER)).unwrap(),
        BindOutcome::Bound(Revoked::default())
    );
    assert_eq!(journal_len(rig), start + 4);
    for account in ["alice", "bob"] {
        let bound = rig
            .link(|l| l.read(|s| s.binding(account)))
            .unwrap()
            .unwrap();
        assert_eq!(
            (bound.user_hash, bound.bound_via.as_str()),
            (USER, "gateway_login")
        );
    }
    // Support may unbind; the account can then bind to another identity.
    assert_eq!(
        rig.link(|l| l.unbind("alice")).unwrap(),
        UnbindOutcome::Unbound {
            named_hosting_block: false
        }
    );
    assert_eq!(journal_len(rig), start + 6);
    assert_eq!(
        rig.link(|l| l.unbind("alice")).unwrap(),
        UnbindOutcome::NotBound
    );
    assert_eq!(
        rig.link(|l| l.bind("alice", [1; 32])).unwrap(),
        BindOutcome::Bound(Revoked::default())
    );
}

fn account_keys_are_canonical_or_refused<R: Rig>(rig: &mut R) {
    let start = journal_len(rig);
    for key in ["Alice", "al ice", "", &"a".repeat(32)] {
        invalid(rig.link(|l| l.bind(key, USER)));
        invalid(rig.link(|l| l.unbind(key)));
    }
    assert_eq!(journal_len(rig), start);
    assert_eq!(
        rig.link(|l| l.bind("a-l_1", USER)).unwrap(),
        BindOutcome::Bound(Revoked::default())
    );
}

fn dev_menu_row<R: Rig>(rig: &mut R, account: &str) -> Option<DevMenuAccount> {
    rig.link(|l| l.read(|s| s.dev_menu_account(account)))
        .unwrap()
}

fn dev_menu_grants_and_revokes_are_idempotent<R: Rig>(rig: &mut R) {
    let start = journal_len(rig);
    assert_eq!(
        rig.link(|l| l.dev_menu_grant("devone", None)).unwrap(),
        DevMenuGrant::Added
    );
    assert_eq!(journal_len(rig), start + 2);
    let added = dev_menu_row(rig, "devone").unwrap();
    assert_eq!(added.note, None);
    assert_eq!(
        rig.link(|l| l.dev_menu_grant("devone", None)).unwrap(),
        DevMenuGrant::Unchanged
    );
    assert_eq!(journal_len(rig), start + 2);
    rig.clock().advance(secs(5));
    assert_eq!(
        rig.link(|l| l.dev_menu_grant("devone", Some("ops; qa")))
            .unwrap(),
        DevMenuGrant::Updated
    );
    assert_eq!(journal_len(rig), start + 4);
    let updated = dev_menu_row(rig, "devone").unwrap();
    assert_eq!(updated.note.as_deref(), Some("ops; qa"));
    assert_eq!(updated.granted_at, added.granted_at);
    assert!(updated.updated_at > added.updated_at);
    assert_eq!(
        rig.link(|l| l.dev_menu_grant("devone", Some("ops; qa")))
            .unwrap(),
        DevMenuGrant::Unchanged
    );
    assert_eq!(journal_len(rig), start + 4);
    assert!(rig.link(|l| l.dev_menu_revoke("devone")).unwrap());
    assert_eq!(journal_len(rig), start + 6);
    assert!(!rig.link(|l| l.dev_menu_revoke("devone")).unwrap());
    assert_eq!(journal_len(rig), start + 6);
    assert!(dev_menu_row(rig, "devone").is_none());
}

fn dev_menu_rejects_bad_keys_and_notes_without_journaling<R: Rig>(rig: &mut R) {
    let start = journal_len(rig);
    for key in ["Dev", "", &"a".repeat(32), "a;b"] {
        invalid(rig.link(|l| l.dev_menu_grant(key, None)));
        invalid(rig.link(|l| l.dev_menu_revoke(key)));
    }
    for note in ["", "tab\there", "line\nbreak", &"n".repeat(201)] {
        invalid(rig.link(|l| l.dev_menu_grant("devone", Some(note))));
    }
    assert_eq!(journal_len(rig), start);
    assert!(rig.link(|l| l.dev_menu_list()).unwrap().is_empty());
    let longest = "n".repeat(200);
    assert_eq!(
        rig.link(|l| l.dev_menu_grant(&"d".repeat(31), Some(&longest)))
            .unwrap(),
        DevMenuGrant::Added
    );
}

fn dev_menu_list_is_sorted_by_account<R: Rig>(rig: &mut R) {
    for account in ["devtwo", "acct-one", "devone"] {
        rig.link(|l| l.dev_menu_grant(account, Some("n"))).unwrap();
    }
    let keys: Vec<String> = rig
        .link(|l| l.dev_menu_list())
        .unwrap()
        .into_iter()
        .map(|row| row.account_key)
        .collect();
    assert_eq!(keys, ["acct-one", "devone", "devtwo"]);
}

fn a_grant_reports_whether_the_account_is_on_the_dev_menu_list<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    for (account, name) in [("devone", "Dev"), ("acct-one", "Plain")] {
        seed_character(rig, account, name, 37, 2);
        bind(rig, account);
    }
    rig.link(|l| l.dev_menu_grant("devone", None)).unwrap();
    let mut flags = Vec::new();
    for (conn, account, name) in [(1, "devone", "Dev"), (2, "acct-one", "Plain")] {
        let req = ready(rig, &grant_req("a", g, account, name, conn));
        match rig.link(|l| l.grant(&req)).unwrap() {
            GrantOutcome::Granted { dev_menu, .. } => flags.push(dev_menu),
            other => panic!("grant failed: {other:?}"),
        }
    }
    assert_eq!(flags, [true, false]);
}

fn community_enrollment_renews_rotates_and_never_expires<R: Rig>(rig: &mut R) {
    enroll(rig, "official", 1, 1);
    let spec = community_spec(0x11, 0x21, "us-east", "Community East", "alice-host");
    let first = rig.link(|l| l.enroll_community_node(&spec)).unwrap();
    assert!(!first.cert_rotated);
    assert!(first.gsid >= 1000);

    let node = rig.link(|l| l.node(&first.node_id)).unwrap().unwrap();
    assert_eq!(node.tier, 2);
    assert_eq!(node.region, "us-east");
    assert_eq!(node.label, "Community East");
    assert_eq!(node.host_name, "alice-host");
    assert_eq!(node.owner_identity_hash, Some([0x11; 32]));

    rig.clock().advance(secs(3600));
    let renewed = rig.link(|l| l.enroll_community_node(&spec)).unwrap();
    assert_eq!(renewed.node_id, first.node_id);
    assert_eq!(renewed.gsid, first.gsid);
    assert!(!renewed.cert_rotated);
    assert_eq!(rig.link(|l| l.nodes()).unwrap().len(), 2);

    rig.clock().advance(secs(3600));
    let rotated_spec = community_spec(0x11, 0x22, "eu-west", "Community EU", "alice-host");
    let rotated = rig.link(|l| l.enroll_community_node(&rotated_spec)).unwrap();
    assert_eq!(rotated.node_id, first.node_id);
    assert_eq!(rotated.gsid, first.gsid);
    assert!(rotated.cert_rotated);
    let certs = rig.link(|l| l.read(|s| s.certs(&first.node_id))).unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].fp, [0x22; 32]);
    assert_eq!(certs[0].role, CertRole::Current);

    let dup_community_fp = community_spec(0x12, 0x22, "us-west", "Dup", "bob");
    invalid(rig.link(|l| l.enroll_community_node(&dup_community_fp)));
    let dup_official_fp = community_spec(0x12, 1, "us-west", "Dup", "bob");
    invalid(rig.link(|l| l.enroll_community_node(&dup_official_fp)));

    let active_fps: Vec<[u8; 32]> = rig
        .link(|l| l.certs())
        .unwrap()
        .into_iter()
        .map(|c| c.fp)
        .collect();
    assert!(active_fps.contains(&[1; 32]));
    assert!(active_fps.contains(&[0x22; 32]));

    rig.clock().advance(secs(30 * 24 * 3600));
    let a_month_later: Vec<[u8; 32]> = rig
        .link(|l| l.certs())
        .unwrap()
        .into_iter()
        .map(|c| c.fp)
        .collect();
    assert_eq!(a_month_later, active_fps);
}

fn audit_events_and_alerts_persist_and_filter<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    enroll(rig, "b", 2, 2);
    let boot = [0xAA; 16];
    let make_event = |seq: u64, delta: i64| AuditEventRow {
        node_id: "a".to_owned(),
        boot_id: boot,
        seq,
        prev_hash: [seq as u8; 32],
        event_hash: [(seq + 1) as u8; 32],
        record_digest: [(seq + 2) as u8; 32],
        kind: 3,
        hub_unix_ms: 1_700_000_000_000 + seq,
        game_uid: 10,
        lease_id: 20,
        account_ref: [0x55; 16],
        character_name: "Iris".to_owned(),
        item_fingerprint: u64::MAX - seq,
        amount_delta: delta,
        detail: vec![1, 2, 3],
        recorded_at: Ts::default(),
    };
    rig.link(|l| l.record_audit_event(&make_event(2, 200))).unwrap();
    rig.link(|l| l.record_audit_event(&make_event(0, 10))).unwrap();
    rig.link(|l| l.record_audit_event(&make_event(1, 100))).unwrap();
    rig.link(|l| l.record_audit_event(&make_event(1, 999))).unwrap();

    let events = rig.link(|l| l.audit_events("a", boot)).unwrap();
    let summary: Vec<(u64, i64, u64)> = events
        .iter()
        .map(|e| (e.seq, e.amount_delta, e.item_fingerprint))
        .collect();
    assert_eq!(
        summary,
        vec![(0, 10, u64::MAX), (1, 100, u64::MAX - 1), (2, 200, u64::MAX - 2)]
    );
    let latest = rig
        .link(|l| l.latest_audit_event("a", boot))
        .unwrap()
        .unwrap();
    assert_eq!((latest.seq, latest.amount_delta), (2, 200));
    assert!(
        rig.link(|l| l.latest_audit_event("b", boot))
            .unwrap()
            .is_none()
    );
    let single = rig.link(|l| l.audit_event("a", boot, 1)).unwrap().unwrap();
    assert_eq!((single.seq, single.amount_delta), (1, 100));
    assert!(rig.link(|l| l.audit_event("a", boot, 99)).unwrap().is_none());

    let make_alert = |node_id: &str, kind: &str| AuditAlertRow {
        alert_id: 0,
        node_id: node_id.to_owned(),
        boot_id: Some(boot),
        game_uid: Some(42),
        account: Some("alice".to_owned()),
        character_name: Some("Iris".to_owned()),
        alert_kind: kind.to_owned(),
        severity: "high".to_owned(),
        detail: format!("detail-{kind}"),
        created_at: Ts::default(),
    };
    rig.link(|l| l.record_audit_alert(&make_alert("a", "k1"))).unwrap();
    rig.link(|l| l.record_audit_alert(&make_alert("b", "k2"))).unwrap();
    rig.link(|l| l.record_audit_alert(&make_alert("a", "k3"))).unwrap();

    let a_alerts = rig.link(|l| l.audit_alerts(Some("a"))).unwrap();
    assert_eq!(
        a_alerts.iter().map(|a| a.alert_kind.as_str()).collect::<Vec<_>>(),
        vec!["k1", "k3"]
    );
    let b_alerts = rig.link(|l| l.audit_alerts(Some("b"))).unwrap();
    assert_eq!(
        b_alerts.iter().map(|a| a.alert_kind.as_str()).collect::<Vec<_>>(),
        vec!["k2"]
    );
    let all_alerts = rig.link(|l| l.audit_alerts(None)).unwrap();
    assert_eq!(
        all_alerts.iter().map(|a| a.alert_kind.as_str()).collect::<Vec<_>>(),
        vec!["k1", "k2", "k3"]
    );
    assert!(all_alerts.windows(2).all(|w| w[0].alert_id < w[1].alert_id));
}

fn revoked_community_node_cannot_reenroll<R: Rig>(rig: &mut R) {
    let spec = community_spec(0x31, 0x41, "us-east", "Community", "alice");
    let enrolled = rig.link(|l| l.enroll_community_node(&spec)).unwrap();
    assert_eq!(rig.link(|l| l.certs()).unwrap().len(), 1);

    rig.link(|l| l.node_revoke(&enrolled.node_id)).unwrap();
    let revoked_at = rig
        .link(|l| l.node(&enrolled.node_id))
        .unwrap()
        .unwrap()
        .revoked_at;
    assert!(revoked_at.is_some());
    assert!(rig.link(|l| l.certs()).unwrap().is_empty());

    let same_fp_err = rig.link(|l| l.enroll_community_node(&spec)).unwrap_err();
    assert!(
        matches!(same_fp_err, TxError::Invalid("community node is revoked")),
        "{same_fp_err:?}"
    );
    let rotated_spec = community_spec(0x31, 0x42, "eu-west", "Community 2", "alice");
    let new_fp_err = rig
        .link(|l| l.enroll_community_node(&rotated_spec))
        .unwrap_err();
    assert!(
        matches!(new_fp_err, TxError::Invalid("community node is revoked")),
        "{new_fp_err:?}"
    );

    let after = rig.link(|l| l.node(&enrolled.node_id)).unwrap().unwrap();
    assert_eq!(after.revoked_at, revoked_at);
    assert!(rig.link(|l| l.certs()).unwrap().is_empty());
    assert!(
        rig.link(|l| l.read(|s| s.cert_by_fp(&[0x42; 32])))
            .unwrap()
            .is_none()
    );
}

fn community_cert_rotation_bumps_link_epoch_and_invalidates_session<R: Rig>(rig: &mut R) {
    let (enrolled, session) = link_community_node(rig, 0x51, 0x61, 1);
    let epoch_before = rig
        .link(|l| l.node(&enrolled.node_id))
        .unwrap()
        .unwrap()
        .link_epoch;

    let renew_spec = community_spec(0x51, 0x61, "us-east", "Community Renewed", "host");
    let renewed = rig.link(|l| l.enroll_community_node(&renew_spec)).unwrap();
    assert!(!renewed.cert_rotated);
    assert_eq!(
        rig.link(|l| l.node(&enrolled.node_id))
            .unwrap()
            .unwrap()
            .link_epoch,
        epoch_before
    );
    let game = open_game(rig, &session, 1);

    let rotate_spec = community_spec(0x51, 0x62, "us-east", "Community Rotated", "host");
    let rotated = rig.link(|l| l.enroll_community_node(&rotate_spec)).unwrap();
    assert!(rotated.cert_rotated);
    let epoch_after = rig
        .link(|l| l.node(&enrolled.node_id))
        .unwrap()
        .unwrap()
        .link_epoch;
    assert!(epoch_after > epoch_before);
    let stale = rig.link(|l| l.open_game(&session, game, 2));
    assert!(
        matches!(stale, Err(TxError::Refuse(Refusal::Lsup))),
        "{stale:?}"
    );
}

fn account(name: &str) -> HostTarget {
    HostTarget::Account(name.to_owned())
}

/// `account` proves `identity` at a logon and then enrolls a node with a certificate.
fn host<R: Rig>(rig: &mut R, account: &str, identity: u8, fp: u8) -> TxResult<String> {
    rig.link(|l| l.bind(account, [identity; 32]))?;
    let spec = community_spec(identity, fp, "us-east", "Community", account);
    rig.link(|l| l.enroll_community_node(&spec))
        .map(|enrolled| enrolled.node_id)
}

fn refused_as(result: TxResult<String>, why: &str) {
    match result {
        Err(TxError::Invalid(got)) => assert_eq!(got, why),
        other => panic!("expected {why:?}, got {other:?}"),
    }
}

fn hosting_revoke_ends_the_node_and_keeps_the_saved_characters<R: Rig>(rig: &mut R) {
    // Past the startup window, in which a revoked seat stays held back like an expired one.
    rig.clock().advance(secs(300));
    let official = link_node(rig, "fi-1", 1, 1, 1);
    let node = host(rig, "hoster", 0x31, 0x41).unwrap();
    let session = relink(rig, &node, 0x41, 1);
    let g = open_game(rig, &session, 1);
    let seated = seat(rig, &session, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    let saved = seat_save(rig, &seated, 1, 9, false);
    let committed = group(g, 1, 1, ZERO_ID, 0xB0, inc, vec![saved]);
    rig.link(|l| l.save(&session, &committed)).unwrap();
    let image = kv(rig, "realmd:char:alice:Iris");

    let out = rig
        .link(|l| l.hosting_revoke(&account("hoster"), Some("cheating")))
        .unwrap();
    assert_eq!(out.ended.nodes, vec![node.clone()]);
    assert_eq!(out.ended.games, vec![(node.clone(), g)]);
    assert_eq!(out.ended.leases, vec![seated.lease_id]);
    assert_eq!(lease(rig, seated.lease_id).state, LeaseState::Revoked);
    assert_eq!(game(rig, g).state, GameState::Retired);
    assert!(
        rig.link(|l| l.certs())
            .unwrap()
            .iter()
            .all(|c| c.node_id != node)
    );

    // The node can neither save, renew nor come back; what it had committed stays as it was.
    let late = seat_save(rig, &seated, 2, 80, true);
    let late = group(g, 1, 2, [0xB0; 16], 0xB1, inc, vec![late]);
    let late = rig.link(|l| l.save(&session, &late));
    assert!(matches!(late, Err(TxError::Refuse(Refusal::Lrev))), "{late:?}");
    let beat = rig.link(|l| l.renew(&session, &Default::default()));
    assert!(matches!(beat, Err(TxError::Refuse(Refusal::Lrev))), "{beat:?}");
    for (boot, resume) in [(1, session.generation), (9, 0)] {
        let req = hello_req(&node, 0x41, boot, 9, resume, inc);
        assert!(matches!(
            rig.link(|l| l.hello(&req)).unwrap(),
            HelloOutcome::Refused(Refusal::Lrev)
        ));
    }
    assert_eq!(kv(rig, "realmd:char:alice:Iris"), image);

    // The player's account and character are free at once, and official nodes are untouched.
    let elsewhere = open_game(rig, &official, 1);
    let again = grant(rig, &grant_req("fi-1", elsewhere, "alice", "Iris", 2));
    assert_eq!(again.state, LeaseState::Offered);
}

fn a_revoked_host_cannot_enroll_under_another_name<R: Rig>(rig: &mut R) {
    host(rig, "hoster", 0x31, 0x41).unwrap();
    rig.link(|l| l.hosting_revoke(&account("hoster"), None))
        .unwrap();
    // The same certificate, then a new one.
    refused_as(host(rig, "hoster", 0x31, 0x41), HOSTING_REVOKED);
    refused_as(host(rig, "hoster", 0x31, 0x42), HOSTING_REVOKED);
    // Another realm account on the same Battle.net identity.
    refused_as(host(rig, "alt", 0x31, 0x43), HOSTING_REVOKED);
    // The same realm account, re-bound to another identity, and then an alt of that identity.
    rig.link(|l| l.unbind("hoster")).unwrap();
    refused_as(host(rig, "hoster", 0x32, 0x44), HOSTING_REVOKED);
    refused_as(host(rig, "alt2", 0x32, 0x45), HOSTING_REVOKED);
    // Nobody else is affected.
    host(rig, "neighbor", 0x50, 0x51).unwrap();
}

fn names(items: &[&str]) -> std::collections::BTreeSet<String> {
    items.iter().map(|name| (*name).to_owned()).collect()
}

fn revoke_hosting<R: Rig>(rig: &mut R, target: &HostTarget) {
    rig.link(|l| l.hosting_revoke(target, None)).unwrap();
}

fn restore<R: Rig>(rig: &mut R, target: &HostTarget) -> HostingRestored {
    rig.link(|l| l.hosting_restore(target)).unwrap()
}

fn is_revoked<R: Rig>(rig: &mut R, node: &str) -> bool {
    let node = rig.link(|l| l.node(node)).unwrap().unwrap();
    node.revoked_at.is_some()
}

/// Accounts bound to a barred identity are barred through it only. Unbinding one frees whoever gets it next.
fn an_alt_is_detached_by_an_unbind_but_the_named_account_is_not<R: Rig>(rig: &mut R) {
    rig.link(|l| l.bind("alt", [0x31; 32])).unwrap();
    host(rig, "hoster", 0x31, 0x41).unwrap();
    let out = rig
        .link(|l| l.hosting_revoke(&account("hoster"), None))
        .unwrap();
    assert_eq!(out.accounts, names(&["alt", "hoster"]));
    refused_as(host(rig, "alt", 0x31, 0x42), HOSTING_REVOKED);
    assert_eq!(
        rig.link(|l| l.unbind("alt")).unwrap(),
        UnbindOutcome::Unbound {
            named_hosting_block: false
        }
    );

    // An innocent player gets the old name, and can host under it and under another account of theirs.
    let bob = host(rig, "alt", 0x33, 0x43).unwrap();
    assert_eq!(host(rig, "bob", 0x33, 0x43).unwrap(), bob);
    // Asking to restore them changes nothing for the barred player.
    let before = journal_len(rig);
    assert_eq!(restore(rig, &account("alt")), HostingRestored::NotRevoked);
    assert_eq!(restore(rig, &account("bob")), HostingRestored::NotRevoked);
    assert_eq!(journal_len(rig), before);
    // The barred identity stays barred under any name, and the named account with any identity.
    refused_as(host(rig, "alt3", 0x31, 0x44), HOSTING_REVOKED);
    assert_eq!(
        rig.link(|l| l.unbind("hoster")).unwrap(),
        UnbindOutcome::Unbound {
            named_hosting_block: true
        }
    );
    refused_as(host(rig, "hoster", 0x34, 0x45), HOSTING_REVOKED);
    refused_as(host(rig, "alt4", 0x34, 0x46), HOSTING_REVOKED);
}

/// The account name a node was enrolled under may belong to someone else by now: it links nobody.
fn a_stale_host_name_joins_nobody_but_is_reported<R: Rig>(rig: &mut R) {
    let old = host(rig, "hoster", 0x31, 0x41).unwrap();
    rig.link(|l| l.unbind("hoster")).unwrap();
    let new = host(rig, "hoster", 0x32, 0x42).unwrap();
    let out = rig
        .link(|l| l.hosting_revoke(&account("hoster"), None))
        .unwrap();
    assert_eq!((out.identities, &out.ended.nodes), (1, &vec![new.clone()]));
    assert_eq!(out.others, vec![old.clone()]);
    assert!(!is_revoked(rig, &old));
    host(rig, "first", 0x31, 0x41).unwrap();

    // The node's own id reaches whoever runs it, and only them.
    let out = rig
        .link(|l| l.hosting_revoke(&HostTarget::Node(old.clone()), None))
        .unwrap();
    assert_eq!(out.accounts, names(&["first"]));
    refused_as(host(rig, "other", 0x31, 0x43), HOSTING_REVOKED);
    assert!(is_revoked(rig, &old));
}

/// Barring an account before it is bound reaches the node its owner already runs under another account.
fn binding_a_barred_account_revokes_the_node_of_its_identity<R: Rig>(rig: &mut R) {
    let node = host(rig, "alt", 0x31, 0x41).unwrap();
    let neighbor = host(rig, "neighbor", 0x50, 0x51).unwrap();
    let session = relink(rig, &node, 0x41, 1);
    let g = open_game(rig, &session, 1);
    revoke_hosting(rig, &account("hoster"));
    assert!(!is_revoked(rig, &node));

    let bound = rig.link(|l| l.bind("hoster", [0x31; 32])).unwrap();
    let ended = Revoked {
        nodes: vec![node.clone()],
        games: vec![(node.clone(), g)],
        leases: Vec::new(),
    };
    assert_eq!(bound, BindOutcome::Bound(ended));
    assert!(is_revoked(rig, &node));
    assert!(!is_revoked(rig, &neighbor));
    let certs = rig.link(|l| l.certs()).unwrap();
    assert!(certs.iter().all(|cert| cert.node_id != node));
    let req = hello_req(&node, 0x41, 2, 9, 0, ZERO_ID);
    assert!(matches!(
        rig.link(|l| l.hello(&req)).unwrap(),
        HelloOutcome::Refused(Refusal::Lrev)
    ));
    refused_as(host(rig, "alt", 0x31, 0x42), HOSTING_REVOKED);
    // The restore undoes what the bind did.
    assert_eq!(
        restore(rig, &account("hoster")),
        HostingRestored::Restored {
            block: true,
            nodes: vec![node.clone()],
            remaining: Vec::new(),
        }
    );
    assert_eq!(host(rig, "alt", 0x31, 0x42).unwrap(), node);
}

/// Even a node that no revocation reached is refused once its owner is barred.
fn a_barred_owner_s_node_is_refused_at_its_hello<R: Rig>(rig: &mut R) {
    let node = host(rig, "hoster", 0x31, 0x41).unwrap();
    rig.link(|l| {
        l.read(|s| {
            s.put_hosting_block(&HostingBlock {
                subject: account("hoster"),
                identities: [[0x31; 32]].into(),
                note: None,
                revoked_at: T0,
                updated_at: T0,
            })
        })
    })
    .unwrap();
    assert!(!is_revoked(rig, &node));
    let req = hello_req(&node, 0x41, 1, 1, 0, ZERO_ID);
    assert!(matches!(
        rig.link(|l| l.hello(&req)).unwrap(),
        HelloOutcome::Refused(Refusal::Lrev)
    ));
}

fn an_account_that_never_hosted_can_be_revoked_and_restored<R: Rig>(rig: &mut R) {
    let out = rig
        .link(|l| l.hosting_revoke(&account("newbie"), Some("pre-emptive")))
        .unwrap();
    assert_eq!((out.identities, out.ended), (0, Revoked::default()));
    refused_as(host(rig, "newbie", 0x31, 0x41), HOSTING_REVOKED);
    let list = rig.link(|l| l.hosting_list()).unwrap();
    assert_eq!(list.blocks.len(), 1);
    let (block, accounts) = &list.blocks[0];
    assert_eq!(block.subject, account("newbie"));
    assert_eq!(block.note.as_deref(), Some("pre-emptive"));
    assert_eq!(*accounts, names(&["newbie"]));
    assert!(list.nodes.is_empty());
    // The alt is barred through that block only, so restoring the alt names the block and changes nothing.
    rig.link(|l| l.bind("alt", [0x31; 32])).unwrap();
    let before = journal_len(rig);
    assert_eq!(
        restore(rig, &account("alt")),
        HostingRestored::OtherBlocks(vec![account("newbie")])
    );
    assert_eq!(journal_len(rig), before);
    refused_as(host(rig, "alt", 0x31, 0x41), HOSTING_REVOKED);
    assert!(matches!(
        restore(rig, &account("newbie")),
        HostingRestored::Restored { block: true, .. }
    ));
    host(rig, "newbie", 0x31, 0x41).unwrap();
    let before = journal_len(rig);
    assert_eq!(restore(rig, &account("newbie")), HostingRestored::NotRevoked);
    assert_eq!(journal_len(rig), before);
}

/// Two blocks that share an identity are lifted one at a time, and the node comes back with the last one.
fn a_restore_lifts_exactly_one_block<R: Rig>(rig: &mut R) {
    let node = host(rig, "hoster", 0x31, 0x41).unwrap();
    let by_node = HostTarget::Node(node.clone());
    revoke_hosting(rig, &by_node);
    rig.link(|l| l.bind("alt", [0x31; 32])).unwrap();
    revoke_hosting(rig, &account("alt"));
    revoke_hosting(rig, &account("stranger"));
    assert_eq!(
        restore(rig, &account("hoster")),
        HostingRestored::OtherBlocks(vec![account("alt"), by_node.clone()])
    );
    assert_eq!(
        restore(rig, &account("alt")),
        HostingRestored::Restored {
            block: true,
            nodes: Vec::new(),
            remaining: vec![by_node.clone()],
        }
    );
    refused_as(host(rig, "hoster", 0x31, 0x41), HOSTING_REVOKED);
    assert!(is_revoked(rig, &node));
    assert_eq!(
        restore(rig, &by_node),
        HostingRestored::Restored {
            block: true,
            nodes: vec![node.clone()],
            remaining: Vec::new(),
        }
    );
    assert_eq!(host(rig, "hoster", 0x31, 0x41).unwrap(), node);
    refused_as(host(rig, "stranger", 0x60, 0x61), HOSTING_REVOKED);
}

/// An account may be named like a node id; neither block is taken for the other.
fn an_account_named_like_a_node_is_not_that_node<R: Rig>(rig: &mut R) {
    let node = host(rig, "hoster", 0x31, 0x41).unwrap();
    revoke_hosting(rig, &HostTarget::Node(node.clone()));
    revoke_hosting(rig, &account(&node));
    assert_eq!(rig.link(|l| l.hosting_list()).unwrap().blocks.len(), 2);
    assert_eq!(
        restore(rig, &account(&node)),
        HostingRestored::Restored {
            block: true,
            nodes: Vec::new(),
            remaining: Vec::new(),
        }
    );
    refused_as(host(rig, "hoster", 0x31, 0x41), HOSTING_REVOKED);
}

/// What an enrollment entry carries as its expiry has to pass through the functions an older gateway stores it with.
fn the_journaled_expiry_survives_postgres<R: Rig>(rig: &mut R) {
    use crate::native::link_pg::journal::NO_EXPIRY_US;
    let node = host(rig, "hoster", 0x31, 0x41).unwrap();
    let mut row = rig.link(|l| l.node(&node)).unwrap().unwrap();
    row.last_seen_at = Some(Ts(NO_EXPIRY_US));
    rig.link(|l| l.read(|s| s.put_node(&row))).unwrap();
    let stored = rig.link(|l| l.node(&node)).unwrap().unwrap();
    assert_eq!(stored.last_seen_at, Some(Ts(NO_EXPIRY_US)));
}

fn a_restored_host_enrolls_again_but_the_old_session_stays_dead<R: Rig>(rig: &mut R) {
    let node = host(rig, "hoster", 0x31, 0x41).unwrap();
    let session = relink(rig, &node, 0x41, 1);
    rig.link(|l| l.hosting_revoke(&HostTarget::Node(node.clone()), None))
        .unwrap();
    let restored = restore(rig, &HostTarget::Node(node.clone()));
    assert!(
        matches!(&restored, HostingRestored::Restored { nodes, .. } if *nodes == vec![node.clone()]),
        "{restored:?}"
    );
    assert_eq!(rig.link(|l| l.hosting_list()).unwrap(), Default::default());

    // Until the host enrolls again nothing of the old node works.
    assert!(rig.link(|l| l.certs()).unwrap().is_empty());
    let inc = meta(rig).incarnation;
    let old = hello_req(&node, 0x41, 1, 9, session.generation, inc);
    assert!(matches!(
        rig.link(|l| l.hello(&old)).unwrap(),
        HelloOutcome::Refused(Refusal::Naut)
    ));
    // Even with the same certificate enrolled anew, the old process cannot resume.
    assert_eq!(host(rig, "hoster", 0x31, 0x41).unwrap(), node);
    assert!(matches!(
        rig.link(|l| l.hello(&old)).unwrap(),
        HelloOutcome::Refused(Refusal::Lsup)
    ));
    let beat = rig.link(|l| l.renew(&session, &Default::default()));
    assert!(matches!(beat, Err(TxError::Refuse(Refusal::Lsup))), "{beat:?}");
    let session = relink(rig, &node, 0x41, 2);
    open_game(rig, &session, 1);
}

fn hosting_restore_lifts_a_plain_node_revoke<R: Rig>(rig: &mut R) {
    let node = host(rig, "hoster", 0x31, 0x41).unwrap();
    rig.link(|l| l.node_revoke(&node)).unwrap();
    refused_as(host(rig, "hoster", 0x31, 0x42), NODE_REVOKED);
    let list = rig.link(|l| l.hosting_list()).unwrap();
    assert!(list.blocks.is_empty());
    assert_eq!(list.nodes[0].node_id, node);
    let restored = restore(rig, &account("hoster"));
    assert_eq!(
        restored,
        HostingRestored::Restored {
            block: false,
            nodes: vec![node.clone()],
            remaining: Vec::new(),
        }
    );
    assert_eq!(host(rig, "hoster", 0x31, 0x42).unwrap(), node);
}

fn hosting_commands_refuse_official_nodes_and_bad_input<R: Rig>(rig: &mut R) {
    enroll(rig, "fi-1", 1, 1);
    let before = journal_len(rig);
    for target in [
        HostTarget::Node("fi-1".into()),
        HostTarget::Node("zz".into()),
        account("Al Ice"),
    ] {
        invalid(rig.link(|l| l.hosting_revoke(&target, None)));
        invalid(rig.link(|l| l.hosting_restore(&target)));
    }
    invalid(rig.link(|l| l.hosting_revoke(&account("a"), Some("two\nlines"))));
    assert_eq!(journal_len(rig), before);
    let node = rig.link(|l| l.node("fi-1")).unwrap().unwrap();
    assert!(node.revoked_at.is_none());
}

fn hosting_blocks_survive_a_restart<R: Rig>(rig: &mut R) {
    host(rig, "hoster", 0x31, 0x41).unwrap();
    rig.link(|l| l.hosting_revoke(&account("hoster"), Some("first")))
        .unwrap();
    rig.link(|l| l.hosting_revoke(&account("hoster"), None))
        .unwrap();
    let before = rig.link(|l| l.hosting_list()).unwrap();
    assert_eq!(before.blocks.len(), 1);
    assert_eq!(before.blocks[0].0.note.as_deref(), Some("first"));
    rig.restart(None).unwrap();
    assert_eq!(rig.link(|l| l.hosting_list()).unwrap(), before);
    refused_as(host(rig, "hoster", 0x31, 0x42), HOSTING_REVOKED);
}

scenarios!(
    hosting_revoke_ends_the_node_and_keeps_the_saved_characters,
    a_revoked_host_cannot_enroll_under_another_name,
    an_alt_is_detached_by_an_unbind_but_the_named_account_is_not,
    a_stale_host_name_joins_nobody_but_is_reported,
    binding_a_barred_account_revokes_the_node_of_its_identity,
    a_barred_owner_s_node_is_refused_at_its_hello,
    a_restore_lifts_exactly_one_block,
    an_account_named_like_a_node_is_not_that_node,
    the_journaled_expiry_survives_postgres,
    an_account_that_never_hosted_can_be_revoked_and_restored,
    a_restored_host_enrolls_again_but_the_old_session_stays_dead,
    hosting_restore_lifts_a_plain_node_revoke,
    hosting_commands_refuse_official_nodes_and_bad_input,
    hosting_blocks_survive_a_restart,
    enrollment_is_validated_before_anything_is_journaled,
    rekey_accepts_both_keys_until_it_is_finished,
    revoking_a_node_ends_its_seats_and_its_hellos,
    the_key_lifecycle_only_moves_forward,
    bindings_are_journaled_once,
    account_keys_are_canonical_or_refused,
    dev_menu_grants_and_revokes_are_idempotent,
    dev_menu_rejects_bad_keys_and_notes_without_journaling,
    dev_menu_list_is_sorted_by_account,
    a_grant_reports_whether_the_account_is_on_the_dev_menu_list,
    community_enrollment_renews_rotates_and_never_expires,
    revoked_community_node_cannot_reenroll,
    community_cert_rotation_bumps_link_epoch_and_invalidates_session,
    audit_events_and_alerts_persist_and_filter,
);
