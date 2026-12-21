//! Node enrollment and rekey, the ticket-key lifecycle and the account bindings.

use super::rig::*;
use crate::native::link_pg::{
    model::*,
    tx::{
        admin::{BindOutcome, DevMenuGrant},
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
        vec![seated.lease_id]
    );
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
    assert!(rig.link(|l| l.node_revoke("a")).unwrap().is_empty());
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
        BindOutcome::Bound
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
        BindOutcome::Bound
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
    assert!(rig.link(|l| l.unbind("alice")).unwrap());
    assert_eq!(journal_len(rig), start + 6);
    assert!(!rig.link(|l| l.unbind("alice")).unwrap());
    assert_eq!(
        rig.link(|l| l.bind("alice", [1; 32])).unwrap(),
        BindOutcome::Bound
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
        BindOutcome::Bound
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

scenarios!(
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
);
