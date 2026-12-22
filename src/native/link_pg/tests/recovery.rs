//! The write-ahead journal, crash recovery, the mirror, sequence ceilings and restore.

use super::rig::*;
use crate::native::link_pg::{
    clock::Clock,
    hub::Fault,
    journal::{self, Kind, Mirror},
    model::*,
};

fn entries<R: Rig>(rig: &mut R) -> Vec<(Kind, i64)> {
    rig.link(|l| {
        l.hub
            .journal()
            .chain()
            .entries
            .iter()
            .map(|e| (e.kind, e.seq))
            .collect()
    })
}

fn node_exists<R: Rig>(rig: &mut R, id: &str) -> bool {
    rig.link(|l| l.read(|s| s.node(id))).unwrap().is_some()
}

fn a_crash_after_the_intent_is_aborted_and_leaves_no_gap<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    assert_eq!(entries(rig), vec![(Kind::Intent, 1), (Kind::Commit, 1)]);
    // R6(g): the process dies with the intent fsynced and the database not yet committed.
    rig.link(|l| l.hub.fault = Some(Fault::AfterIntent));
    let r = rig.link(|l| l.node_add(&node_spec("b", 2, 2)));
    assert!(matches!(r, Err(TxError::Store(_))), "{r:?}");
    assert_eq!(entries(rig).last(), Some(&(Kind::Intent, 2)));
    // Nothing may start a second intent while the first is unresolved.
    rig.link(|l| l.hub.fault = None);
    assert!(rig.link(|l| l.node_add(&node_spec("c", 3, 3))).is_err());
    assert_eq!(entries(rig).len(), 3);
    rig.restart(None).unwrap();
    // Recovery resolves it from the database: the node never committed, so it is aborted.
    let after = entries(rig);
    assert_eq!(
        &after[..4],
        &[
            (Kind::Intent, 1),
            (Kind::Commit, 1),
            (Kind::Intent, 2),
            (Kind::Abort, 2)
        ]
    );
    assert!(!node_exists(rig, "b"));
    assert!(rig.link(|l| l.hub.alerts.iter().any(|a| a.contains("intent 2 aborted"))));
    // The next operation follows without a gap, and the database agrees with the journal.
    enroll(rig, "c", 3, 3);
    assert!(entries(rig).contains(&(Kind::Intent, 3)));
    assert_eq!(meta(rig).journal_seq, 3);
    rig.restart(None).unwrap();
}

fn a_crash_after_the_commit_gets_its_marker<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    rig.link(|l| l.hub.fault = Some(Fault::AfterCommit));
    let r = rig.link(|l| l.node_add(&node_spec("b", 2, 2)));
    assert!(matches!(r, Err(TxError::Store(_))), "{r:?}");
    // The database holds the node and the journal position, but no marker was written.
    assert_eq!(entries(rig).last(), Some(&(Kind::Intent, 2)));
    assert_eq!(meta(rig).journal_seq, 2);
    rig.link(|l| l.hub.fault = None);
    rig.restart(None).unwrap();
    assert_eq!(
        &entries(rig)[..4],
        &[
            (Kind::Intent, 1),
            (Kind::Commit, 1),
            (Kind::Intent, 2),
            (Kind::Commit, 2)
        ]
    );
    assert!(node_exists(rig, "b"));
    assert!(rig.link(|l| {
        l.hub
            .alerts
            .iter()
            .any(|a| a.contains("intent 2 committed"))
    }));
    // The mirror holds the whole chain, resolved.
    assert_eq!(rig.mirror().contents().len(), entries(rig).len());
}

/// Append what a truncated mirror lacks, as the off-box copy would be re-synced by hand.
fn refill<R: Rig>(rig: &mut R) {
    let mut mirror = rig.mirror();
    let text = std::fs::read_to_string(rig.dir().join("journal.log")).unwrap();
    let local: Vec<&str> = text.lines().collect();
    let have = mirror.lines().unwrap().len();
    for line in &local[have..] {
        mirror.append(line).unwrap();
    }
}

fn the_mirror_may_lag_one_operation_but_not_more<R: Rig>(rig: &mut R) {
    for (n, id) in ["a", "b", "c"].into_iter().enumerate() {
        enroll(rig, id, n as i32 + 1, n as u8 + 1);
    }
    let mirror = rig.mirror();
    let total = mirror.contents().len();
    assert_eq!(total, 6);
    // R6(c): missing the last operation's two entries is caught up at a normal start.
    mirror.truncate(total - 2);
    rig.restart(None).unwrap();
    assert_eq!(mirror.contents().len(), total);
    // Missing more than that is refused, and the mirror is left as it was.
    mirror.truncate(total - 3);
    assert!(rig.restart(None).is_err());
    assert_eq!(mirror.contents().len(), total - 3);
    refill(rig);
    rig.restart(None).unwrap();
    // A restore needs the exact tail: even one entry missing refuses it.
    mirror.truncate(total - 1);
    assert!(rig.restart(Some(1)).is_err());
    refill(rig);
    rig.restart(Some(1)).unwrap();
}

fn a_failing_mirror_withholds_the_acknowledgement<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    let mirror = rig.mirror();
    mirror.set_fail(true);
    let r = rig.link(|l| l.node_add(&node_spec("b", 2, 2)));
    assert!(matches!(r, Err(TxError::Store(_))), "{r:?}");
    mirror.set_fail(false);
    // The authority change is in the database and the local journal; the mirror catches up.
    rig.restart(None).unwrap();
    assert!(node_exists(rig, "b"));
    assert_eq!(mirror.contents().len(), entries(rig).len());
}

fn restore_voids_every_session_and_floors_the_sequences<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let seated = seat(rig, &s, g, "alice", "Iris", 1);
    let before = meta(rig);
    // The generation must be larger than the database's own.
    assert!(rig.restart(Some(0)).is_err());
    rig.restart(Some(1)).unwrap();
    let after = meta(rig);
    assert_ne!(after.incarnation, before.incarnation);
    assert_eq!(after.restore_generation, 1);
    // R6(a): the boot is a tombstone, the lease revoked and the game aborted.
    assert!(
        rig.link(|l| l.read(|s| s.current_boot("a")))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        rig.link(|l| l.read(|s| s.boot("a", &[1; 16])))
            .unwrap()
            .unwrap()
            .state,
        BootState::Superseded
    );
    assert_eq!(lease(rig, seated.lease_id).state, LeaseState::Revoked);
    assert_eq!(game(rig, g).state, GameState::Aborted);
    // The old session is gone for good: the same boot cannot come back.
    let stale = hello_req("a", 1, 1, 1, 0, ZERO_ID);
    assert!(matches!(
        rig.link(|l| l.hello(&stale)).unwrap(),
        crate::native::link_pg::tx::hello::HelloOutcome::Refused(Refusal::Lsup)
    ));
    // Every sequence continues above everything the old database could have handed out.
    rig.clock().advance(secs(11));
    let s = relink(rig, "a", 1, 2);
    let h = open_game(rig, &s, 1);
    assert!(h > CEILING_BLOCK, "{h}");
    let lease = seat(rig, &s, h, "bob", "Bo", 2);
    assert!(lease.lease_id > CEILING_BLOCK && lease.lease_epoch > CEILING_BLOCK);
    assert!(s.generation > CEILING_BLOCK);
}

fn restores_repeat_with_larger_generations_and_a_reversed_wall_clock<R: Rig>(rig: &mut R) {
    link_node(rig, "a", 1, 1, 1);
    let clock = rig.clock();
    for k in 1..=3i64 {
        // R6(f): the wall clock is an hour behind at every restore; only ceilings and generation order them.
        clock.advance(secs(20));
        clock.step_wall(clock.wall().minus(secs(3600)));
        rig.restart(Some(k)).unwrap();
        clock.advance(secs(11));
        let s = relink(rig, "a", 1, 10 + k as u8);
        let uid = open_game(rig, &s, 1);
        assert!(uid > k * CEILING_BLOCK, "restore {k}: {uid}");
        assert_eq!(meta(rig).restore_generation, k);
        // A generation that is not larger than every journaled one is refused.
        assert!(rig.restart(Some(k)).is_err(), "restore {k} again");
        assert!(rig.restart(Some(k - 1)).is_err());
        rig.restart(None).unwrap();
    }
    // The chain proves it: three restores, each with its own ceilings, and nothing in between lost.
    let max = rig.link(|l| l.hub.journal().chain().max_restore_generation());
    assert_eq!(max, Some(3));
    let ceiling = rig.link(|l| l.hub.journal().chain().max_ceiling(Seq::Game));
    assert_eq!(ceiling, Some(4 * CEILING_BLOCK));
}

fn the_ceiling_is_extended_when_a_sequence_runs_out<R: Rig>(rig: &mut R) {
    link_node(rig, "a", 1, 1, 1);
    let first = reserve(rig, "a", None);
    assert_eq!(
        rig.link(|l| l.read(|s| s.seq_ceiling(Seq::Game))).unwrap(),
        CEILING_BLOCK
    );
    // One more id fits under the lowered limit; the next one meets it.
    rig.link(|l| l.read(|s| s.alter_ceiling(Seq::Game, first + 1)))
        .unwrap();
    assert_eq!(reserve(rig, "a", None), first + 1);
    let after = reserve(rig, "a", None);
    assert!(after > first + 1);
    // R5(h): the hub journaled the new ceiling before applying it, so a restore cannot go below.
    let expected = first + 1 + CEILING_BLOCK;
    assert_eq!(
        rig.link(|l| l.read(|s| s.seq_ceiling(Seq::Game))).unwrap(),
        expected
    );
    assert_eq!(
        rig.link(|l| l.hub.journal().chain().max_ceiling(Seq::Game)),
        Some(expected)
    );
    let resolved = entries(rig);
    assert!(resolved.windows(2).all(|w| w[0].1 <= w[1].1));
    assert_eq!(resolved.last().map(|e| e.0), Some(Kind::Commit));
    rig.restart(None).unwrap();
}

scenarios!(
    a_crash_after_the_intent_is_aborted_and_leaves_no_gap,
    a_crash_after_the_commit_gets_its_marker,
    the_mirror_may_lag_one_operation_but_not_more,
    a_failing_mirror_withholds_the_acknowledgement,
    restore_voids_every_session_and_floors_the_sequences,
    restores_repeat_with_larger_generations_and_a_reversed_wall_clock,
    the_ceiling_is_extended_when_a_sequence_runs_out,
    restore_replays_hosting_commands_the_backup_missed,
    restore_replays_an_old_enrollment_without_its_expiry,
);

fn journal_file<R: Rig>(rig: &R) -> String {
    std::fs::read_to_string(rig.dir().join("journal.log")).unwrap()
}

/// Everything a refused restore must leave alone: the database, the journal file and its mirror.
fn frozen(rig: &MemRig) -> (String, String, Vec<String>) {
    let mut state = rig.backend.state.clone();
    let mut store = crate::native::link_pg::mem::MemStore::new(&mut state);
    let rows = crate::native::link_pg::store::LinkStore::dump(&mut store).unwrap();
    let db = format!(
        "{rows}\n{:?}\n{:?}\n{:?}\n{:?}",
        state.meta, state.nodes, state.boots, state.bindings
    );
    (db, journal_file(rig), rig.mirror().contents())
}

/// Replace the local journal and its mirror, as an operator who supplied another one would.
fn set_journal<R: Rig>(rig: &R, lines: &[String]) {
    std::fs::write(
        rig.dir().join("journal.log"),
        format!("{}\n", lines.join("\n")),
    )
    .unwrap();
    rig.mirror().replace(lines.to_vec());
}

fn refused_restore(rig: &mut MemRig, generation: i64, needle: &str) {
    let before = frozen(rig);
    let error = rig.restart(Some(generation)).unwrap_err();
    assert!(error.to_string().contains(needle), "{error}");
    assert_eq!(frozen(rig), before);
}

/// P0: a journal shorter than the backup's position, locally and off-box, refuses the restore.
#[test]
fn restore_refuses_a_journal_shorter_than_the_backup() {
    let mut rig = MemRig::new();
    enroll(&mut rig, "a", 1, 1);
    enroll(&mut rig, "b", 2, 2);
    assert_eq!(meta(&mut rig).journal_seq, 2);
    let lines = rig.mirror().contents();
    set_journal(&rig, &lines[..2]);
    refused_restore(&mut rig, 1, "shorter");
    // The complete journal is accepted again, and the restore proceeds.
    set_journal(&rig, &lines);
    rig.restart(Some(1)).unwrap();
    assert!(node_exists(&mut rig, "b"));
}

/// P0: another journal of the same length does not hold the backup's head at its position.
#[test]
fn restore_refuses_a_journal_that_diverges_at_the_backups_head() {
    let mut rig = MemRig::new();
    enroll(&mut rig, "a", 1, 1);
    enroll(&mut rig, "b", 2, 2);
    let mut other = MemRig::new();
    enroll(&mut other, "x", 1, 7);
    enroll(&mut other, "y", 2, 8);
    let foreign = other.mirror().contents();
    let lines = rig.mirror().contents();
    assert_eq!(foreign.len(), lines.len());
    set_journal(&rig, &foreign);
    refused_restore(&mut rig, 1, "backup's head");
    // A longer journal that diverges below the backup's position is refused the same way.
    enroll(&mut other, "z", 3, 9);
    set_journal(&rig, &other.mirror().contents());
    refused_restore(&mut rig, 1, "backup's head");
    set_journal(&rig, &lines);
    rig.restart(Some(1)).unwrap();
}

/// P0: an intent past the backup may or may not have applied, and nothing can say which.
#[test]
fn restore_refuses_an_unresolved_intent_past_the_backup() {
    let mut rig = MemRig::new();
    enroll(&mut rig, "a", 1, 1);
    rig.link(|l| l.hub.fault = Some(Fault::AfterIntent));
    let r = rig.link(|l| l.node_add(&node_spec("b", 2, 2)));
    assert!(matches!(r, Err(TxError::Store(_))), "{r:?}");
    assert_eq!(entries(&mut rig).last(), Some(&(Kind::Intent, 2)));
    rig.link(|l| l.hub.fault = None);
    // The unmirrored intent alone already refuses a restore; level the mirror to reach the rule.
    assert!(rig.restart(Some(1)).is_err());
    refill(&mut rig);
    refused_restore(&mut rig, 1, "unresolved intent");
    // A normal start still resolves it from the database, and the restore then goes ahead.
    rig.restart(None).unwrap();
    assert_eq!(entries(&mut rig).last(), Some(&(Kind::Abort, 2)));
    rig.restart(Some(1)).unwrap();
}

/// P0: the backup itself proves the intent at its own position committed.
#[test]
fn restore_commits_the_unresolved_intent_the_backup_already_holds() {
    let mut rig = MemRig::new();
    enroll(&mut rig, "a", 1, 1);
    rig.link(|l| l.hub.fault = Some(Fault::AfterCommit));
    let r = rig.link(|l| l.node_add(&node_spec("b", 2, 2)));
    assert!(matches!(r, Err(TxError::Store(_))), "{r:?}");
    assert_eq!(meta(&mut rig).journal_seq, 2);
    assert_eq!(entries(&mut rig).last(), Some(&(Kind::Intent, 2)));
    rig.link(|l| l.hub.fault = None);
    refill(&mut rig);
    // The backup is at the unresolved intent but names another head: refused untouched.
    let good = rig.backend.state.meta.journal_head.clone();
    rig.backend.state.meta.journal_head = Some(vec![0x55; 32]);
    refused_restore(&mut rig, 1, "backup's head");
    rig.backend.state.meta.journal_head = good;
    rig.restart(Some(1)).unwrap();
    assert!(entries(&mut rig).starts_with(&[
        (Kind::Intent, 1),
        (Kind::Commit, 1),
        (Kind::Intent, 2),
        (Kind::Commit, 2),
        (Kind::Intent, 3),
    ]));
    assert!(node_exists(&mut rig, "b"));
    assert_eq!(rig.mirror().contents().len(), entries(&mut rig).len());
}

/// R6(b): authority changes made after the backup are replayed from the journal.
#[test]
fn restore_replays_what_the_backup_missed() {
    let mut rig = MemRig::new();
    enroll(&mut rig, "a", 1, 1);
    let backup = rig.backend.state.clone();
    enroll(&mut rig, "b", 2, 2);
    bind(&mut rig, "alice");
    rig.link(|l| l.key_stage(1, &[5; 32])).unwrap();
    let relinked = relink(&mut rig, "b", 2, 4);
    rig.backend.state = backup;
    assert!(!node_exists(&mut rig, "b"));
    rig.restart(Some(1)).unwrap();
    assert!(node_exists(&mut rig, "b"));
    let binding = rig
        .link(|l| l.read(|s| s.binding("alice")))
        .unwrap()
        .unwrap();
    assert_eq!(binding.user_hash, USER);
    let keys = rig.link(|l| l.read(|s| s.ticket_keys())).unwrap();
    assert_eq!(
        keys.iter().map(|k| (k.key_id, k.state)).collect::<Vec<_>>(),
        vec![(1, KeyState::Next)]
    );
    // The boot the backup never saw is a tombstone too, whatever generation it had.
    let boot = rig
        .link(|l| l.read(|s| s.boot("b", &relinked.boot_id)))
        .unwrap()
        .unwrap();
    assert_eq!(boot.state, BootState::Superseded);
    let stale = hello_req("b", 2, 4, 4, 0, ZERO_ID);
    assert!(matches!(
        rig.link(|l| l.hello(&stale)).unwrap(),
        crate::native::link_pg::tx::hello::HelloOutcome::Refused(Refusal::Lsup)
    ));
}

fn dev_menu_rows(rig: &mut MemRig) -> Vec<DevMenuAccount> {
    rig.link(|l| l.dev_menu_list()).unwrap()
}

/// A revoke the backup missed is replayed, so the account is not allowlisted after the restore.
#[test]
fn restore_replays_a_dev_menu_revoke_the_backup_missed() {
    let mut rig = MemRig::new();
    enroll(&mut rig, "a", 1, 1);
    rig.link(|l| l.dev_menu_grant("devone", Some("ops")))
        .unwrap();
    let backup = rig.backend.state.clone();
    assert!(rig.link(|l| l.dev_menu_revoke("devone")).unwrap());
    rig.backend.state = backup;
    assert_eq!(dev_menu_rows(&mut rig).len(), 1);
    rig.restart(Some(1)).unwrap();
    assert!(dev_menu_rows(&mut rig).is_empty());
}

/// A grant and a later note change the backup missed are replayed into one row.
#[test]
fn restore_replays_a_dev_menu_grant_the_backup_missed() {
    let mut rig = MemRig::new();
    enroll(&mut rig, "a", 1, 1);
    let backup = rig.backend.state.clone();
    rig.link(|l| l.dev_menu_grant("devone", None)).unwrap();
    rig.link(|l| l.dev_menu_grant("devone", Some("ops")))
        .unwrap();
    rig.backend.state = backup;
    assert!(dev_menu_rows(&mut rig).is_empty());
    rig.restart(Some(1)).unwrap();
    let rows = dev_menu_rows(&mut rig);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].account_key, "devone");
    assert_eq!(rows[0].note.as_deref(), Some("ops"));
}

/// Hosting revocations and restorations the backup missed are replayed, in order.
fn restore_replays_hosting_commands_the_backup_missed<R: Rig>(rig: &mut R) {
    use crate::native::link_pg::tx::admin::{HOSTING_REVOKED, HostTarget};
    let enroll_as = |rig: &mut R, account: &str, owner: u8, fp: u8| {
        rig.link(|l| l.bind(account, [owner; 32]))?;
        let spec = community_spec(owner, fp, "us-east", "Community", account);
        rig.link(|l| l.enroll_community_node(&spec))
    };
    enroll(rig, "a", 1, 1);
    rig.back_up();
    let kept = enroll_as(rig, "banned", 0x31, 0x41).unwrap();
    let back = enroll_as(rig, "forgiven", 0x32, 0x42).unwrap();
    for name in ["banned", "forgiven"] {
        rig.link(|l| l.hosting_revoke(&HostTarget::Account(name.into()), Some("ops")))
            .unwrap();
    }
    rig.link(|l| l.hosting_restore(&HostTarget::Account("forgiven".into())))
        .unwrap();
    enroll_as(rig, "forgiven", 0x32, 0x43).unwrap();
    // This one is barred by a logon: its account was blocked before it was bound.
    let bound = enroll_as(rig, "alt", 0x33, 0x45).unwrap();
    rig.link(|l| l.hosting_revoke(&HostTarget::Account("later".into()), None))
        .unwrap();
    rig.link(|l| l.bind("later", [0x33; 32])).unwrap();
    let expected = rig.link(|l| l.hosting_list()).unwrap();
    rig.put_back();
    rig.restart(Some(1)).unwrap();

    let mut list = rig.link(|l| l.hosting_list()).unwrap();
    assert_eq!(list.blocks.len(), 2);
    for ((block, _), (was, _)) in list.blocks.iter_mut().zip(&expected.blocks) {
        (block.revoked_at, block.updated_at) = (was.revoked_at, was.updated_at);
    }
    assert_eq!(list, expected);
    let mut revoked = |id: &str| {
        let node = rig.link(|l| l.node(id)).unwrap().unwrap();
        node.revoked_at.is_some()
    };
    assert!(revoked(&kept.node_id));
    assert!(revoked(&bound.node_id));
    assert!(!revoked(&back.node_id));
    let certs = rig.link(|l| l.certs()).unwrap();
    assert!(certs.iter().any(|c| c.fp == [0x43; 32]));
    assert!(!certs.iter().any(|c| c.fp == [0x41; 32]));
    assert!(matches!(
        enroll_as(rig, "banned", 0x31, 0x44),
        Err(TxError::Invalid(HOSTING_REVOKED))
    ));
}

/// A journal from before enrollments stopped expiring is replayed into a node that never expires.
fn restore_replays_an_old_enrollment_without_its_expiry<R: Rig>(rig: &mut R) {
    enroll(rig, "a", 1, 1);
    rig.back_up();
    let spec = community_spec(0x31, 0x41, "us-east", "Community", "host");
    let enrolled = rig.link(|l| l.enroll_community_node(&spec)).unwrap();
    // Rewrite the last entries as the old gateway wrote them: with an expiry 24 hours after the enrollment.
    let expiry = T0.plus(secs(24 * 3600)).0;
    let mut lines = rig.mirror().contents();
    let (commit, intent) = (lines.pop().unwrap(), lines.pop().unwrap());
    let old = intent.replace(&journal::NO_EXPIRY_US.to_string(), &expiry.to_string());
    assert_ne!(old, intent);
    let relink = |line: &str, prev: [u8; 32]| {
        let mut parts: Vec<&str> = line.splitn(5, '|').collect();
        let prev = crate::native::link_pg::journal::hex(&prev);
        parts[2] = &prev;
        parts.join("|")
    };
    let digest = sha(old.as_bytes());
    let body = commit.rsplit_once('|').unwrap().0;
    let marker = format!(
        "{}|{}",
        relink(body, digest).trim_end_matches('|'),
        crate::native::link_pg::journal::hex(&digest)
    );
    lines.extend([old, marker]);
    set_journal(rig, &lines);
    rig.put_back();
    rig.clock().advance(secs(90 * 24 * 3600));
    rig.restart(Some(1)).unwrap();
    assert_eq!(
        rig.link(|l| l.certs())
            .unwrap()
            .iter()
            .filter(|c| c.node_id == enrolled.node_id)
            .count(),
        1
    );
    super::rig::relink(rig, &enrolled.node_id, 0x41, 7);
}

/// A restored database with a journal that is not the one it was made under is refused.
#[test]
fn a_database_behind_the_journal_needs_restore_recovery() {
    let mut rig = MemRig::new();
    enroll(&mut rig, "a", 1, 1);
    let backup = rig.backend.state.clone();
    enroll(&mut rig, "b", 2, 2);
    rig.backend.state = backup;
    let error = rig.restart(None).unwrap_err();
    assert!(error.to_string().contains("restore recovery"), "{error}");
    rig.restart(Some(1)).unwrap();
    assert!(node_exists(&mut rig, "b"));
}
