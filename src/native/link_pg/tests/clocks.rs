//! The authorization clock: R2(a)-(g). Wall steps never move it, restarts only raise it.

use super::rig::*;
use crate::native::{
    Namespace,
    link_pg::{
        MemBackend,
        clock::{CeilingFile, Clock, ManualClock},
        hub::Hub,
        journal::MemMirror,
        mem::MemState,
        model::*,
        tx::{
            Local,
            lease::{HbSeat, HbVerdict, Heartbeat},
            save::{RejectReason, SaveOutcome},
        },
    },
};

fn beat(lease: &Lease, mgen: i64) -> Heartbeat {
    Heartbeat {
        games: Vec::new(),
        seats: vec![HbSeat {
            lease: lease.lease_id,
            epoch: lease.lease_epoch,
            local: Local::Attached,
            attached_mgen: mgen,
            final_group_id: ZERO_ID,
        }],
    }
}

fn watermark<R: Rig>(rig: &mut R) -> Ts {
    meta(rig).auth_watermark
}

fn wall_steps_never_move_the_authorization_time<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let clock = rig.clock();
    clock.advance(secs(10));
    let w0 = watermark(rig);
    let wall = clock.wall();
    // R2(a): a wall clock stepped back two minutes changes nothing.
    clock.step_wall(wall.minus(secs(120)));
    assert_eq!(watermark(rig), w0);
    // R2(b): and one stepped forward does not expire anything early either.
    clock.step_wall(wall.plus(secs(3600)));
    assert_eq!(watermark(rig), w0);
    let out = rig.link(|l| l.renew(&s, &beat(&lease, 1))).unwrap();
    assert_eq!(out.verdicts, vec![(lease.lease_id, HbVerdict::Renewed)]);
    // Only elapsed monotonic time ages a lease, whatever the wall says.
    clock.step_wall(wall.minus(secs(3600)));
    clock.advance(secs(31));
    assert_eq!(watermark(rig), w0.plus(secs(31)));
    let out = rig.link(|l| l.renew(&s, &beat(&lease, 1))).unwrap();
    assert_eq!(out.verdicts, vec![(lease.lease_id, HbVerdict::Expired)]);
}

fn expiry_needs_no_sweep<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    let lease = seat(rig, &s, g, "alice", "Iris", 1);
    let inc = meta(rig).incarnation;
    rig.link(|l| l.renew(&s, &beat(&lease, 1))).unwrap();
    let doomed = group(g, 1, 1, ZERO_ID, 0xE0, inc, vec![next_save(rig, &lease)]);
    let image_before = kv(rig, "realmd:char:alice:Iris");
    // R2(c): nothing swept the lease, yet a save from after its deadline is fenced.
    rig.clock().advance(secs(31));
    assert_eq!(lease_state_of(rig, &lease), LeaseState::Active);
    let out = rig.link(|l| l.save(&s, &doomed)).unwrap();
    assert_eq!(out, SaveOutcome::Rejected(RejectReason::Fenced));
    assert_eq!(kv(rig, "realmd:char:alice:Iris"), image_before);
    // R2(d): a sweep ends only live rows, once, and records the end the clock already decided.
    let g2 = open_game(rig, &s, 2);
    let second = seat(rig, &s, g2, "bob", "Bo", 2);
    rig.clock().advance(secs(31));
    let (report, ended) = rig.link(|l| l.sweep()).unwrap();
    assert_eq!(report.expired, 1);
    assert_eq!(
        ended.iter().map(|l| l.lease_id).collect::<Vec<_>>(),
        vec![second.lease_id]
    );
    let (report, _) = rig.link(|l| l.sweep()).unwrap();
    assert_eq!(report.expired, 0);
    assert_eq!(lease_state_of(rig, &second), LeaseState::Expired);
}

fn next_save<R: Rig>(rig: &mut R, lease: &Lease) -> crate::native::link_pg::tx::save::SeatSave {
    let current = super::rig::lease(rig, lease.lease_id);
    seat_save(rig, &current, 1, 9, false)
}

fn lease_state_of<R: Rig>(rig: &mut R, lease: &Lease) -> LeaseState {
    super::rig::lease(rig, lease.lease_id).state
}

fn restarts_only_raise_the_clock_and_rerun_the_startup_hold<R: Rig>(rig: &mut R) {
    let s = link_node(rig, "a", 1, 1, 1);
    let g = open_game(rig, &s, 1);
    seat(rig, &s, g, "alice", "Iris", 1);
    let clock = rig.clock();
    let mut last = watermark(rig);
    for round in 0..3 {
        // R2(e): the operator's clock is an hour behind at every restart.
        clock.advance(secs(5));
        clock.step_wall(clock.wall().minus(secs(3600)));
        rig.restart(None).unwrap();
        let now = watermark(rig);
        assert!(now >= last, "round {round}: {now:?} < {last:?}");
        assert!(
            rig.link(|l| l.hub.alerts.iter().any(|a| a.contains("behind"))),
            "round {round}"
        );
        // R2(f): each start holds for the full real-time window, and then lets go.
        assert!(rig.link(|l| l.hub.startup_active()));
        clock.advance(secs(130));
        assert!(!rig.link(|l| l.hub.startup_active()));
        last = watermark(rig);
    }
    // A restart ends every seat only through the clock: the old seat is long expired.
    assert!(
        rig.link(|l| l.read(|s| s.live_leases_in_state(LeaseState::Active)))
            .unwrap()
            .iter()
            .all(|l| !l.live(last))
    );
}

/// R2(g): a database restored from an older backup cannot take the clock below the ceiling file.
#[test]
fn a_rolled_back_watermark_is_overruled_by_the_ceiling_file() {
    let first_dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new(T0.plus(secs(7200)));
    let mut backend = MemBackend {
        state: MemState::new(Namespace::Native34, [9; 16]),
    };
    let mirror = MemMirror::default();
    let mut hub = Hub::start(
        &mut backend,
        settings(first_dir.path(), &mirror, &clock, None),
    )
    .unwrap();
    clock.advance(secs(100));
    let reached = hub.auth_now().unwrap();
    let ceiling = CeilingFile::new(first_dir.path().join("auth_ceiling"))
        .load()
        .unwrap()
        .unwrap();
    assert!(
        ceiling > reached,
        "the ceiling is persisted ahead of what was handed out"
    );
    drop(hub);

    // A fresh database (watermark at its start value), a new journal, an hour-old wall clock.
    let second_dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        first_dir.path().join("auth_ceiling"),
        second_dir.path().join("auth_ceiling"),
    )
    .unwrap();
    let late_clock = ManualClock::new(T0);
    let mut restored = MemBackend {
        state: MemState::new(Namespace::Native34, [9; 16]),
    };
    let mut hub = Hub::start(
        &mut restored,
        settings(second_dir.path(), &MemMirror::default(), &late_clock, None),
    )
    .unwrap();
    assert!(
        hub.auth_now().unwrap() >= ceiling,
        "the anchor is at least the ceiling file"
    );
    assert!(hub.alerts.iter().any(|a| a.contains("behind")));
    // The first transaction advances the stored watermark to match.
    let mark = hub
        .run(&mut restored, |s, _| Ok(s.meta()?.auth_watermark))
        .unwrap();
    assert!(mark >= ceiling);
}

scenarios!(
    wall_steps_never_move_the_authorization_time,
    expiry_needs_no_sweep,
    restarts_only_raise_the_clock_and_rerun_the_startup_hold,
);
