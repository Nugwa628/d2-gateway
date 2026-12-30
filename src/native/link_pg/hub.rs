//! The hub runtime: one transaction runner, the journal protocol, ceilings, startup and restore recovery.

use std::{collections::BTreeMap, fs, io, path::PathBuf, time::Duration};

use super::{
    bans::Bans,
    clock::{AuthClock, CeilingFile, Clock, StartupHold},
    journal::{Intent, Journal, JournalOp, Mirror, MirrorPolicy, Resolution, ceiling_after},
    model::*,
    store::LinkStore,
    tx::{Ctx, Intents, Policy, admin::apply_op, end_lease, hello},
};

/// A transaction boundary: commit when the body succeeds, roll back otherwise.
pub(crate) trait Backend {
    fn transact(
        &mut self,
        body: &mut dyn FnMut(&mut dyn LinkStore) -> TxResult<()>,
    ) -> TxResult<()>;
}

pub(crate) struct Settings {
    pub dir: PathBuf,
    pub mirror: Box<dyn Mirror>,
    pub clock: Box<dyn Clock>,
    pub policy: Policy,
    /// `--realm-proof-bans`.
    pub bans: Bans,
    /// `--restore-recovery --restore-generation <g>`.
    pub restore_generation: Option<i64>,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Crash after the intent is fsynced, before the database commits.
    AfterIntent,
    /// Crash after the database commits, before the commit marker.
    AfterCommit,
}

pub(crate) struct Hub {
    pub(crate) policy: Policy,
    bans: Bans,
    auth: AuthClock,
    hold: StartupHold,
    startup_auth_end: Ts,
    journal: Journal,
    /// Nodes with an active, welcomed link connection on this hub process (`node_id -> generation`).
    live_sessions: BTreeMap<String, i64>,
    /// Operator-visible conditions: clock regression, mirror catch-up, recovered intents.
    pub(crate) alerts: Vec<String>,
    #[cfg(test)]
    pub(crate) fault: Option<Fault>,
}

fn crash() -> TxError {
    TxError::Store(io::Error::other("injected crash"))
}

fn random_id() -> io::Result<Id16> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(id)
}

struct HubIntents<'a> {
    journal: &'a mut Journal,
    slot: &'a mut Option<Intent>,
    time: Ts,
}

impl Intents for HubIntents<'_> {
    fn intent(&mut self, op: JournalOp) -> TxResult<()> {
        if self.slot.is_some() {
            return Err(TxError::Invalid("one journal intent per transaction"));
        }
        let id = random_id()?;
        *self.slot = Some(self.journal.begin(&op, self.time, id)?);
        Ok(())
    }
}

const ATTEMPTS: usize = 3;

impl Hub {
    #[cfg(test)]
    pub(crate) fn ban(&mut self, user_hash: &[u8; 32]) {
        self.bans.insert(user_hash);
    }

    pub(crate) fn auth_now(&mut self) -> io::Result<Ts> {
        self.auth.now()
    }

    pub(crate) fn startup_active(&self) -> bool {
        self.hold.active(self.auth.mono())
    }

    pub(crate) fn journal(&self) -> &Journal {
        &self.journal
    }

    /// Record a node's active link generation after its `Hello` commits a `Welcome`.
    pub(crate) fn mark_connected(&mut self, node_id: &str, generation: i64) {
        self.live_sessions.insert(node_id.to_owned(), generation);
    }

    /// Clear a node's live connection guard when its link closes, ignoring obsolete generations.
    pub(crate) fn mark_disconnected(&mut self, node_id: &str, generation: i64) {
        if self.live_sessions.get(node_id) == Some(&generation) {
            self.live_sessions.remove(node_id);
        }
    }

    /// Drop any live connection guard for `node_id` (e.g. after revocation or rekey-finish).
    pub(crate) fn clear_connected(&mut self, node_id: &str) {
        self.live_sessions.remove(node_id);
    }

    #[allow(dead_code)] // queried by the link hub lane
    pub(crate) fn is_connected(&self, node_id: &str, generation: i64) -> bool {
        self.live_sessions.get(node_id) == Some(&generation)
    }

    /// Run one transaction body under the full protocol, including the automatic ceiling extension.
    pub(crate) fn run<T>(
        &mut self,
        backend: &mut dyn Backend,
        mut body: impl FnMut(&mut dyn LinkStore, &mut Ctx<'_>) -> TxResult<T>,
    ) -> TxResult<T> {
        for _ in 0..ATTEMPTS {
            let mut value: Option<T> = None;
            let mut slot: Option<Intent> = None;
            let result = {
                let Self {
                    policy,
                    bans,
                    auth,
                    hold,
                    startup_auth_end,
                    journal,
                    live_sessions,
                    #[cfg(test)]
                    fault,
                    ..
                } = &mut *self;
                backend.transact(&mut |store| {
                    let hub_now = auth.now()?;
                    let wall = auth.wall();
                    let now = store.auth_tick(hub_now)?;
                    let mut intents = HubIntents {
                        journal: &mut *journal,
                        slot: &mut slot,
                        time: wall,
                    };
                    let mut ctx = Ctx {
                        now,
                        policy,
                        bans,
                        startup_active: hold.active(auth.mono()),
                        startup_auth_end: *startup_auth_end,
                        live_sessions: &*live_sessions,
                        intents: &mut intents,
                    };
                    let produced = body(store, &mut ctx)?;
                    if let Some(intent) = &slot {
                        store.set_journal(intent.seq, &intent.hash)?;
                        #[cfg(test)]
                        if *fault == Some(Fault::AfterIntent) {
                            return Err(crash());
                        }
                    }
                    value = Some(produced);
                    Ok(())
                })
            };
            let wall = self.auth.wall();
            match result {
                Ok(()) => {
                    if let Some(intent) = slot {
                        #[cfg(test)]
                        if self.fault == Some(Fault::AfterCommit) {
                            return Err(crash());
                        }
                        self.journal.commit(intent, wall)?;
                    }
                    return value.ok_or(TxError::Invalid("transaction produced no value"));
                }
                // The outcome of a failed commit is unknown: recovery resolves the intent.
                Err(error @ TxError::Store(_)) => return Err(error),
                Err(error) => {
                    if let Some(intent) = slot {
                        self.journal.abort(intent, wall)?;
                    }
                    match error {
                        TxError::SeqExhausted(seq) => self.extend_ceiling(backend, seq)?,
                        other => return Err(other),
                    }
                }
            }
        }
        Err(TxError::Busy("sequence ceiling kept being reached".into()))
    }

    /// §R5.6: journal the intent, raise MAXVALUE with the journal position, then mark the commit.
    fn extend_ceiling(&mut self, backend: &mut dyn Backend, seq: Seq) -> TxResult<()> {
        let mut current = 0;
        backend.transact(&mut |store| {
            current = store.seq_ceiling(seq)?;
            Ok(())
        })?;
        let known = self
            .journal
            .chain()
            .max_ceiling(seq)
            .unwrap_or(0)
            .max(current);
        let ceiling = ceiling_after(known);
        let wall = self.auth.wall();
        let intent =
            self.journal
                .begin(&JournalOp::Ceiling { seq, ceiling }, wall, random_id()?)?;
        let applied = backend.transact(&mut |store| {
            store.alter_ceiling(seq, ceiling)?;
            store.set_journal(intent.seq, &intent.hash)
        });
        match applied {
            Ok(()) => Ok(self.journal.commit(intent, wall)?),
            Err(error @ TxError::Store(_)) => Err(error),
            Err(error) => {
                self.journal.abort(intent, wall)?;
                Err(error)
            }
        }
    }

    /// Bring a hub up: verify journal and mirror, recover an intent, anchor the clock, restore, T-STARTUP.
    pub(crate) fn start(backend: &mut dyn Backend, settings: Settings) -> io::Result<Self> {
        let Settings {
            dir,
            mirror,
            clock,
            mut policy,
            bans,
            restore_generation,
        } = settings;
        fs::create_dir_all(&dir)?;
        let mut journal = Journal::open(&dir.join("journal.log"), mirror)?;
        let restoring = restore_generation.is_some();
        let mut alerts = Vec::new();
        // The tails must match before anything is appended; a restore allows no gap at all.
        journal.sync_mirror(if restoring {
            MirrorPolicy::Exact
        } else {
            MirrorPolicy::CatchUp
        })?;

        let mut meta = None;
        let mut max_ttl_ms = 0;
        backend
            .transact(&mut |store| {
                meta = Some(store.meta()?);
                max_ttl_ms = store
                    .nodes()?
                    .iter()
                    .map(|n| n.lease_ttl_ms)
                    .max()
                    .unwrap_or(0);
                Ok(())
            })
            .map_err(io_error)?;
        let meta = meta.ok_or_else(|| io::Error::other("d2link meta row is missing"))?;
        if meta.version != super::schema::VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported d2link version",
            ));
        }

        let wall = clock.wall();
        // A restore proves the journal is the backup's own before it changes anything.
        if restoring {
            journal.check_restore(meta.journal_seq, meta.journal_head.as_deref())?;
        }
        if let Some(recovered) = journal.recover(meta.journal_seq, wall)? {
            alerts.push(format!(
                "journal intent {} {} at startup",
                recovered.seq,
                match recovered.resolution {
                    Resolution::Committed => "committed",
                    Resolution::Aborted => "aborted",
                }
            ));
        }
        journal.finish_recovery()?;
        if !restoring {
            journal.check_database(meta.journal_seq, meta.journal_head.as_deref())?;
        }

        let (auth, anchor) = AuthClock::start(
            clock,
            CeilingFile::new(dir.join("auth_ceiling")),
            meta.auth_watermark,
        )?;
        if let Some(behind) = anchor.regressed_by {
            alerts.push(format!(
                "wall clock is {behind:?} behind the authorization anchor"
            ));
        }
        if max_ttl_ms > 0 {
            policy.max_ttl = Duration::from_millis(max_ttl_ms as u64);
        }
        let hold = StartupHold::begin(auth.mono(), policy.max_ttl, policy.margin);
        let startup_auth_end = anchor.anchor.plus(policy.grace());
        let mut hub = Self {
            policy,
            bans,
            auth,
            hold,
            startup_auth_end,
            journal,
            live_sessions: BTreeMap::new(),
            alerts,
            #[cfg(test)]
            fault: None,
        };
        if let Some(generation) = restore_generation {
            hub.restore(backend, generation, meta.journal_seq)
                .map_err(io_error)?;
        }
        hub.run(backend, |s, ctx| hello::t_startup(s, ctx))
            .map_err(io_error)?;
        Ok(hub)
    }

    /// `--restore-recovery`: floor the sequences, void sessions and games, replay the journal.
    fn restore(
        &mut self,
        backend: &mut dyn Backend,
        generation: i64,
        meta_seq: i64,
    ) -> TxResult<()> {
        let chain = self.journal.chain();
        if chain
            .max_restore_generation()
            .is_some_and(|max| generation <= max)
        {
            return Err(TxError::Invalid(
                "restore generation must exceed every journaled one",
            ));
        }
        let floors = Seq::ALL.map(|seq| (seq, chain.max_ceiling(seq).unwrap_or(CEILING_BLOCK)));
        let ceilings = floors.map(|(seq, floor)| (seq, ceiling_after(floor)));
        let replay = chain.committed_after(meta_seq);
        let boots = chain.boots_seen();
        let incarnation = random_id()?;
        let op = JournalOp::Restore {
            generation,
            ceilings,
        };
        self.run(backend, |s, ctx| {
            if s.meta()?.restore_generation >= generation {
                return Err(TxError::Invalid(
                    "restore generation must exceed the database's",
                ));
            }
            ctx.intents.intent(op.clone())?;
            // ALTER SEQUENCE first: `setval` above the old MAXVALUE would be rejected.
            for ((seq, ceiling), (_, floor)) in ceilings.iter().zip(&floors) {
                s.alter_ceiling(*seq, *ceiling)?;
                s.floor_seq(*seq, floor + 1)?;
            }
            s.set_incarnation(incarnation, generation)?;
            s.supersede_all_boots(ctx.now)?;
            for (_, replayed) in &replay {
                apply_op(s, ctx, replayed, true)?;
            }
            for (node_id, boot_id) in &boots {
                let tombstone = JournalOp::BootAccept {
                    node_id: node_id.clone(),
                    boot_id: boot_id.clone(),
                    superseded: None,
                    generation: 0,
                };
                apply_op(s, ctx, &tombstone, true)?;
            }
            for mut lease in s.all_live_leases()? {
                end_lease(s, ctx, &mut lease, EndState::Revoked)?;
            }
            for mut game in s.all_games(&[GameState::Open, GameState::Reserved])? {
                game.state = GameState::Aborted;
                game.ended_at = Some(ctx.now);
                s.put_game(&game, false)?;
            }
            Ok(())
        })
    }
}

fn io_error(error: TxError) -> io::Error {
    match error {
        TxError::Store(error) => error,
        other => io::Error::other(other.to_string()),
    }
}
