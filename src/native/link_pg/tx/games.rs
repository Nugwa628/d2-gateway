//! Game rows: reservation (§R4.9), the atomic open (§R5.7), close, abort and the snapshot.

use super::{
    Ctx, Session, all_distinct, own_game, owns, p_session, password_digest, revoke_game_leases,
};
use crate::native::link_pg::{model::*, store::LinkStore};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReserveReq {
    pub node_id: String,
    pub name: String,
    pub password: Option<String>,
    pub difficulty: i16,
    pub game_flags: i32,
    pub creator_level: i16,
    pub level_difference: i16,
    pub max_players: i16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReserveOutcome {
    Reserved {
        game_uid: i64,
        reserved_until: Ts,
    },
    /// The node is unknown, revoked, expired, not linked, or not tier 1/2.
    NodeUnavailable,
}

/// T-GAME-RESERVE (before `CreateGameReq`): the hub allocates the `game_uid` and stores the password digest.
pub(crate) fn t_game_reserve(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    req: &ReserveReq,
) -> TxResult<ReserveOutcome> {
    let Some(node) = s.node(&req.node_id)? else {
        return Ok(ReserveOutcome::NodeUnavailable);
    };
    if node.revoked_at.is_some()
        || node.is_expired(ctx.now)
        || !matches!(node.tier, 1 | 2)
        || s.current_boot(&node.node_id)?.is_none()
    {
        return Ok(ReserveOutcome::NodeUnavailable);
    }
    let game_uid = s.next_seq(Seq::Game)?;
    let reserved_until = ctx.now.plus(ctx.policy.control_timeout);
    let game = Game {
        game_uid,
        node_id: req.node_id.clone(),
        local_id: None,
        opened_boot: None,
        opened_gen: None,
        reserved_until: Some(reserved_until),
        name: req.name.clone(),
        password_digest: req
            .password
            .as_deref()
            .filter(|password| !password.is_empty())
            .map(|password| password_digest(game_uid, password).to_vec()),
        difficulty: req.difficulty,
        game_flags: req.game_flags,
        creator_level: req.creator_level,
        level_difference: req.level_difference,
        max_players: req.max_players,
        state: GameState::Reserved,
        membership_gen: 0,
        committed_mgen: 0,
        last_group_seq: 0,
        last_group_id: ZERO_ID,
        opened_at: ctx.now,
        ended_at: None,
    };
    s.put_game(&game, true)?;
    Ok(ReserveOutcome::Reserved {
        game_uid,
        reserved_until,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpenOutcome {
    /// `GameOpened`.
    Opened,
    /// `GamesVerdict(abort)`: expired, reopened, foreign or unknown reservation.
    Abort,
}

/// T-GAME-OPEN: the §R5.7 atomic conditional update, as one locked read and one write.
pub(crate) fn t_game_open(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    game_uid: i64,
    local_id: i32,
) -> TxResult<OpenOutcome> {
    p_session(s, session)?;
    let Some(mut game) = s.game(game_uid)? else {
        return Ok(OpenOutcome::Abort);
    };
    let open = game.node_id == session.node_id
        && game.state == GameState::Reserved
        && game.reserved_until.is_some_and(|until| until > ctx.now)
        && (1..=65534).contains(&local_id);
    if !open {
        return Ok(OpenOutcome::Abort);
    }
    game.state = GameState::Open;
    game.local_id = Some(local_id);
    game.opened_boot = Some(session.boot_id.clone());
    game.opened_gen = Some(session.generation);
    game.reserved_until = None;
    // A taken `(node, local_id)` pair makes the update affect no row.
    Ok(if s.put_game(&game, false)? {
        OpenOutcome::Opened
    } else {
        OpenOutcome::Abort
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CloseOutcome {
    Closed,
    /// A live lease still holds a seat in the game.
    Busy,
    /// Already terminal: acknowledged unchanged.
    AlreadyEnded,
}

pub(crate) fn t_game_close(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    game_uid: i64,
) -> TxResult<CloseOutcome> {
    p_session(s, session)?;
    let mut game = own_game(s, session, game_uid)?;
    if game.state != GameState::Open {
        return Ok(CloseOutcome::AlreadyEnded);
    }
    if s.live_leases_of_game(game_uid)?
        .iter()
        .any(|l| l.live(ctx.now))
    {
        return Ok(CloseOutcome::Busy);
    }
    game.state = GameState::Closed;
    game.ended_at = Some(ctx.now);
    s.put_game(&game, false)?;
    Ok(CloseOutcome::Closed)
}

/// T-GAME-ABORT: `aborted` plus revocation of the game's live leases.
pub(crate) fn t_game_abort(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    game_uid: i64,
) -> TxResult<Vec<i64>> {
    p_session(s, session)?;
    // An expired reservation is aborted by T-SWEEP: a reservation has no boot to own it.
    let mut game = own_game(s, session, game_uid)?;
    if !matches!(game.state, GameState::Open | GameState::Reserved) {
        return Ok(Vec::new());
    }
    game.state = GameState::Aborted;
    game.ended_at = Some(ctx.now);
    s.put_game(&game, false)?;
    revoke_game_leases(s, ctx, game_uid)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotEntry {
    pub game_uid: i64,
    pub local_id: i32,
    pub mgen: i64,
    pub name: String,
    pub password_digest: Option<Bytes>,
    pub difficulty: i16,
    pub game_flags: i32,
    pub creator_level: i16,
    pub level_difference: i16,
    pub max_players: i16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GameVerdict {
    Keep,
    Abort,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotOutcome {
    pub verdicts: Vec<(i64, GameVerdict)>,
    /// Reconciled kept entries carrying the hub's preserved `password_digest` and monotonic `mgen`.
    pub kept: Vec<SnapshotEntry>,
    /// Open games the node no longer reports: aborted here, leases revoked.
    pub missing: Vec<i64>,
}

/// The node reports no digest (`CreateGameRequest` only carries `password_present`), so an absent one keeps the stored digest; a reported one must equal it.
fn password_agrees(stored: Option<&[u8]>, reported: Option<&[u8]>) -> bool {
    reported.is_none_or(|digest| stored == Some(digest))
}

/// T-GAMES: reconcile the node's report with `d2link.games`; a foreign game id ends it unchanged (V-ISO-1).
pub(crate) fn t_games_snapshot(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    session: &Session,
    entries: &[SnapshotEntry],
) -> TxResult<SnapshotOutcome> {
    p_session(s, session)?;
    let uids: Vec<i64> = entries.iter().map(|e| e.game_uid).collect();
    let locals: Vec<i32> = entries.iter().map(|e| e.local_id).collect();
    if !all_distinct(&uids) || !all_distinct(&locals) {
        return refuse(Refusal::Lpro);
    }
    let mut verdicts = Vec::with_capacity(entries.len());
    let mut kept_entries = Vec::with_capacity(entries.len());
    let mut kept = std::collections::BTreeSet::new();
    for entry in entries {
        let Some(mut game) = s.game(entry.game_uid)? else {
            verdicts.push((entry.game_uid, GameVerdict::Abort));
            continue;
        };
        // A game this session does not own is a protocol violation, not a verdict.
        if !owns(&game, session) {
            return refuse(Refusal::Lpro);
        }
        let agrees = game.state == GameState::Open
            && game.local_id == Some(entry.local_id)
            && password_agrees(
                game.password_digest.as_deref(),
                entry.password_digest.as_deref(),
            );
        if !agrees {
            verdicts.push((entry.game_uid, GameVerdict::Abort));
            continue;
        }
        game.name.clone_from(&entry.name);
        game.difficulty = entry.difficulty;
        game.game_flags = entry.game_flags;
        game.creator_level = entry.creator_level;
        game.level_difference = entry.level_difference;
        game.max_players = entry.max_players;
        game.membership_gen = game.membership_gen.max(entry.mgen);
        s.put_game(&game, false)?;
        let mut reconciled = entry.clone();
        reconciled.password_digest = game.password_digest.clone();
        reconciled.mgen = game.membership_gen;
        kept_entries.push(reconciled);
        kept.insert(entry.game_uid);
        verdicts.push((entry.game_uid, GameVerdict::Keep));
    }
    let mut missing = Vec::new();
    for mut game in s.games_of_node(&session.node_id, &[GameState::Open])? {
        if kept.contains(&game.game_uid) {
            continue;
        }
        game.state = GameState::Aborted;
        game.ended_at = Some(ctx.now);
        s.put_game(&game, false)?;
        revoke_game_leases(s, ctx, game.game_uid)?;
        missing.push(game.game_uid);
    }
    Ok(SnapshotOutcome {
        verdicts,
        kept: kept_entries,
        missing,
    })
}
