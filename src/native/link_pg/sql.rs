//! `LinkStore` over the engine's PostgreSQL transaction.

use std::collections::BTreeSet;

use postgres::{Row, Transaction, types::ToSql};

use super::{model::*, store::*};
use crate::native::{Db, Expiry, FenceToken, Namespace, Reply, dispatch, pg::run_keys};

type Param = Box<dyn ToSql + Sync>;

macro_rules! params {
    ($($value:expr),* $(,)?) => {
        [$(Box::new($value) as Param),*]
    };
}

pub(crate) fn map_error(error: postgres::Error) -> TxError {
    match error.code().map(|code| code.code()) {
        Some(code) if code.starts_with("23") => TxError::Invalid("constraint violation"),
        Some(code) => TxError::Busy(code.to_owned()),
        None => TxError::Store(std::io::Error::other(
            "PostgreSQL link connection or protocol error",
        )),
    }
}

fn is_limit(error: &postgres::Error) -> bool {
    error.code().is_some_and(|code| code.code() == "2200H")
}

/// Column specs: `(name, is_timestamp)`. A timestamp is exchanged as microseconds.
struct Table {
    name: &'static str,
    cols: &'static [(&'static str, bool)],
    key: &'static str,
}

impl Table {
    fn select(&self) -> String {
        let cols: Vec<String> = self
            .cols
            .iter()
            .map(|(c, ts)| {
                if *ts {
                    format!("d2link.to_us({c})")
                } else {
                    (*c).to_owned()
                }
            })
            .collect();
        format!("SELECT {} FROM d2link.{}", cols.join(", "), self.name)
    }

    fn values(&self) -> String {
        self.cols
            .iter()
            .enumerate()
            .map(|(i, (_, ts))| {
                if *ts {
                    format!("d2link.from_us(${}::bigint)", i + 1)
                } else {
                    format!("${}", i + 1)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn names(&self) -> String {
        self.cols
            .iter()
            .map(|(c, _)| *c)
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn insert(&self, conflict: &str) -> String {
        format!(
            "INSERT INTO d2link.{} ({}) VALUES ({}) {}",
            self.name,
            self.names(),
            self.values(),
            conflict
        )
    }

    fn upsert(&self) -> String {
        let sets: Vec<String> = self
            .cols
            .iter()
            .filter(|(c, _)| !self.key.split(',').any(|k| k.trim() == *c))
            .map(|(c, _)| format!("{c} = EXCLUDED.{c}"))
            .collect();
        self.insert(&format!(
            "ON CONFLICT ({}) DO UPDATE SET {}",
            self.key,
            sets.join(", ")
        ))
    }
}

const NODES: Table = Table {
    name: "nodes",
    key: "node_id",
    cols: &[
        ("node_id", false),
        ("gsid", false),
        ("tier", false),
        ("max_seats", false),
        ("lease_ttl_ms", false),
        ("link_epoch", false),
        ("boot_id", false),
        ("hello_nonce", false),
        ("hello_prev_gen", false),
        ("last_takeover_at", true),
        ("enrolled_at", true),
        ("revoked_at", true),
        ("last_seen_at", true),
        ("region", false),
        ("label", false),
        ("host_name", false),
        ("owner_identity_hash", false),
    ],
};

const BOOTS: Table = Table {
    name: "node_boots",
    key: "node_id, boot_id",
    cols: &[
        ("node_id", false),
        ("boot_id", false),
        ("state", false),
        ("hello_nonce", false),
        ("hello_prev_gen", false),
        ("last_presented_gen", false),
        ("accepted_gen", false),
        ("presented_resume_gen", false),
        ("presented_incarnation", false),
        ("created_incarnation", false),
        ("changed_at", true),
    ],
};

const GAMES: Table = Table {
    name: "games",
    key: "game_uid",
    cols: &[
        ("game_uid", false),
        ("node_id", false),
        ("local_id", false),
        ("opened_boot", false),
        ("opened_gen", false),
        ("reserved_until", true),
        ("name", false),
        ("password_digest", false),
        ("difficulty", false),
        ("game_flags", false),
        ("creator_level", false),
        ("level_difference", false),
        ("max_players", false),
        ("state", false),
        ("membership_gen", false),
        ("committed_mgen", false),
        ("last_group_seq", false),
        ("last_group_id", false),
        ("opened_at", true),
        ("ended_at", true),
    ],
};

const LEASES: Table = Table {
    name: "leases",
    key: "lease_id",
    cols: &[
        ("lease_id", false),
        ("account_key", false),
        ("character_key", false),
        ("character_name", false),
        ("stash_scope", false),
        ("requires_stash", false),
        ("owner_node", false),
        ("lease_epoch", false),
        ("link_epoch", false),
        ("game_uid", false),
        ("offer_conn", false),
        ("ticket_nonce_hash", false),
        ("identity_ref", false),
        ("attempt_id", false),
        ("taken_user_hash", false),
        ("state", false),
        ("attached_mgen", false),
        ("final_group_id", false),
        ("last_save_seq", false),
        ("taken_at", true),
        ("unlisted_beats", false),
        ("expires_at", true),
        ("created_at", true),
        ("ended_at", true),
        ("end_reason", false),
        ("classic", false),
        ("device_key", false),
        ("seat_end_at", true),
        ("seat_end_reason", false),
    ],
};

const FENCES: Table = Table {
    name: "fences",
    key: "scope",
    cols: &[
        ("scope", false),
        ("epoch", false),
        ("holder_lease", false),
        ("hold_until", true),
        ("last_lease", false),
        ("last_end_state", false),
    ],
};

const GROUPS: Table = Table {
    name: "save_groups",
    key: "group_id",
    cols: &[
        ("group_id", false),
        ("node_id", false),
        ("game_uid", false),
        ("group_seq", false),
        ("payload_sha256", false),
        ("outcome", false),
        ("reject_reason", false),
        ("committed_at", true),
    ],
};

const RECEIPTS: Table = Table {
    name: "save_receipts",
    key: "group_id, lease_id",
    cols: &[
        ("group_id", false),
        ("lease_id", false),
        ("save_seq", false),
        ("char_rev", false),
        ("stash_rev", false),
    ],
};

const BINDINGS: Table = Table {
    name: "account_bindings",
    key: "account_key",
    cols: &[
        ("account_key", false),
        ("user_hash", false),
        ("bound_at", true),
        ("bound_via", false),
    ],
};

const DEV_MENU: Table = Table {
    name: "dev_menu_accounts",
    key: "account_key",
    cols: &[
        ("account_key", false),
        ("note", false),
        ("granted_at", true),
        ("updated_at", true),
    ],
};

const HOSTING_BLOCKS: Table = Table {
    name: "hosting_blocks",
    key: "subject",
    cols: &[
        ("subject", false),
        ("identities", false),
        ("note", false),
        ("revoked_at", true),
        ("updated_at", true),
    ],
};

const INVITES: Table = Table {
    name: "invites",
    key: "invite_id",
    cols: &[
        ("code_hash", false),
        ("issuer", false),
        ("note", false),
        ("for_account", false),
        ("created_at", true),
        ("expires_at", true),
        ("redeemed_at", true),
        ("redeemed_by", false),
        ("revoked_at", true),
    ],
};

/// The generated id comes first in every read; no write names it.
fn select_invites() -> String {
    INVITES.select().replacen("SELECT ", "SELECT invite_id, ", 1)
}

const INVITED: Table = Table {
    name: "invited_accounts",
    key: "account_key",
    cols: &[
        ("account_key", false),
        ("principal_id", false),
        ("invite_id", false),
        ("created_at", true),
        ("closed_at", true),
        ("close_reason", false),
    ],
};

const DEVICES: Table = Table {
    name: "devices",
    key: "device_key",
    cols: &[
        ("device_key", false),
        ("device_ref", false),
        ("account_key", false),
        ("user_hash", false),
        ("label", false),
        ("linked_at", true),
        ("last_used_at", true),
        ("revoked_at", true),
    ],
};

const OWNER_PROOFS: Table = Table {
    name: "owner_proofs",
    key: "account_key",
    cols: &[
        ("account_key", false),
        ("user_hash", false),
        ("entitlements", false),
        ("proved_at", true),
    ],
};

const KEYS: Table = Table {
    name: "ticket_keys",
    key: "key_id",
    cols: &[
        ("key_id", false),
        ("public_key", false),
        ("state", false),
        ("changed_at", true),
    ],
};

const AUDIT_EVENTS: Table = Table {
    name: "audit_events",
    key: "node_id, boot_id, seq",
    cols: &[
        ("node_id", false),
        ("boot_id", false),
        ("seq", false),
        ("prev_hash", false),
        ("event_hash", false),
        ("record_digest", false),
        ("kind", false),
        ("hub_unix_ms", false),
        ("game_uid", false),
        ("lease_id", false),
        ("account_ref", false),
        ("character_name", false),
        ("item_fingerprint", false),
        ("amount_delta", false),
        ("detail", false),
        ("recorded_at", true),
    ],
};

const AUDIT_ALERTS: Table = Table {
    name: "audit_alerts",
    key: "alert_id",
    cols: &[
        ("alert_id", false),
        ("node_id", false),
        ("boot_id", false),
        ("game_uid", false),
        ("account", false),
        ("character_name", false),
        ("alert_kind", false),
        ("severity", false),
        ("detail", false),
        ("created_at", true),
    ],
};

/// Reads columns in order, so a row type mirrors its table's column list.
struct Cursor<'a> {
    row: &'a Row,
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(row: &'a Row) -> Self {
        Self { row, at: 0 }
    }

    fn get<T: for<'b> postgres::types::FromSql<'b>>(&mut self) -> TxResult<T> {
        let value = self.row.try_get(self.at).map_err(map_error)?;
        self.at += 1;
        Ok(value)
    }

    fn ts(&mut self) -> TxResult<Ts> {
        Ok(self.get::<Option<i64>>()?.map_or(Ts::MIN, Ts))
    }

    fn opt_ts(&mut self) -> TxResult<Option<Ts>> {
        Ok(self.get::<Option<i64>>()?.map(Ts))
    }

    fn text<E>(&mut self, parse: impl FnOnce(&str) -> Option<E>) -> TxResult<E> {
        let text: String = self.get()?;
        parse(&text).ok_or(TxError::Invalid("unrecognized stored value"))
    }

    fn id16(&mut self) -> TxResult<Id16> {
        self.get::<Vec<u8>>()?
            .try_into()
            .map_err(|_| TxError::Invalid("stored id has the wrong length"))
    }

    fn opt_id16(&mut self) -> TxResult<Option<Id16>> {
        self.get::<Option<Vec<u8>>>()?
            .map(|bytes| {
                bytes
                    .try_into()
                    .map_err(|_| TxError::Invalid("stored id has the wrong length"))
            })
            .transpose()
    }

    fn id32(&mut self) -> TxResult<[u8; 32]> {
        self.get::<Vec<u8>>()?
            .try_into()
            .map_err(|_| TxError::Invalid("stored digest has the wrong length"))
    }

    fn opt_id32(&mut self) -> TxResult<Option<[u8; 32]>> {
        self.get::<Option<Vec<u8>>>()?
            .map(|bytes| {
                bytes
                    .try_into()
                    .map_err(|_| TxError::Invalid("stored digest has the wrong length"))
            })
            .transpose()
    }

    fn nonneg_u64(&mut self) -> TxResult<u64> {
        u64::try_from(self.get::<i64>()?)
            .map_err(|_| TxError::Invalid("stored unsigned integer is negative"))
    }
}

fn nonneg_i64(value: u64) -> TxResult<i64> {
    i64::try_from(value).map_err(|_| TxError::Invalid("u64 value exceeds bigint range"))
}

fn ts_param(ts: Ts) -> i64 {
    ts.0
}

fn node_from(row: &Row) -> TxResult<Node> {
    let mut c = Cursor::new(row);
    Ok(Node {
        node_id: c.get()?,
        gsid: c.get()?,
        tier: c.get()?,
        max_seats: c.get()?,
        lease_ttl_ms: c.get()?,
        link_epoch: c.get()?,
        boot_id: c.get()?,
        hello_nonce: c.get()?,
        hello_prev_gen: c.get()?,
        last_takeover_at: c.opt_ts()?,
        enrolled_at: c.ts()?,
        revoked_at: c.opt_ts()?,
        last_seen_at: c.opt_ts()?,
        region: c.get()?,
        label: c.get()?,
        host_name: c.get()?,
        owner_identity_hash: c.opt_id32()?,
    })
}

fn boot_from(row: &Row) -> TxResult<Boot> {
    let mut c = Cursor::new(row);
    Ok(Boot {
        node_id: c.get()?,
        boot_id: c.get()?,
        state: c.text(BootState::parse)?,
        hello_nonce: c.get()?,
        hello_prev_gen: c.get()?,
        last_presented_gen: c.get()?,
        accepted_gen: c.get()?,
        presented_resume_gen: c.get()?,
        presented_incarnation: c.get()?,
        created_incarnation: c.get()?,
        changed_at: c.ts()?,
    })
}

fn game_from(row: &Row) -> TxResult<Game> {
    let mut c = Cursor::new(row);
    Ok(Game {
        game_uid: c.get()?,
        node_id: c.get()?,
        local_id: c.get()?,
        opened_boot: c.get()?,
        opened_gen: c.get()?,
        reserved_until: c.opt_ts()?,
        name: c.get()?,
        password_digest: c.get()?,
        difficulty: c.get()?,
        game_flags: c.get()?,
        creator_level: c.get()?,
        level_difference: c.get()?,
        max_players: c.get()?,
        state: c.text(GameState::parse)?,
        membership_gen: c.get()?,
        committed_mgen: c.get()?,
        last_group_seq: c.get()?,
        last_group_id: c.id16()?,
        opened_at: c.ts()?,
        ended_at: c.opt_ts()?,
    })
}

fn lease_from(row: &Row) -> TxResult<Lease> {
    let mut c = Cursor::new(row);
    Ok(Lease {
        lease_id: c.get()?,
        account_key: c.get()?,
        character_key: c.get()?,
        character_name: c.get()?,
        stash_scope: c.get()?,
        requires_stash: c.get()?,
        owner_node: c.get()?,
        lease_epoch: c.get()?,
        link_epoch: c.get()?,
        game_uid: c.get()?,
        offer_conn: c.get()?,
        ticket_nonce_hash: c.get()?,
        identity_ref: c.get()?,
        attempt_id: c.get()?,
        taken_user_hash: c.get()?,
        state: c.text(LeaseState::parse)?,
        attached_mgen: c.get()?,
        final_group_id: c.get()?,
        last_save_seq: c.get()?,
        taken_at: c.opt_ts()?,
        unlisted_beats: c.get()?,
        expires_at: c.ts()?,
        created_at: c.ts()?,
        ended_at: c.opt_ts()?,
        end_reason: c.get()?,
        classic: c.get::<Option<bool>>()?.unwrap_or(false),
        device_key: c.get()?,
        seat_end_at: c.opt_ts()?,
        seat_end_reason: c.get()?,
    })
}

fn fence_from(row: &Row) -> TxResult<Fence> {
    let mut c = Cursor::new(row);
    Ok(Fence {
        scope: c.get()?,
        epoch: c.get()?,
        holder_lease: c.get()?,
        hold_until: c.ts()?,
        last_lease: c.get()?,
        last_end_state: c
            .get::<Option<String>>()?
            .map(|t| EndState::parse(&t).ok_or(TxError::Invalid("unrecognized end state")))
            .transpose()?,
    })
}

fn group_from(row: &Row) -> TxResult<Group> {
    let mut c = Cursor::new(row);
    Ok(Group {
        group_id: c.id16()?,
        node_id: c.get()?,
        game_uid: c.get()?,
        group_seq: c.get()?,
        payload_sha256: c
            .get::<Vec<u8>>()?
            .try_into()
            .map_err(|_| TxError::Invalid("stored digest has the wrong length"))?,
        outcome: Outcome::from_code(c.get()?).ok_or(TxError::Invalid("unrecognized outcome"))?,
        reject_reason: c.get()?,
        committed_at: c.ts()?,
    })
}

fn receipt_from(row: &Row) -> TxResult<Receipt> {
    let mut c = Cursor::new(row);
    Ok(Receipt {
        group_id: c.id16()?,
        lease_id: c.get()?,
        save_seq: c.get()?,
        char_rev: c.get()?,
        stash_rev: c.get()?,
    })
}

pub(crate) struct PgStore<'a, 'b> {
    pub tx: &'a mut Transaction<'b>,
    pub namespace: Namespace,
    pub expected_save_version: u32,
}

impl PgStore<'_, '_> {
    fn query(&mut self, sql: &str, params: &[Param]) -> TxResult<Vec<Row>> {
        let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|p| p.as_ref()).collect();
        self.tx.query(sql, &refs).map_err(map_error)
    }

    fn exec(&mut self, sql: &str, params: &[Param]) -> TxResult<u64> {
        let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|p| p.as_ref()).collect();
        self.tx.execute(sql, &refs).map_err(map_error)
    }

    fn one<T>(
        &mut self,
        sql: &str,
        params: &[Param],
        from: fn(&Row) -> TxResult<T>,
    ) -> TxResult<Option<T>> {
        self.query(sql, params)?.first().map(from).transpose()
    }

    fn many<T>(
        &mut self,
        sql: &str,
        params: &[Param],
        from: fn(&Row) -> TxResult<T>,
    ) -> TxResult<Vec<T>> {
        self.query(sql, params)?.iter().map(from).collect()
    }

    fn run_kv(&mut self, cmd: &[Bytes]) -> TxResult<Result<Reply, &'static str>> {
        let namespace = self.namespace;
        let expected_save_version = self.expected_save_version;
        let keys = match dispatch::keys(cmd, namespace) {
            Ok(keys) => keys.collect::<BTreeSet<_>>(),
            Err(error) => return Ok(Err(error)),
        };
        run_keys(self.tx, &keys, |db: &mut Db| {
            dispatch::apply(db, &mut Expiry::new(), cmd, namespace, expected_save_version)
        })
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::InvalidData => TxError::Invalid("stored realm value is invalid"),
            _ => TxError::Store(error),
        })
    }
}

fn node_params(n: &Node) -> Vec<Param> {
    Vec::from(params![
        n.node_id.clone(),
        n.gsid,
        n.tier,
        n.max_seats,
        n.lease_ttl_ms,
        n.link_epoch,
        n.boot_id.clone(),
        n.hello_nonce.clone(),
        n.hello_prev_gen,
        n.last_takeover_at.map(ts_param),
        Some(ts_param(n.enrolled_at)),
        n.revoked_at.map(ts_param),
        n.last_seen_at.map(ts_param),
        n.region.clone(),
        n.label.clone(),
        n.host_name.clone(),
        n.owner_identity_hash.map(|h| h.to_vec()),
    ])
}

fn boot_params(b: &Boot) -> Vec<Param> {
    Vec::from(params![
        b.node_id.clone(),
        b.boot_id.clone(),
        b.state.as_str(),
        b.hello_nonce.clone(),
        b.hello_prev_gen,
        b.last_presented_gen,
        b.accepted_gen,
        b.presented_resume_gen,
        b.presented_incarnation.clone(),
        b.created_incarnation.clone(),
        Some(ts_param(b.changed_at)),
    ])
}

fn game_params(g: &Game) -> Vec<Param> {
    Vec::from(params![
        g.game_uid,
        g.node_id.clone(),
        g.local_id,
        g.opened_boot.clone(),
        g.opened_gen,
        g.reserved_until.map(ts_param),
        g.name.clone(),
        g.password_digest.clone(),
        g.difficulty,
        g.game_flags,
        g.creator_level,
        g.level_difference,
        g.max_players,
        g.state.as_str(),
        g.membership_gen,
        g.committed_mgen,
        g.last_group_seq,
        g.last_group_id.to_vec(),
        Some(ts_param(g.opened_at)),
        g.ended_at.map(ts_param),
    ])
}

fn lease_params(l: &Lease) -> Vec<Param> {
    Vec::from(params![
        l.lease_id,
        l.account_key.clone(),
        l.character_key.clone(),
        l.character_name.clone(),
        l.stash_scope.clone(),
        l.requires_stash,
        l.owner_node.clone(),
        l.lease_epoch,
        l.link_epoch,
        l.game_uid,
        l.offer_conn,
        l.ticket_nonce_hash.clone(),
        l.identity_ref.clone(),
        l.attempt_id.clone(),
        l.taken_user_hash.clone(),
        l.state.as_str(),
        l.attached_mgen,
        l.final_group_id.clone(),
        l.last_save_seq,
        l.taken_at.map(ts_param),
        l.unlisted_beats,
        Some(ts_param(l.expires_at)),
        Some(ts_param(l.created_at)),
        l.ended_at.map(ts_param),
        l.end_reason,
        // NULL, as an older gateway leaves it, for every seat that is not classic.
        l.classic.then_some(true),
        l.device_key.clone(),
        l.seat_end_at.map(ts_param),
        l.seat_end_reason,
    ])
}

impl LinkStore for PgStore<'_, '_> {
    fn auth_tick(&mut self, hub_now: Ts) -> TxResult<Ts> {
        let rows = self.query(
            "SELECT d2link.to_us(d2link.auth_tick(d2link.from_us($1::bigint)))",
            &params![hub_now.0],
        )?;
        let micros: Option<i64> = rows
            .first()
            .ok_or(TxError::Invalid("d2link.meta row is missing"))?
            .try_get(0)
            .map_err(map_error)?;
        micros
            .map(Ts)
            .ok_or(TxError::Invalid("authorization clock is not finite"))
    }

    fn meta(&mut self) -> TxResult<Meta> {
        let rows = self.query(
            "SELECT version, incarnation, hub_boot_epoch, d2link.to_us(auth_watermark), max_key_id,
                    journal_seq, journal_head, restore_generation FROM d2link.meta WHERE singleton",
            &[],
        )?;
        let row = rows
            .first()
            .ok_or(TxError::Invalid("d2link.meta row is missing"))?;
        let mut c = Cursor::new(row);
        Ok(Meta {
            version: c.get()?,
            incarnation: c.id16()?,
            hub_boot_epoch: c.get()?,
            auth_watermark: c.ts()?,
            max_key_id: c.get()?,
            journal_seq: c.get()?,
            journal_head: c.get()?,
            restore_generation: c.get()?,
        })
    }

    fn set_journal(&mut self, seq: i64, head: &[u8]) -> TxResult<()> {
        self.exec(
            "UPDATE d2link.meta SET journal_seq = $1, journal_head = $2 WHERE singleton",
            &params![seq, head.to_vec()],
        )
        .map(drop)
    }

    fn set_incarnation(&mut self, incarnation: Id16, restore_generation: i64) -> TxResult<()> {
        self.exec(
            "UPDATE d2link.meta SET incarnation = $1, restore_generation = $2 WHERE singleton",
            &params![incarnation.to_vec(), restore_generation],
        )
        .map(drop)
    }

    fn bump_hub_boot_epoch(&mut self) -> TxResult<i64> {
        let rows = self.query(
            "UPDATE d2link.meta SET hub_boot_epoch = hub_boot_epoch + 1 WHERE singleton RETURNING hub_boot_epoch",
            &[],
        )?;
        rows.first()
            .ok_or(TxError::Invalid("d2link.meta row is missing"))?
            .try_get(0)
            .map_err(map_error)
    }

    fn set_max_key_id(&mut self, key_id: i16) -> TxResult<()> {
        self.exec(
            "UPDATE d2link.meta SET max_key_id = $1 WHERE singleton",
            &params![key_id],
        )
        .map(drop)
    }

    fn next_seq(&mut self, seq: Seq) -> TxResult<i64> {
        // `nextval` is not transactional, so a failed statement is the only signal.
        match self
            .tx
            .query_one(&format!("SELECT nextval('d2link.{}')", seq.name()), &[])
        {
            Ok(row) => row.try_get(0).map_err(map_error),
            Err(error) if is_limit(&error) => Err(TxError::SeqExhausted(seq)),
            Err(error) => Err(map_error(error)),
        }
    }

    fn seq_ceiling(&mut self, seq: Seq) -> TxResult<i64> {
        let rows = self.query(
            "SELECT max_value FROM pg_catalog.pg_sequences WHERE schemaname = 'd2link' AND sequencename = $1",
            &params![seq.name()],
        )?;
        rows.first()
            .ok_or(TxError::Invalid("sequence is missing"))?
            .try_get(0)
            .map_err(map_error)
    }

    fn alter_ceiling(&mut self, seq: Seq, ceiling: i64) -> TxResult<()> {
        self.tx
            .batch_execute(&format!(
                "ALTER SEQUENCE d2link.{} MAXVALUE {ceiling}",
                seq.name()
            ))
            .map_err(map_error)
    }

    fn floor_seq(&mut self, seq: Seq, floor: i64) -> TxResult<()> {
        // `setval` may only raise the sequence, and must not run above `MAXVALUE`.
        self.tx
            .execute(
                &format!(
                    "SELECT setval('d2link.{0}', GREATEST({1}, (SELECT COALESCE(last_value, 0)
                        FROM pg_catalog.pg_sequences WHERE schemaname = 'd2link' AND sequencename = '{0}')))",
                    seq.name(),
                    floor
                ),
                &[],
            )
            .map(drop)
            .map_err(map_error)
    }

    fn node(&mut self, node_id: &str) -> TxResult<Option<Node>> {
        let sql = format!("{} WHERE node_id = $1 FOR UPDATE", NODES.select());
        self.one(&sql, &params![node_id.to_owned()], node_from)
    }

    fn nodes(&mut self) -> TxResult<Vec<Node>> {
        let sql = format!("{} ORDER BY node_id", NODES.select());
        self.many(&sql, &[], node_from)
    }

    fn put_node(&mut self, node: &Node) -> TxResult<()> {
        self.exec(&NODES.upsert(), &node_params(node)).map(drop)
    }

    fn certs(&mut self, node_id: &str) -> TxResult<Vec<Cert>> {
        let rows = self.query(
            "SELECT fp, node_id, role FROM d2link.node_certs WHERE node_id = $1 ORDER BY role",
            &params![node_id.to_owned()],
        )?;
        rows.iter().map(cert_from).collect()
    }

    fn unrevoked_certs(&mut self) -> TxResult<Vec<Cert>> {
        let rows = self.query(
            "SELECT c.fp, c.node_id, c.role FROM d2link.node_certs c
             JOIN d2link.nodes n USING (node_id) WHERE n.revoked_at IS NULL ORDER BY c.node_id, c.role",
            &[],
        )?;
        rows.iter().map(cert_from).collect()
    }

    fn cert_by_fp(&mut self, fp: &[u8; 32]) -> TxResult<Option<Cert>> {
        let rows = self.query(
            "SELECT fp, node_id, role FROM d2link.node_certs WHERE fp = $1",
            &params![fp.to_vec()],
        )?;
        rows.first().map(cert_from).transpose()
    }

    fn put_cert(&mut self, cert: &Cert) -> TxResult<()> {
        self.exec(
            "INSERT INTO d2link.node_certs (fp, node_id, role) VALUES ($1, $2, $3)
             ON CONFLICT (fp) DO UPDATE SET role = EXCLUDED.role",
            &params![cert.fp.to_vec(), cert.node_id.clone(), cert.role.as_str()],
        )
        .map(drop)
    }

    fn delete_cert(&mut self, fp: &[u8; 32]) -> TxResult<()> {
        self.exec(
            "DELETE FROM d2link.node_certs WHERE fp = $1",
            &params![fp.to_vec()],
        )
        .map(drop)
    }

    fn delete_node_certs(&mut self, node_id: &str) -> TxResult<()> {
        self.exec(
            "DELETE FROM d2link.node_certs WHERE node_id = $1",
            &params![node_id.to_owned()],
        )
        .map(drop)
    }

    fn boot(&mut self, node_id: &str, boot_id: &[u8]) -> TxResult<Option<Boot>> {
        let sql = format!(
            "{} WHERE node_id = $1 AND boot_id = $2 FOR UPDATE",
            BOOTS.select()
        );
        self.one(
            &sql,
            &params![node_id.to_owned(), boot_id.to_vec()],
            boot_from,
        )
    }

    fn current_boot(&mut self, node_id: &str) -> TxResult<Option<Boot>> {
        let sql = format!(
            "{} WHERE node_id = $1 AND state = 'current' FOR UPDATE",
            BOOTS.select()
        );
        self.one(&sql, &params![node_id.to_owned()], boot_from)
    }

    fn put_boot(&mut self, boot: &Boot) -> TxResult<()> {
        // A superseded row must lose `current` before another row claims it.
        self.exec(&BOOTS.upsert(), &boot_params(boot)).map(drop)
    }

    fn supersede_all_boots(&mut self, at: Ts) -> TxResult<()> {
        self.exec(
            "UPDATE d2link.node_boots SET state = 'superseded', changed_at = d2link.from_us($1::bigint)",
            &params![at.0],
        )
        .map(drop)
    }

    fn supersede_node_boots(&mut self, node_id: &str, at: Ts) -> TxResult<()> {
        self.exec(
            "UPDATE d2link.node_boots SET state = 'superseded', changed_at = d2link.from_us($1::bigint)
             WHERE node_id = $2",
            &params![at.0, node_id.to_owned()],
        )
        .map(drop)
    }

    fn game(&mut self, game_uid: i64) -> TxResult<Option<Game>> {
        let sql = format!("{} WHERE game_uid = $1 FOR UPDATE", GAMES.select());
        self.one(&sql, &params![game_uid], game_from)
    }

    fn put_game(&mut self, game: &Game, insert: bool) -> TxResult<bool> {
        if game.state == GameState::Open {
            let taken = self.query(
                "SELECT 1 FROM d2link.games WHERE node_id = $1 AND local_id = $2 AND state = 'open' AND game_uid <> $3",
                &params![game.node_id.clone(), game.local_id, game.game_uid],
            )?;
            if !taken.is_empty() {
                return Ok(false);
            }
        }
        if insert {
            return Ok(
                self.exec(&GAMES.insert("ON CONFLICT DO NOTHING"), &game_params(game))? == 1,
            );
        }
        let updated = self.exec(
            &format!(
                "UPDATE d2link.games SET ({cols}) = ({vals}) WHERE game_uid = $1",
                cols = GAMES.names(),
                vals = GAMES.values()
            ),
            &game_params(game),
        )?;
        Ok(updated == 1)
    }

    fn games_of_node(&mut self, node_id: &str, states: &[GameState]) -> TxResult<Vec<Game>> {
        let states: Vec<String> = states.iter().map(|s| s.as_str().to_owned()).collect();
        let sql = format!(
            "{} WHERE node_id = $1 AND state = ANY($2::text[]) ORDER BY game_uid FOR UPDATE",
            GAMES.select()
        );
        self.many(&sql, &params![node_id.to_owned(), states], game_from)
    }

    fn expired_reservations(&mut self, now: Ts) -> TxResult<Vec<Game>> {
        let sql = format!(
            "{} WHERE state = 'reserved' AND reserved_until <= d2link.from_us($1::bigint) ORDER BY game_uid FOR UPDATE",
            GAMES.select()
        );
        self.many(&sql, &params![now.0], game_from)
    }

    fn all_games(&mut self, states: &[GameState]) -> TxResult<Vec<Game>> {
        let states: Vec<String> = states.iter().map(|s| s.as_str().to_owned()).collect();
        let sql = format!(
            "{} WHERE state = ANY($1::text[]) ORDER BY game_uid",
            GAMES.select()
        );
        self.many(&sql, &params![states], game_from)
    }

    fn lease(&mut self, lease_id: i64) -> TxResult<Option<Lease>> {
        let sql = format!("{} WHERE lease_id = $1 FOR UPDATE", LEASES.select());
        self.one(&sql, &params![lease_id], lease_from)
    }

    fn leases(&mut self, ids: &[i64]) -> TxResult<Vec<Lease>> {
        let sql = format!(
            "{} WHERE lease_id = ANY($1::bigint[]) ORDER BY lease_id FOR UPDATE",
            LEASES.select()
        );
        self.many(&sql, &params![ids.to_vec()], lease_from)
    }

    fn insert_lease(&mut self, lease: &Lease) -> TxResult<bool> {
        // `ON CONFLICT DO NOTHING` covers the partial unique indexes without a savepoint.
        Ok(self.exec(
            &LEASES.insert("ON CONFLICT DO NOTHING"),
            &lease_params(lease),
        )? == 1)
    }

    fn put_lease(&mut self, lease: &Lease) -> TxResult<()> {
        self.exec(&LEASES.upsert(), &lease_params(lease)).map(drop)
    }

    fn live_leases_of_node(&mut self, node_id: &str) -> TxResult<Vec<Lease>> {
        let sql = format!(
            "{} WHERE owner_node = $1 AND state IN {} ORDER BY lease_id FOR UPDATE",
            LEASES.select(),
            LeaseState::LIVE_SQL
        );
        self.many(&sql, &params![node_id.to_owned()], lease_from)
    }

    fn live_leases_of_game(&mut self, game_uid: i64) -> TxResult<Vec<Lease>> {
        let sql = format!(
            "{} WHERE game_uid = $1 AND state IN {} ORDER BY lease_id FOR UPDATE",
            LEASES.select(),
            LeaseState::LIVE_SQL
        );
        self.many(&sql, &params![game_uid], lease_from)
    }

    fn leases_of_game(&mut self, game_uid: i64) -> TxResult<Vec<Lease>> {
        let sql = format!(
            "{} WHERE game_uid = $1 ORDER BY lease_id FOR UPDATE",
            LEASES.select()
        );
        self.many(&sql, &params![game_uid], lease_from)
    }

    fn live_leases_for(
        &mut self,
        accounts: &[String],
        characters: &[String],
    ) -> TxResult<Vec<Lease>> {
        let sql = format!(
            "{} WHERE state IN {} AND (account_key = ANY($1::text[]) OR character_key = ANY($2::text[]))
             ORDER BY lease_id FOR UPDATE",
            LEASES.select(),
            LeaseState::LIVE_SQL
        );
        self.many(
            &sql,
            &params![accounts.to_vec(), characters.to_vec()],
            lease_from,
        )
    }

    fn live_leases_in_state(&mut self, state: LeaseState) -> TxResult<Vec<Lease>> {
        if !state.live_state() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "{} WHERE state = $1 ORDER BY lease_id FOR UPDATE",
            LEASES.select()
        );
        self.many(&sql, &params![state.as_str()], lease_from)
    }

    fn all_live_leases(&mut self) -> TxResult<Vec<Lease>> {
        let sql = format!(
            "{} WHERE state IN {} ORDER BY lease_id FOR UPDATE",
            LEASES.select(),
            LeaseState::LIVE_SQL
        );
        self.many(&sql, &[], lease_from)
    }

    fn ending_leases(&mut self) -> TxResult<Vec<Lease>> {
        let sql = format!(
            "{} WHERE seat_end_at IS NOT NULL AND state IN {} ORDER BY lease_id",
            LEASES.select(),
            LeaseState::LIVE_SQL
        );
        self.many(&sql, &[], lease_from)
    }

    fn overdue_leases(&mut self, now: Ts) -> TxResult<Vec<Lease>> {
        let sql = format!(
            "{} WHERE state IN {} AND expires_at <= d2link.from_us($1::bigint) ORDER BY lease_id FOR UPDATE",
            LEASES.select(),
            LeaseState::LIVE_SQL
        );
        self.many(&sql, &params![now.0], lease_from)
    }

    fn fence(&mut self, scope: &str) -> TxResult<Option<Fence>> {
        let sql = format!("{} WHERE scope = $1 FOR UPDATE", FENCES.select());
        self.one(&sql, &params![scope.to_owned()], fence_from)
    }

    fn fences(&mut self, scopes: &[String]) -> TxResult<Vec<Fence>> {
        let sql = format!(
            "{} WHERE scope = ANY($1::text[]) ORDER BY scope FOR UPDATE",
            FENCES.select()
        );
        self.many(&sql, &params![scopes.to_vec()], fence_from)
    }

    fn install_fence(&mut self, scope: &str, epoch: i64, holder: i64) -> TxResult<bool> {
        Ok(self.exec(
            "INSERT INTO d2link.fences (scope, epoch, holder_lease) VALUES ($1, $2, $3)
             ON CONFLICT (scope) DO UPDATE SET epoch = EXCLUDED.epoch, holder_lease = EXCLUDED.holder_lease
             WHERE d2link.fences.epoch < EXCLUDED.epoch",
            &params![scope.to_owned(), epoch, holder],
        )? == 1)
    }

    fn release_fences(&mut self, lease: i64, state: EndState, hold_until: Ts) -> TxResult<u64> {
        match self.tx.query_one(
            "SELECT d2link.release_fences($1, $2, d2link.from_us($3::bigint))",
            &[&lease, &state.as_str(), &hold_until.0],
        ) {
            Ok(row) => Ok(row.try_get::<_, i64>(0).map_err(map_error)? as u64),
            Err(error) if is_limit(&error) => Err(TxError::SeqExhausted(Seq::Epoch)),
            Err(error) => Err(map_error(error)),
        }
    }

    fn group(&mut self, group_id: &Id16) -> TxResult<Option<Group>> {
        let sql = format!("{} WHERE group_id = $1", GROUPS.select());
        self.one(&sql, &params![group_id.to_vec()], group_from)
    }

    fn insert_group(&mut self, group: &Group) -> TxResult<()> {
        self.exec(
            &GROUPS.insert(""),
            &params![
                group.group_id.to_vec(),
                group.node_id.clone(),
                group.game_uid,
                group.group_seq,
                group.payload_sha256.to_vec(),
                group.outcome.code(),
                group.reject_reason,
                Some(group.committed_at.0),
            ],
        )
        .map(drop)
    }

    fn insert_receipt(&mut self, receipt: &Receipt) -> TxResult<()> {
        self.exec(
            &RECEIPTS.insert(""),
            &params![
                receipt.group_id.to_vec(),
                receipt.lease_id,
                receipt.save_seq,
                receipt.char_rev,
                receipt.stash_rev,
            ],
        )
        .map(drop)
    }

    fn receipts(&mut self, group_id: &Id16) -> TxResult<Vec<Receipt>> {
        let sql = format!(
            "{} WHERE group_id = $1 ORDER BY lease_id",
            RECEIPTS.select()
        );
        self.many(&sql, &params![group_id.to_vec()], receipt_from)
    }

    fn binding(&mut self, account_key: &str) -> TxResult<Option<Binding>> {
        let sql = format!("{} WHERE account_key = $1 FOR UPDATE", BINDINGS.select());
        self.one(&sql, &params![account_key.to_owned()], binding_from)
    }

    fn bindings_by_user_hash(&mut self, user_hash: &[u8; 32]) -> TxResult<Vec<Binding>> {
        let sql = format!(
            "{} WHERE user_hash = $1 ORDER BY account_key ASC",
            BINDINGS.select()
        );
        self.many(&sql, &params![user_hash.to_vec()], binding_from)
    }

    fn put_binding(&mut self, binding: &Binding) -> TxResult<()> {
        self.exec(
            &BINDINGS.upsert(),
            &params![
                binding.account_key.clone(),
                binding.user_hash.to_vec(),
                Some(binding.bound_at.0),
                binding.bound_via.clone(),
            ],
        )
        .map(drop)
    }

    fn delete_binding(&mut self, account_key: &str) -> TxResult<bool> {
        Ok(self.exec(
            "DELETE FROM d2link.account_bindings WHERE account_key = $1",
            &params![account_key.to_owned()],
        )? == 1)
    }

    fn dev_menu_account(&mut self, account_key: &str) -> TxResult<Option<DevMenuAccount>> {
        let sql = format!("{} WHERE account_key = $1", DEV_MENU.select());
        self.one(&sql, &params![account_key.to_owned()], dev_menu_from)
    }

    fn dev_menu_accounts(&mut self) -> TxResult<Vec<DevMenuAccount>> {
        let sql = format!("{} ORDER BY account_key ASC", DEV_MENU.select());
        self.many(&sql, &[], dev_menu_from)
    }

    fn put_dev_menu_account(&mut self, row: &DevMenuAccount) -> TxResult<()> {
        self.exec(
            &DEV_MENU.upsert(),
            &params![
                row.account_key.clone(),
                row.note.clone(),
                Some(row.granted_at.0),
                Some(row.updated_at.0),
            ],
        )
        .map(drop)
    }

    fn delete_dev_menu_account(&mut self, account_key: &str) -> TxResult<bool> {
        Ok(self.exec(
            "DELETE FROM d2link.dev_menu_accounts WHERE account_key = $1",
            &params![account_key.to_owned()],
        )? > 0)
    }

    fn hosting_blocks(&mut self) -> TxResult<Vec<HostingBlock>> {
        let sql = format!("{} ORDER BY subject ASC", HOSTING_BLOCKS.select());
        self.many(&sql, &[], hosting_block_from)
    }

    fn put_hosting_block(&mut self, block: &HostingBlock) -> TxResult<()> {
        self.exec(
            &HOSTING_BLOCKS.upsert(),
            &params![
                block.subject.key(),
                block
                    .identities
                    .iter()
                    .map(|id| id.to_vec())
                    .collect::<Vec<Vec<u8>>>(),
                block.note.clone(),
                Some(block.revoked_at.0),
                Some(block.updated_at.0),
            ],
        )
        .map(drop)
    }

    fn delete_hosting_block(&mut self, subject: &HostTarget) -> TxResult<()> {
        self.exec(
            "DELETE FROM d2link.hosting_blocks WHERE subject = $1",
            &params![subject.key()],
        )
        .map(drop)
    }

    fn restore_hold(&mut self) -> TxResult<bool> {
        let rows = self.query(
            "SELECT restore_hold FROM d2link.classic_state WHERE singleton",
            &[],
        )?;
        rows.first()
            .map_or(Ok(false), |row| row.try_get(0).map_err(map_error))
    }

    fn set_restore_hold(&mut self, hold: bool) -> TxResult<()> {
        self.exec(
            "INSERT INTO d2link.classic_state (singleton, restore_hold) VALUES (true, $1)
             ON CONFLICT (singleton) DO UPDATE SET restore_hold = EXCLUDED.restore_hold",
            &params![hold],
        )
        .map(drop)
    }

    fn insert_invite(&mut self, invite: &Invite) -> TxResult<i64> {
        let rows = self.query(
            &INVITES.insert("RETURNING invite_id"),
            &params![
                invite.code_hash.to_vec(),
                invite.issuer.clone(),
                invite.note.clone(),
                invite.for_account.clone(),
                Some(invite.created_at.0),
                Some(invite.expires_at.0),
                invite.redeemed_at.map(ts_param),
                invite.redeemed_by.clone(),
                invite.revoked_at.map(ts_param),
            ],
        )?;
        rows.first()
            .ok_or(TxError::Invalid("the invite was not stored"))?
            .try_get(0)
            .map_err(map_error)
    }

    fn update_invite(&mut self, invite: &Invite) -> TxResult<()> {
        let changed = self.exec(
            "UPDATE d2link.invites SET redeemed_at = d2link.from_us($2::bigint), redeemed_by = $3,
             revoked_at = d2link.from_us($4::bigint) WHERE invite_id = $1",
            &params![
                invite.invite_id,
                invite.redeemed_at.map(ts_param),
                invite.redeemed_by.clone(),
                invite.revoked_at.map(ts_param),
            ],
        )?;
        one_row(changed, "no such invite")
    }

    fn invite(&mut self, invite_id: i64) -> TxResult<Option<Invite>> {
        let sql = format!("{} WHERE invite_id = $1 FOR UPDATE", select_invites());
        self.one(&sql, &params![invite_id], invite_from)
    }

    fn invite_by_hash(&mut self, code_hash: &[u8; 32]) -> TxResult<Option<Invite>> {
        let sql = format!("{} WHERE code_hash = $1 FOR UPDATE", select_invites());
        self.one(&sql, &params![code_hash.to_vec()], invite_from)
    }

    fn invites(&mut self) -> TxResult<Vec<Invite>> {
        let sql = format!("{} ORDER BY invite_id", select_invites());
        self.many(&sql, &[], invite_from)
    }

    fn invited_account(&mut self, account_key: &str) -> TxResult<Option<InvitedAccount>> {
        let sql = format!("{} WHERE account_key = $1 FOR UPDATE", INVITED.select());
        self.one(&sql, &params![account_key.to_owned()], invited_from)
    }

    fn put_invited_account(&mut self, account: &InvitedAccount) -> TxResult<()> {
        self.exec(
            &INVITED.upsert(),
            &params![
                account.account_key.clone(),
                account.principal_id.to_vec(),
                account.invite_id,
                Some(account.created_at.0),
                account.closed_at.map(ts_param),
                account.close_reason,
            ],
        )
        .map(drop)
    }

    fn device(&mut self, device_key: &DeviceKey) -> TxResult<Option<Device>> {
        let sql = format!("{} WHERE device_key = $1 FOR UPDATE", DEVICES.select());
        self.one(&sql, &params![device_key.to_vec()], device_from)
    }

    fn devices_of(&mut self, account_key: &str) -> TxResult<Vec<Device>> {
        let sql = format!(
            "{} WHERE account_key = $1 ORDER BY linked_at, device_key FOR UPDATE",
            DEVICES.select()
        );
        self.many(&sql, &params![account_key.to_owned()], device_from)
    }

    fn live_devices(&mut self) -> TxResult<Vec<Device>> {
        let sql = format!(
            "{} WHERE revoked_at IS NULL ORDER BY account_key COLLATE \"C\", linked_at, device_key",
            DEVICES.select()
        );
        self.many(&sql, &[], device_from)
    }

    fn insert_device(&mut self, device: &Device) -> TxResult<bool> {
        Ok(self.exec(
            &DEVICES.insert("ON CONFLICT DO NOTHING"),
            &params![
                device.device_key.to_vec(),
                device.device_ref.to_vec(),
                device.account_key.clone(),
                device.user_hash.map(|hash| hash.to_vec()),
                device.label.clone(),
                Some(device.linked_at.0),
                Some(device.last_used_at.0),
                device.revoked_at.map(ts_param),
            ],
        )? == 1)
    }

    fn update_device(&mut self, device: &Device) -> TxResult<()> {
        let changed = self.exec(
            "UPDATE d2link.devices SET last_used_at = d2link.from_us($2::bigint),
             revoked_at = d2link.from_us($3::bigint) WHERE device_key = $1",
            &params![
                device.device_key.to_vec(),
                device.last_used_at.0,
                device.revoked_at.map(ts_param),
            ],
        )?;
        one_row(changed, "no such device")
    }

    fn owner_proof(&mut self, account_key: &str) -> TxResult<Option<OwnerProof>> {
        let sql = format!("{} WHERE account_key = $1 FOR UPDATE", OWNER_PROOFS.select());
        self.one(&sql, &params![account_key.to_owned()], owner_proof_from)
    }

    fn put_owner_proof(&mut self, proof: &OwnerProof) -> TxResult<()> {
        self.exec(
            &OWNER_PROOFS.upsert(),
            &params![
                proof.account_key.clone(),
                proof.user_hash.to_vec(),
                i64::from(proof.entitlements),
                Some(proof.proved_at.0),
            ],
        )
        .map(drop)
    }

    fn ticket_keys(&mut self) -> TxResult<Vec<TicketKey>> {
        let sql = format!("{} ORDER BY key_id FOR UPDATE", KEYS.select());
        self.many(&sql, &[], key_from)
    }

    fn put_ticket_key(&mut self, key: &TicketKey) -> TxResult<()> {
        self.exec(
            &KEYS.upsert(),
            &params![
                key.key_id,
                key.public_key.clone(),
                key.state.as_str(),
                Some(key.changed_at.0),
            ],
        )
        .map(drop)
    }

    fn key_acked(&mut self, node_id: &str, key_id: i16) -> TxResult<bool> {
        Ok(!self
            .query(
                "SELECT 1 FROM d2link.node_key_acks WHERE node_id = $1 AND key_id = $2",
                &params![node_id.to_owned(), key_id],
            )?
            .is_empty())
    }

    fn put_key_ack(&mut self, node_id: &str, key_id: i16, at: Ts) -> TxResult<()> {
        self.exec(
            "INSERT INTO d2link.node_key_acks (node_id, key_id, acked_at)
             VALUES ($1, $2, d2link.from_us($3::bigint))
             ON CONFLICT (node_id, key_id) DO UPDATE SET acked_at = EXCLUDED.acked_at",
            &params![node_id.to_owned(), key_id, at.0],
        )
        .map(drop)
    }

    fn clear_key_acks(&mut self, node_id: &str) -> TxResult<()> {
        self.exec(
            "DELETE FROM d2link.node_key_acks WHERE node_id = $1",
            &params![node_id.to_owned()],
        )
        .map(drop)
    }

    fn put_audit_event(&mut self, row: &AuditEventRow) -> TxResult<()> {
        // Bit-preserving cast for `item_fingerprint` because fingerprints use all 64 bits.
        let p = params![
            row.node_id.clone(),
            row.boot_id.to_vec(),
            nonneg_i64(row.seq)?,
            row.prev_hash.to_vec(),
            row.event_hash.to_vec(),
            row.record_digest.to_vec(),
            i16::from(row.kind),
            nonneg_i64(row.hub_unix_ms)?,
            nonneg_i64(row.game_uid)?,
            nonneg_i64(row.lease_id)?,
            row.account_ref.to_vec(),
            row.character_name.clone(),
            row.item_fingerprint as i64,
            row.amount_delta,
            row.detail.clone(),
            Some(ts_param(row.recorded_at)),
        ];
        self.exec(
            &AUDIT_EVENTS.insert("ON CONFLICT (node_id, boot_id, seq) DO NOTHING"),
            &p,
        )
        .map(drop)
    }

    fn latest_audit_event(
        &mut self,
        node_id: &str,
        boot_id: Id16,
    ) -> TxResult<Option<AuditEventRow>> {
        let sql = format!(
            "{} WHERE node_id = $1 AND boot_id = $2 ORDER BY seq DESC LIMIT 1",
            AUDIT_EVENTS.select()
        );
        self.one(
            &sql,
            &params![node_id.to_owned(), boot_id.to_vec()],
            audit_event_from,
        )
    }

    fn audit_event(
        &mut self,
        node_id: &str,
        boot_id: Id16,
        seq: u64,
    ) -> TxResult<Option<AuditEventRow>> {
        let sql = format!(
            "{} WHERE node_id = $1 AND boot_id = $2 AND seq = $3",
            AUDIT_EVENTS.select()
        );
        self.one(
            &sql,
            &params![node_id.to_owned(), boot_id.to_vec(), nonneg_i64(seq)?],
            audit_event_from,
        )
    }

    fn list_audit_events(&mut self, node_id: &str, boot_id: Id16) -> TxResult<Vec<AuditEventRow>> {
        let sql = format!(
            "{} WHERE node_id = $1 AND boot_id = $2 ORDER BY seq ASC",
            AUDIT_EVENTS.select()
        );
        self.many(
            &sql,
            &params![node_id.to_owned(), boot_id.to_vec()],
            audit_event_from,
        )
    }

    fn put_audit_alert(&mut self, alert: &AuditAlertRow) -> TxResult<()> {
        let game_uid = alert.game_uid.map(nonneg_i64).transpose()?;
        self.exec(
            "INSERT INTO d2link.audit_alerts
               (node_id, boot_id, game_uid, account, character_name, alert_kind, severity, detail, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, d2link.from_us($9::bigint))",
            &params![
                alert.node_id.clone(),
                alert.boot_id.map(|b| b.to_vec()),
                game_uid,
                alert.account.clone(),
                alert.character_name.clone(),
                alert.alert_kind.clone(),
                alert.severity.clone(),
                alert.detail.clone(),
                Some(ts_param(alert.created_at)),
            ],
        )
        .map(drop)
    }

    fn list_audit_alerts(&mut self, node_id: Option<&str>) -> TxResult<Vec<AuditAlertRow>> {
        match node_id {
            Some(node_id) => {
                let sql = format!(
                    "{} WHERE node_id = $1 ORDER BY alert_id ASC",
                    AUDIT_ALERTS.select()
                );
                self.many(&sql, &params![node_id.to_owned()], audit_alert_from)
            }
            None => {
                let sql = format!("{} ORDER BY alert_id ASC", AUDIT_ALERTS.select());
                self.many(&sql, &[], audit_alert_from)
            }
        }
    }

    fn savepoint(&mut self, name: &str) -> TxResult<()> {
        self.tx
            .batch_execute(&format!("SAVEPOINT {name}"))
            .map_err(map_error)
    }

    fn rollback_to(&mut self, name: &str) -> TxResult<()> {
        self.tx
            .batch_execute(&format!("ROLLBACK TO SAVEPOINT {name}"))
            .map_err(map_error)
    }

    fn release_savepoint(&mut self, name: &str) -> TxResult<()> {
        self.tx
            .batch_execute(&format!("RELEASE SAVEPOINT {name}"))
            .map_err(map_error)
    }

    fn kv(&mut self, _token: &FenceToken, cmd: &[Bytes]) -> TxResult<Result<Reply, &'static str>> {
        self.run_kv(cmd)
    }

    fn kv_read(&mut self, cmd: &[Bytes]) -> TxResult<Result<Reply, &'static str>> {
        self.run_kv(cmd)
    }

    fn soj_ledger(
        &mut self,
        scope: u32,
    ) -> TxResult<Option<std::collections::BTreeMap<Bytes, Bytes>>> {
        let key = format!("realmd:soj:{scope}").into_bytes();
        let keys = BTreeSet::from([&key]);
        let mut ledger = None;
        let outcome = run_keys(self.tx, &keys, |db: &mut Db| match db.get(&key) {
            None => Ok(Reply::Ok),
            Some(crate::native::Value::Hash(hash)) => {
                ledger = Some(hash.clone());
                Ok(Reply::Ok)
            }
            Some(_) => Err("invalid sale ledger"),
        })
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::InvalidData => TxError::Invalid("stored realm value is invalid"),
            _ => TxError::Store(error),
        })?;
        outcome.map_err(TxError::Invalid)?;
        Ok(ledger)
    }

    fn gc(&mut self, before_groups: Ts, before_terminal: Ts) -> TxResult<GcReport> {
        let groups = self.exec(
            "DELETE FROM d2link.save_groups WHERE committed_at < d2link.from_us($1::bigint)",
            &params![before_groups.0],
        )?;
        let leases = self.exec(
            "DELETE FROM d2link.leases WHERE state IN ('released', 'expired', 'revoked')
             AND ended_at < d2link.from_us($1::bigint)
             AND NOT EXISTS (SELECT 1 FROM d2link.save_receipts r WHERE r.lease_id = leases.lease_id)",
            &params![before_terminal.0],
        )?;
        let games = self.exec(
            "DELETE FROM d2link.games g WHERE g.state IN ('closed', 'aborted', 'retired')
             AND g.ended_at < d2link.from_us($1::bigint)
             AND NOT EXISTS (SELECT 1 FROM d2link.leases l WHERE l.game_uid = g.game_uid)
             AND NOT EXISTS (SELECT 1 FROM d2link.save_groups s WHERE s.game_uid = g.game_uid)",
            &params![before_terminal.0],
        )?;
        Ok(GcReport {
            groups,
            leases,
            games,
        })
    }

    fn dump(&mut self) -> TxResult<String> {
        let mut out = String::new();
        for (table, order) in [
            ("games", "game_uid"),
            ("save_groups", "group_id"),
            ("save_receipts", "group_id, lease_id"),
            ("fences", "scope"),
            ("leases", "lease_id"),
            ("invites", "invite_id"),
            ("invited_accounts", "account_key"),
            ("devices", "device_key"),
            ("owner_proofs", "account_key"),
            ("classic_state", "singleton"),
        ] {
            let rows = self.query(
                &format!(
                    "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY {order}), '[]'::jsonb)::text FROM d2link.{table} t"
                ),
                &[],
            )?;
            out.push_str(&rows[0].try_get::<_, String>(0).map_err(map_error)?);
            out.push('\n');
        }
        let rows = self.query(
            "SELECT coalesce(jsonb_agg(jsonb_build_array(encode(k, 'hex'), encode(v, 'hex')) ORDER BY k), '[]'::jsonb)::text
             FROM public.d2_gateway_values_v1",
            &[],
        )?;
        out.push_str(&rows[0].try_get::<_, String>(0).map_err(map_error)?);
        Ok(out)
    }
}

fn cert_from(row: &Row) -> TxResult<Cert> {
    let mut c = Cursor::new(row);
    Ok(Cert {
        fp: c
            .get::<Vec<u8>>()?
            .try_into()
            .map_err(|_| TxError::Invalid("stored fingerprint has the wrong length"))?,
        node_id: c.get()?,
        role: c.text(CertRole::parse)?,
    })
}

fn binding_from(row: &Row) -> TxResult<Binding> {
    let mut c = Cursor::new(row);
    Ok(Binding {
        account_key: c.get()?,
        user_hash: c
            .get::<Vec<u8>>()?
            .try_into()
            .map_err(|_| TxError::Invalid("stored user hash has the wrong length"))?,
        bound_at: c.ts()?,
        bound_via: c.get()?,
    })
}

fn one_row(changed: u64, missing: &'static str) -> TxResult<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(TxError::Invalid(missing))
    }
}

fn invite_from(row: &Row) -> TxResult<Invite> {
    let mut c = Cursor::new(row);
    Ok(Invite {
        invite_id: c.get()?,
        code_hash: c.id32()?,
        issuer: c.get()?,
        note: c.get()?,
        for_account: c.get()?,
        created_at: c.ts()?,
        expires_at: c.ts()?,
        redeemed_at: c.opt_ts()?,
        redeemed_by: c.get()?,
        revoked_at: c.opt_ts()?,
    })
}

fn invited_from(row: &Row) -> TxResult<InvitedAccount> {
    let mut c = Cursor::new(row);
    Ok(InvitedAccount {
        account_key: c.get()?,
        principal_id: c.id16()?,
        invite_id: c.get()?,
        created_at: c.ts()?,
        closed_at: c.opt_ts()?,
        close_reason: c.get()?,
    })
}

fn device_from(row: &Row) -> TxResult<Device> {
    let mut c = Cursor::new(row);
    Ok(Device {
        device_key: c.id32()?,
        device_ref: c
            .get::<Vec<u8>>()?
            .try_into()
            .map_err(|_| TxError::Invalid("stored device ref has the wrong length"))?,
        account_key: c.get()?,
        user_hash: c.opt_id32()?,
        label: c.get()?,
        linked_at: c.ts()?,
        last_used_at: c.ts()?,
        revoked_at: c.opt_ts()?,
    })
}

fn owner_proof_from(row: &Row) -> TxResult<OwnerProof> {
    let mut c = Cursor::new(row);
    Ok(OwnerProof {
        account_key: c.get()?,
        user_hash: c.id32()?,
        entitlements: u32::try_from(c.get::<i64>()?)
            .map_err(|_| TxError::Invalid("stored entitlements out of range"))?,
        proved_at: c.ts()?,
    })
}

fn dev_menu_from(row: &Row) -> TxResult<DevMenuAccount> {
    let mut c = Cursor::new(row);
    Ok(DevMenuAccount {
        account_key: c.get()?,
        note: c.get()?,
        granted_at: c.ts()?,
        updated_at: c.ts()?,
    })
}

fn hosting_block_from(row: &Row) -> TxResult<HostingBlock> {
    let mut c = Cursor::new(row);
    Ok(HostingBlock {
        subject: HostTarget::parse(&c.get::<String>()?)
            .ok_or(TxError::Invalid("stored hosting block has a bad subject"))?,
        identities: c
            .get::<Vec<Vec<u8>>>()?
            .into_iter()
            .map(|id| {
                id.try_into()
                    .map_err(|_| TxError::Invalid("stored identity has the wrong length"))
            })
            .collect::<TxResult<_>>()?,
        note: c.get()?,
        revoked_at: c.ts()?,
        updated_at: c.ts()?,
    })
}

fn key_from(row: &Row) -> TxResult<TicketKey> {
    let mut c = Cursor::new(row);
    Ok(TicketKey {
        key_id: c.get()?,
        public_key: c.get()?,
        state: c.text(KeyState::parse)?,
        changed_at: c.ts()?,
    })
}

fn audit_event_from(row: &Row) -> TxResult<AuditEventRow> {
    let mut c = Cursor::new(row);
    Ok(AuditEventRow {
        node_id: c.get()?,
        boot_id: c.id16()?,
        seq: c.nonneg_u64()?,
        prev_hash: c.id32()?,
        event_hash: c.id32()?,
        record_digest: c.id32()?,
        kind: u8::try_from(c.get::<i16>()?)
            .map_err(|_| TxError::Invalid("stored audit kind out of range"))?,
        hub_unix_ms: c.nonneg_u64()?,
        game_uid: c.nonneg_u64()?,
        lease_id: c.nonneg_u64()?,
        account_ref: c.id16()?,
        character_name: c.get()?,
        item_fingerprint: c.get::<i64>()? as u64,
        amount_delta: c.get()?,
        detail: c.get()?,
        recorded_at: c.ts()?,
    })
}

fn audit_alert_from(row: &Row) -> TxResult<AuditAlertRow> {
    let mut c = Cursor::new(row);
    Ok(AuditAlertRow {
        alert_id: c.get()?,
        node_id: c.get()?,
        boot_id: c.opt_id16()?,
        game_uid: c
            .get::<Option<i64>>()?
            .map(|v| {
                u64::try_from(v)
                    .map_err(|_| TxError::Invalid("stored audit alert game_uid is negative"))
            })
            .transpose()?,
        account: c.get()?,
        character_name: c.get()?,
        alert_kind: c.get()?,
        severity: c.get()?,
        detail: c.get()?,
        created_at: c.ts()?,
    })
}
