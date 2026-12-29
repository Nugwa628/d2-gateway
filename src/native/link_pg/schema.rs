//! `d2link` v1: tables, sequences and functions, and the idempotent migration.

use std::io;

use postgres::Transaction;

use super::model::{CEILING_BLOCK, Id16, Seq};

pub(crate) const VERSION: i32 = 1;

pub(crate) fn ddl() -> String {
    let sequences: String = Seq::ALL
        .iter()
        .map(|seq| {
            format!(
                "CREATE SEQUENCE IF NOT EXISTS d2link.{} AS bigint MINVALUE 1 MAXVALUE {CEILING_BLOCK} NO CYCLE;\n",
                seq.name()
            )
        })
        .collect();
    format!("{HEAD}{sequences}{TABLES}{FUNCTIONS}")
}

const HEAD: &str = r#"
CREATE SCHEMA IF NOT EXISTS d2link;

CREATE OR REPLACE FUNCTION d2link.to_us(p timestamptz) RETURNS bigint
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN isfinite(p) THEN (extract(epoch FROM p) * 1000000)::bigint END $$;

CREATE OR REPLACE FUNCTION d2link.from_us(p bigint) RETURNS timestamptz
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN p IS NULL THEN NULL
    WHEN p = -9223372036854775808 THEN '-infinity'::timestamptz
    ELSE 'epoch'::timestamptz + p * interval '1 microsecond' END $$;

CREATE TABLE IF NOT EXISTS d2link.meta (
  singleton boolean PRIMARY KEY CHECK (singleton),
  version integer NOT NULL,
  incarnation bytea NOT NULL CHECK (octet_length(incarnation) = 16),
  hub_boot_epoch bigint NOT NULL DEFAULT 0,
  auth_watermark timestamptz NOT NULL,
  max_key_id smallint NOT NULL DEFAULT 0,
  journal_seq bigint NOT NULL DEFAULT 0,
  journal_head bytea,
  restore_generation bigint NOT NULL DEFAULT 0
);
"#;

const TABLES: &str = r#"
CREATE TABLE IF NOT EXISTS d2link.nodes (
  node_id text PRIMARY KEY CHECK (node_id ~ '^[a-z0-9-]{1,15}$'),
  gsid integer NOT NULL UNIQUE CHECK (gsid > 0),
  tier smallint NOT NULL CHECK (tier IN (1, 2)),
  max_seats integer NOT NULL CHECK (max_seats BETWEEN 1 AND 512),
  lease_ttl_ms integer NOT NULL CHECK (lease_ttl_ms BETWEEN 5000 AND 120000),
  link_epoch bigint NOT NULL DEFAULT 0,
  boot_id bytea, hello_nonce bytea, hello_prev_gen bigint,
  last_takeover_at timestamptz,
  enrolled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz, last_seen_at timestamptz,
  region text NOT NULL DEFAULT '',
  label text NOT NULL DEFAULT '',
  host_name text NOT NULL DEFAULT '',
  owner_identity_hash bytea CHECK (owner_identity_hash IS NULL OR octet_length(owner_identity_hash) = 32),
  expires_at timestamptz
);
ALTER TABLE d2link.nodes ADD COLUMN IF NOT EXISTS region text NOT NULL DEFAULT '';
ALTER TABLE d2link.nodes ADD COLUMN IF NOT EXISTS label text NOT NULL DEFAULT '';
ALTER TABLE d2link.nodes ADD COLUMN IF NOT EXISTS host_name text NOT NULL DEFAULT '';
ALTER TABLE d2link.nodes ADD COLUMN IF NOT EXISTS owner_identity_hash bytea CHECK (owner_identity_hash IS NULL OR octet_length(owner_identity_hash) = 32);
ALTER TABLE d2link.nodes ADD COLUMN IF NOT EXISTS expires_at timestamptz;
CREATE INDEX IF NOT EXISTS nodes_owner_identity_idx ON d2link.nodes (owner_identity_hash) WHERE owner_identity_hash IS NOT NULL;
-- Community enrollments no longer expire. The column stays (always NULL) so an older gateway can still open the database.
UPDATE d2link.nodes SET expires_at = NULL WHERE expires_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS d2link.node_certs (
  fp bytea PRIMARY KEY CHECK (octet_length(fp) = 32),
  node_id text NOT NULL REFERENCES d2link.nodes(node_id),
  role text NOT NULL CHECK (role IN ('current', 'previous'))
);
CREATE UNIQUE INDEX IF NOT EXISTS node_certs_role ON d2link.node_certs (node_id, role);

CREATE TABLE IF NOT EXISTS d2link.node_boots (
  node_id text NOT NULL REFERENCES d2link.nodes(node_id),
  boot_id bytea NOT NULL CHECK (octet_length(boot_id) = 16),
  state text NOT NULL CHECK (state IN ('current', 'superseded')),
  hello_nonce bytea NOT NULL, hello_prev_gen bigint NOT NULL,
  last_presented_gen bigint NOT NULL, accepted_gen bigint NOT NULL,
  presented_resume_gen bigint NOT NULL, presented_incarnation bytea NOT NULL,
  created_incarnation bytea NOT NULL CHECK (octet_length(created_incarnation) = 16),
  changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (node_id, boot_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS node_boots_current ON d2link.node_boots (node_id) WHERE state = 'current';

CREATE TABLE IF NOT EXISTS d2link.account_bindings (
  account_key text PRIMARY KEY,
  user_hash bytea NOT NULL CHECK (octet_length(user_hash) = 32),
  bound_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  bound_via text NOT NULL CHECK (bound_via IN ('gateway_login', 'support', 'tofu_node'))
);
CREATE INDEX IF NOT EXISTS account_bindings_user_hash_idx ON d2link.account_bindings (user_hash);

CREATE TABLE IF NOT EXISTS d2link.dev_menu_accounts (
  account_key text PRIMARY KEY CHECK (account_key ~ '^[a-z0-9_-]{1,31}$'),
  note text CHECK (note IS NULL OR (char_length(note) BETWEEN 1 AND 200 AND note !~ '[[:cntrl:]]')),
  granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS d2link.hosting_blocks (
  subject text PRIMARY KEY CHECK (subject ~ '^(node:)?[a-z0-9_-]{1,31}$'),
  identities bytea[] NOT NULL,
  note text CHECK (note IS NULL OR (char_length(note) BETWEEN 1 AND 200 AND note !~ '[[:cntrl:]]')),
  revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS d2link.games (
  game_uid bigint PRIMARY KEY,
  node_id text NOT NULL REFERENCES d2link.nodes(node_id),
  local_id integer NULL CHECK (local_id BETWEEN 1 AND 65534),
  opened_boot bytea NULL, opened_gen bigint NULL, reserved_until timestamptz NULL,
  name text NOT NULL, password_digest bytea,
  difficulty smallint NOT NULL, game_flags integer NOT NULL,
  creator_level smallint NOT NULL, level_difference smallint NOT NULL, max_players smallint NOT NULL,
  state text NOT NULL CHECK (state IN ('reserved', 'open', 'closed', 'aborted', 'retired')),
  membership_gen bigint NOT NULL DEFAULT 0,
  committed_mgen bigint NOT NULL DEFAULT 0,
  last_group_seq bigint NOT NULL DEFAULT 0,
  last_group_id bytea NOT NULL DEFAULT '\x00000000000000000000000000000000'
    CHECK (octet_length(last_group_id) = 16),
  opened_at timestamptz NOT NULL DEFAULT clock_timestamp(), ended_at timestamptz,
  CHECK ((local_id IS NULL) = (opened_boot IS NULL) AND (opened_boot IS NULL) = (opened_gen IS NULL)),
  CHECK (state IN ('reserved', 'aborted') OR local_id IS NOT NULL),
  CHECK (state <> 'reserved' OR reserved_until IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS games_open_local ON d2link.games (node_id, local_id) WHERE state = 'open';

CREATE TABLE IF NOT EXISTS d2link.leases (
  lease_id bigint PRIMARY KEY,
  account_key text NOT NULL, character_key text NOT NULL, character_name text NOT NULL,
  stash_scope text NOT NULL, requires_stash boolean NOT NULL,
  owner_node text NOT NULL REFERENCES d2link.nodes(node_id),
  lease_epoch bigint NOT NULL, link_epoch bigint NOT NULL,
  game_uid bigint NOT NULL REFERENCES d2link.games(game_uid),
  offer_conn bigint,
  ticket_nonce_hash bytea NOT NULL, identity_ref bytea NOT NULL,
  attempt_id bytea, taken_user_hash bytea,
  state text NOT NULL CHECK (state IN ('offered', 'admitting', 'active', 'pending_final', 'held',
                                       'released', 'expired', 'revoked')),
  attached_mgen bigint, final_group_id bytea,
  last_save_seq bigint NOT NULL DEFAULT 0, taken_at timestamptz,
  unlisted_beats smallint NOT NULL DEFAULT 0,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), ended_at timestamptz, end_reason smallint
);
CREATE UNIQUE INDEX IF NOT EXISTS leases_live_account ON d2link.leases (account_key)
  WHERE state IN ('offered', 'admitting', 'active', 'pending_final', 'held');
CREATE UNIQUE INDEX IF NOT EXISTS leases_live_character ON d2link.leases (character_key)
  WHERE state IN ('offered', 'admitting', 'active', 'pending_final', 'held');
CREATE INDEX IF NOT EXISTS leases_owner ON d2link.leases (owner_node)
  WHERE state IN ('offered', 'admitting', 'active', 'pending_final', 'held');
CREATE INDEX IF NOT EXISTS leases_game ON d2link.leases (game_uid)
  WHERE state IN ('offered', 'admitting', 'active', 'pending_final', 'held');
CREATE INDEX IF NOT EXISTS leases_expiry ON d2link.leases (expires_at)
  WHERE state IN ('offered', 'admitting', 'active', 'pending_final', 'held');
-- Seats of 1.14d clients. All NULL for every other seat, and an older gateway never names these columns.
ALTER TABLE d2link.leases ADD COLUMN IF NOT EXISTS classic boolean;
ALTER TABLE d2link.leases ADD COLUMN IF NOT EXISTS device_key bytea
  CHECK (device_key IS NULL OR (octet_length(device_key) = 32 AND classic IS TRUE));
ALTER TABLE d2link.leases ADD COLUMN IF NOT EXISTS seat_end_at timestamptz
  CHECK (seat_end_at IS NULL OR classic IS TRUE);
ALTER TABLE d2link.leases ADD COLUMN IF NOT EXISTS seat_end_reason smallint
  CHECK ((seat_end_reason IS NULL) = (seat_end_at IS NULL) AND seat_end_reason BETWEEN 1 AND 3);
CREATE INDEX IF NOT EXISTS leases_ending ON d2link.leases (lease_id)
  WHERE seat_end_at IS NOT NULL AND state IN ('offered', 'admitting', 'active', 'pending_final', 'held');

CREATE TABLE IF NOT EXISTS d2link.classic_state (
  singleton boolean PRIMARY KEY CHECK (singleton),
  restore_hold boolean NOT NULL
);

CREATE TABLE IF NOT EXISTS d2link.invites (
  invite_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  code_hash bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
  issuer text NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 64 AND issuer !~ '[[:cntrl:]]'),
  note text CHECK (note IS NULL OR (char_length(note) BETWEEN 1 AND 200 AND note !~ '[[:cntrl:]]')),
  for_account text CHECK (for_account ~ '^[a-z0-9_-]{1,15}$'),
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
  redeemed_at timestamptz, redeemed_by text,
  revoked_at timestamptz,
  CHECK ((redeemed_at IS NULL) = (redeemed_by IS NULL)),
  CHECK (for_account IS NULL OR redeemed_by IS NULL OR redeemed_by = for_account)
);

CREATE TABLE IF NOT EXISTS d2link.invited_accounts (
  account_key text PRIMARY KEY CHECK (account_key ~ '^[a-z0-9_-]{1,15}$'),
  principal_id bytea NOT NULL UNIQUE CHECK (octet_length(principal_id) = 16),
  invite_id bigint NOT NULL REFERENCES d2link.invites(invite_id),
  created_at timestamptz NOT NULL,
  closed_at timestamptz,
  close_reason smallint CHECK (close_reason BETWEEN 2 AND 3),
  CHECK ((closed_at IS NULL) = (close_reason IS NULL))
);

-- A key belongs to one account for good: a revoked one keeps its row, so it can't come back.
CREATE TABLE IF NOT EXISTS d2link.devices (
  device_key bytea PRIMARY KEY CHECK (octet_length(device_key) = 32),
  device_ref bytea NOT NULL UNIQUE CHECK (octet_length(device_ref) = 8),
  account_key text NOT NULL CHECK (account_key ~ '^[a-z0-9_-]{1,31}$'),
  -- The Battle.net identity the device was linked under; NULL for a device of an invited account.
  user_hash bytea CHECK (user_hash IS NULL OR octet_length(user_hash) = 32),
  label text NOT NULL CHECK (octet_length(label) <= 32),
  linked_at timestamptz NOT NULL,
  last_used_at timestamptz NOT NULL,
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS devices_account ON d2link.devices (account_key);

CREATE TABLE IF NOT EXISTS d2link.owner_proofs (
  account_key text PRIMARY KEY CHECK (account_key ~ '^[a-z0-9_-]{1,31}$'),
  user_hash bytea NOT NULL CHECK (octet_length(user_hash) = 32),
  entitlements bigint NOT NULL CHECK (entitlements BETWEEN 0 AND 4294967295),
  proved_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS d2link.fences (
  scope text PRIMARY KEY,
  epoch bigint NOT NULL,
  holder_lease bigint REFERENCES d2link.leases(lease_id),
  hold_until timestamptz NOT NULL DEFAULT '-infinity',
  last_lease bigint,
  last_end_state text CHECK (last_end_state IN ('released', 'expired', 'revoked'))
);

CREATE TABLE IF NOT EXISTS d2link.save_groups (
  group_id bytea PRIMARY KEY CHECK (octet_length(group_id) = 16),
  node_id text NOT NULL REFERENCES d2link.nodes(node_id),
  game_uid bigint NOT NULL REFERENCES d2link.games(game_uid),
  group_seq bigint NOT NULL,
  payload_sha256 bytea NOT NULL,
  outcome smallint NOT NULL CHECK (outcome IN (0, 2, 3)),
  reject_reason smallint,
  committed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE UNIQUE INDEX IF NOT EXISTS save_groups_committed_seq ON d2link.save_groups (game_uid, group_seq)
  WHERE outcome = 0;

CREATE TABLE IF NOT EXISTS d2link.save_receipts (
  group_id bytea NOT NULL REFERENCES d2link.save_groups(group_id) ON DELETE CASCADE,
  lease_id bigint NOT NULL REFERENCES d2link.leases(lease_id),
  save_seq bigint NOT NULL, char_rev bigint NOT NULL, stash_rev bigint,
  PRIMARY KEY (group_id, lease_id), UNIQUE (lease_id, save_seq)
);

CREATE TABLE IF NOT EXISTS d2link.ticket_keys (
  key_id smallint PRIMARY KEY, public_key bytea NOT NULL,
  state text NOT NULL CHECK (state IN ('next', 'active', 'previous', 'retired', 'compromised')),
  changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS d2link.node_key_acks (
  node_id text NOT NULL REFERENCES d2link.nodes(node_id),
  key_id smallint NOT NULL REFERENCES d2link.ticket_keys(key_id),
  acked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (node_id, key_id)
);

CREATE TABLE IF NOT EXISTS d2link.audit_events (
  node_id text NOT NULL REFERENCES d2link.nodes(node_id),
  boot_id bytea NOT NULL CHECK (octet_length(boot_id) = 16),
  seq bigint NOT NULL CHECK (seq >= 0),
  prev_hash bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  event_hash bytea NOT NULL CHECK (octet_length(event_hash) = 32),
  record_digest bytea NOT NULL CHECK (octet_length(record_digest) = 32),
  kind smallint NOT NULL,
  hub_unix_ms bigint NOT NULL,
  game_uid bigint NOT NULL,
  lease_id bigint NOT NULL,
  account_ref bytea NOT NULL CHECK (octet_length(account_ref) = 16),
  character_name text NOT NULL,
  item_fingerprint bigint NOT NULL,
  amount_delta bigint NOT NULL,
  detail bytea NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (node_id, boot_id, seq)
);

CREATE TABLE IF NOT EXISTS d2link.audit_alerts (
  alert_id bigserial PRIMARY KEY,
  node_id text NOT NULL,
  boot_id bytea CHECK (boot_id IS NULL OR octet_length(boot_id) = 16),
  game_uid bigint,
  account text,
  character_name text,
  alert_kind text NOT NULL,
  severity text NOT NULL DEFAULT 'warn',
  detail text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_alerts_node_idx ON d2link.audit_alerts (node_id, created_at DESC);
"#;

const FUNCTIONS: &str = r#"
CREATE OR REPLACE FUNCTION d2link.auth_tick(p_now timestamptz) RETURNS timestamptz
LANGUAGE sql AS $$
  UPDATE d2link.meta SET auth_watermark = GREATEST(auth_watermark, p_now)
  WHERE singleton RETURNING auth_watermark $$;

CREATE OR REPLACE FUNCTION d2link.release_fences(p_lease bigint, p_state text, p_hold_until timestamptz)
RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE released bigint;
BEGIN
  UPDATE d2link.fences
     SET epoch = nextval('d2link.epoch_seq'), holder_lease = NULL,
         last_lease = p_lease, last_end_state = p_state,
         hold_until = GREATEST(hold_until, p_hold_until)
   WHERE holder_lease = p_lease;
  GET DIAGNOSTICS released = ROW_COUNT;
  RETURN released;
END $$;
"#;

fn storage(error: postgres::Error) -> io::Error {
    match error.code() {
        Some(code) => io::Error::other(format!("PostgreSQL store error ({})", code.code())),
        None => io::Error::other("PostgreSQL store connection or protocol error"),
    }
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_owned())
}

/// Refuse a profile-less database that already carries `d2link`: its marker was lost.
pub(crate) fn refuse_orphan_schema(tx: &mut Transaction<'_>) -> io::Result<()> {
    let present: bool = tx
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'd2link')",
            &[],
        )
        .map_err(storage)?
        .get(0);
    if present {
        return Err(invalid(
            "schema d2link exists without a realm profile, refusing to adopt it",
        ));
    }
    Ok(())
}

/// Create or verify `d2link` v1.
pub(crate) fn migrate(tx: &mut Transaction<'_>, incarnation: Id16) -> io::Result<()> {
    let exists: bool = tx
        .query_one(
            "SELECT pg_catalog.to_regclass('d2link.meta') IS NOT NULL",
            &[],
        )
        .map_err(storage)?
        .get(0);
    if exists {
        let version: Option<i32> = tx
            .query_opt("SELECT version FROM d2link.meta WHERE singleton", &[])
            .map_err(storage)?
            .map(|row| row.get(0));
        if version.is_some_and(|v| v > VERSION) {
            return Err(invalid("d2link schema is newer than this gateway"));
        }
    }
    tx.batch_execute(&ddl()).map_err(storage)?;
    tx.execute(
        "INSERT INTO d2link.meta (singleton, version, incarnation, auth_watermark)
         VALUES (true, $1, $2, '-infinity') ON CONFLICT (singleton) DO NOTHING",
        &[&VERSION, &incarnation.as_slice()],
    )
    .map_err(storage)?;
    let version: i32 = tx
        .query_one("SELECT version FROM d2link.meta WHERE singleton", &[])
        .map_err(storage)?
        .get(0);
    if version != VERSION {
        return Err(invalid("unsupported d2link schema version"));
    }
    Ok(())
}
