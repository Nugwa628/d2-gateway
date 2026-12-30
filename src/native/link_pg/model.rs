//! Row and message types shared by the store seam and the transactions.

use std::{
    collections::BTreeSet,
    fmt, io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) type Bytes = Vec<u8>;
pub(crate) type Id16 = [u8; 16];

pub(crate) const ZERO_ID: Id16 = [0; 16];

/// Microseconds since the Unix epoch. `Ts::MIN` stands for `-infinity`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Ts(pub i64);

impl Ts {
    pub(crate) const MIN: Self = Self(i64::MIN);

    pub(crate) fn plus(self, delta: Duration) -> Self {
        Self(
            self.0
                .saturating_add(delta.as_micros().min(i64::MAX as u128) as i64),
        )
    }

    pub(crate) fn minus(self, delta: Duration) -> Self {
        Self(
            self.0
                .saturating_sub(delta.as_micros().min(i64::MAX as u128) as i64),
        )
    }

    pub(crate) fn millis(self, delta: i64) -> Self {
        Self(self.0.saturating_add(delta.saturating_mul(1000)))
    }

    pub(crate) fn from_system_time(time: SystemTime) -> Self {
        let micros = time
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_micros().min(i64::MAX as u128) as i64);
        Self(micros)
    }

    pub(crate) fn to_system_time(self) -> Option<SystemTime> {
        let micros = u64::try_from(self.0).ok()?;
        UNIX_EPOCH.checked_add(Duration::from_micros(micros))
    }

    pub(crate) fn unix_secs(self) -> Option<u64> {
        u64::try_from(self.0).ok().map(|us| us / 1_000_000)
    }
}

macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub(crate) enum $name { $($variant),+ }
        impl $name {
            pub(crate) fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
            pub(crate) fn parse(text: &str) -> Option<Self> {
                match text { $($text => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

text_enum!(LeaseState {
    Offered = "offered",
    Admitting = "admitting",
    Active = "active",
    PendingFinal = "pending_final",
    Held = "held",
    Released = "released",
    Expired = "expired",
    Revoked = "revoked",
});

impl LeaseState {
    /// The five states a unique index treats as holding the account and character.
    pub(crate) const LIVE_SQL: &'static str =
        "('offered','admitting','active','pending_final','held')";

    pub(crate) fn live_state(self) -> bool {
        matches!(
            self,
            Self::Offered | Self::Admitting | Self::Active | Self::PendingFinal | Self::Held
        )
    }
}

text_enum!(GameState {
    Reserved = "reserved",
    Open = "open",
    Closed = "closed",
    Aborted = "aborted",
    Retired = "retired",
});

text_enum!(BootState {
    Current = "current",
    Superseded = "superseded",
});

text_enum!(KeyState {
    Next = "next",
    Active = "active",
    Previous = "previous",
    Retired = "retired",
    Compromised = "compromised",
});

text_enum!(CertRole {
    Current = "current",
    Previous = "previous",
});

text_enum!(
    /// How a lease ended, as remembered on its fences.
    EndState {
        Released = "released",
        Expired = "expired",
        Revoked = "revoked",
    }
);

impl EndState {
    pub(crate) fn lease_state(self) -> LeaseState {
        match self {
            Self::Released => LeaseState::Released,
            Self::Expired => LeaseState::Expired,
            Self::Revoked => LeaseState::Revoked,
        }
    }

    /// Scopes freed by a timeout or revocation stay held back through the startup window.
    pub(crate) fn needs_hold(self) -> bool {
        self != Self::Released
    }
}

/// The three allocation sequences, each with a journaled `MAXVALUE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Seq {
    Epoch,
    Lease,
    Game,
}

impl Seq {
    pub(crate) const ALL: [Self; 3] = [Self::Epoch, Self::Lease, Self::Game];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Epoch => "epoch_seq",
            Self::Lease => "lease_seq",
            Self::Game => "game_seq",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|seq| seq.name() == name)
    }
}

/// First ceiling of every sequence, and the size of each extension block.
pub(crate) const CEILING_BLOCK: i64 = 1 << 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Meta {
    pub version: i32,
    pub incarnation: Id16,
    pub hub_boot_epoch: i64,
    pub auth_watermark: Ts,
    pub max_key_id: i16,
    pub journal_seq: i64,
    pub journal_head: Option<Bytes>,
    pub restore_generation: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Node {
    pub node_id: String,
    pub gsid: i32,
    pub tier: i16,
    pub max_seats: i32,
    pub lease_ttl_ms: i32,
    pub link_epoch: i64,
    pub boot_id: Option<Bytes>,
    pub hello_nonce: Option<Bytes>,
    pub hello_prev_gen: Option<i64>,
    pub last_takeover_at: Option<Ts>,
    pub enrolled_at: Ts,
    pub revoked_at: Option<Ts>,
    pub last_seen_at: Option<Ts>,
    pub region: String,
    pub label: String,
    pub host_name: String,
    pub owner_identity_hash: Option<[u8; 32]>,
}

impl Node {
    pub(crate) fn new(node_id: &str, gsid: i32, tier: i16, max_seats: i32, ttl_ms: i32) -> Self {
        Self {
            node_id: node_id.to_owned(),
            gsid,
            tier,
            max_seats,
            lease_ttl_ms: ttl_ms,
            link_epoch: 0,
            boot_id: None,
            hello_nonce: None,
            hello_prev_gen: None,
            last_takeover_at: None,
            enrolled_at: Ts::default(),
            revoked_at: None,
            last_seen_at: None,
            region: String::new(),
            label: String::new(),
            host_name: String::new(),
            owner_identity_hash: None,
        }
    }

    pub(crate) fn ttl(&self) -> Duration {
        Duration::from_millis(self.lease_ttl_ms as u64)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cert {
    pub fp: [u8; 32],
    pub node_id: String,
    pub role: CertRole,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Boot {
    pub node_id: String,
    pub boot_id: Bytes,
    pub state: BootState,
    pub hello_nonce: Bytes,
    pub hello_prev_gen: i64,
    pub last_presented_gen: i64,
    pub accepted_gen: i64,
    pub presented_resume_gen: i64,
    pub presented_incarnation: Bytes,
    pub created_incarnation: Bytes,
    pub changed_at: Ts,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Game {
    pub game_uid: i64,
    pub node_id: String,
    pub local_id: Option<i32>,
    pub opened_boot: Option<Bytes>,
    pub opened_gen: Option<i64>,
    pub reserved_until: Option<Ts>,
    pub name: String,
    pub password_digest: Option<Bytes>,
    pub difficulty: i16,
    pub game_flags: i32,
    pub creator_level: i16,
    pub level_difference: i16,
    pub max_players: i16,
    pub state: GameState,
    pub membership_gen: i64,
    pub committed_mgen: i64,
    pub last_group_seq: i64,
    pub last_group_id: Id16,
    pub opened_at: Ts,
    pub ended_at: Option<Ts>,
}

/// Lobby metadata a node reports for a game, and a reservation records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GameMeta {
    pub name: String,
    pub password_digest: Option<Bytes>,
    pub difficulty: i16,
    pub game_flags: i32,
    pub creator_level: i16,
    pub level_difference: i16,
    pub max_players: i16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Lease {
    pub lease_id: i64,
    pub account_key: String,
    pub character_key: String,
    // The cased name the realm keys use; `character_key` is its lowercase fold.
    pub character_name: String,
    pub stash_scope: String,
    pub requires_stash: bool,
    pub owner_node: String,
    pub lease_epoch: i64,
    pub link_epoch: i64,
    pub game_uid: i64,
    pub offer_conn: Option<i64>,
    pub ticket_nonce_hash: Bytes,
    pub identity_ref: Bytes,
    pub attempt_id: Option<Bytes>,
    pub taken_user_hash: Option<Bytes>,
    pub state: LeaseState,
    pub attached_mgen: Option<i64>,
    pub final_group_id: Option<Bytes>,
    pub last_save_seq: i64,
    pub taken_at: Option<Ts>,
    pub unlisted_beats: i16,
    pub expires_at: Ts,
    pub created_at: Ts,
    pub ended_at: Option<Ts>,
    pub end_reason: Option<i16>,
    /// A seat of a 1.14d client.
    pub classic: bool,
    /// The key that proves the seat; `None` for a realm proof.
    pub device_key: Option<Bytes>,
    /// When the hub first had to take the player out, and why (`SeatEnd.reason`). Set once.
    pub seat_end_at: Option<Ts>,
    pub seat_end_reason: Option<i16>,
}

impl Lease {
    /// The single authorizing predicate. Expiry is irreversible.
    pub(crate) fn live(&self, now: Ts) -> bool {
        self.state.live_state() && self.expires_at > now
    }

    pub(crate) fn char_scope(&self) -> String {
        char_scope(&self.character_key)
    }

    pub(crate) fn stash_scope_key(&self) -> String {
        stash_scope(&self.stash_scope)
    }
}

pub(crate) fn char_scope(character_key: &str) -> String {
    format!("char:{character_key}")
}

pub(crate) fn stash_scope(scope: &str) -> String {
    format!("stash:{scope}")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fence {
    pub scope: String,
    pub epoch: i64,
    pub holder_lease: Option<i64>,
    pub hold_until: Ts,
    pub last_lease: Option<i64>,
    pub last_end_state: Option<EndState>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Committed,
    Stale,
    Rejected,
}

impl Outcome {
    pub(crate) fn code(self) -> i16 {
        match self {
            Self::Committed => 0,
            Self::Stale => 2,
            Self::Rejected => 3,
        }
    }

    pub(crate) fn from_code(code: i16) -> Option<Self> {
        match code {
            0 => Some(Self::Committed),
            2 => Some(Self::Stale),
            3 => Some(Self::Rejected),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Group {
    pub group_id: Id16,
    pub node_id: String,
    pub game_uid: i64,
    pub group_seq: i64,
    pub payload_sha256: [u8; 32],
    pub outcome: Outcome,
    pub reject_reason: Option<i16>,
    pub committed_at: Ts,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Receipt {
    pub group_id: Id16,
    pub lease_id: i64,
    pub save_seq: i64,
    pub char_rev: i64,
    pub stash_rev: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TicketKey {
    pub key_id: i16,
    pub public_key: Bytes,
    pub state: KeyState,
    pub changed_at: Ts,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Binding {
    pub account_key: String,
    pub user_hash: [u8; 32],
    pub bound_at: Ts,
    pub bound_via: String,
}

impl Binding {
    /// Whether `device` was linked under this binding. One made after the link is another one, even to the same identity.
    pub(crate) fn covers(&self, device: &Device) -> bool {
        device.user_hash == Some(self.user_hash) && self.bound_at <= device.linked_at
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DevMenuAccount {
    pub account_key: String,
    pub note: Option<String>,
    pub granted_at: Ts,
    pub updated_at: Ts,
}

pub(crate) type DeviceKey = [u8; 32];
pub(crate) type DeviceRef = [u8; 8];

/// A single-use invite. The code itself is never stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Invite {
    pub invite_id: i64,
    pub code_hash: [u8; 32],
    pub issuer: String,
    pub note: Option<String>,
    /// A new device key for this invited account, instead of a new account.
    pub for_account: Option<String>,
    pub created_at: Ts,
    pub expires_at: Ts,
    pub redeemed_at: Option<Ts>,
    pub redeemed_by: Option<String>,
    pub revoked_at: Option<Ts>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InvitedAccount {
    pub account_key: String,
    /// Random, never used again, kept when the player gets a new device key.
    pub principal_id: Id16,
    pub invite_id: i64,
    pub created_at: Ts,
    pub closed_at: Option<Ts>,
    /// `SeatEnd.reason`: 2 invite revoked, 3 account closed.
    pub close_reason: Option<i16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Device {
    pub device_key: DeviceKey,
    pub device_ref: DeviceRef,
    pub account_key: String,
    /// The identity it was linked under; `None` for a device of an invited account.
    pub user_hash: Option<[u8; 32]>,
    pub label: String,
    pub linked_at: Ts,
    pub last_used_at: Ts,
    pub revoked_at: Option<Ts>,
}

/// The last good `0xE6` proof of an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OwnerProof {
    pub account_key: String,
    pub user_hash: [u8; 32],
    pub entitlements: u32,
    pub proved_at: Ts,
}

/// Whom a hosting command is about.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum HostTarget {
    Account(String),
    /// Whoever enrolled this community node.
    Node(String),
}

impl HostTarget {
    /// Its stored spelling. No account key has a colon, so an account named like a node is no node.
    pub(crate) fn key(&self) -> String {
        match self {
            Self::Account(name) => name.clone(),
            Self::Node(id) => format!("node:{id}"),
        }
    }

    pub(crate) fn parse(key: &str) -> Option<Self> {
        let ok = super::tx::lease::account_key_ok;
        match key.strip_prefix("node:") {
            Some(id) => ok(id).then(|| Self::Node(id.to_owned())),
            None => ok(key).then(|| Self::Account(key.to_owned())),
        }
    }
}

/// One `hosting revoke`. It bars the account it names, whoever that account is bound to, and the identities.
///
/// Every other account is barred only while it is bound to one of the identities, so nothing about it is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostingBlock {
    pub subject: HostTarget,
    /// Those bound to the named account, then or since, or that enrolled the named node.
    pub identities: BTreeSet<[u8; 32]>,
    pub note: Option<String>,
    pub revoked_at: Ts,
    pub updated_at: Ts,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuditEventRow {
    pub node_id: String,
    pub boot_id: Id16,
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub event_hash: [u8; 32],
    pub record_digest: [u8; 32],
    pub kind: u8,
    pub hub_unix_ms: u64,
    pub game_uid: u64,
    pub lease_id: u64,
    pub account_ref: Id16,
    pub character_name: String,
    pub item_fingerprint: u64,
    pub amount_delta: i64,
    pub detail: Bytes,
    pub recorded_at: Ts,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuditAlertRow {
    pub alert_id: i64,
    pub node_id: String,
    pub boot_id: Option<Id16>,
    pub game_uid: Option<u64>,
    pub account: Option<String>,
    pub character_name: Option<String>,
    pub alert_kind: String,
    pub severity: String,
    pub detail: String,
    pub created_at: Ts,
}

/// Matches the `dev_menu_accounts.note` CHECK plus the no-control-character rule.
pub(crate) fn dev_menu_note_ok(note: &str) -> bool {
    (1..=200).contains(&note.chars().count()) && !note.chars().any(char::is_control)
}

/// Why a link request is refused. The hub maps these to the wire tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Unknown node or fingerprint.
    Naut,
    /// Protocol violation, a foreign lease or game, or a stale incarnation.
    Lpro,
    /// The node's session was superseded.
    Lsup,
    /// The node was revoked.
    Lrev,
    /// A fresh boot arrived inside the takeover rate limit.
    Rate,
}

/// A failed transaction body. Everything except `Store` rolls the transaction back.
#[derive(Debug)]
pub(crate) enum TxError {
    Refuse(Refusal),
    SeqExhausted(Seq),
    Invalid(&'static str),
    /// PostgreSQL rejected a statement and rolled the transaction back: safe to retry.
    Busy(String),
    Store(io::Error),
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refuse(r) => write!(f, "link request refused ({r:?})"),
            Self::SeqExhausted(seq) => write!(f, "sequence {} reached its ceiling", seq.name()),
            Self::Invalid(why) => f.write_str(why),
            Self::Busy(code) => write!(f, "link store busy ({code})"),
            Self::Store(error) => write!(f, "link store failure: {error}"),
        }
    }
}

impl std::error::Error for TxError {}

impl From<io::Error> for TxError {
    fn from(error: io::Error) -> Self {
        Self::Store(error)
    }
}

pub(crate) type TxResult<T> = Result<T, TxError>;

pub(crate) fn refuse<T>(refusal: Refusal) -> TxResult<T> {
    Err(TxError::Refuse(refusal))
}
