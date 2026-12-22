//! Write-ahead, hash-chained authority journal with an off-box mirror.

use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use super::{
    clock::sync_parent,
    model::{Bytes, CEILING_BLOCK, HostTarget, Seq, Ts, dev_menu_note_ok},
    tx::lease::account_key_ok,
};
use crate::native::sha256::{Digest, sha256};

pub(crate) const GENESIS: Digest = [0; 32];

fn invalid(why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("authority journal: {why}"),
    )
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Option<Bytes> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn digest(text: &str) -> Option<Digest> {
    unhex(text)?.try_into().ok()
}

/// A comma-separated list of hex items; empty when there are none.
fn list<T: AsRef<[u8]>>(items: &[T]) -> String {
    items
        .iter()
        .map(|item| hex(item.as_ref()))
        .collect::<Vec<_>>()
        .join(",")
}

fn unlist<T>(text: &str, item: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    text.split(',').map(item).collect()
}

/// What a `community-enroll` entry carries where older ones have an expiry (Unix microseconds): a gateway
/// from before enrollments stopped expiring still replays it, as the end of the year 9999. It has to stay in the
/// range of `d2link.from_us`, which such a gateway passes it to.
pub(crate) const NO_EXPIRY_US: i64 = 253_402_300_799_000_000;

/// Every authority change the journal records. Each carries what a replay needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum JournalOp {
    NodeAdd {
        node_id: String,
        gsid: i32,
        tier: i16,
        max_seats: i32,
        lease_ttl_ms: i32,
        fp: [u8; 32],
        region: String,
        label: String,
    },
    CommunityEnroll {
        node_id: String,
        gsid: i32,
        max_seats: i32,
        lease_ttl_ms: i32,
        fp: [u8; 32],
        region: String,
        label: String,
        host_name: String,
        owner_identity_hash: [u8; 32],
    },
    NodeRekey {
        node_id: String,
        fp: [u8; 32],
    },
    NodeRekeyFinish {
        node_id: String,
    },
    NodeRevoke {
        node_id: String,
    },
    KeyStage {
        key_id: i16,
        public_key: Bytes,
    },
    KeyActivate {
        key_id: i16,
    },
    KeyRetire {
        key_id: i16,
    },
    KeyEmergency {
        key_id: i16,
    },
    AccountBind {
        account_key: String,
        user_hash: [u8; 32],
        via: String,
    },
    AccountUnbind {
        account_key: String,
    },
    /// `subject` and `identities` may not host any more, and `nodes` (theirs) are revoked with them.
    HostingRevoke {
        subject: HostTarget,
        identities: Vec<[u8; 32]>,
        nodes: Vec<String>,
        note: Option<String>,
    },
    /// The block on `subject` is lifted, if there is one, and the revocation of `nodes`.
    HostingRestore {
        subject: HostTarget,
        nodes: Vec<String>,
    },
    DevMenuGrant {
        account_key: String,
        note: Option<String>,
    },
    DevMenuRevoke {
        account_key: String,
    },
    Ceiling {
        seq: Seq,
        ceiling: i64,
    },
    BootAccept {
        node_id: String,
        boot_id: Bytes,
        superseded: Option<Bytes>,
        generation: i64,
    },
    Restore {
        generation: i64,
        ceilings: [(Seq, i64); 3],
    },
}

fn seq_code(seq: Seq) -> &'static str {
    seq.name()
}

impl JournalOp {
    pub(crate) fn encode(&self) -> String {
        let text = |s: &str| hex(s.as_bytes());
        match self {
            Self::NodeAdd {
                node_id,
                gsid,
                tier,
                max_seats,
                lease_ttl_ms,
                fp,
                region,
                label,
            } => {
                if region.is_empty() && label.is_empty() {
                    format!(
                        "node-add;{};{gsid};{tier};{max_seats};{lease_ttl_ms};{}",
                        text(node_id),
                        hex(fp)
                    )
                } else {
                    format!(
                        "node-add;{};{gsid};{tier};{max_seats};{lease_ttl_ms};{};{};{}",
                        text(node_id),
                        hex(fp),
                        text(region),
                        text(label)
                    )
                }
            }
            Self::CommunityEnroll {
                node_id,
                gsid,
                max_seats,
                lease_ttl_ms,
                fp,
                region,
                label,
                host_name,
                owner_identity_hash,
            } => format!(
                "community-enroll;{};{gsid};{max_seats};{lease_ttl_ms};{};{};{};{};{};{}",
                text(node_id),
                hex(fp),
                text(region),
                text(label),
                text(host_name),
                hex(owner_identity_hash),
                NO_EXPIRY_US
            ),
            Self::NodeRekey { node_id, fp } => {
                format!("node-rekey;{};{}", text(node_id), hex(fp))
            }
            Self::NodeRekeyFinish { node_id } => format!("node-rekey-finish;{}", text(node_id)),
            Self::NodeRevoke { node_id } => format!("node-revoke;{}", text(node_id)),
            Self::KeyStage { key_id, public_key } => {
                format!("key-stage;{key_id};{}", hex(public_key))
            }
            Self::KeyActivate { key_id } => format!("key-activate;{key_id}"),
            Self::KeyRetire { key_id } => format!("key-retire;{key_id}"),
            Self::KeyEmergency { key_id } => format!("key-emergency;{key_id}"),
            Self::AccountBind {
                account_key,
                user_hash,
                via,
            } => format!(
                "bind;{};{};{}",
                text(account_key),
                hex(user_hash),
                text(via)
            ),
            Self::AccountUnbind { account_key } => format!("unbind;{}", text(account_key)),
            Self::HostingRevoke {
                subject,
                identities,
                nodes,
                note,
            } => format!(
                "hosting-revoke;{};{};{};{}",
                text(&subject.key()),
                list(identities),
                list(nodes),
                note.as_deref().map_or_else(|| "-".to_owned(), text)
            ),
            Self::HostingRestore { subject, nodes } => {
                format!("hosting-restore;{};{}", text(&subject.key()), list(nodes))
            }
            Self::DevMenuGrant { account_key, note } => format!(
                "dev-menu-grant;{};{}",
                text(account_key),
                note.as_deref().map_or_else(|| "-".to_owned(), text)
            ),
            Self::DevMenuRevoke { account_key } => {
                format!("dev-menu-revoke;{}", text(account_key))
            }
            Self::Ceiling { seq, ceiling } => format!("ceiling;{};{ceiling}", seq_code(*seq)),
            Self::BootAccept {
                node_id,
                boot_id,
                superseded,
                generation,
            } => format!(
                "boot;{};{};{};{generation}",
                text(node_id),
                hex(boot_id),
                superseded.as_deref().map_or_else(|| "-".to_owned(), hex)
            ),
            Self::Restore {
                generation,
                ceilings,
            } => format!(
                "restore;{generation};{}",
                ceilings
                    .iter()
                    .map(|(seq, c)| format!("{}={c}", seq_code(*seq)))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        }
    }

    pub(crate) fn decode(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.split(';').collect();
        let string = |s: &str| String::from_utf8(unhex(s)?).ok();
        let num = |s: &str| s.parse::<i64>().ok();
        let strings = |s: &str| unlist(s, |item| string(item).filter(|a| account_key_ok(a)));
        Some(match parts.as_slice() {
            ["node-add", id, gsid, tier, seats, ttl, fp] => Self::NodeAdd {
                node_id: string(id)?,
                gsid: num(gsid)?.try_into().ok()?,
                tier: num(tier)?.try_into().ok()?,
                max_seats: num(seats)?.try_into().ok()?,
                lease_ttl_ms: num(ttl)?.try_into().ok()?,
                fp: unhex(fp)?.try_into().ok()?,
                region: String::new(),
                label: String::new(),
            },
            ["node-add", id, gsid, tier, seats, ttl, fp, region, label] => Self::NodeAdd {
                node_id: string(id)?,
                gsid: num(gsid)?.try_into().ok()?,
                tier: num(tier)?.try_into().ok()?,
                max_seats: num(seats)?.try_into().ok()?,
                lease_ttl_ms: num(ttl)?.try_into().ok()?,
                fp: unhex(fp)?.try_into().ok()?,
                region: string(region)?,
                label: string(label)?,
            },
            [
                "community-enroll",
                id,
                gsid,
                seats,
                ttl,
                fp,
                region,
                label,
                host_name,
                owner_hash,
                expires_us,
            ] => {
                // Older entries carry a real expiry here. Enrollments no longer expire, so it is only checked.
                num(expires_us)?;
                Self::CommunityEnroll {
                    node_id: string(id)?,
                    gsid: num(gsid)?.try_into().ok()?,
                    max_seats: num(seats)?.try_into().ok()?,
                    lease_ttl_ms: num(ttl)?.try_into().ok()?,
                    fp: unhex(fp)?.try_into().ok()?,
                    region: string(region)?,
                    label: string(label)?,
                    host_name: string(host_name)?,
                    owner_identity_hash: unhex(owner_hash)?.try_into().ok()?,
                }
            }
            ["node-rekey", id, fp] => Self::NodeRekey {
                node_id: string(id)?,
                fp: unhex(fp)?.try_into().ok()?,
            },
            ["node-rekey-finish", id] => Self::NodeRekeyFinish {
                node_id: string(id)?,
            },
            ["node-revoke", id] => Self::NodeRevoke {
                node_id: string(id)?,
            },
            ["key-stage", id, key] => Self::KeyStage {
                key_id: num(id)?.try_into().ok()?,
                public_key: unhex(key)?,
            },
            ["key-activate", id] => Self::KeyActivate {
                key_id: num(id)?.try_into().ok()?,
            },
            ["key-retire", id] => Self::KeyRetire {
                key_id: num(id)?.try_into().ok()?,
            },
            ["key-emergency", id] => Self::KeyEmergency {
                key_id: num(id)?.try_into().ok()?,
            },
            ["bind", account, hash, via] => Self::AccountBind {
                account_key: string(account)?,
                user_hash: unhex(hash)?.try_into().ok()?,
                via: string(via)?,
            },
            ["unbind", account] => Self::AccountUnbind {
                account_key: string(account)?,
            },
            ["hosting-revoke", subject, identities, nodes, note] => Self::HostingRevoke {
                subject: HostTarget::parse(&string(subject)?)?,
                identities: unlist(identities, digest)?,
                nodes: strings(nodes)?,
                note: match *note {
                    "-" => None,
                    note => Some(string(note).filter(|n| dev_menu_note_ok(n))?),
                },
            },
            ["hosting-restore", subject, nodes] => Self::HostingRestore {
                subject: HostTarget::parse(&string(subject)?)?,
                nodes: strings(nodes)?,
            },
            ["dev-menu-grant", account, note] => Self::DevMenuGrant {
                account_key: string(account).filter(|a| account_key_ok(a))?,
                note: match *note {
                    "-" => None,
                    note => Some(string(note).filter(|n| dev_menu_note_ok(n))?),
                },
            },
            ["dev-menu-revoke", account] => Self::DevMenuRevoke {
                account_key: string(account).filter(|a| account_key_ok(a))?,
            },
            ["ceiling", seq, ceiling] => Self::Ceiling {
                seq: Seq::parse(seq)?,
                ceiling: num(ceiling)?,
            },
            ["boot", node, boot, superseded, generation] => Self::BootAccept {
                node_id: string(node)?,
                boot_id: unhex(boot)?,
                superseded: (*superseded != "-").then(|| unhex(superseded)).flatten(),
                generation: num(generation)?,
            },
            ["restore", generation, ceilings] => {
                let mut out = [(Seq::Epoch, 0); 3];
                let mut found = BTreeSet::new();
                for (slot, item) in out.iter_mut().zip(ceilings.split(',')) {
                    let (name, value) = item.split_once('=')?;
                    let seq = Seq::parse(name)?;
                    found.insert(seq);
                    *slot = (seq, num(value)?);
                }
                (found.len() == 3 && ceilings.split(',').count() == 3).then_some(())?;
                Self::Restore {
                    generation: num(generation)?,
                    ceilings: out,
                }
            }
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Intent,
    Commit,
    Abort,
}

impl Kind {
    fn tag(self) -> char {
        match self {
            Self::Intent => 'I',
            Self::Commit => 'C',
            Self::Abort => 'A',
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub kind: Kind,
    pub seq: i64,
    pub prev: Digest,
    pub time: Ts,
    /// Intent: `intent_id|op`. Marker: hash of the intent it resolves.
    pub body: String,
    pub hash: Digest,
    pub line: String,
}

impl Entry {
    fn build(kind: Kind, seq: i64, prev: Digest, time: Ts, body: String) -> Self {
        let line = format!("{}|{seq}|{}|{}|{body}", kind.tag(), hex(&prev), time.0);
        Self {
            kind,
            seq,
            prev,
            time,
            body,
            hash: sha256(line.as_bytes()),
            line,
        }
    }

    fn parse(line: &str) -> io::Result<Self> {
        let mut parts = line.splitn(5, '|');
        let (Some(kind), Some(seq), Some(prev), Some(time), Some(body)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(invalid("malformed entry"));
        };
        let kind = match kind {
            "I" => Kind::Intent,
            "C" => Kind::Commit,
            "A" => Kind::Abort,
            _ => return Err(invalid("unknown entry kind")),
        };
        let entry = Self {
            kind,
            seq: seq.parse().map_err(|_| invalid("bad sequence number"))?,
            prev: digest(prev).ok_or_else(|| invalid("bad previous hash"))?,
            time: Ts(time.parse().map_err(|_| invalid("bad time"))?),
            body: body.to_owned(),
            hash: sha256(line.as_bytes()),
            line: line.to_owned(),
        };
        // Reject any line that does not re-encode to itself.
        if Self::build(
            entry.kind,
            entry.seq,
            entry.prev,
            entry.time,
            entry.body.clone(),
        )
        .line
            != line
        {
            return Err(invalid("noncanonical entry"));
        }
        Ok(entry)
    }

    fn op(&self) -> io::Result<JournalOp> {
        let (_, op) = self
            .body
            .split_once('|')
            .ok_or_else(|| invalid("intent without operation"))?;
        JournalOp::decode(op).ok_or_else(|| invalid("undecodable operation"))
    }
}

/// How the last intent was resolved, if it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    Committed,
    Aborted,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Chain {
    pub entries: Vec<Entry>,
    pub last_hash: Digest,
    pub last_intent: i64,
    pub unresolved: Option<usize>,
}

impl Chain {
    /// Verify hashes, sequence continuity and the one-unresolved-intent rule.
    pub(crate) fn verify(lines: &[String]) -> io::Result<Self> {
        let mut chain = Self::default();
        for line in lines {
            let entry = Entry::parse(line)?;
            if entry.prev != chain.last_hash {
                return Err(invalid("broken hash chain"));
            }
            match entry.kind {
                Kind::Intent => {
                    if chain.unresolved.is_some() || entry.seq != chain.last_intent + 1 {
                        return Err(invalid("intent out of order"));
                    }
                    entry.op()?;
                    chain.last_intent = entry.seq;
                    chain.unresolved = Some(chain.entries.len());
                }
                Kind::Commit | Kind::Abort => {
                    let Some(at) = chain.unresolved.take() else {
                        return Err(invalid("marker without intent"));
                    };
                    let intent = &chain.entries[at];
                    if entry.seq != intent.seq || entry.body != hex(&intent.hash) {
                        return Err(invalid("marker does not match its intent"));
                    }
                }
            }
            chain.last_hash = entry.hash;
            chain.entries.push(entry);
        }
        Ok(chain)
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.line.clone()).collect()
    }

    fn resolution_of(&self, intent_index: usize) -> Option<Resolution> {
        let intent = &self.entries[intent_index];
        self.entries[intent_index + 1..]
            .iter()
            .find(|e| e.seq == intent.seq && e.kind != Kind::Intent)
            .map(|e| match e.kind {
                Kind::Commit => Resolution::Committed,
                _ => Resolution::Aborted,
            })
    }

    fn intents(&self) -> impl DoubleEndedIterator<Item = (usize, &Entry)> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.kind == Kind::Intent)
    }

    /// Highest committed intent: the value `meta.journal_seq` must equal.
    pub(crate) fn last_committed(&self) -> Option<&Entry> {
        self.intents()
            .rev()
            .find(|(i, _)| self.resolution_of(*i) == Some(Resolution::Committed))
            .map(|(_, e)| e)
    }

    /// Is the intent at `seq` the backup's head, and did it commit (the database holding it proves a pending one)?
    fn holds_backup_head(&self, seq: i64, head: Option<&[u8]>) -> bool {
        if seq == 0 {
            return head.is_none();
        }
        self.intents().any(|(i, entry)| {
            entry.seq == seq
                && head == Some(entry.hash.as_slice())
                && (self.unresolved == Some(i)
                    || self.resolution_of(i) == Some(Resolution::Committed))
        })
    }

    /// The conservative maximum: aborted intents count, as `setval` is not transactional.
    pub(crate) fn max_ceiling(&self, seq: Seq) -> Option<i64> {
        self.intents()
            .filter_map(|(_, e)| match e.op().ok()? {
                JournalOp::Ceiling { seq: s, ceiling } if s == seq => Some(ceiling),
                JournalOp::Restore { ceilings, .. } => {
                    ceilings.iter().find(|(s, _)| *s == seq).map(|(_, c)| *c)
                }
                _ => None,
            })
            .max()
    }

    pub(crate) fn max_restore_generation(&self) -> Option<i64> {
        self.intents()
            .filter_map(|(_, e)| match e.op().ok()? {
                JournalOp::Restore { generation, .. } => Some(generation),
                _ => None,
            })
            .max()
    }

    /// Committed operations after `seq`, in order, for replay on a restored database.
    pub(crate) fn committed_after(&self, seq: i64) -> Vec<(i64, JournalOp)> {
        self.intents()
            .filter(|(i, e)| e.seq > seq && self.resolution_of(*i) == Some(Resolution::Committed))
            .filter_map(|(_, e)| Some((e.seq, e.op().ok()?)))
            .collect()
    }

    /// Every boot the journal ever accepted or superseded, committed or not.
    pub(crate) fn boots_seen(&self) -> Vec<(String, Bytes)> {
        let mut seen = Vec::new();
        for (_, e) in self.intents() {
            if let Ok(JournalOp::BootAccept {
                node_id,
                boot_id,
                superseded,
                ..
            }) = e.op()
            {
                if let Some(old) = superseded {
                    seen.push((node_id.clone(), old));
                }
                seen.push((node_id, boot_id));
            }
        }
        seen
    }
}

/// An off-box copy of the journal. `append` must be durable before it returns.
pub(crate) trait Mirror: Send {
    fn lines(&mut self) -> io::Result<Vec<String>>;
    fn append(&mut self, line: &str) -> io::Result<()>;
}

/// A mirror on another filesystem: an NFS mount, a synced folder, a second disk.
pub(crate) struct FsMirror {
    path: PathBuf,
}

impl FsMirror {
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

fn read_lines(path: &Path) -> io::Result<Vec<String>> {
    match fs::read_to_string(path) {
        Ok(text) => {
            if !text.is_empty() && !text.ends_with('\n') {
                return Err(invalid("torn final line"));
            }
            Ok(text.lines().map(str::to_owned).collect())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

fn append_line(file: &mut File, line: &str) -> io::Result<()> {
    file.write_all(format!("{line}\n").as_bytes())?;
    file.sync_all()
}

impl Mirror for FsMirror {
    fn lines(&mut self) -> io::Result<Vec<String>> {
        read_lines(&self.path)
    }

    fn append(&mut self, line: &str) -> io::Result<()> {
        let created = !self.path.exists();
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        append_line(&mut file, line)?;
        if created {
            sync_parent(&self.path)?;
        }
        Ok(())
    }
}

/// Test mirror with failure injection. Clones share the same lines.
#[derive(Clone, Default)]
pub(crate) struct MemMirror {
    lines: Arc<Mutex<Vec<String>>>,
    fail: Arc<Mutex<bool>>,
}

impl MemMirror {
    pub(crate) fn contents(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    pub(crate) fn set_fail(&self, fail: bool) {
        *self.fail.lock().unwrap() = fail;
    }

    pub(crate) fn truncate(&self, len: usize) {
        self.lines.lock().unwrap().truncate(len);
    }

    pub(crate) fn replace(&self, lines: Vec<String>) {
        *self.lines.lock().unwrap() = lines;
    }
}

impl Mirror for MemMirror {
    fn lines(&mut self) -> io::Result<Vec<String>> {
        Ok(self.contents())
    }

    fn append(&mut self, line: &str) -> io::Result<()> {
        if *self.fail.lock().unwrap() {
            return Err(io::Error::other("mirror unavailable"));
        }
        self.lines.lock().unwrap().push(line.to_owned());
        Ok(())
    }
}

/// Which side may be ahead when the local journal and its mirror differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MirrorPolicy {
    /// Normal start: a mirror behind by the last operation's entries is caught up.
    CatchUp,
    /// Restore: local and mirror tails must be identical.
    Exact,
}

/// Entries one operation can leave unmirrored: its intent and its marker.
const MAX_UNMIRRORED: usize = 2;

pub(crate) fn mirror_gap(
    local: &[String],
    mirror: &[String],
    policy: MirrorPolicy,
) -> io::Result<usize> {
    if mirror.len() > local.len() || local[..mirror.len()] != *mirror {
        return Err(invalid(
            "mirror diverges from or is ahead of the local journal",
        ));
    }
    let gap = local.len() - mirror.len();
    match policy {
        MirrorPolicy::Exact if gap != 0 => Err(invalid("mirror is missing the journal tail")),
        MirrorPolicy::CatchUp if gap > MAX_UNMIRRORED => {
            Err(invalid("mirror is missing more than the last operation"))
        }
        _ => Ok(gap),
    }
}

/// A claimed intent. It must be passed to `commit` or `abort` exactly once.
#[derive(Debug)]
#[must_use]
pub(crate) struct Intent {
    pub seq: i64,
    pub hash: Digest,
    index: usize,
}

pub(crate) struct Journal {
    path: PathBuf,
    file: File,
    mirror: Box<dyn Mirror>,
    chain: Chain,
    // Entries from this index on are not mirrored yet.
    mirrored: usize,
    open_key: PathBuf,
}

fn open_paths() -> &'static Mutex<BTreeSet<PathBuf>> {
    static OPEN: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();
    OPEN.get_or_init(Mutex::default)
}

impl Drop for Journal {
    fn drop(&mut self) {
        open_paths().lock().unwrap().remove(&self.open_key);
    }
}

/// What startup recovery did to the in-flight intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Recovered {
    pub seq: i64,
    pub resolution: Resolution,
}

impl Journal {
    /// Open and verify the local journal.
    pub(crate) fn open(path: &Path, mut mirror: Box<dyn Mirror>) -> io::Result<Self> {
        let open_key = path.canonicalize().or_else(|_| {
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()
                .map(|dir| dir.join(path.file_name().unwrap_or_default()))
        })?;
        if !open_paths().lock().unwrap().insert(open_key.clone()) {
            return Err(io::Error::other("authority journal already open"));
        }
        let built = (|| {
            let chain = Chain::verify(&read_lines(path)?)?;
            let created = !path.exists();
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            if created {
                sync_parent(path)?;
            }
            // The mirror must be a prefix of what is local, never ahead or divergent.
            let mirrored = mirror.lines()?.len();
            Ok((chain, file, mirrored))
        })();
        match built {
            Ok((chain, file, mirrored)) => Ok(Self {
                path: path.to_owned(),
                file,
                mirror,
                chain,
                mirrored,
                open_key,
            }),
            Err(error) => {
                open_paths().lock().unwrap().remove(&open_key);
                Err(error)
            }
        }
    }

    pub(crate) fn chain(&self) -> &Chain {
        &self.chain
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Check the mirror against the local chain and bring a lagging mirror level.
    pub(crate) fn sync_mirror(&mut self, policy: MirrorPolicy) -> io::Result<()> {
        let local = self.chain.lines();
        let remote = self.mirror.lines()?;
        let gap = mirror_gap(&local, &remote, policy)?;
        for line in &local[local.len() - gap..] {
            self.mirror.append(line)?;
        }
        self.mirrored = local.len();
        Ok(())
    }

    /// Resolve an intent left in flight by a crash against what the database says.
    pub(crate) fn recover(&mut self, meta_seq: i64, time: Ts) -> io::Result<Option<Recovered>> {
        let Some(at) = self.chain.unresolved else {
            return Ok(None);
        };
        let seq = self.chain.entries[at].seq;
        let intent = Intent {
            seq,
            hash: self.chain.entries[at].hash,
            index: at,
        };
        let resolution = if meta_seq >= seq {
            self.commit_raw(intent, time)?;
            Resolution::Committed
        } else {
            self.abort_raw(intent, time)?;
            Resolution::Aborted
        };
        Ok(Some(Recovered { seq, resolution }))
    }

    /// The database must sit exactly at the last committed intent.
    pub(crate) fn check_database(&self, meta_seq: i64, meta_head: Option<&[u8]>) -> io::Result<()> {
        let committed = self.chain.last_committed();
        let (seq, head) = committed.map_or((0, None), |e| (e.seq, Some(e.hash.as_slice())));
        if meta_seq > seq {
            return Err(invalid("journal is behind the database"));
        }
        if meta_seq < seq {
            return Err(invalid(
                "database is behind the journal, run restore recovery with a newer generation",
            ));
        }
        if meta_head != head {
            return Err(invalid("database journal head does not match the journal"));
        }
        Ok(())
    }

    /// A restore needs the backup's own journal: identical off-box, holding its head, nothing unresolved past it.
    pub(crate) fn check_restore(
        &mut self,
        meta_seq: i64,
        meta_head: Option<&[u8]>,
    ) -> io::Result<()> {
        let remote = Chain::verify(&self.mirror.lines()?)?;
        if remote.entries.len() != self.chain.entries.len()
            || remote.last_hash != self.chain.last_hash
        {
            return Err(invalid("mirror tail differs from the local journal"));
        }
        if self.chain.last_intent < meta_seq {
            return Err(invalid("journal is shorter than the backup's position"));
        }
        if let Some(at) = self.chain.unresolved
            && self.chain.entries[at].seq > meta_seq
        {
            return Err(invalid(
                "unresolved intent after the backup: the backup cannot say whether it applied",
            ));
        }
        for chain in [&self.chain, &remote] {
            if !chain.holds_backup_head(meta_seq, meta_head) {
                return Err(invalid("journal does not contain the backup's head entry"));
            }
        }
        Ok(())
    }

    fn append(&mut self, kind: Kind, seq: i64, time: Ts, body: String) -> io::Result<usize> {
        let entry = Entry::build(kind, seq, self.chain.last_hash, time, body);
        append_line(&mut self.file, &entry.line)?;
        self.chain.last_hash = entry.hash;
        self.chain.entries.push(entry);
        Ok(self.chain.entries.len() - 1)
    }

    /// Append the intent and fsync it.
    pub(crate) fn begin(&mut self, op: &JournalOp, time: Ts, id: Id) -> io::Result<Intent> {
        if self.chain.unresolved.is_some() {
            return Err(io::Error::other("unresolved authority journal intent"));
        }
        if self.mirrored != self.chain.entries.len() {
            self.sync_mirror(MirrorPolicy::CatchUp)?;
        }
        let seq = self.chain.last_intent + 1;
        let index = self.append(
            Kind::Intent,
            seq,
            time,
            format!("{}|{}", hex(&id), op.encode()),
        )?;
        self.chain.last_intent = seq;
        self.chain.unresolved = Some(index);
        Ok(Intent {
            seq,
            hash: self.chain.entries[index].hash,
            index,
        })
    }

    fn resolve(&mut self, intent: Intent, kind: Kind, time: Ts) -> io::Result<()> {
        if self.chain.unresolved != Some(intent.index) {
            return Err(io::Error::other(
                "authority journal intent already resolved",
            ));
        }
        self.append(kind, intent.seq, time, hex(&intent.hash))?;
        self.chain.unresolved = None;
        Ok(())
    }

    fn commit_raw(&mut self, intent: Intent, time: Ts) -> io::Result<()> {
        self.resolve(intent, Kind::Commit, time)
    }

    fn abort_raw(&mut self, intent: Intent, time: Ts) -> io::Result<()> {
        self.resolve(intent, Kind::Abort, time)
    }

    fn mirror_tail(&mut self) -> io::Result<()> {
        while self.mirrored < self.chain.entries.len() {
            self.mirror
                .append(&self.chain.entries[self.mirrored].line)?;
            self.mirrored += 1;
        }
        Ok(())
    }

    /// Commit marker, then mirror. The caller acknowledges only after this returns.
    pub(crate) fn commit(&mut self, intent: Intent, time: Ts) -> io::Result<()> {
        self.commit_raw(intent, time)?;
        self.mirror_tail()
    }

    pub(crate) fn abort(&mut self, intent: Intent, time: Ts) -> io::Result<()> {
        self.abort_raw(intent, time)?;
        self.mirror_tail()
    }

    /// Publish entries a recovery appended.
    pub(crate) fn finish_recovery(&mut self) -> io::Result<()> {
        self.mirror_tail()
    }
}

pub(crate) type Id = [u8; 16];

pub(crate) fn ceiling_after(current: i64) -> i64 {
    current.saturating_add(CEILING_BLOCK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bind(n: u8) -> JournalOp {
        JournalOp::AccountBind {
            account_key: format!("acct{n}"),
            user_hash: [n; 32],
            via: "gateway_login".into(),
        }
    }

    fn open(dir: &Path, mirror: &MemMirror) -> Journal {
        Journal::open(&dir.join("journal.log"), Box::new(mirror.clone())).unwrap()
    }

    fn run(journal: &mut Journal, op: &JournalOp, commit: bool) -> i64 {
        let intent = journal.begin(op, Ts(1), [7; 16]).unwrap();
        let seq = intent.seq;
        if commit {
            journal.commit(intent, Ts(2)).unwrap();
        } else {
            journal.abort(intent, Ts(2)).unwrap();
        }
        seq
    }

    // Entries are hex all the way down: flip one nibble.
    fn tamper(line: &str) -> String {
        let mut line = line.to_owned();
        let last = line.pop().unwrap();
        line.push(if last == '0' { '1' } else { '0' });
        line
    }

    /// A `community-enroll` entry exactly as gateways wrote it while enrollments expired.
    #[test]
    fn an_enrollment_entry_with_an_expiry_still_decodes() {
        let entry = |expiry: &str| {
            format!(
                "community-enroll;{};1000;16;30000;{};{};{};{};{};{expiry}",
                hex(b"c-01020304"),
                "07".repeat(32),
                hex(b"us-east"),
                hex(b"East"),
                hex(b"host-a"),
                "ab".repeat(32),
            )
        };
        let old = JournalOp::decode(&entry("1700086400000000")).unwrap();
        // What this gateway writes stays readable for the old one, whose parser wants a number there.
        assert_eq!(old.encode(), entry("253402300799000000"));
        assert_eq!(JournalOp::decode(&old.encode()), Some(old));
        assert_eq!(JournalOp::decode(&entry("never")), None);
    }

    #[test]
    fn hosting_entries_with_bad_names_are_refused() {
        let bad = hex(b"Al Ice");
        for text in [
            format!("hosting-revoke;{bad};;;-"),
            format!("hosting-revoke;{};;;-", hex(b"node:")),
            format!("hosting-revoke;{};;;-", hex(b"nodes:c-1")),
            format!("hosting-revoke;{};;{bad};-", hex(b"alice")),
            format!("hosting-revoke;{};abcd;;-", hex(b"alice")),
            format!("hosting-restore;{bad};"),
            "hosting-restore;;".to_owned(),
        ] {
            assert_eq!(JournalOp::decode(&text), None, "{text}");
        }
    }

    #[test]
    fn every_operation_round_trips() {
        let ops = [
            JournalOp::NodeAdd {
                node_id: "fi-1".into(),
                gsid: 4,
                tier: 1,
                max_seats: 64,
                lease_ttl_ms: 30_000,
                fp: [9; 32],
                region: String::new(),
                label: String::new(),
            },
            JournalOp::NodeAdd {
                node_id: "fi-2".into(),
                gsid: 5,
                tier: 1,
                max_seats: 64,
                lease_ttl_ms: 30_000,
                fp: [8; 32],
                region: "eu-north".into(),
                label: "Helsinki 2".into(),
            },
            JournalOp::CommunityEnroll {
                node_id: "c-01020304".into(),
                gsid: 1000,
                max_seats: 16,
                lease_ttl_ms: 30_000,
                fp: [7; 32],
                region: "us-east".into(),
                label: "Community East".into(),
                host_name: "host-a".into(),
                owner_identity_hash: [0xAB; 32],
            },
            JournalOp::HostingRevoke {
                subject: HostTarget::Account("alice".into()),
                identities: vec![[0xAB; 32], [0xCD; 32]],
                nodes: vec!["c-01020304".into()],
                note: Some("cheating; twice".into()),
            },
            JournalOp::HostingRevoke {
                subject: HostTarget::Node("c-01020304".into()),
                identities: Vec::new(),
                nodes: Vec::new(),
                note: None,
            },
            JournalOp::HostingRestore {
                subject: HostTarget::Account("alice".into()),
                nodes: vec!["c-01020304".into()],
            },
            JournalOp::HostingRestore {
                subject: HostTarget::Node("c-01020304".into()),
                nodes: Vec::new(),
            },
            JournalOp::NodeRekey {
                node_id: "fi-1".into(),
                fp: [1; 32],
            },
            JournalOp::NodeRekeyFinish {
                node_id: "fi-1".into(),
            },
            JournalOp::NodeRevoke {
                node_id: "fi-1".into(),
            },
            JournalOp::KeyStage {
                key_id: 3,
                public_key: vec![1, 2, 3],
            },
            JournalOp::KeyActivate { key_id: 3 },
            JournalOp::KeyRetire { key_id: 2 },
            JournalOp::KeyEmergency { key_id: 3 },
            bind(1),
            JournalOp::AccountUnbind {
                account_key: "x".into(),
            },
            JournalOp::DevMenuGrant {
                account_key: "devone".into(),
                note: None,
            },
            JournalOp::DevMenuGrant {
                account_key: "devone".into(),
                note: Some("ops; qa;team".into()),
            },
            JournalOp::DevMenuRevoke {
                account_key: "devone".into(),
            },
            JournalOp::Ceiling {
                seq: Seq::Game,
                ceiling: 1 << 33,
            },
            JournalOp::BootAccept {
                node_id: "a".into(),
                boot_id: vec![5; 16],
                superseded: Some(vec![6; 16]),
                generation: 12,
            },
            JournalOp::BootAccept {
                node_id: "a".into(),
                boot_id: vec![5; 16],
                superseded: None,
                generation: 1,
            },
            JournalOp::Restore {
                generation: 4,
                ceilings: [(Seq::Epoch, 5), (Seq::Lease, 6), (Seq::Game, 7)],
            },
        ];
        for op in ops {
            assert_eq!(JournalOp::decode(&op.encode()), Some(op));
        }
        assert_eq!(JournalOp::decode("bogus;1"), None);
        assert_eq!(JournalOp::decode("dev-menu-grant;646576;"), None);
        assert_eq!(JournalOp::decode("dev-menu-grant;4465;-"), None);
        assert_eq!(JournalOp::decode("ceiling;nope_seq;1"), None);
    }

    #[test]
    fn protocol_keeps_one_unresolved_intent_and_no_gaps() {
        let dir = tempfile::tempdir().unwrap();
        let mirror = MemMirror::default();
        let mut journal = open(dir.path(), &mirror);
        let first = journal.begin(&bind(1), Ts(1), [1; 16]).unwrap();
        assert!(journal.begin(&bind(2), Ts(1), [2; 16]).is_err());
        journal.abort(first, Ts(2)).unwrap();
        assert_eq!(run(&mut journal, &bind(2), true), 2);
        assert_eq!(run(&mut journal, &bind(3), true), 3);
        // The mirror carries every entry in order and the chain verifies from it.
        let chain = Chain::verify(&mirror.contents()).unwrap();
        assert_eq!(chain.entries.len(), 6);
        assert_eq!(chain.last_committed().unwrap().seq, 3);
        assert!(chain.unresolved.is_none());
    }

    #[test]
    fn tampering_reordering_and_gaps_break_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let mirror = MemMirror::default();
        let mut journal = open(dir.path(), &mirror);
        for n in 1..=3 {
            run(&mut journal, &bind(n), true);
        }
        let lines = mirror.contents();
        assert!(Chain::verify(&lines).is_ok());
        let mut edited = lines.clone();
        edited[2] = tamper(&edited[2]);
        assert!(Chain::verify(&edited).is_err());
        let mut dropped = lines.clone();
        dropped.remove(2);
        dropped.remove(2);
        assert!(Chain::verify(&dropped).is_err());
        let mut swapped = lines.clone();
        swapped.swap(2, 4);
        assert!(Chain::verify(&swapped).is_err());
        let mut doubled = lines.clone();
        doubled.push(lines[0].clone());
        assert!(Chain::verify(&doubled).is_err());
        // A skipped sequence number with a valid hash is still refused.
        let intent = Entry::build(
            Kind::Intent,
            9,
            Chain::verify(&lines).unwrap().last_hash,
            Ts(1),
            format!("00|{}", bind(1).encode()),
        );
        let mut gap = lines;
        gap.push(intent.line);
        assert!(Chain::verify(&gap).is_err());
    }

    #[test]
    fn crash_recovery_commits_or_aborts_the_in_flight_intent() {
        for (meta_seq, expected) in [(1, Resolution::Committed), (0, Resolution::Aborted)] {
            let dir = tempfile::tempdir().unwrap();
            let mirror = MemMirror::default();
            let mut journal = open(dir.path(), &mirror);
            let intent = journal.begin(&bind(1), Ts(1), [1; 16]).unwrap();
            drop(intent);
            drop(journal);
            let mut journal = open(dir.path(), &mirror);
            assert!(journal.chain().unresolved.is_some());
            assert!(journal.begin(&bind(2), Ts(1), [2; 16]).is_err());
            let recovered = journal.recover(meta_seq, Ts(3)).unwrap().unwrap();
            assert_eq!(recovered.resolution, expected);
            journal.sync_mirror(MirrorPolicy::CatchUp).unwrap();
            assert_eq!(mirror.contents(), journal.chain().lines());
            // Recovery wrote the marker first; the next intent has no gap.
            assert_eq!(run(&mut journal, &bind(2), true), 2);
        }
    }

    #[test]
    fn database_must_sit_exactly_at_the_last_committed_intent() {
        let dir = tempfile::tempdir().unwrap();
        let mirror = MemMirror::default();
        let mut journal = open(dir.path(), &mirror);
        assert!(journal.check_database(0, None).is_ok());
        run(&mut journal, &bind(1), true);
        run(&mut journal, &bind(2), false);
        let head = journal.chain().last_committed().unwrap().hash;
        assert!(journal.check_database(1, Some(&head)).is_ok());
        assert!(journal.check_database(0, None).is_err());
        assert!(journal.check_database(2, Some(&head)).is_err());
        assert!(journal.check_database(1, Some(&[0; 32])).is_err());
        assert!(journal.check_database(1, None).is_err());
    }

    #[test]
    fn mirror_policy_catches_up_one_operation_but_never_a_missing_tail_on_restore() {
        let dir = tempfile::tempdir().unwrap();
        let mirror = MemMirror::default();
        let mut journal = open(dir.path(), &mirror);
        run(&mut journal, &bind(1), true);
        run(&mut journal, &bind(2), true);
        let local = journal.chain().lines();
        let mut cut = mirror.contents();
        cut.truncate(3);
        assert_eq!(mirror_gap(&local, &cut, MirrorPolicy::CatchUp).unwrap(), 1);
        assert!(mirror_gap(&local, &cut, MirrorPolicy::Exact).is_err());
        cut.truncate(1);
        assert!(mirror_gap(&local, &cut, MirrorPolicy::CatchUp).is_err());
        // A mirror that is ahead or has different history is always refused.
        let mut ahead = local.clone();
        ahead.push(local[0].clone());
        assert!(mirror_gap(&local, &ahead, MirrorPolicy::CatchUp).is_err());
        let mut forked = local.clone();
        forked[1] = tamper(&forked[1]);
        assert!(mirror_gap(&local, &forked, MirrorPolicy::CatchUp).is_err());
        assert_eq!(mirror_gap(&local, &local, MirrorPolicy::Exact).unwrap(), 0);
    }

    #[test]
    fn a_failing_mirror_blocks_acknowledgement_and_the_next_intent() {
        let dir = tempfile::tempdir().unwrap();
        let mirror = MemMirror::default();
        let mut journal = open(dir.path(), &mirror);
        run(&mut journal, &bind(1), true);
        mirror.set_fail(true);
        let intent = journal.begin(&bind(2), Ts(1), [2; 16]).unwrap();
        assert!(journal.commit(intent, Ts(2)).is_err());
        assert!(journal.begin(&bind(3), Ts(1), [3; 16]).is_err());
        mirror.set_fail(false);
        // The lagging mirror is healed before the next intent is written.
        assert_eq!(run(&mut journal, &bind(3), true), 3);
        assert_eq!(mirror.contents(), journal.chain().lines());
    }

    #[test]
    fn replay_helpers_see_committed_ops_ceilings_restores_and_boots() {
        let dir = tempfile::tempdir().unwrap();
        let mirror = MemMirror::default();
        let mut journal = open(dir.path(), &mirror);
        run(&mut journal, &bind(1), true);
        run(
            &mut journal,
            &JournalOp::Ceiling {
                seq: Seq::Lease,
                ceiling: 3 << 32,
            },
            false,
        );
        run(
            &mut journal,
            &JournalOp::BootAccept {
                node_id: "a".into(),
                boot_id: vec![1; 16],
                superseded: Some(vec![2; 16]),
                generation: 3,
            },
            true,
        );
        run(
            &mut journal,
            &JournalOp::Restore {
                generation: 5,
                ceilings: [
                    (Seq::Epoch, 9 << 32),
                    (Seq::Lease, 4 << 32),
                    (Seq::Game, 2 << 32),
                ],
            },
            true,
        );
        let chain = journal.chain();
        assert_eq!(chain.max_ceiling(Seq::Lease), Some(4 << 32));
        assert_eq!(chain.max_ceiling(Seq::Epoch), Some(9 << 32));
        assert_eq!(chain.max_restore_generation(), Some(5));
        assert_eq!(chain.committed_after(1).len(), 2);
        assert_eq!(
            chain.boots_seen(),
            vec![("a".to_owned(), vec![2; 16]), ("a".to_owned(), vec![1; 16])]
        );
    }

    #[test]
    fn one_journal_per_path_per_process() {
        let dir = tempfile::tempdir().unwrap();
        let mirror = MemMirror::default();
        let journal = open(dir.path(), &mirror);
        assert!(Journal::open(&dir.path().join("journal.log"), Box::new(mirror.clone())).is_err());
        drop(journal);
        let _again = open(dir.path(), &mirror);
    }

    #[test]
    fn filesystem_mirror_appends_durably_and_detects_torn_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mirror.log");
        let mut mirror = FsMirror::new(&path);
        assert!(mirror.lines().unwrap().is_empty());
        mirror.append("one").unwrap();
        mirror.append("two").unwrap();
        assert_eq!(mirror.lines().unwrap(), ["one", "two"]);
        fs::write(&path, "one\ntw").unwrap();
        assert!(mirror.lines().is_err());
    }
}
