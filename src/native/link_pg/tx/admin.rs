//! Journaled authority operations: nodes, ticket keys and account bindings and the dev-menu allowlist.

use std::collections::BTreeSet;

use super::{Ctx, end_lease, hello::retire_node, lease::account_key_ok};
use crate::native::link_pg::{journal::JournalOp, model::*, store::LinkStore};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeSpec {
    pub node_id: String,
    pub gsid: i32,
    pub tier: i16,
    pub max_seats: i32,
    pub lease_ttl_ms: i32,
    pub fingerprint: [u8; 32],
    pub region: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CommunityEnrollSpec {
    pub owner_identity_hash: [u8; 32],
    pub host_name: String,
    pub node_fp: [u8; 32],
    pub region: String,
    pub label: String,
    pub max_seats: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CommunityEnrollResult {
    pub node_id: String,
    pub gsid: u16,
    pub lease_ttl_ms: u32,
    pub cert_rotated: bool,
}

fn valid_node_id(id: &str) -> bool {
    (1..=15).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Run a journaled op: record the intent, then apply it.
fn journaled(s: &mut dyn LinkStore, ctx: &mut Ctx<'_>, op: JournalOp) -> TxResult<()> {
    ctx.intents.intent(op.clone())?;
    apply_op(s, ctx, &op, false)
}

pub(crate) fn t_node_add(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    spec: &NodeSpec,
) -> TxResult<()> {
    if !valid_node_id(&spec.node_id)
        || spec.gsid <= 0
        || !matches!(spec.tier, 1 | 2)
        || !(1..=512).contains(&spec.max_seats)
        || !(5_000..=120_000).contains(&spec.lease_ttl_ms)
    {
        return Err(TxError::Invalid("invalid node enrollment"));
    }
    if s.node(&spec.node_id)?.is_some() || s.cert_by_fp(&spec.fingerprint)?.is_some() {
        return Err(TxError::Invalid("node or fingerprint already enrolled"));
    }
    journaled(
        s,
        ctx,
        JournalOp::NodeAdd {
            node_id: spec.node_id.clone(),
            gsid: spec.gsid,
            tier: spec.tier,
            max_seats: spec.max_seats,
            lease_ttl_ms: spec.lease_ttl_ms,
            fp: spec.fingerprint,
            region: spec.region.clone(),
            label: spec.label.clone(),
        },
    )
}

pub(crate) fn t_enroll_community_node(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    req: &CommunityEnrollSpec,
) -> TxResult<CommunityEnrollResult> {
    // Checked in the enrolling transaction, so no enrollment can slip past a concurrent `hosting revoke`.
    let links = host_links(
        s,
        [req.host_name.trim().to_ascii_lowercase()].into(),
        [req.owner_identity_hash].into(),
    )?;
    if s.hosting_blocks()?.iter().any(|block| links.touch(block)) {
        return Err(TxError::Invalid(HOSTING_REVOKED));
    }
    let max_seats = i32::from(req.max_seats.clamp(1, 64));
    let lease_ttl_ms = d2_link::REMOTE_LEASE_TTL_MS;
    let lease_ttl_i32 =
        i32::try_from(lease_ttl_ms).map_err(|_| TxError::Invalid("lease ttl out of range"))?;

    if let Some(cert) = s.cert_by_fp(&req.node_fp)? {
        let same_owner = s.node(&cert.node_id)?.is_some_and(|n| {
            n.tier == 2 && n.owner_identity_hash == Some(req.owner_identity_hash)
        });
        if !same_owner {
            return Err(TxError::Invalid(
                "node certificate already enrolled to another node",
            ));
        }
    }

    let nodes = s.nodes()?;
    let existing = nodes
        .iter()
        .find(|n| n.tier == 2 && n.owner_identity_hash == Some(req.owner_identity_hash));

    let (node_id, gsid, cert_rotated) = if let Some(found) = existing {
        let locked = s
            .node(&found.node_id)?
            .ok_or(TxError::Invalid("community node disappeared"))?;
        if locked.revoked_at.is_some() {
            return Err(TxError::Invalid(NODE_REVOKED));
        }
        let gsid = u16::try_from(locked.gsid)
            .map_err(|_| TxError::Invalid("stored community gsid out of range"))?;
        let certs = s.certs(&locked.node_id)?;
        let same_cert =
            certs.len() == 1 && certs[0].fp == req.node_fp && certs[0].role == CertRole::Current;
        (locked.node_id, gsid, !same_cert)
    } else {
        let used_gsids: BTreeSet<i32> = nodes.iter().map(|n| n.gsid).collect();
        let used_ids: BTreeSet<&str> = nodes.iter().map(|n| n.node_id.as_str()).collect();
        let max_existing = nodes.iter().map(|n| n.gsid).max().unwrap_or(0);
        let start = max_existing.saturating_add(1).max(1000);
        let upper = i32::from(u16::MAX);
        let gsid_i32 = (start..=upper)
            .chain(1000..start.min(upper + 1))
            .chain(1..1000)
            .find(|g| !used_gsids.contains(g))
            .ok_or_else(|| TxError::Busy("no free community gsid available".into()))?;
        let gsid = u16::try_from(gsid_i32).map_err(|_| TxError::Invalid("gsid out of range"))?;

        let h = &req.owner_identity_hash;
        let primary = format!("c-{:02x}{:02x}{:02x}{:02x}", h[0], h[1], h[2], h[3]);
        let node_id = if !used_ids.contains(primary.as_str()) {
            primary
        } else {
            let by_gsid = format!("c-{gsid}");
            if !used_ids.contains(by_gsid.as_str()) {
                by_gsid
            } else {
                (1u32..)
                    .map(|n| format!("c-{gsid}-{n}"))
                    .find(|id| valid_node_id(id) && !used_ids.contains(id.as_str()))
                    .ok_or_else(|| TxError::Busy("no free community node id available".into()))?
            }
        };
        (node_id, gsid, false)
    };

    journaled(
        s,
        ctx,
        JournalOp::CommunityEnroll {
            node_id: node_id.clone(),
            gsid: i32::from(gsid),
            max_seats,
            lease_ttl_ms: lease_ttl_i32,
            fp: req.node_fp,
            region: req.region.clone(),
            label: req.label.clone(),
            host_name: req.host_name.clone(),
            owner_identity_hash: req.owner_identity_hash,
        },
    )?;

    Ok(CommunityEnrollResult {
        node_id,
        gsid,
        lease_ttl_ms,
        cert_rotated,
    })
}

/// Add a new current fingerprint and demote the old one to `previous`.
pub(crate) fn t_node_rekey(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    node_id: &str,
    fingerprint: [u8; 32],
) -> TxResult<()> {
    let certs = s.certs(node_id)?;
    if s.node(node_id)?.is_none()
        || certs.iter().any(|c| c.role == CertRole::Previous)
        || s.cert_by_fp(&fingerprint)?.is_some()
    {
        return Err(TxError::Invalid(
            "rekey needs an enrolled node without a previous key",
        ));
    }
    journaled(
        s,
        ctx,
        JournalOp::NodeRekey {
            node_id: node_id.to_owned(),
            fp: fingerprint,
        },
    )
}

/// Drop the previous fingerprint and bump the generation, which displaces its session.
pub(crate) fn t_node_rekey_finish(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    node_id: &str,
) -> TxResult<()> {
    let has_previous = s
        .certs(node_id)?
        .iter()
        .any(|c| c.role == CertRole::Previous);
    if s.node(node_id)?.is_none() || !has_previous {
        return Err(TxError::Invalid("no previous key to retire"));
    }
    journaled(
        s,
        ctx,
        JournalOp::NodeRekeyFinish {
            node_id: node_id.to_owned(),
        },
    )
}

/// What a revocation ended, for the hub that has to drop the links and the lobby games.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Revoked {
    pub nodes: Vec<String>,
    /// `(node_id, game_uid)` of every open game that was retired.
    pub games: Vec<(String, i64)>,
    pub leases: Vec<i64>,
}

fn revocation_of(s: &mut dyn LinkStore, nodes: Vec<String>) -> TxResult<Revoked> {
    let mut out = Revoked::default();
    for node_id in &nodes {
        let leases = s.live_leases_of_node(node_id)?;
        out.leases.extend(leases.iter().map(|l| l.lease_id));
        for game in s.games_of_node(node_id, &[GameState::Open])? {
            out.games.push((node_id.clone(), game.game_uid));
        }
    }
    out.nodes = nodes;
    Ok(out)
}

/// Journaled first, then `revoked_at`, a generation bump and the end of every live lease and game.
pub(crate) fn t_node_revoke(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    node_id: &str,
) -> TxResult<Revoked> {
    if s.node(node_id)?.is_none() {
        return Err(TxError::Invalid("unknown node"));
    }
    let revoked = revocation_of(s, vec![node_id.to_owned()])?;
    journaled(
        s,
        ctx,
        JournalOp::NodeRevoke {
            node_id: node_id.to_owned(),
        },
    )?;
    Ok(revoked)
}

/// Why an enrollment was refused as revoked.
pub(crate) const NODE_REVOKED: &str = "community node is revoked";
pub(crate) const HOSTING_REVOKED: &str = "community hosting is revoked for this account";

/// Whom a hosting command is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostTarget {
    Account(String),
    /// Whoever enrolled this community node.
    Node(String),
}

/// The realm accounts and Battle.net identities known to belong to one host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HostLinks {
    accounts: BTreeSet<String>,
    identities: BTreeSet<[u8; 32]>,
}

impl HostLinks {
    fn touch(&self, block: &HostingBlock) -> bool {
        !self.accounts.is_disjoint(&block.accounts)
            || !self.identities.is_disjoint(&block.identities)
    }

    fn owns(&self, node: &Node) -> bool {
        node.tier == 2
            && node.owner_identity_hash.is_some_and(|owner| {
                self.identities.contains(&owner)
                    || self
                        .accounts
                        .contains(&node.host_name.trim().to_ascii_lowercase())
            })
    }
}

/// Everything linked to these accounts and identities, through the account bindings and the enrolled nodes.
///
/// Enrollment, revocation and restoration all use this one closure, so a restore lifts exactly what would block.
fn host_links(
    s: &mut dyn LinkStore,
    accounts: BTreeSet<String>,
    identities: BTreeSet<[u8; 32]>,
) -> TxResult<HostLinks> {
    let nodes = s.nodes()?;
    let mut links = HostLinks {
        accounts,
        identities,
    };
    loop {
        let before = links.clone();
        for account in &before.accounts {
            links
                .identities
                .extend(s.binding(account)?.map(|b| b.user_hash));
        }
        for identity in &before.identities {
            let bound = s.bindings_by_user_hash(identity)?;
            links.accounts.extend(bound.into_iter().map(|b| b.account_key));
        }
        for node in nodes.iter().filter(|node| before.owns(node)) {
            links.identities.extend(node.owner_identity_hash);
            let host = node.host_name.trim().to_ascii_lowercase();
            if account_key_ok(&host) {
                links.accounts.insert(host);
            }
        }
        if links == before {
            return Ok(links);
        }
    }
}

/// The name a block is listed under and the links of the host it is about.
fn resolve_host(s: &mut dyn LinkStore, target: &HostTarget) -> TxResult<(String, HostLinks)> {
    match target {
        HostTarget::Account(account) => {
            canonical_key(account)?;
            let links = host_links(s, [account.clone()].into(), BTreeSet::new())?;
            Ok((account.clone(), links))
        }
        HostTarget::Node(node_id) => {
            let node = s.node(node_id)?.ok_or(TxError::Invalid("unknown node"))?;
            let owner = match node.owner_identity_hash {
                Some(owner) if node.tier == 2 => owner,
                _ => {
                    return Err(TxError::Invalid(
                        "that node was not enrolled by a community host, use node revoke",
                    ));
                }
            };
            let host = node.host_name.trim().to_ascii_lowercase();
            let subject = if account_key_ok(&host) {
                host
            } else {
                node_id.clone()
            };
            Ok((
                subject,
                host_links(s, BTreeSet::new(), [owner].into())?,
            ))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostingRevoked {
    pub subject: String,
    pub accounts: Vec<String>,
    /// How many Battle.net identities are blocked; none means the account was never bound.
    pub identities: usize,
    pub ended: Revoked,
}

/// Bar a host from community hosting and revoke the nodes it has.
pub(crate) fn t_hosting_revoke(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    target: &HostTarget,
    note: Option<&str>,
) -> TxResult<HostingRevoked> {
    if note.is_some_and(|n| !dev_menu_note_ok(n)) {
        return Err(TxError::Invalid("hosting note is not valid"));
    }
    let (subject, links) = resolve_host(s, target)?;
    let nodes = s
        .nodes()?
        .into_iter()
        .filter(|node| links.owns(node))
        .map(|node| node.node_id)
        .collect();
    let ended = revocation_of(s, nodes)?;
    let accounts: Vec<String> = links.accounts.into_iter().collect();
    let identities: Vec<[u8; 32]> = links.identities.into_iter().collect();
    let out = HostingRevoked {
        subject: subject.clone(),
        accounts: accounts.clone(),
        identities: identities.len(),
        ended: ended.clone(),
    };
    journaled(
        s,
        ctx,
        JournalOp::HostingRevoke {
            subject,
            accounts,
            identities,
            nodes: ended.nodes,
            note: note.map(str::to_owned),
        },
    )?;
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HostingRestored {
    /// Accounts of the lifted blocks.
    pub accounts: Vec<String>,
    /// Community nodes whose revocation was lifted: their owner may enroll again.
    pub nodes: Vec<String>,
}

/// Lift every block and node revocation that keeps this host from enrolling; `None` when there was none.
pub(crate) fn t_hosting_restore(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    target: &HostTarget,
) -> TxResult<Option<HostingRestored>> {
    let (_, mut links) = resolve_host(s, target)?;
    let blocks = s.hosting_blocks()?;
    let mut lifted: BTreeSet<String> = BTreeSet::new();
    let mut accounts: BTreeSet<String> = BTreeSet::new();
    // A lifted block can name further accounts and identities, which other blocks may name too.
    while let Some(block) = blocks
        .iter()
        .find(|block| !lifted.contains(&block.subject) && links.touch(block))
    {
        lifted.insert(block.subject.clone());
        accounts.extend(block.accounts.iter().cloned());
        links.accounts.extend(block.accounts.iter().cloned());
        links.identities.extend(&block.identities);
        links = host_links(s, links.accounts, links.identities)?;
    }
    let nodes: Vec<String> = s
        .nodes()?
        .into_iter()
        .filter(|node| node.revoked_at.is_some() && links.owns(node))
        .map(|node| node.node_id)
        .collect();
    if lifted.is_empty() && nodes.is_empty() {
        return Ok(None);
    }
    journaled(
        s,
        ctx,
        JournalOp::HostingRestore {
            subjects: lifted.into_iter().collect(),
            nodes: nodes.clone(),
        },
    )?;
    Ok(Some(HostingRestored {
        accounts: accounts.into_iter().collect(),
        nodes,
    }))
}

/// What keeps hosts from enrolling: the blocks, and revoked community nodes no block accounts for.
pub(crate) fn hosting_list(
    s: &mut dyn LinkStore,
) -> TxResult<(Vec<HostingBlock>, Vec<Node>)> {
    let blocks = s.hosting_blocks()?;
    let mut nodes = s.nodes()?;
    nodes.retain(|node| {
        node.revoked_at.is_some()
            && node.owner_identity_hash.is_some_and(|owner| {
                !blocks.iter().any(|block| block.identities.contains(&owner))
            })
    });
    Ok((blocks, nodes))
}

pub(crate) fn t_key_stage(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    key_id: i16,
    public_key: Bytes,
) -> TxResult<()> {
    // `key_id` only increases.
    if key_id <= s.meta()?.max_key_id || public_key.is_empty() {
        return Err(TxError::Invalid("ticket key ids only increase"));
    }
    journaled(s, ctx, JournalOp::KeyStage { key_id, public_key })
}

pub(crate) fn t_key_activate(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    key_id: i16,
) -> TxResult<()> {
    let key = s.ticket_keys()?.into_iter().find(|k| k.key_id == key_id);
    if key.is_none_or(|k| k.state != KeyState::Next) {
        return Err(TxError::Invalid("only a staged key can be activated"));
    }
    journaled(s, ctx, JournalOp::KeyActivate { key_id })
}

pub(crate) fn t_key_retire(s: &mut dyn LinkStore, ctx: &mut Ctx<'_>, key_id: i16) -> TxResult<()> {
    let key = s.ticket_keys()?.into_iter().find(|k| k.key_id == key_id);
    if key.is_none_or(|k| k.state != KeyState::Previous) {
        return Err(TxError::Invalid("only a previous key can be retired"));
    }
    journaled(s, ctx, JournalOp::KeyRetire { key_id })
}

/// Mark the key compromised and revoke every `offered` lease.
pub(crate) fn t_key_emergency(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    key_id: i16,
) -> TxResult<()> {
    if !s.ticket_keys()?.iter().any(|k| k.key_id == key_id) {
        return Err(TxError::Invalid("unknown ticket key"));
    }
    journaled(s, ctx, JournalOp::KeyEmergency { key_id })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BindOutcome {
    Bound,
    AlreadyBound,
    /// The account is bound to another Battle.net identity: refuse the logon.
    BoundToAnother,
}

fn canonical_key(account_key: &str) -> TxResult<()> {
    if account_key_ok(account_key) {
        Ok(())
    } else {
        Err(TxError::Invalid("account key is not canonical"))
    }
}

/// T-BIND at an authenticated gateway login (D13-A).
pub(crate) fn t_bind(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
    user_hash: [u8; 32],
) -> TxResult<BindOutcome> {
    canonical_key(account_key)?;
    match s.binding(account_key)? {
        Some(b) if b.user_hash == user_hash => Ok(BindOutcome::AlreadyBound),
        Some(_) => Ok(BindOutcome::BoundToAnother),
        None => {
            journaled(
                s,
                ctx,
                JournalOp::AccountBind {
                    account_key: account_key.to_owned(),
                    user_hash,
                    via: "gateway_login".into(),
                },
            )?;
            Ok(BindOutcome::Bound)
        }
    }
}

/// Journaled support command.
pub(crate) fn t_unbind(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
) -> TxResult<bool> {
    canonical_key(account_key)?;
    if s.binding(account_key)?.is_none() {
        return Ok(false);
    }
    journaled(
        s,
        ctx,
        JournalOp::AccountUnbind {
            account_key: account_key.to_owned(),
        },
    )?;
    Ok(true)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DevMenuGrant {
    Added,
    Updated,
    Unchanged,
}

/// Add an account to the dev-menu allowlist or change its note; a repeat is not journaled.
pub(crate) fn t_dev_menu_grant(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
    note: Option<&str>,
) -> TxResult<DevMenuGrant> {
    canonical_key(account_key)?;
    if note.is_some_and(|n| !dev_menu_note_ok(n)) {
        return Err(TxError::Invalid("dev menu note is not valid"));
    }
    let existing = s.dev_menu_account(account_key)?;
    if existing
        .as_ref()
        .is_some_and(|row| row.note.as_deref() == note)
    {
        return Ok(DevMenuGrant::Unchanged);
    }
    journaled(
        s,
        ctx,
        JournalOp::DevMenuGrant {
            account_key: account_key.to_owned(),
            note: note.map(str::to_owned),
        },
    )?;
    Ok(if existing.is_some() {
        DevMenuGrant::Updated
    } else {
        DevMenuGrant::Added
    })
}

/// Journaled support command; `false` when the account was not allowlisted.
pub(crate) fn t_dev_menu_revoke(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
) -> TxResult<bool> {
    canonical_key(account_key)?;
    if s.dev_menu_account(account_key)?.is_none() {
        return Ok(false);
    }
    journaled(
        s,
        ctx,
        JournalOp::DevMenuRevoke {
            account_key: account_key.to_owned(),
        },
    )?;
    Ok(true)
}

fn revoke_node(
    s: &mut dyn LinkStore,
    ctx: &Ctx<'_>,
    node_id: &str,
    replay: bool,
) -> TxResult<()> {
    let Some(mut node) = s.node(node_id)? else {
        return Ok(());
    };
    if node.revoked_at.is_none() || !replay {
        node.revoked_at.get_or_insert(ctx.now);
        node.link_epoch = s.next_seq(Seq::Epoch)?;
        s.put_node(&node)?;
    }
    retire_node(s, ctx, node_id)
}

/// Apply one journaled operation.
pub(crate) fn apply_op(
    s: &mut dyn LinkStore,
    ctx: &Ctx<'_>,
    op: &JournalOp,
    replay: bool,
) -> TxResult<()> {
    let now = ctx.now;
    match op {
        JournalOp::NodeAdd {
            node_id,
            gsid,
            tier,
            max_seats,
            lease_ttl_ms,
            fp,
            region,
            label,
        } => {
            if s.node(node_id)?.is_none() {
                let mut node = Node::new(node_id, *gsid, *tier, *max_seats, *lease_ttl_ms);
                node.enrolled_at = now;
                node.region = region.clone();
                node.label = label.clone();
                s.put_node(&node)?;
            }
            if s.cert_by_fp(fp)?.is_none() {
                s.put_cert(&Cert {
                    fp: *fp,
                    node_id: node_id.clone(),
                    role: CertRole::Current,
                })?;
            }
        }
        JournalOp::CommunityEnroll {
            node_id,
            gsid,
            max_seats,
            lease_ttl_ms,
            fp,
            region,
            label,
            host_name,
            owner_identity_hash,
        } => {
            let (mut node, existed) = match s.node(node_id)? {
                Some(existing) => {
                    if existing.revoked_at.is_some() {
                        return Err(TxError::Invalid(NODE_REVOKED));
                    }
                    (existing, true)
                }
                None => {
                    let mut created = Node::new(node_id, *gsid, 2, *max_seats, *lease_ttl_ms);
                    created.enrolled_at = now;
                    (created, false)
                }
            };
            let certs = s.certs(node_id)?;
            let same =
                certs.len() == 1 && certs[0].fp == *fp && certs[0].role == CertRole::Current;
            node.max_seats = *max_seats;
            node.lease_ttl_ms = *lease_ttl_ms;
            node.region = region.clone();
            node.label = label.clone();
            node.host_name = host_name.clone();
            node.owner_identity_hash = Some(*owner_identity_hash);
            if existed && !same {
                node.link_epoch = s.next_seq(Seq::Epoch)?;
            }
            s.put_node(&node)?;
            if !same {
                s.delete_node_certs(node_id)?;
                s.put_cert(&Cert {
                    fp: *fp,
                    node_id: node_id.clone(),
                    role: CertRole::Current,
                })?;
            }
        }
        JournalOp::NodeRekey { node_id, fp } => {
            if s.cert_by_fp(fp)?.is_none() {
                for mut cert in s.certs(node_id)? {
                    if cert.role == CertRole::Current {
                        cert.role = CertRole::Previous;
                        // The role is unique per node: demote before the new key arrives.
                        s.put_cert(&cert)?;
                    }
                }
                s.put_cert(&Cert {
                    fp: *fp,
                    node_id: node_id.clone(),
                    role: CertRole::Current,
                })?;
            }
        }
        JournalOp::NodeRekeyFinish { node_id } => {
            let mut removed = false;
            for cert in s.certs(node_id)? {
                if cert.role == CertRole::Previous {
                    s.delete_cert(&cert.fp)?;
                    removed = true;
                }
            }
            if (removed || !replay)
                && let Some(mut node) = s.node(node_id)?
            {
                node.link_epoch = s.next_seq(Seq::Epoch)?;
                s.put_node(&node)?;
            }
        }
        JournalOp::NodeRevoke { node_id } => revoke_node(s, ctx, node_id, replay)?,
        JournalOp::HostingRevoke {
            subject,
            accounts,
            identities,
            nodes,
            note,
        } => {
            let existing = s
                .hosting_blocks()?
                .into_iter()
                .find(|block| block.subject == *subject);
            let mut block = existing.unwrap_or_else(|| HostingBlock {
                subject: subject.clone(),
                accounts: BTreeSet::new(),
                identities: BTreeSet::new(),
                note: None,
                revoked_at: now,
                updated_at: now,
            });
            block.accounts.extend(accounts.iter().cloned());
            block.identities.extend(identities);
            if note.is_some() {
                block.note.clone_from(note);
            }
            block.updated_at = now;
            s.put_hosting_block(&block)?;
            for node_id in nodes {
                revoke_node(s, ctx, node_id, replay)?;
            }
        }
        JournalOp::HostingRestore { subjects, nodes } => {
            for subject in subjects {
                s.delete_hosting_block(subject)?;
            }
            for node_id in nodes {
                let Some(mut node) = s.node(node_id)? else {
                    continue;
                };
                // Only a new enrollment brings the node back: its old certificate, session and boots stay dead.
                node.revoked_at = None;
                node.link_epoch = s.next_seq(Seq::Epoch)?;
                s.put_node(&node)?;
                s.delete_node_certs(node_id)?;
                s.supersede_node_boots(node_id, now)?;
            }
        }
        JournalOp::KeyStage { key_id, public_key } => {
            if !s.ticket_keys()?.iter().any(|k| k.key_id == *key_id) {
                s.put_ticket_key(&TicketKey {
                    key_id: *key_id,
                    public_key: public_key.clone(),
                    state: KeyState::Next,
                    changed_at: now,
                })?;
            }
            if s.meta()?.max_key_id < *key_id {
                s.set_max_key_id(*key_id)?;
            }
        }
        JournalOp::KeyActivate { key_id } => {
            for mut key in s.ticket_keys()? {
                if key.key_id == *key_id {
                    key.state = KeyState::Active;
                } else if key.state == KeyState::Active {
                    key.state = KeyState::Previous;
                } else {
                    continue;
                }
                key.changed_at = now;
                s.put_ticket_key(&key)?;
            }
        }
        JournalOp::KeyRetire { key_id } => {
            for mut key in s.ticket_keys()? {
                if key.key_id == *key_id && key.state != KeyState::Compromised {
                    key.state = KeyState::Retired;
                    key.changed_at = now;
                    s.put_ticket_key(&key)?;
                }
            }
        }
        JournalOp::KeyEmergency { key_id } => {
            for mut key in s.ticket_keys()? {
                if key.key_id == *key_id {
                    key.state = KeyState::Compromised;
                    key.changed_at = now;
                    s.put_ticket_key(&key)?;
                }
            }
            for mut lease in s.live_leases_in_state(LeaseState::Offered)? {
                end_lease(s, ctx, &mut lease, EndState::Revoked)?;
            }
        }
        JournalOp::AccountBind {
            account_key,
            user_hash,
            via,
        } => {
            if s.binding(account_key)?
                .is_none_or(|b| b.user_hash != *user_hash)
            {
                s.put_binding(&Binding {
                    account_key: account_key.clone(),
                    user_hash: *user_hash,
                    bound_at: now,
                    bound_via: via.clone(),
                })?;
            }
        }
        JournalOp::AccountUnbind { account_key } => {
            s.delete_binding(account_key)?;
        }
        JournalOp::DevMenuGrant { account_key, note } => {
            let granted_at = s
                .dev_menu_account(account_key)?
                .map_or(now, |row| row.granted_at);
            s.put_dev_menu_account(&DevMenuAccount {
                account_key: account_key.clone(),
                note: note.clone(),
                granted_at,
                updated_at: now,
            })?;
        }
        JournalOp::DevMenuRevoke { account_key } => {
            s.delete_dev_menu_account(account_key)?;
        }
        JournalOp::BootAccept {
            node_id,
            boot_id,
            superseded,
            generation,
        } => {
            // Only reached by a restore: every journaled boot is a tombstone.
            if replay {
                let incarnation = s.meta()?.incarnation.to_vec();
                for id in superseded.iter().chain([boot_id]) {
                    if s.boot(node_id, id)?.is_none() && s.node(node_id)?.is_some() {
                        s.put_boot(&Boot {
                            node_id: node_id.clone(),
                            boot_id: id.clone(),
                            state: BootState::Superseded,
                            hello_nonce: vec![0; 16],
                            hello_prev_gen: 0,
                            last_presented_gen: 0,
                            accepted_gen: *generation,
                            presented_resume_gen: 0,
                            presented_incarnation: vec![0; 16],
                            created_incarnation: incarnation.clone(),
                            changed_at: now,
                        })?;
                    }
                }
            }
        }
        // Sequence ceilings and the restore itself have their own recovery path.
        JournalOp::Ceiling { .. } | JournalOp::Restore { .. } => {}
    }
    Ok(())
}
