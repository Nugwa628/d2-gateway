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
    let host = HostTarget::Account(req.host_name.trim().to_ascii_lowercase());
    if s.hosting_blocks()?.iter().any(|block| {
        block.subject == host || block.identities.contains(&req.owner_identity_hash)
    }) {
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

pub(crate) use crate::native::link_pg::model::HostTarget;

/// The realm accounts bound to one of these Battle.net identities.
fn accounts_of(
    s: &mut dyn LinkStore,
    identities: &BTreeSet<[u8; 32]>,
) -> TxResult<BTreeSet<String>> {
    let mut accounts = BTreeSet::new();
    for identity in identities {
        let bound = s.bindings_by_user_hash(identity)?;
        accounts.extend(bound.into_iter().map(|b| b.account_key));
    }
    Ok(accounts)
}

fn enrolled_by(node: &Node, identities: &BTreeSet<[u8; 32]>) -> bool {
    node.tier == 2
        && node
            .owner_identity_hash
            .is_some_and(|owner| identities.contains(&owner))
}

/// The Battle.net identity a hosting command reaches: the one the account is bound to, or that enrolled the node.
///
/// A node's `host_name` never counts: it is whatever account enrolled last, which may belong to someone else by now.
fn target_identity(s: &mut dyn LinkStore, target: &HostTarget) -> TxResult<Option<[u8; 32]>> {
    match target {
        HostTarget::Account(account) => {
            canonical_key(account)?;
            Ok(s.binding(account)?.map(|b| b.user_hash))
        }
        HostTarget::Node(node_id) => {
            let node = s.node(node_id)?.ok_or(TxError::Invalid("unknown node"))?;
            match node.owner_identity_hash {
                Some(owner) if node.tier == 2 => Ok(Some(owner)),
                _ => Err(TxError::Invalid(
                    "that node was not enrolled by a community host, use node revoke",
                )),
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostingRevoked {
    /// The accounts barred now: the named one and those bound to a barred identity.
    pub accounts: BTreeSet<String>,
    /// How many Battle.net identities are barred; none means the named account is not bound.
    pub identities: usize,
    pub ended: Revoked,
    /// Running nodes enrolled under the named account by an identity that is not barred.
    pub others: Vec<String>,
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
    let mut identities: BTreeSet<[u8; 32]> = target_identity(s, target)?.into_iter().collect();
    for block in s.hosting_blocks()? {
        if block.subject == *target {
            identities.extend(block.identities);
        }
    }
    let mut accounts = accounts_of(s, &identities)?;
    let (mut nodes, mut others) = (Vec::new(), Vec::new());
    for node in s.nodes()? {
        if enrolled_by(&node, &identities) {
            nodes.push(node.node_id);
        } else if let HostTarget::Account(name) = target
            && node.owner_identity_hash.is_some()
            && node.revoked_at.is_none()
            && node.host_name.trim().eq_ignore_ascii_case(name)
        {
            others.push(node.node_id);
        }
    }
    if let HostTarget::Account(name) = target {
        accounts.insert(name.clone());
    }
    let ended = revocation_of(s, nodes)?;
    journaled(
        s,
        ctx,
        JournalOp::HostingRevoke {
            subject: target.clone(),
            identities: identities.iter().copied().collect(),
            nodes: ended.nodes.clone(),
            note: note.map(str::to_owned),
        },
    )?;
    Ok(HostingRevoked {
        accounts,
        identities: identities.len(),
        ended,
        others,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostingRestored {
    /// Nothing bars this host.
    NotRevoked,
    /// Only these other blocks bar this host. Nothing was changed.
    OtherBlocks(Vec<HostTarget>),
    Restored {
        /// Whether the target had a block; otherwise only a `node revoke` was lifted.
        block: bool,
        /// Community nodes whose revocation was lifted: their owner may enroll again.
        nodes: Vec<String>,
        /// Other blocks that still bar this host.
        remaining: Vec<HostTarget>,
    },
}

/// Lift the one block `hosting revoke` made for the same target, or a plain `node revoke` when no block applies.
pub(crate) fn t_hosting_restore(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    target: &HostTarget,
) -> TxResult<HostingRestored> {
    let mut identities: BTreeSet<[u8; 32]> = target_identity(s, target)?.into_iter().collect();
    let (own, others): (Vec<_>, Vec<_>) = s
        .hosting_blocks()?
        .into_iter()
        .partition(|block| block.subject == *target);
    for block in &own {
        identities.extend(&block.identities);
    }
    let remaining: Vec<HostTarget> = others
        .iter()
        .filter(|block| !block.identities.is_disjoint(&identities))
        .map(|block| block.subject.clone())
        .collect();
    if own.is_empty() && !remaining.is_empty() {
        return Ok(HostingRestored::OtherBlocks(remaining));
    }
    for block in &others {
        identities.retain(|identity| !block.identities.contains(identity));
    }
    let nodes: Vec<String> = s
        .nodes()?
        .into_iter()
        .filter(|node| node.revoked_at.is_some() && enrolled_by(node, &identities))
        .map(|node| node.node_id)
        .collect();
    if own.is_empty() && nodes.is_empty() {
        return Ok(HostingRestored::NotRevoked);
    }
    journaled(
        s,
        ctx,
        JournalOp::HostingRestore {
            subject: target.clone(),
            nodes: nodes.clone(),
        },
    )?;
    Ok(HostingRestored::Restored {
        block: !own.is_empty(),
        nodes,
        remaining,
    })
}

/// What keeps hosts from enrolling: the blocks, each with the accounts it bars now, and the revoked community
/// nodes no block accounts for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HostingList {
    pub blocks: Vec<(HostingBlock, BTreeSet<String>)>,
    pub nodes: Vec<Node>,
}

pub(crate) fn hosting_list(s: &mut dyn LinkStore) -> TxResult<HostingList> {
    let mut out = HostingList::default();
    for block in s.hosting_blocks()? {
        let mut accounts = accounts_of(s, &block.identities)?;
        if let HostTarget::Account(name) = &block.subject {
            accounts.insert(name.clone());
        }
        out.blocks.push((block, accounts));
    }
    out.nodes = s.nodes()?;
    out.nodes.retain(|node| {
        node.revoked_at.is_some()
            && node.owner_identity_hash.is_some_and(|owner| {
                !out.blocks
                    .iter()
                    .any(|(block, _)| block.identities.contains(&owner))
            })
    });
    Ok(out)
}

/// Whether a block bars this Battle.net identity.
pub(super) fn identity_barred(s: &mut dyn LinkStore, identity: &[u8; 32]) -> TxResult<bool> {
    Ok(s.hosting_blocks()?
        .iter()
        .any(|block| block.identities.contains(identity)))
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BindOutcome {
    /// With what it ended: binding a barred account bars the identity too, and revokes the node that runs under it.
    Bound(Revoked),
    AlreadyBound,
    /// The account is bound to another Battle.net identity, or is an invited one: refuse the logon.
    BoundToAnother,
}

fn canonical_key(account_key: &str) -> TxResult<()> {
    if account_key_ok(account_key) {
        Ok(())
    } else {
        Err(TxError::Invalid("account key is not canonical"))
    }
}

/// The block that names this account itself.
fn named_block(s: &mut dyn LinkStore, account_key: &str) -> TxResult<Option<HostingBlock>> {
    Ok(s.hosting_blocks()?.into_iter().find(
        |block| matches!(&block.subject, HostTarget::Account(name) if name == account_key),
    ))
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
        None if s.invited_account(account_key)?.is_some() => Ok(BindOutcome::BoundToAnother),
        None => {
            let mut nodes = Vec::new();
            if named_block(s, account_key)?.is_some() {
                nodes = s.nodes()?;
                nodes.retain(|n| n.revoked_at.is_none() && enrolled_by(n, &[user_hash].into()));
            }
            let ended = revocation_of(s, nodes.into_iter().map(|n| n.node_id).collect())?;
            journaled(
                s,
                ctx,
                JournalOp::AccountBind {
                    account_key: account_key.to_owned(),
                    user_hash,
                    via: "gateway_login".into(),
                },
            )?;
            Ok(BindOutcome::Bound(ended))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnbindOutcome {
    NotBound,
    Unbound { named_hosting_block: bool },
}

/// Journaled support command.
pub(crate) fn t_unbind(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
) -> TxResult<UnbindOutcome> {
    canonical_key(account_key)?;
    if s.binding(account_key)?.is_none() {
        return Ok(UnbindOutcome::NotBound);
    }
    let named_hosting_block = named_block(s, account_key)?.is_some();
    journaled(
        s,
        ctx,
        JournalOp::AccountUnbind {
            account_key: account_key.to_owned(),
        },
    )?;
    Ok(UnbindOutcome::Unbound {
        named_hosting_block,
    })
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
                identities: BTreeSet::new(),
                note: None,
                revoked_at: now,
                updated_at: now,
            });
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
        JournalOp::HostingRestore { subject, nodes } => {
            s.delete_hosting_block(subject)?;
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
            // The barred account brings its new identity into the block, and that identity's node goes down with it.
            if let Some(mut block) = named_block(s, account_key)?
                && block.identities.insert(*user_hash)
            {
                block.updated_at = now;
                s.put_hosting_block(&block)?;
                for node in s.nodes()? {
                    if node.revoked_at.is_none() && enrolled_by(&node, &[*user_hash].into()) {
                        revoke_node(s, ctx, &node.node_id, replay)?;
                    }
                }
            }
        }
        JournalOp::AccountUnbind { account_key } => {
            s.delete_binding(account_key)?;
            // Their keys are dead. The next owner must not see them, nor have them count against the limit.
            for mut device in s.devices_of(account_key)? {
                if device.revoked_at.is_none() {
                    device.revoked_at = Some(now);
                    s.update_device(&device)?;
                }
            }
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
