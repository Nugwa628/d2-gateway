//! Journaled authority operations: nodes, ticket keys and account bindings and the dev-menu allowlist.

use super::{Ctx, end_lease};
use crate::native::link_pg::{journal::JournalOp, model::*, store::LinkStore};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeSpec {
    pub node_id: String,
    pub gsid: i32,
    pub tier: i16,
    pub max_seats: i32,
    pub lease_ttl_ms: i32,
    pub fingerprint: [u8; 32],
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
        },
    )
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

/// Journaled first, then `revoked_at`, a generation bump and the revocation of every live lease.
pub(crate) fn t_node_revoke(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    node_id: &str,
) -> TxResult<Vec<i64>> {
    if s.node(node_id)?.is_none() {
        return Err(TxError::Invalid("unknown node"));
    }
    let leases: Vec<i64> = s
        .live_leases_of_node(node_id)?
        .iter()
        .map(|l| l.lease_id)
        .collect();
    journaled(
        s,
        ctx,
        JournalOp::NodeRevoke {
            node_id: node_id.to_owned(),
        },
    )?;
    Ok(leases)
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
    if super::lease::account_key_ok(account_key) {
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
        } => {
            if s.node(node_id)?.is_none() {
                let mut node = Node::new(node_id, *gsid, *tier, *max_seats, *lease_ttl_ms);
                node.enrolled_at = now;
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
        JournalOp::NodeRevoke { node_id } => {
            let Some(mut node) = s.node(node_id)? else {
                return Ok(());
            };
            if node.revoked_at.is_none() || !replay {
                node.revoked_at.get_or_insert(now);
                node.link_epoch = s.next_seq(Seq::Epoch)?;
                s.put_node(&node)?;
            }
            for mut lease in s.live_leases_of_node(node_id)? {
                end_lease(s, ctx, &mut lease, EndState::Revoked)?;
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
