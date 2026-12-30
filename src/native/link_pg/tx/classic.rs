// SPDX-License-Identifier: AGPL-3.0-or-later

//! Invited accounts and linked devices of 1.14d players: invites, device keys, owner proofs and the end of their seats.

use std::time::Duration;

use super::{Ctx, end_lease, identity_ref, lease::account_key_ok};
use crate::native::{
    Reply,
    fence::GatewayScopes,
    link_pg::{link::gateway_fence, model::*, store::LinkStore},
    sha256::sha256,
};

pub(crate) use d2_link::SeatEndReason;

/// What an invited account has in the place of a password verifier. Never 20 bytes long, so that no logon can match it.
pub(crate) const INVITED_MARKER: &[u8] = b"invited:v1";
const _: () = assert!(INVITED_MARKER.len() != 20);

/// Live devices of one account.
pub(crate) const MAX_DEVICES: usize = 16;
pub(crate) const MAX_INVITE_TTL: Duration = Duration::from_secs(90 * 24 * 3600);
const MAX_INVITED_NAME: usize = 15;
const MAX_LABEL: usize = 32;

const REGISTER: &[u8] = include_bytes!("../../../realm/scripts/register.lua");

/// What the store keeps of an invite code.
pub(crate) fn invite_code_hash(code: &[u8; 10]) -> [u8; 32] {
    sha256(code)
}

/// Why a request of a 1.14d player is refused: the wire reasons a store can find. A refusal changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClassicRefusal {
    /// Unknown, used, expired or revoked.
    BadCode,
    /// Unknown or revoked, or the account is no longer bound to the identity of link time.
    UnknownDevice,
    AccountNameTaken,
    /// Also a name other than the one a `for_account` invite is for.
    InvalidName,
    /// The invited account is closed.
    Banned,
    OwnerProofStale,
    /// The device key was used before, or the account is not bound to the owner who asks.
    NotAllowed,
    TooManyDevices,
    /// The operator has not confirmed the device list since a database restore.
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DevicePrincipal {
    /// `entitlements` are those of the owner's recorded proof.
    Linked {
        user_hash: [u8; 32],
        entitlements: u32,
    },
    Invited {
        principal_id: Id16,
    },
}

impl DevicePrincipal {
    pub(crate) fn identity_ref(&self) -> Id16 {
        match self {
            Self::Linked { user_hash, .. } => identity_ref(user_hash),
            Self::Invited { principal_id } => d2_tickets::identity_ref_from_invited(principal_id),
        }
    }
}

/// Who a valid device key is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceHolder {
    pub account_key: String,
    pub principal: DevicePrincipal,
    pub device_key: DeviceKey,
    pub device_ref: DeviceRef,
}

/// The one rule for whether a device may act now: sign-in, grant and take all ask it.
pub(crate) fn valid_device(
    s: &mut dyn LinkStore,
    now: Ts,
    device_key: &DeviceKey,
    proof_max_age: Duration,
) -> TxResult<Result<DeviceHolder, ClassicRefusal>> {
    if s.restore_hold()? {
        return Ok(Err(ClassicRefusal::Unavailable));
    }
    let Some(device) = s.device(device_key)? else {
        return Ok(Err(ClassicRefusal::UnknownDevice));
    };
    let principal = if let Some(user_hash) = device.user_hash {
        let same_binding = s
            .binding(&device.account_key)?
            .is_some_and(|b| b.covers(&device));
        if device.revoked_at.is_some() || !same_binding {
            return Ok(Err(ClassicRefusal::UnknownDevice));
        }
        let Some(proof) = fresh_proof(s, now, &device.account_key, &user_hash, proof_max_age)?
        else {
            return Ok(Err(ClassicRefusal::OwnerProofStale));
        };
        DevicePrincipal::Linked {
            user_hash,
            entitlements: proof.entitlements,
        }
    } else {
        let account = s
            .invited_account(&device.account_key)?
            .ok_or(TxError::Invalid("device of an unknown invited account"))?;
        if account.closed_at.is_some() {
            return Ok(Err(ClassicRefusal::Banned));
        }
        if device.revoked_at.is_some() {
            return Ok(Err(ClassicRefusal::UnknownDevice));
        }
        DevicePrincipal::Invited {
            principal_id: account.principal_id,
        }
    };
    Ok(Ok(holder(&device, principal)))
}

fn holder(device: &Device, principal: DevicePrincipal) -> DeviceHolder {
    DeviceHolder {
        account_key: device.account_key.clone(),
        principal,
        device_key: device.device_key,
        device_ref: device.device_ref,
    }
}

/// The recorded proof of this identity, if it is at most `max_age` old.
fn fresh_proof(
    s: &mut dyn LinkStore,
    now: Ts,
    account_key: &str,
    user_hash: &[u8; 32],
    max_age: Duration,
) -> TxResult<Option<OwnerProof>> {
    Ok(s.owner_proof(account_key)?
        .filter(|p| p.user_hash == *user_hash && p.proved_at >= now.minus(max_age)))
}

fn new_device(
    device_key: DeviceKey,
    account_key: &str,
    user_hash: Option<[u8; 32]>,
    label: &str,
    now: Ts,
) -> TxResult<Device> {
    if label.len() > MAX_LABEL || label.chars().any(char::is_control) {
        return Err(TxError::Invalid("device label is not valid"));
    }
    Ok(Device {
        device_key,
        device_ref: d2_tickets::device_ref(&device_key),
        account_key: account_key.to_owned(),
        user_hash,
        label: label.to_owned(),
        linked_at: now,
        last_used_at: now,
        revoked_at: None,
    })
}

// ---- invites ---------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InviteSpec {
    /// [`invite_code_hash`]; the code itself never comes here.
    pub code_hash: [u8; 32],
    pub issuer: String,
    pub note: Option<String>,
    pub ttl: Duration,
    /// A new device key for this invited account.
    pub for_account: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum InviteCreated {
    Created(Invite),
    /// `for_account` is no invited account.
    NoSuchAccount,
    AccountClosed,
}

pub(crate) fn t_invite_create(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    spec: &InviteSpec,
) -> TxResult<InviteCreated> {
    if !(1..=64).contains(&spec.issuer.chars().count())
        || spec.issuer.chars().any(char::is_control)
        || spec.note.as_deref().is_some_and(|n| !dev_menu_note_ok(n))
        || spec.ttl.is_zero()
        || spec.ttl > MAX_INVITE_TTL
    {
        return Err(TxError::Invalid("invite is not valid"));
    }
    if let Some(account_key) = &spec.for_account {
        match s.invited_account(account_key)? {
            None => return Ok(InviteCreated::NoSuchAccount),
            Some(account) if account.closed_at.is_some() => {
                return Ok(InviteCreated::AccountClosed);
            }
            Some(_) => {}
        }
    }
    let mut invite = Invite {
        invite_id: 0,
        code_hash: spec.code_hash,
        issuer: spec.issuer.clone(),
        note: spec.note.clone(),
        for_account: spec.for_account.clone(),
        created_at: ctx.now,
        expires_at: ctx.now.plus(spec.ttl),
        redeemed_at: None,
        redeemed_by: None,
        revoked_at: None,
    };
    invite.invite_id = s.insert_invite(&invite)?;
    Ok(InviteCreated::Created(invite))
}

impl Invite {
    pub(crate) fn open(&self, now: Ts) -> bool {
        self.redeemed_at.is_none() && self.revoked_at.is_none() && now < self.expires_at
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RedeemReq {
    pub code_hash: [u8; 32],
    /// As the player typed it.
    pub account: String,
    pub device_key: DeviceKey,
    pub label: String,
    /// Fresh random bytes; used only when the invite makes a new account.
    pub principal_id: Id16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Redeemed {
    pub holder: DeviceHolder,
    /// What the new key of an existing account replaced; empty for a new account.
    pub replaced: SeatsEnded,
}

/// The account, its login marker, the device and the use of the invite are one transaction.
pub(crate) fn t_redeem(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    req: &RedeemReq,
) -> TxResult<Result<Redeemed, ClassicRefusal>> {
    let now = ctx.now;
    if s.restore_hold()? {
        return Ok(Err(ClassicRefusal::Unavailable));
    }
    let Some(mut invite) = s.invite_by_hash(&req.code_hash)?.filter(|i| i.open(now)) else {
        return Ok(Err(ClassicRefusal::BadCode));
    };
    let account_key = req.account.to_ascii_lowercase();
    if account_key.len() > MAX_INVITED_NAME || !account_key_ok(&account_key) {
        return Ok(Err(ClassicRefusal::InvalidName));
    }
    let device = new_device(req.device_key, &account_key, None, &req.label, now)?;
    let (principal_id, replaced) = match &invite.for_account {
        Some(name) if *name != account_key => return Ok(Err(ClassicRefusal::InvalidName)),
        Some(_) => {
            let account = s
                .invited_account(&account_key)?
                .ok_or(TxError::Invalid("invite for an unknown invited account"))?;
            if account.closed_at.is_some() {
                return Ok(Err(ClassicRefusal::Banned));
            }
            if s.device(&req.device_key)?.is_some() {
                return Ok(Err(ClassicRefusal::NotAllowed));
            }
            let replaced = end_devices(s, ctx, &account_key, None, SeatEndReason::DeviceRevoked)?;
            if !s.insert_device(&device)? {
                return Err(TxError::Invalid("device ref is taken"));
            }
            (account.principal_id, replaced)
        }
        None => {
            // Undoes the registration when the device key turns out to be a used one.
            s.savepoint("redeem")?;
            let refusal = if !register_marker(s, now, &account_key)? {
                Some(ClassicRefusal::AccountNameTaken)
            } else {
                s.put_invited_account(&InvitedAccount {
                    account_key: account_key.clone(),
                    principal_id: req.principal_id,
                    invite_id: invite.invite_id,
                    created_at: now,
                    closed_at: None,
                    close_reason: None,
                })?;
                (!s.insert_device(&device)?).then_some(ClassicRefusal::NotAllowed)
            };
            if refusal.is_some() {
                s.rollback_to("redeem")?;
            }
            s.release_savepoint("redeem")?;
            if let Some(refusal) = refusal {
                return Ok(Err(refusal));
            }
            (req.principal_id, SeatsEnded::default())
        }
    };
    invite.redeemed_at = Some(now);
    invite.redeemed_by = Some(account_key);
    s.update_invite(&invite)?;
    Ok(Ok(Redeemed {
        holder: holder(&device, DevicePrincipal::Invited { principal_id }),
        replaced,
    }))
}

/// Today's registration with a marker for a verifier: `false` when the name has a login, characters or a live seat.
fn register_marker(s: &mut dyn LinkStore, now: Ts, account_key: &str) -> TxResult<bool> {
    // A binding without a login is an owner's name too.
    if s.binding(account_key)?.is_some() {
        return Ok(false);
    }
    let scopes = GatewayScopes {
        accounts: [account_key.to_owned()].into(),
        ..GatewayScopes::default()
    };
    let Ok(token) = gateway_fence(s, now, &scopes)? else {
        return Ok(false);
    };
    let cmd = [
        b"EVAL".to_vec(),
        REGISTER.to_vec(),
        b"2".to_vec(),
        format!("realmd:gateway:account:{account_key}").into_bytes(),
        format!("realmd:chars:{account_key}").into_bytes(),
        INVITED_MARKER.to_vec(),
    ];
    match s.kv(&token, &cmd)?.map_err(TxError::Invalid)? {
        Reply::Int(1) => Ok(true),
        Reply::Int(0) => Ok(false),
        _ => Err(TxError::Invalid("unexpected answer of the registration")),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum InviteRevoked {
    Unknown,
    /// It was not redeemed and never can be now.
    Voided,
    AlreadyRevoked,
    /// Redeemed: the account it made is closed.
    AccountClosed {
        account_key: String,
        ended: SeatsEnded,
    },
    /// It gave an existing account a new key. Nothing was changed: revoke that device instead.
    NewKeyOf {
        account_key: String,
    },
}

pub(crate) fn t_invite_revoke(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    invite_id: i64,
) -> TxResult<InviteRevoked> {
    let Some(mut invite) = s.invite(invite_id)? else {
        return Ok(InviteRevoked::Unknown);
    };
    if invite.revoked_at.is_some() {
        return Ok(InviteRevoked::AlreadyRevoked);
    }
    let redeemed_by = invite.redeemed_by.clone();
    if let Some(account_key) = &redeemed_by
        && invite.for_account.is_some()
    {
        return Ok(InviteRevoked::NewKeyOf {
            account_key: account_key.clone(),
        });
    }
    invite.revoked_at = Some(ctx.now);
    s.update_invite(&invite)?;
    let Some(account_key) = redeemed_by else {
        return Ok(InviteRevoked::Voided);
    };
    let ended = close_account(s, ctx, &account_key, SeatEndReason::InviteRevoked)?
        .ok_or(TxError::Invalid("redeemed invite without its account"))?;
    Ok(InviteRevoked::AccountClosed { account_key, ended })
}

// ---- owners and their devices ----------------------------------------------

/// Record a good `0xE6` proof; `false` when the account is not bound to that identity.
pub(crate) fn t_owner_proof(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
    user_hash: [u8; 32],
    entitlements: u32,
) -> TxResult<bool> {
    if s.binding(account_key)?
        .is_none_or(|b| b.user_hash != user_hash)
    {
        return Ok(false);
    }
    s.put_owner_proof(&OwnerProof {
        account_key: account_key.to_owned(),
        user_hash,
        entitlements,
        proved_at: ctx.now,
    })?;
    Ok(true)
}

/// The account's binding, if it is still the one of `owner`: only then may they do anything with the account.
fn owned(
    s: &mut dyn LinkStore,
    account_key: &str,
    owner: &[u8; 32],
) -> TxResult<Result<Binding, ClassicRefusal>> {
    Ok(s.binding(account_key)?
        .filter(|b| b.user_hash == *owner)
        .ok_or(ClassicRefusal::NotAllowed))
}

pub(crate) fn t_owner_check(
    s: &mut dyn LinkStore,
    account_key: &str,
    owner: &[u8; 32],
) -> TxResult<Result<(), ClassicRefusal>> {
    Ok(owned(s, account_key, owner)?.map(drop))
}

/// The live devices that `owner` linked. An older gateway leaves those of an earlier binding unrevoked.
pub(crate) fn t_owner_devices(
    s: &mut dyn LinkStore,
    account_key: &str,
    owner: &[u8; 32],
) -> TxResult<Result<Vec<Device>, ClassicRefusal>> {
    Ok(match owned(s, account_key, owner)? {
        Ok(binding) => Ok(live_devices_of(s, &binding)?),
        Err(refusal) => Err(refusal),
    })
}

fn live_devices_of(s: &mut dyn LinkStore, binding: &Binding) -> TxResult<Vec<Device>> {
    let mut devices = s.devices_of(&binding.account_key)?;
    devices.retain(|d| d.revoked_at.is_none() && binding.covers(d));
    Ok(devices)
}

/// [`t_device_revoke`] for `owner`, who reaches only the devices of their own binding.
pub(crate) fn t_owner_device_revoke(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
    owner: &[u8; 32],
    device_ref: &DeviceRef,
) -> TxResult<Result<SeatsEnded, ClassicRefusal>> {
    let binding = match owned(s, account_key, owner)? {
        Ok(binding) => binding,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let theirs = s
        .devices_of(account_key)?
        .iter()
        .any(|d| d.device_ref == *device_ref && binding.covers(d));
    if !theirs {
        return Ok(Err(ClassicRefusal::UnknownDevice));
    }
    Ok(t_device_revoke(s, ctx, account_key, device_ref)?.ok_or(ClassicRefusal::UnknownDevice))
}

/// Link a device to the account of `owner`, whose code it claimed.
pub(crate) fn t_device_link(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
    owner: &[u8; 32],
    device_key: DeviceKey,
    label: &str,
    proof_max_age: Duration,
) -> TxResult<Result<DeviceHolder, ClassicRefusal>> {
    if s.restore_hold()? {
        return Ok(Err(ClassicRefusal::Unavailable));
    }
    let Some(binding) = s.binding(account_key)? else {
        return Ok(Err(ClassicRefusal::OwnerProofStale));
    };
    // Somebody else got the account since the code was shown.
    if binding.user_hash != *owner {
        return Ok(Err(ClassicRefusal::NotAllowed));
    }
    let Some(proof) = fresh_proof(s, ctx.now, account_key, owner, proof_max_age)? else {
        return Ok(Err(ClassicRefusal::OwnerProofStale));
    };
    if live_devices_of(s, &binding)?.len() >= MAX_DEVICES {
        return Ok(Err(ClassicRefusal::TooManyDevices));
    }
    let device = new_device(
        device_key,
        account_key,
        Some(proof.user_hash),
        label,
        ctx.now,
    )?;
    if !s.insert_device(&device)? {
        return Ok(Err(ClassicRefusal::NotAllowed));
    }
    Ok(Ok(holder(
        &device,
        DevicePrincipal::Linked {
            user_hash: proof.user_hash,
            entitlements: proof.entitlements,
        },
    )))
}

pub(crate) fn t_device_sign_in(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    device_key: &DeviceKey,
    proof_max_age: Duration,
) -> TxResult<Result<DeviceHolder, ClassicRefusal>> {
    let found = valid_device(s, ctx.now, device_key, proof_max_age)?;
    if found.is_ok()
        && let Some(mut device) = s.device(device_key)?
    {
        device.last_used_at = ctx.now;
        s.update_device(&device)?;
    }
    Ok(found)
}

/// What a revocation or closing reached, for the hub: sessions to close by key, seats to end by lease.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SeatsEnded {
    pub devices: Vec<DeviceKey>,
    /// Every seat the node may still hold, the cancelled offers (now `released`) included.
    pub leases: Vec<Lease>,
    /// The account that no longer belongs to its owner, whose own sessions and link code end too.
    pub unbound: Option<String>,
}

/// `None` when the account has no such device. Repeating it changes no time and names the live seats again.
pub(crate) fn t_device_revoke(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
    device_ref: &DeviceRef,
) -> TxResult<Option<SeatsEnded>> {
    let ended = end_devices(
        s,
        ctx,
        account_key,
        Some(device_ref),
        SeatEndReason::DeviceRevoked,
    )?;
    Ok((!ended.devices.is_empty()).then_some(ended))
}

/// `None` when this is no invited account. The name stays taken for good.
pub(crate) fn t_account_close(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
) -> TxResult<Option<SeatsEnded>> {
    close_account(s, ctx, account_key, SeatEndReason::AccountClosed)
}

fn close_account(
    s: &mut dyn LinkStore,
    ctx: &Ctx<'_>,
    account_key: &str,
    reason: SeatEndReason,
) -> TxResult<Option<SeatsEnded>> {
    let Some(mut account) = s.invited_account(account_key)? else {
        return Ok(None);
    };
    if account.closed_at.is_none() {
        account.closed_at = Some(ctx.now);
        account.close_reason = Some(reason as i16);
        s.put_invited_account(&account)?;
    }
    end_devices(s, ctx, account_key, None, reason).map(Some)
}

/// Revoke one device of the account or all of them, and ask for the end of the seats they hold.
fn end_devices(
    s: &mut dyn LinkStore,
    ctx: &Ctx<'_>,
    account_key: &str,
    only: Option<&DeviceRef>,
    reason: SeatEndReason,
) -> TxResult<SeatsEnded> {
    let mut ended = SeatsEnded::default();
    for mut device in s.devices_of(account_key)? {
        if only.is_some_and(|r| *r != device.device_ref) {
            continue;
        }
        if device.revoked_at.is_none() {
            device.revoked_at = Some(ctx.now);
            s.update_device(&device)?;
        }
        ended.devices.push(device.device_key);
    }
    for mut lease in s.live_leases_for(&[account_key.to_owned()], &[])? {
        let theirs = lease
            .device_key
            .as_ref()
            .is_some_and(|key| ended.devices.iter().any(|d| d[..] == key[..]));
        if !theirs || !lease.live(ctx.now) {
            continue;
        }
        // The first time counts for the `LeaseRevoked` rule, so nothing may move it.
        if lease.seat_end_at.is_none() {
            lease.seat_end_at = Some(ctx.now);
            lease.seat_end_reason = Some(reason as i16);
        }
        if lease.state == LeaseState::Offered {
            end_lease(s, ctx, &mut lease, EndState::Released)?;
        } else {
            s.put_lease(&lease)?;
        }
        ended.leases.push(lease);
    }
    Ok(ended)
}

// ---- the end of a seat -----------------------------------------------------

/// How long a node has for a `SeatEnd` before the hub may use `LeaseRevoked`.
const SEAT_END_LIMIT: Duration = Duration::from_secs(120);
/// The node's present link must have been up this long by then.
const SEAT_END_LINK: Duration = Duration::from_secs(30);
/// From here on the state of the link no longer counts.
const SEAT_END_LAST: Duration = Duration::from_secs(300);

/// Whether a node that still holds the seat `since` its first `SeatEnd` counts as broken. `link_up` is the age of
/// the node's present link. `LeaseRevoked` costs the whole game its progress, so nothing else may lead to it here.
pub(crate) fn seat_end_overdue(since: Duration, link_up: Option<Duration>) -> bool {
    since >= SEAT_END_LAST
        || (since >= SEAT_END_LIMIT && link_up.is_some_and(|up| up >= SEAT_END_LINK))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SeatEndDue {
    pub lease: Lease,
    pub reason: SeatEndReason,
    /// Time since the first `SeatEnd`, for [`seat_end_overdue`].
    pub since: Duration,
}

/// Every live seat the node has to let go, for the sweep that repeats `SeatEnd`.
pub(crate) fn t_seat_ends(s: &mut dyn LinkStore, ctx: &mut Ctx<'_>) -> TxResult<Vec<SeatEndDue>> {
    let mut due = Vec::new();
    for lease in s.ending_leases()? {
        let (Some(at), Some(code)) = (lease.seat_end_at, lease.seat_end_reason) else {
            continue;
        };
        if !lease.live(ctx.now) {
            continue;
        }
        due.push(SeatEndDue {
            reason: seat_end_reason(code)?,
            since: age(ctx.now, at),
            lease,
        });
    }
    Ok(due)
}

pub(crate) fn age(now: Ts, at: Ts) -> Duration {
    Duration::from_micros(u64::try_from(now.0.saturating_sub(at.0)).unwrap_or(0))
}

fn seat_end_reason(code: i16) -> TxResult<SeatEndReason> {
    u8::try_from(code)
        .ok()
        .and_then(|code| SeatEndReason::from_code(code).ok())
        .ok_or(TxError::Invalid("stored seat end reason is unknown"))
}

/// Take the seat from a node that did not let go; the caller then sends `LeaseRevoked`.
/// `None` unless the seat still lives and [`seat_end_overdue`] holds at this moment.
pub(crate) fn t_seat_end_revoke(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    lease_id: i64,
    epoch: i64,
    link_up: Option<Duration>,
) -> TxResult<Option<Lease>> {
    let Some(mut lease) = s.lease(lease_id)? else {
        return Ok(None);
    };
    let overdue = lease
        .seat_end_at
        .is_some_and(|at| seat_end_overdue(age(ctx.now, at), link_up));
    if lease.lease_epoch != epoch || !lease.live(ctx.now) || !overdue {
        return Ok(None);
    }
    end_lease(s, ctx, &mut lease, EndState::Revoked)?;
    Ok(Some(lease))
}

// ---- restore and status ----------------------------------------------------

/// Redemptions and revocations since the backup are gone: void what is open and hold every device until
/// [`t_confirm_restore`]. A realm that never used any of this stays as it is.
pub(crate) fn restore_classic(s: &mut dyn LinkStore, now: Ts) -> TxResult<()> {
    let invites = s.invites()?;
    // An invited account always has its invite.
    let used = !invites.is_empty() || !s.live_devices()?.is_empty();
    for mut invite in invites {
        if invite.redeemed_at.is_none() && invite.revoked_at.is_none() {
            invite.revoked_at = Some(now);
            s.update_invite(&invite)?;
        }
    }
    if used {
        s.set_restore_hold(true)?;
    }
    Ok(())
}

/// The operator has looked through the devices; `false` when nothing was held.
pub(crate) fn t_confirm_restore(s: &mut dyn LinkStore) -> TxResult<bool> {
    let held = s.restore_hold()?;
    if held {
        s.set_restore_hold(false)?;
    }
    Ok(held)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClassicStatus {
    pub restore_hold: bool,
    pub open_invites: usize,
    /// Devices that are not revoked.
    pub devices: usize,
    /// Live 1.14d seats; 0 means an older gateway may take over.
    pub leases: usize,
    /// Those of them that a node was asked to end.
    pub ending: usize,
}

pub(crate) fn t_classic_status(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
) -> TxResult<ClassicStatus> {
    let now = ctx.now;
    let mut leases = s.all_live_leases()?;
    leases.retain(|l| l.classic && l.live(now));
    Ok(ClassicStatus {
        restore_hold: s.restore_hold()?,
        open_invites: s.invites()?.iter().filter(|i| i.open(now)).count(),
        devices: s.live_devices()?.len(),
        ending: leases.iter().filter(|l| l.seat_end_at.is_some()).count(),
        leases: leases.len(),
    })
}
