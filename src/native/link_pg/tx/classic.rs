// SPDX-License-Identifier: AGPL-3.0-or-later

//! Seats of 1.14d players: whose they are, closed accounts and the end of a seat.

use std::time::Duration;

use super::{Ctx, end_lease, identity_ref};
use crate::native::{
    FenceToken, Reply,
    link_pg::{model::*, store::LinkStore},
};

pub(crate) use d2_link::SeatEndReason;

/// What a closed account has in the place of a password verifier.
pub(crate) const CLOSED_MARKER: &[u8] = b"closed:v1";
// Older gateways compare a 20-byte value with a client's proof, and refuse the logon at any other length.
const _: () = assert!(CLOSED_MARKER.len() != 20);

fn login_key(account_key: &str) -> Bytes {
    format!("realmd:gateway:account:{account_key}").into_bytes()
}

/// The stored login of the account: a verifier or [`CLOSED_MARKER`].
fn login(s: &mut dyn LinkStore, account_key: &str) -> TxResult<Option<Bytes>> {
    match s.kv_read(&[b"GET".to_vec(), login_key(account_key)])? {
        Ok(Reply::Bulk(value)) => Ok(Some(value)),
        Ok(Reply::Nil) => Ok(None),
        Ok(_) => Err(TxError::Invalid("stored login is not a string")),
        Err(why) => Err(TxError::Invalid(why)),
    }
}

pub(crate) fn account_closed(s: &mut dyn LinkStore, account_key: &str) -> TxResult<bool> {
    Ok(login(s, account_key)?.as_deref() == Some(CLOSED_MARKER))
}

/// Who a 1.14d player is: the Battle.net identity their account is bound to, else the account itself.
pub(crate) fn classic_identity(s: &mut dyn LinkStore, account_key: &str) -> TxResult<Id16> {
    Ok(s.binding(account_key)?.map_or_else(
        || d2_tickets::identity_ref_from_classic(account_key),
        |binding| identity_ref(&binding.user_hash),
    ))
}

/// What the end of an account's sessions reached, for the hub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccountEnded {
    pub account_key: String,
    /// The 1.14d seats a node may still hold, the cancelled offers (now `released`) included.
    pub seats: Vec<Lease>,
    /// Seats of D2R clients that play on.
    pub playing: usize,
}

/// `None` when there is no such account. Repeating it changes no time and names the live seats again.
pub(crate) fn t_account_close(
    s: &mut dyn LinkStore,
    ctx: &mut Ctx<'_>,
    account_key: &str,
) -> TxResult<Option<AccountEnded>> {
    let Some(login) = login(s, account_key)? else {
        return Ok(None);
    };
    if login != CLOSED_MARKER {
        let set = [
            b"SET".to_vec(),
            login_key(account_key),
            CLOSED_MARKER.to_vec(),
        ];
        s.kv(&FenceToken::from_account_close(), &set)?
            .map_err(TxError::Invalid)?;
    }
    let mut ended = AccountEnded {
        account_key: account_key.to_owned(),
        seats: Vec::new(),
        playing: 0,
    };
    for mut lease in s.live_leases_for(&[account_key.to_owned()], &[])? {
        if !lease.live(ctx.now) {
            continue;
        }
        // The first time counts for the `LeaseRevoked` rule, so nothing may move it.
        if lease.classic && lease.seat_end_at.is_none() {
            lease.seat_end_at = Some(ctx.now);
            lease.seat_end_reason = Some(SeatEndReason::AccountClosed as i16);
        }
        if lease.state == LeaseState::Offered {
            end_lease(s, ctx, &mut lease, EndState::Released)?;
        } else if lease.classic {
            s.put_lease(&lease)?;
        } else {
            ended.playing += 1;
        }
        if lease.classic {
            ended.seats.push(lease);
        }
    }
    Ok(Some(ended))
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClassicStatus {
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
        ending: leases.iter().filter(|l| l.seat_end_at.is_some()).count(),
        leases: leases.len(),
    })
}
