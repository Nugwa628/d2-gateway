//! The realm's Stone of Jordan sale ledger (`realmd:soj:<scope>`) as a node reads it: the head and the walks since a sale.

use std::collections::BTreeMap;

use crate::native::{
    link_pg::{model::*, store::LinkStore},
    soj,
};

/// Where the ledger stands: `sold` sales counted so far, and whether a walk happened after the polled sale.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SojPosition {
    pub sold: u32,
    pub spawned: bool,
}

fn ledger(s: &mut dyn LinkStore, scope: u32) -> TxResult<BTreeMap<Bytes, Bytes>> {
    Ok(s.soj_ledger(scope)?.unwrap_or_default())
}

/// `SojEnroll`: a new game starts at the head, so only later sales can arm it.
pub(crate) fn t_soj_enroll(s: &mut dyn LinkStore, scope: u32) -> TxResult<SojPosition> {
    let ledger = ledger(s, scope)?;
    let (sold, _) = soj::validate_head(&ledger).map_err(TxError::Invalid)?;
    Ok(SojPosition {
        sold,
        spawned: false,
    })
}

/// `SojPoll`: the head, and whether the walk epoch advanced after sale `since` (`0` is before the first sale).
pub(crate) fn t_soj_poll(s: &mut dyn LinkStore, scope: u32, since: i64) -> TxResult<SojPosition> {
    let ledger = ledger(s, scope)?;
    let (sold, epoch) = soj::validate_head(&ledger).map_err(TxError::Invalid)?;
    let since = u32::try_from(since)
        .ok()
        .filter(|&since| since <= sold)
        .ok_or(TxError::Invalid("sale cursor beyond the ledger"))?;
    let then = soj::sale_epoch(&ledger, sold, epoch, since).map_err(TxError::Invalid)?;
    Ok(SojPosition {
        sold,
        spawned: epoch > then,
    })
}
