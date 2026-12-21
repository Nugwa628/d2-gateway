//! The realm's Stone of Jordan sale ledger (`realmd:soj:<scope>`) as a node reads it: the head and the walks since a sale.

use crate::native::{
    Reply,
    link_pg::{model::*, store::LinkStore},
};

const INVALID: &str = "invalid sale ledger";

/// Where the ledger stands: `sold` sales counted so far, and whether a walk happened after the polled sale.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SojPosition {
    pub sold: u32,
    pub spawned: bool,
}

fn counter(bytes: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(bytes).ok()?;
    let value: u32 = text.parse().ok()?;
    (value.to_string() == text).then_some(value)
}

fn field(s: &mut dyn LinkStore, scope: u32, name: &[u8]) -> TxResult<Option<Bytes>> {
    let cmd = [
        b"HMGET".to_vec(),
        format!("realmd:soj:{scope}").into_bytes(),
        name.to_vec(),
    ];
    match s.kv_read(&cmd)?.map_err(TxError::Invalid)? {
        Reply::Array(fields) => match fields.as_slice() {
            [Reply::Nil] => Ok(None),
            [Reply::Bulk(bytes)] => Ok(Some(bytes.clone())),
            _ => Err(TxError::Invalid(INVALID)),
        },
        _ => Err(TxError::Invalid(INVALID)),
    }
}

/// `(sold, epoch)` of the ledger head; an empty ledger is `(0, 0)`.
fn head(s: &mut dyn LinkStore, scope: u32) -> TxResult<(u32, u32)> {
    let Some(head) = field(s, scope, b"head")? else {
        return Ok((0, 0));
    };
    let mut parts = head.split(|&b| b == b':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(sold), Some(epoch), None) => counter(sold)
            .zip(counter(epoch))
            .filter(|&(sold, _)| sold != 0)
            .ok_or(TxError::Invalid(INVALID)),
        _ => Err(TxError::Invalid(INVALID)),
    }
}

/// `SojEnroll`: a new game starts at the head, so only later sales can arm it.
pub(crate) fn t_soj_enroll(s: &mut dyn LinkStore, scope: u32) -> TxResult<SojPosition> {
    let (sold, _) = head(s, scope)?;
    Ok(SojPosition {
        sold,
        spawned: false,
    })
}

/// `SojPoll`: the head, and whether the walk epoch advanced after sale `since` (`0` is before the first sale).
pub(crate) fn t_soj_poll(s: &mut dyn LinkStore, scope: u32, since: i64) -> TxResult<SojPosition> {
    let (sold, epoch) = head(s, scope)?;
    let since = u32::try_from(since)
        .ok()
        .filter(|&since| since <= sold)
        .ok_or(TxError::Invalid("sale cursor beyond the ledger"))?;
    let then = match since {
        0 => 0,
        _ if since == sold => epoch,
        _ => field(s, scope, since.to_string().as_bytes())?
            .as_deref()
            .and_then(counter)
            .filter(|&then| then <= epoch)
            .ok_or(TxError::Invalid(INVALID))?,
    };
    Ok(SojPosition {
        sold,
        spawned: epoch > then,
    })
}
