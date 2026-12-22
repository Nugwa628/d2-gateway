use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use d2_bnet::{
    bncs_client as bc,
    bncs_server::{
        self as bs, EnrollCommunityNodeError, MAX_ENROLL_BUNDLE_LEN, MAX_ENROLL_ENDPOINT_LEN,
    },
    mcp_client::is_valid_region_id,
    mcp_server::MAX_REGION_LABEL_LEN,
};
use d2_link::{HEARTBEAT_INTERVAL_MS, LINK_PROTOCOL_VERSION, LinkBundle, REMOTE_FENCE_MARGIN_MS};
use subtle::ConstantTimeEq;

use super::VerifiedIdentity;
use crate::{
    native::link_pg::{
        TxError,
        link::CommunityEnrollSpec,
        tx::admin::{HOSTING_REVOKED, NODE_REVOKED, Revoked},
    },
    realm::link::LinkHub,
};

const MAX_ENROLLS_PER_WINDOW: usize = 5;
const RATE_WINDOW: Duration = Duration::from_secs(10 * 60);
const MAX_RATE_KEYS: usize = 16_384;
const MAX_COMMUNITY_SEATS: u16 = 64;
/// `expires_at_unix` of an enrollment that never expires. Launcher 1.1.0 schedules its next renewal from this
/// value and treats one that is not in the future (`0` included) as "renew now", so it has to be the largest.
const NEVER_EXPIRES_UNIX: u64 = u64::MAX;

pub(in crate::realm::gateway) struct EnrollRateLimiter {
    window: Duration,
    max_per_window: usize,
    max_keys: usize,
    buckets: Mutex<HashMap<[u8; 32], VecDeque<Instant>>>,
}

impl EnrollRateLimiter {
    pub(in crate::realm::gateway) fn new() -> Self {
        Self::with_params(RATE_WINDOW, MAX_ENROLLS_PER_WINDOW, MAX_RATE_KEYS)
    }

    fn with_params(window: Duration, max_per_window: usize, max_keys: usize) -> Self {
        Self {
            window,
            max_per_window,
            max_keys: max_keys.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub(in crate::realm::gateway) fn admit(&self, identity_hash: [u8; 32]) -> bool {
        self.admit_at(identity_hash, Instant::now())
    }

    fn admit_at(&self, identity_hash: [u8; 32], now: Instant) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(times) = buckets.get_mut(&identity_hash) {
            prune_queue(times, now, self.window);
            if times.len() >= self.max_per_window {
                return false;
            }
            times.push_back(now);
            return true;
        }
        if buckets.len() >= self.max_keys {
            buckets.retain(|_, times| {
                prune_queue(times, now, self.window);
                !times.is_empty()
            });
            if buckets.len() >= self.max_keys
                && let Some(oldest) = buckets
                    .iter()
                    .min_by_key(|(_, times)| times.back().copied())
                    .map(|(k, _)| *k)
            {
                buckets.remove(&oldest);
            }
        }
        let mut times = VecDeque::with_capacity(self.max_per_window);
        times.push_back(now);
        buckets.insert(identity_hash, times);
        true
    }
}

fn prune_queue(times: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while times
        .front()
        .is_some_and(|&ts| now.saturating_duration_since(ts) >= window)
    {
        times.pop_front();
    }
}

#[derive(Clone)]
pub(in crate::realm::gateway) struct EnrollContext {
    hub: LinkHub,
    limiter: Arc<EnrollRateLimiter>,
}

impl EnrollContext {
    pub(in crate::realm::gateway) fn new(hub: LinkHub) -> Self {
        Self {
            hub,
            limiter: Arc::new(EnrollRateLimiter::new()),
        }
    }

    /// Close the links of nodes that a logon just revoked.
    pub(super) fn enforce(&self, revoked: &Revoked) {
        if let Err(error) = self.hub.enforce(revoked) {
            // The links are closed by now, and the periodic certificate sync tries again.
            eprintln!("link: the certificate list was not reloaded yet: {error}");
        }
    }
}

fn err(code: EnrollCommunityNodeError, message: impl Into<String>) -> bs::EnrollCommunityNode {
    bs::EnrollCommunityNode::Err {
        code,
        message: message.into(),
    }
}

pub(super) fn identity_required() -> bs::EnrollCommunityNode {
    err(
        EnrollCommunityNodeError::IdentityRequired,
        "verified Battle.net identity proof required",
    )
}

pub(super) fn handle(
    req: bc::EnrollCommunityNode,
    account: Option<&str>,
    identity: Option<&VerifiedIdentity>,
    is_quic: bool,
    ctx: Option<&EnrollContext>,
) -> bs::EnrollCommunityNode {
    let (Some(account), Some(verified)) = (account, identity) else {
        return identity_required();
    };
    if !is_quic {
        return err(
            EnrollCommunityNodeError::IdentityRequired,
            "QUIC session required",
        );
    }
    let Some(ctx) = ctx else {
        return err(
            EnrollCommunityNodeError::Disabled,
            "community node enrollment is not enabled on this gateway",
        );
    };
    let expected_manifest = ctx.hub.manifest_digest();
    if !bool::from(req.mod_manifest_sha256.ct_eq(&expected_manifest)) {
        return err(
            EnrollCommunityNodeError::ManifestMismatch,
            "mod manifest digest mismatch",
        );
    }
    if !is_valid_region_id(&req.region) {
        return err(EnrollCommunityNodeError::InvalidRegion, "invalid region id");
    }
    let sanitized_label = req.label.trim();
    if sanitized_label.is_empty()
        || sanitized_label.len() > MAX_REGION_LABEL_LEN
        || req.label.chars().any(char::is_control)
    {
        return err(
            EnrollCommunityNodeError::InvalidLabel,
            "invalid node label",
        );
    }
    if req.max_seats == 0 {
        return err(
            EnrollCommunityNodeError::InvalidMaxSeats,
            "max_seats must be at least 1",
        );
    }
    let clamped_seats = req.max_seats.min(MAX_COMMUNITY_SEATS);
    if req.node_fp == [0u8; 32] {
        return err(
            EnrollCommunityNodeError::InternalError,
            "invalid node certificate fingerprint",
        );
    }
    if !ctx.limiter.admit(verified.user_hash) {
        return err(
            EnrollCommunityNodeError::RateLimited,
            "community enrollment rate limit exceeded",
        );
    }
    let Some(hub_fp) = ctx.hub.hub_fp() else {
        return err(
            EnrollCommunityNodeError::Disabled,
            "community node enrollment endpoint is not configured",
        );
    };
    let Some(hub_endpoint) = ctx.hub.hub_endpoint() else {
        return err(
            EnrollCommunityNodeError::Disabled,
            "community node enrollment endpoint is not configured",
        );
    };
    if hub_endpoint.is_empty()
        || hub_endpoint.len() > MAX_ENROLL_ENDPOINT_LEN
        || hub_endpoint.chars().any(char::is_control)
    {
        return err(
            EnrollCommunityNodeError::InternalError,
            "invalid hub enrollment endpoint",
        );
    }
    let hub_addrs = ctx.hub.hub_addrs();
    if hub_addrs.is_empty() {
        return err(
            EnrollCommunityNodeError::Disabled,
            "community node enrollment address is not configured",
        );
    }
    let Some(ticket_verify_key) = ctx.hub.active_ticket_verify_key() else {
        return err(
            EnrollCommunityNodeError::Disabled,
            "ticket signing key is not configured",
        );
    };

    let spec = CommunityEnrollSpec {
        owner_identity_hash: verified.user_hash,
        host_name: account.to_owned(),
        node_fp: req.node_fp,
        region: req.region,
        label: sanitized_label.to_owned(),
        max_seats: clamped_seats,
    };
    let enrolled = match ctx.hub.link().with(|l| l.enroll_community_node(&spec)) {
        Ok(enrolled) => enrolled,
        Err(TxError::Invalid(HOSTING_REVOKED)) => {
            return err(EnrollCommunityNodeError::AccountBanned, HOSTING_REVOKED);
        }
        Err(TxError::Invalid(NODE_REVOKED)) => {
            return err(
                EnrollCommunityNodeError::AccountBanned,
                "community node has been revoked by an operator",
            );
        }
        Err(TxError::Invalid(why)) if why.contains("already enrolled") => {
            return err(EnrollCommunityNodeError::NodeLimitReached, why);
        }
        Err(TxError::Busy(msg)) if msg.contains("no free community") => {
            return err(
                EnrollCommunityNodeError::NodeLimitReached,
                "no free community node slot available",
            );
        }
        Err(TxError::Invalid(why)) => {
            return err(EnrollCommunityNodeError::InternalError, why);
        }
        Err(_) => {
            return err(
                EnrollCommunityNodeError::InternalError,
                "community node enrollment failed",
            );
        }
    };

    if enrolled.cert_rotated {
        ctx.hub.disconnect_node(&enrolled.node_id);
    }
    if ctx.hub.reload_certs().is_err() {
        return err(
            EnrollCommunityNodeError::InternalError,
            "failed to reload node certificates",
        );
    }

    let max_sub = enrolled.lease_ttl_ms.saturating_sub(1).max(1);
    let bundle = LinkBundle {
        version: LINK_PROTOCOL_VERSION,
        node_id: enrolled.node_id.clone(),
        gsid: u32::from(enrolled.gsid),
        hub_addrs,
        hub_cert_sha256: hub_fp,
        node_cert_sha256: req.node_fp,
        lease_ttl_ms: enrolled.lease_ttl_ms,
        fence_margin_ms: REMOTE_FENCE_MARGIN_MS.min(max_sub),
        heartbeat_ms: HEARTBEAT_INTERVAL_MS.min(max_sub),
    };
    let Ok(bundle_text) = bundle.encode_text() else {
        return err(
            EnrollCommunityNodeError::InternalError,
            "failed to encode node bundle",
        );
    };
    if bundle_text.len() > MAX_ENROLL_BUNDLE_LEN {
        return err(
            EnrollCommunityNodeError::InternalError,
            "encoded node bundle exceeds wire limit",
        );
    }

    bs::EnrollCommunityNode::Ok {
        node_id: enrolled.node_id,
        gsid: enrolled.gsid,
        expires_at_unix: NEVER_EXPIRES_UNIX,
        hub_endpoint,
        hub_fp,
        ticket_verify_key,
        bundle: bundle_text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_enforces_rolling_window_and_bounded_keys() {
        let limiter = EnrollRateLimiter::with_params(Duration::from_secs(600), 5, 3);
        let t0 = Instant::now();
        let a = [0x11; 32];
        let b = [0x22; 32];
        let c = [0x33; 32];
        let d = [0x44; 32];

        for _ in 0..5 {
            assert!(limiter.admit_at(a, t0));
        }
        assert!(!limiter.admit_at(a, t0 + Duration::from_secs(599)));
        assert!(limiter.admit_at(a, t0 + Duration::from_secs(600)));

        assert!(limiter.admit_at(b, t0 + Duration::from_secs(10)));
        assert!(limiter.admit_at(c, t0 + Duration::from_secs(20)));
        assert!(limiter.admit_at(d, t0 + Duration::from_secs(30)));
        assert_eq!(limiter.buckets.lock().unwrap().len(), 3);
    }
}
