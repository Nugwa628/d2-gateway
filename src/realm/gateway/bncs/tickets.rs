use std::{
    collections::HashMap,
    io,
    net::SocketAddrV4,
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use d2_bnet::{
    bncs_server::{self as bs, LogonRealmEx, RealmTicket},
    mcp_client::Startup,
    wire::PortBe,
};
use d2_transport::ConnId;

use super::{Principal, random_word};
use crate::{native::Claims, realm::gateway::games::Games};

const LIFETIME: Duration = Duration::from_secs(60);
const MAX_PENDING: usize = 4096;

struct Pending {
    cookie: u32,
    account: String,
    expires: Instant,
    // A QUIC ticket redeems only on the connection whose BNCS session issued it.
    conn: Option<ConnId>,
    principal: Principal,
}

/// The lobby a startup ticket opens: its account and who had signed in when the ticket was issued.
#[derive(Debug)]
pub(in crate::realm::gateway) struct McpTicket {
    pub account: Arc<str>,
    pub principal: Principal,
    pub liveness: Arc<SessionLiveness>,
}

/// What the connections of one sign-in know about whether its BNCS peer is still there.
#[derive(Debug, Default)]
pub(in crate::realm::gateway) struct SessionLiveness {
    probe_now: AtomicBool,
    dead: AtomicBool,
}

impl SessionLiveness {
    fn request_probe(&self) {
        self.probe_now.store(true, Ordering::Release);
    }

    /// Whether a probe was asked for, clearing the request.
    pub(super) fn take_probe(&self) -> bool {
        self.probe_now.swap(false, Ordering::AcqRel)
    }

    pub(super) fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
    }

    /// Whether the BNCS peer left a ping unanswered.
    pub(in crate::realm::gateway) fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }
}

/// The hold of one BNCS connection on its account.
pub(in crate::realm::gateway) struct BncsLease {
    pub account: Arc<str>,
    pub liveness: Arc<SessionLiveness>,
}

type TicketKey = ([u32; 2], [u32; 12]);

/// One backend claim spans both socket lifetimes, any outstanding ticket,
/// and direct play. Only the sockets hold strong references.
struct Account {
    bncs: Weak<str>,
    mcp: Option<Weak<str>>,
    releasing: bool,
    liveness: Arc<SessionLiveness>,
}

impl Account {
    fn mcp_active(&self) -> bool {
        self.mcp
            .as_ref()
            .is_some_and(|owner| owner.strong_count() != 0)
    }
}

#[derive(Default)]
struct State {
    accounts: HashMap<String, Account>,
    pending: HashMap<TicketKey, Pending>,
}

pub(in crate::realm::gateway) trait ClaimBackend {
    fn try_claim(&self, account: &str) -> io::Result<bool>;
    fn release(&self, account: &str) -> io::Result<()>;
}

impl ClaimBackend for Claims {
    fn try_claim(&self, account: &str) -> io::Result<bool> {
        Claims::try_claim(self, account)
    }

    fn release(&self, account: &str) -> io::Result<()> {
        Claims::release(self, account)
    }
}

/// One lock serializes BNCS admission with MCP handoff on both listeners.
pub(in crate::realm::gateway) struct Tickets<C = Claims> {
    state: Mutex<State>,
    claims: C,
    require_identity: bool,
}

impl Default for Tickets {
    fn default() -> Self {
        Self::new(Claims::default())
    }
}

impl<C: ClaimBackend> Tickets<C> {
    pub(in crate::realm::gateway) fn new(claims: C) -> Self {
        Self {
            state: Mutex::default(),
            claims,
            require_identity: false,
        }
    }

    /// Under a required identity no ticket is issued or redeemed without a verified one.
    pub(in crate::realm::gateway) fn requiring_identity(mut self, required: bool) -> Self {
        self.require_identity = required;
        self
    }

    fn lock(&self) -> io::Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("ticket store unavailable"))
    }

    #[cfg(test)]
    pub(super) fn pending_len(&self) -> usize {
        self.lock().map_or(0, |state| state.pending.len())
    }

    /// Only called with the canonical account returned by a successful proof.
    pub(super) fn reserve(&self, account: String) -> io::Result<Option<BncsLease>> {
        let mut state = self.lock()?;
        if let Some(owner) = state.accounts.get(&account) {
            // A local relogin can reuse our non-reentrant backend claim. The
            // caller still checks for a game while holding the new BNCS lease.
            if owner.releasing || owner.bncs.strong_count() != 0 || owner.mcp_active() {
                return Ok(None);
            }
        } else if !self.claims.try_claim(&account)? {
            return Ok(None);
        }
        // A ticket can cross a BNCS disconnect, but never a new login. If
        // startup won the race, its live MCP lease already blocked us above.
        state.pending.retain(|_, entry| entry.account != account);
        let lease = BncsLease {
            account: Arc::from(account.as_str()),
            liveness: Arc::default(),
        };
        state.accounts.insert(
            account,
            Account {
                bncs: Arc::downgrade(&lease.account),
                mcp: None,
                releasing: false,
                liveness: lease.liveness.clone(),
            },
        );
        Ok(Some(lease))
    }

    /// Asks the BNCS connection that holds `account` to ping its peer soon. It takes nothing from it.
    pub(super) fn nudge_probe(&self, account: &str) -> io::Result<()> {
        if let Some(owner) = self.lock()?.accounts.get(account)
            && !owner.releasing
            && owner.bncs.strong_count() != 0
        {
            owner.liveness.request_probe();
        }
        Ok(())
    }

    /// The event thread is the sole reconciler. Lock games before tickets so
    /// a final JOIN cannot land between checking the seats and observing EOF.
    pub(in crate::realm::gateway) fn reconcile(
        &self,
        mut games: MutexGuard<'_, Games>,
    ) -> io::Result<()> {
        games.tick()?;
        let mut busy = games.busy_accounts();
        let mut state = self.lock()?;
        let now = Instant::now();
        state
            .pending
            .retain(|_, entry| entry.expires > now && !entry.principal.ended());
        busy.extend(state.pending.values().map(|entry| entry.account.clone()));
        let mut idle = Vec::new();
        for (name, owner) in &mut state.accounts {
            if owner.bncs.strong_count() == 0 && !owner.mcp_active() && !busy.contains(name) {
                owner.releasing = true;
                idle.push(name.clone());
            }
        }
        drop(state);
        drop(games);

        // Keep local admission closed during I/O and after an ambiguous
        // unlock. Retry on the next tick without delaying unrelated releases.
        let mut result = Ok(());
        for name in idle {
            match self.claims.release(&name) {
                Ok(()) => {
                    self.lock()?.accounts.remove(&name);
                }
                Err(error) => result = Err(error),
            }
        }
        result
    }

    pub(super) fn issue(
        &self,
        account: &Arc<str>,
        cookie: u32,
        mcp: SocketAddrV4,
        conn: Option<ConnId>,
        principal: impl Into<Principal>,
    ) -> io::Result<LogonRealmEx> {
        let principal = principal.into();
        // The cookie comes from the client. Use the opaque words echoed by MCP
        // for the secret and match both chunks, including the reserved zeros.
        let chunk1 = [random_word()?, random_word()?];
        let mut chunk2 = [0; 12];
        for word in &mut chunk2[..4] {
            *word = random_word()?;
        }
        let mut state = self.lock()?;
        let now = Instant::now();
        state.pending.retain(|_, entry| entry.expires > now);
        let key = (chunk1, chunk2);
        let name = account.as_ref();
        let owns_session = state.accounts.get(name).is_some_and(|owner| {
            owner.bncs.ptr_eq(&Arc::downgrade(account)) && !owner.mcp_active()
        });
        if !owns_session
            || principal.ended()
            || (self.require_identity && !principal.proven())
            || state.pending.len() >= MAX_PENDING
            || state.pending.contains_key(&key)
        {
            return Ok(LogonRealmEx {
                mcp_cookie: cookie,
                mcp_status: bs::realm_logon::UNAVAILABLE,
                ticket: None,
            });
        }
        // Reissuing a ticket supersedes the earlier one even if its holder
        // waits for a later MCP disconnect before trying to redeem it.
        state.pending.retain(|_, entry| entry.account != name);
        state.pending.insert(
            key,
            Pending {
                cookie,
                account: name.into(),
                expires: now + LIFETIME,
                conn,
                principal,
            },
        );
        Ok(LogonRealmEx {
            mcp_cookie: cookie,
            mcp_status: 0,
            ticket: Some(RealmTicket {
                chunk1,
                ip_address: (*mcp.ip()).into(),
                port: PortBe(mcp.port()),
                port_padding: 0,
                chunk2,
                unique_name: name.into(),
            }),
        })
    }

    /// Validate and take under one lock. A client may omit its name, but it can
    /// never choose which account the MCP connection receives.
    pub(in crate::realm::gateway) fn consume(
        &self,
        startup: &Startup,
        conn: Option<ConnId>,
    ) -> Option<McpTicket> {
        let mut state = self.lock().ok()?;
        let key = (startup.chunk1, startup.chunk2);
        let entry = state.pending.get(&key)?;
        if entry.expires <= Instant::now() {
            state.pending.remove(&key);
            return None;
        }
        if entry.conn != conn
            || entry.principal.ended()
            || (self.require_identity && !entry.principal.proven())
            || startup.mcp_status != 0
            || startup.mcp_cookie != entry.cookie
            || startup
                .unique_name
                .as_ref()
                .is_some_and(|name| name != &entry.account)
        {
            return None;
        }
        let Pending {
            account, principal, ..
        } = state.pending.remove(&key)?;
        let owner = state.accounts.get_mut(&account)?;
        if owner.releasing || owner.mcp_active() {
            return None;
        }
        let lease = Arc::<str>::from(account.as_str());
        owner.mcp = Some(Arc::downgrade(&lease));
        Some(McpTicket {
            account: lease,
            principal,
            liveness: owner.liveness.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::gateway::bncs::VerifiedIdentity;
    use std::{cell::Cell, collections::HashSet};

    // Two independent ticket stores share a non-reentrant backend. A local
    // handoff must never drop and reacquire a claim behind the peer's back.
    #[derive(Default)]
    struct SharedClaims {
        held: Mutex<HashSet<String>>,
        fail_release: Cell<bool>,
    }

    impl ClaimBackend for &SharedClaims {
        fn try_claim(&self, account: &str) -> io::Result<bool> {
            Ok(self.held.lock().unwrap().insert(account.into()))
        }

        fn release(&self, account: &str) -> io::Result<()> {
            if self.fail_release.get() {
                return Err(io::Error::other("unlock failed"));
            }
            assert!(self.held.lock().unwrap().remove(account));
            Ok(())
        }
    }

    #[test]
    fn peer_claim_spans_disconnected_handoff_relogin_and_mcp() -> io::Result<()> {
        let service = crate::native::test_service();
        let games = Mutex::new(Games::new(service.address(), 4000));
        let claims = SharedClaims::default();
        let first = Tickets::new(&claims);
        let peer = Tickets::new(&claims);
        let address = "127.0.0.1:6100".parse().unwrap();
        let owner = first.reserve("local".into())?.unwrap();
        first.reconcile(games.lock().unwrap())?;
        assert!(peer.reserve("local".into())?.is_none());
        let stale = first
            .issue(&owner.account, 12, address, None, None)?
            .startup(true)
            .unwrap();
        drop(owner);
        first.reconcile(games.lock().unwrap())?;
        assert!(peer.reserve("local".into())?.is_none());
        let owner = first.reserve("local".into())?.unwrap();
        assert!(first.consume(&stale, None).is_none());
        let startup = first
            .issue(&owner.account, 13, address, None, None)?
            .startup(false)
            .unwrap();
        drop(owner);
        first.reconcile(games.lock().unwrap())?;
        let lobby = first.consume(&startup, None).unwrap();
        first.reconcile(games.lock().unwrap())?;
        assert!(peer.reserve("local".into())?.is_none());
        drop(lobby);
        claims.fail_release.set(true);
        assert!(first.reconcile(games.lock().unwrap()).is_err());
        assert!(first.reserve("local".into())?.is_none());
        assert!(peer.reserve("local".into())?.is_none());
        claims.fail_release.set(false);
        first.reconcile(games.lock().unwrap())?;
        let _next = peer.reserve("local".into())?.unwrap();
        assert!(first.reserve("local".into())?.is_none());
        assert!(first.consume(&startup, None).is_none());
        Ok(())
    }

    #[test]
    fn tick_releases_expired_handoff_without_a_local_login() -> io::Result<()> {
        let service = crate::native::test_service();
        let games = Mutex::new(Games::new(service.address(), 4000));
        let claims = SharedClaims::default();
        let first = Tickets::new(&claims);
        let peer = Tickets::new(&claims);
        let owner = first.reserve("local".into())?.unwrap();
        let address = "127.0.0.1:6100".parse().unwrap();
        let startup = first
            .issue(&owner.account, 12, address, None, None)?
            .startup(true)
            .unwrap();
        drop(owner);
        let key = (startup.chunk1, startup.chunk2);
        first.lock()?.pending.get_mut(&key).unwrap().expires = Instant::now();
        first.reconcile(games.lock().unwrap())?;
        assert!(first.lock()?.pending.is_empty());
        let _next = peer.reserve("local".into())?.unwrap();
        assert!(first.consume(&startup, None).is_none());
        Ok(())
    }

    #[test]
    fn peer_cannot_take_a_direct_seat_after_both_sockets_drop() -> io::Result<()> {
        use crate::realm::{
            store::{Store, read_count},
            wire,
        };
        use d2_realm::control::{GsRecord, encode_gs_record};

        let service = crate::native::test_service();
        let games = Mutex::new(Games::new(service.address(), 4000));
        let claims = SharedClaims::default();
        let first = Tickets::new(&claims);
        let peer = Tickets::new(&claims);
        let owner = first.reserve("local".into())?.unwrap();
        let address = "127.0.0.1:6100".parse().unwrap();
        let startup = first
            .issue(&owner.account, 12, address, None, None)?
            .startup(true)
            .unwrap();
        let lobby = first.consume(&startup, None).unwrap();
        let mut store = Store::new(service.address());
        let grants = b"realmd:gateway:grants";
        store.command(&[b"SADD", grants, b"invalid"], read_count)?;
        drop((owner, lobby));
        // A failed refresh is not evidence that the game ended.
        assert!(first.reconcile(games.lock().unwrap()).is_err());
        assert!(peer.reserve("local".into())?.is_none());
        store.gateway_release(b"invalid")?;
        let host = GsRecord {
            ip: [127, 0, 0, 1],
            game_port: 4000,
            maxgame: 1,
            live: 1,
            full: 0,
            labels: Vec::new(),
        };
        store.put_heartbeat(7, &encode_gs_record(&host))?;
        store.command(&[b"SADD", grants, b"7:1:Local:Hero"], read_count)?;
        first.reconcile(games.lock().unwrap())?;
        assert!(peer.reserve("local".into())?.is_none());
        store.push_events(&[&wire::encode_close_game(1, 1)])?;
        first.reconcile(games.lock().unwrap())?;
        assert!(peer.reserve("local".into())?.is_some());
        Ok(())
    }

    #[test]
    fn ticket_matches_every_echoed_field_and_expires() {
        let tickets = Tickets::default();
        let address = "127.0.0.1:6100".parse().unwrap();
        let account = tickets.reserve("local".into()).unwrap().unwrap();
        let reply = tickets
            .issue(&account.account, 12, address, None, None)
            .unwrap();
        let startup = reply.startup(true).unwrap();
        let mut wrong = startup.clone();
        wrong.unique_name = Some("other".into());
        assert!(tickets.consume(&wrong, None).is_none());
        let mut wrong = startup.clone();
        wrong.chunk1[0] ^= 1;
        assert!(tickets.consume(&wrong, None).is_none());
        let mut wrong = startup.clone();
        wrong.chunk2[11] ^= 1;
        assert!(tickets.consume(&wrong, None).is_none());
        let mut wrong = startup.clone();
        wrong.mcp_cookie ^= 1;
        assert!(tickets.consume(&wrong, None).is_none());
        let mut wrong = startup.clone();
        wrong.mcp_status = 1;
        assert!(tickets.consume(&wrong, None).is_none());
        assert_eq!(
            tickets
                .consume(&startup, None)
                .map(|t| t.account)
                .as_deref(),
            Some("local")
        );
        assert!(tickets.consume(&startup, None).is_none());

        let expired = tickets
            .issue(&account.account, 12, address, None, None)
            .unwrap()
            .startup(false)
            .unwrap();
        let key = (expired.chunk1, expired.chunk2);
        tickets
            .lock()
            .unwrap()
            .pending
            .get_mut(&key)
            .unwrap()
            .expires = Instant::now();
        assert!(tickets.consume(&expired, None).is_none());
    }

    #[test]
    fn a_required_identity_gates_issue_and_redemption() {
        let address = "127.0.0.1:6100".parse().unwrap();
        let identity = VerifiedIdentity {
            user_hash: [0x5C; 32],
            entitlements: 4,
        };
        let tickets = Tickets::default().requiring_identity(true);
        let account = tickets.reserve("local".into()).unwrap().unwrap();
        let refused = tickets
            .issue(&account.account, 12, address, None, None)
            .unwrap();
        assert_eq!(refused.mcp_status, bs::realm_logon::UNAVAILABLE);
        assert!(refused.ticket.is_none() && tickets.lock().unwrap().pending.is_empty());

        let startup = tickets
            .issue(&account.account, 13, address, None, Some(identity))
            .unwrap()
            .startup(false)
            .unwrap();
        let redeemed = tickets.consume(&startup, None).unwrap();
        assert_eq!(redeemed.principal.verified(), Some(&identity));
        let text = format!("{redeemed:?}");
        assert!(text.contains("[redacted]") && !text.contains("92"));

        // A ticket that carries no identity cannot be redeemed once one is required.
        let mut open = Tickets::default();
        let account = open.reserve("local".into()).unwrap().unwrap();
        let startup = open
            .issue(&account.account, 14, address, None, None)
            .unwrap()
            .startup(false)
            .unwrap();
        open.require_identity = true;
        assert!(open.consume(&startup, None).is_none());
    }

    #[test]
    fn reissue_and_relogin_invalidate_unredeemed_tickets() {
        let tickets = Tickets::default();
        let address = "127.0.0.1:6100".parse().unwrap();
        let issue = |owner: &Arc<str>| {
            tickets
                .issue(owner, 12, address, None, None)
                .unwrap()
                .startup(false)
                .unwrap()
        };
        let first = tickets.reserve("local".into()).unwrap().unwrap();
        let old = issue(&first.account);
        let current = issue(&first.account);
        assert!(tickets.consume(&old, None).is_none());
        drop(first);
        let next = tickets.reserve("local".into()).unwrap().unwrap();
        assert!(tickets.consume(&current, None).is_none());
        let fresh = issue(&next.account);
        assert_eq!(
            tickets.consume(&fresh, None).map(|t| t.account).as_deref(),
            Some("local")
        );
        assert!(tickets.consume(&old, None).is_none());
        assert!(tickets.consume(&current, None).is_none());
    }

    #[test]
    fn disconnected_handoff_and_relogin_have_only_one_winner() {
        let tickets = Tickets::default();
        let address = "127.0.0.1:6100".parse().unwrap();
        let owner = tickets.reserve("local".into()).unwrap().unwrap();
        let startup = tickets
            .issue(&owner.account, 12, address, None, None)
            .unwrap()
            .startup(false)
            .unwrap();
        drop(owner);
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let handoff = scope.spawn(|| {
                start.wait();
                tickets.consume(&startup, None)
            });
            start.wait();
            let login = tickets.reserve("local".into()).unwrap();
            let lobby = handoff.join().unwrap();
            assert_ne!(login.is_some(), lobby.is_some());
            assert!(tickets.consume(&startup, None).is_none());
            assert!(tickets.reserve("local".into()).unwrap().is_none());
            assert!(tickets.reserve("another".into()).unwrap().is_some());
        });
        assert!(tickets.reserve("local".into()).unwrap().is_some());
    }

    #[test]
    fn concurrent_startups_cannot_share_a_ticket() {
        let tickets = Tickets::default();
        let account = tickets.reserve("local".into()).unwrap().unwrap();
        let address = "127.0.0.1:6100".parse().unwrap();
        let startup = tickets
            .issue(&account.account, 12, address, None, None)
            .unwrap()
            .startup(false)
            .unwrap();
        std::thread::scope(|scope| {
            let first = scope.spawn(|| tickets.consume(&startup, None));
            let second = tickets.consume(&startup, None);
            let accepted: Vec<_> = [first.join().unwrap(), second]
                .into_iter()
                .flatten()
                .collect();
            assert_eq!(accepted.len(), 1);
            assert_eq!(&*accepted[0].account, "local");
        });
    }
}
