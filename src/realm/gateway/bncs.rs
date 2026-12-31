//! One BNCS session per connection. Only a successful account proof grants
//! access to the realm, and MCP obtains its identity from a separate handoff.

use std::{
    collections::VecDeque,
    io, mem,
    net::SocketAddrV4,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::Receiver,
    },
    time::{Duration, Instant},
};

use d2_bnet::{
    bncs_client::{self as bc, BncsClient as Client},
    bncs_server::{self as bs, BncsServer as Server, RealmIdentityResult},
    hash,
    wire::{CBytes, text_bytes},
};

use super::{
    characters, chat, games,
    limits::{Limits, Origin},
    lock_games, roster,
};
use crate::{
    native::link_pg::tx::admin::BindOutcome,
    realm::{store::Store, wire::valid_identity},
};

mod accounts;
mod classic;
pub(super) mod enroll;
mod identity;
mod principal;
#[cfg(test)]
mod tests;
mod tickets;

use classic::Announced;
pub(super) use enroll::EnrollContext;
#[cfg(test)]
pub(super) use identity::fake;
use identity::{IDENTITY_TIMEOUT, PendingIdentity};
pub(super) use identity::{IdentityGate, IdentityVerifier, VerifiedIdentity};
pub(crate) use principal::{ClassicPolicy, SignIns};
pub(super) use principal::{ClassicSession, OwnerSession, Principal, SessionGate};
use tickets::BncsLease;
pub(super) use tickets::{SessionLiveness, Tickets};

const ACCOUNT_CLOSED: &str = "Account closed.";
const UNAVAILABLE: &str = "Realm temporarily unavailable.";
const CHANNEL: &str = "Diablo II USA-1";
const INVALID_VERSION: u32 = 0x101;
/// The most texts a 1.14d client takes in one profile; it asks for three.
const MAX_PROFILE_TEXTS: usize = 64;
/// The cookie of a connection's first server ping; each later one counts up.
const FIRST_PING_COOKIE: u32 = 0x4c49_5601;
/// How many unreturned server probe cookies are remembered so delayed pongs across intervening frames are never echoed.
const MAX_REMEMBERED_PROBES: usize = 16;

fn random_word() -> io::Result<u32> {
    getrandom::u32().map_err(|_| io::Error::other("gateway randomness unavailable"))
}

/// When a signed-in BNCS peer is pinged and when it counts as gone.
#[derive(Clone, Copy)]
pub(super) struct LivenessConfig {
    /// Silence before the gateway sends SID_PING.
    pub ping_interval: Duration,
    /// How long that ping may stay unanswered.
    pub ping_timeout: Duration,
    /// Silence before a contended logon brings the ping forward, so logons cannot flood a live session.
    pub probe_cooldown: Duration,
}

impl Default for LivenessConfig {
    fn default() -> Self {
        Self {
            ping_interval: Duration::from_secs(10),
            ping_timeout: Duration::from_secs(10),
            probe_cooldown: Duration::from_secs(2),
        }
    }
}

pub(super) enum LivenessAction {
    Idle,
    SendPing(bs::Ping),
    TimedOut,
}

/// The liveness probe of one signed-in connection.
struct Heartbeat {
    liveness: Arc<SessionLiveness>,
    last_activity: Instant,
    // The cookie and send time of the ping that is out.
    pending_ping: Option<(u32, Instant)>,
    // Outlives `pending_ping`: delayed pongs may arrive after intervening frames and later probes; echoing them can loop.
    probe_cookies: VecDeque<u32>,
    next_cookie: u32,
}

impl Heartbeat {
    fn new(liveness: Arc<SessionLiveness>) -> Self {
        Self {
            liveness,
            last_activity: Instant::now(),
            pending_ping: None,
            probe_cookies: VecDeque::new(),
            next_cookie: FIRST_PING_COOKIE,
        }
    }

    /// Any frame shows that the peer is there.
    fn heard(&mut self) {
        self.last_activity = Instant::now();
        self.pending_ping = None;
    }

    /// Whether `cookie` answers one of our own pings; each remembered cookie is taken once and not echoed.
    fn take_pong(&mut self, cookie: u32) -> bool {
        let Some(pos) = self.probe_cookies.iter().position(|&sent| sent == cookie) else {
            return false;
        };
        self.probe_cookies.remove(pos);
        true
    }

    fn step(&mut self, config: LivenessConfig, now: Instant) -> LivenessAction {
        if let Some((_, sent)) = self.pending_ping {
            // The ping that is out answers any request for one.
            self.liveness.take_probe();
            if now.saturating_duration_since(sent) < config.ping_timeout {
                return LivenessAction::Idle;
            }
            self.liveness.mark_dead();
            return LivenessAction::TimedOut;
        }
        let idle = now.saturating_duration_since(self.last_activity);
        let asked = idle >= config.probe_cooldown && self.liveness.take_probe();
        if !asked && idle < config.ping_interval {
            return LivenessAction::Idle;
        }
        self.liveness.take_probe();
        let cookie = self.next_cookie;
        self.next_cookie = cookie.wrapping_add(1).max(1);
        self.pending_ping = Some((cookie, now));
        if self.probe_cookies.len() == MAX_REMEMBERED_PROBES {
            self.probe_cookies.pop_front();
        }
        self.probe_cookies.push_back(cookie);
        LivenessAction::SendPing(bs::Ping { cookie })
    }
}

#[derive(Clone, Copy)]
struct Tokens {
    server: u32,
    client: u32,
}

enum Phase<'a> {
    Connected,
    Challenge {
        server: u32,
        expected: Option<bc::AuthCheck>,
    },
    Checked(Tokens),
    /// Password accepted; only the connection-bound 0xE6 proof may follow.
    AwaitingIdentity {
        tokens: Tokens,
        lease: BncsLease,
        pending: PendingIdentity<'a>,
        deadline: Instant,
        gate: Arc<SessionGate>,
    },
    SignedIn {
        tokens: Tokens,
        // Drop before `account` so ChatHub unsubscribes before releasing the Tickets BNCS lease.
        seat: chat::ChatSeat,
        account: Arc<str>,
        chat: Option<bs::EnterChat>,
        outbox: Receiver<chat::OutboxMessage>,
        channel_epoch: Arc<AtomicU64>,
        principal: Principal,
        heartbeat: Heartbeat,
    },
    /// The connection is closing; nothing more is accepted.
    Closed,
}

/// The replies to one request, and whether the connection ends once they are written.
pub(super) struct Step {
    pub replies: Vec<Server>,
    pub close: bool,
}

impl Step {
    fn replies(replies: Vec<Server>) -> Self {
        Self {
            replies,
            close: false,
        }
    }

    fn refusal(code: RealmIdentityResult) -> Self {
        Self {
            replies: vec![bs::RealmIdentityProof::Result { code }.into()],
            close: true,
        }
    }
}

pub(super) struct Session<'a> {
    phase: Phase<'a>,
    origin: Option<Origin>,
    limits: Arc<Limits>,
    chat: chat::ChatHub,
    product: u32,
    profile: Option<roster::Profile<'a>>,
    /// What the address bucket said to the first logon; a refusal stays for the connection's life.
    login_addr: Option<bool>,
    // Set when the realm requires a verified Battle.net identity after the password.
    identity: Option<IdentityGate<'a>>,
    enroll: Option<&'a EnrollContext>,
    sign_ins: SignIns,
    // Set when the realm takes 1.14d clients.
    classic: Option<ClassicPolicy>,
    announced: Option<Announced>,
    login_tried: bool,
    liveness: LivenessConfig,
}

impl<'a> Session<'a> {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn new() -> Self {
        Self::with_runtime(Arc::default(), chat::ChatHub::default())
    }

    pub(super) fn with_runtime(limits: Arc<Limits>, chat: chat::ChatHub) -> Self {
        Self {
            phase: Phase::Connected,
            origin: None,
            limits,
            chat,
            product: bc::PRODUCT_D2XP,
            profile: None,
            login_addr: None,
            identity: None,
            enroll: None,
            sign_ins: SignIns::default(),
            classic: None,
            announced: None,
            login_tried: false,
            liveness: LivenessConfig::default(),
        }
    }

    pub(super) fn requiring_identity(self, gate: IdentityGate<'a>) -> Self {
        Self {
            identity: Some(gate),
            ..self
        }
    }

    /// A session on a QUIC connection: tickets bind to its `ConnId` and requests are rate limited.
    pub(super) fn quic(origin: Origin) -> Self {
        let limits = origin.limits.clone();
        Self {
            origin: Some(origin),
            ..Self::with_runtime(limits, chat::ChatHub::default())
        }
    }

    pub(super) fn with_enroll(self, enroll: &'a EnrollContext) -> Self {
        Self {
            enroll: Some(enroll),
            ..self
        }
    }

    pub(super) fn with_liveness(self, liveness: LivenessConfig) -> Self {
        Self { liveness, ..self }
    }

    /// The ping to send now, or the verdict that the signed-in peer is gone.
    pub(super) fn liveness_step(&mut self, now: Instant) -> LivenessAction {
        match &mut self.phase {
            Phase::SignedIn { heartbeat, .. } => heartbeat.step(self.liveness, now),
            _ => LivenessAction::Idle,
        }
    }

    pub(super) fn with_chat(self, chat: chat::ChatHub) -> Self {
        Self { chat, ..self }
    }

    pub(super) fn with_sign_ins(self, sign_ins: SignIns) -> Self {
        Self { sign_ins, ..self }
    }

    /// Whether the sign-in of this connection was ended from outside.
    pub(super) fn ended(&self) -> bool {
        match &self.phase {
            Phase::SignedIn { principal, .. } => principal.ended(),
            Phase::AwaitingIdentity { gate, .. } => gate.is_closed(),
            Phase::Connected | Phase::Challenge { .. } | Phase::Checked(_) | Phase::Closed => false,
        }
    }

    pub(super) fn with_profile(self, profile: roster::Profile<'a>) -> Self {
        Self {
            profile: Some(profile),
            ..self
        }
    }

    pub(super) fn drain_outbox(&mut self) -> Vec<Server> {
        let Phase::SignedIn {
            outbox,
            channel_epoch,
            ..
        } = &self.phase
        else {
            return Vec::new();
        };
        let mut messages = Vec::new();
        while let Ok(msg) = outbox.try_recv() {
            let current = channel_epoch.load(Ordering::Acquire);
            if msg.channel_epoch.is_none_or(|ep| ep == current) {
                messages.push(msg.message);
            }
        }
        messages
    }

    fn allow_logon(&mut self, account: &str) -> bool {
        let Some(origin) = &self.origin else {
            return true;
        };
        let by_addr = *self
            .login_addr
            .get_or_insert_with(|| origin.limits.login_addr(origin.peer));
        by_addr && origin.limits.login(origin.conn, account)
    }

    fn allow_register(&self) -> bool {
        self.origin
            .as_ref()
            .is_none_or(|origin| origin.limits.register(origin))
    }

    fn challenge(&mut self, info: bc::AuthInfo) -> io::Result<bs::AuthInfo> {
        let server = random_word()?;
        let challenge = hash::base64_encode(&random_word()?.to_le_bytes());
        let supported = info.protocol_id == 0
            && info.platform == bc::PLATFORM_IX86
            && matches!(info.product, bc::PRODUCT_D2DV | bc::PRODUCT_D2XP)
            && info.version_byte == bc::VERSION_BYTE_114;
        // This local gateway negotiates the keyless modern revision check only.
        // The owner text is not part of the revision or the account identity.
        let expected = if supported {
            self.product = info.product;
            let answer = hash::modern_check_revision(&challenge, hash::CLASSIC_VERSION)
                .ok_or_else(|| io::Error::other("invalid gateway challenge"))?;
            Some(
                bc::AuthCheck::modern(0, &answer, "")
                    .map_err(|_| io::Error::other("invalid gateway revision"))?,
            )
        } else {
            None
        };
        self.phase = Phase::Challenge { server, expected };
        Ok(bs::AuthInfo {
            logon_type: 0,
            server_token: server,
            mpq_filename: "ver-IX86-1.mpq".into(),
            value_string: CBytes(challenge),
            ..Default::default()
        })
    }

    pub(super) fn handle(
        &mut self,
        message: Client,
        store: &mut Store,
        tickets: &Tickets,
        games: &Mutex<games::Games>,
        realm: &str,
        mcp: SocketAddrV4,
    ) -> io::Result<Step> {
        if self.ended() {
            self.phase = Phase::Closed;
        }
        if let Phase::SignedIn { heartbeat, .. } = &mut self.phase {
            heartbeat.heard();
        }
        match (&self.phase, &message) {
            (Phase::Closed, _) => Err(invalid_request()),
            (Phase::AwaitingIdentity { .. }, Client::EnrollCommunityNode(_)) => {
                if let Some(step) = self.expire() {
                    return Ok(step);
                }
                Ok(Step::replies(vec![enroll::identity_required().into()]))
            }
            (Phase::AwaitingIdentity { .. }, _) => self.answer_identity(message),
            (Phase::SignedIn { .. }, Client::RealmIdentityProof(_)) => {
                // A connection that had to prove its identity may not do so twice.
                if self.identity.is_some() {
                    return Err(invalid_request());
                }
                Ok(Step::replies(vec![
                    bs::RealmIdentityProof::Result {
                        code: RealmIdentityResult::NotRequired,
                    }
                    .into(),
                ]))
            }
            _ => match (self.classic, message) {
                (Some(policy), Client::DeviceAuth(request)) => {
                    self.classic_request(policy, request)
                }
                (_, message) => self
                    .dispatch(message, store, tickets, games, realm, mcp)
                    .map(Step::replies),
            },
        }
    }

    /// The account's session begins: chat, realm logons and everything after them.
    fn open(&mut self, tokens: Tokens, lease: BncsLease, principal: Principal) {
        let BncsLease { account, liveness } = lease;
        let (seat, outbox, channel_epoch) = self.chat.register(&account);
        self.phase = Phase::SignedIn {
            tokens,
            account,
            chat: None,
            seat,
            outbox,
            channel_epoch,
            principal,
            heartbeat: Heartbeat::new(liveness),
        };
    }

    /// A password-accepted connection that has not proven its identity within the time allowed.
    pub(super) fn expire(&mut self) -> Option<Step> {
        let Phase::AwaitingIdentity { deadline, .. } = &self.phase else {
            return None;
        };
        (Instant::now() >= *deadline).then(|| self.refuse_identity(RealmIdentityResult::Expired))
    }

    fn refuse_identity(&mut self, code: RealmIdentityResult) -> Step {
        self.phase = Phase::Closed;
        Step::refusal(code)
    }

    /// Admits a password logon: straight to the realm, or to the 0xE6 challenge when an identity is required.
    fn sign_in(
        &mut self,
        tokens: Tokens,
        lease: BncsLease,
        gate: Arc<SessionGate>,
    ) -> io::Result<Vec<Server>> {
        let Some(identity) = &self.identity else {
            self.open(tokens, lease, Principal::Unverified);
            return Ok(Vec::new());
        };
        let exporter = identity.exporter.ok_or_else(invalid_request)?;
        let pending = identity.verifier.challenge(exporter)?;
        let challenge = bs::RealmIdentityProof::Challenge {
            challenge: pending.nonce().to_vec(),
        };
        self.phase = Phase::AwaitingIdentity {
            tokens,
            lease,
            pending,
            deadline: Instant::now() + IDENTITY_TIMEOUT,
            gate,
        };
        Ok(vec![challenge.into()])
    }

    /// Only the proof is allowed here. Anything else, even a pipelined request, ends the connection unanswered.
    fn answer_identity(&mut self, message: Client) -> io::Result<Step> {
        let Client::RealmIdentityProof(presented) = message else {
            self.phase = Phase::Closed;
            return Err(invalid_request());
        };
        if let Some(step) = self.expire() {
            return Ok(step);
        }
        let Phase::AwaitingIdentity {
            tokens,
            lease,
            pending,
            gate,
            ..
        } = mem::replace(&mut self.phase, Phase::Closed)
        else {
            return Err(invalid_request());
        };
        let identity = self.identity.as_ref().ok_or_else(invalid_request)?;
        let verified = match pending.verify(&presented)? {
            Ok(verified) => verified,
            Err(code) => return Ok(Step::refusal(code)),
        };
        // The proof is spent: a binding failure closes the connection without a verdict.
        let bound = identity
            .link
            .with(|link| link.bind(&lease.account, verified.user_hash))
            .map_err(|_| io::Error::other("identity binding unavailable"))?;
        match bound {
            BindOutcome::BoundToAnother => {
                return Ok(Step::refusal(RealmIdentityResult::BoundToAnotherIdentity));
            }
            BindOutcome::Bound(ended) if !ended.nodes.is_empty() => {
                eprintln!(
                    "link: account {} may not host, revoked the node(s) of its identity: {}",
                    lease.account,
                    ended.nodes.join(",")
                );
                if let Some(enroll) = self.enroll {
                    enroll.enforce(&ended);
                }
            }
            BindOutcome::Bound(_) | BindOutcome::AlreadyBound => {}
        }
        // The account may have been closed or unbound since the password.
        let sign_in = gate.clone();
        let _change = sign_in.enter().ok_or_else(invalid_request)?;
        let owner = OwnerSession {
            identity: verified,
            gate,
        };
        self.open(tokens, lease, Principal::Owner(owner));
        Ok(Step::replies(vec![
            bs::RealmIdentityProof::Result {
                code: RealmIdentityResult::Ok,
            }
            .into(),
        ]))
    }

    fn dispatch(
        &mut self,
        message: Client,
        store: &mut Store,
        tickets: &Tickets,
        games: &Mutex<games::Games>,
        realm: &str,
        mcp: SocketAddrV4,
    ) -> io::Result<Vec<Server>> {
        use Phase::*;
        let reply: Server = match (&mut self.phase, message) {
            (_, Client::KeepAlive(_)) => return Ok(Vec::new()),
            (phase, Client::Ping(ping)) => {
                if let SignedIn { heartbeat, .. } = phase
                    && heartbeat.take_pong(ping.cookie)
                {
                    return Ok(Vec::new());
                }
                bs::Ping {
                    cookie: ping.cookie,
                }
                .into()
            }
            (Connected, Client::AuthInfo(info)) => self.challenge(info)?.into(),
            (Challenge { server, expected }, Client::AuthCheck(check)) => {
                let accepted = expected.as_ref().is_some_and(|answer| {
                    check.exe_hash == answer.exe_hash
                        && check.exe_info == answer.exe_info
                        && check.exe_version == 0
                        && check.spawn == 0
                        && check.keys.is_empty()
                });
                self.phase = if accepted {
                    Checked(Tokens {
                        client: check.client_token,
                        server: *server,
                    })
                } else {
                    Connected
                };
                bs::AuthCheck {
                    result: if accepted { 0 } else { INVALID_VERSION },
                    info: String::new(),
                }
                .into()
            }
            (Checked(_), Client::CreateAccount2(request)) => {
                self.create_account(store, request)?.into()
            }
            (Checked(tokens), Client::LogonResponse2(request)) => {
                let tokens = *tokens;
                return self.logon(tokens, request, store, tickets, games);
            }
            (SignedIn { .. }, Client::NewsInfo(_)) => news(realm).into(),
            (SignedIn { .. }, Client::QueryRealms2(_)) => realms(realm).into(),
            (SignedIn { tokens, .. }, Client::LogonRealmEx(request)) => {
                return Ok(vec![match realm_logon(&request, tokens, realm) {
                    Some(refusal) => refusal,
                    None => self.issue(tickets, games, mcp)?,
                }]);
            }
            (_, Client::LogonRealmEx(request)) => {
                refused(request.client_token, bs::realm_logon::FAILED)
            }
            (
                SignedIn {
                    account,
                    seat,
                    chat,
                    ..
                },
                Client::EnterChat(request),
            ) => {
                self.chat.leave_channel(seat.id());
                let entered = build_enter_chat(
                    &self.chat,
                    self.profile,
                    self.product,
                    seat.id(),
                    account,
                    realm,
                    store,
                    request,
                )?;
                *chat = Some(entered.clone());
                entered.into()
            }
            (SignedIn { .. }, Client::GetChannelList(_)) => bs::ChannelList {
                channels: vec![CHANNEL.into()],
            }
            .into(),
            (SignedIn { .. }, Client::FriendsList(_)) => bs::FriendsList::default().into(),
            (
                SignedIn {
                    seat,
                    chat: Some(chat),
                    ..
                },
                Client::JoinChannel(request),
            ) => return join_channel(&self.chat, seat.id(), chat, &request.channel),
            (SignedIn { seat, chat, .. }, Client::LeaveChat(_) | Client::NotifyJoin(_)) => {
                self.chat.leave_channel(seat.id());
                *chat = None;
                return Ok(Vec::new());
            }
            (SignedIn { account, seat, .. }, Client::ChatCommand(request)) => {
                if !self.limits.chat(account) {
                    return Ok(vec![chat::error_event(
                        "You are sending messages too quickly.",
                    )]);
                }
                return chat::handle_command(&self.chat, seat.id(), account, &request.text);
            }
            // What the lobby of 1.14d sends on its own. Games are made over MCP, so the advert only needs its yes.
            (SignedIn { .. }, Client::StartAdvEx3(_)) if self.announced.is_some() => {
                bs::StartAdvEx3 { status: 0 }.into()
            }
            (SignedIn { .. }, Client::ReadUserData(request)) if self.announced.is_some() => {
                empty_profile(&request)?.into()
            }
            (SignedIn { .. }, Client::CheckAd(_) | Client::WriteUserData(_))
                if self.announced.is_some() =>
            {
                return Ok(Vec::new());
            }
            // A game ending leaves the account signed in for the next MCP handoff.
            (
                SignedIn { .. },
                Client::LeaveGame(_) | Client::DeviceAuth(_) | Client::Other { .. },
            ) => {
                return Ok(Vec::new());
            }
            (
                SignedIn {
                    account, principal, ..
                },
                Client::EnrollCommunityNode(req),
            ) => enroll::handle(
                req,
                Some(account),
                principal.verified(),
                self.origin.is_some(),
                self.enroll,
            )
            .into(),
            (_, Client::EnrollCommunityNode(req)) => {
                enroll::handle(req, None, None, self.origin.is_some(), self.enroll).into()
            }
            _ => return Err(invalid_request()),
        };
        Ok(vec![reply])
    }

    /// The realm ticket of a signed-in account that is in no game.
    fn issue(
        &self,
        tickets: &Tickets,
        games: &Mutex<games::Games>,
        mcp: SocketAddrV4,
    ) -> io::Result<Server> {
        let Phase::SignedIn {
            tokens,
            account,
            principal,
            ..
        } = &self.phase
        else {
            return Err(invalid_request());
        };
        // A surviving BNCS socket cannot open a replacement lobby
        // while its previous MCP session still has a direct seat.
        // Keep games locked through issue, in the ticker's order.
        let mut games = lock_games(games)?;
        if games.account_busy(account)? {
            return Ok(refused(tokens.client, bs::realm_logon::UNAVAILABLE));
        }
        let conn = self.origin.as_ref().map(|origin| origin.conn);
        Ok(tickets
            .issue(account, tokens.client, mcp, conn, principal.clone())?
            .into())
    }

    fn create_account(
        &mut self,
        store: &mut Store,
        request: bc::CreateAccount2,
    ) -> io::Result<bs::CreateAccount2> {
        let classic = self.bound_key()?.is_some();
        let status = if !self.allow_register() {
            bs::account_create::STILL_BEING_CREATED
        } else if classic && accounts::exists(store, &request.account)? {
            // A registration of a name with a live seat fails without a verdict.
            bs::account_create::EXISTS
        } else {
            accounts::create(store, request)?
        };
        Ok(bs::CreateAccount2 {
            status,
            suggestion: None,
        })
    }

    fn logon(
        &mut self,
        tokens: Tokens,
        request: bc::LogonResponse2,
        store: &mut Store,
        tickets: &Tickets,
        games: &Mutex<games::Games>,
    ) -> io::Result<Vec<Server>> {
        let bound = self.bound_key()?;
        self.login_tried = true;
        if !self.allow_logon(&request.account) {
            return Ok(vec![logon_refused(
                "Too many logon attempts. Try again later.",
            )]);
        }
        // A proof needs a TLS exporter, so refuse before the password is even checked.
        if self
            .identity
            .as_ref()
            .is_some_and(|gate| gate.exporter.is_none())
        {
            return Ok(vec![logon_refused(
                "This realm requires a QUIC connection.",
            )]);
        }
        // Whoever closes or unbinds the account from here on ends this sign-in.
        let gate = self
            .sign_ins
            .open(&accounts::canonical(&request.account).unwrap_or_default());
        let account = match accounts::logon(store, tokens, request)? {
            Ok(account) => account,
            Err(bs::logon::CLOSED) => return Ok(vec![logon_refused(ACCOUNT_CLOSED)]),
            Err(status) => return Ok(vec![bs::LogonResponse2 { status, info: None }.into()]),
        };
        let classic = match bound {
            Some((session_key, channels, class7)) => {
                let link = self.identity.as_ref().ok_or_else(invalid_request)?.link;
                match link.with(|link| link.classic_sign_in(&account)) {
                    Ok(Some(identity_ref)) => Some(ClassicSession {
                        session_key,
                        channels,
                        class7,
                        identity_ref,
                        gate: gate.clone(),
                    }),
                    Ok(None) => return Ok(vec![logon_refused("Account banned.")]),
                    Err(_) => return Ok(vec![logon_refused(UNAVAILABLE)]),
                }
            }
            None => None,
        };
        let lease = match admit(tickets, games, account) {
            Ok(Some(lease)) => lease,
            Ok(None) => return Ok(vec![logon_refused("Account already in use.")]),
            Err(_) => return Ok(vec![logon_refused(UNAVAILABLE)]),
        };
        let mut replies = vec![
            bs::LogonResponse2 {
                status: bs::logon::OK,
                info: None,
            }
            .into(),
        ];
        if let Some(classic) = classic {
            let Some(_change) = gate.enter() else {
                return Ok(vec![logon_refused(ACCOUNT_CLOSED)]);
            };
            self.open(tokens, lease, Principal::Classic(classic));
        } else {
            replies.append(&mut self.sign_in(tokens, lease, gate)?);
        }
        Ok(replies)
    }
}

/// `info` is what a client tells the refusals of this status apart by.
fn logon_refused(info: &str) -> Server {
    bs::LogonResponse2 {
        status: bs::logon::CLOSED,
        info: Some(info.into()),
    }
    .into()
}

fn news(realm: &str) -> bs::NewsInfo {
    bs::NewsInfo {
        entries: vec![bs::NewsEntry {
            timestamp: 0,
            text: format!("Welcome to {realm}."),
        }],
        ..Default::default()
    }
}

fn realms(realm: &str) -> bs::QueryRealms2 {
    bs::QueryRealms2 {
        unknown: 0,
        realms: vec![bs::Realm {
            unknown: 1,
            title: realm.into(),
            description: "Local realm".into(),
        }],
    }
}

/// The realm keeps no profile texts. The client waits for an answer with the counts and the id of its request.
fn empty_profile(request: &bc::ReadUserData) -> io::Result<bs::ReadUserData> {
    let texts = request.accounts.len().saturating_mul(request.keys.len());
    if texts > MAX_PROFILE_TEXTS {
        return Err(invalid_request());
    }
    let count = |names: &[String]| u32::try_from(names.len()).map_err(|_| invalid_request());
    Ok(bs::ReadUserData {
        num_accounts: count(&request.accounts)?,
        num_keys: count(&request.keys)?,
        request_id: request.request_id,
        values: vec![String::new(); texts],
    })
}

/// Why a realm logon gets no ticket, whoever holds the account.
fn realm_logon(request: &bc::LogonRealmEx, tokens: &Tokens, realm: &str) -> Option<Server> {
    let refusal = if request.client_token != tokens.client
        || request.realm_password_hash != hash::realm_password_proof(tokens.client, tokens.server)
    {
        bs::realm_logon::FAILED
    } else if request.realm_title != realm {
        bs::realm_logon::UNAVAILABLE
    } else {
        return None;
    };
    Some(refused(request.client_token, refusal))
}

fn admit(
    tickets: &Tickets,
    games: &Mutex<games::Games>,
    account: String,
) -> io::Result<Option<BncsLease>> {
    // Hold the account across the game check without holding the ticket mutex
    // during store I/O. A game reservation may outlive both lobby connections.
    let Some(lease) = tickets.reserve(account.clone())? else {
        // A holder in no game may be gone: have it pinged, and refuse this logon all the same.
        if !lock_games(games)?.account_busy(&account)? {
            tickets.nudge_probe(&account)?;
        }
        return Ok(None);
    };
    if lock_games(games)?.account_busy(&lease.account)? {
        return Ok(None);
    }
    Ok(Some(lease))
}

fn build_chat_statstring(
    product: u32,
    realm: &str,
    character: &str,
    blob: &[u8],
) -> Option<CBytes> {
    if realm.contains(',') || character.contains(',') || blob.len() < 33 || blob.contains(&0) {
        return None;
    }
    let realm_bytes = text_bytes(realm, "realm").ok()?;
    let char_bytes = text_bytes(character, "character").ok()?;
    let mut out = Vec::with_capacity(4 + realm_bytes.len() + 1 + char_bytes.len() + 1 + blob.len());
    out.extend_from_slice(&product.to_le_bytes());
    out.extend_from_slice(&realm_bytes);
    out.push(b',');
    out.extend_from_slice(&char_bytes);
    out.push(b',');
    out.extend_from_slice(blob);
    Some(CBytes(out))
}

#[allow(clippy::too_many_arguments)]
fn build_enter_chat(
    hub: &chat::ChatHub,
    profile: Option<roster::Profile<'_>>,
    product: u32,
    seat_id: chat::SessionId,
    account: &str,
    realm: &str,
    store: &mut Store,
    request: bc::EnterChat,
) -> io::Result<bs::EnterChat> {
    if request.statstring.0.len() > 1024 {
        return Err(invalid_request());
    }
    let valid_username = request.username.is_empty()
        || request.username.eq_ignore_ascii_case(account)
        || valid_identity(account.as_bytes(), request.username.as_bytes());
    if !valid_username {
        return Err(invalid_request());
    }
    let resolved = match hub.selected_character(seat_id) {
        Some((selected_name, cached_blob)) => match profile {
            Some(profile) => match profile.character_statstring_for(store, account, &selected_name) {
                // No verdict on the hero, so the one that the character logon showed stays.
                Err(error) if characters::is_unavailable(&error) => {
                    eprintln!("{error}");
                    Some((selected_name, cached_blob))
                }
                Err(error) => return Err(error),
                Ok(Some((canonical_name, fresh_blob))) => {
                    if hub.update_character_blob_if_matches(
                        seat_id,
                        &canonical_name,
                        fresh_blob.clone(),
                    ) {
                        Some((canonical_name, Some(fresh_blob)))
                    } else {
                        hub.selected_character(seat_id)
                    }
                }
                Ok(None) => {
                    hub.clear_character_if_matches(account, &selected_name);
                    None
                }
            },
            None => Some((selected_name, cached_blob)),
        },
        None => None,
    };
    if let Some((char_name, Some(blob))) = resolved
        && let Some(statstring) = build_chat_statstring(product, realm, &char_name, &blob)
    {
        return Ok(bs::EnterChat {
            unique_name: format!("{char_name}*{account}"),
            account: account.into(),
            statstring,
        });
    }
    Ok(bs::EnterChat {
        unique_name: format!("*{account}"),
        account: account.into(),
        statstring: CBytes(product.to_le_bytes().to_vec()),
    })
}

fn join_channel(
    hub: &chat::ChatHub,
    seat_id: chat::SessionId,
    chat: &bs::EnterChat,
    requested: &str,
) -> io::Result<Vec<Server>> {
    let channel = if requested.is_empty() {
        CHANNEL
    } else if requested.trim().is_empty() {
        return Ok(vec![chat_event(
            chat,
            bs::chat_event::CHANNEL_DOES_NOT_EXIST,
            CBytes::default(),
        )]);
    } else {
        requested
    };
    let bytes = text_bytes(channel, "channel").map_err(|_| invalid_request())?;
    if bytes.len() > 63 || channel.chars().any(char::is_control) {
        return Ok(vec![chat_event(
            chat,
            bs::chat_event::CHANNEL_DOES_NOT_EXIST,
            CBytes::default(),
        )]);
    }
    Ok(hub.join_channel(seat_id, channel, chat))
}

fn refused(cookie: u32, status: u32) -> Server {
    bs::LogonRealmEx {
        mcp_cookie: cookie,
        mcp_status: status,
        ticket: None,
    }
    .into()
}

fn chat_event(chat: &bs::EnterChat, event_id: u32, text: CBytes) -> Server {
    bs::ChatEvent {
        event_id,
        username: chat.unique_name.clone(),
        text,
        ..Default::default()
    }
    .into()
}

fn invalid_request() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unexpected BNCS request")
}
