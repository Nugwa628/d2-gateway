//! One BNCS session per connection. Only a successful account proof grants
//! access to the realm, and MCP obtains its identity from a separate handoff.

use std::{
    io, mem,
    net::SocketAddrV4,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::Receiver,
    },
    time::Instant,
};

use d2_bnet::{
    bncs_client::{self as bc, BncsClient as Client},
    bncs_server::{self as bs, BncsServer as Server, RealmIdentityResult},
    hash,
    wire::{CBytes, text_bytes},
};

use super::{
    chat, games,
    limits::{Limits, Origin},
    lock_games, roster,
};
use crate::{
    native::link_pg::tx::admin::BindOutcome,
    realm::{store::Store, wire::valid_identity},
};

mod accounts;
pub(super) mod enroll;
mod identity;
#[cfg(test)]
mod tests;
mod tickets;

pub(super) use enroll::EnrollContext;
#[cfg(test)]
pub(super) use identity::fake;
use identity::{IDENTITY_TIMEOUT, PendingIdentity};
pub(super) use identity::{IdentityGate, IdentityVerifier, VerifiedIdentity};
pub(super) use tickets::Tickets;

const CHANNEL: &str = "Diablo II USA-1";
const INVALID_VERSION: u32 = 0x101;

fn random_word() -> io::Result<u32> {
    getrandom::u32().map_err(|_| io::Error::other("gateway randomness unavailable"))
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
        account: Arc<str>,
        pending: PendingIdentity<'a>,
        deadline: Instant,
    },
    SignedIn {
        tokens: Tokens,
        // Drop before `account` so ChatHub unsubscribes before releasing the Tickets BNCS lease.
        seat: chat::ChatSeat,
        account: Arc<str>,
        chat: Option<bs::EnterChat>,
        outbox: Receiver<chat::OutboxMessage>,
        channel_epoch: Arc<AtomicU64>,
        identity: Option<VerifiedIdentity>,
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

/// The one-time address verdicts of a connection; a refusal stays for the connection's life.
#[derive(Default)]
struct AddrVerdicts {
    login: Option<bool>,
    register: Option<bool>,
}

pub(super) struct Session<'a> {
    phase: Phase<'a>,
    origin: Option<Origin>,
    limits: Arc<Limits>,
    chat: chat::ChatHub,
    product: u32,
    profile: Option<roster::Profile<'a>>,
    verdicts: AddrVerdicts,
    // Set when the realm requires a verified Battle.net identity after the password.
    identity: Option<IdentityGate<'a>>,
    enroll: Option<&'a EnrollContext>,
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
            verdicts: AddrVerdicts::default(),
            identity: None,
            enroll: None,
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

    pub(super) fn with_chat(self, chat: chat::ChatHub) -> Self {
        Self { chat, ..self }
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
            .verdicts
            .login
            .get_or_insert_with(|| origin.limits.login_addr(origin.peer));
        by_addr && origin.limits.login(origin.conn, account)
    }

    fn allow_register(&mut self) -> bool {
        let Some(origin) = &self.origin else {
            return true;
        };
        let by_addr = *self
            .verdicts
            .register
            .get_or_insert_with(|| origin.limits.register_addr(origin.peer));
        by_addr && origin.limits.register(origin.conn)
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
            _ => self
                .dispatch(message, store, tickets, games, realm, mcp)
                .map(Step::replies),
        }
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
    fn sign_in(&mut self, tokens: Tokens, account: Arc<str>) -> io::Result<Vec<Server>> {
        let Some(gate) = &self.identity else {
            let (seat, outbox, channel_epoch) = self.chat.register(&account);
            self.phase = Phase::SignedIn {
                tokens,
                account,
                chat: None,
                seat,
                outbox,
                channel_epoch,
                identity: None,
            };
            return Ok(Vec::new());
        };
        let exporter = gate.exporter.ok_or_else(invalid_request)?;
        let pending = gate.verifier.challenge(exporter)?;
        let challenge = bs::RealmIdentityProof::Challenge {
            challenge: pending.nonce().to_vec(),
        };
        self.phase = Phase::AwaitingIdentity {
            tokens,
            account,
            pending,
            deadline: Instant::now() + IDENTITY_TIMEOUT,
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
            account,
            pending,
            ..
        } = mem::replace(&mut self.phase, Phase::Closed)
        else {
            return Err(invalid_request());
        };
        let gate = self.identity.as_ref().ok_or_else(invalid_request)?;
        let verified = match pending.verify(&presented)? {
            Ok(verified) => verified,
            Err(code) => return Ok(Step::refusal(code)),
        };
        // The proof is spent: a binding failure closes the connection without a verdict.
        let bound = gate
            .link
            .with(|link| link.bind(&account, verified.user_hash))
            .map_err(|_| io::Error::other("identity binding unavailable"))?;
        match bound {
            BindOutcome::BoundToAnother => {
                return Ok(Step::refusal(RealmIdentityResult::BoundToAnotherIdentity));
            }
            BindOutcome::Bound(ended) if !ended.nodes.is_empty() => {
                eprintln!(
                    "link: account {account} may not host, revoked the node(s) of its identity: {}",
                    ended.nodes.join(",")
                );
                if let Some(enroll) = self.enroll {
                    enroll.enforce(&ended);
                }
            }
            BindOutcome::Bound(_) | BindOutcome::AlreadyBound => {}
        }
        let (seat, outbox, channel_epoch) = self.chat.register(&account);
        self.phase = Phase::SignedIn {
            tokens,
            account,
            chat: None,
            seat,
            outbox,
            channel_epoch,
            identity: Some(verified),
        };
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
            (_, Client::Ping(ping)) => bs::Ping {
                cookie: ping.cookie,
            }
            .into(),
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
                if !self.allow_register() {
                    return Ok(vec![
                        bs::CreateAccount2 {
                            status: bs::account_create::STILL_BEING_CREATED,
                            suggestion: None,
                        }
                        .into(),
                    ]);
                }
                bs::CreateAccount2 {
                    status: accounts::create(store, request)?,
                    suggestion: None,
                }
                .into()
            }
            (Checked(tokens), Client::LogonResponse2(request)) => {
                let tokens = *tokens;
                if !self.allow_logon(&request.account) {
                    return Ok(vec![
                        bs::LogonResponse2 {
                            status: bs::logon::CLOSED,
                            info: Some("Too many logon attempts. Try again later.".into()),
                        }
                        .into(),
                    ]);
                }
                // A proof needs a TLS exporter, so refuse before the password is even checked.
                if self
                    .identity
                    .as_ref()
                    .is_some_and(|gate| gate.exporter.is_none())
                {
                    return Ok(vec![
                        bs::LogonResponse2 {
                            status: bs::logon::CLOSED,
                            info: Some("This realm requires a QUIC connection.".into()),
                        }
                        .into(),
                    ]);
                }
                let mut followup = Vec::new();
                let (status, info) = match accounts::logon(store, tokens, request)? {
                    Ok(account) => match admit(tickets, games, account) {
                        Ok(Some(account)) => {
                            followup = self.sign_in(tokens, account)?;
                            (bs::logon::OK, None)
                        }
                        Ok(None) => (bs::logon::CLOSED, Some("Account already in use.".into())),
                        Err(_) => (
                            bs::logon::CLOSED,
                            Some("Realm temporarily unavailable.".into()),
                        ),
                    },
                    Err(status) => (status, None),
                };
                let mut replies = vec![bs::LogonResponse2 { status, info }.into()];
                replies.append(&mut followup);
                return Ok(replies);
            }
            (SignedIn { .. }, Client::NewsInfo(_)) => bs::NewsInfo {
                entries: vec![bs::NewsEntry {
                    timestamp: 0,
                    text: format!("Welcome to {realm}."),
                }],
                ..Default::default()
            }
            .into(),
            (SignedIn { .. }, Client::QueryRealms2(_)) => bs::QueryRealms2 {
                unknown: 0,
                realms: vec![bs::Realm {
                    unknown: 1,
                    title: realm.into(),
                    description: "Local realm".into(),
                }],
            }
            .into(),
            (
                SignedIn {
                    tokens,
                    account,
                    identity,
                    ..
                },
                Client::LogonRealmEx(request),
            ) if request.client_token == tokens.client
                && request.realm_password_hash
                    == hash::realm_password_proof(tokens.client, tokens.server) =>
            {
                if request.realm_title != realm {
                    refused(request.client_token, bs::realm_logon::UNAVAILABLE)
                } else {
                    // A surviving BNCS socket cannot open a replacement lobby
                    // while its previous MCP session still has a direct seat.
                    // Keep games locked through issue, in the ticker's order.
                    let mut games = lock_games(games)?;
                    if games.account_busy(account)? {
                        refused(request.client_token, bs::realm_logon::UNAVAILABLE)
                    } else {
                        let conn = self.origin.as_ref().map(|origin| origin.conn);
                        tickets
                            .issue(account, tokens.client, mcp, conn, *identity)?
                            .into()
                    }
                }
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
            // A game ending leaves the account signed in for the next MCP handoff.
            (
                SignedIn { .. },
                Client::LeaveGame(_) | Client::DeviceAuth(_) | Client::Other { .. },
            ) => {
                return Ok(Vec::new());
            }
            (
                SignedIn {
                    account, identity, ..
                },
                Client::EnrollCommunityNode(req),
            ) => enroll::handle(
                req,
                Some(account),
                identity.as_ref(),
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
}

fn admit(
    tickets: &Tickets,
    games: &Mutex<games::Games>,
    account: String,
) -> io::Result<Option<Arc<str>>> {
    // Hold the account across the game check without holding the ticket mutex
    // during store I/O. A game reservation may outlive both lobby connections.
    let Some(lease) = tickets.reserve(account)? else {
        return Ok(None);
    };
    if lock_games(games)?.account_busy(&lease)? {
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
            Some(profile) => match profile.character_statstring_for(store, account, &selected_name)? {
                Some((canonical_name, fresh_blob)) => {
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
                None => {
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
