//! One BNCS session per connection. Only a successful account proof grants
//! access to the realm, and MCP obtains its identity from a separate handoff.

use std::{
    io,
    net::SocketAddrV4,
    sync::{Arc, Mutex},
};

use d2_bnet::{
    bncs_client::{self as bc, BncsClient as Client},
    bncs_server::{self as bs, BncsServer as Server},
    hash,
    wire::{CBytes, text_bytes},
};

use super::{games, limits::Origin, lock_games};
use crate::realm::{store::Store, wire::valid_identity};

mod accounts;
#[cfg(test)]
mod tests;
mod tickets;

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

enum Phase {
    Connected,
    Challenge {
        server: u32,
        expected: Option<bc::AuthCheck>,
    },
    Checked(Tokens),
    SignedIn {
        tokens: Tokens,
        account: Arc<str>,
        chat: Option<bs::EnterChat>,
    },
}

/// The one-time address verdicts of a connection; a refusal stays for the connection's life.
#[derive(Default)]
struct AddrVerdicts {
    login: Option<bool>,
    register: Option<bool>,
}

pub(super) struct Session {
    phase: Phase,
    origin: Option<Origin>,
    verdicts: AddrVerdicts,
}

impl Session {
    pub(super) fn new() -> Self {
        Self {
            phase: Phase::Connected,
            origin: None,
            verdicts: AddrVerdicts::default(),
        }
    }

    /// A session on a QUIC connection: tickets bind to its `ConnId` and requests are rate limited.
    pub(super) fn quic(origin: Origin) -> Self {
        Self {
            origin: Some(origin),
            ..Self::new()
        }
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
                let (status, info) = match accounts::logon(store, tokens, request)? {
                    Ok(account) => match admit(tickets, games, account) {
                        Ok(Some(account)) => {
                            self.phase = SignedIn {
                                tokens,
                                account,
                                chat: None,
                            };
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
                bs::LogonResponse2 { status, info }.into()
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
                    tokens, account, ..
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
                        tickets.issue(account, tokens.client, mcp, conn)?.into()
                    }
                }
            }
            (_, Client::LogonRealmEx(request)) => {
                refused(request.client_token, bs::realm_logon::FAILED)
            }
            (SignedIn { account, chat, .. }, Client::EnterChat(request)) => {
                let entered = enter_chat(account, request)?;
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
                    chat: Some(chat), ..
                },
                Client::JoinChannel(request),
            ) => return join_channel(chat, &request.channel),
            (SignedIn { chat, .. }, Client::LeaveChat(_) | Client::NotifyJoin(_)) => {
                *chat = None;
                return Ok(Vec::new());
            }
            (SignedIn { account, .. }, Client::ChatCommand(_)) => {
                let limited = self
                    .origin
                    .as_ref()
                    .is_some_and(|origin| !origin.limits.chat(account));
                return Ok(limited
                    .then(|| {
                        bs::ChatEvent {
                            event_id: bs::chat_event::ERROR,
                            text: CBytes(b"You are sending messages too quickly.".to_vec()),
                            ..Default::default()
                        }
                        .into()
                    })
                    .into_iter()
                    .collect());
            }
            // A game ending leaves the account signed in for the next MCP handoff.
            (SignedIn { .. }, Client::LeaveGame(_) | Client::Other { .. }) => {
                return Ok(Vec::new());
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

// This display name is local to this connection. Only MCP selects a character
// and establishes ownership for game operations.
fn enter_chat(account: &str, request: bc::EnterChat) -> io::Result<bs::EnterChat> {
    let unique_name = if valid_identity(account.as_bytes(), request.username.as_bytes()) {
        format!("{}*{account}", request.username)
    } else if request.username.is_empty() || request.username.eq_ignore_ascii_case(account) {
        format!("*{account}")
    } else {
        return Err(invalid_request());
    };
    if request.statstring.0.len() > 1024 {
        return Err(invalid_request());
    }
    Ok(bs::EnterChat {
        unique_name,
        account: account.into(),
        statstring: request.statstring,
    })
}

fn join_channel(chat: &bs::EnterChat, requested: &str) -> io::Result<Vec<Server>> {
    let channel = if requested.is_empty() {
        CHANNEL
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
    Ok(vec![
        chat_event(chat, bs::chat_event::CHANNEL, CBytes(bytes)),
        chat_event(chat, bs::chat_event::SHOW_USER, chat.statstring.clone()),
    ])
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
