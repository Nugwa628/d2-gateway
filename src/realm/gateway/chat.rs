use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
};

use d2_bnet::{
    bncs_server::{self as bs, BncsServer, chat_event as ev},
    wire::{CBytes, text_bytes},
};

// Bit 31 is unused by BNETDocs flags (0x0001..0x0040) and marks gateway global broadcasts.
pub(super) const GLOBAL_CHAT_EVENT_FLAG: u32 = 0x8000_0000;
pub(super) const MAX_GLOBAL_MESSAGE_LEN: usize = 200;
pub(crate) const MAX_SYSTEM_BROADCAST_BYTES: usize = 220;
const MAX_RAW_GLOBAL_MESSAGE_BYTES: usize = 1024;
const OUTBOX_CAPACITY: usize = 256;

const USAGE_HINT: &str =
    "Usage: /g <message> (aliases: /global, /all). Toggle with /global on | /global off.";
const HELP_TEXT: &str = "Realm commands: /g <msg> (aliases: /global, /all), /global on|off, /help";
const MUTED_HINT: &str = "Global chat is muted. Use /global on to enable it.";
const TOO_LONG_ERROR: &str = "Global chat message is too long (max 200 characters).";
const UNSUPPORTED_CHARS_ERROR: &str = "Global chat message contains unsupported characters.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct SessionId(u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OutboxMessage {
    pub channel_epoch: Option<u64>,
    pub message: BncsServer,
}

#[derive(Clone, PartialEq, Eq)]
struct ChannelMember {
    unique_name: String,
    statstring: CBytes,
    flags: u32,
}

struct Channel {
    display_name: String,
    members: Vec<SessionId>,
}

struct Subscriber {
    account: String,
    character: Option<String>,
    character_blob: Option<Vec<u8>>,
    channel: Option<String>,
    member: Option<ChannelMember>,
    channel_epoch: Arc<AtomicU64>,
    global_enabled: bool,
    tx: SyncSender<OutboxMessage>,
}

#[derive(Default)]
struct ChatHubState {
    next_id: u64,
    subscribers: HashMap<SessionId, Subscriber>,
    channels: HashMap<String, Channel>,
}

// Leaf lock only: never hold across socket I/O, store I/O, Tickets, or Games locks.
#[derive(Clone, Default)]
pub(crate) struct ChatHub {
    inner: Arc<Mutex<ChatHubState>>,
}

pub(super) struct ChatSeat {
    id: SessionId,
    hub: ChatHub,
}

impl ChatSeat {
    pub(super) fn id(&self) -> SessionId {
        self.id
    }
}

impl Drop for ChatSeat {
    fn drop(&mut self) {
        let mut state = self.hub.lock();
        remove_from_channel(&mut state, self.id);
        state.subscribers.remove(&self.id);
    }
}

fn show_user_event(member: &ChannelMember) -> BncsServer {
    bs::ChatEvent {
        event_id: ev::SHOW_USER,
        flags: member.flags,
        username: member.unique_name.clone(),
        text: member.statstring.clone(),
        ..Default::default()
    }
    .into()
}

fn join_event(member: &ChannelMember) -> BncsServer {
    bs::ChatEvent {
        event_id: ev::JOIN,
        flags: member.flags,
        username: member.unique_name.clone(),
        text: member.statstring.clone(),
        ..Default::default()
    }
    .into()
}

fn leave_event(unique_name: String) -> BncsServer {
    bs::ChatEvent {
        event_id: ev::LEAVE,
        username: unique_name,
        text: CBytes::default(),
        ..Default::default()
    }
    .into()
}

fn broadcast_channel_to(state: &ChatHubState, peers: &[SessionId], event: &BncsServer) {
    for peer_id in peers {
        if let Some(peer) = state.subscribers.get(peer_id) {
            let epoch = peer.channel_epoch.load(Ordering::Acquire);
            let _ = peer.tx.try_send(OutboxMessage {
                channel_epoch: Some(epoch),
                message: event.clone(),
            });
        }
    }
}

fn remove_from_channel(state: &mut ChatHubState, id: SessionId) {
    let Some(sub) = state.subscribers.get_mut(&id) else {
        return;
    };
    let Some(old_key) = sub.channel.take() else {
        sub.member = None;
        return;
    };
    let old_member = sub.member.take();
    sub.channel_epoch.fetch_add(1, Ordering::AcqRel);
    let mut peers = Vec::new();
    if let Some(chan) = state.channels.get_mut(&old_key) {
        chan.members.retain(|&member_id| member_id != id);
        if chan.members.is_empty() {
            state.channels.remove(&old_key);
        } else {
            peers = chan.members.clone();
        }
    }
    if let Some(leaving) = old_member
        && !peers.is_empty()
    {
        let event = leave_event(leaving.unique_name);
        broadcast_channel_to(state, &peers, &event);
    }
}

impl ChatHub {
    fn lock(&self) -> MutexGuard<'_, ChatHubState> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn register(
        &self,
        account: &str,
    ) -> (ChatSeat, Receiver<OutboxMessage>, Arc<AtomicU64>) {
        let (tx, rx) = mpsc::sync_channel(OUTBOX_CAPACITY);
        let channel_epoch = Arc::new(AtomicU64::new(0));
        let mut state = self.lock();
        state.next_id = state.next_id.wrapping_add(1);
        let id = SessionId(state.next_id);
        state.subscribers.insert(
            id,
            Subscriber {
                account: account.to_ascii_lowercase(),
                character: None,
                character_blob: None,
                channel: None,
                member: None,
                channel_epoch: Arc::clone(&channel_epoch),
                global_enabled: true,
                tx,
            },
        );
        (
            ChatSeat {
                id,
                hub: self.clone(),
            },
            rx,
            channel_epoch,
        )
    }

    pub(super) fn set_character(
        &self,
        account: &str,
        character: String,
        statstring_blob: Option<Vec<u8>>,
    ) {
        let key = account.to_ascii_lowercase();
        let mut state = self.lock();
        for sub in state.subscribers.values_mut() {
            if sub.account == key {
                sub.character = Some(character.clone());
                sub.character_blob = statstring_blob.clone();
            }
        }
    }

    pub(super) fn clear_character(&self, account: &str) {
        let key = account.to_ascii_lowercase();
        let mut state = self.lock();
        let mut to_leave = Vec::new();
        for (&id, sub) in state.subscribers.iter_mut() {
            if sub.account == key {
                let had_character = sub.character.take().is_some();
                sub.character_blob = None;
                if had_character && sub.channel.is_some() {
                    to_leave.push(id);
                }
            }
        }
        for id in to_leave {
            remove_from_channel(&mut state, id);
        }
    }

    pub(super) fn clear_character_if_matches(&self, account: &str, character: &str) {
        let key = account.to_ascii_lowercase();
        let mut state = self.lock();
        let mut to_leave = Vec::new();
        for (&id, sub) in state.subscribers.iter_mut() {
            if sub.account == key
                && sub
                    .character
                    .as_deref()
                    .is_some_and(|current| current.eq_ignore_ascii_case(character))
            {
                sub.character = None;
                sub.character_blob = None;
                if sub.channel.is_some() {
                    to_leave.push(id);
                }
            }
        }
        for id in to_leave {
            remove_from_channel(&mut state, id);
        }
    }

    pub(super) fn selected_character(&self, id: SessionId) -> Option<(String, Option<Vec<u8>>)> {
        self.lock().subscribers.get(&id).and_then(|sub| {
            sub.character
                .as_ref()
                .map(|name| (name.clone(), sub.character_blob.clone()))
        })
    }

    pub(super) fn update_character_blob_if_matches(
        &self,
        id: SessionId,
        character: &str,
        blob: Vec<u8>,
    ) -> bool {
        let mut state = self.lock();
        let Some(sub) = state.subscribers.get_mut(&id) else {
            return false;
        };
        if sub
            .character
            .as_deref()
            .is_some_and(|current| current.eq_ignore_ascii_case(character))
        {
            sub.character = Some(character.to_owned());
            sub.character_blob = Some(blob);
            true
        } else {
            false
        }
    }

    pub(super) fn join_channel(
        &self,
        id: SessionId,
        channel: &str,
        entered: &bs::EnterChat,
    ) -> Vec<BncsServer> {
        let mut state = self.lock();
        if !state.subscribers.contains_key(&id) {
            return Vec::new();
        }
        let new_key = channel.to_ascii_lowercase();
        let new_member = ChannelMember {
            unique_name: entered.unique_name.clone(),
            statstring: entered.statstring.clone(),
            flags: 0,
        };
        let existing_channel = state.subscribers.get(&id).and_then(|s| s.channel.clone());
        if existing_channel.as_deref() == Some(new_key.as_str()) {
            let old_member = state.subscribers.get_mut(&id).and_then(|sub| {
                sub.channel_epoch.fetch_add(1, Ordering::AcqRel);
                sub.member.replace(new_member.clone())
            });
            let chan = state
                .channels
                .entry(new_key.clone())
                .or_insert_with(|| Channel {
                    display_name: channel.to_owned(),
                    members: Vec::new(),
                });
            if !chan.members.contains(&id) {
                chan.members.push(id);
            }
            let peers: Vec<SessionId> = chan
                .members
                .iter()
                .copied()
                .filter(|&peer_id| peer_id != id)
                .collect();
            if !peers.is_empty() {
                match old_member {
                    Some(old) if old.unique_name != new_member.unique_name => {
                        broadcast_channel_to(&state, &peers, &leave_event(old.unique_name));
                        broadcast_channel_to(&state, &peers, &join_event(&new_member));
                    }
                    Some(old)
                        if old.statstring != new_member.statstring
                            || old.flags != new_member.flags =>
                    {
                        broadcast_channel_to(&state, &peers, &join_event(&new_member));
                    }
                    Some(_) => {}
                    None => {
                        broadcast_channel_to(&state, &peers, &join_event(&new_member));
                    }
                }
            }
        } else {
            if existing_channel.is_some() {
                remove_from_channel(&mut state, id);
            }
            if let Some(sub) = state.subscribers.get_mut(&id) {
                sub.channel = Some(new_key.clone());
                sub.member = Some(new_member.clone());
                sub.channel_epoch.fetch_add(1, Ordering::AcqRel);
            }
            let peers = {
                let chan = state
                    .channels
                    .entry(new_key.clone())
                    .or_insert_with(|| Channel {
                        display_name: channel.to_owned(),
                        members: Vec::new(),
                    });
                let existing: Vec<SessionId> = chan
                    .members
                    .iter()
                    .copied()
                    .filter(|&peer_id| peer_id != id)
                    .collect();
                chan.members.push(id);
                existing
            };
            if !peers.is_empty() {
                broadcast_channel_to(&state, &peers, &join_event(&new_member));
            }
        }

        let chan = &state.channels[&new_key];
        let channel_bytes = text_bytes(&chan.display_name, "channel")
            .unwrap_or_else(|_| chan.display_name.as_bytes().to_vec());
        let mut replies = Vec::with_capacity(1 + chan.members.len());
        replies.push(
            bs::ChatEvent {
                event_id: ev::CHANNEL,
                username: entered.unique_name.clone(),
                text: CBytes(channel_bytes),
                ..Default::default()
            }
            .into(),
        );
        for &member_id in &chan.members {
            if let Some(member) = state
                .subscribers
                .get(&member_id)
                .and_then(|sub| sub.member.as_ref())
            {
                replies.push(show_user_event(member));
            }
        }
        replies
    }

    pub(super) fn leave_channel(&self, id: SessionId) {
        let mut state = self.lock();
        remove_from_channel(&mut state, id);
    }

    pub(super) fn set_global_enabled(&self, id: SessionId, enabled: bool) {
        if let Some(sub) = self.lock().subscribers.get_mut(&id) {
            sub.global_enabled = enabled;
        }
    }

    pub(super) fn is_global_enabled(&self, id: SessionId) -> bool {
        self.lock()
            .subscribers
            .get(&id)
            .is_some_and(|sub| sub.global_enabled)
    }

    pub(super) fn display_name(&self, id: SessionId, account: &str) -> String {
        self.lock()
            .subscribers
            .get(&id)
            .and_then(|sub| sub.character.clone())
            .unwrap_or_else(|| account.to_owned())
    }

    pub(super) fn broadcast_global(
        &self,
        sender_id: SessionId,
        account: &str,
        msg: &str,
    ) -> BncsServer {
        let sender = self.display_name(sender_id, account);
        let formatted = format!("[Global] {sender}: {msg}");
        let bytes = text_bytes(&formatted, "global").expect("validated Latin-1 global message");
        let event: BncsServer = bs::ChatEvent {
            event_id: ev::BROADCAST,
            flags: GLOBAL_CHAT_EVENT_FLAG,
            username: sender,
            text: CBytes(bytes),
            ..Default::default()
        }
        .into();
        let outbox_msg = OutboxMessage {
            channel_epoch: None,
            message: event.clone(),
        };
        let state = self.lock();
        for (&sub_id, sub) in &state.subscribers {
            if sub_id != sender_id && sub.global_enabled {
                let _ = sub.tx.try_send(outbox_msg.clone());
            }
        }
        event
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn try_broadcast_system(&self, message: &str) -> Result<usize, &'static str> {
        let bytes = sanitize_system_broadcast(message)?;
        Ok(self.broadcast_system_bytes(bytes))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn broadcast_system(&self, message: &str) -> usize {
        let Ok(bytes) = sanitize_system_broadcast(message) else {
            return 0;
        };
        self.broadcast_system_bytes(bytes)
    }

    fn broadcast_system_bytes(&self, bytes: Vec<u8>) -> usize {
        let event = OutboxMessage {
            channel_epoch: None,
            message: BncsServer::ChatEvent(bs::ChatEvent {
                event_id: ev::BROADCAST,
                // Bit 31 must stay clear so clients render this as a system broadcast rather than [Global].
                flags: 0,
                username: String::new(),
                text: CBytes(bytes),
                ..Default::default()
            }),
        };
        let state = self.lock();
        let mut delivered = 0;
        for sub in state.subscribers.values() {
            if sub.tx.try_send(event.clone()).is_ok() {
                delivered += 1;
            }
        }
        delivered
    }
}

pub(crate) fn sanitize_system_broadcast(message: &str) -> Result<Vec<u8>, &'static str> {
    let cleaned: String = message
        .chars()
        .filter_map(|ch| match ch {
            '\t' | '\r' | '\n' => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err("broadcast message must not be empty");
    }
    let bytes = text_bytes(trimmed, "broadcast")
        .map_err(|_| "broadcast message must contain only printable Latin-1 characters")?;
    if bytes.len() > MAX_SYSTEM_BROADCAST_BYTES {
        return Err("broadcast message exceeds 220 bytes");
    }
    Ok(bytes)
}

pub(super) fn error_event(text: &str) -> BncsServer {
    bs::ChatEvent {
        event_id: ev::ERROR,
        text: CBytes(text.as_bytes().to_vec()),
        ..Default::default()
    }
    .into()
}

fn info_event(text: &str) -> BncsServer {
    bs::ChatEvent {
        event_id: ev::INFO,
        text: CBytes(text.as_bytes().to_vec()),
        ..Default::default()
    }
    .into()
}

fn sanitize_global_message(raw_msg: &str) -> String {
    let mut out: Vec<char> = Vec::with_capacity(raw_msg.len().min(MAX_RAW_GLOBAL_MESSAGE_BYTES));
    for ch in raw_msg.chars() {
        let ch = match ch {
            '\t' => ' ',
            c if c.is_control() => continue,
            c => c,
        };
        if out.ends_with(&['\u{00ff}', 'c']) {
            out.truncate(out.len() - 2);
        } else if matches!(ch, 'r' | 'R') && out.last() == Some(&'|') {
            out.pop();
        } else if ch.is_ascii_hexdigit()
            && out.len() >= 9
            && out[out.len() - 9] == '|'
            && matches!(out[out.len() - 8], 'c' | 'C')
            && out[out.len() - 7..].iter().all(|c| c.is_ascii_hexdigit())
        {
            out.truncate(out.len() - 9);
        } else {
            out.push(ch);
        }
    }
    while out.ends_with(&['\u{00ff}', 'c']) {
        out.truncate(out.len() - 2);
    }
    let text: String = out.into_iter().collect();
    text.trim().to_owned()
}

fn send_global(
    chat: &ChatHub,
    seat_id: SessionId,
    account: &str,
    raw_msg: &str,
) -> io::Result<Vec<BncsServer>> {
    if !chat.is_global_enabled(seat_id) {
        return Ok(vec![info_event(MUTED_HINT)]);
    }
    if raw_msg.len() > MAX_RAW_GLOBAL_MESSAGE_BYTES {
        return Ok(vec![error_event(TOO_LONG_ERROR)]);
    }
    let sanitized = sanitize_global_message(raw_msg);
    if sanitized.is_empty() {
        return Ok(vec![info_event(USAGE_HINT)]);
    }
    if sanitized.chars().count() > MAX_GLOBAL_MESSAGE_LEN {
        return Ok(vec![error_event(TOO_LONG_ERROR)]);
    }
    let Ok(bytes) = text_bytes(&sanitized, "global") else {
        return Ok(vec![error_event(UNSUPPORTED_CHARS_ERROR)]);
    };
    if bytes.len() > MAX_GLOBAL_MESSAGE_LEN {
        return Ok(vec![error_event(TOO_LONG_ERROR)]);
    }
    let sender_event = chat.broadcast_global(seat_id, account, &sanitized);
    Ok(vec![sender_event])
}

pub(super) fn handle_command(
    chat: &ChatHub,
    seat_id: SessionId,
    account: &str,
    raw: &str,
) -> io::Result<Vec<BncsServer>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let (cmd, rest) = match trimmed.find(char::is_whitespace) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    };
    if cmd.eq_ignore_ascii_case("/g") || cmd.eq_ignore_ascii_case("/all") {
        if rest.is_empty() {
            return Ok(vec![info_event(USAGE_HINT)]);
        }
        return send_global(chat, seat_id, account, rest);
    }
    if cmd.eq_ignore_ascii_case("/global") {
        if rest.is_empty() {
            return Ok(vec![info_event(USAGE_HINT)]);
        }
        if rest.eq_ignore_ascii_case("off") {
            chat.set_global_enabled(seat_id, false);
            return Ok(vec![info_event("Global chat muted.")]);
        }
        if rest.eq_ignore_ascii_case("on") {
            chat.set_global_enabled(seat_id, true);
            return Ok(vec![info_event("Global chat enabled.")]);
        }
        return send_global(chat, seat_id, account, rest);
    }
    if cmd.eq_ignore_ascii_case("/help") || cmd == "/?" {
        return Ok(vec![info_event(HELP_TEXT)]);
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unwrap_event(replies: Vec<BncsServer>) -> bs::ChatEvent {
        let [BncsServer::ChatEvent(event)]: [BncsServer; 1] = replies.try_into().unwrap() else {
            panic!("expected one ChatEvent");
        };
        event
    }

    #[test]
    fn sanitizer_strips_controls_and_color_codes_and_preserves_plain_pipes() {
        assert_eq!(
            sanitize_global_message("  hello\tworld\r\n  "),
            "hello world"
        );
        assert_eq!(sanitize_global_message("a\x00b\x07c\x1bd\x7fe"), "abcde");
        assert_eq!(sanitize_global_message("\u{00ff}c8gold text"), "gold text");
        assert_eq!(sanitize_global_message("|c00FF0000red|r text"), "red text");
        assert_eq!(sanitize_global_message("|CdeadBEEFblue|R"), "blue");
        assert_eq!(sanitize_global_message("|c|r00FF0000nested"), "nested");
        assert_eq!(sanitize_global_message("\u{00ff}|rc8nested"), "nested");
        assert_eq!(
            sanitize_global_message("|c\u{00ff}c100FF0000nested"),
            "nested"
        );
        assert_eq!(
            sanitize_global_message("\u{00ff}\u{00ff}c1c2nested"),
            "nested"
        );
        assert_eq!(
            sanitize_global_message("|c00FF000\u{00ff}c10nested"),
            "nested"
        );
        assert_eq!(sanitize_global_message("200ed | 15ias"), "200ed | 15ias");
        assert_eq!(
            sanitize_global_message("|c1234567 short"),
            "|c1234567 short"
        );
        assert_eq!(sanitize_global_message("  |c00FF0000|r \r\n\t "), "");
        assert_eq!(sanitize_global_message("hello \u{00ff}c"), "hello");
        assert_eq!(sanitize_global_message("\u{00ff}|rc"), "");
    }

    #[test]
    fn trailing_color_prefixes_and_linear_worst_case_are_bounded() {
        let hub = ChatHub::default();
        let (alice, _rx_a, _) = hub.register("alice");
        let (_bob, rx_b, _) = hub.register("bob");

        for empty in ["/g \u{00ff}c", "/g   \u{00ff}c   ", "/g \u{00ff}|rc"] {
            let info = unwrap_event(handle_command(&hub, alice.id(), "alice", empty).unwrap());
            assert_eq!(info.event_id, ev::INFO, "{empty}");
            assert_eq!(info.text(), USAGE_HINT, "{empty}");
        }
        assert!(rx_b.try_recv().is_err());

        let hello =
            unwrap_event(handle_command(&hub, alice.id(), "alice", "/g hello \u{00ff}c").unwrap());
        assert_eq!(hello.event_id, ev::BROADCAST);
        assert_eq!(hello.text(), "[Global] alice: hello");
        assert!(rx_b.try_recv().is_ok());

        let huge = format!("{}{}", "|".repeat(32_000), "r".repeat(32_000));
        assert_eq!(sanitize_global_message(&huge), "");

        let raw_reject =
            unwrap_event(handle_command(&hub, alice.id(), "alice", &format!("/g {huge}")).unwrap());
        assert_eq!(raw_reject.event_id, ev::ERROR);
        assert_eq!(raw_reject.text(), TOO_LONG_ERROR);
        assert!(rx_b.try_recv().is_err());
    }

    #[test]
    fn max_length_accepts_200_and_rejects_201() {
        let hub = ChatHub::default();
        let (seat, _rx, _) = hub.register("alice");
        let ok_msg = "a".repeat(MAX_GLOBAL_MESSAGE_LEN);
        let event = unwrap_event(
            handle_command(&hub, seat.id(), "alice", &format!("/g {ok_msg}")).unwrap(),
        );
        assert_eq!(event.event_id, ev::BROADCAST);
        assert_eq!(event.flags, GLOBAL_CHAT_EVENT_FLAG);
        assert_eq!(event.text(), format!("[Global] alice: {ok_msg}"));

        let too_long = "a".repeat(MAX_GLOBAL_MESSAGE_LEN + 1);
        let err = unwrap_event(
            handle_command(&hub, seat.id(), "alice", &format!("/g {too_long}")).unwrap(),
        );
        assert_eq!(err.event_id, ev::ERROR);
        assert_eq!(err.text(), TOO_LONG_ERROR);
    }

    #[test]
    fn unsupported_non_latin1_characters_are_rejected() {
        let hub = ChatHub::default();
        let (seat, _rx, _) = hub.register("alice");
        let err = unwrap_event(handle_command(&hub, seat.id(), "alice", "/g hi 😀").unwrap());
        assert_eq!(err.event_id, ev::ERROR);
        assert_eq!(err.text(), UNSUPPORTED_CHARS_ERROR);
    }

    #[test]
    fn commands_aliases_toggles_help_and_empty_hints() {
        let hub = ChatHub::default();
        let (alice, _rx_a, _) = hub.register("Alice");
        let (bob, rx_b, _) = hub.register("Bob");
        hub.set_character("alice", "PaladinA".into(), None);

        for empty in ["/g", "/g   ", "/all", "/global", "/g |c00FF0000|r\t"] {
            let info = unwrap_event(handle_command(&hub, alice.id(), "Alice", empty).unwrap());
            assert_eq!(info.event_id, ev::INFO, "{empty}");
            assert_eq!(info.text(), USAGE_HINT, "{empty}");
        }
        assert!(rx_b.try_recv().is_err());

        for cmd in ["/help", "/HELP", "/?"] {
            let info = unwrap_event(handle_command(&hub, alice.id(), "Alice", cmd).unwrap());
            assert_eq!(info.event_id, ev::INFO, "{cmd}");
            assert_eq!(info.text(), HELP_TEXT, "{cmd}");
        }

        assert!(
            handle_command(&hub, alice.id(), "Alice", "   ")
                .unwrap()
                .is_empty()
        );
        assert!(
            handle_command(&hub, alice.id(), "Alice", "hello")
                .unwrap()
                .is_empty()
        );
        assert!(
            handle_command(&hub, alice.id(), "Alice", "/unknown hi")
                .unwrap()
                .is_empty()
        );

        for (input, expected) in [
            ("/g hi", "[Global] PaladinA: hi"),
            ("/G loud", "[Global] PaladinA: loud"),
            ("/all everyone", "[Global] PaladinA: everyone"),
            ("/global on fire!", "[Global] PaladinA: on fire!"),
        ] {
            let echo = unwrap_event(handle_command(&hub, alice.id(), "Alice", input).unwrap());
            assert_eq!(echo.event_id, ev::BROADCAST);
            assert_eq!(echo.flags, GLOBAL_CHAT_EVENT_FLAG);
            assert_eq!(echo.username, "PaladinA");
            assert_eq!(echo.text(), expected);
            let BncsServer::ChatEvent(received) = rx_b.try_recv().unwrap().message else {
                panic!();
            };
            assert_eq!(received, echo);
        }

        let muted = unwrap_event(handle_command(&hub, bob.id(), "Bob", "/global OFF").unwrap());
        assert_eq!(muted.event_id, ev::INFO);
        assert_eq!(muted.text(), "Global chat muted.");
        assert!(!hub.is_global_enabled(bob.id()));

        let reminder = unwrap_event(handle_command(&hub, bob.id(), "Bob", "/g test").unwrap());
        assert_eq!(reminder.event_id, ev::INFO);
        assert_eq!(reminder.text(), MUTED_HINT);

        let _ = handle_command(&hub, alice.id(), "Alice", "/g missed").unwrap();
        assert!(rx_b.try_recv().is_err());

        let unmuted = unwrap_event(handle_command(&hub, bob.id(), "Bob", "/global On").unwrap());
        assert_eq!(unmuted.event_id, ev::INFO);
        assert_eq!(unmuted.text(), "Global chat enabled.");
        assert!(hub.is_global_enabled(bob.id()));

        let _ = handle_command(&hub, alice.id(), "Alice", "/g back").unwrap();
        let BncsServer::ChatEvent(received) = rx_b.try_recv().unwrap().message else {
            panic!();
        };
        assert_eq!(received.text(), "[Global] PaladinA: back");
    }

    #[test]
    fn hub_character_tracking_clear_and_no_bleed_across_sessions() {
        let hub = ChatHub::default();
        // Setting a character with no active subscriber is a no-op and never bleeds.
        hub.set_character("alice", "GhostHero".into(), None);

        let (seat_a, rx_a, _) = hub.register("Alice");
        assert_eq!(hub.display_name(seat_a.id(), "Alice"), "Alice");
        hub.set_character("ALICE", "HeroA".into(), None);
        assert_eq!(hub.display_name(seat_a.id(), "alice"), "HeroA");

        hub.clear_character_if_matches("alice", "OtherHero");
        assert_eq!(hub.display_name(seat_a.id(), "alice"), "HeroA");
        hub.clear_character_if_matches("ALICE", "heroa");
        assert_eq!(hub.display_name(seat_a.id(), "alice"), "alice");

        hub.set_character("alice", "HeroA".into(), None);
        hub.clear_character("ALICE");
        assert_eq!(hub.display_name(seat_a.id(), "alice"), "alice");

        hub.set_character("alice", "HeroA".into(), None);
        drop(seat_a);
        drop(rx_a);
        let (seat_next, _rx_next, _) = hub.register("alice");
        assert_eq!(hub.display_name(seat_next.id(), "alice"), "alice");
    }

    #[test]
    fn slow_reader_bounded_outbox_never_blocks_sender_or_others() {
        let hub = ChatHub::default();
        let (sender, _rx_sender, _) = hub.register("sender");
        let (_slow, rx_slow, _) = hub.register("slow");
        let (_fast, rx_fast, _) = hub.register("fast");

        for i in 0..(OUTBOX_CAPACITY + 32) {
            let msg = format!("msg {i}");
            let _ = hub.broadcast_global(sender.id(), "sender", &msg);
            assert!(rx_fast.try_recv().is_ok());
        }
        let mut drained = 0;
        while rx_slow.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, OUTBOX_CAPACITY);
    }

    fn enter(unique_name: &str, statstring: &[u8]) -> bs::EnterChat {
        bs::EnterChat {
            unique_name: unique_name.into(),
            statstring: CBytes(statstring.to_vec()),
            account: "acc".into(),
        }
    }

    fn unwrap_events(replies: Vec<BncsServer>) -> Vec<bs::ChatEvent> {
        replies
            .into_iter()
            .map(|msg| match msg {
                BncsServer::ChatEvent(event) => event,
                other => panic!("expected ChatEvent, got {other:?}"),
            })
            .collect()
    }

    fn drain_events(rx: &Receiver<OutboxMessage>) -> Vec<bs::ChatEvent> {
        let mut events = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            let BncsServer::ChatEvent(event) = msg.message else {
                panic!("expected ChatEvent");
            };
            events.push(event);
        }
        events
    }

    #[test]
    fn selected_character_tracks_and_clears_statstring_blob() {
        let hub = ChatHub::default();
        let (seat, _rx, _) = hub.register("Alice");
        assert_eq!(hub.selected_character(seat.id()), None);

        hub.set_character("ALICE", "HeroA".into(), Some(vec![1; 33]));
        assert_eq!(
            hub.selected_character(seat.id()),
            Some(("HeroA".into(), Some(vec![1; 33])))
        );

        assert!(hub.update_character_blob_if_matches(seat.id(), "HeroA", vec![2; 33]));
        assert_eq!(
            hub.selected_character(seat.id()),
            Some(("HeroA".into(), Some(vec![2; 33])))
        );

        hub.clear_character_if_matches("alice", "OtherHero");
        assert!(hub.selected_character(seat.id()).is_some());

        hub.clear_character_if_matches("alice", "heroa");
        assert_eq!(hub.selected_character(seat.id()), None);

        hub.set_character("alice", "HeroA".into(), Some(vec![3; 33]));
        hub.clear_character("ALICE");
        assert_eq!(hub.selected_character(seat.id()), None);
    }

    #[test]
    fn update_character_blob_if_matches_rejects_stale_refresh_after_clear_or_switch() {
        let hub = ChatHub::default();
        let (seat, _rx, _) = hub.register("Alice");

        hub.set_character("alice", "HeroA".into(), Some(vec![1; 33]));
        hub.clear_character("alice");
        assert!(!hub.update_character_blob_if_matches(seat.id(), "HeroA", vec![9; 33]));
        assert_eq!(hub.selected_character(seat.id()), None);

        hub.set_character("alice", "HeroA".into(), Some(vec![1; 33]));
        hub.set_character("alice", "HeroB".into(), Some(vec![2; 33]));
        assert!(!hub.update_character_blob_if_matches(seat.id(), "HeroA", vec![9; 33]));
        assert_eq!(
            hub.selected_character(seat.id()),
            Some(("HeroB".into(), Some(vec![2; 33])))
        );
    }

    #[test]
    fn clear_character_evicts_active_channel_member_and_bumps_epoch() {
        let hub = ChatHub::default();
        let (seat_a, _rx_a, epoch_a) = hub.register("alice");
        let (seat_b, rx_b, _epoch_b) = hub.register("bob");
        hub.set_character("alice", "HeroA".into(), Some(vec![1; 33]));
        hub.set_character("bob", "HeroB".into(), Some(vec![2; 33]));

        let alice_enter = enter("HeroA*alice", b"PX2DRealm,HeroA,statA");
        let bob_enter = enter("HeroB*bob", b"PX2DRealm,HeroB,statB");
        let _ = hub.join_channel(seat_a.id(), "Diablo II USA-1", &alice_enter);
        let _ = hub.join_channel(seat_b.id(), "Diablo II USA-1", &bob_enter);
        let before_epoch = epoch_a.load(Ordering::Acquire);

        hub.clear_character_if_matches("alice", "HeroA");
        assert!(epoch_a.load(Ordering::Acquire) > before_epoch);
        let b_seen = drain_events(&rx_b);
        assert_eq!(b_seen.len(), 1);
        assert_eq!(b_seen[0].event_id, ev::LEAVE);
        assert_eq!(b_seen[0].username, "HeroA*alice");

        hub.set_character("alice", "HeroA".into(), Some(vec![1; 33]));
        let _ = hub.join_channel(seat_a.id(), "Diablo II USA-1", &alice_enter);
        let _ = drain_events(&rx_b);
        let before_clear = epoch_a.load(Ordering::Acquire);
        hub.clear_character("alice");
        assert!(epoch_a.load(Ordering::Acquire) > before_clear);
        let b_seen = drain_events(&rx_b);
        assert_eq!(b_seen.len(), 1);
        assert_eq!(b_seen[0].event_id, ev::LEAVE);
        assert_eq!(b_seen[0].username, "HeroA*alice");

        hub.clear_character("bob");
        assert!(hub.lock().channels.is_empty());
    }

    #[test]
    fn channel_presence_tracks_joins_switches_rejoins_leaves_and_drop() {
        let hub = ChatHub::default();
        let (seat_a, rx_a, _) = hub.register("alice");
        let (seat_b, rx_b, _) = hub.register("bob");
        let (seat_c, rx_c, _) = hub.register("carol");

        let alice_enter = enter("HeroA*alice", b"PX2DRealm,HeroA,statA");
        let bob_enter = enter("HeroB*bob", b"PX2DRealm,HeroB,statB");
        let carol_enter = enter("HeroC*carol", b"PX2DRealm,HeroC,statC");

        let a_join = unwrap_events(hub.join_channel(seat_a.id(), "Diablo II USA-1", &alice_enter));
        assert_eq!(a_join.len(), 2);
        assert_eq!(a_join[0].event_id, ev::CHANNEL);
        assert_eq!(a_join[0].username, "HeroA*alice");
        assert_eq!(a_join[0].text(), "Diablo II USA-1");
        assert_eq!(a_join[1].event_id, ev::SHOW_USER);
        assert_eq!(a_join[1].username, "HeroA*alice");
        assert_eq!(a_join[1].text, alice_enter.statstring);
        assert!(drain_events(&rx_a).is_empty());

        let b_join = unwrap_events(hub.join_channel(seat_b.id(), "diablo ii usa-1", &bob_enter));
        assert_eq!(b_join.len(), 3);
        assert_eq!(b_join[0].event_id, ev::CHANNEL);
        assert_eq!(b_join[0].text(), "Diablo II USA-1");
        assert_eq!(b_join[1].event_id, ev::SHOW_USER);
        assert_eq!(b_join[1].username, "HeroA*alice");
        assert_eq!(b_join[1].text, alice_enter.statstring);
        assert_eq!(b_join[2].event_id, ev::SHOW_USER);
        assert_eq!(b_join[2].username, "HeroB*bob");
        assert_eq!(b_join[2].text, bob_enter.statstring);

        let a_seen = drain_events(&rx_a);
        assert_eq!(a_seen.len(), 1);
        assert_eq!(a_seen[0].event_id, ev::JOIN);
        assert_eq!(a_seen[0].username, "HeroB*bob");
        assert_eq!(a_seen[0].text, bob_enter.statstring);

        let b_rejoin = unwrap_events(hub.join_channel(seat_b.id(), "Diablo II USA-1", &bob_enter));
        assert_eq!(b_rejoin.len(), 3);
        assert!(drain_events(&rx_a).is_empty());

        let bob_updated = enter("HeroB*bob", b"PX2DRealm,HeroB,statB2");
        let b_update = unwrap_events(hub.join_channel(seat_b.id(), "Diablo II USA-1", &bob_updated));
        assert_eq!(b_update.len(), 3);
        assert_eq!(b_update[2].text, bob_updated.statstring);
        let a_seen = drain_events(&rx_a);
        assert_eq!(a_seen.len(), 1);
        assert_eq!(a_seen[0].event_id, ev::JOIN);
        assert_eq!(a_seen[0].username, "HeroB*bob");
        assert_eq!(a_seen[0].text, bob_updated.statstring);

        let bob_renamed = enter("HeroB2*bob", b"PX2DRealm,HeroB2,statB3");
        let _ = unwrap_events(hub.join_channel(seat_b.id(), "Diablo II USA-1", &bob_renamed));
        let a_seen = drain_events(&rx_a);
        assert_eq!(a_seen.len(), 2);
        assert_eq!(a_seen[0].event_id, ev::LEAVE);
        assert_eq!(a_seen[0].username, "HeroB*bob");
        assert!(a_seen[0].text.0.is_empty());
        assert_eq!(a_seen[1].event_id, ev::JOIN);
        assert_eq!(a_seen[1].username, "HeroB2*bob");
        assert_eq!(a_seen[1].text, bob_renamed.statstring);

        let b_switch = unwrap_events(hub.join_channel(seat_b.id(), "Trade", &bob_renamed));
        assert_eq!(b_switch.len(), 2);
        assert_eq!(b_switch[0].event_id, ev::CHANNEL);
        assert_eq!(b_switch[0].text(), "Trade");
        assert_eq!(b_switch[1].event_id, ev::SHOW_USER);
        assert_eq!(b_switch[1].username, "HeroB2*bob");
        let a_seen = drain_events(&rx_a);
        assert_eq!(a_seen.len(), 1);
        assert_eq!(a_seen[0].event_id, ev::LEAVE);
        assert_eq!(a_seen[0].username, "HeroB2*bob");

        let c_join = unwrap_events(hub.join_channel(seat_c.id(), "Trade", &carol_enter));
        assert_eq!(c_join.len(), 3);
        assert_eq!(c_join[1].username, "HeroB2*bob");
        assert_eq!(c_join[2].username, "HeroC*carol");
        let b_seen = drain_events(&rx_b);
        assert_eq!(b_seen.len(), 1);
        assert_eq!(b_seen[0].event_id, ev::JOIN);
        assert_eq!(b_seen[0].username, "HeroC*carol");

        hub.leave_channel(seat_b.id());
        let c_seen = drain_events(&rx_c);
        assert_eq!(c_seen.len(), 1);
        assert_eq!(c_seen[0].event_id, ev::LEAVE);
        assert_eq!(c_seen[0].username, "HeroB2*bob");

        drop(seat_c);
        assert!(!hub.lock().channels.contains_key("trade"));

        drop(seat_b);
        drop(seat_a);
        let state = hub.lock();
        assert!(state.channels.is_empty());
        assert!(state.subscribers.is_empty());
    }

    #[test]
    fn system_broadcast_delivers_to_all_subscribers_including_muted_and_out_of_channel() {
        let hub = ChatHub::default();
        let (in_channel, rx_channel, _) = hub.register("alice");
        let (_out_of_channel, rx_lobby, _) = hub.register("bob");
        let (muted, rx_muted, _) = hub.register("carol");

        let alice_enter = enter("HeroA*alice", b"PX2DRealm,HeroA,statA");
        let _ = hub.join_channel(in_channel.id(), "Diablo II USA-1", &alice_enter);
        hub.set_global_enabled(muted.id(), false);

        let delivered = hub
            .try_broadcast_system("Realm restart in 5 minutes.")
            .unwrap();
        assert_eq!(delivered, 3);

        for rx in [&rx_channel, &rx_lobby, &rx_muted] {
            let msg = rx.try_recv().unwrap();
            assert_eq!(msg.channel_epoch, None);
            let BncsServer::ChatEvent(event) = msg.message else {
                panic!("expected ChatEvent");
            };
            assert_eq!(event.event_id, ev::BROADCAST);
            assert_eq!(event.flags, 0);
            assert!(event.username.is_empty());
            assert_eq!(event.text(), "Realm restart in 5 minutes.");
            assert!(rx.try_recv().is_err());
        }

        assert_eq!(hub.broadcast_system("Maintenance starting now."), 3);
        for rx in [&rx_channel, &rx_lobby, &rx_muted] {
            let BncsServer::ChatEvent(event) = rx.try_recv().unwrap().message else {
                panic!("expected ChatEvent");
            };
            assert_eq!(event.event_id, ev::BROADCAST);
            assert_eq!(event.flags, 0);
            assert_eq!(event.text(), "Maintenance starting now.");
        }
    }

    #[test]
    fn sanitize_system_broadcast_normalizes_whitespace_and_drops_controls() {
        let sanitized = sanitize_system_broadcast(
            "  \tRealm\trestart\r\nsoon\x00\x07\x1b\x7f\u{0085}\u{009b}!\n ",
        )
        .unwrap();
        assert_eq!(sanitized, b"Realm restart  soon!");

        let latin1 = sanitize_system_broadcast("Caf\u{00e9} maintenance").unwrap();
        let mut expected = vec![b'C', b'a', b'f', 0xe9];
        expected.extend_from_slice(b" maintenance");
        assert_eq!(latin1, expected);
    }

    #[test]
    fn system_broadcast_validates_empty_length_and_latin1() {
        let hub = ChatHub::default();
        let (_seat, rx, _) = hub.register("alice");

        for empty in ["", "   ", "\t\r\n", "\x00\x07\x1b\x7f\u{0085}\u{009b}"] {
            assert_eq!(
                hub.try_broadcast_system(empty),
                Err("broadcast message must not be empty"),
                "{empty:?}"
            );
            assert_eq!(hub.broadcast_system(empty), 0, "{empty:?}");
            assert!(rx.try_recv().is_err(), "{empty:?}");
        }

        let exact_max = "a".repeat(MAX_SYSTEM_BROADCAST_BYTES);
        assert_eq!(hub.try_broadcast_system(&exact_max), Ok(1));
        let BncsServer::ChatEvent(event) = rx.try_recv().unwrap().message else {
            panic!("expected ChatEvent");
        };
        assert_eq!(event.text.0.len(), MAX_SYSTEM_BROADCAST_BYTES);

        let too_long = "a".repeat(MAX_SYSTEM_BROADCAST_BYTES + 1);
        assert_eq!(
            hub.try_broadcast_system(&too_long),
            Err("broadcast message exceeds 220 bytes")
        );
        assert_eq!(hub.broadcast_system(&too_long), 0);
        assert!(rx.try_recv().is_err());

        for non_latin1 in ["hi 😀", "restart — soon"] {
            assert_eq!(
                hub.try_broadcast_system(non_latin1),
                Err("broadcast message must contain only printable Latin-1 characters"),
                "{non_latin1:?}"
            );
            assert_eq!(hub.broadcast_system(non_latin1), 0, "{non_latin1:?}");
            assert!(rx.try_recv().is_err(), "{non_latin1:?}");
        }
    }

    #[test]
    fn system_broadcast_skips_full_outbox_without_panicking() {
        let hub = ChatHub::default();
        let (_slow, rx_slow, _) = hub.register("slow");
        let (_fast, rx_fast, _) = hub.register("fast");

        for i in 0..OUTBOX_CAPACITY {
            assert_eq!(hub.try_broadcast_system(&format!("notice {i}")), Ok(2));
            assert!(rx_fast.try_recv().is_ok());
        }

        assert_eq!(hub.try_broadcast_system("final notice"), Ok(1));
        let msg = rx_fast.try_recv().unwrap();
        assert_eq!(msg.channel_epoch, None);
        let BncsServer::ChatEvent(event) = msg.message else {
            panic!("expected ChatEvent");
        };
        assert_eq!(event.event_id, ev::BROADCAST);
        assert_eq!(event.flags, 0);
        assert!(event.username.is_empty());
        assert_eq!(event.text(), "final notice");

        let slow_events = drain_events(&rx_slow);
        assert_eq!(slow_events.len(), OUTBOX_CAPACITY);
        assert!(slow_events.iter().all(|e| e.text() != "final notice"));
    }
}
