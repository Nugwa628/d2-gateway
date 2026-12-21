use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, MutexGuard,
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

struct Subscriber {
    account: String,
    character: Option<String>,
    global_enabled: bool,
    tx: SyncSender<BncsServer>,
}

#[derive(Default)]
struct ChatHubState {
    next_id: u64,
    subscribers: HashMap<SessionId, Subscriber>,
}

// Leaf lock only: never hold across socket I/O, store I/O, Tickets, or Games locks.
#[derive(Clone, Default)]
pub(super) struct ChatHub {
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
        self.hub.lock().subscribers.remove(&self.id);
    }
}

impl ChatHub {
    fn lock(&self) -> MutexGuard<'_, ChatHubState> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn register(&self, account: &str) -> (ChatSeat, Receiver<BncsServer>) {
        let (tx, rx) = mpsc::sync_channel(OUTBOX_CAPACITY);
        let mut state = self.lock();
        state.next_id = state.next_id.wrapping_add(1);
        let id = SessionId(state.next_id);
        state.subscribers.insert(
            id,
            Subscriber {
                account: account.to_ascii_lowercase(),
                character: None,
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
        )
    }

    pub(super) fn set_character(&self, account: &str, character: String) {
        let key = account.to_ascii_lowercase();
        let mut state = self.lock();
        for sub in state.subscribers.values_mut() {
            if sub.account == key {
                sub.character = Some(character.clone());
            }
        }
    }

    pub(super) fn clear_character(&self, account: &str) {
        let key = account.to_ascii_lowercase();
        let mut state = self.lock();
        for sub in state.subscribers.values_mut() {
            if sub.account == key {
                sub.character = None;
            }
        }
    }

    pub(super) fn clear_character_if_matches(&self, account: &str, character: &str) {
        let key = account.to_ascii_lowercase();
        let mut state = self.lock();
        for sub in state.subscribers.values_mut() {
            if sub.account == key
                && sub
                    .character
                    .as_deref()
                    .is_some_and(|current| current.eq_ignore_ascii_case(character))
            {
                sub.character = None;
            }
        }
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
        let state = self.lock();
        for (&sub_id, sub) in &state.subscribers {
            if sub_id != sender_id && sub.global_enabled {
                let _ = sub.tx.try_send(event.clone());
            }
        }
        event
    }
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
        let (alice, _rx_a) = hub.register("alice");
        let (_bob, rx_b) = hub.register("bob");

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
        let (seat, _rx) = hub.register("alice");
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
        let (seat, _rx) = hub.register("alice");
        let err = unwrap_event(handle_command(&hub, seat.id(), "alice", "/g hi 😀").unwrap());
        assert_eq!(err.event_id, ev::ERROR);
        assert_eq!(err.text(), UNSUPPORTED_CHARS_ERROR);
    }

    #[test]
    fn commands_aliases_toggles_help_and_empty_hints() {
        let hub = ChatHub::default();
        let (alice, _rx_a) = hub.register("Alice");
        let (bob, rx_b) = hub.register("Bob");
        hub.set_character("alice", "PaladinA".into());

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
            let BncsServer::ChatEvent(received) = rx_b.try_recv().unwrap() else {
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
        let BncsServer::ChatEvent(received) = rx_b.try_recv().unwrap() else {
            panic!();
        };
        assert_eq!(received.text(), "[Global] PaladinA: back");
    }

    #[test]
    fn hub_character_tracking_clear_and_no_bleed_across_sessions() {
        let hub = ChatHub::default();
        // Setting a character with no active subscriber is a no-op and never bleeds.
        hub.set_character("alice", "GhostHero".into());

        let (seat_a, rx_a) = hub.register("Alice");
        assert_eq!(hub.display_name(seat_a.id(), "Alice"), "Alice");
        hub.set_character("ALICE", "HeroA".into());
        assert_eq!(hub.display_name(seat_a.id(), "alice"), "HeroA");

        hub.clear_character_if_matches("alice", "OtherHero");
        assert_eq!(hub.display_name(seat_a.id(), "alice"), "HeroA");
        hub.clear_character_if_matches("ALICE", "heroa");
        assert_eq!(hub.display_name(seat_a.id(), "alice"), "alice");

        hub.set_character("alice", "HeroA".into());
        hub.clear_character("ALICE");
        assert_eq!(hub.display_name(seat_a.id(), "alice"), "alice");

        hub.set_character("alice", "HeroA".into());
        drop(seat_a);
        drop(rx_a);
        let (seat_next, _rx_next) = hub.register("alice");
        assert_eq!(hub.display_name(seat_next.id(), "alice"), "alice");
    }

    #[test]
    fn slow_reader_bounded_outbox_never_blocks_sender_or_others() {
        let hub = ChatHub::default();
        let (sender, _rx_sender) = hub.register("sender");
        let (_slow, rx_slow) = hub.register("slow");
        let (_fast, rx_fast) = hub.register("fast");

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
}
