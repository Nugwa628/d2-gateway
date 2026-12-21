use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use super::wire::valid_identity;
use crate::native::Namespace;

mod games;
mod roster;

/// Connecting and handing a request to the socket.
const TIMEOUT: Duration = Duration::from_secs(2);
/// Waiting for the replies of a request already written. Abandoning a written exchange drops
/// the connection after Redis may have run it: a popped request or pushed event is then lost
/// or repeated, and the error ends the game. A host under load sees multi-second stalls in a
/// forwarded loopback port, so the wait is bounded by the realm's liveness horizon instead, the
/// heartbeat record's 90 s expiry, after which the realm no longer offers this server.
const REPLY_HORIZON: Duration = Duration::from_secs(90);
const MAX_REPLY_LINE: usize = 128;
const MAX_REALM_PACKET: usize = 1024;
const HEARTBEAT_LENGTH: std::ops::RangeInclusive<usize> = 15..=111;
#[cfg(test)]
const CHARACTER_LENGTH: std::ops::Range<usize> = Namespace::Legacy.save_lengths();
const EVENT_LIST: &[u8] = b"realmd:gsev";

// Keep revisions as strings across Lua to preserve every signed Redis integer.
// Validate set types before the first write because a script error does not roll back.
// Redis versions without acl_check_cmd require full grants for every script command and key.
#[cfg(test)]
const SAVE_CHARACTER: &[u8] = include_bytes!("scripts/save_character.lua");

pub(super) struct LoadedCharacter {
    pub(super) version: u64,
    pub(super) bytes: Vec<u8>,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SaveOutcome {
    Stored(u64),
    Stale,
}

enum StoreTransport {
    Tcp {
        address: SocketAddr,
        connection: Option<BufReader<Connection>>,
    },
    InProcess(crate::native::StoreHandle),
}

pub(super) struct Store {
    namespace: Namespace,
    transport: StoreTransport,
}

impl Store {
    #[cfg(test)]
    pub(super) fn new(address: SocketAddr) -> Self {
        Self::for_namespace(address, Namespace::Legacy)
    }

    pub(super) fn for_namespace(address: SocketAddr, namespace: Namespace) -> Self {
        Self {
            namespace,
            transport: StoreTransport::Tcp {
                address,
                connection: None,
            },
        }
    }

    pub(super) fn in_process(handle: crate::native::StoreHandle, namespace: Namespace) -> Self {
        Self {
            namespace,
            transport: StoreTransport::InProcess(handle),
        }
    }

    fn reset_connection(&mut self) {
        if let StoreTransport::Tcp { connection, .. } = &mut self.transport {
            *connection = None;
        }
    }

    /// Read the server-verified `bnet-crypt-vm` entitlement bitmask stored for `account`, if any.
    pub(super) fn account_entitlements(&mut self, account: &str) -> io::Result<Option<u32>> {
        let mut key = Vec::with_capacity(b"realmd:entitlements:".len() + account.len());
        key.extend_from_slice(b"realmd:entitlements:");
        key.extend(account.bytes().map(|b| b.to_ascii_lowercase()));
        match self.command(&[b"GET", &key], |reader| read_bulk(reader, 32))? {
            BulkReply::Bytes(bytes) => {
                let text = std::str::from_utf8(&bytes).map_err(|_| invalid_response())?;
                text.parse::<u32>()
                    .map(Some)
                    .map_err(|_| invalid_response())
            }
            BulkReply::Nil => Ok(None),
            BulkReply::Oversized => {
                self.reset_connection();
                Err(invalid_response())
            }
        }
    }

    /// Record a server-verified entitlement bitmask for `account` (used in tests and gateway tools).
    #[cfg(test)]
    pub(super) fn set_account_entitlements(
        &mut self,
        account: &str,
        entitlements: u32,
    ) -> io::Result<()> {
        let mut key = Vec::with_capacity(b"realmd:entitlements:".len() + account.len());
        key.extend_from_slice(b"realmd:entitlements:");
        key.extend(account.bytes().map(|b| b.to_ascii_lowercase()));
        let value = entitlements.to_string();
        self.command(&[b"SET", &key, value.as_bytes()], read_ok)
    }
}

// Gateway tests use a second store connection to exercise the game host's side of Redis.
#[cfg(test)]
impl Store {
    pub(super) fn put_heartbeat(&mut self, gsid: u32, payload: &[u8]) -> io::Result<()> {
        if !HEARTBEAT_LENGTH.contains(&payload.len()) {
            return Err(invalid_input("invalid realm heartbeat length"));
        }
        let key = hex_key("realmd:gs:", gsid);
        let member = format!("{gsid:x}");
        // One round trip: the realm's exit and admission paths wait on these replies.
        self.pipeline(
            &[
                &[b"SET", key.as_bytes(), payload, b"PX", b"90000"],
                &[b"SADD", b"realmd:gs", member.as_bytes()],
            ],
            |reader| {
                let stored = read_ok(reader);
                let indexed = read_flag(reader);
                stored.and(indexed)
            },
        )
    }

    /// [`Store::put_heartbeat`] plus the host's `gs-endpoint:<gsid>` record in the same round trip.
    pub(super) fn put_heartbeat_with_endpoint(
        &mut self,
        gsid: u32,
        payload: &[u8],
        endpoint: &[u8],
    ) -> io::Result<()> {
        if !HEARTBEAT_LENGTH.contains(&payload.len()) {
            return Err(invalid_input("invalid realm heartbeat length"));
        }
        let key = hex_key("realmd:gs:", gsid);
        let endpoint_key = d2_realm::control::gs_endpoint_key(gsid);
        let member = format!("{gsid:x}");
        self.pipeline(
            &[
                &[b"SET", key.as_bytes(), payload, b"PX", b"90000"],
                &[b"SET", endpoint_key.as_bytes(), endpoint, b"PX", b"90000"],
                &[b"SADD", b"realmd:gs", member.as_bytes()],
            ],
            |reader| {
                let stored = read_ok(reader);
                let published = read_ok(reader);
                let indexed = read_flag(reader);
                stored.and(published).and(indexed)
            },
        )
    }

    pub(super) fn pop_request(&mut self, gsid: u32) -> io::Result<Option<Vec<u8>>> {
        let key = hex_key("realmd:gsq:", gsid);
        match self.command(&[b"LPOP", key.as_bytes()], |reader| {
            read_bulk(reader, MAX_REALM_PACKET)
        })? {
            BulkReply::Bytes(bytes) => Ok(Some(bytes)),
            BulkReply::Nil => Ok(None),
            BulkReply::Oversized => {
                // Redis already popped the item. Drop the socket and skip its unread body.
                self.reset_connection();
                Ok(None)
            }
        }
    }

    pub(super) fn put_reply(&mut self, seq: u32, packet: &[u8]) -> io::Result<()> {
        check_packet_length(packet)?;
        let key = hex_key("realmd:gsreply:", seq);
        self.command(&[b"SET", key.as_bytes(), packet, b"PX", b"30000"], read_ok)
    }

    pub(super) fn load_character(
        &mut self,
        account: &[u8],
        character: &[u8],
    ) -> io::Result<Option<LoadedCharacter>> {
        let [version, bytes] = character_keys(account, character)?;
        // One command observes both keys together relative to a fenced Redis update.
        let namespace = self.namespace;
        match self.command(&[b"MGET", &version, &bytes], |reader| {
            read_character(reader, namespace)
        })? {
            CharacterReply::Found(character) => Ok(Some(character)),
            CharacterReply::Unusable => Ok(None),
            CharacterReply::Oversized => {
                // The body is still on this connection. The refusal uses a fresh one.
                self.reset_connection();
                Ok(None)
            }
        }
    }

    pub(super) fn save_character(
        &mut self,
        account: &[u8],
        character: &[u8],
        expected_revision: u64,
        original: &[u8],
        snapshot: &[u8],
    ) -> io::Result<SaveOutcome> {
        let request = CharacterSaveRequest::new(
            self.namespace,
            account,
            character,
            expected_revision,
            original,
            snapshot,
        )?;
        self.command(&request.args(), |reader| {
            read_save_outcome(reader, request.next_revision)
        })
    }

    /// Appends the events in order with one `RPUSH`, then trims and refreshes the list, all in
    /// one round trip.
    pub(super) fn push_events(&mut self, packets: &[&[u8]]) -> io::Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        for packet in packets {
            check_packet_length(packet)?;
        }
        let mut push: Vec<&[u8]> = vec![b"RPUSH", EVENT_LIST];
        push.extend_from_slice(packets);
        self.pipeline(
            &[
                &push,
                &[b"LTRIM", EVENT_LIST, b"-4096", b"-1"],
                &[b"EXPIRE", EVENT_LIST, b"3600"],
            ],
            |reader| {
                let pushed = read_count(reader).and_then(|count| {
                    if count < packets.len() as u64 {
                        return Err(invalid_response());
                    }
                    Ok(())
                });
                let trimmed = read_ok(reader);
                let expired = read_flag(reader);
                pushed.and(trimmed).and(expired)
            },
        )
    }

    /// [`Store::push_events`] and [`Store::put_heartbeat`] in one round trip, in that order.
    pub(super) fn push_events_and_heartbeat(
        &mut self,
        packets: &[&[u8]],
        gsid: u32,
        payload: &[u8],
    ) -> io::Result<()> {
        if packets.is_empty() {
            return self.put_heartbeat(gsid, payload);
        }
        if !HEARTBEAT_LENGTH.contains(&payload.len()) {
            return Err(invalid_input("invalid realm heartbeat length"));
        }
        for packet in packets {
            check_packet_length(packet)?;
        }
        let key = hex_key("realmd:gs:", gsid);
        let member = format!("{gsid:x}");
        let mut push: Vec<&[u8]> = vec![b"RPUSH", EVENT_LIST];
        push.extend_from_slice(packets);
        self.pipeline(
            &[
                &push,
                &[b"LTRIM", EVENT_LIST, b"-4096", b"-1"],
                &[b"EXPIRE", EVENT_LIST, b"3600"],
                &[b"SET", key.as_bytes(), payload, b"PX", b"90000"],
                &[b"SADD", b"realmd:gs", member.as_bytes()],
            ],
            |reader| {
                let pushed = read_count(reader).and_then(|count| {
                    if count < packets.len() as u64 {
                        return Err(invalid_response());
                    }
                    Ok(())
                });
                let trimmed = read_ok(reader);
                let expired = read_flag(reader);
                let stored = read_ok(reader);
                let indexed = read_flag(reader);
                pushed.and(trimmed).and(expired).and(stored).and(indexed)
            },
        )
    }
}

#[cfg(test)]
impl Store {
    /// [`Store::push_events_and_heartbeat`] plus the host's `gs-endpoint:<gsid>` record in the same round trip.
    pub(super) fn push_events_and_heartbeat_with_endpoint(
        &mut self,
        packets: &[&[u8]],
        gsid: u32,
        payload: &[u8],
        endpoint: &[u8],
    ) -> io::Result<()> {
        if packets.is_empty() {
            return self.put_heartbeat_with_endpoint(gsid, payload, endpoint);
        }
        if !HEARTBEAT_LENGTH.contains(&payload.len()) {
            return Err(invalid_input("invalid realm heartbeat length"));
        }
        for packet in packets {
            check_packet_length(packet)?;
        }
        let key = hex_key("realmd:gs:", gsid);
        let endpoint_key = d2_realm::control::gs_endpoint_key(gsid);
        let member = format!("{gsid:x}");
        let mut push: Vec<&[u8]> = vec![b"RPUSH", EVENT_LIST];
        push.extend_from_slice(packets);
        self.pipeline(
            &[
                &push,
                &[b"LTRIM", EVENT_LIST, b"-4096", b"-1"],
                &[b"EXPIRE", EVENT_LIST, b"3600"],
                &[b"SET", key.as_bytes(), payload, b"PX", b"90000"],
                &[b"SET", endpoint_key.as_bytes(), endpoint, b"PX", b"90000"],
                &[b"SADD", b"realmd:gs", member.as_bytes()],
            ],
            |reader| {
                let pushed = read_count(reader).and_then(|count| {
                    if count < packets.len() as u64 {
                        return Err(invalid_response());
                    }
                    Ok(())
                });
                let trimmed = read_ok(reader);
                let expired = read_flag(reader);
                let stored = read_ok(reader);
                let published = read_ok(reader);
                let indexed = read_flag(reader);
                pushed
                    .and(trimmed)
                    .and(expired)
                    .and(stored)
                    .and(published)
                    .and(indexed)
            },
        )
    }
}

impl Store {
    pub(super) fn command<T>(
        &mut self,
        args: &[&[u8]],
        decode: impl FnOnce(&mut dyn BufRead) -> io::Result<T>,
    ) -> io::Result<T> {
        self.pipeline(&[args], decode)
    }

    /// Sends the commands in one write and decodes all of their replies, in order.
    fn pipeline<T>(
        &mut self,
        commands: &[&[&[u8]]],
        decode: impl FnOnce(&mut dyn BufRead) -> io::Result<T>,
    ) -> io::Result<T> {
        match &mut self.transport {
            StoreTransport::InProcess(handle) => {
                let reply = handle.execute(commands)?;
                let mut reader = io::Cursor::new(reply);
                decode(&mut reader)
            }
            StoreTransport::Tcp {
                address,
                connection,
            } => {
                let mut reader = match connection.take() {
                    Some(reader) => reader,
                    None => BufReader::new(Connection::connect(*address)?),
                };
                reader.get_mut().deadline = Instant::now() + TIMEOUT;
                let request: Vec<u8> = commands.iter().flat_map(|args| encode(args)).collect();
                let result = reader.get_mut().write_all(&request).and_then(|()| {
                    reader.get_mut().deadline = Instant::now() + REPLY_HORIZON;
                    decode(&mut reader)
                });
                if result.is_ok() {
                    *connection = Some(reader);
                }
                result
            }
        }
    }
}

struct Connection {
    stream: TcpStream,
    deadline: Instant,
}

impl Connection {
    fn connect(address: SocketAddr) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            deadline: Instant::now() + TIMEOUT,
        })
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "Store exchange timed out"))
    }
}

impl Read for Connection {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(bytes)
    }
}

impl Write for Connection {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn encode(args: &[&[u8]]) -> Vec<u8> {
    let mut bytes = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        bytes.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        bytes.extend_from_slice(arg);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes
}

fn hex_key(prefix: &str, id: u32) -> String {
    format!("{prefix}{id:x}")
}

fn character_keys(account: &[u8], character: &[u8]) -> io::Result<[Vec<u8>; 2]> {
    if !valid_identity(account, character) {
        return Err(invalid_input("invalid realm character identity"));
    }
    Ok([
        [b"realmd:charver:".as_slice(), account, b"/", character].concat(),
        [b"realmd:char:".as_slice(), account, b":", character].concat(),
    ])
}

#[cfg(test)]
struct CharacterSaveRequest<'a> {
    revision_key: Vec<u8>,
    blob_key: Vec<u8>,
    character_index: Vec<u8>,
    dirty_member: Vec<u8>,
    character: &'a [u8],
    revision: String,
    next_revision: u64,
    original: &'a [u8],
    snapshot: &'a [u8],
}

#[cfg(test)]
impl<'a> CharacterSaveRequest<'a> {
    fn new(
        namespace: Namespace,
        account: &[u8],
        character: &'a [u8],
        expected_revision: u64,
        original: &'a [u8],
        snapshot: &'a [u8],
    ) -> io::Result<Self> {
        let next_revision = expected_revision
            .checked_add(1)
            .filter(|&revision| revision <= i64::MAX as u64)
            .ok_or_else(|| invalid_input("realm character save revision is exhausted"))?;
        let lengths = namespace.save_lengths();
        if !lengths.contains(&original.len()) || !lengths.contains(&snapshot.len()) {
            return Err(invalid_input("invalid realm character save length"));
        }
        let [revision_key, blob_key] = character_keys(account, character)?;
        Ok(Self {
            revision_key,
            blob_key,
            character_index: [b"realmd:chars:".as_slice(), account].concat(),
            dirty_member: [account, b"/", character].concat(),
            character,
            revision: expected_revision.to_string(),
            next_revision,
            original,
            snapshot,
        })
    }

    fn args(&self) -> [&[u8]; 12] {
        [
            b"EVAL",
            SAVE_CHARACTER,
            b"4",
            &self.blob_key,
            &self.revision_key,
            &self.character_index,
            b"realmd:dirty",
            self.revision.as_bytes(),
            self.character,
            &self.dirty_member,
            self.snapshot,
            self.original,
        ]
    }
}

fn check_packet_length(packet: &[u8]) -> io::Result<()> {
    if packet.is_empty() || packet.len() > MAX_REALM_PACKET {
        return Err(invalid_input("invalid realm packet length"));
    }
    Ok(())
}

fn read_line(reader: &mut dyn BufRead) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    reader
        .take((MAX_REPLY_LINE + 1) as u64)
        .read_until(b'\n', &mut line)?;
    if line.len() > MAX_REPLY_LINE || !line.ends_with(b"\r\n") {
        return Err(invalid_response());
    }
    line.truncate(line.len() - 2);
    if line.first() == Some(&b'-') {
        // Server errors can embed names, keys, or authentication details.
        return Err(io::Error::other("Realm store rejected command"));
    }
    Ok(line)
}

#[cfg(test)]
pub(super) fn read_ok(reader: &mut dyn BufRead) -> io::Result<()> {
    if read_line(reader)? != b"+OK" {
        return Err(invalid_response());
    }
    Ok(())
}

pub(super) fn read_count(reader: &mut dyn BufRead) -> io::Result<u64> {
    let line = read_line(reader)?;
    decimal(line.strip_prefix(b":").ok_or_else(invalid_response)?)
}

fn read_flag(reader: &mut dyn BufRead) -> io::Result<()> {
    if read_count(reader)? > 1 {
        return Err(invalid_response());
    }
    Ok(())
}

pub(super) enum BulkReply {
    Nil,
    Bytes(Vec<u8>),
    Oversized,
}

pub(super) fn read_bulk(reader: &mut dyn BufRead, max: usize) -> io::Result<BulkReply> {
    let line = read_line(reader)?;
    if line == b"$-1" {
        return Ok(BulkReply::Nil);
    }
    let len = decimal(line.strip_prefix(b"$").ok_or_else(invalid_response)?)?;
    let Ok(len) = usize::try_from(len) else {
        return Ok(BulkReply::Oversized);
    };
    if len > max {
        return Ok(BulkReply::Oversized);
    }
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    let mut end = [0; 2];
    reader.read_exact(&mut end)?;
    if end != *b"\r\n" {
        return Err(invalid_response());
    }
    Ok(BulkReply::Bytes(bytes))
}

#[cfg(test)]
fn read_save_outcome(reader: &mut dyn BufRead, next_revision: u64) -> io::Result<SaveOutcome> {
    let expected = next_revision.to_string();
    match read_bulk(reader, expected.len())? {
        BulkReply::Nil => Ok(SaveOutcome::Stale),
        BulkReply::Bytes(revision) if revision == expected.as_bytes() => {
            Ok(SaveOutcome::Stored(next_revision))
        }
        _ => Err(invalid_response()),
    }
}

enum CharacterReply {
    Found(LoadedCharacter),
    Unusable,
    Oversized,
}

fn read_character(reader: &mut dyn BufRead, namespace: Namespace) -> io::Result<CharacterReply> {
    if read_line(reader)? != b"*2" {
        return Err(invalid_response());
    }
    // The realm may cache a save without a fence stamp. Redis MGET reports a missing or
    // non-string key as nil, and version zero is the existing unversioned representation.
    let version = match read_bulk(reader, 20)? {
        BulkReply::Nil => Some(0),
        // The save fence compares this Redis integer as canonical decimal text.
        BulkReply::Bytes(bytes) => decimal(&bytes).ok().filter(|&revision| {
            revision <= i64::MAX as u64 && !matches!(bytes.as_slice(), [b'0', _, ..])
        }),
        BulkReply::Oversized => return Ok(CharacterReply::Oversized),
    };
    let lengths = namespace.save_lengths();
    let bytes = match read_bulk(reader, lengths.end - 1)? {
        BulkReply::Bytes(bytes) => bytes,
        BulkReply::Nil => return Ok(CharacterReply::Unusable),
        BulkReply::Oversized => return Ok(CharacterReply::Oversized),
    };
    match version {
        Some(version) if lengths.contains(&bytes.len()) => {
            Ok(CharacterReply::Found(LoadedCharacter { version, bytes }))
        }
        _ => Ok(CharacterReply::Unusable),
    }
}

fn decimal(bytes: &[u8]) -> io::Result<u64> {
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(invalid_response());
    }
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(invalid_response)
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_response() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid realm store reply")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Cursor, net::TcpListener, thread};

    fn expect_store_request(listener: &TcpListener, expected: &[u8]) -> TcpStream {
        let deadline = Instant::now() + TIMEOUT;
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("fixture store accept failed: {error}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.set_write_timeout(Some(TIMEOUT)).unwrap();
        let mut request = vec![0; expected.len()];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(request.as_slice(), expected);
        socket
    }

    #[test]
    fn a_reply_slower_than_the_request_bound_completes_on_the_same_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut store = Store::new(listener.local_addr().unwrap());
        thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let mut socket =
                    expect_store_request(&listener, &encode(&[b"LPOP", b"realmd:gsq:7"]));
                // A stalled forward: the popped request arrives after the request bound.
                thread::sleep(TIMEOUT + Duration::from_millis(500));
                socket.write_all(b"$3\r\nabc\r\n").unwrap();
                let next = encode(&[b"LPOP", b"realmd:gsq:7"]);
                let mut request = vec![0; next.len()];
                socket.read_exact(&mut request).unwrap();
                assert_eq!(request, next, "the next exchange reuses the connection");
                socket.write_all(b"$-1\r\n").unwrap();
            });
            assert_eq!(store.pop_request(7).unwrap(), Some(b"abc".to_vec()));
            assert_eq!(store.pop_request(7).unwrap(), None);
            peer.join().unwrap();
        });
    }

    #[test]
    fn exit_events_and_the_final_heartbeat_share_one_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut store = Store::new(listener.local_addr().unwrap());
        let heartbeat = vec![0x5a; *HEARTBEAT_LENGTH.start()];
        let expected: Vec<u8> = [
            encode(&[b"RPUSH", EVENT_LIST, b"leave", b"close"]),
            encode(&[b"LTRIM", EVENT_LIST, b"-4096", b"-1"]),
            encode(&[b"EXPIRE", EVENT_LIST, b"3600"]),
            encode(&[b"SET", b"realmd:gs:7", &heartbeat, b"PX", b"90000"]),
            encode(&[b"SADD", b"realmd:gs", b"7"]),
        ]
        .concat();
        thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let mut socket = expect_store_request(&listener, &expected);
                socket
                    .write_all(b":2\r\n+OK\r\n:1\r\n+OK\r\n:0\r\n")
                    .unwrap();
            });
            store
                .push_events_and_heartbeat(&[b"leave", b"close"], 7, &heartbeat)
                .unwrap();
            peer.join().unwrap();
        });
    }

    #[test]
    fn fenced_save_script_preflights_each_write_before_any_mutation() {
        let script = std::str::from_utf8(SAVE_CHARACTER).unwrap();
        let (before, mutations) = script.split_once("\nredis.call(").unwrap();
        assert!(before.contains("if redis.acl_check_cmd and not ("));
        assert!(
            before.contains("return redis.error_reply('insufficient character save permissions')")
        );

        let writes = std::iter::once(mutations.lines().next().unwrap()).chain(
            mutations
                .lines()
                .filter_map(|line| line.strip_prefix("redis.call(")),
        );
        let checks = writes.inspect(|args| {
            assert!(before.contains(&format!("redis.acl_check_cmd({args}")));
        });
        assert_eq!(checks.count(), 4);
    }

    #[test]
    fn fenced_save_command_keeps_both_binary_blobs_and_exact_key_spelling() {
        let original = b"\x00\r\n\xff".repeat(12);
        let snapshot = b"\xff\n\r\x00".repeat(12);
        let request = CharacterSaveRequest::new(
            Namespace::Legacy,
            b"Test_7",
            b"Test-Hero",
            9_007_199_254_740_992,
            &original,
            &snapshot,
        )
        .unwrap();
        let expected: [&[u8]; 12] = [
            b"EVAL",
            SAVE_CHARACTER,
            b"4",
            b"realmd:char:Test_7:Test-Hero",
            b"realmd:charver:Test_7/Test-Hero",
            b"realmd:chars:Test_7",
            b"realmd:dirty",
            b"9007199254740992",
            b"Test-Hero",
            b"Test_7/Test-Hero",
            &snapshot,
            &original,
        ];
        assert_eq!(request.args(), expected);
        assert_eq!(request.next_revision, 9_007_199_254_740_993);
        let suffix = [
            b"$48\r\n".as_slice(),
            &snapshot,
            b"\r\n$48\r\n",
            &original,
            b"\r\n",
        ]
        .concat();
        assert!(encode(&request.args()).ends_with(&suffix));
    }

    #[test]
    fn fenced_save_request_checks_versions_names_and_blob_bounds() {
        let valid = [0; CHARACTER_LENGTH.start];
        let largest = vec![0; CHARACTER_LENGTH.end - 1];
        for (expected, next) in [(0, 1), (i64::MAX as u64 - 1, i64::MAX as u64)] {
            let request = CharacterSaveRequest::new(
                Namespace::Legacy,
                b"acct",
                b"Hero",
                expected,
                &valid,
                &largest,
            )
            .unwrap();
            assert_eq!(request.next_revision, next);
        }
        for invalid in [i64::MAX as u64, u64::MAX] {
            assert!(
                CharacterSaveRequest::new(
                    Namespace::Legacy,
                    b"acct",
                    b"Hero",
                    invalid,
                    &valid,
                    &valid
                )
                .is_err()
            );
        }
        let oversized = vec![0; CHARACTER_LENGTH.end];
        assert!(
            CharacterSaveRequest::new(Namespace::Legacy, b"acct", b"Hero", 0, &valid[..47], &valid)
                .is_err()
        );
        assert!(
            CharacterSaveRequest::new(Namespace::Legacy, b"acct", b"Hero", 0, &valid, &oversized)
                .is_err()
        );
        assert!(
            CharacterSaveRequest::new(Namespace::Legacy, b"acct/other", b"Hero", 0, &valid, &valid)
                .is_err()
        );
        assert!(
            CharacterSaveRequest::new(Namespace::Legacy, b"acct", b"Hero:other", 0, &valid, &valid)
                .is_err()
        );
    }

    #[test]
    fn fenced_save_reply_distinguishes_exact_stored_revision_stale_and_error() {
        let next = 9_007_199_254_740_993;
        let mut stored = b"$16\r\n9007199254740993\r\n".as_slice();
        assert_eq!(
            read_save_outcome(&mut stored, next).unwrap(),
            SaveOutcome::Stored(next)
        );
        let mut stale = b"$-1\r\n".as_slice();
        assert_eq!(
            read_save_outcome(&mut stale, next).unwrap(),
            SaveOutcome::Stale
        );
        for mut invalid in [
            b"$16\r\n9007199254740992\r\n".as_slice(),
            b"$16\r\n9007199254740993\n\r",
            b"$16\r\n9007199254",
            b"$17\r\n90071992547409930\r\n",
            b":0\r\n",
        ] {
            assert!(read_save_outcome(&mut invalid, next).is_err());
        }
        let mut error = b"-ERR private account data\r\n".as_slice();
        assert_eq!(
            read_save_outcome(&mut error, next).unwrap_err().to_string(),
            "Realm store rejected command"
        );
    }

    #[test]
    fn realm_keys_are_case_preserving_and_commands_are_binary_safe() {
        let [version, bytes] = character_keys(b"Test_7", b"Test-Hero").unwrap();
        assert_eq!(version, b"realmd:charver:Test_7/Test-Hero");
        assert_eq!(bytes, b"realmd:char:Test_7:Test-Hero");
        assert_eq!(hex_key("realmd:gs:", 0x0a7b), "realmd:gs:a7b");
        assert_eq!(hex_key("realmd:gsq:", 0xffff), "realmd:gsq:ffff");
        assert_eq!(hex_key("realmd:gsreply:", 0x9), "realmd:gsreply:9");
        assert_eq!(
            encode(&[b"SET", b"temporary-key", b"\x00\r\n\xff", b"PX", b"90000"]),
            b"*5\r\n$3\r\nSET\r\n$13\r\ntemporary-key\r\n$4\r\n\x00\r\n\xff\r\n$2\r\nPX\r\n$5\r\n90000\r\n"
        );
        for name in [
            b"".as_slice(),
            b"bad/name",
            b"bad:name",
            b"bad\0name",
            b"\xff",
        ] {
            assert!(character_keys(name, b"Test-Hero").is_err());
            assert!(character_keys(b"Test_7", name).is_err());
        }
        assert!(character_keys(&[b'a'; 31], &[b'B'; 15]).is_ok());
        assert!(character_keys(&[b'a'; 32], b"Test-Hero").is_err());
        assert!(character_keys(b"Test_7", &[b'B'; 16]).is_err());
    }

    #[test]
    fn version_and_bytes_are_read_as_one_bounded_pair() {
        let payload = b"\x00\r\n\xff".repeat(12);
        for (header, expected) in [
            (b"$2\r\n17\r\n".as_slice(), 17),
            (b"$-1\r\n", 0),
            (b"$1\r\n0\r\n", 0),
            (b"$19\r\n9223372036854775807\r\n", i64::MAX as u64),
        ] {
            let response = [b"*2\r\n", header, b"$48\r\n", &payload, b"\r\n"].concat();
            let mut reader = BufReader::with_capacity(2, Cursor::new(response));
            let CharacterReply::Found(loaded) =
                read_character(&mut reader, Namespace::Legacy).unwrap()
            else {
                panic!("expected a usable character record");
            };
            assert_eq!(loaded.version, expected);
            assert_eq!(loaded.bytes, payload);
        }
    }

    #[test]
    fn unusable_record_values_are_distinct_from_invalid_resp() {
        for mut response in [
            b"*2\r\n$-1\r\n$-1\r\n".as_slice(),
            b"*2\r\n$-1\r\n$0\r\n\r\n",
            b"*2\r\n$1\r\n9\r\n$5\r\nshort\r\n",
        ] {
            assert!(matches!(
                read_character(&mut response, Namespace::Legacy),
                Ok(CharacterReply::Unusable)
            ));
            assert!(response.is_empty());
        }
        let payload = vec![b's'; CHARACTER_LENGTH.start];
        let next = [b"*2\r\n$2\r\n17\r\n$48\r\n".as_slice(), &payload, b"\r\n"].concat();
        for version in [
            b"$2\r\n1x\r\n".as_slice(),
            b"$3\r\n017\r\n",
            b"$2\r\n00\r\n",
            b"$19\r\n9223372036854775808\r\n",
            b"$20\r\n18446744073709551616\r\n",
        ] {
            let response = [b"*2\r\n", version, b"$48\r\n", &payload, b"\r\n"].concat();
            let mut reader = Cursor::new([response.as_slice(), next.as_slice()].concat());
            assert!(matches!(
                read_character(&mut reader, Namespace::Legacy),
                Ok(CharacterReply::Unusable)
            ));
            assert_eq!(reader.position(), response.len() as u64);
            let CharacterReply::Found(loaded) =
                read_character(&mut reader, Namespace::Legacy).unwrap()
            else {
                panic!("expected the next character record to remain readable");
            };
            assert_eq!(loaded.version, 17);
            assert_eq!(loaded.bytes, payload);
        }
        for mut response in [
            b"*1\r\n$-1\r\n".as_slice(),
            b"*2\r\n$-1\r\n$wrong\r\n",
            b"*2\r\n$2\r\n1x\r\n$5\r\nshort",
        ] {
            assert!(read_character(&mut response, Namespace::Legacy).is_err());
        }
    }

    #[test]
    fn native_replies_reject_empty_and_excessive_lengths() {
        let mut empty = b"*2\r\n$-1\r\n$0\r\n\r\n".as_slice();
        assert!(matches!(
            read_character(&mut empty, Namespace::Native34),
            Ok(CharacterReply::Unusable)
        ));
        for len in [1_048_576, u64::MAX] {
            let frame = format!("*2\r\n$-1\r\n${len}\r\nunread");
            let mut reader = frame.as_bytes();
            assert!(matches!(
                read_character(&mut reader, Namespace::Native34),
                Ok(CharacterReply::Oversized)
            ));
            assert_eq!(reader, b"unread");
        }
    }

    #[test]
    fn oversized_character_values_leave_the_body_unread() {
        for header in [b"*2\r\n$21\r\n".as_slice(), b"*2\r\n$-1\r\n$16384\r\n"] {
            let response = [header, b"unread body"].concat();
            let mut reader = Cursor::new(response);
            assert!(matches!(
                read_character(&mut reader, Namespace::Legacy),
                Ok(CharacterReply::Oversized)
            ));
            assert_eq!(reader.position(), header.len() as u64);
        }
    }

    #[test]
    fn malformed_or_oversized_store_frames_fail_with_redacted_errors() {
        let mut response = b"-ERR private account data\r\n".as_slice();
        assert_eq!(
            read_ok(&mut response).unwrap_err().to_string(),
            "Realm store rejected command"
        );
        let oversized = vec![b'X'; MAX_REPLY_LINE * 2];
        let mut response = Cursor::new(oversized);
        assert!(read_ok(&mut response).is_err());
        assert_eq!(response.position(), (MAX_REPLY_LINE + 1) as u64);
        for mut response in [
            b"$3\r\npa".as_slice(),
            b"$3\r\nabc\n\r",
            b"$-2\r\n",
            b"$+1\r\n",
            b"$0\n\r\n",
        ] {
            assert!(read_bulk(&mut response, MAX_REALM_PACKET).is_err());
        }
        assert!(matches!(
            read_bulk(&mut b"$-1\r\n".as_slice(), MAX_REALM_PACKET),
            Ok(BulkReply::Nil)
        ));
        let mut oversized_request = Cursor::new(b"$1025\r\nunread body");
        assert!(matches!(
            read_bulk(&mut oversized_request, MAX_REALM_PACKET),
            Ok(BulkReply::Oversized)
        ));
        assert_eq!(oversized_request.position(), b"$1025\r\n".len() as u64);
        assert!(read_flag(&mut b":0\r\n".as_slice()).is_ok());
        assert!(read_flag(&mut b":1\r\n".as_slice()).is_ok());
        assert!(read_flag(&mut b":2\r\n".as_slice()).is_err());
    }

    #[test]
    fn in_process_store_round_trips_and_fails_cleanly_after_service_drop() {
        let service = crate::native::test_in_process_service(Namespace::Native34);
        assert_eq!(service.bound_address(), None);
        let mut store = Store::in_process(service.store_handle(), Namespace::Native34);
        assert_eq!(store.account_entitlements("Alice").unwrap(), None);
        store.set_account_entitlements("Alice", 0b101).unwrap();
        assert_eq!(store.account_entitlements("alice").unwrap(), Some(0b101));
        assert!(
            store
                .change_roster("alice", "Hero", 8, &[0x42; 64], None)
                .unwrap()
        );
        let roster = store.roster("alice", 8).unwrap();
        assert_eq!(roster.len(), 1);
        assert_eq!(roster[0].0, "Hero");
        assert_eq!(roster[0].1.bytes, [0x42; 64]);

        drop(service);
        let err = store.account_entitlements("alice").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
