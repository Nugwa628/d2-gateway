//! The gateway side of the realm store. One gateway owns the event list and game queues.

use std::io::{self, BufRead};

use super::{
    BulkReply, EVENT_LIST, HEARTBEAT_LENGTH, MAX_REALM_PACKET, Store, check_packet_length, decimal,
    hex_key, invalid_response, read_bulk, read_count, read_flag, read_line,
};
use crate::realm::MAX_REALM_SEATS;

const GRANTS: &[u8] = b"realmd:gateway:grants";
const LOAD_GRANTS: &[u8] = include_bytes!("../scripts/load_grants.lua");

// Host registrations outlive their expiring heartbeat records.
const MAX_REGISTRATIONS: u64 = 4096;
const HEARTBEAT: &[u8] = include_bytes!("../scripts/heartbeat.lua");
const ENDPOINT: &[u8] = include_bytes!("../scripts/endpoint.lua");

// The game may have closed, or the GSID changed hands, since discovery. Never queue
// behind abandoned work or accept a reply already present before this request.
const ENQUEUE: &[u8] = include_bytes!("../scripts/enqueue.lua");

impl Store {
    pub(in crate::realm) fn gateway_grants(&mut self) -> io::Result<Vec<Vec<u8>>> {
        // All hosts share the same 16-bit game ID space. Each direct seat
        // records a decimal GSID, ID, account and character with separators.
        let limit = (usize::from(u16::MAX) - 1) * MAX_REALM_SEATS;
        self.command(
            &[
                b"EVAL",
                LOAD_GRANTS,
                b"1",
                GRANTS,
                limit.to_string().as_bytes(),
            ],
            |reader| {
                let line = read_line(reader)?;
                let count = decimal(line.strip_prefix(b"*").ok_or_else(invalid_response)?)?;
                if count > limit as u64 {
                    return Err(invalid_response());
                }
                (0..count)
                    .map(|_| read_value(reader, 10 + 5 + 31 + 15 + 3)?.ok_or_else(invalid_response))
                    .collect()
            },
        )
    }

    pub(in crate::realm) fn gateway_release(&mut self, grant: &[u8]) -> io::Result<()> {
        self.command(&[b"SREM", GRANTS, grant], read_flag)
    }

    pub(in crate::realm) fn gateway_hosts(&mut self) -> io::Result<Vec<u32>> {
        self.command(&[b"SMEMBERS", b"realmd:gs"], read_hosts)
    }

    pub(in crate::realm) fn gateway_heartbeat(&mut self, gsid: u32) -> io::Result<Option<Vec<u8>>> {
        let key = hex_key("realmd:gs:", gsid);
        self.command(&[b"EVAL", HEARTBEAT, b"1", key.as_bytes()], |reader| {
            read_value(reader, *HEARTBEAT_LENGTH.end())
        })
    }

    pub(in crate::realm) fn gateway_endpoint(&mut self, gsid: u32) -> io::Result<Option<Vec<u8>>> {
        let key = d2_realm::control::gs_endpoint_key(gsid);
        self.command(&[b"EVAL", ENDPOINT, b"1", key.as_bytes()], |reader| {
            read_value(reader, d2_realm::control::GS_ENDPOINT_MAX_BYTES)
        })
    }

    pub(in crate::realm) fn gateway_sequence(&mut self) -> io::Result<u32> {
        // A process-local counter could reuse a delayed reply across a restart.
        let seq = self.command(&[b"INCR", b"realmd:gateway:seq"], read_count)?;
        u32::try_from(seq)
            .ok()
            .filter(|&n| n != 0)
            .ok_or_else(|| io::Error::other("gateway control sequence exhausted"))
    }

    pub(in crate::realm) fn gateway_request(
        &mut self,
        gsid: u32,
        seq: u32,
        heartbeat: &[u8],
        request: &[u8],
        timeout: std::time::Duration,
        grant: Option<&str>,
    ) -> io::Result<bool> {
        check_packet_length(request)?;
        let host = hex_key("realmd:gs:", gsid);
        let queue = hex_key("realmd:gsq:", gsid);
        let reply = hex_key("realmd:gsreply:", seq);
        let ttl = timeout.as_millis().to_string();
        self.command(
            &[
                b"EVAL",
                ENQUEUE,
                b"4",
                host.as_bytes(),
                queue.as_bytes(),
                reply.as_bytes(),
                GRANTS,
                heartbeat,
                request,
                ttl.as_bytes(),
                grant.unwrap_or_default().as_bytes(),
            ],
            |reader| match read_count(reader)? {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(invalid_response()),
            },
        )
    }

    pub(in crate::realm) fn gateway_reply(&mut self, seq: u32) -> io::Result<Option<Vec<u8>>> {
        let key = hex_key("realmd:gsreply:", seq);
        self.command(&[b"GET", key.as_bytes()], |reader| {
            read_value(reader, MAX_REALM_PACKET)
        })
    }

    pub(in crate::realm) fn gateway_event(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.command(&[b"LPOP", EVENT_LIST], |reader| {
            read_value(reader, MAX_REALM_PACKET)
        })
    }
}

fn read_value(reader: &mut dyn BufRead, limit: usize) -> io::Result<Option<Vec<u8>>> {
    match read_bulk(reader, limit)? {
        BulkReply::Bytes(value) => Ok(Some(value)),
        BulkReply::Nil => Ok(None),
        BulkReply::Oversized => Err(invalid_response()),
    }
}

fn read_hosts(reader: &mut dyn BufRead) -> io::Result<Vec<u32>> {
    let line = read_line(reader)?;
    let count = decimal(line.strip_prefix(b"*").ok_or_else(invalid_response)?)?;
    if count > MAX_REGISTRATIONS {
        return Err(invalid_response());
    }
    let mut ids = Vec::new();
    for _ in 0..count {
        let bytes = read_value(reader, 8)?.ok_or_else(invalid_response)?;
        if bytes.iter().all(u8::is_ascii_hexdigit)
            && let Ok(id) = u32::from_str_radix(&String::from_utf8_lossy(&bytes), 16)
            && id != 0
        {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrations_are_bounded_and_use_hex_ids() {
        let mut reply = &b"*5\r\n$2\r\n2a\r\n$1\r\nf\r\n$1\r\n0\r\n$1\r\n?\r\n$1\r\nf\r\n"[..];
        assert_eq!(read_hosts(&mut reply).unwrap(), [15, 42]);
        assert!(reply.is_empty());
        assert!(read_hosts(&mut &b"*4097\r\n"[..]).is_err());
        assert!(read_hosts(&mut &b"*1\r\n$9\r\n"[..]).is_err());
        assert!(read_value(&mut &b"$1025\r\n"[..], MAX_REALM_PACKET).is_err());
    }
}
