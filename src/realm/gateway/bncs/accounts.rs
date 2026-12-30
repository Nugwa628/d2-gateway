use std::io;

use d2_bnet::{
    bncs_client::{CreateAccount2, LogonResponse2},
    bncs_server::{account_create, logon},
    hash,
};
use subtle::ConstantTimeEq;

use super::Tokens;
use crate::{
    native::link_pg::tx::classic::CLOSED_MARKER,
    realm::store::{BulkReply, Store, read_bulk, read_count},
};

// An existing character index without a local verifier is not an invitation to
// claim those saves. Check it in the same transaction as the first registration.
const REGISTER: &[u8] = include_bytes!("../../scripts/register.lua");

/// Use one spelling for the verifier, MCP identity, roster and character keys.
pub(super) fn canonical(name: &str) -> Result<String, u32> {
    if name.is_empty() {
        return Err(account_create::NAME_TOO_SHORT);
    }
    if name.len() > 31
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(account_create::INVALID_CHARACTERS);
    }
    Ok(name.to_ascii_lowercase())
}

fn key(account: &str) -> String {
    format!("realmd:gateway:account:{account}")
}

fn bad_verifier() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid gateway account record")
}

/// Whether the name has a login, a closed one too.
pub(super) fn exists(store: &mut Store, name: &str) -> io::Result<bool> {
    let Ok(account) = canonical(name) else {
        return Ok(false);
    };
    store.command(&[b"GET", key(&account).as_bytes()], |reader| {
        Ok(!matches!(read_bulk(reader, 20)?, BulkReply::Nil))
    })
}

pub(super) fn create(store: &mut Store, request: CreateAccount2) -> io::Result<u32> {
    let account = match canonical(&request.account) {
        Ok(account) => account,
        Err(status) => return Ok(status),
    };
    let roster = format!("realmd:chars:{account}");
    // The local classic protocol supplies only the 20-byte password hash.
    // It is sufficient to construct proofs, so the realm store must stay private.
    store.command(
        &[
            b"EVAL",
            REGISTER,
            b"2",
            key(&account).as_bytes(),
            roster.as_bytes(),
            &request.password_hash,
        ],
        |reader| match read_count(reader)? {
            1 => Ok(account_create::OK),
            0 => Ok(account_create::EXISTS),
            _ => Err(bad_verifier()),
        },
    )
}

pub(super) fn logon(
    store: &mut Store,
    tokens: Tokens,
    request: LogonResponse2,
) -> io::Result<Result<String, u32>> {
    if request.server_token != tokens.server || request.client_token != tokens.client {
        return Ok(Err(logon::WRONG_PASSWORD));
    }
    let Ok(account) = canonical(&request.account) else {
        return Ok(Err(logon::NO_ACCOUNT));
    };
    let verifier: Option<Result<[u8; 20], u32>> = store.command(
        &[b"GET", key(&account).as_bytes()],
        |reader| match read_bulk(reader, 20)? {
            BulkReply::Nil => Ok(None),
            BulkReply::Bytes(bytes) if bytes == CLOSED_MARKER => Ok(Some(Err(logon::CLOSED))),
            BulkReply::Bytes(bytes) => {
                Ok(Some(Ok(bytes.try_into().map_err(|_| bad_verifier())?)))
            }
            BulkReply::Oversized => Err(bad_verifier()),
        },
    )?;
    let Some(verifier) = verifier else {
        return Ok(Err(logon::NO_ACCOUNT));
    };
    let verifier = match verifier {
        Ok(verifier) => verifier,
        Err(status) => return Ok(Err(status)),
    };
    let expected = hash::password_proof(tokens.client, tokens.server, &verifier);
    if bool::from(expected.ct_eq(&request.password_proof)) {
        Ok(Ok(account))
    } else {
        Ok(Err(logon::WRONG_PASSWORD))
    }
}
