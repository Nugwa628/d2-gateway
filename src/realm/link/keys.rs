//! Ticket signing keys: the hub's key ring over PKCS#8 files, and the public key set the database records.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use d2_tickets::{
    KeyRing, KeyState as TicketKeyState, PublicKeyEntry, SeatTicketBody, SignedSeatTicket,
    SignedTicket, SigningKeyPair, TicketBody, TicketError,
};

use crate::native::link_pg::model::{KeyState, TicketKey};

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub(crate) fn key_path(dir: &Path, key_id: u8) -> PathBuf {
    dir.join(format!("ticket-key-{key_id}.pem"))
}

fn state(state: KeyState) -> TicketKeyState {
    match state {
        KeyState::Next => TicketKeyState::Next,
        KeyState::Active => TicketKeyState::Active,
        KeyState::Previous => TicketKeyState::Previous,
        KeyState::Retired => TicketKeyState::Retired,
        KeyState::Compromised => TicketKeyState::Compromised,
    }
}

#[cfg(unix)]
fn require_owner_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(invalid(format!(
            "ticket key file {} is accessible to group or others (mode {:o})",
            path.display(),
            mode & 0o777
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_owner_only(_: &Path) -> io::Result<()> {
    Ok(())
}

/// The hub's keys: the database's public set for `Welcome`/`KeysUpdate`, and a ring that signs with the active key.
#[derive(Default)]
pub(crate) struct Keys {
    entries: Vec<PublicKeyEntry>,
    ring: Option<KeyRing>,
}

impl Keys {
    /// A hub with no key material: it links nodes but issues no tickets.
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// Build from the database rows (authoritative for states) and the PEM files of the active key.
    pub(crate) fn load(rows: &[TicketKey], dir: &Path) -> io::Result<Self> {
        let mut entries = Vec::with_capacity(rows.len());
        let mut ring = None;
        for row in rows {
            let key_id = u8::try_from(row.key_id).map_err(|_| {
                invalid(format!("ticket key id {} does not fit a byte", row.key_id))
            })?;
            let verifying_key: [u8; 32] =
                row.public_key.as_slice().try_into().map_err(|_| {
                    invalid(format!("ticket key {key_id} has a malformed public key"))
                })?;
            entries.push(PublicKeyEntry {
                key_id,
                verifying_key,
                state: state(row.state),
            });
            if row.state == KeyState::Active {
                let path = key_path(dir, key_id);
                require_owner_only(&path)?;
                let pair = SigningKeyPair::load_pkcs8_file(key_id, &path)
                    .map_err(|error| invalid(format!("ticket key {key_id}: {error}")))?;
                if pair.verifying_key_bytes() != verifying_key {
                    return Err(invalid(format!(
                        "ticket key file {} does not match the recorded public key",
                        path.display()
                    )));
                }
                ring = Some(KeyRing::new(pair));
            }
        }
        entries.sort_by_key(|entry| entry.key_id);
        Ok(Self { entries, ring })
    }

    /// Create a new owner-only key file and return the public key to record; never replaces a file.
    pub(crate) fn generate(dir: &Path, key_id: u8) -> io::Result<[u8; 32]> {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir)?.permissions().mode();
            if mode & 0o022 != 0 {
                return Err(invalid(format!(
                    "ticket key directory {} is writable by group or others",
                    dir.display()
                )));
            }
        }
        let pair = SigningKeyPair::generate(key_id).map_err(|e| invalid(e.to_string()))?;
        pair.save_pkcs8_file(&key_path(dir, key_id))
            .map_err(|e| invalid(e.to_string()))?;
        Ok(pair.verifying_key_bytes())
    }

    pub(crate) fn public_entries(&self) -> &[PublicKeyEntry] {
        &self.entries
    }

    pub(crate) fn active_key_id(&self) -> Option<u8> {
        self.ring.as_ref().and_then(KeyRing::active_key_id)
    }

    /// Sign with the active key; a ticket for any other key id is refused.
    pub(crate) fn sign(&self, key_id: u8, body: &TicketBody) -> Result<SignedTicket, TicketError> {
        self.active(key_id)?.sign(body)
    }

    /// [`Keys::sign`] for the ticket of a 1.14d seat.
    pub(crate) fn sign_seat(
        &self,
        key_id: u8,
        body: &SeatTicketBody,
    ) -> Result<SignedSeatTicket, TicketError> {
        self.active(key_id)?.sign_seat(body)
    }

    fn active(&self, key_id: u8) -> Result<&KeyRing, TicketError> {
        self.ring
            .as_ref()
            .filter(|ring| ring.active_key_id() == Some(key_id))
            .ok_or(TicketError::NoActiveKey)
    }
}
