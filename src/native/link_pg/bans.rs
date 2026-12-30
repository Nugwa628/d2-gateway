// SPDX-License-Identifier: AGPL-3.0-or-later

//! The realm's ban list: the file a node reads with the same flag, known here by the identities it bans.

use std::{collections::HashSet, fs, io, path::Path};

use super::{model::Id16, tx::identity_ref};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Bans(HashSet<Id16>);

impl Bans {
    /// One 64-digit hex `user_hash` a line; blank lines and `#` comments are ignored.
    pub(crate) fn from_file(path: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "failed to read realm proof ban list {}: {error}",
                    path.display()
                ),
            )
        })?;
        let mut banned = HashSet::new();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let user_hash = user_hash(line).map_err(|why| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}:{}: {why}", path.display(), index + 1),
                )
            })?;
            banned.insert(identity_ref(&user_hash));
        }
        Ok(Self(banned))
    }

    pub(crate) fn contains(&self, identity: &Id16) -> bool {
        self.0.contains(identity)
    }

    #[cfg(test)]
    pub(crate) fn insert(&mut self, user_hash: &[u8; 32]) {
        self.0.insert(identity_ref(user_hash));
    }
}

fn user_hash(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 {
        return Err(format!(
            "invalid user_hash hex length {} (expected 64 hex characters)",
            text.len()
        ));
    }
    let mut hash = [0; 32];
    for (at, digit) in text.bytes().enumerate() {
        let value = char::from(digit)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex character in user_hash at byte {at}"))?;
        hash[at / 2] = hash[at / 2] << 4 | value as u8;
    }
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> io::Result<Bans> {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), text).unwrap();
        Bans::from_file(file.path())
    }

    #[test]
    fn the_file_is_the_one_a_node_reads() {
        let (one, two) = ("ab".repeat(32), "CD".repeat(32));
        let bans = read(&format!("# banned\n\n  {one}  # a comment\r\n{two}\n")).unwrap();
        let banned = |byte| bans.contains(&identity_ref(&[byte; 32]));
        assert!(banned(0xAB) && banned(0xCD) && !banned(1));
        assert_eq!(read("").unwrap(), Bans::default());
    }

    #[test]
    fn a_bad_line_or_a_missing_file_is_an_error_that_says_where() {
        for (line, why) in [
            ("ab".to_owned(), "invalid user_hash hex length 2"),
            (
                "zz".repeat(32),
                "invalid hex character in user_hash at byte 0",
            ),
        ] {
            let error = read(&format!("# first\n{line}\n")).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains(&format!(":2: {why}")), "{error}");
        }
        let missing = Bans::from_file(Path::new("no-such-ban-list")).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }
}
