//! Deny-by-default boundary for the realm keyspace once `d2link` owns the seats.

use std::collections::BTreeSet;

use super::{Bytes, Result};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum FencingMode {
    #[default]
    Off,
    Required,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Save,
    Entitlements,
    Gateway,
}

/// Proof that the holder passed the lease, fence and session checks of the transaction about to write.
// The origin is part of the token's identity for audits and tests.
#[derive(Debug)]
#[must_use]
#[allow(dead_code)]
pub(crate) struct FenceToken {
    origin: Origin,
}

impl FenceToken {
    // Minted by the T-SAVE transaction after `P_SESSION`, `OWN_GAME` and the lease/fence checks.
    pub(super) fn from_save() -> Self {
        Self {
            origin: Origin::Save,
        }
    }

    // Minted by the T-ENT transaction after `P_SESSION` and the live-lease check.
    pub(super) fn from_entitlements() -> Self {
        Self {
            origin: Origin::Entitlements,
        }
    }

    // Minted only by `GatewayFence::admit`.
    fn gateway() -> Self {
        Self {
            origin: Origin::Gateway,
        }
    }

    #[cfg(test)]
    pub(crate) fn is_gateway(&self) -> bool {
        self.origin == Origin::Gateway
    }
}

pub(super) fn fenced_key(key: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 8] = [
        b"realmd:char:",
        b"realmd:charver:",
        b"realmd:chars:",
        b"realmd:charowner:",
        b"realmd:stash:",
        b"realmd:stashver:",
        b"realmd:soj:",
        b"realmd:entitlements:",
    ];
    key == b"realmd:dirty" || PREFIXES.iter().any(|prefix| key.starts_with(prefix))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Access {
    Read,
    // Node-class writes: only a transaction that proved lease ownership may do these.
    Write,
    // Gateway-class writes: create, delete, roster and registration.
    Gateway,
    Unknown,
}

/// What a request needs before the store runs it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Admission {
    Open,
    // The gateway fence must hold for these scopes in the same transaction.
    Gateway(GatewayScopes),
}

/// Lowercase account and character names the gateway write touches.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct GatewayScopes {
    pub accounts: BTreeSet<String>,
    pub characters: BTreeSet<String>,
}

fn lower(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok().map(str::to_ascii_lowercase)
}

impl GatewayScopes {
    fn collect<'a>(keys: impl Iterator<Item = &'a Bytes>) -> Self {
        let mut scopes = Self::default();
        for key in keys {
            let key = key.as_slice();
            let account = key
                .strip_prefix(b"realmd:chars:")
                .or_else(|| key.strip_prefix(b"realmd:gateway:account:"))
                .or_else(|| {
                    // charver `account/name`, char `account:name`, stash `account:mode`
                    let rest = key
                        .strip_prefix(b"realmd:charver:")
                        .or_else(|| key.strip_prefix(b"realmd:char:"))
                        .or_else(|| key.strip_prefix(b"realmd:stash:"))
                        .or_else(|| key.strip_prefix(b"realmd:stashver:"))?;
                    rest.split(|b| matches!(b, b'/' | b':')).next()
                });
            if let Some(account) = account.and_then(lower) {
                scopes.accounts.insert(account);
            }
            let name = key
                .strip_prefix(b"realmd:charowner:")
                .or_else(|| {
                    let rest = key.strip_prefix(b"realmd:charver:")?;
                    rest.splitn(2, |b| *b == b'/').nth(1)
                })
                .or_else(|| {
                    let rest = key.strip_prefix(b"realmd:char:")?;
                    rest.splitn(2, |b| *b == b':').nth(1)
                });
            if let Some(name) = name.and_then(lower) {
                scopes.characters.insert(name);
            }
        }
        scopes
    }
}

/// The result of the in-transaction lease check for a gateway-class write.
pub(crate) struct GatewayFence;

impl GatewayFence {
    /// `busy` is the outcome of the lease lookup the caller ran under the transaction lock.
    pub(crate) fn admit(busy: bool) -> Result<FenceToken> {
        if busy {
            return Err("character or stash held by a live lease");
        }
        Ok(FenceToken::gateway())
    }
}

/// Decide what the request needs. `keys` is the command's declared key set.
pub(super) fn admit<'a>(
    mode: FencingMode,
    token: Option<&FenceToken>,
    access: Access,
    keys: impl Iterator<Item = &'a Bytes> + Clone,
) -> Result<Admission> {
    if mode == FencingMode::Off || token.is_some() || access == Access::Read {
        return Ok(Admission::Open);
    }
    let touches_fence = keys.clone().any(|key| fenced_key(key));
    match access {
        Access::Gateway if touches_fence => Ok(Admission::Gateway(GatewayScopes::collect(keys))),
        Access::Gateway => Ok(Admission::Open),
        Access::Write if touches_fence => Err("fenced key requires a fence token"),
        Access::Write => Ok(Admission::Open),
        // A mutation whose keys cannot be classified is refused, whatever it names.
        Access::Unknown => Err("unclassified command refused under fencing"),
        Access::Read => Ok(Admission::Open),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(s: &str) -> Bytes {
        s.as_bytes().to_vec()
    }

    #[test]
    fn every_fenced_class_is_recognized_and_nothing_else() {
        for fenced in [
            "realmd:char:a:b",
            "realmd:charver:a/b",
            "realmd:chars:a",
            "realmd:charowner:b",
            "realmd:stash:a:sc",
            "realmd:stashver:a:sc",
            "realmd:soj:6",
            "realmd:entitlements:a",
            "realmd:dirty",
        ] {
            assert!(fenced_key(fenced.as_bytes()), "{fenced}");
        }
        for open in [
            "realmd:gateway:account:a",
            "realmd:gs:a",
            "realmd:gsq:a",
            "realmd:dirtyx",
            "realmd:charx:a",
            "gs-endpoint:a",
        ] {
            assert!(!fenced_key(open.as_bytes()), "{open}");
        }
    }

    #[test]
    fn deny_by_default_only_under_required_without_a_token() {
        let keys = [key("realmd:charowner:x")];
        let go = |mode, token: Option<&FenceToken>, access| admit(mode, token, access, keys.iter());
        assert_eq!(
            go(FencingMode::Off, None, Access::Write),
            Ok(Admission::Open)
        );
        assert!(go(FencingMode::Required, None, Access::Write).is_err());
        assert!(go(FencingMode::Required, None, Access::Unknown).is_err());
        assert_eq!(
            go(FencingMode::Required, None, Access::Read),
            Ok(Admission::Open)
        );
        let token = FenceToken::from_save();
        assert_eq!(
            go(FencingMode::Required, Some(&token), Access::Write),
            Ok(Admission::Open)
        );
        let unfenced = [key("realmd:gs:a")];
        assert_eq!(
            admit(FencingMode::Required, None, Access::Write, unfenced.iter()),
            Ok(Admission::Open)
        );
    }

    #[test]
    fn the_gateway_token_is_minted_only_for_an_unheld_scope() {
        assert!(GatewayFence::admit(false).unwrap().is_gateway());
        assert!(!FenceToken::from_save().is_gateway());
        assert_eq!(
            GatewayFence::admit(true).err(),
            Some("character or stash held by a live lease")
        );
    }

    #[test]
    fn gateway_scopes_derive_account_and_character() {
        let keys = [
            key("realmd:charver:Alice/Hero"),
            key("realmd:char:Alice:Hero"),
            key("realmd:charowner:hero"),
            key("realmd:chars:Alice"),
            key("realmd:dirty"),
            key("realmd:stash:alice:hcl"),
        ];
        let Ok(Admission::Gateway(scopes)) =
            admit(FencingMode::Required, None, Access::Gateway, keys.iter())
        else {
            panic!("expected a gateway fence request");
        };
        assert_eq!(scopes.accounts, BTreeSet::from(["alice".to_owned()]));
        assert_eq!(scopes.characters, BTreeSet::from(["hero".to_owned()]));
    }
}
