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
    AccountClose,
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

    // Minted by the transaction that closes an account, whose live seats must not hold it up.
    pub(super) fn from_account_close() -> Self {
        Self {
            origin: Origin::AccountClose,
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

/// The gateway-class scripts whose complete key shape the fence validates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GatewayOp {
    /// `KEYS = [realmd:gateway:account:<a>, realmd:chars:<a>]`.
    Register,
    /// `KEYS = [charver:<a>/<n>, char:<a>:<n>, charowner:<n lowercase>, chars:<a>, dirty]`.
    Change,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Access {
    Read,
    // Node-class writes: only a transaction that proved lease ownership may do these.
    Write,
    // Gateway-class writes: create, delete, roster and registration.
    Gateway(GatewayOp),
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

const BAD_GATEWAY_KEYS: &str = "malformed gateway keys refused under fencing";

/// `1..=max` ASCII letters, digits, `_` and `-`: no key separator can hide in a name.
fn identity(bytes: &[u8], max: usize) -> Option<&str> {
    let name = std::str::from_utf8(bytes).ok()?;
    ((1..=max).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
    .then_some(name)
}

impl GatewayScopes {
    /// The scopes follow from the validated key roles, so a missing record still names its real owner.
    /// `ARGV` must also match the validated key identity so the script cannot touch another scope's index.
    fn validated<'a>(
        op: GatewayOp,
        keys: impl Iterator<Item = &'a Bytes>,
        args: &[Bytes],
    ) -> Result<Self> {
        let keys: Vec<&[u8]> = keys.map(Vec::as_slice).collect();
        let mut scopes = Self::default();
        match (op, keys.as_slice()) {
            (GatewayOp::Register, [account_key, roster]) => {
                if args.len() != 1 {
                    return Err(BAD_GATEWAY_KEYS);
                }
                let account = account_key
                    .strip_prefix(b"realmd:gateway:account:")
                    .and_then(|a| identity(a, 31))
                    .ok_or(BAD_GATEWAY_KEYS)?;
                if roster.strip_prefix(b"realmd:chars:") != Some(account.as_bytes()) {
                    return Err(BAD_GATEWAY_KEYS);
                }
                scopes.accounts.insert(account.to_ascii_lowercase());
            }
            (GatewayOp::Change, [revision, data, owner, roster, dirty]) => {
                let (account, name) = revision
                    .strip_prefix(b"realmd:charver:")
                    .and_then(|rest| {
                        let at = rest.iter().position(|b| *b == b'/')?;
                        Some((identity(&rest[..at], 31)?, identity(&rest[at + 1..], 15)?))
                    })
                    .ok_or(BAD_GATEWAY_KEYS)?;
                let expected = [
                    (data, format!("realmd:char:{account}:{name}")),
                    (
                        owner,
                        format!("realmd:charowner:{}", name.to_ascii_lowercase()),
                    ),
                    (roster, format!("realmd:chars:{account}")),
                    (dirty, "realmd:dirty".to_owned()),
                ];
                if expected.iter().any(|(key, want)| **key != want.as_bytes()) {
                    return Err(BAD_GATEWAY_KEYS);
                }
                let ([member, arg_name, _, _] | [member, arg_name, _, _, _]) = args else {
                    return Err(BAD_GATEWAY_KEYS);
                };
                let expected_member = format!("{account}/{name}");
                if member.as_slice() != expected_member.as_bytes()
                    || arg_name.as_slice() != name.as_bytes()
                {
                    return Err(BAD_GATEWAY_KEYS);
                }
                scopes.accounts.insert(account.to_ascii_lowercase());
                scopes.characters.insert(name.to_ascii_lowercase());
            }
            _ => return Err(BAD_GATEWAY_KEYS),
        }
        Ok(scopes)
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
    args: &[Bytes],
) -> Result<Admission> {
    if mode == FencingMode::Off || token.is_some() || access == Access::Read {
        return Ok(Admission::Open);
    }
    let touches_fence = keys.clone().any(|key| fenced_key(key));
    match access {
        Access::Gateway(op) => Ok(Admission::Gateway(GatewayScopes::validated(
            op, keys, args,
        )?)),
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
        let go =
            |mode, token: Option<&FenceToken>, access| admit(mode, token, access, keys.iter(), &[]);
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
            admit(
                FencingMode::Required,
                None,
                Access::Write,
                unfenced.iter(),
                &[]
            ),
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

    fn gateway(op: GatewayOp, keys: &[&str], args: &[&str]) -> Result<Admission> {
        let keys: Vec<Bytes> = keys.iter().map(|k| key(k)).collect();
        let args: Vec<Bytes> = args.iter().map(|a| key(a)).collect();
        admit(
            FencingMode::Required,
            None,
            Access::Gateway(op),
            keys.iter(),
            &args,
        )
    }

    const CHANGE: [&str; 5] = [
        "realmd:charver:Alice/Hero",
        "realmd:char:Alice:Hero",
        "realmd:charowner:hero",
        "realmd:chars:Alice",
        "realmd:dirty",
    ];
    const CHANGE_ARGS: [&str; 4] = ["Alice/Hero", "Hero", "10", "image"];
    const REGISTER: [&str; 2] = ["realmd:gateway:account:alice", "realmd:chars:alice"];
    const REGISTER_ARGS: [&str; 1] = ["verifier"];

    #[test]
    fn gateway_scopes_derive_from_the_key_roles() {
        let Ok(Admission::Gateway(scopes)) = gateway(GatewayOp::Change, &CHANGE, &CHANGE_ARGS)
        else {
            panic!("expected a gateway fence request");
        };
        assert_eq!(scopes.accounts, BTreeSet::from(["alice".to_owned()]));
        assert_eq!(scopes.characters, BTreeSet::from(["hero".to_owned()]));
        let delete_args = ["Alice/Hero", "Hero", "10", "image", "1"];
        assert!(gateway(GatewayOp::Change, &CHANGE, &delete_args).is_ok());
        let Ok(Admission::Gateway(scopes)) =
            gateway(GatewayOp::Register, &REGISTER, &REGISTER_ARGS)
        else {
            panic!("expected a gateway fence request");
        };
        assert_eq!(scopes.accounts, BTreeSet::from(["alice".to_owned()]));
        assert!(scopes.characters.is_empty());
    }

    #[test]
    fn gateway_scripts_with_foreign_or_mismatched_keys_are_refused() {
        // The fenced `entitlements` record of a free account must never ride along in any slot.
        for slot in 0..REGISTER.len() {
            let mut keys = REGISTER;
            keys[slot] = "realmd:entitlements:bob";
            assert!(
                gateway(GatewayOp::Register, &keys, &REGISTER_ARGS).is_err(),
                "register {slot}"
            );
        }
        for slot in 0..CHANGE.len() {
            let mut keys = CHANGE;
            keys[slot] = "realmd:entitlements:bob";
            assert!(
                gateway(GatewayOp::Change, &keys, &CHANGE_ARGS).is_err(),
                "change {slot}"
            );
        }
        // One account in one slot and another elsewhere, or a different character.
        for (slot, other) in [
            (0, "realmd:charver:bob/Hero"),
            (1, "realmd:char:bob:Hero"),
            (1, "realmd:char:Alice:Rook"),
            (2, "realmd:charowner:rook"),
            (2, "realmd:charowner:Hero"),
            (3, "realmd:chars:bob"),
            (4, "realmd:dirty:x"),
        ] {
            let mut keys = CHANGE;
            keys[slot] = other;
            assert!(
                gateway(GatewayOp::Change, &keys, &CHANGE_ARGS).is_err(),
                "{other}"
            );
        }
        for other in ["realmd:gateway:account:bob", "realmd:chars:bob"] {
            let slot = usize::from(other.starts_with("realmd:chars"));
            let mut keys = REGISTER;
            keys[slot] = other;
            assert!(
                gateway(GatewayOp::Register, &keys, &REGISTER_ARGS).is_err(),
                "{other}"
            );
        }
        // Missing, extra and separator-bearing keys.
        assert!(gateway(GatewayOp::Register, &REGISTER[..1], &REGISTER_ARGS).is_err());
        assert!(gateway(GatewayOp::Change, &CHANGE[..4], &CHANGE_ARGS).is_err());
        let mut extra = CHANGE.to_vec();
        extra.push("realmd:entitlements:alice");
        assert!(gateway(GatewayOp::Change, &extra, &CHANGE_ARGS).is_err());
        assert!(
            gateway(
                GatewayOp::Register,
                &["realmd:gateway:account:a:b", "realmd:chars:a:b"],
                &REGISTER_ARGS,
            )
            .is_err()
        );
    }

    #[test]
    fn gateway_scripts_with_mismatched_args_are_refused() {
        // Canonical keys for Alice/Hero must not write Bob/Other into the dirty or roster indices.
        for bad in [
            ["Bob/Other", "Hero", "10", "image"].as_slice(),
            ["alice/Hero", "Hero", "10", "image"].as_slice(),
            ["Alice/Rook", "Hero", "10", "image"].as_slice(),
            ["Alice/Hero", "Other", "10", "image"].as_slice(),
            ["Alice/Hero", "hero", "10", "image"].as_slice(),
            ["Alice/Hero", "Hero", "10"].as_slice(),
            ["Alice/Hero", "Hero", "10", "image", "1", "extra"].as_slice(),
        ] {
            assert!(
                gateway(GatewayOp::Change, &CHANGE, bad).is_err(),
                "change args {bad:?}"
            );
        }
        assert!(gateway(GatewayOp::Register, &REGISTER, &[]).is_err());
        assert!(gateway(GatewayOp::Register, &REGISTER, &["v1", "v2"]).is_err());
    }
}
