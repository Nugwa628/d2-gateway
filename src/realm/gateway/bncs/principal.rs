// SPDX-License-Identifier: AGPL-3.0-or-later

//! Who a lobby connection is, from the sign-in to the game ticket, and the gate that ends its sessions.

use std::{
    collections::HashMap,
    fmt,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

use super::VerifiedIdentity;
use crate::realm::gateway::roster::WARLOCK;

/// What the operator allows 1.14d clients (`--classic-seats`). A gateway without it is off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClassicPolicy {
    /// They may sit in edition 3 games although nobody proved the DLC. Never as class 7.
    pub edition3: bool,
    /// Mod channels a 1.14d seat may get, as `d2_tickets::SEAT_CHANNELS` bits.
    pub channels: u32,
}

impl Default for ClassicPolicy {
    fn default() -> Self {
        Self {
            edition3: true,
            channels: d2_tickets::SEAT_CHANNELS_KNOWN,
        }
    }
}

/// Ends the sessions of one sign-in. Its BNCS connection and its realm session share it.
///
/// A change that must not outlive the sign-in holds `enter` while it runs. Whoever ends the sign-in calls `close`, gives
/// back the locks of games and tickets, and then `settle`: after that no change is under way and none can start.
#[derive(Default)]
pub(in crate::realm::gateway) struct SessionGate {
    closed: AtomicBool,
    changes: Mutex<usize>,
    idle: Condvar,
}

/// A change under way; dropping it ends the change.
pub(in crate::realm::gateway) struct Change<'a>(&'a SessionGate);

impl Drop for Change<'_> {
    fn drop(&mut self) {
        let mut changes = self.0.lock();
        *changes -= 1;
        if *changes == 0 {
            self.0.idle.notify_all();
        }
    }
}

impl SessionGate {
    fn lock(&self) -> MutexGuard<'_, usize> {
        self.changes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(in crate::realm::gateway) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// `None` once the gate is closed. Never waits, so any lock may be held.
    pub(in crate::realm::gateway) fn enter(&self) -> Option<Change<'_>> {
        let mut changes = self.lock();
        // Asked under the lock: a `settle` that did not see this change came after its end or before this question.
        if self.is_closed() {
            return None;
        }
        *changes += 1;
        Some(Change(self))
    }

    pub(in crate::realm::gateway) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    /// Wait for the changes under way. Never while holding the locks of games or tickets, which a change may want.
    pub(in crate::realm::gateway) fn settle(&self) {
        let mut changes = self.lock();
        while *changes != 0 {
            changes = self
                .idle
                .wait(changes)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

/// The gates of the running sign-ins by account, for whoever closes or unbinds one. Clones share them.
#[derive(Clone, Default)]
pub(crate) struct SignIns(Arc<Mutex<HashMap<String, Vec<Weak<SessionGate>>>>>);

impl SignIns {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Vec<Weak<SessionGate>>>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A gate that `end` finds. Open it before asking the store about the account, so that no later change is missed.
    pub(super) fn open(&self, account: &str) -> Arc<SessionGate> {
        let gate = Arc::<SessionGate>::default();
        let mut gates = self.lock();
        gates.retain(|_, gates| {
            gates.retain(|gate| gate.strong_count() != 0);
            !gates.is_empty()
        });
        gates
            .entry(account.to_owned())
            .or_default()
            .push(Arc::downgrade(&gate));
        gate
    }

    /// Ends every session of the account and waits for their changes. Never call it with games or tickets locked.
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn end(&self, account: &str) {
        let gates: Vec<_> = self
            .lock()
            .get(account)
            .into_iter()
            .flatten()
            .filter_map(Weak::upgrade)
            .collect();
        for gate in &gates {
            gate.close();
        }
        for gate in &gates {
            gate.settle();
        }
    }
}

/// A 1.14d sign-in with a name and a password, on a connection that proved its session key.
#[derive(Clone)]
pub(in crate::realm::gateway) struct ClassicSession {
    pub session_key: [u8; 32],
    /// What the client announced, cut down to the policy.
    pub channels: u32,
    /// The gateway echoed `FORM_CLASS7` to this connection.
    pub class7: bool,
    pub identity_ref: [u8; 16],
    pub gate: Arc<SessionGate>,
}

/// A sign-in with a good `0xE6` proof.
#[derive(Clone)]
pub(in crate::realm::gateway) struct OwnerSession {
    pub identity: VerifiedIdentity,
    pub gate: Arc<SessionGate>,
}

/// Who signed in. Match it without a wildcard, so that a new kind of player is decided everywhere.
#[derive(Clone, Default)]
pub(in crate::realm::gateway) enum Principal {
    /// The realm asks for no identity.
    #[default]
    Unverified,
    /// A D2R client whose `0xE6` proof was good on this connection.
    Owner(OwnerSession),
    /// A 1.14d client: class 7 only if it announced it, no node of its own, no dev menu, and only seats with signed limits.
    Classic(ClassicSession),
}

impl Principal {
    /// The Battle.net identity proved on this very connection, which alone may enrol a community node.
    pub(in crate::realm::gateway) fn verified(&self) -> Option<&VerifiedIdentity> {
        match self {
            Self::Owner(owner) => Some(&owner.identity),
            Self::Unverified | Self::Classic(_) => None,
        }
    }

    /// Whether a realm that requires an identity may hand out and redeem tickets for it.
    pub(in crate::realm::gateway) fn proven(&self) -> bool {
        match self {
            Self::Unverified => false,
            Self::Owner(_) | Self::Classic(_) => true,
        }
    }

    pub(in crate::realm::gateway) fn classic(&self) -> bool {
        match self {
            Self::Unverified | Self::Owner(_) => false,
            Self::Classic(_) => true,
        }
    }

    /// Whether its client can play a hero of `class`.
    pub(in crate::realm::gateway) fn plays_class(&self, class: u8) -> bool {
        match self {
            Self::Unverified | Self::Owner(_) => true,
            Self::Classic(classic) => class < WARLOCK || (class == WARLOCK && classic.class7),
        }
    }

    pub(in crate::realm::gateway) fn gate(&self) -> Option<&Arc<SessionGate>> {
        match self {
            Self::Owner(owner) => Some(&owner.gate),
            Self::Classic(classic) => Some(&classic.gate),
            Self::Unverified => None,
        }
    }

    /// Whether the sign-in was ended from outside.
    pub(in crate::realm::gateway) fn ended(&self) -> bool {
        self.gate().is_some_and(|gate| gate.is_closed())
    }
}

#[cfg(test)]
impl From<VerifiedIdentity> for OwnerSession {
    fn from(identity: VerifiedIdentity) -> Self {
        Self {
            identity,
            gate: Arc::default(),
        }
    }
}

#[cfg(test)]
impl From<Option<VerifiedIdentity>> for Principal {
    fn from(identity: Option<VerifiedIdentity>) -> Self {
        identity.map_or(Self::Unverified, |identity| Self::Owner(identity.into()))
    }
}

/// Never prints a hash or a key.
impl fmt::Debug for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unverified => f.write_str("Unverified"),
            Self::Owner(owner) => f.debug_tuple("Owner").field(&owner.identity).finish(),
            Self::Classic(classic) => f
                .debug_struct("Classic")
                .field("channels", &classic.channels)
                .finish_non_exhaustive(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn a_1_14d_client_is_proven_but_has_no_identity_to_host_with() {
        let owner = Principal::from(Some(VerifiedIdentity {
            user_hash: [0xA5; 32],
            entitlements: 5,
        }));
        let classic = Principal::Classic(ClassicSession {
            session_key: d2_tickets::SessionKey::from_seed(&[0xA5; 32]).public(),
            channels: 1,
            class7: false,
            identity_ref: [0xA5; 16],
            gate: Arc::default(),
        });
        // proven, classic, has an identity, has a gate
        let facts = |p: &Principal| {
            [
                p.proven(),
                p.classic(),
                p.verified().is_some(),
                p.gate().is_some(),
            ]
        };
        assert_eq!(facts(&Principal::Unverified), [false; 4]);
        assert_eq!(facts(&owner), [true, false, true, true]);
        assert_eq!(facts(&classic), [true, true, false, true]);
        assert!(owner.plays_class(7) && Principal::Unverified.plays_class(7));
        assert!(classic.plays_class(6) && !classic.plays_class(7));
        let Principal::Classic(mut able) = classic.clone() else {
            unreachable!()
        };
        able.class7 = true;
        let able = Principal::Classic(able);
        assert!(able.plays_class(6) && able.plays_class(7) && !able.plays_class(8));
        let text = format!("{classic:?} {classic:#?}").to_lowercase();
        assert!(!text.contains("a5") && !text.contains("165"), "{text}");
    }

    #[test]
    fn ending_an_account_closes_every_sign_in_of_it_and_no_other() {
        let sign_ins = SignIns::default();
        let [first, second, other] =
            ["alice", "alice", "bob"].map(|account| sign_ins.clone().open(account));
        sign_ins.end("alice");
        assert!(first.is_closed() && second.is_closed() && !other.is_closed());
        assert!(!sign_ins.open("alice").is_closed(), "a later sign-in");
        drop((first, second, other));
        let _last = sign_ins.open("carol");
        assert_eq!(sign_ins.lock().len(), 1, "gates of the past are forgotten");
    }

    #[test]
    fn settling_waits_for_a_change_under_way_and_nothing_starts_after_closing() {
        let gate = Arc::new(SessionGate::default());
        let change = gate.enter().expect("open");
        gate.close();
        let (done, settled) = mpsc::channel();
        let closer = {
            let gate = gate.clone();
            thread::spawn(move || {
                gate.settle();
                done.send(()).unwrap();
            })
        };
        assert!(settled.recv_timeout(Duration::from_millis(100)).is_err());
        drop(change);
        settled
            .recv_timeout(Duration::from_secs(10))
            .expect("settled");
        closer.join().unwrap();
        assert!(gate.enter().is_none() && gate.is_closed());
    }
}
