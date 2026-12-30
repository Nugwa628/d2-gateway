// SPDX-License-Identifier: AGPL-3.0-or-later

//! Who a lobby connection is, from the sign-in to the game ticket, and the gate that ends its sessions.

use std::{
    fmt,
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use super::VerifiedIdentity;
use crate::native::link_pg::tx::classic::{DeviceHolder, DevicePrincipal};

const DAY: Duration = Duration::from_secs(24 * 3600);

/// What the operator allows 1.14d clients (`--classic-seats`). A gateway without it is off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClassicPolicy {
    /// Invited players may sit in edition 3 games although nobody proved the DLC. Never as class 7.
    pub invited_edition3: bool,
    /// How old the owner's last `0xE6` proof may be for a linked device.
    pub owner_proof_max_age: Duration,
    /// Mod channels a 1.14d seat may get, as `d2_tickets::SEAT_CHANNELS` bits.
    pub channels: u32,
}

impl Default for ClassicPolicy {
    fn default() -> Self {
        Self {
            invited_edition3: true,
            owner_proof_max_age: 30 * DAY,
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

/// A sign-in with a device key.
#[derive(Clone)]
pub(in crate::realm::gateway) struct DeviceSession {
    pub holder: DeviceHolder,
    /// What the client announced, cut down to the policy.
    pub channels: u32,
    pub gate: Arc<SessionGate>,
}

/// A sign-in with a good `0xE6` proof.
#[derive(Clone)]
pub(in crate::realm::gateway) struct OwnerSession {
    pub identity: VerifiedIdentity,
    /// Closed when the account is unbound. Only a gateway with `--classic-seats` has one.
    pub gate: Option<Arc<SessionGate>>,
}

impl From<VerifiedIdentity> for OwnerSession {
    fn from(identity: VerifiedIdentity) -> Self {
        Self {
            identity,
            gate: None,
        }
    }
}

/// Who signed in. Match it without a wildcard, so that a new kind of player is decided everywhere.
#[derive(Clone, Default)]
pub(in crate::realm::gateway) enum Principal {
    /// The realm asks for no identity.
    #[default]
    Unverified,
    /// A D2R client whose `0xE6` proof was good on this connection.
    Owner(OwnerSession),
    /// A 1.14d client whose `0xE6` proof was good on this connection.
    ClassicOwner { owner: OwnerSession, channels: u32 },
    /// A linked device of an owner or a device of an invited player. Always a 1.14d client.
    Device(DeviceSession),
}

impl Principal {
    /// The Battle.net identity proved on this very connection. A device has none, whoever it belongs to.
    #[cfg(test)]
    pub(in crate::realm::gateway) fn verified(&self) -> Option<&VerifiedIdentity> {
        match self {
            Self::Owner(owner) | Self::ClassicOwner { owner, .. } => Some(&owner.identity),
            Self::Unverified | Self::Device(_) => None,
        }
    }

    /// Whether a realm that requires an identity may hand out and redeem tickets for it.
    pub(in crate::realm::gateway) fn proven(&self) -> bool {
        match self {
            Self::Unverified => false,
            Self::Owner(_) | Self::ClassicOwner { .. } | Self::Device(_) => true,
        }
    }

    /// A 1.14d client: no class 7, no node of its own, no dev menu, and only seats with signed limits.
    pub(in crate::realm::gateway) fn classic(&self) -> bool {
        match self {
            Self::Unverified | Self::Owner(_) => false,
            Self::ClassicOwner { .. } | Self::Device(_) => true,
        }
    }

    /// The identity that may enrol a community node.
    pub(in crate::realm::gateway) fn host(&self) -> Option<&VerifiedIdentity> {
        match self {
            Self::Owner(owner) => Some(&owner.identity),
            Self::Unverified | Self::ClassicOwner { .. } | Self::Device(_) => None,
        }
    }

    pub(in crate::realm::gateway) fn gate(&self) -> Option<&Arc<SessionGate>> {
        match self {
            Self::Device(device) => Some(&device.gate),
            Self::Owner(owner) | Self::ClassicOwner { owner, .. } => owner.gate.as_ref(),
            Self::Unverified => None,
        }
    }
}

impl From<Option<VerifiedIdentity>> for Principal {
    fn from(identity: Option<VerifiedIdentity>) -> Self {
        identity.map_or(Self::Unverified, |identity| Self::Owner(identity.into()))
    }
}

/// Names a device by its ref. Never prints a hash, a key or a principal id.
impl fmt::Debug for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unverified => f.write_str("Unverified"),
            Self::Owner(owner) => f.debug_tuple("Owner").field(&owner.identity).finish(),
            Self::ClassicOwner { owner, channels } => f
                .debug_struct("ClassicOwner")
                .field("identity", &owner.identity)
                .field("channels", channels)
                .finish(),
            Self::Device(device) => {
                let kind = match device.holder.principal {
                    DevicePrincipal::Linked { .. } => "linked",
                    DevicePrincipal::Invited { .. } => "invited",
                };
                write!(f, "Device({kind} ")?;
                for byte in device.holder.device_ref {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str(")")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread};

    fn identity() -> VerifiedIdentity {
        VerifiedIdentity {
            user_hash: [0xA5; 32],
            entitlements: 5,
        }
    }

    fn device(principal: DevicePrincipal) -> Principal {
        Principal::Device(DeviceSession {
            holder: DeviceHolder {
                account_key: "guest".into(),
                principal,
                device_key: [0xA5; 32],
                device_ref: [0x1B; 8],
            },
            channels: 1,
            gate: Arc::default(),
        })
    }

    #[test]
    fn only_a_d2r_owner_may_host_and_only_a_proof_on_the_connection_is_an_identity() {
        let classic = Principal::ClassicOwner {
            owner: identity().into(),
            channels: 1,
        };
        let linked = device(DevicePrincipal::Linked {
            user_hash: [0xA5; 32],
            entitlements: 5,
        });
        let invited = device(DevicePrincipal::Invited {
            principal_id: [0xA5; 16],
        });
        // proven, classic, identity of this connection, may host, has a gate
        let facts = |p: &Principal| {
            [
                p.proven(),
                p.classic(),
                p.verified().is_some(),
                p.host().is_some(),
                p.gate().is_some(),
            ]
        };
        assert_eq!(facts(&Principal::Unverified), [false; 5]);
        assert_eq!(
            facts(&Some(identity()).into()),
            [true, false, true, true, false]
        );
        assert_eq!(facts(&classic), [true, true, true, false, false]);
        assert_eq!(facts(&linked), [true, true, false, false, true]);
        assert_eq!(facts(&invited), [true, true, false, false, true]);
        for principal in [classic, linked, invited] {
            let text = format!("{principal:?} {principal:#?}").to_lowercase();
            assert!(!text.contains("a5") && !text.contains("165"), "{text}");
        }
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
