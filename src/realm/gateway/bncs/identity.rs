//! The 0xE6 Battle.net identity proof: a single-use challenge bound to one connection's TLS exporter.

use std::{
    fmt, io,
    time::{Duration, Instant},
};

use bnet_crypt_vm::{Login, PendingLogin, STATUS_BUSY, STATUS_EXPIRED, Vm};
use d2_bnet::{bncs_client as bc, bncs_server::RealmIdentityResult};

use crate::native::LinkHandle;

/// How long the VM accepts a proof for one challenge.
const CHALLENGE_TTL: Duration = Duration::from_secs(60);
/// How long a signed-in password logon may wait for its proof.
pub(super) const IDENTITY_TIMEOUT: Duration = Duration::from_secs(30);

/// A Battle.net identity the VM verified on this gateway connection. `Debug` never prints the hash.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::realm::gateway) struct VerifiedIdentity {
    pub user_hash: [u8; 32],
    pub entitlements: u32,
}

impl fmt::Debug for VerifiedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedIdentity")
            .field("user_hash", &"[redacted]")
            .field("entitlements", &self.entitlements)
            .finish()
    }
}

/// The login VM: one challenge per connection, one authorize per challenge.
pub(in crate::realm::gateway) trait ProofBackend: Send + Sync {
    fn challenge(&self, exporter: [u8; 32], ttl: Duration) -> Option<Box<dyn PendingProof + '_>>;
}

pub(in crate::realm::gateway) trait PendingProof: Send {
    fn nonce(&self) -> [u8; 32];
    /// Single use; `Err` is a `bnet_crypt_vm::STATUS_*` code.
    fn authorize(&mut self, proof: &[u8], token: &[u8], machine_hash: &[u8]) -> Result<Login, u32>;
}

impl ProofBackend for Vm {
    fn challenge(&self, exporter: [u8; 32], ttl: Duration) -> Option<Box<dyn PendingProof + '_>> {
        Vm::challenge(self, exporter, ttl).map(|pending| Box::new(pending) as Box<dyn PendingProof>)
    }
}

impl PendingProof for PendingLogin<'_> {
    fn nonce(&self) -> [u8; 32] {
        PendingLogin::nonce(self)
    }

    fn authorize(&mut self, proof: &[u8], token: &[u8], machine_hash: &[u8]) -> Result<Login, u32> {
        PendingLogin::authorize(self, proof, token, machine_hash)
    }
}

pub(in crate::realm::gateway) struct IdentityVerifier {
    backend: Box<dyn ProofBackend>,
}

impl IdentityVerifier {
    /// The `bnet-crypt-vm` image bundled with the crate, the same one d2-server verifies with.
    #[cfg(not(feature = "rig-proof"))]
    pub(in crate::realm::gateway) fn embedded() -> io::Result<Self> {
        let vm = Vm::embedded()
            .ok_or_else(|| io::Error::other("failed to load bundled bnet-crypt-vm image"))?;
        Ok(Self {
            backend: Box::new(vm),
        })
    }

    /// A test build takes made-up proofs and no real one.
    #[cfg(feature = "rig-proof")]
    pub(in crate::realm::gateway) fn embedded() -> io::Result<Self> {
        Ok(Self {
            backend: Box::new(rig::RigVm),
        })
    }

    #[cfg(test)]
    pub(in crate::realm::gateway) fn with_backend(backend: impl ProofBackend + 'static) -> Self {
        Self {
            backend: Box::new(backend),
        }
    }

    /// A fresh challenge bound to `exporter`, the TLS exporter of the connection that will answer it.
    pub(super) fn challenge(&self, exporter: [u8; 32]) -> io::Result<PendingIdentity<'_>> {
        let inner = self
            .backend
            .challenge(exporter, CHALLENGE_TTL)
            .ok_or_else(|| io::Error::other("identity challenge unavailable"))?;
        Ok(PendingIdentity {
            inner,
            deadline: Instant::now() + CHALLENGE_TTL,
        })
    }
}

/// What a connection needs to demand and check an identity proof.
pub(in crate::realm::gateway) struct IdentityGate<'a> {
    /// The connection's TLS exporter; `None` on TCP, which cannot carry a proof.
    pub exporter: Option<[u8; 32]>,
    pub verifier: &'a IdentityVerifier,
    pub link: &'a LinkHandle,
}

/// An issued, unanswered challenge. Answering consumes it.
pub(super) struct PendingIdentity<'a> {
    inner: Box<dyn PendingProof + 'a>,
    deadline: Instant,
}

impl fmt::Debug for PendingIdentity<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingIdentity").finish_non_exhaustive()
    }
}

impl PendingIdentity<'_> {
    pub(super) fn nonce(&self) -> [u8; 32] {
        self.inner.nonce()
    }

    #[cfg(test)]
    pub(super) fn expire(&mut self) {
        self.deadline = Instant::now();
    }

    /// The verdict on one presentation. An `Err` means the verifier could not decide and the connection must close.
    pub(super) fn verify(
        mut self,
        presented: &bc::RealmIdentityProof,
    ) -> io::Result<Result<VerifiedIdentity, RealmIdentityResult>> {
        if Instant::now() >= self.deadline {
            return Ok(Err(RealmIdentityResult::Expired));
        }
        Ok(
            match self
                .inner
                .authorize(&presented.proof, &presented.token, &presented.machine_hash)
            {
                Ok(login) => Ok(VerifiedIdentity {
                    user_hash: login.user_hash,
                    entitlements: login.entitlements,
                }),
                Err(STATUS_EXPIRED) => Err(RealmIdentityResult::Expired),
                Err(STATUS_BUSY) => return Err(io::Error::other("identity verifier busy")),
                Err(_) => Err(RealmIdentityResult::BadProof),
            },
        )
    }
}

/// TEST ONLY: made-up owner proofs (`d2_tickets::rig`) in the place of the VM.
#[cfg(feature = "rig-proof")]
mod rig {
    use super::*;
    use bnet_crypt_vm::{STATUS_INVALID, STATUS_INVALID_SIGNATURE};

    pub(super) struct RigVm;

    struct RigPending {
        nonce: [u8; 32],
        exporter: [u8; 32],
        consumed: bool,
    }

    impl ProofBackend for RigVm {
        /// `PendingIdentity` keeps the time limit.
        fn challenge(
            &self,
            exporter: [u8; 32],
            _ttl: Duration,
        ) -> Option<Box<dyn PendingProof + '_>> {
            let mut nonce = [0; 32];
            getrandom::fill(&mut nonce).ok()?;
            Some(Box::new(RigPending {
                nonce,
                exporter,
                consumed: false,
            }))
        }
    }

    impl PendingProof for RigPending {
        fn nonce(&self) -> [u8; 32] {
            self.nonce
        }

        fn authorize(
            &mut self,
            proof: &[u8],
            token: &[u8],
            machine_hash: &[u8],
        ) -> Result<Login, u32> {
            if std::mem::replace(&mut self.consumed, true) {
                return Err(STATUS_INVALID);
            }
            d2_tickets::rig::verify(&self.nonce, &self.exporter, proof, token, machine_hash)
                .map(|login| Login {
                    user_hash: login.user_hash,
                    entitlements: login.entitlements,
                })
                .ok_or(STATUS_INVALID_SIGNATURE)
        }
    }
}

#[cfg(test)]
pub(in crate::realm::gateway) mod fake {
    //! A stand-in VM with the real one's guarantees: single use, bound to exporter, nonce and time.

    use super::*;
    use crate::native::{
        Namespace,
        link_pg::{
            MemBackend,
            clock::ManualClock,
            hub::{Hub, Settings},
            journal::MemMirror,
            mem::MemState,
            model::Ts,
            tx::Policy,
        },
    };
    use bnet_crypt_vm::{STATUS_INVALID, STATUS_INVALID_SIGNATURE};

    pub(in crate::realm::gateway) struct FakeVm;

    /// An in-memory `d2link` that lives as long as the returned directory.
    pub(in crate::realm::gateway) fn memory_link() -> (LinkHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut backend = MemBackend {
            state: MemState::new(Namespace::Native34, [9; 16]),
        };
        let hub = Hub::start(
            &mut backend,
            Settings {
                dir: dir.path().to_owned(),
                mirror: Box::new(MemMirror::default()),
                clock: Box::new(ManualClock::new(Ts(1_700_000_000_000_000))),
                policy: Policy::REMOTE,
                restore_generation: None,
                bans: Default::default(),
            },
        )
        .unwrap();
        (LinkHandle::in_memory(hub, backend), dir)
    }

    struct FakePending {
        nonce: [u8; 32],
        exporter: [u8; 32],
        deadline: Instant,
        consumed: bool,
    }

    impl ProofBackend for FakeVm {
        fn challenge(
            &self,
            exporter: [u8; 32],
            ttl: Duration,
        ) -> Option<Box<dyn PendingProof + '_>> {
            let mut nonce = [0; 32];
            getrandom::fill(&mut nonce).ok()?;
            Some(Box::new(FakePending {
                nonce,
                exporter,
                deadline: Instant::now().checked_add(ttl)?,
                consumed: false,
            }))
        }
    }

    impl PendingProof for FakePending {
        fn nonce(&self) -> [u8; 32] {
            self.nonce
        }

        fn authorize(
            &mut self,
            proof: &[u8],
            token: &[u8],
            machine_hash: &[u8],
        ) -> Result<Login, u32> {
            if std::mem::replace(&mut self.consumed, true) || Instant::now() >= self.deadline {
                return Err(STATUS_INVALID);
            }
            let bound = [self.nonce, self.exporter].concat();
            if proof != bound || machine_hash.len() != 20 {
                return Err(STATUS_INVALID_SIGNATURE);
            }
            let (hash, entitlements) = token.split_at_checked(32).ok_or(STATUS_INVALID)?;
            Ok(Login {
                user_hash: hash.try_into().map_err(|_| STATUS_INVALID)?,
                entitlements: u32::from_le_bytes(
                    entitlements.try_into().map_err(|_| STATUS_INVALID)?,
                ),
            })
        }
    }

    /// What an honest client sends for `nonce` on the connection whose exporter is `exporter`.
    pub(in crate::realm::gateway) fn present(
        nonce: &[u8],
        exporter: [u8; 32],
        user_hash: [u8; 32],
        entitlements: u32,
    ) -> bc::RealmIdentityProof {
        bc::RealmIdentityProof {
            token: [&user_hash[..], &entitlements.to_le_bytes()].concat(),
            machine_hash: [7; 20],
            proof: [nonce, &exporter].concat(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bnet_crypt_vm::{MACHINE_HASH_SIZE, PROOF_SIZE};

    const USER: [u8; 32] = [0xA5; 32];

    fn real() -> IdentityVerifier {
        IdentityVerifier::embedded().expect("the bundled image loads")
    }

    #[test]
    fn debug_output_never_carries_the_hash_a_token_or_a_proof() {
        let identity = VerifiedIdentity {
            user_hash: USER,
            entitlements: 4,
        };
        let text = format!("{identity:?} {identity:#?}");
        assert!(text.contains("[redacted]") && text.contains("entitlements: 4"));
        assert!(!text.contains("165") && !text.to_lowercase().contains("a5"));

        let verifier = IdentityVerifier::with_backend(fake::FakeVm);
        let pending = verifier.challenge([9; 32]).unwrap();
        let nonce_hex: String = pending.nonce().iter().map(|b| format!("{b:02x}")).collect();
        let text = format!("{pending:?} {pending:#?}");
        assert!(!text.contains(&nonce_hex) && !text.contains("exporter"));

        let presented = fake::present(&pending.nonce(), [9; 32], USER, 4);
        let text = format!("{presented:?}");
        assert!(!text.to_lowercase().contains("a5") && !text.contains("165"));
    }

    #[test]
    fn a_proof_is_bound_to_the_exporter_the_nonce_and_a_single_attempt() {
        let verifier = IdentityVerifier::with_backend(fake::FakeVm);
        let exporter = [1; 32];
        let challenge = verifier.challenge(exporter).unwrap();
        let good = fake::present(&challenge.nonce(), exporter, USER, 5);
        assert_eq!(
            challenge.verify(&good).unwrap(),
            Ok(VerifiedIdentity {
                user_hash: USER,
                entitlements: 5
            })
        );

        // The same presentation on another connection: new exporter, new nonce.
        let other = verifier.challenge([2; 32]).unwrap();
        assert_eq!(
            other.verify(&good).unwrap(),
            Err(RealmIdentityResult::BadProof)
        );

        // A proof made for the right nonce but another connection's exporter.
        let challenge = verifier.challenge(exporter).unwrap();
        let wrong = fake::present(&challenge.nonce(), [3; 32], USER, 5);
        assert_eq!(
            challenge.verify(&wrong).unwrap(),
            Err(RealmIdentityResult::BadProof)
        );

        // An expired challenge is refused before the VM sees the proof.
        let mut challenge = verifier.challenge(exporter).unwrap();
        let late = fake::present(&challenge.nonce(), exporter, USER, 5);
        challenge.expire();
        assert_eq!(
            challenge.verify(&late).unwrap(),
            Err(RealmIdentityResult::Expired)
        );
    }

    #[cfg(feature = "rig-proof")]
    #[test]
    fn a_test_build_takes_a_made_up_owner_once_per_connection() {
        let verifier = real();
        let made = |nonce: [u8; 32], exporter: [u8; 32]| {
            let made = d2_tickets::rig::present("rig-one", 5, &nonce, &exporter).unwrap();
            bc::RealmIdentityProof {
                token: made.token,
                machine_hash: made.machine_hash,
                proof: made.proof,
            }
        };
        let first = verifier.challenge([1; 32]).unwrap();
        let good = made(first.nonce(), [1; 32]);
        let login = first.verify(&good).unwrap().unwrap();
        assert_eq!(login.user_hash, d2_tickets::rig::user_hash("rig-one"));
        assert_eq!(login.entitlements, 5);
        let again = verifier.challenge([1; 32]).unwrap();
        assert_eq!(
            again.verify(&good).unwrap(),
            Err(RealmIdentityResult::BadProof)
        );
        let relayed = verifier.challenge([2; 32]).unwrap();
        let elsewhere = made(relayed.nonce(), [1; 32]);
        assert_eq!(
            relayed.verify(&elsewhere).unwrap(),
            Err(RealmIdentityResult::BadProof)
        );
    }

    /// Without the feature a made-up owner is nobody.
    #[cfg(not(feature = "rig-proof"))]
    #[test]
    fn a_normal_build_refuses_the_made_up_owners_of_the_test_realm() {
        let mut token = b"RIGP\x01".to_vec();
        token.extend_from_slice(&5u32.to_le_bytes());
        token.extend_from_slice(b"\x07rig-one");
        let verifier = real();
        let challenge = verifier.challenge([1; 32]).unwrap();
        // What `d2_tickets::rig::present` would make for this challenge.
        let made = crate::native::sha256::Sha256::new()
            .chain(b"d2-rig-proof/v1\0")
            .chain(&challenge.nonce())
            .chain(&[1; 32])
            .chain(&crate::native::sha256::sha256(&token))
            .chain(&[0x52; 20])
            .finalize();
        let mut proof = vec![0; PROOF_SIZE];
        proof[..32].copy_from_slice(&made);
        let presented = bc::RealmIdentityProof {
            token,
            machine_hash: [0x52; 20],
            proof,
        };
        assert_eq!(
            challenge.verify(&presented).unwrap(),
            Err(RealmIdentityResult::BadProof)
        );
    }

    #[test]
    fn the_bundled_vm_issues_fresh_nonces_and_refuses_a_forged_proof() {
        let verifier = real();
        let (a, b) = (
            verifier.challenge([4; 32]).unwrap(),
            verifier.challenge([4; 32]).unwrap(),
        );
        assert_ne!(a.nonce(), b.nonce());
        let forged = bc::RealmIdentityProof {
            token: vec![1; 64],
            machine_hash: [0; MACHINE_HASH_SIZE],
            proof: vec![0; PROOF_SIZE],
        };
        assert_eq!(
            a.verify(&forged).unwrap(),
            Err(RealmIdentityResult::BadProof)
        );
        // A short proof is refused by length, not by crashing the VM.
        let short = bc::RealmIdentityProof {
            proof: vec![0; 3],
            ..forged
        };
        assert_eq!(
            b.verify(&short).unwrap(),
            Err(RealmIdentityResult::BadProof)
        );
    }
}
