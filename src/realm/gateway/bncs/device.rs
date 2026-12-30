// SPDX-License-Identifier: AGPL-3.0-or-later

//! `0xE8`: 1.14d clients that announce themselves, sign in with a device key and are linked, listed and revoked by an owner.

use std::{
    collections::HashMap,
    io,
    net::SocketAddrV4,
    sync::{Arc, Mutex, MutexGuard, OnceLock, Weak},
    time::{Duration, Instant},
};

use d2_bnet::{
    bncs_client::BncsClient as Client,
    bncs_server::{self as bs, BncsServer as Server},
    device_auth::{
        DeviceEntry, DeviceRefusal, DeviceReply, DeviceRequest, FORM_SEAT_TICKETS_V2, LinkCode,
        MAX_DEVICES, MAX_LINK_CODE_SECS, SignedInAs, TypedCode,
    },
};
use d2_tickets::{ProofBinding, verify_device_login};

use super::{
    ClassicPolicy, DeviceSession, OwnerSession, Phase, Principal, Session, SessionGate, Step,
    Tickets, Tokens, VerifiedIdentity, enroll, invalid_request, realm_logon, tickets::Claimed,
};
use crate::{
    native::{
        LinkHandle,
        link_pg::{
            TxError, TxResult,
            model::Lease,
            tx::classic::{
                ClassicRefusal, DeviceHolder, DevicePrincipal, RedeemReq, SeatsEnded,
                invite_code_hash,
            },
        },
    },
    realm::gateway::{games, lock_games},
};

type EndSeats = dyn Fn(&[Lease]) + Send + Sync;

const LINK_CODE_TTL: Duration = Duration::from_secs(MAX_LINK_CODE_SECS as u64);

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("gateway randomness unavailable"))?;
    Ok(bytes)
}

/// How a device is named in logs and commands. Its key, codes and nonces never are.
pub(crate) fn ref_text(device: &[u8; 8]) -> String {
    device.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What a gateway with `--classic-seats` shares between its connections.
pub(crate) struct ClassicRealm {
    pub policy: ClassicPolicy,
    codes: LinkCodes,
    /// Asks the nodes to let the players of these leases go.
    end_seats: OnceLock<Box<EndSeats>>,
    sessions: Mutex<Gates>,
}

type Gates = HashMap<SignIn, Vec<Weak<SessionGate>>>;

/// Whose sessions a gate ends.
#[derive(PartialEq, Eq, Hash)]
enum SignIn {
    Device([u8; 32]),
    /// Who proved the identity that the account is bound to.
    Owner(String),
}

impl ClassicRealm {
    pub(crate) fn new(policy: ClassicPolicy) -> Self {
        Self {
            policy,
            codes: LinkCodes::default(),
            end_seats: OnceLock::new(),
            sessions: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Gates> {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A gate that `end_sessions` finds. Made before the store is asked about the sign-in: a revocation that this
    /// question does not see yet comes later than the gate and closes it.
    fn open_gate(&self, sign_in: SignIn) -> Arc<SessionGate> {
        let gate = Arc::<SessionGate>::default();
        let mut sessions = self.lock();
        sessions.retain(|_, gates| {
            gates.retain(|gate| gate.strong_count() != 0);
            !gates.is_empty()
        });
        sessions
            .entry(sign_in)
            .or_default()
            .push(Arc::downgrade(&gate));
        gate
    }

    /// What follows a stored revocation or unbinding: no session of it goes on, and the nodes let go of the seats.
    /// Never call it with the locks of games or tickets held.
    pub(crate) fn enforce(&self, ended: &SeatsEnded) {
        let devices = ended.devices.iter().copied().map(SignIn::Device);
        let owner = ended.unbound.iter().cloned().map(SignIn::Owner);
        self.end_sessions(devices.chain(owner));
        // After the owner's last LinkStart is through.
        if let Some(account) = &ended.unbound {
            self.codes.forget(account);
        }
        if let Some(end_seats) = self.end_seats.get() {
            end_seats(&ended.leases);
        }
    }

    /// How `enforce` reaches the nodes; the first caller, the hub, stays.
    pub(crate) fn on_ended_seats(&self, end_seats: Box<EndSeats>) {
        let _ = self.end_seats.set(end_seats);
    }

    /// End every session of these sign-ins, after their end is stored. When this returns, no change of theirs is under
    /// way and none can start.
    fn end_sessions(&self, sign_ins: impl Iterator<Item = SignIn>) {
        let gates: Vec<_> = {
            let sessions = self.lock();
            sign_ins
                .filter_map(|sign_in| sessions.get(&sign_in))
                .flatten()
                .filter_map(Weak::upgrade)
                .collect()
        };
        for gate in &gates {
            gate.close();
        }
        for gate in &gates {
            gate.settle();
        }
    }
}

/// The live link codes: one per account, only in memory.
#[derive(Default)]
pub(super) struct LinkCodes(Mutex<HashMap<String, LiveCode>>);

struct LiveCode {
    code: LinkCode,
    owner: [u8; 32],
    expires: Instant,
    /// A claim is being decided.
    taken: bool,
}

impl LinkCodes {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, LiveCode>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Put the `code` of `owner` in the place of the account's earlier one; `false` when another account shows the same.
    pub(super) fn show(
        &self,
        account: &str,
        owner: [u8; 32],
        code: LinkCode,
        now: Instant,
    ) -> bool {
        let mut codes = self.lock();
        codes.retain(|_, live| now < live.expires);
        if codes.values().any(|live| live.code == code) {
            return false;
        }
        codes.insert(
            account.to_owned(),
            LiveCode {
                code,
                owner,
                expires: now + LINK_CODE_TTL,
                taken: false,
            },
        );
        true
    }

    /// The account that shows `code`, and its owner. Of two claims at once only one gets it.
    pub(super) fn take(&self, code: &LinkCode, now: Instant) -> Option<(String, [u8; 32])> {
        let mut codes = self.lock();
        let (account, live) = codes
            .iter_mut()
            .find(|(_, live)| live.code == *code && !live.taken && now < live.expires)?;
        live.taken = true;
        Some((account.clone(), live.owner))
    }

    /// The claim is decided. A refused one leaves the code usable, unless the account has another by now or none.
    pub(super) fn decide(&self, account: &str, code: &LinkCode, used: bool) {
        let mut codes = self.lock();
        match codes.get_mut(account) {
            Some(live) if live.code == *code && used => {
                codes.remove(account);
            }
            Some(live) if live.code == *code => live.taken = false,
            _ => {}
        }
    }

    pub(super) fn forget(&self, account: &str) {
        self.lock().remove(account);
    }
}

/// An announced connection is a 1.14d connection until it closes, whatever it signs in as.
pub(super) struct Announced {
    pub(super) channels: u32,
    /// Used up by the next signed request.
    nonce: [u8; 32],
}

impl From<ClassicRefusal> for DeviceRefusal {
    fn from(refusal: ClassicRefusal) -> Self {
        match refusal {
            ClassicRefusal::BadCode => Self::BadCode,
            ClassicRefusal::UnknownDevice => Self::UnknownDevice,
            ClassicRefusal::AccountNameTaken => Self::AccountNameTaken,
            ClassicRefusal::InvalidName => Self::InvalidName,
            ClassicRefusal::Banned => Self::Banned,
            ClassicRefusal::OwnerProofStale => Self::OwnerProofStale,
            ClassicRefusal::NotAllowed => Self::NotAllowed,
            ClassicRefusal::TooManyDevices => Self::TooManyDevices,
            ClassicRefusal::Unavailable => Self::Unavailable,
        }
    }
}

/// The store's own failure is no verdict about the player.
fn verdict<T>(result: TxResult<Result<T, ClassicRefusal>>) -> Result<T, DeviceRefusal> {
    match result {
        Ok(decided) => decided.map_err(Into::into),
        Err(_) => Err(DeviceRefusal::Unavailable),
    }
}

fn closing(reason: DeviceRefusal) -> Step {
    Step {
        replies: vec![
            DeviceReply::Refused {
                reason,
                next_nonce: None,
            }
            .into(),
        ],
        close: true,
    }
}

/// Nothing of the owner's requests is signed; the nonce only says that the connection stays.
fn staying(reason: DeviceRefusal) -> io::Result<Server> {
    Ok(DeviceReply::Refused {
        reason,
        next_nonce: Some(random()?),
    }
    .into())
}

/// What a password login may do with an account that something holds.
pub(super) enum Admission {
    In(Arc<str>),
    /// Only devices hold it. The owner may go on to prove the identity, without the claim.
    HeldByDevice(Arc<str>),
    InUse,
}

/// The account's live leases; `true` for one that a device got. After a restart only the store knows them.
fn live_leases(link: &LinkHandle, account: &str) -> io::Result<Vec<bool>> {
    let accounts = [account.to_owned()];
    link.with(|link| {
        let now = link.hub.auth_now().map_err(TxError::Store)?;
        let leases = link.read(|s| s.live_leases_for(&accounts, &[]))?;
        Ok(leases
            .iter()
            .filter(|lease| lease.live(now))
            .map(|lease| lease.device_key.is_some())
            .collect())
    })
    .map_err(|_| io::Error::other("link store unavailable"))
}

/// Today's admission, except that an account that only devices hold stays manageable for its owner.
pub(super) fn admit_owner(
    tickets: &Tickets,
    games: &Mutex<games::Games>,
    link: &LinkHandle,
    account: String,
) -> io::Result<Admission> {
    let lease = match tickets.claim(account.clone(), None, false)? {
        Claimed::Yes { lease, ended } => {
            if let Some(ended) = ended {
                ended.settle();
            }
            lease
        }
        Claimed::ByDevice => return Ok(Admission::HeldByDevice(account.into())),
        Claimed::No => return Ok(Admission::InUse),
    };
    // The claim keeps new plans away, so whatever got a seat before this question is in the store by the next one.
    let busy = lock_games(games)?.account_busy(&lease)?;
    let seats = live_leases(link, &account)?;
    if seats.contains(&true) {
        return Ok(Admission::HeldByDevice(account.into()));
    }
    Ok(if busy {
        Admission::InUse
    } else {
        Admission::In(lease)
    })
}

/// The outcome of the owner's attempt to end the sessions of their devices.
pub(super) enum Takeover {
    Done(Arc<str>),
    /// A game or a plan for one holds the account.
    InGame,
    /// Another owner session was faster.
    InUse,
}

/// One step under the locks of games and tickets: either no hero of the account is in a game and the devices' sessions
/// end, or nothing changes.
pub(super) fn take_over(
    tickets: &Tickets,
    games: &Mutex<games::Games>,
    link: &LinkHandle,
    account: &str,
) -> io::Result<Takeover> {
    // A lease that this process did not make itself, from before a restart. A newer one is in `games`.
    if !live_leases(link, account)?.is_empty() {
        return Ok(Takeover::InGame);
    }
    let claimed = {
        let mut games = lock_games(games)?;
        if games.account_busy(account)? {
            return Ok(Takeover::InGame);
        }
        tickets.claim(account.to_owned(), None, true)?
    };
    Ok(match claimed {
        Claimed::Yes { lease, ended } => {
            if let Some(ended) = ended {
                ended.settle();
            }
            Takeover::Done(lease)
        }
        Claimed::ByDevice | Claimed::No => Takeover::InUse,
    })
}

impl<'a> Session<'a> {
    pub(in crate::realm::gateway) fn with_classic(self, classic: &'a ClassicRealm) -> Self {
        Self {
            classic: Some(classic),
            ..self
        }
    }

    /// Whether the sign-in of this connection was ended from outside.
    pub(in crate::realm::gateway) fn ended(&self) -> bool {
        let gate = match &self.phase {
            Phase::SignedIn { principal, .. } => principal.gate(),
            Phase::Managing { owner, .. } => owner.gate.as_ref(),
            Phase::Connected
            | Phase::Challenge { .. }
            | Phase::Checked(_)
            | Phase::AwaitingIdentity { .. }
            | Phase::Closed => None,
        };
        gate.is_some_and(|gate| gate.is_closed())
    }

    pub(super) fn owner_session(&self, account: &str, identity: VerifiedIdentity) -> OwnerSession {
        OwnerSession {
            identity,
            gate: self
                .classic
                .map(|classic| classic.open_gate(SignIn::Owner(account.to_owned()))),
        }
    }

    /// Who a proof on this connection makes the player: an announced one is a 1.14d client for good.
    pub(super) fn owner(&self, owner: OwnerSession) -> Principal {
        match &self.announced {
            Some(announced) => Principal::ClassicOwner {
                owner,
                channels: announced.channels,
            },
            None => Principal::Owner(owner),
        }
    }

    /// After a good proof and its binding. `fresh` says that the account had no binding before.
    pub(super) fn note_owner_proof(&self, account: &str, identity: &VerifiedIdentity, fresh: bool) {
        let (Some(classic), Some(gate)) = (self.classic, &self.identity) else {
            return;
        };
        if fresh {
            // A code from the time of another binding must not link anybody to this one.
            classic.codes.forget(account);
        }
        // Without the record the owner still plays; only the linked devices would wait for the next proof.
        if !matches!(
            gate.link.with(|link| link.record_owner_proof(
                account,
                identity.user_hash,
                identity.entitlements
            )),
            Ok(true)
        ) {
            eprintln!(
                "classic seats: an owner's proof was not recorded, linked devices may be refused"
            );
        }
    }

    pub(super) fn device_request(
        &mut self,
        classic: &ClassicRealm,
        request: DeviceRequest,
        tickets: &Tickets,
        games: &Mutex<games::Games>,
    ) -> io::Result<Step> {
        match request {
            DeviceRequest::Announce {
                forms,
                mod_channels,
            } => self.announce(classic, forms, mod_channels),
            DeviceRequest::Redeem { .. }
            | DeviceRequest::Login { .. }
            | DeviceRequest::LinkClaim { .. } => self.signed(classic, request, tickets, games),
            DeviceRequest::LinkStart
            | DeviceRequest::ListDevices
            | DeviceRequest::RevokeDevice { .. } => self.manage(classic, request),
        }
    }

    fn announce(
        &mut self,
        classic: &ClassicRealm,
        forms: u32,
        mod_channels: u32,
    ) -> io::Result<Step> {
        if !matches!(self.phase, Phase::Checked(_)) || self.announced.is_some() || self.login_tried
        {
            return Err(invalid_request());
        }
        let forms = forms & FORM_SEAT_TICKETS_V2;
        // A signature needs the TLS exporter of a QUIC connection.
        let bound = self.origin.is_some()
            && self
                .identity
                .as_ref()
                .is_some_and(|gate| gate.exporter.is_some());
        if forms == 0 || !bound {
            self.phase = Phase::Closed;
            return Ok(closing(DeviceRefusal::Disabled));
        }
        let nonce = random()?;
        self.announced = Some(Announced {
            channels: classic.policy.channels & mod_channels,
            nonce,
        });
        Ok(Step::replies(vec![
            DeviceReply::Announced { forms, nonce }.into(),
        ]))
    }

    fn signed(
        &mut self,
        classic: &ClassicRealm,
        request: DeviceRequest,
        tickets: &Tickets,
        games: &Mutex<games::Games>,
    ) -> io::Result<Step> {
        let &Phase::Checked(tokens) = &self.phase else {
            return Err(invalid_request());
        };
        let (Some(origin), Some(exporter), Some(announced)) = (
            &self.origin,
            self.identity.as_ref().and_then(|gate| gate.exporter),
            &mut self.announced,
        ) else {
            return Err(invalid_request());
        };
        // Whatever comes of this request, its nonce is spent.
        let next_nonce = random()?;
        let nonce = std::mem::replace(&mut announced.nonce, next_nonce);
        if !origin.limits.device_try(origin) {
            self.phase = Phase::Closed;
            return Ok(closing(DeviceRefusal::RateLimited));
        }
        let (Some((key, signature)), Ok(Some(part))) = (request.proof(), request.signed_part())
        else {
            return Err(invalid_request());
        };
        let refused = |reason| {
            eprintln!("classic seats: a device request was refused: {reason:?}");
            Step::replies(vec![
                DeviceReply::Refused {
                    reason,
                    next_nonce: Some(next_nonce),
                }
                .into(),
            ])
        };
        if verify_device_login(key, signature, &ProofBinding { exporter, nonce }, &part).is_err() {
            return Ok(refused(DeviceRefusal::BadProof));
        }
        if !origin.limits.device_key(key) {
            self.phase = Phase::Closed;
            return Ok(closing(DeviceRefusal::RateLimited));
        }
        let gate = classic.open_gate(SignIn::Device(*key));
        let redeemed = matches!(request, DeviceRequest::Redeem { .. });
        let holder = match self.decide(classic, request)? {
            Ok(holder) => holder,
            Err(reason) => return Ok(refused(reason)),
        };
        let device = ref_text(&holder.device_ref);
        match self.enter(holder, gate, tokens, redeemed, tickets, games)? {
            Ok(signed_in) => {
                eprintln!("classic seats: device {device} signed in");
                Ok(Step::replies(vec![signed_in.into()]))
            }
            Err(reason) => Ok(refused(reason)),
        }
    }

    /// The store's verdict on a request whose signature was good.
    fn decide(
        &self,
        classic: &ClassicRealm,
        request: DeviceRequest,
    ) -> io::Result<Result<DeviceHolder, DeviceRefusal>> {
        let link = self.identity.as_ref().ok_or_else(invalid_request)?.link;
        let max_age = classic.policy.owner_proof_max_age;
        Ok(match request {
            DeviceRequest::Redeem {
                code,
                account,
                device_key,
                label,
                ..
            } => {
                let request = RedeemReq {
                    code_hash: invite_code_hash(&code.0),
                    account,
                    device_key,
                    label,
                    principal_id: random()?,
                };
                verdict(link.with(|link| link.redeem(&request))).map(|redeemed| {
                    eprintln!(
                        "classic seats: an invite was redeemed for device {}",
                        ref_text(&redeemed.holder.device_ref)
                    );
                    // The key that this one replaces.
                    classic.enforce(&redeemed.replaced);
                    redeemed.holder
                })
            }
            DeviceRequest::Login { device_key, .. } => {
                verdict(link.with(|link| link.device_sign_in(&device_key, max_age)))
            }
            DeviceRequest::LinkClaim {
                code,
                device_key,
                label,
                ..
            } => {
                let Some((account, owner)) = classic.codes.take(&code, Instant::now()) else {
                    return Ok(Err(DeviceRefusal::BadCode));
                };
                let linked = link
                    .with(|link| link.device_link(&account, &owner, device_key, &label, max_age));
                // A store failure may have come after the commit, so only a clear refusal gives the code back.
                classic
                    .codes
                    .decide(&account, &code, !matches!(linked, Ok(Err(_))));
                let linked = verdict(linked);
                if let Ok(holder) = &linked {
                    eprintln!(
                        "classic seats: device {} was linked to its owner's account",
                        ref_text(&holder.device_ref)
                    );
                }
                linked
            }
            DeviceRequest::Announce { .. }
            | DeviceRequest::LinkStart
            | DeviceRequest::ListDevices
            | DeviceRequest::RevokeDevice { .. } => return Err(invalid_request()),
        })
    }

    fn enter(
        &mut self,
        holder: DeviceHolder,
        gate: Arc<SessionGate>,
        tokens: Tokens,
        redeemed: bool,
        tickets: &Tickets,
        games: &Mutex<games::Games>,
    ) -> io::Result<Result<DeviceReply, DeviceRefusal>> {
        let link = self.identity.as_ref().ok_or_else(invalid_request)?.link;
        let lease = match tickets.claim(holder.account_key.clone(), Some(gate.clone()), false)? {
            Claimed::Yes { lease, ended } => {
                if let Some(ended) = ended {
                    ended.settle();
                }
                lease
            }
            // The answer to a Redeem would be wrong: nobody else can hold the account. Its claim is being given back.
            Claimed::ByDevice | Claimed::No if redeemed => {
                return Ok(Err(DeviceRefusal::Unavailable));
            }
            Claimed::ByDevice | Claimed::No => return Ok(Err(DeviceRefusal::AccountInUse)),
        };
        // After a Redeem a seat of the replaced key may still be ending: the realm logon waits for that.
        if !redeemed
            && (lock_games(games)?.account_busy(&lease)?
                || !live_leases(link, &holder.account_key)?.is_empty())
        {
            return Ok(Err(DeviceRefusal::AccountInUse));
        }
        // A revocation since the store's verdict wins; a later one waits until this session is there to be closed.
        let sign_in = gate.clone();
        let Some(_change) = sign_in.enter() else {
            return Ok(Err(DeviceRefusal::UnknownDevice));
        };
        let channels = self.announced.as_ref().map_or(0, |a| a.channels);
        let reply = DeviceReply::SignedIn {
            principal: match holder.principal {
                DevicePrincipal::Linked { .. } => SignedInAs::Owner,
                DevicePrincipal::Invited { .. } => SignedInAs::InvitedClassic,
            },
            account: holder.account_key.clone(),
        };
        self.open(
            tokens,
            lease,
            Principal::Device(DeviceSession {
                holder,
                channels,
                gate,
            }),
        );
        Ok(Ok(reply))
    }

    /// LinkStart, ListDevices and RevokeDevice: only for who proved the Battle.net identity on this connection.
    fn manage(&mut self, classic: &ClassicRealm, request: DeviceRequest) -> io::Result<Step> {
        let (account, owner, managing) = match &self.phase {
            Phase::SignedIn {
                account, principal, ..
            } => match principal {
                Principal::Owner(owner) | Principal::ClassicOwner { owner, .. } => {
                    (account, owner, false)
                }
                Principal::Unverified | Principal::Device(_) => {
                    return Ok(Step::replies(vec![staying(DeviceRefusal::NotAllowed)?]));
                }
            },
            Phase::Managing { account, owner, .. } => (account, owner, true),
            Phase::Connected
            | Phase::Challenge { .. }
            | Phase::Checked(_)
            | Phase::AwaitingIdentity { .. }
            | Phase::Closed => return Err(invalid_request()),
        };
        let link = self.identity.as_ref().ok_or_else(invalid_request)?.link;
        // An unbinding waits for this request, and none starts after it.
        let gate = owner.gate.as_ref().ok_or_else(invalid_request)?;
        let change = gate.enter().ok_or_else(invalid_request)?;
        let user_hash = owner.identity.user_hash;
        let answer = match request {
            DeviceRequest::LinkStart => {
                match verdict(link.with(|link| link.owner_check(account, &user_hash))) {
                    Ok(()) if managing => Err(DeviceRefusal::AccountInUse),
                    Ok(()) => loop {
                        let code = TypedCode(random()?);
                        if classic.codes.show(account, user_hash, code, Instant::now()) {
                            break Ok(DeviceReply::LinkCode {
                                code,
                                seconds_left: MAX_LINK_CODE_SECS,
                            });
                        }
                    },
                    Err(reason) => Err(reason),
                }
            }
            DeviceRequest::ListDevices => {
                verdict(link.with(|link| link.owner_devices(account, &user_hash))).map(|devices| {
                    DeviceReply::Devices {
                        devices: devices
                            .into_iter()
                            .take(MAX_DEVICES)
                            .map(|device| DeviceEntry {
                                device: device.device_ref,
                                linked_at: unix_seconds(device.linked_at.0),
                                last_used: unix_seconds(device.last_used_at.0),
                                label: device.label,
                            })
                            .collect(),
                    }
                })
            }
            DeviceRequest::RevokeDevice { device } => {
                verdict(link.with(|link| link.owner_device_revoke(account, &user_hash, &device)))
                    .map(|ended| {
                        // Stored. From here on nothing of the device may start, and what runs has to end first.
                        classic.enforce(&ended);
                        eprintln!("classic seats: device {} was revoked", ref_text(&device));
                        DeviceReply::DeviceRevoked { device }
                    })
            }
            _ => return Err(invalid_request()),
        };
        drop(change);
        Ok(match answer {
            Ok(reply) => Step::replies(vec![reply.into()]),
            // The account is no longer theirs.
            Err(DeviceRefusal::NotAllowed) => {
                self.phase = Phase::Closed;
                closing(DeviceRefusal::NotAllowed)
            }
            Err(reason) => Step::replies(vec![staying(reason)?]),
        })
    }

    /// The owner of an account whose device is in a game. No claim, no chat seat and no realm session.
    pub(super) fn managing(
        &mut self,
        message: Client,
        tickets: &Tickets,
        games: &Mutex<games::Games>,
        realm: &str,
        mcp: SocketAddrV4,
    ) -> io::Result<Step> {
        let Phase::Managing {
            tokens,
            account,
            owner,
        } = &self.phase
        else {
            return Err(invalid_request());
        };
        let reply: Server = match message {
            Client::KeepAlive(_) => return Ok(Step::replies(Vec::new())),
            Client::Ping(ping) => bs::Ping {
                cookie: ping.cookie,
            }
            .into(),
            // What a client asks on its way to the realm logon. It says nothing about the account.
            Client::NewsInfo(_) => super::news(realm).into(),
            Client::QueryRealms2(_) => super::realms(realm).into(),
            Client::DeviceAuth(request) => {
                let classic = self.classic.ok_or_else(invalid_request)?;
                return self.device_request(classic, request, tickets, games);
            }
            Client::EnrollCommunityNode(_) => enroll::identity_required().into(),
            Client::LogonRealmEx(request) => {
                if let Some(refusal) = realm_logon(&request, tokens, realm) {
                    return Ok(Step::replies(vec![refusal]));
                }
                let (tokens, account, owner) = (*tokens, account.clone(), owner.clone());
                let link = self.identity.as_ref().ok_or_else(invalid_request)?.link;
                let sign_in = owner.gate.clone().ok_or_else(invalid_request)?;
                let _change = sign_in.enter().ok_or_else(invalid_request)?;
                let user_hash = owner.identity.user_hash;
                if let Err(reason) =
                    verdict(link.with(|link| link.owner_check(&account, &user_hash)))
                {
                    let close = reason == DeviceRefusal::NotAllowed;
                    if close {
                        self.phase = Phase::Closed;
                    }
                    return Ok(Step {
                        replies: vec![super::refused(
                            request.client_token,
                            bs::realm_logon::UNAVAILABLE,
                        )],
                        close,
                    });
                }
                let Takeover::Done(lease) = take_over(tickets, games, link, &account)? else {
                    return Ok(Step::replies(vec![super::refused(
                        request.client_token,
                        bs::realm_logon::UNAVAILABLE,
                    )]));
                };
                let principal = self.owner(owner);
                self.open(tokens, lease, principal);
                self.issue(tickets, games, mcp)?
            }
            // Chat and the rest need the account's session.
            _ => return Ok(Step::replies(Vec::new())),
        };
        Ok(Step::replies(vec![reply]))
    }
}

fn unix_seconds(micros: i64) -> u64 {
    u64::try_from(micros / 1_000_000).unwrap_or(0)
}
