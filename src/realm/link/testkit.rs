//! A hub over the in-memory `d2link` store with virtual time, enrolled nodes and seeded realm data, shared by the link and gateway tests.
use std::{
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use d2_bnet::mcp_client::char_flags;
use d2_link::{
    SeatRecord,
    control::{
        self as ctl, ClassicSeatOffer, ControlFrame, CreateGameRequest, EDITION_MASK_CLASSIC_SEATS,
        HeldLease, LocalSeatState, SeatOffer,
    },
};
use d2_realm::GsEndpoint;
use d2_save::{
    d2r::game_version,
    layout::d2r_head::{D2rHead, HeaderLadder, Params, Reader},
    offline_import::sha256::sha256,
    save_header::{MAGIC, checksum},
};

#[cfg(target_os = "linux")]
use super::cli::{ClassicCmd, LiveCmd};
use super::{Close, Flow, Handler, HubConfig, Inbox, LinkHub, Outbound, keys::Keys};
use crate::native::{
    LinkHandle, Namespace, Value,
    link_pg::{
        MemBackend,
        clock::ManualClock,
        hub::{Hub, Settings},
        journal::MemMirror,
        link::Link,
        mem::MemState,
        model::{Id16, Lease, Ts, ZERO_ID},
        tx::{
            Policy, Session,
            admin::NodeSpec,
            classic::{DeviceHolder, InviteCreated, InviteSpec, RedeemReq, invite_code_hash},
            games::{OpenOutcome, ReserveOutcome, ReserveReq},
            lease::{ClaimOutcome, ClassicSeat, GrantOutcome, GrantReq, TakeOutcome},
        },
    },
};
use crate::realm::gateway::{ClassicPolicy, ClassicRealm};

pub(crate) const T0: Ts = Ts(1_700_000_000_000_000);
pub(crate) const MODE: &str = "hcl";
pub(crate) const USER: [u8; 32] = [0x77; 32];
pub(crate) const ATTEMPT: [u8; 16] = [0xA7; 16];

// ---- the rig -----------------------------------------------------------------------------------------------------

pub(crate) struct Rig {
    pub(crate) hub: LinkHub,
    pub(crate) clock: ManualClock,
    pub(crate) keys: tempfile::TempDir,
    journal: tempfile::TempDir,
    mirror: MemMirror,
    classic: OnceLock<Arc<ClassicRealm>>,
}

impl Rig {
    pub(crate) fn new() -> Self {
        Self::with(HubConfig::default())
    }

    pub(crate) fn with(config: HubConfig) -> Self {
        let journal = tempfile::tempdir().unwrap();
        let keys = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            keys.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let clock = ManualClock::new(T0);
        let mirror = MemMirror::default();
        let state = MemState::new(Namespace::Native34, [9; 16]);
        Self {
            hub: start_hub(state, &journal, &mirror, &clock, &keys, config),
            clock,
            keys,
            journal,
            mirror,
            classic: OnceLock::new(),
        }
    }

    /// The gateway stops and starts again without `--classic-seats`, on the same database and journal.
    /// The connections must be gone: the old hub holds the journal while anybody uses it.
    pub(crate) fn restarted_without_the_switch(mut self) -> Self {
        let state = self
            .hub
            .link()
            .with_mem(|_, backend| backend.state.clone())
            .unwrap();
        self.classic = OnceLock::new();
        drop(self.hub);
        self.hub = start_hub(
            state,
            &self.journal,
            &self.mirror,
            &self.clock,
            &self.keys,
            HubConfig::default(),
        );
        self
    }

    /// A gateway that runs with `--classic-seats`.
    pub(crate) fn classic() -> Self {
        Self::new().switched_on(ClassicPolicy::default())
    }

    pub(crate) fn switched_on(self, policy: ClassicPolicy) -> Self {
        let realm = self
            .classic
            .get_or_init(|| Arc::new(ClassicRealm::new(policy)));
        self.hub.attach_classic(realm).unwrap();
        self
    }

    pub(crate) fn realm(&self) -> &Arc<ClassicRealm> {
        self.classic.get().expect("the switch is on")
    }

    /// Runs `cmd` as the running gateway does when it comes over the admin socket.
    #[cfg(target_os = "linux")]
    pub(crate) fn admin(&self, cmd: ClassicCmd) -> Result<String, String> {
        super::admin_socket::execute(&self.hub, &LiveCmd::Classic(cmd))
    }

    pub(crate) fn link<T>(&self, body: impl FnOnce(&mut Link<'_>) -> T) -> T {
        self.hub.link().with(|l| Ok(body(l))).unwrap()
    }

    pub(crate) fn seed(&self, key: &str, value: Vec<u8>) {
        self.hub
            .link()
            .with_mem(|_, backend| {
                backend
                    .state
                    .db
                    .insert(key.as_bytes().to_vec(), Value::Blob(value));
            })
            .unwrap();
    }

    /// Stores the sale ledger of `scope` as the realm's sale script leaves it: `sales[n - 1]` is the walk epoch after sale `n`.
    pub(crate) fn seed_soj(&self, scope: u32, sales: &[u32]) {
        let mut ledger = std::collections::BTreeMap::new();
        for (n, epoch) in (1..).zip(sales) {
            ledger.insert(n.to_string().into_bytes(), epoch.to_string().into_bytes());
        }
        if let Some(epoch) = sales.last() {
            ledger.insert(
                b"head".to_vec(),
                format!("{}:{epoch}", sales.len()).into_bytes(),
            );
            ledger.insert(b"cycle".to_vec(), b"0:0".to_vec());
        }
        self.hub
            .link()
            .with_mem(|_, backend| {
                backend.state.db.insert(
                    format!("realmd:soj:{scope}").into_bytes(),
                    Value::Hash(ledger),
                );
            })
            .unwrap();
    }

    pub(crate) fn enroll(&self, id: &str, gsid: i32, fp: u8) {
        self.enroll_with(id, gsid, fp, 1, "", "");
    }

    pub(crate) fn enroll_with(
        &self,
        id: &str,
        gsid: i32,
        fp: u8,
        tier: i16,
        region: &str,
        label: &str,
    ) {
        self.link(|l| {
            l.node_add(&NodeSpec {
                node_id: id.to_owned(),
                gsid,
                tier,
                max_seats: 64,
                lease_ttl_ms: 30_000,
                fingerprint: [fp; 32],
                region: region.to_owned(),
                label: label.to_owned(),
            })
        })
        .unwrap();
        self.hub.reload_certs().unwrap();
    }

    pub(crate) fn incarnation(&self) -> Id16 {
        self.link(|l| l.read(|s| s.meta())).unwrap().incarnation
    }

    pub(crate) fn dump(&self) -> String {
        self.link(|l| l.read(|s| s.dump())).unwrap()
    }

    pub(crate) fn lease(&self, id: i64) -> Lease {
        self.link(|l| l.read(|s| s.lease(id))).unwrap().unwrap()
    }

    /// What a game node knows of the signing keys: the public set it checks tickets against.
    pub(crate) fn verifier(&self) -> d2_tickets::VerifierKeys {
        d2_tickets::VerifierKeys::from_public_entries(&self.hub.public_keys()).unwrap()
    }

    pub(crate) fn secs(&self, n: u64) {
        self.clock.advance(Duration::from_secs(n));
    }

    /// Stage and activate a real signing key, reload the hub, and return its id.
    pub(crate) fn rotate_key(&self) -> u8 {
        let rows = self.link(|l| l.read(|s| s.ticket_keys())).unwrap();
        let id = rows.iter().map(|k| k.key_id).max().unwrap_or(0) + 1;
        let public = Keys::generate(self.keys.path(), u8::try_from(id).unwrap()).unwrap();
        self.link(|l| l.key_stage(id, &public)).unwrap();
        self.link(|l| l.key_activate(id)).unwrap();
        self.hub.reload_keys().unwrap();
        u8::try_from(id).unwrap()
    }
}

fn start_hub(
    state: MemState,
    journal: &tempfile::TempDir,
    mirror: &MemMirror,
    clock: &ManualClock,
    keys: &tempfile::TempDir,
    config: HubConfig,
) -> LinkHub {
    let mut backend = MemBackend { state };
    let settings = Settings {
        dir: journal.path().to_owned(),
        mirror: Box::new(mirror.clone()),
        clock: Box::new(clock.clone()),
        policy: Policy::REMOTE,
        restore_generation: None,
    };
    let hub = Hub::start(&mut backend, settings).unwrap();
    let handle = LinkHandle::in_memory(hub, backend);
    LinkHub::new(handle, Some(keys.path().to_owned()), config).unwrap()
}

pub(crate) fn endpoint(fp: u8) -> GsEndpoint {
    GsEndpoint {
        player_hosted: false,
        candidates: vec!["203.0.113.7:4000".parse().unwrap()],
        node_cert_sha256: [fp; 32],
    }
}

pub(crate) fn held_lease(
    lease: &Lease,
    local: LocalSeatState,
    attached: u64,
    final_group: u8,
) -> HeldLease {
    HeldLease {
        lease_id: u64::try_from(lease.lease_id).unwrap(),
        lease_epoch: u64::try_from(lease.lease_epoch).unwrap(),
        last_acked_seq: 0,
        local,
        attached_mgen: attached,
        final_group_id: if final_group == 0 {
            [0; 16]
        } else {
            [final_group; 16]
        },
    }
}

/// One node process as the hub sees it: its boot, its last generation and its connections.
pub(crate) struct Node {
    pub(crate) id: String,
    pub(crate) fp: u8,
    pub(crate) boot: u8,
    pub(crate) nonce: u8,
    pub(crate) generation: u64,
    pub(crate) incarnation: Id16,
    /// The edition mask of its `Hello`, the announcement of 1.14d seats included.
    pub(crate) editions: u16,
}

pub(crate) struct Conn {
    pub(crate) handler: Handler,
    pub(crate) inbox: Inbox,
}

pub(crate) fn frames(out: Vec<Outbound>) -> Vec<ControlFrame> {
    out.into_iter()
        .filter_map(|o| match o {
            Outbound::Frame(f) => Some(f),
            Outbound::Offer { frame, .. } => Some(frame),
            _ => None,
        })
        .collect()
}

pub(crate) fn welcome(frames: &[ControlFrame]) -> ctl::Welcome {
    frames
        .iter()
        .find_map(|f| match f {
            ControlFrame::Welcome(w) => Some(w.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no Welcome in {frames:?}"))
}

pub(crate) fn refused(frames: &[ControlFrame]) -> ctl::Refused {
    frames
        .iter()
        .find_map(|f| match f {
            ControlFrame::Refused(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no Refused in {frames:?}"))
}

pub(crate) fn code(close: Close) -> u32 {
    close.code()
}

impl Node {
    pub(crate) fn new(id: &str, fp: u8, boot: u8) -> Self {
        Self {
            id: id.to_owned(),
            fp,
            boot,
            nonce: boot,
            generation: 0,
            incarnation: ZERO_ID,
            editions: 0b111,
        }
    }

    pub(crate) fn announcing(mut self) -> Self {
        self.editions |= EDITION_MASK_CLASSIC_SEATS;
        self
    }

    pub(crate) fn hello(
        &self,
        resume: u64,
        nonce: u8,
        attempt: u32,
        held: Vec<HeldLease>,
    ) -> ControlFrame {
        ControlFrame::Hello(ctl::Hello {
            version: 1,
            node_id: self.id.clone(),
            build: "test".into(),
            protocol: 1,
            data_hash: [0; 32],
            manifest: [0; 32],
            edition_mask: self.editions,
            boot_id: [self.boot; 16],
            hello_nonce: [nonce; 16],
            attempt_no: attempt,
            incarnation: self.incarnation,
            resume_gen: resume,
            max_seats: 8,
            endpoint: endpoint(self.fp),
            held,
        })
    }

    pub(crate) fn open(&self, rig: &Rig) -> Conn {
        let (handler, inbox) = Handler::new(rig.hub.clone(), Some([self.fp; 32]));
        Conn { handler, inbox }
    }

    /// A first connection of this boot (R2), or the resume of the last generation (R1).
    pub(crate) fn connect(&mut self, rig: &Rig) -> (Conn, ctl::Welcome) {
        self.nonce = self.nonce.wrapping_add(1);
        let mut conn = self.open(rig);
        let hello = self.hello(self.generation, self.nonce, 1, Vec::new());
        assert_eq!(conn.handler.on_frame(hello), Flow::Continue);
        let w = welcome(&frames(conn.inbox.drain()));
        self.generation = w.gen_;
        self.incarnation = w.incarnation;
        (conn, w)
    }

    pub(crate) fn session(&self) -> Session {
        Session {
            node_id: self.id.clone(),
            generation: i64::try_from(self.generation).unwrap(),
            boot_id: vec![self.boot; 16],
        }
    }
}

impl Conn {
    pub(crate) fn send(&mut self, frame: ControlFrame) -> (Flow, Vec<ControlFrame>) {
        let flow = self.handler.on_frame(frame);
        (flow, frames(self.inbox.drain()))
    }

    pub(crate) fn live(&self) -> Arc<super::session::LiveSession> {
        self.handler.live().unwrap().clone()
    }
}

/// An enrolled node that is up with its first boot.
pub(crate) fn up(rig: &Rig, id: &str, gsid: i32, fp: u8, boot: u8) -> (Node, Conn) {
    up_node(rig, gsid, Node::new(id, fp, boot))
}

/// [`up`] for a node that announces 1.14d seats.
pub(crate) fn up_classic(rig: &Rig, id: &str, gsid: i32, fp: u8, boot: u8) -> (Node, Conn) {
    up_node(rig, gsid, Node::new(id, fp, boot).announcing())
}

fn up_node(rig: &Rig, gsid: i32, mut node: Node) -> (Node, Conn) {
    rig.enroll(&node.id, gsid, node.fp);
    let (conn, _) = node.connect(rig);
    // The rate limit separates two fresh boots of one node.
    rig.secs(11);
    (node, conn)
}

// ---- realm data ----------------------------------------------------------------------------------------------------

pub(crate) fn image(name: &[u8], level: u8) -> Vec<u8> {
    image_as(
        name,
        level,
        game_version::WARLOCK,
        (char_flags::HARDCORE | char_flags::LADDER) as u8,
    )
}

/// A character image of `edition` whose header status byte is `status` (hardcore, ladder).
pub(crate) fn image_as(name: &[u8], level: u8, edition: u8, status: u8) -> Vec<u8> {
    let mut blank = vec![0; 403 + 298 + 80 + 52];
    blank[..4].copy_from_slice(&MAGIC);
    blank[4..8].copy_from_slice(&105u32.to_le_bytes());
    blank[403..407].copy_from_slice(b"Woo!");
    blank[701..703].copy_from_slice(b"WS");
    blank[781..783].copy_from_slice(&[1, 119]);
    let mut head = D2rHead::read(&mut Reader::new(&blank), &Params {}).unwrap();
    let HeaderLadder::LadderV104(ladder) = &mut head.header.ladder else {
        panic!()
    };
    ladder.game_version = edition;
    head.header.preview_name[..name.len()].copy_from_slice(name);
    head.header.status = status;
    head.header.level = level;
    head.trailing = b"gf\0".to_vec();
    head.header.size = head.encode().len() as u32;
    head.header.checksum = checksum(&head.encode());
    head.encode()
}

pub(crate) fn stash_image(tag: u8) -> Vec<u8> {
    vec![tag, 255, 1, 0]
}

pub(crate) fn seed_character(rig: &Rig, account: &str, name: &str) {
    seed_character_as(rig, account, name, MODE, image(name.as_bytes(), 5));
}

/// A character `image` and the stash its `mode` suffix names.
pub(crate) fn seed_character_as(rig: &Rig, account: &str, name: &str, mode: &str, image: Vec<u8>) {
    let (a, n) = (account, name);
    rig.seed(&format!("realmd:char:{a}:{n}"), image);
    rig.seed(&format!("realmd:charver:{a}/{n}"), b"37".to_vec());
    rig.hub
        .link()
        .with_mem(|_, backend| {
            backend.state.db.insert(
                format!("realmd:chars:{a}").into_bytes(),
                Value::Set([n.as_bytes().to_vec()].into()),
            );
        })
        .unwrap();
    rig.seed(&format!("realmd:stash:{a}:{mode}"), stash_image(1));
    rig.seed(&format!("realmd:stashver:{a}:{mode}"), b"2".to_vec());
}

pub(crate) fn kv(rig: &Rig, key: &str) -> Option<Vec<u8>> {
    let cmd = [b"GET".to_vec(), key.as_bytes().to_vec()];
    match rig.link(|l| l.read(|s| s.kv_read(&cmd))).unwrap().unwrap() {
        crate::native::Reply::Bulk(bytes) => Some(bytes),
        _ => None,
    }
}

pub(crate) fn reserve(rig: &Rig, node: &str) -> i64 {
    let req = ReserveReq {
        node_id: node.to_owned(),
        name: "game".into(),
        password: None,
        difficulty: 2,
        game_flags: 0x20,
        creator_level: 30,
        level_difference: 5,
        max_players: 8,
    };
    match rig.link(|l| l.reserve_game(&req)).unwrap() {
        ReserveOutcome::Reserved { game_uid, .. } => game_uid,
        other => panic!("reserve failed: {other:?}"),
    }
}

pub(crate) fn open_game(rig: &Rig, node: &Node, local_id: i32) -> i64 {
    let uid = reserve(rig, &node.id);
    let opened = rig
        .link(|l| l.open_game(&node.session(), uid, local_id))
        .unwrap();
    assert_eq!(opened, OpenOutcome::Opened);
    uid
}

/// An active key the node has acknowledged, then one granted, claimed and taken seat.
pub(crate) fn seat(
    rig: &Rig,
    node: &Node,
    game_uid: i64,
    account: &str,
    name: &str,
    conn: i64,
) -> Lease {
    seed_character(rig, account, name);
    rig.link(|l| l.bind(account, USER)).unwrap();
    let key = i16::from(if rig.hub.active_signing_key().is_some() {
        rig.hub.active_signing_key().unwrap()
    } else {
        rig.rotate_key()
    });
    let session = node.session();
    rig.link(|l| l.ack_key(&session, key)).unwrap();
    let req = GrantReq {
        node_id: node.id.clone(),
        expected_link_epoch: session.generation,
        key_id: key,
        account: account.to_owned(),
        character: name.to_owned(),
        stash_mode: MODE.to_owned(),
        requires_stash: true,
        game_uid,
        offer_conn: Some(conn),
        ticket_nonce_hash: sha256(&[conn as u8; 16]).to_vec(),
        identity_ref: crate::native::link_pg::tx::identity_ref(&USER),
    };
    let GrantOutcome::Granted { lease, .. } = rig.link(|l| l.grant(&req)).unwrap() else {
        panic!("grant refused")
    };
    let claimed = rig
        .link(|l| {
            l.claim(
                &session,
                lease.lease_id,
                lease.lease_epoch,
                &[conn as u8; 16],
                &ATTEMPT,
            )
        })
        .unwrap();
    assert_eq!(claimed, ClaimOutcome::Admitting);
    let taken = rig
        .link(|l| {
            l.take(
                &session,
                lease.lease_id,
                lease.lease_epoch,
                &ATTEMPT,
                &USER,
                1,
            )
        })
        .unwrap();
    assert_eq!(taken, TakeOutcome::Active);
    rig.lease(lease.lease_id)
}

// ---- 1.14d players -------------------------------------------------------------------------------------------------

fn device_key(tag: u8) -> [u8; 32] {
    d2_tickets::DeviceKey::from_seed(&[tag; 32]).public()
}

/// An invited account whose device has the key of the seed `[tag; 32]`.
pub(crate) fn invited(rig: &Rig, account: &str, tag: u8) -> DeviceHolder {
    let code_hash = invite_code_hash(&[tag; 10]);
    let spec = InviteSpec {
        code_hash,
        issuer: "operator".into(),
        note: None,
        ttl: Duration::from_secs(3600),
        for_account: None,
    };
    let created = rig.link(|l| l.invite_create(&spec)).unwrap();
    assert!(matches!(created, InviteCreated::Created(_)));
    let request = RedeemReq {
        code_hash,
        account: account.to_owned(),
        device_key: device_key(tag),
        label: "Pocket".into(),
        principal_id: [tag; 16],
    };
    rig.link(|l| l.redeem(&request)).unwrap().unwrap().holder
}

/// A phone with the key of the seed `[tag; 32]`, linked to `account` of [`USER`] whose last proof showed `entitlements`.
pub(crate) fn linked(rig: &Rig, account: &str, tag: u8, entitlements: u32) -> DeviceHolder {
    rig.link(|l| l.bind(account, USER)).unwrap();
    assert!(
        rig.link(|l| l.record_owner_proof(account, USER, entitlements))
            .unwrap()
    );
    let max_age = ClassicPolicy::default().owner_proof_max_age;
    rig.link(|l| l.device_link(account, &USER, device_key(tag), "Phone", max_age))
        .unwrap()
        .unwrap()
}

pub(crate) fn by_device(holder: &DeviceHolder) -> ClassicSeat {
    ClassicSeat::Device {
        key: holder.device_key,
        proof_max_age: ClassicPolicy::default().owner_proof_max_age,
    }
}

/// A granted 1.14d seat that nobody claimed yet. The ticket nonce is `[conn; 16]`.
pub(crate) fn classic_offer(
    rig: &Rig,
    node: &Node,
    game_uid: i64,
    (account, name): (&str, &str),
    identity_ref: Id16,
    seat: &ClassicSeat,
    conn: u8,
) -> Lease {
    seed_character(rig, account, name);
    let key_id = i16::from(
        rig.hub
            .active_signing_key()
            .unwrap_or_else(|| rig.rotate_key()),
    );
    let session = node.session();
    rig.link(|l| l.ack_key(&session, key_id)).unwrap();
    let request = GrantReq {
        node_id: node.id.clone(),
        expected_link_epoch: session.generation,
        key_id,
        account: account.to_owned(),
        character: name.to_owned(),
        stash_mode: MODE.to_owned(),
        requires_stash: true,
        game_uid,
        offer_conn: Some(i64::from(conn)),
        ticket_nonce_hash: sha256(&[conn; 16]).to_vec(),
        identity_ref,
    };
    let (outcome, _) = rig.link(|l| l.grant_classic(&request, seat)).unwrap();
    let GrantOutcome::Granted { lease, .. } = outcome else {
        panic!("grant refused: {outcome:?}")
    };
    lease
}

// ---- a simulated game node -----------------------------------------------------------------------------------

/// What a game node did, as the hub saw it.
#[derive(Default)]
pub(crate) struct Seen {
    pub(crate) creates: Vec<CreateGameRequest>,
    pub(crate) offers: Vec<(SeatOffer, SeatRecord)>,
    pub(crate) classic_offers: Vec<(ClassicSeatOffer, SeatRecord)>,
    pub(crate) punch_hints: Vec<d2_link::PunchHint>,
}

/// How the simulated node answers; the test flips these between calls.
pub(crate) struct Script {
    pub(crate) open: bool,
    pub(crate) reply: bool,
    pub(crate) ack: bool,
    pub(crate) next_local: u16,
    /// Signals each request or offer that arrives, then waits for the gate before answering.
    pub(crate) arrived: Option<mpsc::Sender<&'static str>>,
    pub(crate) gate: Option<mpsc::Receiver<()>>,
}

impl Script {
    pub(crate) fn new() -> Self {
        Self {
            open: true,
            reply: true,
            ack: true,
            next_local: 1,
            arrived: None,
            gate: None,
        }
    }
}

/// A node connection served by its own thread: it answers `CreateGameRequest`s and seat offers like a game node.
pub(crate) struct Sim {
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) seen: Arc<Mutex<Seen>>,
    pub(crate) script: Arc<Mutex<Script>>,
    thread: Option<JoinHandle<Conn>>,
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Sim {
    pub(crate) fn start(mut conn: Conn) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Seen::default()));
        let script = Arc::new(Mutex::new(Script::new()));
        let thread = {
            let (stop, seen, script) = (stop.clone(), seen.clone(), script.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let Ok(out) = conn.inbox.recv(Duration::from_millis(10)) else {
                        continue;
                    };
                    match out {
                        Outbound::Frame(ControlFrame::Request(body)) => {
                            let request = CreateGameRequest::decode_payload(&body.payload).unwrap();
                            lock(&seen).creates.push(request.clone());
                            Self::wait(&script, "create");
                            let (open, reply, local) = {
                                let mut script = lock(&script);
                                let local = script.next_local;
                                script.next_local += 1;
                                (script.open, script.reply, local)
                            };
                            if open {
                                // Call `on_frame` directly: `conn.send` drains `conn.inbox` and can
                                // swallow an outbound offer pushed right after the reply wakes the caller.
                                let _ =
                                    conn.handler.on_frame(ControlFrame::GameOpen(ctl::GameOpen {
                                        game_uid: request.game_uid,
                                        local_id: local,
                                        mgen: 0,
                                        name: request.name.clone(),
                                        difficulty: request.difficulty,
                                        game_flags: request.game_flags,
                                        creator_level: request.creator_level,
                                        level_difference: request.level_difference,
                                        max_players: request.max_players,
                                    }));
                            }
                            if reply {
                                let _ = conn.handler.on_frame(ControlFrame::Reply(ctl::RpcBody {
                                    request_id: body.request_id,
                                    kind: ctl::REQUEST_KIND_CREATE_GAME,
                                    payload: Vec::new(),
                                }));
                            }
                        }
                        Outbound::Offer { frame, record } => {
                            let decoded = SeatRecord::decode(&record).unwrap();
                            let offer = match frame {
                                ControlFrame::SeatOffer(offer) => {
                                    lock(&seen).offers.push((offer.clone(), decoded));
                                    offer
                                }
                                ControlFrame::ClassicSeatOffer(classic) => {
                                    let offer = classic.offer.clone();
                                    lock(&seen).classic_offers.push((classic, decoded));
                                    offer
                                }
                                other => panic!("no offer: {other:?}"),
                            };
                            Self::wait(&script, "offer");
                            let ok = lock(&script).ack;
                            let _ = conn.handler.on_frame(ControlFrame::SeatOfferAck {
                                lease_id: offer.lease_id,
                                lease_epoch: offer.lease_epoch,
                                ok,
                            });
                        }
                        Outbound::Frame(ControlFrame::PunchHint(hint)) => {
                            lock(&seen).punch_hints.push(hint);
                        }
                        _ => {}
                    }
                }
                conn
            })
        };
        Self {
            stop,
            seen,
            script,
            thread: Some(thread),
        }
    }

    pub(crate) fn wait(script: &Mutex<Script>, what: &'static str) {
        let (arrived, gate) = {
            let mut script = lock(script);
            (script.arrived.clone(), script.gate.take())
        };
        if let Some(arrived) = arrived {
            let _ = arrived.send(what);
        }
        if let Some(gate) = gate {
            let _ = gate.recv_timeout(Duration::from_secs(10));
        }
    }

    /// Stop answering and hand the connection back.
    pub(crate) fn finish(&mut self) -> Conn {
        self.stop.store(true, Ordering::Release);
        let conn = self.thread.take().unwrap().join().unwrap();
        for out in conn.inbox.drain() {
            if let Outbound::Frame(ControlFrame::PunchHint(hint)) = out {
                lock(&self.seen).punch_hints.push(hint);
            }
        }
        conn
    }
}
