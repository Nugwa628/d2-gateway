//! A scenario rig that runs the same story on the in-memory store and on live PostgreSQL.

use std::{
    io,
    path::{Path, PathBuf},
};

use d2_bnet::mcp_client::char_flags;
use d2_save::{
    d2r::game_version,
    layout::d2r_head::{D2rHead, HeaderLadder, Params, Reader},
    save_header::{MAGIC, checksum},
};

use crate::native::{
    Namespace, Value,
    link_pg::{
        MemBackend,
        clock::ManualClock,
        hub::{Hub, Settings},
        journal::MemMirror,
        link::{CommunityEnrollResult, CommunityEnrollSpec, Link},
        mem::MemState,
        model::*,
        tx::{
            Held, Local, Policy, Session,
            admin::NodeSpec,
            games::{OpenOutcome, ReserveOutcome, ReserveReq},
            hello::{HelloOutcome, HelloReq, Welcome},
            lease::{ClaimOutcome, GrantOutcome, GrantReq, TakeOutcome},
            save::{RejectReason, RejectRequest, SaveGroup, SeatSave, StashBlock},
        },
    },
    sha256::sha256,
};

pub(super) const T0: Ts = Ts(1_700_000_000_000_000);

pub(super) trait Rig {
    fn link<T>(&mut self, body: impl FnOnce(&mut Link<'_>) -> T) -> T;
    fn clock(&self) -> ManualClock;
    fn seed(&mut self, key: &[u8], value: Value);
    /// Stop the hub and start it again on the same database and journal.
    fn restart(&mut self, restore: Option<i64>) -> io::Result<()>;
    /// Remember the database as it is now, without the journal.
    fn back_up(&mut self);
    /// Put the database back to the last [`Rig::back_up`]; the journal keeps what came after it.
    fn put_back(&mut self);
    fn mirror(&self) -> MemMirror;
    fn dir(&self) -> PathBuf;
    fn live(&self) -> bool;
}

pub(super) fn settings(
    dir: &Path,
    mirror: &MemMirror,
    clock: &ManualClock,
    restore: Option<i64>,
) -> Settings {
    Settings {
        dir: dir.to_owned(),
        mirror: Box::new(mirror.clone()),
        clock: Box::new(clock.clone()),
        policy: Policy::REMOTE,
        restore_generation: restore,
    }
}

pub(super) struct MemRig {
    pub backend: MemBackend,
    backup: Option<MemState>,
    hub: Option<Hub>,
    clock: ManualClock,
    mirror: MemMirror,
    dir: tempfile::TempDir,
}

impl MemRig {
    pub(super) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(T0);
        let mirror = MemMirror::default();
        let mut backend = MemBackend {
            state: MemState::new(Namespace::Native34, [9; 16]),
        };
        let hub = Hub::start(&mut backend, settings(dir.path(), &mirror, &clock, None)).unwrap();
        Self {
            backend,
            backup: None,
            hub: Some(hub),
            clock,
            mirror,
            dir,
        }
    }
}

impl Rig for MemRig {
    fn link<T>(&mut self, body: impl FnOnce(&mut Link<'_>) -> T) -> T {
        body(&mut Link {
            hub: self.hub.as_mut().expect("hub is running"),
            backend: &mut self.backend,
        })
    }

    fn clock(&self) -> ManualClock {
        self.clock.clone()
    }

    fn seed(&mut self, key: &[u8], value: Value) {
        self.backend.state.db.insert(key.to_vec(), value);
    }

    fn restart(&mut self, restore: Option<i64>) -> io::Result<()> {
        self.hub = None;
        let hub = Hub::start(
            &mut self.backend,
            settings(self.dir.path(), &self.mirror, &self.clock, restore),
        )?;
        self.hub = Some(hub);
        Ok(())
    }

    fn back_up(&mut self) {
        self.backup = Some(self.backend.state.clone());
    }

    fn put_back(&mut self) {
        self.backend.state = self.backup.clone().unwrap();
    }

    fn mirror(&self) -> MemMirror {
        self.mirror.clone()
    }

    fn dir(&self) -> PathBuf {
        self.dir.path().to_owned()
    }

    fn live(&self) -> bool {
        false
    }
}

/// Live PostgreSQL: gated like the store's own tests by `D2_GATEWAY_TEST_PG_PORT`.
pub(super) struct PgRig {
    // The fixture drops the database after the session has gone.
    pg: crate::native::pg::Pg,
    fixture: crate::native::pg::Fixture,
    clock: ManualClock,
    mirror: MemMirror,
    dir: tempfile::TempDir,
}

impl PgRig {
    pub(super) fn new() -> Self {
        let fixture = crate::native::pg::Fixture::new();
        let mut pg = crate::native::pg::Pg::open(fixture.config(), Namespace::Native34).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(T0);
        let mirror = MemMirror::default();
        pg.start_link(settings(dir.path(), &mirror, &clock, None))
            .unwrap();
        Self {
            pg,
            fixture,
            clock,
            mirror,
            dir,
        }
    }

    /// On a connection of its own, next to the hub's.
    fn sql(&self, sql: &str) {
        let config = self.fixture.config();
        postgres::Config::new()
            .host(&config.host)
            .port(config.port)
            .user(&config.user)
            .dbname(&config.database)
            .connect(postgres::NoTls)
            .unwrap()
            .batch_execute(sql)
            .unwrap();
    }
}

impl Rig for PgRig {
    fn link<T>(&mut self, body: impl FnOnce(&mut Link<'_>) -> T) -> T {
        self.pg.with_link(|link| Ok(body(link))).unwrap()
    }

    fn clock(&self) -> ManualClock {
        self.clock.clone()
    }

    fn seed(&mut self, key: &[u8], value: Value) {
        let key = key.to_vec();
        self.pg
            .execute(&std::collections::BTreeSet::from([&key]), |db| {
                db.insert(key.clone(), value);
                Ok(crate::native::Reply::Ok)
            })
            .unwrap()
            .unwrap();
    }

    fn restart(&mut self, restore: Option<i64>) -> io::Result<()> {
        self.pg.restart_link(settings(
            self.dir.path(),
            &self.mirror,
            &self.clock,
            restore,
        ))
    }

    fn back_up(&mut self) {
        self.sql(
            "DROP SCHEMA IF EXISTS backup CASCADE;
             CREATE SCHEMA backup;
             DO $$ DECLARE t text; BEGIN
               FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = 'd2link' LOOP
                 EXECUTE format('CREATE TABLE backup.%I AS TABLE d2link.%I', t, t);
               END LOOP;
             END $$",
        );
    }

    // The sequences stay ahead, which a restore recovery does not depend on.
    fn put_back(&mut self) {
        self.sql(
            "SET session_replication_role = replica;
             DO $$ DECLARE t text; BEGIN
               FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = 'd2link' LOOP
                 EXECUTE format('DELETE FROM d2link.%I', t);
                 EXECUTE format('INSERT INTO d2link.%I OVERRIDING SYSTEM VALUE SELECT * FROM backup.%I', t, t);
               END LOOP;
             END $$",
        );
    }

    fn mirror(&self) -> MemMirror {
        self.mirror.clone()
    }

    fn dir(&self) -> PathBuf {
        self.dir.path().to_owned()
    }

    fn live(&self) -> bool {
        true
    }
}

// ---- data builders -------------------------------------------------------

pub(super) fn sha(bytes: &[u8]) -> [u8; 32] {
    sha256(bytes)
}

/// A Native34 hardcore ladder character image whose level distinguishes its digest.
pub(super) fn image(name: &[u8], level: u8) -> Bytes {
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
    ladder.game_version = game_version::WARLOCK;
    head.header.preview_name[..name.len()].copy_from_slice(name);
    head.header.status = (char_flags::HARDCORE | char_flags::LADDER) as u8;
    head.header.level = level;
    head.trailing = b"gf\0".to_vec();
    head.header.size = head.encode().len() as u32;
    head.header.checksum = checksum(&head.encode());
    head.encode()
}

pub(super) const MODE: &str = "hcl";

pub(super) fn stash_image(tag: u8) -> Bytes {
    vec![tag, 255, 1, 0]
}

/// One account/character with its realm records at the given revisions.
pub(super) fn seed_character<R: Rig>(
    rig: &mut R,
    account: &str,
    name: &str,
    char_rev: u32,
    stash_rev: u32,
) {
    let (a, n) = (account, name);
    rig.seed(
        format!("realmd:char:{a}:{n}").as_bytes(),
        Value::Blob(image(n.as_bytes(), 5)),
    );
    rig.seed(
        format!("realmd:charver:{a}/{n}").as_bytes(),
        Value::Blob(char_rev.to_string().into_bytes()),
    );
    rig.seed(
        format!("realmd:chars:{a}").as_bytes(),
        Value::Set([n.as_bytes().to_vec()].into()),
    );
    rig.seed(
        format!("realmd:stash:{a}:{MODE}").as_bytes(),
        Value::Blob(stash_image(1)),
    );
    rig.seed(
        format!("realmd:stashver:{a}:{MODE}").as_bytes(),
        Value::Blob(stash_rev.to_string().into_bytes()),
    );
}

pub(super) fn node_spec(id: &str, gsid: i32, fp: u8) -> NodeSpec {
    NodeSpec {
        node_id: id.to_owned(),
        gsid,
        tier: 1,
        max_seats: 64,
        lease_ttl_ms: 30_000,
        fingerprint: [fp; 32],
        region: String::new(),
        label: String::new(),
    }
}

pub(super) fn community_spec(
    owner: u8,
    fp: u8,
    region: &str,
    label: &str,
    host_name: &str,
) -> CommunityEnrollSpec {
    CommunityEnrollSpec {
        owner_identity_hash: [owner; 32],
        host_name: host_name.to_owned(),
        node_fp: [fp; 32],
        region: region.to_owned(),
        label: label.to_owned(),
        max_seats: 16,
    }
}

pub(super) fn link_community_node<R: Rig>(
    rig: &mut R,
    owner: u8,
    fp: u8,
    boot: u8,
) -> (CommunityEnrollResult, Session) {
    let spec = community_spec(owner, fp, "us-east", "Community Node", "host");
    let enrolled = rig.link(|l| l.enroll_community_node(&spec)).unwrap();
    let session = relink(rig, &enrolled.node_id, fp, boot);
    (enrolled, session)
}

pub(super) fn valid_stash_image(gold_per_page: [u32; 5], items_page0: u16) -> Bytes {
    let base = d2_save::stash::Stash::empty_bytes();
    let (sections, _) = d2_save::stash::sections_any(&base).unwrap();
    let mut out = Vec::new();
    let mut page_idx = 0usize;
    for part in sections {
        let mut section = d2_save::layout::d2r_stash::D2rStash::decode(part).unwrap();
        if section.header.kind == d2_save::stash::TAB_KIND_REGULAR {
            section.header.gold = gold_per_page[page_idx];
            if page_idx == 0 && items_page0 > 0 {
                section.items = Some(d2_save::layout::d2r_stash::Items { count: items_page0 });
                section.trailing = vec![0u8; usize::from(items_page0) * 6];
                section.header.length = (68 + section.trailing.len()) as u16;
            }
            page_idx += 1;
        }
        out.extend_from_slice(&section.encode());
    }
    out
}

pub(super) fn enroll<R: Rig>(rig: &mut R, id: &str, gsid: i32, fp: u8) {
    rig.link(|l| l.node_add(&node_spec(id, gsid, fp))).unwrap();
}

pub(super) fn meta<R: Rig>(rig: &mut R) -> Meta {
    rig.link(|l| l.read(|s| s.meta())).unwrap()
}

pub(super) fn hello_req(
    id: &str,
    fp: u8,
    boot: u8,
    nonce: u8,
    resume_gen: i64,
    incarnation: Id16,
) -> HelloReq {
    HelloReq {
        node_id: id.to_owned(),
        fingerprint: [fp; 32],
        boot_id: vec![boot; 16],
        hello_nonce: vec![nonce; 16],
        attempt_no: 1,
        incarnation,
        resume_gen,
        held: Vec::new(),
    }
}

pub(super) fn welcome<R: Rig>(rig: &mut R, req: &HelloReq) -> Welcome {
    match rig.link(|l| l.hello(req)).unwrap() {
        HelloOutcome::Welcome(w) => w,
        HelloOutcome::Refused(r) => panic!("hello refused: {r:?}"),
    }
}

/// Enroll a node and bring its first boot up with an empty Held.
pub(super) fn link_node<R: Rig>(rig: &mut R, id: &str, gsid: i32, fp: u8, boot: u8) -> Session {
    enroll(rig, id, gsid, fp);
    relink(rig, id, fp, boot)
}

/// A fresh boot of an enrolled node (R2).
pub(super) fn relink<R: Rig>(rig: &mut R, id: &str, fp: u8, boot: u8) -> Session {
    let req = hello_req(id, fp, boot, boot, 0, ZERO_ID);
    let w = welcome(rig, &req);
    // The rate limit separates two fresh boots of one node.
    rig.clock().advance(std::time::Duration::from_secs(11));
    Session {
        node_id: id.to_owned(),
        generation: w.generation,
        boot_id: req.boot_id,
    }
}

pub(super) fn reserve<R: Rig>(rig: &mut R, node: &str, password: Option<&str>) -> i64 {
    let req = ReserveReq {
        node_id: node.to_owned(),
        name: "game".into(),
        password: password.map(str::to_owned),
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

pub(super) fn open_game<R: Rig>(rig: &mut R, session: &Session, local_id: i32) -> i64 {
    let uid = reserve(rig, &session.node_id, None);
    assert_eq!(
        rig.link(|l| l.open_game(session, uid, local_id)).unwrap(),
        OpenOutcome::Opened
    );
    uid
}

pub(super) const USER: [u8; 32] = [0x77; 32];

pub(super) fn bind<R: Rig>(rig: &mut R, account: &str) {
    rig.link(|l| l.bind(account, USER)).unwrap();
}

pub(super) fn grant_req(
    node: &str,
    game_uid: i64,
    account: &str,
    name: &str,
    conn: i64,
) -> GrantReq {
    GrantReq {
        node_id: node.to_owned(),
        expected_link_epoch: 0,
        key_id: 0,
        account: account.to_owned(),
        character: name.to_owned(),
        stash_mode: MODE.to_owned(),
        requires_stash: true,
        game_uid,
        offer_conn: Some(conn),
        ticket_nonce_hash: sha(&[conn as u8; 16]).to_vec(),
        identity_ref: crate::native::link_pg::tx::identity_ref(&USER),
    }
}

/// The node's live session as the hub holds it, if it has one.
pub(super) fn session_of<R: Rig>(rig: &mut R, node_id: &str) -> Option<Session> {
    let (node, boot) = rig
        .link(|l| l.read(|s| Ok((s.node(node_id)?, s.current_boot(node_id)?))))
        .unwrap();
    Some(Session {
        node_id: node_id.to_owned(),
        generation: node?.link_epoch,
        boot_id: boot?.boot_id,
    })
}

/// The active ticket key, staging and activating the first one when there is none.
pub(super) fn active_key<R: Rig>(rig: &mut R) -> i16 {
    let keys = rig.link(|l| l.read(|s| s.ticket_keys())).unwrap();
    if let Some(key) = keys.iter().find(|k| k.state == KeyState::Active) {
        return key.key_id;
    }
    let id = keys.iter().map(|k| k.key_id).max().unwrap_or(0) + 1;
    rig.link(|l| l.key_stage(id, &[id as u8; 32])).unwrap();
    rig.link(|l| l.key_activate(id)).unwrap();
    id
}

/// Fill what a gateway holding the node's session would: its generation, and an acknowledged active key.
pub(super) fn ready<R: Rig>(rig: &mut R, req: &GrantReq) -> GrantReq {
    let mut req = req.clone();
    let key_id = active_key(rig);
    if let Some(session) = session_of(rig, &req.node_id) {
        // A revoked node cannot acknowledge anything: its grant is refused on the session instead.
        let _ = rig.link(|l| l.ack_key(&session, key_id));
        if req.expected_link_epoch == 0 {
            req.expected_link_epoch = session.generation;
        }
    }
    if req.key_id == 0 {
        req.key_id = key_id;
    }
    req
}

/// A `T-REJECT` request under the current incarnation.
pub(super) fn reject_req<R: Rig>(
    rig: &mut R,
    game_uid: i64,
    group_id: Id16,
    payload: [u8; 32],
    reason: RejectReason,
) -> RejectRequest {
    RejectRequest {
        incarnation: meta(rig).incarnation,
        game_uid,
        group_id,
        payload_sha256: payload,
        reason,
    }
}

pub(super) fn grant<R: Rig>(rig: &mut R, req: &GrantReq) -> Lease {
    let req = ready(rig, req);
    match rig.link(|l| l.grant(&req)).unwrap() {
        GrantOutcome::Granted { lease, .. } => lease,
        other => panic!("grant failed: {other:?}"),
    }
}

pub(super) const ATTEMPT: [u8; 16] = [0xA7; 16];

/// Claim and take an offered lease: it ends `active`.
pub(super) fn activate<R: Rig>(rig: &mut R, session: &Session, lease: &Lease, conn: i64) {
    let claimed = rig
        .link(|l| {
            l.claim(
                session,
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
                session,
                lease.lease_id,
                lease.lease_epoch,
                &ATTEMPT,
                &USER,
                1,
            )
        })
        .unwrap();
    assert_eq!(taken, TakeOutcome::Active);
}

/// Seed, bind, grant, claim and take one seat of an open game.
pub(super) fn seat<R: Rig>(
    rig: &mut R,
    session: &Session,
    game_uid: i64,
    account: &str,
    name: &str,
    conn: i64,
) -> Lease {
    seed_character(rig, account, name, 37, 2);
    bind(rig, account);
    let lease = grant(
        rig,
        &grant_req(&session.node_id, game_uid, account, name, conn),
    );
    activate(rig, session, &lease, conn);
    rig.link(|l| l.read(|s| s.lease(lease.lease_id)))
        .unwrap()
        .unwrap()
}

pub(super) fn lease<R: Rig>(rig: &mut R, id: i64) -> Lease {
    rig.link(|l| l.read(|s| s.lease(id))).unwrap().unwrap()
}

pub(super) fn game<R: Rig>(rig: &mut R, uid: i64) -> Game {
    rig.link(|l| l.read(|s| s.game(uid))).unwrap().unwrap()
}

pub(super) fn dump<R: Rig>(rig: &mut R) -> String {
    rig.link(|l| l.read(|s| s.dump())).unwrap()
}

pub(super) fn kv<R: Rig>(rig: &mut R, key: &str) -> Option<Bytes> {
    let cmd = [b"GET".to_vec(), key.as_bytes().to_vec()];
    match rig.link(|l| l.read(|s| s.kv_read(&cmd))).unwrap().unwrap() {
        crate::native::Reply::Bulk(bytes) => Some(bytes),
        _ => None,
    }
}

/// The stored baseline of a seat's character and stash, for building the next group.
pub(super) fn seat_save<R: Rig>(
    rig: &mut R,
    lease: &Lease,
    save_seq: i64,
    level: u8,
    is_final: bool,
) -> SeatSave {
    let (a, n) = (&lease.account_key, &lease.character_name);
    let char_rev: i64 = String::from_utf8(kv(rig, &format!("realmd:charver:{a}/{n}")).unwrap())
        .unwrap()
        .parse()
        .unwrap();
    let stash_rev: i64 =
        String::from_utf8(kv(rig, &format!("realmd:stashver:{a}:{MODE}")).unwrap())
            .unwrap()
            .parse()
            .unwrap();
    let char_now = kv(rig, &format!("realmd:char:{a}:{n}")).unwrap();
    let stash_now = kv(rig, &format!("realmd:stash:{a}:{MODE}")).unwrap();
    SeatSave {
        lease: lease.lease_id,
        epoch: lease.lease_epoch,
        save_seq,
        is_final,
        attached_mgen: lease.attached_mgen.unwrap_or(1),
        base_char_rev: char_rev,
        base_char_sha256: sha(&char_now),
        char_image: image(n.as_bytes(), level),
        stash: Some(StashBlock {
            base_rev: stash_rev,
            base_sha256: sha(&stash_now),
            image: stash_image(level),
        }),
        sale: None,
    }
}

pub(super) fn group(
    game_uid: i64,
    mgen: i64,
    seq: i64,
    prev: Id16,
    id: u8,
    incarnation: Id16,
    seats: Vec<SeatSave>,
) -> SaveGroup {
    SaveGroup {
        incarnation,
        game_uid,
        mgen,
        group_seq: seq,
        prev_group_id: prev,
        group_id: [id; 16],
        payload_sha256: sha(&[id; 4]),
        seats,
    }
}

pub(super) fn held(lease: &Lease, local: Local, attached: i64) -> Held {
    Held {
        lease: lease.lease_id,
        epoch: lease.lease_epoch,
        last_acked_seq: 0,
        local,
        attached_mgen: attached,
        final_group_id: ZERO_ID,
    }
}

pub(super) fn secs(n: u64) -> std::time::Duration {
    std::time::Duration::from_secs(n)
}

/// Generate the in-memory test and the live-PostgreSQL twin of one scenario.
macro_rules! scenarios {
    ($($name:ident),+ $(,)?) => {
        mod mem_run {
            use super::*;
            $(#[test] fn $name() { super::$name(&mut MemRig::new()); })+
        }
        mod pg_run {
            use super::*;
            $(
                #[test]
                #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
                fn $name() { super::$name(&mut PgRig::new()); }
            )+
        }
    };
}
pub(super) use scenarios;
