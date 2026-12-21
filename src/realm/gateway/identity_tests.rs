//! A gateway that requires a Battle.net identity, end to end over real sockets.

use std::{
    io,
    net::SocketAddr,
    num::NonZeroU16,
    thread::{self, JoinHandle},
    time::Duration,
};

use d2_bnet::session::{BncsSession, Config as ClientConfig, RealmError};
use d2_transport::TransportPolicy;

use super::{
    Config, IdentityPolicy, Serving,
    bncs::{IdentityVerifier, fake},
};
use crate::host::StopHandle;
#[cfg(feature = "quic")]
use crate::native::LinkHandle;

const REALM: &str = "Identity Realm";
const TIMEOUT: Duration = Duration::from_secs(10);

struct Gateway {
    _service: Box<dyn std::any::Any>,
    _dir: tempfile::TempDir,
    #[cfg(feature = "quic")]
    link: LinkHandle,
    tcp: Option<SocketAddr>,
    #[cfg(feature = "quic")]
    quic: Option<(SocketAddr, [u8; 32])>,
    stop: StopHandle,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Gateway {
    fn start(policy: TransportPolicy) -> Self {
        let service = crate::native::test_service();
        let config = Config {
            characters: None,
            rotw_enabled: true,
            policy,
            bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            store_addr: service.address(),
            claims: service.claims(),
            link_hub: None,
            game_port: NonZeroU16::new(4000).unwrap(),
            realm: REALM.into(),
            advertise: Vec::new(),
            #[cfg(feature = "quic")]
            quic: policy.allows_quic().then(|| super::QuicConfig {
                identity: d2_transport::quic::Identity::generate_self_signed(&[
                    "gateway.test".into()
                ])
                .unwrap(),
                threads: 1,
                congestion: d2_transport::quic::CongestionControl::Cubic,
            }),
        };
        let (link, dir) = fake::memory_link();
        let stop = StopHandle::default();
        let serving = Serving::bind_with(
            config,
            stop.clone(),
            IdentityPolicy::with_verifier(
                IdentityVerifier::with_backend(fake::FakeVm),
                link.clone(),
            ),
        )
        .unwrap();
        let tcp = serving
            .tcp
            .as_ref()
            .map(|(bncs, _)| bncs.local_addr().unwrap());
        #[cfg(feature = "quic")]
        let quic = serving
            .quic
            .as_ref()
            .map(|server| (server.local_addr().unwrap(), server.fingerprint()));
        Self {
            _service: Box::new(service),
            _dir: dir,
            #[cfg(feature = "quic")]
            link,
            tcp,
            #[cfg(feature = "quic")]
            quic,
            stop,
            thread: Some(thread::spawn(move || serving.run())),
        }
    }

    #[cfg(feature = "quic")]
    fn binding(&self, account: &str) -> Option<[u8; 32]> {
        let account = account.to_owned();
        self.link
            .with(|link| link.read(|s| s.binding(&account)))
            .unwrap()
            .map(|bound| bound.user_hash)
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.stop.request_stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[test]
fn a_tcp_logon_is_refused_cleanly_because_a_proof_needs_a_tls_exporter() {
    let gateway = Gateway::start(TransportPolicy::Tcp);
    let mut config = ClientConfig::new(gateway.tcp.unwrap()).with_policy(TransportPolicy::Tcp);
    config.timeout = TIMEOUT;
    let mut bncs = BncsSession::connect(config).unwrap();
    bncs.create_account("tcpuser", "fixture-secret").unwrap();
    let error = bncs.logon("tcpuser", "fixture-secret").unwrap_err();
    assert!(
        matches!(error, RealmError::Refused { code, .. } if code == d2_bnet::bncs_server::logon::CLOSED),
        "{error:?}"
    );
    assert!(bncs.logon_realm(REALM).is_err());
}

#[cfg(feature = "quic")]
mod quic {
    use super::*;
    use d2_bnet::{
        bncs_client as bc,
        bncs_server::{self as bs, BncsServer, RealmIdentityResult},
        session::McpSession,
    };
    use d2_transport::ServerTrust;

    const USER: [u8; 32] = [0xA1; 32];

    fn connect(gateway: &Gateway) -> BncsSession {
        let (addr, fingerprint) = gateway.quic.unwrap();
        let mut config = ClientConfig::new(addr)
            .with_policy(TransportPolicy::QuicOnly)
            .with_trust(ServerTrust::Pinned { fingerprint });
        config.timeout = TIMEOUT;
        BncsSession::connect(config).unwrap()
    }

    /// Logs on and returns the connection with the challenge nonce the gateway issued.
    fn challenged(gateway: &Gateway, account: &str) -> (BncsSession, Vec<u8>) {
        let mut bncs = connect(gateway);
        bncs.create_account(account, "fixture-secret").unwrap();
        bncs.logon(account, "fixture-secret").unwrap();
        let BncsServer::RealmIdentityProof(bs::RealmIdentityProof::Challenge { challenge }) = bncs
            .wait_for("identity challenge", bs::REALM_IDENTITY_PROOF_ID, TIMEOUT)
            .unwrap()
        else {
            panic!("expected the 0xE6 challenge")
        };
        (bncs, challenge)
    }

    fn verdict(bncs: &mut BncsSession) -> RealmIdentityResult {
        let BncsServer::RealmIdentityProof(bs::RealmIdentityProof::Result { code }) = bncs
            .wait_for("identity verdict", bs::REALM_IDENTITY_PROOF_ID, TIMEOUT)
            .unwrap()
        else {
            panic!("expected the 0xE6 verdict")
        };
        code
    }

    fn exporter(bncs: &BncsSession) -> [u8; 32] {
        bncs.quic_conn().unwrap().channel_binding().unwrap()
    }

    #[test]
    fn the_exporter_both_ends_derive_makes_a_proof_unlock_the_realm_and_the_lobby() {
        let gateway = Gateway::start(TransportPolicy::QuicOnly);
        let (mut bncs, nonce) = challenged(&gateway, "proved1");
        assert!(
            bncs.logon_realm(REALM).is_err(),
            "no ticket before the proof"
        );
        // The refusal above ended the connection: start over on a fresh one.
        drop(bncs);

        let (mut bncs, nonce2) = challenged(&gateway, "proved2");
        assert_ne!(nonce, nonce2);
        let proof = fake::present(&nonce2, exporter(&bncs), USER, 5);
        bncs.send(bc::BncsClient::RealmIdentityProof(proof))
            .unwrap();
        assert_eq!(verdict(&mut bncs), RealmIdentityResult::Ok);
        assert_eq!(gateway.binding("proved2"), Some(USER));
        let ticket = bncs.logon_realm(REALM).unwrap();
        let mut mcp = McpSession::connect_via(&bncs, &ticket).unwrap();
        assert!(mcp.char_list2(8).unwrap().is_empty());
    }

    #[test]
    fn a_proof_made_for_another_connection_ends_this_one_after_its_verdict() {
        let gateway = Gateway::start(TransportPolicy::QuicOnly);
        let (mut victim, nonce) = challenged(&gateway, "victim1");
        let (thief, _) = challenged(&gateway, "thief1");
        // The thief's exporter with the victim's nonce.
        let proof = fake::present(&nonce, exporter(&thief), USER, 5);
        victim
            .send(bc::BncsClient::RealmIdentityProof(proof))
            .unwrap();
        assert_eq!(verdict(&mut victim), RealmIdentityResult::BadProof);
        assert!(victim.logon_realm(REALM).is_err());
        assert_eq!(gateway.binding("victim1"), None);
    }

    #[test]
    fn requests_pipelined_before_the_proof_close_the_connection_unanswered() {
        let gateway = Gateway::start(TransportPolicy::QuicOnly);
        let (mut bncs, nonce) = challenged(&gateway, "piped1");
        let server = bncs.server_info().server_token;
        bncs.send(bc::BncsClient::QueryRealms2(bc::QueryRealms2::default()))
            .unwrap();
        bncs.send(bc::BncsClient::LogonRealmEx(bc::LogonRealmEx {
            client_token: bncs.client_token(),
            realm_password_hash: d2_bnet::hash::realm_password_proof(bncs.client_token(), server),
            realm_title: REALM.into(),
        }))
        .unwrap();
        let proof = fake::present(&nonce, exporter(&bncs), USER, 5);
        bncs.send(bc::BncsClient::RealmIdentityProof(proof))
            .unwrap();
        assert!(
            bncs.wait_for("realm list", 0x40, Duration::from_secs(3))
                .is_err(),
            "the pipelined frames must not be answered"
        );
        assert_eq!(gateway.binding("piped1"), None);
    }

    #[test]
    #[ignore = "requires a disposable local D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn migrated_redb_account_and_extended_character_serve_over_in_process_link_gateway() {
        use std::{
            collections::{BTreeMap, BTreeSet},
            sync::Arc,
        };

        use d2_save::{
            d2r::{EXTENDED_VERSION, game_version},
            layout::d2r_head::{D2rHead, HeaderLadder, Params, Reader},
            save_header::{MAGIC, checksum},
        };

        use crate::native::{
            Backend, Namespace, Value,
            disk::Disk,
            link_pg::{
                clock::SystemClock,
                hub::Settings,
                journal::FsMirror,
                tx::Policy,
            },
            migrate::{MigrateOptions, migrate_redb_to_pg},
            pg, start, start_link,
        };

        let dir = tempfile::tempdir().unwrap();
        let redb_path = dir.path().join("phase1.redb");

        // 1. Create a real Phase 1 redb account via a Phase 1 Native34 gateway.
        let p1_service = start(
            "127.0.0.1:0".parse().unwrap(),
            Backend::Local(redb_path.clone()),
            Namespace::Native34,
            EXTENDED_VERSION,
        )
        .unwrap();
        let p1_stop = StopHandle::default();
        let helper = dir.path().join("mock-inspect.sh");
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\ncat >/dev/null\nprintf '{{\"version\":{},\"edition\":2,\"name\":\"River\",\"class\":1,\"level\":120,\"flags\":96,\"progression\":0,\"max_difficulty\":0,\"act\":0,\"appearance\":[0,0,0,0,0,0,0,0,0,0,0],\"colors\":[0,0,0,0,0,0,0,0,0,0,0]}}\\n'\n",
                EXTENDED_VERSION,
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let p1_provider = Arc::new(super::super::characters::Provider::with_mods_dir(
            helper,
            dir.path().join("unused-data"),
            None,
            EXTENDED_VERSION,
        ));
        let p1_config = Config {
            characters: Some(p1_provider.clone()),
            rotw_enabled: true,
            policy: TransportPolicy::QuicOnly,
            bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            store_addr: p1_service.address(),
            claims: p1_service.claims(),
            link_hub: None,
            game_port: NonZeroU16::new(4000).unwrap(),
            realm: REALM.into(),
            advertise: Vec::new(),
            quic: Some(super::super::QuicConfig {
                identity: d2_transport::quic::Identity::generate_self_signed(&[
                    "gateway.test".into()
                ])
                .unwrap(),
                threads: 1,
                congestion: d2_transport::quic::CongestionControl::Cubic,
            }),
        };
        let p1_serving =
            Serving::bind_with(p1_config, p1_stop.clone(), IdentityPolicy::default()).unwrap();
        let p1_quic = p1_serving.quic();
        let p1_addr = p1_quic.local_addr().unwrap();
        let p1_fp = p1_quic.fingerprint();
        let p1_thread = thread::spawn(move || p1_serving.run());
        {
            let mut client_cfg = ClientConfig::new(p1_addr)
                .with_policy(TransportPolicy::QuicOnly)
                .with_trust(ServerTrust::Pinned { fingerprint: p1_fp });
            client_cfg.timeout = TIMEOUT;
            let mut bncs = BncsSession::connect(client_cfg).unwrap();
            bncs.create_account("migrated1", "fixture-secret").unwrap();
        }
        p1_stop.request_stop();
        p1_thread.join().unwrap().unwrap();
        drop(p1_service);

        // Add an EXTENDED_VERSION (0x5844_0069) character save + shared stash to Phase 1 redb.
        let mut blank = vec![0u8; 403 + 298 + 80 + 52];
        blank[..4].copy_from_slice(&MAGIC);
        blank[4..8].copy_from_slice(&EXTENDED_VERSION.to_le_bytes());
        blank[403..407].copy_from_slice(b"Woo!");
        blank[701..703].copy_from_slice(b"WS");
        blank[781..783].copy_from_slice(&[1, 119]);
        let mut head = D2rHead::read(&mut Reader::new(&blank), &Params {}).unwrap();
        let HeaderLadder::LadderV104(ladder) = &mut head.header.ladder else {
            panic!("expected v104+ ladder header");
        };
        ladder.game_version = game_version::EXPANSION;
        head.header.preview_name[..5].copy_from_slice(b"River");
        head.header.class = 1;
        head.header.status = 96;
        head.header.level = 120;
        head.trailing = b"gf\0".to_vec();
        head.header.size = head.encode().len() as u32;
        head.header.checksum = checksum(&head.encode());
        let extended_save = head.encode();
        {
            let (mut disk, _db) = Disk::open(&redb_path, Namespace::Native34).unwrap();
            let updates = BTreeMap::from([
                (
                    b"realmd:chars:migrated1".to_vec(),
                    Value::Set(BTreeSet::from([b"River".to_vec()])),
                ),
                (
                    b"realmd:charowner:river".to_vec(),
                    Value::Blob(b"migrated1/River".to_vec()),
                ),
                (
                    b"realmd:char:migrated1:River".to_vec(),
                    Value::Blob(extended_save.clone()),
                ),
                (
                    b"realmd:charver:migrated1/River".to_vec(),
                    Value::Blob(b"1".to_vec()),
                ),
                (
                    b"realmd:stash:migrated1:sc".to_vec(),
                    Value::Blob(vec![0x5a; 128]),
                ),
                (
                    b"realmd:stashver:migrated1:sc".to_vec(),
                    Value::Blob(b"1".to_vec()),
                ),
            ]);
            disk.commit(&updates, &[]).unwrap();
        }

        // 2. Migrate Phase 1 redb -> PostgreSQL (dry-run + commit).
        let fixture = pg::Fixture::new();
        let dry = migrate_redb_to_pg(&MigrateOptions {
            database: redb_path.clone(),
            postgres: fixture.config(),
            dry_run: true,
            overwrite: false,
        })
        .unwrap();
        assert_eq!((dry.accounts, dry.characters, dry.shared_stashes), (1, 1, 1));
        let committed = migrate_redb_to_pg(&MigrateOptions {
            database: redb_path,
            postgres: fixture.config(),
            dry_run: false,
            overwrite: false,
        })
        .unwrap();
        assert_eq!(committed.inserted, dry.total_rows);
        assert_eq!(committed.conflicts, 0);

        // 3. Boot Phase 2 in-process link store (ZERO TCP listener) + QUIC gateway.
        let journal = dir.path().join("journal");
        let mirror = dir.path().join("mirror.log");
        std::fs::create_dir_all(&journal).unwrap();
        let settings = Settings {
            dir: journal,
            mirror: Box::new(FsMirror::new(mirror)),
            clock: Box::new(SystemClock::new()),
            policy: Policy::REMOTE,
            restore_generation: None,
        };
        let p2_service = start_link(
            fixture.config(),
            Namespace::Native34,
            EXTENDED_VERSION,
            settings,
        )
        .unwrap();
        assert!(
            p2_service.bound_address().is_none(),
            "link mode must not bind a TCP store listener"
        );
        let p2_stop = StopHandle::default();
        let p2_config = Config {
            characters: Some(p1_provider),
            rotw_enabled: true,
            policy: TransportPolicy::QuicOnly,
            bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            store_addr: "127.0.0.1:0".parse().unwrap(),
            claims: p2_service.claims(),
            link_hub: None,
            game_port: NonZeroU16::new(4000).unwrap(),
            realm: REALM.into(),
            advertise: Vec::new(),
            quic: Some(super::super::QuicConfig {
                identity: d2_transport::quic::Identity::generate_self_signed(&[
                    "gateway.test".into()
                ])
                .unwrap(),
                threads: 1,
                congestion: d2_transport::quic::CongestionControl::Cubic,
            }),
        };
        let p2_serving = Serving::bind_with_store(
            p2_config,
            p2_stop.clone(),
            IdentityPolicy::with_verifier(
                IdentityVerifier::with_backend(fake::FakeVm),
                p2_service.link(),
            ),
            Some(p2_service.store_handle()),
        )
        .unwrap();
        let p2_quic = p2_serving.quic();
        let p2_addr = p2_quic.local_addr().unwrap();
        let p2_fp = p2_quic.fingerprint();
        let p2_thread = thread::spawn(move || p2_serving.run());

        // 4. Log in to migrated account over QUIC BNCS, complete 0xE6, and verify EXTENDED_VERSION character!
        let mut client_cfg = ClientConfig::new(p2_addr)
            .with_policy(TransportPolicy::QuicOnly)
            .with_trust(ServerTrust::Pinned { fingerprint: p2_fp });
        client_cfg.timeout = TIMEOUT;
        let mut bncs = BncsSession::connect(client_cfg).unwrap();
        bncs.logon("migrated1", "fixture-secret").unwrap();
        let BncsServer::RealmIdentityProof(bs::RealmIdentityProof::Challenge { challenge }) = bncs
            .wait_for("identity challenge", bs::REALM_IDENTITY_PROOF_ID, TIMEOUT)
            .unwrap()
        else {
            panic!("expected 0xE6 challenge")
        };
        let proof = fake::present(&challenge, exporter(&bncs), USER, 5);
        bncs.send(bc::BncsClient::RealmIdentityProof(proof))
            .unwrap();
        assert_eq!(verdict(&mut bncs), RealmIdentityResult::Ok);
        let ticket = bncs.logon_realm(REALM).unwrap();
        let mut mcp = McpSession::connect_via(&bncs, &ticket).unwrap();
        let chars = mcp.char_list2(8).unwrap();
        assert_eq!(chars.len(), 1, "expected migrated character in roster");
        assert_eq!(chars[0].name, "River");

        drop(mcp);
        drop(bncs);
        p2_stop.request_stop();
        p2_thread.join().unwrap().unwrap();
        drop(p2_service);
    }
}
