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
        Self::start_with(policy, None)
    }

    fn start_with(policy: TransportPolicy, classic: Option<super::bncs::ClassicPolicy>) -> Self {
        let service = crate::native::test_service();
        let config = Config {
            characters: None,
            rotw_enabled: true,
            classic,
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

    /// Everything an old client can see of `0xE8`: nothing.
    #[test]
    fn without_the_switch_a_device_message_is_ignored_or_ends_the_connection_unanswered() {
        let gateway = Gateway::start(TransportPolicy::QuicOnly);
        // Good and malformed bodies alike.
        let bodies: [&[u8]; 4] = [
            &[1, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0],
            &[1, 5],
            &[],
            &[9; 40],
        ];
        let raw = |body: &[u8]| bc::BncsClient::Other {
            id: 0xE8,
            body: body.to_vec(),
        };
        for body in bodies {
            let mut early = connect(&gateway);
            early.send(raw(body)).unwrap();
            assert!(early.ping().is_err(), "closed before a login");
        }
        let (mut bncs, nonce) = challenged(&gateway, "today1");
        let proof = fake::present(&nonce, exporter(&bncs), USER, 5);
        bncs.send(bc::BncsClient::RealmIdentityProof(proof))
            .unwrap();
        assert_eq!(verdict(&mut bncs), RealmIdentityResult::Ok);
        for body in bodies {
            bncs.send(raw(body)).unwrap();
        }
        bncs.ping().unwrap();
        assert!(bncs.take_unsolicited().is_empty());
        bncs.logon_realm(REALM).unwrap();
    }

    mod classic {
        use super::*;
        use d2_bnet::{
            device_auth::{DEVICE_AUTH_ID, DeviceRefusal, DeviceReply, DeviceRequest},
            session::RealmTicket,
        };
        use d2_tickets::{ProofBinding, SessionKey};

        struct Phone {
            bncs: BncsSession,
            nonce: [u8; 32],
        }

        fn ask(bncs: &mut BncsSession, request: DeviceRequest) -> DeviceReply {
            let BncsServer::DeviceAuth(reply) = bncs
                .request("device", request.into(), DEVICE_AUTH_ID)
                .unwrap()
            else {
                panic!("expected 0xE8")
            };
            reply
        }

        fn phone(gateway: &Gateway) -> Phone {
            let mut bncs = connect(gateway);
            let request = DeviceRequest::Announce {
                forms: 1,
                mod_channels: 1,
            };
            let DeviceReply::Announced { nonce, .. } = ask(&mut bncs, request) else {
                panic!("expected the nonce")
            };
            Phone { bncs, nonce }
        }

        impl Phone {
            fn bind(&mut self, key: &SessionKey, signer: &SessionKey) -> DeviceReply {
                let binding = ProofBinding {
                    exporter: exporter(&self.bncs),
                    nonce: self.nonce,
                };
                let request = DeviceRequest::ClassicBind {
                    session_key: key.public(),
                    signature: [0; 64],
                };
                let request = request
                    .signed(|part| signer.sign_classic_bind(&binding, part))
                    .unwrap();
                ask(&mut self.bncs, request)
            }

            fn realm(&mut self) -> McpSession {
                let client_token = self.bncs.client_token();
                let server = self.bncs.server_info().server_token;
                let request = bc::LogonRealmEx {
                    client_token,
                    realm_password_hash: d2_bnet::hash::realm_password_proof(client_token, server),
                    realm_title: REALM.into(),
                };
                let BncsServer::LogonRealmEx(reply) = self
                    .bncs
                    .request("realm logon", request.into(), 0x3E)
                    .unwrap()
                else {
                    panic!("expected the realm ticket")
                };
                let ticket = reply.ticket.clone().unwrap();
                let ticket = RealmTicket {
                    address: SocketAddr::from((ticket.ip_address.addr(), ticket.port.0)),
                    startup: reply.startup(true).unwrap(),
                    unique_name: ticket.unique_name,
                };
                McpSession::connect_via(&self.bncs, &ticket).unwrap()
            }
        }

        #[test]
        fn a_name_and_a_password_reach_the_lobby_without_an_identity_proof() {
            let gateway = Gateway::start_with(TransportPolicy::QuicOnly, Some(Default::default()));
            let key = SessionKey::from_seed(&[1; 32]);
            let mut first = phone(&gateway);
            let forged = first.bind(&key, &SessionKey::from_seed(&[2; 32]));
            let DeviceReply::Refused {
                reason: DeviceRefusal::BadProof,
                next_nonce: Some(next),
            } = forged
            else {
                panic!("{forged:?}")
            };
            first.nonce = next;
            assert_eq!(first.bind(&key, &key), DeviceReply::Bound);
            first
                .bncs
                .create_account("guest1", "fixture-secret")
                .unwrap();
            first.bncs.logon("guest1", "fixture-secret").unwrap();
            let mut mcp = first.realm();
            assert!(mcp.char_list2(8).unwrap().is_empty());
            assert!(first.bncs.take_unsolicited().is_empty(), "no 0xE6");
            assert_eq!(gateway.binding("guest1"), None);

            // The account is in use, for a D2R client too.
            let mut pc = connect(&gateway);
            let error = pc.logon("guest1", "fixture-secret").unwrap_err();
            assert!(
                error.to_string().contains("Account already in use."),
                "{error}"
            );
        }

        #[test]
        fn an_announced_client_that_binds_no_key_is_cut_off_at_the_password() {
            let gateway = Gateway::start_with(TransportPolicy::QuicOnly, Some(Default::default()));
            let mut client = phone(&gateway);
            assert!(
                client
                    .bncs
                    .create_account("guest1", "fixture-secret")
                    .is_err()
            );
            let mut client = phone(&gateway);
            assert!(client.bncs.logon("guest1", "fixture-secret").is_err());
            assert!(client.bncs.ping().is_err());
        }

        /// `(status, text)` of a refusal.
        fn refusal(error: RealmError) -> (u32, Option<String>) {
            let RealmError::Refused { code, info, .. } = error else {
                panic!("expected a refusal: {error}")
            };
            (code, info)
        }

        fn bound(gateway: &Gateway) -> Phone {
            let mut client = phone(gateway);
            let key = SessionKey::from_seed(&[1; 32]);
            assert_eq!(client.bind(&key, &key), DeviceReply::Bound);
            client
        }

        /// The operator's commands reach the lobby, the realm session and the login over the one database of a realm.
        #[cfg(target_os = "linux")]
        #[test]
        #[ignore = "requires a disposable local D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
        fn a_closed_and_a_banned_account_are_out_of_a_running_realm_and_stay_out() {
            use crate::{
                native::{Namespace, pg, start_link},
                realm::link::{
                    cli::{
                        AdminCmd, AdminJob, ClassicCmd, LinkRuntime, LinkServe, LiveCmd, run_admin,
                    },
                    empty_manifest_digest,
                },
            };
            use bs::{account_create, logon};
            use d2_transport::quic::Identity;

            let fixture = pg::Fixture::new();
            let dir = tempfile::tempdir().unwrap();
            let bans = dir.path().join("bans.txt");
            let banned: String = USER.iter().map(|byte| format!("{byte:02x}")).collect();
            std::fs::write(&bans, format!("# the realm\n{banned}\n")).unwrap();
            let serve = LinkServe {
                bind: "127.0.0.1:0".parse().unwrap(),
                public_endpoint: None,
                journal_dir: dir.path().join("journal"),
                journal_mirror: dir.path().join("mirror"),
                restore_generation: None,
                realm_proof_bans: Some(bans),
                ticket_key_dir: None,
                manifest: empty_manifest_digest(),
                data_hash: None,
                editions: 0b111,
                dev_menu_accounts: Default::default(),
                classic_dev_menu_accounts: Default::default(),
                classic: Some(Default::default()),
            };
            let admin = |cmd| {
                run_admin(AdminJob {
                    db: fixture.config(),
                    journal_dir: serve.journal_dir.clone(),
                    journal_mirror: serve.journal_mirror.clone(),
                    cmd,
                })
            };
            let close = |account: &str| {
                let account = account.to_owned();
                admin(AdminCmd::Live(LiveCmd::Classic(ClassicCmd::AccountClose {
                    account,
                })))
            };
            let running = || {
                let service = start_link(
                    fixture.config(),
                    Namespace::Native34,
                    d2_save::d2r::DEFAULT_VERSION,
                    serve.settings().unwrap(),
                )
                .unwrap();
                let stop = StopHandle::default();
                let identity = |name: &str| Identity::generate_self_signed(&[name.into()]).unwrap();
                let runtime =
                    LinkRuntime::start(&serve, service.link(), identity("hub.test"), 1, &stop)
                        .unwrap();
                let config = Config {
                    characters: None,
                    rotw_enabled: true,
                    classic: serve.classic,
                    policy: TransportPolicy::QuicOnly,
                    bind: "127.0.0.1:0".parse().unwrap(),
                    mcp_bind: "127.0.0.1:0".parse().unwrap(),
                    store_addr: "127.0.0.1:0".parse().unwrap(),
                    claims: service.claims(),
                    link_hub: Some(runtime.hub.clone()),
                    game_port: NonZeroU16::new(4000).unwrap(),
                    realm: REALM.into(),
                    advertise: Vec::new(),
                    quic: Some(super::super::super::QuicConfig {
                        identity: identity("gateway.test"),
                        threads: 1,
                        congestion: d2_transport::quic::CongestionControl::Cubic,
                    }),
                };
                let verifier = IdentityVerifier::with_backend(fake::FakeVm);
                let serving = Serving::bind_with_store(
                    config,
                    stop.clone(),
                    IdentityPolicy::with_verifier(verifier, service.link()),
                    Some(service.store_handle()),
                )
                .unwrap();
                let quic = serving.quic();
                let quic = Some((quic.local_addr().unwrap(), quic.fingerprint()));
                let gateway = Gateway {
                    link: service.link(),
                    _service: Box::new(service),
                    _dir: tempfile::tempdir().unwrap(),
                    tcp: None,
                    quic,
                    stop,
                    thread: Some(thread::spawn(move || serving.run())),
                };
                (gateway, runtime)
            };
            let sign_up = |gateway: &Gateway, account: &str| {
                let mut client = bound(gateway);
                client
                    .bncs
                    .create_account(account, "fixture-secret")
                    .unwrap();
                client.bncs.logon(account, "fixture-secret").unwrap();
                client
            };
            let refused = |bncs: &mut BncsSession, account: &str| {
                refusal(bncs.logon(account, "fixture-secret").unwrap_err())
            };
            let closed = (logon::CLOSED, Some("Account closed.".to_owned()));

            let (gateway, runtime) = running();
            let mut guest = sign_up(&gateway, "guest1");
            let mut lobby = guest.realm();
            assert!(lobby.char_list2(8).unwrap().is_empty());
            let mut other = sign_up(&gateway, "guest2");
            close("Guest1").unwrap_err();
            close("guest1").unwrap();
            assert!(guest.bncs.ping().is_err());
            assert!(lobby.char_list2(8).is_err());
            other.bncs.ping().unwrap();
            for mut bncs in [bound(&gateway).bncs, connect(&gateway)] {
                assert_eq!(refused(&mut bncs, "guest1"), closed);
            }
            let taken = bound(&gateway)
                .bncs
                .create_account("guest1", "fixture-secret")
                .unwrap_err();
            assert_eq!(refusal(taken), (account_create::EXISTS, None));
            drop(other);
            drop(gateway);
            runtime.shutdown();

            // Closed while the gateway is down, and both are still out after the start.
            close("guest2").unwrap();
            let (gateway, runtime) = running();
            for account in ["guest1", "guest2"] {
                assert_eq!(refused(&mut bound(&gateway).bncs, account), closed);
            }

            // A D2R player whose identity is on the list, at a 1.14d client.
            let (mut pc, nonce) = challenged(&gateway, "owner1");
            let proof = fake::present(&nonce, exporter(&pc), USER, 5);
            pc.send(bc::BncsClient::RealmIdentityProof(proof)).unwrap();
            assert_eq!(verdict(&mut pc), RealmIdentityResult::Ok);
            drop(pc);
            assert_eq!(
                refused(&mut bound(&gateway).bncs, "owner1"),
                (logon::CLOSED, Some("Account banned.".to_owned()))
            );
            drop(gateway);
            runtime.shutdown();
        }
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
            classic: None,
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
            bans: Default::default(),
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
            classic: None,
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

    #[test]
    #[ignore = "requires a disposable loopback D2_GATEWAY_TEST_PG_PORT with CREATEDB"]
    fn phase2_regions_community_enroll_punch_and_audit_end_to_end_on_pg16() {
        use std::{
            collections::BTreeSet,
            io::Write as _,
            net::Ipv4Addr,
            sync::{Arc, Condvar, Mutex},
            time::Instant,
        };

        use d2_bnet::{
            bncs_server::EnrollCommunityNodeError,
            mcp_client::{self as mc, char_flags, class},
            mcp_server as ms,
            session::NewGame,
        };
        use d2_link::{
            AuditChainBuilder, AuditEvent, AuditEventKind, LINK_PROTOCOL_VERSION, LinkBundle,
            PunchHint,
            control::{self as ctl, ControlFrame, CreateGameRequest, REQUEST_KIND_CREATE_GAME},
            read_control_frame, write_control_frame,
        };
        use d2_realm::GsEndpoint;
        use d2_tickets::{VerifyContext, VerifierKeys, encode_node_id, verify_ticket};
        use d2_transport::{
            JoinReach,
            quic::{ClientEndpointConfig, Identity, QuicConn, QuicEndpoint, QuicStream},
        };

        use crate::{
            native::{
                Namespace,
                link_pg::{
                    clock::SystemClock,
                    hub::Settings,
                    journal::FsMirror,
                    link::CommunityEnrollSpec,
                    tx::{Policy, admin::HOSTING_REVOKED},
                },
                pg,
                sha256::sha256,
                start_link,
            },
            realm::link::{
                Close, LinkHub,
                cli::{self, AdminCmd, LinkRuntime, LinkServe, NodeAdd},
            },
        };

        const MANIFEST: [u8; 32] = [0x42; 32];

        fn write_frame(stream: &mut QuicStream, frame: &ControlFrame) -> io::Result<()> {
            write_control_frame(stream, frame).map_err(|err| match err {
                d2_link::LinkError::Io(io_err) => io_err,
                other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
            })?;
            stream.flush()
        }

        fn read_frame(stream: &mut QuicStream) -> io::Result<ControlFrame> {
            stream.set_read_timeout(Some(TIMEOUT))?;
            read_control_frame(stream).map_err(|err| match err {
                d2_link::LinkError::Io(io_err) => io_err,
                other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
            })
        }

        fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
            let deadline = Instant::now() + TIMEOUT;
            while Instant::now() < deadline {
                if ready() {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
            panic!("timed out waiting for {what}");
        }

        #[derive(Default)]
        struct NodeSeen {
            creates: Vec<CreateGameRequest>,
            punch_hints: Vec<PunchHint>,
            closed: bool,
        }

        struct LiveNode {
            conn: QuicConn,
            seen: Arc<(Mutex<NodeSeen>, Condvar)>,
            welcome: ctl::Welcome,
            heartbeat_ack: ctl::HeartbeatAck,
            control_thread: Option<JoinHandle<()>>,
            uni_thread: Option<JoinHandle<()>>,
        }

        impl LiveNode {
            #[allow(clippy::too_many_arguments)]
            fn connect(
                hub: &LinkHub,
                hub_addr: SocketAddr,
                hub_fp: [u8; 32],
                node_id: &str,
                boot_id: [u8; 16],
                identity: &Identity,
                candidate: SocketAddr,
                max_seats: u16,
                active_key_id: u8,
            ) -> Self {
                let quic = QuicEndpoint::client(ClientEndpointConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    connect_timeout: TIMEOUT,
                    ..ClientEndpointConfig::default()
                })
                .unwrap();
                let trust = ServerTrust::Pinned {
                    fingerprint: hub_fp,
                };
                let conn = quic.connect_node(hub_addr, &trust, identity).unwrap();
                let mut stream = conn.open_bi().unwrap();
                let endpoint = GsEndpoint {
                    player_hosted: false,
                    candidates: vec![candidate],
                    node_cert_sha256: identity.fingerprint(),
                };
                write_frame(
                    &mut stream,
                    &ControlFrame::Hello(ctl::Hello {
                        version: LINK_PROTOCOL_VERSION,
                        node_id: node_id.to_owned(),
                        build: "pg16-e2e".into(),
                        protocol: u32::from(LINK_PROTOCOL_VERSION),
                        data_hash: [0; 32],
                        manifest: MANIFEST,
                        edition_mask: 0b111,
                        boot_id,
                        hello_nonce: boot_id,
                        attempt_no: 1,
                        incarnation: [0; 16],
                        resume_gen: 0,
                        max_seats,
                        endpoint: endpoint.clone(),
                        held: Vec::new(),
                    }),
                )
                .unwrap();
                let ControlFrame::Welcome(welcome) = read_frame(&mut stream).unwrap() else {
                    panic!("expected Welcome for {node_id}");
                };
                write_frame(
                    &mut stream,
                    &ControlFrame::Heartbeat(ctl::Heartbeat {
                        hb_seq: 1,
                        flags: 0,
                        games: Vec::new(),
                        seats: Vec::new(),
                        endpoint,
                    }),
                )
                .unwrap();
                let heartbeat_ack = loop {
                    match read_frame(&mut stream).unwrap() {
                        ControlFrame::HeartbeatAck(ack) => break ack,
                        ControlFrame::KeysUpdate { .. } => continue,
                        other => panic!("unexpected frame waiting for HeartbeatAck: {other:?}"),
                    }
                };
                write_frame(&mut stream, &ControlFrame::KeysAck { active_key_id }).unwrap();
                wait_until(&format!("{node_id} key ack"), || {
                    hub.online_node(node_id)
                        .is_some_and(|n| n.acked_key_ids.contains(&active_key_id))
                });

                let seen = Arc::new((Mutex::new(NodeSeen::default()), Condvar::new()));
                let control_thread = {
                    let seen = Arc::clone(&seen);
                    thread::spawn(move || {
                        let _ = stream.set_read_timeout(None);
                        let mut next_local_id = 1u16;
                        loop {
                            let Ok(frame) = read_control_frame(&mut stream) else {
                                break;
                            };
                            match frame {
                                ControlFrame::Request(body)
                                    if body.kind == REQUEST_KIND_CREATE_GAME =>
                                {
                                    let req =
                                        CreateGameRequest::decode_payload(&body.payload).unwrap();
                                    let local_id = next_local_id;
                                    next_local_id += 1;
                                    {
                                        let mut guard = seen.0.lock().unwrap();
                                        guard.creates.push(req.clone());
                                        seen.1.notify_all();
                                    }
                                    let _ = write_frame(
                                        &mut stream,
                                        &ControlFrame::GameOpen(ctl::GameOpen {
                                            game_uid: req.game_uid,
                                            local_id,
                                            mgen: 0,
                                            name: req.name,
                                            difficulty: req.difficulty,
                                            game_flags: req.game_flags,
                                            creator_level: req.creator_level,
                                            level_difference: req.level_difference,
                                            max_players: req.max_players,
                                        }),
                                    );
                                    let _ = write_frame(
                                        &mut stream,
                                        &ControlFrame::Reply(ctl::RpcBody {
                                            request_id: body.request_id,
                                            kind: REQUEST_KIND_CREATE_GAME,
                                            payload: Vec::new(),
                                        }),
                                    );
                                }
                                ControlFrame::SeatOffer(offer) => {
                                    let _ = write_frame(
                                        &mut stream,
                                        &ControlFrame::SeatOfferAck {
                                            lease_id: offer.lease_id,
                                            lease_epoch: offer.lease_epoch,
                                            ok: true,
                                        },
                                    );
                                }
                                ControlFrame::PunchHint(hint) => {
                                    let mut guard = seen.0.lock().unwrap();
                                    guard.punch_hints.push(hint);
                                    seen.1.notify_all();
                                }
                                _ => {}
                            }
                        }
                        let mut guard = seen.0.lock().unwrap();
                        guard.closed = true;
                        seen.1.notify_all();
                    })
                };
                let uni_thread = {
                    let conn = conn.clone();
                    thread::spawn(move || {
                        while let Ok(mut recv) = conn.accept_uni() {
                            let _ = recv.read_to_end(1024 * 1024, TIMEOUT);
                        }
                    })
                };
                Self {
                    conn,
                    seen,
                    welcome,
                    heartbeat_ack,
                    control_thread: Some(control_thread),
                    uni_thread: Some(uni_thread),
                }
            }

            fn send_uni(&self, bytes: &[u8]) {
                let mut uni = self.conn.open_uni(TIMEOUT).unwrap();
                uni.write_all(bytes).unwrap();
                uni.finish_and_drain(TIMEOUT).unwrap();
            }

            fn creates(&self) -> Vec<CreateGameRequest> {
                self.seen.0.lock().unwrap().creates.clone()
            }

            fn wait_punch_hint(&self) -> PunchHint {
                let deadline = Instant::now() + TIMEOUT;
                let (lock, cv) = &*self.seen;
                let mut guard = lock.lock().unwrap();
                loop {
                    if let Some(&hint) = guard.punch_hints.first() {
                        return hint;
                    }
                    let left = deadline.saturating_duration_since(Instant::now());
                    assert!(!left.is_zero(), "timed out waiting for PunchHint");
                    guard = cv.wait_timeout(guard, left).unwrap().0;
                }
            }

            fn wait_close_code(&self) -> u32 {
                let deadline = Instant::now() + TIMEOUT;
                let (lock, cv) = &*self.seen;
                let mut guard = lock.lock().unwrap();
                while !guard.closed {
                    let left = deadline.saturating_duration_since(Instant::now());
                    assert!(!left.is_zero(), "timed out waiting for node disconnect");
                    guard = cv.wait_timeout(guard, left).unwrap().0;
                }
                drop(guard);
                let mut code = None;
                wait_until("QUIC close code", || {
                    code = self.conn.close_code();
                    code.is_some()
                });
                code.unwrap()
            }
        }

        impl Drop for LiveNode {
            fn drop(&mut self) {
                self.conn.close(0, b"test done");
                if let Some(t) = self.control_thread.take() {
                    let _ = t.join();
                }
                if let Some(t) = self.uni_thread.take() {
                    let _ = t.join();
                }
            }
        }

        // Boot real PG16 fixture, in-process link store, LinkRuntime, and QUIC Gateway.
        let fixture = pg::Fixture::new();
        let dir = tempfile::tempdir().unwrap();
        let journal_dir = dir.path().join("journal");
        let journal_mirror = dir.path().join("mirror.log");
        let keys_dir = dir.path().join("ticket-keys");
        std::fs::create_dir_all(&journal_dir).unwrap();
        std::fs::create_dir_all(&keys_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let settings = Settings {
            dir: journal_dir.clone(),
            mirror: Box::new(FsMirror::new(journal_mirror.clone())),
            clock: Box::new(SystemClock::new()),
            policy: Policy::REMOTE,
            restore_generation: None,
            bans: Default::default(),
        };
        let service = start_link(
            fixture.config(),
            Namespace::Legacy,
            d2_save::d2r::DEFAULT_VERSION,
            settings,
        )
        .unwrap();

        // Stage & activate ticket signing key 1 and enroll 2 official tier-1 nodes in PG16.
        let fi_identity = Identity::generate_self_signed(&["fi-1.test".into()]).unwrap();
        let jp_identity = Identity::generate_self_signed(&["sirus-mint.test".into()]).unwrap();
        service
            .link()
            .with(|l| {
                cli::execute(
                    l,
                    &AdminCmd::KeyStage {
                        key_id: 1,
                        dir: keys_dir.clone(),
                    },
                )
                .unwrap();
                cli::execute(l, &AdminCmd::KeyActivate { key_id: 1 }).unwrap();
                cli::execute(
                    l,
                    &AdminCmd::NodeAdd(NodeAdd {
                        id: "fi-1".into(),
                        fingerprint: fi_identity.fingerprint(),
                        gsid: 10,
                        tier: 1,
                        max_seats: 64,
                        lease_ttl_ms: 30_000,
                        region: "eu-fi".into(),
                        label: "Finland".into(),
                        hub_endpoint: None,
                        hub_fingerprint: None,
                        bundle_out: None,
                    }),
                )
                .unwrap();
                cli::execute(
                    l,
                    &AdminCmd::NodeAdd(NodeAdd {
                        id: "sirus-mint".into(),
                        fingerprint: jp_identity.fingerprint(),
                        gsid: 11,
                        tier: 1,
                        max_seats: 64,
                        lease_ttl_ms: 30_000,
                        region: "jp-ok".into(),
                        label: "Okinawa".into(),
                        hub_endpoint: None,
                        hub_fingerprint: None,
                        bundle_out: None,
                    }),
                )
                .unwrap();
                Ok(())
            })
            .unwrap();

        let stop = StopHandle::default();
        let link_serve = LinkServe {
            bind: "127.0.0.1:0".parse().unwrap(),
            public_endpoint: None,
            journal_dir,
            journal_mirror,
            restore_generation: None,
            realm_proof_bans: None,
            ticket_key_dir: Some(keys_dir),
            manifest: MANIFEST,
            data_hash: None,
            editions: 0b111,
            dev_menu_accounts: BTreeSet::new(),
            classic_dev_menu_accounts: BTreeSet::new(),
            classic: None,
        };
        let hub_identity = Identity::generate_self_signed(&["hub.test".into()]).unwrap();
        let runtime = LinkRuntime::start(&link_serve, service.link(), hub_identity, 1, &stop)
            .unwrap();
        let hub_fp = runtime.hub.hub_fp().expect("hub_fp configured");
        let hub_addr: SocketAddr = runtime
            .hub
            .hub_endpoint()
            .expect("hub_endpoint configured")
            .parse()
            .unwrap();

        let gw_config = Config {
            characters: None,
            rotw_enabled: true,
            classic: None,
            policy: TransportPolicy::QuicOnly,
            bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            store_addr: "127.0.0.1:0".parse().unwrap(),
            claims: service.claims(),
            link_hub: Some(runtime.hub.clone()),
            game_port: NonZeroU16::new(4000).unwrap(),
            realm: REALM.into(),
            advertise: Vec::new(),
            quic: Some(super::super::QuicConfig {
                identity: Identity::generate_self_signed(&["gateway.test".into()]).unwrap(),
                threads: 1,
                congestion: d2_transport::quic::CongestionControl::Cubic,
            }),
        };
        let gw_serving = Serving::bind_with_store(
            gw_config,
            stop.clone(),
            IdentityPolicy::with_verifier(
                IdentityVerifier::with_backend(fake::FakeVm),
                service.link(),
            ),
            Some(service.store_handle()),
        )
        .unwrap();
        let gw_addr = gw_serving.quic().local_addr().unwrap();
        let gw_fp = gw_serving.quic().fingerprint();
        let gw_thread = thread::spawn(move || gw_serving.run());

        // 1. Official nodes connect over real QUIC d2-node/1 mTLS and receive D7 reflexive echo.
        let fi_cand: SocketAddr = "127.0.0.1:4101".parse().unwrap();
        let jp_cand: SocketAddr = "127.0.0.1:4102".parse().unwrap();
        let fi_node = LiveNode::connect(
            &runtime.hub,
            hub_addr,
            hub_fp,
            "fi-1",
            [0x11; 16],
            &fi_identity,
            fi_cand,
            64,
            1,
        );
        let jp_node = LiveNode::connect(
            &runtime.hub,
            hub_addr,
            hub_fp,
            "sirus-mint",
            [0x22; 16],
            &jp_identity,
            jp_cand,
            64,
            1,
        );
        for (name, node) in [("fi-1", &fi_node), ("sirus-mint", &jp_node)] {
            let observed = node
                .welcome
                .observed_addr
                .unwrap_or_else(|| panic!("{name} Welcome must echo observed_addr"));
            assert_eq!(observed.ip(), std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_ne!(observed.port(), 0);
            assert_eq!(
                node.heartbeat_ack.observed_addr,
                Some(observed),
                "{name} HeartbeatAck must echo observed_addr"
            );
        }

        // 2. BNCS 0xE7 enrollment: refused before 0xE6 proof, succeeds after proof, live cert reload.
        let client_ep = QuicEndpoint::client(ClientEndpointConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            connect_timeout: TIMEOUT,
            ..ClientEndpointConfig::default()
        })
        .unwrap();
        let client_udp_addr = client_ep.local_addr().unwrap();
        let mut client_cfg = ClientConfig::new(gw_addr)
            .with_policy(TransportPolicy::QuicOnly)
            .with_trust(ServerTrust::Pinned { fingerprint: gw_fp });
        client_cfg.timeout = TIMEOUT;
        client_cfg.quic_endpoint = Some(client_ep);
        let mut bncs = BncsSession::connect(client_cfg).unwrap();
        bncs.create_account("wave2c", "fixture-secret").unwrap();
        bncs.logon("wave2c", "fixture-secret").unwrap();
        let BncsServer::RealmIdentityProof(bs::RealmIdentityProof::Challenge { challenge }) = bncs
            .wait_for("identity challenge", bs::REALM_IDENTITY_PROOF_ID, TIMEOUT)
            .unwrap()
        else {
            panic!("expected 0xE6 challenge");
        };

        let comm_identity = Identity::generate_self_signed(&["comm-node.test".into()]).unwrap();
        let enroll_req = bc::EnrollCommunityNode {
            node_fp: comm_identity.fingerprint(),
            region: "eu-fi".into(),
            label: "Wave2C Host".into(),
            max_seats: 8,
            mod_manifest_sha256: MANIFEST,
        };
        bncs.send(bc::BncsClient::EnrollCommunityNode(enroll_req.clone()))
            .unwrap();
        let BncsServer::EnrollCommunityNode(bs::EnrollCommunityNode::Err {
            code: EnrollCommunityNodeError::IdentityRequired,
            ..
        }) = bncs
            .wait_for("enroll before proof", bs::ENROLL_COMMUNITY_NODE_ID, TIMEOUT)
            .unwrap()
        else {
            panic!("expected IdentityRequired when enrolling before 0xE6 proof");
        };

        let proof = fake::present(&challenge, exporter(&bncs), USER, 5);
        bncs.send(bc::BncsClient::RealmIdentityProof(proof))
            .unwrap();
        assert_eq!(verdict(&mut bncs), RealmIdentityResult::Ok);

        bncs.send(bc::BncsClient::EnrollCommunityNode(enroll_req))
            .unwrap();
        let BncsServer::EnrollCommunityNode(bs::EnrollCommunityNode::Ok {
            node_id: comm_node_id,
            gsid: comm_gsid,
            expires_at_unix,
            hub_endpoint: got_hub_endpoint,
            hub_fp: got_hub_fp,
            ticket_verify_key,
            bundle,
        }) = bncs
            .wait_for("enroll after proof", bs::ENROLL_COMMUNITY_NODE_ID, TIMEOUT)
            .unwrap()
        else {
            panic!("expected EnrollCommunityNode::Ok after 0xE6 proof");
        };
        assert!(comm_gsid > 0);
        assert_eq!(expires_at_unix, u64::MAX, "community nodes never expire");
        assert_eq!(got_hub_endpoint, hub_addr.to_string());
        assert_eq!(got_hub_fp, hub_fp);
        assert_eq!(
            ticket_verify_key,
            runtime.hub.active_ticket_verify_key().unwrap()
        );
        let parsed_bundle = LinkBundle::decode_text(&bundle).unwrap();
        assert_eq!(parsed_bundle.node_id, comm_node_id);
        assert_eq!(parsed_bundle.gsid, u32::from(comm_gsid));
        assert_eq!(parsed_bundle.hub_cert_sha256, hub_fp);
        assert_eq!(parsed_bundle.node_cert_sha256, comm_identity.fingerprint());
        assert_eq!(parsed_bundle.hub_addrs, vec![hub_addr]);

        // Connect the new tier-2 community node over live QUIC without restarting the gateway.
        let comm_boot_id = [0x33; 16];
        let comm_cand: SocketAddr = "127.0.0.1:4103".parse().unwrap();
        let comm_node = LiveNode::connect(
            &runtime.hub,
            parsed_bundle.hub_addrs[0],
            parsed_bundle.hub_cert_sha256,
            &parsed_bundle.node_id,
            comm_boot_id,
            &comm_identity,
            comm_cand,
            8,
            1,
        );
        let comm_online = runtime
            .hub
            .online_nodes()
            .into_iter()
            .find(|n| n.node_id == comm_node_id)
            .expect("community node online");
        assert_eq!(comm_online.tier, 2);
        assert!(
            comm_online.endpoint.player_hosted,
            "hub must force player_hosted=true for tier 2 even when Hello sent false"
        );

        // 3. MCP 0xE5 unconditional startup push, catalog buckets, and Auto official-only scheduler.
        let realm_ticket = bncs.logon_realm(REALM).unwrap();
        let mut mcp = McpSession::connect_via(&bncs, &realm_ticket).unwrap();
        let ms::McpServer::RealmRegions(ms::RealmRegions::RegionsCatalog { regions }) = mcp
            .wait_for("startup regions catalog", mc::REALM_REGIONS_ID, TIMEOUT)
            .unwrap()
        else {
            panic!("expected unconditional 0xE5 RegionsCatalog immediately after MCP Startup");
        };
        let eu_bucket = regions
            .iter()
            .find(|r| r.region_id == "eu-fi")
            .expect("eu-fi official bucket");
        assert_eq!(eu_bucket.label, "Finland");
        assert!(!eu_bucket.player_hosted);
        let jp_bucket = regions
            .iter()
            .find(|r| r.region_id == "jp-ok")
            .expect("jp-ok official bucket");
        assert_eq!(jp_bucket.label, "Okinawa");
        assert!(!jp_bucket.player_hosted);
        let comm_bucket = regions
            .iter()
            .find(|r| r.region_id == comm_node_id)
            .expect("community tier-2 bucket");
        assert_eq!(comm_bucket.tier, ms::REGION_TIER_COMMUNITY);
        assert!(comm_bucket.player_hosted);
        assert_eq!(comm_bucket.host_name, "wave2c");
        assert_eq!(comm_bucket.probe_addrs, vec![comm_cand]);
        assert_eq!(comm_bucket.free_seats, 8);

        mcp.char_create(class::AMAZON, char_flags::EXPANSION, "WaveHero")
            .unwrap();
        mcp.char_logon("WaveHero").unwrap();

        let auto_req_id = mcp.next_request_id();
        mcp.send_create_game_preference(
            auto_req_id,
            None,
            true,
            vec![
                ("jp-ok".into(), 8),
                ("eu-fi".into(), 240),
                (comm_node_id.clone(), 1),
            ],
        )
        .unwrap();
        mcp.create_game(&NewGame::normal("AutoOfficial", ""))
            .unwrap();
        assert_eq!(jp_node.creates().len(), 1);
        assert_eq!(jp_node.creates()[0].name, "AutoOfficial");
        assert!(fi_node.creates().is_empty());
        assert!(
            comm_node.creates().is_empty(),
            "Auto scheduling must never route to a tier-2 community node"
        );

        // 4. Explicit community routing, GameList + GameMeta, and JoinGame PunchHint verification.
        let comm_req_id = mcp.next_request_id();
        mcp.send_create_game_preference(comm_req_id, Some(comm_node_id.clone()), true, Vec::new())
            .unwrap();
        mcp.create_game(&NewGame::normal("CommGame", "")).unwrap();
        assert_eq!(comm_node.creates().len(), 1);
        assert_eq!(comm_node.creates()[0].name, "CommGame");

        let listed = mcp.game_list_filtered(mc::difficulty::NORMAL, "").unwrap();
        assert!(listed.iter().any(|g| g.game_name.as_deref() == Some("CommGame")));
        let ms::McpServer::RealmRegions(ms::RealmRegions::GameMeta { entries }) = mcp
            .wait_for("game list meta", mc::REALM_REGIONS_ID, TIMEOUT)
            .unwrap()
        else {
            panic!("expected 0xE5 GameMeta after GameList");
        };
        let comm_meta = entries
            .iter()
            .find(|e| e.game_name == "CommGame")
            .expect("CommGame in GameMeta");
        assert!(comm_meta.player_hosted);
        assert_eq!(comm_meta.host_name, "wave2c");

        // The admin CLI, on its own database configuration, revokes a host while this gateway keeps running.
        let host_identity = Identity::generate_self_signed(&["kill-node.test".into()]).unwrap();
        let spec = CommunityEnrollSpec {
            owner_identity_hash: [0x5C; 32],
            host_name: "killhost".into(),
            node_fp: host_identity.fingerprint(),
            region: "eu-fi".into(),
            label: "Kill Host".into(),
            max_seats: 8,
        };
        // As the host's logon does before it can enroll.
        service
            .link()
            .with(|l| l.bind("killhost", [0x5C; 32]))
            .unwrap();
        let enrolled = service
            .link()
            .with(|l| l.enroll_community_node(&spec))
            .unwrap();
        runtime.hub.reload_certs().unwrap();
        let connect = || {
            LiveNode::connect(
                &runtime.hub,
                hub_addr,
                hub_fp,
                &enrolled.node_id,
                [0x55; 16],
                &host_identity,
                "127.0.0.1:4104".parse().unwrap(),
                8,
                1,
            )
        };
        let host_node = connect();
        let request = mcp.next_request_id();
        mcp.send_create_game_preference(request, Some(enrolled.node_id.clone()), true, Vec::new())
            .unwrap();
        mcp.create_game(&NewGame::normal("KillGame", "")).unwrap();
        let names = |mcp: &mut McpSession| -> Vec<String> {
            mcp.game_list_filtered(mc::difficulty::NORMAL, "")
                .unwrap()
                .into_iter()
                .filter_map(|game| game.game_name)
                .collect()
        };
        assert!(names(&mut mcp).contains(&"KillGame".to_owned()));

        let db = fixture.config();
        let admin = |args: &[&str]| {
            let mut args: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
            for (flag, value) in [
                ("--db-host", db.host.as_str().into()),
                ("--db-port", db.port.to_string().into()),
                ("--db-user", db.user.as_str().into()),
                ("--db-name", db.database.as_str().into()),
                ("--link-journal-dir", link_serve.journal_dir.clone().into_os_string()),
                ("--link-journal-mirror", dir.path().join("mirror").into_os_string()),
            ] {
                args.extend([flag.into(), value]);
            }
            args.push("--postgres".into());
            cli::run_admin(cli::parse_admin(args.into_iter()).unwrap())
        };
        let started = Instant::now();
        admin(&["hosting", "revoke", "--account", "killhost", "--note", "e2e"]).unwrap();
        let answered = started.elapsed();
        assert_eq!(host_node.wait_close_code(), Close::Lrev.code());
        let closed = started.elapsed();
        eprintln!("live kill: command answered after {answered:?}, node saw LREV after {closed:?}");
        assert!(closed < Duration::from_secs(2), "{closed:?}");
        assert!(runtime.hub.online_node(&enrolled.node_id).is_none());
        assert!(!names(&mut mcp).contains(&"KillGame".to_owned()));
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(connect)).is_err());
        let again = service.link().with(|l| l.enroll_community_node(&spec));
        assert!(matches!(
            again,
            Err(crate::native::link_pg::TxError::Invalid(HOSTING_REVOKED))
        ));
        // The other nodes never noticed.
        assert!(runtime.hub.online_node("fi-1").is_some());
        assert!(runtime.hub.online_node("sirus-mint").is_some());
        admin(&["hosting", "list"]).unwrap();
        admin(&["hosting", "restore", "--account", "killhost"]).unwrap();
        service
            .link()
            .with(|l| l.enroll_community_node(&spec))
            .unwrap();
        drop(host_node);

        let (_game_ticket, join_ep) = mcp.join_game_with_endpoint("CommGame", "").unwrap();
        let join_ep = join_ep.expect("0xE4 JoinGameEndpoint");
        assert!(join_ep.player_hosted);
        assert_eq!(join_ep.reach, JoinReach::Punch);
        let raw_ticket = join_ep.ticket.expect("signed join ticket");
        let verifier = VerifierKeys::from_public_entries(&runtime.hub.public_keys()).unwrap();
        let verify_ctx = VerifyContext::new(
            encode_node_id(&comm_node_id).unwrap(),
            comm_identity.fingerprint(),
            u32::from(comm_gsid),
            comm_node.welcome.incarnation,
            runtime.hub.hub_unix_ms(),
        );
        let verified_ticket = verify_ticket(&raw_ticket, &verifier, &verify_ctx).unwrap();
        let hint = comm_node.wait_punch_hint();
        assert_eq!(hint.ticket_nonce_hash, sha256(&verified_ticket.body().nonce));
        assert_eq!(hint.punch_peer, client_udp_addr);

        // 5. D10 D2JR hash chain persistence and tamper disconnect on real PG16.
        let mut chain = AuditChainBuilder::new();
        let mut ev0 = AuditEvent::new(AuditEventKind::ItemDrop, 1_700_000_000_100, hint.game_uid);
        ev0.lease_id = hint.lease_id;
        ev0.character = "WaveHero".into();
        ev0.item_fingerprint = 0xfeed_face;
        ev0.amount_delta = 1;
        ev0.detail = b"soj".to_vec();
        let (_, wire0, _) = chain.push(&ev0).unwrap();
        comm_node.send_uni(&wire0);
        wait_until("first PG16 audit event", || {
            service
                .link()
                .with(|l| l.audit_events(&comm_node_id, comm_boot_id))
                .unwrap()
                .len()
                == 1
        });

        let mut ev1 = AuditEvent::new(AuditEventKind::GoldDelta, 1_700_000_000_200, hint.game_uid);
        ev1.lease_id = hint.lease_id;
        ev1.character = "WaveHero".into();
        ev1.amount_delta = 25_000;
        let (_, wire1, _) = chain.push(&ev1).unwrap();
        comm_node.send_uni(&wire1);
        wait_until("second PG16 audit event", || {
            service
                .link()
                .with(|l| l.audit_events(&comm_node_id, comm_boot_id))
                .unwrap()
                .len()
                == 2
        });

        let persisted = service
            .link()
            .with(|l| l.audit_events(&comm_node_id, comm_boot_id))
            .unwrap();
        assert_eq!(persisted.len(), 2);
        assert_eq!(persisted[0].seq, 0);
        assert_eq!(persisted[0].character_name, "WaveHero");
        assert_eq!(persisted[0].item_fingerprint, 0xfeed_face);
        assert_eq!(persisted[0].detail, b"soj");
        assert_eq!(persisted[1].seq, 1);
        assert_eq!(persisted[1].amount_delta, 25_000);

        let mut tampered = AuditChainBuilder::from_checkpoint(2, [0x99; 32]);
        let (_, bad_wire, _) = tampered
            .push(&AuditEvent::new(
                AuditEventKind::XpGain,
                1_700_000_000_300,
                hint.game_uid,
            ))
            .unwrap();
        comm_node.send_uni(&bad_wire);
        assert_eq!(comm_node.wait_close_code(), Close::Lpro.code());
        wait_until("tampered community node offline", || {
            runtime.hub.online_node(&comm_node_id).is_none()
        });
        let alerts = service
            .link()
            .with(|l| l.audit_alerts(Some(&comm_node_id)))
            .unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].alert_kind, "audit_chain_broken");
        assert_eq!(alerts[0].severity, "critical");
        assert_eq!(alerts[0].boot_id, Some(comm_boot_id));
        assert!(alerts[0].detail.contains("PrevHashMismatch"));

        drop(mcp);
        drop(bncs);
        drop(comm_node);
        drop(jp_node);
        drop(fi_node);
        runtime.shutdown();
        gw_thread.join().unwrap().unwrap();
        drop(service);
    }
}
