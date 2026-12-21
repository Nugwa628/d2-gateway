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
}
