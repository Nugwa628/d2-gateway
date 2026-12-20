//! `--quic-only` on the real binary: no TCP listener besides the loopback store, and a realm login over QUIC.

#![cfg(target_os = "linux")]

use std::{
    path::Path,
    process::{Command, Stdio},
};
#[cfg(feature = "quic")]
use std::{
    fs,
    io::{BufRead, BufReader},
    process::Child,
    sync::mpsc,
    thread,
    time::Duration,
};

#[cfg(feature = "quic")]
const TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(feature = "quic")]
struct Gateway(Child);

#[cfg(feature = "quic")]
impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(directory: &Path) -> Command {
    let mut gateway = Command::new(env!("CARGO_BIN_EXE_d2-gateway"));
    gateway
        .arg("--database")
        .arg(directory.join("realm.redb"))
        .args(["--store-bind", "127.0.0.1:0", "--exit-after", "120"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    gateway
}

#[cfg(not(feature = "quic"))]
#[test]
fn quic_only_fails_fast_without_the_quic_feature() {
    let directory = tempfile::tempdir().unwrap();
    let output = command(directory.path())
        .args(["--quic-only", "--quic-identity"])
        .arg(directory.path().join("gateway"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("quic feature"), "{stderr}");
    assert!(!directory.path().join("gateway.key").exists());
}

#[cfg(feature = "quic")]
mod quic {
    use super::*;
    use d2_bnet::session::{BncsSession, Config, McpSession};
    use d2_transport::{ServerTrust, TransportPolicy, parse_fingerprint_hex};
    use std::{collections::HashSet, net::SocketAddr};

    fn start(command: &mut Command) -> (Gateway, SocketAddr, [u8; 32]) {
        let mut gateway = Gateway(command.spawn().expect("start d2-gateway"));
        let stdout = gateway.0.stdout.take().unwrap();
        let (ready, receiver) = mpsc::channel();
        // Keep draining stdout so the child never blocks on a full pipe.
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                assert!(
                    !line.starts_with("gateway listening "),
                    "a quic-only gateway announced a TCP listener: {line}"
                );
                if let Some(rest) = line.strip_prefix("gateway quic listening ") {
                    let _ = ready.send(rest.to_owned());
                }
            }
        });
        let banner = receiver.recv_timeout(TIMEOUT).unwrap_or_else(|error| {
            panic!(
                "waiting for the QUIC listener ({error}), status {:?}",
                gateway.0.try_wait()
            )
        });
        let mut fields = banner.split_whitespace();
        let addr: SocketAddr = fields.next().unwrap().parse().unwrap();
        let fingerprint = parse_fingerprint_hex(fields.next().unwrap()).unwrap();
        assert!(fields.next().is_none(), "{banner}");
        (gateway, addr, fingerprint)
    }

    fn socket_inodes(pid: u32) -> HashSet<u64> {
        fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap()
            .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
            .filter_map(|target| {
                let target = target.to_string_lossy().into_owned();
                target
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .parse()
                    .ok()
            })
            .collect()
    }

    /// `(local address, state, inode)` of every row of `/proc/net/<table>` that this process owns.
    fn sockets(table: &str, inodes: &HashSet<u64>) -> Vec<(String, String)> {
        fs::read_to_string(format!("/proc/net/{table}"))
            .unwrap()
            .lines()
            .skip(1)
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                let inode: u64 = fields.get(9)?.parse().ok()?;
                inodes
                    .contains(&inode)
                    .then(|| (fields[1].to_owned(), fields[3].to_owned()))
            })
            .collect()
    }

    #[test]
    fn exposes_no_tcp_listener_and_serves_the_realm_over_quic() {
        let directory = tempfile::tempdir().unwrap();
        let mut gateway = command(directory.path());
        gateway
            .args(["--quic-only", "--bind", "127.0.0.1:0", "--quic-identity"])
            .arg(directory.path().join("gateway"))
            .args([
                "--realm",
                "Fixture",
                "--quic-threads",
                "1",
                "--quic-cc",
                "cubic",
            ]);
        let (child, addr, fingerprint) = start(&mut gateway);
        let key = directory.path().join("gateway.key");
        assert!(key.exists() && directory.path().join("gateway.crt").exists());

        let inodes = socket_inodes(child.0.id());
        const LISTEN: &str = "0A";
        let listening: Vec<_> = ["tcp", "tcp6"]
            .into_iter()
            .flat_map(|table| sockets(table, &inodes))
            .filter(|(_, state)| state == LISTEN)
            .collect();
        // Only the native store listens, on loopback.
        assert_eq!(listening.len(), 1, "{listening:?}");
        assert!(listening[0].0.starts_with("0100007F:"), "{listening:?}");
        let port = format!("{:04X}", addr.port());
        let udp: Vec<_> = ["udp", "udp6"]
            .into_iter()
            .flat_map(|table| sockets(table, &inodes))
            .collect();
        assert!(
            udp.iter()
                .any(|(local, _)| local.ends_with(&format!(":{port}"))),
            "no UDP socket on the QUIC port: {udp:?}"
        );
        // A TCP gateway would also accept connections on BNCS port 6112; QUIC-only must not bind it.
        assert!(!listening.iter().any(|(local, _)| local.ends_with(":17E0")));

        let mut config = Config::new(addr)
            .with_policy(TransportPolicy::QuicOnly)
            .with_trust(ServerTrust::Pinned { fingerprint });
        config.timeout = TIMEOUT;
        let mut bncs = BncsSession::connect(config).unwrap();
        assert!(bncs.is_quic());
        bncs.create_account("binary1", "fixture-secret").unwrap();
        bncs.logon("binary1", "fixture-secret").unwrap();
        let ticket = bncs.logon_realm("Fixture").unwrap();
        let mut mcp = McpSession::connect_via(&bncs, &ticket).unwrap();
        assert!(mcp.is_quic());
        assert!(mcp.char_list2(8).unwrap().is_empty());
    }

    #[test]
    fn quic_options_validate_before_binding() {
        let directory = tempfile::tempdir().unwrap();
        let identity = directory.path().join("gateway");
        let identity = identity.to_str().unwrap();
        let only = ["--quic-only", "--quic-identity", identity];
        let cases: Vec<(Vec<&str>, &str)> = vec![
            (vec!["--quic-identity", identity], "require --quic-only"),
            (vec!["--quic-only"], "--quic-only requires --quic-cert"),
            (
                vec!["--quic-only", "--quic-cert", "chain"],
                "--quic-only requires --quic-cert",
            ),
            (
                [&only[..], &["--quic-cc", "reno"]].concat(),
                "unknown congestion control",
            ),
            (
                [&only[..], &["--mcp-bind", "127.0.0.1:0"]].concat(),
                "conflicts with --quic-only",
            ),
            (
                [&only[..], &["--bind", "[ff02::1]:6112"]].concat(),
                "not a unicast",
            ),
            (
                [&only[..], &["--advertise", "255.255.255.255"]].concat(),
                "not a unicast",
            ),
            ([&only[..], &["--advertise", "0.0.0.0"]].concat(), "unicast"),
        ];
        for (args, expected) in cases {
            let output = command(directory.path()).args(&args).output().unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{args:?}");
            assert!(stderr.contains(expected), "{args:?}: {stderr}");
        }
        assert!(!directory.path().join("gateway.key").exists());
    }
}
