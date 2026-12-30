//! Rate limits of QUIC lobby connections: by address and IPv6 network, by connection and by account.

use std::{
    hash::Hash,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use d2_transport::{
    ConnId,
    limits::{
        AccountKey, AddrKey, ConnKey, Limiter, RATE_CHAT_PER_ACCOUNT, RATE_CREATE_GAME_PER_ACCOUNT,
        RATE_JOIN_GAME_PER_ACCOUNT, RATE_LOGIN_PER_ACCOUNT, RATE_LOGIN_PER_ADDR,
        RATE_LOGIN_PER_CONN, RATE_MCP_REOPEN_PER_CONN, RATE_REGISTER_PER_ADDR, Rate,
    },
};

const MAX_KEYS: usize = 65_536;
/// All of an IPv6 /56 and a /48 together: one customer often owns that many /64 networks.
const RATE_PER_V6_56: Rate = Rate::per_secs(60, 60);
const RATE_PER_V6_48: Rate = Rate::per_secs(200, 60);

/// Who a QUIC session belongs to. `peer` is the address at accept time, for the address buckets only.
#[derive(Clone)]
pub(super) struct Origin {
    pub conn: ConnId,
    pub peer: IpAddr,
    pub peer_port: u16,
    pub limits: Arc<Limits>,
}

impl Origin {
    pub(super) fn peer_addr(&self) -> Option<SocketAddr> {
        (self.peer_port != 0).then(|| SocketAddr::new(self.peer, self.peer_port))
    }
}

pub(super) struct Limits {
    login_addr: Bucket<AddrKey>,
    login_conn: Bucket<ConnKey>,
    login_account: Bucket<AccountKey>,
    classic_v6: V6Nets,
    register_addr: Bucket<AddrKey>,
    register_v6: V6Nets,
    register_conn: Bucket<ConnKey>,
    create_game: Bucket<AccountKey>,
    join_game: Bucket<AccountKey>,
    chat: Bucket<AccountKey>,
    #[cfg_attr(not(feature = "quic"), allow(dead_code))]
    mcp_reopen: Bucket<ConnKey>,
}

struct Bucket<K: Eq + Hash + Clone>(Mutex<Limiter<K>>);

impl<K: Eq + Hash + Clone> Bucket<K> {
    fn new(rate: Rate) -> Self {
        Self(Mutex::new(Limiter::new(rate, MAX_KEYS)))
    }

    fn admit(&self, key: K) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .check_now(key)
    }
}

/// Counts a peer against its IPv6 /56 and /48. IPv4 has the address buckets alone.
struct V6Nets {
    by_56: Bucket<u64>,
    by_48: Bucket<u64>,
}

impl V6Nets {
    fn new() -> Self {
        Self {
            by_56: Bucket::new(RATE_PER_V6_56),
            by_48: Bucket::new(RATE_PER_V6_48),
        }
    }

    fn admit(&self, peer: IpAddr) -> bool {
        match AddrKey::of(peer) {
            AddrKey::V4(_) => true,
            AddrKey::V6Prefix64(net) => {
                let by_56 = self.by_56.admit(net >> 8);
                let by_48 = self.by_48.admit(net >> 16);
                by_56 && by_48
            }
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            login_addr: Bucket::new(RATE_LOGIN_PER_ADDR),
            login_conn: Bucket::new(RATE_LOGIN_PER_CONN),
            login_account: Bucket::new(RATE_LOGIN_PER_ACCOUNT),
            classic_v6: V6Nets::new(),
            register_addr: Bucket::new(RATE_REGISTER_PER_ADDR),
            register_v6: V6Nets::new(),
            register_conn: Bucket::new(RATE_REGISTER_PER_ADDR),
            create_game: Bucket::new(RATE_CREATE_GAME_PER_ACCOUNT),
            join_game: Bucket::new(RATE_JOIN_GAME_PER_ACCOUNT),
            chat: Bucket::new(RATE_CHAT_PER_ACCOUNT),
            mcp_reopen: Bucket::new(RATE_MCP_REOPEN_PER_CONN),
        }
    }
}

impl Limits {
    pub(super) fn login_addr(&self, peer: IpAddr) -> bool {
        self.login_addr.admit(AddrKey::of(peer))
    }

    pub(super) fn login(&self, conn: ConnId, account: &str) -> bool {
        // Charge both buckets so a refusal by one does not hide the pressure on the other.
        let by_conn = self.login_conn.admit(ConnKey(conn));
        let by_account = self.login_account.admit(AccountKey::new(account));
        by_conn && by_account
    }

    /// One `0xE8` request. It counts as a login of its address.
    pub(super) fn classic_try(&self, origin: &Origin) -> bool {
        // Charge every bucket, as `login` does.
        let by_addr = self.login_addr(origin.peer);
        let by_conn = self.login_conn.admit(ConnKey(origin.conn));
        let by_net = self.classic_v6.admit(origin.peer);
        by_addr && by_conn && by_net
    }

    pub(super) fn register_addr(&self, peer: IpAddr) -> bool {
        self.register_addr.admit(AddrKey::of(peer))
    }

    /// One registration, whatever becomes of it.
    pub(super) fn register(&self, origin: &Origin) -> bool {
        // Charge every bucket, as `login` does.
        let by_addr = self.register_addr(origin.peer);
        let by_conn = self.register_conn.admit(ConnKey(origin.conn));
        let by_net = self.register_v6.admit(origin.peer);
        by_addr && by_conn && by_net
    }

    pub(super) fn create_game(&self, account: &str) -> bool {
        self.create_game.admit(AccountKey::new(account))
    }

    pub(super) fn join_game(&self, account: &str) -> bool {
        self.join_game.admit(AccountKey::new(account))
    }

    pub(super) fn chat(&self, account: &str) -> bool {
        self.chat.admit(AccountKey::new(account))
    }

    #[cfg_attr(not(feature = "quic"), allow(dead_code))]
    pub(super) fn mcp_reopen(&self, conn: ConnId) -> bool {
        self.mcp_reopen.admit(ConnKey(conn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_but_the_accept_path_reads_a_peer_address_or_trusts_a_fingerprint() {
        let sources = [
            ("gateway.rs", include_str!("../gateway.rs")),
            ("bncs.rs", include_str!("bncs.rs")),
            ("enroll.rs", include_str!("bncs/enroll.rs")),
            ("tickets.rs", include_str!("bncs/tickets.rs")),
            ("classic.rs", include_str!("bncs/classic.rs")),
            ("principal.rs", include_str!("bncs/principal.rs")),
            ("chat.rs", include_str!("chat.rs")),
            ("mcp.rs", include_str!("mcp.rs")),
            ("games.rs", include_str!("games.rs")),
            ("roster.rs", include_str!("roster.rs")),
            ("characters.rs", include_str!("characters.rs")),
            ("limits.rs", include_str!("limits.rs")),
            ("quic.rs", include_str!("quic.rs")),
        ];
        for (name, source) in sources {
            // Test modules may name the forbidden calls in order to ban them.
            let code = source.split("#[cfg(test)]\nmod ").next().unwrap();
            for banned in [".peer_addr(", "into_0rtt", ".peer_fingerprint("] {
                assert!(!code.contains(banned), "{name} uses {banned}");
            }
            let reads = code.matches(".remote_address(").count();
            assert_eq!(reads, usize::from(name == "quic.rs"), "{name}");
        }
    }

    #[test]
    fn address_buckets_fold_mapped_v4_and_v6_prefixes() {
        let limits = Limits::default();
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        let burst = RATE_LOGIN_PER_ADDR.burst as usize;
        let admitted = (0..burst * 2)
            .filter(|i| limits.login_addr(if i % 2 == 0 { v4 } else { mapped }))
            .count();
        assert_eq!(admitted, burst);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let admitted = (0..burst * 2)
            .filter(|i| limits.register_addr(if i % 2 == 0 { a } else { b }))
            .count();
        assert_eq!(admitted, RATE_REGISTER_PER_ADDR.burst as usize);
    }

    #[test]
    fn classic_requests_are_counted_for_the_whole_network_of_a_customer() {
        let admitted = |limits: &Limits, tries: u16, net: &dyn Fn(u16) -> [u16; 2]| {
            let from = |n| {
                let [c, d] = net(n);
                limits.classic_try(&Origin {
                    conn: ConnId::next(),
                    peer: std::net::Ipv6Addr::new(0x2001, 0xdb8, c, d, 0, 0, 0, 1).into(),
                    peer_port: 0,
                    limits: Arc::default(),
                })
            };
            (0..tries).filter(|n| from(*n)).count()
        };
        let limits = Limits::default();
        // A new /64 each time: first all of one /56, then all of one /48 and never the same /56.
        let in_56 = admitted(&limits, 120, &|n| [1, n]);
        // A few come back while a slow machine is still counting.
        let around = |rate: Rate| (rate.burst as usize)..(rate.burst as usize + 20);
        assert!(around(RATE_PER_V6_56).contains(&in_56), "{in_56}");
        let in_48 = admitted(&limits, 256, &|n| [2, n << 8]);
        assert!(around(RATE_PER_V6_48).contains(&in_48), "{in_48}");
        assert_eq!(admitted(&limits, 1, &|_| [3, 0]), 1, "a neighbour");
    }

    #[test]
    fn connection_and_account_buckets_are_independent() {
        let limits = Limits::default();
        let (first, second) = (ConnId::next(), ConnId::next());
        let per_conn = RATE_LOGIN_PER_CONN.burst as usize;
        let admitted = (0..per_conn * 2)
            .filter(|i| limits.login(first, &format!("acct{i}")))
            .count();
        assert_eq!(admitted, per_conn);
        assert!(limits.login(second, "other"));
        let per_account = RATE_LOGIN_PER_ACCOUNT.burst as usize;
        let admitted = (0..per_account * 2)
            .filter(|_| limits.login(ConnId::next(), " Shared "))
            .count();
        assert_eq!(admitted, per_account);
        assert!(!limits.login(ConnId::next(), "shared"));
    }

    #[test]
    fn game_chat_and_reopen_buckets_match_their_presets() {
        let limits = Limits::default();
        let conn = ConnId::next();
        let count = |rate: Rate, f: &dyn Fn() -> bool| (0..rate.burst * 2).filter(|_| f()).count();
        assert_eq!(
            count(RATE_CREATE_GAME_PER_ACCOUNT, &|| limits.create_game("Hero")),
            RATE_CREATE_GAME_PER_ACCOUNT.burst as usize
        );
        assert_eq!(
            count(RATE_JOIN_GAME_PER_ACCOUNT, &|| limits.join_game("Hero")),
            RATE_JOIN_GAME_PER_ACCOUNT.burst as usize
        );
        assert_eq!(
            count(RATE_CHAT_PER_ACCOUNT, &|| limits.chat("Hero")),
            RATE_CHAT_PER_ACCOUNT.burst as usize
        );
        assert_eq!(
            count(RATE_MCP_REOPEN_PER_CONN, &|| limits.mcp_reopen(conn)),
            RATE_MCP_REOPEN_PER_CONN.burst as usize
        );
        assert!(limits.mcp_reopen(ConnId::next()));
    }
}
