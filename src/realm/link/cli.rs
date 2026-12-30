//! Command line for the link: the `serve-gateway` link flags, the shared database flags and the admin subcommands.

use std::{
    collections::BTreeSet,
    error::Error,
    ffi::OsString,
    fs, io,
    net::{SocketAddr, ToSocketAddrs},
    num::{NonZeroU16, NonZeroU32},
    path::{Component, Path, PathBuf},
};

use d2_link::LinkBundle;
use d2_transport::parse_fingerprint_hex;

use super::{
    hub::{EDITIONS_ALL, EDITIONS_NO_ROTW, empty_manifest_digest},
    keys::{self, Keys},
};
use crate::native::{
    self, Namespace,
    link_pg::{
        TxError, TxResult,
        bans::Bans,
        clock::SystemClock,
        hub::Settings,
        journal::{FsMirror, Mirror, hex},
        link::Link,
        model::{Ts, dev_menu_note_ok},
        tx::{
            Policy,
            admin::{DevMenuGrant, HostTarget, HostingRestored, NodeSpec, Revoked, UnbindOutcome},
        },
    },
    pg,
};
use crate::realm::gateway::ClassicPolicy;

mod classic;

pub(crate) use classic::ClassicCmd;
#[cfg(target_os = "linux")]
pub(super) use classic::Done;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
type Raw<'a> = &'a mut dyn FnMut() -> std::result::Result<OsString, String>;

/// The journal's off-box copy inside `--link-journal-mirror`.
const MIRROR_FILE: &str = "mirror.log";
const DEFAULT_MAX_SEATS: i32 = 64;
const HEARTBEAT_MS: u32 = d2_link::HEARTBEAT_INTERVAL_MS;

fn text(value: OsString, flag: &str) -> Result<String> {
    value
        .into_string()
        .map_err(|_| format!("expected a UTF-8 value for {flag}").into())
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<()> {
    if slot.replace(value).is_some() {
        return Err(format!("duplicate {flag}").into());
    }
    Ok(())
}

/// The account key `d2link` stores: the logon's trimmed lowercase spelling of the name.
fn canonical_account(name: &str) -> Result<String> {
    let key = name.trim().to_ascii_lowercase();
    if (1..=31).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        Ok(key)
    } else {
        Err("invalid value for --account".into())
    }
}

/// Splits a comma-separated account list into canonical keys; empty entries are skipped, a bad one is an error.
pub(crate) fn parse_dev_menu_accounts_list(raw: &str) -> std::result::Result<Vec<String>, String> {
    raw.split(',')
        .filter(|entry| !entry.trim().is_empty())
        .map(|entry| {
            canonical_account(entry).map_err(|_| {
                format!(
                    "invalid account {:?} in the dev menu account list",
                    entry.trim()
                )
            })
        })
        .collect()
}

#[cfg(unix)]
fn valid_unix_socket_dir(host: &str) -> bool {
    const MAX_UNIX_SOCKET_DIR_LEN: usize = 4096;
    if !host.starts_with('/')
        || host.len() > MAX_UNIX_SOCKET_DIR_LEN
        || host.contains("//")
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    // Check raw segments too because `Path::components` normalizes away interior `.`.
    let trimmed = host.strip_suffix('/').unwrap_or(host);
    if trimmed.is_empty()
        || trimmed[1..]
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    let mut components = Path::new(host).components();
    if components.next() != Some(Component::RootDir) {
        return false;
    }
    let mut has_normal = false;
    for component in components {
        let Component::Normal(_) = component else {
            return false;
        };
        has_normal = true;
    }
    has_normal
}

fn valid_host(host: &str) -> bool {
    #[cfg(unix)]
    if host.starts_with('/') {
        return valid_unix_socket_dir(host);
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    name.len() <= 253
        && !name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn hex_digest(value: OsString, flag: &str) -> Result<[u8; 32]> {
    parse_fingerprint_hex(&text(value, flag)?)
        .ok_or_else(|| format!("{flag} requires 64 hex digits").into())
}

/// `0b101`, `0x5` or `5`: the editions as `1 << (edition - 1)`, never empty and never beyond the three native ones.
fn edition_mask(value: &str) -> Result<u16> {
    let parsed = match value.get(..2) {
        Some("0b") => u16::from_str_radix(&value[2..], 2),
        Some("0x") => u16::from_str_radix(&value[2..], 16),
        _ => value.parse(),
    };
    match parsed {
        Ok(mask) if mask != 0 && mask & !EDITIONS_ALL == 0 => Ok(mask),
        _ => Err("--edition-mask requires a non-empty subset of the editions 0b111".into()),
    }
}

/// `path` as an absolute path whose existing prefixes are canonicalized before any `..` traversal,
/// matching POSIX lookup when a symlink points deeper in the tree (e.g. `/tmp/alias/..` where
/// `/tmp/alias -> /data/journal/sub` resolves to `/data/journal`).
fn resolved(path: &Path) -> io::Result<PathBuf> {
    let mut cur = PathBuf::new();
    for part in std::path::absolute(path)?.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if let Ok(real) = fs::canonicalize(&cur) {
                    cur = real;
                }
                cur.pop();
            }
            other => {
                cur.push(other);
                if let Ok(real) = fs::canonicalize(&cur) {
                    cur = real;
                }
            }
        }
    }
    Ok(cur)
}

/// The mirror is an independent copy: it never shares a directory with the journal it guards.
fn check_independent(journal_dir: &Path, mirror_dir: &Path) -> Result<()> {
    if resolved(journal_dir)? == resolved(mirror_dir)? {
        return Err(
            "--link-journal-mirror must be a different directory from --link-journal-dir".into(),
        );
    }
    Ok(())
}

/// The PostgreSQL flags, shared by `serve-gateway` and the admin subcommands.
#[derive(Default)]
pub(crate) struct DbArgs {
    pub postgres: bool,
    host: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    name: Option<String>,
    password_file: Option<PathBuf>,
}

impl DbArgs {
    /// Takes `flag` and its value when it is one of the database flags; `Ok(false)` when it is not.
    pub(crate) fn flag(&mut self, flag: &str, raw: Raw<'_>) -> Result<bool> {
        let mut value = || -> Result<String> { text(raw()?, flag) };
        match flag {
            "--postgres" if self.postgres => return Err("duplicate --postgres".into()),
            "--postgres" => self.postgres = true,
            "--db-host" => {
                let name = value()?;
                if !valid_host(&name) {
                    return Err(
                        "--db-host requires a hostname, IP address, or Unix socket directory path"
                            .into(),
                    );
                }
                set_once(&mut self.host, name, flag)?;
            }
            "--db-port" => {
                let number = value()?
                    .parse::<NonZeroU16>()
                    .map_err(|_| "--db-port requires a port from 1 to 65535")?;
                set_once(&mut self.port, number.get(), flag)?;
            }
            "--db-user" | "--db-name" => {
                let name = value()?;
                if name.trim().is_empty() || name.contains(char::is_control) {
                    return Err(format!("invalid value for {flag}").into());
                }
                let slot = if flag == "--db-user" {
                    &mut self.user
                } else {
                    &mut self.name
                };
                set_once(slot, name, flag)?;
            }
            "--db-password-file" => {
                set_once(&mut self.password_file, PathBuf::from(raw()?), flag)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Whether any `--db-*` option was given (they all need `--postgres`).
    pub(crate) fn has_options(&self) -> bool {
        self.host.is_some()
            || self.port.is_some()
            || self.user.is_some()
            || self.name.is_some()
            || self.password_file.is_some()
    }

    pub(crate) fn into_config(self) -> Result<pg::Config> {
        Ok(pg::Config {
            host: self.host.ok_or("--postgres requires --db-host")?,
            port: self.port.unwrap_or(5432),
            user: self.user.ok_or("--postgres requires --db-user")?,
            database: self.name.ok_or("--postgres requires --db-name")?,
            password_file: self.password_file,
        })
    }
}

// ---- serve-gateway link flags --------------------------------------------------------------------------------------

/// The link flags as given on the command line.
#[derive(Default)]
pub(crate) struct LinkArgs {
    pub bind: Option<SocketAddr>,
    pub public_endpoint: Option<String>,
    pub require_identity: bool,
    pub journal_dir: Option<PathBuf>,
    pub journal_mirror: Option<PathBuf>,
    pub restore_recovery: bool,
    pub restore_generation: Option<i64>,
    pub ticket_key_dir: Option<PathBuf>,
    manifest: Option<[u8; 32]>,
    data_hash: Option<[u8; 32]>,
    edition_mask: Option<u16>,
    dev_menu_accounts: BTreeSet<String>,
    classic_seats: bool,
    classic_edition3: Option<bool>,
    classic_dev_menu_accounts: BTreeSet<String>,
    realm_proof_bans: Option<PathBuf>,
}

impl LinkArgs {
    /// Takes `flag` when it is a link flag; `Ok(false)` when it is not.
    pub(crate) fn flag(&mut self, flag: &str, raw: Raw<'_>) -> Result<bool> {
        match flag {
            "--link-bind" => {
                let address: SocketAddr = text(raw()?, flag)?.parse()?;
                d2_transport::udp::validate_endpoint_ip(address.ip())?;
                set_once(&mut self.bind, address, flag)?;
            }
            "--link-public-endpoint" => {
                let endpoint = text(raw()?, flag)?;
                let (host, port) = d2_transport::udp::parse_host_port(&endpoint, 0)
                    .map_err(|_| "--link-public-endpoint requires a host:port")?;
                if port == 0
                    || endpoint != endpoint.trim()
                    || host.chars().any(char::is_control)
                {
                    return Err("--link-public-endpoint requires a host:port".into());
                }
                set_once(&mut self.public_endpoint, endpoint, flag)?;
            }
            "--require-identity" if self.require_identity => {
                return Err("duplicate --require-identity".into());
            }
            "--require-identity" => self.require_identity = true,
            "--link-journal-dir" => set_once(&mut self.journal_dir, PathBuf::from(raw()?), flag)?,
            "--link-journal-mirror" => {
                set_once(&mut self.journal_mirror, PathBuf::from(raw()?), flag)?;
            }
            "--restore-recovery" if self.restore_recovery => {
                return Err("duplicate --restore-recovery".into());
            }
            "--restore-recovery" => self.restore_recovery = true,
            "--restore-generation" => {
                let generation = text(raw()?, flag)?
                    .parse::<NonZeroU32>()
                    .map_err(|_| "--restore-generation requires a positive integer")?;
                set_once(
                    &mut self.restore_generation,
                    i64::from(generation.get()),
                    flag,
                )?;
            }
            "--ticket-key-dir" => set_once(&mut self.ticket_key_dir, PathBuf::from(raw()?), flag)?,
            "--manifest-sha256" => set_once(&mut self.manifest, hex_digest(raw()?, flag)?, flag)?,
            "--data-hash" => set_once(&mut self.data_hash, hex_digest(raw()?, flag)?, flag)?,
            "--edition-mask" => {
                set_once(
                    &mut self.edition_mask,
                    edition_mask(&text(raw()?, flag)?)?,
                    flag,
                )?;
            }
            "--dev-menu-accounts" => {
                let list = text(raw()?, flag)?;
                self.dev_menu_accounts
                    .extend(parse_dev_menu_accounts_list(&list)?);
            }
            "--classic-dev-menu-accounts" => {
                let list = text(raw()?, flag)?;
                self.classic_dev_menu_accounts
                    .extend(parse_dev_menu_accounts_list(&list)?);
            }
            "--classic-seats" if self.classic_seats => {
                return Err("duplicate --classic-seats".into());
            }
            "--classic-seats" => self.classic_seats = true,
            "--classic-edition3" => {
                let on = match text(raw()?, flag)?.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => return Err("--classic-edition3 must be on or off".into()),
                };
                set_once(&mut self.classic_edition3, on, flag)?;
            }
            "--realm-proof-bans" => {
                set_once(&mut self.realm_proof_bans, PathBuf::from(raw()?), flag)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The terms for 1.14d players; `None` is off. The setting alone changes nothing, so one flag turns all of it off.
    fn classic(&self) -> Option<ClassicPolicy> {
        if !self.classic_seats {
            if self.classic_edition3.is_some() {
                eprintln!("warning: --classic-edition3 does nothing without --classic-seats");
            }
            if !self.classic_dev_menu_accounts.is_empty() {
                eprintln!(
                    "warning: --classic-dev-menu-accounts does nothing without --classic-seats"
                );
            }
            return None;
        }
        let mut policy = ClassicPolicy::default();
        if let Some(edition3) = self.classic_edition3 {
            policy.edition3 = edition3;
        }
        Some(policy)
    }

    /// Validates the combination. `postgres`, `quic_identity` and `rotw_enabled` say what the rest of the command line gave.
    pub(crate) fn finish(
        self,
        postgres: bool,
        quic_identity: bool,
        rotw_enabled: bool,
        mods_dir: Option<&Path>,
    ) -> Result<Option<LinkServe>> {
        let classic = self.classic();
        let Some(bind) = self.bind else {
            if classic.is_some() {
                return Err(
                    "--classic-seats requires --link-bind (with its QUIC lobby and required identity)"
                        .into(),
                );
            }
            if self.realm_proof_bans.is_some() {
                return Err(
                    "--realm-proof-bans requires --link-bind (identities live in the d2link store)"
                        .into(),
                );
            }
            if self.require_identity {
                return Err(
                    "--require-identity requires --link-bind (account bindings live in the d2link store)"
                        .into(),
                );
            }
            if self.public_endpoint.is_some()
                || self.journal_dir.is_some()
                || self.journal_mirror.is_some()
                || self.restore_recovery
                || self.restore_generation.is_some()
                || self.ticket_key_dir.is_some()
                || self.manifest.is_some()
                || self.data_hash.is_some()
                || self.edition_mask.is_some()
                || !self.dev_menu_accounts.is_empty()
                || !self.classic_dev_menu_accounts.is_empty()
            {
                return Err("the link options require --link-bind".into());
            }
            return Ok(None);
        };
        #[cfg(not(feature = "quic"))]
        {
            let _ = bind;
            Err::<(), _>("--link-bind requires a build with the quic feature")?;
        }
        if !postgres {
            return Err("--link-bind requires --postgres".into());
        }
        if !quic_identity {
            return Err(
                "--link-bind requires a QUIC identity (--quic-only with --quic-cert and --quic-key, or --quic-identity)"
                    .into(),
            );
        }
        let journal_dir = self
            .journal_dir
            .ok_or("--link-bind requires --link-journal-dir")?;
        let journal_mirror = self
            .journal_mirror
            .ok_or("--link-bind requires --link-journal-mirror")?;
        check_independent(&journal_dir, &journal_mirror)?;
        let manifest = match (self.manifest, mods_dir) {
            (Some(digest), _) => digest,
            (None, Some(dir)) => {
                crate::realm::gateway::characters::active_mod_manifest_digest(dir)?
            }
            (None, None) => empty_manifest_digest(),
        };
        let editions = match (self.edition_mask, rotw_enabled) {
            (Some(mask), true) => mask,
            (Some(mask), false) if mask & !EDITIONS_NO_ROTW == 0 => mask,
            (Some(_), false) => {
                return Err(
                    "--edition-mask offers Reign of the Warlock but --no-rotw is set".into(),
                );
            }
            (None, true) => EDITIONS_ALL,
            (None, false) => EDITIONS_NO_ROTW,
        };
        let restore_generation = match (self.restore_recovery, self.restore_generation) {
            (true, Some(generation)) => Some(generation),
            (false, None) => None,
            (true, None) => return Err("--restore-recovery requires --restore-generation".into()),
            (false, Some(_)) => {
                return Err("--restore-generation requires --restore-recovery".into());
            }
        };
        Ok(Some(LinkServe {
            bind,
            public_endpoint: self.public_endpoint,
            journal_dir,
            journal_mirror,
            restore_generation,
            ticket_key_dir: self.ticket_key_dir,
            manifest,
            data_hash: self.data_hash,
            editions,
            dev_menu_accounts: self.dev_menu_accounts,
            classic,
            classic_dev_menu_accounts: self.classic_dev_menu_accounts,
            realm_proof_bans: self.realm_proof_bans,
        }))
    }
}

/// Link mode: the hub, its `:6114` endpoint and the journal. It makes the gateway identity proof mandatory.
pub(crate) struct LinkServe {
    pub bind: SocketAddr,
    pub public_endpoint: Option<String>,
    pub journal_dir: PathBuf,
    pub journal_mirror: PathBuf,
    pub restore_generation: Option<i64>,
    pub ticket_key_dir: Option<PathBuf>,
    pub manifest: [u8; 32],
    pub data_hash: Option<[u8; 32]>,
    pub editions: u16,
    pub dev_menu_accounts: BTreeSet<String>,
    /// `--classic-seats`: what 1.14d players may do.
    pub classic: Option<ClassicPolicy>,
    pub classic_dev_menu_accounts: BTreeSet<String>,
    pub realm_proof_bans: Option<PathBuf>,
}

/// The journal's copy in a directory of its own: every entry is appended and fsynced before the hub goes on.
struct DirMirror(FsMirror);

impl DirMirror {
    fn open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        Ok(Self(FsMirror::new(dir.join(MIRROR_FILE))))
    }
}

impl Mirror for DirMirror {
    fn lines(&mut self) -> io::Result<Vec<String>> {
        self.0.lines()
    }

    fn append(&mut self, line: &str) -> io::Result<()> {
        self.0.append(line)
    }
}

pub(super) fn settings(
    dir: &Path,
    mirror: &Path,
    restore_generation: Option<i64>,
) -> Result<Settings> {
    check_independent(dir, mirror)?;
    fs::create_dir_all(dir)?;
    let opened_mirror = DirMirror::open(mirror)?;
    if fs::canonicalize(dir)? == fs::canonicalize(mirror)? {
        return Err(
            "--link-journal-mirror must be a different directory from --link-journal-dir".into(),
        );
    }
    Ok(Settings {
        dir: dir.to_owned(),
        mirror: Box::new(opened_mirror),
        clock: Box::new(SystemClock::new()),
        policy: Policy::REMOTE,
        bans: Bans::default(),
        restore_generation,
    })
}

impl LinkServe {
    pub(crate) fn settings(&self) -> Result<Settings> {
        let mut settings = settings(
            &self.journal_dir,
            &self.journal_mirror,
            self.restore_generation,
        )?;
        if let Some(path) = &self.realm_proof_bans {
            settings.bans = Bans::from_file(path)?;
        }
        Ok(settings)
    }

    /// The hub's compatibility terms: the realm's manifest and data hash, and the editions it serves.
    #[cfg(any(test, feature = "quic"))]
    pub(crate) fn hub_config(&self) -> super::HubConfig {
        super::HubConfig {
            expected_manifest: Some(self.manifest),
            expected_data_hash: self.data_hash,
            supported_editions: self.editions,
            dev_menu_accounts: self.dev_menu_accounts.clone(),
            classic_dev_menu_accounts: self.classic_dev_menu_accounts.clone(),
            ..super::HubConfig::default()
        }
    }
}

#[cfg(feature = "quic")]
pub(super) fn resolve_hub_addrs(
    public_endpoint: Option<&str>,
    local_addr: SocketAddr,
) -> Vec<SocketAddr> {
    if let Some(ep) = public_endpoint {
        let Ok((host, port)) = d2_transport::udp::parse_host_port(ep, local_addr.port()) else {
            return Vec::new();
        };
        if port == 0 {
            return Vec::new();
        }
        let Ok(addrs) = d2_transport::udp::resolve_host_port(&host, port) else {
            return Vec::new();
        };
        return addrs
            .into_iter()
            .map(d2_transport::udp::canonical_addr)
            .filter(|a| {
                a.port() != 0
                    && !a.ip().is_unspecified()
                    && d2_transport::udp::validate_endpoint_ip(a.ip()).is_ok()
            })
            .collect();
    }
    let local = d2_transport::udp::canonical_addr(local_addr);
    if local.port() != 0
        && !local.ip().is_unspecified()
        && d2_transport::udp::validate_endpoint_ip(local.ip()).is_ok()
    {
        vec![local]
    } else {
        Vec::new()
    }
}

/// The running hub: its endpoint and maintenance threads end with `shutdown`.
#[cfg(feature = "quic")]
pub(crate) struct LinkRuntime {
    pub hub: super::LinkHub,
    stop: crate::host::StopHandle,
    threads: Vec<std::thread::JoinHandle<()>>,
}

#[cfg(feature = "quic")]
impl LinkRuntime {
    /// Start the hub on `handle` and serve `d2-node/1` on `link.bind` with the gateway's own identity.
    pub(crate) fn start(
        link: &LinkServe,
        handle: native::LinkHandle,
        identity: d2_transport::quic::Identity,
        threads: usize,
        stop: &crate::host::StopHandle,
    ) -> io::Result<Self> {
        let hub = super::LinkHub::new(handle, link.ticket_key_dir.clone(), link.hub_config())?;
        if link.ticket_key_dir.is_none() {
            eprintln!("link: no --ticket-key-dir, no join tickets can be signed");
        }
        if link.classic.is_some() {
            let status = hub
                .link()
                .with(|link| link.classic_status())
                .map_err(|error| io::Error::other(error.to_string()))?;
            eprintln!("1.14d seats are on: {} live from before", status.leases);
        }
        let hub_fp = identity.fingerprint();
        let fingerprint = d2_transport::format_fingerprint_hex(&hub_fp);
        let endpoint = std::sync::Arc::new(super::endpoint::Endpoint::bind(
            link.bind, identity, threads, &hub,
        )?);
        let local_addr = endpoint.local_addr()?;
        let hub_endpoint = link
            .public_endpoint
            .clone()
            .unwrap_or_else(|| local_addr.to_string());
        let hub_addrs = resolve_hub_addrs(link.public_endpoint.as_deref(), local_addr);
        hub.set_public_info(hub_endpoint, hub_fp, hub_addrs);
        eprintln!("link endpoint listening {local_addr} {fingerprint}");
        eprintln!(
            "link mod manifest sha256 {}{}",
            d2_transport::format_fingerprint_hex(&link.manifest),
            if link.manifest == empty_manifest_digest() {
                " (empty)"
            } else {
                ""
            },
        );
        let serving = {
            let (endpoint, stop) = (std::sync::Arc::clone(&endpoint), stop.clone());
            std::thread::Builder::new()
                .name("link-endpoint".into())
                .spawn(move || {
                    if let Err(error) = endpoint.serve(&stop) {
                        eprintln!("link endpoint stopped: {error}");
                        stop.request_stop();
                    }
                })?
        };
        let threads = vec![serving, hub.spawn_maintenance(stop.clone())?];
        #[cfg(target_os = "linux")]
        let threads = match super::admin_socket::serve(&link.journal_dir, hub.clone(), stop.clone())
        {
            Ok(admin) => threads.into_iter().chain([admin]).collect(),
            // Serving players matters more; the admin command then says that the gateway has to be stopped.
            Err(error) => {
                eprintln!(
                    "link: no admin socket in {}, live node and hosting commands will not work: {error}",
                    link.journal_dir.display()
                );
                threads
            }
        };
        #[cfg(not(target_os = "linux"))]
        eprintln!("link: no admin socket on this platform, stop the gateway for admin commands");
        Ok(Self {
            hub,
            stop: stop.clone(),
            threads,
        })
    }

    pub(crate) fn shutdown(self) {
        self.stop.request_stop();
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

// ---- admin subcommands ---------------------------------------------------------------------------------------------

const ADMIN_SOCKET_FILE: &str = "admin.sock";

pub(crate) struct AdminJob {
    pub db: pg::Config,
    pub journal_dir: PathBuf,
    pub journal_mirror: PathBuf,
    pub cmd: AdminCmd,
}

pub(crate) enum AdminDispatch {
    Help,
    Db(Box<AdminJob>),
    LiveOnly { socket: PathBuf, cmd: LiveCmd },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MaintenanceAction {
    Pause,
    Resume,
    Status,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NodeAdd {
    pub id: String,
    pub fingerprint: [u8; 32],
    pub gsid: i32,
    pub tier: i16,
    pub max_seats: i32,
    pub lease_ttl_ms: i32,
    pub region: String,
    pub label: String,
    pub hub_endpoint: Option<String>,
    pub hub_fingerprint: Option<[u8; 32]>,
    pub bundle_out: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AdminCmd {
    NodeAdd(NodeAdd),
    NodeRekey {
        id: String,
        fingerprint: [u8; 32],
    },
    NodeRekeyFinish {
        id: String,
    },
    /// Runs in the gateway when one is running, offline otherwise.
    Live(LiveCmd),
    KeyStage {
        key_id: u8,
        dir: PathBuf,
    },
    KeyActivate {
        key_id: u8,
    },
    KeyRetire {
        key_id: u8,
    },
    KeyEmergency {
        key_id: u8,
    },
    AccountUnbind {
        account: String,
    },
    DevMenuGrant {
        account: String,
        note: Option<String>,
    },
    DevMenuRevoke {
        account: String,
    },
    DevMenuList,
}

/// The commands that must reach a running gateway: it executes them itself, over its admin socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LiveCmd {
    NodeRevoke {
        id: String,
    },
    HostingRevoke {
        target: HostTarget,
        note: Option<String>,
    },
    HostingRestore {
        target: HostTarget,
    },
    HostingList,
    Broadcast {
        message: String,
    },
    Maintenance(MaintenanceAction),
    Classic(ClassicCmd),
}

/// What a [`LiveCmd`] did. `Err` tells the operator why it changed nothing.
pub(super) type LiveOutcome = std::result::Result<(String, Revoked), String>;

/// The option that names this target.
fn target_flag(target: &HostTarget) -> String {
    match target {
        HostTarget::Account(name) => format!("--account {name}"),
        HostTarget::Node(id) => format!("--id {id}"),
    }
}

/// The commands that lift these blocks, one to a line.
fn restore_commands(blocks: &[HostTarget]) -> String {
    blocks
        .iter()
        .map(|block| format!("\n  hosting restore {}", target_flag(block)))
        .collect()
}

fn utc(at: Ts) -> String {
    let secs = at.0.div_euclid(1_000_000);
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from the day number (Howard Hinnant's `civil_from_days`).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

fn short_ids<'a>(ids: impl Iterator<Item = &'a [u8; 32]>) -> String {
    let ids: Vec<String> = ids.map(|id| hex(&id[..4])).collect();
    if ids.is_empty() {
        "-".to_owned()
    } else {
        ids.join(",")
    }
}

impl LiveCmd {
    /// Run the command; the caller that serves nodes still has to [`enforce`](super::LinkHub::enforce) the outcome.
    pub(super) fn run(&self, link: &mut Link<'_>) -> TxResult<LiveOutcome> {
        Ok(Ok(match self {
            Self::NodeRevoke { id } => {
                let revoked = link.node_revoke(id)?;
                let message = format!(
                    "node {id} revoked, {} lease(s) and {} game(s) ended",
                    revoked.leases.len(),
                    revoked.games.len()
                );
                (message, revoked)
            }
            Self::HostingRevoke { target, note } => {
                let out = link.hosting_revoke(target, note.as_deref())?;
                let mut message = format!(
                    "community hosting revoked ({}): account(s) {}, {} Battle.net identity(ies); \
                     {} node(s) revoked, {} lease(s) and {} game(s) ended",
                    target_flag(target),
                    or_dash(&out.accounts),
                    out.identities,
                    out.ended.nodes.len(),
                    out.ended.leases.len(),
                    out.ended.games.len()
                );
                if out.identities == 0 {
                    message.push_str(
                        "\nwarning: this account is not bound to a Battle.net identity, check the spelling; \
                         it is blocked by name, and the identity it binds later will be too",
                    );
                }
                for id in &out.others {
                    message.push_str(&format!(
                        "\nnot revoked: node {id} was enrolled under this name by another Battle.net identity; \
                         if that is the same player, also run\n  hosting revoke --id {id}"
                    ));
                }
                (message, out.ended)
            }
            Self::HostingRestore { target } => {
                let message = match link.hosting_restore(target)? {
                    HostingRestored::NotRevoked => {
                        "nothing to restore: community hosting was not revoked".to_owned()
                    }
                    HostingRestored::OtherBlocks(blocks) => {
                        return Ok(Err(format!(
                            "nothing was changed: {} has no block of its own and is barred by {} other(s), \
                             which may be about someone else. To lift one, run{}",
                            target_flag(target),
                            blocks.len(),
                            restore_commands(&blocks)
                        )));
                    }
                    HostingRestored::Restored {
                        block,
                        nodes,
                        remaining,
                    } => {
                        let mut message = format!(
                            "{} ({}), revoked node(s) {}",
                            if block {
                                "hosting block lifted"
                            } else {
                                "node revocation lifted"
                            },
                            target_flag(target),
                            or_dash(&nodes)
                        );
                        if remaining.is_empty() {
                            message.push_str(
                                "; the host has to enroll again (start hosting in the launcher)",
                            );
                        } else {
                            message.push_str(&format!(
                                "\nwarning: still barred by {} other block(s). To lift one, run{}",
                                remaining.len(),
                                restore_commands(&remaining)
                            ));
                        }
                        message
                    }
                };
                (message, Revoked::default())
            }
            Self::HostingList => {
                let list = link.hosting_list()?;
                let mut lines: Vec<String> = list
                    .blocks
                    .iter()
                    .map(|(b, accounts)| {
                        format!(
                            "hosting\t{}\t{}\taccounts={}\tidentities={}\t{}",
                            target_flag(&b.subject),
                            utc(b.revoked_at),
                            or_dash(accounts),
                            short_ids(b.identities.iter()),
                            b.note.as_deref().unwrap_or("-")
                        )
                    })
                    .collect();
                lines.extend(list.nodes.iter().map(|n| {
                    format!(
                        "node\t--id {}\t{}\taccounts={}\tidentities={}\tnode revoke",
                        n.node_id,
                        utc(n.revoked_at.unwrap_or_default()),
                        n.host_name,
                        short_ids(n.owner_identity_hash.iter())
                    )
                }));
                if lines.is_empty() {
                    lines.push("no community host is revoked".to_owned());
                }
                (lines.join("\n"), Revoked::default())
            }
            // A running gateway does not come this way: it still has sessions and seats to end.
            Self::Classic(cmd) => {
                return Ok(cmd
                    .run(link)?
                    .map(|done| (done.message, Revoked::default())));
            }
            Self::Broadcast { .. } | Self::Maintenance(_) => {
                return Ok(Err(
                    "broadcast and maintenance commands require a running gateway".to_owned(),
                ));
            }
        }))
    }
}

fn or_dash<T: AsRef<str>>(items: impl IntoIterator<Item = T>) -> String {
    let joined = items
        .into_iter()
        .map(|item| item.as_ref().to_owned())
        .collect::<Vec<_>>()
        .join(",");
    if joined.is_empty() {
        "-".to_owned()
    } else {
        joined
    }
}

/// Whether `first` starts an admin subcommand rather than a `serve-gateway` option.
pub(crate) fn is_admin(first: Option<&OsString>) -> bool {
    first.is_some_and(|arg| {
        [
            "node",
            "key",
            "account",
            "hosting",
            "dev-menu",
            "broadcast",
            "maintenance",
            "classic",
        ]
        .iter()
        .any(|group| arg == *group)
    })
}

/// `--flag value` pairs plus the database flags; a command takes what it knows and the rest is an error.
struct Opts {
    db: DbArgs,
    journal_dir: Option<PathBuf>,
    journal_mirror: Option<PathBuf>,
    pairs: Vec<(String, String)>,
}

impl Opts {
    fn parse(args: impl Iterator<Item = OsString>) -> Result<Self> {
        let mut args = args;
        let mut opts = Self {
            db: DbArgs::default(),
            journal_dir: None,
            journal_mirror: None,
            pairs: Vec::new(),
        };
        while let Some(arg) = args.next() {
            let flag = arg
                .to_str()
                .ok_or("expected a UTF-8 option name")?
                .to_owned();
            let mut raw = || {
                args.next()
                    .filter(|v| {
                        !v.is_empty() && v != "-h" && !v.as_encoded_bytes().starts_with(b"--")
                    })
                    .ok_or_else(|| format!("missing value for {flag}"))
            };
            if opts.db.flag(&flag, &mut raw)? {
                continue;
            }
            match flag.as_str() {
                "--link-journal-dir" => {
                    set_once(&mut opts.journal_dir, PathBuf::from(raw()?), &flag)?;
                }
                "--link-journal-mirror" => {
                    set_once(&mut opts.journal_mirror, PathBuf::from(raw()?), &flag)?;
                }
                _ if flag.starts_with("--") => {
                    let value = text(raw()?, &flag)?;
                    if opts.pairs.iter().any(|(name, _)| *name == flag) {
                        return Err(format!("duplicate {flag}").into());
                    }
                    opts.pairs.push((flag, value));
                }
                // An unrecognized argument may contain an inline password.
                _ => return Err("invalid d2-gateway option (see --help)".into()),
            }
        }
        Ok(opts)
    }

    fn take(&mut self, flag: &str) -> Option<String> {
        let at = self.pairs.iter().position(|(name, _)| name == flag)?;
        Some(self.pairs.remove(at).1)
    }

    fn required(&mut self, flag: &str) -> Result<String> {
        self.take(flag)
            .ok_or_else(|| format!("{flag} is required").into())
    }

    fn number<T: std::str::FromStr>(&mut self, flag: &str) -> Result<Option<T>> {
        self.take(flag)
            .map(|v| {
                v.parse::<T>()
                    .map_err(|_| format!("invalid value for {flag}").into())
            })
            .transpose()
    }

    fn fingerprint(&mut self, flag: &str) -> Result<Option<[u8; 32]>> {
        self.take(flag)
            .map(|v| {
                parse_fingerprint_hex(&v)
                    .ok_or_else(|| format!("{flag} requires 64 hex digits").into())
            })
            .transpose()
    }
}

fn note(value: String) -> Result<String> {
    let note = value.trim();
    if dev_menu_note_ok(note) {
        Ok(note.to_owned())
    } else {
        Err("invalid value for --note".into())
    }
}

fn node_id(opts: &mut Opts) -> Result<String> {
    opts.required("--id")
}

fn key_id(opts: &mut Opts) -> Result<u8> {
    match opts.number::<u8>("--key-id")? {
        Some(id) if id >= 1 => Ok(id),
        Some(_) => Err("--key-id must be 1 to 255".into()),
        None => Err("--key-id is required".into()),
    }
}

fn node_add(opts: &mut Opts) -> Result<NodeAdd> {
    let tier = match opts.take("--tier").as_deref() {
        None | Some("operator") => 1,
        Some("community") => 2,
        Some(_) => return Err("--tier must be operator or community".into()),
    };
    let region = match opts.take("--region") {
        Some(value) if !value.is_empty() => {
            if !d2_bnet::mcp_client::is_valid_region_id(&value) {
                return Err(
                    "--region requires 1..=16 lowercase ASCII letters, digits or hyphens".into(),
                );
            }
            value
        }
        _ => String::new(),
    };
    let label = match opts.take("--label") {
        Some(value) if !value.is_empty() => {
            if value.len() > 48 || value.chars().any(char::is_control) {
                return Err(
                    "--label requires 1..=48 UTF-8 bytes without control characters".into(),
                );
            }
            value
        }
        _ => String::new(),
    };
    let add = NodeAdd {
        id: node_id(opts)?,
        fingerprint: opts.fingerprint("--fp")?.ok_or("--fp is required")?,
        gsid: opts.number("--gsid")?.ok_or("--gsid is required")?,
        tier,
        max_seats: opts.number("--max-seats")?.unwrap_or(DEFAULT_MAX_SEATS),
        lease_ttl_ms: opts
            .number("--lease-ttl-ms")?
            .unwrap_or(d2_link::REMOTE_LEASE_TTL_MS as i32),
        region,
        label,
        hub_endpoint: opts.take("--hub-endpoint"),
        hub_fingerprint: opts.fingerprint("--hub-fp")?,
        bundle_out: opts.take("--bundle-out").map(PathBuf::from),
    };
    if add.bundle_out.is_some() && (add.hub_endpoint.is_none() || add.hub_fingerprint.is_none()) {
        return Err("--bundle-out requires --hub-endpoint and --hub-fp".into());
    }
    if add.bundle_out.is_none() && (add.hub_endpoint.is_some() || add.hub_fingerprint.is_some()) {
        return Err("--hub-endpoint and --hub-fp are for --bundle-out".into());
    }
    Ok(add)
}

/// `--account NAME` or `--id NODE`: whom a hosting command is about.
fn host_target(opts: &mut Opts) -> Result<HostTarget> {
    match (opts.take("--account"), opts.take("--id")) {
        (Some(name), None) => Ok(HostTarget::Account(canonical_account(&name)?)),
        (None, Some(id)) => Ok(HostTarget::Node(id)),
        _ => Err("one of --account and --id is required".into()),
    }
}

fn next_path_flag(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<PathBuf> {
    let value = args
        .next()
        .filter(|v| !v.is_empty() && v != "-h" && !v.as_encoded_bytes().starts_with(b"--"))
        .ok_or_else(|| format!("missing value for {flag}"))?;
    Ok(PathBuf::from(value))
}

fn resolve_live_socket(socket: Option<PathBuf>, journal_dir: Option<PathBuf>) -> Result<PathBuf> {
    match (socket, journal_dir) {
        (Some(path), None) => Ok(path),
        (None, Some(dir)) => Ok(dir.join(ADMIN_SOCKET_FILE)),
        (Some(_), Some(_)) => Err("specify only one of --socket or --link-journal-dir".into()),
        (None, None) => Err("one of --socket or --link-journal-dir is required".into()),
    }
}

fn parse_broadcast(mut args: impl Iterator<Item = OsString>) -> Result<AdminDispatch> {
    let mut socket = None;
    let mut journal_dir = None;
    let mut message_flag = None;
    let mut positional = None;
    let mut end_of_flags = false;
    while let Some(arg) = args.next() {
        if !end_of_flags && arg.as_encoded_bytes().starts_with(b"-") {
            let flag = arg.to_str().ok_or("expected a UTF-8 option name")?;
            match flag {
                "-h" | "--help" => return Ok(AdminDispatch::Help),
                "--" => end_of_flags = true,
                "--socket" => set_once(&mut socket, next_path_flag(&mut args, flag)?, flag)?,
                "--link-journal-dir" => {
                    set_once(&mut journal_dir, next_path_flag(&mut args, flag)?, flag)?;
                }
                "--message" => {
                    let raw = args.next().ok_or("missing value for --message")?;
                    set_once(&mut message_flag, text(raw, flag)?, flag)?;
                }
                _ => return Err("invalid d2-gateway option (see --help)".into()),
            }
            continue;
        }
        let msg = text(arg, "broadcast message")?;
        if positional.replace(msg).is_some() {
            return Err("unexpected extra positional argument for broadcast".into());
        }
    }
    let socket = resolve_live_socket(socket, journal_dir)?;
    let message = match (message_flag, positional) {
        (Some(msg), None) | (None, Some(msg)) => msg,
        (Some(_), Some(_)) => {
            return Err("specify only one of --message or a positional message".into());
        }
        (None, None) => return Err("broadcast message is required".into()),
    };
    let bytes = crate::realm::gateway::chat::sanitize_system_broadcast(&message)?;
    Ok(AdminDispatch::LiveOnly {
        socket,
        cmd: LiveCmd::Broadcast {
            message: d2_bnet::wire::bytes_text(&bytes),
        },
    })
}

fn parse_maintenance(mut args: impl Iterator<Item = OsString>) -> Result<AdminDispatch> {
    let mut socket = None;
    let mut journal_dir = None;
    let mut action = None;
    while let Some(arg) = args.next() {
        if arg.as_encoded_bytes().starts_with(b"-") {
            let flag = arg.to_str().ok_or("expected a UTF-8 option name")?;
            match flag {
                "-h" | "--help" => return Ok(AdminDispatch::Help),
                "--socket" => set_once(&mut socket, next_path_flag(&mut args, flag)?, flag)?,
                "--link-journal-dir" => {
                    set_once(&mut journal_dir, next_path_flag(&mut args, flag)?, flag)?;
                }
                _ => return Err("invalid d2-gateway option (see --help)".into()),
            }
            continue;
        }
        let verb = text(arg, "maintenance subcommand")?;
        let parsed = match verb.as_str() {
            "pause" => MaintenanceAction::Pause,
            "resume" => MaintenanceAction::Resume,
            "status" => MaintenanceAction::Status,
            _ => {
                return Err(
                    "unknown maintenance subcommand: expected pause, resume, or status".into(),
                );
            }
        };
        if action.replace(parsed).is_some() {
            return Err("unexpected extra argument for maintenance".into());
        }
    }
    let action =
        action.ok_or("missing maintenance subcommand: expected pause, resume, or status")?;
    let socket = resolve_live_socket(socket, journal_dir)?;
    Ok(AdminDispatch::LiveOnly {
        socket,
        cmd: LiveCmd::Maintenance(action),
    })
}

pub(crate) fn parse_admin_dispatch(
    mut args: impl Iterator<Item = OsString>,
) -> Result<AdminDispatch> {
    let group = args.next().ok_or("missing command")?;
    match group.to_str() {
        Some("broadcast") => parse_broadcast(args),
        Some("maintenance") => parse_maintenance(args),
        _ => parse_admin(std::iter::once(group).chain(args))
            .map(|job| AdminDispatch::Db(Box::new(job))),
    }
}

/// `node|key|account|hosting|dev-menu|classic VERB [OPTIONS]`.
pub(crate) fn parse_admin(mut args: impl Iterator<Item = OsString>) -> Result<AdminJob> {
    let group = args.next().ok_or("missing command")?;
    let verb = args.next().ok_or("missing subcommand (see --help)")?;
    let (group, verb) = (
        group.into_string().map_err(|_| "invalid command")?,
        verb.into_string().map_err(|_| "invalid subcommand")?,
    );
    let mut opts = Opts::parse(args)?;
    let cmd = match (group.as_str(), verb.as_str()) {
        ("node", "add") => AdminCmd::NodeAdd(node_add(&mut opts)?),
        ("node", "rekey") => AdminCmd::NodeRekey {
            id: node_id(&mut opts)?,
            fingerprint: opts.fingerprint("--fp")?.ok_or("--fp is required")?,
        },
        ("node", "rekey-finish") => AdminCmd::NodeRekeyFinish {
            id: node_id(&mut opts)?,
        },
        ("node", "revoke") => AdminCmd::Live(LiveCmd::NodeRevoke {
            id: node_id(&mut opts)?,
        }),
        ("hosting", "revoke") => AdminCmd::Live(LiveCmd::HostingRevoke {
            target: host_target(&mut opts)?,
            note: opts.take("--note").map(note).transpose()?,
        }),
        ("hosting", "restore") => AdminCmd::Live(LiveCmd::HostingRestore {
            target: host_target(&mut opts)?,
        }),
        ("hosting", "list") => AdminCmd::Live(LiveCmd::HostingList),
        ("key", "stage") => AdminCmd::KeyStage {
            key_id: key_id(&mut opts)?,
            dir: PathBuf::from(opts.required("--ticket-key-dir")?),
        },
        ("key", "activate") => AdminCmd::KeyActivate {
            key_id: key_id(&mut opts)?,
        },
        ("key", "retire") => AdminCmd::KeyRetire {
            key_id: key_id(&mut opts)?,
        },
        ("key", "emergency") => AdminCmd::KeyEmergency {
            key_id: key_id(&mut opts)?,
        },
        ("account", "unbind") => AdminCmd::AccountUnbind {
            account: canonical_account(&opts.required("--account")?)?,
        },
        ("dev-menu", "grant") => AdminCmd::DevMenuGrant {
            account: canonical_account(&opts.required("--account")?)?,
            note: opts.take("--note").map(note).transpose()?,
        },
        ("dev-menu", "revoke") => AdminCmd::DevMenuRevoke {
            account: canonical_account(&opts.required("--account")?)?,
        },
        ("dev-menu", "list") => AdminCmd::DevMenuList,
        (group, verb) => match ClassicCmd::parse(group, verb, &mut opts)? {
            Some(cmd) => AdminCmd::Live(LiveCmd::Classic(cmd)),
            None => return Err("unknown subcommand (see --help)".into()),
        },
    };
    let Opts {
        db,
        journal_dir,
        journal_mirror,
        pairs,
    } = opts;
    if let Some((flag, _)) = pairs.first() {
        return Err(format!("unknown option {flag} for this command").into());
    }
    if !db.postgres {
        return Err("the admin commands require --postgres".into());
    }
    let journal_dir = journal_dir.ok_or("the admin commands require --link-journal-dir")?;
    let journal_mirror =
        journal_mirror.ok_or("the admin commands require --link-journal-mirror")?;
    check_independent(&journal_dir, &journal_mirror)?;
    Ok(AdminJob {
        db: db.into_config()?,
        journal_dir,
        journal_mirror,
        cmd,
    })
}

fn bundle_for(add: &NodeAdd) -> Result<Option<(LinkBundle, PathBuf)>> {
    let (Some(path), Some(endpoint), Some(hub_fp)) =
        (&add.bundle_out, &add.hub_endpoint, add.hub_fingerprint)
    else {
        return Ok(None);
    };
    let hub_addrs: Vec<SocketAddr> = endpoint
        .to_socket_addrs()
        .map_err(|error| format!("--hub-endpoint {endpoint}: {error}"))?
        .collect();
    let ttl = u32::try_from(add.lease_ttl_ms)?;
    let bundle = LinkBundle {
        version: d2_link::LINK_PROTOCOL_VERSION,
        node_id: add.id.clone(),
        gsid: u32::try_from(add.gsid)?,
        hub_addrs,
        hub_cert_sha256: hub_fp,
        node_cert_sha256: add.fingerprint,
        lease_ttl_ms: ttl,
        // A short lease (same-host nodes) gets the short margin.
        fence_margin_ms: if ttl <= d2_link::LOCAL_LEASE_TTL_MS {
            d2_link::LOCAL_FENCE_MARGIN_MS
        } else {
            d2_link::REMOTE_FENCE_MARGIN_MS
        },
        heartbeat_ms: HEARTBEAT_MS,
    };
    bundle.validate()?;
    Ok(Some((bundle, path.clone())))
}

/// Whether the key file of a failed `key_stage` can go: the record is certainly absent (`recorded` is `None` when unreadable).
pub(super) fn record_absent(error: &TxError, recorded: impl FnOnce() -> Option<bool>) -> bool {
    matches!(error, TxError::Refuse(_) | TxError::Invalid(_)) || recorded() == Some(false)
}

/// Generate the key file, record its public half, and keep the file unless the record is certainly absent.
pub(super) fn stage_key(link: &mut Link<'_>, dir: &Path, key_id: u8) -> Result<String> {
    let public = Keys::generate(dir, key_id)?;
    let Err(error) = link.key_stage(i16::from(key_id), &public) else {
        return Ok(format!("ticket key {key_id} staged"));
    };
    let path = keys::key_path(dir, key_id);
    let absent = record_absent(&error, || {
        let rows = link.read(|s| s.ticket_keys()).ok()?;
        Some(rows.iter().any(|row| row.key_id == i16::from(key_id)))
    });
    if absent {
        let _ = fs::remove_file(&path);
        return Err(error.into());
    }
    Err(format!(
        "ticket key {key_id} may be recorded ({error}); the private key file {} was kept: \
         reconcile it with d2link.ticket_keys before removing it",
        path.display()
    )
    .into())
}

fn unbind(link: &mut Link<'_>, account: &str) -> TxResult<String> {
    Ok(match link.unbind(account)? {
        UnbindOutcome::Unbound {
            named_hosting_block: false,
        } => format!("account {account} unbound from its Battle.net identity"),
        UnbindOutcome::Unbound {
            named_hosting_block: true,
        } => format!(
            "account {account} unbound from its Battle.net identity\n\
             warning: account {account} still carries a named hosting block; any Battle.net identity it binds next will be barred from community hosting. \
             If transferring this account to a different player, run:\n  \
             d2-gateway hosting restore --account {account}"
        ),
        UnbindOutcome::NotBound => format!("account {account} had no binding"),
    })
}

pub(crate) fn execute(link: &mut Link<'_>, cmd: &AdminCmd) -> Result<String> {
    Ok(match cmd {
        AdminCmd::NodeAdd(add) => {
            link.node_add(&NodeSpec {
                node_id: add.id.clone(),
                gsid: add.gsid,
                tier: add.tier,
                max_seats: add.max_seats,
                lease_ttl_ms: add.lease_ttl_ms,
                fingerprint: add.fingerprint,
                region: add.region.clone(),
                label: add.label.clone(),
            })?;
            format!("node {} added", add.id)
        }
        AdminCmd::NodeRekey { id, fingerprint } => {
            link.node_rekey(id, *fingerprint)?;
            format!("node {id} rekeyed, the old fingerprint stays as previous")
        }
        AdminCmd::NodeRekeyFinish { id } => {
            link.node_rekey_finish(id)?;
            format!("node {id} rekey finished, the previous fingerprint is gone")
        }
        AdminCmd::Live(cmd) => cmd.run(link)??.0,
        AdminCmd::KeyStage { key_id, dir } => stage_key(link, dir, *key_id)?,
        AdminCmd::KeyActivate { key_id } => {
            link.key_activate(i16::from(*key_id))?;
            format!("ticket key {key_id} activated")
        }
        AdminCmd::KeyRetire { key_id } => {
            link.key_retire(i16::from(*key_id))?;
            format!("ticket key {key_id} retired")
        }
        AdminCmd::KeyEmergency { key_id } => {
            link.key_emergency(i16::from(*key_id))?;
            format!("ticket key {key_id} marked compromised, offered seats revoked")
        }
        AdminCmd::AccountUnbind { account } => unbind(link, account)?,
        AdminCmd::DevMenuGrant { account, note } => {
            let outcome = match link.dev_menu_grant(account, note.as_deref())? {
                DevMenuGrant::Added => "added",
                DevMenuGrant::Updated => "note updated",
                DevMenuGrant::Unchanged => "unchanged",
            };
            format!("account {account} granted on database dev-menu allowlist ({outcome})")
        }
        AdminCmd::DevMenuRevoke { account } => {
            if link.dev_menu_revoke(account)? {
                format!(
                    "account {account} removed from database dev-menu allowlist (note: static --dev-menu-accounts / D2_GATEWAY_DEV_MENU_ACCOUNTS grants, if configured, still apply)"
                )
            } else {
                format!(
                    "account {account} was not on the database dev-menu allowlist (note: static --dev-menu-accounts / D2_GATEWAY_DEV_MENU_ACCOUNTS grants, if configured, still apply)"
                )
            }
        }
        AdminCmd::DevMenuList => {
            let rows = link.dev_menu_list()?;
            if rows.is_empty() {
                "no accounts on the database dev-menu allowlist (static --dev-menu-accounts / D2_GATEWAY_DEV_MENU_ACCOUNTS grants are not shown here)".to_owned()
            } else {
                rows.iter()
                    .map(|row| {
                        format!(
                            "{}\t{}\t{}\t{}",
                            row.account_key,
                            row.granted_at.0,
                            row.updated_at.0,
                            row.note.as_deref().unwrap_or("-")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        }
    })
}

pub(crate) fn run_admin_dispatch(job: AdminDispatch) -> Result<()> {
    match job {
        AdminDispatch::Help => Ok(()),
        AdminDispatch::Db(job) => run_admin(*job),
        AdminDispatch::LiveOnly { socket, cmd } => run_live_only(&socket, &cmd),
    }
}

fn run_live_only(socket: &Path, cmd: &LiveCmd) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        match super::admin_socket::send_to(socket, cmd) {
            Ok(Ok(message)) => {
                println!("{message}");
                Ok(())
            }
            Ok(Err(message)) => Err(message.into()),
            Err(error) => Err(error.into()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, cmd);
        Err("live admin socket commands are only supported on Linux".into())
    }
}

/// Run one admin command: a [`LiveCmd`] in the running gateway, if there is one, over its admin socket.
///
/// Everything else runs offline: it takes the hub's session lock, so the gateway must be stopped.
pub(crate) fn run_admin(job: AdminJob) -> Result<()> {
    // The account may be signed in, and only the gateway itself can end that.
    #[cfg(target_os = "linux")]
    let live = match &job.cmd {
        AdminCmd::Live(cmd) => Some(cmd.clone()),
        AdminCmd::AccountUnbind { account } => Some(LiveCmd::Classic(ClassicCmd::AccountUnbind {
            account: account.clone(),
        })),
        _ => None,
    };
    #[cfg(target_os = "linux")]
    if let Some(cmd) = &live
        && let Some(message) = super::admin_socket::send(&job.journal_dir, cmd)?
    {
        println!("{message}");
        return Ok(());
    }
    // Checked before anything is committed, so a bad bundle never follows a node that was added.
    let bundle = match &job.cmd {
        AdminCmd::NodeAdd(add) => bundle_for(add)?,
        _ => None,
    };
    let mut store = native::open_link_admin(
        job.db,
        Namespace::Native34,
        settings(&job.journal_dir, &job.journal_mirror, None)?,
    )
    .map_err(|error| match &job.cmd {
        AdminCmd::Live(_) => format!(
            "{error} ({})",
            if cfg!(target_os = "linux") {
                format!(
                    "no running gateway answered in {}: check --link-journal-dir",
                    job.journal_dir.display()
                )
            } else {
                "a running gateway takes no admin commands on this platform: stop it first".to_owned()
            }
        ),
        _ => error.to_string(),
    })?;
    let message = store.with_link(|link| Ok(execute(link, &job.cmd)))??;
    println!("{message}");
    if let Some((bundle, path)) = bundle {
        bundle.save_file(&path).map_err(|error| {
            format!("the node was added but the bundle was not written: {error}")
        })?;
        println!("bundle written to {}", path.display());
    }
    Ok(())
}
