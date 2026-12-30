mod host;
mod native;
mod realm;

use std::{
    collections::BTreeSet,
    env,
    error::Error,
    ffi::OsString,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    thread,
    time::Duration,
};

use d2_transport::{
    TransportPolicy,
    udp::{canonical_ip, check_bind_addr, validate_endpoint_ip},
};
use host::StopHandle;
use native::Backend;
use realm::{
    gateway::{self, Config, IdentityPolicy},
    link::cli::{self, AdminDispatch, DbArgs, LinkArgs, LinkServe},
};

const HELP: &str = "\
Usage: d2-gateway [serve-gateway] --database PATH [OPTIONS]
       d2-gateway [serve-gateway] --postgres --db-host HOST --db-user USER --db-name NAME [OPTIONS]
       d2-gateway migrate-redb-to-pg --database PATH --postgres --db-host HOST --db-user USER --db-name NAME [--db-port PORT] [--db-password-file PATH] [--dry-run] [--overwrite]

Host the account and realm lobby. Point serve-realm at the loopback store.

  --profile VERSION     Realm profile, 1.14d (default) or 3.4
  3.4 capabilities: realm-terror-zones-v1 shared-stash-v1
  --server-exe PATH     Character service executable (required for 3.4 only)
  --data-dir PATH       Installed server data (required for 3.4 only)
  --mods-dir PATH       Modular mods directory for 3.4 character service and save version (3.4 only)
  --no-rotw             Refuse Reign of the Warlock characters and games on a 3.4 realm
  --database PATH       Store accounts and saves in a local redb file
  --postgres            Store accounts and saves in PostgreSQL
  --db-host HOST        PostgreSQL hostname, IP address, or Unix socket directory path (required with --postgres)
  --db-port PORT        PostgreSQL port (default 5432)
  --db-user USER        PostgreSQL user (required with --postgres)
  --db-name NAME        PostgreSQL database (required with --postgres)
  --db-password-file PATH
                        Read the optional PostgreSQL password from a file
  --store-bind ADDR     Native store loopback IP:PORT (default 127.0.0.1:6380; unused in --link-bind mode,
                        where the store runs in-process)
  --bind ADDR:PORT      Account listener (default 127.0.0.1:6112; [::]:6112 with --quic-only)
  --mcp-bind IPV4:PORT  Realm listener (default 127.0.0.1:6113; not with --quic-only)
  --realm NAME          Realm name, 1 to 31 printable ASCII characters (default Local)
  --game-port PORT      Advertised game port (default 4000)
  --advertise IP        Unicast address a game host may publish (repeatable); a non-loopback TCP
                        listener needs an IPv4 one
  --quic-only           Serve the lobby over QUIC only (UDP; no TCP listener is opened)
  --quic-cert PATH      PEM certificate chain of the QUIC lobby (with --quic-key)
  --quic-key PATH       PEM PKCS#8 private key of the QUIC lobby
  --quic-identity BASE  Dev and test: load or create a self-signed BASE.crt and BASE.key pair
  --quic-threads N      QUIC worker threads (default 2)
  --quic-cc cubic|bbr   QUIC congestion control (default cubic)
  --link-bind ADDR:PORT Serve nodes over d2-node/1 (mTLS) on this UDP port (link mode; implies
                        --require-identity; needs --postgres, --link-journal-dir,
                        --link-journal-mirror, a QUIC identity and a build
                        with the quic feature)
  --link-public-endpoint HOST:PORT
                        Public hub endpoint advertised in community enrollment bundles (link mode)
  --require-identity    Require a Battle.net identity proof at logon (link mode only; --link-bind implies it)
  --link-journal-dir PATH
                        Write-ahead authority journal of the link (link mode)
  --link-journal-mirror PATH
                        Directory of the journal's off-box copy, never the journal directory and
                        preferably on another filesystem (link mode; required)
  --manifest-sha256 HEX Realm mod manifest digest, 64 hex digits: nodes presenting another one are
                        refused and join tickets carry it (link mode; default: auto-derived from
                        --mods-dir when set, or the canonical digest of an empty mod list)
  --data-hash HEX       Realm data hash, 64 hex digits: nodes presenting another one are refused
                        (link mode)
  --edition-mask MASK   Editions the realm serves as 1 << (edition - 1), for example 0b011 or 3
                        (link mode; default 0b111, or 0b011 with --no-rotw)
  --dev-menu-accounts LIST
                        Comma-separated accounts allowed the dev menu in addition to the d2link store's
                        list; repeatable; also read from D2_GATEWAY_DEV_MENU_ACCOUNTS (link mode)
  --realm-proof-bans PATH
                        The ban list that a game node reads with the same flag: one 64-digit hex user hash a line, '#'
                        starts a comment. No seat for these identities, and no 1.14d sign-in (link mode)
  --classic-seats       Let 1.14d clients in with a name and a password (link mode; default off, and off means exactly
                        the behaviour without it). A game node needs its own switch for it
  --classic-edition3 on|off
                        Whether 1.14d players may play Reign of the Warlock games, never as a Warlock
                        (default on; without effect unless --classic-seats)
  --classic-dev-menu-accounts LIST
                        Comma-separated accounts allowed the dev menu on 1.14d classic seats; repeatable;
                        default empty; also read from D2_GATEWAY_CLASSIC_DEV_MENU_ACCOUNTS (link mode;
                        without effect unless --classic-seats)
  --restore-recovery    Start after a database restore (needs --restore-generation). Accounts closed since the
                        backup have to be closed again
  --restore-generation N
                        Restore generation, above every earlier one (with --restore-recovery)
  --ticket-key-dir PATH Owner-only directory of the ticket signing key files, one per key id
                        (link mode)
  --exit-after SECONDS  Stop gracefully after a positive number of seconds
  --exit-on-input-end   Stop gracefully when stdin reaches EOF (default off)
  -h, --help            Print help
  --version             Print the version

Admin commands (offline: stop the gateway first; each needs --postgres, the --db-* options,
--link-journal-dir PATH and --link-journal-mirror PATH, two different directories):
  d2-gateway node add --id ID --fp HEX --gsid N [--tier operator|community] [--max-seats N]
        [--lease-ttl-ms N] [--hub-endpoint HOST:PORT --hub-fp HEX --bundle-out PATH]
  d2-gateway node rekey --id ID --fp HEX
  d2-gateway node rekey-finish --id ID
  d2-gateway key stage --key-id N --ticket-key-dir PATH
  d2-gateway key activate|retire|emergency --key-id N
  d2-gateway account unbind --account NAME
        (a running gateway with --classic-seats does it itself and ends the account's sign-ins)
  d2-gateway dev-menu grant --account NAME [--note TEXT]
  d2-gateway dev-menu revoke --account NAME
  d2-gateway dev-menu list
        (dev-menu changes take effect at each account's next join)

Live admin commands (same options; run them as the gateway's user). A running gateway executes them itself
over admin.sock in --link-journal-dir and drops the affected node links at once. Without one they run offline:
  d2-gateway node revoke --id ID
        Kill one node for good, official or community: its link, games and seats end and its certificate is
        refused. The Battle.net identity that enrolled it cannot enroll again, its realm account is not blocked.
  d2-gateway hosting revoke --account NAME | --id NODE [--note TEXT]
        Bar a player from community hosting and kill the node they run. --account bars that account for good, its
        Battle.net identity, any it binds later, and every account bound to those. --id bars the node's owner.
  d2-gateway hosting restore --account NAME | --id NODE
        Lift the one block made for that --account or --id, or a plain node revoke. If only other blocks apply it
        changes nothing and prints how to lift them. The host has to start hosting anew: the old link stays dead.
  d2-gateway hosting list
  d2-gateway account close --account NAME
        Close an account for good. Its name stays taken and its characters stay in the database. A 1.14d player leaves
        the game as if the connection had closed, nothing is lost.
  d2-gateway classic status
        Live 1.14d seats. Without any an older gateway may take over.

Live-only admin commands (Linux; run as the gateway's user, no database options needed):
  d2-gateway broadcast (--socket <path> | --link-journal-dir <dir>) [--message] <text>
        Send a system broadcast to all connected lobby sessions (printable Latin-1, max 220 bytes).
  d2-gateway maintenance pause|resume|status (--socket <path> | --link-journal-dir <dir>)
        Pause or resume new game creation on the running gateway, or inspect its current state.

Use a dedicated store and matching game hosts for each profile.
Run the loopback store and game hosts on the same trusted machine. Use a private
network for PostgreSQL (no TLS). Never pass passwords on the command line.
Use unique test passwords. The legacy account proof and stored password
verifier require trusted transport and storage.";

enum Command {
    Help,
    Version,
    Admin(Box<AdminDispatch>),
    Migrate(Box<native::migrate::MigrateOptions>),
    Serve {
        config: Box<Config>,
        stop: StopHandle,
        backend: Backend,
        exit_on_input_end: bool,
        link: Option<Box<LinkServe>>,
    },
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("duplicate {flag}"));
    }
    Ok(())
}

fn endpoint_ip(value: &str) -> Result<IpAddr, Box<dyn Error>> {
    let ip = canonical_ip(value.parse()?);
    validate_endpoint_ip(ip)?;
    if ip.is_unspecified() {
        return Err("expected a unicast address".into());
    }
    Ok(ip)
}

fn no_quic(flag: &str) -> Box<dyn Error> {
    format!("{flag} requires a build with the quic feature").into()
}

/// The QUIC options as given on the command line, before the identity is loaded.
#[derive(Default)]
struct QuicArgs {
    only: bool,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    identity: Option<PathBuf>,
    threads: Option<NonZeroUsize>,
    congestion: Option<String>,
}

impl QuicArgs {
    fn supplied(&self) -> bool {
        self.cert.is_some()
            || self.key.is_some()
            || self.identity.is_some()
            || self.threads.is_some()
            || self.congestion.is_some()
    }

    #[cfg(feature = "quic")]
    fn config(self) -> Result<gateway::QuicConfig, Box<dyn Error>> {
        use d2_transport::quic::{CongestionControl, Identity};
        let congestion = match self.congestion {
            Some(name) => name.parse::<CongestionControl>()?,
            None => CongestionControl::default(),
        };
        let identity = match (self.cert, self.key, self.identity) {
            (Some(cert), Some(key), None) => Identity::from_pem_files(&cert, &key)?,
            (None, None, Some(base)) => {
                let named = |suffix: &str| {
                    let mut path = base.clone().into_os_string();
                    path.push(suffix);
                    PathBuf::from(path)
                };
                Identity::load_or_create(&named(".crt"), &named(".key"))?
            }
            _ => {
                return Err(
                    "--quic-only requires --quic-cert with --quic-key, or --quic-identity".into(),
                );
            }
        };
        Ok(gateway::QuicConfig {
            identity,
            threads: self.threads.map_or(2, NonZeroUsize::get),
            congestion,
        })
    }
}

fn parse_migrate(mut args: impl Iterator<Item = OsString>) -> Result<Command, Box<dyn Error>> {
    let mut database = None;
    let mut db = DbArgs::default();
    let mut dry_run = false;
    let mut overwrite = false;
    while let Some(arg) = args.next() {
        let flag = arg.to_str().ok_or("expected a UTF-8 option name")?;
        let mut raw_value = || {
            args.next()
                .filter(|v| !v.is_empty() && v != "-h" && !v.as_encoded_bytes().starts_with(b"--"))
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "--help" | "-h" => return Ok(Command::Help),
            "--database" => set_once(&mut database, PathBuf::from(raw_value()?), flag)?,
            "--postgres" | "--db-host" | "--db-port" | "--db-user" | "--db-name"
            | "--db-password-file" => {
                db.flag(flag, &mut raw_value)?;
            }
            "--dry-run" if dry_run => return Err("duplicate --dry-run".into()),
            "--dry-run" => dry_run = true,
            "--overwrite" if overwrite => return Err("duplicate --overwrite".into()),
            "--overwrite" => overwrite = true,
            // An unrecognized argument may contain an inline password.
            _ => return Err("invalid d2-gateway option (see --help)".into()),
        }
    }
    let database = database.ok_or("migrate-redb-to-pg requires --database PATH")?;
    if !db.postgres {
        return Err("migrate-redb-to-pg requires --postgres".into());
    }
    let postgres = db.into_config()?;
    Ok(Command::Migrate(Box::new(native::migrate::MigrateOptions {
        database,
        postgres,
        dry_run,
        overwrite,
    })))
}

fn parse_args(args: impl Iterator<Item = OsString>) -> Result<Command, Box<dyn Error>> {
    let mut args = args.peekable();
    if cli::is_admin(args.peek()) {
        return match cli::parse_admin_dispatch(args)? {
            cli::AdminDispatch::Help => Ok(Command::Help),
            job => Ok(Command::Admin(Box::new(job))),
        };
    }
    if args.peek().and_then(|s| s.to_str()) == Some("migrate-redb-to-pg") {
        args.next();
        return parse_migrate(args);
    }
    args.next_if(|arg| arg == "serve-gateway");

    let mut bind: Option<SocketAddr> = None;
    let mut mcp_bind: Option<SocketAddr> = None;
    let mut quic = QuicArgs::default();
    let mut profile = None;
    let mut server_exe = None;
    let mut data_dir = None;
    let mut mods_dir = None;
    let mut rotw_enabled = true;
    let mut database = None;
    let mut db = DbArgs::default();
    let mut link = LinkArgs::default();
    let mut store_bind = None;
    let mut game_port = NonZeroU16::new(4000).unwrap();
    let mut realm = String::from("Local");
    let mut advertise: Vec<IpAddr> = Vec::new();
    let mut stop = StopHandle::default();
    let mut exit_on_input_end = false;
    while let Some(arg) = args.next() {
        let flag = arg.to_str().ok_or("expected a UTF-8 option name")?;
        let mut raw_value = || {
            args.next()
                .filter(|v| !v.is_empty() && v != "-h" && !v.as_encoded_bytes().starts_with(b"--"))
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        let mut value = || {
            raw_value()?
                .into_string()
                .map_err(|_| format!("expected a UTF-8 value for {flag}"))
        };
        match flag {
            "--help" | "-h" => return Ok(Command::Help),
            "--version" => return Ok(Command::Version),
            "--bind" => {
                let address: SocketAddr = value()?.parse()?;
                validate_endpoint_ip(address.ip())?;
                set_once(&mut bind, address, flag)?;
            }
            "--mcp-bind" => {
                let address: SocketAddr = value()?.parse()?;
                validate_endpoint_ip(address.ip())?;
                set_once(&mut mcp_bind, address, flag)?;
            }
            _ if flag.starts_with("--quic-") && cfg!(not(feature = "quic")) => {
                return Err(no_quic(flag));
            }
            "--quic-only" if quic.only => return Err("duplicate --quic-only".into()),
            "--quic-only" => quic.only = true,
            "--quic-cert" => set_once(&mut quic.cert, PathBuf::from(raw_value()?), flag)?,
            "--quic-key" => set_once(&mut quic.key, PathBuf::from(raw_value()?), flag)?,
            "--quic-identity" => set_once(&mut quic.identity, PathBuf::from(raw_value()?), flag)?,
            "--quic-threads" => set_once(&mut quic.threads, value()?.parse()?, flag)?,
            "--quic-cc" => set_once(&mut quic.congestion, value()?, flag)?,
            "--profile" => set_once(&mut profile, value()?, flag)?,
            "--server-exe" => set_once(&mut server_exe, PathBuf::from(raw_value()?), flag)?,
            "--data-dir" => set_once(&mut data_dir, PathBuf::from(raw_value()?), flag)?,
            "--mods-dir" => set_once(&mut mods_dir, PathBuf::from(raw_value()?), flag)?,
            "--no-rotw" => rotw_enabled = false,
            "--database" => set_once(&mut database, PathBuf::from(raw_value()?), flag)?,
            "--postgres" | "--db-host" | "--db-port" | "--db-user" | "--db-name"
            | "--db-password-file" => {
                db.flag(flag, &mut raw_value)?;
            }
            "--link-bind"
            | "--link-public-endpoint"
            | "--require-identity"
            | "--link-journal-dir"
            | "--link-journal-mirror"
            | "--restore-recovery"
            | "--restore-generation"
            | "--ticket-key-dir"
            | "--manifest-sha256"
            | "--data-hash"
            | "--edition-mask"
            | "--dev-menu-accounts"
            | "--classic-seats"
            | "--classic-edition3"
            | "--classic-dev-menu-accounts"
            | "--realm-proof-bans" => {
                link.flag(flag, &mut raw_value)?;
            }
            "--store-bind" => {
                let address: SocketAddr = value()?.parse()?;
                if !address.ip().is_loopback() {
                    return Err("--store-bind requires a loopback address".into());
                }
                set_once(&mut store_bind, address, flag)?;
            }
            "--game-port" => game_port = value()?.parse()?,
            "--realm" => realm = value()?,
            "--advertise" => {
                let ip = endpoint_ip(&value()?)?;
                if !advertise.contains(&ip) {
                    advertise.push(ip);
                }
            }
            "--exit-after" => {
                let seconds = value()?.parse::<NonZeroU64>()?;
                stop = StopHandle::after(Duration::from_secs(seconds.get()))?;
            }
            "--exit-on-input-end" => exit_on_input_end = true,
            // An unrecognized argument may contain an inline password.
            _ => return Err("invalid d2-gateway option (see --help)".into()),
        }
    }
    let postgres = db.postgres;
    let backend = match (database, postgres) {
        (Some(path), false) => {
            if db.has_options() {
                return Err("--db-* options require --postgres".into());
            }
            Backend::Local(path)
        }
        (None, true) => Backend::Postgres(db.into_config()?),
        _ => return Err("select exactly one of --database PATH or --postgres".into()),
    };
    let link_mods_dir = mods_dir.clone();
    let characters = match profile.as_deref().unwrap_or("1.14d") {
        "1.14d" if server_exe.is_some() || data_dir.is_some() || mods_dir.is_some() => {
            return Err("--server-exe, --data-dir and --mods-dir require --profile 3.4".into());
        }
        "1.14d" => None,
        "3.4" => {
            let server_exe = server_exe.ok_or("--profile 3.4 requires --server-exe PATH")?;
            let data_dir = data_dir.ok_or("--profile 3.4 requires --data-dir PATH")?;
            let expected_save_version = match &mods_dir {
                Some(dir) => gateway::characters::resolve_save_version(dir)?,
                None => d2_save::d2r::DEFAULT_VERSION,
            };
            Some(Arc::new(gateway::characters::Provider::with_mods_dir(
                server_exe,
                data_dir,
                mods_dir,
                expected_save_version,
            )))
        }
        _ => return Err("--profile must be 1.14d or 3.4".into()),
    };
    let policy = if quic.only {
        TransportPolicy::QuicOnly
    } else {
        TransportPolicy::Tcp
    };
    if !quic.only && quic.supplied() {
        return Err("the --quic-* options require --quic-only".into());
    }
    if quic.only && mcp_bind.is_some() {
        return Err("--mcp-bind conflicts with --quic-only".into());
    }
    let default_bind = if quic.only {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 6112))
    } else {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 6112))
    };
    let bind = bind.unwrap_or(default_bind);
    let mcp_bind = mcp_bind.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 6113)));
    if !quic.only && !(bind.is_ipv4() && mcp_bind.is_ipv4()) {
        return Err("TCP gateway listeners must be IPv4".into());
    }
    let link = link
        .finish(postgres, quic.only, rotw_enabled, link_mods_dir.as_deref())?
        .map(Box::new);
    if link.is_some() && characters.is_none() {
        return Err("--link-bind requires --profile 3.4".into());
    }
    let config = Config {
        characters,
        rotw_enabled,
        classic: link.as_ref().and_then(|link| link.classic),
        policy,
        bind,
        mcp_bind,
        store_addr: store_bind.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 6380))),
        claims: Default::default(),
        link_hub: None,
        game_port,
        realm,
        advertise,
        #[cfg(feature = "quic")]
        quic: quic.only.then(|| quic.config()).transpose()?,
    };
    Ok(Command::Serve {
        config: Box::new(config),
        stop,
        backend,
        exit_on_input_end,
        link,
    })
}

fn stop_on_input_end(mut input: impl io::Read, stop: &StopHandle) {
    if let Err(error) = io::copy(&mut input, &mut io::sink()) {
        eprintln!("gateway stdin closed with an error: {error}");
    }
    stop.request_stop();
}

const DEV_MENU_ACCOUNTS_ENV: &str = "D2_GATEWAY_DEV_MENU_ACCOUNTS";
const CLASSIC_DEV_MENU_ACCOUNTS_ENV: &str = "D2_GATEWAY_CLASSIC_DEV_MENU_ACCOUNTS";

/// Adds the accounts of the variable `name` (comma-separated, as its flag takes them) to `list`; no `list` outside link mode.
fn union_accounts_env(
    list: Option<&mut BTreeSet<String>>,
    name: &str,
    value: Option<OsString>,
) -> Result<(), String> {
    let Some(value) = value else {
        return Ok(());
    };
    let value = value
        .into_string()
        .map_err(|_| format!("{name} must be valid UTF-8"))?;
    if value.split(',').all(|entry| entry.trim().is_empty()) {
        return Ok(());
    }
    let list = list.ok_or_else(|| format!("{name} requires --link-bind"))?;
    let accounts =
        cli::parse_dev_menu_accounts_list(&value).map_err(|error| format!("{name}: {error}"))?;
    list.extend(accounts);
    Ok(())
}

/// What a test build calls itself; `None` in every other build.
#[cfg(feature = "rig-proof")]
const TEST_BUILD: Option<&str> = Some(d2_tickets::rig::NOTICE);
#[cfg(not(feature = "rig-proof"))]
const TEST_BUILD: Option<&str> = None;

fn version() -> String {
    let version = concat!("d2-gateway ", env!("CARGO_PKG_VERSION"));
    TEST_BUILD.map_or_else(|| version.into(), |notice| format!("{version} {notice}"))
}

/// Refuses every public listener of a test build before anything starts; the sockets check it again.
fn check_listeners(config: &Config, link: Option<&LinkServe>) -> io::Result<()> {
    check_bind_addr(config.bind)?;
    if config.policy.allows_tcp() {
        check_bind_addr(config.mcp_bind)?;
    }
    check_bind_addr(config.store_addr)?;
    link.map_or(Ok(()), |link| check_bind_addr(link.bind))
}

fn run() -> Result<(), Box<dyn Error>> {
    match parse_args(env::args_os().skip(1))? {
        Command::Help => println!("{HELP}"),
        Command::Version => println!("{}", version()),
        Command::Admin(job) => cli::run_admin_dispatch(*job)?,
        Command::Migrate(options) => {
            let report = native::migrate::migrate_redb_to_pg(&options)?;
            println!("{}", report.format_summary());
            if report.dry_run && report.conflicts > 0 && !options.overwrite {
                return Err(format!(
                    "dry-run found {} conflicting key(s) in target PostgreSQL (re-run with --overwrite to replace)",
                    report.conflicts
                )
                .into());
            }
        }
        Command::Serve {
            mut config,
            stop,
            backend,
            exit_on_input_end,
            mut link,
        } => {
            if TEST_BUILD.is_some() {
                eprintln!("WARNING: {}", version());
            }
            check_listeners(&config, link.as_deref())?;
            union_accounts_env(
                link.as_deref_mut().map(|link| &mut link.dev_menu_accounts),
                DEV_MENU_ACCOUNTS_ENV,
                env::var_os(DEV_MENU_ACCOUNTS_ENV),
            )?;
            union_accounts_env(
                link.as_deref_mut()
                    .map(|link| &mut link.classic_dev_menu_accounts),
                CLASSIC_DEV_MENU_ACCOUNTS_ENV,
                env::var_os(CLASSIC_DEV_MENU_ACCOUNTS_ENV),
            )?;
            let interrupted = stop.clone();
            let mut stopping = false;
            ctrlc::set_handler(move || {
                if stopping {
                    std::process::exit(130);
                }
                stopping = true;
                interrupted.request_stop();
            })?;
            let (service, store_handle) = match (&link, backend) {
                (Some(link), Backend::Postgres(db)) => {
                    let service = native::start_link(
                        db,
                        config.namespace(),
                        config.expected_save_version(),
                        link.settings()?,
                    )?;
                    let handle = service.store_handle();
                    eprintln!("native store in-process (link mode)");
                    (service, Some(handle))
                }
                (_, backend) => {
                    let service = native::start(
                        config.store_addr,
                        backend,
                        config.namespace(),
                        config.expected_save_version(),
                    )?;
                    config.store_addr = service.address();
                    eprintln!("native store listening {}", config.store_addr);
                    (service, None)
                }
            };
            config.claims = service.claims();
            // Link mode makes the Battle.net identity proof mandatory and binds it in the d2link store.
            let identity = if link.is_some() {
                IdentityPolicy::required(service.link())?
            } else {
                IdentityPolicy::default()
            };
            #[cfg(feature = "quic")]
            let link_runtime = match (&link, &config.quic) {
                (Some(serve), Some(quic)) => Some(cli::LinkRuntime::start(
                    serve,
                    service.link(),
                    quic.identity.clone(),
                    quic.threads,
                    &stop,
                )?),
                _ => None,
            };
            #[cfg(feature = "quic")]
            {
                config.link_hub = link_runtime.as_ref().map(|runtime| runtime.hub.clone());
            }
            if exit_on_input_end {
                let on_eof = stop.clone();
                // A signal or deadline must still be able to stop us while stdin is open.
                thread::Builder::new()
                    .name("gateway-stdin".into())
                    .spawn(move || stop_on_input_end(io::stdin().lock(), &on_eof))?;
            }
            let served = match store_handle {
                Some(handle) => gateway::serve_with_store(*config, stop, identity, Some(handle)),
                None => gateway::serve(*config, stop, identity),
            };
            #[cfg(feature = "quic")]
            if let Some(runtime) = link_runtime {
                runtime.shutdown();
            }
            served?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, Box<dyn Error>> {
        parse_args(args.iter().map(OsString::from))
    }

    fn serve_with(accounts: &[&str]) -> LinkServe {
        LinkServe {
            bind: "127.0.0.1:6114".parse().unwrap(),
            public_endpoint: None,
            journal_dir: "j".into(),
            journal_mirror: "m".into(),
            restore_generation: None,
            ticket_key_dir: None,
            manifest: [0; 32],
            data_hash: None,
            editions: 0b111,
            dev_menu_accounts: accounts.iter().map(|a| (*a).to_owned()).collect(),
            classic: None,
            classic_dev_menu_accounts: BTreeSet::new(),
            realm_proof_bans: None,
        }
    }

    fn union_dev_menu_env(
        link: Option<&mut LinkServe>,
        value: Option<OsString>,
    ) -> Result<(), String> {
        union_accounts_env(
            link.map(|link| &mut link.dev_menu_accounts),
            DEV_MENU_ACCOUNTS_ENV,
            value,
        )
    }

    #[test]
    fn classic_dev_menu_env_merges_into_its_own_list_in_link_mode_only() {
        let env = |value: &str| Some(OsString::from(value));
        let union = |list: Option<&mut BTreeSet<String>>, value| {
            union_accounts_env(list, CLASSIC_DEV_MENU_ACCOUNTS_ENV, value)
        };
        let mut serve = serve_with(&["native"]);
        serve.classic_dev_menu_accounts.insert("cli-one".into());
        union(Some(&mut serve.classic_dev_menu_accounts), env(" , ")).unwrap();
        union(
            Some(&mut serve.classic_dev_menu_accounts),
            env(" DevOne ,,cli-one"),
        )
        .unwrap();
        assert_eq!(
            serve.classic_dev_menu_accounts,
            ["cli-one".to_owned(), "devone".to_owned()].into()
        );
        assert_eq!(serve.dev_menu_accounts, ["native".to_owned()].into());
        let bad = env("ok,bad name");
        assert!(union(Some(&mut serve.classic_dev_menu_accounts), bad).is_err());
        union(None, env("  ")).unwrap();
        assert_eq!(
            union(None, env("devone")).unwrap_err(),
            "D2_GATEWAY_CLASSIC_DEV_MENU_ACCOUNTS requires --link-bind"
        );
    }

    #[test]
    fn dev_menu_env_unions_into_link_mode_only() {
        let env = |value: &str| Some(OsString::from(value));
        let mut serve = serve_with(&["cli-one"]);
        union_dev_menu_env(Some(&mut serve), None).unwrap();
        union_dev_menu_env(Some(&mut serve), env("")).unwrap();
        union_dev_menu_env(Some(&mut serve), env(" , ,")).unwrap();
        assert_eq!(
            serve.dev_menu_accounts,
            serve_with(&["cli-one"]).dev_menu_accounts
        );

        union_dev_menu_env(Some(&mut serve), env(" DevOne , acct-two ,,cli-one")).unwrap();
        assert_eq!(
            serve.dev_menu_accounts,
            serve_with(&["acct-two", "cli-one", "devone"]).dev_menu_accounts
        );

        let mut invalid = serve_with(&[]);
        for bad in [
            "bad name",
            "a;b",
            "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "ok,bad name",
        ] {
            assert!(
                union_dev_menu_env(Some(&mut invalid), env(bad)).is_err(),
                "{bad}"
            );
        }
        assert!(invalid.dev_menu_accounts.is_empty());

        union_dev_menu_env(None, None).unwrap();
        union_dev_menu_env(None, env("  ")).unwrap();
        let error = union_dev_menu_env(None, env("devone")).unwrap_err();
        assert_eq!(error, "D2_GATEWAY_DEV_MENU_ACCOUNTS requires --link-bind");
    }

    #[cfg(unix)]
    #[test]
    fn dev_menu_env_rejects_invalid_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let mut serve = serve_with(&[]);
        let bytes = OsString::from_vec(vec![0x64, 0xff]);
        assert!(union_dev_menu_env(Some(&mut serve), Some(bytes)).is_err());
    }

    #[test]
    fn link_public_endpoint_flag_parses_in_link_mode_only() {
        assert!(
            parse(&[
                "--database",
                "a",
                "--link-public-endpoint",
                "hub.example:6114"
            ])
            .is_err()
        );
        #[cfg(feature = "quic")]
        {
            let dir = tempfile::tempdir().unwrap();
            let id = dir.path().join("gw");
            let j = dir.path().join("j");
            let m = dir.path().join("m");
            let Command::Serve { link, .. } = parse(&[
                "--postgres",
                "--db-host",
                "localhost",
                "--db-user",
                "u",
                "--db-name",
                "n",
                "--profile",
                "3.4",
                "--server-exe",
                "d2-server",
                "--data-dir",
                "data",
                "--quic-only",
                "--quic-identity",
                id.to_str().unwrap(),
                "--link-bind",
                "127.0.0.1:6114",
                "--link-public-endpoint",
                "hub.example:6114",
                "--link-journal-dir",
                j.to_str().unwrap(),
                "--link-journal-mirror",
                m.to_str().unwrap(),
            ])
            .unwrap()
            else {
                panic!("expected serve command");
            };
            assert_eq!(
                link.unwrap().public_endpoint.as_deref(),
                Some("hub.example:6114")
            );
        }
    }

    #[test]
    fn dev_menu_accounts_flag_needs_link_mode() {
        assert!(
            parse(&["--database", "a", "--dev-menu-accounts", "devone"]).is_err(),
            "no --link-bind"
        );
        assert!(
            parse(&[
                "--database",
                "a",
                "--dev-menu-accounts",
                "bad name",
                "--link-bind",
                "127.0.0.1:6114"
            ])
            .is_err()
        );
    }

    #[test]
    fn classic_dev_menu_accounts_flag_needs_link_mode() {
        let flag = "--classic-dev-menu-accounts";
        assert!(
            parse(&["--database", "a", flag, "devone"]).is_err(),
            "no --link-bind"
        );
    }

    #[test]
    fn help_and_version_need_no_store() {
        assert!(HELP.contains("--classic-dev-menu-accounts LIST"));
        assert!(HELP.contains(CLASSIC_DEV_MENU_ACCOUNTS_ENV));
        for flag in ["--help", "-h"] {
            assert!(matches!(parse(&[flag]), Ok(Command::Help)));
            assert!(matches!(parse(&["serve-gateway", flag]), Ok(Command::Help)));
        }
        assert!(matches!(parse(&["--version"]), Ok(Command::Version)));
    }

    #[test]
    fn standalone_defaults_match_serve_gateway() {
        let Command::Serve {
            config,
            stop,
            backend: Backend::Local(path),
            exit_on_input_end,
            ..
        } = parse(&["--database", "realm data.redb"]).unwrap()
        else {
            panic!("expected gateway configuration");
        };
        assert_eq!(path, PathBuf::from("realm data.redb"));
        assert!(config.characters.is_none());
        assert!(matches!(config.namespace(), native::Namespace::Legacy));
        assert_eq!(config.store_addr.to_string(), "127.0.0.1:6380");
        assert_eq!(config.bind.to_string(), "127.0.0.1:6112");
        assert_eq!(config.mcp_bind.to_string(), "127.0.0.1:6113");
        assert_eq!(config.game_port.get(), 4000);
        assert_eq!(config.realm, "Local");
        assert!(config.advertise.is_empty());
        assert_eq!(config.policy, TransportPolicy::Tcp);
        assert!(!stop.is_requested());
        assert!(!exit_on_input_end);
    }

    #[test]
    fn native_profile_selects_its_store_and_requires_both_paths() {
        for store in [&["--database", "realm.redb"][..], POSTGRES] {
            let args = |options: &[&str]| parse(&[store, options].concat());
            let Command::Serve { config, .. } = args(&["--profile", "1.14d"]).unwrap() else {
                panic!("expected legacy gateway");
            };
            assert!(config.characters.is_none());
            assert!(matches!(config.namespace(), native::Namespace::Legacy));

            let native = [
                "--data-dir",
                "server data",
                "--profile",
                "3.4",
                "--server-exe",
                "d2-server",
            ];
            let Command::Serve { config, .. } = args(&native).unwrap() else {
                panic!("expected native gateway");
            };
            assert!(config.characters.is_some());
            assert!(matches!(config.namespace(), native::Namespace::Native34));
            for pair in native.as_chunks::<2>().0 {
                assert!(args(&[&native[..], pair].concat()).is_err());
            }
            for bad in [
                &["--profile", "3.5"][..],
                &["--profile", "3.4"],
                &native[..4],
                &native[2..],
                &["--data-dir", "data", "--server-exe", "d2-server"],
                &["--profile", "1.14d", "--server-exe", "d2-server"],
                &["--profile", "1.14d", "--data-dir", "data"],
                &["--profile", "1.14d", "--mods-dir", "mods"],
                &["--mods-dir", "mods"],
                &["--profile", "3.4", "--server-exe", "", "--data-dir", "data"],
                &[
                    "--profile",
                    "3.4",
                    "--server-exe",
                    "d2-server",
                    "--data-dir",
                ],
                &[
                    "--profile",
                    "3.4",
                    "--server-exe",
                    "d2-server",
                    "--data-dir",
                    "data",
                    "--mods-dir",
                ],
            ] {
                assert!(args(bad).is_err(), "{bad:?}");
            }
        }
    }

    #[test]
    fn mods_dir_resolves_extended_and_vanilla_save_versions_and_refuses_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let vanilla_dir = dir.path().join("vanilla");
        std::fs::create_dir(&vanilla_dir).unwrap();
        let vanilla_str = vanilla_dir.to_str().unwrap();

        let extended_dir = dir.path().join("extended");
        std::fs::create_dir_all(extended_dir.join("ext-mod")).unwrap();
        std::fs::write(
            extended_dir.join("ext-mod/mod.toml"),
            "id = \"ext-mod\"\nname = \"Ext Mod\"\nversion = \"1.0.0\"\ndata_profile = \"d2r34-extended\"\n",
        )
        .unwrap();
        let extended_str = extended_dir.to_str().unwrap();

        let conflict_dir = dir.path().join("conflict");
        std::fs::create_dir_all(conflict_dir.join("a")).unwrap();
        std::fs::create_dir_all(conflict_dir.join("b")).unwrap();
        std::fs::write(
            conflict_dir.join("a/mod.toml"),
            "id = \"mod-a\"\nname = \"A\"\ndata_profile = \"d2r34-extended\"\n",
        )
        .unwrap();
        std::fs::write(
            conflict_dir.join("b/mod.toml"),
            "id = \"mod-b\"\nname = \"B\"\ndata_profile = \"d2r34-vanilla\"\n",
        )
        .unwrap();
        let conflict_str = conflict_dir.to_str().unwrap();

        let missing_dir = dir.path().join("missing");
        let missing_str = missing_dir.to_str().unwrap();

        let file_path = dir.path().join("not-a-dir");
        std::fs::write(&file_path, b"hi").unwrap();
        let file_str = file_path.to_str().unwrap();

        let base = [
            "--database",
            "realm.redb",
            "--profile",
            "3.4",
            "--server-exe",
            "d2-server",
            "--data-dir",
            "data",
        ];

        // No --mods-dir -> vanilla v105.
        let Command::Serve { config, .. } = parse(&base).unwrap() else {
            panic!("expected gateway config");
        };
        assert_eq!(config.expected_save_version(), d2_save::d2r::DEFAULT_VERSION);

        // Empty --mods-dir -> vanilla v105.
        let Command::Serve { config, .. } =
            parse(&[&base[..], &["--mods-dir", vanilla_str]].concat()).unwrap()
        else {
            panic!("expected gateway config");
        };
        assert_eq!(config.expected_save_version(), d2_save::d2r::DEFAULT_VERSION);

        // Extended mod -> EXTENDED_VERSION (0x5844_0069).
        let Command::Serve { config, .. } =
            parse(&[&base[..], &["--mods-dir", extended_str]].concat()).unwrap()
        else {
            panic!("expected gateway config");
        };
        assert_eq!(
            config.expected_save_version(),
            d2_save::d2r::EXTENDED_VERSION
        );

        // Refused: duplicate, missing dir, non-directory file, conflicting profiles, 1.14d.
        for bad in [
            [&base[..], &["--mods-dir", vanilla_str, "--mods-dir", extended_str]].concat(),
            [&base[..], &["--mods-dir", missing_str]].concat(),
            [&base[..], &["--mods-dir", file_str]].concat(),
            [&base[..], &["--mods-dir", conflict_str]].concat(),
            vec!["--database", "realm.redb", "--profile", "1.14d", "--mods-dir", vanilla_str],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn input_end_shutdown_drains_stdin_and_signals_the_gateway() {
        let Command::Serve {
            stop,
            exit_on_input_end,
            ..
        } = parse(&[
            "--database",
            "realm.redb",
            "--exit-on-input-end",
            "--exit-after",
            "60",
        ])
        .unwrap()
        else {
            panic!("expected gateway configuration");
        };
        assert!(exit_on_input_end);
        assert!(!stop.is_requested());
        let mut input = &b"keep running\n\xff\0more input"[..];
        stop_on_input_end(&mut input, &stop.clone());
        assert!(input.is_empty());
        assert!(stop.is_requested());
    }

    #[test]
    fn local_store_accepts_a_loopback_port_override_before_the_database() {
        let Command::Serve {
            config,
            backend: Backend::Local(_),
            ..
        } = parse(&[
            "serve-gateway",
            "--store-bind",
            "127.0.0.1:0",
            "--database",
            "realm.redb",
        ])
        .unwrap()
        else {
            panic!("expected local store");
        };
        assert_eq!(config.store_addr.to_string(), "127.0.0.1:0");
    }

    #[test]
    fn compatibility_command_accepts_all_settings() {
        let Command::Serve {
            config,
            backend: Backend::Postgres(pg),
            ..
        } = parse(&[
            "serve-gateway",
            "--db-host",
            "::1",
            "--postgres",
            "--db-port",
            "6432",
            "--db-user",
            "gateway",
            "--db-name",
            "realm",
            "--db-password-file",
            "private files/pg-password",
            "--store-bind",
            "[::1]:0",
            "--realm",
            "Test Realm",
            "--bind",
            "0.0.0.0:7112",
            "--mcp-bind",
            "0.0.0.0:7113",
            "--game-port",
            "5000",
            "--advertise",
            "192.0.2.1",
            "--exit-after",
            "5",
        ])
        .unwrap()
        else {
            panic!("expected gateway configuration");
        };
        assert_eq!(pg.host, "::1");
        assert_eq!(pg.port, 6432);
        assert_eq!(pg.user, "gateway");
        assert_eq!(pg.database, "realm");
        assert_eq!(
            pg.password_file,
            Some(PathBuf::from("private files/pg-password"))
        );
        assert_eq!(config.store_addr.to_string(), "[::1]:0");
        assert_eq!(config.bind.to_string(), "0.0.0.0:7112");
        assert_eq!(config.mcp_bind.to_string(), "0.0.0.0:7113");
        assert_eq!(config.game_port.get(), 5000);
        assert_eq!(config.realm, "Test Realm");
        assert_eq!(config.advertise, [IpAddr::from([192, 0, 2, 1])]);
    }

    #[test]
    fn advertise_is_repeatable_canonical_and_unicast() {
        let Command::Serve { config, .. } = parse(&[
            "--database",
            "a",
            "--advertise",
            "192.0.2.1",
            "--advertise",
            "::ffff:192.0.2.1",
            "--advertise",
            "2001:db8::7",
        ])
        .unwrap() else {
            panic!("expected gateway configuration");
        };
        assert_eq!(
            config.advertise,
            [
                IpAddr::from([192, 0, 2, 1]),
                "2001:db8::7".parse::<IpAddr>().unwrap()
            ]
        );
        let multicast = std::net::Ipv4Addr::new(224, 0, 0, 1).to_string();
        for bad in [
            multicast.as_str(),
            "255.255.255.255",
            "ff02::1",
            "0.0.0.0",
            "::",
            "192.0.2.1:80",
        ] {
            assert!(
                parse(&["--database", "a", "--advertise", bad]).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn tcp_listeners_stay_ipv4_and_unicast() {
        let multicast = format!("{}:6112", std::net::Ipv4Addr::new(224, 0, 0, 1));
        for (flag, value) in [
            ("--bind", "[2001:db8::1]:6112"),
            ("--mcp-bind", "[::1]:6113"),
            ("--bind", multicast.as_str()),
            ("--bind", "255.255.255.255:6112"),
        ] {
            assert!(
                parse(&["--database", "a", flag, value]).is_err(),
                "{flag} {value}"
            );
        }
        assert!(
            parse(&[
                "--database",
                "a",
                "--bind",
                "127.0.0.1:1",
                "--bind",
                "127.0.0.1:2"
            ])
            .is_err()
        );
    }

    #[cfg(not(feature = "quic"))]
    #[test]
    fn quic_options_need_a_build_with_the_feature() {
        for args in [
            &["--quic-only"][..],
            &["--quic-cert", "chain"],
            &["--quic-key", "key"],
            &["--quic-identity", "dev"],
            &["--quic-threads", "2"],
            &["--quic-cc", "bbr"],
        ] {
            let error = parse(&[&["--database", "a"][..], args].concat())
                .err()
                .unwrap();
            assert!(
                error.to_string().contains("quic feature"),
                "{args:?}: {error}"
            );
        }
    }

    #[cfg(feature = "quic")]
    #[test]
    fn quic_only_binds_the_dual_stack_port_by_default() {
        use d2_transport::quic::CongestionControl;
        let directory = tempfile::tempdir().unwrap();
        let identity = directory.path().join("gateway");
        let identity = identity.to_str().unwrap();
        let Command::Serve { config, .. } = parse(&[
            "--database",
            "a",
            "--quic-only",
            "--quic-identity",
            identity,
            "--quic-threads",
            "3",
            "--quic-cc",
            "bbr",
        ])
        .unwrap() else {
            panic!("expected gateway configuration");
        };
        assert_eq!(config.policy, TransportPolicy::QuicOnly);
        assert_eq!(config.bind.to_string(), "[::]:6112");
        let quic = config.quic.unwrap();
        assert_eq!((quic.threads, quic.congestion), (3, CongestionControl::Bbr));
        assert!(directory.path().join("gateway.crt").exists());
        // A second start reloads the same identity.
        let Command::Serve { config: again, .. } = parse(&[
            "--database",
            "a",
            "--quic-only",
            "--quic-identity",
            identity,
        ])
        .unwrap() else {
            panic!("expected gateway configuration");
        };
        assert_eq!(
            again.quic.unwrap().identity.fingerprint(),
            quic.identity.fingerprint()
        );
        let bind = ["--bind", "127.0.0.1:7000"];
        let Command::Serve { config, .. } = parse(
            &[
                &[
                    "--database",
                    "a",
                    "--quic-only",
                    "--quic-identity",
                    identity,
                ][..],
                &bind,
            ]
            .concat(),
        )
        .unwrap() else {
            panic!("expected gateway configuration");
        };
        assert_eq!(config.bind.to_string(), "127.0.0.1:7000");
        for conflict in [
            &["--mcp-bind", "127.0.0.1:7001"][..],
            &["--quic-cert", "chain", "--quic-key", "key"],
        ] {
            let args = [
                &[
                    "--database",
                    "a",
                    "--quic-only",
                    "--quic-identity",
                    identity,
                ][..],
                conflict,
            ]
            .concat();
            assert!(parse(&args).is_err(), "{conflict:?}");
        }
    }

    const POSTGRES: &[&str] = &[
        "--postgres",
        "--db-host",
        "db.example",
        "--db-user",
        "gateway",
        "--db-name",
        "realm",
    ];

    #[test]
    fn postgres_accepts_hostnames_and_ip_addresses_with_defaults() {
        for host in ["localhost", "db-1.example.", "192.0.2.1", "2001:db8::1"] {
            let mut args = POSTGRES.to_vec();
            args[2] = host;
            let Command::Serve {
                config,
                backend: Backend::Postgres(pg),
                ..
            } = parse(&args).unwrap()
            else {
                panic!("expected PostgreSQL store");
            };
            assert_eq!(config.store_addr.to_string(), "127.0.0.1:6380");
            assert_eq!(pg.host, host);
            assert_eq!(pg.port, 5432);
            assert_eq!(pg.password_file, None);
        }
    }

    #[test]
    fn postgres_requires_explicit_mode_and_each_connection_setting() {
        assert!(parse(&POSTGRES[1..]).is_err());
        for index in [1, 3, 5] {
            let mut args = POSTGRES.to_vec();
            args.drain(index..index + 2);
            assert!(parse(&args).is_err(), "{args:?}");
            for value in ["", "  ", "--help", "--db-port"] {
                let mut args = POSTGRES.to_vec();
                args[index + 1] = value;
                assert!(parse(&args).is_err(), "{args:?}");
            }
        }
    }

    #[test]
    fn postgres_rejects_malformed_hosts_ports_and_password_arguments() {
        for host in [
            "db:5432",
            "[::1]:5432",
            "/",
            "/tmp/../etc",
            "/tmp/./sock",
            "/tmp//sock",
            "/tmp\n",
            "relative/path",
            "",
            "user@db",
            "postgres://db",
            "db..example",
            "-db",
            "db-",
            "a b",
            "999.1.1.1",
        ] {
            let mut args = POSTGRES.to_vec();
            args[2] = host;
            assert!(parse(&args).is_err(), "{args:?}");
        }
        for extra in [
            &["--db-port", "0"][..],
            &["--db-port", "65536"],
            &["--db-port", "abc"],
            &["--db-password-file"],
            &["--db-password-file", ""],
            &["--db-password-file", "--help"],
            &["--db-password", "fixture"],
            &["--db-password=fixture"],
            &["--store-bind", "192.0.2.1:6380"],
        ] {
            let args = [POSTGRES, extra].concat();
            let Err(error) = parse(&args) else {
                panic!("unexpectedly accepted {args:?}");
            };
            assert!(!error.to_string().contains("fixture"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn postgres_accepts_unix_socket_paths() {
        for host in ["/run/postgresql", "/tmp", "/tmp/pgsock"] {
            let mut args = POSTGRES.to_vec();
            args[2] = host;
            let Command::Serve {
                backend: Backend::Postgres(pg),
                ..
            } = parse(&args).unwrap()
            else {
                panic!("expected PostgreSQL store");
            };
            assert_eq!(pg.host, host);
            assert_eq!(pg.port, 5432);
        }
    }

    #[test]
    fn migrate_subcommand_parses_options_and_rejects_invalid_or_secret_flags() {
        for flag in ["--help", "-h"] {
            assert!(matches!(
                parse(&["migrate-redb-to-pg", flag]),
                Ok(Command::Help)
            ));
        }
        let Command::Migrate(opts) = parse(&[
            "migrate-redb-to-pg",
            "--database",
            "realm.redb",
            "--postgres",
            "--db-host",
            "localhost",
            "--db-user",
            "gateway",
            "--db-name",
            "realm",
        ])
        .unwrap() else {
            panic!("expected migrate command");
        };
        assert_eq!(opts.database, PathBuf::from("realm.redb"));
        assert_eq!(opts.postgres.host, "localhost");
        assert_eq!(opts.postgres.port, 5432);
        assert_eq!(opts.postgres.user, "gateway");
        assert_eq!(opts.postgres.database, "realm");
        assert_eq!(opts.postgres.password_file, None);
        assert!(!opts.dry_run);
        assert!(!opts.overwrite);

        let Command::Migrate(opts) = parse(&[
            "migrate-redb-to-pg",
            "--database",
            "realm.redb",
            "--postgres",
            "--db-host",
            "127.0.0.1",
            "--db-port",
            "6432",
            "--db-user",
            "gateway",
            "--db-name",
            "realm",
            "--db-password-file",
            "pg.pass",
            "--dry-run",
            "--overwrite",
        ])
        .unwrap() else {
            panic!("expected migrate command");
        };
        assert_eq!(opts.postgres.port, 6432);
        assert_eq!(opts.postgres.password_file, Some(PathBuf::from("pg.pass")));
        assert!(opts.dry_run);
        assert!(opts.overwrite);

        #[cfg(unix)]
        {
            let Command::Migrate(opts) = parse(&[
                "migrate-redb-to-pg",
                "--database",
                "realm.redb",
                "--postgres",
                "--db-host",
                "/run/postgresql",
                "--db-user",
                "gateway",
                "--db-name",
                "realm",
            ])
            .unwrap() else {
                panic!("expected migrate command");
            };
            assert_eq!(opts.postgres.host, "/run/postgresql");
        }

        for bad in [
            &["migrate-redb-to-pg", "--postgres", "--db-host", "localhost", "--db-user", "u", "--db-name", "n"][..],
            &["migrate-redb-to-pg", "--database", "a.redb", "--db-host", "localhost", "--db-user", "u", "--db-name", "n"],
            &["migrate-redb-to-pg", "--database", "a.redb", "--postgres", "--db-user", "u", "--db-name", "n"],
            &["migrate-redb-to-pg", "--database", "a.redb", "--database", "b.redb", "--postgres", "--db-host", "localhost", "--db-user", "u", "--db-name", "n"],
            &["migrate-redb-to-pg", "--database", "a.redb", "--postgres", "--db-host", "localhost", "--db-user", "u", "--db-name", "n", "--dry-run", "--dry-run"],
            &["migrate-redb-to-pg", "--database", "a.redb", "--postgres", "--db-host", "localhost", "--db-user", "u", "--db-name", "n", "--overwrite", "--overwrite"],
            &["migrate-redb-to-pg", "--database", "a.redb", "--postgres", "--db-host", "localhost", "--db-user", "u", "--db-name", "n", "--unknown=fixture"],
            &["migrate-redb-to-pg", "--database", "a.redb", "--postgres", "--db-host", "localhost", "--db-user", "u", "--db-name", "n", "--db-password=fixture"],
        ] {
            let Err(error) = parse(bad) else {
                panic!("unexpectedly accepted {bad:?}");
            };
            assert!(!error.to_string().contains("fixture"), "{bad:?}: {error}");
        }
    }

    #[test]
    fn postgres_settings_are_unique_and_incompatible_with_local_storage() {
        for (flag, value) in [
            ("--db-host", "localhost"),
            ("--db-port", "5432"),
            ("--db-user", "gateway"),
            ("--db-name", "realm"),
            ("--db-password-file", "pg-password"),
        ] {
            assert!(
                parse(&["--database", "realm.redb", flag, value]).is_err(),
                "{flag}"
            );
            let mut args = POSTGRES.to_vec();
            if !args.contains(&flag) {
                args.extend([flag, value]);
            }
            args.extend([flag, value]);
            assert!(parse(&args).is_err(), "{args:?}");
        }
        assert!(parse(&[POSTGRES, &["--postgres"]].concat()).is_err());
        assert!(parse(&[POSTGRES, &["--database", "a"]].concat()).is_err());
        assert!(parse(&[&["--database", "a"][..], POSTGRES].concat()).is_err());
    }

    #[test]
    fn rejects_conflicting_or_invalid_store_options() {
        for args in [
            &["--database"][..],
            &["--database", ""],
            &["--database", "--help"],
            &["--memory"],
            &["--redis", "127.0.0.1:6379"],
            &["--database", "a", "--database", "b"],
            &["--memory", "--database", "a"],
            &["--database", "a", "--redis", "127.0.0.1:6379"],
            &["--store-bind", "127.0.0.1:0"],
            &["--database", "a", "--store-bind"],
            &["--database", "a", "--store-bind", "localhost"],
            &["--database", "a", "--store-bind", "0.0.0.0:6380"],
            &["--database", "a", "--store-bind", "[::]:6380"],
            &[
                "--database",
                "a",
                "--store-bind",
                "127.0.0.1:0",
                "--store-bind",
                "[::1]:0",
            ],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn rejects_missing_unknown_and_invalid_arguments() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["--database", "a", "--realm"]).is_err());
        for (flag, value) in [
            ("--unknown", "value"),
            ("--bind", "[::1]:6112"),
            ("--mcp-bind", "127.0.0.1:65536"),
            ("--advertise", "127.0.0.1:6112"),
            ("--game-port", "0"),
            ("--game-port", "65536"),
            ("--exit-after", "0"),
            ("--exit-after", "-1"),
            ("--exit-after", "18446744073709551615"),
        ] {
            assert!(
                parse(&["--database", "a", flag, value]).is_err(),
                "{flag} {value}"
            );
        }
    }
}
