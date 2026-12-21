//! One d2-server process per request. Saves only cross anonymous pipes.
//! The server owns table-dependent validation. Account ownership and the
//! comparison with the stored character name remain the roster's responsibility.

use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use d2_bnet::mcp_client::{CharCreate, char_flags};
use d2_mod::ModManifest;
use d2_save::{
    d2r::{DEFAULT_VERSION, EXTENDED_VERSION, game_version},
    layout::d2r_head::{D2rHead, Header, HeaderLadder, Params, Reader},
    save_header::checksum,
};
use d2_tables::DataProfile;
use serde_json::{Map, Value, from_value, json};

use super::roster::{FLAG_ROTW, Inspected};
use crate::native::Namespace;

const SAVE_LIMIT: usize = Namespace::Native34.save_lengths().end;
const JSON_LIMIT: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ACTIVE: usize = 4;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
const MODES: u16 = char_flags::HARDCORE | char_flags::LADDER | char_flags::EXPANSION;

pub(crate) fn max_level_for_save_version(expected_save_version: u32) -> u8 {
    if expected_save_version == EXTENDED_VERSION {
        DataProfile::D2r34Extended.max_character_level()
    } else {
        DataProfile::D2r34Vanilla.max_character_level()
    }
}

fn load_enabled_server_manifests(mods_dir: &Path) -> io::Result<Vec<ModManifest>> {
    if !mods_dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "mods directory {} does not exist or is not a directory",
                mods_dir.display()
            ),
        ));
    }
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(mods_dir)
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot read mods directory {}: {error}", mods_dir.display()),
            )
        })?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_dir() && path.join("mod.toml").is_file())
        .collect();
    dirs.sort();

    let mut seen_ids = BTreeSet::new();
    let mut manifests = Vec::new();
    for dir in dirs {
        let manifest_path = dir.join("mod.toml");
        let manifest = ModManifest::load_from_file(&manifest_path).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cannot read {}: {error}", manifest_path.display()),
            )
        })?;
        if manifest.is_client_only() || !manifest.has_server_content() {
            continue;
        }
        if !seen_ids.insert(manifest.id.clone()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "duplicate server mod id {:?} in {}",
                    manifest.id,
                    mods_dir.display()
                ),
            ));
        }
        if !manifest.enabled {
            continue;
        }
        manifests.push(manifest);
    }
    Ok(manifests)
}

fn canonical_mod_manifest_digest(mut entries: Vec<(String, String)>) -> io::Result<[u8; 32]> {
    let count = u16::try_from(entries.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "too many active server mods for manifest digest (max {})",
                u16::MAX
            ),
        )
    })?;
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = crate::native::sha256::Sha256::new();
    hasher.update(b"d2-mod-manifest/v1\0");
    hasher.update(&count.to_le_bytes());
    for (id, min_version) in &entries {
        let id_len = u16::try_from(id.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("mod id length exceeds {} bytes", u16::MAX),
            )
        })?;
        let ver_len = u16::try_from(min_version.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("mod {:?} min_version length exceeds {} bytes", id, u16::MAX),
            )
        })?;
        hasher.update(&id_len.to_le_bytes());
        hasher.update(id.as_bytes());
        hasher.update(&ver_len.to_le_bytes());
        hasher.update(min_version.as_bytes());
    }
    Ok(hasher.finalize())
}

pub(crate) fn active_mod_manifest_digest(mods_dir: &Path) -> io::Result<[u8; 32]> {
    let entries = load_enabled_server_manifests(mods_dir)?
        .into_iter()
        .map(|manifest| {
            let min_version = manifest.effective_min_version().to_owned();
            (manifest.id, min_version)
        })
        .collect();
    canonical_mod_manifest_digest(entries)
}

/// Resolves the expected native 3.4 save version from the enabled server mods in `mods_dir`.
/// Mirrors `d2-server`'s `ModManager` server-mode filtering and `runtime_profile` conflict checks.
pub(crate) fn resolve_save_version(mods_dir: &Path) -> Result<u32, String> {
    let manifests = load_enabled_server_manifests(mods_dir).map_err(|error| error.to_string())?;
    let mut chosen: Option<(String, DataProfile)> = None;
    for manifest in manifests {
        let Some(profile) = manifest.data_profile else {
            continue;
        };
        if !profile.is_d2r_schema() {
            return Err(format!(
                "--profile 3.4 cannot be combined with data profile {profile} declared by mod {}",
                manifest.id
            ));
        }
        match &chosen {
            Some((first_id, first)) if *first != profile => {
                return Err(format!(
                    "enabled mods declare conflicting data profiles: {first_id} declares {first}, {} declares {profile}",
                    manifest.id
                ));
            }
            Some(_) => {}
            None => chosen = Some((manifest.id, profile)),
        }
    }
    Ok(if chosen.is_some_and(|(_, profile)| profile.is_extended()) {
        EXTENDED_VERSION
    } else {
        DEFAULT_VERSION
    })
}

pub(crate) struct Provider {
    server: PathBuf,
    data_dir: PathBuf,
    mods_dir: Option<PathBuf>,
    expected_save_version: u32,
}

impl Provider {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(server: PathBuf, data_dir: PathBuf) -> Self {
        Self::with_mods_dir(server, data_dir, None, DEFAULT_VERSION)
    }

    pub(crate) fn with_mods_dir(
        server: PathBuf,
        data_dir: PathBuf,
        mods_dir: Option<PathBuf>,
        expected_save_version: u32,
    ) -> Self {
        Self {
            server,
            data_dir,
            mods_dir,
            expected_save_version,
        }
    }

    pub(crate) fn expected_save_version(&self) -> u32 {
        self.expected_save_version
    }

    pub(in crate::realm) fn inspect(&self, bytes: &[u8]) -> Option<Inspected> {
        native_header(bytes, self.expected_save_version)?;
        let reply = self.run("inspect-realm-character", bytes, JSON_LIMIT)?;
        decode_inspection(&reply, self.expected_save_version)
    }

    pub(crate) fn starter(&self, create: &CharCreate, edition: u8, _unix: u32) -> Option<Vec<u8>> {
        // The helper assigns the creation time. Never patch its sealed image.
        let request = create_request(create, edition)?;
        let bytes = self.run("create-realm-character", &request, SAVE_LIMIT - 1)?;
        starter_image(create, edition, bytes, self.expected_save_version)
    }

    fn command(&self, operation: &str) -> Option<Command> {
        let mut command = Command::new(&self.server);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // Windows can implicitly dispatch batch files through cmd.exe.
            if self
                .server
                .extension()
                .is_some_and(|ext| !ext.as_encoded_bytes().eq_ignore_ascii_case(b"exe"))
            {
                return None;
            }
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        if let Some(mods_dir) = &self.mods_dir {
            command.arg("--mods-dir").arg(mods_dir);
        }
        command
            .args([operation, "--d2r", "--data-dir"])
            .arg(&self.data_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        Some(command)
    }

    fn run(&self, operation: &str, input: &[u8], limit: usize) -> Option<Vec<u8>> {
        let permit = Permit::acquire(&ACTIVE)?;
        let deadline = Instant::now() + TIMEOUT;
        let mut child = self.command(operation)?.spawn().ok()?;
        let result = exchange(&mut child, input, limit, deadline, &permit);
        if result.is_none() {
            // Also covers failure to start either I/O thread. A successful
            // try_wait has already reaped the process and wait is idempotent.
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }
}

fn valid_edition(edition: u8) -> bool {
    matches!(
        edition,
        game_version::CLASSIC | game_version::EXPANSION | game_version::WARLOCK
    )
}

fn max_class_for_edition(edition: u8) -> Option<u8> {
    match edition {
        game_version::CLASSIC => Some(4),
        game_version::EXPANSION => Some(6),
        game_version::WARLOCK => Some(7),
        _ => None,
    }
}

fn native_header(bytes: &[u8], expected_save_version: u32) -> Option<Header> {
    if !Namespace::Native34.save_lengths().contains(&bytes.len()) {
        return None;
    }
    let mut reader = Reader::new(bytes);
    let header = D2rHead::read(&mut reader, &Params {}).ok()?.header;
    reader.contents(b"gf", "character stats").ok()?;
    let HeaderLadder::LadderV104(ladder) = &header.ladder else {
        return None;
    };
    (header.version == expected_save_version
        && valid_edition(ladder.game_version)
        && header.size as usize == bytes.len()
        && header.checksum == checksum(bytes))
    .then_some(header)
}

fn starter_image(
    create: &CharCreate,
    edition: u8,
    bytes: Vec<u8>,
    expected_save_version: u32,
) -> Option<Vec<u8>> {
    let header = native_header(&bytes, expected_save_version)?;
    let HeaderLadder::LadderV104(ladder) = &header.ladder else {
        return None;
    };
    let padding = header.preview_name.strip_prefix(create.name.as_bytes())?;
    let mask = char_flags::HARDCORE | char_flags::LADDER | char_flags::DEAD;
    (ladder.game_version == edition
        && (create.flags & FLAG_ROTW == 0 || edition == game_version::WARLOCK)
        && padding.iter().all(|&b| b == 0)
        && u32::from(header.class) == create.character_class
        && header.level == 1
        && header.progression == 0
        && u16::from(header.status) & mask == create.flags & mask)
        .then_some(bytes)
}

fn create_request(create: &CharCreate, edition: u8) -> Option<Vec<u8>> {
    let max_class = max_class_for_edition(edition)?;
    let expansion = edition != game_version::CLASSIC;
    let allowed_flags = if edition == game_version::WARLOCK {
        MODES | FLAG_ROTW
    } else {
        MODES
    };
    if !(1..=15).contains(&create.name.len())
        || create.character_class > u32::from(max_class)
        || create.flags & !allowed_flags != 0
        || (create.flags & char_flags::EXPANSION != 0) != expansion
    {
        return None;
    }
    serde_json::to_vec(&json!({
        "name": create.name,
        "class": create.character_class,
        "hardcore": create.flags & char_flags::HARDCORE != 0,
        "ladder": create.flags & char_flags::LADDER != 0,
        "edition": edition,
    }))
    .ok()
}

fn decode_inspection(bytes: &[u8], expected_save_version: u32) -> Option<Inspected> {
    let mut fields: Map<String, Value> = serde_json::from_slice(bytes).ok()?;
    let inspected = Inspected {
        version: from_value(fields.remove("version")?).ok()?,
        edition: from_value(fields.remove("edition")?).ok()?,
        name: from_value(fields.remove("name")?).ok()?,
        class: from_value(fields.remove("class")?).ok()?,
        level: from_value(fields.remove("level")?).ok()?,
        flags: from_value(fields.remove("flags")?).ok()?,
        progression: from_value(fields.remove("progression")?).ok()?,
        max_difficulty: from_value(fields.remove("max_difficulty")?).ok()?,
        act: from_value(fields.remove("act")?).ok()?,
        appearance: from_value(fields.remove("appearance")?).ok()?,
        colors: from_value(fields.remove("colors")?).ok()?,
    };
    let max_class = max_class_for_edition(inspected.edition)?;
    let expansion = inspected.edition != game_version::CLASSIC;
    let max_level = max_level_for_save_version(expected_save_version);
    (inspected.version == expected_save_version
        && (1..=15).contains(&inspected.name.len())
        && inspected.class <= max_class
        && (1..=max_level).contains(&inspected.level)
        && inspected.flags & !(MODES | char_flags::DEAD) == 0
        && (inspected.flags & char_flags::EXPANSION != 0) == expansion
        && inspected.max_difficulty <= 2
        && inspected.act.is_none_or(|act| act <= 4))
    .then_some(inspected)
}

// Fail fast at capacity. The pipe threads share the permit so a descendant
// holding a pipe open after a timeout cannot cause unbounded thread creation.
struct Permit(&'static AtomicUsize);

impl Permit {
    fn acquire(active: &'static AtomicUsize) -> Option<Arc<Self>> {
        let mut current = active.load(Ordering::Relaxed);
        loop {
            if current >= MAX_ACTIVE {
                return None;
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        Some(Arc::new(Self(active)))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn read_reply(reader: impl Read, limit: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut bytes).ok()?;
    (1..=limit).contains(&bytes.len()).then_some(bytes)
}

fn exchange(
    child: &mut Child,
    input: &[u8],
    limit: usize,
    deadline: Instant,
    permit: &Arc<Permit>,
) -> Option<Vec<u8>> {
    // Both pipes can block, even before the helper has read all its input.
    // Keep the supervising thread free to enforce a single deadline through EOF.
    let mut stdin = child.stdin.take()?;
    let stdout = child.stdout.take()?;
    let request = input.to_owned();
    let writing = Arc::clone(permit);
    let writer = thread::Builder::new()
        .spawn(move || {
            let _permit = writing;
            stdin.write_all(&request)
        })
        .ok()?;
    let reading = Arc::clone(permit);
    let reader = thread::Builder::new()
        .spawn(move || {
            let _permit = reading;
            read_reply(stdout, limit)
        })
        .ok()?;

    let mut writer = Some(writer);
    let mut reader = Some(reader);
    let mut output = None;
    while Instant::now() < deadline {
        // Detect an overlong reply even if the helper keeps running.
        if reader.as_ref().is_some_and(thread::JoinHandle::is_finished) {
            output = Some(reader.take()?.join().ok()??);
        }
        if writer.as_ref().is_some_and(thread::JoinHandle::is_finished) {
            writer.take()?.join().ok()?.ok()?;
        }
        if let Some(status) = child.try_wait().ok()? {
            if !status.success() {
                return None;
            }
            if writer.is_none() && reader.is_none() {
                return output;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn command_keeps_paths_as_single_arguments_and_character_data_off_argv() {
        let provider = Provider::new("realm bin/server.exe".into(), "data & tables".into());
        for operation in ["inspect-realm-character", "create-realm-character"] {
            let command = provider.command(operation).unwrap();
            assert_eq!(command.get_program(), OsStr::new("realm bin/server.exe"));
            assert!(
                command
                    .get_args()
                    .eq([operation, "--d2r", "--data-dir", "data & tables"].map(OsStr::new))
            );
        }

        let with_mods = Provider::with_mods_dir(
            "realm bin/server.exe".into(),
            "data & tables".into(),
            Some("realm mods/pack".into()),
            EXTENDED_VERSION,
        );
        assert_eq!(with_mods.expected_save_version(), EXTENDED_VERSION);
        for operation in ["inspect-realm-character", "create-realm-character"] {
            let command = with_mods.command(operation).unwrap();
            assert_eq!(command.get_program(), OsStr::new("realm bin/server.exe"));
            assert!(
                command.get_args().eq([
                    "--mods-dir",
                    "realm mods/pack",
                    operation,
                    "--d2r",
                    "--data-dir",
                    "data & tables",
                ]
                .map(OsStr::new))
            );
        }
    }

    #[test]
    fn resolve_save_version_follows_enabled_server_mods_and_rejects_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        // Empty dir -> vanilla v105.
        assert_eq!(resolve_save_version(dir.path()), Ok(DEFAULT_VERSION));
        assert!(resolve_save_version(&dir.path().join("missing")).is_err());

        // Client-only and disabled extended mods do not activate EXTENDED_VERSION.
        std::fs::create_dir(dir.path().join("client-ext")).unwrap();
        std::fs::write(
            dir.path().join("client-ext/mod.toml"),
            "id = \"client-ext\"\nname = \"Client\"\nside = \"client\"\ndata_profile = \"d2r34-extended\"\n",
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("disabled-ext")).unwrap();
        std::fs::write(
            dir.path().join("disabled-ext/mod.toml"),
            "id = \"disabled-ext\"\nname = \"Disabled\"\nenabled = false\ndata_profile = \"d2r34-extended\"\n",
        )
        .unwrap();
        assert_eq!(resolve_save_version(dir.path()), Ok(DEFAULT_VERSION));

        // Enabled server/both mod declaring d2r34-extended -> EXTENDED_VERSION.
        std::fs::create_dir(dir.path().join("server-ext")).unwrap();
        std::fs::write(
            dir.path().join("server-ext/mod.toml"),
            "id = \"server-ext\"\nname = \"Server Ext\"\ndata_profile = \"d2r34-extended\"\n",
        )
        .unwrap();
        assert_eq!(resolve_save_version(dir.path()), Ok(EXTENDED_VERSION));

        // Agreeing extended mod is accepted.
        std::fs::create_dir(dir.path().join("server-ext-2")).unwrap();
        std::fs::write(
            dir.path().join("server-ext-2/mod.toml"),
            "id = \"server-ext-2\"\nname = \"Server Ext 2\"\nside = \"server\"\ndata_profile = \"extended\"\n",
        )
        .unwrap();
        assert_eq!(resolve_save_version(dir.path()), Ok(EXTENDED_VERSION));

        // Conflicting profile is refused.
        std::fs::create_dir(dir.path().join("conflict")).unwrap();
        std::fs::write(
            dir.path().join("conflict/mod.toml"),
            "id = \"conflict\"\nname = \"Conflict\"\ndata_profile = \"d2r34-vanilla\"\n",
        )
        .unwrap();
        let err = resolve_save_version(dir.path()).unwrap_err();
        assert!(err.contains("conflicting data profiles"), "{err}");
        std::fs::remove_dir_all(dir.path().join("conflict")).unwrap();

        // Legacy data profile on 3.4 is refused.
        let legacy_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(legacy_dir.path().join("old")).unwrap();
        std::fs::write(
            legacy_dir.path().join("old/mod.toml"),
            "id = \"old\"\nname = \"Old\"\ndata_profile = \"legacy-114d\"\n",
        )
        .unwrap();
        let err = resolve_save_version(legacy_dir.path()).unwrap_err();
        assert!(err.contains("--profile 3.4 cannot be combined"), "{err}");
    }

    #[test]
    fn active_mod_manifest_digest_matches_canonical_sha256_and_filters_mods() {
        let dir = tempfile::tempdir().unwrap();
        let empty = active_mod_manifest_digest(dir.path()).unwrap();
        assert_eq!(empty, crate::realm::link::empty_manifest_digest());
        assert_eq!(
            d2_transport::format_fingerprint_hex(&empty),
            "a9aedb6f03c2bf6ee884e7fea77623c3246e9234c28ea82783f15f87f14f8202"
        );
        assert!(active_mod_manifest_digest(&dir.path().join("missing")).is_err());

        std::fs::create_dir(dir.path().join("client-only-mod")).unwrap();
        std::fs::write(
            dir.path().join("client-only-mod/mod.toml"),
            "id = \"client-only-mod\"\nname = \"Client Only\"\nversion = \"1.0.0\"\nside = \"client\"\ndata_profile = \"d2r34-extended\"\n",
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("client-flag-mod")).unwrap();
        std::fs::write(
            dir.path().join("client-flag-mod/mod.toml"),
            "id = \"client-flag-mod\"\nname = \"Client Flag\"\nversion = \"1.0.0\"\nclient_only = true\ndata_profile = \"d2r34-extended\"\n",
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("visual-only-mod")).unwrap();
        std::fs::write(
            dir.path().join("visual-only-mod/mod.toml"),
            "id = \"visual-only-mod\"\nname = \"Visual Only\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("disabled-mod")).unwrap();
        std::fs::write(
            dir.path().join("disabled-mod/mod.toml"),
            "id = \"disabled-mod\"\nname = \"Disabled\"\nversion = \"1.0.0\"\nenabled = false\nside = \"server\"\n",
        )
        .unwrap();
        assert_eq!(active_mod_manifest_digest(dir.path()).unwrap(), empty);

        std::fs::create_dir(dir.path().join("01-second")).unwrap();
        std::fs::write(
            dir.path().join("01-second/mod.toml"),
            "id = \"mod-beta\"\nname = \"Mod Beta\"\nversion = \"2.5.0\"\nmin_version = \"2.3.4\"\nside = \"server\"\n",
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("99-first")).unwrap();
        std::fs::write(
            dir.path().join("99-first/mod.toml"),
            "id = \"mod-alpha\"\nname = \"Mod Alpha\"\nversion = \"1.0.0\"\ndata_profile = \"d2r34-extended\"\n",
        )
        .unwrap();

        let digest = active_mod_manifest_digest(dir.path()).unwrap();
        assert_eq!(
            d2_transport::format_fingerprint_hex(&digest),
            "892b7641015df62da2fc9d85e2a306ffbf54e025a3aa10f463bb81fd54e6c42e"
        );

        let reversed = tempfile::tempdir().unwrap();
        std::fs::create_dir(reversed.path().join("01-first")).unwrap();
        std::fs::write(
            reversed.path().join("01-first/mod.toml"),
            "id = \"mod-alpha\"\nname = \"Mod Alpha\"\nversion = \"1.0.0\"\ndata_profile = \"d2r34-extended\"\n",
        )
        .unwrap();
        std::fs::create_dir(reversed.path().join("99-second")).unwrap();
        std::fs::write(
            reversed.path().join("99-second/mod.toml"),
            "id = \"mod-beta\"\nname = \"Mod Beta\"\nversion = \"2.5.0\"\nmin_version = \"2.3.4\"\nside = \"server\"\n",
        )
        .unwrap();
        assert_eq!(active_mod_manifest_digest(reversed.path()).unwrap(), digest);

        std::fs::create_dir(dir.path().join("dup-alpha")).unwrap();
        std::fs::write(
            dir.path().join("dup-alpha/mod.toml"),
            "id = \"mod-alpha\"\nname = \"Dup Alpha\"\nversion = \"1.0.0\"\nside = \"server\"\n",
        )
        .unwrap();
        let dup_err = active_mod_manifest_digest(dir.path()).unwrap_err();
        assert!(
            dup_err.to_string().contains("duplicate server mod id"),
            "{dup_err}"
        );
        std::fs::remove_dir_all(dir.path().join("dup-alpha")).unwrap();

        std::fs::create_dir(dir.path().join("broken")).unwrap();
        std::fs::write(dir.path().join("broken/mod.toml"), "not = [valid toml").unwrap();
        assert!(active_mod_manifest_digest(dir.path()).is_err());

        let oversized_id = "a".repeat(u16::MAX as usize + 1);
        assert!(canonical_mod_manifest_digest(vec![(oversized_id, "1.0.0".into())]).is_err());
        let oversized_ver = "1".repeat(u16::MAX as usize + 1);
        assert!(canonical_mod_manifest_digest(vec![("mod-alpha".into(), oversized_ver)]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_rejects_batch_dispatch() {
        let provider = Provider::new("server.CmD".into(), "data".into());
        assert!(provider.command("inspect-realm-character").is_none());
    }

    #[test]
    fn request_contains_only_server_creation_fields() {
        let mut create = CharCreate {
            name: "River".into(),
            character_class: 7,
            flags: char_flags::EXPANSION,
        };
        for hardcore in [false, true] {
            for ladder in [false, true] {
                for rotw in [0, FLAG_ROTW] {
                    create.flags = char_flags::EXPANSION
                        | rotw
                        | if hardcore { char_flags::HARDCORE } else { 0 }
                        | if ladder { char_flags::LADDER } else { 0 };
                    let bytes = create_request(&create, game_version::WARLOCK).unwrap();
                    assert_eq!(
                        serde_json::from_slice::<Value>(&bytes).unwrap(),
                        json!({"name":"River","class":7,"hardcore":hardcore,"ladder":ladder,"edition":3})
                    );
                }
            }
        }
        // Classic (1) and Expansion (2) requests validate their edition, flags, and class ceilings.
        let classic = CharCreate {
            name: "Classic".into(),
            character_class: 4,
            flags: 0,
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&create_request(&classic, game_version::CLASSIC).unwrap()).unwrap(),
            json!({"name":"Classic","class":4,"hardcore":false,"ladder":false,"edition":1})
        );
        assert!(create_request(&classic, game_version::EXPANSION).is_none());
        let classic_rotw = CharCreate {
            flags: FLAG_ROTW,
            ..classic.clone()
        };
        assert!(create_request(&classic_rotw, game_version::CLASSIC).is_none());
        assert!(create_request(&classic_rotw, game_version::WARLOCK).is_none());
        let exp = CharCreate {
            name: "ExpHero".into(),
            character_class: 6,
            flags: char_flags::EXPANSION,
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&create_request(&exp, game_version::EXPANSION).unwrap()).unwrap(),
            json!({"name":"ExpHero","class":6,"hardcore":false,"ladder":false,"edition":2})
        );
        // FLAG_ROTW is rejected on Expansion (edition 2) and accepted on RotW (edition 3).
        let exp_rotw = CharCreate {
            flags: char_flags::EXPANSION | FLAG_ROTW,
            ..exp.clone()
        };
        assert!(create_request(&exp_rotw, game_version::EXPANSION).is_none());
        assert_eq!(
            serde_json::from_slice::<Value>(&create_request(&exp_rotw, game_version::WARLOCK).unwrap()).unwrap(),
            json!({"name":"ExpHero","class":6,"hardcore":false,"ladder":false,"edition":3})
        );
        // Warlock (class 7) cannot be created in Expansion (edition 2).
        assert!(create_request(&create, game_version::EXPANSION).is_none());
        create.flags |= char_flags::DEAD;
        assert!(create_request(&create, game_version::WARLOCK).is_none());
        create.flags = char_flags::EXPANSION;
        create.character_class = 8;
        assert!(create_request(&create, game_version::WARLOCK).is_none());
    }

    fn inspection() -> Value {
        json!({
            "version":105, "edition":3, "name":"River", "class":7,
            "level":81, "flags":100, "progression":10, "max_difficulty":2,
            "act":4, "appearance":[1,2,3,4,5,6,7,8,9,10,11],
            "colors":[0,1,2,3,4,5,6,7,8,9,255]
        })
    }

    fn sealed_head(version: u32, edition: u8, name: &str, class: u8, status: u8) -> Vec<u8> {
        use d2_save::save_header::MAGIC;
        let mut blank = vec![0; 403 + 298 + 80 + 52];
        blank[..4].copy_from_slice(&MAGIC);
        blank[4..8].copy_from_slice(&version.to_le_bytes());
        blank[403..407].copy_from_slice(b"Woo!");
        blank[701..703].copy_from_slice(b"WS");
        blank[781..783].copy_from_slice(&[1, 119]);
        let mut head = D2rHead::read(&mut Reader::new(&blank), &Params {}).unwrap();
        let HeaderLadder::LadderV104(ladder) = &mut head.header.ladder else {
            panic!("expected v104+ ladder");
        };
        ladder.game_version = edition;
        head.header.preview_name[..name.len()].copy_from_slice(name.as_bytes());
        head.header.class = class;
        head.header.status = status;
        head.header.level = 1;
        head.trailing = b"gf\0".to_vec();
        head.header.size = head.encode().len() as u32;
        head.header.checksum = checksum(&head.encode());
        head.encode()
    }

    #[test]
    fn starter_checks_sealed_header_and_identity_without_rewriting() {
        // Only the envelope and fixed head are under test. The server and
        // roster inspector validate the table-dependent tail before storage.
        let mut image = sealed_head(
            DEFAULT_VERSION,
            game_version::WARLOCK,
            "River",
            7,
            char_flags::HARDCORE as u8,
        );
        let mut create = CharCreate {
            name: "River".into(),
            character_class: 7,
            flags: char_flags::EXPANSION | char_flags::HARDCORE,
        };
        assert_eq!(
            starter_image(&create, game_version::WARLOCK, image.clone(), DEFAULT_VERSION).as_ref(),
            Some(&image)
        );
        let rotw_create = CharCreate {
            flags: create.flags | FLAG_ROTW,
            ..create.clone()
        };
        assert_eq!(
            starter_image(
                &rotw_create,
                game_version::WARLOCK,
                image.clone(),
                DEFAULT_VERSION
            )
            .as_ref(),
            Some(&image)
        );
        // Cross-version rejection: v105 image refused on extended realm.
        assert!(
            starter_image(&create, game_version::WARLOCK, image.clone(), EXTENDED_VERSION)
                .is_none()
        );
        assert!(
            starter_image(&create, game_version::EXPANSION, image.clone(), DEFAULT_VERSION)
                .is_none()
        );
        create.name.pop();
        assert!(
            starter_image(&create, game_version::WARLOCK, image.clone(), DEFAULT_VERSION)
                .is_none()
        );
        create.name.push('r');
        create.flags |= char_flags::LADDER;
        assert!(
            starter_image(&create, game_version::WARLOCK, image.clone(), DEFAULT_VERSION)
                .is_none()
        );
        image[12] ^= 1;
        assert!(native_header(&image, DEFAULT_VERSION).is_none());
        assert!(native_header(&image[..403], DEFAULT_VERSION).is_none());
        // Keep a valid envelope on both sides of the byte limit.
        for len in [1_048_575usize, 1_048_576] {
            image.resize(len, 0);
            image[8..12].copy_from_slice(&(len as u32).to_le_bytes());
            let sum = checksum(&image);
            image[12..16].copy_from_slice(&sum.to_le_bytes());
            assert_eq!(
                native_header(&image, DEFAULT_VERSION).is_some(),
                len == 1_048_575
            );
        }

        // Extended version (0x5844_0069) accepted on extended realm, refused on vanilla realm.
        let ext_image = sealed_head(
            EXTENDED_VERSION,
            game_version::EXPANSION,
            "River",
            1,
            char_flags::HARDCORE as u8,
        );
        let ext_create = CharCreate {
            name: "River".into(),
            character_class: 1,
            flags: char_flags::EXPANSION | char_flags::HARDCORE,
        };
        assert_eq!(
            starter_image(
                &ext_create,
                game_version::EXPANSION,
                ext_image.clone(),
                EXTENDED_VERSION
            )
            .as_ref(),
            Some(&ext_image)
        );
        assert!(
            starter_image(
                &ext_create,
                game_version::EXPANSION,
                ext_image.clone(),
                DEFAULT_VERSION
            )
            .is_none()
        );
        assert!(native_header(&ext_image, EXTENDED_VERSION).is_some());
        assert!(native_header(&ext_image, DEFAULT_VERSION).is_none());
    }

    #[test]
    fn inspection_preserves_mode_bits_and_unknown_act() {
        let mut reply = inspection();
        let parsed = decode_inspection(format!("{reply}\n").as_bytes(), DEFAULT_VERSION).unwrap();
        assert_eq!((parsed.version, parsed.edition, parsed.class), (105, 3, 7));
        assert_eq!(parsed.name, "River");
        assert_eq!(
            (parsed.level, parsed.flags, parsed.progression),
            (81, 100, 10)
        );
        assert_eq!((parsed.max_difficulty, parsed.act), (2, Some(4)));
        assert_eq!(parsed.appearance, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        assert_eq!(parsed.colors, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 255]);
        reply["act"] = Value::Null;
        assert_eq!(
            decode_inspection(reply.to_string().as_bytes(), DEFAULT_VERSION)
                .unwrap()
                .act,
            None
        );
        reply.as_object_mut().unwrap().remove("act");
        assert!(decode_inspection(reply.to_string().as_bytes(), DEFAULT_VERSION).is_none());
    }

    #[test]
    fn extended_inspection_accepts_extended_version_and_levels_up_to_127() {
        let mut ext = inspection();
        ext["version"] = json!(EXTENDED_VERSION);
        ext["level"] = json!(120);
        let parsed = decode_inspection(ext.to_string().as_bytes(), EXTENDED_VERSION).unwrap();
        assert_eq!((parsed.version, parsed.level), (EXTENDED_VERSION, 120));
        // Cross-version rejection in both directions.
        assert!(decode_inspection(ext.to_string().as_bytes(), DEFAULT_VERSION).is_none());
        assert!(decode_inspection(inspection().to_string().as_bytes(), EXTENDED_VERSION).is_none());
        // Level ceilings: 127 allowed on extended, 128 rejected; 100 rejected on vanilla.
        ext["level"] = json!(127);
        assert!(decode_inspection(ext.to_string().as_bytes(), EXTENDED_VERSION).is_some());
        ext["level"] = json!(128);
        assert!(decode_inspection(ext.to_string().as_bytes(), EXTENDED_VERSION).is_none());
        let mut vanilla_over = inspection();
        vanilla_over["level"] = json!(100);
        assert!(decode_inspection(vanilla_over.to_string().as_bytes(), DEFAULT_VERSION).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn provider_forwards_mods_dir_and_roundtrips_extended_save_through_helper() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mods_dir = dir.path().join("mods");
        std::fs::create_dir(&mods_dir).unwrap();
        let save_path = dir.path().join("starter.d2s");
        let ext_save = sealed_head(
            EXTENDED_VERSION,
            game_version::EXPANSION,
            "River",
            1,
            char_flags::LADDER as u8,
        );
        std::fs::write(&save_path, &ext_save).unwrap();

        let helper = dir.path().join("mock-server.sh");
        let script = format!(
            "#!/bin/sh\n\
             set -eu\n\
             if [ \"$1\" != \"--mods-dir\" ] || [ \"$2\" != \"{}\" ]; then exit 2; fi\n\
             op=\"$3\"\n\
             if [ \"$4\" != \"--d2r\" ] || [ \"$5\" != \"--data-dir\" ]; then exit 3; fi\n\
             cat >/dev/null\n\
             if [ \"$op\" = \"create-realm-character\" ]; then\n\
               cat \"{}\"\n\
             elif [ \"$op\" = \"inspect-realm-character\" ]; then\n\
               printf '{{\"version\":{},\"edition\":2,\"name\":\"River\",\"class\":1,\"level\":1,\"flags\":96,\"progression\":0,\"max_difficulty\":0,\"act\":0,\"appearance\":[0,0,0,0,0,0,0,0,0,0,0],\"colors\":[0,0,0,0,0,0,0,0,0,0,0]}}\\n'\n\
             else\n\
               exit 4\n\
             fi\n",
            mods_dir.display(),
            save_path.display(),
            EXTENDED_VERSION,
        );
        std::fs::write(&helper, script).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let provider = Provider::with_mods_dir(
            helper.clone(),
            dir.path().join("data"),
            Some(mods_dir.clone()),
            EXTENDED_VERSION,
        );
        let create = CharCreate {
            name: "River".into(),
            character_class: 1,
            flags: char_flags::EXPANSION | char_flags::LADDER,
        };
        let created = provider.starter(&create, game_version::EXPANSION, 0).unwrap();
        assert_eq!(created, ext_save);
        let inspected = provider.inspect(&created).unwrap();
        assert_eq!((inspected.version, inspected.edition, inspected.name.as_str()), (EXTENDED_VERSION, 2, "River"));

        // A vanilla provider pointing at the same helper rejects the extended save.
        let vanilla = Provider::with_mods_dir(
            helper,
            dir.path().join("data"),
            Some(mods_dir),
            DEFAULT_VERSION,
        );
        assert!(vanilla.starter(&create, game_version::EXPANSION, 0).is_none());
        assert!(vanilla.inspect(&created).is_none());
    }

    #[test]
    fn rejects_mixed_stdout_wrong_profiles_and_invalid_field_widths() {
        let good = inspection();
        for text in [
            format!("{good}{good}"),
            format!("diagnostic\n{good}"),
            format!("{good} log"),
        ] {
            assert!(decode_inspection(text.as_bytes(), DEFAULT_VERSION).is_none());
        }
        for (field, invalid) in [
            ("version", json!(104)),
            ("version", json!(EXTENDED_VERSION)),
            ("edition", json!(4)),
            ("edition", json!(2)), // class 7 (Warlock) is invalid in edition 2
            ("class", json!(256)),
            ("level", json!(-1)),
            ("flags", json!(0x120)),
            ("act", json!(5)),
            ("max_difficulty", json!(3)),
            ("progression", json!("1")),
            ("appearance", json!([0, 1])),
            ("colors", json!([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 256])),
        ] {
            let mut reply = good.clone();
            reply[field] = invalid;
            assert!(
                decode_inspection(reply.to_string().as_bytes(), DEFAULT_VERSION).is_none(),
                "{field}"
            );
        }
    }

    #[test]
    fn bounded_raw_output_keeps_binary_bytes_and_checks_eof() {
        let bytes = [0, 0xff, b'\n', 0];
        assert_eq!(read_reply(&bytes[..], bytes.len()), Some(bytes.to_vec()));
        assert!(read_reply(std::io::empty(), JSON_LIMIT).is_none());
        let largest = std::io::repeat(0xff).take((SAVE_LIMIT - 1) as u64);
        assert_eq!(
            read_reply(largest, SAVE_LIMIT - 1).unwrap().len(),
            SAVE_LIMIT - 1
        );
        let mut oversized = std::io::repeat(0).take(SAVE_LIMIT as u64 + 1);
        assert!(read_reply(&mut oversized, SAVE_LIMIT - 1).is_none());
        assert_eq!(oversized.limit(), 1);
    }

    #[test]
    fn process_slot_remains_occupied_until_pipes_close() {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let mut slots: Vec<_> = (0..MAX_ACTIVE)
            .map(|_| Permit::acquire(&COUNT).unwrap())
            .collect();
        let pipe = Arc::clone(&slots[0]);
        slots.remove(0);
        assert!(Permit::acquire(&COUNT).is_none());
        drop(pipe);
        assert!(Permit::acquire(&COUNT).is_some());
        drop(slots);
        assert_eq!(COUNT.load(Ordering::Relaxed), 0);
    }
}
