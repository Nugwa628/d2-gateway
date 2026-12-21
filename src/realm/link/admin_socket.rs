//! The running gateway's admin socket: revocations have to act on live links, and while a gateway runs it holds
//! the hub's session lock, so no other process can change `d2link`.
//!
//! One connection carries one JSON line each way. The socket is in the journal directory and owner-only: whoever
//! can open it could already run the offline commands.

use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{FileTypeExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::Duration,
};

use serde_json::{Value, json};

use super::{LinkHub, cli::LiveCmd};
use crate::{
    host::StopHandle,
    native::link_pg::{
        model::dev_menu_note_ok,
        tx::{admin::HostTarget, lease::account_key_ok},
    },
};

const FILE: &str = "admin.sock";
const MAX_REQUEST: u64 = 4096;
const POLL: Duration = Duration::from_millis(50);
/// A peer that stalls holds up the next command, never the gateway.
const PEER_TIMEOUT: Duration = Duration::from_secs(2);
/// The gateway answers after the database commit, which can wait on other transactions.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn path(journal_dir: &Path) -> PathBuf {
    journal_dir.join(FILE)
}

fn target_json(target: &HostTarget) -> (&'static str, &str) {
    match target {
        HostTarget::Account(name) => ("account", name),
        HostTarget::Node(id) => ("id", id),
    }
}

pub(super) fn encode(cmd: &LiveCmd) -> Value {
    match cmd {
        LiveCmd::NodeRevoke { id } => json!({"cmd": "node-revoke", "id": id}),
        LiveCmd::HostingRevoke { target, note } => {
            let (key, name) = target_json(target);
            json!({"cmd": "hosting-revoke", key: name, "note": note})
        }
        LiveCmd::HostingRestore { target } => {
            let (key, name) = target_json(target);
            json!({"cmd": "hosting-restore", key: name})
        }
        LiveCmd::HostingList => json!({"cmd": "hosting-list"}),
    }
}

pub(super) fn decode(request: &Value) -> Option<LiveCmd> {
    let field = |name: &str| request.get(name).and_then(Value::as_str);
    let target = || match (field("account"), field("id")) {
        (Some(name), None) if account_key_ok(name) => Some(HostTarget::Account(name.to_owned())),
        (None, Some(id)) => Some(HostTarget::Node(id.to_owned())),
        _ => None,
    };
    Some(match field("cmd")? {
        "node-revoke" => LiveCmd::NodeRevoke {
            id: field("id")?.to_owned(),
        },
        "hosting-revoke" => LiveCmd::HostingRevoke {
            target: target()?,
            note: match field("note") {
                Some(note) if !dev_menu_note_ok(note) => return None,
                note => note.map(str::to_owned),
            },
        },
        "hosting-restore" => LiveCmd::HostingRestore { target: target()? },
        "hosting-list" => LiveCmd::HostingList,
        _ => return None,
    })
}

/// Commit the command, then carry a revocation out on the live links.
pub(super) fn execute(hub: &LinkHub, cmd: &LiveCmd) -> Result<String, String> {
    let (mut message, revoked) = hub
        .link()
        .with(|link| cmd.run(link))
        .map_err(|error| error.to_string())?;
    if !matches!(cmd, LiveCmd::HostingList) {
        eprintln!("link admin: {}", message.replace('\n', "; "));
    }
    if !revoked.nodes.is_empty() {
        match hub.enforce(&revoked) {
            Ok(closed) => message.push_str(&format!("\n{closed} running node link(s) closed")),
            // The links are closed by now, and the periodic certificate sync tries again.
            Err(error) => message.push_str(&format!(
                "\nwarning: the certificate list was not reloaded yet: {error}"
            )),
        }
    }
    Ok(message)
}

fn answer(hub: &LinkHub, stream: UnixStream) -> io::Result<()> {
    // An accepted socket does not inherit the listener's non-blocking mode everywhere.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(PEER_TIMEOUT))?;
    stream.set_write_timeout(Some(PEER_TIMEOUT))?;
    let mut line = String::new();
    BufReader::new((&stream).take(MAX_REQUEST)).read_line(&mut line)?;
    let request = line
        .ends_with('\n')
        .then(|| serde_json::from_str(&line).ok())
        .flatten();
    let result = match request.as_ref().and_then(decode) {
        Some(cmd) => execute(hub, &cmd),
        None => Err("the gateway does not know this command (is it an older version?)".to_owned()),
    };
    let (ok, message) = match result {
        Ok(message) => (true, message),
        Err(message) => (false, message),
    };
    writeln!(&stream, "{}", json!({"ok": ok, "message": message}))
}

/// Serve admin commands until `stop`. Only the process that holds the hub's session lock may call this.
pub(super) fn serve(
    journal_dir: &Path,
    hub: LinkHub,
    stop: StopHandle,
) -> io::Result<JoinHandle<()>> {
    let path = path(journal_dir);
    // The session lock proves that no other gateway serves this journal, so a socket left behind is stale.
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&path)?,
        Ok(_) => return Err(io::Error::other("admin.sock is not a socket")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    thread::Builder::new()
        .name("link-admin".into())
        .spawn(move || {
            while !stop.is_requested() {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if let Err(error) = answer(&hub, stream) {
                            eprintln!("link admin: connection failed: {error}");
                        }
                    }
                    Err(_) => thread::sleep(POLL),
                }
            }
            let _ = fs::remove_file(&path);
        })
}

/// Have the running gateway execute `cmd`; `None` when no gateway is listening.
pub(super) fn send(journal_dir: &Path, cmd: &LiveCmd) -> io::Result<Option<String>> {
    let path = path(journal_dir);
    let stream = match UnixStream::connect(&path) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                // `InvalidInput`: the path is too long for a socket, so no gateway serves one there either.
                io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::InvalidInput
            ) =>
        {
            return Ok(None);
        }
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "cannot reach the running gateway at {}, use its user account: {error}",
                    path.display()
                ),
            ));
        }
    };
    let unknown = |error: io::Error| {
        io::Error::other(format!(
            "the running gateway did not confirm the command ({error}): check with `hosting list`"
        ))
    };
    stream.set_read_timeout(Some(ANSWER_TIMEOUT))?;
    writeln!(&stream, "{}", encode(cmd)).map_err(unknown)?;
    let mut line = String::new();
    BufReader::new(&stream)
        .read_line(&mut line)
        .map_err(unknown)?;
    let reply: Value =
        serde_json::from_str(&line).map_err(|_| unknown(io::Error::other("no answer")))?;
    let message = reply
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("no message")
        .to_owned();
    if reply.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(Some(message))
    } else {
        Err(io::Error::other(message))
    }
}
