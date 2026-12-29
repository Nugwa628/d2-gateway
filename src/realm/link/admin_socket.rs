//! The running gateway's admin socket: revocations have to act on live links, and while a gateway runs it holds
//! the hub's session lock, so no other process can change `d2link`.
//!
//! One connection carries one JSON line each way. The socket is in the journal directory. Only the gateway's own
//! user may use it, and root, which could become that user anyway: the kernel says who connects (`SO_PEERCRED`),
//! and the file is never open to anyone else, not even while it is created.

use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

pub(crate) use super::cli::MaintenanceAction;
use super::{
    LinkHub,
    cli::{ClassicCmd, LiveCmd},
};
use crate::{
    host::StopHandle,
    native::link_pg::{
        model::dev_menu_note_ok,
        tx::{admin::HostTarget, lease::account_key_ok},
    },
};

const FILE: &str = "admin.sock";
/// Private directory the socket is created in, before it is moved to its place.
const STAGING: &str = ".admin";
const MAX_REQUEST: usize = 4096;
const MAX_ANSWER: usize = 4 << 20;
const POLL: Duration = Duration::from_millis(50);
/// All the time one peer gets to send its request, and again to take the answer.
const PEER_TIMEOUT: Duration = Duration::from_secs(2);
/// The gateway answers after the database commit, which can wait on other transactions.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// One line each way against an overall deadline, so a peer that drips bytes cannot stretch it. Gives up on `stop`.
struct Line<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
    stop: Option<&'a StopHandle>,
}

impl<'a> Line<'a> {
    fn new(stream: &'a UnixStream, within: Duration, stop: Option<&'a StopHandle>) -> Self {
        Self {
            stream,
            deadline: Instant::now() + within,
            stop,
        }
    }

    /// Retry `io` in short waits until it makes progress.
    fn step(&self, mut io: impl FnMut() -> io::Result<usize>) -> io::Result<usize> {
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "too slow"));
            }
            let wait = Some(left.min(POLL));
            self.stream.set_read_timeout(wait)?;
            self.stream.set_write_timeout(wait)?;
            match io() {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if self.stop.is_some_and(StopHandle::is_requested) {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "stopping"));
                    }
                }
                other => return other,
            }
        }
    }

    fn read(&self, max: usize) -> io::Result<String> {
        let mut line = Vec::new();
        let mut block = [0; 4096];
        while line.last() != Some(&b'\n') {
            let got = self.step(|| (&mut &*self.stream).read(&mut block))?;
            line.extend_from_slice(&block[..got]);
            if got == 0 || line.len() > max {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not one line of the allowed length",
                ));
            }
            if self.stop.is_some_and(StopHandle::is_requested) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "stopping"));
            }
        }
        String::from_utf8(line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8"))
    }

    fn write(&self, value: &Value) -> io::Result<()> {
        let line = format!("{value}\n");
        let mut rest = line.as_bytes();
        while !rest.is_empty() {
            let sent = self.step(|| (&mut &*self.stream).write(rest))?;
            if sent == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = &rest[sent..];
        }
        Ok(())
    }
}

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
        LiveCmd::Broadcast { message } => json!({"cmd": "broadcast", "message": message}),
        LiveCmd::Maintenance(MaintenanceAction::Pause) => json!({"cmd": "maintenance_pause"}),
        LiveCmd::Maintenance(MaintenanceAction::Resume) => json!({"cmd": "maintenance_resume"}),
        LiveCmd::Maintenance(MaintenanceAction::Status) => json!({"cmd": "maintenance_status"}),
        LiveCmd::Classic(cmd) => cmd.encode(),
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
        "broadcast" => LiveCmd::Broadcast {
            message: field("message")?.to_owned(),
        },
        "maintenance_pause" => LiveCmd::Maintenance(MaintenanceAction::Pause),
        "maintenance_resume" => LiveCmd::Maintenance(MaintenanceAction::Resume),
        "maintenance_status" => LiveCmd::Maintenance(MaintenanceAction::Status),
        _ => LiveCmd::Classic(ClassicCmd::decode(request)?),
    })
}

/// Commit the command, then end the sessions and seats it ends.
fn execute_classic(hub: &LinkHub, cmd: &ClassicCmd) -> Result<String, String> {
    if hub.classic_policy().is_none()
        && let Some(refusal) = cmd.needs_switch()
    {
        return Err(refusal.to_owned());
    }
    let mut done = hub
        .link()
        .with(|link| cmd.run(link))
        .map_err(|error| error.to_string())??;
    if let Some(log) = &done.log {
        eprintln!("link admin: {}", log.replace('\n', "; "));
    }
    if let Some(realm) = hub.classic_realm() {
        realm.enforce(&done.ended);
    } else {
        // Without the switch nobody is signed in, but a seat from before may still be open.
        hub.end_seats(&done.ended.leases);
    }
    if matches!(cmd, ClassicCmd::Status) {
        let nodes = hub.online_nodes();
        done.message.push_str(&if hub.classic_policy().is_some() {
            format!(
                "\n--classic-seats is on, {} of {} linked node(s) take 1.14d seats",
                nodes.iter().filter(|node| node.classic_seats).count(),
                nodes.len()
            )
        } else {
            "\n--classic-seats is off".to_owned()
        });
    }
    Ok(done.message)
}

/// Commit the command, then carry a revocation out on the live links.
pub(super) fn execute(hub: &LinkHub, cmd: &LiveCmd) -> Result<String, String> {
    match cmd {
        LiveCmd::Broadcast { message } => {
            let delivered = hub
                .chat()
                .try_broadcast_system(message)
                .map_err(str::to_owned)?;
            let reply = format!("delivered={delivered}");
            eprintln!("link admin: broadcast {reply}");
            return Ok(reply);
        }
        LiveCmd::Maintenance(MaintenanceAction::Pause) => {
            hub.set_maintenance_mode(true);
            let reply = "maintenance=paused new_games=blocked".to_owned();
            eprintln!("link admin: {reply}");
            return Ok(reply);
        }
        LiveCmd::Maintenance(MaintenanceAction::Resume) => {
            hub.set_maintenance_mode(false);
            let reply = "maintenance=off new_games=allowed".to_owned();
            eprintln!("link admin: {reply}");
            return Ok(reply);
        }
        LiveCmd::Maintenance(MaintenanceAction::Status) => {
            let reply = if hub.maintenance_mode() {
                "maintenance=paused new_games=blocked"
            } else {
                "maintenance=off new_games=allowed"
            };
            return Ok(reply.to_owned());
        }
        LiveCmd::Classic(cmd) => return execute_classic(hub, cmd),
        LiveCmd::NodeRevoke { .. }
        | LiveCmd::HostingRevoke { .. }
        | LiveCmd::HostingRestore { .. }
        | LiveCmd::HostingList => {}
    }
    let (mut message, revoked) = hub
        .link()
        .with(|link| cmd.run(link))
        .map_err(|error| error.to_string())??;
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

/// `own` is the gateway's user id.
pub(super) fn may_command(peer: u32, own: u32) -> bool {
    peer == own || peer == 0
}

fn answer(hub: &LinkHub, stream: &UnixStream, own: u32, stop: &StopHandle) -> io::Result<()> {
    // An accepted socket does not inherit the listener's non-blocking mode everywhere.
    stream.set_nonblocking(false)?;
    let peer = rustix::net::sockopt::socket_peercred(stream)?.uid.as_raw();
    let result = if may_command(peer, own) {
        let line = Line::new(stream, PEER_TIMEOUT, Some(stop)).read(MAX_REQUEST)?;
        match serde_json::from_str(&line).ok().as_ref().and_then(decode) {
            Some(cmd) => execute(hub, &cmd),
            None => Err(
                "the gateway does not know this command (is it an older version?)".to_owned(),
            ),
        }
    } else {
        eprintln!("link admin: refused a connection of user id {peer}");
        Err("only the gateway's own user and root may give admin commands".to_owned())
    };
    let (ok, message) = match result {
        Ok(message) => (true, message),
        Err(message) => (false, message),
    };
    Line::new(stream, PEER_TIMEOUT, Some(stop)).write(&json!({"ok": ok, "message": message}))
}

/// Bind the socket in a directory only this user can enter, then move it into place with its final mode.
fn bind(journal_dir: &Path) -> io::Result<UnixListener> {
    let staging = journal_dir.join(STAGING);
    let staged = staging.join("s");
    // Left behind by a gateway that was killed right here.
    let _ = fs::remove_file(&staged);
    let _ = fs::remove_dir(&staging);
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let bound = UnixListener::bind(&staged).and_then(|listener| {
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o600))?;
        fs::rename(&staged, path(journal_dir))?;
        Ok(listener)
    });
    let _ = fs::remove_file(&staged);
    let _ = fs::remove_dir(&staging);
    bound
}

/// Serve admin commands until `stop`. Only the process that holds the hub's session lock may call this.
pub(super) fn serve(
    journal_dir: &Path,
    hub: LinkHub,
    stop: StopHandle,
) -> io::Result<JoinHandle<()>> {
    serve_as(rustix::process::geteuid().as_raw(), journal_dir, hub, stop)
}

/// [`serve`] for the gateway user `own`.
pub(super) fn serve_as(
    own: u32,
    journal_dir: &Path,
    hub: LinkHub,
    stop: StopHandle,
) -> io::Result<JoinHandle<()>> {
    let path = path(journal_dir);
    // The session lock proves that no other gateway serves this journal, so a socket left behind is stale.
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_socket() => {}
        Ok(_) => return Err(io::Error::other("admin.sock is not a socket")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = bind(journal_dir)?;
    listener.set_nonblocking(true)?;
    thread::Builder::new()
        .name("link-admin".into())
        .spawn(move || {
            while !stop.is_requested() {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if let Err(error) = answer(&hub, &stream, own, &stop) {
                            eprintln!("link admin: connection failed: {error}");
                        }
                    }
                    Err(_) => thread::sleep(POLL),
                }
            }
            let _ = fs::remove_file(&path);
        })
}

fn unconfirmed_hint(cmd: &LiveCmd) -> &'static str {
    match cmd {
        LiveCmd::HostingRevoke { .. } | LiveCmd::HostingRestore { .. } | LiveCmd::HostingList => {
            "check with `hosting list`"
        }
        LiveCmd::NodeRevoke { .. } | LiveCmd::Broadcast { .. } | LiveCmd::Maintenance(_) => {
            "verify gateway state before retrying"
        }
        LiveCmd::Classic(cmd) => cmd.unconfirmed_hint(),
    }
}

enum SocketOutcome {
    NotListening(io::Error),
    Transport(io::Error),
    Reply(Result<String, String>),
}

fn exchange(path: &Path, cmd: &LiveCmd) -> SocketOutcome {
    let stream = match UnixStream::connect(path) {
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
            return SocketOutcome::NotListening(error);
        }
        Err(error) => {
            return SocketOutcome::Transport(io::Error::new(
                error.kind(),
                format!(
                    "cannot reach the running gateway at {}, use its user account: {error}",
                    path.display()
                ),
            ));
        }
    };
    let hint = unconfirmed_hint(cmd);
    let unknown = |error: io::Error| {
        SocketOutcome::Transport(io::Error::other(format!(
            "the running gateway did not confirm the command ({error}): {hint}"
        )))
    };
    let line = Line::new(&stream, ANSWER_TIMEOUT, None);
    if let Err(error) = line.write(&encode(cmd)) {
        return unknown(error);
    }
    let raw = match line.read(MAX_ANSWER) {
        Ok(raw) => raw,
        Err(error) => return unknown(error),
    };
    let reply: Value = match serde_json::from_str(&raw) {
        Ok(reply) => reply,
        Err(_) => return unknown(io::Error::other("no answer")),
    };
    let message = reply
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("no message")
        .to_owned();
    if reply.get("ok").and_then(Value::as_bool) == Some(true) {
        SocketOutcome::Reply(Ok(message))
    } else {
        SocketOutcome::Reply(Err(message))
    }
}

pub(crate) fn send_to(path: &Path, cmd: &LiveCmd) -> Result<Result<String, String>, String> {
    match exchange(path, cmd) {
        SocketOutcome::Reply(reply) => Ok(reply),
        SocketOutcome::NotListening(error) => Err(format!(
            "no running gateway is listening at {}: {error}",
            path.display()
        )),
        SocketOutcome::Transport(error) => Err(error.to_string()),
    }
}

/// Have the running gateway execute `cmd`; `None` when no gateway is listening.
pub(crate) fn send(journal_dir: &Path, cmd: &LiveCmd) -> io::Result<Option<String>> {
    match exchange(&path(journal_dir), cmd) {
        SocketOutcome::Reply(Ok(message)) => Ok(Some(message)),
        SocketOutcome::Reply(Err(message)) => Err(io::Error::other(message)),
        SocketOutcome::NotListening(_) => Ok(None),
        SocketOutcome::Transport(error) => Err(error),
    }
}
