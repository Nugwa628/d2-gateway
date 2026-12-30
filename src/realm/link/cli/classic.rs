// SPDX-License-Identifier: AGPL-3.0-or-later

//! The operator's commands for 1.14d players: invites, devices, invited accounts and the state of the switch.

use std::time::Duration;

use d2_bnet::device_auth::TypedCode;
use serde_json::{Value, json};

use super::{Opts, Result, canonical_account, note, unbind, utc};
use crate::native::link_pg::{
    TxResult,
    journal::{hex, unhex},
    link::Link,
    model::{Device, DeviceRef, Invite, Ts, dev_menu_note_ok},
    tx::{
        classic::{InviteCreated, InviteRevoked, InviteSpec, SeatsEnded, invite_code_hash},
        lease::account_key_ok,
    },
};

const DAY: Duration = Duration::from_secs(24 * 3600);
const DEFAULT_DAYS: u8 = 7;
const MAX_DAYS: u8 = 90;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ClassicCmd {
    InviteCreate {
        issuer: String,
        days: u8,
        note: Option<String>,
        /// A new device for this invited account.
        account: Option<String>,
    },
    InviteList,
    InviteRevoke {
        id: i64,
    },
    /// Without an account: every live device of the realm.
    DeviceList {
        account: Option<String>,
    },
    DeviceRevoke {
        account: String,
        device: DeviceRef,
    },
    ConfirmRestore,
    AccountClose {
        account: String,
    },
    AccountUnbind {
        account: String,
    },
    Status,
}

/// What a command did.
#[derive(Debug)]
pub(in crate::realm::link) struct Done {
    /// For the operator's terminal alone: it may hold a new invite code.
    pub message: String,
    /// For the gateway's log; `None` when nothing changed.
    pub log: Option<String>,
    /// What a running gateway still has to carry out.
    pub ended: SeatsEnded,
}

impl Done {
    fn said(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            log: None,
            ended: SeatsEnded::default(),
        }
    }

    fn changed(message: impl Into<String>, ended: SeatsEnded) -> Self {
        let message = message.into();
        Self {
            log: Some(message.clone()),
            message,
            ended,
        }
    }
}

fn days_ok(days: u8) -> bool {
    (1..=MAX_DAYS).contains(&days)
}

fn issuer_ok(issuer: &str) -> bool {
    (1..=64).contains(&issuer.chars().count()) && !issuer.chars().any(char::is_control)
}

fn device_ref(text: &str) -> Option<DeviceRef> {
    unhex(text)?.try_into().ok()
}

fn ref_text(device: &DeviceRef) -> String {
    hex(device)
}

fn seats(ended: &SeatsEnded) -> String {
    format!(
        "{} device(s) shut out, {} seat(s) told to end",
        ended.devices.len(),
        ended.leases.len()
    )
}

fn invite_line(invite: &Invite, now: Ts) -> String {
    let state = match (&invite.redeemed_by, invite.revoked_at) {
        (Some(account), None) => format!("redeemed by {account}"),
        (Some(account), Some(at)) => format!("redeemed by {account}, revoked {}", utc(at)),
        (None, Some(at)) => format!("revoked {}", utc(at)),
        (None, None) if invite.open(now) => "open".to_owned(),
        (None, None) => "expired".to_owned(),
    };
    format!(
        "{}\t{state}\tuntil {}\tissuer {}\tfor {}\t{}",
        invite.invite_id,
        utc(invite.expires_at),
        invite.issuer,
        invite.for_account.as_deref().unwrap_or("a new account"),
        invite.note.as_deref().unwrap_or("-")
    )
}

fn device_line(device: &Device) -> String {
    format!(
        "{}\t{}\t{}\tlinked {}\tlast used {}\t{}\t{}",
        ref_text(&device.device_ref),
        device.account_key,
        if device.user_hash.is_some() {
            "linked"
        } else {
            "invited"
        },
        utc(device.linked_at),
        utc(device.last_used_at),
        device
            .revoked_at
            .map_or_else(|| "live".to_owned(), |at| format!("revoked {}", utc(at))),
        // A player wrote it.
        device.label.escape_debug()
    )
}

fn lines(lines: Vec<String>, none: &str) -> Done {
    Done::said(if lines.is_empty() {
        none.to_owned()
    } else {
        lines.join("\n")
    })
}

impl ClassicCmd {
    pub(super) fn parse(group: &str, verb: &str, opts: &mut Opts) -> Result<Option<Self>> {
        let account = |opts: &mut Opts| canonical_account(&opts.required("--account")?);
        Ok(Some(match (group, verb) {
            ("invite", "create") => Self::InviteCreate {
                issuer: Some(opts.required("--issuer")?.trim().to_owned())
                    .filter(|issuer| issuer_ok(issuer))
                    .ok_or("--issuer requires 1..=64 characters without control characters")?,
                days: Some(opts.number("--days")?.unwrap_or(DEFAULT_DAYS))
                    .filter(|days| days_ok(*days))
                    .ok_or("--days must be 1 to 90")?,
                note: opts.take("--note").map(note).transpose()?,
                account: opts
                    .take("--account")
                    .map(|name| canonical_account(&name))
                    .transpose()?,
            },
            ("invite", "list") => Self::InviteList,
            ("invite", "revoke") => Self::InviteRevoke {
                id: opts.number("--id")?.ok_or("--id is required")?,
            },
            ("device", "list") => Self::DeviceList {
                account: opts
                    .take("--account")
                    .map(|name| canonical_account(&name))
                    .transpose()?,
            },
            ("device", "revoke") => Self::DeviceRevoke {
                account: account(opts)?,
                device: device_ref(&opts.required("--ref")?)
                    .ok_or("--ref requires the 16 hex digits that `device list` shows")?,
            },
            ("device", "confirm-restore") => Self::ConfirmRestore,
            ("account", "close") => Self::AccountClose {
                account: account(opts)?,
            },
            ("classic", "status") => Self::Status,
            _ => return Ok(None),
        }))
    }

    pub(in crate::realm::link) fn encode(&self) -> Value {
        match self {
            Self::InviteCreate {
                issuer,
                days,
                note,
                account,
            } => json!({
                "cmd": "invite-create", "issuer": issuer, "days": days, "note": note, "account": account
            }),
            Self::InviteList => json!({"cmd": "invite-list"}),
            Self::InviteRevoke { id } => json!({"cmd": "invite-revoke", "id": id}),
            Self::DeviceList { account } => json!({"cmd": "device-list", "account": account}),
            Self::DeviceRevoke { account, device } => {
                json!({"cmd": "device-revoke", "account": account, "ref": ref_text(device)})
            }
            Self::ConfirmRestore => json!({"cmd": "device-confirm-restore"}),
            Self::AccountClose { account } => json!({"cmd": "account-close", "account": account}),
            Self::AccountUnbind { account } => {
                json!({"cmd": "account-unbind", "account": account})
            }
            Self::Status => json!({"cmd": "classic-status"}),
        }
    }

    pub(in crate::realm::link) fn decode(request: &Value) -> Option<Self> {
        let field = |name: &str| request.get(name).and_then(Value::as_str);
        // Absent or null is `None`, anything but a good value refuses the command.
        let optional = |name: &str, ok: fn(&str) -> bool| match request.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(value) => value
                .as_str()
                .filter(|text| ok(text))
                .map(|text| Some(text.to_owned())),
        };
        let account = || {
            field("account")
                .filter(|name| account_key_ok(name))
                .map(str::to_owned)
        };
        Some(match field("cmd")? {
            "invite-create" => Self::InviteCreate {
                issuer: field("issuer").filter(|text| issuer_ok(text))?.to_owned(),
                days: request
                    .get("days")
                    .and_then(Value::as_u64)
                    .and_then(|days| u8::try_from(days).ok())
                    .filter(|days| days_ok(*days))?,
                note: optional("note", dev_menu_note_ok)?,
                account: optional("account", account_key_ok)?,
            },
            "invite-list" => Self::InviteList,
            "invite-revoke" => Self::InviteRevoke {
                id: request.get("id").and_then(Value::as_i64)?,
            },
            "device-list" => Self::DeviceList {
                account: optional("account", account_key_ok)?,
            },
            "device-revoke" => Self::DeviceRevoke {
                account: account()?,
                device: device_ref(field("ref")?)?,
            },
            "device-confirm-restore" => Self::ConfirmRestore,
            "account-close" => Self::AccountClose {
                account: account()?,
            },
            "account-unbind" => Self::AccountUnbind {
                account: account()?,
            },
            "classic-status" => Self::Status,
            _ => return None,
        })
    }

    /// Whether it only makes sense in a running gateway that has the switch on.
    pub(in crate::realm::link) fn needs_switch(&self) -> Option<&'static str> {
        match self {
            Self::InviteCreate { .. } => Some(
                "nothing was changed: this gateway runs without --classic-seats, nobody could use an invite",
            ),
            Self::AccountUnbind { .. } => Some(
                "nothing was changed: stop the gateway first (only one with --classic-seats can do this while it runs)",
            ),
            Self::InviteList
            | Self::InviteRevoke { .. }
            | Self::DeviceList { .. }
            | Self::DeviceRevoke { .. }
            | Self::ConfirmRestore
            | Self::AccountClose { .. }
            | Self::Status => None,
        }
    }

    /// What to do when a running gateway got the command and its answer never came.
    pub(in crate::realm::link) fn unconfirmed_hint(&self) -> &'static str {
        match self {
            Self::InviteCreate { .. } => {
                "look at `invite list` and revoke an invite whose code you did not get to see"
            }
            Self::InviteList
            | Self::InviteRevoke { .. }
            | Self::DeviceList { .. }
            | Self::DeviceRevoke { .. }
            | Self::ConfirmRestore
            | Self::AccountClose { .. }
            | Self::AccountUnbind { .. }
            | Self::Status => "it does no harm to repeat it",
        }
    }

    /// Commit it. The caller that serves players still has to carry out `ended`. `Err` says why nothing changed.
    pub(in crate::realm::link) fn run(
        &self,
        link: &mut Link<'_>,
    ) -> TxResult<std::result::Result<Done, String>> {
        Ok(Ok(match self {
            Self::InviteCreate {
                issuer,
                days,
                note,
                account,
            } => {
                let mut code = TypedCode([0; 10]);
                if getrandom::fill(&mut code.0).is_err() {
                    return Ok(Err("the system has no randomness for a code".to_owned()));
                }
                let spec = InviteSpec {
                    code_hash: invite_code_hash(&code.0),
                    issuer: issuer.clone(),
                    note: note.clone(),
                    ttl: DAY * u32::from(*days),
                    for_account: account.clone(),
                };
                match link.invite_create(&spec)? {
                    InviteCreated::Created(invite) => {
                        let what = format!(
                            "invite {} created for {}, good until {}",
                            invite.invite_id,
                            account.as_deref().unwrap_or("a new account"),
                            utc(invite.expires_at)
                        );
                        Done {
                            message: format!(
                                "{what}\n{}\nThe code is shown only this once and works once.",
                                code.text()
                            ),
                            log: Some(what),
                            ended: SeatsEnded::default(),
                        }
                    }
                    InviteCreated::NoSuchAccount => {
                        return Ok(Err(
                            "nothing was changed: --account is for an invited account that lost its device"
                                .to_owned(),
                        ));
                    }
                    InviteCreated::AccountClosed => {
                        return Ok(Err("nothing was changed: that account is closed".to_owned()));
                    }
                }
            }
            Self::InviteList => {
                let now = link.now()?;
                let invites = link.invites()?;
                lines(
                    invites.iter().map(|i| invite_line(i, now)).collect(),
                    "no invites",
                )
            }
            Self::InviteRevoke { id } => match link.invite_revoke(*id)? {
                InviteRevoked::Unknown => return Ok(Err(format!("there is no invite {id}"))),
                InviteRevoked::AlreadyRevoked => {
                    Done::said(format!("invite {id} was revoked before"))
                }
                InviteRevoked::Voided => Done::changed(
                    format!("invite {id} revoked, nobody had used it"),
                    SeatsEnded::default(),
                ),
                InviteRevoked::AccountClosed { account_key, ended } => Done::changed(
                    format!(
                        "invite {id} revoked and its account {account_key} closed: {}",
                        seats(&ended)
                    ),
                    ended,
                ),
                InviteRevoked::NewKeyOf { account_key } => {
                    return Ok(Err(format!(
                        "nothing was changed: invite {id} gave the account {account_key} a new device. To shut that \
                         out, run\n  device list --account {account_key}\n  device revoke --account {account_key} --ref HEX"
                    )));
                }
            },
            Self::DeviceList { account } => {
                let devices = match account {
                    Some(account) => link.devices(account)?,
                    None => link.read(|s| s.live_devices())?,
                };
                lines(devices.iter().map(device_line).collect(), "no devices")
            }
            Self::DeviceRevoke { account, device } => {
                let named = ref_text(device);
                match link.device_revoke(account, device)? {
                    Some(ended) => Done::changed(
                        format!("device {named} of {account} revoked: {}", seats(&ended)),
                        ended,
                    ),
                    None => {
                        return Ok(Err(format!("the account {account} has no device {named}")));
                    }
                }
            }
            Self::ConfirmRestore => {
                if link.confirm_restore()? {
                    Done::changed(
                        "1.14d devices may sign in again after the restore",
                        SeatsEnded::default(),
                    )
                } else {
                    Done::said("nothing was held: no restore waits for a look at the devices")
                }
            }
            Self::AccountClose { account } => match link.invited_account_close(account)? {
                Some(ended) => Done::changed(
                    format!("account {account} closed: {}", seats(&ended)),
                    ended,
                ),
                None => {
                    return Ok(Err(format!(
                        "nothing was changed: {account} is not an invited account"
                    )));
                }
            },
            Self::AccountUnbind { account } => {
                let message = unbind(link, account)?;
                // Read after the unbinding: from then on no device can be linked to the old binding.
                let devices = link.devices(account)?;
                Done::changed(
                    message,
                    SeatsEnded {
                        devices: devices
                            .iter()
                            .filter(|device| device.user_hash.is_some())
                            .map(|device| device.device_key)
                            .collect(),
                        // A seat that is being played plays on.
                        leases: Vec::new(),
                        unbound: Some(account.clone()),
                    },
                )
            }
            Self::Status => {
                let status = link.classic_status()?;
                let mut said = format!(
                    "open invites: {}\ndevices: {}\nlive 1.14d seats: {} ({} told to end)",
                    status.open_invites, status.devices, status.leases, status.ending
                );
                said.push_str(if status.leases == 0 {
                    "\nan older gateway may take over this database"
                } else {
                    "\nwait until no 1.14d seat is live before you go back to an older gateway or turn the switch off"
                });
                if status.restore_hold {
                    said.push_str(
                        "\nafter the restore no 1.14d device can sign in: look through `device list`, then run \
                         `device confirm-restore`",
                    );
                }
                Done::said(said)
            }
        }))
    }
}
