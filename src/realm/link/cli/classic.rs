// SPDX-License-Identifier: AGPL-3.0-or-later

//! The operator's commands that end the sign-ins of an account, and the state of the 1.14d seats.

use serde_json::{Value, json};

use super::{Opts, Result, canonical_account, unbind};
use crate::native::link_pg::{
    TxResult,
    link::Link,
    tx::{classic::AccountEnded, lease::account_key_ok},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ClassicCmd {
    AccountClose { account: String },
    AccountUnbind { account: String },
    Status,
}

/// What a command did.
#[derive(Debug)]
pub(in crate::realm::link) struct Done {
    pub message: String,
    /// The account whose sessions and 1.14d seats a running gateway still has to end.
    pub ended: Option<AccountEnded>,
}

impl ClassicCmd {
    pub(super) fn parse(group: &str, verb: &str, opts: &mut Opts) -> Result<Option<Self>> {
        Ok(Some(match (group, verb) {
            ("account", "close") => Self::AccountClose {
                account: canonical_account(&opts.required("--account")?)?,
            },
            ("classic", "status") => Self::Status,
            _ => return Ok(None),
        }))
    }

    pub(in crate::realm::link) fn encode(&self) -> Value {
        match self {
            Self::AccountClose { account } => json!({"cmd": "account-close", "account": account}),
            Self::AccountUnbind { account } => {
                json!({"cmd": "account-unbind", "account": account})
            }
            Self::Status => json!({"cmd": "classic-status"}),
        }
    }

    pub(in crate::realm::link) fn decode(request: &Value) -> Option<Self> {
        let field = |name: &str| request.get(name).and_then(Value::as_str);
        let account = || {
            field("account")
                .filter(|name| account_key_ok(name))
                .map(str::to_owned)
        };
        Some(match field("cmd")? {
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

    /// Why a running gateway without `--classic-seats` does not carry it out.
    pub(in crate::realm::link) fn needs_switch(&self) -> Option<&'static str> {
        match self {
            Self::AccountUnbind { .. } => Some(
                "nothing was changed: stop the gateway first (only one with --classic-seats can do this while it runs)",
            ),
            Self::AccountClose { .. } | Self::Status => None,
        }
    }

    /// Commit it. The caller that serves players still has to carry out `ended`. `Err` says why nothing changed.
    pub(in crate::realm::link) fn run(
        &self,
        link: &mut Link<'_>,
    ) -> TxResult<std::result::Result<Done, String>> {
        Ok(Ok(match self {
            Self::AccountClose { account } => {
                let Some(ended) = link.account_close(account)? else {
                    return Ok(Err(format!(
                        "nothing was changed: there is no account {account}"
                    )));
                };
                let mut message = format!(
                    "account {account} closed: {} 1.14d seat(s) told to end",
                    ended.seats.len()
                );
                if ended.playing != 0 {
                    message.push_str(&format!(
                        "\n{} D2R seat(s) play on until the player leaves the game",
                        ended.playing
                    ));
                }
                Done {
                    message,
                    ended: Some(ended),
                }
            }
            Self::AccountUnbind { account } => Done {
                message: unbind(link, account)?,
                // A seat that is being played plays on.
                ended: Some(AccountEnded {
                    account_key: account.clone(),
                    seats: Vec::new(),
                    playing: 0,
                }),
            },
            Self::Status => {
                let status = link.classic_status()?;
                Done {
                    message: format!(
                        "live 1.14d seats: {} ({} told to end)\n{}",
                        status.leases,
                        status.ending,
                        if status.leases == 0 {
                            "an older gateway may take over this database"
                        } else {
                            "wait until no 1.14d seat is live before you go back to an older gateway or turn the \
                             switch off"
                        }
                    ),
                    ended: None,
                }
            }
        }))
    }
}
