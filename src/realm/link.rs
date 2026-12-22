//! The multi-node link hub: the `d2-node/1` session protocol over the `d2link` transactions, keys and admin commands.
// The node endpoint is the hub's only caller outside the gateway lobby, and it is a quic feature.
#![cfg_attr(not(feature = "quic"), allow(dead_code))]

#[cfg(target_os = "linux")]
mod admin_socket;
pub(crate) mod cli;
mod convert;
#[cfg(feature = "quic")]
pub(crate) mod endpoint;
mod hub;
mod keys;
mod session;
#[cfg(test)]
pub(crate) mod testkit;
#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "quic"))]
pub(crate) use hub::HubConfig;
#[cfg(test)]
pub(crate) use hub::empty_manifest_digest;
pub(crate) use hub::{LinkHub, LobbyEvent, OnlineNode};
#[cfg(test)]
pub(crate) use session::{Close, Flow, Handler, Inbox, Outbound};
