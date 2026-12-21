//! The multi-node link hub: the `d2-node/1` session protocol over the `d2link` transactions, keys and admin commands.
// P2-L5 connects the gateway lobby and the grant path to the hub.
#![allow(dead_code, unused_imports)]

pub(crate) mod cli;
mod convert;
#[cfg(feature = "quic")]
pub(crate) mod endpoint;
mod hub;
mod keys;
mod session;
#[cfg(test)]
mod tests;

pub(crate) use hub::{HubConfig, LinkHub, LobbyEvent, OnlineNode, SojTerms};
pub(crate) use keys::Keys;
pub(crate) use session::{Close, Flow, Handler, Inbox, Outbound};
