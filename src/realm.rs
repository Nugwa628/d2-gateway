use std::time::Duration;

pub mod gateway;
pub(crate) mod link;
mod store;
mod wire;

use store::Store;

const CONTROL_POLL: Duration = Duration::from_millis(20);
const VOUCH_LIFETIME: Duration = Duration::from_secs(60);
const MAX_REALM_SEATS: usize = 8;

#[derive(Clone, PartialEq, Eq)]
struct RealmIdentity {
    account: String,
    character: String,
}
