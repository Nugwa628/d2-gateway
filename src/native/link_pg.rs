//! The `d2link` schema, link transactions, authorization clock and write-ahead authority journal.
// The link hub and games layers wire these in a later lane.
#![allow(dead_code)]

pub(crate) mod bans;
pub(crate) mod clock;
pub(crate) mod hub;
pub(crate) mod journal;
pub(crate) mod link;
pub(crate) mod mem;
pub(crate) mod model;
pub(crate) mod schema;
pub(crate) mod sql;
pub(crate) mod store;
pub(crate) mod tx;

#[cfg(test)]
mod tests;

pub(crate) use model::{TxError, TxResult};

use hub::Backend;
use mem::{MemState, MemStore};
use store::LinkStore;

/// Transactions over an in-memory copy. A rollback keeps sequence positions, as PostgreSQL does.
pub(crate) struct MemBackend {
    pub state: MemState,
}

impl Backend for MemBackend {
    fn transact(
        &mut self,
        body: &mut dyn FnMut(&mut dyn LinkStore) -> TxResult<()>,
    ) -> TxResult<()> {
        let mut working = self.state.clone();
        let result = body(&mut MemStore::new(&mut working));
        match result {
            Ok(()) => {
                self.state = working;
                Ok(())
            }
            Err(error) => {
                self.state.last_values = working.last_values;
                Err(error)
            }
        }
    }
}
