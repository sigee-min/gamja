//! Typed transactional tables over a shared native COW root.
mod counter;
mod database;
mod encoding;
mod guard;
mod overlay_tx;
mod range;
mod table;
mod transaction;
mod types;

pub use crate::{Snapshot, Transaction as NativeTransaction, budget::MemoryLease};
pub use counter::{
    PublicationPolicy, Retained, check_guarded_u64_delta_preflight, clear_guarded_counter_failures,
    inject_next_guarded_counter_failure,
};
pub use database::Database;
pub use guard::AccessGuard;
pub use model::{Error, Result};
pub use range::Range;
pub use table::{ReadOnlyTable, Table};
pub use transaction::{RawKv, ReadTransaction, WriteTransaction};
pub use types::{Key, TableDefinition, TypeName, Value};
