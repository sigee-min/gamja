#![forbid(unsafe_code)]
//! Reusable in-memory port fakes for unit and integration tests across the workspace.
//!
//! Extracted from `contracts::test_support` so edits to test doubles do not invalidate
//! `contracts` or rebuild production binaries. Enable only the feature slices a test needs.

#[doc(hidden)]
pub use contracts;
#[doc(hidden)]
pub use model;

#[cfg(feature = "rdb")]
mod rdb;
#[cfg(feature = "rdb")]
pub use rdb::NoopRdbPort;
mod content_slab;
mod durability;
pub mod k4;
mod mem_catalog;
pub use content_slab::ContentSlab;
pub use durability::{Fault, LocalDurability, Spy};
pub use mem_catalog::MemCatalog;
mod mem_slab;
/// The slab in `slot` of one fixed test store, at its first generation.
pub const fn test_slab(slot: u64) -> contracts::slab::SlabRef {
    contracts::slab::SlabRef {
        store: contracts::slab::StoreId([1; 16]),
        slot: contracts::slab::SlabId(slot),
        generation: contracts::slab::Generation::FIRST,
    }
}
pub use mem_slab::{InlineOnly, MemSlab};
#[cfg(feature = "sqs")]
mod recording_sqs;
#[cfg(feature = "sqs")]
pub use recording_sqs::RecordingSqs;
#[cfg(feature = "files")]
mod mem_files;
#[cfg(feature = "object")]
mod mem_objects;
#[cfg(feature = "files")]
mod mem_projection;
#[cfg(feature = "table")]
mod mem_table;
#[cfg(feature = "table")]
mod table_port;
#[cfg(feature = "table")]
pub use table_port::{HookedTable, TestTablePort};
#[cfg(feature = "control")]
mod agent_admin;
#[cfg(feature = "control")]
mod watch_delta;

#[cfg(feature = "control")]
pub use agent_admin::StaticAgentTelemetry;
#[cfg(feature = "files")]
pub use mem_files::MemFiles;
#[cfg(feature = "object")]
pub use mem_objects::MemObjects;
#[cfg(feature = "files")]
pub use mem_projection::MemProjection;
#[cfg(feature = "table")]
pub use mem_table::MemTable;
pub use model::hash::splitmix64;
pub use model::time::ManualClock;
#[cfg(feature = "control")]
pub use watch_delta::watch_delta_snapshot_body;

/// Test slabs allocate an extent when staging. Record the winning token
/// without a second pin and roll back a losing concurrent allocation.
#[derive(Default)]
pub(crate) struct TestPins {
    pub(crate) acquired:
        parking_lot::Mutex<std::collections::BTreeMap<[u8; 32], contracts::slab::ExtentPtr>>,
    pub(crate) released: parking_lot::Mutex<std::collections::BTreeSet<[u8; 32]>>,
}

macro_rules! test_slab_acquisitions {
    () => {
        fn stage_references(
            &self,
            raw: &[&[u8]],
            approve: &mut dyn FnMut(&[ExtentPtr]) -> Result<Vec<ExtentPtr>>,
        ) -> Result<Vec<ExtentPtr>> {
            let ptrs = raw
                .iter()
                .map(|chunk| self.put(chunk))
                .collect::<Result<Vec<_>>>()?;
            let winners = approve(&ptrs)?;
            for (ptr, winner) in ptrs.iter().zip(&winners) {
                if winner != ptr {
                    self.release(ptr)?;
                }
            }
            Ok(winners)
        }
        fn apply_acquisition(&self, token: [u8; 32], ptr: ExtentPtr) -> Result<()> {
            if *self.pins.acquired.lock().entry(token).or_insert(ptr) != ptr {
                return Err($crate::model::Error::corruption(
                    "conflicting test acquisition",
                ));
            }
            Ok(())
        }
        fn lookup_acquisition(&self, token: &[u8; 32]) -> Result<Option<ExtentPtr>> {
            Ok(self.pins.acquired.lock().get(token).copied())
        }
    };
}
pub(crate) use test_slab_acquisitions;
