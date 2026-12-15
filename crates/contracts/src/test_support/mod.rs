//! Reusable in-memory port fakes for unit and integration tests across the workspace.
//!
//! Enabled via the opt-in `test-support` Cargo feature (`contracts = { ..., features = ["test-support"] }`)
//! and during `contracts`'s own `#[cfg(test)]` runs. Uses only dependencies already present in
//! `contracts` (`std`, `model`, `blake3`) so default builds and MSA DAG isolation stay untouched.

#[cfg(feature = "rdb")]
mod rdb;
#[cfg(feature = "rdb")]
pub use rdb::NoopRdbPort;
mod content_slab;
mod durability;
pub mod k4;
pub use content_slab::ContentSlab;
pub use durability::{Fault, LocalDurability, Spy};
mod mem_slab;
pub use mem_slab::{InlineOnly, MemSlab, ReadSpy};
#[cfg(feature = "sqs")]
mod recording_sqs;
#[cfg(feature = "sqs")]
pub use recording_sqs::RecordingSqs;
#[cfg(feature = "files")]
mod mem_files;
#[cfg(feature = "object")]
mod mem_objects;
#[cfg(feature = "table")]
mod mem_table;
#[cfg(feature = "table")]
mod table_port;
#[cfg(feature = "table")]
pub use crate::impl_table_port;
#[cfg(feature = "table")]
pub use table_port::{HookedTable, TestTablePort};
pub mod prop;
#[cfg(feature = "control")]
mod watch_delta;

#[cfg(feature = "files")]
pub use mem_files::MemFiles;
#[cfg(feature = "object")]
pub use mem_objects::MemObjects;
#[cfg(feature = "table")]
pub use mem_table::MemTable;
pub use prop::{
    DEFAULT_PROP_SEED, PropRng, assert_no_panic, prop_cases, prop_seed, run_prop, splitmix64,
};
#[cfg(feature = "control")]
pub use watch_delta::watch_delta_snapshot_body;

#[cfg(all(test, feature = "object", feature = "files"))]
mod tests;

/// Test slabs allocate an extent when staging. Record the winning token
/// without a second pin and roll back a losing concurrent allocation.
#[derive(Default)]
pub struct TestPins {
    pub acquired: parking_lot::Mutex<std::collections::BTreeMap<[u8; 32], crate::slab::ExtentPtr>>,
    pub released: parking_lot::Mutex<std::collections::BTreeSet<[u8; 32]>>,
}

#[macro_export]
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
                return Err(model::Error::corruption("conflicting test acquisition"));
            }
            Ok(())
        }
        fn lookup_acquisition(&self, token: &[u8; 32]) -> Result<Option<ExtentPtr>> {
            Ok(self.pins.acquired.lock().get(token).copied())
        }
    };
    (release) => {
        $crate::test_slab_acquisitions!();
        fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
            let mut seen = self.pins.released.lock();
            for &(token, ptr) in items {
                if seen.insert(token) {
                    self.release(&ptr)?;
                }
            }
            Ok(())
        }
    };
}
