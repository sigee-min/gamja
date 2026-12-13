//! Read-only snapshot and telemetry capabilities over a `volume::Store`.
//!
//! These sealed read-only ports let `apps/*` observers and catalogs inspect point-in-time KV
//! state, device health, and memory accounting without holding a raw mutable [`volume::Store`]
//! handle or bypassing shard-scoped replicated [`contracts::storage::KvDurabilityPort`].
#![forbid(unsafe_code)]

use crate::{
    MicroStoreShard, Pool,
    approval::{Owner, Runtime},
};
use model::Result;
use volume::{
    MemoryTelemetry, Snapshot, Store, budget::MemoryLease, device::Stats, telemetry::Counters,
    transaction::Activity,
};

/// Read-only point-in-time KV snapshot capability over a storage shard.
pub trait ReadSnapshotPort: Send + Sync {
    fn snapshot(&self) -> Result<Snapshot>;
    fn generation(&self) -> Result<u64>;
    fn store_id(&self) -> [u8; 16];
}

/// Read-only storage health, telemetry, and memory-lease accounting view.
pub trait StoreTelemetryView: Send + Sync {
    fn store_id(&self) -> [u8; 16];
    fn is_fenced(&self) -> bool;
    fn is_draining(&self) -> bool;
    fn stats(&self) -> Result<Stats>;
    fn probe_stats(&self) -> Result<Stats>;
    fn nonblocking_probe_stats(&self) -> Result<Stats>;
    fn telemetry(&self) -> Counters;
    fn memory_telemetry(&self) -> MemoryTelemetry;
    fn activity(&self) -> Activity;
    fn reusable_free_segments(&self) -> u64;
    fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease>;
}

impl ReadSnapshotPort for Store {
    fn snapshot(&self) -> Result<Snapshot> {
        Store::snapshot(self)
    }

    fn generation(&self) -> Result<u64> {
        Store::generation(self)
    }

    fn store_id(&self) -> [u8; 16] {
        Store::id(self)
    }
}

impl StoreTelemetryView for Store {
    fn store_id(&self) -> [u8; 16] {
        Store::id(self)
    }

    fn is_fenced(&self) -> bool {
        Store::is_fenced(self)
    }

    fn is_draining(&self) -> bool {
        Store::is_draining(self)
    }

    fn stats(&self) -> Result<Stats> {
        Store::stats(self)
    }

    fn probe_stats(&self) -> Result<Stats> {
        Store::probe_stats(self)
    }

    fn nonblocking_probe_stats(&self) -> Result<Stats> {
        Store::nonblocking_probe_stats(self)
    }

    fn telemetry(&self) -> Counters {
        Store::telemetry(self)
    }

    fn memory_telemetry(&self) -> MemoryTelemetry {
        Store::memory_telemetry(self)
    }

    fn activity(&self) -> Activity {
        Store::activity(self)
    }

    fn reusable_free_segments(&self) -> u64 {
        Store::reusable_free_segments(self)
    }

    fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease> {
        Store::reserve_memory(self, bytes)
    }
}

// Forward the complete public read capabilities together, always using explicit trait dispatch.
// This keeps probe and admission semantics in the underlying Store implementation.
macro_rules! forward_read_views {
    ($ty:ty, |$this:ident| $target:expr) => {
        impl ReadSnapshotPort for $ty {
            fn snapshot(&$this) -> Result<Snapshot> {
                ReadSnapshotPort::snapshot($target)
            }

            fn generation(&$this) -> Result<u64> {
                ReadSnapshotPort::generation($target)
            }

            fn store_id(&$this) -> [u8; 16] {
                ReadSnapshotPort::store_id($target)
            }
        }

        impl StoreTelemetryView for $ty {
            fn store_id(&$this) -> [u8; 16] {
                StoreTelemetryView::store_id($target)
            }

            fn is_fenced(&$this) -> bool {
                StoreTelemetryView::is_fenced($target)
            }

            fn is_draining(&$this) -> bool {
                StoreTelemetryView::is_draining($target)
            }

            fn stats(&$this) -> Result<Stats> {
                StoreTelemetryView::stats($target)
            }

            fn probe_stats(&$this) -> Result<Stats> {
                StoreTelemetryView::probe_stats($target)
            }

            fn nonblocking_probe_stats(&$this) -> Result<Stats> {
                StoreTelemetryView::nonblocking_probe_stats($target)
            }

            fn telemetry(&$this) -> Counters {
                StoreTelemetryView::telemetry($target)
            }

            fn memory_telemetry(&$this) -> MemoryTelemetry {
                StoreTelemetryView::memory_telemetry($target)
            }

            fn activity(&$this) -> Activity {
                StoreTelemetryView::activity($target)
            }

            fn reusable_free_segments(&$this) -> u64 {
                StoreTelemetryView::reusable_free_segments($target)
            }

            fn reserve_memory(&$this, bytes: usize) -> Result<MemoryLease> {
                StoreTelemetryView::reserve_memory($target, bytes)
            }
        }
    };
}

forward_read_views!(Pool, |self| self.store.as_ref());
forward_read_views!(Runtime, |self| self.pool());
forward_read_views!(Owner, |self| self.runtime().as_ref());
// Like the erased views, this reports backing-store health, not the shard routing fence.
forward_read_views!(MicroStoreShard, |self| self.runtime().as_ref());

impl MicroStoreShard {
    /// Encode and commit a pure-KV batch through this shard's replicated [`contracts::storage::KvDurabilityPort`].
    pub fn commit_replicated_kv(
        &self,
        scope_id: u64,
        ops: &[contracts::storage::KvBatchOp<'_>],
    ) -> Result<()> {
        self.kv_durability()
            .commit_replicated_batch(scope_id, ops, 128)
    }

    /// Return a read-only [`ReadSnapshotPort`] view of this shard's storage root.
    pub fn read_snapshot(&self) -> std::sync::Arc<dyn ReadSnapshotPort> {
        std::sync::Arc::clone(self.owner.runtime()) as std::sync::Arc<dyn ReadSnapshotPort>
    }

    /// Return a read-only [`StoreTelemetryView`] of this shard's storage root.
    pub fn telemetry_view(&self) -> std::sync::Arc<dyn StoreTelemetryView> {
        std::sync::Arc::clone(self.owner.runtime()) as std::sync::Arc<dyn StoreTelemetryView>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MicroStoreRouter;
    use model::{DatasetId, Error, ObjectCondition};
    use std::sync::Arc;
    use volume::Limits;

    #[test]
    fn direct_and_erased_read_views_share_backing_store_capabilities() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let router = MicroStoreRouter::open(
            crate::MicroStoreConfig::default(),
            vec![crate::DiskSpec {
                disk_id: "read-views".into(),
                control_path: dir.path().join("shards"),
                devices: vec![],
                media_class: placement::MediaClass::Nvme,
                shards_override: Some(4),
            }],
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        let shards = router.shards();
        assert_eq!(shards.len(), 4);
        let mut identities = std::collections::BTreeSet::new();
        for shard in shards.iter() {
            let store = shard.store.as_ref();
            let snapshot = shard.read_snapshot();
            let telemetry = shard.telemetry_view();
            let snapshots: [&dyn ReadSnapshotPort; 6] = [
                store,
                shard.pool(),
                shard.runtime().as_ref(),
                shard.owner.as_ref(),
                shard.as_ref(),
                snapshot.as_ref(),
            ];
            let views: [&dyn StoreTelemetryView; 6] = [
                store,
                shard.pool(),
                shard.runtime().as_ref(),
                shard.owner.as_ref(),
                shard.as_ref(),
                telemetry.as_ref(),
            ];
            let id = store.id();
            let generation = store.generation()?;
            assert!(identities.insert(id));
            assert_eq!(shard.store_id(), id);
            let direct_snapshot = shard.snapshot()?;
            for view in snapshots {
                assert_eq!(view.store_id(), id);
                assert_eq!(view.generation()?, generation);
                let snap = view.snapshot()?;
                assert_eq!(snap.id(), direct_snapshot.id());
                assert_eq!(snap.generation(), direct_snapshot.generation());
                assert_eq!(snap.root(), direct_snapshot.root());
            }
            drop(direct_snapshot);

            let expected = store.probe_stats()?;
            assert_probe_eq(&shard.stats()?, &store.stats()?);
            assert_probe_eq(&shard.probe_stats()?, &expected);
            assert_probe_eq(&shard.nonblocking_probe_stats()?, &expected);
            for view in views {
                assert_eq!(view.store_id(), id);
                assert_eq!(view.is_fenced(), store.is_fenced());
                assert_eq!(view.is_draining(), shard.is_draining());
                assert_probe_eq(&view.stats()?, &store.stats()?);
                assert_probe_eq(&view.probe_stats()?, &expected);
                assert_probe_eq(&view.nonblocking_probe_stats()?, &expected);
                assert_eq!(
                    view.reusable_free_segments(),
                    shard.reusable_free_segments()
                );
                for bytes in [0, 1024] {
                    let lease = view.reserve_memory(bytes)?;
                    assert_eq!(lease.bytes(), bytes);
                    assert!(store.owns_memory_lease(&lease));
                }
                assert!(matches!(
                    view.reserve_memory(usize::MAX),
                    Err(Error::ResourceExhausted(_))
                ));
            }
            assert_cached_probes_while_writer_holds_group(shard, &views, &expected)?;
            let lease = shard.reserve_memory(1024)?;
            assert!(store.owns_memory_lease(&lease));
            assert_eq!(lease.bytes(), 1024);
            assert!(matches!(
                shard.reserve_memory(usize::MAX),
                Err(Error::ResourceExhausted(_))
            ));

            // A routing fence is distinct from the backing Store health reported by the ports.
            assert!(shard.fence("test routing fence"));
            assert!(shard.is_fenced());
            assert!(!StoreTelemetryView::is_fenced(shard.as_ref()));
            assert!(!telemetry.is_fenced());
        }
        Ok(())
    }

    fn assert_cached_probes_while_writer_holds_group(
        shard: &MicroStoreShard,
        views: &[&dyn StoreTelemetryView],
        expected: &Stats,
    ) -> Result<()> {
        // Hold a physical writer without modifying data. Each nonblocking probe must
        // complete from the cached sample before the writer releases the group lock.
        let held = shard.store.begin_write()?;
        std::thread::scope(|scope| {
            let (done, completed) = std::sync::mpsc::channel();
            scope.spawn(move || -> Result<()> {
                assert_probe_eq(&shard.nonblocking_probe_stats()?, expected);
                for view in views {
                    assert_probe_eq(&view.nonblocking_probe_stats()?, expected);
                }
                done.send(()).map_err(Error::backend)
            });
            // A watchdog, not a latency budget: release the writer even if a regression
            // incorrectly attempts a blocking probe, so the test cannot deadlock.
            let result = completed.recv_timeout(std::time::Duration::from_secs(10));
            drop(held);
            result.map_err(Error::backend)
        })
    }

    fn assert_probe_eq(actual: &Stats, expected: &Stats) {
        assert_eq!(actual.id, expected.id);
        assert_eq!(actual.generation, expected.generation);
        assert_eq!(actual.app_root, expected.app_root);
        assert_eq!(actual.fenced, expected.fenced);
        assert_eq!(actual.devices.len(), expected.devices.len());
        for (actual, expected) in actual.devices.iter().zip(&expected.devices) {
            assert_eq!(actual.uuid, expected.uuid);
            assert_eq!(actual.capacity, expected.capacity);
            assert_eq!(actual.observed_capacity, expected.observed_capacity);
            assert_eq!(actual.probe_error, expected.probe_error);
        }
    }

    #[test]
    fn read_views_and_object_service_sentinel_rejector_work_end_to_end() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("store-view.img");
        drop(Pool::create_image(&img, 32 << 20, Limits::default())?);
        let owner = Arc::new(Owner::open_for_serving(&[img], Limits::default())?);
        let router = MicroStoreRouter::for_primary_owner(
            Arc::clone(&owner),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        let shard = router.primary_shard();

        let snap_port = shard.read_snapshot();
        let telem = shard.telemetry_view();
        assert_eq!(snap_port.store_id(), owner.id());
        assert_eq!(telem.store_id(), owner.id());
        assert!(!telem.is_fenced());
        assert!(!telem.is_draining());
        assert!(snap_port.generation()? > 0);
        let _lease = telem.reserve_memory(1024)?;

        let prefix = "__";
        let sse_key = format!("{prefix}gamja_sse_key");
        let cu_key = format!("{prefix}cu_secret");

        let mut smuggled = contracts::object_meta::S3_METADATA_MAGIC.to_vec();
        smuggled.extend_from_slice(
            format!(
                r#"{{"checksums":{{}},"content_type":"text/plain","etag":"e","metadata":{{"{sse_key}":"x"}},"modified":1,"version":1}}"#
            )
            .as_bytes(),
        );
        let err = owner.user_objects().put_object_bytes(
            DatasetId(7),
            "obj",
            b"payload",
            ObjectCondition::Any,
            &smuggled,
        );
        assert!(matches!(err, Err(Error::InvalidArgument(_))));

        let mut smuggled_cu = contracts::object_meta::S3_METADATA_MAGIC.to_vec();
        smuggled_cu.extend_from_slice(
            format!(
                r#"{{"checksums":{{}},"content_type":"text/plain","etag":"e","metadata":{{"{cu_key}":"y"}},"modified":1,"version":1}}"#
            )
            .as_bytes(),
        );
        let err_cu = owner.pool().user_objects().put_object_bytes(
            DatasetId(7),
            "obj2",
            b"payload",
            ObjectCondition::Any,
            &smuggled_cu,
        );
        assert!(matches!(err_cu, Err(Error::InvalidArgument(_))));
        Ok(())
    }
}
