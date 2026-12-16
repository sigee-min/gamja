use super::{DIRTY_1H_PREFIX, DIRTY_5M_PREFIX, PRUNED_1H_PREFIX, PRUNED_5M_PREFIX};
use crate::{Pool, RollupResolution, TelemetryRingBuffer, TelemetryRollupStore, TelemetrySample};
use model::Result;
use std::sync::Arc;

#[test]
fn restart_consumes_persisted_dirty_windows_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("dirty.img");
    let open_ring = || TelemetryRingBuffer::open(dir.path().join("ring")).map(Arc::new);
    {
        let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
        let rollups = TelemetryRollupStore::new(pool.raw_store(), open_ring()?);
        rollups.record_sample(TelemetrySample::point("m", 60_000, 19))?;
        assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
    }
    for expected in [1, 0] {
        let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let rollups = TelemetryRollupStore::new(pool.raw_store(), open_ring()?);
        let report = rollups.downsample_and_prune(7_200_000)?;
        assert_eq!((report.written_5m, report.written_1h), (expected, expected));
        for resolution in [
            RollupResolution::OneMinute,
            RollupResolution::FiveMinutes,
            RollupResolution::OneHour,
        ] {
            let rows = rollups.query(resolution, Some("m"), 0, 60_000, 2)?;
            assert_eq!(rows.len(), 1);
            assert_eq!((rows[0].count, rows[0].sum), (1, 19));
        }
    }
    let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
    let rollups = TelemetryRollupStore::new(pool.raw_store(), open_ring()?);
    let expired = rollups.downsample_and_prune(RollupResolution::OneHour.ttl_ms() + 120_000)?;
    assert_eq!(
        (expired.pruned_1m, expired.pruned_5m, expired.pruned_1h),
        (1, 1, 1)
    );
    let snap = pool.raw_store().snapshot()?;
    for prefix in [
        RollupResolution::OneMinute.prefix(),
        RollupResolution::FiveMinutes.prefix(),
        RollupResolution::OneHour.prefix(),
        DIRTY_1H_PREFIX,
        DIRTY_5M_PREFIX,
        PRUNED_1H_PREFIX,
        PRUNED_5M_PREFIX,
    ] {
        assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
    }
    Ok(())
}

#[test]
fn dirty_recompute_and_expiry_never_replace_invalid_parents() -> Result<()> {
    use crate::telemetry_rollup::{encode_rollup_key, types::version_one_frame_for_test};
    use model::{Error, binary::Magic};
    let minute = RollupResolution::OneMinute;
    let parent = encode_rollup_key(RollupResolution::FiveMinutes, 0, "m");
    for dirty in [false, true] {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("parent.img"),
            64 << 20,
            volume::Limits::default(),
        )?;
        let store = pool.raw_store();
        let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
        let rollups = TelemetryRollupStore::new(store.clone(), ring);
        rollups.record_sample(TelemetrySample::point("m", 60_000, 19))?;
        assert_eq!(rollups.downsample_and_prune(120_000)?.written_5m, 1);
        let current = store
            .snapshot()?
            .get_with(&parent, |v| Ok(v.to_vec()))?
            .unwrap();
        let now = if dirty {
            rollups.record_sample(TelemetrySample::point("m", 61_000, 7))?;
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
            120_000
        } else {
            minute.ttl_ms() + 120_000
        };
        let old = version_one_frame_for_test(&current, &Magic::PoolTelemetryRollupBucket.as_4())?;
        for bytes in [old, current[..current.len() - 1].to_vec()] {
            store.transaction(|tx| tx.put(&parent, &bytes))?;
            let before = store.generation()?;
            assert!(matches!(
                rollups.downsample_and_prune(now),
                Err(Error::Corruption(_))
            ));
            assert_eq!(store.generation()?, before);
            assert_eq!(
                store.snapshot()?.get_with(&parent, |v| Ok(v.to_vec()))?,
                Some(bytes)
            );
        }
    }
    Ok(())
}
