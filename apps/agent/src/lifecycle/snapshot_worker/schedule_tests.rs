//! Contract tests isolating snapshot windows, locks, and retention per schedule and dataset.

use super::AgentSnapshotRuntime;
use crate::{catalog::Catalog, lifecycle::dataset::SCHEDULED_SNAPSHOT_SEALED_BY};
use contracts::{
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    ops::{SNAP_SCHED_STATE_PREFIX, SnapshotSchedule},
    security_shield::WormLockTarget,
};
use model::{DatasetId, Result};
use placement::MediaClass;
use pool::{
    MicroStoreConfig, MicroStoreRouter, Pool, PrimaryMicroStoreSpec, SealWormSnapshotReq,
    approval::Owner,
};
use std::{collections::BTreeSet, path::Path, sync::Arc};
use volume::Limits;

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

struct Env {
    rt: AgentSnapshotRuntime,
    cat: Arc<Catalog>,
    router: Arc<MicroStoreRouter>,
    _workers: crate::lifecycle::ApprovalWorkers,
    _owner: Arc<Owner>,
}

fn open_env(dir: &Path, create: bool) -> Result<Env> {
    let img = dir.join("primary.img");
    if create {
        drop(Pool::create_image(&img, 32 << 20, Limits::default())?);
    }
    let owner = Arc::new(Owner::open_for_serving(&[img], Limits::default())?);
    let workers = crate::lifecycle::ApprovalWorkers::start(&[(&owner, 1)])?;
    let spec = PrimaryMicroStoreSpec {
        config: MicroStoreConfig::default(),
        primary_owner: Arc::clone(&owner),
        primary_disk_id: "disk-0".into(),
        primary_media_class: MediaClass::Nvme,
        extra_disks: Vec::new(),
        image_capacity: 16 << 20,
        fabric: None,
    };
    let router = Arc::new(MicroStoreRouter::open_with_primary_and_fabric(spec)?);
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let cat = Catalog::open(
        Arc::clone(&owner),
        Arc::clone(&router),
        &cfg,
        None,
        Arc::new(NoUploads),
    )?;
    let objs = router.primary_shard().user_objects();
    let rt = AgentSnapshotRuntime::new(
        Arc::clone(&router),
        owner.runtime().clone(),
        Arc::clone(&cat),
        objs,
    );
    Ok(Env {
        _owner: owner,
        _workers: workers,
        router,
        cat,
        rt,
    })
}

fn sched(id: &str, dataset: &str, keep_last: usize) -> SnapshotSchedule {
    SnapshotSchedule {
        schedule_id: id.into(),
        dataset: dataset.into(),
        interval_secs: 60,
        keep_last,
        max_age_secs: 0,
        enabled: true,
        last_run_ms: None,
    }
}

#[test]
fn isolates_windows_locks_and_retention_across_colliding_schedules_and_datasets() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let env = open_env(dir.path(), true)?;
    let mk_bucket = |name: &str| -> Result<DatasetId> {
        let req = Create {
            kind: ContainerKind::Bucket,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        };
        Ok(DatasetId(env.cat.create(req)?.dataset))
    };
    let (ds1, ds2) = (mk_bucket("bucket-1")?, mk_bucket("bucket-2")?);
    assert_eq!(
        env.router.shard_for_dataset_healthy(ds1)?.shard_id,
        env.router.shard_for_dataset_healthy(ds2)?.shard_id
    );

    let (id_wild, id_coll, id_utf8) = ("nightly", format!("nightly#ds{}", ds1.0), "가".repeat(42));
    let worm = env.router.primary_shard().worm_lock_store();
    for (id, principal, sealed_by, retain_secs) in [
        ("unrelated-lock", "user:alice", "security-shield", 1),
        (
            "protected-lock",
            "schedule:manual",
            SCHEDULED_SNAPSHOT_SEALED_BY,
            3600,
        ),
        (
            "legacy-ambiguous",
            &format!("schedule:{id_coll}"),
            SCHEDULED_SNAPSHOT_SEALED_BY,
            1,
        ),
    ] {
        let target = WormLockTarget {
            scope: "bucket:bucket-1".into(),
            snapshot_id: id.into(),
            branch_id: None,
            base_generation: 0,
            principal_id: principal.into(),
            reason: "seeded".into(),
        };
        let req = SealWormSnapshotReq {
            lock_id: id.into(),
            target,
            sealed_at_ms: 1_000,
            retain_secs,
            sealed_by: sealed_by.into(),
            objects: Vec::new(),
            pinned_receipts: Vec::new(),
        };
        worm.seal_worm_snapshot(&req)?;
    }
    drop(worm);

    let sel1 = format!("dataset:{}", ds1.0);
    let (s1, s2, s3) = (
        sched(id_wild, "*", 2),
        sched(&id_coll, &sel1, 1),
        sched(&id_utf8, &sel1, 1),
    );
    env.rt
        .sync_schedules(&[s1.clone(), s2.clone(), s3.clone()])?;
    let w1 = env.rt.tick_at(60_000, None)?;
    assert_eq!(
        (w1.snapshots_created, w1.snapshots_failed),
        (4, 0),
        "{w1:?}"
    );

    env.rt
        .sync_schedules(&[s3.clone(), s2.clone(), s1.clone()])?;
    let dup = env.rt.tick_at(61_000, None)?;
    assert_eq!((dup.snapshots_created, dup.skipped_already_ran), (0, 4));
    drop(env);

    let env = open_env(dir.path(), false)?;
    env.rt.sync_schedules(&[
        s3.clone(),
        sched(&id_coll, "bucket:bucket-1", 1),
        s1.clone(),
    ])?;
    let dup2 = env.rt.tick_at(62_000, None)?;
    assert_eq!((dup2.snapshots_created, dup2.skipped_already_ran), (0, 4));

    let snap = env.router.primary_shard().snapshot()?;
    let state = snap.scan_prefix(SNAP_SCHED_STATE_PREFIX, None, 16)?;
    assert_eq!(state.entries.len(), 4);
    assert!(
        state
            .entries
            .iter()
            .all(|(k, v)| k.get(SNAP_SCHED_STATE_PREFIX.len()) == Some(&0xFF) && v.len() == 16)
    );

    for (ts, list) in [
        (120_000, [s1.clone(), s2.clone(), s3.clone()]),
        (180_000, [s3, s2, s1]),
    ] {
        env.rt.sync_schedules(&list)?;
        let r = env.rt.tick_at(ts, None)?;
        assert_eq!((r.snapshots_created, r.snapshots_failed), (4, 0));
    }
    let locks = env
        .router
        .primary_shard()
        .worm_lock_store()
        .list_worm_locks()?;
    let mut principals = BTreeSet::new();
    for (scope, id, want) in [
        ("bucket:bucket-1", id_wild, 2),
        ("bucket:bucket-2", id_wild, 2),
        ("bucket:bucket-1", id_coll.as_str(), 1),
        ("bucket:bucket-1", id_utf8.as_str(), 1),
    ] {
        let reason = format!("scheduled snapshot ({id})");
        let group: Vec<_> = locks
            .iter()
            .filter(|l| l.target.scope == scope && l.target.reason == reason)
            .collect();
        assert_eq!(group.len(), want, "retention mismatch for {id} on {scope}");
        for lock in &group {
            assert!(lock.target.principal_id.starts_with("schedule-v1:"));
            assert!(lock.target.principal_id.len() <= 128);
            principals.insert(&lock.target.principal_id);
        }
    }
    assert_eq!(principals.len(), 4);
    for kept in ["unrelated-lock", "protected-lock", "legacy-ambiguous"] {
        assert!(locks.iter().any(|l| l.lock_id == kept), "missing {kept}");
    }
    Ok(())
}
