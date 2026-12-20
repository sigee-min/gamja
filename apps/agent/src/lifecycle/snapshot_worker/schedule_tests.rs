//! Isolate snapshot windows, locks, and retention per schedule and dataset.
use super::AgentSnapshotRuntime as Rt;
use crate::{catalog::Catalog as Cat, lifecycle::ApprovalWorkers as Aw};
use contracts::containers::{Directory, UploadActivity};
use model::{DatasetId, Result};
use pool::{DiskSpec, MicroStoreRouter as R};
use std::{collections::BTreeSet, path::Path, sync::Arc};
struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}
struct E(Aw, Rt, Arc<Cat>, Arc<R>);
fn open(dir: &Path) -> Result<E> {
    let d = DiskSpec {
        disk_id: "d0".into(),
        control_path: dir.join("disk"),
        devices: vec![],
        media_class: placement::MediaClass::Nvme,
        shards_override: Some(1),
    };
    let r = Arc::new(R::open(Default::default(), vec![d])?);
    let o = r.primary_owner();
    let w = Aw::start(&[(&o, 1)])?;
    let cfg = toml::from_str("devices = []\nbuckets_enabled = true").unwrap();
    let c = Cat::open(o.clone(), r.clone(), &cfg, None, Arc::new(NoUploads))?;
    let (rt, u) = (o.runtime().clone(), r.primary_shard().user_objects());
    Ok(E(w, Rt::new(r.clone(), rt, c.clone(), u), c, r))
}
#[test]
fn isolates_windows_locks_and_retention() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut e = open(dir.path())?;
    let bkt = crate::test_support::outbox_fixture::create_bucket_req;
    let ds = |n| DatasetId(e.2.create(bkt(n)).unwrap().dataset);
    let (d1, d2) = (ds("bk1"), ds("bk2"));
    let sh = |d| e.3.shard_for_dataset_healthy(d).unwrap().shard_id;
    assert_eq!(sh(d1), sh(d2));
    let (w, c, u) = ("nightly", format!("nightly#ds{}", d1.0), "가".repeat(42));
    let sel = format!("dataset:{}", d1.0);
    let sb = crate::lifecycle::dataset::SCHEDULED_SNAPSHOT_SEALED_BY;
    for (id, p, by, retain_secs) in [
        ("u", "user:alice", "security-shield", 1),
        ("p", "schedule:manual", sb, 3600),
        ("l", &format!("schedule:{c}"), sb, 1),
    ] {
        let req = pool::SealWormSnapshotReq {
            lock_id: id.into(),
            target: serde_json::from_value(serde_json::json!({"scope":"bucket:bk1","snapshot_id":id,"base_generation":0,"principal_id":p,"reason":"seeded"})).unwrap(),
            sealed_at_ms: 1_000,
            retain_secs,
            sealed_by: by.into(),
            objects: vec![],
            pinned_receipts: vec![],
        };
        let wm = e.3.primary_shard().worm_lock_store();
        wm.seal_worm_snapshot(&req)?;
    }
    let sc = |id: &str, ds: &str, k: usize| -> contracts::ops::SnapshotSchedule {
        serde_json::from_value(serde_json::json!({"schedule_id":id,"dataset":ds,"interval_secs":60,"keep_last":k,"max_age_secs":0})).unwrap()
    };
    let rows = [("bk1", w, 2), ("bk2", w, 2), ("bk1", &c, 1), ("bk1", &u, 1)];
    for (ts, rev, alt, want) in [
        (60_000, true, false, (4, 0)),
        (62_000, true, true, (0, 4)),
        (120_000, false, false, (4, 0)),
        (180_000, true, false, (4, 0)),
    ] {
        if alt {
            drop((e.0, e.1, e.2, e.3));
            e = open(dir.path())?;
        }
        let s2 = if alt { "bucket:bk1" } else { &sel };
        let (a, b, s3) = (sc(w, "*", 2), sc(&c, s2, 1), sc(&u, &sel, 1));
        e.1.sync_schedules(&if rev { [s3, b, a] } else { [a, b, s3] })?;
        let r = e.1.tick_at(ts, None)?;
        assert!(r.snapshots_failed == 0 && (r.snapshots_created, r.skipped_already_ran) == want);
    }
    let p = contracts::ops::SNAP_SCHED_STATE_PREFIX;
    let sn = e.3.primary_shard().snapshot()?;
    let st = &sn.scan_prefix(p, None, 16)?.entries;
    let lk = e.3.primary_shard().worm_lock_store().list_worm_locks()?;
    let ts: Vec<_> = lk.iter().map(|l| &l.target).collect();
    let mut ids = BTreeSet::new();
    for (b, id, want) in rows {
        let (s, why) = (format!("bucket:{b}"), format!("scheduled snapshot ({id})"));
        let hit = ts.iter().filter(|t| t.scope == s && t.reason == why);
        let ps: Vec<_> = hit.map(|t| &t.principal_id).collect();
        let ok = |p: &&String| p.starts_with("schedule-v1:") && p.len() <= 128;
        assert!(ps.len() == want && ps.iter().all(ok));
        ids.extend(ps);
        assert!(st.len() == 4 && st.iter().all(|(k, v)| k[p.len()] == 255 && v.len() == 16));
    }
    let keep = |x| lk.iter().any(|l| l.lock_id == x);
    assert!(ids.len() == 4 && keep("u") && keep("p") && keep("l"));
    Ok(())
}
