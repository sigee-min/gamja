//! Isolate snapshot windows, locks, and retention per schedule and dataset.
use super::AgentSnapshotRuntime as Rt;
use crate::{catalog::Catalog as Cat, lifecycle::ApprovalWorkers as Aw};
use contracts::{containers::Directory, storage::KvBatchOp as Op};
use model::{DatasetId, Error, Result};
use pool::{DiskSpec, MicroStoreRouter as R};
use std::{collections::BTreeSet, path::Path, sync::Arc};
struct NoUploads;
impl contracts::containers::UploadActivity for NoUploads {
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
    pool::microstore::create_missing_images(
        &Default::default(),
        std::slice::from_ref(&d),
        64 << 20,
    )?;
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
    let p = contracts::ops::SNAP_SCHED_STATE_PREFIX;
    let sb = crate::lifecycle::dataset::SCHEDULED_SNAPSHOT_SEALED_BY;
    for (id, pr, by, retain_secs) in [
        ("u", "user:alice", "security-shield", 1),
        ("p", "schedule:manual", sb, 3600),
        ("l", &format!("schedule:{c}"), sb, 1),
    ] {
        let req = pool::SealWormSnapshotReq {
            lock_id: id.into(),
            target: serde_json::from_value(serde_json::json!({"scope":"bucket:bk1","snapshot_id":id,"base_generation":0,"principal_id":pr,"reason":"seeded"})).unwrap(),
            sealed_at_ms: 1_000,
            retain_secs,
            sealed_by: by.into(),
            objects: vec![],
            pinned_receipts: vec![],
        };
        let sh = e.3.primary_shard();
        sh.worm_lock_store().seal_worm_snapshot(&req)?;
    }
    let sc = |id: &str, ds: &str, k: usize, iv: u64| -> contracts::ops::SnapshotSchedule {
        serde_json::from_value(serde_json::json!({"schedule_id":id,"dataset":ds,"interval_secs":iv,"keep_last":k,"max_age_secs":0})).unwrap()
    };
    let rows = [("bk1", w, 2), ("bk2", w, 2), ("bk1", &c, 1), ("bk1", &u, 1)];
    for (ts, iv, rev, alt, drop_st, want) in [
        (60_000, 60, true, false, false, (4, 0, 0)),
        (62_000, 60, true, true, false, (0, 4, 0)),
        (120_000, 120, false, false, false, (0, 0, 4)),
        (180_000, 120, true, false, false, (4, 0, 0)),
        (180_000, 120, false, true, false, (0, 4, 0)),
        (210_000, 60, true, false, false, (0, 0, 4)),
        (240_000, 60, false, false, true, (4, 0, 0)),
        (240_000, 60, false, true, false, (0, 4, 0)),
        (300_000, 60, true, false, false, (4, 0, 0)),
    ] {
        if alt {
            drop((e.0, e.1, e.2, e.3));
            e = open(dir.path())?;
        }
        let s2 = if alt { "bucket:bk1" } else { &sel };
        let (a, b, s3) = (sc(w, "*", 2, iv), sc(&c, s2, 1, iv), sc(&u, &sel, 1, iv));
        e.1.sync_schedules(&if rev { [s3, b, a] } else { [a, b, s3] })?;
        let prev = e.3.primary_shard().snapshot()?.scan_prefix(p, None, 16)?;
        let r = e.1.tick_at(ts, None)?;
        let got = (
            r.snapshots_created,
            r.skipped_already_ran,
            r.skipped_not_due,
        );
        assert!(r.snapshots_failed == 0 && got == want, "{ts}/{iv}: {got:?}");
        if ts == 180_000 && !alt {
            let lk = e.3.primary_shard().worm_lock_store().list_worm_locks()?;
            let why = format!("scheduled snapshot ({w})");
            let mut at = vec![];
            for l in lk
                .iter()
                .filter(|l| l.target.scope == "bucket:bk1" && l.target.reason == why)
            {
                at.push(l.sealed_at_ms);
            }
            at.sort();
            assert_eq!(at, [60_000, 180_000]);
        }
        if drop_st {
            let kv: Vec<_> = prev.entries.iter().map(|(k, v)| Op::Put(k, v)).collect();
            e.3.primary_shard().commit_replicated_kv(d1.0, &kv)?;
        }
    }
    let sn = e.3.primary_shard().snapshot()?;
    let st = &sn.scan_prefix(p, None, 16)?.entries;
    let lk = e.3.primary_shard().worm_lock_store().list_worm_locks()?;
    let (mut ids, mut lids) = (BTreeSet::new(), BTreeSet::new());
    for (b, id, want) in rows {
        let (s, why) = (format!("bucket:{b}"), format!("scheduled snapshot ({id})"));
        let mut hit = vec![];
        for l in &lk {
            if l.target.scope == s && l.target.reason == why {
                hit.push(l);
            }
        }
        let p0 = &hit[0].target.principal_id;
        assert!(hit.len() == want && p0.starts_with("schedule-v1:") && p0.len() <= 128);
        for l in hit {
            let (id, tp) = (&l.lock_id, &l.target.principal_id);
            assert!(tp == p0 && id.contains("-t") && id.ends_with("ms") && id.len() <= 128);
            lids.insert(id);
        }
        ids.insert(p0);
    }
    let keep = |x| lk.iter().any(|l| l.lock_id == x);
    let ok = |kv: &(Vec<u8>, Vec<u8>)| kv.0[p.len()] == 255 && kv.1.len() == 17 && kv.1[0] == 2;
    assert!(st.len() == 4 && st.iter().all(ok) && ids.len() == 4 && lids.len() == 6);
    assert!(keep("u") && keep("p") && keep("l"));
    let old = [60_000u64, 1].map(u64::to_be_bytes).concat();
    let kv: Vec<_> = st.iter().map(|(k, _)| Op::Put(k, &old)).collect();
    e.3.primary_shard().commit_replicated_kv(d1.0, &kv)?;
    let err = e.1.tick_at(360_000, None);
    assert!(matches!(err, Err(Error::Corruption(_))));
    Ok(())
}
