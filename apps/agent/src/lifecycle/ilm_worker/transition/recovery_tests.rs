use super::transition_intent_key as ikey;
use crate::{
    catalog::Catalog, lifecycle::ilm_worker::AgentIlmRuntime as Ilm,
    test_support::outbox_fixture::create_bucket_req as bkt,
};
use contracts::{containers::Directory, object_meta, storage::KvBatchOp};
use model::{DatasetId, Error, ObjectCondition::Any, Result};
use pool::{MicroStoreRouter, Pool, approval::Owner};
use std::sync::Arc;
use volume::Limits;

struct No;
impl contracts::containers::UploadActivity for No {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

#[test]
fn recover_pending_transitions_validates_and_bounds() -> Result<()> {
    let (dir, now) = (tempfile::tempdir()?, 1_700_000_000_000 + 3 * 86_400_000);
    let img = dir.path().join("a.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let o = Arc::new(Owner::open_for_serving(&[img], Limits::default())?);
    let _w = crate::lifecycle::ApprovalWorkers::start(&[(&o, 1)])?;
    let r = Arc::new(MicroStoreRouter::for_primary_owner(o.clone())?);
    let c = Catalog::open(o.clone(), r.clone(), &cfg, None, Arc::new(No))?;
    let (s, obj) = (r.primary_shard(), r.primary_shard().user_objects());
    let ilm = Ilm::new(r, o.runtime().clone(), c.clone(), obj.clone(), 64);
    let pol = serde_json::from_str(r#"{"policy_id":"p","dataset":"ilm","updated_at_ms":0,"rules":[{"id":"r","prefix":"","enabled":true,"action":{"action":"expire","after_days":1}}]}"#).unwrap();
    ilm.sync_policies(&[pol])?;
    let ds = DatasetId(c.create(bkt("ilm"))?.dataset);
    let id = ds.0;
    let ver = object_meta::S3_METADATA_VERSION;
    let meta = object_meta::encode(&serde_json::from_str(&format!(r#"{{"checksums":{{}},"content_type":"","etag":"","metadata":{{}},"modified":1700000000,"version":{ver}}}"#)).unwrap())?;
    let (ck, pfx, bk) = (("p".into(), id), ikey(ds, ""), ikey(ds, "bad"));
    // (bad_raw, valid_count, want_err, recovered, expired, remaining)
    for (bad, n, err, rec, exp, rem) in [
        (Some(b"{bad".as_slice()), 0, true, 0, 0, 1),
        (None, 1, false, 1, 1, 0),
        (None, 129, false, 128, 0, 1),
        (None, 0, false, 1, 1, 0),
    ] {
        if bad.is_some() || n > 0 {
            obj.put_object_bytes(ds, "new.bin", b"d", Any, &meta)?;
        }
        if let Some(raw) = bad {
            s.commit_replicated_kv(id, &[KvBatchOp::Put(&bk, raw)])?;
        }
        for i in 0..n {
            let k = format!("k{i:03}");
            let v = format!(
                r#"{{"dataset_id":{id},"key":"{k}","source_version_hex":"","target_profile_id":"c","target_profile_revision":1,"source_checksum":"","staged_slab_id":null,"stage":"copying"}}"#
            );
            s.commit_replicated_kv(id, &[KvBatchOp::Put(&ikey(ds, &k), v.as_bytes())])?;
        }
        ilm.cursors.insert(ck.clone(), Some("0".into()));
        let res = ilm.tick_at(now, None);
        if err {
            assert!(matches!(res, Err(Error::Corruption(_))));
            assert_eq!(s.snapshot()?.get(&bk)?.as_deref(), bad);
        } else {
            let rep = res?;
            assert_eq!((rep.recovered_transitions, rep.expired_objects), (rec, exp));
        }
        let left = s.snapshot()?.scan_prefix(&pfx, None, 10)?.entries.len();
        let cur = Some((rem > 0).then(|| "0".into()));
        let live = obj.head_object(ds, "new.bin").is_ok();
        assert_eq!((left, ilm.cursors.get(&ck), live), (rem, cur, rem > 0));
        if err {
            s.commit_replicated_kv(id, &[KvBatchOp::Delete(&bk)])?;
        }
    }
    Ok(())
}
