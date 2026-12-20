use super::transition_intent_key as ikey;
use crate::test_support::outbox_fixture::create_bucket_req as bkt;
use crate::{catalog::Catalog, lifecycle::ilm_worker::AgentIlmRuntime as Ilm};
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
    let img = [dir.path().join("a.img"), dir.path().join("b.img")];
    Pool::create_image(&img[0], 32 << 20, Limits::default())?;
    Pool::create_image(&img[1], 32 << 20, Limits::default())?;
    let o2 = Arc::new(Owner::open_for_serving(&img[1..], Limits::default())?);
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let pol: contracts::ops::IlmPolicy = serde_json::from_str(r#"{"policy_id":"p","dataset":"ilm","updated_at_ms":0,"rules":[{"id":"r","prefix":"","enabled":true,"action":{"action":"expire","after_days":1}}]}"#).unwrap();
    let open = |mk: bool| -> Result<_> {
        let o = Arc::new(Owner::open_for_serving(&img[..1], Limits::default())?);
        let w = crate::lifecycle::ApprovalWorkers::start(&[(&o, 1)])?;
        let r = Arc::new(MicroStoreRouter::for_primary_owner(o.clone())?);
        let c = Catalog::open(o.clone(), r.clone(), &cfg, None, Arc::new(No))?;
        let ds = mk.then(|| c.create(bkt("ilm")).map(|x| DatasetId(x.dataset)));
        let (s, obj) = (r.primary_shard(), r.primary_shard().user_objects());
        let ilm = Ilm::new(r, o2.runtime().clone(), c, obj.clone(), 64);
        ilm.sync_policies(std::slice::from_ref(&pol))?;
        Ok((o, w, s, obj, ilm, ds.transpose()?))
    };
    let (mut o, mut w, mut s, mut obj, mut ilm, ds) = open(true)?;
    let (ds, id) = (ds.unwrap(), ds.unwrap().0);
    let meta = object_meta::encode(&serde_json::from_str(&format!(r#"{{"checksums":{{}},"content_type":"","etag":"","metadata":{{}},"modified":1700000000,"version":{}}}"#, object_meta::S3_METADATA_VERSION)).unwrap())?;
    let r = |d, k: &str, p: usize| {
        format!(
            r#"{{"dataset_id":{d},"key":"{k}","source_version_hex":"","target_profile_id":"c","target_profile_revision":1,"source_checksum":"","staged_slab_id":null,"stage":"{}"}}"#,
            ["copying", "published"][p]
        )
    };
    let (a, b, c) = (r(id, "other", 0), r(id + 1, "bad", 0), r(id, "bad", 1));
    let (ck, pfx, bk) = (("p".into(), id), ikey(ds, ""), ikey(ds, "bad"));
    // (raw, n, kind[0=ok,1=corrupt,2=follower], reopen, want_rec, exp, rem)
    for (raw, n, kind, ro, wr, exp, rem) in [
        (Some(b"{bad".as_slice()), 0, 1, false, 0, 0, 1),
        (Some(a.as_bytes()), 0, 1, false, 0, 0, 1),
        (Some(b.as_bytes()), 0, 1, false, 0, 0, 1),
        (None, 129, 0, true, 128, 0, 1),
        (None, 0, 0, false, 1, 1, 0),
        (None, 0, 0, false, 0, 0, 0),
        (Some(c.as_bytes()), 0, 2, true, 0, 0, 1),
        (None, 0, 0, false, 1, 1, 0),
    ] {
        if raw.is_some() || n > 0 {
            obj.put_object_bytes(ds, "new.bin", b"d", Any, &meta)?;
        }
        if let Some(bytes) = raw {
            s.commit_replicated_kv(id, &[KvBatchOp::Put(&bk, bytes)])?;
        }
        for i in 0..n {
            let (k, v) = (format!("k{i:03}"), r(id, &format!("k{i:03}"), i % 2));
            s.commit_replicated_kv(id, &[KvBatchOp::Put(&ikey(ds, &k), v.as_bytes())])?;
        }
        if kind != 0 || n > 0 || rem > 0 || wr > 0 {
            ilm.cursors.insert(ck.clone(), Some("0".into()));
        }
        if kind == 2 {
            s.runtime().set_follower_mode();
        }
        match (kind, ilm.tick_at(now, None)) {
            (0, Ok(p)) => assert_eq!((p.recovered_transitions, p.expired_objects), (wr, exp)),
            (1, Err(Error::Corruption(_))) | (2, Err(Error::Conflict(_))) => {
                assert_eq!(s.snapshot()?.get(&bk)?.as_deref(), raw);
            }
            (_, other) => panic!("unexpected outcome for kind {kind}: {other:?}"),
        }
        let left = s.snapshot()?.scan_prefix(&pfx, None, 10)?.entries.len();
        let cur = Some((rem > 0).then(|| "0".into()));
        let live = obj.head_object(ds, "new.bin").is_ok();
        assert_eq!((left, ilm.cursors.get(&ck), live), (rem, cur, rem > 0));
        if kind == 1 {
            s.commit_replicated_kv(id, &[KvBatchOp::Delete(&bk)])?;
        }
        if ro {
            drop((ilm, obj, s, w, o));
            (o, w, s, obj, ilm, _) = open(false)?;
        }
    }
    Ok(())
}
