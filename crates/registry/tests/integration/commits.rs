#![allow(clippy::disallowed_types)]
use crate::support::*;
use contracts::{
    table::{
        AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, GetItemReq, GetItemResp, PartitionDirectoryPort,
        PartitionDirectorySnapshot, PartitionRange, PlatformTableClient, PlatformTableEnsurePort,
        PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteAction,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemTable,
};
use model::{Error, Result};
use std::{
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

struct CleanupGate {
    armed: AtomicUsize,
    entered: tokio::sync::Notify,
    released: Mutex<bool>,
    changed: Condvar,
}
impl CleanupGate {
    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }
}
struct ReleaseOnDrop(Arc<CleanupGate>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[derive(Default)]
struct LostReplies {
    inner: MemTable,
    remaining: AtomicUsize,
}
impl LostReplies {
    fn client(self: &Arc<Self>) -> PlatformTableClient {
        PlatformTableClient::from_unified(Arc::clone(self))
    }
}
impl TablePort for LostReplies {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.inner.put_item(req)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.inner.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let part_add = req.items.iter().any(|a| match a.as_ref() {
            TransactWriteAction::Put { item, .. } => {
                matches!(item.get("record_kind"), Some(AttributeValue::S(k)) if k == "part")
            }
            _ => false,
        });
        let frozen = req.items.iter().any(|a| match a.as_ref() {
            TransactWriteAction::Put { item, .. } => {
                matches!(item.get("record_kind"), Some(AttributeValue::S(k)) if k == "upload")
                    && matches!(item.get("val"), Some(AttributeValue::B(b)) if serde_json::from_slice::<serde_json::Value>(b).is_ok_and(|v| v["phase"] == "finalizing"))
            }
            _ => false,
        });
        let part_del = req.items.iter().any(|a| match a.as_ref() {
            TransactWriteAction::Delete { key, .. } => {
                matches!(&key.pk, contracts::table::KeyScalar::String(k) if k == "part")
            }
            _ => false,
        });
        let gc_del = req.items.iter().any(|a| match a.as_ref() {
            TransactWriteAction::Delete { key, .. } => {
                matches!(&key.pk, contracts::table::KeyScalar::String(k) if k == "gc")
            }
            _ => false,
        });
        let flag = if part_add && frozen {
            1
        } else if part_del && gc_del {
            2
        } else {
            0
        };
        let resp = self.inner.transact_write(req)?;
        if flag != 0 && self.remaining.fetch_and(!flag, Ordering::AcqRel) & flag != 0 {
            return Err(Error::OutcomeUnknown("injected state reply loss".into()));
        }
        Ok(resp)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}
impl PartitionDirectoryPort for LostReplies {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.inner.get_table_schema(table_id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.inner.get_table_schema_by_name(name)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.inner.route_key(table_id, pk_bytes)
    }
    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.inner.is_platform_managed_table(table_id)
    }
}
impl PlatformTableEnsurePort for LostReplies {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

#[tokio::test]
async fn durable_terminal_cleanup_gc_and_lost_replies_survive_reopen_without_retry_commits() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("pool.img");
    let body = b"first durable layer";
    let (d1, d2) = (digest(body), digest(b"second durable layer"));
    let fault_body = vec![7u8; 65536];
    let first_target;
    let recs = mem_tables();
    let frec = Arc::new(LostReplies {
        inner: MemTable::new(),
        remaining: AtomicUsize::new(3),
    });
    let fclient = frec.client();
    {
        let p = pool(&img);
        // 1. Terminal commit releases repo lock before cleanup; failed cleanup leaves GC marker.
        let gate = Arc::new(CleanupGate {
            armed: AtomicUsize::new(1),
            entered: tokio::sync::Notify::new(),
            released: Mutex::new(false),
            changed: Condvar::new(),
        });
        let _guard = ReleaseOnDrop(gate.clone());
        let mut h = HookObjects::new(p.tenant_protocol_objects("registry-blobs").unwrap());
        let g = gate.clone();
        h.on_delete = Some(Box::new(move |k| {
            if k.starts_with("upload-data/") && g.armed.swap(0, Ordering::AcqRel) == 1 {
                g.entered.notify_one();
                let rel = g.released.lock().unwrap();
                let _ = g
                    .changed
                    .wait_timeout_while(rel, Duration::from_secs(10), |r| !*r)
                    .unwrap();
                return Err(Error::ResourceExhausted("injected cleanup failure".into()));
            }
            Ok(false)
        }));
        let srv = Running::with_stores(Arc::new(h), recs.clone(), |_| {}).await;
        let first = srv.begin("shared").await;
        first_target = param(&first, "digest", &d1);
        let (addr, pt) = (srv.address, first_target.clone());
        let pending =
            tokio::spawn(async move { call(addr, "PUT", &pt, body, &[], Some("writer")).await });
        tokio::time::timeout(Duration::from_secs(3), gate.entered.notified())
            .await
            .unwrap();

        let id = path(&first).rsplit('/').next().unwrap().to_owned();
        let up: serde_json::Value =
            serde_json::from_slice(&load_upload_val(&recs, &format!("upload/{id}")).unwrap())
                .unwrap();
        assert_eq!(
            (up["phase"].as_str(), up["digest"].as_str()),
            (Some("complete"), Some(d1.as_str()))
        );
        assert!(load_upload_val(&recs, &format!("gc/{id}")).is_some());

        tokio::time::timeout(Duration::from_secs(3), async {
            assert_eq!(srv.blob("shared", b"second durable layer").await, d2);
            let empty = srv.blob("shared", b"").await;
            let m = manifest(&empty, 0, &d1, body.len(), None);
            assert_eq!(srv.put_manifest("shared", "tag", &m).await.status, 201);
            assert_eq!(srv.del(&format!("/v2/shared/blobs/{d2}")).await.status, 202);
        })
        .await
        .expect("cleanup retained repo lock");
        assert!(!pending.is_finished());
        gate.release();
        assert_eq!(pending.await.unwrap().status, 201);
        assert_eq!(srv.put(&first_target, &[]).await.status, 201);
        assert_eq!(
            srv.gateway.durable_spool_counters().unwrap(),
            (0, body.len() as u64)
        );
        assert!(load_upload_val(&recs, &format!("gc/{id}")).is_some());
        srv.stop().await;

        // 2. Lost committed replies during freeze & cleanup resolve once without quota drift.
        let fobj = p.tenant_protocol_objects("fault-blobs").unwrap();
        let fsrv = Running::with_stores(fobj, fclient.clone(), |_| {}).await;
        let tgt = param(&fsrv.begin("faults").await, "digest", &digest(&fault_body));
        assert_eq!(fsrv.put(&tgt, &fault_body).await.status, 201);
        assert_eq!(frec.remaining.load(Ordering::Acquire), 0);
        let gen0 = p.raw_store().generation().unwrap();
        assert_eq!(fsrv.put(&tgt, &[]).await.status, 201);
        assert_eq!(p.raw_store().generation().unwrap(), gen0);
        assert_eq!(fsrv.gateway.durable_spool_counters().unwrap(), (0, 0));
        for pfx in ["gc/", "part/", "intent/"] {
            assert!(list_upload_keys(&fclient, pfx).is_empty());
        }
        fsrv.stop().await;
        assert_eq!(ctl(&fclient), (0, 0));
    }

    // 3. Reopen verifies lost-reply durability, recovers failed GC cleanup, and zero-commit retry.
    let p = pool::Pool::open(&[img], volume::Limits::default()).unwrap();
    assert_eq!(ctl(&fclient).1, 0);
    let fobj = p.tenant_protocol_objects("fault-blobs").unwrap();
    let fk = format!(
        "private/blobs/{}/{}/",
        model::hex::encode(b"faults"),
        &digest(&fault_body)[7..]
    );
    let mut page = fobj.list_objects(DATASET, &fk, None, 2).unwrap();
    assert_eq!(page.objects.len(), 1);
    let obj = page.objects.pop().unwrap();
    let mut got = Vec::new();
    fobj.get_range(&obj, 0, obj.size, &mut got).unwrap();
    assert_eq!(got, fault_body);

    let o = p.tenant_protocol_objects("registry-blobs").unwrap();
    let srv = Running::with_stores(o, recs.clone(), |_| {}).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while !list_upload_keys(&recs, "gc/").is_empty() || ctl(&recs) != (0, 0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("restart cleanup must recover gc marker and flush spool lease");
    assert_eq!(ctl(&recs), (0, 0));
    let gen0 = p.raw_store().generation().unwrap();
    assert_eq!(srv.put(&first_target, &[]).await.status, 201);
    assert_eq!(p.raw_store().generation().unwrap(), gen0);
    assert_eq!(srv.get(&format!("/v2/shared/blobs/{d1}")).await.body, body);
    assert_eq!(
        srv.head(&format!("/v2/shared/blobs/{d2}")).await.status,
        404
    );
    assert_eq!(srv.get("/v2/shared/manifests/tag").await.status, 200);
    srv.stop().await;
}
