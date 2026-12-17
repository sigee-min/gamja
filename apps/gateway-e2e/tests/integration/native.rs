use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use contracts::{
    ObjectService,
    table::{
        AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp, ConditionExpr,
        DeleteItemReq, DeleteItemResp, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
        KeyCondition, KeyScalar, MAX_QUERY_LIMIT, PartitionDirectoryPort, PlatformTableClient,
        PlatformTableEnsurePort, PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues,
        ScanReq, TableKey, TableName, TablePort, TableScanPort, TransactWriteAction,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        platform_specs::{s3_multipart_spec, s3_parts_spec, s3_uploads_spec},
    },
    test_support::MemTable,
};

use model::*;
use parking_lot::Mutex;
use s3::{Config, Gateway, PersistentState};

use s3::test_support::http::*;
struct PoolTables {
    inner: MemTable,
    objects: Arc<dyn ObjectService>,
    flush_lock: Mutex<()>,
}

impl PoolTables {
    fn open(p: &pool::Pool) -> Arc<Self> {
        let objects = p.tenant_protocol_objects("s3-test-tables").unwrap();
        let inner = MemTable::new();
        let specs = [s3_multipart_spec(), s3_uploads_spec(), s3_parts_spec()];
        inner
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: specs.to_vec(),
            })
            .unwrap();
        let page = objects
            .list_objects(DatasetId(1), "snapshot.json", None, 1)
            .unwrap();
        if let Some(info) = page.objects.into_iter().find(|o| o.key == "snapshot.json") {
            let mut raw = Vec::new();
            objects.get_range(&info, 0, info.size, &mut raw).unwrap();
            let dump: Vec<(String, Vec<contracts::table::Item>)> =
                serde_json::from_slice(&raw).unwrap();
            for (name, items) in dump {
                let tid = inner
                    .get_table_schema_by_name(&TableName::parse(&name).unwrap())
                    .unwrap()
                    .id;
                for item in items {
                    inner
                        .put_item(&PutItemReq {
                            table_id: tid,
                            item,
                            condition: None,
                            return_values: ReturnValues::None,
                        })
                        .unwrap();
                }
            }
        }
        Arc::new(Self {
            inner,
            objects,
            flush_lock: Mutex::new(()),
        })
    }

    fn flush(&self) {
        let mut dump = Vec::new();
        for spec in [s3_multipart_spec(), s3_uploads_spec(), s3_parts_spec()] {
            let Ok(schema) = self
                .inner
                .get_table_schema_by_name(&TableName::parse(&spec.name).unwrap())
            else {
                continue;
            };
            let mut items = Vec::new();
            let mut start = None;
            loop {
                let page = self
                    .inner
                    .scan(&ScanReq {
                        table_id: schema.id,
                        index_name: None,
                        filter: None,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                        consistent_read: true,
                        segment: 0,
                        total_segments: 1,
                        limit: MAX_QUERY_LIMIT,
                        exclusive_start_key: start,
                    })
                    .unwrap();
                items.extend(page.items);
                if page.last_evaluated_key.is_none() {
                    break;
                }
                start = page.last_evaluated_key;
            }
            dump.push((spec.name, items));
        }
        let bytes = serde_json::to_vec(&dump).unwrap();
        self.objects
            .put_object_bytes(
                DatasetId(1),
                "snapshot.json",
                &bytes,
                ObjectCondition::Any,
                &[],
            )
            .unwrap();
    }
}

impl contracts::test_support::TestTablePort for PoolTables {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(&self.inner)
    }
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let _g = self.flush_lock.lock();
        let res = self.inner.put_item(req)?;
        self.flush();
        Ok(res)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.inner.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let _g = self.flush_lock.lock();
        let res = self.inner.update_item(req)?;
        self.flush();
        Ok(res)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let _g = self.flush_lock.lock();
        let res = self.inner.delete_item(req)?;
        self.flush();
        Ok(res)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        let _g = self.flush_lock.lock();
        let res = self.inner.batch_write(req)?;
        self.flush();
        Ok(res)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let _g = self.flush_lock.lock();
        let res = self.inner.transact_write(req)?;
        self.flush();
        Ok(res)
    }
}
contracts::test_support::impl_table_port!(PoolTables);
contracts::delegate_table_metadata!(PoolTables, inner);
struct FailTable {
    inner: Arc<PoolTables>,
    target_table: TableName,
    phase: Option<&'static str>,
    armed: AtomicBool,
}

impl contracts::test_support::TestTablePort for FailTable {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(self.inner.as_ref())
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let target_id = self.inner.get_table_schema_by_name(&self.target_table)?.id;
        let hit = req.items.iter().any(|a| match a.as_ref() {
            TransactWriteAction::Put { table_id, item, .. } if *table_id == target_id => {
                self.phase.is_none_or(|ph| match item.get("val") {
                    Some(AttributeValue::B(b)) => serde_json::from_slice::<serde_json::Value>(b)
                        .is_ok_and(|v| v["phase"] == ph),
                    _ => false,
                })
            }
            _ => false,
        });
        if hit && self.armed.swap(false, Ordering::AcqRel) {
            return Err(Error::Io(std::io::Error::other("injected state failure")));
        }
        TablePort::transact_write(self.inner.as_ref(), req)
    }
}
contracts::test_support::impl_table_port!(FailTable);

contracts::delegate_table_metadata!(FailTable, inner);

fn native_state(pool: &pool::Pool) -> PersistentState {
    PersistentState {
        tables: PlatformTableClient::from_unified(PoolTables::open(pool)),
        parts: pool.tenant_protocol_objects("s3-parts").unwrap(),
    }
}

async fn start_native(pool: &pool::Pool, path: &Path) -> Running {
    let st = native_state(pool);
    Running::start_cfg(pool.offline_user_objects(), path, |c| {
        c.multipart.persistent_state = st;
    })
    .await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_multipart_reopen_ledger_replay_quota_recovery_and_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let (img, tr) = (dir.path().join("pool.img"), dir.path().join("transient"));
    let pool = pool::Pool::create_image(&img, 128 << 20, volume::Limits::default()).unwrap();
    let pool_tbls = PoolTables::open(&pool);
    let recs = PlatformTableClient::from_unified(pool_tbls.clone());
    let fail_tables = PlatformTableClient::from_unified(Arc::new(FailTable {
        inner: pool_tbls,
        target_table: TableName::parse("_gamja.s3.parts").unwrap(),
        phase: None,
        armed: AtomicBool::new(true),
    }));
    let parts = pool.tenant_protocol_objects("s3-parts").unwrap();
    let st = PersistentState {
        tables: fail_tables,
        parts,
    };
    let srv = Running::start_cfg(pool.offline_user_objects(), &tr, |c| {
        c.multipart.persistent_state = st
    })
    .await;
    assert!(!tr.join("uploads").exists() && !tr.join("objects").exists());

    // 1. Failed part publication leaves recovery intent; retry + abort restore exact quota.
    let rid = srv.init_mpu("retry", &[]).await;
    let body = b"retry payload";
    assert_eq!(srv.part("retry", &rid, 1, body, &[]).await.status, 500);
    let mp_tid = recs.ensure_table(&s3_multipart_spec()).unwrap();
    let intent_cnt = recs
        .tables()
        .query(&QueryReq {
            table_id: mp_tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :p".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":p".to_owned(),
                    AttributeValue::S("intent".to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            scan_index_forward: true,
            consistent_read: true,
            limit: 128,
            exclusive_start_key: None,
        })
        .unwrap()
        .items
        .len();
    assert_eq!(intent_cnt, 1);
    assert_eq!(srv.part("retry", &rid, 1, body, &[]).await.status, 200);
    let ctl = |t: &PlatformTableClient| {
        let keys: Vec<TableKey> = (0..64)
            .map(|s| TableKey {
                pk: KeyScalar::String(format!("quota#{s:02}")),
                sk: Some(KeyScalar::String("counters".to_owned())),
            })
            .collect();
        let resp = t
            .tables()
            .batch_get(&contracts::table::BatchGetReq {
                page_bytes: None,
                tables: vec![contracts::table::BatchGetTableKeys {
                    table_id: mp_tid,
                    keys,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: true,
                }],
            })
            .unwrap();
        let (mut bytes, mut slots) = (0u64, 0u64);
        for entry in resp.tables {
            for item in entry.items {
                if let Some(AttributeValue::N(n)) = item.get("bytes") {
                    bytes += n.parse::<u64>().unwrap();
                }
                if let Some(AttributeValue::N(n)) = item.get("slots") {
                    slots += n.parse::<u64>().unwrap();
                }
            }
        }
        (Some(bytes), Some(slots))
    };
    assert_eq!(
        ctl(&recs),
        (Some(64 * 1024 + 4096 + body.len() as u64), Some(1))
    );
    assert_eq!(
        srv.del(&format!("/test-bucket/retry?uploadId={rid}")).await,
        204
    );
    assert_eq!(ctl(&recs), (Some(0), Some(0)));

    // 2. Ordered paged upload listing via raw index.
    let mut ids = Vec::new();
    for k in ["a/x", "a-", "b"] {
        ids.push((k, srv.init_mpu(k, &[]).await));
    }
    let p1 = srv.get("/test-bucket?uploads&max-uploads=1").await;
    assert!(p1.status == 200 && p1.text().contains("<Key>a-</Key>"));
    let m1 = p1.tag("NextUploadIdMarker");
    let u2 = format!("/test-bucket?uploads&max-uploads=1&key-marker=a-&upload-id-marker={m1}");
    let p2 = srv.get(&u2).await;
    assert!(p2.status == 200 && p2.text().contains("<Key>a/x</Key>"));
    for (k, id) in ids {
        assert_eq!(
            srv.del(&format!("/test-bucket/{k}?uploadId={id}")).await,
            204
        );
    }

    // 3. 5 MiB part + CRC64NVME FULL_OBJECT survives raw reopen, idempotent replay, and TTL cleanup.
    let payload = vec![7u8; 5 << 20];
    let ck = crc64nvme(&payload);
    let ck_h = [
        (contracts::headers::amz::CHECKSUM_CRC64NVME, ck.as_str()),
        (contracts::headers::amz::CHECKSUM_TYPE, "FULL_OBJECT"),
    ];
    let init_h = [
        (contracts::headers::amz::CHECKSUM_ALGORITHM, "CRC64NVME"),
        (contracts::headers::amz::CHECKSUM_TYPE, "FULL_OBJECT"),
    ];
    let id = srv.init_mpu("raw-multi", &init_h).await;
    let p = srv
        .part(
            "raw-multi",
            &id,
            1,
            &payload,
            &[(contracts::headers::amz::CHECKSUM_CRC64NVME, &ck)],
        )
        .await;
    assert_eq!(p.status, 200);
    let etag = p.etag();
    assert!(
        !srv.get("/test-bucket?list-type=2")
            .await
            .text()
            .contains("<Key>")
    );
    srv.stop().await;
    drop((recs, pool));
    assert!(!tr.exists());

    let pool = pool::Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    let srv = start_native(&pool, &tr).await;
    let lp = srv
        .get(&format!("/test-bucket/raw-multi?uploadId={id}"))
        .await;
    assert!(lp.text().contains("<PartNumber>1</PartNumber>"));
    let xml = complete_xml(&[(1, &etag, Some(&ck))]);
    let done = srv.done_mpu("raw-multi", &id, &xml, &ck_h).await;
    assert!(done.status == 200 && done.text().contains(&ck));
    let obj = srv.get("/test-bucket/raw-multi").await;
    assert!(
        obj.status == 200 && obj.body.len() == payload.len() && obj.body.iter().all(|b| *b == 7)
    );
    srv.stop().await;
    drop(pool);
    assert!(!tr.exists());

    let pool = pool::Pool::open(&[img], volume::Limits::default()).unwrap();
    let srv = start_native(&pool, &tr).await;
    let recs = srv
        .gateway
        .config()
        .multipart
        .persistent_state
        .tables
        .clone();
    let mp_tid = recs.ensure_table(&s3_multipart_spec()).unwrap();
    let uploads_tid = recs.ensure_table(&s3_uploads_spec()).unwrap();
    let ctl = |t: &PlatformTableClient| {
        let keys: Vec<TableKey> = (0..64)
            .map(|s| TableKey {
                pk: KeyScalar::String(format!("quota#{s:02}")),
                sk: Some(KeyScalar::String("counters".to_owned())),
            })
            .collect();
        let resp = t
            .tables()
            .batch_get(&contracts::table::BatchGetReq {
                page_bytes: None,
                tables: vec![contracts::table::BatchGetTableKeys {
                    table_id: mp_tid,
                    keys,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: true,
                }],
            })
            .unwrap();
        let (mut bytes, mut slots) = (0u64, 0u64);
        for entry in resp.tables {
            for item in entry.items {
                if let Some(AttributeValue::N(n)) = item.get("bytes") {
                    bytes += n.parse::<u64>().unwrap();
                }
                if let Some(AttributeValue::N(n)) = item.get("slots") {
                    slots += n.parse::<u64>().unwrap();
                }
            }
        }
        (Some(bytes), Some(slots))
    };
    let rep = srv.done_mpu("raw-multi", &id, &xml, &ck_h).await;
    assert!(rep.status == 200 && rep.tag("ETag") == done.tag("ETag"));

    let mut uitem = recs
        .tables()
        .get_item(&GetItemReq {
            table_id: uploads_tid,
            key: TableKey {
                pk: KeyScalar::String(id.clone()),
                sk: None,
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .unwrap();
    let old_val = match uitem.get("val").unwrap() {
        AttributeValue::B(b) => b.clone(),
        _ => unreachable!(),
    };
    let old_rev = match uitem.get("rev").unwrap() {
        AttributeValue::B(b) => b.clone(),
        _ => unreachable!(),
    };
    let mut up: serde_json::Value = serde_json::from_slice(&old_val).unwrap();
    let touched = up["session"]["touched"].as_u64().unwrap();
    up["session"]["touched"] = 0.into();
    let new_val = serde_json::to_vec(&up).unwrap();
    let new_rev = ChunkId::from_bytes(&new_val);
    uitem.insert("val".into(), AttributeValue::B(new_val));
    uitem.insert("rev".into(), AttributeValue::B(new_rev.0.to_vec()));
    let ttl_item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("ttl".into())),
        ("sk".into(), AttributeValue::S(format!("{:020}/{id}", 0))),
        ("val".into(), AttributeValue::B(id.as_bytes().to_vec())),
        (
            "rev".into(),
            AttributeValue::B(ChunkId::from_bytes(id.as_bytes()).0.to_vec()),
        ),
    ]);
    recs.tables()
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                TransactWriteAction::Put {
                    table_id: uploads_tid,
                    item: uitem,
                    condition: Some(ConditionExpr {
                        expression: "rev = :r".to_owned(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":r".to_owned(),
                            AttributeValue::B(old_rev),
                        )]),
                    }),
                }
                .into(),
                TransactWriteAction::Delete {
                    table_id: mp_tid,
                    key: TableKey {
                        pk: KeyScalar::String("ttl".to_owned()),
                        sk: Some(KeyScalar::String(format!("{touched:020}/{id}"))),
                    },
                    condition: None,
                }
                .into(),
                TransactWriteAction::Put {
                    table_id: mp_tid,
                    item: ttl_item,
                    condition: None,
                }
                .into(),
            ],
        })
        .unwrap();
    srv.gateway.uploads().cleanup().await.unwrap();
    assert!(
        recs.tables()
            .get_item(&GetItemReq {
                table_id: uploads_tid,
                key: TableKey {
                    pk: KeyScalar::String(id.clone()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap()
            .item
            .is_none()
            && ctl(&recs) == (Some(0), Some(0))
    );
    assert_eq!(
        srv.get("/test-bucket/raw-multi").await.body.len(),
        payload.len()
    );
    srv.stop().await;
    drop(pool);

    // 4. Publication ledger replays original completion after crash + external overwrite / delete-recreate.
    for (shared, del_first) in [(false, false), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        let (img, tmp) = (dir.path().join("pool.img"), dir.path().join("tmp"));
        let pool = pool::Pool::create_image(&img, 32 << 20, volume::Limits::default()).unwrap();
        let open_be = |p: &pool::Pool, init: bool| -> Arc<dyn ObjectService> {
            if shared {
                let fs = p.filesystem(DatasetId(1), init).unwrap();
                Arc::new(filesystem::objects::FileObjects::new(fs).unwrap())
            } else {
                p.offline_user_objects()
            }
        };
        let be = open_be(&pool, true);
        let st = PersistentState {
            tables: PlatformTableClient::from_unified(Arc::new(FailTable {
                inner: PoolTables::open(&pool),
                target_table: TableName::parse("_gamja.s3.uploads").unwrap(),
                phase: Some("Done"),
                armed: AtomicBool::new(true),
            })),
            parts: pool.tenant_protocol_objects("s3-parts").unwrap(),
        };
        let srv = Running::start_cfg(be.clone(), &tmp, |c| c.multipart.persistent_state = st).await;
        let id = srv.init_mpu("replay", &[]).await;
        let etag = srv
            .part("replay", &id, 1, b"completed body", &[])
            .await
            .etag();
        let xml = complete_xml(&[(1, &etag, None)]);
        assert_eq!(srv.done_mpu("replay", &id, &xml, &[]).await.status, 500);
        let orig = srv.req("HEAD", "/test-bucket/replay").await;
        assert_eq!(orig.status, 200);
        let orig_etag = orig.etag();
        if del_first {
            assert_eq!(srv.del("/test-bucket/replay").await, 204);
        }
        assert_eq!(
            srv.put("/test-bucket/replay", b"external replacement")
                .await,
            200
        );
        let ver = be.head_object(DatasetId(1), "replay").unwrap().version;
        srv.stop().await;
        drop((be, pool));
        assert!(!tmp.exists());

        let pool = pool::Pool::open(&[img], volume::Limits::default()).unwrap();
        let be = open_be(&pool, false);
        let st = native_state(&pool);
        let srv = Running::start_cfg(be.clone(), &tmp, |c| c.multipart.persistent_state = st).await;
        let rep = srv.done_mpu("replay", &id, &xml, &[]).await;
        assert!(rep.status == 200 && rep.tag("ETag") == orig_etag);
        assert_eq!(
            srv.get("/test-bucket/replay").await.body,
            b"external replacement"
        );
        assert_eq!(be.head_object(DatasetId(1), "replay").unwrap().version, ver);
        srv.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_filesystem_shared_namespace_is_visible_in_both_directions() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("pool.img");
    let pool = pool::Pool::create_image(img, 32 << 20, volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(1), true).unwrap();
    let objs = Arc::new(filesystem::objects::FileObjects::new(fs.clone()).unwrap());
    let srv = Running::start(objs.clone(), &dir.path().join("gateway")).await;

    let h = [("content-type", "text/plain"), ("x-amz-meta-source", "s3")];
    let put = srv.call("PUT", "/test-bucket/dir/file", b"hello", &h).await;
    assert_eq!(put.status, 200);
    let old_etag = put.etag();
    let parent = fs.lookup(1, "dir").unwrap();
    let inode = fs.lookup(parent, "file").unwrap();
    let mut buf = [0u8; 5];
    fs.read(inode, 0, &mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    let h1 = objs
        .head_object(DatasetId(1), "dir/file")
        .unwrap()
        .content_hash;
    assert_eq!(h1, Some(ChunkId::from_bytes(b"hello")));

    fs.write(inode, 0, b"world").unwrap();
    let ckm = [(contracts::headers::amz::CHECKSUM_MODE, "ENABLED")];
    let get = srv.call("GET", "/test-bucket/dir/file", &[], &ckm).await;
    assert!(get.status == 200 && get.body == b"world");
    assert!(get.etag().starts_with("\"v1-") && get.etag() != old_etag);
    assert!(!get.headers.contains_key("x-amz-meta-source"));
    assert!(
        !get.headers
            .contains_key(contracts::headers::amz::CHECKSUM_SHA256)
    );
    assert_eq!(
        objs.head_object(DatasetId(1), "dir/file")
            .unwrap()
            .content_hash,
        None
    );
    let im = [("if-match", old_etag.as_str())];
    assert_eq!(
        srv.st("PUT", "/test-bucket/dir/file", b"stale", &im).await,
        412
    );

    let kind = contracts::files::FileKind::File;
    let native = fs
        .create_node(1, "native", kind, &Default::default(), None)
        .unwrap();
    fs.write(native, 0, b"from native filesystem").unwrap();
    let ng = srv.get("/test-bucket/native").await;
    assert!(ng.status == 200 && ng.body == b"from native filesystem");
    assert_eq!(srv.del("/test-bucket/dir/file").await, 204);
    assert!(fs.lookup(parent, "file").is_err());
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whole_object_upload_part_copy_uses_zero_copy_clone_without_reading_payload() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        dir.path().join("copy-part.img"),
        32 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    s3::multipart::test_support::assert_zero_copy(
        pool.offline_user_objects(),
        pool.tenant_protocol_objects("s3-parts").unwrap(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_multipart_reopen() {
    let gz = gzip_payload();

    let gh = [("content-encoding", "gzip")];
    let dir = tempfile::tempdir().unwrap();
    let (img, tr) = (dir.path().join("pool.img"), dir.path().join("temporary"));
    let pool = pool::Pool::create_image(&img, 32 << 20, volume::Limits::default()).unwrap();
    let srv = start_native(&pool, &tr).await;
    let id = srv.init_mpu("mp-gz", &gh).await;
    let etag = srv.part("mp-gz", &id, 1, &gz, &[]).await.etag();
    srv.stop().await;
    drop(pool);
    if tr.exists() {
        std::fs::remove_dir_all(&tr).unwrap();
    }
    let pool = pool::Pool::open(&[img], volume::Limits::default()).unwrap();
    let srv = start_native(&pool, &tr).await;
    let xml = complete_xml(&[(1, &etag, None)]);
    assert_eq!(srv.done_mpu("mp-gz", &id, &xml, &[]).await.status, 200);
    assert_enc(&srv, "mp-gz", Some("gzip"), &gz).await;
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multipart_renewal() {
    use s3::test_support::http::credentials::*;
    let tok = [(contracts::headers::amz::SECURITY_TOKEN, TOKEN)];
    let tmp = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        tmp.path().join("raw.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let srv = start(
        pool.offline_user_objects(),
        &tmp.path().join("tr"),
        Arc::new(Provider::default()),
        native_state(&pool),
    )
    .await;
    let id = srv.init_mpu("joined", &tok).await;
    let ren = [(contracts::headers::amz::SECURITY_TOKEN, RENEWED_TOKEN)];
    let cred = (RENEWED, Some(RENEWED_SECRET));
    let p1 = format!("/test-bucket/joined?partNumber=1&uploadId={id}");
    let part = request_using(srv.address, "PUT", &p1, b"renewed".to_vec(), &ren, cred).await;
    assert_eq!(part.status, 200);
    let lp = format!("/test-bucket/joined?uploadId={id}");
    assert_eq!(
        request_using(srv.address, "GET", &lp, vec![], &ren, cred)
            .await
            .status,
        200
    );
    let ups = request_using(
        srv.address,
        "GET",
        "/test-bucket?uploads",
        vec![],
        &ren,
        cred,
    )
    .await;
    assert!(ups.status == 200 && ups.text().contains(&id));
    let xml = complete_xml(&[(1, &part.etag(), None)]);
    assert_eq!(
        request_using(srv.address, "POST", &lp, xml, &ren, cred)
            .await
            .status,
        200
    );
    let get = srv.call("GET", "/test-bucket/joined", &[], &tok).await;
    assert!(get.status == 200 && get.body == b"renewed");
    srv.stop().await;
}

#[tokio::test]
async fn web_multipart_reopen_checksum_activity_migration_and_durable_queue() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use contracts::uploads::Source;
    use s3::multipart::web::{StreamingBlob, Target, Uploads};
    use sha2::{Digest, Sha256};

    let ck = |b: &[u8]| STANDARD.encode(Sha256::digest(b));
    let tgt = |owner: &str, key: &str| Target {
        namespace: "web:bucket:data:1".into(),
        dataset: 1,
        key: key.into(),
        owner: owner.into(),
        lease: None,
    };
    let cfg = |p: &pool::Pool| {
        let mut c = Config::new(
            s3::PersistentState {
                tables: contracts::table::PlatformTableClient::from_unified(PoolTables::open(p)),
                parts: p.tenant_protocol_objects("web-multipart-parts").unwrap(),
            },
            s3::test_support::StaticBucketDirectory::empty(),
        );
        (c.limits.max_object_bytes, c.limits.max_spool_bytes) = (20 << 20, 50 << 20);
        c
    };
    let src = |name: &str, size: u64| Source {
        name: name.into(),
        size,
        modified: 1,
        fingerprint: "ab".repeat(32),
        content_type: "application/octet-stream".into(),
    };
    async fn put_part(
        w: &Uploads,
        o: &str,
        k: &str,
        id: &str,
        n: i32,
        b: &[u8],
        sha: String,
    ) -> std::result::Result<contracts::uploads::Part, s3::multipart::web::UploadError> {
        let blob = StreamingBlob::from_bytes(bytes::Bytes::copy_from_slice(b));
        w.part(
            Target {
                namespace: "web:bucket:data:1".into(),
                dataset: 1,
                key: k.into(),
                owner: o.into(),
                lease: None,
            },
            id,
            n,
            b.len() as u64,
            sha,
            blob,
        )
        .await
    }

    let dir = tempfile::tempdir().unwrap();
    let (path, data) = (dir.path().join("pool"), vec![42u8; 9 << 20]);
    let full_ck = ck(&data);
    let p = pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap();
    let g = Gateway::native_uploads(p.offline_user_objects(), cfg(&p)).unwrap();
    let web = g.uploads();
    let s = web
        .begin(
            tgt("issuer:one", "large.bin"),
            src("large.bin", data.len() as u64),
            None,
        )
        .await
        .unwrap();
    assert_eq!(s.part_bytes, 8 << 20);
    assert!(
        web.status(tgt("issuer:other", "large.bin"), &s.id, 0)
            .await
            .is_err()
    );

    let head = &data[..8 << 20];
    assert!(
        put_part(
            &web,
            "issuer:one",
            "large.bin",
            &s.id,
            1,
            head,
            ck(b"wrong")
        )
        .await
        .is_err()
    );
    assert!(
        web.status(tgt("issuer:one", "large.bin"), &s.id, 0)
            .await
            .unwrap()
            .parts
            .is_empty()
    );
    put_part(&web, "issuer:one", "large.bin", &s.id, 1, head, ck(head))
        .await
        .unwrap();
    drop((web, g, p));

    let p = pool::Pool::open(std::slice::from_ref(&path), volume::Limits::default()).unwrap();
    let config = cfg(&p);
    let persistent = config.multipart.persistent_state.clone();
    let g = Gateway::native_uploads(p.offline_user_objects(), config).unwrap();
    let web = g.uploads();
    let saved = web
        .status(tgt("issuer:one", "large.bin"), &s.id, 0)
        .await
        .unwrap();
    assert_eq!(
        (saved.parts.len(), saved.parts[0].sha256.as_str()),
        (1, ck(head).as_str())
    );

    let tail = &data[8 << 20..];
    put_part(&web, "issuer:one", "large.bin", &s.id, 2, tail, ck(tail))
        .await
        .unwrap();
    assert!(
        s3::multipart::web::finish_now(&web, tgt("issuer:one", "large.bin"), &s.id, ck(b"mixed"))
            .await
            .is_err()
    );
    assert!(
        p.offline_user_objects()
            .head_object(model::DatasetId(1), "large.bin")
            .is_err()
    );
    s3::multipart::web::finish_now(&web, tgt("issuer:one", "large.bin"), &s.id, full_ck.clone())
        .await
        .unwrap();
    {
        let objs = p.offline_user_objects();
        let o = objs.head_object(model::DatasetId(1), "large.bin").unwrap();
        let mut actual = Vec::new();
        objs.get_range(&o, 0, o.size, &mut actual).unwrap();
        assert_eq!((o.size, actual), (data.len() as u64, data));
    }
    s3::multipart::web::finish_now(&web, tgt("issuer:one", "large.bin"), &s.id, full_ck)
        .await
        .unwrap();

    let small = b"new bytes";
    let s2 = web
        .begin(
            tgt("owner", "cond.bin"),
            src("cond.bin", small.len() as u64),
            None,
        )
        .await
        .unwrap();
    put_part(&web, "owner", "cond.bin", &s2.id, 1, small, ck(small))
        .await
        .unwrap();
    let act = s3::multipart::web::activity(persistent.clone()).unwrap();
    assert!(
        act.has_pending(model::DatasetId(1)).unwrap()
            && !act.has_pending(model::DatasetId(2)).unwrap()
    );
    drop((web, g));

    let mut c = cfg(&p);
    c.multipart.persistent_state = persistent;
    c.multipart.multipart_ttl = std::time::Duration::from_secs(1);
    let g = Gateway::native_uploads(p.offline_user_objects(), c).unwrap();
    let web = g.uploads();
    let prior = p
        .offline_user_objects()
        .put_object(
            model::DatasetId(1),
            "cond.bin",
            &mut &b"concurrent"[..],
            model::ObjectCondition::Missing,
            &[],
        )
        .unwrap()
        .into_info();
    assert!(
        s3::multipart::web::finish_now(&web, tgt("owner", "cond.bin"), &s2.id, ck(small))
            .await
            .is_err()
    );
    assert_eq!(
        p.offline_user_objects()
            .head_object(model::DatasetId(1), "cond.bin")
            .unwrap()
            .version,
        prior.version
    );
    web.abort(tgt("owner", "cond.bin"), &s2.id).await.unwrap();
    assert!(!act.has_pending(model::DatasetId(1)).unwrap());

    let dur = b"queued publication";
    let d = web
        .begin(
            tgt("owner", "durable.bin"),
            src("durable.bin", dur.len() as u64),
            None,
        )
        .await
        .unwrap();
    put_part(&web, "owner", "durable.bin", &d.id, 1, dur, ck(dur))
        .await
        .unwrap();
    s3::multipart::web::queue_completion(&g, &d.id, ck(dur));
    web.cleanup().await.unwrap();
    assert_eq!(
        web.status(tgt("owner", "durable.bin"), &d.id, 0)
            .await
            .unwrap()
            .session
            .status,
        "completing"
    );
    g.quiesce(std::time::Duration::from_secs(5)).await.unwrap();
    drop((act, web, g, p));

    let p = pool::Pool::open(&[path], volume::Limits::default()).unwrap();
    let g = Gateway::native_uploads(p.offline_user_objects(), cfg(&p)).unwrap();
    let web = g.uploads();
    web.kick().await.unwrap();
    let dl = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let st = web
            .status(tgt("owner", "durable.bin"), &d.id, 0)
            .await
            .unwrap()
            .session
            .status;
        if st == "done" {
            break;
        }
        assert!(st == "completing" && tokio::time::Instant::now() < dl);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        p.offline_user_objects()
            .head_object(model::DatasetId(1), "durable.bin")
            .unwrap()
            .size,
        dur.len() as u64
    );
    g.quiesce(std::time::Duration::from_secs(5)).await.unwrap();
    drop(g);
    assert!(
        web.status(tgt("owner", "durable.bin"), &d.id, 0)
            .await
            .is_err()
    );
}
