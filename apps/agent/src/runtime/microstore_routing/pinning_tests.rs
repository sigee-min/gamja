//! Regression tests for PR #848 Round 1 findings #3, #4, #5, #6, and #7:
//! - SQS legacy-message recovery, atomic dual-handle acquisition, and queue pin reclamation
//! - RDB database-family route pinning and backfill across live `add_disk`
//! - First-write pinning for filesystem shares, block relocation import, table sync, and platform tables
//! - Retryable unpin for catalog retirement, table drop/schema-drop, and projection create/delete races
//! - Block volume delete/recreate churn route pin reclamation
#![forbid(unsafe_code)]

use super::*;
use crate::{
    catalog::{Catalog, MicroStoreBranchRouter},
    runtime::{
        projection_rpc::AgentProjectionRpc,
        rdb::{RdbExtensionDeps, build_rdb_extension},
        sqs::MicroStoreSqsRouter,
        workers::{
            ControlSyncBackend, ControlSyncInit, ControlSyncMailbox, reconcile_table_schemas,
            sync_dirty_domains,
        },
    },
    table_runtime::TableRuntimeConfig,
};
use contracts::{
    block::{Attachment, BlockAdmin, BlockImport, RelocationImport, SECTOR_BYTES, VolumeId},
    branch::{BranchId, BranchScope, CreateBranchReq},
    containers::{Create, Directory, Kind, UploadActivity},
    controller::ControlDomainRevisions,
    projection_rpc::ProjectionRpcReq,
    rdb::{RdbPort, RdbSessionContext},
    routing::{OwnerEpoch, ShardId},
    slab::SlabPort,
    sqs::{CreateQueueReq, DeleteQueueReq, ReceiveMessageReq, SendMessageReq, SqsPort},
    table::{
        AttributeType, EnsurePlatformTableSpec, EnsurePlatformTablesRequest, KeyAttribute,
        KeySchema, PartitionDirectoryPort, PlatformService, PlatformTableEnsurePort,
        ProvisionedThroughput, TableId, TableName, TableOwnership, TablePort, TableSchema,
        TableSchemaAuthority, UnreachableTableIdAuthority,
    },
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
        ProjectionMode, ProjectionRbacScope, ProjectionSource,
    },
};
use model::{DatasetId, Error, Result};
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter, ReadSnapshotPort};
use sqs::{SqsConfig, SqsEngine, SqsStoreRouter};
use std::{
    collections::BTreeMap,
    sync::{Arc, Barrier},
};
use tempfile::TempDir;
use transport::{ProjectionRpcHandler, TableSplitPort};

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

pub(crate) struct TestFixture {
    workers: crate::lifecycle::ApprovalWorkers,
    router: Arc<MicroStoreRouter>,
    slab: Arc<dyn SlabPort>,
    owner: Arc<pool::approval::Owner>,
    dir: Arc<TempDir>,
}

impl Drop for TestFixture {
    fn drop(&mut self) {
        let _ = self.workers.shutdown();
    }
}

impl TestFixture {
    pub(crate) fn open(shard_count: usize) -> Result<Self> {
        let dir = Arc::new(TempDir::new()?);
        drop(pool::Pool::create_image(
            dir.path().join("primary.img"),
            32 << 20,
            volume::Limits::default(),
        )?);
        Self::open_at(dir, shard_count)
    }

    fn open_at(dir: Arc<TempDir>, shard_count: usize) -> Result<Self> {
        let limits = volume::Limits::default();
        let primary_img = dir.path().join("primary.img");
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            std::slice::from_ref(&primary_img),
            limits.clone(),
        )?);
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            dir.path().join("slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        let disks: Vec<DiskSpec> = (0..shard_count)
            .map(|i| DiskSpec {
                disk_id: format!("disk-{i}"),
                control_path: dir.path().join(format!("disk-{i}")),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig {
                limits,
                ..MicroStoreConfig::default()
            },
            disks,
            16 << 20,
            Some(fabric),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        let shards_guard = router.shards();
        let mut specs: Vec<(&pool::approval::Owner, usize)> =
            Vec::with_capacity(shards_guard.len() + 1);
        specs.push((owner.as_ref(), 1));
        for s in shards_guard.iter() {
            specs.push((s.owner.as_ref(), 1));
        }
        let workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
        drop(shards_guard);
        Ok(Self {
            workers,
            router,
            slab,
            owner,
            dir,
        })
    }

    fn add_extra_disk(&self, name: &str) -> Result<Vec<u32>> {
        self.router.add_disk(DiskSpec {
            disk_id: name.into(),
            control_path: self.dir.path().join(name),
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })
    }

    fn open_catalog(&self) -> Result<Arc<Catalog>> {
        let cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
        Catalog::open(
            Arc::clone(&self.owner),
            Arc::clone(&self.router),
            &cfg,
            None,
            Arc::new(NoUploads),
        )
    }

    pub(crate) fn table_router(&self) -> Arc<MicroStoreTableRouter> {
        self.table_router_with_config(TableRuntimeConfig::default())
    }

    pub(crate) fn table_router_with_config(
        &self,
        config: TableRuntimeConfig,
    ) -> Arc<MicroStoreTableRouter> {
        Arc::new(MicroStoreTableRouter::new(
            Arc::clone(&self.router),
            config,
            Arc::clone(&self.slab),
            None,
        ))
    }

    fn block_router(&self) -> Arc<MicroStoreBlockRouter> {
        Arc::new(MicroStoreBlockRouter::new(
            Arc::clone(&self.router),
            MicroStoreBlockRouterConfig {
                pool_id: self.owner.raw_store().id(),
                cold: None,
                standalone_attachment_recovery: true,
            },
        ))
    }
}

fn rendezvous_winner(shard_ids: &[u32], key: &[u8]) -> u32 {
    let score = |sid: u32| -> (u64, u32) {
        let mut h = blake3::Hasher::new();
        h.update(b"gamja/microstore/key/v1");
        h.update(&sid.to_be_bytes());
        h.update(key);
        let d = h.finalize();
        let b = d.as_bytes();
        (
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            sid,
        )
    };
    *shard_ids.iter().max_by_key(|&&sid| score(sid)).unwrap()
}

fn test_table_schema(id: u64, name: &str) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.into(),
        ownership: TableOwnership::User,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput {
            read_capacity_units: 10,
            write_capacity_units: 10,
        },
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

#[test]
fn sqs_legacy_message_recovery_atomic_handles_and_delete_reclaim() -> Result<()> {
    let fx = TestFixture::open(1)?;
    let table_router = fx.table_router();
    let sqs_router = Arc::new(MicroStoreSqsRouter::new(Arc::clone(&fx.router)));
    let engine = SqsEngine::open_with_router(
        Arc::clone(&sqs_router) as Arc<dyn SqsStoreRouter>,
        Arc::clone(&fx.slab),
        Arc::clone(&table_router) as Arc<dyn TablePort>,
        Arc::clone(&table_router) as Arc<dyn PlatformTableEnsurePort>,
        SqsConfig::default(),
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut target = None;
        for i in 0..256 {
            let name = format!("orders-q-{i}");
            let created = engine
                .create_queue(&CreateQueueReq {
                    namespace: "root".into(),
                    queue_name: name.clone(),
                    ..Default::default()
                })
                .await
                .unwrap();
            let pk = sqs::catalog::SqsCatalog::queue_pk("root", &name);
            let key = engine.queue_storage_key(&pk).unwrap();
            let rk = pool::microstore::sqs_queue_route_key(key.as_bytes());
            if rendezvous_winner(&[0, 1], &rk) == 1 {
                target = Some((created, key));
                break;
            }
        }
        let (created, qpk) = target.expect("queue mapping to shard 1");
        engine
            .send_message(&SendMessageReq {
                queue_url: created.queue_url.clone(),
                message_body: "persisted-before-upgrade".into(),
                delay_seconds: None,
                message_attributes: BTreeMap::new(),
                message_system_attributes: BTreeMap::new(),
                message_group_id: None,
                message_deduplication_id: None,
            })
            .await
            .unwrap();

        // Simulate legacy state: unpin the queue route and drop the engine (no open runtime).
        let rk = pool::microstore::sqs_queue_route_key(qpk.as_bytes());
        fx.router.unpin_key(&rk).unwrap();
        drop(engine);

        // Expand with disk-1: backfill MUST recover the legacy queue pin on shard 0.
        fx.add_extra_disk("disk-1").unwrap();
        assert_eq!(fx.router.shard_for_key_healthy(&rk).unwrap().shard_id, 0);

        let engine2 = SqsEngine::open_with_router(
            Arc::clone(&sqs_router) as Arc<dyn SqsStoreRouter>,
            Arc::clone(&fx.slab),
            Arc::clone(&table_router) as Arc<dyn TablePort>,
            Arc::clone(&table_router) as Arc<dyn PlatformTableEnsurePort>,
            SqsConfig::default(),
        );
        let recv = engine2
            .receive_message(&ReceiveMessageReq {
                queue_url: created.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(30),
                wait_time_seconds: Some(0),
                ..ReceiveMessageReq::default()
            })
            .await
            .unwrap();
        assert_eq!(recv.messages.len(), 1);
        assert_eq!(recv.messages[0].body, "persisted-before-upgrade");

        // Concurrent open_queue_handles racing with add_disk returns matching store & durability.
        let barrier = Arc::new(Barrier::new(2));
        let r_clone = Arc::clone(&fx.router);
        let b_clone = Arc::clone(&barrier);
        let extra_path = fx.dir.path().join("disk-2");
        let adder = std::thread::spawn(move || {
            b_clone.wait();
            r_clone.add_disk(DiskSpec {
                disk_id: "disk-2".into(),
                control_path: extra_path,
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
        });
        barrier.wait();
        for i in 0..16 {
            let key = format!("root/race-q-{i}");
            let (store, _dur) = sqs_router.open_queue_handles(key.as_bytes()).unwrap();
            let rk_race = pool::microstore::sqs_queue_route_key(key.as_bytes());
            assert_eq!(
                fx.router
                    .shard_for_key_healthy(&rk_race)
                    .unwrap()
                    .store_id(),
                store.id()
            );
            fx.router.unpin_key(&rk_race).unwrap();
        }
        adder.join().unwrap().unwrap();

        // Finding 7: Delete/recreate churn must reclaim route pins (zero accumulation).
        engine2
            .delete_queue(&DeleteQueueReq {
                queue_url: created.queue_url,
            })
            .await
            .unwrap();
        let baseline = fx.router.pinned_route_count();
        for i in 0..12 {
            let c = engine2
                .create_queue(&CreateQueueReq {
                    namespace: "root".into(),
                    queue_name: format!("churn-q-{i}"),
                    attributes: BTreeMap::new(),
                    tags: BTreeMap::new(),
                })
                .await
                .unwrap();
            engine2
                .send_message(&SendMessageReq {
                    queue_url: c.queue_url.clone(),
                    message_body: "x".into(),
                    delay_seconds: None,
                    message_attributes: BTreeMap::new(),
                    message_system_attributes: BTreeMap::new(),
                    message_group_id: None,
                    message_deduplication_id: None,
                })
                .await
                .unwrap();
            engine2
                .delete_queue(&DeleteQueueReq {
                    queue_url: c.queue_url,
                })
                .await
                .unwrap();
        }
        assert_eq!(fx.router.pinned_route_count(), baseline);
    });
    Ok(())
}

#[test]
fn rdb_sql_write_add_disk_read_preserves_database_family_routes() -> Result<()> {
    let fx = TestFixture::open(1)?;
    let table_router = fx.table_router();
    let sqs_router: Arc<dyn SqsStoreRouter> =
        Arc::new(MicroStoreSqsRouter::new(Arc::clone(&fx.router)));
    let sqs_engine = SqsEngine::open_with_router(
        sqs_router,
        Arc::clone(&fx.slab),
        Arc::clone(&table_router) as Arc<dyn TablePort>,
        Arc::clone(&table_router) as Arc<dyn PlatformTableEnsurePort>,
        SqsConfig::default(),
    );
    let (_ext, rdb) = build_rdb_extension(RdbExtensionDeps {
        branch_writer: table_router.clone(),
        microstore_router: Arc::clone(&fx.router),
        slab: Arc::clone(&fx.slab),
        table: Arc::clone(&table_router) as Arc<dyn TablePort>,
        ensure: Arc::clone(&table_router) as Arc<dyn PlatformTableEnsurePort>,
        sqs: sqs_engine as Arc<dyn SqsPort>,
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let session = RdbSessionContext::default();
        rdb.execute_statement(
            &session,
            "CREATE TABLE items (id INT PRIMARY KEY, v TEXT)",
            &[],
        )
        .await
        .unwrap();
        rdb.execute_statement(
            &session,
            "INSERT INTO items VALUES (1, 'alpha'), (2, 'beta')",
            &[],
        )
        .await
        .unwrap();

        for i in 1..=3 {
            fx.add_extra_disk(&format!("disk-{i}")).unwrap();
        }

        let res = rdb
            .execute_statement(&session, "SELECT id, v FROM items ORDER BY id", &[])
            .await
            .unwrap();
        assert_eq!(res.rows.len(), 2);

        // Discover the actual allocated root_db_id from shard 0's persisted RDB row keys,
        // unpin it to simulate a pre-PR legacy RDB database, and expand until its unpinned
        // rendezvous winner changes — backfill MUST recover and re-pin it on shard 0.
        let snap = fx.router.primary_shard().snapshot().unwrap();
        let rdb_key = snap
            .scan_prefix(b"\x83rdb/r", None, 1)
            .unwrap()
            .entries
            .first()
            .expect("persisted RDB row on shard 0")
            .0
            .clone();
        let root_db_id_bytes: [u8; 4] = rdb_key[6..10].try_into().unwrap();
        fx.router.unpin_key(&root_db_id_bytes).unwrap();
        let mut next_idx = 4u32;
        loop {
            fx.add_extra_disk(&format!("disk-{next_idx}")).unwrap();
            let shard_ids: Vec<u32> = (0..=next_idx).collect();
            if rendezvous_winner(&shard_ids, &root_db_id_bytes) != 0 {
                break;
            }
            // Still hashed to 0; unpin again and add another disk so we prove backfill overrides a flip.
            fx.router.unpin_key(&root_db_id_bytes).unwrap();
            next_idx += 1;
            assert!(next_idx < 16, "expected rendezvous winner to change");
        }
        assert_eq!(
            fx.router
                .shard_for_key_healthy(&root_db_id_bytes)
                .unwrap()
                .shard_id,
            0
        );
        let res2 = rdb
            .execute_statement(&session, "SELECT id FROM items ORDER BY id", &[])
            .await
            .unwrap();
        assert_eq!(res2.rows.len(), 2);
    });
    Ok(())
}

#[test]
fn branch_scope_lookups_fail_closed_and_preserve_confirmed_miss_routes() -> Result<()> {
    let fx = TestFixture::open(4)?;
    let catalog = fx.open_catalog()?;
    let tables = fx.table_router();
    let branches = MicroStoreBranchRouter::new(
        Arc::clone(&fx.router),
        Arc::clone(&catalog),
        Arc::clone(&tables),
    );

    let table = test_table_schema(842, "branch_route_table");
    tables.create_table_with_id(&table)?;
    let table_scope = BranchScope::Table(table.name.clone());
    let table_shard = tables.shard_for_table(table.id)?;
    assert_eq!(
        branches.shard_for_scope(&table_scope)?.shard_id,
        table_shard.shard_id
    );

    for (kind, name) in [
        (Kind::Bucket, "branch-route-bucket"),
        (Kind::Share, "branch-route-share"),
    ] {
        let container = catalog.create(Create {
            kind,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let scope = if kind == Kind::Bucket {
            BranchScope::Bucket(name.into())
        } else {
            BranchScope::Namespace(name.into())
        };
        let branch = branches.create_branch(&CreateBranchReq {
            branch_id: BranchId::parse(name)?,
            parent_branch: None,
            scope,
            as_of: None,
            owner: None,
        })?;
        let owning_shard = fx
            .router
            .shard_for_dataset_healthy(DatasetId(container.dataset))?;
        assert_eq!(
            owning_shard
                .branch_store()
                .get_branch(&branch.branch_id)?
                .branch_id,
            branch.branch_id
        );
    }

    let missing_bucket = BranchScope::Bucket("missing-bucket".into());
    let missing_namespace = BranchScope::Namespace("missing-share".into());
    for (scope, key) in [
        (&missing_bucket, b"bucket:missing-bucket".as_slice()),
        (&missing_namespace, b"namespace:missing-share".as_slice()),
        (
            &BranchScope::Table("missing_table".into()),
            b"table:missing_table".as_slice(),
        ),
        (&BranchScope::Table("123".into()), &123_u64.to_be_bytes()),
    ] {
        assert_eq!(
            branches.shard_for_scope(scope)?.shard_id,
            fx.router.shard_for_key_healthy(key)?.shard_id
        );
    }

    // Saturate the separate catalog pool's read slots while branch shards stay available.
    let catalog_views = (0..volume::Limits::default().max_read_views)
        .map(|_| fx.owner.runtime().snapshot())
        .collect::<Result<Vec<_>>>()?;
    assert!(table_shard.fence("injected table lookup failure"));

    let failed_id = BranchId::parse("failed-scope-lookup")?;
    for (scope, expected) in [
        (missing_bucket, model::ErrorKind::ResourceExhausted),
        (missing_namespace, model::ErrorKind::ResourceExhausted),
        (table_scope, model::ErrorKind::Conflict),
    ] {
        let result = branches.create_branch(&CreateBranchReq {
            branch_id: failed_id.clone(),
            parent_branch: None,
            scope,
            as_of: None,
            owner: None,
        });
        assert_eq!(
            result
                .expect_err("lookup failure must abort branch creation")
                .kind(),
            expected
        );
        assert!(branches.get_branch(&failed_id)?.is_none());
    }
    drop(catalog_views);
    Ok(())
}

#[test]
fn first_write_pinning_covers_share_block_import_and_table_paths() -> Result<()> {
    let fx = TestFixture::open(1)?;
    let cat = fx.open_catalog()?;
    let table_router = fx.table_router();
    let block_router = fx.block_router();

    // 1. Filesystem share creation pins route BEFORE creating share data.
    let share = cat.create(Create {
        kind: Kind::Share,
        name: "share-pin-first".into(),
        read_only: false,
        uid: Some(0),
        gid: Some(0),
        mode: Some(0o755),
        creation_token: None,
    })?;
    let share_ds = DatasetId(share.dataset);

    // 2. Block relocation begin_import pins BEFORE persisting staging state.
    let import_vol = (1u128..10_000)
        .map(|i| VolumeId(i.to_be_bytes()))
        .find(|v| rendezvous_winner(&[0], &v.0) == 0 && rendezvous_winner(&[0, 1], &v.0) == 1)
        .expect("volume flipping on expansion");
    let stripe_admin = block_router.stripe_admin(ShardId(1));
    let import_req = RelocationImport {
        volume: import_vol,
        epoch: OwnerEpoch(2),
        source_pool: [0xbb; 16],
        bytes: (SECTOR_BYTES * 8) as u64,
        attachment: Attachment {
            generation: 1,
            writer: [0xaa; 16],
        },
    };
    let _ticket = stripe_admin.begin_import(import_req, false)?;

    // 3. Table sync_table_schema pins BEFORE writing schema.
    let sync_tid = (100u64..10_000)
        .find(|&id| {
            let k = id.to_be_bytes();
            rendezvous_winner(&[0], &k) == 0 && rendezvous_winner(&[0, 1], &k) == 1
        })
        .expect("table id flipping on expansion");
    table_router.sync_table_schema(&test_table_schema(sync_tid, "synced_tbl"))?;

    // 4. ensure_platform_tables pins BEFORE creating platform table.
    let ensured = table_router.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![EnsurePlatformTableSpec {
            name: "_gamja.sqs.pin_first".into(),
            service: PlatformService::Sqs,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            ttl: None,
        }],
    })?;
    let plat_tid = ensured.tables[0].table_id;

    fx.add_extra_disk("disk-1")?;
    assert_eq!(fx.router.shard_for_dataset_healthy(share_ds)?.shard_id, 0);
    assert_eq!(fx.router.shard_for_key_healthy(&import_vol.0)?.shard_id, 0);
    assert_eq!(
        fx.router
            .shard_for_key_healthy(&sync_tid.to_be_bytes())?
            .shard_id,
        0
    );
    assert_eq!(
        fx.router
            .shard_for_key_healthy(&plat_tid.0.to_be_bytes())?
            .shard_id,
        0
    );
    assert!(table_router.get_table_schema(TableId(sync_tid)).is_ok());
    assert!(table_router.get_table_schema(plat_tid).is_ok());
    Ok(())
}

pub(crate) struct CatalogAuthority(pub(crate) parking_lot::Mutex<Option<TableSchema>>);

impl CatalogAuthority {
    fn describe(&self, id: TableId) -> Result<TableSchema> {
        self.0
            .lock()
            .as_ref()
            .filter(|schema| schema.id == id)
            .cloned()
            .ok_or(Error::NotFound)
    }
}

impl TableSchemaAuthority for CatalogAuthority {
    fn resolve_user_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.0
            .lock()
            .as_ref()
            .filter(|schema| schema.name == name.as_str())
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn authorize_schema_install(&self, target: &TableSchema) -> Result<()> {
        self.describe(target.id)?.validate_schema_revision(target)
    }
}

#[test]
fn missing_initial_schema_recovers_only_while_catalog_incarnation_is_live() -> Result<()> {
    use contracts::table::{
        AttributeValue, PartitionId, PollCdcReq, PutItemReq, ReturnValues, StreamConsumerPort,
        StreamSpecification, StreamViewType, TableSchemaUpdate,
    };

    let fx = TestFixture::open(4)?;
    let tid = TableId(504);
    let mut initial = test_table_schema(tid.0, "missed_initial_schema");
    initial.incarnation = contracts::table::allocate_table_incarnation();
    let authority = Arc::new(CatalogAuthority(parking_lot::Mutex::new(Some(
        initial.clone(),
    ))));
    let router = fx
        .table_router()
        .as_ref()
        .clone()
        .with_table_id_authority(Arc::new(UnreachableTableIdAuthority))
        .with_schema_authority(authority.clone());
    let baseline_pins = fx.router.pinned_route_count();
    let mut pending = initial.clone();
    pending.apply_schema_update(
        0,
        &TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewImage),
            label_ms: 1,
        }),
    )?;

    // This primary missed the entire initial installation, including the pin.
    // The pending v1 publication must install the live incarnation atomically.
    assert!(matches!(router.get_table_schema(tid), Err(Error::NotFound)));
    let mut wrong_incarnation = pending.clone();
    wrong_incarnation.incarnation = contracts::table::allocate_table_incarnation();
    assert!(matches!(
        router.sync_table_schema(&wrong_incarnation),
        Err(Error::Conflict(_))
    ));
    assert_eq!(fx.router.pinned_route_count(), baseline_pins);
    router.sync_table_schema(&pending)?;
    assert_eq!(router.get_table_schema(tid)?, pending);
    assert_eq!(fx.router.pinned_route_count(), baseline_pins + 1);
    router.sync_table_schema(&pending)?;

    // Reopen the runtime over the durable shard and verify the recovered
    // descriptor drives actual stream emission, not just metadata lookup.
    drop(router);
    let router = fx
        .table_router()
        .as_ref()
        .clone()
        .with_table_id_authority(Arc::new(UnreachableTableIdAuthority))
        .with_schema_authority(authority.clone());
    assert_eq!(router.get_table_schema(tid)?, pending);
    router.put_item(&PutItemReq {
        table_id: tid,
        item: BTreeMap::from([("pk".into(), AttributeValue::S("after-recovery".into()))]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let cdc = router.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 10,
    })?;
    assert_eq!(cdc.records.len(), 1);
    assert_eq!(cdc.high_watermark, 1);

    // Once the catalog drops the incarnation, neither a delayed initial nor
    // a delayed positive revision may allocate any schema or routing state.
    *authority.0.lock() = None;
    router.drop_table_schema(tid)?;
    for schema in [&initial, &pending] {
        assert!(matches!(
            router.sync_table_schema(schema),
            Err(Error::NotFound)
        ));
    }
    assert!(router.list_tables()?.is_empty());
    assert_eq!(fx.router.pinned_route_count(), baseline_pins);
    let prefix = ::table::keys::table_prefix(tid)?;
    for shard in fx.router.healthy_shards() {
        assert!(
            shard
                .snapshot()?
                .scan_prefix(&prefix, None, 1)?
                .entries
                .is_empty()
        );
    }
    Ok(())
}

#[test]
fn table_schema_reconciliation_cleans_install_authorized_before_missed_drop() -> Result<()> {
    use std::{sync::mpsc, time::Duration};

    struct PausedCatalog {
        committed: CatalogAuthority,
        authorized: mpsc::Sender<()>,
        resume: parking_lot::Mutex<mpsc::Receiver<()>>,
    }

    impl TableSchemaAuthority for PausedCatalog {
        fn resolve_user_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
            self.committed.resolve_user_schema_by_name(name)
        }

        fn authorize_schema_install(&self, target: &TableSchema) -> Result<()> {
            self.committed.authorize_schema_install(target)?;
            self.authorized
                .send(())
                .expect("test waits for authorization");
            self.resume
                .lock()
                .recv_timeout(Duration::from_secs(10))
                .expect("test resumes installation");
            Ok(())
        }
    }

    let fx = TestFixture::open(4)?;
    let mut schema = test_table_schema(505, "delete_during_install");
    schema.incarnation = contracts::table::allocate_table_incarnation();
    let (authorized, authorization) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let catalog = Arc::new(PausedCatalog {
        committed: CatalogAuthority(parking_lot::Mutex::new(Some(schema.clone()))),
        authorized,
        resume: parking_lot::Mutex::new(paused),
    });
    let router = fx
        .table_router()
        .as_ref()
        .clone()
        .with_table_id_authority(Arc::new(UnreachableTableIdAuthority))
        .with_schema_authority(catalog.clone());

    std::thread::scope(|scope| -> Result<()> {
        let install = scope.spawn(|| router.sync_table_schema(&schema));
        authorization
            .recv_timeout(Duration::from_secs(10))
            .expect("installation waits after the catalog read");
        assert!(!fx.router.is_key_pinned(&schema.id.0.to_be_bytes()));

        // Commit deletion while the install is paused. The best-effort drop never reaches the agent.
        *catalog.committed.0.lock() = None;
        resume.send(()).expect("resume the authorized installation");
        install.join().expect("join the installation")?;
        Ok(())
    })?;

    assert_eq!(router.get_table_schema(schema.id)?, schema);
    assert!(fx.router.is_key_pinned(&schema.id.0.to_be_bytes()));
    assert!(reconcile_table_schemas(&router, |id| catalog
        .committed
        .describe(id)));
    assert_table_route_removed(&fx, &router, schema.id)?;
    assert!(reconcile_table_schemas(&router, |_| panic!(
        "the route was already removed"
    )));
    Ok(())
}

#[test]
fn table_schema_reconciliation_reclaims_pin_after_restart_between_delete_and_unpin() -> Result<()> {
    let fx = TestFixture::open(4)?;
    let schema = test_table_schema(506, "restart_during_drop");
    let router = fx.table_router();
    router.sync_table_schema(&schema)?;
    // The shard committed the drop, but the process stopped before the router unpinned it.
    router
        .engine_for_table(schema.id)?
        .delete_table(schema.id)?;
    assert!(fx.router.is_key_pinned(&schema.id.0.to_be_bytes()));
    let dir = Arc::clone(&fx.dir);
    drop(router);
    drop(fx);

    let fx = TestFixture::open_at(Arc::clone(&dir), 4)?;
    let router = fx.table_router();
    assert!(matches!(
        router.get_table_schema(schema.id),
        Err(Error::NotFound)
    ));
    assert!(fx.router.is_key_pinned(&schema.id.0.to_be_bytes()));
    let catalog = CatalogAuthority(parking_lot::Mutex::new(None));
    assert!(!reconcile_table_schemas(&router, |_| Err(
        Error::backend_message("controller unavailable")
    )));
    assert!(fx.router.is_key_pinned(&schema.id.0.to_be_bytes()));
    assert!(reconcile_table_schemas(&router, |id| catalog.describe(id)));
    assert_table_route_removed(&fx, &router, schema.id)?;
    assert!(reconcile_table_schemas(&router, |_| panic!(
        "the route was already removed"
    )));
    drop(router);
    drop(fx);

    let fx = TestFixture::open_at(dir, 4)?;
    assert_table_route_removed(&fx, &fx.table_router(), schema.id)
}

#[test]
fn table_schema_reconciliation_applies_delete_reported_by_first_heartbeat() -> Result<()> {
    struct Backend {
        router: MicroStoreTableRouter,
        catalog: Arc<CatalogAuthority>,
    }

    impl ControlSyncBackend for Backend {
        fn sync_topology(&mut self) -> bool {
            reconcile_table_schemas(&self.router, |id| self.catalog.describe(id))
        }

        fn sync_limits(&mut self) -> bool {
            true
        }

        fn sync_policy(&mut self) -> bool {
            true
        }

        fn sync_quota(&mut self) -> bool {
            true
        }

        fn sync_shield(&mut self) -> bool {
            true
        }
    }

    let fx = TestFixture::open(4)?;
    let mut schema = test_table_schema(507, "delete_before_first_heartbeat");
    schema.incarnation = contracts::table::allocate_table_incarnation();
    let catalog = Arc::new(CatalogAuthority(parking_lot::Mutex::new(Some(
        schema.clone(),
    ))));
    let router = fx
        .table_router()
        .as_ref()
        .clone()
        .with_table_id_authority(Arc::new(UnreachableTableIdAuthority))
        .with_schema_authority(catalog.clone());
    let mut backend = Backend { router, catalog };
    backend.router.sync_table_schema(&schema)?;
    let topology = backend.sync_topology();
    assert!(topology);
    assert_eq!(backend.router.get_table_schema(schema.id)?, schema);
    assert!(fx.router.is_key_pinned(&schema.id.0.to_be_bytes()));

    // The catalog commits DeleteTable after startup reconciliation. Its drop RPC
    // misses this agent, but the first heartbeat advertises the delete revision.
    *backend.catalog.0.lock() = None;
    let revs = ControlDomainRevisions {
        topology: 2,
        ..ControlDomainRevisions::default()
    };
    let (mailbox, mut applied) = ControlSyncMailbox::after_bootstrap(
        revs,
        ControlSyncInit {
            topology,
            ..ControlSyncInit::default()
        },
    );
    assert!(!sync_dirty_domains(
        &mut backend,
        &mailbox,
        &mut applied,
        &gateway_kit::ShutdownSignal::new(),
    ));
    assert_eq!(applied.topology, revs.topology);
    assert_table_route_removed(&fx, &backend.router, schema.id)
}

#[test]
fn table_schema_reconciliation_allows_same_name_replacement_on_another_shard() -> Result<()> {
    let fx = TestFixture::open(4)?;
    let name = "replacement_after_missed_drop";
    let old_shard = fx.router.healthy_shards()[0].shard_id;
    let old_id = (508u64..600)
        .find(|id| rendezvous_winner(&[0, 1, 2, 3], &id.to_be_bytes()) == old_shard)
        .expect("an old id on the first shard the local lookup would scan");
    let mut old = test_table_schema(old_id, name);
    old.incarnation = contracts::table::allocate_table_incarnation();
    let new_id = (old_id + 1..650)
        .find(|id| rendezvous_winner(&[0, 1, 2, 3], &id.to_be_bytes()) != old_shard)
        .expect("a replacement id on another shard");
    let mut replacement = test_table_schema(new_id, name);
    replacement.incarnation = contracts::table::allocate_table_incarnation();
    let catalog = Arc::new(CatalogAuthority(parking_lot::Mutex::new(Some(old.clone()))));
    let router = fx
        .table_router()
        .as_ref()
        .clone()
        .with_table_id_authority(Arc::new(UnreachableTableIdAuthority))
        .with_schema_authority(catalog.clone());

    router.sync_table_schema(&old)?;
    // A drop was missed, then the controller committed a new incarnation under the same name.
    *catalog.0.lock() = Some(replacement.clone());
    let name = TableName::parse(name)?;
    let lookup = || PartitionDirectoryPort::get_table_schema_by_name(&router, &name);
    assert!(matches!(lookup(), Err(Error::NotFound)));
    router.sync_table_schema(&replacement)?;
    assert_ne!(
        fx.router
            .shard_for_key_healthy(&new_id.to_be_bytes())?
            .shard_id,
        old_shard
    );
    assert_eq!(router.get_table_schema(old.id)?, old);
    assert_eq!(router.get_table_schema(replacement.id)?, replacement);
    assert_eq!(lookup()?, replacement);
    assert_eq!(old.schema_version, replacement.schema_version);
    router.sync_table_schema(&old)?;
    assert_eq!(lookup()?, replacement);

    // A cold name cache must also resolve the replacement while both shards still
    // hold descriptors and the old shard comes first in the local scan order.
    router.name_index.remove(name.as_str());
    assert_eq!(lookup()?, replacement);
    assert_eq!(router.get_table_schema(old.id)?, old);

    assert!(reconcile_table_schemas(&router, |id| catalog.describe(id)));
    assert_table_route_removed(&fx, &router, old.id)?;
    assert_eq!(lookup()?, replacement);
    assert!(fx.router.is_key_pinned(&new_id.to_be_bytes()));
    Ok(())
}

fn assert_table_route_removed(
    fx: &TestFixture,
    router: &MicroStoreTableRouter,
    id: TableId,
) -> Result<()> {
    assert!(matches!(router.get_table_schema(id), Err(Error::NotFound)));
    assert!(!fx.router.is_key_pinned(&id.0.to_be_bytes()));
    let prefix = ::table::keys::table_prefix(id)?;
    for shard in fx.router.healthy_shards() {
        assert!(
            shard
                .snapshot()?
                .scan_prefix(&prefix, None, 1)?
                .entries
                .is_empty()
        );
    }
    Ok(())
}

#[test]
fn delayed_schema_update_after_drop_leaves_no_schema_keys_or_route_pin() -> Result<()> {
    use contracts::table::{
        AttributeValue, PutItemReq, ReturnValues, StreamSpecification, StreamViewType,
        TableSchemaUpdate,
    };

    let fx = TestFixture::open(4)?;
    let router = fx.table_router();
    let tid = TableId(503);
    let schema = test_table_schema(tid.0, "delayed_publication");
    let baseline_pins = fx.router.pinned_route_count();
    router.sync_table_schema(&schema)?;
    let mut pending = router.get_table_schema(tid)?;
    pending.apply_schema_update(
        0,
        &TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewImage),
            label_ms: 1,
        }),
    )?;
    router.put_item(&PutItemReq {
        table_id: tid,
        item: BTreeMap::from([("pk".into(), AttributeValue::S("before-drop".into()))]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    router.drop_table_schema(tid)?;

    // The stale publication was already in flight when the lifecycle drop
    // committed. Updating it must neither recreate a schema nor pin a shard.
    assert!(matches!(
        router.sync_table_schema(&pending),
        Err(Error::NotFound)
    ));
    assert!(matches!(router.get_table_schema(tid), Err(Error::NotFound)));
    assert!(router.list_tables()?.is_empty());
    assert_eq!(fx.router.pinned_route_count(), baseline_pins);
    let prefix = ::table::keys::table_prefix(tid)?;
    for shard in fx.router.healthy_shards() {
        assert!(
            shard
                .snapshot()?
                .scan_prefix(&prefix, None, 1)?
                .entries
                .is_empty()
        );
    }

    // Reusing the ID in a fixture cannot make an old incarnation update valid.
    let mut replacement = schema;
    replacement.incarnation = contracts::table::allocate_table_incarnation();
    router.sync_table_schema(&replacement)?;
    assert!(matches!(
        router.sync_table_schema(&pending),
        Err(Error::Conflict(_))
    ));
    assert_eq!(router.get_table_schema(tid)?, replacement);
    router.drop_table_schema(tid)?;
    assert_eq!(fx.router.pinned_route_count(), baseline_pins);
    for shard in fx.router.healthy_shards() {
        assert!(
            shard
                .snapshot()?
                .scan_prefix(&prefix, None, 1)?
                .entries
                .is_empty()
        );
    }
    Ok(())
}

#[test]
fn retryable_unpin_for_retire_table_drop_and_projection_races() -> Result<()> {
    let fx = TestFixture::open(2)?;
    let cat = fx.open_catalog()?;
    let table_router = fx.table_router();
    let proj_rpc = Arc::new(AgentProjectionRpc::new(
        Arc::clone(&fx.router),
        Arc::clone(&cat),
    ));

    // 1. Table delete_table & drop_table_schema retry on NotFound still reclaims stale pin.
    let t1 = TableId(501);
    let t2 = TableId(502);
    table_router.create_table_with_id(&test_table_schema(t1.0, "retry_del"))?;
    table_router.sync_table_schema(&test_table_schema(t2.0, "retry_drop"))?;
    let before = fx.router.pinned_route_count();
    let s1 = fx.router.shard_for_key_healthy(&t1.0.to_be_bytes())?;
    let s2 = fx.router.shard_for_key_healthy(&t2.0.to_be_bytes())?;
    table_router.resolve_shard_engine(&s1)?.delete_table(t1)?;
    table_router
        .resolve_shard_engine(&s2)?
        .drop_table_schema(t2)?;
    assert_eq!(fx.router.pinned_route_count(), before);
    assert!(matches!(
        table_router.delete_table(t1),
        Err(Error::NotFound)
    ));
    table_router.drop_table_schema(t2)?;
    assert_eq!(fx.router.pinned_route_count(), before - 2);

    // 2. Projection retry on NotFound reclaims stale pin + concurrent Create/Delete serialization.
    let bkt = cat.create(Create {
        kind: Kind::Bucket,
        name: "proj-bkt".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let pid = ProjectionId::parse("proj-retry-1")?;
    let make_rbac = || ProjectionRbacScope {
        owner_principal: "root".into(),
        allowed_principals: Vec::new(),
        allow_read_roles: Vec::new(),
        allow_write_roles: Vec::new(),
        read_only_for_non_owners: true,
    };
    let make_create = || {
        ProjectionRpcReq::Create(Box::new(CreateProjectionReq::new(MountProjectionSpec {
            projection_id: pid.clone(),
            export_path: "/exports/proj-retry-1".into(),
            source: ProjectionSource::S3Bucket {
                bucket: bkt.name.clone(),
                prefix: String::new(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: make_rbac(),
            entries: Vec::new(),
        })))
    };
    proj_rpc.handle(make_create())?;
    let p_before = fx.router.pinned_route_count();
    let p_shard = proj_rpc.shard_for_projection(&pid)?;
    p_shard
        .projection_store()
        .delete_projection(&DeleteProjectionReq {
            projection_id: pid.clone(),
        })?;
    assert_eq!(fx.router.pinned_route_count(), p_before);
    assert!(matches!(
        proj_rpc.handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
            projection_id: pid.clone(),
        })),
        Err(Error::NotFound)
    ));
    assert_eq!(fx.router.pinned_route_count(), p_before - 1);

    // Interleaved Create/Delete threads: surviving projection MUST retain its route pin.
    proj_rpc.handle(make_create())?;
    let barrier = Arc::new(Barrier::new(2));
    let rpc_a = Arc::clone(&proj_rpc);
    let rpc_b = Arc::clone(&proj_rpc);
    let pid_a = pid.clone();
    let b_a = Arc::clone(&barrier);
    let t_del = std::thread::spawn(move || {
        b_a.wait();
        let _ = rpc_a.handle(ProjectionRpcReq::Delete(DeleteProjectionReq {
            projection_id: pid_a,
        }));
    });
    let b_b = Arc::clone(&barrier);
    let bkt_name = bkt.name.clone();
    let pid_b = pid.clone();
    let t_cre = std::thread::spawn(move || {
        b_b.wait();
        let _ = rpc_b.handle(ProjectionRpcReq::Create(Box::new(
            CreateProjectionReq::new(MountProjectionSpec {
                projection_id: pid_b,
                export_path: "/exports/proj-retry-1".into(),
                source: ProjectionSource::S3Bucket {
                    bucket: bkt_name,
                    prefix: String::new(),
                },
                mode: ProjectionMode::ReadOnly,
                rbac: ProjectionRbacScope {
                    owner_principal: "root".into(),
                    allowed_principals: Vec::new(),
                    allow_read_roles: Vec::new(),
                    allow_write_roles: Vec::new(),
                    read_only_for_non_owners: true,
                },
                entries: Vec::new(),
            }),
        )));
    });
    t_del.join().unwrap();
    t_cre.join().unwrap();
    if let Ok(contracts::projection_rpc::ProjectionRpcResp::Get(Some(_))) =
        proj_rpc.handle(ProjectionRpcReq::Get(pid.clone()))
    {
        assert!(fx.router.pinned_route_count() >= p_before);
    }

    // 3. Catalog retirement keeps retire/* record intact if unpin_dataset fails during Finalize.
    let mut target_bkt = None;
    for i in 0..64 {
        let c = cat.create(Create {
            kind: Kind::Bucket,
            name: format!("retire-bkt-{i}"),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        if fx
            .router
            .shard_for_dataset_healthy(DatasetId(c.dataset))?
            .shard_id
            == 1
        {
            target_bkt = Some(c);
            break;
        }
    }
    let target_bkt = target_bkt.expect("bucket on shard 1");
    cat.delete(Kind::Bucket, &target_bkt.name, target_bkt.revision)?;
    // Advance DrainPayload -> PurgeMetadata -> Finalize.
    for _ in 0..2 {
        let _ = cat.retire_step_once()?;
    }
    let _ = fx.router.fence_disk("disk-1", "simulated unpin failure");
    // Finalize must fail AND keep the retire/* entry so a subsequent retry still sees it.
    assert!(cat.retire_step_once().is_err());
    assert!(
        cat.retire_step_once().is_err(),
        "retire record must remain persisted when unpin_dataset fails"
    );
    Ok(())
}

#[test]
fn block_volume_delete_recreate_churn_reclaims_route_pins() -> Result<()> {
    let fx = TestFixture::open(2)?;
    let block_router = fx.block_router();
    let admin = block_router.stripe_admin(ShardId(1));
    let baseline = fx.router.pinned_route_count();
    for i in 1u128..=16 {
        let vol = VolumeId(i.to_be_bytes());
        admin.create(vol, OwnerEpoch(1), 4096)?;
        assert_eq!(fx.router.pinned_route_count(), baseline + 1);
        admin.delete(vol, OwnerEpoch(1))?;
        assert_eq!(fx.router.pinned_route_count(), baseline);
    }
    Ok(())
}
