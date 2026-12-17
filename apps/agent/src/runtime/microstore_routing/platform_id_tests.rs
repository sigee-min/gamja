//! #889 part 3: the router takes every `TableId` from its `TableIdAuthorityPort`, in direct mode
//! (embedded catalog) and cluster mode (controller catalog, stubbed here with the same
//! `TableIdCatalog` decision rules), across a real 4-shard process restart.

use super::*;
use crate::table_runtime::TableRuntimeConfig;
use contracts::{
    slab::SlabPort,
    table::{
        AttributeType, EnsurePlatformTableSpec, EnsurePlatformTablesRequest, KeyAttribute,
        KeySchema, LocalTableIds, PlatformService, PlatformTableEnsurePort, PlatformTableIdRecord,
        TableDdlPort, TableId, TableIdAuthorityPort, TableIdCatalog, TableSchema, TableSpec,
        USER_TABLE_ID_BASE, is_table_id_conflict,
    },
};
use model::{Error, Result};
use parking_lot::Mutex;
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use tempfile::TempDir;

const SHARDS: usize = 4;

/// One agent "process": a 4-shard microstore over `dir`, reopened from disk on every `open`.
pub(super) struct Node {
    workers: crate::lifecycle::ApprovalWorkers,
    router: Arc<MicroStoreRouter>,
    slab: Arc<dyn SlabPort>,
    pub(super) fabric: Arc<replication::slab::SlabFabric>,
}

impl Node {
    pub(super) fn open(dir: &Path) -> Result<Self> {
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            dir.join("slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        let disks = (0..SHARDS)
            .map(|idx| DiskSpec {
                disk_id: format!("disk-{idx}"),
                control_path: dir.join(format!("disk-{idx}")),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            disks,
            16 << 20,
            Some(fabric.clone()),
        )?);
        let guard = router.shards();
        let specs: Vec<_> = guard.iter().map(|s| (s.owner.as_ref(), 1usize)).collect();
        let workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
        drop(guard);
        Ok(Self {
            workers,
            router,
            slab,
            fabric,
        })
    }

    pub(super) fn tables(&self, ids: Arc<dyn TableIdAuthorityPort>) -> MicroStoreTableRouter {
        MicroStoreTableRouter::new(
            Arc::clone(&self.router),
            TableRuntimeConfig::default(),
            Arc::clone(&self.slab),
            None,
        )
        .with_table_id_authority(ids)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.workers.shutdown();
    }
}

/// Controller catalog stand-in: name-keyed bindings, a watermark and the shared
/// `TableIdCatalog::reserve` rules. `fail_after_bind` simulates a crash after the reservation
/// committed but before the agent installed the table.
#[derive(Default)]
pub(super) struct StubController {
    pub(super) bindings: Mutex<BTreeMap<String, PlatformTableIdRecord>>,
    watermark: Mutex<u64>,
    fail_after_bind: Mutex<bool>,
}

impl StubController {
    pub(super) fn holder(&self, id: TableId) -> Option<String> {
        let bindings = self.bindings.lock();
        bindings
            .values()
            .find(|r| r.table_id() == id)
            .map(|r| r.name().to_owned())
    }

    fn bind(&self, record: PlatformTableIdRecord) {
        let mut wm = self.watermark.lock();
        *wm = TableIdCatalog::advance_watermark(*wm, record.table_id());
        self.bindings
            .lock()
            .insert(record.name().to_owned(), record);
    }
}

impl TableIdAuthorityPort for StubController {
    fn platform_table_id(
        &self,
        spec: &EnsurePlatformTableSpec,
        _local: &dyn LocalTableIds,
    ) -> Result<TableId> {
        if let Some(existing) = self.bindings.lock().get(&spec.name) {
            return Ok(existing.table_id());
        }
        let max = self
            .bindings
            .lock()
            .values()
            .map(|r| r.table_id().get())
            .max();
        let id = TableIdCatalog::next_id(*self.watermark.lock(), max.unwrap_or(0))?;
        self.bind(PlatformTableIdRecord::from_spec(spec, id)?);
        if std::mem::take(&mut *self.fail_after_bind.lock()) {
            return Err(Error::OutcomeUnknown(
                "agent crashed after reservation".into(),
            ));
        }
        Ok(id)
    }

    fn adopt_platform_tables(&self, tables: &[TableSchema]) -> Result<()> {
        let mut binds = Vec::new();
        for schema in tables {
            let record = PlatformTableIdRecord::from_schema(schema)?;
            let existing = self.bindings.lock().get(record.name()).cloned();
            let holder = existing
                .is_none()
                .then(|| self.holder(record.table_id()))
                .flatten();
            TableIdCatalog::reserve(existing.as_ref(), holder.as_deref(), &record)?;
            binds.push(record);
        }
        binds.into_iter().for_each(|r| self.bind(r));
        Ok(())
    }

    fn user_table_id(&self, _local: &dyn LocalTableIds) -> Result<TableId> {
        Err(Error::InvalidArgument(
            "user DDL goes to the controller".into(),
        ))
    }
}

pub(super) fn spec(name: &str, service: PlatformService) -> EnsurePlatformTableSpec {
    EnsurePlatformTableSpec {
        name: name.into(),
        service,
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
    }
}

pub(super) fn ensure(
    tables: &MicroStoreTableRouter,
    names: &[&str],
) -> Result<Vec<(TableId, bool)>> {
    let req = EnsurePlatformTablesRequest {
        tables: names
            .iter()
            .map(|n| spec(n, PlatformService::Sqs))
            .collect(),
    };
    Ok(tables
        .ensure_platform_tables(&req)?
        .tables
        .into_iter()
        .map(|t| (t.table_id, t.created))
        .collect())
}

fn user_spec(name: &str) -> TableSpec {
    let mut spec: TableSpec = spec("_gamja.sqs.x", PlatformService::Sqs)
        .to_table_schema(TableId(1), 1)
        .expect("schema")
        .into();
    spec.name = name.into();
    spec.ownership = contracts::table::TableOwnership::User;
    spec
}

/// Direct mode (Helm `connection.mode=direct`): platform and user ids come from the embedded
/// catalog, stay stable across a process restart, are pairwise disjoint, and a dropped id is
/// never minted again because the shard watermark outlives the table.
#[test]
fn direct_mode_ids_are_stable_disjoint_and_never_reused_across_restart() -> Result<()> {
    let dir = TempDir::new()?;
    let (platform, user_ids) = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(contracts::table::EmbeddedTableIdCatalog));
        let platform = ensure(&tables, &["_gamja.sqs.attrs", "_gamja.sqs.messages"])?;
        assert!(platform.iter().all(|(_, created)| *created));
        let a = TableDdlPort::create_table(&tables, &user_spec("orders"))?.id;
        let b = TableDdlPort::create_table(&tables, &user_spec("carts"))?.id;
        assert!(a.get() >= USER_TABLE_ID_BASE && b > a);
        tables.delete_table(b)?;
        (platform, [a, b])
    };

    let node = Node::open(dir.path())?;
    let tables = node.tables(Arc::new(contracts::table::EmbeddedTableIdCatalog));
    let again = ensure(&tables, &["_gamja.sqs.attrs", "_gamja.sqs.messages"])?;
    let ids = |v: &[(TableId, bool)]| v.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    assert_eq!(ids(&again), ids(&platform));
    assert!(again.iter().all(|(_, created)| !*created));

    let late = ensure(&tables, &["_gamja.sqs.dead_letters"])?[0].0;
    let c = TableDdlPort::create_table(&tables, &user_spec("carts"))?.id;
    assert!(
        late > user_ids[1],
        "dropped id {} reused as {late}",
        user_ids[1]
    );
    assert!(c > late);
    let mut all: Vec<TableId> = ids(&platform);
    all.extend([user_ids[0], late, c]);
    let mut dedup = all.clone();
    dedup.sort_unstable();
    dedup.dedup();
    assert_eq!(dedup.len(), all.len(), "{all:?}");
    Ok(())
}

/// Cluster mode cut-over: tables created before the upgrade are adopted at their existing ids,
/// later ids come only from the controller, a crash between the controller reservation and the
/// local create re-ensures the same id after restart, and a conflicting binding fails closed
/// with `TableIdConflict` (metric bumped) without touching local data.
#[test]
fn cluster_mode_adopts_existing_ids_survives_restart_and_fails_closed_on_conflict() -> Result<()> {
    let dir = TempDir::new()?;
    let legacy = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(contracts::table::EmbeddedTableIdCatalog));
        ensure(&tables, &["_gamja.sqs.attrs"])?[0].0
    };

    let ctrl = Arc::new(StubController::default());
    {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::clone(&ctrl) as Arc<dyn TableIdAuthorityPort>);
        assert_eq!(
            ensure(&tables, &["_gamja.sqs.attrs"])?,
            vec![(legacy, false)]
        );
        assert_eq!(ctrl.holder(legacy).as_deref(), Some("_gamja.sqs.attrs"));
        assert!(TableDdlPort::create_table(&tables, &user_spec("orders")).is_err());

        *ctrl.fail_after_bind.lock() = true;
        assert!(ensure(&tables, &["_gamja.sqs.messages"]).is_err());
    }
    let reserved = ctrl.bindings.lock()["_gamja.sqs.messages"].table_id();
    assert!(reserved > legacy);

    let node = Node::open(dir.path())?;
    let tables = node.tables(Arc::clone(&ctrl) as Arc<dyn TableIdAuthorityPort>);
    assert_eq!(
        ensure(&tables, &["_gamja.sqs.messages"])?,
        vec![(reserved, true)]
    );
    assert_eq!(tables.list_tables()?.len(), 2);

    // Another agent bound `_gamja.sqs.queues` to a different id: adoption must fail closed.
    let rebound = PlatformTableIdRecord::from_spec(
        &spec("_gamja.sqs.attrs", PlatformService::Sqs),
        TableId(reserved.get() + 100),
    )?;
    ctrl.bindings
        .lock()
        .insert(rebound.name().to_owned(), rebound);
    let before = super::table_id_conflicts_total();
    let err = ensure(&tables, &["_gamja.sqs.attrs"]).unwrap_err();
    assert!(is_table_id_conflict(&err), "{err:?}");
    assert!(super::table_id_conflicts_total() > before);
    assert_eq!(tables.get_table_schema(legacy)?.name, "_gamja.sqs.attrs");
    Ok(())
}

fn stub(ctrl: &Arc<StubController>) -> Arc<dyn TableIdAuthorityPort> {
    Arc::clone(ctrl) as Arc<dyn TableIdAuthorityPort>
}

/// Pre-upgrade local table A (and C) must be bound before an ensure that names only missing
/// table B allocates, so B can never take A's id.
#[test]
fn ensure_of_missing_table_adopts_every_local_platform_table_first() -> Result<()> {
    let dir = TempDir::new()?;
    let held = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(contracts::table::EmbeddedTableIdCatalog));
        ensure(&tables, &["_gamja.sqs.attrs", "_gamja.sqs.inbox"])?
    };
    let ctrl = Arc::new(StubController::default());
    let node = Node::open(dir.path())?;
    let tables = node.tables(stub(&ctrl));
    let (b, created) = ensure(&tables, &["_gamja.sqs.outbox"])?[0];
    assert!(created);
    assert_eq!(ctrl.holder(held[0].0).as_deref(), Some("_gamja.sqs.attrs"));
    assert_eq!(ctrl.holder(held[1].0).as_deref(), Some("_gamja.sqs.inbox"));
    assert!(held.iter().all(|(id, _)| b > *id), "{b} vs {held:?}");
    assert_eq!(tables.list_tables()?.len(), 3);
    Ok(())
}

/// A fenced shard could hide a platform table or its id: ensure fails closed without allocating
/// (no binding, no local create), and recovers with the held id once every shard is back.
#[test]
fn ensure_fails_closed_while_any_shard_is_unhealthy() -> Result<()> {
    let dir = TempDir::new()?;
    let a = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(contracts::table::EmbeddedTableIdCatalog));
        ensure(&tables, &["_gamja.sqs.attrs"])?[0].0
    };
    let ctrl = Arc::new(StubController::default());
    {
        let node = Node::open(dir.path())?;
        let tables = node.tables(stub(&ctrl));
        assert!(tables.shard_for_table(a)?.fence("test: hidden shard"));
        assert!(ensure(&tables, &["_gamja.sqs.attrs"]).is_err());
        assert!(ensure(&tables, &["_gamja.sqs.inbox"]).is_err());
        assert!(
            ctrl.bindings.lock().is_empty(),
            "allocated while a shard was hidden"
        );
    }
    let node = Node::open(dir.path())?;
    let tables = node.tables(stub(&ctrl));
    assert_eq!(ensure(&tables, &["_gamja.sqs.attrs"])?, vec![(a, false)]);
    let (b, _) = ensure(&tables, &["_gamja.sqs.inbox"])?[0];
    assert!(b > a);
    assert_eq!(tables.list_tables()?.len(), 2);
    Ok(())
}

#[test]
fn drift_rejected_before_adoption_leaves_local_binding_intact() -> Result<()> {
    use contracts::table::platform_specs::{SQS_QUEUES_TABLE, sqs_queues_spec};
    let dir = TempDir::new()?;
    let ctrl = Arc::new(StubController::default());
    let schema = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(contracts::table::EmbeddedTableIdCatalog));
        let id = ensure(&tables, &[SQS_QUEUES_TABLE])?[0].0;
        tables.get_table_schema(id)?
    };
    let node = Node::open(dir.path())?;
    let tables = node.tables(stub(&ctrl));
    let req = EnsurePlatformTablesRequest {
        tables: vec![sqs_queues_spec()],
    };
    assert!(matches!(
        tables.ensure_platform_tables(&req),
        Err(Error::Conflict(_))
    ));
    assert!(ctrl.bindings.lock().is_empty());
    assert_eq!(tables.get_table_schema(schema.id)?, schema);
    ensure(&tables, &["_gamja.sqs.inbox"])?;
    assert_eq!(
        ctrl.bindings.lock()[SQS_QUEUES_TABLE].key_schema(),
        &schema.key_schema
    );
    assert_eq!(
        ensure(&tables, &[SQS_QUEUES_TABLE])?,
        vec![(schema.id, false)]
    );
    Ok(())
}
