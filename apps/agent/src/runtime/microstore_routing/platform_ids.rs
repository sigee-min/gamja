//! Platform-table ensure on the multi-disk router: every id comes from the router's
//! [`TableIdAuthorityPort`] (#889). Cluster mode asks the controller catalog; direct mode uses the
//! embedded [`EmbeddedTableIdCatalog`] over this router's durable per-shard watermarks. The agent
//! never mints an id on its own, and binds every platform table it already holds on any shard
//! before the first new id is allocated.

use super::table::MicroStoreTableRouter;
use contracts::table::{
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable, LocalTableIds,
    PlatformTableEnsurePort, TableSchema, is_table_id_conflict,
};
use model::{Error, Result, io::Class, log::Field};
use pool::MicroStoreShard;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use table::engine::TableEngine;

static TABLE_ID_CONFLICTS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Fail-closed `TableIdConflict` rejections this agent received from its id authority.
pub fn table_id_conflicts_total() -> u64 {
    TABLE_ID_CONFLICTS_TOTAL.load(Ordering::Relaxed)
}

fn note_conflict(err: Error, tables: &str) -> Error {
    if is_table_id_conflict(&err) {
        TABLE_ID_CONFLICTS_TOTAL.fetch_add(1, Ordering::Relaxed);
        model::log::warn(
            "agent.table_ids",
            "platform_table_id_conflict",
            &[
                Field::str("tables", tables),
                Field::str("conflict", err.message().unwrap_or_default()),
            ],
        );
    }
    err
}

impl MicroStoreTableRouter {
    /// Every mounted shard, failing closed when any is fenced or unhealthy: a skipped shard could
    /// hide ids or platform tables it holds, letting a new id collide or a table be duplicated.
    fn every_shard_healthy(&self) -> Result<Vec<Arc<MicroStoreShard>>> {
        let shards = self.router.shards().to_vec();
        for shard in &shards {
            if shard.is_fenced() || shard.runtime().require_healthy().is_err() {
                return Err(Error::backend_message(
                    "table id authority needs every microstore shard healthy",
                ));
            }
        }
        Ok(shards)
    }

    /// Every platform-managed table held on any shard, keyed by name; a name held twice is
    /// corruption (a duplicate created while a shard was hidden) and fails closed.
    fn local_platform_tables(&self) -> Result<BTreeMap<String, TableSchema>> {
        let mut tables = BTreeMap::new();
        for shard in self.every_shard_healthy()? {
            let eng = self.resolve_shard_engine(&shard)?;
            for schema in eng.engine().list_all_tables_including_hidden()? {
                if !schema.is_platform_managed() {
                    continue;
                }
                if let Some(dup) = tables.insert(schema.name.clone(), schema) {
                    return Err(Error::Corruption(
                        format!("platform table '{}' is held by two shards", dup.name).into(),
                    ));
                }
            }
        }
        Ok(tables)
    }

    /// Binds every local platform table in the authority before any new id is allocated, so an
    /// id held on disk can never be handed to another table. Requested tables are bound under
    /// their verified post-migration target schema; a spec that neither matches nor has a
    /// registered migration fails closed here, before any local data is mutated.
    fn adopt_local_platform_tables(
        &self,
        local: &BTreeMap<String, TableSchema>,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<()> {
        if local.is_empty() {
            return Ok(());
        }
        let mut targets = Vec::with_capacity(local.len());
        for schema in local.values() {
            let spec = req.tables.iter().find(|spec| spec.name == schema.name);
            targets.push(TableEngine::platform_adoption_schema(schema, spec)?);
        }
        self.table_ids
            .adopt_platform_tables(&targets)
            .map_err(|err| {
                let names: Vec<&str> = targets.iter().map(|t| t.name.as_str()).collect();
                note_conflict(err, &names.join(","))
            })
    }
}

impl LocalTableIds for MicroStoreTableRouter {
    /// Fails closed unless every shard is healthy: a skipped shard could hide its held ids.
    fn table_id_floor(&self) -> Result<(u64, u64)> {
        let (mut watermark, mut max_assigned) = (0, 0);
        for shard in self.every_shard_healthy()? {
            let eng = self.resolve_shard_engine(&shard)?;
            watermark = watermark.max(eng.table_id_watermark()?);
            let held = eng
                .engine()
                .list_all_tables_including_hidden()?
                .iter()
                .map(|s| s.id.get())
                .max();
            max_assigned = max_assigned.max(held.unwrap_or(0));
        }
        Ok((watermark, max_assigned))
    }
}

impl PlatformTableEnsurePort for MicroStoreTableRouter {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        let _ddl = self.ddl_lock.lock();
        model::io::with_class(Class::Control, || {
            let local = self.local_platform_tables()?;
            self.adopt_local_platform_tables(&local, req)?;

            let mut ensured = Vec::with_capacity(req.tables.len());
            for spec in &req.tables {
                if let Some(found) = local.get(&spec.name) {
                    // Adoption already bound the post-migration target, so the in-place
                    // migration (and any retry of an interrupted one) keeps the bound id.
                    self.fence_table(found.id, None)?;
                    let eng = self.engine_for_table(found.id)?;
                    let migrated = eng.ensure_platform_table_migrated(found, spec)?;
                    self.name_index.insert(migrated.name.clone(), migrated.id);
                    ensured.push(EnsuredPlatformTable {
                        table_id: migrated.id,
                        name: migrated.name,
                        service: spec.service,
                        created: false,
                    });
                    continue;
                }
                // The authority durably binds the id before returning it, so a crash before the
                // local create re-ensures the same id on restart (never reused, never orphaned).
                let table_id = self
                    .table_ids
                    .provision_platform_table(spec, self)
                    .map_err(|err| note_conflict(err, &spec.name))?;
                let schema = spec.to_table_schema(table_id, model::time::now_ms())?;
                if self.config.enrolled {
                    self.confirm_owner(&schema, None, false)?;
                }
                let shard = self.router.pin_key_healthy(&table_id.0.to_be_bytes())?;
                self.resolve_shard_engine(&shard)?.create_table(&schema)?;
                self.name_index.insert(schema.name.clone(), schema.id);
                ensured.push(EnsuredPlatformTable {
                    table_id: schema.id,
                    name: schema.name,
                    service: spec.service,
                    created: true,
                });
            }
            Ok(EnsurePlatformTablesReply { tables: ensured })
        })
    }
}
