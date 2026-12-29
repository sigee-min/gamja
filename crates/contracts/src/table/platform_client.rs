//! Shared `PlatformTableClient` wrapper unifying `TablePort`, `PlatformTableEnsurePort`,
//! `PartitionDirectoryPort`, and cached `TableId` resolution across all services.

use super::{
    EnsurePlatformTableSpec, EnsurePlatformTablesRequest, PartitionDirectoryPort,
    PlatformTableEnsurePort, TableId, TableName, TablePort,
};
use model::{Error, Result};
use parking_lot::RwLock;
use std::{collections::BTreeMap, sync::Arc};

/// Cohesive handle over `TablePort` + `PlatformTableEnsurePort` + optional `PartitionDirectoryPort`
/// with cached `_gamja.<service>.<table>` `TableId` resolution.
#[derive(Clone)]
pub struct PlatformTableClient {
    tables: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
    directory: Option<Arc<dyn PartitionDirectoryPort>>,
    ids: Arc<RwLock<BTreeMap<String, TableId>>>,
}

impl PlatformTableClient {
    /// Construct from explicit `TablePort` and `PlatformTableEnsurePort` trait objects.
    pub fn new(tables: Arc<dyn TablePort>, ensure: Arc<dyn PlatformTableEnsurePort>) -> Self {
        Self {
            tables,
            ensure,
            directory: None,
            ids: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    /// Construct from a unified backend (such as `PooledTableClient`, `TableEngine`, or `MemTable`).
    pub fn from_unified<T>(backend: Arc<T>) -> Self
    where
        T: TablePort + PlatformTableEnsurePort + PartitionDirectoryPort + 'static,
    {
        let tables: Arc<dyn TablePort> = backend.clone();
        let ensure: Arc<dyn PlatformTableEnsurePort> = backend.clone();
        let directory: Arc<dyn PartitionDirectoryPort> = backend;
        Self {
            tables,
            ensure,
            directory: Some(directory),
            ids: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    /// Attach a `PartitionDirectoryPort` for read-only table schema resolution.
    pub fn with_directory(mut self, directory: Arc<dyn PartitionDirectoryPort>) -> Self {
        self.directory = Some(directory);
        self
    }

    pub fn tables(&self) -> &Arc<dyn TablePort> {
        &self.tables
    }

    pub fn ensure(&self) -> &Arc<dyn PlatformTableEnsurePort> {
        &self.ensure
    }

    pub fn directory(&self) -> Option<&Arc<dyn PartitionDirectoryPort>> {
        self.directory.as_ref()
    }

    /// Idempotently ensure `spec` exists and return its resolved `TableId`.
    pub fn ensure_table(&self, spec: &EnsurePlatformTableSpec) -> Result<TableId> {
        if let Some(&id) = self.ids.read().get(&spec.name) {
            return Ok(id);
        }
        let reply = self
            .ensure
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![spec.clone()],
            })?;
        let ensured =
            reply.tables.into_iter().next().ok_or_else(|| {
                Error::backend_message("ensure_platform_tables returned empty reply")
            })?;
        self.ids.write().insert(spec.name.clone(), ensured.table_id);
        Ok(ensured.table_id)
    }

    /// Idempotently ensure a batch of platform tables, skipping RPCs when all names are cached.
    pub fn ensure_tables(&self, specs: &[EnsurePlatformTableSpec]) -> Result<Vec<TableId>> {
        let mut missing = Vec::new();
        {
            let guard = self.ids.read();
            for spec in specs {
                if !guard.contains_key(&spec.name) {
                    missing.push(spec.clone());
                }
            }
        }
        if !missing.is_empty() {
            let reply = self
                .ensure
                .ensure_platform_tables(&EnsurePlatformTablesRequest { tables: missing })?;
            let mut guard = self.ids.write();
            for ensured in reply.tables {
                guard.insert(ensured.name, ensured.table_id);
            }
        }
        let guard = self.ids.read();
        specs
            .iter()
            .map(|spec| {
                guard.get(&spec.name).copied().ok_or_else(|| {
                    Error::backend_message("missing ensured platform table id in reply")
                })
            })
            .collect()
    }

    /// Resolve a read-only platform table `TableId` via `PartitionDirectoryPort` without calling
    /// write-privileged `ensure_platform_tables`. Returns `Ok(None)` if the table is not yet created.
    pub fn resolve_readonly(&self, name: &str) -> Result<Option<TableId>> {
        if let Some(&id) = self.ids.read().get(name) {
            return Ok(Some(id));
        }
        let Some(dir) = &self.directory else {
            return Err(Error::InvalidArgument(
                "PlatformTableClient requires PartitionDirectoryPort for readonly resolution"
                    .into(),
            ));
        };
        let table_name = TableName::parse(name)?;
        match dir.get_table_schema_by_name(&table_name) {
            Ok(schema) => {
                self.ids.write().insert(name.to_owned(), schema.id);
                Ok(Some(schema.id))
            }
            Err(Error::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Resolve an existing table via directory if present, otherwise attempt `ensure_table` and
    /// return `Ok(None)` if this peer lacks write permission (`Error::Unauthorized`) before first creation.
    pub fn ensure_or_resolve(&self, spec: &EnsurePlatformTableSpec) -> Result<Option<TableId>> {
        if let Some(&id) = self.ids.read().get(&spec.name) {
            return Ok(Some(id));
        }
        if self.directory.is_some()
            && let Some(id) = self.resolve_readonly(&spec.name)?
        {
            return Ok(Some(id));
        }
        match self.ensure_table(spec) {
            Ok(id) => Ok(Some(id)),
            Err(Error::Unauthorized) => Ok(None),
            Err(err) => Err(err),
        }
    }
}
