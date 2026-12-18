//! Apply-time binding of platform-managed table names to catalog `TableId`s (#889).
//!
//! The decision is delegated to [`TableIdCatalog::reserve`], the single allocation authority;
//! this module only gathers the committed owners of each requested name and id from the Raft
//! state and persists the bindings. A batch is all-or-nothing: every entry is decided before
//! anything is written, so a conflicting entry rejects the whole command.

use super::{ApplyRejection, ApplyResult};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, MAX_RECORDS, PARTITION_DIRECTORIES_TABLE, PLATFORM_TABLE_IDS_TABLE,
    TABLE_CATALOG_TABLE,
    commands::{ApplyOutcome, RaftMeta},
    snapshot::{CatalogSnapshotDelta, SnapshotDelta},
};
use contracts::table::{
    MAX_PLATFORM_TABLE_IDS, PlatformTableIdRecord, TableId, TableIdCatalog, TableIdReservation,
};
use model::Error;
use std::collections::BTreeMap;
use volume::kv::Table;

type KvTable<'a, 'b> = Table<'a, 'b, &'static [u8], &'static [u8]>;

/// Already-open catalog handles; each table is opened exactly once per write transaction.
pub(super) struct TableIdOwners<'h, 'a, 'b> {
    pub(super) catalog: &'h KvTable<'a, 'b>,
    pub(super) directories: &'h KvTable<'a, 'b>,
    pub(super) platform: &'h KvTable<'a, 'b>,
}

impl TableIdOwners<'_, '_, '_> {
    /// Name of the committed table (user table or platform binding) holding `id`, if any.
    pub(super) fn holder(&self, id: TableId) -> Result<Option<String>, Error> {
        if let Some(held) = PLATFORM_TABLE_IDS_TABLE
            .scan(self.platform)?
            .into_iter()
            .find(|record| record.table_id() == id)
        {
            return Ok(Some(held.name().to_owned()));
        }
        if self
            .directories
            .get(id.get().to_be_bytes().as_slice())?
            .is_some()
        {
            let name = TABLE_CATALOG_TABLE
                .scan(self.catalog)?
                .into_iter()
                .find(|schema| schema.id == id)
                .map_or_else(|| format!("user table {id}"), |schema| schema.name);
            return Ok(Some(name));
        }
        Ok(None)
    }
}

fn rejection(err: Error) -> ApplyRejection {
    match err {
        Error::Conflict(message) => ApplyRejection::conflict(message.to_string()),
        other => ApplyRejection::invalid(other),
    }
}

/// Decide every entry against committed state and the earlier entries of the same batch.
fn decide_batch(
    owners: &TableIdOwners<'_, '_, '_>,
    records: &[PlatformTableIdRecord],
) -> Result<Vec<PlatformTableIdRecord>, super::ApplyError> {
    let mut pending: BTreeMap<TableId, &str> = BTreeMap::new();
    let mut pending_names: BTreeMap<&str, &PlatformTableIdRecord> = BTreeMap::new();
    let mut binds = Vec::new();
    for record in records {
        record.validate().map_err(ApplyRejection::invalid)?;
        let committed =
            PLATFORM_TABLE_IDS_TABLE.get_from(owners.platform, record.name().as_bytes())?;
        let by_name = committed
            .as_ref()
            .or_else(|| pending_names.get(record.name()).copied());
        let holder = match by_name {
            Some(_) => None,
            None => match pending.get(&record.table_id()) {
                Some(name) => Some((*name).to_owned()),
                None => owners.holder(record.table_id())?,
            },
        };
        let decision =
            TableIdCatalog::reserve(by_name, holder.as_deref(), record).map_err(rejection)?;
        if decision == TableIdReservation::Bind {
            pending.insert(record.table_id(), record.name());
            pending_names.insert(record.name(), record);
            binds.push(record.clone());
        }
    }
    Ok(binds)
}

pub(in crate::store) fn apply_reserve_platform_table_ids(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    records: Vec<PlatformTableIdRecord>,
    audit: Option<AuditInput>,
) -> ApplyResult {
    let mut platform = tx.open_table(PLATFORM_TABLE_IDS_TABLE.def())?;
    let binds = {
        let catalog = tx.open_table(TABLE_CATALOG_TABLE.def())?;
        let directories = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
        let owners = TableIdOwners {
            catalog: &catalog,
            directories: &directories,
            platform: &platform,
        };
        decide_batch(&owners, &records)?
    };
    if binds.is_empty() {
        return Ok((
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        ));
    }

    let len = platform.len()?.saturating_add(binds.len() as u64);
    if len > MAX_RECORDS || len > MAX_PLATFORM_TABLE_IDS as u64 {
        return Err(ApplyRejection::resource_exhausted("platform_table_ids limit reached").into());
    }
    for record in &binds {
        PLATFORM_TABLE_IDS_TABLE.put_into(&mut platform, record.name().as_bytes(), record)?;
        meta.next_table_id =
            TableIdCatalog::advance_watermark(meta.next_table_id, record.table_id());
    }
    drop(platform);

    let entry = match audit {
        Some(input) => {
            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            Some(Box::new(append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                input,
            )?))
        }
        None => None,
    };
    meta.revision = meta.revision.saturating_add(1);

    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: entry,
        },
        SnapshotDelta {
            catalog: CatalogSnapshotDelta {
                upsert_platform_table_ids: binds,
                ..CatalogSnapshotDelta::default()
            },
            ..SnapshotDelta::default()
        },
    ))
}
