//! Scan only the database's primary-row overlay. Index and sequence writes
//! are physical consequences of SQL and never appear as independent changes.
use super::{
    adapter::{RdbBranchAdapter, db_name, require_db_scope},
    ops::visit_raw_ordered,
    read_branch_state_snap, read_persisted_commit_seq_snap,
};
use crate::{
    TableMeta,
    catalog::DatabaseMeta,
    storage::{
        keys::{db_row_prefix, encode_order_key},
        tuple::decode_tuple,
    },
};
use branch::{codec::row_etag, keys, view::read_base_at};
use contracts::branch::*;
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};
use volume::{Snapshot, Store};

pub(crate) struct DeltaCut {
    pub store: Arc<Store>,
    pub(super) main: DatabaseMeta,
    pub seq: u64,
    pub source_revision: u64,
    pub tables: BTreeMap<u32, TableMeta>,
    pub(super) drift: Vec<BranchDiffEntry>,
    pub(super) has_unique_indexes: bool,
    // During the claim pass read main as it was before our own releases.
    pub(super) original: Option<u64>,
    snap: Snapshot,
    pub(super) meta: BranchRef,
    prefix: Vec<u8>,
    restore_cut: Option<u64>,
}

#[derive(Default)]
pub(super) struct Delta {
    pub entries: Vec<BranchDiffEntry>,
    pub rows: Vec<(u32, Option<Vec<SqlValue>>)>,
    pub next_cursor: Option<Vec<u8>>,
}

fn hash(row: Option<&[SqlValue]>) -> Option<String> {
    row.map(|r| row_etag(&encode_order_key(r)))
}

pub(super) fn is_conflict(e: &BranchDiffEntry) -> bool {
    e.main_etag != e.base_etag && e.main_etag != e.branch_etag
}

impl DeltaCut {
    pub(super) fn open(
        adapter: &RdbBranchAdapter<'_>,
        source: &BranchId,
        target: &BranchId,
        restore_cut: Option<u64>,
        pin_store: bool,
    ) -> Result<Self> {
        let meta = adapter.get_branch(source)?;
        let name = require_db_scope(&meta.scope)?;
        if !target.is_main() || meta.parent_branch.as_ref().is_some_and(|id| !id.is_main()) {
            return Err(Error::InvalidArgument(
                "RDB diff requires direct main ancestry".into(),
            ));
        }
        let main = adapter.database(name)?;
        let child = adapter.database(db_name(source))?;
        if child.parent_db_id != Some(main.db_id)
            || child.branch_id.as_deref() != Some(source.as_str())
            || main.branch_id.is_some()
        {
            return Err(Error::conflict("RDB lineage mismatch"));
        }
        let store = adapter.store_for_root(main.db_id, pin_store)?;
        let (tables, drift, has_unique_indexes) = compare_schema(adapter, &main, &child)?;
        let prefix = if restore_cut.is_some() {
            keys::history_namespace(&db_row_prefix(main.db_id))
        } else {
            keys::branch_overlay_key(source, &db_row_prefix(main.db_id))?
        };
        let mut cut = Self {
            snap: store.snapshot()?,
            store,
            main,
            seq: 0,
            source_revision: 0,
            tables,
            drift,
            has_unique_indexes,
            original: None,
            meta,
            prefix,
            restore_cut,
        };
        cut.sync(false, None)?;
        Ok(cut)
    }

    pub(super) fn sync(&mut self, fresh: bool, original: Option<u64>) -> Result<()> {
        if fresh {
            self.snap = self.store.snapshot()?;
        }
        self.original = original;
        if branch::view::get_branch_from_snapshot(&self.snap, &self.meta.branch_id)? != self.meta {
            return Err(Error::conflict("branch changed"));
        }
        self.source_revision =
            read_branch_state_snap(&self.snap, &self.meta.branch_id)?.last_overlay_gen;
        self.seq = read_persisted_commit_seq_snap(&self.snap)?;
        Ok(())
    }

    pub(super) fn cursor_key(&self, key: &[u8], to_storage: bool) -> Result<Vec<u8>> {
        match (self.restore_cut.is_some(), to_storage) {
            (true, true) => keys::branch_hist_key(key, u64::MAX),
            (false, true) => keys::branch_overlay_key(&self.meta.branch_id, key),
            (true, false) => Ok(keys::decode_branch_hist_key(key)?.0),
            (false, false) => Ok(keys::decode_branch_overlay_key(key)?.1.to_vec()),
        }
    }

    /// A unique index stores the owning primary key. An unchanged overlay
    /// cannot transfer a key, and a tombstone has no claimant.
    pub(crate) fn transferred(&self, index: &[u8], pk: &[u8]) -> Result<bool> {
        if self.restore_cut.is_some() {
            return Ok(
                read_base_at(&self.snap, None, self.meta.base_generation, index)?
                    .is_some_and(|owner| owner.as_ref() != pk),
            );
        }
        let key = keys::branch_overlay_key(&self.meta.branch_id, index)?;
        let Some(bytes) = self.snap.get(&key)? else {
            return Ok(false);
        };
        Ok(
            matches!(keys::decode_overlay_value(&bytes)?, keys::OverlayEntry::Live(owner) if owner != pk),
        )
    }

    /// Bounded ordered delta scan. When `conflicts` is `Some`, streams follow-on rows
    /// without buffering decoded row payloads (`delta.rows` stays empty).
    pub(super) fn scan_rows(
        &self,
        adapter: &RdbBranchAdapter<'_>,
        after: Option<&[u8]>,
        limit: usize,
        mut images: Option<&mut Vec<DiffImages>>,
        mut conflicts: Option<&mut MergePass>,
    ) -> Result<Delta> {
        let mut delta = Delta::default();
        let db_len = db_row_prefix(0).len();
        let max_bytes = adapter.engine.config.max_query_bytes;
        let initial_images = images.as_ref().map_or(0, |v| v.len());
        let mut last_consumed = None;
        let (mut rows, mut bytes) = (0usize, 0usize);
        visit_raw_ordered(
            &self.snap,
            Some(&self.prefix),
            after,
            None,
            limit.min(64),
            |key, val, cur| {
                let decoded;
                let (raw, val, next) = if self.restore_cut.is_some() {
                    let (raw, seq) = keys::decode_branch_hist_key(key)?;
                    if seq <= self.meta.base_generation {
                        return Ok(true);
                    }
                    if self.original.is_none()
                        && let Some(safety) = self.restore_cut
                        && branch::view::changed_after(&self.snap, safety, &raw)?
                    {
                        return Err(Error::conflict("SQL row changed after safety cut"));
                    }
                    let next = keys::branch_hist_key(&raw, u64::MAX)?;
                    decoded = raw;
                    (decoded.as_slice(), None, next)
                } else {
                    (
                        keys::decode_branch_overlay_key(key)?.1,
                        Some(val),
                        key.to_vec(),
                    )
                };
                let oid = model::binary::read_u32_be(
                    raw.get(db_len..db_len + 4)
                        .ok_or_else(|| Error::corruption("short RDB overlay key"))?,
                )?;
                let table = self
                    .tables
                    .get(&oid)
                    .ok_or_else(|| Error::conflict("RdbSchemaDrift"))?;
                if let Some((entry, row)) =
                    self.decode_row(adapter, table, raw, val, images.as_deref_mut())?
                {
                    let size = row.as_ref().map_or(0, |r| encode_order_key(r).len()) + key.len();
                    if rows == limit || bytes.saturating_add(size) > max_bytes {
                        if rows == 0 {
                            return Err(Error::resource_exhausted(
                                "RDB diff row exceeds page budget",
                            ));
                        }
                        if conflicts.is_none() {
                            delta.next_cursor = last_consumed.clone();
                            return Ok(false);
                        }
                        if !delta.entries.is_empty() {
                            return Ok(false);
                        }
                        (rows, bytes) = (0, 0);
                        if size > max_bytes {
                            return Err(Error::resource_exhausted(
                                "RDB diff row exceeds page budget",
                            ));
                        }
                    }
                    rows += 1;
                    bytes = bytes.saturating_add(size);
                    match conflicts.as_deref_mut() {
                        Some(MergePass::Check(record)) => {
                            if is_conflict(&entry) {
                                record(&entry.key)?;
                            }
                        }
                        Some(_) => {
                            if is_conflict(&entry) {
                                delta.entries.push(entry);
                            }
                        }
                        None => {
                            delta.entries.push(entry);
                            delta.rows.push((oid, row));
                        }
                    }
                }
                last_consumed = Some(next.clone());
                *cur = Some(next);
                Ok(true)
            },
        )?;
        if let Some(out) = images {
            out.truncate(initial_images + delta.entries.len());
        }
        Ok(delta)
    }

    fn decode_row(
        &self,
        adapter: &RdbBranchAdapter<'_>,
        t: &TableMeta,
        key: &[u8],
        value: Option<&[u8]>,
        images: Option<&mut Vec<DiffImages>>,
    ) -> Result<Option<(BranchDiffEntry, Option<Vec<SqlValue>>)>> {
        let types: Vec<_> = t.columns.iter().map(|c| c.col_type.clone()).collect();
        let missing = adapter.engine.missing_defaults(t);
        let decode =
            |bytes: &[u8]| decode_tuple(bytes, &types, &missing, adapter.engine.slab.as_ref());
        let read_at = |seq| {
            read_base_at(&self.snap, None, seq, key)?
                .as_deref()
                .map(decode)
                .transpose()
        };
        let base = read_at(self.meta.base_generation)?;
        let main = match self.original {
            Some(seq) => read_at(seq)?,
            None => self.snap.get_with(key, decode)?,
        };
        let (base, row) = match value {
            Some(v) => (
                base,
                match keys::decode_overlay_value(v)? {
                    keys::OverlayEntry::Tombstone => None,
                    keys::OverlayEntry::Live(raw) => Some(decode(raw)?),
                },
            ),
            None => (main.clone(), base),
        };
        if base == row {
            return Ok(None);
        }
        let vals = row
            .as_ref()
            .or(base.as_ref())
            .ok_or_else(|| Error::corruption("empty row delta"))?;
        let pk = t
            .primary_key_cols
            .iter()
            .map(|&i| {
                vals.get(i)
                    .cloned()
                    .ok_or_else(|| Error::corruption("invalid primary key column"))
            })
            .collect::<Result<Vec<_>>>()?;
        let change = match (base.is_none(), row.is_none()) {
            (true, _) => BranchDiffKind::Added,
            (_, true) => BranchDiffKind::Deleted,
            _ => BranchDiffKind::Modified,
        };
        if let Some(out) = images {
            let img = |v: &Option<Vec<SqlValue>>| match v {
                None => DiffImage::Absent,
                Some(v) if v.len() != t.columns.len() => DiffImage::Unavailable,
                Some(v) => {
                    let cols = t
                        .columns
                        .iter()
                        .map(|c| c.name.clone())
                        .zip(v.iter().cloned());
                    DiffImage::Rdb(cols.collect()).bounded()
                }
            };
            out.push(DiffImages {
                base: img(&base),
                main: img(&main),
                branch: img(&row),
            });
        }
        Ok(Some((
            BranchDiffEntry {
                service: MemberService::Rdb,
                key: DiffKey::Rdb {
                    database: self.meta.scope.target().into(),
                    schema: t.schema_name.clone(),
                    table: t.name.clone(),
                    pk,
                },
                change,
                base_etag: hash(base.as_deref()),
                branch_etag: hash(row.as_deref()),
                main_etag: hash(main.as_deref()),
            },
            row,
        )))
    }
}

fn compare_schema(
    adapter: &RdbBranchAdapter<'_>,
    main: &DatabaseMeta,
    child: &DatabaseMeta,
) -> Result<(BTreeMap<u32, TableMeta>, Vec<BranchDiffEntry>, bool)> {
    let cat = &adapter.engine.catalog;
    let mut drift = Vec::new();
    let mut record = |schema: &str, table: &str, change| {
        drift.push(BranchDiffEntry {
            service: MemberService::Rdb,
            key: DiffKey::RdbSchema {
                database: main.name.clone(),
                schema: schema.into(),
                table: table.into(),
            },
            change,
            base_etag: None,
            branch_etag: None,
            main_etag: None,
        });
    };
    let tables: BTreeMap<_, _> = cat
        .list_tables(main.db_id)
        .map_err(Error::backend)?
        .into_iter()
        .map(|t| (t.table_oid, t))
        .collect();
    let mut other: BTreeMap<_, _> = cat
        .list_tables(child.db_id)
        .map_err(Error::backend)?
        .into_iter()
        .map(|mut t| {
            t.db_id = main.db_id;
            (t.table_oid, t)
        })
        .collect();
    for (oid, t) in &tables {
        match other.remove(oid) {
            None => record(&t.schema_name, &t.name, BranchDiffKind::Deleted),
            Some(c) if &c != t => record(&t.schema_name, &t.name, BranchDiffKind::Modified),
            _ => {}
        }
    }
    for t in other.values() {
        record(&t.schema_name, &t.name, BranchDiffKind::Added);
    }
    let mut schemas = cat.list_schemas(child.db_id).map_err(Error::backend)?;
    schemas.iter_mut().for_each(|s| s.db_id = main.db_id);
    let mut child_indexes = cat.list_indexes(child.db_id).map_err(Error::backend)?;
    child_indexes.iter_mut().for_each(|i| i.db_id = main.db_id);
    let main_indexes = cat.list_indexes(main.db_id).map_err(Error::backend)?;
    if schemas != cat.list_schemas(main.db_id).map_err(Error::backend)?
        || child_indexes != main_indexes
        || main.extensions != child.extensions
    {
        record("", "", BranchDiffKind::Modified);
    }
    Ok((tables, drift, main_indexes.iter().any(|i| i.unique)))
}

impl RdbBranchAdapter<'_> {
    pub fn diff_page(
        &self,
        req: &DiffBranchReq,
        images: Option<&mut Vec<DiffImages>>,
    ) -> Result<DiffPage> {
        req.validate()?;
        let _schema = self.engine.schema_guard.lock();
        let cut = DeltaCut::open(self, &req.source_branch, &req.target_branch, None, false)?;
        let limit = req.limit.unwrap_or(MAX_BRANCH_DIFF_LIMIT);
        if !cut.drift.is_empty() {
            let offset = match req.cursor.as_deref() {
                None => 0,
                Some(c) => c
                    .strip_prefix("ddl/")
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n < cut.drift.len())
                    .ok_or_else(|| Error::InvalidArgument("invalid DDL cursor".into()))?,
            };
            let next_cursor =
                (offset + limit < cut.drift.len()).then(|| format!("ddl/{}", offset + limit));
            let entries: Vec<_> = cut.drift.into_iter().skip(offset).take(limit).collect();
            if let Some(images) = images {
                images.resize(
                    entries.len(),
                    DiffImages {
                        base: DiffImage::Unavailable,
                        branch: DiffImage::Unavailable,
                        main: DiffImage::Unavailable,
                    },
                );
            }
            return Ok(DiffPage {
                entries,
                next_cursor,
            });
        }
        if cut.tables.values().any(|t| t.primary_key_cols.is_empty()) {
            return Err(Error::InvalidArgument("RdbTableWithoutPrimaryKey".into()));
        }
        let cursor = req
            .cursor
            .as_deref()
            .map(model::hex::decode_vec)
            .transpose()?;
        if cursor.as_ref().is_some_and(|k| !k.starts_with(&cut.prefix)) {
            return Err(Error::InvalidArgument("invalid RDB cursor".into()));
        }
        let delta = cut.scan_rows(self, cursor.as_deref(), limit, images, None)?;
        Ok(DiffPage {
            entries: delta.entries,
            next_cursor: delta.next_cursor.as_deref().map(model::hex::encode),
        })
    }
}
