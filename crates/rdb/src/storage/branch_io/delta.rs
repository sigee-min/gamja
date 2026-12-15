//! Scan only the database's primary-row overlay. Index and sequence writes
//! are physical consequences of SQL and never appear as independent changes.
use super::{
    adapter::{RdbBranchAdapter, db_name},
    read_persisted_commit_seq_snap,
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
    pub seq: u64,
    pub source_revision: u64,
    pub tables: BTreeMap<u32, TableMeta>,
    // During the claim pass read main as it was before our own releases.
    original: Option<u64>,
    snap: Snapshot,
    meta: BranchRef,
    prefix: Vec<u8>,
    restore_cut: Option<u64>,
}

impl DeltaCut {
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
}

#[derive(Default)]
pub(super) struct Delta {
    pub page: DiffPage,
    pub rows: Vec<(u32, Option<Vec<SqlValue>>)>,
}

fn hash(row: Option<&[SqlValue]>) -> Option<String> {
    row.map(|r| row_etag(&encode_order_key(r)))
}

impl RdbBranchAdapter<'_> {
    pub(super) fn diff(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        self.diff_page(req, None)
    }

    pub fn diff_page(
        &self,
        req: &DiffBranchReq,
        images: Option<&mut Vec<DiffImages>>,
    ) -> Result<DiffPage> {
        let _schema = self.engine.schema_guard.lock();
        Ok(self.delta(req, None, None, images)?.1.page)
    }

    fn schema(
        &self,
        main: &DatabaseMeta,
        child: &DatabaseMeta,
    ) -> Result<(BTreeMap<u32, TableMeta>, Vec<BranchDiffEntry>)> {
        let cat = &self.engine.catalog;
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
        let mut tables = BTreeMap::new();
        for t in cat.list_tables(main.db_id).map_err(Error::backend)? {
            tables.insert(t.table_oid, t);
        }
        let mut other = BTreeMap::new();
        for mut t in cat.list_tables(child.db_id).map_err(Error::backend)? {
            t.db_id = main.db_id;
            other.insert(t.table_oid, t);
        }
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
        for s in &mut schemas {
            s.db_id = main.db_id;
        }
        let mut indexes = cat.list_indexes(child.db_id).map_err(Error::backend)?;
        for i in &mut indexes {
            i.db_id = main.db_id;
        }
        if schemas != cat.list_schemas(main.db_id).map_err(Error::backend)?
            || indexes != cat.list_indexes(main.db_id).map_err(Error::backend)?
            || main.extensions != child.extensions
        {
            record("", "", BranchDiffKind::Modified);
        }
        if drift.is_empty() && tables.values().any(|t| t.primary_key_cols.is_empty()) {
            return Err(Error::InvalidArgument("RdbTableWithoutPrimaryKey".into()));
        }
        Ok((tables, drift))
    }

    pub(super) fn delta(
        &self,
        req: &DiffBranchReq,
        restore_cut: Option<u64>,
        original: Option<u64>,
        images: Option<&mut Vec<DiffImages>>,
    ) -> Result<(DeltaCut, Delta)> {
        req.validate()?;
        let meta = self.get_branch(&req.source_branch)?;
        let BranchScope::Database(name) = &meta.scope else {
            return Err(Error::InvalidArgument("expected database scope".into()));
        };
        if !req.target_branch.is_main()
            || meta.parent_branch.as_ref().is_some_and(|id| !id.is_main())
        {
            return Err(Error::InvalidArgument(
                "RDB diff requires direct main ancestry".into(),
            ));
        }
        let main = self.database(name)?;
        let child = self.database(db_name(&req.source_branch))?;
        if child.parent_db_id != Some(main.db_id)
            || child.branch_id.as_deref() != Some(req.source_branch.as_str())
            || main.branch_id.is_some()
        {
            return Err(Error::conflict("RDB lineage mismatch"));
        }
        let store = self
            .engine
            .store_for_database(main.db_id)
            .map_err(Error::backend)?;
        let snap = store.snapshot()?;
        if branch::view::get_branch_from_snapshot(&snap, &req.source_branch)? != meta {
            return Err(Error::conflict("branch changed"));
        }
        let (tables, drift) = self.schema(&main, &child)?;
        let cut = DeltaCut {
            store,
            source_revision: super::read_branch_state_snap(&snap, &req.source_branch)?
                .last_overlay_gen,
            seq: read_persisted_commit_seq_snap(&snap)?,
            tables,
            restore_cut,
            original,
            prefix: if restore_cut.is_some() {
                keys::history_namespace(&db_row_prefix(main.db_id))
            } else {
                keys::branch_overlay_key(&req.source_branch, &db_row_prefix(main.db_id))?
            },
            snap,
            meta,
        };
        let limit = req.limit.unwrap_or(MAX_BRANCH_DIFF_LIMIT);
        if !drift.is_empty() {
            let mut delta = Delta::default();
            let offset = match req.cursor.as_deref() {
                None => 0,
                Some(c) => c
                    .strip_prefix("ddl/")
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n < drift.len())
                    .ok_or_else(|| Error::InvalidArgument("invalid DDL cursor".into()))?,
            };
            if offset + limit < drift.len() {
                delta.page.next_cursor = Some(format!("ddl/{}", offset + limit));
            }
            delta.page.entries = drift.into_iter().skip(offset).take(limit).collect();
            if let Some(images) = images {
                images.resize(
                    delta.page.entries.len(),
                    DiffImages {
                        base: DiffImage::Unavailable,
                        branch: DiffImage::Unavailable,
                        main: DiffImage::Unavailable,
                    },
                );
            }
            return Ok((cut, delta));
        }
        let delta = self.scan_rows(&cut, req.cursor.as_deref(), limit, images)?;
        Ok((cut, delta))
    }

    pub(super) fn scan_rows(
        &self,
        cut: &DeltaCut,
        cursor: Option<&str>,
        limit: usize,
        mut images: Option<&mut Vec<DiffImages>>,
    ) -> Result<Delta> {
        let mut delta = Delta::default();
        let prefix = &cut.prefix;
        let db_len = db_row_prefix(0).len();
        let mut cursor = cursor.map(model::hex::decode_vec).transpose()?;
        if cursor.as_ref().is_some_and(|k| !k.starts_with(prefix)) {
            return Err(Error::InvalidArgument("invalid RDB cursor".into()));
        }
        let mut bytes = 0usize;
        loop {
            let page = cut
                .snap
                .scan_prefix(prefix, cursor.as_deref(), limit.min(64))?;
            if page.entries.is_empty() {
                break;
            }
            for (key, value) in &page.entries {
                let decoded;
                let (raw, value) = if cut.restore_cut.is_some() {
                    let (raw, seq) = keys::decode_branch_hist_key(key)?;
                    if seq <= cut.meta.base_generation {
                        cursor = Some(key.to_vec());
                        continue;
                    }
                    if cursor.as_deref().is_some_and(|prev| prev >= key.as_slice()) {
                        continue;
                    }
                    if cut.original.is_none()
                        && let Some(safety) = cut.restore_cut
                        && branch::view::changed_after(&cut.snap, safety, &raw)?
                    {
                        return Err(Error::conflict("SQL row changed after safety cut"));
                    }
                    decoded = raw;
                    (decoded.as_slice(), None)
                } else {
                    (
                        keys::decode_branch_overlay_key(key)?.1,
                        Some(value.as_ref()),
                    )
                };
                let oid = model::binary::read_u32_be(
                    raw.get(db_len..db_len + 4)
                        .ok_or_else(|| Error::corruption("short RDB overlay key"))?,
                )?;
                let t = cut
                    .tables
                    .get(&oid)
                    .ok_or_else(|| Error::conflict("RdbSchemaDrift"))?;
                let next = if cut.restore_cut.is_some() {
                    keys::branch_hist_key(raw, u64::MAX)?
                } else {
                    key.to_vec()
                };
                if let Some((entry, row)) = self.row(cut, t, raw, value, images.as_deref_mut())? {
                    let size = row.as_ref().map_or(0, |r| encode_order_key(r).len()) + key.len();
                    bytes = bytes.saturating_add(size);
                    if delta.page.entries.len() == limit
                        || bytes > self.engine.config.max_query_bytes
                    {
                        if delta.page.entries.is_empty() {
                            return Err(Error::resource_exhausted(
                                "RDB diff row exceeds page budget",
                            ));
                        }
                        if let Some(out) = images {
                            out.pop();
                        }
                        delta.page.next_cursor = cursor.as_deref().map(model::hex::encode);
                        return Ok(delta);
                    }
                    delta.page.entries.push(entry);
                    delta.rows.push((oid, row));
                }
                cursor = Some(next);
            }
        }
        Ok(delta)
    }

    fn row(
        &self,
        cut: &DeltaCut,
        t: &TableMeta,
        key: &[u8],
        value: Option<&[u8]>,
        images: Option<&mut Vec<DiffImages>>,
    ) -> Result<Option<(BranchDiffEntry, Option<Vec<SqlValue>>)>> {
        let types = t
            .columns
            .iter()
            .map(|c| c.col_type.clone())
            .collect::<Vec<_>>();
        let decode = |bytes: &[u8]| decode_tuple(bytes, &types, self.engine.slab.as_ref());
        let (snap, meta) = (&cut.snap, &cut.meta);
        let base = read_base_at(snap, None, meta.base_generation, key)?
            .as_deref()
            .map(decode)
            .transpose()?;
        let main = if let Some(seq) = cut.original {
            read_base_at(snap, None, seq, key)?
                .as_deref()
                .map(decode)
                .transpose()?
        } else {
            snap.get_with(key, decode)?
        };
        let (base, row) = if let Some(value) = value {
            (
                base,
                match keys::decode_overlay_value(value)? {
                    keys::OverlayEntry::Tombstone => None,
                    keys::OverlayEntry::Live(raw) => Some(decode(raw)?),
                },
            )
        } else {
            (main.clone(), base)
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
        let change = if base.is_none() {
            BranchDiffKind::Added
        } else if row.is_none() {
            BranchDiffKind::Deleted
        } else {
            BranchDiffKind::Modified
        };
        if let Some(out) = images {
            let image = |values: &Option<Vec<SqlValue>>| match values {
                None => DiffImage::Absent,
                Some(v) if v.len() != t.columns.len() => DiffImage::Unavailable,
                Some(v) => DiffImage::Rdb(
                    t.columns
                        .iter()
                        .map(|c| c.name.clone())
                        .zip(v.iter().cloned())
                        .collect(),
                )
                .bounded(),
            };
            out.push(DiffImages {
                base: image(&base),
                main: image(&main),
                branch: image(&row),
            });
        }
        Ok(Some((
            BranchDiffEntry {
                service: MemberService::Rdb,
                key: DiffKey::Rdb {
                    database: meta.scope.target().into(),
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
