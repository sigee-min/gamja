//! Secondary B+Tree & `pgvector` (`USING hnsw|spfresh`) index and extension DDL execution.

use super::super::{RdbEngine, empty_result, transaction::StatementSession};
use crate::{
    catalog::{DatabaseMeta, IndexMeta, IndexMethod, TableConstraint, TableMeta, VectorOpClass},
    storage::{
        branch_io::LogicalMutation,
        keys::{encode_order_key, index_entry_key, table_row_prefix},
    },
};
use contracts::rdb::{
    RdbColumnType, RdbCommandTag, RdbError, RdbErrorCode, RdbQueryResult, RdbResult,
    RdbSessionContext, RdbValue,
};
use model::time::now_ms;
use std::ops::ControlFlow;

pub(super) struct CreateIndexParams {
    pub(super) name: String,
    pub(super) if_not_exists: bool,
    pub(super) unique: bool,
    pub(super) schema: Option<String>,
    pub(super) table: String,
    pub(super) method: IndexMethod,
    pub(super) columns: Vec<String>,
    pub(super) vector_op_class: Option<VectorOpClass>,
}

/// Returns `true` when `ix` is a unique B-tree index on `table_oid` covering
/// the exact ordered `columns` (case-insensitive).
fn index_covers_unique_columns(ix: &IndexMeta, table_oid: u32, columns: &[String]) -> bool {
    ix.table_oid == table_oid
        && ix.unique
        && ix.method == IndexMethod::BTree
        && ix.columns.len() == columns.len()
        && ix
            .columns
            .iter()
            .zip(columns.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn primary_key_covers_unique_columns(tbl: &TableMeta, columns: &[String]) -> bool {
    !tbl.primary_key_cols.is_empty()
        && tbl.primary_key_cols.len() == columns.len()
        && tbl
            .primary_key_cols
            .iter()
            .zip(columns.iter())
            .all(|(&pos, col)| {
                tbl.columns
                    .get(pos)
                    .is_some_and(|c| c.name.eq_ignore_ascii_case(col))
            })
}

fn validate_index_shape(method: IndexMethod, unique: bool, columns: &[String]) -> RdbResult<()> {
    if matches!(method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
        if unique {
            return Err(RdbError::feature_not_supported(format!(
                "unique {} indexes are not supported",
                method.as_str()
            )));
        }
        if columns.len() != 1 {
            return Err(RdbError::feature_not_supported(format!(
                "{} indexes only support a single column",
                method.as_str()
            )));
        }
    }
    Ok(())
}

impl RdbEngine {
    pub(super) fn exec_create_index(
        &self,
        session: &StatementSession<'_>,
        p: CreateIndexParams,
    ) -> RdbResult<RdbQueryResult> {
        let cluster = &session.cluster;
        let db = self.catalog.require_database(cluster, &session.database)?;
        let s = p.schema.unwrap_or_else(|| session.schema.clone());
        let tbl = self
            .catalog
            .get_table(db.db_id, &s, &p.table)?
            .ok_or_else(|| {
                RdbError::undefined_table(format!("table \"{s}.{}\" does not exist", p.table))
            })?;
        let existing = self.catalog.list_indexes(db.db_id)?;
        session.check_timeout()?;
        if existing.iter().any(|ix| {
            ix.schema_name.eq_ignore_ascii_case(&s) && ix.name.eq_ignore_ascii_case(&p.name)
        }) {
            if p.if_not_exists {
                return Ok(empty_result(RdbCommandTag::CreateIndex, session.tx_id));
            }
            return Err(RdbError::duplicate_object(format!(
                "index \"{}\" already exists",
                p.name
            )));
        }
        validate_index_shape(p.method, p.unique, &p.columns)?;
        let index_oid = self.catalog.alloc_oid(cluster)?;
        let meta = IndexMeta {
            index_oid,
            db_id: db.db_id,
            schema_name: s,
            table_oid: tbl.table_oid,
            table_name: tbl.name.clone(),
            name: p.name,
            unique: p.unique,
            method: p.method,
            columns: p.columns,
            vector_op_class: p.vector_op_class,
            created_at_ms: now_ms(),
        };

        self.build_and_publish_index(session, &db, &tbl, &meta)?;
        Ok(empty_result(RdbCommandTag::CreateIndex, session.tx_id))
    }

    /// Stream and hydrate one row at a time before the non-interruptible
    /// publication boundary. No index entries or vector extents are staged
    /// durably until the complete backfill is prepared and the deadline checked.
    fn build_and_publish_index(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
        tbl: &TableMeta,
        meta: &IndexMeta,
    ) -> RdbResult<()> {
        session.check_timeout()?;
        let col_indices = meta
            .columns
            .iter()
            .map(|cname| {
                tbl.column_index(cname).ok_or_else(|| {
                    RdbError::undefined_column(format!("column \"{cname}\" does not exist"))
                })
            })
            .collect::<RdbResult<Vec<_>>>()?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.pin_store_for_database(root_db_id)?;
        let prefix = table_row_prefix(root_db_id, tbl.table_oid);
        if matches!(meta.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
            let col_idx = *col_indices
                .first()
                .ok_or_else(|| RdbError::syntax("vector index requires at least one column"))?;
            let dim = match tbl.columns[col_idx].col_type {
                RdbColumnType::Vector(Some(d)) => d as usize,
                RdbColumnType::Vector(None) => 0,
                _ => {
                    return Err(RdbError::datatype_mismatch(
                        "HNSW/SPFresh index requires a vector column",
                    ));
                }
            };
            let mut initial = Vec::new();
            self.visit_table_rows_stream(session, None, db, tbl, None, |k, vals| {
                if let RdbValue::Vector(vec) = &vals[col_idx] {
                    initial.push((k[prefix.len()..].to_vec(), vec.clone()));
                }
                Ok(ControlFlow::Continue(()))
            })?;
            session.check_timeout()?;
            self.vector_indexes.build_index(
                meta,
                dim,
                &initial,
                session.deadline(),
                &store,
                self.slab.as_ref(),
            )?;
        } else {
            let durability = self
                .store_router
                .durability_for_store(&store)
                .map_err(RdbError::from_model_error)?;
            let mut mutations = Vec::new();
            let mut seen_unique = std::collections::BTreeSet::new();
            self.visit_table_rows_stream(session, None, db, tbl, None, |k, vals| {
                let pk_bytes = k[prefix.len()..].to_vec();
                let idx_vals: Vec<RdbValue> =
                    col_indices.iter().map(|&i| vals[i].clone()).collect();
                if meta.unique && idx_vals.iter().any(RdbValue::is_null) {
                    return Ok(ControlFlow::Continue(()));
                }
                let enc_idx = encode_order_key(&idx_vals);
                session.check_timeout()?;
                if meta.unique && !seen_unique.insert(enc_idx.clone()) {
                    return Err(RdbError::unique_violation(format!(
                        "could not create unique index \"{}\": duplicate key",
                        meta.name
                    )));
                }
                let ik = index_entry_key(
                    root_db_id,
                    tbl.table_oid,
                    meta.index_oid,
                    &enc_idx,
                    if meta.unique { None } else { Some(&pk_bytes) },
                );
                mutations.push(LogicalMutation::Put(ik, pk_bytes));
                Ok(ControlFlow::Continue(()))
            })?;
            session.check_timeout()?;
            self.tx_manager.commit_ddl_mutations(
                &store,
                durability.as_ref(),
                Some(u64::from(meta.index_oid)),
                db.branch_id.as_deref(),
                &mutations,
            )?;
        }
        // Once the storage publication has started, complete catalog publication
        // rather than returning a cancellation for an already durable index.
        self.catalog.put_index(&session.cluster, meta)
    }

    /// Synthesize backing unique B-tree metadata for column-level and table-level
    /// UNIQUE constraints on a new (empty) table before catalog publication.
    pub(super) fn synthesize_unique_indexes_for_table(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
        tbl: &TableMeta,
    ) -> RdbResult<Vec<IndexMeta>> {
        let mut seen_col_sets: Vec<Vec<usize>> = Vec::new();
        if !tbl.primary_key_cols.is_empty() {
            seen_col_sets.push(tbl.primary_key_cols.clone());
        }
        let mut pending: Vec<(Option<String>, Vec<String>)> = Vec::new();
        for (idx, col) in tbl.columns.iter().enumerate() {
            session.check_timeout()?;
            if col.is_unique && !col.is_primary_key && !seen_col_sets.contains(&vec![idx]) {
                seen_col_sets.push(vec![idx]);
                pending.push((None, vec![col.name.clone()]));
            }
        }
        for con in &tbl.constraints {
            session.check_timeout()?;
            if let TableConstraint::Unique { name, columns } = con {
                let mut idxs = Vec::with_capacity(columns.len());
                for c in columns {
                    let pos = tbl.column_index(c).ok_or_else(|| {
                        RdbError::undefined_column(format!(
                            "UNIQUE constraint column \"{c}\" does not exist"
                        ))
                    })?;
                    idxs.push(pos);
                }
                if !idxs.is_empty() && !seen_col_sets.contains(&idxs) {
                    seen_col_sets.push(idxs);
                    let hint = (!name.is_empty()).then(|| name.clone());
                    pending.push((hint, columns.clone()));
                }
            }
        }
        if pending.is_empty() {
            return Ok(Vec::new());
        }
        let mut existing = self.catalog.list_indexes(db.db_id)?;
        let existing_count = existing.len();
        for (hint, cols) in pending {
            if let Some(meta) = self.prepare_backing_unique_index(
                session,
                db,
                tbl,
                hint.as_deref(),
                cols,
                &existing,
            )? {
                existing.push(meta);
            }
        }
        Ok(existing.split_off(existing_count))
    }

    /// Create and backfill a backing unique B-tree [`IndexMeta`] for a `UNIQUE` constraint.
    pub(super) fn create_backing_unique_index(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
        tbl: &TableMeta,
        hint_name: Option<&str>,
        columns: Vec<String>,
    ) -> RdbResult<()> {
        let existing = self.catalog.list_indexes(db.db_id)?;
        if let Some(meta) =
            self.prepare_backing_unique_index(session, db, tbl, hint_name, columns, &existing)?
        {
            self.build_and_publish_index(session, db, tbl, &meta)?;
        } else {
            session.check_timeout()?;
        }
        Ok(())
    }

    /// Reject `DROP INDEX` if removing `target` would leave any declared `UNIQUE`
    /// constraint on its owning table (resolved by `table_oid`) without a backing
    /// unique B-tree index or matching primary key.
    pub(super) fn ensure_index_not_last_unique_backing(
        &self,
        db_id: u32,
        target: &IndexMeta,
        all_indexes: &[IndexMeta],
    ) -> RdbResult<()> {
        if !target.unique || target.method != IndexMethod::BTree {
            return Ok(());
        }
        let Some(tbl) = self
            .catalog
            .list_tables(db_id)?
            .into_iter()
            .find(|t| t.table_oid == target.table_oid)
        else {
            return Ok(());
        };
        let is_last_backing = |cols: &[String]| {
            index_covers_unique_columns(target, tbl.table_oid, cols)
                && !primary_key_covers_unique_columns(&tbl, cols)
                && !all_indexes.iter().any(|other| {
                    other.index_oid != target.index_oid
                        && index_covers_unique_columns(other, tbl.table_oid, cols)
                })
        };
        for con in &tbl.constraints {
            if let TableConstraint::Unique { name, columns } = con
                && is_last_backing(columns)
            {
                let msg = if !name.is_empty() {
                    format!(
                        "cannot drop index \"{}\" because constraint \"{name}\" on table \"{}.{}\" requires it",
                        target.name, tbl.schema_name, tbl.name
                    )
                } else {
                    format!(
                        "cannot drop index \"{}\" because a UNIQUE constraint on ({}) of table \"{}.{}\" requires it",
                        target.name,
                        columns.join(", "),
                        tbl.schema_name,
                        tbl.name
                    )
                };
                return Err(RdbError::new(RdbErrorCode::DependentObjectsStillExist, msg));
            }
        }
        for col in &tbl.columns {
            if col.is_unique
                && !col.is_primary_key
                && is_last_backing(std::slice::from_ref(&col.name))
            {
                return Err(RdbError::new(
                    RdbErrorCode::DependentObjectsStillExist,
                    format!(
                        "cannot drop index \"{}\" because a UNIQUE constraint on ({}) of table \"{}.{}\" requires it",
                        target.name, col.name, tbl.schema_name, tbl.name
                    ),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn prepare_backing_unique_index(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
        tbl: &TableMeta,
        hint_name: Option<&str>,
        columns: Vec<String>,
        existing: &[IndexMeta],
    ) -> RdbResult<Option<IndexMeta>> {
        session.check_timeout()?;
        if columns.is_empty() {
            return Ok(None);
        }
        for cname in &columns {
            tbl.column_index(cname).ok_or_else(|| {
                RdbError::undefined_column(format!("column \"{cname}\" does not exist"))
            })?;
        }
        // Skip if an identical unique B-tree index already exists on these exact columns.
        let already_covered = existing
            .iter()
            .any(|ix| index_covers_unique_columns(ix, tbl.table_oid, &columns));
        if already_covered {
            return Ok(None);
        }

        let base_name = hint_name
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{}_{}_key", tbl.name, columns.join("_")));
        let mut idx_name = base_name.clone();
        let mut suffix = 1u32;
        while existing.iter().any(|ix| {
            ix.schema_name.eq_ignore_ascii_case(&tbl.schema_name)
                && ix.name.eq_ignore_ascii_case(&idx_name)
        }) {
            session.check_timeout()?;
            idx_name = format!("{base_name}_{suffix}");
            suffix = suffix.saturating_add(1);
        }

        let index_oid = self.catalog.alloc_oid(&session.cluster)?;
        Ok(Some(IndexMeta {
            index_oid,
            db_id: db.db_id,
            schema_name: tbl.schema_name.clone(),
            table_oid: tbl.table_oid,
            table_name: tbl.name.clone(),
            name: idx_name,
            unique: true,
            method: IndexMethod::BTree,
            columns,
            vector_op_class: None,
            created_at_ms: now_ms(),
        }))
    }

    pub(super) fn exec_create_extension(
        &self,
        session: &RdbSessionContext,
        name: &str,
        if_not_exists: bool,
    ) -> RdbResult<RdbQueryResult> {
        let lname = name.to_ascii_lowercase();
        let extension = crate::catalog::ExtensionMeta::supported(&lname)?;
        let mut db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;
        if db
            .extensions
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(&lname))
        {
            if if_not_exists {
                return Ok(empty_result(RdbCommandTag::CreateExtension, session.tx_id));
            }
            return Err(RdbError::duplicate_object(format!(
                "extension \"{name}\" already exists"
            )));
        }
        db.extensions.push(extension);
        self.catalog.put_database(&db)?;
        Ok(empty_result(RdbCommandTag::CreateExtension, session.tx_id))
    }
}
