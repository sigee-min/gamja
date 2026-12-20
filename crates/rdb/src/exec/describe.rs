//! Metadata-only SQL `Describe` backed by the authoritative parser, catalog binder, and
//! [`PlainProjection`] without evaluating expressions, scanning rows, staging outbox messages,
//! or acquiring execution locks.

use super::{
    RdbEngine,
    projection::PlainProjection,
    query::{
        RelationSchema, ResolvedRelation, bind_select, columns_schema, relation_schema,
        restore_cte_entries, validate_cte_names, validate_locking_stmt,
    },
    table_eval_columns,
    transaction::StatementSession,
};
use crate::{
    catalog::DatabaseMeta,
    expr::{BindScope, ColumnIndex, bind_expr_columns, bind_expr_in_scope},
    sql::{Statement, ast::SelectStmt, parse_sql_in_schema},
};
use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbDescribeResp, RdbError, RdbResult, RdbSessionContext,
};
use std::collections::BTreeMap;

impl RdbEngine {
    pub(super) fn describe_statement_inner(
        &self,
        session: &RdbSessionContext,
        sql: &str,
        param_oids: &[u32],
    ) -> RdbResult<RdbDescribeResp> {
        let _ = self.reap_idle_transactions();
        let ctx = self
            .statement_session(session, false, false)?
            .with_param_oids(param_oids);
        let stmt = parse_sql_in_schema(sql, &self.effective_schema_for_parse(&ctx))?;
        let dml = match &stmt {
            Statement::Insert(s) => Some((s.schema.as_deref(), &s.table, None, &s.returning)),
            Statement::Update(s) => Some((
                s.schema.as_deref(),
                &s.table,
                s.alias.as_deref(),
                &s.returning,
            )),
            Statement::Delete(s) => Some((
                s.schema.as_deref(),
                &s.table,
                s.alias.as_deref(),
                &s.returning,
            )),
            _ => None,
        };
        let columns = if let Statement::Select(sel) = &stmt {
            self.describe_select(&ctx, sel, &mut BTreeMap::new(), &mut None)?
        } else if let Some((schema, table, alias, ret)) = dml.filter(|d| !d.3.is_empty()) {
            let (_, tbl, _) = self.resolve_table_and_indexes(&ctx, schema, table)?;
            let (cols, types) = (table_eval_columns(&tbl, alias), tbl.column_types());
            PlainProjection::new(ret, &cols, &types, ctx.param_oids())?.columns
        } else if let Statement::Show(name) = &stmt {
            vec![RdbColumnMeta::simple(name, RdbColumnType::Text, false)]
        } else if matches!(stmt, Statement::Explain(_)) {
            vec![RdbColumnMeta::simple(
                "QUERY PLAN",
                RdbColumnType::Text,
                false,
            )]
        } else {
            Vec::new()
        };
        Ok(RdbDescribeResp {
            param_oids: param_oids.to_vec(),
            columns,
        })
    }

    fn describe_select(
        &self,
        session: &StatementSession<'_>,
        stmt: &SelectStmt,
        ctes: &mut BTreeMap<String, RelationSchema>,
        db_slot: &mut Option<DatabaseMeta>,
    ) -> RdbResult<Vec<RdbColumnMeta>> {
        if session.read_only && stmt.lock_mode.is_some() {
            return Err(RdbError::read_only_transaction());
        }
        let mut saved = Vec::new();
        let res = (|| {
            if !stmt.ctes.is_empty() {
                validate_cte_names(&stmt.ctes)?;
                saved.reserve(stmt.ctes.len());
                for cte in &stmt.ctes {
                    let meta = self.describe_select(session, &cte.query, ctes, db_slot)?;
                    let key = cte.name.clone();
                    let schema = columns_schema(&key, &meta);
                    saved.push((key.clone(), ctes.insert(key, schema)));
                }
            }
            let is_cte = |name: &str| ctes.contains_key(name);
            validate_locking_stmt(stmt, session, is_cte)?;
            let (mut cols, mut types) = (Vec::new(), Vec::new());
            if let Some(base_ref) = stmt.from.first() {
                let db = self.resolve_explain_db(session, db_slot)?;
                let locking = stmt.lock_mode.is_some();
                let resolve_schema =
                    |tref: &crate::sql::ast::TableRef| -> RdbResult<RelationSchema> {
                        let rel =
                            self.resolve_table_ref(session, db, tref, is_cte(&tref.name), locking)?;
                        let alias = tref.alias.as_deref().unwrap_or(&tref.name);
                        match rel {
                            ResolvedRelation::Cte => {
                                let (c, t) = &ctes[&tref.name];
                                let aliased = c
                                    .iter()
                                    .map(|(_, name)| (Some(alias.to_owned()), name.clone()))
                                    .collect();
                                Ok((aliased, t.clone()))
                            }
                            other => Ok(relation_schema(&other, alias).unwrap_or_default()),
                        }
                    };
                (cols, types) = resolve_schema(base_ref)?;
                for join in &stmt.joins {
                    let (rhs_cols, rhs_types) = resolve_schema(&join.table)?;
                    if let Some(pred) = join.on.as_ref() {
                        let rhs_alias = join.table.alias.as_deref().unwrap_or(&join.table.name);
                        let (mut lhs_idx, mut rhs_idx) =
                            (ColumnIndex::new(&cols), ColumnIndex::new(&rhs_cols));
                        bind_expr_in_scope(
                            pred,
                            &mut BindScope::Pair {
                                lhs: &mut lhs_idx,
                                rhs: &mut rhs_idx,
                                rhs_alias: Some(rhs_alias),
                            },
                        )?;
                    }
                    cols.extend(rhs_cols);
                    types.extend(rhs_types);
                }
            }
            if let Some(pred) = &stmt.selection {
                bind_expr_columns(pred, &mut ColumnIndex::new(&cols))?;
            }
            bind_select(
                stmt,
                &cols,
                &types,
                session.param_oids(),
                None,
                !stmt.order_by.is_empty(),
            )
            .map(|b| b.projection.columns)
        })();
        restore_cte_entries(ctes, saved);
        res
    }
}
