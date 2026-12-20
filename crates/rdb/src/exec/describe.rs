//! Metadata-only SQL `Describe` backed by the authoritative parser, catalog binder, and
//! static expression type inference without evaluating expressions, scanning rows, staging
//! outbox messages, or acquiring execution locks.

use super::{
    RdbEngine,
    projection::{PlainProjection, ProjectionValue},
    query::{
        RelationSchema, ResolvedRelation, relation_schema, validate_cte_names,
        validate_locking_stmt,
    },
    table_eval_columns,
};
use crate::{
    catalog::DatabaseMeta,
    expr::{BindScope, ColumnIndex, bind_expr_columns, bind_expr_in_scope},
    sql::{
        Statement,
        ast::{AggCall, AggFunc, BinaryOp, Expr, SelectItem, SelectStmt, UnaryOp},
        parse_sql_in_schema,
    },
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
        let ctx = self.statement_session(session, false, false)?;
        let schema = self.effective_schema_for_parse(&ctx);
        let stmt = parse_sql_in_schema(sql, &schema)?;
        let columns = match stmt {
            Statement::Select(sel) => {
                let mut ctes = BTreeMap::new();
                let mut db = None;
                self.describe_select(&ctx, &sel, param_oids, &mut ctes, &mut db)?
                    .into_column_metas()
            }
            Statement::Insert(ins) if !ins.returning.is_empty() => self.describe_returning(
                &ctx,
                ins.schema.as_deref(),
                &ins.table,
                None,
                &ins.returning,
                param_oids,
            )?,
            Statement::Update(upd) if !upd.returning.is_empty() => self.describe_returning(
                &ctx,
                upd.schema.as_deref(),
                &upd.table,
                upd.alias.as_deref(),
                &upd.returning,
                param_oids,
            )?,
            Statement::Delete(del) if !del.returning.is_empty() => self.describe_returning(
                &ctx,
                del.schema.as_deref(),
                &del.table,
                del.alias.as_deref(),
                &del.returning,
                param_oids,
            )?,
            Statement::Show(name) => vec![RdbColumnMeta::simple(name, RdbColumnType::Text, false)],
            Statement::Explain(_) => {
                vec![RdbColumnMeta::simple(
                    "QUERY PLAN",
                    RdbColumnType::Text,
                    false,
                )]
            }
            _ => Vec::new(),
        };
        Ok(RdbDescribeResp {
            param_oids: param_oids.to_vec(),
            columns,
        })
    }

    fn describe_returning(
        &self,
        session: &RdbSessionContext,
        schema: Option<&str>,
        table: &str,
        alias: Option<&str>,
        returning: &[SelectItem],
        param_oids: &[u32],
    ) -> RdbResult<Vec<RdbColumnMeta>> {
        let (_, tbl, _) = self.resolve_table_and_indexes(session, schema, table)?;
        let cols = table_eval_columns(&tbl, alias);
        let types = tbl.column_types();
        describe_projection(returning, &cols, &types, param_oids)
    }

    fn describe_select(
        &self,
        session: &RdbSessionContext,
        stmt: &SelectStmt,
        param_oids: &[u32],
        ctes: &mut BTreeMap<String, RelationSchema>,
        db_slot: &mut Option<DatabaseMeta>,
    ) -> RdbResult<DescribedSelect> {
        if session.read_only && stmt.lock_mode.is_some() {
            return Err(RdbError::read_only_transaction());
        }
        let mut saved = Vec::new();
        let res = (|| {
            if !stmt.ctes.is_empty() {
                validate_cte_names(&stmt.ctes)?;
                saved.reserve(stmt.ctes.len());
                for cte in &stmt.ctes {
                    let meta =
                        self.describe_select(session, &cte.query, param_oids, ctes, db_slot)?;
                    let cols = meta
                        .0
                        .iter()
                        .map(|c| (Some(cte.name.clone()), c.name.clone()))
                        .collect();
                    let types = meta.0.iter().map(|c| c.col_type.clone()).collect();
                    let key = cte.name.clone();
                    saved.push((key.clone(), ctes.insert(key, (cols, types))));
                }
            }
            let is_cte = |name: &str| ctes.contains_key(name);
            validate_locking_stmt(stmt, session, is_cte)?;
            let (mut cols, mut types) = (Vec::new(), Vec::new());
            if let Some(base_ref) = stmt.from.first() {
                let db = match db_slot.as_ref() {
                    Some(db) => db,
                    None => db_slot.insert(
                        self.catalog
                            .require_database(&session.cluster, &session.database)?,
                    ),
                };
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
                let (base_cols, base_types) = resolve_schema(base_ref)?;
                cols = base_cols;
                types = base_types;
                for join in &stmt.joins {
                    let (rhs_cols, rhs_types) = resolve_schema(&join.table)?;
                    if let Some(pred) = join.on.as_ref() {
                        let rhs_alias = join.table.alias.as_deref().unwrap_or(&join.table.name);
                        let mut lhs_idx = ColumnIndex::new(&cols);
                        let mut rhs_idx = ColumnIndex::new(&rhs_cols);
                        let mut scope = BindScope::Pair {
                            lhs: &mut lhs_idx,
                            rhs: &mut rhs_idx,
                            rhs_alias: Some(rhs_alias),
                        };
                        bind_expr_in_scope(pred, &mut scope)?;
                    }
                    cols.extend(rhs_cols);
                    types.extend(rhs_types);
                }
            }
            if let Some(pred) = &stmt.selection {
                bind_expr_columns(pred, &mut ColumnIndex::new(&cols))?;
            }
            describe_projection(&stmt.projection, &cols, &types, param_oids).map(DescribedSelect)
        })();
        for (key, prev) in saved.into_iter().rev() {
            if let Some(schema) = prev {
                ctes.insert(key, schema);
            } else {
                ctes.remove(&key);
            }
        }
        res
    }
}

struct DescribedSelect(Vec<RdbColumnMeta>);

impl DescribedSelect {
    fn into_column_metas(self) -> Vec<RdbColumnMeta> {
        self.0
    }
}

fn describe_projection(
    items: &[SelectItem],
    input_columns: &[(Option<String>, String)],
    input_types: &[RdbColumnType],
    param_oids: &[u32],
) -> RdbResult<Vec<RdbColumnMeta>> {
    let mut proj = PlainProjection::new(items, input_columns, input_types)?;
    let mut lookup = ColumnIndex::new(input_columns);
    let updates: Vec<(usize, RdbColumnType)> = proj
        .values()
        .iter()
        .enumerate()
        .filter_map(|(idx, source)| match source {
            ProjectionValue::Expr {
                expr,
                infer_type: true,
            } => Some((
                idx,
                infer_expr_type(expr, input_types, &mut lookup, param_oids),
            )),
            _ => None,
        })
        .collect();
    for (idx, ty) in updates {
        proj.columns[idx].type_oid = ty.pg_type_oid();
        proj.columns[idx].col_type = ty;
    }
    Ok(proj.columns)
}

fn infer_expr_type(
    expr: &Expr,
    input_types: &[RdbColumnType],
    lookup: &mut ColumnIndex<'_>,
    param_oids: &[u32],
) -> RdbColumnType {
    match expr {
        Expr::Literal(v) if !v.is_null() => v.inferred_type(),
        Expr::Literal(_) => RdbColumnType::Text,
        Expr::Param(idx) => param_oids
            .get(idx.saturating_sub(1))
            .copied()
            .and_then(pg_oid_to_column_type)
            .unwrap_or(RdbColumnType::Text),
        Expr::Column { table, name } => lookup
            .resolve(table.as_deref(), name)
            .and_then(|i| input_types.get(i).cloned())
            .unwrap_or(RdbColumnType::Text),
        Expr::Cast { target, .. } => target.clone(),
        Expr::IsNull { .. } | Expr::InList { .. } | Expr::Between { .. } => RdbColumnType::Bool,
        Expr::Unary { op, expr } => match op {
            UnaryOp::Not => RdbColumnType::Bool,
            UnaryOp::Pos | UnaryOp::Neg => infer_expr_type(expr, input_types, lookup, param_oids),
        },
        Expr::Binary { left, op, right } => match op {
            BinaryOp::Or
            | BinaryOp::And
            | BinaryOp::Eq
            | BinaryOp::NotEq
            | BinaryOp::Lt
            | BinaryOp::LtEq
            | BinaryOp::Gt
            | BinaryOp::GtEq
            | BinaryOp::Like
            | BinaryOp::ILike => RdbColumnType::Bool,
            BinaryOp::Concat | BinaryOp::JsonArrowText => RdbColumnType::Text,
            BinaryOp::JsonArrow => RdbColumnType::Jsonb,
            BinaryOp::VecL2 | BinaryOp::VecCosine | BinaryOp::VecInner => RdbColumnType::Float8,
            BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
                let lt = infer_expr_type(left, input_types, lookup, param_oids);
                let rt = infer_expr_type(right, input_types, lookup, param_oids);
                let is_int = |t: &RdbColumnType| {
                    matches!(
                        t,
                        RdbColumnType::Int2 | RdbColumnType::Int4 | RdbColumnType::Int8
                    )
                };
                if is_int(&lt) && is_int(&rt) {
                    RdbColumnType::Int8
                } else if (lt == RdbColumnType::Numeric || rt == RdbColumnType::Numeric)
                    && (is_int(&lt) || lt == RdbColumnType::Numeric)
                    && (is_int(&rt) || rt == RdbColumnType::Numeric)
                {
                    RdbColumnType::Numeric
                } else {
                    RdbColumnType::Float8
                }
            }
        },
        Expr::Case {
            when_then,
            else_expr,
            ..
        } => when_then
            .iter()
            .map(|(_, e)| e)
            .chain(else_expr.as_deref())
            .find(|e| !matches!(e, Expr::Literal(v) if v.is_null()))
            .map_or(RdbColumnType::Text, |e| {
                infer_expr_type(e, input_types, lookup, param_oids)
            }),
        Expr::Aggregate(call) => match call {
            AggCall::CountStar
            | AggCall::Expr {
                func: AggFunc::Count,
                ..
            } => RdbColumnType::Int8,
            AggCall::Expr {
                func: AggFunc::Avg,
                expr,
                ..
            } => {
                if infer_expr_type(expr, input_types, lookup, param_oids) == RdbColumnType::Numeric
                {
                    RdbColumnType::Numeric
                } else {
                    RdbColumnType::Float8
                }
            }
            AggCall::Expr {
                func: AggFunc::Sum,
                expr,
                ..
            } => match infer_expr_type(expr, input_types, lookup, param_oids) {
                RdbColumnType::Int2 | RdbColumnType::Int4 | RdbColumnType::Int8 => {
                    RdbColumnType::Int8
                }
                RdbColumnType::Numeric => RdbColumnType::Numeric,
                _ => RdbColumnType::Float8,
            },
            AggCall::Expr {
                func: AggFunc::Min | AggFunc::Max,
                expr,
                ..
            } => infer_expr_type(expr, input_types, lookup, param_oids),
        },
        Expr::Function { name, args, .. } => match name.to_ascii_lowercase().as_str() {
            "now" | "clock_timestamp" | "statement_timestamp" | "transaction_timestamp" => {
                RdbColumnType::Timestamptz
            }
            "char_length" | "character_length" | "length" | "octet_length" => RdbColumnType::Int4,
            "coalesce" | "nullif" | "abs" => args
                .iter()
                .find(|e| !matches!(e, Expr::Literal(v) if v.is_null()))
                .map_or(RdbColumnType::Text, |e| {
                    infer_expr_type(e, input_types, lookup, param_oids)
                }),
            _ => RdbColumnType::Text,
        },
        Expr::Array(elems) => {
            let elem = elems
                .iter()
                .find(|e| !matches!(e, Expr::Literal(v) if v.is_null()))
                .map_or(RdbColumnType::Text, |e| {
                    infer_expr_type(e, input_types, lookup, param_oids)
                });
            RdbColumnType::Array(Box::new(elem))
        }
        Expr::Row(_) => RdbColumnType::Text,
    }
}

fn pg_oid_to_column_type(oid: u32) -> Option<RdbColumnType> {
    Some(match oid {
        16 => RdbColumnType::Bool,
        17 => RdbColumnType::Bytea,
        20 => RdbColumnType::Int8,
        21 => RdbColumnType::Int2,
        23 => RdbColumnType::Int4,
        25 => RdbColumnType::Text,
        700 => RdbColumnType::Float4,
        701 => RdbColumnType::Float8,
        1114 => RdbColumnType::Timestamp,
        1184 => RdbColumnType::Timestamptz,
        1700 => RdbColumnType::Numeric,
        2950 => RdbColumnType::Uuid,
        3802 => RdbColumnType::Jsonb,
        16385 => RdbColumnType::Vector(None),
        1000 => RdbColumnType::Array(Box::new(RdbColumnType::Bool)),
        1005 => RdbColumnType::Array(Box::new(RdbColumnType::Int2)),
        1007 => RdbColumnType::Array(Box::new(RdbColumnType::Int4)),
        1009 => RdbColumnType::Array(Box::new(RdbColumnType::Text)),
        1016 => RdbColumnType::Array(Box::new(RdbColumnType::Int8)),
        1021 => RdbColumnType::Array(Box::new(RdbColumnType::Float4)),
        1022 => RdbColumnType::Array(Box::new(RdbColumnType::Float8)),
        _ => return None,
    })
}
