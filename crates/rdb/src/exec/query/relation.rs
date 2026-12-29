//! Relation resolution, `AS OF SYSTEM TIME` parsing, and access-plan-backed scanning.

use super::{
    KeyedScanRows, MaterializedRelation, RelationRowLocks, RelationSchema, SelectExecCtx,
    columns_schema, eval_scalar_expr,
};
use crate::{
    catalog::{DatabaseMeta, IndexMeta, TableMeta},
    exec::{
        RdbEngine,
        pg_catalog::{VirtualTableData, scan_virtual_table},
        plan::{
            PlanExecSpec, PlanRequest, StreamCapConfig, expr_is_side_effect_free,
            order_by_matches_pk, plan_table_access,
        },
        table_eval_columns,
    },
    expr::{ColumnIndex, bind_expr_columns},
    sql::ast::{Expr, SelectItem, TableRef},
};
use contracts::{
    branch::AsOfPoint,
    rdb::{
        RdbError, RdbOutboxMessage, RdbQueryResult, RdbResult, RdbResultCap, RdbSessionContext,
        RdbValue,
    },
};

pub(crate) enum ResolvedRelation {
    Cte,
    Virtual(VirtualTableData),
    Table {
        tbl: TableMeta,
        indexes: Vec<IndexMeta>,
    },
}

pub(crate) fn relation_schema(rel: &ResolvedRelation, alias: &str) -> Option<RelationSchema> {
    match rel {
        ResolvedRelation::Cte => None,
        ResolvedRelation::Virtual(virt) => Some(columns_schema(alias, &virt.columns)),
        ResolvedRelation::Table { tbl, .. } => {
            Some((table_eval_columns(tbl, Some(alias)), tbl.column_types()))
        }
    }
}

#[derive(Default)]
pub(super) struct TableScanOpts<'a> {
    pub(super) plan_selection: Option<&'a Expr>,
    pub(super) inline_filter: Option<&'a Expr>,
    pub(super) can_pushdown_order_limit: bool,
    pub(super) sql_offset: usize,
    pub(super) sql_limit: Option<usize>,
    pub(super) result_cap: Option<RdbResultCap>,
    pub(super) allow_vector_topk: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FilterState {
    Unbound,
    Bound,
    Applied,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PagePushdown {
    None,
    LimitOnly,
    OrderAndLimit,
}

pub(super) enum TableScanOutcome {
    Streamed(RdbQueryResult),
    Materialized {
        rel: MaterializedRelation,
        filter: FilterState,
        page: PagePushdown,
    },
}

impl TableScanOutcome {
    fn unpushed(rel: MaterializedRelation, inline_filter: Option<&Expr>) -> RdbResult<Self> {
        let filter = match inline_filter {
            Some(pred) => {
                bind_expr_columns(pred, &mut ColumnIndex::new(&rel.columns))?;
                FilterState::Bound
            }
            None => FilterState::Unbound,
        };
        Ok(Self::Materialized {
            rel,
            filter,
            page: PagePushdown::None,
        })
    }
}

impl RdbEngine {
    pub(crate) fn resolve_table_ref(
        &self,
        session: &RdbSessionContext,
        db: &DatabaseMeta,
        tref: &TableRef,
        is_cte: bool,
        locking: bool,
    ) -> RdbResult<ResolvedRelation> {
        if tref.schema.is_none() && is_cte {
            reject_relation_as_of(tref, "CTE")?;
            return Ok(ResolvedRelation::Cte);
        }
        if let Some(virt) = scan_virtual_table(
            &self.catalog,
            &session.cluster,
            db,
            tref.schema.as_deref(),
            &tref.name,
        )? {
            reject_relation_as_of(tref, "virtual relation")?;
            if locking {
                return Err(RdbError::feature_not_supported(format!(
                    "FOR UPDATE/SHARE is not allowed with virtual relation \"{}\"",
                    tref.name
                )));
            }
            return Ok(ResolvedRelation::Virtual(virt));
        }
        let s = tref.schema.as_deref().unwrap_or(&session.schema);
        let tbl = self
            .catalog
            .get_table_exact(db.db_id, s, &tref.name)?
            .ok_or_else(|| {
                RdbError::undefined_table(format!("relation \"{s}.{}\" does not exist", tref.name))
            })?;
        let indexes = self
            .catalog
            .list_indexes_for_table(db.db_id, tbl.table_oid)?;
        Ok(ResolvedRelation::Table { tbl, indexes })
    }

    pub(super) fn scan_table_ref(
        &self,
        sctx: &SelectExecCtx<'_>,
        tref: &TableRef,
        resolved: ResolvedRelation,
        opts: &TableScanOpts<'_>,
        outbox: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<TableScanOutcome> {
        let alias = tref.alias.as_deref().unwrap_or(&tref.name);
        let (tbl, indexes) = match resolved {
            ResolvedRelation::Cte => {
                let cte = &sctx.ctes[&tref.name];
                let rel = MaterializedRelation {
                    columns: cte
                        .columns
                        .iter()
                        .map(|(_, c)| (Some(alias.to_owned()), c.clone()))
                        .collect(),
                    col_types: cte.col_types.clone(),
                    row_locks: None,
                    rows: cte.rows.clone(),
                };
                return TableScanOutcome::unpushed(rel, opts.inline_filter);
            }
            ResolvedRelation::Virtual(virt) => {
                let rel = MaterializedRelation::from_meta(alias, &virt.columns, virt.rows);
                return TableScanOutcome::unpushed(rel, opts.inline_filter);
            }
            ResolvedRelation::Table { tbl, indexes } => (tbl, indexes),
        };
        let columns = table_eval_columns(&tbl, Some(alias));
        let col_types = tbl.column_types();
        let root_db_id = sctx.db.parent_db_id.unwrap_or(sctx.db.db_id);
        let as_of = resolve_as_of_clause(
            tref.as_of_system_time.as_ref(),
            sctx.session,
            sctx.params,
            &self.config.region,
        )?;
        if let Some(pred) = opts.inline_filter {
            let mut lookup = ColumnIndex::new(&columns);
            bind_expr_columns(pred, &mut lookup)?;
        }

        let plan = plan_table_access(&PlanRequest {
            root_db_id,
            tbl: &tbl,
            alias: Some(alias),
            indexes: &indexes,
            selection: opts.plan_selection,
            projection: &sctx.stmt.projection,
            order_by: &sctx.stmt.order_by,
            limit: sctx.stmt.limit.as_ref(),
            offset: sctx.stmt.offset.as_ref(),
            allow_vector_topk: opts.allow_vector_topk,
            session: sctx.session,
            params: sctx.params,
            region: &self.config.region,
        })?;
        let pk_order_matched = !sctx.stmt.order_by.is_empty()
            && order_by_matches_pk(
                &sctx.stmt.order_by,
                &sctx.stmt.projection,
                &tbl,
                Some(alias),
            )
            && plan.scans_in_pk_order();
        let pushdown_order_limit =
            opts.can_pushdown_order_limit && (sctx.stmt.order_by.is_empty() || pk_order_matched);
        let streamable_cap = opts.result_cap.filter(|cap| {
            !cap.is_empty()
                && opts.inline_filter.is_none_or(expr_is_side_effect_free)
                && sctx.stmt.lock_mode.is_none()
                && sctx.stmt.projection.iter().all(|item| match item {
                    SelectItem::Expr { expr, .. } => expr_is_side_effect_free(expr),
                    _ => true,
                })
        });
        let (skip_offset, take_limit, stream_cap) = if !pushdown_order_limit {
            (0, None, None)
        } else if let Some(cap) = streamable_cap {
            let (take_limit, cap_rows) =
                StreamCapConfig::resolve_row_limits(opts.sql_limit, cap.max_rows);
            let cfg = StreamCapConfig {
                cap_rows,
                projection: &sctx.stmt.projection,
                cap,
            };
            (opts.sql_offset, take_limit, Some(cfg))
        } else {
            (opts.sql_offset, opts.sql_limit, None)
        };
        let spec = PlanExecSpec {
            tx_id: sctx.session.tx_id,
            db: sctx.db,
            root_db_id,
            tbl: &tbl,
            alias: Some(alias),
            as_of,
            filter: opts.inline_filter,
            skip_offset,
            take_limit,
            stream_cap,
            session: sctx.session,
            params: sctx.params,
        };
        let (row_locks, rows, streamed_result) = if sctx.track_locks {
            let ((row_keys, rows), streamed_result): (KeyedScanRows, _) =
                self.execute_access_plan(&plan, &spec, outbox)?;
            (
                Some(RelationRowLocks::from_single_table(row_keys)?),
                rows,
                streamed_result,
            )
        } else {
            let (rows, streamed_result): (Vec<Vec<RdbValue>>, _) =
                self.execute_access_plan(&plan, &spec, outbox)?;
            (None, rows, streamed_result)
        };
        if let Some(result) = streamed_result {
            return Ok(TableScanOutcome::Streamed(result));
        }
        Ok(TableScanOutcome::Materialized {
            rel: MaterializedRelation {
                columns,
                col_types,
                row_locks,
                rows,
            },
            filter: if opts.inline_filter.is_some() {
                FilterState::Applied
            } else {
                FilterState::Unbound
            },
            page: match (pushdown_order_limit, pk_order_matched) {
                (false, _) => PagePushdown::None,
                (true, false) => PagePushdown::LimitOnly,
                (true, true) => PagePushdown::OrderAndLimit,
            },
        })
    }
}

fn reject_relation_as_of(tref: &TableRef, kind: &str) -> RdbResult<()> {
    if tref.as_of_system_time.is_some() {
        return Err(RdbError::feature_not_supported(format!(
            "AS OF SYSTEM TIME is not supported on {kind} \"{}\"",
            tref.name
        )));
    }
    Ok(())
}

pub(super) fn resolve_as_of_clause(
    clause: Option<&Expr>,
    session: &RdbSessionContext,
    params: &[RdbValue],
    region: &str,
) -> RdbResult<Option<AsOfPoint>> {
    let Some(expr) = clause else {
        return Ok(session.as_of);
    };
    let invalid = |v: &dyn std::fmt::Display| {
        RdbError::invalid_text_rep(format!("invalid AS OF SYSTEM TIME value '{v}'"))
    };
    let ts_ms = |us: i64| {
        u64::try_from(us)
            .ok()
            .map(|u| AsOfPoint::TimestampMs(u / 1000))
    };
    let g = match eval_scalar_expr(expr, session, params, region)? {
        RdbValue::Int2(g) => i64::from(g),
        RdbValue::Int4(g) => i64::from(g),
        RdbValue::Int8(g) => g,
        RdbValue::Timestamp(us) | RdbValue::Timestamptz(us) => {
            return ts_ms(us)
                .map(Some)
                .ok_or_else(|| invalid(&model::time::format_rfc3339_utc_us(us)));
        }
        RdbValue::Text(s) => {
            let trimmed = s.trim();
            if let Ok(g) = trimmed.parse::<u64>() {
                return Ok(Some(AsOfPoint::Generation(g)));
            }
            return model::time::parse_rfc3339_utc_us(trimmed)
                .ok()
                .and_then(ts_ms)
                .map(Some)
                .ok_or_else(|| invalid(&s));
        }
        _ => {
            return Err(RdbError::invalid_text_rep(
                "AS OF SYSTEM TIME requires integer snapshot generation or RFC3339 timestamp",
            ));
        }
    };
    u64::try_from(g)
        .map(|g| Some(AsOfPoint::Generation(g)))
        .map_err(|_| invalid(&g))
}
