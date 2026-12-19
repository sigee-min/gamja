//! Streaming per-statement result ceilings for single-table pushdown scans.

use crate::{
    exec::projection::PlainProjection,
    sql::ast::{Expr, SelectItem},
};
use contracts::rdb::{
    MAX_RDB_WIRE_FRAME_BYTES, RdbColumnMeta, RdbCommandTag, RdbQueryResult, RdbResult,
    RdbResultCap, RdbRow, RdbTxId, RdbValue, apply_rdb_result_cap, rdb_query_result_envelope_bytes,
    rdb_query_result_prefix_frame_bytes, rdb_row_encoded_bytes,
};

pub(crate) struct StreamCapConfig<'a> {
    pub(crate) cap_rows: Option<usize>,
    pub(crate) projection: &'a [SelectItem],
    pub(crate) cap: RdbResultCap,
}

impl StreamCapConfig<'_> {
    /// Resolve effective `(take_limit, stream_cap_rows)` from SQL `LIMIT` and `RdbResultCap::max_rows`.
    /// When SQL `LIMIT <= cap.max_rows`, no +1 truncation probe is needed.
    pub(crate) fn resolve_row_limits(
        sql_limit: Option<usize>,
        cap_max_rows: Option<usize>,
    ) -> (Option<usize>, Option<usize>) {
        match (sql_limit, cap_max_rows) {
            (None, None) => (None, None),
            (Some(sl), None) => (Some(sl), None),
            (None, Some(cr)) => (Some(cr), Some(cr)),
            (Some(sl), Some(cr)) if sl <= cr => (Some(sl), None),
            (Some(_), Some(cr)) => (Some(cr), Some(cr)),
        }
    }
}

pub(super) struct CappedProjection<'a> {
    pub(super) projection: PlainProjection<'a>,
    pub(super) rows: Vec<RdbRow>,
    cap: RdbResultCap,
    tx_id: Option<RdbTxId>,
    max_bytes: usize,
    min_envelope_bytes: usize,
    envelope_bytes: usize,
    rows_bytes: usize,
    frame_bytes: usize,
    // The longest fitting prefix strictly before the current row count.
    fitting_rows: usize,
    fitting_columns: Option<Vec<RdbColumnMeta>>,
}

impl<'a> CappedProjection<'a> {
    pub(super) fn new(
        projection: PlainProjection<'a>,
        cap: RdbResultCap,
        tx_id: Option<RdbTxId>,
    ) -> Self {
        let envelope_bytes =
            rdb_query_result_envelope_bytes(&projection.columns, &RdbCommandTag::Select(0), tx_id);
        Self {
            projection,
            rows: Vec::new(),
            cap,
            tx_id,
            max_bytes: cap
                .max_bytes
                .unwrap_or(MAX_RDB_WIRE_FRAME_BYTES)
                .min(MAX_RDB_WIRE_FRAME_BYTES),
            // Computed columns start with Text, which has a shortest serialized
            // type name and OID. Resolved input columns keep their original metadata.
            min_envelope_bytes: envelope_bytes,
            envelope_bytes,
            rows_bytes: 0,
            frame_bytes: envelope_bytes,
            fitting_rows: 0,
            fitting_columns: None,
        }
    }

    pub(super) fn push_candidate(&mut self, values: Vec<RdbValue>, within_query_mem: bool) -> bool {
        let rows_bytes = self
            .rows_bytes
            .saturating_add(usize::from(!self.rows.is_empty()))
            .saturating_add(rdb_row_encoded_bytes(&values));
        let row_count = (self.rows.len() + 1) as u64;
        let select = RdbCommandTag::Select(0);
        // Only stop when even the smallest possible envelope and shorter
        // truncated flag cannot fit. Later expression values may shrink the metadata.
        let min_frame_bytes = rdb_query_result_prefix_frame_bytes(
            self.min_envelope_bytes,
            rows_bytes,
            row_count,
            &select,
        );
        if min_frame_bytes.saturating_sub(1) > self.max_bytes {
            return false;
        }

        let columns = self.projection.inferred_columns(&values);
        let envelope_bytes = columns.as_ref().map_or(self.envelope_bytes, |columns| {
            rdb_query_result_envelope_bytes(columns, &select, self.tx_id)
        });
        let frame_bytes =
            rdb_query_result_prefix_frame_bytes(envelope_bytes, rows_bytes, row_count, &select);
        // Do not hold a tentative suffix past the working-memory ceiling; stop and let
        // `finish` restore the last fitting prefix with `truncated: true`.
        if !within_query_mem && frame_bytes.saturating_sub(1) > self.max_bytes {
            return false;
        }
        if self.frame_bytes.saturating_sub(1) <= self.max_bytes {
            self.fitting_rows = self.rows.len();
            self.fitting_columns = None;
        }
        if let Some(columns) = columns {
            let previous = std::mem::replace(&mut self.projection.columns, columns);
            self.fitting_columns.get_or_insert(previous);
        }
        self.envelope_bytes = envelope_bytes;
        self.rows_bytes = rows_bytes;
        self.frame_bytes = frame_bytes;
        self.rows.push(RdbRow { values });
        true
    }

    pub(super) fn finish(mut self, mut truncated: bool) -> RdbResult<RdbQueryResult> {
        let frame_bytes = self.frame_bytes.saturating_sub(usize::from(truncated));
        if frame_bytes > self.max_bytes && !self.rows.is_empty() {
            self.rows.truncate(self.fitting_rows);
            if let Some(columns) = self.fitting_columns {
                self.projection.columns = columns;
            }
            truncated = true;
        }
        let count = self.rows.len() as u64;
        let mut result = RdbQueryResult {
            columns: self.projection.columns,
            rows: self.rows,
            command_tag: RdbCommandTag::Select(count),
            rows_affected: count,
            tx_id: self.tx_id,
            truncated,
        };
        if result.rows.is_empty() {
            apply_rdb_result_cap(&mut result, self.cap)?;
        }
        Ok(result)
    }
}

pub(crate) fn expr_is_side_effect_free(expr: &Expr) -> bool {
    match expr {
        Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } => true,
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } | Expr::IsNull { expr, .. } => {
            expr_is_side_effect_free(expr)
        }
        Expr::Binary { left, right, .. } => {
            expr_is_side_effect_free(left) && expr_is_side_effect_free(right)
        }
        Expr::InList { expr, list, .. } => {
            expr_is_side_effect_free(expr) && list.iter().all(expr_is_side_effect_free)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            expr_is_side_effect_free(expr)
                && expr_is_side_effect_free(low)
                && expr_is_side_effect_free(high)
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_deref().is_none_or(expr_is_side_effect_free)
                && when_then
                    .iter()
                    .all(|(c, r)| expr_is_side_effect_free(c) && expr_is_side_effect_free(r))
                && else_expr.as_deref().is_none_or(expr_is_side_effect_free)
        }
        Expr::Array(elems) | Expr::Row(elems) => elems.iter().all(expr_is_side_effect_free),
        Expr::Aggregate(call) => match call {
            crate::sql::ast::AggCall::CountStar => true,
            crate::sql::ast::AggCall::Expr { expr, .. } => expr_is_side_effect_free(expr),
        },
        Expr::Function {
            schema, args, name, ..
        } => {
            schema
                .as_deref()
                .is_none_or(|s| s.eq_ignore_ascii_case("pg_catalog"))
                && !name.eq_ignore_ascii_case("nextval")
                && !name.eq_ignore_ascii_case("setval")
                && args.iter().all(expr_is_side_effect_free)
        }
    }
}
