//! SQL expression evaluator supporting arithmetic, 3-valued boolean logic, `IN`/`BETWEEN`/`LIKE`,
//! `CASE WHEN`, JSONB `->`/`->>`, `pgvector` `<->`/`<=>`/`<#>`, `COALESCE`, `NOW()`,
//! `aws_commons.create_sqs_queue_arn`, and `aws_sqs.send_message` transactional outbox staging.

pub mod cast;
mod immutable;
pub mod jsonb;
mod operators;

use crate::sql::ast::{AggCall, BinaryOp, Expr};
use cast::{cast_value, compare_values, like_match};
use contracts::rdb::{RdbError, RdbOutboxMessage, RdbResult, RdbSessionContext, RdbValue};
pub(crate) use immutable::validate_immutable_expr;
use jsonb::eval_jsonb_arrow;
pub use operators::as_bool;
use operators::{
    NumericUnaryOp, eval_logic, eval_numeric_unary, eval_row_comparison, eval_scalar_binary,
    eval_unary, undefined_function,
};
use std::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

/// Bound column metadata + values for evaluating expressions against a row (or joined row).
pub struct EvalRow<'a> {
    pub columns: &'a [(Option<String>, String)],
    pub values: &'a [RdbValue],
}

impl<'a> EvalRow<'a> {
    pub fn empty() -> Self {
        Self {
            columns: &[],
            values: &[],
        }
    }

    pub fn lookup(&self, table: Option<&str>, col: &str) -> RdbResult<RdbValue> {
        lookup_split(
            &mut RowLookup::Cols(self.columns),
            self.values,
            &[],
            table,
            col,
        )
        .cloned()
    }
}

enum RowLookup<'a, 'b> {
    Cols(&'a [(Option<String>, String)]),
    Aliased(&'b mut ColumnIndex<'a>, &'a str, &'a str),
}

fn lookup_split<'a>(
    lookup: &mut RowLookup<'_, '_>,
    left: &'a [RdbValue],
    right: &'a [RdbValue],
    table: Option<&str>,
    col: &str,
) -> RdbResult<&'a RdbValue> {
    match lookup {
        RowLookup::Cols(cols) => resolve_column_index(cols, table, col).and_then(|i| {
            left.get(i)
                .or_else(|| right.get(i.checked_sub(left.len())?))
        }),
        RowLookup::Aliased(index, left_alias, right_alias) => {
            let target = match table {
                None => left,
                Some(t) if t.eq_ignore_ascii_case(left_alias) => left,
                Some(t) if !right.is_empty() && t.eq_ignore_ascii_case(right_alias) => right,
                Some(_) => return Err(undefined_column(table, col)),
            };
            index.resolve(None, col).and_then(|i| target.get(i))
        }
    }
    .ok_or_else(|| undefined_column(table, col))
}

#[inline]
fn column_matches(qualifier: Option<&str>, name: &str, table: Option<&str>, col: &str) -> bool {
    name.eq_ignore_ascii_case(col)
        && table.is_none_or(|t| qualifier.is_some_and(|q| q.eq_ignore_ascii_case(t)))
}

#[inline]
fn hash_folded(seed: u64, table: Option<&str>, col: &str) -> u64 {
    const PRIME: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = seed;
    for s in table.into_iter().chain(std::iter::once(col)) {
        for &b in s.as_bytes() {
            h = (h ^ u64::from(b.to_ascii_lowercase())).wrapping_mul(PRIME);
        }
        h = (h ^ 0xff).wrapping_mul(PRIME);
    }
    h ^ (h >> 32)
}

pub(crate) fn undefined_column(table: Option<&str>, col: &str) -> RdbError {
    let message = match table {
        Some(t) => format!("column \"{t}.{col}\" does not exist"),
        None => format!("column \"{col}\" does not exist"),
    };
    RdbError::undefined_column(message)
}

pub(crate) fn resolve_column_index(
    columns: &[(Option<String>, String)],
    table: Option<&str>,
    col: &str,
) -> Option<usize> {
    columns
        .iter()
        .position(|(qualifier, name)| column_matches(qualifier.as_deref(), name, table, col))
}

#[derive(Clone, Copy)]
enum Columns<'a> {
    Eval(&'a [(Option<String>, String)]),
    Table(&'a [crate::catalog::ColumnDef]),
}

impl<'a> Columns<'a> {
    #[inline]
    fn len(self) -> usize {
        match self {
            Self::Eval(cols) => cols.len(),
            Self::Table(cols) => cols.len(),
        }
    }

    #[inline]
    fn get(self, idx: usize) -> (Option<&'a str>, &'a str) {
        match self {
            Self::Eval(cols) => {
                let (q, n) = &cols[idx];
                (q.as_deref(), n.as_str())
            }
            Self::Table(cols) => (None, cols[idx].name.as_str()),
        }
    }

    #[inline]
    fn position(self, table: Option<&str>, col: &str) -> Option<usize> {
        match self {
            Self::Eval(cols) => resolve_column_index(cols, table, col),
            Self::Table(cols) => cols
                .iter()
                .position(|c| column_matches(None, &c.name, table, col)),
        }
    }
}

struct SlotTable {
    seed: u64,
    slots: Vec<usize>,
}

impl SlotTable {
    fn build(columns: Columns<'_>, qualified: bool) -> Self {
        let seed = RandomState::new().hash_one(0u64);
        let cap = columns.len().saturating_mul(2).next_power_of_two();
        let mask = cap - 1;
        let mut slots = vec![0usize; cap];
        for idx in 0..columns.len() {
            let (qualifier, name) = columns.get(idx);
            let table = if qualified {
                let Some(q) = qualifier else {
                    continue;
                };
                Some(q)
            } else {
                None
            };
            let mut pos = (hash_folded(seed, table, name) as usize) & mask;
            loop {
                let entry = slots[pos];
                if entry == 0 {
                    slots[pos] = idx + 1;
                    break;
                }
                let (pq, pn) = columns.get(entry - 1);
                if column_matches(pq, pn, table, name) {
                    break;
                }
                pos = (pos + 1) & mask;
            }
        }
        Self { seed, slots }
    }

    fn get(&self, columns: Columns<'_>, table: Option<&str>, col: &str) -> Option<usize> {
        let mask = self.slots.len() - 1;
        let mut pos = (hash_folded(self.seed, table, col) as usize) & mask;
        loop {
            let entry = self.slots[pos];
            if entry == 0 {
                return None;
            }
            let idx = entry - 1;
            let (q, n) = columns.get(idx);
            if column_matches(q, n, table, col) {
                return Some(idx);
            }
            pos = (pos + 1) & mask;
        }
    }
}

/// Per-binding column resolver using ASCII-insensitive first-match semantics.
/// Stays allocation-free for tiny or narrow bindings and lazily indexes wide repeated lookups.
pub(crate) struct ColumnIndex<'a> {
    columns: Columns<'a>,
    unqual_budget: usize,
    qual_budget: usize,
    by_name: Option<SlotTable>,
    by_qualified: Option<SlotTable>,
}

impl<'a> ColumnIndex<'a> {
    const MIN_INDEX_COLS: usize = 16;
    const LINEAR_LOOKUPS: usize = 2;

    pub(crate) fn new(columns: &'a [(Option<String>, String)]) -> Self {
        Self::with_columns(Columns::Eval(columns))
    }

    pub(crate) fn for_table(columns: &'a [crate::catalog::ColumnDef]) -> Self {
        Self::with_columns(Columns::Table(columns))
    }

    fn with_columns(columns: Columns<'a>) -> Self {
        let budget = if columns.len() >= Self::MIN_INDEX_COLS {
            Self::LINEAR_LOOKUPS
        } else {
            usize::MAX
        };
        Self {
            columns,
            unqual_budget: budget,
            qual_budget: budget,
            by_name: None,
            by_qualified: None,
        }
    }

    pub(crate) fn resolve(&mut self, table: Option<&str>, col: &str) -> Option<usize> {
        let (budget, slot_table, qualified) = match table {
            Some(_) => (&mut self.qual_budget, &mut self.by_qualified, true),
            None => (&mut self.unqual_budget, &mut self.by_name, false),
        };
        if *budget > 0 {
            *budget -= 1;
            return self.columns.position(table, col);
        }
        let tbl = slot_table.get_or_insert_with(|| SlotTable::build(self.columns, qualified));
        tbl.get(self.columns, table, col)
    }
}

/// Evaluation context carrying bound `$N` parameters, session metadata, region, and outbox collector.
pub struct EvalContext<'a> {
    pub session: &'a RdbSessionContext,
    pub params: &'a [RdbValue],
    pub region: &'a str,
    pub outbox: &'a mut Vec<RdbOutboxMessage>,
}

pub(crate) type AggEvalFn<'a> =
    dyn FnMut(&AggCall, &mut EvalContext<'_>) -> RdbResult<RdbValue> + 'a;

pub(crate) type BoundExprFn<'a> = dyn Fn(&Expr) -> Option<RdbValue> + 'a;

/// Evaluate `expr` against `row` and `ctx`.
pub fn eval_expr(expr: &Expr, row: &EvalRow<'_>, ctx: &mut EvalContext<'_>) -> RdbResult<RdbValue> {
    eval_expr_joined(expr, row.columns, row.values, &[], ctx)
}

/// Evaluate `expr` against split left/right row slices without materializing a combined row.
pub(crate) fn eval_expr_joined(
    expr: &Expr,
    columns: &[(Option<String>, String)],
    left: &[RdbValue],
    right: &[RdbValue],
    ctx: &mut EvalContext<'_>,
) -> RdbResult<RdbValue> {
    Evaluator {
        lookup: RowLookup::Cols(columns),
        left,
        right,
        ctx,
        resolve_bound: None,
        agg: None,
    }
    .eval(expr)
}

/// Evaluate `expr` against split left/right rows sharing a table schema via `index`.
pub(crate) fn eval_expr_aliased<'a>(
    expr: &Expr,
    index: &mut ColumnIndex<'a>,
    left_alias: &'a str,
    right_alias: &'a str,
    left: &[RdbValue],
    right: &[RdbValue],
    ctx: &mut EvalContext<'_>,
) -> RdbResult<RdbValue> {
    Evaluator {
        lookup: RowLookup::Aliased(index, left_alias, right_alias),
        left,
        right,
        ctx,
        resolve_bound: None,
        agg: None,
    }
    .eval(expr)
}

/// Evaluate `expr` using scalar semantics while resolving aggregate calls via `eval_agg`
/// and optional prebound subtrees via `resolve_bound`.
pub(crate) fn eval_expr_with_agg(
    expr: &Expr,
    row: &EvalRow<'_>,
    ctx: &mut EvalContext<'_>,
    resolve_bound: Option<&BoundExprFn<'_>>,
    eval_agg: &mut AggEvalFn<'_>,
) -> RdbResult<RdbValue> {
    Evaluator {
        lookup: RowLookup::Cols(row.columns),
        left: row.values,
        right: &[],
        ctx,
        resolve_bound,
        agg: Some(eval_agg),
    }
    .eval(expr)
}

struct Evaluator<'a, 'b, 'v, 'ctx, 'agg, 'bound> {
    lookup: RowLookup<'a, 'b>,
    left: &'v [RdbValue],
    right: &'v [RdbValue],
    ctx: &'v mut EvalContext<'ctx>,
    resolve_bound: Option<&'v BoundExprFn<'bound>>,
    agg: Option<&'v mut AggEvalFn<'agg>>,
}

impl Evaluator<'_, '_, '_, '_, '_, '_> {
    fn eval(&mut self, expr: &Expr) -> RdbResult<RdbValue> {
        if let Some(val) = self.resolve_bound.and_then(|f| f(expr)) {
            return Ok(val);
        }
        match expr {
            Expr::Literal(v) => Ok(v.clone()),
            Expr::Param(idx) => self
                .ctx
                .params
                .get(idx.saturating_sub(1))
                .cloned()
                .ok_or_else(|| {
                    RdbError::invalid_text_rep(format!("missing bind parameter ${idx}"))
                }),
            Expr::Column { table, name } => lookup_split(
                &mut self.lookup,
                self.left,
                self.right,
                table.as_deref(),
                name,
            )
            .cloned(),
            Expr::Unary { op, expr } => eval_unary(*op, self.eval(expr)?),
            Expr::IsNull { expr, negated } => {
                Ok(RdbValue::Bool(self.eval(expr)?.is_null() != *negated))
            }
            Expr::Cast { expr, target } => {
                let v = self.eval(expr)?;
                cast_value(&v, target)
            }
            Expr::InList {
                expr,
                list,
                negated,
            } => {
                let lhs = self.eval(expr)?;
                if lhs.is_null() {
                    return Ok(RdbValue::Null);
                }
                let mut saw_null = false;
                for item in list {
                    let rhs = self.eval(item)?;
                    if rhs.is_null() {
                        saw_null = true;
                        continue;
                    }
                    if compare_values(&lhs, &rhs) == Ordering::Equal {
                        return Ok(RdbValue::Bool(!*negated));
                    }
                }
                Ok(if saw_null {
                    RdbValue::Null
                } else {
                    RdbValue::Bool(*negated)
                })
            }
            Expr::Between {
                expr,
                low,
                high,
                negated,
            } => {
                let (v, lo, hi) = (self.eval(expr)?, self.eval(low)?, self.eval(high)?);
                let ge = (!v.is_null() && !lo.is_null())
                    .then(|| compare_values(&v, &lo) != Ordering::Less);
                let le = (!v.is_null() && !hi.is_null())
                    .then(|| compare_values(&v, &hi) != Ordering::Greater);
                Ok(
                    eval_logic(BinaryOp::And, ge, le).map_or(RdbValue::Null, |inside| {
                        RdbValue::Bool(if *negated { !inside } else { inside })
                    }),
                )
            }
            Expr::Case {
                operand,
                when_then,
                else_expr,
            } => {
                let op_val = operand.as_deref().map(|e| self.eval(e)).transpose()?;
                for (cond, result) in when_then {
                    let matched = match &op_val {
                        Some(ov) => {
                            let cv = self.eval(cond)?;
                            !ov.is_null()
                                && !cv.is_null()
                                && compare_values(ov, &cv) == Ordering::Equal
                        }
                        None => as_bool(&self.eval(cond)?)? == Some(true),
                    };
                    if matched {
                        return self.eval(result);
                    }
                }
                else_expr
                    .as_deref()
                    .map_or(Ok(RdbValue::Null), |e| self.eval(e))
            }
            Expr::Array(elems) => Ok(RdbValue::Array(
                elems
                    .iter()
                    .map(|e| self.eval(e))
                    .collect::<RdbResult<_>>()?,
            )),
            Expr::Row(_) => Err(RdbError::feature_not_supported(
                "row-value constructors are only supported in comparisons",
            )),
            Expr::Binary { left, op, right } => self.eval_binary(*op, left, right),
            Expr::Aggregate(call) => {
                if let Some(hook) = self.agg.as_deref_mut() {
                    return hook(call, self.ctx);
                }
                Err(undefined_function(call.func().as_str()))
            }
            Expr::Function {
                schema,
                name,
                args,
                star,
                distinct,
            } => {
                if *star || *distinct {
                    return Err(if schema.is_some() {
                        undefined_function(name)
                    } else if *star {
                        RdbError::syntax(format!("{name}(*) is not supported"))
                    } else {
                        RdbError::syntax(format!("DISTINCT is not supported for {name}()"))
                    });
                }
                self.eval_function(schema.as_deref(), name, args)
            }
        }
    }

    fn eval_binary(&mut self, op: BinaryOp, left: &Expr, right: &Expr) -> RdbResult<RdbValue> {
        if matches!(op, BinaryOp::And | BinaryOp::Or) {
            let (lv, rv) = (self.eval(left)?, self.eval(right)?);
            let (lb, rb) = (as_bool(&lv)?, as_bool(&rv)?);
            return Ok(eval_logic(op, lb, rb).map_or(RdbValue::Null, RdbValue::Bool));
        }

        if let (Expr::Row(l_elems), Expr::Row(r_elems)) = (left, right) {
            return eval_row_comparison(op, l_elems, r_elems, |l, r| {
                Ok((self.eval(l)?, self.eval(r)?))
            });
        }
        if matches!(left, Expr::Row(_)) || matches!(right, Expr::Row(_)) {
            return Err(RdbError::datatype_mismatch(
                "row-value comparison requires row-value expressions on both sides",
            ));
        }

        if matches!(op, BinaryOp::Like | BinaryOp::ILike) {
            let (lo, ro);
            let mut refs = [None, None];
            for (slot, e) in refs.iter_mut().zip([left, right]) {
                *slot = match (self.resolve_bound.is_none(), e) {
                    (true, Expr::Literal(v)) => Some(v),
                    (true, Expr::Param(i)) => self.ctx.params.get(i.saturating_sub(1)),
                    (true, Expr::Column { table, name }) => lookup_split(
                        &mut self.lookup,
                        self.left,
                        self.right,
                        table.as_deref(),
                        name,
                    )
                    .ok(),
                    _ => None,
                };
            }
            let (lv, rv) = match refs {
                [Some(l), Some(r)] => (l, r),
                _ => {
                    lo = self.eval(left)?;
                    ro = self.eval(right)?;
                    (&lo, &ro)
                }
            };
            if lv.is_null() || rv.is_null() {
                return Ok(RdbValue::Null);
            }
            return Ok(RdbValue::Bool(like_match(
                &lv.to_pg_text_cow().unwrap_or_default(),
                &rv.to_pg_text_cow().unwrap_or_default(),
                op == BinaryOp::ILike,
            )));
        }
        let lv = self.eval(left)?;
        let rv = self.eval(right)?;
        if matches!(op, BinaryOp::JsonArrow | BinaryOp::JsonArrowText) {
            return eval_jsonb_arrow(&lv, &rv, op == BinaryOp::JsonArrowText);
        }
        if lv.is_null() || rv.is_null() {
            return Ok(RdbValue::Null);
        }

        eval_scalar_binary(op, &lv, &rv)
    }

    fn eval_function(
        &mut self,
        schema: Option<&str>,
        name: &str,
        args: &[Expr],
    ) -> RdbResult<RdbValue> {
        let lname = name.to_ascii_lowercase();
        // Sequence advancement is a write even when invoked from SELECT. Explicit
        // sequence calls remain unsupported for writable sessions.
        if self.ctx.session.read_only
            && matches!(lname.as_str(), "nextval" | "setval")
            && schema.is_none_or(|s| s.eq_ignore_ascii_case("pg_catalog"))
        {
            return Err(RdbError::read_only_transaction());
        }
        if let Some(s) = schema {
            match s.to_ascii_lowercase().as_str() {
                "pg_catalog" => {}
                "aws_commons"
                    if lname == "create_sqs_queue_arn" && (1..=3).contains(&args.len()) =>
                {
                    let vals: Vec<_> = args
                        .iter()
                        .map(|a| self.eval(a))
                        .collect::<RdbResult<_>>()?;
                    let queue_name =
                        vals.first().and_then(RdbValue::to_pg_text).ok_or_else(|| {
                            RdbError::invalid_text_rep("create_sqs_queue_arn requires queue_name")
                        })?;
                    let region = vals
                        .get(1)
                        .and_then(RdbValue::to_pg_text)
                        .unwrap_or_else(|| self.ctx.region.to_owned());
                    let account = vals
                        .get(2)
                        .and_then(RdbValue::to_pg_text)
                        .unwrap_or_else(|| "000000000000".to_owned());
                    // Explicit AWS Aurora SQL compatibility: the AWS wire ARN form.
                    return Ok(RdbValue::Text(contracts::sqs::queue_aws_arn(
                        &region,
                        &account,
                        &queue_name,
                    )));
                }
                "aws_sqs" if lname == "send_message" && (2..=4).contains(&args.len()) => {
                    if self.ctx.session.read_only {
                        return Err(RdbError::read_only_transaction());
                    }
                    let vals: Vec<_> = args
                        .iter()
                        .map(|a| self.eval(a))
                        .collect::<RdbResult<_>>()?;
                    let queue = vals.first().and_then(RdbValue::to_pg_text).ok_or_else(|| {
                        RdbError::invalid_text_rep("aws_sqs.send_message requires queue_url_or_arn")
                    })?;
                    crate::mvcc::outbox::validate_outbox_destination(&queue)?;
                    let body = vals.get(1).and_then(RdbValue::to_pg_text).ok_or_else(|| {
                        RdbError::invalid_text_rep("aws_sqs.send_message requires message_body")
                    })?;
                    let group_id = vals.get(2).and_then(RdbValue::to_pg_text);
                    let dedup_id = vals.get(3).and_then(RdbValue::to_pg_text);
                    self.ctx.outbox.push(RdbOutboxMessage {
                        queue_url_or_arn: queue,
                        body,
                        message_group_id: group_id,
                        message_deduplication_id: dedup_id,
                    });
                    return Ok(RdbValue::Text("staged".into()));
                }
                _ => return Err(undefined_function(name)),
            }
        }

        match lname.as_str() {
            "coalesce" => {
                for a in args {
                    let v = self.eval(a)?;
                    if !v.is_null() {
                        return Ok(v);
                    }
                }
                Ok(RdbValue::Null)
            }
            "nullif" => {
                if args.len() != 2 {
                    return Err(RdbError::syntax("NULLIF requires 2 arguments"));
                }
                let (a, b) = (self.eval(&args[0])?, self.eval(&args[1])?);
                if !a.is_null() && !b.is_null() && compare_values(&a, &b) == Ordering::Equal {
                    Ok(RdbValue::Null)
                } else {
                    Ok(a)
                }
            }
            "now" | "clock_timestamp" | "statement_timestamp" | "transaction_timestamp"
                if args.is_empty() =>
            {
                Ok(RdbValue::Timestamptz(
                    (model::time::now_ms() as i64).saturating_mul(1000),
                ))
            }
            "current_database" if args.is_empty() => {
                Ok(RdbValue::Text(self.ctx.session.database.clone()))
            }
            "current_schema" if args.is_empty() => {
                Ok(RdbValue::Text(self.ctx.session.schema.clone()))
            }
            "current_user" | "session_user" if args.is_empty() => {
                Ok(RdbValue::Text(self.ctx.session.user.clone()))
            }
            "version" if args.is_empty() => Ok(RdbValue::Text(
                "PostgreSQL 16.4 (Gamja Aurora-Compatible Distributed MVCC RDB)".into(),
            )),
            "lower" => self.eval_unary_text(args, |s| RdbValue::Text(s.to_lowercase())),
            "upper" => self.eval_unary_text(args, |s| RdbValue::Text(s.to_uppercase())),
            "char_length" | "character_length" => {
                self.eval_unary_text(args, |s| RdbValue::Int4(s.chars().count() as i32))
            }
            "length" | "octet_length" => {
                let is_octet = lname == "octet_length";
                if args.len() != 1 {
                    return Err(RdbError::syntax(if is_octet {
                        "octet_length requires 1 argument"
                    } else {
                        "function requires 1 argument"
                    }));
                }
                let v = self.eval(&args[0])?;
                Ok(match v {
                    RdbValue::Null => RdbValue::Null,
                    RdbValue::Bytea(b) => RdbValue::Int4(b.len() as i32),
                    other => {
                        let s = other.to_pg_text().unwrap_or_default();
                        RdbValue::Int4(if is_octet { s.len() } else { s.chars().count() } as i32)
                    }
                })
            }
            "trim" | "btrim" => self.eval_unary_text(args, |s| RdbValue::Text(s.trim().to_owned())),
            "abs" => {
                if args.len() != 1 {
                    return Err(RdbError::syntax("abs requires 1 argument"));
                }
                eval_numeric_unary(self.eval(&args[0])?, NumericUnaryOp::Abs)
            }
            _ => Err(undefined_function(name)),
        }
    }

    fn eval_unary_text(
        &mut self,
        args: &[Expr],
        f: impl FnOnce(&str) -> RdbValue,
    ) -> RdbResult<RdbValue> {
        if args.len() != 1 {
            return Err(RdbError::syntax("function requires 1 argument"));
        }
        let v = self.eval(&args[0])?;
        Ok(v.to_pg_text().map_or(RdbValue::Null, |s| f(&s)))
    }
}

/// Evaluate a column's `default_sql` as a pure immutable constant typed to `col.col_type`.
/// Returns `RdbValue::Null` when `default_sql` is absent.
pub(crate) fn eval_immutable_default(col: &crate::catalog::ColumnDef) -> RdbResult<RdbValue> {
    let Some(def_sql) = &col.default_sql else {
        return Ok(RdbValue::Null);
    };
    let expr = crate::sql::parse_expr_str(def_sql)?;
    validate_immutable_expr(&expr, None)?;
    // `validate_immutable_expr` guarantees no session/param/region/outbox/clock access.
    let session = RdbSessionContext::default();
    let mut outbox = Vec::new();
    let mut ctx = EvalContext {
        session: &session,
        params: &[],
        region: "",
        outbox: &mut outbox,
    };
    let val = eval_expr(&expr, &EvalRow::empty(), &mut ctx)?;
    cast_value(&val, &col.col_type)
}

/// Precompute once-evaluated immutable missing-column values for `tbl`.
/// Dynamic/volatile defaults and sequence columns resolve to `RdbValue::Null` here and are
/// never materialized as fake constants (they are physically stored on every row that uses them).
pub(crate) fn prepare_missing_defaults(tbl: &crate::catalog::TableMeta) -> Vec<RdbValue> {
    if tbl
        .columns
        .iter()
        .all(|c| c.default_sql.is_none() || c.is_serial || c.is_identity)
    {
        return Vec::new();
    }
    tbl.columns
        .iter()
        .map(|col| {
            if col.is_serial || col.is_identity || col.default_sql.is_none() {
                RdbValue::Null
            } else {
                eval_immutable_default(col).unwrap_or(RdbValue::Null)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_and_octet_length_semantics() {
        let session = RdbSessionContext::default();
        let params = [
            RdbValue::Bytea(vec![0x00, 0x7f, 0xff]),
            RdbValue::Text("x".into()),
        ];
        let mut outbox = Vec::new();
        let mut ctx = EvalContext {
            session: &session,
            params: &params,
            region: "us-east-1",
            outbox: &mut outbox,
        };
        let row = EvalRow::empty();
        for (arg, wl, wo) in [
            ("CAST('abc' AS bytea)", RdbValue::Int4(3), RdbValue::Int4(3)),
            ("CAST('' AS bytea)", RdbValue::Int4(0), RdbValue::Int4(0)),
            ("$1", RdbValue::Int4(3), RdbValue::Int4(3)),
            ("NULL", RdbValue::Null, RdbValue::Null),
            ("'가a'", RdbValue::Int4(2), RdbValue::Int4(4)),
        ] {
            for (f, w) in [("length", wl), ("octet_length", wo)] {
                let expr = crate::sql::parse_expr_str(&format!("{f}({arg})")).unwrap();
                assert_eq!(eval_expr(&expr, &row, &mut ctx).unwrap(), w, "{f}({arg})");
            }
        }
        for (sql, msg) in [
            ("length()", "function requires 1 argument"),
            ("octet_length()", "octet_length requires 1 argument"),
        ] {
            let expr = crate::sql::parse_expr_str(sql).unwrap();
            let err = eval_expr(&expr, &row, &mut ctx).unwrap_err();
            assert_eq!(err.message, msg, "{sql}");
        }
        for (sql, want) in [
            ("lower(DISTINCT 'A')", "42601"),
            ("version(*)", "42601"),
            ("now(1)", "42883"),
            ("clock_timestamp(1)", "42883"),
            ("statement_timestamp(1)", "42883"),
            ("transaction_timestamp(1)", "42883"),
            ("current_database(1)", "42883"),
            ("\"current_schema\"(1)", "42883"),
            ("\"current_user\"(1)", "42883"),
            ("session_user(1)", "42883"),
            ("version(1)", "42883"),
            ("row(*)", "42601"),
            ("aws_commons.create_sqs_queue_arn(DISTINCT 'q')", "42883"),
            ("bogus.lower('ABC')", "42883"),
            ("bogus.now()", "42883"),
            ("aws_commons.lower('ABC')", "42883"),
            ("aws_sqs.now()", "42883"),
            ("bogus.lower(1 / 0)", "42883"),
            ("bogus.lower(aws_sqs.send_message('q', 'b'))", "42883"),
            ("aws_commons.create_sqs_queue_arn()", "42883"),
            (
                "aws_commons.create_sqs_queue_arn('q','us-east-1','000000000000',aws_sqs.send_message('q','b'))",
                "42883",
            ),
            ("aws_sqs.send_message('q')", "42883"),
            ("aws_sqs.send_message('q','b','g','d',1 / 0)", "42883"),
            ("CASE 1 ELSE 9 END", "42601"),
            ("CASE 1 END", "42601"),
            ("CASE WHEN 1 THEN 7 ELSE 9 END", "42804"),
            (
                "CASE WHEN 1 THEN 7 ELSE aws_sqs.send_message('q','b') END",
                "42804",
            ),
            ("+TRUE", "42804"),
            ("+$2", "42804"),
            ("-$2", "42804"),
            ("-(CAST('-9223372036854775808' AS int8))", "22P02"),
            ("abs(CAST('-9223372036854775808' AS int8))", "22P02"),
            ("+CAST('NaN' AS numeric)", "22P02"),
            ("CAST('NaN' AS float8)::bigint", "22003"),
            ("CAST('Infinity' AS float4)::int4", "22003"),
            ("CAST('-Infinity' AS float8)::smallint", "22003"),
            ("CAST('9223372036854775808' AS float8)::bigint", "22003"),
        ] {
            let res = crate::sql::parse_expr_str(sql).and_then(|e| eval_expr(&e, &row, &mut ctx));
            assert_eq!(
                res.as_ref().map_err(|e| e.sqlstate()),
                Err(want),
                "{sql}: {res:?}"
            );
        }
        assert!(ctx.outbox.is_empty());
        assert_eq!(
            crate::sql::parse_expr_str("+aws_sqs.send_message('q','b')")
                .and_then(|e| eval_expr(&e, &row, &mut ctx))
                .unwrap_err()
                .sqlstate(),
            "42804"
        );
        assert_eq!(ctx.outbox.drain(..).count(), 1);
        for (sql, want) in [
            ("CASE WHEN NULL THEN 1 WHEN TRUE THEN 2 ELSE 3 END", 2),
            ("CASE 1 WHEN 1 THEN 7 END", 7),
            (
                "CASE WHEN TRUE THEN 5 WHEN (1 / 0) = 0 THEN 9 ELSE 1 / 0 END",
                5,
            ),
        ] {
            let expr = crate::sql::parse_expr_str(sql).unwrap();
            assert_eq!(
                eval_expr(&expr, &row, &mut ctx).unwrap(),
                RdbValue::Int8(want),
                "{sql}"
            );
        }
        for (sql, want) in [
            ("lower('ABC')", "abc"),
            ("pg_catalog.lower('ABC')", "abc"),
            (
                "aws_commons.create_sqs_queue_arn('q')",
                "arn:aws:sqs:us-east-1:000000000000:q",
            ),
            (
                "aws_commons.create_sqs_queue_arn('q','eu-west-1','123456789012')",
                "arn:aws:sqs:eu-west-1:123456789012:q",
            ),
            ("aws_sqs.send_message('q','b')", "staged"),
            ("aws_sqs.send_message('q','b','g','d')", "staged"),
        ] {
            let expr = crate::sql::parse_expr_str(sql).unwrap();
            assert_eq!(
                eval_expr(&expr, &row, &mut ctx).unwrap(),
                RdbValue::Text(want.into()),
                "{sql}"
            );
        }
        assert_eq!(ctx.outbox.len(), 2);
        for (m, (g, d)) in ctx
            .outbox
            .drain(..)
            .zip([(None, None), (Some("g"), Some("d"))])
        {
            assert_eq!((m.queue_url_or_arn.as_str(), m.body.as_str()), ("q", "b"));
            assert_eq!(m.message_group_id.as_deref(), g);
            assert_eq!(m.message_deduplication_id.as_deref(), d);
        }
        for sql in [
            "version()",
            "now()",
            "lower('A')",
            "CURRENT_TIMESTAMP",
            "CURRENT_USER",
            "CURRENT_SCHEMA",
        ] {
            let expr = crate::sql::parse_expr_str(sql).unwrap();
            assert!(eval_expr(&expr, &row, &mut ctx).is_ok(), "{sql}");
        }
        assert!(matches!(
            crate::sql::parse_expr_str("COUNT(*)"),
            Ok(Expr::Aggregate(AggCall::CountStar))
        ));
        assert!(matches!(
            crate::sql::parse_expr_str("COUNT(DISTINCT x)"),
            Ok(Expr::Aggregate(AggCall::Expr { distinct: true, .. }))
        ));
        assert!(matches!(
            crate::sql::parse_expr_str("row(1, 2)"),
            Ok(Expr::Row(_))
        ));
        let bad = Expr::Function {
            schema: None,
            name: "lower".into(),
            args: vec![Expr::Literal(RdbValue::Text("A".into()))],
            star: false,
            distinct: true,
        };
        assert_eq!(
            eval_expr(&bad, &row, &mut ctx).unwrap_err().sqlstate(),
            "42601"
        );
        for (sql, want) in [
            ("'İ' ILIKE '__'", Some(true)),
            ("'İ' LIKE '_'", Some(true)),
            ("'ΑΣ' ILIKE 'ας'", Some(true)),
            ("'Σ' ILIKE 'ς'", Some(false)),
            ("'αα' LIKE '%β'", Some(false)),
            ("'αβ' LIKE '%β'", Some(true)),
            ("'ab' LIKE 'ab%ab'", Some(false)),
            ("'AΣ' ILIKE 'A%'", Some(true)),
            ("'K' ILIKE 'K'", Some(true)),
            ("12345 LIKE '%34%'", Some(true)),
            ("'\\x007fff' LIKE $1", Some(true)),
            ("'AbC' NOT ILIKE 'abc'", Some(false)),
            ("NULL NOT LIKE '%'", None),
            (
                "'9007199254740992'::numeric = '9007199254740993'::numeric",
                Some(false),
            ),
            (
                "'9007199254740992'::numeric < '9007199254740993'::numeric",
                Some(true),
            ),
            (
                "9007199254740992 = '9007199254740993'::numeric",
                Some(false),
            ),
            ("'9007199254740993'::numeric > 9007199254740992", Some(true)),
            ("9007199254740993 = '9007199254740993'::numeric", Some(true)),
            ("'1.0'::numeric = '1.00'::numeric", Some(true)),
            ("'1.20e+3'::numeric = '1200'::numeric", Some(true)),
            ("'-0.00'::numeric = 0", Some(true)),
            ("'1e-999'::numeric > 0", Some(true)),
            ("'1e999'::numeric < '1e1000'::numeric", Some(true)),
            ("CAST(NULL AS numeric) = '1.0'::numeric", None),
            ("9007199254740992::float8 = 9007199254740993", Some(true)),
        ] {
            let expr = crate::sql::parse_expr_str(sql).unwrap();
            let got = eval_expr(&expr, &row, &mut ctx).unwrap();
            assert_eq!(got, want.map_or(RdbValue::Null, RdbValue::Bool), "{sql}");
        }
        use RdbValue::Numeric as N;
        for (sql, want) in [
            ("+CAST(7 AS int4)", RdbValue::Int4(7)),
            ("+1.5", RdbValue::Float8(1.5)),
            ("+CAST('12.50' AS numeric)", N("12.50".into())),
            ("+CAST('-0.0' AS float8)", RdbValue::Float8(-0.0)),
            ("+NULL", RdbValue::Null),
            ("-CAST('-0.0' AS float8)", RdbValue::Float8(0.0)),
            ("abs(CAST('-0.0' AS float8))", RdbValue::Float8(0.0)),
            ("+'-12.50'::numeric", N("-12.50".into())),
            ("-'12.50'::numeric", N("-12.50".into())),
            ("-'-12.50'::numeric", N("12.50".into())),
            ("abs('-12.50'::numeric)", N("12.50".into())),
            ("abs('12.50'::numeric)", N("12.50".into())),
            ("-'-0.00'::numeric", N("0.00".into())),
            ("abs('-0.00'::numeric)", N("0.00".into())),
            ("-'1.20e+3'::numeric", N("-1.20e+3".into())),
            ("abs('-1.20e-3'::numeric)", N("1.20e-3".into())),
            ("-NULL::numeric", RdbValue::Null),
            ("abs(NULL::numeric)", RdbValue::Null),
            ("CAST(1.75 AS integer)", RdbValue::Int4(2)),
            ("(-1.5)::float4::smallint", RdbValue::Int2(-2)),
            (
                "CAST('-9223372036854775808' AS float8)::bigint",
                RdbValue::Int8(i64::MIN),
            ),
        ] {
            let expr = crate::sql::parse_expr_str(sql).unwrap();
            assert_eq!(eval_expr(&expr, &row, &mut ctx).unwrap(), want, "{sql}");
        }
        // Hash/equality contract and collision controls for SQL grouping/DISTINCT keys.
        use std::hash::{BuildHasher, Hasher};
        let (rs, n) = (std::collections::hash_map::RandomState::new(), |s: &str| {
            N(s.into())
        });
        let kh = |v: &RdbValue| {
            let mut h = rs.build_hasher();
            cast::hash_sql_key(v, &mut h);
            h.finish()
        };
        for (a, b, eq) in [
            (n("1.0"), n("1.00"), true),
            (n("1.20e+3"), n("1200"), true),
            (n("-0"), n("0.00"), true),
            (n("1e999"), n("10e998"), true),
            (n("102.0"), n("102"), true),
            (
                RdbValue::Array(vec![n("1.0")]),
                RdbValue::Array(vec![n("1.00")]),
                true,
            ),
            (n("9007199254740992"), n("9007199254740993"), false),
            (n("102"), n("1002"), false),
            (n("NaN"), n("nan"), false),
            (n("1.0"), RdbValue::Text("1.0".into()), false),
            (RdbValue::Float8(-0.0), RdbValue::Float8(0.0), false),
        ] {
            assert_eq!(cast::sql_key_eq(&a, &b), eq, "{a:?} vs {b:?}");
            if eq {
                assert_eq!(kh(&a), kh(&b), "hash {a:?} vs {b:?}");
            }
        }
        // Float -> integer casts: round ties-to-even, 22003 on nonfinite/out-of-range.
        use contracts::rdb::{RdbColumnType as T, RdbErrorCode as E, RdbValue as V};
        let s = E::NumericValueOutOfRange.sqlstate();
        assert_eq!(
            (s, E::from_sqlstate(s)),
            ("22003", Some(E::NumericValueOutOfRange))
        );
        let (p63, m63, f32_63) = (2.0f64.powi(63), -(2.0f64.powi(63)), 2.0f32.powi(63));
        for (v, t, want) in [
            (V::Float8(-1.75), &T::Int4, Ok(V::Int4(-2))),
            (V::Float4(1.75), &T::Int2, Ok(V::Int2(2))),
            (V::Float4(-1.75), &T::Int2, Ok(V::Int2(-2))),
            (V::Float8(0.5), &T::Int8, Ok(V::Int8(0))),
            (V::Float8(-0.5), &T::Int8, Ok(V::Int8(0))),
            (V::Float8(1.5), &T::Int8, Ok(V::Int8(2))),
            (V::Float8(2.5), &T::Int8, Ok(V::Int8(2))),
            (V::Float8(-2.5), &T::Int8, Ok(V::Int8(-2))),
            (V::Float8(32767.5), &T::Int2, Err("22003")),
            (V::Float4(32767.5), &T::Int2, Err("22003")),
            (V::Float8(-32768.5), &T::Int2, Ok(V::Int2(-32768))),
            (V::Float8(-32768.6), &T::Int2, Err("22003")),
            (V::Float8(2147483647.5), &T::Int4, Err("22003")),
            (V::Float8(-2147483648.5), &T::Int4, Ok(V::Int4(-2147483648))),
            (V::Float4(2.0f32.powi(31)), &T::Int4, Err("22003")),
            (V::Float4(-f32_63), &T::Int8, Ok(V::Int8(i64::MIN))),
            (V::Float8(m63 - 2048.0), &T::Int8, Err("22003")),
            (
                V::Float8(p63 - 1024.0),
                &T::Int8,
                Ok(V::Int8(i64::MAX - 1023)),
            ),
            (V::Float4(f32_63), &T::Int8, Err("22003")),
            (V::Float4(f32::NAN), &T::Int2, Err("22003")),
            (V::Float8(f64::INFINITY), &T::Int8, Err("22003")),
            (V::Float4(f32::NEG_INFINITY), &T::Int8, Err("22003")),
            (V::Null, &T::Int8, Ok(V::Null)),
            (V::Int4(32768), &T::Int2, Err("22003")),
            (V::Numeric("1.75".into()), &T::Int4, Err("22P02")),
            (V::Text("1.75".into()), &T::Int4, Err("22P02")),
        ] {
            assert_eq!(
                cast::cast_value(&v, t).map_err(|e| e.sqlstate()),
                want,
                "cast({v:?}, {t:?})"
            );
        }
        // ColumnIndex parity with resolve_column_index (duplicates, aliases, ASCII/UTF-8 case).
        let mut cols = vec![
            (None, "dup".into()),
            (Some("T".into()), "dup".into()),
            (Some("t".into()), "DUP".into()),
            (Some("a".into()), "café".into()),
            (Some("b".into()), "cafÉ".into()),
            (Some("b".into()), "shared".into()),
            (Some("a".into()), "shared".into()),
        ];
        cols.extend((0..24).map(|i| (Some("W".into()), format!("Col_{i}"))));
        let qs = [
            (None, "DUP"),
            (Some("t"), "dup"),
            (Some("T"), "DUP"),
            (Some("x"), "dup"),
            (None, "shared"),
            (Some("A"), "SHARED"),
            (Some("B"), "shared"),
            (None, "CAFé"),
            (Some("a"), "cafÉ"),
            (Some("B"), "cafÉ"),
            (None, "col_23"),
            (Some("w"), "COL_0"),
            (Some("w"), "col_23"),
            (Some("w"), "missing"),
            (None, "missing"),
        ];
        for w in [0, 4, 15, 16, cols.len()] {
            let mut idx = ColumnIndex::new(&cols[..w]);
            for (t, c) in qs.into_iter().flat_map(|q| [q, q, q]) {
                assert_eq!(idx.resolve(t, c), resolve_column_index(&cols[..w], t, c));
            }
            let defs: Vec<_> = cols[..w]
                .iter()
                .map(|(_, name)| crate::catalog::ColumnDef {
                    name: name.clone(),
                    col_type: contracts::rdb::RdbColumnType::Int4,
                    nullable: true,
                    default_sql: None,
                    is_serial: false,
                    is_identity: false,
                    is_primary_key: false,
                    is_unique: false,
                })
                .collect();
            let mut tidx = ColumnIndex::for_table(&defs);
            for (t, c) in qs.into_iter().flat_map(|q| [q, q, q]) {
                let want = t
                    .is_none()
                    .then(|| defs.iter().position(|d| d.name.eq_ignore_ascii_case(c)))
                    .flatten();
                assert_eq!(tidx.resolve(t, c), want);
            }
            if w == cols.len() {
                let (l, r): (Vec<_>, Vec<_>) = (0..w as i64)
                    .map(|i| (V::Int8(i), V::Int8(100 + i)))
                    .unzip();
                let mut eidx = ColumnIndex::for_table(&defs);
                for (la, rr, sql, want) in [
                    ("t", &r[..], "DUP", Ok(V::Int8(0))),
                    ("t", &r[..], "T.dup", Ok(V::Int8(0))),
                    ("t", &r[..], "ExClUdEd.DUP", Ok(V::Int8(100))),
                    ("t", &r[..], "excluded.col_23", Ok(V::Int8(130))),
                    (
                        "t",
                        &r[..],
                        "CASE WHEN TRUE THEN excluded.col_0 ELSE excluded.missing END",
                        Ok(V::Int8(107)),
                    ),
                    (
                        "t",
                        &r[..],
                        "CASE WHEN FALSE THEN excluded.col_0 ELSE excluded.missing END",
                        Err("42703"),
                    ),
                    ("t", &r[..], "other.dup", Err("42703")),
                    ("t", &r[..], "excluded.missing", Err("42703")),
                    ("t", &r[..], "'100' LIKE excluded.dup", Ok(V::Bool(true))),
                    ("EXCLUDED", &r[..], "excluded.dup", Ok(V::Int8(0))),
                    ("t", &[][..], "excluded.dup", Err("42703")),
                ] {
                    let e = crate::sql::parse_expr_str(sql).unwrap();
                    let got = eval_expr_aliased(&e, &mut eidx, la, "excluded", &l, rr, &mut ctx);
                    assert_eq!(got.map_err(|e| e.sqlstate()), want, "{sql}");
                }
            }
        }
    }
}
