//! SQL expression evaluator supporting arithmetic, 3-valued boolean logic, `IN`/`BETWEEN`/`LIKE`,
//! `CASE WHEN`, JSONB `->`/`->>`, `pgvector` `<->`/`<=>`/`<#>`, `COALESCE`, `NOW()`,
//! `aws_commons.create_sqs_queue_arn`, and `aws_sqs.send_message` transactional outbox staging.

pub mod cast;
pub mod jsonb;

use crate::sql::ast::{AggCall, BinaryOp, Expr, UnaryOp};
use cast::{cast_value, compare_values, like_match, to_f64, to_i64, to_vector};
use contracts::rdb::{
    RdbError, RdbErrorCode, RdbOutboxMessage, RdbResult, RdbSessionContext, RdbValue,
};
use jsonb::eval_jsonb_arrow;
use std::cmp::Ordering;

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
        lookup_split(self.columns, self.values, &[], table, col).cloned()
    }
}

fn lookup_split<'a>(
    columns: &[(Option<String>, String)],
    left: &'a [RdbValue],
    right: &'a [RdbValue],
    table: Option<&str>,
    col: &str,
) -> RdbResult<&'a RdbValue> {
    resolve_column_index(columns, table, col)
        .and_then(|i| {
            left.get(i)
                .or_else(|| right.get(i.checked_sub(left.len())?))
        })
        .ok_or_else(|| {
            let name = table.map_or_else(|| col.to_owned(), |t| format!("{t}.{col}"));
            RdbError::undefined_column(format!("column \"{name}\" does not exist"))
        })
}

fn borrow_operand<'a>(
    columns: &[(Option<String>, String)],
    left: &'a [RdbValue],
    right: &'a [RdbValue],
    params: &'a [RdbValue],
    expr: &'a Expr,
) -> Option<&'a RdbValue> {
    match expr {
        Expr::Literal(v) => Some(v),
        Expr::Param(idx) => params.get(idx.saturating_sub(1)),
        Expr::Column { table, name } => {
            lookup_split(columns, left, right, table.as_deref(), name).ok()
        }
        _ => None,
    }
}

pub(crate) fn resolve_column_index(
    columns: &[(Option<String>, String)],
    table: Option<&str>,
    col: &str,
) -> Option<usize> {
    columns.iter().position(|(qualifier, name)| {
        name.eq_ignore_ascii_case(col)
            && table.is_none_or(|table| {
                qualifier
                    .as_deref()
                    .is_some_and(|q| q.eq_ignore_ascii_case(table))
            })
    })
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
        columns,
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
        columns: row.columns,
        left: row.values,
        right: &[],
        ctx,
        resolve_bound,
        agg: Some(eval_agg),
    }
    .eval(expr)
}

struct Evaluator<'a, 'ctx, 'agg, 'bound> {
    columns: &'a [(Option<String>, String)],
    left: &'a [RdbValue],
    right: &'a [RdbValue],
    ctx: &'a mut EvalContext<'ctx>,
    resolve_bound: Option<&'a BoundExprFn<'bound>>,
    agg: Option<&'a mut AggEvalFn<'agg>>,
}

impl Evaluator<'_, '_, '_, '_> {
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
            Expr::Column { table, name } => {
                lookup_split(self.columns, self.left, self.right, table.as_deref(), name).cloned()
            }
            Expr::Unary { op, expr } => {
                let v = self.eval(expr)?;
                match op {
                    UnaryOp::Not => Ok(as_bool(&v)?.map_or(RdbValue::Null, |b| RdbValue::Bool(!b))),
                    _ if v.is_null() => Ok(RdbValue::Null),
                    UnaryOp::Pos => Ok(v),
                    UnaryOp::Neg => match v {
                        RdbValue::Int2(n) => n
                            .checked_neg()
                            .map(RdbValue::Int2)
                            .ok_or_else(integer_overflow),
                        RdbValue::Int4(n) => n
                            .checked_neg()
                            .map(RdbValue::Int4)
                            .ok_or_else(integer_overflow),
                        RdbValue::Int8(n) => n
                            .checked_neg()
                            .map(RdbValue::Int8)
                            .ok_or_else(integer_overflow),
                        RdbValue::Float4(f) => Ok(RdbValue::Float4(-f)),
                        RdbValue::Float8(f) => Ok(RdbValue::Float8(-f)),
                        _ => Err(RdbError::datatype_mismatch(
                            "cannot negate non-numeric value",
                        )),
                    },
                }
            }
            Expr::IsNull { expr, negated } => {
                let v = self.eval(expr)?;
                Ok(RdbValue::Bool(if *negated {
                    !v.is_null()
                } else {
                    v.is_null()
                }))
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
                if saw_null {
                    Ok(RdbValue::Null)
                } else {
                    Ok(RdbValue::Bool(*negated))
                }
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
                let op_val = match operand {
                    Some(e) => Some(self.eval(e)?),
                    None => None,
                };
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
                match else_expr {
                    Some(e) => self.eval(e),
                    None => Ok(RdbValue::Null),
                }
            }
            Expr::Array(elems) => {
                let mut out = Vec::with_capacity(elems.len());
                for e in elems {
                    out.push(self.eval(e)?);
                }
                Ok(RdbValue::Array(out))
            }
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
            let lv = self.eval(left)?;
            let rv = self.eval(right)?;
            let lb = as_bool(&lv)?;
            let rb = as_bool(&rv)?;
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
            let ci = op == BinaryOp::ILike;
            let borrowed = self.resolve_bound.is_none().then(|| {
                let b = |e| borrow_operand(self.columns, self.left, self.right, self.ctx.params, e);
                b(left).zip(b(right))
            });
            return Ok(match borrowed.flatten() {
                Some((lv, rv)) => eval_like(lv, rv, ci),
                None => eval_like(&self.eval(left)?, &self.eval(right)?, ci),
            });
        }
        let lv = self.eval(left)?;
        let rv = self.eval(right)?;
        if matches!(op, BinaryOp::JsonArrow | BinaryOp::JsonArrowText) {
            return eval_jsonb_arrow(&lv, &rv, op == BinaryOp::JsonArrowText);
        }
        if lv.is_null() || rv.is_null() {
            return Ok(RdbValue::Null);
        }

        match op {
            BinaryOp::Eq => Ok(RdbValue::Bool(compare_values(&lv, &rv) == Ordering::Equal)),
            BinaryOp::NotEq => Ok(RdbValue::Bool(compare_values(&lv, &rv) != Ordering::Equal)),
            BinaryOp::Lt => Ok(RdbValue::Bool(compare_values(&lv, &rv) == Ordering::Less)),
            BinaryOp::LtEq => Ok(RdbValue::Bool(
                compare_values(&lv, &rv) != Ordering::Greater,
            )),
            BinaryOp::Gt => Ok(RdbValue::Bool(
                compare_values(&lv, &rv) == Ordering::Greater,
            )),
            BinaryOp::GtEq => Ok(RdbValue::Bool(compare_values(&lv, &rv) != Ordering::Less)),
            BinaryOp::Concat => Ok(RdbValue::Text(format!(
                "{}{}",
                lv.to_pg_text().unwrap_or_default(),
                rv.to_pg_text().unwrap_or_default()
            ))),
            BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
                eval_arithmetic(op, &lv, &rv)
            }
            BinaryOp::VecL2 | BinaryOp::VecCosine | BinaryOp::VecInner => {
                let a = to_vector(&lv)?;
                let b = to_vector(&rv)?;
                if a.len() != b.len() {
                    return Err(RdbError::invalid_text_rep(format!(
                        "different vector dimensions {} and {}",
                        a.len(),
                        b.len()
                    )));
                }
                let dist = match op {
                    // pgvector `<->` returns Euclidean (L2) distance = sqrt(sum((a-b)^2)).
                    BinaryOp::VecL2 => vector::simd::l2_squared_f32(&a, &b).sqrt(),
                    // pgvector `<=>` returns cosine distance = 1 - cosine_similarity.
                    BinaryOp::VecCosine => vector::simd::cosine_distance_f32(&a, &b),
                    // pgvector `<#>` returns negative inner product = -dot(a, b).
                    BinaryOp::VecInner => -vector::simd::dot_f32(&a, &b),
                    _ => unreachable!(),
                };
                Ok(RdbValue::Float8(dist as f64))
            }
            _ => unreachable!(),
        }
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
                    let mut vals = Vec::with_capacity(args.len());
                    for a in args {
                        vals.push(self.eval(a)?);
                    }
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
                    let mut vals = Vec::with_capacity(args.len());
                    for a in args {
                        vals.push(self.eval(a)?);
                    }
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
                let a = self.eval(&args[0])?;
                let b = self.eval(&args[1])?;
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
                let v = self.eval(&args[0])?;
                Ok(match v {
                    RdbValue::Null => RdbValue::Null,
                    RdbValue::Int2(n) => {
                        RdbValue::Int2(n.checked_abs().ok_or_else(integer_overflow)?)
                    }
                    RdbValue::Int4(n) => {
                        RdbValue::Int4(n.checked_abs().ok_or_else(integer_overflow)?)
                    }
                    RdbValue::Int8(n) => {
                        RdbValue::Int8(n.checked_abs().ok_or_else(integer_overflow)?)
                    }
                    RdbValue::Float4(f) => RdbValue::Float4(f.abs()),
                    RdbValue::Float8(f) => RdbValue::Float8(f.abs()),
                    _ => {
                        return Err(RdbError::datatype_mismatch("abs requires numeric argument"));
                    }
                })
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

fn eval_logic(op: BinaryOp, lb: Option<bool>, rb: Option<bool>) -> Option<bool> {
    match (op, lb, rb) {
        (BinaryOp::And, Some(false), _) | (BinaryOp::And, _, Some(false)) => Some(false),
        (BinaryOp::And, Some(true), Some(true)) => Some(true),
        (BinaryOp::Or, Some(true), _) | (BinaryOp::Or, _, Some(true)) => Some(true),
        (BinaryOp::Or, Some(false), Some(false)) => Some(false),
        (BinaryOp::And | BinaryOp::Or, _, _) => None,
        _ => unreachable!(),
    }
}

fn eval_row_comparison(
    op: BinaryOp,
    l_elems: &[Expr],
    r_elems: &[Expr],
    mut eval_pair: impl FnMut(&Expr, &Expr) -> RdbResult<(RdbValue, RdbValue)>,
) -> RdbResult<RdbValue> {
    if l_elems.len() != r_elems.len() {
        return Err(RdbError::datatype_mismatch(format!(
            "cannot compare rows of different lengths ({} vs {})",
            l_elems.len(),
            r_elems.len()
        )));
    }
    if !matches!(
        op,
        BinaryOp::Eq
            | BinaryOp::NotEq
            | BinaryOp::Lt
            | BinaryOp::LtEq
            | BinaryOp::Gt
            | BinaryOp::GtEq
    ) {
        return Err(RdbError::datatype_mismatch(
            "row-value expressions only support comparison operators",
        ));
    }
    let mut saw_null = false;
    for (le, re) in l_elems.iter().zip(r_elems.iter()) {
        let (lv, rv) = eval_pair(le, re)?;
        if lv.is_null() || rv.is_null() {
            if matches!(op, BinaryOp::Eq | BinaryOp::NotEq) {
                saw_null = true;
                continue;
            }
            return Ok(RdbValue::Null);
        }
        let ord = compare_values(&lv, &rv);
        if ord != Ordering::Equal {
            let matched = match op {
                BinaryOp::Eq => false,
                BinaryOp::NotEq => true,
                BinaryOp::Lt | BinaryOp::LtEq => ord == Ordering::Less,
                BinaryOp::Gt | BinaryOp::GtEq => ord == Ordering::Greater,
                _ => unreachable!(),
            };
            return Ok(RdbValue::Bool(matched));
        }
    }
    if saw_null {
        return Ok(RdbValue::Null);
    }
    Ok(RdbValue::Bool(matches!(
        op,
        BinaryOp::Eq | BinaryOp::LtEq | BinaryOp::GtEq
    )))
}

fn eval_like(lv: &RdbValue, rv: &RdbValue, ci: bool) -> RdbValue {
    if lv.is_null() || rv.is_null() {
        return RdbValue::Null;
    }
    RdbValue::Bool(like_match(
        &lv.to_pg_text_cow().unwrap_or_default(),
        &rv.to_pg_text_cow().unwrap_or_default(),
        ci,
    ))
}

fn integer_overflow() -> RdbError {
    RdbError::invalid_text_rep("integer overflow")
}

fn undefined_function(name: &str) -> RdbError {
    RdbError::new(
        RdbErrorCode::UndefinedFunction,
        format!("function {name}() does not exist"),
    )
}

fn eval_arithmetic(op: BinaryOp, lv: &RdbValue, rv: &RdbValue) -> RdbResult<RdbValue> {
    let both_int = matches!(
        (lv, rv),
        (
            RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_),
            RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_)
        )
    );
    if both_int {
        let a = to_i64(lv)?;
        let b = to_i64(rv)?;
        let res = match op {
            BinaryOp::Add => a.checked_add(b).ok_or_else(integer_overflow)?,
            BinaryOp::Sub => a.checked_sub(b).ok_or_else(integer_overflow)?,
            BinaryOp::Mul => a.checked_mul(b).ok_or_else(integer_overflow)?,
            BinaryOp::Div => {
                if b == 0 {
                    return Err(RdbError::new(
                        RdbErrorCode::DivisionByZero,
                        "division by zero",
                    ));
                }
                a.checked_div(b).ok_or_else(integer_overflow)?
            }
            BinaryOp::Mod => {
                if b == 0 {
                    return Err(RdbError::new(
                        RdbErrorCode::DivisionByZero,
                        "division by zero",
                    ));
                }
                // `b != 0`, so `None` only occurs for `i64::MIN % -1`, whose
                // mathematical and PostgreSQL remainder is 0.
                a.checked_rem(b).unwrap_or(0)
            }
            _ => unreachable!(),
        };
        return Ok(RdbValue::Int8(res));
    }
    let a = to_f64(lv)?;
    let b = to_f64(rv)?;
    let res = match op {
        BinaryOp::Add => a + b,
        BinaryOp::Sub => a - b,
        BinaryOp::Mul => a * b,
        BinaryOp::Div => {
            if b == 0.0 {
                return Err(RdbError::new(
                    RdbErrorCode::DivisionByZero,
                    "division by zero",
                ));
            }
            a / b
        }
        BinaryOp::Mod => {
            if b == 0.0 {
                return Err(RdbError::new(
                    RdbErrorCode::DivisionByZero,
                    "division by zero",
                ));
            }
            a % b
        }
        _ => unreachable!(),
    };
    Ok(RdbValue::Float8(res))
}

pub fn as_bool(v: &RdbValue) -> RdbResult<Option<bool>> {
    match v {
        RdbValue::Null => Ok(None),
        RdbValue::Bool(b) => Ok(Some(*b)),
        _ => Err(RdbError::datatype_mismatch("expected boolean expression")),
    }
}

/// Validate that `expr` is a pure immutable expression (no parameters, aggregates,
/// volatile/session functions, or side effects). When `allow_col` is `Some(name)`,
/// unqualified references to that single column are permitted (for `ADD COLUMN CHECK`).
pub(crate) fn validate_immutable_expr(expr: &Expr, allow_col: Option<&str>) -> RdbResult<()> {
    let label = if allow_col.is_some() {
        "CHECK"
    } else {
        "DEFAULT"
    };
    match expr {
        Expr::Literal(_) => Ok(()),
        Expr::Param(_) => Err(RdbError::feature_not_supported(format!(
            "ALTER TABLE ADD COLUMN {label} cannot contain parameters"
        ))),
        Expr::Column { table, name } => {
            if table.is_none() && allow_col.is_some_and(|c| c.eq_ignore_ascii_case(name)) {
                Ok(())
            } else {
                Err(RdbError::feature_not_supported(format!(
                    "ALTER TABLE ADD COLUMN {label} cannot reference column \"{name}\""
                )))
            }
        }
        Expr::Aggregate(_) => Err(RdbError::feature_not_supported(format!(
            "ALTER TABLE ADD COLUMN {label} cannot contain aggregate functions"
        ))),
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } | Expr::Cast { expr, .. } => {
            validate_immutable_expr(expr, allow_col)
        }
        Expr::Binary { left, right, .. } => {
            validate_immutable_expr(left, allow_col)?;
            validate_immutable_expr(right, allow_col)
        }
        Expr::InList { expr, list, .. } => {
            validate_immutable_expr(expr, allow_col)?;
            list.iter()
                .try_for_each(|e| validate_immutable_expr(e, allow_col))
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            validate_immutable_expr(expr, allow_col)?;
            validate_immutable_expr(low, allow_col)?;
            validate_immutable_expr(high, allow_col)
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(op) = operand {
                validate_immutable_expr(op, allow_col)?;
            }
            for (w, t) in when_then {
                validate_immutable_expr(w, allow_col)?;
                validate_immutable_expr(t, allow_col)?;
            }
            if let Some(el) = else_expr {
                validate_immutable_expr(el, allow_col)?;
            }
            Ok(())
        }
        Expr::Array(args) | Expr::Row(args) => args
            .iter()
            .try_for_each(|e| validate_immutable_expr(e, allow_col)),
        Expr::Function {
            schema, name, args, ..
        } => {
            let lname = name.to_ascii_lowercase();
            let allowed = schema.is_none()
                && matches!(
                    lname.as_str(),
                    "coalesce"
                        | "nullif"
                        | "lower"
                        | "upper"
                        | "length"
                        | "char_length"
                        | "character_length"
                        | "octet_length"
                        | "trim"
                        | "btrim"
                        | "abs"
                );
            if !allowed {
                return Err(RdbError::feature_not_supported(format!(
                    "ALTER TABLE ADD COLUMN {label} uses non-immutable or unsupported function \"{name}\""
                )));
            }
            args.iter()
                .try_for_each(|e| validate_immutable_expr(e, allow_col))
        }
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
        let params = [RdbValue::Bytea(vec![0x00, 0x7f, 0xff])];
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
        ] {
            let res = crate::sql::parse_expr_str(sql).and_then(|e| eval_expr(&e, &row, &mut ctx));
            assert_eq!(
                res.as_ref().map_err(|e| e.sqlstate()),
                Err(want),
                "{sql}: {res:?}"
            );
        }
        assert!(ctx.outbox.is_empty());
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
            ("'İ' ILIKE '_'", Some(false)),
            ("'İ' LIKE '_'", Some(true)),
            ("'ΑΣ' ILIKE 'ας'", Some(true)),
            ("'Σ' ILIKE 'ς'", Some(false)),
            ("'Σ' ILIKE 'σ'", Some(true)),
            ("'αα' LIKE '%β'", Some(false)),
            ("'αβ' LIKE '%β'", Some(true)),
            ("'ab' LIKE 'ab%ab'", Some(false)),
            ("'AΣ' ILIKE 'A%'", Some(true)),
            ("'K' ILIKE 'K'", Some(true)),
            ("12345 LIKE '%34%'", Some(true)),
            ("'\\x007fff' LIKE $1", Some(true)),
            ("'AbC' NOT ILIKE 'abc'", Some(false)),
            ("NULL NOT LIKE '%'", None),
        ] {
            let expr = crate::sql::parse_expr_str(sql).unwrap();
            let got = eval_expr(&expr, &row, &mut ctx).unwrap();
            assert_eq!(got, want.map_or(RdbValue::Null, RdbValue::Bool), "{sql}");
        }
    }
}
