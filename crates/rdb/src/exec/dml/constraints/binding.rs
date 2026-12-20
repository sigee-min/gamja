//! Foreign-key and CHECK constraint binding.
//!
//! Pure metadata validation (`resolve_fk_column_indices`, `bind_check_constraint`) is separated
//! from catalog-backed FK target resolution (`bind_foreign_key`, `resolve_inbound_fks`). This
//! module has no dependency on `keys` or transactional mutation state.

use crate::{
    catalog::{IndexMeta, RdbCatalog, TableConstraint, TableMeta, types::fk_targets_table},
    exec::plan::is_pk_or_unique_index_key,
    expr::resolve_column_index,
    sql::{ast::Expr, parse_expr_str},
};
use contracts::rdb::{RdbError, RdbResult};

pub(crate) struct FkDef<'a> {
    pub(crate) name: &'a str,
    pub(crate) columns: &'a [String],
    pub(crate) ref_schema: &'a str,
    pub(crate) ref_table: &'a str,
    pub(crate) ref_columns: &'a [String],
}

pub(crate) struct FkErrors {
    pub(crate) missing_parent: fn(String) -> RdbError,
    pub(crate) missing_col: fn(String) -> RdbError,
    pub(crate) invalid_def: fn(String) -> RdbError,
}

pub(crate) struct BoundForeignKey {
    pub(crate) name: String,
    pub(crate) child_indices: Vec<usize>,
    pub(crate) target_tbl: TableMeta,
    pub(crate) ref_indices: Vec<usize>,
}

#[derive(Clone, Debug)]
pub(in crate::exec::dml) struct InboundFkTarget {
    pub(super) child_tbl: TableMeta,
    pub(super) constraint_name: String,
    pub(super) child_indices: Vec<usize>,
    pub(super) ref_indices: Vec<usize>,
    pub(super) fallback_reservation: bool,
}

// --- Metadata-only binding & validation (no catalog access) ---

fn resolve_fk_column_indices(
    child_tbl: &TableMeta,
    target_tbl: &TableMeta,
    name: &str,
    columns: &[String],
    ref_columns: &[String],
    missing_col_err: impl Fn(String) -> RdbError,
    invalid_def_err: impl Fn(String) -> RdbError,
) -> RdbResult<(Vec<usize>, Vec<usize>)> {
    if columns.is_empty() {
        return Err(invalid_def_err(format!(
            "foreign key \"{name}\" on table \"{}\" must specify at least one column",
            child_tbl.name
        )));
    }
    let child_indices = columns
        .iter()
        .map(|c| {
            child_tbl.column_index(c).ok_or_else(|| {
                missing_col_err(format!(
                    "foreign key \"{name}\" references missing column \"{c}\" on table \"{}\"",
                    child_tbl.name
                ))
            })
        })
        .collect::<RdbResult<Vec<_>>>()?;
    let ref_indices = if ref_columns.is_empty() {
        if target_tbl.primary_key_cols.is_empty() {
            return Err(invalid_def_err(format!(
                "there is no primary key for referenced table \"{}\"",
                target_tbl.name
            )));
        }
        target_tbl.primary_key_cols.clone()
    } else {
        ref_columns
            .iter()
            .map(|c| {
                target_tbl.column_index(c).ok_or_else(|| {
                    missing_col_err(format!(
                        "foreign key \"{name}\" on table \"{}\" references missing column \"{c}\" on \"{}\"",
                        child_tbl.name, target_tbl.name
                    ))
                })
            })
            .collect::<RdbResult<Vec<_>>>()?
    };
    if ref_indices.len() != child_indices.len() {
        return Err(invalid_def_err(format!(
            "number of referencing and referenced columns for foreign key \"{name}\" disagrees ({} vs {})",
            child_indices.len(),
            ref_indices.len()
        )));
    }
    Ok((child_indices, ref_indices))
}

fn validate_check_expr_binding(
    expr: &Expr,
    eval_cols: &[(Option<String>, String)],
    name: &str,
) -> RdbResult<()> {
    let check = |e: &Expr| validate_check_expr_binding(e, eval_cols, name);
    match expr {
        Expr::Literal(_) => Ok(()),
        Expr::Param(_) => Err(RdbError::feature_not_supported(format!(
            "check constraint \"{name}\" cannot contain parameters"
        ))),
        Expr::Aggregate(_) => Err(RdbError::feature_not_supported(format!(
            "check constraint \"{name}\" cannot contain aggregate functions"
        ))),
        Expr::Column { table, name: col } => {
            if resolve_column_index(eval_cols, table.as_deref(), col).is_none() {
                let display = table
                    .as_deref()
                    .map_or_else(|| col.clone(), |t| format!("{t}.{col}"));
                return Err(RdbError::undefined_column(format!(
                    "column \"{display}\" does not exist"
                )));
            }
            Ok(())
        }
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } | Expr::Cast { expr, .. } => {
            check(expr)
        }
        Expr::Binary { left, right, .. } => {
            check(left)?;
            check(right)
        }
        Expr::InList { expr, list, .. } => {
            check(expr)?;
            list.iter().try_for_each(check)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            check(expr)?;
            check(low)?;
            check(high)
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_deref().map_or(Ok(()), check)?;
            for (w, t) in when_then {
                check(w)?;
                check(t)?;
            }
            else_expr.as_deref().map_or(Ok(()), check)
        }
        Expr::Function {
            schema,
            name: fname,
            args,
            ..
        } => {
            if schema
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("aws_sqs"))
            {
                return Err(RdbError::feature_not_supported(format!(
                    "check constraint \"{name}\" cannot call side-effecting function \"{fname}\""
                )));
            }
            args.iter().try_for_each(check)
        }
        Expr::Array(args) | Expr::Row(args) => args.iter().try_for_each(check),
    }
}

pub(crate) fn bind_check_constraint(
    eval_cols: &[(Option<String>, String)],
    name: &str,
    expr_sql: &str,
) -> RdbResult<Expr> {
    let expr = parse_expr_str(expr_sql)?;
    validate_check_expr_binding(&expr, eval_cols, name)?;
    Ok(expr)
}

// --- Catalog-backed FK resolution ---

pub(crate) fn bind_foreign_key(
    catalog: &RdbCatalog,
    db_id: u32,
    child_tbl: &TableMeta,
    def: FkDef<'_>,
    errs: FkErrors,
) -> RdbResult<BoundForeignKey> {
    let target_tbl = if def.ref_schema.eq_ignore_ascii_case(&child_tbl.schema_name)
        && def.ref_table.eq_ignore_ascii_case(&child_tbl.name)
    {
        child_tbl.clone()
    } else {
        catalog
            .get_table(db_id, def.ref_schema, def.ref_table)?
            .ok_or_else(|| {
                (errs.missing_parent)(format!(
                    "referenced table \"{}.{}\" does not exist",
                    def.ref_schema, def.ref_table
                ))
            })?
    };
    let (child_indices, ref_indices) = resolve_fk_column_indices(
        child_tbl,
        &target_tbl,
        def.name,
        def.columns,
        def.ref_columns,
        errs.missing_col,
        errs.invalid_def,
    )?;
    Ok(BoundForeignKey {
        name: def.name.to_owned(),
        child_indices,
        target_tbl,
        ref_indices,
    })
}

pub(in crate::exec::dml) fn resolve_inbound_fks(
    catalog: &RdbCatalog,
    db_id: u32,
    tbl: &TableMeta,
    indexes: &[IndexMeta],
) -> RdbResult<Vec<InboundFkTarget>> {
    let mut out = Vec::new();
    for child_tbl in catalog.list_inbound_fk_tables(db_id, &tbl.schema_name, &tbl.name)? {
        for con in &child_tbl.constraints {
            if !fk_targets_table(con, &tbl.schema_name, &tbl.name) {
                continue;
            }
            let TableConstraint::ForeignKey {
                name,
                columns,
                ref_columns,
                ..
            } = con
            else {
                continue;
            };
            let (child_indices, ref_indices) = resolve_fk_column_indices(
                &child_tbl,
                tbl,
                name,
                columns,
                ref_columns,
                RdbError::foreign_key_violation,
                RdbError::foreign_key_violation,
            )?;
            let fallback_reservation = !is_pk_or_unique_index_key(tbl, indexes, &ref_indices);
            out.push(InboundFkTarget {
                child_tbl: child_tbl.clone(),
                constraint_name: name.clone(),
                child_indices,
                ref_indices,
                fallback_reservation,
            });
        }
    }
    Ok(out)
}
