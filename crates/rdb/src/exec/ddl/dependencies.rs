//! Pure catalog dependency planning and metadata rewrites for DDL operations.

use crate::{
    catalog::{IndexMeta, TableConstraint, TableMeta, types::fk_targets_table},
    sql::{
        ast::{AggCall, Expr},
        parse_expr_str,
    },
};
use contracts::rdb::{RdbError, RdbResult};
use std::collections::HashSet;

type DependentUpdates = (Vec<(TableMeta, TableMeta)>, Vec<(IndexMeta, IndexMeta)>);

fn update_tables(
    tables: Vec<TableMeta>,
    mut mutate: impl FnMut(&mut TableMeta) -> bool,
) -> Vec<(TableMeta, TableMeta)> {
    tables
        .into_iter()
        .filter_map(|other| {
            let mut updated = other.clone();
            mutate(&mut updated).then(|| {
                updated.schema_version = updated.schema_version.saturating_add(1);
                (other, updated)
            })
        })
        .collect()
}

pub(super) fn plan_drop_fk_dependents(
    all_tables: Vec<TableMeta>,
    dropped_tables: &[TableMeta],
) -> Vec<(TableMeta, TableMeta)> {
    if dropped_tables.is_empty() {
        return Vec::new();
    }
    let dropped_oids: HashSet<u32> = dropped_tables.iter().map(|t| t.table_oid).collect();
    update_tables(all_tables, |updated| {
        if dropped_oids.contains(&updated.table_oid) {
            return false;
        }
        let before = updated.constraints.len();
        updated.constraints.retain(|con| {
            !dropped_tables
                .iter()
                .any(|t| fk_targets_table(con, &t.schema_name, &t.name))
        });
        updated.constraints.len() != before
    })
}

pub(super) fn format_table_list(tables: &[TableMeta]) -> String {
    tables
        .iter()
        .map(|t| format!("\"{}.{}\"", t.schema_name, t.name))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Rewrite column names in `tbl`'s own constraints and reject renames referenced by a `CHECK`.
pub(super) fn rewrite_column_constraints(
    tbl: &mut TableMeta,
    old_table: &str,
    old: &str,
    new: &str,
) -> RdbResult<()> {
    for con in &mut tbl.constraints {
        match con {
            TableConstraint::PrimaryKey { columns, .. }
            | TableConstraint::Unique { columns, .. }
            | TableConstraint::ForeignKey { columns, .. } => {
                rewrite_col_names(columns, old, new);
            }
            TableConstraint::Check { name, expr_sql } => {
                let expr = parse_expr_str(expr_sql)?;
                if expr_references_column(&expr, old_table, old) {
                    return Err(RdbError::feature_not_supported(format!(
                        "cannot rename column \"{old}\" because check constraint \"{name}\" references it"
                    )));
                }
            }
        }
    }
    Ok(())
}

pub(super) fn plan_rename_column_dependents(
    original: &TableMeta,
    tbl: &mut TableMeta,
    inbound: Vec<TableMeta>,
    indexes: Vec<IndexMeta>,
    old: &str,
    new: &str,
) -> RdbResult<DependentUpdates> {
    let tables = rewrite_inbound_fk_targets(original, tbl, inbound, |con| match con {
        TableConstraint::ForeignKey { ref_columns, .. } => rewrite_col_names(ref_columns, old, new),
        _ => false,
    });
    let mut dep_indexes = Vec::new();
    for ix in indexes {
        let mut updated = ix.clone();
        let changed = rewrite_col_names(&mut updated.columns, old, new);
        if updated.columns.is_empty() {
            return Err(RdbError::feature_not_supported(format!(
                "cannot rename column \"{old}\" because index \"{}\" has no columns",
                ix.name
            )));
        }
        for cname in &updated.columns {
            if tbl.column_index(cname).is_none() {
                return Err(RdbError::feature_not_supported(format!(
                    "cannot rename column \"{old}\" because index \"{}\" references missing column \"{cname}\"",
                    ix.name
                )));
            }
        }
        if changed {
            dep_indexes.push((ix, updated));
        }
    }
    Ok((tables, dep_indexes))
}

pub(super) fn plan_rename_table_dependents(
    original: &TableMeta,
    tbl: &mut TableMeta,
    inbound: Vec<TableMeta>,
    indexes: Vec<IndexMeta>,
    new_name: &str,
) -> DependentUpdates {
    let tables = rewrite_inbound_fk_targets(original, tbl, inbound, |con| {
        if let TableConstraint::ForeignKey { ref_table, .. } = con
            && !ref_table.eq_ignore_ascii_case(new_name)
        {
            *ref_table = new_name.to_owned();
            true
        } else {
            false
        }
    });
    let dep_indexes = indexes
        .into_iter()
        .filter(|ix| ix.table_name != new_name)
        .map(|ix| {
            let mut updated = ix.clone();
            updated.table_name = new_name.to_owned();
            (ix, updated)
        })
        .collect();
    (tables, dep_indexes)
}

fn rewrite_inbound_fk_targets(
    original: &TableMeta,
    tbl: &mut TableMeta,
    inbound: Vec<TableMeta>,
    mut rewrite: impl FnMut(&mut TableConstraint) -> bool,
) -> Vec<(TableMeta, TableMeta)> {
    let mut apply = |cons: &mut [TableConstraint]| {
        let mut changed = false;
        for con in cons {
            if fk_targets_table(con, &original.schema_name, &original.name) {
                changed |= rewrite(con);
            }
        }
        changed
    };
    apply(&mut tbl.constraints);
    update_tables(inbound, |updated| apply(&mut updated.constraints))
}

fn rewrite_col_names(cols: &mut [String], old: &str, new: &str) -> bool {
    let mut changed = false;
    for col in cols {
        if col.eq_ignore_ascii_case(old) {
            *col = new.to_owned();
            changed = true;
        }
    }
    changed
}

fn expr_references_column(expr: &Expr, table_name: &str, col_name: &str) -> bool {
    let has = |e: &Expr| expr_references_column(e, table_name, col_name);
    match expr {
        Expr::Literal(_) | Expr::Param(_) => false,
        Expr::Column { table, name } => {
            name.eq_ignore_ascii_case(col_name)
                && table
                    .as_deref()
                    .is_none_or(|t| t.eq_ignore_ascii_case(table_name))
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Aggregate(AggCall::Expr { expr, .. }) => has(expr),
        Expr::Aggregate(AggCall::CountStar) => false,
        Expr::Binary { left, right, .. } => has(left) || has(right),
        Expr::InList { expr, list, .. } => has(expr) || list.iter().any(has),
        Expr::Between {
            expr, low, high, ..
        } => has(expr) || has(low) || has(high),
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_deref().is_some_and(has)
                || when_then.iter().any(|(w, t)| has(w) || has(t))
                || else_expr.as_deref().is_some_and(has)
        }
        Expr::Function { args, .. } | Expr::Array(args) | Expr::Row(args) => args.iter().any(has),
    }
}
