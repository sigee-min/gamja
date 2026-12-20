//! Coordinator for SQL projection, `GROUP BY`, `HAVING`, aggregates, and `ORDER BY` selection.

mod accum;
mod binding;
mod grouping;
mod keys;
mod order;

pub(super) use accum::stmt_has_agg;
pub(in crate::exec) use binding::bind_select;
pub(super) use grouping::eval_select_rows;
pub(super) use keys::KeyIndex;
pub(super) use order::select_order_indices;
