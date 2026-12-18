//! DynamoDB-compatible expression compiler and zero-copy evaluator.

pub mod ast;
mod decimal;
pub mod eval;
mod key_condition;
pub mod lexer;
pub mod parser;
mod projection;
pub mod update;

pub use ast::{
    AddAction, AttrPath, Comparator, ConditionNode, DeleteAction, Operand, ParsedKeyCondition,
    PathSegment, SetAction, SortKeyCondition, UpdatePlan, UpdateValueExpr,
};
use contracts::table::{
    AttributeValue, ConditionExpr, FilterExpr, Item, KeyCondition, KeySchema, ReturnValues,
    TableKey, UpdateExpr, expr::ValidatedExpr,
};
use model::Result;
pub use projection::CompiledProjection;
use std::collections::BTreeMap;

/// Compiled conditional write expression borrowing `expr_attr_values` with zero value cloning.
#[derive(Clone, Debug)]
pub struct CompiledCondition<'a> {
    node: ConditionNode,
    values: &'a BTreeMap<String, AttributeValue>,
}

impl<'a> CompiledCondition<'a> {
    /// Compiles and validates a `ConditionExpr` enforcing the standard 400 KiB attribute limit.
    pub fn compile(expr: &'a ConditionExpr) -> Result<Self> {
        Self::compile_with_limit(expr, contracts::table::MAX_ITEM_BYTES)
    }

    /// Compiles and validates a `ConditionExpr` enforcing `max_attr_bytes`.
    pub fn compile_with_limit(expr: &'a ConditionExpr, max_attr_bytes: usize) -> Result<Self> {
        Self::compile_validated(expr.validated_with_limit(max_attr_bytes)?)
    }

    pub(crate) fn compile_validated(expr: ValidatedExpr<'a, ConditionExpr>) -> Result<Self> {
        let expr = expr.into_expr();
        let node = parser::parse_condition(
            &expr.expression,
            &expr.expr_attr_names,
            &expr.expr_attr_values,
        )?;
        Ok(Self {
            node,
            values: &expr.expr_attr_values,
        })
    }

    /// Evaluates the condition against `item`.
    pub fn eval(&self, item: &Item) -> Result<bool> {
        eval::eval_condition(&self.node, item, self.values)
    }

    /// Evaluates the condition against an optional item (`None` is treated as empty item).
    pub fn eval_opt(&self, item: Option<&Item>) -> Result<bool> {
        match item {
            Some(existing) => self.eval(existing),
            None => {
                let empty = Item::new();
                self.eval(&empty)
            }
        }
    }

    /// Borrows the underlying AST node.
    pub fn ast(&self) -> &ConditionNode {
        &self.node
    }
}

/// Compiled post-read filter expression borrowing `expr_attr_values` with zero value cloning.
#[derive(Clone, Debug)]
pub struct CompiledFilter<'a> {
    node: ConditionNode,
    values: &'a BTreeMap<String, AttributeValue>,
}

impl<'a> CompiledFilter<'a> {
    /// Compiles and validates a `FilterExpr`.
    pub fn compile(expr: &'a FilterExpr) -> Result<Self> {
        expr.validate()?;
        let node = parser::parse_condition(
            &expr.expression,
            &expr.expr_attr_names,
            &expr.expr_attr_values,
        )?;
        Ok(Self {
            node,
            values: &expr.expr_attr_values,
        })
    }

    /// Evaluates the filter predicate against `item`.
    pub fn eval(&self, item: &Item) -> Result<bool> {
        eval::eval_condition(&self.node, item, self.values)
    }
}

/// Compiled `KeyConditionExpression` extractor for primary and secondary index queries.
pub struct CompiledKeyCondition;

impl CompiledKeyCondition {
    /// Parses, validates, and extracts `(pk, optional sk)` bounds against `schema`.
    pub fn compile(expr: &KeyCondition, schema: &KeySchema) -> Result<ParsedKeyCondition> {
        expr.validate()?;
        schema.validate()?;
        let node = parser::parse_condition(
            &expr.expression,
            &expr.expr_attr_names,
            &expr.expr_attr_values,
        )?;
        eval::extract_key_condition(&node, &expr.expr_attr_values, schema)
    }
}

/// Compiled `UpdateExpression` borrowing `expr_attr_values`.
#[derive(Clone, Debug)]
pub struct CompiledUpdate<'a> {
    plan: UpdatePlan,
    values: &'a BTreeMap<String, AttributeValue>,
}

impl<'a> CompiledUpdate<'a> {
    /// Compiles and validates an `UpdateExpr` enforcing the standard 400 KiB attribute limit.
    pub fn compile(expr: &'a UpdateExpr) -> Result<Self> {
        Self::compile_with_limit(expr, contracts::table::MAX_ITEM_BYTES)
    }

    /// Compiles and validates an `UpdateExpr` enforcing `max_attr_bytes`.
    pub fn compile_with_limit(expr: &'a UpdateExpr, max_attr_bytes: usize) -> Result<Self> {
        Self::compile_validated(expr.validated_with_limit(max_attr_bytes)?)
    }

    pub(crate) fn compile_validated(expr: ValidatedExpr<'a, UpdateExpr>) -> Result<Self> {
        let expr = expr.into_expr();
        let plan = parser::parse_update(
            &expr.expression,
            &expr.expr_attr_names,
            &expr.expr_attr_values,
        )?;
        Ok(Self {
            plan,
            values: &expr.expr_attr_values,
        })
    }

    /// Atomically applies the update to `current`, returning `(new_item, return_values)`.
    pub fn apply(
        &self,
        current: Option<&Item>,
        key: &TableKey,
        key_schema: &KeySchema,
        return_values: ReturnValues,
    ) -> Result<(Item, Option<Item>)> {
        self.apply_with_limit(
            current,
            key,
            key_schema,
            return_values,
            contracts::table::MAX_ITEM_BYTES,
        )
    }

    /// Atomically applies the update to `current` enforcing `max_item_bytes`.
    pub fn apply_with_limit(
        &self,
        current: Option<&Item>,
        key: &TableKey,
        key_schema: &KeySchema,
        return_values: ReturnValues,
        max_item_bytes: usize,
    ) -> Result<(Item, Option<Item>)> {
        update::apply_update_with_limit(
            &self.plan,
            current,
            key,
            key_schema,
            self.values,
            return_values,
            max_item_bytes,
        )
    }

    /// Borrows the underlying update plan.
    pub fn plan(&self) -> &UpdatePlan {
        &self.plan
    }
}

pub use update::compute_put_delete_return;
