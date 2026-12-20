//! Typed SQL Abstract Syntax Tree for `crates/rdb`.

use crate::{
    catalog::{ColumnDef, IndexMethod, TableConstraint, VectorOpClass},
    mvcc::RowLockMode,
};
use contracts::rdb::{RdbColumnType, RdbIsolationLevel, RdbValue};

/// Top-level parsed SQL statement.
#[derive(Clone, Debug)]
pub enum Statement {
    Empty,
    Begin {
        isolation: Option<RdbIsolationLevel>,
        read_only: bool,
    },
    Commit,
    Rollback,
    Savepoint(String),
    ReleaseSavepoint(String),
    RollbackToSavepoint(String),
    CreateDatabase {
        name: String,
        if_not_exists: bool,
        template: Option<String>,
    },
    DropDatabase {
        name: String,
        if_exists: bool,
    },
    CreateSchema {
        name: String,
        if_not_exists: bool,
    },
    DropSchema {
        name: String,
        if_exists: bool,
        cascade: bool,
    },
    CreateTable {
        schema: Option<String>,
        name: String,
        if_not_exists: bool,
        columns: Vec<ColumnDef>,
        constraints: Vec<TableConstraint>,
    },
    AlterTable {
        schema: Option<String>,
        name: String,
        action: AlterTableAction,
    },
    DropTable {
        schema: Option<String>,
        name: String,
        if_exists: bool,
        cascade: bool,
    },
    TruncateTable {
        schema: Option<String>,
        name: String,
        restart_identity: bool,
        cascade: bool,
    },
    CreateIndex {
        name: String,
        if_not_exists: bool,
        unique: bool,
        schema: Option<String>,
        table: String,
        method: IndexMethod,
        columns: Vec<String>,
        vector_op_class: Option<VectorOpClass>,
    },
    DropIndex {
        schema: Option<String>,
        name: String,
        if_exists: bool,
    },
    CreateExtension {
        name: String,
        if_not_exists: bool,
    },
    DropExtension {
        name: String,
        if_exists: bool,
    },
    CreateRole {
        name: String,
        can_login: bool,
        is_superuser: bool,
        password: Option<String>,
    },
    AlterRole {
        name: String,
        can_login: Option<bool>,
        is_superuser: Option<bool>,
        password: Option<String>,
    },
    DropRole {
        name: String,
        if_exists: bool,
    },
    GrantRole {
        role: String,
        member: String,
    },
    RevokeRole {
        role: String,
        member: String,
    },
    Insert(InsertStmt),
    Update(UpdateStmt),
    Delete(DeleteStmt),
    Select(Box<SelectStmt>),
    Copy {
        schema: Option<String>,
        table: String,
        columns: Option<Vec<String>>,
        from_stdin: bool,
        format: CopyFormat,
        delimiter: char,
        header: bool,
    },
    Explain(Box<Statement>),
    Set {
        name: String,
        value: String,
        local: bool,
    },
    SetTransactionReadOnly(bool),
    Show(String),
}

pub use contracts::rdb::copy::CopyFormat;

#[derive(Clone, Debug)]
pub enum AlterTableAction {
    AddColumn {
        column: ColumnDef,
        constraints: Vec<TableConstraint>,
        if_not_exists: bool,
    },
    DropColumn {
        name: String,
        if_exists: bool,
    },
    RenameColumn {
        old: String,
        new: String,
    },
    RenameTable(String),
    AddConstraint(TableConstraint),
}

#[derive(Clone, Debug)]
pub struct InsertStmt {
    pub schema: Option<String>,
    pub table: String,
    pub columns: Option<Vec<String>>,
    pub rows: Vec<Vec<Expr>>,
    pub on_conflict: Option<OnConflictClause>,
    pub returning: Vec<SelectItem>,
}

#[derive(Clone, Debug)]
pub struct OnConflictClause {
    pub target_columns: Vec<String>,
    pub action: OnConflictAction,
}

#[derive(Clone, Debug)]
pub enum OnConflictAction {
    DoNothing,
    DoUpdate(Vec<(String, Expr)>),
}

#[derive(Clone, Debug)]
pub struct UpdateStmt {
    pub schema: Option<String>,
    pub table: String,
    pub alias: Option<String>,
    pub assignments: Vec<(String, Expr)>,
    pub selection: Option<Expr>,
    pub returning: Vec<SelectItem>,
}

#[derive(Clone, Debug)]
pub struct DeleteStmt {
    pub schema: Option<String>,
    pub table: String,
    pub alias: Option<String>,
    pub selection: Option<Expr>,
    pub returning: Vec<SelectItem>,
}

#[derive(Clone, Debug)]
pub struct CteDef {
    pub name: String,
    pub query: SelectStmt,
}

#[derive(Clone, Debug)]
pub struct SelectStmt {
    pub ctes: Vec<CteDef>,
    pub distinct: bool,
    pub projection: Vec<SelectItem>,
    pub from: Vec<TableRef>,
    pub joins: Vec<JoinClause>,
    pub selection: Option<Expr>,
    pub group_by: Vec<Expr>,
    pub having: Option<Expr>,
    pub order_by: Vec<OrderByItem>,
    pub limit: Option<Expr>,
    pub offset: Option<Expr>,
    pub lock_mode: Option<RowLockMode>,
}

#[derive(Clone, Debug)]
pub enum SelectItem {
    Wildcard,
    QualifiedWildcard(String),
    Expr { expr: Expr, alias: Option<String> },
}

#[derive(Clone, Debug)]
pub struct TableRef {
    pub schema: Option<String>,
    pub name: String,
    pub alias: Option<String>,
    pub as_of_system_time: Option<Expr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
    Right,
    Cross,
}

#[derive(Clone, Debug)]
pub struct JoinClause {
    pub kind: JoinKind,
    pub table: TableRef,
    pub on: Option<Expr>,
}

#[derive(Clone, Debug)]
pub struct OrderByItem {
    pub expr: Expr,
    pub desc: bool,
    pub nulls_first: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryOp {
    Or,
    And,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Concat,
    Like,
    ILike,
    JsonArrow,
    JsonArrowText,
    VecL2,
    VecCosine,
    VecInner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnaryOp {
    Not,
    Neg,
    Pos,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Literal(RdbValue),
    Param(usize),
    Column {
        table: Option<String>,
        name: String,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        left: Box<Expr>,
        op: BinaryOp,
        right: Box<Expr>,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
    },
    InList {
        expr: Box<Expr>,
        list: Vec<Expr>,
        negated: bool,
    },
    Between {
        expr: Box<Expr>,
        low: Box<Expr>,
        high: Box<Expr>,
        negated: bool,
    },
    Cast {
        expr: Box<Expr>,
        target: RdbColumnType,
    },
    Case {
        operand: Option<Box<Expr>>,
        when_then: Vec<(Expr, Expr)>,
        else_expr: Option<Box<Expr>>,
    },
    Function {
        schema: Option<String>,
        name: String,
        args: Vec<Expr>,
        star: bool,
        distinct: bool,
    },
    Aggregate(AggCall),
    Array(Vec<Expr>),
    Row(Vec<Expr>),
}

impl Expr {
    /// Visits each direct child expression left to right, stopping on the first error.
    pub(crate) fn try_for_each_child<'a, E>(
        &'a self,
        mut visit: impl FnMut(&'a Self) -> Result<(), E>,
    ) -> Result<(), E> {
        match self {
            Self::Literal(_)
            | Self::Param(_)
            | Self::Column { .. }
            | Self::Aggregate(AggCall::CountStar) => Ok(()),
            Self::Unary { expr, .. }
            | Self::IsNull { expr, .. }
            | Self::Cast { expr, .. }
            | Self::Aggregate(AggCall::Expr { expr, .. }) => visit(expr),
            Self::Binary { left, right, .. } => {
                visit(left)?;
                visit(right)
            }
            Self::InList { expr, list, .. } => {
                visit(expr)?;
                list.iter().try_for_each(visit)
            }
            Self::Between {
                expr, low, high, ..
            } => {
                visit(expr)?;
                visit(low)?;
                visit(high)
            }
            Self::Case {
                operand,
                when_then,
                else_expr,
            } => {
                if let Some(expr) = operand {
                    visit(expr)?;
                }
                for (when_expr, then_expr) in when_then {
                    visit(when_expr)?;
                    visit(then_expr)?;
                }
                if let Some(expr) = else_expr {
                    visit(expr)?;
                }
                Ok(())
            }
            Self::Function { args, .. } | Self::Array(args) | Self::Row(args) => {
                args.iter().try_for_each(visit)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggFunc {
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

impl AggFunc {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "count" => Some(Self::Count),
            "sum" => Some(Self::Sum),
            "avg" => Some(Self::Avg),
            "min" => Some(Self::Min),
            "max" => Some(Self::Max),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Sum => "sum",
            Self::Avg => "avg",
            Self::Min => "min",
            Self::Max => "max",
        }
    }
}

#[derive(Debug, Clone)]
pub enum AggCall {
    CountStar,
    Expr {
        func: AggFunc,
        expr: Box<Expr>,
        distinct: bool,
    },
}

impl AggCall {
    pub const fn func(&self) -> AggFunc {
        match self {
            Self::CountStar => AggFunc::Count,
            Self::Expr { func, .. } => *func,
        }
    }
}
