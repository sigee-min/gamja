//! Extended Query (`Parse`, `Bind`, `Describe`, `Execute`, `Close`) statement & portal state.

use super::{
    codec::FormatCodes,
    sql_util::{MAX_POSITIONAL_PARAMS, count_positional_params},
    types::decode_pg_param,
};
use contracts::rdb::{RdbError, RdbErrorCode, RdbQueryResult, RdbResult, RdbValue};
use std::collections::HashMap;

/// Maximum cached prepared statements per pgwire session.
pub const MAX_PREPARED_STATEMENTS: usize = 1024;
/// Maximum active bound portals per pgwire session.
pub const MAX_ACTIVE_PORTALS: usize = 256;
/// Maximum total buffered result bytes across all portals in a single pgwire session.
pub const MAX_PORTAL_BUFFERED_BYTES: usize = 16 * 1024 * 1024;

/// Named or unnamed prepared SQL statement.
#[derive(Clone, Debug)]
pub struct PreparedStmt {
    pub sql: String,
    pub param_oids: Vec<u32>,
}

/// Bound portal ready for `Describe` / `Execute`.
#[derive(Clone, Debug)]
pub struct BoundPortal {
    pub sql: String,
    pub param_oids: Vec<u32>,
    pub params: Vec<RdbValue>,
    pub result_formats: Vec<i16>,
    pub buffered: Option<RdbQueryResult>,
    pub buffered_bytes: usize,
    pub cursor: usize,
}

/// Error returned when a `Bind` request cannot install a portal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindError {
    /// Wire-level protocol violation reported as SQLSTATE `08P01`.
    ProtocolViolation(String),
    /// Standard RDB error (missing statement, duplicate portal, capacity, decode, or format).
    Rdb(RdbError),
}

impl BindError {
    /// Exact 5-character PostgreSQL SQLSTATE code string.
    pub fn sqlstate(&self) -> &str {
        match self {
            Self::ProtocolViolation(_) => "08P01",
            Self::Rdb(err) => err.sqlstate(),
        }
    }
}

impl From<RdbError> for BindError {
    fn from(err: RdbError) -> Self {
        Self::Rdb(err)
    }
}

/// Per-session prepared statements and bound portals registry with deterministic caps.
pub struct ExtendedState {
    statements: HashMap<String, PreparedStmt>,
    portals: HashMap<String, BoundPortal>,
    max_statements: usize,
    max_portals: usize,
    max_portal_buffered_bytes: usize,
    portal_buffered_bytes: usize,
}

impl Default for ExtendedState {
    fn default() -> Self {
        Self::with_limits(
            MAX_PREPARED_STATEMENTS,
            MAX_ACTIVE_PORTALS,
            MAX_PORTAL_BUFFERED_BYTES,
        )
    }
}

impl ExtendedState {
    pub fn with_limits(
        max_statements: usize,
        max_portals: usize,
        max_portal_buffered_bytes: usize,
    ) -> Self {
        Self {
            statements: HashMap::new(),
            portals: HashMap::new(),
            max_statements,
            max_portals,
            max_portal_buffered_bytes,
            portal_buffered_bytes: 0,
        }
    }

    pub fn parse(&mut self, name: String, sql: String, mut param_oids: Vec<u32>) -> RdbResult<()> {
        if param_oids.len() > MAX_POSITIONAL_PARAMS {
            return Err(RdbError::syntax(format!(
                "parameter count {} exceeds maximum ({MAX_POSITIONAL_PARAMS})",
                param_oids.len()
            )));
        }
        let n = count_positional_params(&sql)?;
        if self.statements.contains_key(&name) {
            if !name.is_empty() {
                return Err(RdbError::new(
                    RdbErrorCode::DuplicatePreparedStatement,
                    format!("prepared statement \"{name}\" already exists"),
                ));
            }
        } else if self.statements.len() >= self.max_statements {
            return Err(RdbError::new(
                RdbErrorCode::OutOfMemory,
                format!(
                    "prepared statement limit exceeded (max {})",
                    self.max_statements
                ),
            ));
        }
        if param_oids.len() < n {
            param_oids.resize(n, 0);
        }
        self.statements
            .insert(name, PreparedStmt { sql, param_oids });
        Ok(())
    }

    pub fn bind_preflight(
        &self,
        portal: &str,
        statement: &str,
        param_count: usize,
    ) -> Result<&PreparedStmt, BindError> {
        if param_count > MAX_POSITIONAL_PARAMS {
            return Err(RdbError::syntax(format!(
                "bind parameter count {param_count} exceeds maximum ({MAX_POSITIONAL_PARAMS})",
            ))
            .into());
        }
        let stmt = self.statements.get(statement).ok_or_else(|| {
            RdbError::undefined_object(format!("prepared statement \"{statement}\" does not exist"))
        })?;
        if self.portals.contains_key(portal) {
            if !portal.is_empty() {
                return Err(RdbError::new(
                    RdbErrorCode::DuplicateCursor,
                    format!("cursor \"{portal}\" already exists"),
                )
                .into());
            }
        } else if self.portals.len() >= self.max_portals {
            return Err(RdbError::new(
                RdbErrorCode::OutOfMemory,
                format!("active portal limit exceeded (max {})", self.max_portals),
            )
            .into());
        }
        if param_count != stmt.param_oids.len() {
            return Err(BindError::ProtocolViolation(format!(
                "bind message supplies {param_count} parameters, but prepared statement requires {}",
                stmt.param_oids.len()
            )));
        }
        Ok(stmt)
    }

    pub fn bind(
        &mut self,
        portal: String,
        statement: &str,
        param_formats: &[i16],
        raw_params: &[Option<Vec<u8>>],
        result_formats: Vec<i16>,
    ) -> Result<(), BindError> {
        let stmt = self
            .bind_preflight(&portal, statement, raw_params.len())?
            .clone();
        self.bind_resolved(portal, stmt, param_formats, raw_params, result_formats)
            .map_err(BindError::Rdb)
    }

    pub(crate) fn bind_resolved(
        &mut self,
        portal: String,
        stmt: PreparedStmt,
        param_formats: &[i16],
        raw_params: &[Option<Vec<u8>>],
        result_formats: Vec<i16>,
    ) -> RdbResult<()> {
        debug_assert_eq!(raw_params.len(), stmt.param_oids.len());
        let param_fmts =
            FormatCodes::resolve(param_formats, raw_params.len()).ok_or_else(|| {
                RdbError::syntax("Bind format code count must be 0, 1, or parameter count")
            })?;
        let mut params = Vec::with_capacity(raw_params.len());
        match param_fmts {
            FormatCodes::Broadcast(fmt) => {
                for (raw, &oid) in raw_params.iter().zip(&stmt.param_oids) {
                    params.push(decode_pg_param(raw.as_deref(), oid, fmt)?);
                }
            }
            FormatCodes::PerItem(many) => {
                for ((raw, &oid), &fmt) in raw_params.iter().zip(&stmt.param_oids).zip(many) {
                    params.push(decode_pg_param(raw.as_deref(), oid, fmt)?);
                }
            }
        }
        if let Some(old) = self.portals.insert(
            portal,
            BoundPortal {
                sql: stmt.sql,
                param_oids: stmt.param_oids,
                params,
                result_formats,
                buffered: None,
                buffered_bytes: 0,
                cursor: 0,
            },
        ) {
            self.portal_buffered_bytes = self
                .portal_buffered_bytes
                .saturating_sub(old.buffered_bytes);
        }
        Ok(())
    }

    pub fn get_stmt(&self, name: &str) -> RdbResult<&PreparedStmt> {
        self.statements.get(name).ok_or_else(|| {
            RdbError::undefined_object(format!("prepared statement \"{name}\" does not exist"))
        })
    }

    pub fn get_portal(&self, name: &str) -> RdbResult<&BoundPortal> {
        self.portals
            .get(name)
            .ok_or_else(|| RdbError::undefined_object(format!("portal \"{name}\" does not exist")))
    }

    fn project_buffered_bytes(&self, old_bytes: usize, new_bytes: usize) -> RdbResult<usize> {
        let projected = self
            .portal_buffered_bytes
            .saturating_sub(old_bytes)
            .saturating_add(new_bytes);
        if projected > self.max_portal_buffered_bytes {
            return Err(RdbError::new(
                RdbErrorCode::OutOfMemory,
                format!(
                    "buffered portal memory limit exceeded ({} > {} bytes)",
                    projected, self.max_portal_buffered_bytes
                ),
            ));
        }
        Ok(projected)
    }

    pub fn set_portal_buffered(&mut self, name: &str, result: RdbQueryResult) -> RdbResult<()> {
        let Some(old_bytes) = self.portals.get(name).map(|p| p.buffered_bytes) else {
            return Ok(());
        };
        let new_bytes = estimate_result_bytes(&result);
        let projected = self.project_buffered_bytes(old_bytes, new_bytes)?;
        self.portal_buffered_bytes = projected;
        if let Some(p) = self.portals.get_mut(name) {
            p.buffered_bytes = new_bytes;
            p.buffered = Some(result);
        }
        Ok(())
    }

    pub fn take_portal(&mut self, name: &str) -> RdbResult<BoundPortal> {
        let portal = self.portals.remove(name).ok_or_else(|| {
            RdbError::undefined_object(format!("portal \"{name}\" does not exist"))
        })?;
        self.portal_buffered_bytes = self
            .portal_buffered_bytes
            .saturating_sub(portal.buffered_bytes);
        Ok(portal)
    }

    pub fn put_portal(&mut self, name: String, mut portal: BoundPortal) -> RdbResult<()> {
        let new_bytes = portal
            .buffered
            .as_ref()
            .map(estimate_result_bytes)
            .unwrap_or(0);
        let old_bytes = self
            .portals
            .get(&name)
            .map(|p| p.buffered_bytes)
            .unwrap_or(0);
        if !self.portals.contains_key(&name) && self.portals.len() >= self.max_portals {
            return Err(RdbError::new(
                RdbErrorCode::OutOfMemory,
                format!("active portal limit exceeded (max {})", self.max_portals),
            ));
        }
        let projected = self.project_buffered_bytes(old_bytes, new_bytes)?;
        portal.buffered_bytes = new_bytes;
        self.portal_buffered_bytes = projected;
        self.portals.insert(name, portal);
        Ok(())
    }

    pub fn close(&mut self, kind: u8, name: &str) -> RdbResult<()> {
        match kind {
            b'S' => {
                self.statements.remove(name);
                Ok(())
            }
            b'P' => {
                if let Some(old) = self.portals.remove(name) {
                    self.portal_buffered_bytes = self
                        .portal_buffered_bytes
                        .saturating_sub(old.buffered_bytes);
                }
                Ok(())
            }
            _ => Err(RdbError::syntax("invalid Close target type")),
        }
    }
}

fn estimate_result_bytes(res: &RdbQueryResult) -> usize {
    let mut total = res
        .columns
        .iter()
        .map(|c| c.name.len().saturating_add(32))
        .sum::<usize>();
    for row in &res.rows {
        total = total.saturating_add(24);
        for val in &row.values {
            total = total.saturating_add(estimate_value_bytes(val));
        }
    }
    total
}

fn estimate_value_bytes(val: &RdbValue) -> usize {
    match val {
        RdbValue::Null | RdbValue::Bool(_) => 8,
        RdbValue::Int2(_)
        | RdbValue::Int4(_)
        | RdbValue::Int8(_)
        | RdbValue::Float4(_)
        | RdbValue::Float8(_) => 16,
        RdbValue::Text(s) | RdbValue::Numeric(s) | RdbValue::Jsonb(s) => s.len().saturating_add(24),
        RdbValue::Bytea(b) => b.len().saturating_add(24),
        RdbValue::Uuid(_) | RdbValue::Timestamp(_) | RdbValue::Timestamptz(_) => 24,
        RdbValue::Vector(v) => v.len().saturating_mul(4).saturating_add(24),
        RdbValue::Array(items) => items.iter().fold(24usize, |acc, item| {
            acc.saturating_add(estimate_value_bytes(item))
        }),
    }
}
