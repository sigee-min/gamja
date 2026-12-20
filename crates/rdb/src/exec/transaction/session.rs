//! Per-statement session state, timeout parsing, and cooperative deadline checks.

use contracts::rdb::{RdbError, RdbErrorCode, RdbResult, RdbSessionContext};
use std::{
    borrow::Cow,
    ops::Deref,
    time::{Duration, Instant},
};

pub(super) const STATEMENT_TIMEOUT: &str = "statement_timeout";

/// One deadline shared by all executor loops, including CTEs and nested joins.
/// An unset timeout never reads the clock or allocates a timer.
pub(crate) struct StatementSession<'a> {
    context: Cow<'a, RdbSessionContext>,
    param_oids: Cow<'a, [u32]>,
    timeout_ms: u64,
    deadline: Option<Instant>,
}

impl Deref for StatementSession<'_> {
    type Target = RdbSessionContext;

    fn deref(&self) -> &Self::Target {
        &self.context
    }
}

#[inline]
pub(crate) fn check_statement_deadline(deadline: Option<Instant>) -> RdbResult<()> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(RdbError::new(
            RdbErrorCode::QueryCanceled,
            "canceling statement due to statement timeout",
        ));
    }
    Ok(())
}

impl<'a> StatementSession<'a> {
    pub(super) fn new(context: Cow<'a, RdbSessionContext>) -> RdbResult<Self> {
        let timeout_ms = context
            .params
            .get(STATEMENT_TIMEOUT)
            .map(|v| parse_timeout_ms(v))
            .transpose()?
            .unwrap_or(0);
        let deadline =
            (timeout_ms != 0).then(|| Instant::now() + Duration::from_millis(timeout_ms));
        Ok(Self {
            context,
            param_oids: Cow::Borrowed(&[]),
            timeout_ms,
            deadline,
        })
    }

    pub(super) fn clone_owned(&self) -> StatementSession<'static> {
        StatementSession {
            context: Cow::Owned(self.context.as_ref().clone()),
            param_oids: Cow::Owned(self.param_oids.as_ref().to_vec()),
            timeout_ms: self.timeout_ms,
            deadline: self.deadline,
        }
    }

    #[inline]
    pub(crate) fn param_oids(&self) -> &[u32] {
        self.param_oids.as_ref()
    }

    pub(in crate::exec) fn with_param_oids(mut self, param_oids: &'a [u32]) -> Self {
        self.param_oids = Cow::Borrowed(param_oids);
        self
    }

    #[inline]
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    #[inline]
    pub(crate) fn check_timeout(&self) -> RdbResult<()> {
        check_statement_deadline(self.deadline)
    }

    pub(super) fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }
}

/// PostgreSQL accepts milliseconds by default or a time-unit string.
pub(super) fn parse_timeout_ms(value: &str) -> RdbResult<u64> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("default") {
        return Ok(0);
    }
    let split = value
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(value.len());
    let (number, unit) = value.split_at(split);
    let factor = match unit.trim() {
        "" | "ms" => 1.0,
        "us" => 0.001,
        "s" => 1000.0,
        "min" => 60_000.0,
        "h" => 3_600_000.0,
        "d" => 86_400_000.0,
        _ => return Err(RdbError::invalid_text_rep("invalid statement_timeout unit")),
    };
    let ms = (number
        .parse::<f64>()
        .map_err(|_| RdbError::invalid_text_rep("invalid statement_timeout value"))?
        * factor)
        .round();
    if !(0.0..=f64::from(i32::MAX)).contains(&ms) {
        return Err(RdbError::invalid_text_rep(
            "statement_timeout is outside the supported range",
        ));
    }
    Ok(ms as u64)
}
