//! Identities for logical decisions and physical reference attempts.
use model::{Error, Result};

/// Request key within a service, resource incarnation and reservation generation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LogicalDecisionId {
    domain: &'static str,
    incarnation: u128,
    key: Vec<u8>,
    generation: u64,
}

impl LogicalDecisionId {
    pub fn new(domain: &'static str, incarnation: u128, key: Vec<u8>) -> Result<Self> {
        if domain.trim().is_empty() || incarnation == 0 || key.is_empty() {
            return Err(Error::invalid_input("decision", "missing identity"));
        }
        Ok(Self {
            domain,
            incarnation,
            key,
            generation: 1,
        })
    }

    pub fn incarnation(&self) -> u128 {
        self.incarnation
    }

    /// Advance a settled table reservation under the same logical key.
    #[cfg(feature = "table")]
    pub fn advance_table(
        &self,
        current: &crate::table::decision::DecisionRecord,
        next: &crate::table::decision::Reservation,
        now_ms: u64,
    ) -> Result<Self> {
        current.validate()?;
        next.validate()?;
        if self.domain != "table"
            || self.key != current.reservation.id.key()
            || self.generation != current.reservation.attempt
            || !current.can_advance(next, now_ms)
        {
            return Err(Error::conflict("invalid table reservation generation"));
        }
        Ok(Self {
            generation: next.attempt,
            ..self.clone()
        })
    }
}

/// Issuing shard, issuance epoch and nonzero 96-bit serial.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AttemptId([u8; 32]);

impl AttemptId {
    pub fn new(shard: u32, epoch: u128, serial: u128) -> Result<Self> {
        if epoch == 0 || !(1..1 << 96).contains(&serial) {
            return Err(Error::invalid_input("attempt", "invalid epoch or serial"));
        }
        let mut id = [0; 32];
        id[..4].copy_from_slice(&shard.to_be_bytes());
        id[4..20].copy_from_slice(&epoch.to_be_bytes());
        id[20..].copy_from_slice(&serial.to_be_bytes()[4..]);
        Ok(Self(id))
    }
}

/// Position of one reference within an attempt, including repeated content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReferenceOrdinal(u32);

impl TryFrom<usize> for ReferenceOrdinal {
    type Error = std::num::TryFromIntError;
    fn try_from(index: usize) -> std::result::Result<Self, Self::Error> {
        u32::try_from(index).map(Self)
    }
}

/// Definitive outcome reported by the decision owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionEvidence<'a> {
    Commit(&'a LogicalDecisionId),
    Abort(&'a LogicalDecisionId),
}
