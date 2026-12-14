//! Ownership is part of the sealed policy, never supplied by an HTTP body.
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyOwner {
    User(String),
    /// Durable adoption receipt. Never admissible until catalog coverage is verified.
    Staged(String),
    /// Free-form policy created by a privileged non-Console peer.
    Operator,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBinding {
    pub owner: PolicyOwner,
    pub incarnation: crate::Ulid,
    pub revision: u64,
}

impl PolicyBinding {
    pub(super) const MAX_OWNER_BYTES: usize = 512;

    pub fn new(owner: PolicyOwner) -> Result<Self> {
        let binding = Self {
            owner,
            incarnation: crate::Ulid::try_new().map_err(Error::backend)?,
            revision: 1,
        };
        binding.validate()?;
        Ok(binding)
    }

    pub fn validate(&self) -> Result<()> {
        if self.incarnation.to_u128() == 0
            || self.revision == 0
            || matches!(&self.owner,PolicyOwner::User(name)|PolicyOwner::Staged(name) if name.is_empty() || name.trim()!=name || name.len()>Self::MAX_OWNER_BYTES || name.chars().any(char::is_control))
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    pub fn activate(&self) -> Result<Self> {
        let PolicyOwner::Staged(name) = &self.owner else {
            return Err(Error::Unauthorized);
        };
        Ok(Self {
            owner: PolicyOwner::User(name.clone()),
            ..self.next_revision()?
        })
    }

    pub fn next_revision(&self) -> Result<Self> {
        self.validate()?;
        Ok(Self {
            revision: self
                .revision
                .checked_add(1)
                .ok_or_else(|| Error::conflict("Auto-RAG revision exhausted"))?,
            ..self.clone()
        })
    }

    /// Create only on absence, or advance the exact revision that was authorized.
    pub fn successor(
        current: Option<&super::AutoRagPolicy>,
        principal: String,
        expected: Option<Self>,
    ) -> Result<Self> {
        match (current, expected) {
            (None, None) => Self::new(PolicyOwner::User(principal)),
            (Some(policy), Some(binding)) => {
                binding.check(policy)?;
                binding.next_revision()
            }
            _ => Err(Error::conflict("Auto-RAG policy changed")),
        }
    }

    pub fn check(&self, policy: &super::AutoRagPolicy) -> Result<()> {
        self.validate()?;
        if policy.binding.as_ref() != Some(self) {
            return Err(Error::conflict("Auto-RAG policy changed"));
        }
        Ok(())
    }
}

impl super::AutoRagPolicy {
    pub fn needs_adoption(&self) -> bool {
        !super::is_bucket_auto_index_policy_id(&self.policy_id)
            && self
                .binding
                .as_ref()
                .is_none_or(|b| matches!(b.owner, PolicyOwner::Staged(_)))
    }
}
