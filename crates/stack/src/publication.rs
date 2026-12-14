//! Internal owner protocol. No deserializable authority, generic RPC, or grant.
//! Callers supply the authenticated principal and configured service region
//! after checking the ordinary resource permission on each call, including replay.
pub mod table;
use crate::engine::{Digest, PhysicalId, PhysicalName, ResourceAddr, StackTarget};
use contracts::{
    authz::Principal,
    table::{
        TransactWriteAction,
        decision::{DecisionId, Outcome},
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

pub enum Caller<'a> {
    Local(&'a Principal),
    Gateway {
        account: &'a str,
        arn: &'a str,
        userid: &'a str,
    },
}

impl<'a> From<&'a Principal> for Caller<'a> {
    fn from(p: &'a Principal) -> Self {
        Self::Local(p)
    }
}

impl<'a> Caller<'a> {
    pub fn local(&self) -> Result<&'a Principal> {
        match self {
            Self::Local(p) => Ok(p),
            _ => Err(Error::Unauthorized),
        }
    }

    fn account(&self) -> Result<&str> {
        match self {
            Self::Local(p) if p.is_authenticated() => Ok(p.namespace()),
            Self::Gateway {
                account,
                arn,
                userid,
            } if !userid.is_empty()
                && contracts::authz::parse_arn(arn).is_ok_and(|a| a.namespace == *account) =>
            {
                Ok(account)
            }
            _ => Err(Error::Unauthorized),
        }
    }
}

pub struct Scope<'a> {
    pub principal: Caller<'a>,
    pub region: &'a str,
    pub guards: contracts::stack_rpc::mutation::EpochGuards,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Mutation {
    Create,
    Update(PhysicalId),
    Delete(PhysicalId),
}

/// Intent includes the canonical payload and dependency identities. The
/// journal's operation_id is stable across attempts and lease acquisitions.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Intent {
    pub target: StackTarget,
    pub address: ResourceAddr,
    pub name: PhysicalName,
    pub mutation: Mutation,
    pub operation_id: Digest,
    pub digest: Digest,
}

impl Intent {
    pub fn validate(&self, scope: &Scope<'_>) -> Result<()> {
        if scope.principal.account()? != self.target.account {
            return Err(Error::Unauthorized);
        }
        contracts::validation::validate_segment_id(scope.region)?;
        self.address.validate_logical()?;
        if self.name.as_str().trim().is_empty() {
            return Err(Error::invalid_input("name", "missing physical name"));
        }
        for d in [&self.digest, &self.operation_id] {
            model::hex::decode_array_lower::<32>(d.as_str(), "invalid stack digest")?;
        }
        Ok(())
    }
}

/// Immutable owner plan, including its exact incarnation (never a name alias).
/// The owner digest commits to the recoverable projection and conflict set.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Descriptor {
    pub intent: Intent,
    pub region: String,
    pub incarnation: PhysicalId,
    pub owner_digest: [u8; 32],
}

/// Persist this entire reference with the prepared image. It contains no
/// lease credential. Even an expired reservation needs a terminal decision.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Preparation {
    pub descriptor: Descriptor,
    pub decision: DecisionId,
    pub revision_digest: Digest,
    pub transaction_digest: [u8; 32],
}

#[derive(Serialize, Deserialize)]
pub struct PendingPage {
    pub entries: Vec<Preparation>,
    pub next: Option<Vec<u8>>,
}

/// Trusted resource owner, never supplied by a wire client. One owner may
/// represent multiple stores and must cover all their durable references.
pub trait PublicationParticipant: Send + Sync {
    /// Pure construction of conditional table effects for atomic co-commit.
    /// Use settled point reads on these keys. No independent effect writes.
    fn actions(&self, descriptor: &Descriptor) -> Result<Vec<TransactWriteAction>>;

    /// Return success only after durable invisible staging, including every
    /// conflict reservation and all inputs needed for infallible projection.
    /// Readers (including lists and caches) and writers must resolve or block
    /// until finalization. A failed prepare may still require abort delivery.
    fn prepare(&self, prepared: &Preparation) -> Result<()>;

    /// Idempotent, exact-reference projection or discard. Never re-evaluate
    /// lease, intent or time. Atomically remove only this preparation. Preserve
    /// the attempt fence against late deliveries and preparation retries.
    fn finalize(&self, prepared: &Preparation, outcome: Outcome) -> Result<()>;

    /// One bounded page of the owner's persistent work index at startup,
    /// promotion and periodically. Revisit unresolved entries on the next pass.
    fn pending(&self, after: Option<&[u8]>, limit: usize) -> Result<PendingPage>;

    /// True only after every owner has permanently released this attempt.
    fn released(&self, descriptor: &Descriptor, decision: DecisionId) -> Result<bool>;
}

impl Preparation {
    /// Match the durable guard, including its original authority term.
    pub fn evidence(
        &self,
        authority: &dyn contracts::table::decision::DecisionPort,
    ) -> Result<contracts::table::decision::DecisionRecord> {
        use contracts::table::decision::{DecisionReply, DecisionRequest};
        self.validate_attempt()?;
        if let DecisionReply::Record(r) =
            authority.decision(&DecisionRequest::Lookup(self.decision))?
            && r.reservation.id == self.decision
            && r.reservation.digest == self.transaction_digest
            && r.reservation.commit_before_ms.is_some()
        {
            r.validate()?;
            return Ok(r);
        }
        Err(Error::outcome_unknown("missing publication evidence"))
    }

    /// A commit cannot expose owner state until the receipt and ownership
    /// rows are visible. An undecided reservation remains eligible to stage.
    pub fn projection_evidence(
        &self,
        authority: &dyn contracts::table::decision::DecisionPort,
    ) -> Result<contracts::table::decision::DecisionRecord> {
        let record = self.evidence(authority)?;
        if record.decision == Some(Outcome::Commit) && !record.settled() {
            return Err(Error::outcome_unknown("publication delivery incomplete"));
        }
        Ok(record)
    }

    /// Check the logical attempt before asking the authority for its exact record.
    pub fn validate_attempt(&self) -> Result<()> {
        use crate::engine::canonical_json_digest;
        use contracts::table::decision::guarded_transaction;
        let invalid = || Error::conflict("invalid publication attempt");
        let binding = canonical_json_digest(&self.descriptor).map_err(|_| invalid())?;
        let attempt =
            canonical_json_digest(&(&self.revision_digest, binding)).map_err(|_| invalid())?;
        let expected = DecisionId::publication(guarded_transaction(attempt.as_str()));
        if self.decision.logical_key() != expected.logical_key() {
            return Err(invalid());
        }
        Ok(())
    }
}
