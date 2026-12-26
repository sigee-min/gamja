//! Pure settlement of one logical contribution against a scope's byte totals.
use contracts::{
    ops::{Contribution, Fence},
    write_identity::DecisionEvidence::{self, Abort, Commit},
};
use model::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase<'a> {
    Absent,
    Held(&'a Contribution),
    Prepared(&'a Contribution),
    Committed(&'a Contribution),
    Aborted(&'a Contribution),
}

#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    Hold,
    Prepare,
    /// Timeout, cancellation and missing evidence all supply None.
    Resolve(Option<DecisionEvidence<'a>>),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bytes {
    pub committed: u64,
    pub outstanding: u64,
}

/// Apply one event at the current authority. The caller publishes both outputs together.
pub fn transition<'a>(
    phase: Phase<'a>,
    mut bytes: Bytes,
    contribution: &'a Contribution,
    observed: Fence,
    current: Fence,
    event: Event<'_>,
) -> Result<(Phase<'a>, Bytes)> {
    use Event::*;
    use Phase::*;
    let c = contribution;
    let owner = &c.owner;
    if owner.tenant.trim().is_empty()
        || owner.incarnation != c.decision.incarnation()
        || owner.catalog_revision == 0
        || owner.owner_generation == 0
        || c.scopes.is_empty()
    {
        return Err(Error::conflict("unverified quota ownership"));
    }
    if observed != current {
        return Err(Error::conflict("stale quota fence"));
    }
    if let Held(old) | Prepared(old) | Committed(old) | Aborted(old) = phase
        && old != c
    {
        return Err(Error::conflict("changed quota contribution"));
    }
    if let Resolve(Some(Commit(id) | Abort(id))) = event
        && id != &c.decision
    {
        return Err(Error::conflict("unrelated quota decision"));
    }

    let growth = c.after.saturating_sub(c.before);
    let invalid = || Error::conflict("invalid quota byte total");
    let next = match (phase, event) {
        (_, Resolve(None)) => phase,
        (Absent, Hold) => {
            bytes.outstanding = bytes.outstanding.checked_add(growth).ok_or_else(invalid)?;
            bytes
                .committed
                .checked_add(bytes.outstanding)
                .ok_or_else(invalid)?;
            Held(c)
        }
        (_, Hold) => phase,
        (Held(_), Prepare) => Prepared(c),
        (Prepared(_) | Committed(_), Prepare)
        | (Committed(_), Resolve(Some(Commit(_))))
        | (Aborted(_), Resolve(Some(Abort(_)))) => phase,
        (Prepared(_), Resolve(Some(Commit(_)))) => {
            bytes.committed = u64::try_from(
                i128::from(bytes.committed) + i128::from(c.after) - i128::from(c.before),
            )
            .map_err(|_| invalid())?;
            Committed(c)
        }
        (Held(_) | Prepared(_), Resolve(Some(Abort(_)))) => Aborted(c),
        _ => return Err(Error::conflict("invalid quota transition")),
    };
    if matches!(phase, Held(_) | Prepared(_)) && matches!(next, Committed(_) | Aborted(_)) {
        bytes.outstanding = bytes.outstanding.checked_sub(growth).ok_or_else(invalid)?;
    }
    Ok((next, bytes))
}
