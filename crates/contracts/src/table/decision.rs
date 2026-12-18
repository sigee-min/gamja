//! Internal transaction authority. Logical keys never include a route, term or retry attempt.
use super::{MAX_TRANSACT_WRITE_ITEMS, PartitionId, TableId, TransactId};
use crate::{
    binary_serde::skip_none_in_human_readable as skip_none,
    replication::{AuthorityTerm, ReplicaGroupId},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// ClientRequestToken replay protection begins when the last participant settles.
pub const TX_TOKEN_TTL_MS: u64 = 600_000;
/// Bound orphaned reservations even when no participant installed a lock.
pub const RESERVATION_TTL_MS: u64 = 300_000;

pub const MAX_DECISION_PAGE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionAuthority {
    pub group: ReplicaGroupId,
    pub term: AuthorityTerm,
}

/// A durable branch ID has exactly one decision row across all storage engines.
/// Revisions are never reset, including after deletion. No clock releases a hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BranchPhase {
    Inspect,
    Creating,
    Live,
    Deleting,
    Vacant,
}

/// Physical participant and the topology under which it was selected.
/// During Inspect this is the coordinator, never evidence of historic location.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchPlacement {
    pub participant: DecisionAuthority,
    pub shard: u32,
    pub epoch: u64,
    pub revision: u64,
}

/// Original partition ownership is part of the durable decision, independent
/// of the currently reachable leaders. Retain every range for reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableForkBinding {
    pub created_ms: u64,
    pub schema: u64,
    pub directory: super::PartitionDirectorySnapshot,
}

impl TableForkBinding {
    pub fn owners(&self) -> Result<std::collections::BTreeSet<ReplicaGroupId>> {
        self.directory.validate()?;
        Ok(self
            .directory
            .partitions
            .iter()
            .map(|range| range.group_id)
            .collect())
    }
}

macro_rules! versioned_binary_serde {
    ($ty:ident, $remote:ident, $remote_str:literal, $ver:literal, $ver_err:literal, $val_err:literal) => {
        impl Serialize for $ty {
            fn serialize<S: serde::Serializer>(
                &self,
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                if s.is_human_readable() {
                    $remote::serialize(self, s)
                } else {
                    self.validate().map_err(serde::ser::Error::custom)?;
                    #[derive(Serialize)]
                    struct V<'a>(u8, #[serde(with = $remote_str)] &'a $ty);
                    V($ver, self).serialize(s)
                }
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(
                d: D,
            ) -> std::result::Result<Self, D::Error> {
                if d.is_human_readable() {
                    $remote::deserialize(d)
                } else {
                    #[derive(Deserialize)]
                    struct V(u8, #[serde(with = $remote_str)] $ty);
                    let V(ver, val) = V::deserialize(d)?;
                    if ver != $ver {
                        return Err(serde::de::Error::custom($ver_err));
                    }
                    val.validate()
                        .map_err(|_| serde::de::Error::custom($val_err))?;
                    Ok(val)
                }
            }
        }
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchReservation {
    pub branch: String,
    pub revision: u64,
    pub incarnation: u64,
    pub operation: [u8; 16],
    pub placement: BranchPlacement,
    pub phase: BranchPhase,
    /// None for a single physical owner. The coordinator group remains
    /// stable across leadership changes for a distributed table fork.
    pub fork: Option<Box<TableForkBinding>>,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "BranchReservation")]
struct BranchReservationSerde {
    branch: String,
    revision: u64,
    incarnation: u64,
    operation: [u8; 16],
    placement: BranchPlacement,
    phase: BranchPhase,
    fork: Option<Box<TableForkBinding>>,
}
versioned_binary_serde!(
    BranchReservation,
    BranchReservationSerde,
    "BranchReservationSerde",
    3,
    "invalid branch reservation version",
    "invalid branch reservation"
);

impl BranchReservation {
    /// Physical high water survives frame removal. A delayed install must never
    /// observe the same empty slot twice, even on the same shard.
    #[cfg(feature = "object")]
    pub fn stamp_key(id: &crate::branch::BranchId) -> Vec<u8> {
        [
            crate::branch_cow::BRANCH_STATE_PREFIX,
            b"\0reservation/",
            id.as_bytes(),
        ]
        .concat()
    }

    #[cfg(feature = "object")]
    pub fn check_install(
        id: &crate::branch::BranchId,
        previous: Option<&Self>,
        hold: Option<&Self>,
    ) -> Result<()> {
        if previous
            .is_some_and(|old| old.branch != id.as_str() || old.phase != BranchPhase::Deleting)
            || hold.is_some_and(|h| {
                h.branch != id.as_str()
                    || h.phase != BranchPhase::Creating
                    || h.validate().is_err()
                    || previous.is_some_and(|old| old.revision >= h.incarnation)
            })
        {
            return Err(Error::conflict("stale branch installation"));
        }
        Ok(())
    }

    #[cfg(feature = "object")]
    pub fn check_release(
        id: &crate::branch::BranchId,
        stamp: Option<&Self>,
        hold: Option<&Self>,
        deleting: bool,
    ) -> Result<()> {
        match (stamp, hold) {
            (Some(old), Some(next))
                if next.branch == id.as_str()
                    && next.phase == BranchPhase::Deleting
                    && (if deleting {
                        old == next
                    } else {
                        old.phase == BranchPhase::Creating
                            && next.follows(Some(&old.successor(BranchPhase::Live)?))
                    }) =>
            {
                Ok(())
            }
            (None, None) => Ok(()),
            (Some(old), None)
                if old.phase == BranchPhase::Deleting && old.branch == id.as_str() =>
            {
                Ok(())
            }
            _ => Err(Error::conflict("stale branch release")),
        }
    }

    pub fn successor(&self, phase: BranchPhase) -> Result<Self> {
        Ok(Self {
            revision: self
                .revision
                .checked_add(1)
                .ok_or_else(|| Error::conflict("branch revision exhausted"))?,
            phase,
            ..self.clone()
        })
    }

    pub fn publish(self, port: &dyn BranchReservationPort, prior: Option<&Self>) -> Result<Self> {
        if !self.follows(prior) {
            return Err(Error::conflict("invalid branch transition"));
        }
        let committed = port.branch_decision(BranchDecision::CompareExchange {
            expected: prior.cloned().map(Box::new),
            next: self.clone(),
        })?;
        if committed.as_ref() != Some(&self) {
            return Err(Error::outcome_unknown("branch transition unresolved"));
        }
        Ok(self)
    }

    pub fn validate(&self) -> Result<()> {
        crate::validation::validate_branch_id(&self.branch)?;
        self.placement.participant.group.validate()?;
        self.placement.participant.term.validate()?;
        if let Some(fork) = &self.fork {
            let owners = fork.owners()?;
            if fork.created_ms == 0
                || owners.len() < 2
                || !owners.contains(&self.placement.participant.group)
            {
                return Err(Error::InvalidArgument(
                    "invalid table fork coordinator".into(),
                ));
            }
        }
        if self.branch == "main"
            || self.incarnation == 0
            || self.incarnation > self.revision
            || self.operation == [0; 16]
            || self.placement.epoch == 0
            || self.placement.revision == 0
        {
            return Err(Error::InvalidArgument("invalid branch reservation".into()));
        }
        Ok(())
    }

    /// A previously unseen ID must be held during inventory before a writer
    /// can claim it. A tombstone preserves the revision high-water mark.
    pub fn follows(&self, prior: Option<&Self>) -> bool {
        use BranchPhase::*;
        if self.validate().is_err() {
            return false;
        }
        let Some(old) = prior else {
            return self.phase == Inspect && self.revision == 1 && self.incarnation == 1;
        };
        if old.validate().is_err()
            || self.branch != old.branch
            || (old.phase != Vacant && self.fork != old.fork)
            || (old.phase != Vacant
                && old.fork.is_some()
                && (self.placement.participant.group != old.placement.participant.group
                    || self.placement.shard != old.placement.shard
                    || self.placement.participant.term < old.placement.participant.term))
            || old.revision.checked_add(1) != Some(self.revision)
            || self.placement.epoch < old.placement.epoch
            || self.placement.revision < old.placement.revision
        {
            return false;
        }
        match (old.phase, self.phase) {
            (Vacant, Inspect) => {
                self.incarnation == self.revision && self.operation != old.operation
            }
            (Live, Deleting) => {
                self.incarnation == old.incarnation
                    && self.operation != old.operation
                    && self.placement.shard == old.placement.shard
                    && self.placement.participant.group == old.placement.participant.group
                    && self.placement.participant.term >= old.placement.participant.term
            }
            (Inspect, Creating) | (Creating, Live) | (Deleting, Vacant) => {
                self.operation == old.operation
                    && self.incarnation == old.incarnation
                    && self.placement == old.placement
            }
            _ => false,
        }
    }
}

/// A projection ID has one claim regardless of requested mode or origin.
/// A vacant row remains as the high water mark for delayed deletes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionClaim {
    pub id: crate::projection_id::ProjectionId,
    pub revision: u64,
    pub incarnation: u64,
    pub operation: [u8; 16],
    pub fingerprint: [u8; 32],
    pub placement: BranchPlacement,
    pub phase: BranchPhase,
    pub origin: Option<Box<BranchReservation>>,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "ProjectionClaim")]
struct ProjectionClaimSerde {
    id: crate::projection_id::ProjectionId,
    revision: u64,
    incarnation: u64,
    operation: [u8; 16],
    fingerprint: [u8; 32],
    placement: BranchPlacement,
    phase: BranchPhase,
    origin: Option<Box<BranchReservation>>,
}
versioned_binary_serde!(
    ProjectionClaim,
    ProjectionClaimSerde,
    "ProjectionClaimSerde",
    3,
    "invalid projection claim version",
    "invalid projection claim"
);

impl ProjectionClaim {
    pub fn lookup(
        port: &dyn DecisionPort,
        id: &crate::projection_id::ProjectionId,
    ) -> Result<Option<Self>> {
        match port.decision(&DecisionRequest::Branch {
            authority: None,
            request: Box::new(BranchDecision::ProjectionRead(id.clone())),
        })? {
            DecisionReply::Projection(row)
                if row
                    .as_ref()
                    .is_none_or(|p| p.id == *id && p.validate().is_ok()) =>
            {
                Ok(row.map(|p| *p))
            }
            _ => Err(Error::outcome_unknown("unresolved projection placement")),
        }
    }

    pub fn publish(self, port: &dyn DecisionPort, prior: Option<&Self>) -> Result<Self> {
        if !self.follows(prior) {
            return Err(Error::conflict("invalid projection transition"));
        }
        let request = BranchDecision::ProjectionCas {
            expected: prior.cloned().map(Box::new),
            next: Box::new(self.clone()),
        };
        match port.decision(&DecisionRequest::Branch {
            authority: None,
            request: Box::new(request),
        })? {
            DecisionReply::Projection(Some(row)) if *row == self => Ok(self),
            DecisionReply::Rejected => Err(Error::conflict("projection placement changed")),
            _ => Err(Error::outcome_unknown("projection transition unresolved")),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let p = self.placement;
        p.participant.group.validate()?;
        p.participant.term.validate()?;
        if self.incarnation == 0
            || self.revision < self.incarnation
            || p.epoch == 0
            || p.revision == 0
            || self.operation == [0; 16]
            || self.fingerprint == [0; 32]
        {
            return Err(Error::InvalidArgument("invalid projection claim".into()));
        }
        if let Some(origin) = &self.origin {
            origin.validate()?;
            if origin.phase != BranchPhase::Live
                || origin.fork.is_some()
                || origin.placement.participant.group != p.participant.group
                || origin.placement.shard != p.shard
                || origin.placement.participant.term > p.participant.term
                || origin.placement.epoch > p.epoch
                || origin.placement.revision > p.revision
            {
                return Err(Error::conflict("projection origin placement mismatch"));
            }
        }
        Ok(())
    }

    pub fn follows(&self, prior: Option<&Self>) -> bool {
        use BranchPhase::*;
        if self.validate().is_err() {
            return false;
        }
        let Some(old) = prior else {
            return self.phase == Inspect && self.revision == 1;
        };
        if old.validate().is_err()
            || self.id != old.id
            || old.revision.checked_add(1) != Some(self.revision)
            || self.placement.epoch < old.placement.epoch
            || self.placement.revision < old.placement.revision
        {
            return false;
        }
        if old.phase == Vacant {
            return self.phase == Inspect
                && self.incarnation == self.revision
                && self.operation != old.operation;
        }
        self.incarnation == old.incarnation
            && self.origin == old.origin
            && self.fingerprint == old.fingerprint
            && self.placement.shard == old.placement.shard
            && self.placement.participant.group == old.placement.participant.group
            && self.placement.participant.term >= old.placement.participant.term
            && match (old.phase, self.phase) {
                (Inspect, Creating | Vacant) | (Creating, Live | Vacant) | (Deleting, Vacant) => {
                    self.operation == old.operation
                }
                (Live, Deleting) => self.operation != old.operation,
                _ => false,
            }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InventoryHold {
    Branch(BranchReservation),
    Projection(ProjectionClaim),
}

impl InventoryHold {
    fn valid_at(&self, epoch: u64, revision: u64) -> bool {
        let (phase, p) = match self {
            Self::Branch(b) if b.validate().is_ok() => (b.phase, b.placement),
            Self::Projection(p) if p.validate().is_ok() => (p.phase, p.placement),
            _ => return false,
        };
        phase != BranchPhase::Vacant && epoch >= p.epoch && revision >= p.revision
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BranchDecision {
    ProjectionRead(crate::projection_id::ProjectionId),
    ProjectionCas {
        expected: Option<Box<ProjectionClaim>>,
        next: Box<ProjectionClaim>,
    },
    /// Address the physical participant directly, never the decision bucket.
    Probe {
        hold: Box<InventoryHold>,
        epoch: u64,
        revision: u64,
    },
    Read(String),
    CompareExchange {
        expected: Option<Box<BranchReservation>>,
        next: BranchReservation,
    },
}

mod branch_decision_bin {
    use super::{BranchDecision, BranchReservation, InventoryHold, ProjectionClaim};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::borrow::Cow::{self, Borrowed};

    #[derive(Serialize, Deserialize)]
    enum Bin<'a> {
        Read(Cow<'a, str>),
        CompareExchange(
            Option<Cow<'a, BranchReservation>>,
            Cow<'a, BranchReservation>,
        ),
        ProbeBranch(Cow<'a, BranchReservation>, u64, u64),
        ProjectionRead(Cow<'a, crate::projection_id::ProjectionId>),
        ProjectionCas(Option<Cow<'a, ProjectionClaim>>, Cow<'a, ProjectionClaim>),
        ProbeProjection(Cow<'a, ProjectionClaim>, u64, u64),
    }

    pub fn serialize<S: Serializer>(v: &BranchDecision, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return v.serialize(s);
        }
        match v {
            BranchDecision::Read(id) => Bin::Read(Borrowed(id)),
            BranchDecision::CompareExchange { expected, next } => {
                Bin::CompareExchange(expected.as_deref().map(Borrowed), Borrowed(next))
            }
            BranchDecision::Probe {
                hold,
                epoch,
                revision,
            } => match hold.as_ref() {
                InventoryHold::Branch(b) => Bin::ProbeBranch(Borrowed(b), *epoch, *revision),
                InventoryHold::Projection(p) => {
                    Bin::ProbeProjection(Borrowed(p), *epoch, *revision)
                }
            },
            BranchDecision::ProjectionRead(id) => Bin::ProjectionRead(Borrowed(id)),
            BranchDecision::ProjectionCas { expected, next } => {
                Bin::ProjectionCas(expected.as_deref().map(Borrowed), Borrowed(next))
            }
        }
        .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Box<BranchDecision>, D::Error> {
        if d.is_human_readable() {
            return Box::<BranchDecision>::deserialize(d);
        }
        Ok(Box::new(match Bin::deserialize(d)? {
            Bin::Read(id) => BranchDecision::Read(id.into_owned()),
            Bin::CompareExchange(e, n) => BranchDecision::CompareExchange {
                expected: e.map(|b| Box::new(b.into_owned())),
                next: n.into_owned(),
            },
            Bin::ProbeBranch(b, epoch, revision) => BranchDecision::Probe {
                hold: Box::new(InventoryHold::Branch(b.into_owned())),
                epoch,
                revision,
            },
            Bin::ProjectionRead(id) => BranchDecision::ProjectionRead(id.into_owned()),
            Bin::ProjectionCas(e, n) => BranchDecision::ProjectionCas {
                expected: e.map(|p| Box::new(p.into_owned())),
                next: Box::new(n.into_owned()),
            },
            Bin::ProbeProjection(p, epoch, revision) => BranchDecision::Probe {
                hold: Box::new(InventoryHold::Projection(p.into_owned())),
                epoch,
                revision,
            },
        }))
    }
}

impl BranchDecision {
    pub fn logical_id(&self) -> &str {
        match self {
            Self::ProjectionRead(id) => id.as_str(),
            Self::ProjectionCas { next, .. } => next.id.as_str(),
            Self::Probe { hold, .. } => match hold.as_ref() {
                InventoryHold::Branch(b) => &b.branch,
                InventoryHold::Projection(p) => p.id.as_str(),
            },
            Self::Read(id) => id,
            Self::CompareExchange { next, .. } => &next.branch,
        }
    }

    /// A version byte plus the full digest is disjoint from all 48-byte 2PC keys.
    pub fn key(&self) -> Vec<u8> {
        let (version, domain) = match self {
            Self::ProjectionRead(_) | Self::ProjectionCas { .. } => {
                (2, b"gamja/projection/reservation/v1".as_slice())
            }
            _ => (1, b"gamja/branch/reservation/v1".as_slice()),
        };
        let digest = model::ChunkId::from_parts([domain, self.logical_id().as_bytes()]);
        [&[version][..], &digest.0].concat()
    }

    pub fn bucket(&self) -> u8 {
        self.key()[1]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecisionId {
    /// Assigned by the reserving primary. Never part of the logical token key.
    pub authority: Option<DecisionAuthority>,
    pub scope: [u8; 32],
    pub transaction: TransactId,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "DecisionId")]
struct DecisionIdJson {
    authority: Option<DecisionAuthority>,
    scope: [u8; 32],
    transaction: TransactId,
}

impl Serialize for DecisionId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return DecisionIdJson::serialize(self, s);
        }
        let mut auth = [0u8; 24];
        if let Some(a) = self.authority {
            auth[..16].copy_from_slice(&a.group.0);
            auth[16..24].copy_from_slice(&a.term.get().to_be_bytes());
        }
        (self.scope, self.transaction.0, auth).serialize(s)
    }
}

impl<'de> Deserialize<'de> for DecisionId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        if d.is_human_readable() {
            return DecisionIdJson::deserialize(d);
        }
        let (scope, tx, auth) = <([u8; 32], [u8; 16], [u8; 24])>::deserialize(d)?;
        let mut bytes = [0u8; Self::ENCODED_LEN];
        bytes[..32].copy_from_slice(&scope);
        bytes[32..48].copy_from_slice(&tx);
        bytes[48..72].copy_from_slice(&auth);
        Self::decode_from(&mut model::binary::ByteCursor::new(&bytes))
            .map_err(serde::de::Error::custom)
    }
}

impl DecisionId {
    /// The table namespace is shared by local and gateway coordinators.
    pub fn table(transaction: TransactId) -> Self {
        Self {
            authority: None,
            scope: model::ChunkId::from_bytes(b"gamja/table/2pc/v1").0,
            transaction,
        }
    }

    /// An owner outside the table engine can retain a prepared reference.
    /// Allocate a fresh identity per publication, even for a retry after abort.
    pub fn publication(transaction: TransactId) -> Self {
        Self {
            authority: None,
            scope: model::ChunkId::from_bytes(b"gamja/stack/publication/v1").0,
            transaction,
        }
    }

    fn validate(&self) -> Result<()> {
        self.transaction.validate()?;
        if let Some(a) = self.authority {
            a.group.validate()?;
            a.term.validate()?;
        }
        Ok(())
    }

    /// Attempts have disjoint action namespaces, including after token reuse.
    pub fn action(self, attempt: u64, index: usize) -> TransactId {
        let base = self.transaction;
        let root = if attempt == 1 {
            base
        } else {
            TransactId::from_token_and_digest(
                "retry",
                model::ChunkId::from_parts([base.0.as_slice(), &attempt.to_be_bytes()]).0,
            )
        };
        root.derive_sub_tx_id(index)
    }

    /// Shared durable identity for participant locks, GC evidence and Table RPC.
    pub fn encode_into(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.scope);
        out.extend_from_slice(&self.transaction.0);
        if let Some(a) = self.authority {
            out.extend_from_slice(&a.group.0);
            out.extend_from_slice(&a.term.get().to_be_bytes());
        } else {
            out.extend_from_slice(&[0; 24]);
        }
    }

    pub const ENCODED_LEN: usize = 32 + 16 + 24;

    pub fn decode_from(cur: &mut model::binary::ByteCursor<'_>) -> Result<Self> {
        let scope = cur.read_bytes()?;
        let transaction = TransactId(cur.read_bytes()?);
        let group = ReplicaGroupId(cur.read_bytes()?);
        let term = AuthorityTerm(cur.read_u64_be()?);
        let authority = if group.0 == [0; 16] && term == AuthorityTerm::ZERO {
            None
        } else {
            group.validate()?;
            term.validate()?;
            Some(DecisionAuthority { group, term })
        };
        Ok(Self {
            scope,
            transaction,
            authority,
        })
    }

    pub fn key(self) -> Vec<u8> {
        [self.scope.as_slice(), &self.transaction.0].concat()
    }
    pub fn bucket(self) -> u8 {
        model::ChunkId::from_parts([self.scope.as_slice(), &self.transaction.0]).0[0]
    }

    /// Binary sort order of the durable key, independent of the serving term.
    pub fn logical_key(&self) -> (&[u8; 32], &[u8; 16]) {
        (&self.scope, &self.transaction.0)
    }
}

/// Stable prepared action identity, independent of agent and replica placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Participant {
    pub table: TableId,
    pub partition: PartitionId,
    pub action: TransactId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    pub id: DecisionId,
    pub digest: [u8; 32],
    pub attempt: u64,
    /// Immutable across retries. Independent of lock leases and replay retention.
    #[serde(default, skip_serializing_if = "skip_none")]
    pub commit_before_ms: Option<u64>,
    /// Strictly increasing. Duplicate or noncanonical identities are invalid.
    pub participants: Vec<Participant>,
    /// In canonical participant order. Empty for local shard transactions.
    pub groups: Vec<ReplicaGroupId>,
}

fn guarded_domain() -> [u8; 32] {
    model::ChunkId::from_bytes(b"gamja/table/guarded/v1").0
}

pub fn guarded_transaction(token: &str) -> TransactId {
    TransactId::from_token_and_digest(token, guarded_domain())
}

/// Guarded tokens address a single row even when the caller changes the
/// payload or bound. The complete binding is compared inside that row.
pub fn guarded_identity(
    req: &super::TransactWriteReq,
    before_ms: u64,
) -> Result<(TransactId, [u8; 32])> {
    guarded_identity_with_limit(req, before_ms, super::MAX_ITEM_BYTES)
}

pub fn guarded_identity_with_limit(
    req: &super::TransactWriteReq,
    before_ms: u64,
    limit: usize,
) -> Result<(TransactId, [u8; 32])> {
    let token = req.client_request_token.as_deref().ok_or_else(|| {
        Error::invalid_input("client_request_token", "commit deadline requires a token")
    })?;
    let domain = guarded_domain();
    let transaction = guarded_transaction(token);
    let digest = model::ChunkId::from_bytes(
        &[
            domain.as_slice(),
            &super::hash_transact_write_req_with_limit(req, limit)?,
            &before_ms.to_be_bytes(),
        ]
        .concat(),
    )
    .0;
    Ok((transaction, digest))
}

impl Reservation {
    pub fn commit_guard(&self) -> Option<model::KvCommitDeadline> {
        let before_ms = self.commit_before_ms?;
        let action = self
            .id
            .action(self.attempt, super::MAX_TRANSACT_WRITE_ITEMS);
        Some(model::KvCommitDeadline {
            operation: model::OperationId(u128::from_be_bytes(action.0)),
            before_ms,
        })
    }

    pub fn validate(&self) -> Result<()> {
        self.id.validate()?;
        if !self.groups.is_empty() && self.groups.len() != self.participants.len() {
            return Err(Error::invalid_input(
                "groups",
                "missing 2PC participant group",
            ));
        }
        for group in &self.groups {
            group.validate()?;
        }
        if self.attempt == 0
            || !(1..=MAX_TRANSACT_WRITE_ITEMS).contains(&self.participants.len())
            || !self.participants.windows(2).all(|p| p[0] < p[1])
        {
            return Err(Error::InvalidArgument(
                "invalid decision participants".into(),
            ));
        }
        if self.attempt > 1 {
            let mut expected: Vec<_> = (0..self.participants.len())
                .map(|i| self.id.action(self.attempt, i))
                .collect();
            let mut actual: Vec<_> = self.participants.iter().map(|p| p.action).collect();
            expected.sort_unstable();
            actual.sort_unstable();
            if actual != expected {
                return Err(Error::InvalidArgument(
                    "invalid retry action identities".into(),
                ));
            }
        }
        for p in &self.participants {
            p.table.validate()?;
            p.partition.validate()?;
            p.action.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    Abort,
    Commit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub reservation: Reservation,
    /// Authority time. Reservation deadline while undecided, replay deadline
    /// after the last commit or abort acknowledgment. Ignored during delivery.
    pub deadline_ms: u64,
    pub revision: u64,
    pub decision: Option<Outcome>,
    pub acknowledged: Vec<Participant>,
}

impl DecisionRecord {
    pub fn validate(&self) -> Result<()> {
        self.reservation.validate()?;
        if self.deadline_ms == 0
            || self.acknowledged.len() > self.reservation.participants.len()
            || self.revision
                != 1 + u64::from(self.decision.is_some()) + self.acknowledged.len() as u64
            || (self.decision.is_none() && !self.acknowledged.is_empty())
            || !self.acknowledged.windows(2).all(|p| p[0] < p[1])
            || self
                .acknowledged
                .iter()
                .any(|p| self.reservation.participants.binary_search(p).is_err())
        {
            return Err(Error::InvalidArgument("invalid decision state".into()));
        }
        Ok(())
    }

    pub fn reserved(reservation: Reservation, now_ms: u64) -> Self {
        Self {
            reservation,
            deadline_ms: now_ms.saturating_add(RESERVATION_TTL_MS),
            revision: 1,
            decision: None,
            acknowledged: Vec::new(),
        }
    }

    fn retention_expired(&self, now_ms: u64) -> bool {
        self.reservation.commit_before_ms.is_none() && self.settled() && now_ms >= self.deadline_ms
    }

    /// Confirmed rollback permits immediate retry of the same payload. Only
    /// ordinary transactions release the digest binding after terminal retention.
    pub fn can_advance(&self, next: &Reservation, now_ms: u64) -> bool {
        self.reservation.id == next.id
            && self.reservation.id.scope != DecisionId::publication(next.id.transaction).scope
            && self.reservation.commit_before_ms == next.commit_before_ms
            && self.reservation.attempt.checked_add(1) == Some(next.attempt)
            && self.settled()
            && ((self.decision == Some(Outcome::Abort) && self.reservation.digest == next.digest)
                || self.retention_expired(now_ms))
            && next.participants.iter().all(|p| {
                self.reservation
                    .participants
                    .iter()
                    .all(|old| p.action != old.action)
            })
    }

    pub fn reserve_reply(self, requested: &Reservation, now_ms: u64) -> DecisionReply {
        if self.reservation != *requested {
            DecisionReply::Rejected
        } else if self.retention_expired(now_ms) {
            DecisionReply::Expired(self)
        } else {
            DecisionReply::Record(self)
        }
    }

    /// Stage the final acknowledgment and replay deadline in the same CAS.
    pub fn record_ack(&mut self, participant: Participant, now_ms: u64) -> Result<bool> {
        if self.decision.is_none()
            || self
                .reservation
                .participants
                .binary_search(&participant)
                .is_err()
        {
            return Err(Error::invalid_input(
                "participant",
                "invalid decision acknowledgment",
            ));
        }
        let Err(index) = self.acknowledged.binary_search(&participant) else {
            return Ok(false);
        };
        self.acknowledged.insert(index, participant);
        self.revision += 1;
        if self.settled() {
            self.deadline_ms = now_ms.saturating_add(TX_TOKEN_TTL_MS);
        }
        Ok(true)
    }

    pub fn acknowledge(&self, port: &dyn DecisionPort, participant: Participant) -> Result<()> {
        let outcome = self
            .decision
            .ok_or_else(|| Error::outcome_unknown("missing decision"))?;
        let reply = port.decision(&DecisionRequest::Ack {
            reservation: self.reservation.clone(),
            outcome,
            participant,
        })?;
        match reply {
            DecisionReply::Record(r)
                if r.reservation == self.reservation
                    && r.decision == self.decision
                    && r.acknowledged.binary_search(&participant).is_ok() =>
            {
                Ok(())
            }
            _ => Err(Error::outcome_unknown(
                "unconfirmed transaction acknowledgment",
            )),
        }
    }

    pub fn settled(&self) -> bool {
        self.decision.is_some() && self.acknowledged == self.reservation.participants
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionCursor {
    pub bucket: u8,
    pub after: Option<DecisionId>,
}

impl DecisionCursor {
    pub(crate) fn is_valid(&self) -> bool {
        self.after
            .is_none_or(|id| id.bucket() == self.bucket && id.validate().is_ok())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionRequest {
    /// Must succeed before prepare. Identical reservations replay the existing state.
    /// A fresh set of action IDs may advance a settled abort or expired settled commit.
    Reserve(Reservation),
    Lookup(DecisionId),
    /// Commit requires exactly the canonical participant votes. Abort carries none.
    Decide {
        reservation: Reservation,
        revision: u64,
        outcome: Outcome,
        votes: Vec<Participant>,
    },
    Ack {
        reservation: Reservation,
        outcome: Outcome,
        participant: Participant,
    },
    /// Follow next even for empty buckets. Only pending identities count toward the limit.
    Unresolved {
        cursor: DecisionCursor,
        #[serde(with = "crate::binary_serde::usize_u32")]
        limit: usize,
    },
    /// Unbound only inside the routing Agent. Agent peers require exact authority.
    Branch {
        authority: Option<DecisionAuthority>,
        #[serde(with = "branch_decision_bin")]
        request: Box<BranchDecision>,
    },
}

impl DecisionRequest {
    pub fn provisions_table(&self) -> bool {
        // A legacy mount can be the first projection inspected after
        // activation. Resolve absence through the same authority as a
        // first create, never by treating a failed lookup as an empty row.
        matches!(self, Self::Reserve(_))
            || matches!(self, Self::Branch { request, .. } if matches!(
                request.as_ref(),
                BranchDecision::CompareExchange {expected: None, ..}
                | BranchDecision::ProjectionCas{expected:None,..}
                | BranchDecision::ProjectionRead(_)
            ))
    }

    pub fn id(&self) -> Option<DecisionId> {
        match self {
            Self::Lookup(id) => Some(*id),
            Self::Reserve(r)
            | Self::Decide { reservation: r, .. }
            | Self::Ack { reservation: r, .. } => Some(r.id),
            Self::Unresolved { .. } | Self::Branch { .. } => None,
        }
    }

    /// Reject malformed requests identically before sending and at the authority.
    pub fn is_valid(&self) -> bool {
        use DecisionRequest::*;
        match self {
            Branch { authority, request } => {
                authority.is_none_or(|a| a.group.validate().is_ok() && a.term.validate().is_ok())
                    && match request.as_ref() {
                        BranchDecision::ProjectionRead(_) => true,
                        BranchDecision::ProjectionCas { expected, next } => {
                            next.follows(expected.as_deref())
                        }
                        BranchDecision::Probe {
                            hold,
                            epoch,
                            revision,
                        } => authority.is_some() && hold.valid_at(*epoch, *revision),
                        BranchDecision::Read(id) => {
                            id != "main" && crate::validation::validate_branch_id(id).is_ok()
                        }
                        BranchDecision::CompareExchange { expected, next } => {
                            next.follows(expected.as_deref())
                        }
                    }
            }
            Lookup(id) => id.validate().is_ok(),
            Unresolved { cursor, limit } => {
                (1..=MAX_DECISION_PAGE).contains(limit) && cursor.is_valid()
            }
            Reserve(r) => r.validate().is_ok(),
            Decide {
                reservation: r,
                outcome,
                votes,
                revision,
            } => {
                *revision != 0
                    && r.validate().is_ok()
                    && match outcome {
                        Outcome::Commit => votes == &r.participants,
                        Outcome::Abort => votes.is_empty(),
                    }
            }
            Ack {
                reservation: r,
                participant,
                ..
            } => r.validate().is_ok() && r.participants.binary_search(participant).is_ok(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionReply {
    Absent,
    /// Definite identity, vote, outcome or revision mismatch.
    Rejected,
    Record(DecisionRecord),
    Page {
        records: Vec<DecisionRecord>,
        next: Option<DecisionCursor>,
    },
    /// Exact Reserve replay after terminal retention. Advancing still requires CAS.
    Expired(DecisionRecord),
    Branch(Option<BranchReservation>),
    /// A matching frame includes tombstones and pending clones. The mount
    /// digest covers every participating shard, not just the matching store.
    BranchInventory {
        authority: DecisionAuthority,
        epoch: u64,
        revision: u64,
        evidence: [u8; 32],
        location: Option<u32>,
    },
    Projection(Option<Box<ProjectionClaim>>),
}

/// Narrow port for branch writers. Routing and peer authority are never
/// chosen by a SQL, projection or Console caller.
pub trait BranchReservationPort: Send + Sync {
    fn branch_decision(&self, request: BranchDecision) -> Result<Option<BranchReservation>>;
}

/// Agent-owned coordination. Physical writers call this outside catalog,
/// schema and store locks. Only embedded mounts have complete local coverage.
#[cfg(feature = "object")]
pub trait BranchWriterPort: BranchReservationPort {
    fn reserve_install(
        &self,
        request: &crate::branch::CreateBranchReq,
        store_id: [u8; 16],
        lineage: &[u8],
    ) -> Result<BranchReservation>;
    /// Resume only the exact durable deletion, or its completed successor.
    fn release_from_stamp(
        &self,
        stamp: BranchReservation,
        store_id: [u8; 16],
    ) -> Result<Option<BranchReservation>> {
        match stamp.phase {
            BranchPhase::Creating => self.reserve_release(&stamp, store_id).map(Some),
            BranchPhase::Deleting => {
                let current = self
                    .branch_decision(BranchDecision::Read(stamp.branch.clone()))?
                    .ok_or(Error::NotFound)?;
                if current == stamp.successor(BranchPhase::Vacant)? {
                    return Ok(None);
                }
                if current != stamp {
                    return Err(Error::conflict("branch release changed"));
                }
                Ok(Some(stamp))
            }
            _ => Err(Error::conflict("invalid physical branch state")),
        }
    }
    fn reserve_release(
        &self,
        install: &BranchReservation,
        store_id: [u8; 16],
    ) -> Result<BranchReservation>;
}

impl<T: DecisionPort + ?Sized> BranchReservationPort for T {
    fn branch_decision(&self, request: BranchDecision) -> Result<Option<BranchReservation>> {
        let reply = self.decision(&DecisionRequest::Branch {
            authority: None,
            request: Box::new(request.clone()),
        })?;
        match reply {
            DecisionReply::Branch(row)
                if match &request {
                    BranchDecision::ProjectionRead(_)
                    | BranchDecision::ProjectionCas { .. }
                    | BranchDecision::Probe { .. } => false,
                    BranchDecision::Read(id) => row
                        .as_ref()
                        .is_none_or(|r| r.branch == *id && r.validate().is_ok()),
                    BranchDecision::CompareExchange { next, .. } => row.as_ref() == Some(next),
                } =>
            {
                Ok(row)
            }
            DecisionReply::Rejected => Err(Error::conflict("branch reservation changed")),
            _ => Err(Error::outcome_unknown(
                "unexpected branch reservation reply",
            )),
        }
    }
}

/// An ambiguous result must retain all participant fences until an authoritative lookup.
pub trait DecisionPort: Send + Sync {
    /// Whether this participant owns the reserved route. Standalone agents can
    /// lead several controller-assigned single-member groups.
    fn owns_participant_group(&self, _group: ReplicaGroupId) -> bool {
        false
    }

    fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply>;
}

#[cfg(feature = "test-support")]
#[derive(Default)]
pub struct TestDecisions(parking_lot::Mutex<Vec<DecisionRecord>>);

#[cfg(feature = "test-support")]
impl DecisionPort for TestDecisions {
    fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply> {
        assert!(request.is_valid());
        let mut rows = self.0.lock();
        let id = match request {
            DecisionRequest::Lookup(id) => *id,
            DecisionRequest::Reserve(r)
            | DecisionRequest::Decide { reservation: r, .. }
            | DecisionRequest::Ack { reservation: r, .. } => r.id,
            DecisionRequest::Branch { .. } | DecisionRequest::Unresolved { .. } => {
                panic!("unexpected test request")
            }
        };
        let row = rows.iter_mut().find(|r| r.reservation.id == id);
        let now = model::time::now_ms();
        let Some(row) = row else {
            if let DecisionRequest::Reserve(r) = request
                && r.attempt == 1
            {
                let fresh = DecisionRecord::reserved(r.clone(), now);
                rows.push(fresh.clone());
                return Ok(DecisionReply::Record(fresh));
            }
            return Ok(DecisionReply::Absent);
        };
        match request {
            DecisionRequest::Lookup(_) => (),
            DecisionRequest::Reserve(r) => {
                if row.can_advance(r, now) {
                    *row = DecisionRecord::reserved(r.clone(), now);
                }
                return Ok(row.clone().reserve_reply(r, now));
            }
            DecisionRequest::Decide {
                reservation,
                revision,
                outcome,
                ..
            } if *reservation == row.reservation
                && row.revision == *revision
                && row.decision.is_none() =>
            {
                row.decision = Some(*outcome);
                row.revision += 1;
            }
            DecisionRequest::Ack {
                reservation,
                outcome,
                participant,
            } if *reservation == row.reservation && row.decision == Some(*outcome) => {
                row.record_ack(*participant, now)?;
            }
            _ => return Ok(DecisionReply::Rejected),
        }
        Ok(DecisionReply::Record(row.clone()))
    }
}

#[cfg(feature = "test-support")]
impl TestDecisions {
    pub fn reserve(&self, action: TransactId, table: TableId, partition: PartitionId) {
        self.reserve_group(
            action,
            vec![Participant {
                action,
                table,
                partition,
            }],
        );
    }
    pub fn reserve_group(&self, transaction: TransactId, mut participants: Vec<Participant>) {
        participants.sort_unstable();
        let reservation = Reservation {
            id: DecisionId::table(transaction),
            digest: [9; 32],
            commit_before_ms: None,
            attempt: 1,
            groups: vec![],
            participants,
        };
        assert!(matches!(
            self.decision(&DecisionRequest::Reserve(reservation)),
            Ok(DecisionReply::Record(_))
        ));
    }
    pub fn finish(&self, transaction: TransactId, outcome: Outcome) {
        let Ok(DecisionReply::Record(r)) =
            self.decision(&DecisionRequest::Lookup(DecisionId::table(transaction)))
        else {
            panic!("missing test reservation")
        };
        let votes = if outcome == Outcome::Commit {
            r.reservation.participants.clone()
        } else {
            vec![]
        };
        assert!(matches!(
            self.decision(&DecisionRequest::Decide {
                reservation: r.reservation,
                revision: r.revision,
                outcome,
                votes
            }),
            Ok(DecisionReply::Record(_))
        ));
    }
}
