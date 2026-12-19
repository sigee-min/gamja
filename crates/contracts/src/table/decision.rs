//! Internal transaction authority. Logical keys never include a route, term or retry attempt.
mod authority;
mod branch;

pub use self::authority::DecisionAuthority;
use self::branch::branch_decision_bin;
pub use self::branch::{
    BranchDecision, BranchPhase, BranchPlacement, BranchReservation, InventoryHold,
    ProjectionClaim, TableForkBinding,
};
use super::{MAX_TRANSACT_WRITE_ITEMS, PartitionId, TableId, TransactId, ensure};
use crate::{
    binary_serde::skip_none_in_human_readable as skip_none,
    projection_id::ProjectionId,
    replication::{AuthorityTerm, ReplicaGroupId},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// ClientRequestToken replay protection begins when the last participant settles.
pub const TX_TOKEN_TTL_MS: u64 = 600_000;
/// Bound orphaned reservations even when no participant installed a lock.
pub const RESERVATION_TTL_MS: u64 = 300_000;

pub const MAX_DECISION_PAGE: usize = 64;

impl BranchReservation {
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
}

impl ProjectionClaim {
    pub fn lookup(port: &dyn DecisionPort, id: &ProjectionId) -> Result<Option<Self>> {
        match branch_call(port, BranchDecision::ProjectionRead(id.clone()))? {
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
        let req = BranchDecision::ProjectionCas {
            expected: prior.cloned().map(Box::new),
            next: Box::new(self.clone()),
        };
        match branch_call(port, req)? {
            DecisionReply::Projection(Some(row)) if *row == self => Ok(self),
            DecisionReply::Rejected => Err(Error::conflict("projection placement changed")),
            _ => Err(Error::outcome_unknown("projection transition unresolved")),
        }
    }
}

fn branch_call<T: DecisionPort + ?Sized>(
    port: &T,
    request: BranchDecision,
) -> Result<DecisionReply> {
    port.decision(&DecisionRequest::Branch {
        authority: None,
        request: Box::new(request),
    })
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
        let (group, term) = self.authority_bytes();
        (self.scope, self.transaction.0, group, term).serialize(s)
    }
}

impl<'de> Deserialize<'de> for DecisionId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        if d.is_human_readable() {
            return DecisionIdJson::deserialize(d);
        }
        let (scope, tx, group, term) = <([u8; 32], [u8; 16], [u8; 16], [u8; 8])>::deserialize(d)?;
        Self::from_parts(scope, tx, group, u64::from_be_bytes(term))
            .map_err(serde::de::Error::custom)
    }
}

impl DecisionId {
    fn from_domain(domain: &[u8], transaction: TransactId) -> Self {
        Self {
            authority: None,
            scope: model::ChunkId::from_bytes(domain).0,
            transaction,
        }
    }

    /// The table namespace is shared by local and gateway coordinators.
    pub fn table(transaction: TransactId) -> Self {
        Self::from_domain(b"gamja/table/2pc/v1", transaction)
    }

    /// An owner outside the table engine can retain a prepared reference.
    /// Allocate a fresh identity per publication, even for a retry after abort.
    pub fn publication(transaction: TransactId) -> Self {
        Self::from_domain(b"gamja/stack/publication/v1", transaction)
    }

    fn validate(&self) -> Result<()> {
        self.transaction.validate()?;
        self.authority.map_or(Ok(()), DecisionAuthority::validate)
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

    fn authority_bytes(self) -> ([u8; 16], [u8; 8]) {
        self.authority.map_or(([0; 16], [0; 8]), |a| {
            (a.group.0, a.term.get().to_be_bytes())
        })
    }

    /// Shared durable identity for participant locks, GC evidence and Table RPC.
    pub fn encode_into(self, out: &mut Vec<u8>) {
        let (group, term) = self.authority_bytes();
        for part in [self.scope.as_slice(), &self.transaction.0, &group, &term] {
            out.extend_from_slice(part);
        }
    }

    pub const ENCODED_LEN: usize = 32 + 16 + 24;

    pub fn decode_from(cur: &mut model::binary::ByteCursor<'_>) -> Result<Self> {
        Self::from_parts(
            cur.read_bytes()?,
            cur.read_bytes()?,
            cur.read_bytes()?,
            cur.read_u64_be()?,
        )
    }

    fn from_parts(scope: [u8; 32], tx: [u8; 16], group: [u8; 16], term: u64) -> Result<Self> {
        let authority = if group == [0; 16] && term == 0 {
            None
        } else {
            let a = DecisionAuthority {
                group: ReplicaGroupId(group),
                term: AuthorityTerm(term),
            };
            a.validate()?;
            Some(a)
        };
        Ok(Self {
            scope,
            transaction: TransactId(tx),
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
    let hash = super::hash_transact_write_req_with_limit(req, limit)?;
    let before = before_ms.to_be_bytes();
    let digest = model::ChunkId::from_parts([domain.as_slice(), &hash, &before]).0;
    Ok((transaction, digest))
}

impl Reservation {
    pub fn commit_guard(&self) -> Option<model::KvCommitDeadline> {
        let before_ms = self.commit_before_ms?;
        let action = self.id.action(self.attempt, MAX_TRANSACT_WRITE_ITEMS);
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
        ensure(
            self.attempt != 0
                && (1..=MAX_TRANSACT_WRITE_ITEMS).contains(&self.participants.len())
                && self.participants.windows(2).all(|p| p[0] < p[1]),
            "invalid decision participants",
        )?;
        if self.attempt > 1 {
            let mut expected: Vec<_> = (0..self.participants.len())
                .map(|i| self.id.action(self.attempt, i))
                .collect();
            let mut actual: Vec<_> = self.participants.iter().map(|p| p.action).collect();
            expected.sort_unstable();
            actual.sort_unstable();
            ensure(actual == expected, "invalid retry action identities")?;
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
        ensure(
            self.deadline_ms != 0
                && self.acknowledged.len() <= self.reservation.participants.len()
                && self.revision
                    == 1 + u64::from(self.decision.is_some()) + self.acknowledged.len() as u64
                && (self.decision.is_some() || self.acknowledged.is_empty())
                && self.acknowledged.windows(2).all(|p| p[0] < p[1])
                && self
                    .acknowledged
                    .iter()
                    .all(|p| self.reservation.participants.binary_search(p).is_ok()),
            "invalid decision state",
        )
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
                authority.is_none_or(|a| a.validate().is_ok())
                    && request.is_valid(authority.is_some())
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
        match branch_call(self, request.clone())? {
            DecisionReply::Branch(row)
                if match &request {
                    BranchDecision::Read(id) => row
                        .as_ref()
                        .is_none_or(|r| r.branch == *id && r.validate().is_ok()),
                    BranchDecision::CompareExchange { next, .. } => row.as_ref() == Some(next),
                    _ => false,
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
        let Some(id) = request.id() else {
            panic!("unexpected test request");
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
