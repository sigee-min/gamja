//! Pure branch and projection reservation model, transition predicates, and wire codec.
use super::authority::DecisionAuthority;
use crate::{
    projection_id::ProjectionId,
    replication::ReplicaGroupId,
    table::{PartitionDirectorySnapshot, ensure},
    validation::validate_branch_id,
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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

impl BranchPlacement {
    fn same_owner_monotone(self, old: Self) -> bool {
        self.shard == old.shard
            && self.participant.group == old.participant.group
            && self.participant.term >= old.participant.term
    }
}

/// Original partition ownership is part of the durable decision, independent
/// of the currently reachable leaders. Retain every range for reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableForkBinding {
    pub created_ms: u64,
    pub schema: u64,
    pub directory: PartitionDirectorySnapshot,
}

impl TableForkBinding {
    pub fn owners(&self) -> Result<BTreeSet<ReplicaGroupId>> {
        self.directory.validate()?;
        Ok(self
            .directory
            .partitions
            .iter()
            .map(|r| r.group_id)
            .collect())
    }
}

type Slot = (BranchPhase, u64, u64, [u8; 16], BranchPlacement);

fn slot_valid((_, rev, inc, op, p): Slot) -> bool {
    inc != 0 && inc <= rev && op != [0; 16] && p.epoch != 0 && p.revision != 0
}

fn slot_follows(old: Option<Slot>, next: Slot, projection: bool) -> bool {
    use BranchPhase::*;
    let (phase, rev, inc, op, p) = next;
    let Some((old_phase, old_rev, old_inc, old_op, old_p)) = old else {
        return phase == Inspect && rev == 1 && inc == 1;
    };
    if old_rev.checked_add(1) != Some(rev) || p.epoch < old_p.epoch || p.revision < old_p.revision {
        return false;
    }
    if old_phase == Vacant {
        return phase == Inspect && inc == rev && op != old_op;
    }
    let placement_ok = if projection {
        p.same_owner_monotone(old_p)
    } else {
        p == old_p
    };
    inc == old_inc
        && match (old_phase, phase) {
            (Live, Deleting) => op != old_op && p.same_owner_monotone(old_p),
            (Inspect, Creating) | (Creating, Live) | (Deleting, Vacant) => {
                op == old_op && placement_ok
            }
            (Inspect | Creating, Vacant) => projection && op == old_op && placement_ok,
            _ => false,
        }
}

macro_rules! versioned_struct {
    (
        $(#[$meta:meta])*
        pub struct $ty:ident ($ty_str:literal, $remote:ident, $remote_str:literal, $ver:literal, $ver_err:literal, $val_err:literal) {
            $( $(#[$fmeta:meta])* pub $field:ident: $fty:ty, )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $ty {
            $( $(#[$fmeta])* pub $field: $fty, )*
        }
        impl $ty {
            fn slot(&self) -> Slot {
                (self.phase, self.revision, self.incarnation, self.operation, self.placement)
            }
        }
        #[derive(Serialize, Deserialize)]
        #[serde(remote = $ty_str)]
        struct $remote {
            $( $field: $fty, )*
        }
        impl Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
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
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                if d.is_human_readable() {
                    $remote::deserialize(d)
                } else {
                    #[derive(Deserialize)]
                    struct V(u8, #[serde(with = $remote_str)] $ty);
                    let V(ver, val) = V::deserialize(d)?;
                    if ver != $ver {
                        return Err(serde::de::Error::custom($ver_err));
                    }
                    val.validate().map_err(|_| serde::de::Error::custom($val_err))?;
                    Ok(val)
                }
            }
        }
    };
}

versioned_struct! {
    pub struct BranchReservation ("BranchReservation", BranchReservationSerde, "BranchReservationSerde", 3, "invalid branch reservation version", "invalid branch reservation") {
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
}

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
        let ok = match (stamp, hold) {
            (None, None) => true,
            (Some(old), None) => old.phase == BranchPhase::Deleting && old.branch == id.as_str(),
            (Some(old), Some(next)) => {
                next.branch == id.as_str()
                    && next.phase == BranchPhase::Deleting
                    && if deleting {
                        old == next
                    } else {
                        old.phase == BranchPhase::Creating
                            && next.follows(Some(&old.successor(BranchPhase::Live)?))
                    }
            }
            (None, Some(_)) => false,
        };
        if ok {
            Ok(())
        } else {
            Err(Error::conflict("stale branch release"))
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

    pub fn validate(&self) -> Result<()> {
        validate_branch_id(&self.branch)?;
        self.placement.participant.validate()?;
        if let Some(fork) = &self.fork {
            let owners = fork.owners()?;
            ensure(
                fork.created_ms != 0
                    && owners.len() >= 2
                    && owners.contains(&self.placement.participant.group),
                "invalid table fork coordinator",
            )?;
        }
        ensure(
            self.branch != "main" && slot_valid(self.slot()),
            "invalid branch reservation",
        )
    }

    /// A previously unseen ID must be held during inventory before a writer
    /// can claim it. A tombstone preserves the revision high-water mark.
    pub fn follows(&self, prior: Option<&Self>) -> bool {
        if self.validate().is_err() {
            return false;
        }
        if let Some(old) = prior
            && (old.validate().is_err()
                || self.branch != old.branch
                || (old.phase != BranchPhase::Vacant
                    && (self.fork != old.fork
                        || (old.fork.is_some()
                            && !self.placement.same_owner_monotone(old.placement)))))
        {
            return false;
        }
        slot_follows(prior.map(Self::slot), self.slot(), false)
    }
}

versioned_struct! {
    /// A projection ID has one claim regardless of requested mode or origin.
    /// A vacant row remains as the high water mark for delayed deletes.
    pub struct ProjectionClaim ("ProjectionClaim", ProjectionClaimSerde, "ProjectionClaimSerde", 3, "invalid projection claim version", "invalid projection claim") {
        pub id: ProjectionId,
        pub revision: u64,
        pub incarnation: u64,
        pub operation: [u8; 16],
        pub fingerprint: [u8; 32],
        pub placement: BranchPlacement,
        pub phase: BranchPhase,
        pub origin: Option<Box<BranchReservation>>,
    }
}

impl ProjectionClaim {
    pub fn validate(&self) -> Result<()> {
        let p = self.placement;
        p.participant.validate()?;
        ensure(
            slot_valid(self.slot()) && self.fingerprint != [0; 32],
            "invalid projection claim",
        )?;
        if let Some(origin) = &self.origin {
            origin.validate()?;
            if origin.phase != BranchPhase::Live
                || origin.fork.is_some()
                || !p.same_owner_monotone(origin.placement)
                || origin.placement.epoch > p.epoch
                || origin.placement.revision > p.revision
            {
                return Err(Error::conflict("projection origin placement mismatch"));
            }
        }
        Ok(())
    }

    pub fn follows(&self, prior: Option<&Self>) -> bool {
        if self.validate().is_err() {
            return false;
        }
        if let Some(old) = prior
            && (old.validate().is_err()
                || self.id != old.id
                || (old.phase != BranchPhase::Vacant
                    && (self.origin != old.origin || self.fingerprint != old.fingerprint)))
        {
            return false;
        }
        slot_follows(prior.map(Self::slot), self.slot(), true)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InventoryHold {
    Branch(BranchReservation),
    Projection(ProjectionClaim),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BranchDecision {
    ProjectionRead(ProjectionId),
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

pub(super) mod branch_decision_bin {
    use super::{
        BranchDecision as D, BranchReservation, InventoryHold as H, ProjectionClaim, ProjectionId,
    };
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
        ProjectionRead(Cow<'a, ProjectionId>),
        ProjectionCas(Option<Cow<'a, ProjectionClaim>>, Cow<'a, ProjectionClaim>),
        ProbeProjection(Cow<'a, ProjectionClaim>, u64, u64),
    }

    pub fn serialize<S: Serializer>(v: &D, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return v.serialize(s);
        }
        match v {
            D::Read(id) => Bin::Read(Borrowed(id)),
            D::CompareExchange { expected, next } => {
                Bin::CompareExchange(expected.as_deref().map(Borrowed), Borrowed(next))
            }
            D::Probe {
                hold,
                epoch,
                revision,
            } => match hold.as_ref() {
                H::Branch(b) => Bin::ProbeBranch(Borrowed(b), *epoch, *revision),
                H::Projection(p) => Bin::ProbeProjection(Borrowed(p), *epoch, *revision),
            },
            D::ProjectionRead(id) => Bin::ProjectionRead(Borrowed(id)),
            D::ProjectionCas { expected, next } => {
                Bin::ProjectionCas(expected.as_deref().map(Borrowed), Borrowed(next))
            }
        }
        .serialize(s)
    }

    pub fn deserialize<'de, Dde: Deserializer<'de>>(d: Dde) -> Result<Box<D>, Dde::Error> {
        if d.is_human_readable() {
            return Box::<D>::deserialize(d);
        }
        let probe = |hold, epoch, revision| D::Probe {
            hold: Box::new(hold),
            epoch,
            revision,
        };
        Ok(Box::new(match Bin::deserialize(d)? {
            Bin::Read(id) => D::Read(id.into_owned()),
            Bin::CompareExchange(e, n) => D::CompareExchange {
                expected: e.map(|b| Box::new(b.into_owned())),
                next: n.into_owned(),
            },
            Bin::ProbeBranch(b, e, r) => probe(H::Branch(b.into_owned()), e, r),
            Bin::ProjectionRead(id) => D::ProjectionRead(id.into_owned()),
            Bin::ProjectionCas(e, n) => D::ProjectionCas {
                expected: e.map(|p| Box::new(p.into_owned())),
                next: Box::new(n.into_owned()),
            },
            Bin::ProbeProjection(p, e, r) => probe(H::Projection(p.into_owned()), e, r),
        }))
    }
}

impl BranchDecision {
    pub(super) fn is_valid(&self, has_authority: bool) -> bool {
        match self {
            Self::ProjectionRead(_) => true,
            Self::ProjectionCas { expected, next } => next.follows(expected.as_deref()),
            Self::Probe {
                hold,
                epoch,
                revision,
            } => {
                if !has_authority {
                    return false;
                }
                let (phase, p) = match hold.as_ref() {
                    InventoryHold::Branch(b) if b.validate().is_ok() => (b.phase, b.placement),
                    InventoryHold::Projection(p) if p.validate().is_ok() => (p.phase, p.placement),
                    _ => return false,
                };
                phase != BranchPhase::Vacant && *epoch >= p.epoch && *revision >= p.revision
            }
            Self::Read(id) => id != "main" && validate_branch_id(id).is_ok(),
            Self::CompareExchange { expected, next } => next.follows(expected.as_deref()),
        }
    }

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
        let digest = ChunkId::from_parts([domain, self.logical_id().as_bytes()]);
        [&[version][..], &digest.0].concat()
    }

    pub fn bucket(&self) -> u8 {
        self.key()[1]
    }
}
