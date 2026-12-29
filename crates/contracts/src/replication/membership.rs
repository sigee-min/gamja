use super::ReplicaGroupId;
use super::{MAX_REPLICAS_PER_GROUP, ReplicaId, quorum_size};
use crate::binary_serde::{
    LenWidth, WireConfig, WireInput, decode_exact, encode_into, encoded_len,
};
use crate::controller::{VoteReply, VoteRequest};
use crate::slab::StoreId;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub replica: ReplicaId,
    pub store: StoreId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    /// Order of this configuration entry. Genesis is at order zero.
    pub order: u64,
    /// Order that assigned the current stores. Adding a learner preserves it.
    /// Neither set can release ownership during a joint decision.
    pub final_order: Option<u64>,
    pub voters: BTreeMap<ReplicaId, StoreId>,
    pub joint: BTreeMap<ReplicaId, StoreId>,
    pub learners: BTreeMap<ReplicaId, StoreId>,
    pub disks: BTreeMap<ReplicaId, Disks>,
    pub retiring: Option<ReplicaId>,
    pub retired: BTreeSet<ReplicaId>,
    /// Historical placement labels resolve directly to their current holder.
    pub replaced: BTreeMap<ReplicaId, ReplicaId>,
}

/// Evidence from one voter after projecting the elected leader's barrier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElectionReport {
    pub group: ReplicaGroupId,
    pub term: super::AuthorityTerm,
    pub leader: ReplicaId,
    pub store: StoreId,
    pub configuration: Configuration,
}

pub type Disks = BTreeMap<ReplicaId, StoreId>;

const RECORD: WireConfig = WireConfig {
    endian: model::binary::Endian::Big,
    str_len: LenWidth::U8,
    seq_len: LenWidth::U8,
    max_str_bytes: 0,
    max_bytes: 3800,
    max_seq_len: 64,
    max_depth: 8,
    reject_non_finite_floats: true,
    label: "voter configuration",
};

impl Configuration {
    pub const MAX_DISKS: usize = 64;
    pub const MAX_REPLACEMENTS: usize = 64;
    pub const KEY: &'static [u8] = b"\x80repl/configuration";

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = Vec::new();
        encode_into(&mut bytes, self, RECORD)?;
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let config: Self = decode_exact(WireInput::from_slice(bytes), RECORD)
            .map_err(|_| Error::corruption("invalid voter configuration"))?;
        config.validate()?;
        Ok(config)
    }
    pub fn successors(&self) -> Result<BTreeMap<ReplicaId, ReplicaId>> {
        let mut map = self.replaced.clone();
        if !self.joint.is_empty() {
            let leaving = self
                .retiring
                .ok_or_else(|| Error::conflict("missing outgoing member"))?;
            let entering = self
                .joint
                .keys()
                .find(|id| !self.voters.contains_key(id))
                .ok_or_else(|| Error::conflict("missing incoming member"))?;
            let from = self
                .disks
                .get(&leaving)
                .ok_or_else(|| Error::conflict("missing retiring disks"))?;
            let to = self
                .disks
                .get(entering)
                .ok_or_else(|| Error::conflict("missing replacement disks"))?;
            if to.len() < from.len() {
                return Err(Error::conflict("replacement needs at least as many disks"));
            }
            for (&old, &new) in from.keys().zip(to.keys()) {
                for disk in map.values_mut().filter(|disk| **disk == old) {
                    *disk = new;
                }
                map.insert(old, new);
            }
        }
        Ok(map)
    }

    pub fn joint_configuration(&self) -> Result<Self> {
        let mut next = self.clone();
        let old = self
            .retiring
            .ok_or_else(|| Error::conflict("no retiring member"))?;
        if self.learners.len() != 1 || !self.joint.is_empty() || !self.voters.contains_key(&old) {
            return Err(Error::conflict("expected one learner and a current voter"));
        }
        next.joint = next.voters.clone();
        next.joint.remove(&old);
        next.joint.append(&mut next.learners);
        next.final_order = None;
        Ok(next)
    }
    pub fn final_configuration(&self) -> Result<Self> {
        let mut next = self.clone();
        let old = next
            .retiring
            .take()
            .filter(|_| !self.joint.is_empty())
            .ok_or_else(|| Error::conflict("no joint membership"))?;
        next.replaced = self.successors()?;
        next.retired.insert(old);
        next.disks.remove(&old);
        next.voters = std::mem::take(&mut next.joint);
        next.final_order = Some(next.order);
        Ok(next)
    }

    pub fn require_successor(&self, next: &Self) -> Result<()> {
        next.validate()?;
        let mut expected = if !self.joint.is_empty() {
            let mut final_cfg = self.final_configuration()?;
            final_cfg.final_order = Some(next.order);
            final_cfg
        } else if !next.joint.is_empty() {
            self.joint_configuration()?
        } else if let Some(id) = self.learners.keys().next() {
            let mut withdrawn = self.clone();
            withdrawn.learners.clear();
            withdrawn.disks.remove(id);
            withdrawn.retiring = None;
            withdrawn
        } else if let Some((&id, &store)) = next.learners.first_key_value() {
            let mut enrolled = self.clone();
            enrolled.learners.insert(id, store);
            enrolled.retiring = next.retiring;
            enrolled.disks.insert(id, next.disks[&id].clone());
            enrolled
        } else {
            let mut expanded = self.clone();
            for (member, disks) in &mut expanded.disks {
                if let Some((&id, &store)) = next
                    .disks
                    .get(member)
                    .and_then(|d| d.iter().find(|(id, _)| !disks.contains_key(id)))
                {
                    disks.insert(id, store);
                    expanded.final_order = Some(next.order);
                    break;
                }
            }
            if expanded.disks == self.disks {
                return Err(Error::conflict("disk removal requires relocation"));
            }
            expanded
        };
        expected.order = next.order;
        if next.order <= self.order || &expected != next {
            return Err(Error::conflict("invalid membership transition"));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.final_order.is_some() != self.joint.is_empty()
            || self.final_order.is_some_and(|o| o > self.order)
            || self.voters.is_empty()
            || self.voters.len() > MAX_REPLICAS_PER_GROUP
            || self.learners.len() > 1
            || (!self.learners.is_empty() && !self.joint.is_empty())
            || self.retiring.is_some() != (!self.joint.is_empty() || !self.learners.is_empty())
            || self
                .retiring
                .is_some_and(|old| !self.voters.contains_key(&old))
            || self.replaced.len() > Self::MAX_REPLACEMENTS
            || self.retired.len() > Self::MAX_REPLACEMENTS
            || self.retired.len() > self.replaced.len()
            || self.final_order == Some(0) && !self.replaced.is_empty()
        {
            return Err(Error::conflict("invalid replication configuration"));
        }
        let mut stores = BTreeSet::new();
        let mut targets = BTreeSet::new();
        let mut held = BTreeSet::new();
        for (&id, disks) in &self.disks {
            id.validate()?;
            let store = self
                .store(id)
                .ok_or_else(|| Error::conflict("disk owner is not a member"))?;
            if disks.is_empty()
                || disks.len() > Self::MAX_DISKS
                || !disks.values().any(|s| *s == store)
            {
                return Err(Error::conflict("invalid member disk inventory"));
            }
            for (&disk, &device) in disks {
                disk.validate()?;
                device.validate()?;
                if (disk != id && self.store(disk).is_some())
                    || self.retired.contains(&disk)
                    || self.replaced.contains_key(&disk)
                    || !targets.insert(disk)
                    || !stores.insert(device)
                {
                    return Err(Error::conflict("ambiguous disk or store identity"));
                }
                if self.voters.contains_key(&id) {
                    held.insert(disk);
                }
            }
        }
        for (&id, &store) in self.voters.iter().chain(&self.joint).chain(&self.learners) {
            if self.retired.contains(&id) {
                return Err(Error::conflict("replaced replica cannot rejoin"));
            }
            if !self.disks.contains_key(&id)
                || self.store(id) != Some(store)
                || self.learners.contains_key(&id) && self.is_voter(id)
                || self.replaced.contains_key(&id)
            {
                return Err(Error::conflict("ambiguous replica or store identity"));
            }
        }
        for old in &self.retired {
            old.validate()?;
        }
        for (&old, holder) in &self.replaced {
            old.validate()?;
            if !held.contains(holder) {
                return Err(Error::conflict("successor must be a current voting disk"));
            }
        }
        if !self.joint.is_empty()
            && (self.joint.len() != self.voters.len()
                || self.retiring.is_some_and(|id| self.joint.contains_key(&id))
                || self
                    .joint
                    .keys()
                    .filter(|id| !self.voters.contains_key(id))
                    .count()
                    != 1)
        {
            return Err(Error::conflict("expected a single member change"));
        }
        self.require_space()?;
        if !self.learners.is_empty() {
            let joint = self.joint_configuration()?;
            joint.require_space()?;
            joint.final_configuration()?.require_space()?;
        } else if !self.joint.is_empty() {
            self.final_configuration()?.require_space()?;
        }
        Ok(())
    }

    fn require_space(&self) -> Result<()> {
        if self.replaced.len() > Self::MAX_REPLACEMENTS
            || self.retired.len() > Self::MAX_REPLACEMENTS
            || !matches!(encoded_len(self, RECORD), Ok(size) if size<=RECORD.max_bytes)
        {
            return Err(Error::conflict(
                "replica replacement exceeds configuration record limit",
            ));
        }
        Ok(())
    }

    pub fn store(&self, id: ReplicaId) -> Option<StoreId> {
        self.voters
            .get(&id)
            .or_else(|| self.joint.get(&id))
            .or_else(|| self.learners.get(&id))
            .copied()
    }
    /// Unique voter addresses for discovery. Quorum still requires both majorities.
    /// Whether two lanes stand at the same step of a membership switch. A store
    /// belongs to one shard disk, so lanes agree on members and not on stores.
    pub fn same_members(&self, other: &Self) -> bool {
        self.voters.keys().eq(other.voters.keys()) && self.joint.keys().eq(other.joint.keys())
    }
    pub fn voter_ids(&self) -> BTreeSet<ReplicaId> {
        self.voters
            .keys()
            .chain(self.joint.keys())
            .copied()
            .collect()
    }
    pub fn is_voter(&self, id: ReplicaId) -> bool {
        self.voters.contains_key(&id) || self.joint.contains_key(&id)
    }
    pub fn has_quorum(&self, votes: &BTreeSet<ReplicaId>) -> bool {
        [&self.voters, &self.joint].into_iter().all(|set| {
            set.is_empty()
                || set.keys().filter(|id| votes.contains(id)).count() >= quorum_size(set.len())
        })
    }
}

/// Only the first campaign resolves the configured voter labels. Every grant is bound to a store.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Ballot {
    Identify(ReplicaGroupId, ReplicaId),
    /// The mark is set for a named transfer, which a heard leader does not stop.
    PreVote(VoteRequest, Configuration, bool),
    Elect(VoteRequest, Configuration),
    Verify(VoteRequest, Configuration),
    Controller(VoteRequest),
}
impl Ballot {
    pub fn sender(&self) -> ReplicaId {
        match self {
            Self::Identify(_, id) => *id,
            Self::PreVote(v, ..) | Self::Elect(v, _) | Self::Verify(v, _) | Self::Controller(v) => {
                v.candidate
            }
        }
    }
    pub fn group(&self) -> ReplicaGroupId {
        match self {
            Self::Identify(group, _) => *group,
            Self::PreVote(v, ..) | Self::Elect(v, _) | Self::Verify(v, _) | Self::Controller(v) => {
                v.group
            }
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum BallotReply {
    /// Member, mounted inventory and whether a lane membership is already installed.
    Identity(Member, Disks, bool),
    Verified(Member, [u8; 32]),
    Vote(VoteReply),
}
