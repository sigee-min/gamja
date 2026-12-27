//! A participant receipt accompanies its edits until its storage decision retires.
use super::{ApprovalJournal, Decision};
use crate::{Error, Result, Store, Transaction, journal::SLOTS};
const PREFIX: &[u8] = b"\x80volume/approval-decision/";
const KEY_LEN: usize = PREFIX.len() + 32;
const POSITION_BYTES: usize = 49;
const MAX_VALUE: usize = POSITION_BYTES + crate::journal::MAX_MUTATION_BYTES - super::HEADER;

#[derive(Clone, Eq, PartialEq, Hash)]
pub struct ProjectionOrigin {
    pub(super) identity: [u8; 32],
    position: std::sync::Arc<[u8]>,
}

impl ProjectionOrigin {
    pub fn for_mutation(
        lane: [u8; 16],
        sequence: u64,
        term: u64,
        epoch: u64,
        mutation: &[u8],
        payload: &[u8],
    ) -> Result<Self> {
        let decision = Decision {
            order: 0,
            epoch,
            term,
            origin: Some((lane, sequence)),
            mutation,
        };
        decision.verify_record(*blake3::hash(payload).as_bytes())?;
        Self::from_decision(&decision)?.ok_or_else(|| Error::corruption("approval origin"))
    }

    pub fn from_decision(decision: &Decision<'_>) -> Result<Option<Self>> {
        let Some((lane, sequence)) = decision.origin else {
            return Ok(None);
        };
        if lane == [0; 16] || sequence == 0 || decision.term == 0 {
            return Err(Error::corruption("approval origin"));
        }
        if let Some(mark) = crate::PageReserve::projecting()
            && mark.position[..16] == lane
            && mark.position[16..24] == decision.term.to_be_bytes()
            && mark.position[24..32] == sequence.to_be_bytes()
            && mark.position[33..41] == decision.order.to_be_bytes()
            && mark.position[41..49] == decision.epoch.to_be_bytes()
            && &mark.position[POSITION_BYTES..] == decision.mutation
        {
            return Ok(Some(mark));
        }
        let mut position = Vec::with_capacity(POSITION_BYTES + decision.mutation.len());
        position.extend_from_slice(&lane);
        position.extend_from_slice(&decision.term.to_be_bytes());
        position.extend_from_slice(&sequence.to_be_bytes());
        position.push(0);
        position.extend_from_slice(&decision.order.to_be_bytes());
        position.extend_from_slice(&decision.epoch.to_be_bytes());
        position.extend_from_slice(decision.mutation);
        Ok(Some(Self {
            identity: decision.identity()?,
            position: position.into(),
        }))
    }
    pub(crate) fn inline_batch(&self) -> Result<bool> {
        Ok(
            Decision::descriptor_bytes(&self.position[POSITION_BYTES..])?
                .starts_with(model::binary::Magic::TableKvMutation.as_bytes()),
        )
    }

    fn check_stamp(&self, value: &[u8]) -> Result<()> {
        if self.position[..32] != value[..32]
            || self.position[41..POSITION_BYTES] != value[41..POSITION_BYTES]
            || self.position[33..41] != [0; 8] && self.position[33..41] != value[33..41]
        {
            return Err(Error::conflict("changed approval position"));
        }
        Ok(())
    }

    pub(crate) fn declined_value(value: &[u8]) -> Result<Vec<u8>> {
        if value.len() <= POSITION_BYTES {
            return Err(Error::corruption("projection position"));
        }
        let mut value = value.to_vec();
        value[32] = 1;
        Ok(value)
    }

    pub(super) fn staging(len: usize) -> Result<usize> {
        crate::transaction::staging_entry_bytes(KEY_LEN, Some(POSITION_BYTES + len))
    }

    pub(super) fn add_growth(growth: &mut crate::tree::Growth, len: usize) {
        growth.add(KEY_LEN, Some(POSITION_BYTES + len), 1);
    }

    pub(super) fn write_bytes(len: usize) -> usize {
        KEY_LEN + POSITION_BYTES + len
    }

    pub fn max_pages() -> usize {
        crate::tree::max_appended_pages([(KEY_LEN, Some(MAX_VALUE))])
    }

    pub fn key(&self) -> [u8; KEY_LEN] {
        Self::storage_key(&self.identity)
    }
    pub(super) fn storage_key(identity: &[u8]) -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        key[..PREFIX.len()].copy_from_slice(PREFIX);
        key[PREFIX.len()..].copy_from_slice(identity);
        key
    }

    pub fn value(&self) -> &[u8] {
        &self.position
    }

    pub(super) fn covered(&self, value: &[u8]) -> Result<bool> {
        if value.len() <= POSITION_BYTES
            || value[32] > 1
            || value[..16] == [0; 16]
            || value[16..24] == [0; 8]
            || value[24..32] == [0; 8]
        {
            return Err(Error::corruption("approval receipt"));
        }
        if value[POSITION_BYTES..] != self.position[POSITION_BYTES..] {
            return Err(Error::conflict("changed decision binding"));
        }
        self.check_stamp(value)?;
        Ok(true)
    }

    /// Decode one retained decision from a Store snapshot, including its immutable intent.
    pub(super) fn validate_receipt(key: &[u8], value: &[u8], order: u64) -> Result<()> {
        if value.len() <= POSITION_BYTES || value.len() > MAX_VALUE {
            return Err(Error::corruption("approval receipt length"));
        }
        let d = Decision {
            order: model::binary::read_u64_be(&value[33..41])?,
            epoch: model::binary::read_u64_be(&value[41..49])?,
            term: model::binary::read_u64_be(&value[16..24])?,
            origin: Some((
                model::binary::read_bytes(&value[..16])?,
                model::binary::read_u64_be(&value[24..32])?,
            )),
            mutation: &value[POSITION_BYTES..],
        };
        let mark =
            Self::from_decision(&d)?.ok_or_else(|| Error::corruption("approval position"))?;
        if mark.key() != key || d.order != order || value[32] > 1 {
            return Err(Error::corruption("approval receipt key"));
        }
        Ok(())
    }
    pub const PREFIX: &'static [u8] = PREFIX;

    pub fn persisted(&self, store: &Store) -> Result<bool> {
        self.in_view(&store.tree_view()?)
    }

    pub(super) fn in_view(&self, snapshot: &crate::Snapshot) -> Result<bool> {
        Ok(snapshot
            .get_with(&self.key(), |v| self.covered(v))?
            .unwrap_or(false))
    }

    pub(super) fn needs_checkpoint(
        &self,
        tx: &Transaction<'_>,
        pending: Option<&Self>,
    ) -> Result<bool> {
        if let Some(previous) = pending {
            return self.covered(previous.value()).map(|v| !v);
        }
        Ok(!tx
            .get_committed(&self.key())?
            .as_deref()
            .map(|v| self.covered(v))
            .transpose()?
            .unwrap_or(false))
    }

    /// Logical Store cost of persisting this cursor alongside approved edits.
    pub const WRITE_COST: crate::budget::WriteCost = crate::budget::WriteCost {
        operations: 1,
        bytes: KEY_LEN + MAX_VALUE,
    };
}

pub(super) type ProofIndex = [Box<[Option<ProjectionOrigin>]>; 2];

impl ApprovalJournal {
    pub(super) fn index_origin(
        &self,
        lane: usize,
        sequence: u64,
        origin: Option<ProjectionOrigin>,
    ) {
        self.origins.lock()[lane][(sequence % SLOTS) as usize] = origin;
    }

    pub fn has_origin(&self, origin: ProjectionOrigin) -> Result<bool> {
        // Check the proof first. Retirement clears it only after publishing
        // the Store cursor, so racing a checkpoint cannot miss both.
        if let Some(held) = self
            .origins
            .lock()
            .iter()
            .flatten()
            .flatten()
            .find(|held| held.identity == origin.identity)
        {
            return origin.covered(held.value());
        }
        origin.persisted(self.store())
    }
}
