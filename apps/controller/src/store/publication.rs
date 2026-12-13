//! Replicated table owner records. Activation is separate from the decision
//! so the catalog stays fenced throughout primary fan-out and leader changes.
use super::{ControllerStore, TypedStoreTable};
use contracts::table::{
    PartitionDirectorySnapshot, TableId,
    decision::{DecisionId, MAX_DECISION_PAGE, Outcome},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use stack::publication::{PendingPage, Preparation, table::PreparedTable};
use std::sync::Arc;

pub type Image = PreparedTable<PartitionDirectorySnapshot>;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub image: Image,
    pub committed: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Step {
    Prepare(Box<Image>),
    Resolve {
        reference: Box<Preparation>,
        outcome: Outcome,
    },
    Activate {
        id: TableId,
        digest: [u8; 32],
    },
}

impl Step {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Prepare(image) => {
                image.validate()?;
                image.placement.validate()?;
                if image.plan.schema.id != image.placement.table_id {
                    return Err(Error::conflict("wrong table directory"));
                }
                Ok(())
            }
            Self::Resolve { reference, .. } => reference.validate_attempt(),
            Self::Activate { id, .. } => id.validate(),
        }
    }
}

pub(super) const PENDING: TypedStoreTable<Pending> =
    TypedStoreTable::new("ddl_pending", "invalid table preparation");
pub(super) const CLOSED: TypedStoreTable<([u8; 32], Outcome)> =
    TypedStoreTable::new("ddl_closed", "invalid table completion");

pub(crate) fn fingerprint(p: &Preparation) -> Result<[u8; 32]> {
    Ok(model::ChunkId::from_bytes(&serde_json::to_vec(p).map_err(Error::backend)?).0)
}

impl ControllerStore {
    pub(crate) fn installing(&self) -> Vec<Arc<Pending>> {
        self.snapshot
            .load()
            .catalog
            .pending_ddl
            .values()
            .filter(|w| w.committed)
            .cloned()
            .collect()
    }
    pub(crate) fn ddl_work(&self, id: TableId) -> Option<Arc<Pending>> {
        self.snapshot.load().catalog.pending_ddl.get(&id).cloned()
    }
    pub(crate) fn ddl_closed(&self, id: DecisionId) -> Result<bool> {
        Ok(CLOSED
            .get_read(&self.db.begin_read()?, &id.key())?
            .is_some())
    }
    pub(crate) fn ddl_page(&self, after: Option<&[u8]>, limit: usize) -> Result<PendingPage> {
        if !(1..=MAX_DECISION_PAGE).contains(&limit) {
            return Err(Error::conflict("invalid publication limit"));
        }
        let start = after
            .map(model::binary::read_u64_be)
            .transpose()?
            .unwrap_or(0);
        let snap = self.snapshot.load();
        let mut rows = snap
            .catalog
            .pending_ddl
            .range_from(&TableId(start))
            .filter(|(id, _)| id.get() > start);
        let mut entries = Vec::new();
        let mut last = None;
        for (id, work) in rows.by_ref().take(limit) {
            last = Some(id.get().to_be_bytes().to_vec());
            entries.push(work.image.reference.clone());
        }
        Ok(PendingPage {
            entries,
            next: if rows.next().is_some() { last } else { None },
        })
    }
}
