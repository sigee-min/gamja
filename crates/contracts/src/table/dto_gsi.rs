//! Routed GSI projection batch DTOs (`ApplyGsiBatchReq` / `GsiMutation`).

use super::{
    item::{Item, KeyScalar, MAX_ITEM_BYTES, TableKey, validate_item_with_limit},
    schema::{PartitionId, TableId, validate_dynamo_identifier},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Maximum GSI mutations accepted in a single routed `ApplyGsiBatchReq`.
pub const MAX_GSI_MUTATIONS_PER_BATCH: usize = 2048;

/// One idempotent GSI entry mutation routed to the partition owning `gsi_partition_index`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum GsiMutation {
    Put {
        index_name: String,
        gsi_pk: KeyScalar,
        gsi_sk: Option<KeyScalar>,
        base_key: TableKey,
        projected_item: Item,
    },
    Delete {
        index_name: String,
        gsi_pk: KeyScalar,
        gsi_sk: Option<KeyScalar>,
        base_key: TableKey,
    },
}

impl GsiMutation {
    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        let (index_name, gsi_pk, gsi_sk, base_key, item) = match self {
            Self::Put {
                index_name,
                gsi_pk,
                gsi_sk,
                base_key,
                projected_item,
            } => (
                index_name,
                gsi_pk,
                gsi_sk.as_ref(),
                base_key,
                Some(projected_item),
            ),
            Self::Delete {
                index_name,
                gsi_pk,
                gsi_sk,
                base_key,
            } => (index_name, gsi_pk, gsi_sk.as_ref(), base_key, None),
        };
        validate_dynamo_identifier(
            index_name,
            "GSI index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        gsi_pk.validate()?;
        if let Some(sk) = gsi_sk {
            sk.validate()?;
        }
        base_key.validate()?;
        if let Some(projected) = item {
            validate_item_with_limit(projected, max_item_bytes)?;
        }
        Ok(())
    }
}

/// Routed batch of GSI index mutations targeting a single owning partition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApplyGsiBatchReq {
    pub table_id: TableId,
    pub partition_id: PartitionId,
    pub directory_epoch: u64,
    pub mutations: Vec<GsiMutation>,
}

impl ApplyGsiBatchReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.table_id.validate()?;
        self.partition_id.validate()?;
        if self.directory_epoch == 0 {
            return Err(Error::InvalidArgument(
                "GSI directory epoch must be nonzero".into(),
            ));
        }
        if self.mutations.is_empty() || self.mutations.len() > MAX_GSI_MUTATIONS_PER_BATCH {
            return Err(Error::InvalidArgument(
                "apply_gsi_batch mutations must be within 1..=2048".into(),
            ));
        }
        for m in &self.mutations {
            m.validate_with_limit(max_item_bytes)?;
        }
        Ok(())
    }
}

/// One posting from the stable index cut or its ordered CDC tail.
/// The receiver checks key and value against the local index schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitPosting {
    pub index: String,
    pub partition_key: Vec<u8>,
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitGsiRequest {
    pub table_id: TableId,
    pub op_id: u64,
    pub epoch: u64,
    pub action: SplitGsiAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitGsiAction {
    Freeze,
    Backfill {
        after: Option<Vec<u8>>,
    },
    Replay {
        after: u64,
    },
    Stage {
        ordinal: u64,
        postings: Vec<SplitPosting>,
    },
    Ready {
        pages: u64,
    },
    Publish,
    Abort,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitGsiReply {
    pub cursor: u64,
    pub high: u64,
    pub postings: Vec<SplitPosting>,
    pub more: bool,
}

/// Deterministic split transfer. The controller supplies term-bound RPCs.
/// Stable ordering is essential: after a lost reply each receiver skips
/// already committed ordinals, even if the controller restarted.
impl super::PartitionDirectorySnapshot {
    pub fn prepare_gsi_split(
        &self,
        op_id: u64,
        new_owner: super::PartitionId,
        mut send: impl FnMut(&super::PartitionRange, SplitGsiRequest) -> Result<SplitGsiReply>,
    ) -> Result<()> {
        use SplitGsiAction::*;
        self.validate()?;
        let mut call = |owner: &super::PartitionRange, action| {
            send(
                owner,
                SplitGsiRequest {
                    table_id: self.table_id,
                    epoch: self.epoch,
                    op_id,
                    action,
                },
            )
        };
        let mut sources = Vec::new();
        let mut pages = std::collections::BTreeMap::new();
        let target = self
            .partitions
            .iter()
            .find(|r| r.id == new_owner)
            .ok_or_else(|| Error::conflict("missing new GSI owner"))?;
        for owner in &self.partitions {
            if owner.group_id == target.group_id && owner.id != new_owner {
                return Err(Error::conflict("split target already owns an index range"));
            }
            if pages.insert(owner.group_id, 0u64).is_some() {
                // An existing group may serve multiple unchanged base ranges.
                continue;
            }
            let cut = call(owner, Freeze)?;
            if owner.id != new_owner {
                sources.push((owner, cut));
            }
        }
        // Replay only after all backfills, since a tombstone and its original
        // posting can originate on different owners.
        for replay in [false, true] {
            for (owner, cut) in &sources {
                let mut after = None;
                let mut cursor = cut.cursor;
                loop {
                    let action = if replay {
                        if cursor == cut.high {
                            break;
                        }
                        Replay { after: cursor }
                    } else {
                        Backfill {
                            after: after.take(),
                        }
                    };
                    let page = call(owner, action)?;
                    if page.high != cut.high {
                        return Err(Error::conflict("GSI cut changed"));
                    }
                    if replay {
                        if page.cursor <= cursor || page.cursor > cut.high {
                            return Err(Error::corruption("invalid GSI replay cursor"));
                        }
                        cursor = page.cursor;
                    } else if page.more {
                        after = Some(
                            page.postings
                                .last()
                                .ok_or_else(|| Error::corruption("empty GSI continuation"))?
                                .key
                                .clone(),
                        );
                    }
                    let mut batches = std::collections::BTreeMap::new();
                    for posting in page.postings {
                        let dest = self.locate_gsi(&posting.index, &posting.partition_key)?;
                        batches
                            .entry(dest.group_id)
                            .or_insert_with(|| (dest, Vec::new()))
                            .1
                            .push(posting);
                    }
                    for (group, (dest, postings)) in batches {
                        let ordinal = pages.get_mut(&group).ok_or(Error::NotFound)?;
                        for chunk in postings.chunks(SPLIT_GSI_PAGE) {
                            call(
                                dest,
                                Stage {
                                    ordinal: *ordinal,
                                    postings: chunk.to_vec(),
                                },
                            )?;
                            *ordinal += 1;
                        }
                    }
                    if !replay && !page.more {
                        break;
                    }
                }
            }
        }
        for owner in &self.partitions {
            call(
                owner,
                Ready {
                    pages: pages[&owner.group_id],
                },
            )?;
        }
        Ok(())
    }
}
pub const SPLIT_GSI_PAGE: usize = 32;
