//! The Raft split decision owns the shadow lifetime. Never discard on an
//! ambiguous flip, or expose a partially installed generation.
use super::*;
use contracts::table::{SplitGsiAction, SplitGsiRequest};

fn client(consensus: &ConsensusEngine, range: &PartitionRange) -> Result<TableClient> {
    let store = consensus.store();
    let group = store
        .find_replica_group(range.group_id)?
        .ok_or(Error::NotFound)?;
    let agent = store
        .find_agent_by_replica_id(group.leader_replica)?
        .ok_or(Error::NotFound)?;
    binding::client(consensus, &group, &agent)
}

pub(super) fn prepare(
    consensus: &ConsensusEngine,
    term: AuthorityTerm,
    op: &TableSplitOp,
    dir: &PartitionDirectorySnapshot,
    target: &TableClient,
) -> Result<()> {
    let mut clients = std::collections::BTreeMap::new();
    for range in &dir.partitions {
        let peer = if range.id == op.new_partition_id {
            target.clone()
        } else {
            client(consensus, range)?
        };
        clients.insert(range.id, peer);
    }
    dir.prepare_gsi_split(op.op_id, op.new_partition_id, |range, req| {
        if consensus.require_leader_term(term).is_err()
            || consensus.store().get_table_split_op(op.table_id).as_ref() != Some(op)
        {
            return Err(Error::conflict("stale GSI split coordinator"));
        }
        clients[&range.id].split_gsi(&req)
    })
}

pub(super) fn settle_owners<'a>(
    consensus: &'a ConsensusEngine,
    op: &TableSplitOp,
    action: SplitGsiAction,
) -> std::result::Result<Option<Settlement<'a>>, ProposeError> {
    let store = consensus.store();
    let schema = store.get_table_by_id(op.table_id)?.ok_or(Error::NotFound)?;
    if !schema.has_async_gsi() {
        return Ok(None);
    }
    let term = consensus.require_leader()?;
    let published = action == SplitGsiAction::Publish;
    let phase = if published {
        TableSplitPhase::Purging
    } else {
        TableSplitPhase::Aborting
    };
    let dir = store
        .get_partition_directory(op.table_id)?
        .ok_or(Error::NotFound)?;
    let epoch = op
        .expected_epoch
        .checked_add(1)
        .ok_or_else(|| Error::conflict("GSI epoch exhausted"))?;
    if dir.epoch != if published { epoch } else { op.expected_epoch } {
        return Err(Error::conflict("GSI directory changed").into());
    }
    let request = SplitGsiRequest {
        table_id: op.table_id,
        op_id: op.op_id,
        epoch,
        action,
    };
    let settlement = Settlement {
        consensus,
        term,
        phase,
        request,
    };
    for range in &dir.partitions {
        settlement.drain(&client(consensus, range)?)?;
    }
    Ok(Some(settlement))
}

// Keep the same term and durable decision across source restoration.
pub(super) struct Settlement<'a> {
    consensus: &'a ConsensusEngine,
    term: AuthorityTerm,
    phase: TableSplitPhase,
    request: SplitGsiRequest,
}

impl Settlement<'_> {
    pub(super) fn drain(&self, peer: &TableClient) -> std::result::Result<(), ProposeError> {
        loop {
            self.consensus.require_leader_term(self.term)?;
            if !self
                .consensus
                .store()
                .get_table_split_op(self.request.table_id)
                .is_some_and(|o| o.op_id == self.request.op_id && o.phase == self.phase)
            {
                return Err(Error::conflict("GSI split decision changed").into());
            }
            if !peer.split_gsi(&self.request)?.more {
                return Ok(());
            }
        }
    }
}
