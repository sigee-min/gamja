//! Internal participant only. The stack service owns authorization, the
//! deadline-guarded decision and resolution. There is no public DDL override.
use super::{
    crud::initial_partition_bounds,
    rpc::{resolve_group_primary_client, sync_schema_to_partition_primaries},
};
use crate::{
    consensus::ConsensusEngine,
    store::{
        ControllerCommand,
        publication::{Image, Pending, Step, fingerprint},
    },
    table_split::assign_initial_partition_group,
};
use contracts::table::{
    PartitionDirectorySnapshot, PartitionId, PartitionRange, TableId, TransactWriteAction,
    ddl_publication::{Change, Plan},
    decision::{DecisionId, Outcome},
};
use model::{Error, Result};
use stack::publication::{
    Descriptor, Intent, PendingPage, Preparation, PublicationParticipant, table::descriptor,
};
use transport::TableSplitPort;

pub struct TableParticipant<'a> {
    consensus: &'a ConsensusEngine,
    plan: Plan,
    placement: PartitionDirectorySnapshot,
}

fn propose(c: &ConsensusEngine, step: Step) -> Result<()> {
    c.propose(ControllerCommand::TablePublication { step })?
        .into_result()?;
    Ok(())
}

impl<'a> TableParticipant<'a> {
    pub fn create(
        c: &'a ConsensusEngine,
        req: transport::CreateTableRequest,
        transition_ms: u64,
    ) -> Result<Self> {
        c.require_leader()?;
        req.validate()?;
        let store = c.store();
        let id = store.allocate_user_table_id()?;
        let mut schema = req.spec.into_schema(id);
        schema.incarnation = contracts::table::allocate_table_incarnation();
        let plan = Plan {
            schema,
            change: Change::Create,
            transition_ms,
        };
        plan.target()?;
        let (group, new) = assign_initial_partition_group(store, transition_ms)?;
        if new {
            return Err(Error::conflict("publication requires a live replica group"));
        }
        let first = store.allocate_partition_id().get();
        let partitions = initial_partition_bounds(req.initial_partitions)
            .into_iter()
            .enumerate()
            .map(|(i, (start_key, end_key))| PartitionRange {
                id: PartitionId(first.saturating_add(i as u64)),
                table_id: id,
                start_key,
                end_key,
                epoch: 1,
                group_id: group.group_id,
            })
            .collect();
        let placement = PartitionDirectorySnapshot {
            table_id: id,
            epoch: 1,
            partitions,
        };
        placement.validate()?;
        Ok(Self {
            consensus: c,
            plan,
            placement,
        })
    }
    pub fn existing(
        c: &'a ConsensusEngine,
        id: TableId,
        expected: u64,
        change: Change,
        transition_ms: u64,
    ) -> Result<Self> {
        c.require_leader()?;
        let schema = c.store().get_table_by_id(id)?.ok_or(Error::NotFound)?;
        if schema.schema_version != expected || change == Change::Create {
            return Err(Error::conflict("stale table revision"));
        }
        let plan = Plan {
            schema,
            change,
            transition_ms,
        };
        plan.target()?;
        let placement = c
            .store()
            .get_partition_directory(id)?
            .ok_or(Error::NotFound)?;
        Ok(Self {
            consensus: c,
            plan,
            placement,
        })
    }
    pub fn descriptor(&self, intent: Intent, region: &str) -> Result<Descriptor> {
        descriptor(intent, region, &self.plan, &self.placement)
    }
}

impl PublicationParticipant for TableParticipant<'_> {
    fn actions(&self, d: &Descriptor) -> Result<Vec<TransactWriteAction>> {
        if self.descriptor(d.intent.clone(), &d.region)? != *d {
            return Err(Error::conflict("table plan changed"));
        }
        Ok(vec![])
    }
    fn prepare(&self, p: &Preparation) -> Result<()> {
        propose(
            self.consensus,
            Step::Prepare(Box::new(Image {
                reference: p.clone(),
                plan: self.plan.clone(),
                placement: self.placement.clone(),
            })),
        )
    }
    fn finalize(&self, p: &Preparation, outcome: Outcome) -> Result<()> {
        propose(
            self.consensus,
            Step::Resolve {
                reference: Box::new(p.clone()),
                outcome,
            },
        )?;
        if outcome == Outcome::Commit {
            for work in self.consensus.store().installing() {
                if &work.image.reference == p {
                    return install(self.consensus, &work);
                }
            }
        }
        Ok(())
    }
    fn pending(&self, after: Option<&[u8]>, limit: usize) -> Result<PendingPage> {
        self.consensus.require_leader()?;
        self.consensus.store().ddl_page(after, limit)
    }
    fn released(&self, _: &Descriptor, id: DecisionId) -> Result<bool> {
        self.consensus.require_leader()?;
        self.consensus.store().ddl_closed(id)
    }
}

pub(crate) fn install(c: &ConsensusEngine, work: &Pending) -> Result<()> {
    c.require_leader()?;
    let dir = &work.image.placement;
    let id = dir.table_id;
    if !work.committed || c.store().ddl_work(id).as_deref() != Some(work) {
        return Err(Error::conflict("stale table installation"));
    }
    if let Some(target) = work.image.plan.target()? {
        sync_schema_to_partition_primaries(c, dir, &target)?;
    } else {
        let mut seen = std::collections::BTreeSet::new();
        for part in &dir.partitions {
            if seen.insert(part.group_id) {
                resolve_group_primary_client(c, part.group_id)?
                    .1
                    .drop_table_schema(id)?;
            }
        }
    }
    propose(
        c,
        Step::Activate {
            id,
            digest: fingerprint(&work.image.reference)?,
        },
    )
}
