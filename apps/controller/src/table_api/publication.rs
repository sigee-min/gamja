//! Internal agent-only publication. The controller asks the decision group's
//! current primary for evidence. No client may choose the result.
use super::{InitialPlacement, build_initial_placement, require_linearizable};
use crate::{
    api::{error_response, ok_json},
    consensus::ConsensusEngine,
    store::{
        ControllerCommand,
        publication::{Image, Step, fingerprint},
    },
    table_split::assign_initial_partition_group,
};
use contracts::{
    controller::{AgentRecord, ReplicaGroupRecord},
    replication::ReplicaGroupId,
    table::{
        TableId,
        ddl_publication::{Change, Plan},
        decision::Outcome,
    },
};
use model::{Error, Result};
use stack::publication::{
    Preparation,
    table::{CatalogReply, CatalogRequest, PartitionReply, PartitionRequest},
};
use std::sync::Arc;
use transport::{ControllerHttpResponse, TableSplitPort};

fn propose(c: &ConsensusEngine, step: Step) -> Result<()> {
    c.propose(ControllerCommand::TablePublication { step })?
        .into_result()?;
    Ok(())
}

fn plan_create(
    c: &ConsensusEngine,
    req: transport::CreateTableRequest,
    transition_ms: u64,
) -> Result<CatalogReply> {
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
    let (placement, _) = build_initial_placement(
        store,
        id,
        req.initial_partitions,
        transition_ms,
        InitialPlacement::Pinned(group.group_id),
    )?;
    Ok(CatalogReply::Planned(Box::new((plan, placement))))
}

fn plan_existing(
    c: &ConsensusEngine,
    id: TableId,
    expected: u64,
    change: Change,
    transition_ms: u64,
) -> Result<CatalogReply> {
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
    Ok(CatalogReply::Planned(Box::new((plan, placement))))
}

fn group_primary_agent(
    c: &ConsensusEngine,
    id: ReplicaGroupId,
) -> Result<(Arc<ReplicaGroupRecord>, Arc<AgentRecord>)> {
    let group = c.store().find_replica_group(id)?.ok_or(Error::NotFound)?;
    let agent = c
        .store()
        .find_agent_by_replica_id(group.leader_replica)?
        .ok_or(Error::NotFound)?;
    Ok((group, agent))
}

fn call(c: &ConsensusEngine, group_id: ReplicaGroupId, bytes: &[u8]) -> Result<PartitionReply> {
    let (group, agent) = group_primary_agent(c, group_id)?;
    let reply = crate::table_split::binding::client(c, &group, &agent)?.table_publication(bytes)?;
    serde_json::from_slice(&reply).map_err(Error::backend)
}

fn decision_group(c: &ConsensusEngine) -> Result<ReplicaGroupId> {
    c.store()
        .raft_meta()
        .decision_home
        .map(|h| h.0)
        .ok_or_else(|| Error::outcome_unknown("decision group unavailable"))
}

fn evidence(c: &ConsensusEngine, p: &Preparation) -> Result<Option<Outcome>> {
    p.validate_attempt()?;
    let group = decision_group(c)?;
    if p.decision.authority.is_some_and(|a| a.group != group) {
        return Err(Error::Unauthorized);
    }
    let bytes = serde_json::to_vec(&PartitionRequest::Verify(Box::new(p.clone())))
        .map_err(Error::backend)?;
    match call(c, group, &bytes)? {
        PartitionReply::Evidence(o) => Ok(o),
        _ => Err(Error::outcome_unknown("missing decision evidence")),
    }
}

fn project(c: &ConsensusEngine, image: &Image, request: PartitionRequest) -> Result<()> {
    let bytes = serde_json::to_vec(&request).map_err(Error::backend)?;
    let mut seen = std::collections::BTreeSet::new();
    for part in &image.placement.partitions {
        if seen.insert(part.group_id)
            && !matches!(call(c, part.group_id, &bytes)?, PartitionReply::Ack)
        {
            return Err(Error::outcome_unknown("partition has not acknowledged DDL"));
        }
    }
    Ok(())
}

fn resolve(c: &ConsensusEngine, p: &Preparation) -> Result<Outcome> {
    if let Some(outcome) = c.store().ddl_outcome(p)? {
        return Ok(outcome);
    }
    let work = c.store().ddl_by_reference(p);
    let outcome = if work.as_ref().is_some_and(|w| w.committed) {
        // A previous leader already replicated the exact decision.
        Outcome::Commit
    } else {
        let outcome =
            evidence(c, p)?.ok_or_else(|| Error::outcome_unknown("table decision pending"))?;
        propose(
            c,
            Step::Resolve {
                reference: Box::new(p.clone()),
                outcome,
            },
        )?;
        outcome
    };
    if let Some(work) = work {
        let image = &work.image;
        if outcome == Outcome::Commit {
            project(c, image, PartitionRequest::Install(Box::new(image.clone())))?;
            propose(
                c,
                Step::Activate {
                    id: image.plan.schema.id,
                    digest: fingerprint(p)?,
                },
            )?;
        }
        // A lost release is retried by the partition's durable work index.
        project(
            c,
            image,
            PartitionRequest::Release(Box::new(image.clone()), outcome),
        )?;
    }
    c.store()
        .ddl_outcome(p)?
        .ok_or_else(|| Error::outcome_unknown("table activation pending"))
}

/// Independent of the optional failover detector. Never hold up elections,
/// heartbeat processing or unrelated reservations on an unavailable owner.
pub(crate) fn start(c: Arc<ConsensusEngine>) -> Result<gateway_kit::SupervisedWorker> {
    gateway_kit::SupervisedWorker::spawn("gamja-controller-ddl", move |signal| {
        let mut cursor = None;
        while signal.wait_interval(std::time::Duration::from_secs(1)) {
            if !c.is_leader() || !c.has_active_quorum() {
                continue;
            }
            let page = c.store().ddl_page(
                cursor.as_deref(),
                contracts::table::decision::MAX_DECISION_PAGE,
            )?;
            cursor = page.next;
            for p in page.entries {
                if signal.is_stopped() || !c.is_leader() {
                    break;
                }
                // Unavailable or undecided entries stay on the durable index.
                let _ = resolve(&c, &p);
            }
        }
        Ok(())
    })
}

fn handle(
    c: &ConsensusEngine,
    peer: pki::PeerPrincipal,
    req: CatalogRequest,
) -> Result<CatalogReply> {
    if let CatalogRequest::Closed(p) = req {
        return Ok(CatalogReply::Closed(c.store().ddl_outcome(&p)?));
    }
    let (group, agent) = group_primary_agent(c, decision_group(c)?)?;
    if agent.node_id != peer.node_id
        || group.sub_quorum_fail_closed
        || agent.node_state != contracts::agent::NodeState::Active
    {
        return Err(Error::Unauthorized);
    }
    match req {
        CatalogRequest::Create { spec, partitions } => plan_create(
            c,
            transport::CreateTableRequest {
                spec: *spec,
                initial_partitions: partitions,
            },
            model::time::now_ms(),
        ),
        CatalogRequest::Existing {
            id,
            revision,
            change,
        } => plan_existing(c, id, revision, change, model::time::now_ms()),
        CatalogRequest::Prepare(image) => {
            image.validate()?;
            if evidence(c, &image.reference)?.is_some() {
                return Err(Error::conflict("decision already terminal"));
            }
            propose(c, Step::Prepare(image.clone()))?;
            project(c, &image, PartitionRequest::Stage(image.clone()))?;
            Ok(CatalogReply::Ack)
        }
        CatalogRequest::Resolve(p) => Ok(CatalogReply::Closed(Some(resolve(c, &p)?))),
        CatalogRequest::Pending(after, n) => Ok(CatalogReply::Pending(
            c.store().ddl_page(after.as_deref(), n)?,
        )),
        CatalogRequest::Released(id) => Ok(CatalogReply::Released(c.store().ddl_closed(id)?)),
        CatalogRequest::Closed(_) => Err(Error::Unauthorized),
    }
}

pub(crate) fn dispatch(
    c: &ConsensusEngine,
    peer: pki::PeerPrincipal,
    req: CatalogRequest,
) -> ControllerHttpResponse {
    if let Err(resp) = require_linearizable(c) {
        return resp;
    }
    match handle(c, peer, req) {
        Ok(r) => ok_json(&r),
        Err(e) => error_response(e),
    }
}
