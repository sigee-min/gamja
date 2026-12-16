//! Generation-owner-only HTTP/mTLS handlers for hidden generation table creation,
//! single-CAS active generation swap, and retired generation drop.
//!
//! Strictly restricted to `PeerRole::Agent` and `PeerRole::Controller` (never exposed as a
//! user rename API).

use super::{
    crud::{initial_partition_bounds, is_table_id_contention},
    platform_ids::MAX_ALLOCATION_ATTEMPTS,
    rpc::{drop_schema_on_partition_primaries, sync_schema_to_partition_primaries},
};
use crate::{
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::ConsensusEngine,
    store::{ControllerCommand, CreateGenerationTableCmd},
    table_split::assign_initial_partition_group,
};
use contracts::{
    controller::PeerRole,
    table::{PartitionDirectorySnapshot, PartitionId, PartitionRange, TableSchema},
};
use model::Error;
use pki::{PeerPrincipal, now_ms};
use transport::{
    ControllerHttpResponse, CreateGenerationTableRequest, CreateTableReply,
    DropGenerationTableReply, DropGenerationTableRequest, SwapTableGenerationReply,
    SwapTableGenerationRequest,
};

/// Only the generation owner (`Agent` or `Controller`) may create/swap/drop hidden generations.
pub(super) const GENERATION_OWNER_ROLES: &[PeerRole] = &[PeerRole::Agent, PeerRole::Controller];

pub(super) fn handle_create_generation_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: CreateGenerationTableRequest,
) -> ControllerHttpResponse {
    create_generation(consensus, peer, req, None)
}

pub(super) fn create_bound(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::CreateBoundRagGeneration,
) -> ControllerHttpResponse {
    let generation = contracts::table::TableGeneration {
        n: req.generation,
        provider_fingerprint: req.provider_fingerprint,
        activated_at_ms: None,
    };
    create_generation(
        consensus,
        peer,
        CreateGenerationTableRequest {
            spec: req.schema,
            generation,
            initial_partitions: 1,
        },
        Some(req.policy_id),
    )
}

pub(super) fn drop_bound(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::DropBoundRagGeneration,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "drop_bound_rag_generation".into(),
        target: req.policy_id.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("generation={}", req.generation),
    };
    match consensus.propose(ControllerCommand::DropBoundRagGeneration {
        policy_id: req.policy_id,
        generation: req.generation,
        audit: Box::new(audit),
    }) {
        Err(err) => propose_error_response(err),
        Ok(outcome) => match outcome.into_result() {
            Ok(_) => ok_json(&()),
            Err(err) => error_response(err),
        },
    }
}

fn create_generation(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: CreateGenerationTableRequest,
    policy_id: Option<String>,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let mut spec = req.spec;
    if let Some(id) = &policy_id {
        if spec.is_platform_managed() || contracts::table::is_platform_table_name(&spec.name) {
            return error_response(Error::conflict("reserved table"));
        }
        if let Err(err) = consensus.require_read(crate::consensus::ReadConsistency::Linearizable) {
            return propose_error_response(err);
        }
        if let Some(row) = consensus
            .store()
            .table_catalog()
            .rag_bindings
            .get(id.as_str())
            && let Some(slot) = row.slots().find(|g| g.generation == req.generation.n)
        {
            return bound_reply(consensus, id, &req.generation, &spec, slot.table_id);
        }
    }
    if spec.incarnation == 0 {
        spec.incarnation = contracts::table::allocate_table_incarnation();
    }
    // The policy and backfill live on the requesting primary's replicated
    // shards. Arbitrary initial placement would route queries to a different pool.
    let owner = if policy_id.is_some() && peer.role == PeerRole::Agent {
        let store = consensus.store();
        let agent = match store.find_agent_by_node_id(&peer.node_id) {
            Ok(Some(agent)) => agent,
            Ok(None) => return error_response(Error::Unauthorized),
            Err(err) => return error_response(err),
        };
        let Some(group) = store
            .find_replica_group_by_replica(agent.replica_id)
            .filter(|group| group.is_quorum_group() && group.leader_replica == agent.replica_id)
        else {
            return error_response(Error::conflict("generation owner is not the primary"));
        };
        Some(group)
    } else {
        None
    };
    for _ in 0..MAX_ALLOCATION_ATTEMPTS {
        let allocation = consensus.table_id_allocation.lock();
        let table_id = match consensus.store().allocate_user_table_id() {
            Ok(id) => id,
            Err(err) => return error_response(err),
        };
        let schema = spec.clone().into_schema(table_id);
        if let Err(err) = schema.validate() {
            return error_response(err);
        }
        let store = consensus.store();
        let ts = now_ms();
        let bounds = initial_partition_bounds(req.initial_partitions);
        let base_pid = store.allocate_partition_id().get();
        let mut partitions = Vec::with_capacity(bounds.len());
        let mut replica_groups = Vec::with_capacity(bounds.len());
        for (idx, (start_key, end_key)) in bounds.into_iter().enumerate() {
            let pid = PartitionId(base_pid + idx as u64);
            let placement = match &owner {
                Some(group) => Ok(((**group).clone(), false)),
                None => assign_initial_partition_group(store, ts),
            };
            let (group, newly_created) = match placement {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            partitions.push(PartitionRange {
                id: pid,
                table_id: schema.id,
                start_key,
                end_key,
                group_id: group.group_id,
                epoch: 1,
            });
            if newly_created {
                replica_groups.push(group);
            }
        }
        let directory = PartitionDirectorySnapshot {
            table_id: schema.id,
            epoch: 1,
            partitions,
        };
        let audit = AuditInput {
            timestamp_ms: ts,
            actor: peer.node_id.clone(),
            actor_role: peer.role,
            action: "table_generation_create".into(),
            target: schema.name.clone(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: format!("table_id={} gen={}", schema.id, req.generation.n),
        };
        let committed = match consensus.propose(ControllerCommand::CreateGenerationTable(Box::new(
            CreateGenerationTableCmd {
                policy_id: policy_id.clone(),
                schema: schema.clone(),
                generation: req.generation.clone(),
                directory: directory.clone(),
                replica_groups,
                audit: Some(audit),
            },
        ))) {
            Ok(outcome) => outcome,
            Err(err) => return propose_error_response(err),
        };
        drop(allocation);
        match committed.into_result() {
            Ok(_) => {
                if let Some(id) = &policy_id {
                    let catalog = consensus.store().table_catalog();
                    let Some(slot) = catalog
                        .rag_bindings
                        .get(id.as_str())
                        .and_then(|r| r.slots().find(|g| g.generation == req.generation.n))
                    else {
                        return error_response(Error::NotFound);
                    };
                    return bound_reply(consensus, id, &req.generation, &spec, slot.table_id);
                }
                if let Err(err) = sync_schema_to_partition_primaries(consensus, &directory, &schema)
                {
                    return error_response(err);
                }
                return ok_json(&CreateTableReply { schema, directory });
            }
            Err(err) if policy_id.is_none() && is_table_id_contention(&err, table_id) => {}
            Err(err) => return error_response(err),
        }
    }
    error_response(Error::ResourceExhausted(
        "generation table id allocation remained contended".into(),
    ))
}

fn bound_reply(
    consensus: &ConsensusEngine,
    id: &str,
    generation: &contracts::table::TableGeneration,
    spec: &contracts::table::TableSpec,
    table_id: contracts::table::TableId,
) -> ControllerHttpResponse {
    match consensus.store().rag_description(table_id) {
        Ok(reply) => {
            let mut expected = spec.clone();
            if expected.incarnation == 0 {
                expected.incarnation = reply.schema.incarnation;
            }
            if expected.into_schema(table_id) != reply.schema
                || !reply.binding.as_ref().is_some_and(|row| {
                    row.policy_id == id
                        && row.slots().any(|slot| {
                            slot.table_id == table_id
                                && slot.generation == generation.n
                                && slot.provider_fingerprint == generation.provider_fingerprint
                        })
                })
            {
                return error_response(Error::conflict("generation request changed"));
            }
            ok_json(&reply)
        }
        Err(err) => error_response(err),
    }
}

pub(super) fn handle_swap_table_generation(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: SwapTableGenerationRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "table_generation_swap".into(),
        target: req.table_name.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "old_id={} new_id={}",
            req.expected_old_table_id, req.new_table_id
        ),
    };
    let committed = match consensus.propose(ControllerCommand::SwapTableGeneration {
        table_name: req.table_name.clone(),
        expected_old_table_id: req.expected_old_table_id,
        new_table_id: req.new_table_id,
        audit: Some(Box::new(audit)),
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    let schema: TableSchema = match consensus.store().get_table_by_name(&req.table_name) {
        Ok(Some(s)) => s,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    let directory = match consensus.store().get_partition_directory(schema.id) {
        Ok(Some(d)) => d,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    ok_json(&SwapTableGenerationReply {
        schema,
        directory,
        retired_table_id: req.expected_old_table_id,
    })
}

pub(super) fn handle_drop_generation_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: DropGenerationTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let dir = match consensus.store().get_partition_directory(req.table_id) {
        Ok(d) => d,
        Err(err) => return error_response(err),
    };
    let audit = AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "table_generation_drop".into(),
        target: req.table_id.to_string(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("table_id={}", req.table_id),
    };
    let committed = match consensus.propose(ControllerCommand::DropGenerationTable {
        table_id: req.table_id,
        audit: Some(Box::new(audit)),
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    if let Some(directory) = dir {
        drop_schema_on_partition_primaries(consensus, &directory, req.table_id);
    }
    ok_json(&DropGenerationTableReply {
        table_id: req.table_id,
        dropped: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ControllerCommand, ControllerStore};
    use contracts::{
        replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
        table::{
            AttributeType, KeyAttribute, KeySchema, PartitionDirectorySnapshot, PartitionRange,
            TableGeneration, TableId, TableSchema, TableSpec,
        },
    };

    fn test_schema(id: TableId, name: &str) -> TableSchema {
        let mut s = TableSpec {
            name: name.into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            stream_specification: None,
            throughput: Default::default(),
            created_at_ms: 1_000,
            incarnation: 1,
            ownership: Default::default(),
        }
        .into_schema(id);
        s.incarnation = 1;
        s
    }

    fn single_partition_dir(table_id: TableId, pid: u64) -> PartitionDirectorySnapshot {
        PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(pid),
                table_id,
                start_key: Vec::new(),
                end_key: None,
                group_id: ReplicaGroupId([1u8; 16]),
                epoch: 1,
            }],
        }
    }

    fn apply_cmd(store: &ControllerStore, cmd: &ControllerCommand) -> model::Result<()> {
        let batch = store.stage_leader_batch(AuthorityTerm(1), cmd)?;
        let mut outcomes = store.apply_committed_up_to(batch.last_order())?;
        outcomes
            .pop()
            .expect("applied outcome")
            .1
            .into_result()
            .map(|_| ())
    }

    fn audit(ts: u64) -> AuditInput {
        AuditInput {
            timestamp_ms: ts,
            actor: "agent-1".into(),
            actor_role: PeerRole::Controller,
            action: "generation".into(),
            target: "rag.docs".into(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: "test".into(),
        }
    }
    fn create(policy: &str, n: u64, id: u64) -> ControllerCommand {
        let group = contracts::controller::ReplicaGroupRecord {
            group_id: ReplicaGroupId([1u8; 16]),
            leader_replica: ReplicaId([1u8; 16]),
            term: AuthorityTerm(1),
            members: vec![ReplicaId([1u8; 16])],
            erasure: None,
            last_promotion_ms: 0,
            sub_quorum_fail_closed: false,
        };
        ControllerCommand::CreateGenerationTable(Box::new(CreateGenerationTableCmd {
            policy_id: Some(policy.into()),
            schema: test_schema(TableId(id), "rag.docs"),
            generation: TableGeneration {
                n,
                provider_fingerprint: format!("fp-{n}"),
                activated_at_ms: None,
            },
            directory: single_partition_dir(TableId(id), id),
            replica_groups: vec![group],
            audit: Some(audit(100 + n)),
        }))
    }
    fn remove(policy: &str, n: u64) -> ControllerCommand {
        ControllerCommand::DropBoundRagGeneration {
            policy_id: policy.into(),
            generation: n,
            audit: Box::new(audit(300 + n)),
        }
    }
    fn swap() -> ControllerCommand {
        ControllerCommand::SwapTableGeneration {
            table_name: "rag.docs".into(),
            expected_old_table_id: TableId(100),
            new_table_id: TableId(101),
            audit: Some(Box::new(audit(200))),
        }
    }

    #[test]
    fn coalesced_generation_lifecycle_leaves_no_snapshot_residue() -> model::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ControllerStore::open(dir.path(), ReplicaGroupId([1; 16]), ReplicaId([1; 16]))?;
        let id = "bucket.docs";
        let batch = store.stage_leader_batch(
            AuthorityTerm(1),
            &ControllerCommand::Batch {
                commands: vec![
                    create(id, 0, 100),
                    create(id, 1, 101),
                    swap(),
                    remove(id, 0),
                    remove(id, 1),
                ],
            },
        )?;
        let outcome = store
            .apply_committed_up_to(batch.last_order())?
            .pop()
            .unwrap()
            .1;
        let crate::store::ApplyOutcome::Batch(items) = outcome else {
            panic!("missing batch")
        };
        for item in items {
            item.into_result()?;
        }
        assert_eq!(store.table_catalog().as_ref(), &Default::default());
        assert!(store.partition_directory().partitions.is_empty());
        Ok(())
    }

    #[test]
    fn bound_generation_replays_across_promotion_and_snapshot_restore() -> model::Result<()> {
        let (da, db) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let open = |path: &std::path::Path, id| {
            ControllerStore::open(path, ReplicaGroupId([1; 16]), ReplicaId([id; 16]))
        };
        let a = open(da.path(), 1)?;
        let b = open(db.path(), 2)?;
        let replicate = |leader: &ControllerStore,
                         follower: &ControllerStore,
                         term,
                         cmd: ControllerCommand|
         -> model::Result<()> {
            let mut batch = leader.stage_leader_batch(AuthorityTerm(term), &cmd)?;
            batch.leader_commit = batch.last_order();
            leader
                .apply_committed_up_to(batch.leader_commit)?
                .pop()
                .unwrap()
                .1
                .into_result()?;
            follower.handle_replicate_batch(&batch)?;
            follower.apply_committed_up_to(batch.leader_commit)?;
            assert_eq!(leader.table_catalog(), follower.table_catalog());
            Ok(())
        };
        let id = "bucket.docs";
        a.persist_term_and_vote(1, Some(a.replica_id()))?;
        replicate(&a, &b, 1, create(id, 0, 100))?;
        replicate(&a, &b, 1, create(id, 1, 101))?;
        let before = a.table_catalog();
        assert_eq!(
            before
                .rag_bindings
                .get(id)
                .unwrap()
                .pending
                .as_ref()
                .unwrap()
                .activated_at_ms,
            None
        );
        drop(b);
        let b = open(db.path(), 2)?;
        assert_eq!(before, b.table_catalog());
        b.persist_term_and_vote(2, Some(b.replica_id()))?;
        let revision = b.raft_meta().revision;
        replicate(&b, &a, 2, create(id, 1, 102))?;
        assert_eq!(b.raft_meta().revision, revision);
        assert!(b.get_partition_directory(TableId(102))?.is_none());
        replicate(&b, &a, 2, swap())?;
        assert_eq!(b.raft_meta().revision, revision + 1);
        let after = b.table_catalog();
        let row = after.rag_bindings.get(id).unwrap();
        assert_eq!(
            row.active.table_id,
            after.tables.get("rag.docs").unwrap().id
        );
        assert_eq!(row.active.activated_at_ms, Some(200));
        assert_eq!(
            row.retiring.as_ref(),
            Some(&before.rag_bindings.get(id).unwrap().active)
        );
        assert!(row.pending.is_none());
        assert_eq!(before.tables.get("rag.docs").unwrap().id, TableId(100));
        drop(a);
        let a = open(da.path(), 1)?;
        assert_eq!(a.table_catalog(), after);
        replicate(&b, &a, 2, remove(id, 0))?;
        a.persist_term_and_vote(3, Some(a.replica_id()))?;
        let revision = a.raft_meta().revision;
        replicate(&a, &b, 3, remove(id, 0))?;
        assert_eq!(a.raft_meta().revision, revision);
        replicate(&a, &b, 3, remove(id, 1))?;
        replicate(&a, &b, 3, remove(id, 1))?;
        for store in [&a, &b] {
            assert_eq!(store.table_catalog().as_ref(), &Default::default());
            assert!(store.partition_directory().partitions.is_empty());
        }
        Ok(())
    }

    #[test]
    fn bound_generation_rejects_takeover_wrong_policy_and_general_ddl() -> model::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ControllerStore::open(dir.path(), ReplicaGroupId([1; 16]), ReplicaId([1; 16]))?;
        let id = "bucket.docs";
        let apply = |cmd| apply_cmd(&store, &cmd);
        let reject = |cmd| assert!(matches!(apply(cmd), Err(Error::Conflict(_))));
        let ControllerCommand::CreateGenerationTable(seed) = create(id, 0, 99) else {
            unreachable!()
        };
        apply(ControllerCommand::CreateTable {
            schema: Box::new(seed.schema),
            directory: Box::new(seed.directory),
            replica_groups: seed.replica_groups,
            audit: None,
        })?;
        reject(create(id, 0, 100));
        apply(remove(id, 0))?;
        assert_eq!(
            store.get_table_by_name("rag.docs")?.unwrap().id,
            TableId(99)
        );
        apply(ControllerCommand::DeleteTable {
            table_name: "rag.docs".into(),
            audit: None,
        })?;
        apply(create(id, 0, 100))?;
        for change in 0..4 {
            let mut cmd = create(id, 0, 102);
            let ControllerCommand::CreateGenerationTable(c) = &mut cmd else {
                unreachable!()
            };
            match change {
                0 => c.schema.created_at_ms += 1,
                1 => c.generation.provider_fingerprint = "different".into(),
                2 => c.schema.name = "other".into(),
                _ => c.policy_id = None,
            }
            reject(cmd);
        }
        reject(create("bucket.other", 0, 103));
        apply(create(id, 1, 101))?;
        let before = store.table_catalog();
        apply(remove("bucket.other", 1))?;
        reject(remove(id, 0));
        reject(ControllerCommand::DropGenerationTable {
            table_id: TableId(101),
            audit: None,
        });
        reject(ControllerCommand::DeleteTable {
            table_name: "rag.docs".into(),
            audit: None,
        });
        assert_eq!(store.table_catalog(), before);
        apply(remove(id, 1))?;
        assert!(store.get_table_by_id(TableId(101))?.is_none());
        assert_eq!(store.list_tables()?.len(), 1);
        Ok(())
    }

    #[test]
    fn generation_owner_roles_reject_user_gateways() {
        assert!(GENERATION_OWNER_ROLES.contains(&PeerRole::Agent));
        assert!(GENERATION_OWNER_ROLES.contains(&PeerRole::Controller));
        assert!(!GENERATION_OWNER_ROLES.contains(&PeerRole::GatewayTable));
        assert!(!GENERATION_OWNER_ROLES.contains(&PeerRole::GatewayS3));
        assert!(!GENERATION_OWNER_ROLES.contains(&PeerRole::Console));
    }

    #[test]
    fn controller_store_generation_create_cas_swap_and_drop() -> model::Result<()> {
        let dir = tempfile::tempdir()?;
        let store =
            ControllerStore::open(dir.path(), ReplicaGroupId([1u8; 16]), ReplicaId([1u8; 16]))?;
        let gen0_id = TableId(100);
        let gen1_id = TableId(101);
        let s0 = test_schema(gen0_id, "rag_docs");
        let s1 = test_schema(gen1_id, "rag_docs");

        let group = contracts::controller::ReplicaGroupRecord {
            group_id: ReplicaGroupId([1u8; 16]),
            leader_replica: ReplicaId([1u8; 16]),
            term: AuthorityTerm(1),
            members: vec![ReplicaId([1u8; 16])],
            erasure: None,
            last_promotion_ms: 0,
            sub_quorum_fail_closed: false,
        };
        apply_cmd(
            &store,
            &ControllerCommand::CreateTable {
                schema: Box::new(s0),
                directory: Box::new(single_partition_dir(gen0_id, 1)),
                replica_groups: vec![group],
                audit: None,
            },
        )?;
        apply_cmd(
            &store,
            &ControllerCommand::CreateGenerationTable(Box::new(CreateGenerationTableCmd {
                policy_id: None,
                schema: s1,
                generation: TableGeneration {
                    n: 1,
                    provider_fingerprint: "fp-gen-1".into(),
                    activated_at_ms: None,
                },
                directory: single_partition_dir(gen1_id, 2),
                replica_groups: Vec::new(),
                audit: None,
            })),
        )?;

        // Extra AC4: `list_tables()` MUST NOT include hidden generation table `gen1_id`.
        let listed = store.list_tables()?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, gen0_id);
        assert_eq!(store.get_table_by_id(gen1_id)?.unwrap().id, gen1_id);

        // Wrong expected_old_table_id fails closed with Conflict.
        let mismatch = apply_cmd(
            &store,
            &ControllerCommand::SwapTableGeneration {
                table_name: "rag_docs".into(),
                expected_old_table_id: TableId(999),
                new_table_id: gen1_id,
                audit: None,
            },
        );
        assert!(matches!(mismatch, Err(Error::Conflict(_))));
        assert_eq!(store.get_table_by_name("rag_docs")?.unwrap().id, gen0_id);

        // Matching CAS swaps active binding cleanly; old generation moves to hidden generation table.
        apply_cmd(
            &store,
            &ControllerCommand::SwapTableGeneration {
                table_name: "rag_docs".into(),
                expected_old_table_id: gen0_id,
                new_table_id: gen1_id,
                audit: None,
            },
        )?;
        let listed_after = store.list_tables()?;
        assert_eq!(listed_after.len(), 1);
        assert_eq!(listed_after[0].id, gen1_id);
        assert_eq!(store.get_table_by_id(gen0_id)?.unwrap().id, gen0_id);

        // Dropping active generation fails closed.
        let drop_active = apply_cmd(
            &store,
            &ControllerCommand::DropGenerationTable {
                table_id: gen1_id,
                audit: None,
            },
        );
        assert!(matches!(drop_active, Err(Error::Conflict(_))));

        // Dropping retired generation succeeds cleanly.
        apply_cmd(
            &store,
            &ControllerCommand::DropGenerationTable {
                table_id: gen0_id,
                audit: None,
            },
        )?;
        assert!(store.get_table_by_id(gen0_id)?.is_none());
        assert_eq!(store.list_tables()?.len(), 1);
        Ok(())
    }
}
