//! Live Console and Agent regression for same-name COW projection recreation.
use crate::common;

use common::LiveRdbStack;
use contracts::{
    branch::{BranchFrameFormat, BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
    branch_rpc::BranchRpcReq,
    projection_rpc::ProjectionRpcReq,
    unified_view::{
        CreateProjectionReq, MountProjectionSpec, ProjectionId, ProjectionMode,
        ProjectionRbacScope, ProjectionSource,
    },
};
use gamja_console::BranchMigrationFixture;
use model::{Error, Result};
use pool::microstore::projection_route_key;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn projection_branch_denies_stranded_legacy_owner() -> Result<()> {
    let stack = LiveRdbStack::start_with_shards(None, 4).await;
    let result = exercise_recreation(&stack).await;
    stack.shutdown().await;
    result
}

async fn exercise_recreation(stack: &LiveRdbStack) -> Result<()> {
    let router = stack.agent.microstore_router();
    let origin = router.shard_for_key_healthy(b"bucket:shared-bucket")?;
    let branches = origin.branch_store();
    let console =
        BranchMigrationFixture::new(stack.id_authority.clone(), stack.console_pool.clone())?;
    let id = BranchId::parse("recreated-with-projection")?;
    let legacy = branches.create_branch(&CreateBranchReq {
        branch_id: id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("shared-bucket".into()),
        as_of: None,
        owner: None,
    })?;
    // Restore a pre-activation frame through the shard's replicated durability port.
    let encoded = branch::codec::encode_branch_ref(&legacy, BranchFrameFormat::Gjbr01)?;
    origin.kv_durability().commit_replicated_batch(
        model::DatasetId::SYSTEM.0,
        &[contracts::storage::KvBatchOp::Put(
            &branch::keys::branch_meta_key(&id),
            &encoded,
        )],
        encoded.len(),
    )?;
    let owner = console.seed_owner(&id).await?;
    assert_eq!(branches.get_branch(&id)?, legacy);
    // Delete on the owning shard so both the Console row and Agent route survive.
    branches.delete_branch(&DeleteBranchReq {
        branch_id: id.clone(),
    })?;
    assert!(matches!(branches.get_branch(&id), Err(Error::NotFound)));

    let projection_id = (0..64)
        .map(|i| format!("stranded-owner-{i}"))
        .find(|name| {
            router
                .shard_for_key(&projection_route_key(name.as_bytes()))
                .shard_id
                != origin.shard_id
        })
        .ok_or(Error::NotFound)?;
    let target = router.shard_for_key_healthy(&projection_route_key(projection_id.as_bytes()))?;
    assert_ne!(target.shard_id, origin.shard_id);
    let req = CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse(projection_id)?,
        export_path: "/stranded-owner".into(),
        source: ProjectionSource::OciRepositoryTag {
            repository: "repo/app".into(),
            reference: "v1".into(),
        },
        mode: ProjectionMode::CowBranchOverlay {
            branch_id: id.clone(),
        },
        rbac: ProjectionRbacScope {
            owner_principal: console.projection_owner.clone(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        },
        entries: Vec::new(),
    });
    assert!(matches!(
        stack
            .console_pool
            .projection_client()?
            .call(&ProjectionRpcReq::Create(Box::new(req))),
        Err(Error::Unauthorized)
    ));
    let projected = target.branch_store();
    assert_eq!(projected.branch_frame_format()?, BranchFrameFormat::Gjbr02);
    assert!(matches!(projected.get_branch(&id), Err(Error::NotFound)));
    assert!(matches!(branches.get_branch(&id), Err(Error::NotFound)));
    // A later, independent ownerless creation must not inherit the stranded row.
    let frame = projected.create_branch(&CreateBranchReq {
        branch_id: id.clone(),
        parent_branch: None,
        scope: legacy.scope,
        as_of: None,
        owner: None,
    })?;
    assert_eq!(frame.owner, None);

    // Probe adoption before a routed Get or List can repair the stale cache.
    assert!(matches!(
        stack
            .console_pool
            .branch_client()?
            .call(&BranchRpcReq::AdoptLegacyOwner {
                branch_id: id.clone(),
                owner,
            }),
        Err(Error::Unauthorized)
    ));
    for migrated in [false, true] {
        if migrated {
            console.migrate().await?;
        }
        console.assert_denied(&frame).await?;
        assert_eq!(projected.get_branch(&id)?, frame);
        assert!(matches!(branches.get_branch(&id), Err(Error::NotFound)));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orphan_receipt_recovers_after_console_restart() -> Result<()> {
    let stack = LiveRdbStack::start_with_shards(None, 4).await;
    let result = async {
        let open =
            || BranchMigrationFixture::new(stack.id_authority.clone(), stack.console_pool.clone());
        let id = BranchId::parse("lost-console-reply")?;
        let hold = open()?.interrupt_retirement(&id)?;
        let branches = stack
            .agent
            .microstore_router()
            .primary_shard()
            .branch_store();
        let req = CreateBranchReq {
            branch_id: id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("shared-bucket".into()),
            as_of: None,
            owner: None,
        };
        assert!(branches.create_branch(&req).is_err());
        // Agent commits but Console loses the finalize reply. A new writer
        // advances the slot before the consumed ticket is recovered.
        stack
            .console_pool
            .branch_client()?
            .call(&BranchRpcReq::FinalizeOrphan(Box::new(hold.clone())))?;
        let live = branches.create_branch(&req)?;
        open()?.recover_retirement().await?;
        assert!(
            stack
                .console_pool
                .branch_client()?
                .call(&BranchRpcReq::FinalizeOrphan(Box::new(hold)))
                .is_err()
        );
        assert_eq!(branches.get_branch(&id)?, live);
        Ok(())
    }
    .await;
    stack.shutdown().await;
    result
}
