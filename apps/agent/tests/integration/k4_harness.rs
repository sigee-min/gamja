//! Wave 18C (`K = 4`) multi-shard `gamja-agent` integration harness & E2E tests (`Item 18-9`):
//! - Reusable `K4AgentNode` & `K4ReplicatedAgentPair` defaulting to `DEFAULT_TEST_SHARD_COUNT = 4`
//! - `assert_zero_residual_storage`: verifies `0` orphaned user/table/branch/quota/blob KV keys
//!   across all `K = 4` `MicroStoreShard` `volume::Store` instances AND `0` live `CasIndex`
//!   bytes & extents in `AgentNode::slab_fabric()`
//! - `assert_primary_to_follower_failover_parity`: verifies Primary -> Follower replication,
//!   uniform Follower write-fencing (`Error::Conflict`), Primary shutdown + Follower restart,
//!   and post-failover read parity across all `K = 4` shards.

pub(crate) use super::replicated_pair::{
    DEFAULT_TEST_SHARD_COUNT, K4ReplicatedAgentPair, assert_zero_residual_storage,
};
use super::{replicated_pair::k4_agent_cfg, test_pki};
use contracts::{
    agent::AgentAdmin,
    containers::{Directory, Kind as ContainerKind},
};
use gamja_agent::AgentNode;
use model::{DatasetId, Result};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
};

/// Reusable single-node `K = 4` `AgentNode` fixture supporting process restart on identical data.
pub(crate) struct K4AgentNode(contracts_test_support::k4::K4<AgentImages>);

struct AgentImages {
    dir: tempfile::TempDir,
    tag: String,
}

impl contracts_test_support::k4::Fixture for AgentImages {
    type Running = AgentNode;
    fn open(&self, _: bool) -> Result<AgentNode> {
        let node = AgentNode::start(k4_agent_cfg(
            &self.tag,
            "rack-a",
            &self.dir.path().join("data"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            false,
            32,
        ))?;
        assert_eq!(
            node.microstore_router().shards().len(),
            contracts_test_support::k4::SHARDS
        );
        Ok(node)
    }
    fn close(node: AgentNode) -> Result<()> {
        node.shutdown()
    }
}

impl K4AgentNode {
    pub(crate) fn start(tag: &str) -> Result<Self> {
        contracts_test_support::k4::K4::start(
            AgentImages {
                dir: tempfile::tempdir()?,
                tag: tag.to_owned(),
            },
            true,
        )
        .map(Self)
    }
    pub(crate) fn node(&self) -> &AgentNode {
        &self.0
    }
    pub(crate) fn restart(&mut self) -> Result<()> {
        self.0.restart(|_| {})
    }

    /// Deterministically allocate one bucket on every `MicroStoreShard` `0..K`.
    pub(crate) fn bucket_on_every_shard(
        &self,
        prefix: &str,
    ) -> Result<BTreeMap<u32, (String, DatasetId, u64)>> {
        allocate_bucket_on_every_shard(self.node(), prefix)
    }

    pub(crate) fn shutdown(self) -> Result<()> {
        self.0.shutdown()
    }
}

#[test]
fn analyze_capacity_rpc_reports_exact_totals_with_multiple_manifest_runs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = super::replicated_pair::k4_storage::agent_config(
        "capacity-manifest-runs",
        "rack-a",
        dir.path(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
        test_pki().tls_dir_str(),
    );
    // Provision sparse images with room for the fixture's CoW metadata.
    gamja_agent::test_support::create_storage_images(&cfg, 512 << 20)?;
    let node = AgentNode::start(cfg)?;
    assert_eq!(
        node.microstore_router().shards().len(),
        DEFAULT_TEST_SHARD_COUNT
    );
    let admin = test_pki().admin(node.rpc_addr())?;
    let shard = node.microstore_router().primary_shard();
    let blob = shard.pool().blob();
    // Feed the owning Blob port with tiny unique payloads. This crosses two
    // aggregation run boundaries without a large physical data fixture.
    const UNIQUE: u64 = 8_193;
    let dataset = DatasetId(7);
    let batch_size = pool::blob::MAX_ATOMIC_BLOBS;
    for start in (1..=UNIQUE).step_by(batch_size) {
        let end = (start + batch_size as u64 - 1).min(UNIQUE);
        let bytes: Vec<_> = (start..=end).map(u64::to_be_bytes).collect();
        let refs: Vec<_> = bytes.iter().map(|bytes| bytes.as_slice()).collect();
        blob.prepare_stats_fixture_batch(dataset, &refs)?;
    }
    let stats = admin.analyze_capacity()?;
    assert_eq!(stats.unique_chunks, UNIQUE);
    assert_eq!(stats.manifest_references, UNIQUE);
    assert_eq!(stats.unique_logical_bytes, UNIQUE * 8);
    assert_eq!(stats.stored_payload_bytes, UNIQUE * 8);
    assert_eq!(stats.referenced_logical_bytes, UNIQUE * 8);
    node.shutdown()
}

fn create_rag_bucket(
    node: &AgentNode,
    catalog: &dyn Directory,
    tables: &contracts::table::PlatformTableClient,
    name: &str,
) -> Result<contracts::containers::Container> {
    use contracts::{
        containers::ownership::{BucketOwnerRecord, BucketOwnerState, bucket_owner_s3_key},
        table::{
            AttributeValue, PutItemReq, ReturnValues, platform_specs::auth_resource_policies_spec,
        },
    };
    let (tenant, tenant_incarnation, _) = super::replicated_pair::fixture_tenant(tables)?;
    let table_id = tables.ensure_table(&auth_resource_policies_spec())?;
    let claims = contracts::ownership::Claims::open(tables)?;
    let generation = claims.bucket_generation(name)?;
    let mut req = super::outbox_fixture::create_bucket_req(name);
    req.creation_token = Some(contracts::containers::bucket_creation_token(
        name,
        generation,
        1,
        contracts::table::TransactId::random()?.0,
    ));
    let mut owner = BucketOwnerRecord {
        bucket: name.into(),
        owner_namespace: tenant.into(),
        tenant_incarnation,
        claim: None,
        bucket_id: None,
        generation,
        creation_token: req.creation_token.clone(),
        state: BucketOwnerState::Creating,
        publication: None,
        attempt_id: Some(1),
        lease_expires_at_ms: Some(model::time::now_ms() + 60000),
        created_at: 1,
    };
    let put = |owner: &BucketOwnerRecord| -> Result<()> {
        let raw = serde_json::to_vec(owner).unwrap();
        tables.tables().put_item(&PutItemReq {
            table_id,
            item: [
                ("pk".into(), AttributeValue::S("other".into())),
                ("sk".into(), AttributeValue::S(bucket_owner_s3_key(name))),
                (
                    "rev".into(),
                    AttributeValue::B(model::ChunkId::from_bytes(&raw).0.to_vec()),
                ),
                ("val".into(), AttributeValue::B(raw)),
            ]
            .into_iter()
            .collect(),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    };
    put(&owner)?;
    let bucket = catalog.create(req.clone())?;
    owner.claim = Some(claims.bind_bucket(&req, node.pool_id())?.decision);
    owner.state = BucketOwnerState::Active;
    owner.attempt_id = None;
    owner.lease_expires_at_ms = None;
    owner.bucket_id = Some(bucket.bucket_instance_id());
    put(&owner)?;
    Ok(bucket)
}

fn allocate_bucket_on_every_shard(
    node: &AgentNode,
    prefix: &str,
) -> Result<BTreeMap<u32, (String, DatasetId, u64)>> {
    let router = node.microstore_router();
    let cat = test_pki().s3_catalog(node.rpc_addr())?;
    let tables = contracts::table::PlatformTableClient::from_unified(node.table_router().unwrap());
    let mut chosen = BTreeMap::new();
    let mut extras = Vec::new();
    for i in 0..128u32 {
        let name = format!("{prefix}-{i}");
        let created = create_rag_bucket(node, &cat, &tables, &name)?;
        let ds = DatasetId(created.dataset);
        let shard_id = router.shard_for_dataset_healthy(ds)?.shard_id;
        if let std::collections::btree_map::Entry::Vacant(e) = chosen.entry(shard_id) {
            e.insert((name, ds, created.revision));
            if chosen.len() == DEFAULT_TEST_SHARD_COUNT {
                break;
            }
        } else {
            extras.push((name, created.revision));
        }
    }
    // Delete unneeded probe buckets so caller owns an exact 1-per-shard set.
    for (name, rev) in extras {
        cat.delete(ContainerKind::Bucket, &name, rev)?;
    }
    let _ = node.retire_pending_datasets(256)?;
    assert_eq!(
        chosen.len(),
        DEFAULT_TEST_SHARD_COUNT,
        "must allocate one bucket on every shard 0..{DEFAULT_TEST_SHARD_COUNT}"
    );
    Ok(chosen)
}
