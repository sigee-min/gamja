//! Shared Pool capacity and placement. Callers publish only after the shard has moved.
#![forbid(unsafe_code)]
pub mod hierarchy;
mod plan;
pub mod policy;
mod publication;
mod rank;
pub mod replication;
mod scope;
pub use hierarchy::{
    ClusterMap, EligibleNodeCounts, HierarchicalTree, MAX_TREE_RETRIES, PrimarySeededRequest,
};
use model::{ChunkId, Error, Result};
pub use policy::{FailureDomain, MediaClass, PlacementPolicy, TierRole, default_primary_affinity};
pub use publication::PublishedOwner;
pub use rank::{MAX_WEIGHT, block_key, score};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const MAX_INPUT_BYTES: usize = 1024 * 1024;
const MAX_POOLS: usize = 128;
const MAX_UNITS: usize = 4096;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageKind {
    #[serde(rename = "s3")]
    ObjectRange,
    #[serde(rename = "nfs")]
    Filesystem,
    #[serde(rename = "block")]
    BlockStripe,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct UnitId {
    #[serde(rename = "protocol")]
    pub kind: StorageKind,
    pub resource: String,
    pub shard: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub pool: String,
    pub epoch: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit {
    id: UnitId,
    bytes: u64,
    current: Option<Owner>,
    /// Stable zero-based stripe position for a CSI volume.
    lane: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    pool: String,
    node: String,
    /// Stable physical device identities for all members of the Store.
    #[serde(default)]
    backing_devices: Vec<String>,
    capacity_bytes: u64,
    unavailable_bytes: u64,
    protocols: Vec<StorageKind>,
    #[serde(default = "unit_weight")]
    weight: u8,
    #[serde(default)]
    block_shards: BTreeSet<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    revision: u64,
    pools: Vec<Target>,
    units: Vec<Unit>,
    #[serde(default)]
    drain_nodes: BTreeSet<String>,
    #[serde(default)]
    drain_stores: BTreeSet<String>,
    growth: Option<Growth>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Growth {
    #[serde(default)]
    joining_nodes: BTreeSet<String>,
    #[serde(default)]
    joining_stores: BTreeSet<String>,
    max_move_bytes: u64,
}

const fn unit_weight() -> u8 {
    1
}

#[derive(Debug, Serialize)]
pub struct Plan {
    pub revision: u64,
    pub changes: Vec<Change>,
    /// Backing identities for Store-scoped transfers, listed once per Store.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub backing_devices: BTreeMap<String, BTreeSet<String>>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub growth: bool,
}

#[derive(Debug, Serialize)]
pub struct Change {
    pub id: UnitId,
    pub bytes: u64,
    pub source: Option<Owner>,
    pub target: Owner,
    target_node: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub store_scoped: bool,
}

#[derive(Default)]
struct NodeCapacity {
    capacity: u64,
    reserved: u64,
}

impl UnitId {
    fn rank_key(&self, lane: Option<u32>) -> ChunkId {
        if self.kind == StorageKind::BlockStripe {
            // CSI grows a stable stripe lane. Older drain inventories identify
            // a stripe by the shard ID that its data follows.
            if let Ok(volume) = pool_id(&self.resource) {
                return block_key(volume, lane.unwrap_or(self.shard));
            }
        }
        let mut input = Vec::with_capacity(1 + 4 + self.resource.len());
        input.push(match self.kind {
            StorageKind::ObjectRange => b's',
            StorageKind::Filesystem => b'n',
            StorageKind::BlockStripe => b'b',
        });
        input.extend_from_slice(&self.shard.to_be_bytes());
        input.extend_from_slice(self.resource.as_bytes());
        ChunkId::from_bytes(&input)
    }
}

pub(crate) use contracts::replication::valid_domain_id as valid_id;

pub(crate) fn pool_id(id: &str) -> Result<[u8; 16]> {
    model::hex::parse_nonzero_u128_lower(id)
        .map(u128::to_be_bytes)
        .ok_or(Error::InvalidArgument(
            "Pool ID must be 32 lowercase hexadecimal digits and nonzero".into(),
        ))
}

#[derive(Clone, Copy)]
pub(crate) struct Inventory {
    max_bytes: usize,
    too_large: &'static str,
    invalid_json: &'static str,
}

const PLACEMENT: Inventory = Inventory {
    max_bytes: MAX_INPUT_BYTES,
    too_large: "placement inventory exceeds 1 MiB",
    invalid_json: "invalid placement inventory JSON",
};

pub(crate) fn read_inventory(path: &Path, spec: Inventory) -> Result<Vec<u8>> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument(
            "placement inventory must be a regular file".into(),
        ));
    }
    model::fs::read_bounded(path, spec.max_bytes).map_err(|err| match err {
        Error::ResourceExhausted(_) => Error::InvalidArgument(spec.too_large.into()),
        other => other,
    })
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8], spec: Inventory) -> Result<T> {
    if bytes.len() > spec.max_bytes {
        return Err(Error::InvalidArgument(spec.too_large.into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::InvalidArgument(spec.invalid_json.into()))
}

pub fn plan_file(path: &Path) -> Result<Plan> {
    plan_bytes(&read_inventory(path, PLACEMENT)?)
}

pub fn plan_bytes(bytes: &[u8]) -> Result<Plan> {
    decode::<Request>(bytes, PLACEMENT)?.plan()
}

pub fn plan_json(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_file(path)?).map_err(Error::backend)
}
