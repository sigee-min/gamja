//! Durable, bounded CSI intent & snapshot store backed by `_gamja.csi.{volumes,snapshots}`
//! platform tables over [`contracts::table::PlatformTableClient`].

use crate::config::{self, Route};
use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar,
    PlatformTableClient, PutItemReq, QueryReq, ReturnValues, TableId, TableKey,
    TransactWriteAction, TransactWriteReq,
    platform_specs::{csi_platform_table_specs, csi_snapshots_spec, csi_volumes_spec},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) const MAX_VOLUMES: usize = 4096;
pub(super) const MAX_DELETED_TOMBSTONES: usize = 256;
pub(super) const DELETED_TOMBSTONE_TTL_MS: u64 = 24 * 60 * 60 * 1000;

const PK_ATTR: &str = "cluster_id";
const VOL_SK_ATTR: &str = "record_key";
const SNAP_SK_ATTR: &str = "snapshot_id";
const CLUSTER_META_PK: &str = "cluster-identity";
const CLUSTER_META_SK: &str = "owner";
const VOLUME_PREFIX: &str = "volume/";
const QUERY_PAGE_LIMIT: usize = 256;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum Phase {
    Creating,
    Ready,
    Deleting,
    Deleted,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum Attachment {
    Detached,
    Attaching(String),
    Active(String),
    Revoking(String),
    Relocating {
        intent: super::control::LiveRelocation,
        fenced: bool,
    },
    MovingLane {
        request: super::control::LaneRelocation,
        phase: LanePhase,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum LanePhase {
    Preparing,
    Prepared,
    Cutover,
    Published,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Volume {
    pub name: String,
    pub id: String,
    pub bytes: u64,
    pub routes: [Route; 2],
    pub phase: Phase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at_ms: Option<u64>,
    pub generation: u64,
    pub attachment: Attachment,
}

/// Durable CSI snapshot metadata entry stored in `_gamja.csi.snapshots`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub snapshot_id: String,
    pub source_volume_id: String,
    pub bytes: u64,
    pub created_at_ms: u64,
    pub ready: bool,
}

/// Platform-table CSI metadata store backed by `_gamja.csi.{volumes,snapshots}`.
pub struct PlatformTableCsiStore {
    client: PlatformTableClient,
    volumes_table: TableId,
    snapshots_table: TableId,
    cluster_id: String,
}

impl PlatformTableCsiStore {
    /// Ensure `_gamja.csi.{volumes,snapshots}` exist and verify cluster identity ownership.
    pub fn open(client: PlatformTableClient, cluster: &[u8; 16]) -> Result<Self> {
        let ids = client.ensure_tables(&csi_platform_table_specs())?;
        let volumes_table = ids
            .first()
            .copied()
            .ok_or_else(|| Error::backend_message("missing _gamja.csi.volumes table id"))?;
        let snapshots_table = ids
            .get(1)
            .copied()
            .ok_or_else(|| Error::backend_message("missing _gamja.csi.snapshots table id"))?;
        let _ = (csi_volumes_spec(), csi_snapshots_spec());
        let cluster_id = config::hex(*cluster);

        let sentinel_key = TableKey {
            pk: KeyScalar::String(CLUSTER_META_PK.to_owned()),
            sk: Some(KeyScalar::String(CLUSTER_META_SK.to_owned())),
        };
        let existing = client.tables().get_item(&GetItemReq {
            table_id: volumes_table,
            key: sentinel_key,
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        match existing.item {
            Some(item) => match item.get("cluster_hex") {
                Some(AttributeValue::S(stored)) if stored == &cluster_id => {}
                Some(AttributeValue::S(_)) => {
                    return Err(Error::Conflict(
                        "CSI state belongs to another cluster".into(),
                    ));
                }
                _ => {
                    return Err(Error::Corruption(
                        "corrupt CSI cluster metadata record".into(),
                    ));
                }
            },
            None => {
                let item = BTreeMap::from([
                    (
                        PK_ATTR.to_owned(),
                        AttributeValue::S(CLUSTER_META_PK.to_owned()),
                    ),
                    (
                        VOL_SK_ATTR.to_owned(),
                        AttributeValue::S(CLUSTER_META_SK.to_owned()),
                    ),
                    (
                        "cluster_hex".to_owned(),
                        AttributeValue::S(cluster_id.clone()),
                    ),
                ]);
                let cond = ConditionExpr {
                    expression: format!("attribute_not_exists({PK_ATTR})"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                };
                match client.tables().put_item(&PutItemReq {
                    table_id: volumes_table,
                    item,
                    condition: Some(cond),
                    return_values: ReturnValues::None,
                }) {
                    Ok(_) => {}
                    Err(Error::Conflict(_)) => {
                        let recheck = client.tables().get_item(&GetItemReq {
                            table_id: volumes_table,
                            key: TableKey {
                                pk: KeyScalar::String(CLUSTER_META_PK.to_owned()),
                                sk: Some(KeyScalar::String(CLUSTER_META_SK.to_owned())),
                            },
                            consistent_read: true,
                            projection_expr: None,
                            expr_attr_names: BTreeMap::new(),
                        })?;
                        let matches = recheck
                            .item
                            .and_then(|it| match it.get("cluster_hex") {
                                Some(AttributeValue::S(s)) => Some(s == &cluster_id),
                                _ => None,
                            })
                            .unwrap_or(false);
                        if !matches {
                            return Err(Error::Conflict(
                                "CSI state belongs to another cluster".into(),
                            ));
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        Ok(Self {
            client,
            volumes_table,
            snapshots_table,
            cluster_id,
        })
    }

    fn record_key(&self, sk: String) -> TableKey {
        TableKey {
            pk: KeyScalar::String(self.cluster_id.clone()),
            sk: Some(KeyScalar::String(sk)),
        }
    }

    fn build_record_item(&self, sk: String, payload: Vec<u8>) -> Item {
        BTreeMap::from([
            (
                PK_ATTR.to_owned(),
                AttributeValue::S(self.cluster_id.clone()),
            ),
            (VOL_SK_ATTR.to_owned(), AttributeValue::S(sk)),
            ("payload".to_owned(), AttributeValue::B(payload)),
        ])
    }

    fn get_payload(&self, sk: String) -> Result<Option<Vec<u8>>> {
        let resp = self.client.tables().get_item(&GetItemReq {
            table_id: self.volumes_table,
            key: self.record_key(sk),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        match resp.item {
            None => Ok(None),
            Some(item) => match item.get("payload") {
                Some(AttributeValue::B(bytes)) => Ok(Some(bytes.clone())),
                _ => Err(Error::Corruption(
                    "corrupt CSI platform table record".into(),
                )),
            },
        }
    }

    pub(super) fn find(&self, id: &str) -> Result<Option<Volume>> {
        self.get_payload(format!("{VOLUME_PREFIX}{id}"))?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(Error::backend))
            .transpose()
    }

    pub(super) fn find_verified(&self, id: &str) -> Result<Option<Volume>> {
        let Some(record) = self.find(id)? else {
            return Ok(None);
        };
        self.verify_witnesses(&record)?;
        Ok(Some(record))
    }

    pub(super) fn verify_witnesses(&self, record: &Volume) -> Result<()> {
        for (lane, route) in record.routes.iter().enumerate() {
            let witness_sk = format!("published-owner/{}/{lane}", record.id);
            if let Some(witness_bytes) = self.get_payload(witness_sk)? {
                let route_bytes = serde_json::to_vec(route).map_err(Error::backend)?;
                let owner = placement::PublishedOwner::decode(&route_bytes, &witness_bytes)?;
                if owner.destination != config::identity(&route.pool)? || owner.epoch != route.epoch
                {
                    return Err(Error::Corruption(
                        "CSI route differs from the owner publication".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn delete_tombstone(&self, id: &str, lanes: usize) -> Result<()> {
        self.client.tables().delete_item(&DeleteItemReq {
            table_id: self.volumes_table,
            key: self.record_key(format!("{VOLUME_PREFIX}{id}")),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        for lane in 0..lanes {
            self.client.tables().delete_item(&DeleteItemReq {
                table_id: self.volumes_table,
                key: self.record_key(format!("published-owner/{id}/{lane}")),
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
        Ok(())
    }

    pub(super) fn save(&self, record: &Volume) -> Result<()> {
        let bytes = serde_json::to_vec(record).map_err(Error::backend)?;
        let item = self.build_record_item(format!("{VOLUME_PREFIX}{}", record.id), bytes);
        self.client.tables().put_item(&PutItemReq {
            table_id: self.volumes_table,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    pub(super) fn publish_relocation(
        &self,
        record: &Volume,
        lane: usize,
        owner: placement::PublishedOwner,
    ) -> Result<()> {
        let lane_route = record.routes.get(lane).ok_or(Error::InvalidArgument(
            "CSI relocation lane out of range".into(),
        ))?;
        let route_bytes = serde_json::to_vec(lane_route).map_err(Error::backend)?;
        let witness = owner.encode(&route_bytes)?;
        let volume_bytes = serde_json::to_vec(record).map_err(Error::backend)?;
        let witness_item =
            self.build_record_item(format!("published-owner/{}/{lane}", record.id), witness);
        let volume_item =
            self.build_record_item(format!("{VOLUME_PREFIX}{}", record.id), volume_bytes);
        self.client.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                TransactWriteAction::Put {
                    table_id: self.volumes_table,
                    item: witness_item,
                    condition: None,
                }
                .into(),
                TransactWriteAction::Put {
                    table_id: self.volumes_table,
                    item: volume_item,
                    condition: None,
                }
                .into(),
            ],
        })?;
        Ok(())
    }

    fn query_volume_items(&self) -> Result<Vec<Item>> {
        let mut all = Vec::new();
        let mut start_key: Option<TableKey> = None;
        loop {
            let resp = self.client.tables().query(&QueryReq {
                table_id: self.volumes_table,
                index_name: None,
                key_condition: KeyCondition {
                    expression: format!("{PK_ATTR} = :cid AND begins_with({VOL_SK_ATTR}, :pfx)"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (
                            ":cid".to_owned(),
                            AttributeValue::S(self.cluster_id.clone()),
                        ),
                        (
                            ":pfx".to_owned(),
                            AttributeValue::S(VOLUME_PREFIX.to_owned()),
                        ),
                    ]),
                },
                filter: None,
                selection: Default::default(),
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: QUERY_PAGE_LIMIT,
                exclusive_start_key: start_key,
            })?;
            all.extend(resp.items);
            if all.len() > MAX_VOLUMES + MAX_DELETED_TOMBSTONES {
                return Err(Error::Corruption(
                    "CSI store exceeds its declared bound".into(),
                ));
            }
            match resp.last_evaluated_key {
                Some(next) => start_key = Some(next),
                None => break,
            }
        }
        Ok(all)
    }

    pub(super) fn visit(&self, mut visit: impl FnMut(Volume) -> Result<()>) -> Result<usize> {
        let items = self.query_volume_items()?;
        let mut total_count = 0usize;
        let mut active_count = 0usize;
        for item in items {
            total_count += 1;
            if total_count > MAX_VOLUMES + MAX_DELETED_TOMBSTONES {
                return Err(Error::Corruption(
                    "CSI store exceeds its declared bound".into(),
                ));
            }
            let Some(AttributeValue::B(bytes)) = item.get("payload") else {
                return Err(Error::Corruption("corrupt CSI volume payload".into()));
            };
            let record: Volume = serde_json::from_slice(bytes).map_err(Error::backend)?;
            if record.phase != Phase::Deleted {
                active_count += 1;
                if active_count > MAX_VOLUMES {
                    return Err(Error::Corruption(
                        "CSI store exceeds its declared bound".into(),
                    ));
                }
            }
            self.verify_witnesses(&record)?;
            visit(record)?;
        }
        Ok(total_count)
    }

    pub(super) fn purge_deleted(
        &self,
        now_ms: u64,
        ttl_ms: u64,
        max_tombstones: usize,
    ) -> Result<usize> {
        let items = self.query_volume_items()?;
        let mut to_purge: Vec<(String, usize)> = Vec::new();
        let mut retained: Vec<(u64, String, usize)> = Vec::new();
        for item in items {
            let Some(AttributeValue::B(bytes)) = item.get("payload") else {
                return Err(Error::Corruption("corrupt CSI volume payload".into()));
            };
            let record: Volume = serde_json::from_slice(bytes).map_err(Error::backend)?;
            if record.phase != Phase::Deleted {
                continue;
            }
            let deleted_at = record.deleted_at_ms.unwrap_or(0);
            if now_ms.saturating_sub(deleted_at) >= ttl_ms {
                to_purge.push((record.id, record.routes.len()));
            } else {
                retained.push((deleted_at, record.id, record.routes.len()));
            }
        }
        if retained.len() > max_tombstones {
            retained.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let overflow = retained.len() - max_tombstones;
            for (_, id, lanes) in retained.into_iter().take(overflow) {
                to_purge.push((id, lanes));
            }
        }
        if to_purge.is_empty() {
            return Ok(0);
        }
        for (id, lanes) in &to_purge {
            self.delete_tombstone(id, *lanes)?;
        }
        Ok(to_purge.len())
    }

    /// Persist a CSI snapshot record in `_gamja.csi.snapshots`.
    pub fn put_snapshot(&self, snap: &SnapshotRecord) -> Result<()> {
        let bytes = serde_json::to_vec(snap).map_err(Error::backend)?;
        let item = BTreeMap::from([
            (
                PK_ATTR.to_owned(),
                AttributeValue::S(self.cluster_id.clone()),
            ),
            (
                SNAP_SK_ATTR.to_owned(),
                AttributeValue::S(snap.snapshot_id.clone()),
            ),
            ("payload".to_owned(), AttributeValue::B(bytes)),
        ]);
        self.client.tables().put_item(&PutItemReq {
            table_id: self.snapshots_table,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    /// Look up a CSI snapshot record from `_gamja.csi.snapshots`.
    pub fn get_snapshot(&self, snapshot_id: &str) -> Result<Option<SnapshotRecord>> {
        let resp = self.client.tables().get_item(&GetItemReq {
            table_id: self.snapshots_table,
            key: TableKey {
                pk: KeyScalar::String(self.cluster_id.clone()),
                sk: Some(KeyScalar::String(snapshot_id.to_owned())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        match resp.item {
            None => Ok(None),
            Some(item) => match item.get("payload") {
                Some(AttributeValue::B(bytes)) => serde_json::from_slice(bytes)
                    .map(Some)
                    .map_err(Error::backend),
                _ => Err(Error::Corruption("corrupt CSI snapshot payload".into())),
            },
        }
    }

    /// Delete a CSI snapshot record from `_gamja.csi.snapshots`.
    pub fn delete_snapshot(&self, snapshot_id: &str) -> Result<()> {
        self.client.tables().delete_item(&DeleteItemReq {
            table_id: self.snapshots_table,
            key: TableKey {
                pk: KeyScalar::String(self.cluster_id.clone()),
                sk: Some(KeyScalar::String(snapshot_id.to_owned())),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }
}
