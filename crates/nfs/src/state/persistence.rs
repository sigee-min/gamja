//! Protocol control, per-client recovery, and lease records stored in `_gamja.nfs.leases`.
use super::control::Control;
use crate::wire::*;
use bytes::Bytes;
use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar,
    MAX_QUERY_LIMIT, PlatformTableClient, PutItemReq, QueryReq, ReturnValues, TableId, TableKey,
    platform_specs::nfs_leases_spec,
};
use model::{
    ChunkId,
    binary::{Magic, seal_blake3_frame, verify_blake3_frame},
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const MAX_ATOMIC_STATE_BYTES: usize = 60 * 1024;
const META_EPOCH_KEY: &str = "meta/epoch";
const CLIENT_KEY_PREFIX: &str = "client/";
const MAX_RECOVERY_CLIENTS: usize = 2048;
const EPOCH_CAS_ATTEMPTS: usize = 8;

/// Expired client identity paired with the specific incarnation (`clientid`) being retired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExpiredClient {
    pub identity: [u8; 32],
    pub incarnation: u64,
}

pub(crate) type ClientIncarnations = HashMap<[u8; 32], u64>;

/// Stateless, `Sync` persistence adapter over `_gamja.nfs.leases`.
///
/// Export control metadata lives in `(pk = export_hex, sk = "meta/epoch")` and each confirmed
/// client recovery identity lives in its own row `(pk = export_hex, sk = "client/<id_hex>")`,
/// keeping every row well below `MAX_ATOMIC_STATE_BYTES` with zero overflow blobs.
#[derive(Clone)]
pub(crate) struct Persistence {
    tables: PlatformTableClient,
    export: [u8; 16],
    export_hex: String,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Persistence>();
};

impl Persistence {
    pub fn native(tables: PlatformTableClient, export: [u8; 16]) -> Self {
        Self {
            tables,
            export,
            export_hex: model::hex::encode(&export),
        }
    }

    fn table_id(&self) -> Result<TableId> {
        self.tables
            .ensure_table(&nfs_leases_spec())
            .map_err(|e| error("ensure leases table", e))
    }

    fn key(partition_key: &str, record_key: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(partition_key.to_owned()),
            sk: Some(KeyScalar::String(record_key.to_owned())),
        }
    }

    fn get_bytes(&self, partition_key: &str, record_key: &str) -> Result<Option<(Bytes, ChunkId)>> {
        let tid = self.table_id()?;
        let resp = self
            .tables
            .tables()
            .get_item(&GetItemReq {
                table_id: tid,
                key: Self::key(partition_key, record_key),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(|e| error("read lease row", e))?;
        let Some(item) = resp.item else {
            return Ok(None);
        };
        let Some(AttributeValue::B(val)) = item.get("val") else {
            return Err(NfsError(SERVERFAULT));
        };
        let rev = match item.get("rev") {
            Some(AttributeValue::B(b)) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(b);
                ChunkId(arr)
            }
            _ => ChunkId::from_bytes(val),
        };
        Ok(Some((Bytes::from(val.clone()), rev)))
    }

    fn put_row_raw(
        &self,
        partition_key: &str,
        record_key: &str,
        bytes: &[u8],
        ttl_secs: Option<u64>,
        incarnation: Option<u64>,
        condition: Option<ConditionExpr>,
    ) -> model::Result<ChunkId> {
        let tid = self.tables.ensure_table(&nfs_leases_spec())?;
        let rev = ChunkId::from_bytes(bytes);
        let mut item: Item = BTreeMap::from([
            (
                "partition_key".to_owned(),
                AttributeValue::S(partition_key.to_owned()),
            ),
            (
                "record_key".to_owned(),
                AttributeValue::S(record_key.to_owned()),
            ),
            ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
            ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        ]);
        if let Some(ttl) = ttl_secs {
            item.insert("ttl_secs".to_owned(), AttributeValue::N(ttl.to_string()));
        }
        if let Some(inc) = incarnation {
            item.insert(
                "incarnation".to_owned(),
                AttributeValue::B(inc.to_be_bytes().to_vec()),
            );
        }
        self.tables.tables().put_item(&PutItemReq {
            table_id: tid,
            item,
            condition,
            return_values: ReturnValues::None,
        })?;
        Ok(rev)
    }

    fn put_row(
        &self,
        partition_key: &str,
        record_key: &str,
        bytes: &[u8],
        ttl_secs: Option<u64>,
        incarnation: Option<u64>,
        op: &'static str,
    ) -> Result<()> {
        self.put_row_raw(
            partition_key,
            record_key,
            bytes,
            ttl_secs,
            incarnation,
            None,
        )
        .map(|_| ())
        .map_err(|e| error(op, e))
    }

    fn delete_row_if_incarnation(
        &self,
        partition_key: &str,
        record_key: &str,
        incarnation: u64,
    ) -> Result<()> {
        let tid = self.table_id()?;
        let condition = ConditionExpr {
            expression: "incarnation = :inc".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":inc".to_owned(),
                AttributeValue::B(incarnation.to_be_bytes().to_vec()),
            )]),
        };
        match self.tables.tables().delete_item(&DeleteItemReq {
            table_id: tid,
            key: Self::key(partition_key, record_key),
            condition: Some(condition),
            return_values: ReturnValues::None,
        }) {
            Ok(_) | Err(model::Error::Conflict(_)) | Err(model::Error::NotFound) => Ok(()),
            Err(err) => Err(error("delete lease incarnation", err)),
        }
    }

    fn load_meta_row(&self) -> Result<Option<(Control, ChunkId)>> {
        let Some((raw, rev)) = self.get_bytes(&self.export_hex, META_EPOCH_KEY)? else {
            return Ok(None);
        };
        let body = open_framed(&raw, 1, MAX_ATOMIC_STATE_BYTES)?;
        let control = Control::decode(body, self.export)?;
        if !control.identities.is_empty() {
            return Err(NfsError(SERVERFAULT));
        }
        Ok(Some((control, rev)))
    }

    fn query_client_records(&self) -> Result<ClientIncarnations> {
        let tid = self.table_id()?;
        let mut clients = ClientIncarnations::new();
        let mut cursor = None;
        loop {
            let resp = self
                .tables
                .tables()
                .query(&QueryReq {
                    table_id: tid,
                    index_name: None,
                    key_condition: KeyCondition {
                        expression: "partition_key = :pk AND begins_with(record_key, :prefix)"
                            .to_owned(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([
                            (":pk".to_owned(), AttributeValue::S(self.export_hex.clone())),
                            (
                                ":prefix".to_owned(),
                                AttributeValue::S(CLIENT_KEY_PREFIX.to_owned()),
                            ),
                        ]),
                    },
                    filter: None,
                    selection: Default::default(),
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: true,
                    scan_index_forward: true,
                    limit: MAX_QUERY_LIMIT,
                    exclusive_start_key: cursor,
                })
                .map_err(|e| error("query recovery clients", e))?;
            for item in resp.items {
                let Some(AttributeValue::S(record_key)) = item.get("record_key") else {
                    return Err(NfsError(SERVERFAULT));
                };
                let Some(AttributeValue::B(val)) = item.get("val") else {
                    return Err(NfsError(SERVERFAULT));
                };
                let body = open_framed(val, 32, 32)?;
                let mut id = [0u8; 32];
                id.copy_from_slice(body);
                if record_key.as_str() != client_record_key(&id) {
                    return Err(NfsError(SERVERFAULT));
                }
                let Some(AttributeValue::B(bytes)) = item.get("incarnation") else {
                    return Err(NfsError(SERVERFAULT));
                };
                let incarnation =
                    model::binary::read_u64_be(bytes).map_err(|_| NfsError(SERVERFAULT))?;
                if clients.insert(id, incarnation).is_some() || clients.len() > MAX_RECOVERY_CLIENTS
                {
                    return Err(NfsError(SERVERFAULT));
                }
            }
            match resp.last_evaluated_key {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        Ok(clients)
    }

    /// Load the export epoch metadata (`meta/epoch`) and all per-client recovery rows (`client/*`),
    /// enforcing strict [`Magic::NfsStatePersistence`] framing with zero unframed fallback.
    pub(crate) fn load_control(&self) -> Result<Option<(Bytes, ClientIncarnations)>> {
        let Some((mut control, _)) = self.load_meta_row()? else {
            return Ok(None);
        };
        let records = self.query_client_records()?;
        control.identities = records.keys().copied().collect();
        Ok(Some((Bytes::from(control.encode()?), records)))
    }

    /// Persist per-client recovery rows (`client/<id_hex>`) and update `meta/epoch` using
    /// stateless optimistic reload+CAS retry safe across concurrent multi-pod HA instances.
    pub fn replace_control(&self, bytes: &[u8]) -> Result<()> {
        let target = Control::decode(bytes, self.export)?;
        if let Some((existing, _)) = self.load_meta_row()? {
            check_monotonic(&existing, &target)?;
        }

        let records = self.query_client_records()?;
        for id in &target.identities {
            if !records.contains_key(id) {
                self.put_client_record(*id, 0)?;
            }
        }
        for (id, incarnation) in records {
            if !target.identities.contains(&id) {
                self.delete_row_if_incarnation(
                    &self.export_hex,
                    &client_record_key(&id),
                    incarnation,
                )?;
            }
        }

        let meta_only = Control {
            identities: BTreeSet::new(),
            ..target
        };
        let framed_meta = seal_framed(&meta_only.encode()?);
        for _ in 0..EPOCH_CAS_ATTEMPTS {
            let current = self.load_meta_row()?;
            let condition = match current {
                None => ConditionExpr {
                    expression: "attribute_not_exists(partition_key)".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                },
                Some((existing, prev_rev)) => {
                    check_monotonic(&existing, &meta_only)?;
                    ConditionExpr {
                        expression: "rev = :rev".to_owned(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":rev".to_owned(),
                            AttributeValue::B(prev_rev.0.to_vec()),
                        )]),
                    }
                }
            };
            match self.put_row_raw(
                &self.export_hex,
                META_EPOCH_KEY,
                &framed_meta,
                None,
                None,
                Some(condition),
            ) {
                Ok(_) => return Ok(()),
                Err(model::Error::Conflict(_)) => continue,
                Err(err) => return Err(error("publish epoch", err)),
            }
        }
        Err(NfsError(STALE_CLIENTID))
    }

    pub(crate) fn put_client_record(&self, identity: [u8; 32], incarnation: u64) -> Result<()> {
        let framed = seal_framed(&identity);
        self.put_row(
            &self.export_hex,
            &client_record_key(&identity),
            &framed,
            None,
            Some(incarnation),
            "write client record",
        )
    }

    pub fn put_client_lease(
        &self,
        identity: [u8; 32],
        incarnation: u64,
        ttl_secs: u64,
    ) -> Result<()> {
        let pk = format!("{}:{}", self.export_hex, model::hex::encode(&identity));
        self.put_row(
            &pk,
            "lease",
            &identity,
            Some(ttl_secs),
            Some(incarnation),
            "write client lease",
        )
    }

    pub fn remove_client_lease(&self, identity: [u8; 32], incarnation: u64) -> Result<()> {
        let pk = format!("{}:{}", self.export_hex, model::hex::encode(&identity));
        self.delete_row_if_incarnation(&pk, "lease", incarnation)
    }

    /// Delete per-client recovery (`client/<id_hex>`) and lease rows for expired clients
    /// conditionally on the expired incarnation so a re-confirmed client is never wiped.
    pub(crate) fn remove_expired_clients(&self, expired: &[ExpiredClient]) -> Result<()> {
        for entry in expired {
            self.delete_row_if_incarnation(
                &self.export_hex,
                &client_record_key(&entry.identity),
                entry.incarnation,
            )?;
            let pk = format!(
                "{}:{}",
                self.export_hex,
                model::hex::encode(&entry.identity)
            );
            let _ = self.delete_row_if_incarnation(&pk, "lease", entry.incarnation);
        }
        Ok(())
    }
}

fn client_record_key(id: &[u8; 32]) -> String {
    format!("{CLIENT_KEY_PREFIX}{}", model::hex::encode(id))
}

fn seal_framed(body: &[u8]) -> Vec<u8> {
    seal_blake3_frame(Magic::NfsStatePersistence.as_bytes(), body)
}

fn open_framed(raw: &[u8], min_body_len: usize, max_body_len: usize) -> Result<&[u8]> {
    let body = verify_blake3_frame(raw, Magic::NfsStatePersistence.as_bytes(), min_body_len)
        .map_err(|_| NfsError(SERVERFAULT))?;
    if body.len() > max_body_len {
        return Err(NfsError(SERVERFAULT));
    }
    Ok(body)
}

fn check_monotonic(existing: &Control, target: &Control) -> Result<()> {
    if existing.epoch > target.epoch
        || (existing.epoch == target.epoch && existing.sequence > target.sequence)
    {
        return Err(NfsError(STALE_CLIENTID));
    }
    Ok(())
}

/// Status of a protocol-state store failure.
fn error(operation: &'static str, error: model::Error) -> NfsError {
    match error {
        model::Error::Conflict(_) => NfsError(STALE_CLIENTID),
        model::Error::Corruption(_) => NfsError(SERVERFAULT),
        other => NfsError::from_operation(operation, other),
    }
}
