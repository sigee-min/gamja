//! Protocol control, per-client recovery, lease, and handoff records stored in `_gamja.nfs.leases`.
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

pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ATOMIC_STATE_BYTES: usize = 60 * 1024;
const HANDOFF_TTL_SECS: u64 = 86_400;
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

    fn put_bytes_raw(
        &self,
        partition_key: &str,
        record_key: &str,
        bytes: &[u8],
        ttl_secs: Option<u64>,
        condition: Option<ConditionExpr>,
    ) -> model::Result<ChunkId> {
        self.put_bytes_with_incarnation(partition_key, record_key, bytes, ttl_secs, None, condition)
    }

    fn put_bytes_with_incarnation(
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

    fn put_bytes(
        &self,
        partition_key: &str,
        record_key: &str,
        bytes: &[u8],
        ttl_secs: Option<u64>,
        condition: Option<ConditionExpr>,
    ) -> Result<ChunkId> {
        self.put_bytes_raw(partition_key, record_key, bytes, ttl_secs, condition)
            .map_err(|e| error("write lease row", e))
    }

    fn delete_row(&self, partition_key: &str, record_key: &str) -> Result<()> {
        let tid = self.table_id()?;
        self.tables
            .tables()
            .delete_item(&DeleteItemReq {
                table_id: tid,
                key: Self::key(partition_key, record_key),
                condition: None,
                return_values: ReturnValues::None,
            })
            .map_err(|e| error("delete lease row", e))?;
        Ok(())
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
                    projection_expr: None,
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
    pub fn load_control(&self) -> Result<Option<Bytes>> {
        Ok(self.load_control_with_incarnations()?.map(|(b, _)| b))
    }

    pub(crate) fn load_control_with_incarnations(
        &self,
    ) -> Result<Option<(Bytes, ClientIncarnations)>> {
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
            match self.put_bytes_raw(
                &self.export_hex,
                META_EPOCH_KEY,
                &framed_meta,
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
        let _ = self
            .put_bytes_with_incarnation(
                &self.export_hex,
                &client_record_key(&identity),
                &framed,
                None,
                Some(incarnation),
                None,
            )
            .map_err(|e| error("write client record", e))?;
        Ok(())
    }

    pub fn put_client_lease(
        &self,
        identity: [u8; 32],
        incarnation: u64,
        ttl_secs: u64,
    ) -> Result<()> {
        let pk = format!("{}:{}", self.export_hex, model::hex::encode(&identity));
        let _ = self
            .put_bytes_with_incarnation(
                &pk,
                "lease",
                &identity,
                Some(ttl_secs),
                Some(incarnation),
                None,
            )
            .map_err(|e| error("write client lease", e))?;
        Ok(())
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

    #[cfg(test)]
    pub(crate) fn has_client_lease(&self, identity: [u8; 32]) -> Result<bool> {
        let pk = format!("{}:{}", self.export_hex, model::hex::encode(&identity));
        Ok(self.get_bytes(&pk, "lease")?.is_some())
    }

    pub fn save_handoff(&self, id: [u8; 16], bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(NfsError(RESOURCE));
        }
        if let Some(existing) = self.load_handoff(id)? {
            if existing.as_ref() != bytes {
                return Err(NfsError(SERVERFAULT));
            }
            return Ok(());
        }
        let id_hex = model::hex::encode(&id);
        let ttl = model::time::now_secs().saturating_add(HANDOFF_TTL_SECS);
        if bytes.len() <= MAX_ATOMIC_STATE_BYTES {
            self.put_bytes(
                &self.export_hex,
                &format!("handoff/{id_hex}"),
                bytes,
                Some(ttl),
                None,
            )?;
            return Ok(());
        }
        for (idx, chunk) in bytes.chunks(MAX_ATOMIC_STATE_BYTES).enumerate() {
            self.put_bytes(
                &self.export_hex,
                &format!("handoff/{id_hex}/part/{idx:06}"),
                chunk,
                Some(ttl),
                None,
            )?;
        }
        let digest = *blake3::hash(bytes).as_bytes();
        let manifest = pointer_bytes(bytes.len(), &digest)?;
        self.put_bytes(
            &self.export_hex,
            &format!("handoff/{id_hex}"),
            &manifest,
            Some(ttl),
            None,
        )?;
        Ok(())
    }

    pub fn load_handoff(&self, id: [u8; 16]) -> Result<Option<Bytes>> {
        let id_hex = model::hex::encode(&id);
        let Some((raw, _)) = self.get_bytes(&self.export_hex, &format!("handoff/{id_hex}"))? else {
            return Ok(None);
        };
        if raw.len() == 76 && raw.starts_with(Magic::NfsStatePersistence.as_bytes()) {
            let (digest, total_len) = handoff_pointer(&raw)?;
            let mut out = Vec::with_capacity(total_len);
            let num_parts = total_len.div_ceil(MAX_ATOMIC_STATE_BYTES);
            for idx in 0..num_parts {
                let (part, _) = self
                    .get_bytes(&self.export_hex, &format!("handoff/{id_hex}/part/{idx:06}"))?
                    .ok_or(NfsError(SERVERFAULT))?;
                out.extend_from_slice(&part);
            }
            if out.len() != total_len || blake3::hash(&out).as_bytes() != &digest {
                return Err(NfsError(SERVERFAULT));
            }
            return Ok(Some(Bytes::from(out)));
        }
        if raw.len() > MAX_STATE_BYTES {
            return Err(NfsError(RESOURCE));
        }
        Ok(Some(raw))
    }

    pub fn remove_handoff(&self, id: [u8; 16]) -> Result<()> {
        let id_hex = model::hex::encode(&id);
        let key = format!("handoff/{id_hex}");
        if let Some((raw, _)) = self.get_bytes(&self.export_hex, &key)?
            && raw.len() == 76
            && raw.starts_with(Magic::NfsStatePersistence.as_bytes())
            && let Ok((_, total_len)) = handoff_pointer(&raw)
        {
            let num_parts = total_len.div_ceil(MAX_ATOMIC_STATE_BYTES);
            for idx in 0..num_parts {
                let _ =
                    self.delete_row(&self.export_hex, &format!("handoff/{id_hex}/part/{idx:06}"));
            }
        }
        self.delete_row(&self.export_hex, &key)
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

fn pointer_bytes(len: usize, digest: &[u8; 32]) -> Result<Vec<u8>> {
    let bytes_len = u32::try_from(len).map_err(|_| NfsError(RESOURCE))?;
    let mut raw = Magic::NfsStatePersistence.as_bytes().to_vec();
    raw.extend_from_slice(&bytes_len.to_be_bytes());
    raw.extend_from_slice(digest);
    let checksum = blake3::hash(&raw);
    raw.extend_from_slice(checksum.as_bytes());
    Ok(raw)
}

fn handoff_pointer(bytes: &[u8]) -> Result<([u8; 32], usize)> {
    if bytes.len() != 76
        || &bytes[..8] != Magic::NfsStatePersistence.as_bytes()
        || blake3::hash(&bytes[..44]).as_bytes() != &bytes[44..]
    {
        return Err(NfsError(SERVERFAULT));
    }
    let mut cursor = model::binary::ByteCursor::new(&bytes[8..44]);
    let length = cursor.read_u32_be().map_err(|_| NfsError(SERVERFAULT))? as usize;
    if length > MAX_STATE_BYTES {
        return Err(NfsError(SERVERFAULT));
    }
    let digest = cursor
        .read_bytes::<32>()
        .map_err(|_| NfsError(SERVERFAULT))?;
    Ok((digest, length))
}

/// Status of a protocol-state store failure.
fn error(operation: &'static str, error: model::Error) -> NfsError {
    match error {
        model::Error::Conflict(_) => NfsError(STALE_CLIENTID),
        model::Error::Corruption(_) => NfsError(SERVERFAULT),
        other => NfsError::from_operation(operation, other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        files::FilesError,
        table::{ScanReq, TableScanPort},
        test_support::MemTable,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn make_control(export: [u8; 16], epoch: u32, sequence: u64, clients: usize) -> Control {
        let mut identities = BTreeSet::new();
        for i in 0..clients {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            id[8] = 0xA5;
            identities.insert(id);
        }
        Control {
            export,
            secret: [0x11; 32],
            epoch,
            sequence,
            owner: [0x22; 16],
            frozen: None,
            identities,
        }
    }

    #[test]
    fn lease_io_cause_stays_in_internal_logs() {
        let logs = model::log::LogCapture::new(model::log::LogLevel::Error);
        let status = error(
            "read lease row",
            model::Error::outcome_unknown("RPC TCP mTLS handshake failed"),
        );
        assert_eq!(status.to_string(), "NFSv4 status 5");
        assert!(
            logs.snapshot()
                .lines()
                .any(|line| line.contains("read lease row")
                    && line.contains("RPC TCP mTLS handshake failed"))
        );
    }

    #[test]
    fn table_store_errors_pre_match_cas_and_corruption_then_use_the_authority() {
        for (store_error, status) in [
            (model::Error::conflict("revision moved"), STALE_CLIENTID),
            (model::Error::from(FilesError::Exists), STALE_CLIENTID),
            (model::Error::corruption("crc"), SERVERFAULT),
            (model::Error::NotFound, NOENT),
            (model::Error::Unauthorized, ACCESS),
            (model::Error::resource_exhausted("quota"), RESOURCE),
            (model::Error::from(FilesError::NoSpace), NOSPC),
            (
                model::Error::Io(std::io::Error::new(std::io::ErrorKind::StorageFull, "full")),
                NOSPC,
            ),
            (model::Error::outcome_unknown("lost"), IO),
        ] {
            let label = store_error.to_string();
            assert_eq!(error("test", store_error), NfsError(status), "{label}");
        }
    }

    #[test]
    fn per_client_decomposition_eliminates_monolithic_and_overflow_rows() {
        let export = [0x42; 16];
        let mem = Arc::new(MemTable::new());
        let client = PlatformTableClient::from_unified(Arc::clone(&mem));
        let persistence = Persistence::native(client.clone(), export);

        // 2048 clients previously exceeded MAX_ATOMIC_STATE_BYTES (> 65 KiB) and leaked
        // overflow rows. Every decomposed row must now stay << 60 KiB.
        let full = make_control(export, 3, 1, 2048);
        persistence
            .replace_control(&full.encode().unwrap())
            .unwrap();

        let loaded =
            Control::decode(&persistence.load_control().unwrap().unwrap(), export).unwrap();
        assert_eq!(loaded, full);

        let tid = client.ensure_table(&nfs_leases_spec()).unwrap();
        let mut items = Vec::new();
        let mut cursor = None;
        loop {
            let page = mem
                .scan(&ScanReq {
                    table_id: tid,
                    index_name: None,
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: true,
                    limit: MAX_QUERY_LIMIT,
                    segment: 0,
                    total_segments: 1,
                    exclusive_start_key: cursor,
                })
                .unwrap();
            items.extend(page.items);
            match page.last_evaluated_key {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(items.len(), 2049, "1 meta/epoch + 2048 client/* rows");
        for item in &items {
            let Some(AttributeValue::S(sk)) = item.get("record_key") else {
                panic!("missing record_key");
            };
            assert!(
                sk == META_EPOCH_KEY || sk.starts_with(CLIENT_KEY_PREFIX),
                "unexpected legacy/overflow key: {sk}"
            );
            let Some(AttributeValue::B(val)) = item.get("val") else {
                panic!("missing val");
            };
            assert!(
                val.len() < 512,
                "row {sk} unexpectedly large: {}",
                val.len()
            );
            assert!(val.starts_with(Magic::NfsStatePersistence.as_bytes()));
        }

        // Shrinking client set deletes obsolete client/* rows cleanly.
        let reduced = make_control(export, 3, 2, 3);
        persistence
            .replace_control(&reduced.encode().unwrap())
            .unwrap();
        let reloaded =
            Control::decode(&persistence.load_control().unwrap().unwrap(), export).unwrap();
        assert_eq!(reloaded, reduced);
        let remaining = mem
            .scan(&ScanReq {
                table_id: tid,
                index_name: None,
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                limit: MAX_QUERY_LIMIT,
                segment: 0,
                total_segments: 1,
                exclusive_start_key: None,
            })
            .unwrap();
        assert_eq!(remaining.items.len(), 4, "1 meta/epoch + 3 client/* rows");
    }

    #[test]
    fn load_control_strictly_rejects_unframed_meta_and_client_bytes() {
        let export = [0x99; 16];
        let mem = Arc::new(MemTable::new());
        let client = PlatformTableClient::from_unified(Arc::clone(&mem));
        let persistence = Persistence::native(client, export);

        // Raw unframed Control bytes in meta/epoch must fail closed with SERVERFAULT.
        let unframed = make_control(export, 1, 0, 0).encode().unwrap();
        let _ = persistence
            .put_bytes(
                &persistence.export_hex,
                META_EPOCH_KEY,
                &unframed,
                None,
                None,
            )
            .unwrap();
        assert_eq!(persistence.load_control(), Err(NfsError(SERVERFAULT)));

        // Valid framed meta/epoch paired with an unframed client/* row must fail closed.
        let mem2 = Arc::new(MemTable::new());
        let persistence2 = Persistence::native(PlatformTableClient::from_unified(mem2), export);
        let valid = make_control(export, 1, 0, 1);
        persistence2
            .replace_control(&valid.encode().unwrap())
            .unwrap();
        let id = *valid.identities.iter().next().unwrap();
        let _ = persistence2
            .put_bytes(
                &persistence2.export_hex,
                &client_record_key(&id),
                &id,
                None,
                None,
            )
            .unwrap();
        assert_eq!(persistence2.load_control(), Err(NfsError(SERVERFAULT)));
    }

    #[test]
    fn concurrent_multipod_stateless_cas_retries_and_fences_stale_epoch() {
        let export = [0x55; 16];
        let mem = Arc::new(MemTable::new());
        let client = PlatformTableClient::from_unified(Arc::clone(&mem));
        let seed = Persistence::native(client.clone(), export);
        seed.replace_control(&make_control(export, 1, 0, 1).encode().unwrap())
            .unwrap();

        // Two independent pods sharing one _gamja.nfs.leases table concurrently update
        // meta/epoch without any pod-local RefCell revision cache.
        let conflicts = Arc::new(AtomicUsize::new(0));
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4u32)
                .map(|pod| {
                    let c = client.clone();
                    let conflicts = Arc::clone(&conflicts);
                    scope.spawn(move || {
                        let p = Persistence::native(c, export);
                        for step in 0..8u64 {
                            let mut ctrl = make_control(export, 1, 0, 1);
                            ctrl.owner = [pod as u8 + 1; 16];
                            let _ = step;
                            if p.replace_control(&ctrl.encode().unwrap()).is_err() {
                                conflicts.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
        });
        assert_eq!(conflicts.load(Ordering::Relaxed), 0);

        // Epoch advance by pod B fences pod A's stale epoch write without touching clients.
        let pod_b = Persistence::native(client.clone(), export);
        let epoch2 = make_control(export, 2, 0, 2);
        pod_b.replace_control(&epoch2.encode().unwrap()).unwrap();
        let pod_a = Persistence::native(client, export);
        let stale = make_control(export, 1, 9, 0);
        assert_eq!(
            pod_a.replace_control(&stale.encode().unwrap()),
            Err(NfsError(STALE_CLIENTID))
        );
        let loaded = Control::decode(&pod_b.load_control().unwrap().unwrap(), export).unwrap();
        assert_eq!(loaded, epoch2);
    }
}
