//! Complete `TableSchema`, TTL, throughput, and aggregate cross-index validation.

use super::super::item::{MAX_ITEM_BYTES, MAX_PLATFORM_ITEM_BYTES};
use super::{
    identifiers::{
        MAX_GSIS_PER_TABLE, MAX_LSIS_PER_TABLE, MAX_MULTIVEC_IDX, MAX_PAYLOAD_IDX, MAX_SPARSE_IDX,
        MAX_VECTOR_IDX, TableId, TableName, validate_schema_attr_name,
    },
    indexes::{MultiVectorIndexSpec, PayloadIndexSpec, SparseIndexSpec, VectorIndexSpec},
    keys::{GlobalSecondaryIndex, KeySchema, LocalSecondaryIndex},
    platform::{
        PlatformService, TableOwnership, platform_table_arn, validate_ownership_and_throughput,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

/// Allocates a process-wide unique non-zero 64-bit table incarnation identifier.
///
/// Seeded once from OS CSPRNG (`getrandom`) and incremented monotonically via
/// lock-free atomic addition so rapid delete+recreate within the same millisecond
/// (and across process restarts) cannot collide.
pub fn allocate_table_incarnation() -> u64 {
    static COUNTER: OnceLock<AtomicU64> = OnceLock::new();
    let counter = COUNTER.get_or_init(|| {
        let mut buf = [0u8; 8];
        let seed = if getrandom::fill(&mut buf).is_ok() {
            u64::from_ne_bytes(buf)
        } else {
            model::time::now_ms().wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 1
        };
        AtomicU64::new(if seed == 0 { 1 } else { seed })
    });
    loop {
        let next = counter.fetch_add(1, Ordering::Relaxed);
        if next != 0 {
            return next;
        }
    }
}

/// Per-item time-to-live expiration attribute specification.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TtlSpec {
    pub attr_name: String,
    pub enabled: bool,
}

impl TtlSpec {
    pub fn validate(&self) -> Result<()> {
        validate_schema_attr_name(
            &self.attr_name,
            "TTL attribute name must be 1..=255 UTF-8 bytes",
        )
    }
}

/// Provisioned read/write throughput capacities (0 denotes on-demand / unthrottled).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProvisionedThroughput {
    pub read_capacity_units: u64,
    pub write_capacity_units: u64,
}

/// Maximum byte length of a generation provider fingerprint.
pub const MAX_GENERATION_FINGERPRINT_BYTES: usize = 256;

/// Sealed frame magic for [`TableGeneration`] catalog records under `\x82tbl/meta/table_generations/`.
pub const TABLE_GENERATION_MAGIC: &[u8; 8] = &model::binary::Magic::TableGeneration.as_8();

/// Generation metadata recorded by the table catalog for generation-bound RAG tables.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableGeneration {
    pub n: u64,
    pub provider_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated_at_ms: Option<u64>,
}

impl TableGeneration {
    pub fn validate(&self) -> Result<()> {
        crate::validation::non_empty_text(
            &self.provider_fingerprint,
            MAX_GENERATION_FINGERPRINT_BYTES,
            "generation provider_fingerprint must be 1..=256 non-control UTF-8 bytes",
        )
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        model::binary::seal_versioned_frame(
            TABLE_GENERATION_MAGIC,
            1,
            model::binary::Endian::Big,
            72 + self.provider_fingerprint.len(),
            |w| {
                w.write_u64(self.n, model::binary::Endian::Big);
                w.write_str_u16(
                    &self.provider_fingerprint,
                    MAX_GENERATION_FINGERPRINT_BYTES,
                    "provider_fingerprint",
                    model::binary::Endian::Big,
                )?;
                match self.activated_at_ms {
                    None => w.write_u8(0),
                    Some(ts) => {
                        w.write_u8(1);
                        w.write_u64(ts, model::binary::Endian::Big);
                    }
                }
                Ok(())
            },
        )
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = model::binary::open_sealed_frame(
            bytes,
            TABLE_GENERATION_MAGIC,
            1,
            model::binary::Endian::Big,
            "table generation",
        )?;
        let n = r.read_u64(model::binary::Endian::Big)?;
        let provider_fingerprint = r
            .read_str_u16(
                MAX_GENERATION_FINGERPRINT_BYTES,
                "provider_fingerprint",
                model::binary::Endian::Big,
            )?
            .to_owned();
        let activated_at_ms = match r.read_u8()? {
            0 => None,
            1 => Some(r.read_u64(model::binary::Endian::Big)?),
            other => {
                return Err(Error::Corruption(
                    format!("corrupt table generation activated_at_ms tag {other}").into(),
                ));
            }
        };
        r.finish()?;
        let generation = Self {
            n,
            provider_fingerprint,
            activated_at_ms,
        };
        generation.validate()?;
        Ok(generation)
    }
}

/// Complete validated table definition including key schema, indexes, TTL, and throughput.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableSchema {
    pub id: TableId,
    pub name: String,
    pub ownership: TableOwnership,
    pub key_schema: KeySchema,
    pub lsis: Vec<LocalSecondaryIndex>,
    pub gsis: Vec<GlobalSecondaryIndex>,
    pub vector_indexes: Vec<VectorIndexSpec>,
    pub sparse_indexes: Vec<SparseIndexSpec>,
    pub payload_indexes: Vec<PayloadIndexSpec>,
    pub multi_vector_indexes: Vec<MultiVectorIndexSpec>,
    pub ttl: Option<TtlSpec>,
    pub throughput: ProvisionedThroughput,
    pub created_at_ms: u64,
    pub incarnation: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    pub stream_specification: Option<super::StreamSpecification>,
    /// Zero is the initial catalog revision. Installing a missing descriptor
    /// requires a live catalog incarnation; split targets are installed from
    /// their fenced source snapshot instead.
    pub schema_version: u64,
}

impl TableSchema {
    pub fn physical_identity(&self) -> String {
        format!("{}/{}", self.id, self.incarnation_fingerprint())
    }

    pub fn table_name(&self) -> Result<TableName> {
        TableName::parse(&self.name)
    }

    /// Returns a deterministic non-zero 64-bit fingerprint identifying this table
    /// incarnation (`id`, `name`, persisted `incarnation`, `created_at_ms`, and canonical `key_schema`).
    ///
    /// Used to fence data-plane reads, writes, and 2PC operations against
    /// same-`TableId` delete+recreate races between authorization and execution.
    pub fn incarnation_fingerprint(&self) -> u64 {
        fn attr_tag(kind: super::keys::AttributeType) -> u8 {
            match kind {
                super::keys::AttributeType::String => 1,
                super::keys::AttributeType::Number => 2,
                super::keys::AttributeType::Binary => 3,
            }
        }
        let mut buf = Vec::with_capacity(104 + self.name.len());
        buf.extend_from_slice(b"gamja-table-incarnation-v2");
        buf.extend_from_slice(&self.id.0.to_be_bytes());
        buf.extend_from_slice(&(self.name.len() as u64).to_be_bytes());
        buf.extend_from_slice(self.name.as_bytes());
        buf.extend_from_slice(&self.incarnation.to_be_bytes());
        buf.extend_from_slice(&self.created_at_ms.to_be_bytes());
        let pk = &self.key_schema.partition_key;
        buf.extend_from_slice(&(pk.name.len() as u64).to_be_bytes());
        buf.extend_from_slice(pk.name.as_bytes());
        buf.push(attr_tag(pk.kind));
        match &self.key_schema.sort_key {
            Some(sk) => {
                buf.push(1u8);
                buf.extend_from_slice(&(sk.name.len() as u64).to_be_bytes());
                buf.extend_from_slice(sk.name.as_bytes());
                buf.push(attr_tag(sk.kind));
            }
            None => buf.push(0u8),
        }
        let digest = model::crypto::sha256(&buf);
        let fp = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        if fp == 0 { 1 } else { fp }
    }

    /// Returns `true` when this table is owned by a Gamja platform service (`_gamja.*`).
    #[inline]
    pub const fn is_platform_managed(&self) -> bool {
        matches!(self.ownership, TableOwnership::PlatformManaged { .. })
    }

    /// Authoritative CoW branching and historical view class for this table.
    #[inline]
    pub const fn history_class(&self) -> super::platform::TableHistoryClass {
        self.ownership.history_class()
    }

    /// Returns `true` when this table may be forked or read via `as_of` historical views.
    #[inline]
    pub const fn is_branchable(&self) -> bool {
        matches!(
            self.history_class(),
            super::platform::TableHistoryClass::Branchable
        )
    }

    /// Rejects branch/fork creation and historical reads for non-branchable tables.
    pub fn require_branchable(&self) -> Result<()> {
        if !self.is_branchable() {
            return Err(Error::InvalidArgument(
                format!(
                    "table '{}' does not support branching or historical views",
                    self.name
                )
                .into(),
            ));
        }
        Ok(())
    }

    /// User indexes consume ordered CDC. Platform indexes share the base transaction.
    pub const fn has_async_gsi(&self) -> bool {
        !self.is_platform_managed() && !self.gsis.is_empty()
    }

    /// Returns the owning [`PlatformService`] when `PlatformManaged`, or `None` for user tables.
    #[inline]
    pub const fn platform_service(&self) -> Option<PlatformService> {
        match self.ownership {
            TableOwnership::User => None,
            TableOwnership::PlatformManaged { service } => Some(service),
        }
    }

    /// Returns the item size ceiling enforced for writes/reads on this table:
    /// `16 MiB` for `PlatformManaged` tables and `400 KiB` for `User` tables.
    #[inline]
    pub const fn max_item_bytes(&self) -> usize {
        match self.ownership {
            TableOwnership::User => MAX_ITEM_BYTES,
            TableOwnership::PlatformManaged { .. } => MAX_PLATFORM_ITEM_BYTES,
        }
    }

    /// Returns the `arn:gamja:platform-table:::service/<service>/<table>` ARN when platform-managed.
    pub fn platform_table_arn(&self) -> Option<String> {
        self.platform_service()
            .map(|service| platform_table_arn(service, &self.name))
    }

    fn collides_with_primary_key(&self, attr: &str) -> bool {
        attr == self.key_schema.partition_key.name
            || self
                .key_schema
                .sort_key
                .as_ref()
                .is_some_and(|sk| sk.name == attr)
    }

    fn validate_index_limits(&self) -> Result<()> {
        if self.lsis.len() > MAX_LSIS_PER_TABLE {
            return Err(Error::InvalidArgument(
                "table exceeds maximum of 5 LSIs".into(),
            ));
        }
        if !self.lsis.is_empty() && self.key_schema.sort_key.is_none() {
            return Err(Error::InvalidArgument(
                "local secondary indexes require a base table sort key".into(),
            ));
        }
        if self.gsis.len() > MAX_GSIS_PER_TABLE {
            return Err(Error::InvalidArgument(
                "table exceeds maximum of 20 GSIs".into(),
            ));
        }
        if self.vector_indexes.len() > MAX_VECTOR_IDX {
            return Err(Error::InvalidArgument(
                "table exceeds maximum of 8 vector indexes".into(),
            ));
        }
        if self.sparse_indexes.len() > MAX_SPARSE_IDX {
            return Err(Error::InvalidArgument(
                "table exceeds maximum of 8 sparse indexes".into(),
            ));
        }
        if self.payload_indexes.len() > MAX_PAYLOAD_IDX {
            return Err(Error::InvalidArgument(
                "table exceeds maximum of 32 payload indexes".into(),
            ));
        }
        if self.multi_vector_indexes.len() > MAX_MULTIVEC_IDX {
            return Err(Error::InvalidArgument(
                "table exceeds maximum of 8 multi-vector indexes".into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.id.validate()?;
        TableName::validate_str(&self.name)?;
        validate_ownership_and_throughput(self.ownership, &self.name, self.throughput)?;
        if let Some(stream) = &self.stream_specification {
            stream.validate()?;
            if self.is_platform_managed() {
                return Err(Error::Unauthorized);
            }
        }
        self.key_schema.validate()?;
        self.validate_index_limits()?;

        let total_indexes = self.lsis.len()
            + self.gsis.len()
            + self.vector_indexes.len()
            + self.sparse_indexes.len()
            + self.payload_indexes.len()
            + self.multi_vector_indexes.len();
        let mut index_names = HashSet::with_capacity(total_indexes);
        for lsi in &self.lsis {
            lsi.validate()?;
            if lsi.sort_key.name == self.key_schema.partition_key.name {
                return Err(Error::InvalidArgument(
                    "LSI sort key cannot reuse base table partition key".into(),
                ));
            }
            register_unique_index(&mut index_names, lsi.name.as_str())?;
        }
        for gsi in &self.gsis {
            gsi.validate()?;
            register_unique_index(&mut index_names, gsi.name.as_str())?;
        }
        for vec_idx in &self.vector_indexes {
            vec_idx.validate()?;
            if self.collides_with_primary_key(&vec_idx.vector_attr) {
                return Err(Error::InvalidArgument(
                    "vector attribute cannot collide with primary key attributes".into(),
                ));
            }
            register_unique_index(&mut index_names, vec_idx.name.as_str())?;
        }
        for sparse_idx in &self.sparse_indexes {
            sparse_idx.validate()?;
            if self.collides_with_primary_key(&sparse_idx.attribute) {
                return Err(Error::InvalidArgument(
                    "sparse index attribute cannot collide with primary key attributes".into(),
                ));
            }
            register_unique_index(&mut index_names, sparse_idx.name.as_str())?;
        }
        for payload_idx in &self.payload_indexes {
            payload_idx.validate()?;
            register_unique_index(&mut index_names, payload_idx.name.as_str())?;
        }
        for mv_idx in &self.multi_vector_indexes {
            mv_idx.validate()?;
            if self.collides_with_primary_key(&mv_idx.attribute) {
                return Err(Error::InvalidArgument(
                    "multi-vector attribute cannot collide with primary key attributes".into(),
                ));
            }
            register_unique_index(&mut index_names, mv_idx.name.as_str())?;
        }
        if let Some(ttl) = &self.ttl {
            ttl.validate()?;
        }
        Ok(())
    }
}

fn register_unique_index<'a>(index_names: &mut HashSet<&'a str>, name: &'a str) -> Result<()> {
    if !index_names.insert(name) {
        return Err(Error::InvalidArgument(
            "duplicate index name in table".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::{
        codec::{decode_table_schema, encode_table_schema},
        json_codec::decode_create_table,
    };
    use super::TableId;
    use serde_json::json;

    #[test]
    fn decode_create_table_allocates_distinct_persisted_incarnations_for_identical_timestamp() {
        let req = json!({
            "TableName": "orders",
            "AttributeDefinitions": [{ "AttributeName": "pk", "AttributeType": "S" }],
            "KeySchema": [{ "AttributeName": "pk", "KeyType": "HASH" }]
        });
        let (v1, _) = decode_create_table(&req, 1_700_000_000_000).unwrap();
        let (v2, _) = decode_create_table(&req, 1_700_000_000_000).unwrap();
        let (v1, v2) = (v1.into_schema(TableId(42)), v2.into_schema(TableId(42)));
        assert_eq!(v1.created_at_ms, v2.created_at_ms);
        assert_eq!(v1.key_schema, v2.key_schema);
        assert_ne!(v1.incarnation, 0);
        assert_ne!(v2.incarnation, 0);
        assert_ne!(v1.incarnation, v2.incarnation);
        assert_ne!(v1.incarnation_fingerprint(), v2.incarnation_fingerprint());

        let rt1 = decode_table_schema(&encode_table_schema(&v1).unwrap()).unwrap();
        let rt2 = decode_table_schema(&encode_table_schema(&v2).unwrap()).unwrap();
        assert_eq!(rt1.incarnation, v1.incarnation);
        assert_eq!(rt2.incarnation, v2.incarnation);
        assert_ne!(rt1.incarnation_fingerprint(), rt2.incarnation_fingerprint());
    }

    #[test]
    fn decode_create_table_rejects_caller_supplied_table_id() {
        let req = json!({
            "TableName": "orders",
            "TableId": 42,
            "AttributeDefinitions": [{ "AttributeName": "pk", "AttributeType": "S" }],
            "KeySchema": [{ "AttributeName": "pk", "KeyType": "HASH" }]
        });
        let err = decode_create_table(&req, 1).unwrap_err();
        assert!(err.to_string().contains("TableId"), "{err}");
    }
}
