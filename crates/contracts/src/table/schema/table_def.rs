//! Complete `TableSchema`, TTL, throughput, and aggregate cross-index validation.

use super::super::{
    ensure,
    item::{MAX_ITEM_BYTES, MAX_PLATFORM_ITEM_BYTES},
};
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
    /// Zero is the initial catalog revision. Installing a missing descriptor
    /// requires a live catalog incarnation; split targets are installed from
    /// their fenced source snapshot instead.
    pub schema_version: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    pub stream_specification: Option<super::StreamSpecification>,
}

impl TableSchema {
    pub fn physical_identity(&self) -> String {
        format!("{}/{}", self.id, self.incarnation_fingerprint())
    }

    pub fn table_name(&self) -> Result<TableName> {
        TableName::parse(&self.name)
    }

    pub fn incarnation_fingerprint(&self) -> u64 {
        fn push_str(buf: &mut Vec<u8>, s: &str) {
            buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        fn push_key(buf: &mut Vec<u8>, attr: &super::keys::KeyAttribute) {
            push_str(buf, &attr.name);
            buf.push(match attr.kind {
                super::keys::AttributeType::String => 1,
                super::keys::AttributeType::Number => 2,
                super::keys::AttributeType::Binary => 3,
            });
        }
        let mut buf = Vec::with_capacity(104 + self.name.len());
        buf.extend_from_slice(b"gamja-table-incarnation-v2");
        buf.extend_from_slice(&self.id.0.to_be_bytes());
        push_str(&mut buf, &self.name);
        buf.extend_from_slice(&self.incarnation.to_be_bytes());
        buf.extend_from_slice(&self.created_at_ms.to_be_bytes());
        match &self.ownership {
            TableOwnership::User { namespace } => {
                buf.push(0);
                push_str(&mut buf, namespace);
            }
            TableOwnership::PlatformManaged { service } => {
                buf.extend_from_slice(&[1, service.to_tag()])
            }
        }
        push_key(&mut buf, &self.key_schema.partition_key);
        match &self.key_schema.sort_key {
            Some(sk) => {
                buf.push(1);
                push_key(&mut buf, sk);
            }
            None => buf.push(0),
        }
        let digest = model::crypto::sha256(&buf);
        let fp = u64::from_be_bytes(digest[..8].try_into().unwrap_or([0; 8]));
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

    /// Returns the owning IAM namespace when `User`, or `None` when `PlatformManaged`.
    #[inline]
    pub fn user_namespace(&self) -> Option<&str> {
        self.ownership.user_namespace()
    }

    /// Returns the canonical table ARN (`arn:gamja:table:<region>:<namespace>:table/<name>`)
    /// when `User`, or `None` when `PlatformManaged`.
    pub fn table_arn(&self, region: &str) -> Option<crate::authz::Arn> {
        self.user_namespace()
            .map(|ns| crate::authz::Arn::table(region, ns, &self.name))
    }

    /// Returns the owning [`PlatformService`] when `PlatformManaged`, or `None` for user tables.
    #[inline]
    pub const fn platform_service(&self) -> Option<PlatformService> {
        match self.ownership {
            TableOwnership::User { .. } => None,
            TableOwnership::PlatformManaged { service } => Some(service),
        }
    }

    /// Returns the item size ceiling enforced for writes/reads on this table:
    /// `16 MiB` for `PlatformManaged` tables and `400 KiB` for `User` tables.
    #[inline]
    pub const fn max_item_bytes(&self) -> usize {
        match self.ownership {
            TableOwnership::User { .. } => MAX_ITEM_BYTES,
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
        for (len, max, msg) in [
            (
                self.lsis.len(),
                MAX_LSIS_PER_TABLE,
                "table exceeds maximum of 5 LSIs",
            ),
            (
                self.gsis.len(),
                MAX_GSIS_PER_TABLE,
                "table exceeds maximum of 20 GSIs",
            ),
            (
                self.vector_indexes.len(),
                MAX_VECTOR_IDX,
                "table exceeds maximum of 8 vector indexes",
            ),
            (
                self.sparse_indexes.len(),
                MAX_SPARSE_IDX,
                "table exceeds maximum of 8 sparse indexes",
            ),
            (
                self.payload_indexes.len(),
                MAX_PAYLOAD_IDX,
                "table exceeds maximum of 32 payload indexes",
            ),
            (
                self.multi_vector_indexes.len(),
                MAX_MULTIVEC_IDX,
                "table exceeds maximum of 8 multi-vector indexes",
            ),
        ] {
            ensure(len <= max, msg)?;
        }
        ensure(
            self.lsis.is_empty() || self.key_schema.sort_key.is_some(),
            "local secondary indexes require a base table sort key",
        )
    }

    pub fn validate(&self) -> Result<()> {
        self.id.validate()?;
        TableName::validate_str(&self.name)?;
        validate_ownership_and_throughput(&self.ownership, &self.name, self.throughput)?;
        if let Some(stream) = &self.stream_specification {
            stream.validate()?;
            if self.is_platform_managed() {
                return Err(Error::Unauthorized);
            }
        }
        self.key_schema.validate()?;
        self.validate_index_limits()?;

        let mut names = HashSet::new();
        for lsi in &self.lsis {
            lsi.validate()?;
            ensure(
                lsi.sort_key.name != self.key_schema.partition_key.name,
                "LSI sort key cannot reuse base table partition key",
            )?;
            register_unique_index(&mut names, &lsi.name)?;
        }
        for gsi in &self.gsis {
            gsi.validate()?;
            register_unique_index(&mut names, &gsi.name)?;
        }
        for v in &self.vector_indexes {
            v.validate()?;
            ensure(
                !self.collides_with_primary_key(&v.vector_attr),
                "vector attribute cannot collide with primary key attributes",
            )?;
            register_unique_index(&mut names, &v.name)?;
        }
        for s in &self.sparse_indexes {
            s.validate()?;
            ensure(
                !self.collides_with_primary_key(&s.attribute),
                "sparse index attribute cannot collide with primary key attributes",
            )?;
            register_unique_index(&mut names, &s.name)?;
        }
        for p in &self.payload_indexes {
            p.validate()?;
            register_unique_index(&mut names, &p.name)?;
        }
        for mv in &self.multi_vector_indexes {
            mv.validate()?;
            ensure(
                !self.collides_with_primary_key(&mv.attribute),
                "multi-vector attribute cannot collide with primary key attributes",
            )?;
            register_unique_index(&mut names, &mv.name)?;
        }
        self.ttl.as_ref().map_or(Ok(()), TtlSpec::validate)
    }
}

fn register_unique_index<'a>(index_names: &mut HashSet<&'a str>, name: &'a str) -> Result<()> {
    ensure(index_names.insert(name), "duplicate index name in table")
}
