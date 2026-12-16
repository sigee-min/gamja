//! Single-authority DynamoDB keyspace schema, key encoding, and expiry rules.

use std::collections::BTreeMap;

use contracts::table::order_key::{ordered_f64, ordered_i64};
use contracts::table::{
    AttributeValue, ConditionExpr, Item, KeyScalar, MAX_PARTITION_KEY_BYTES, MAX_SORT_KEY_BYTES,
    TableKey,
};
use model::hex::{decode_vec as hex_decode, encode as hex_encode};
use serde::{Deserialize, Serialize};

use crate::resp::RespValue;

/// Maximum valid logical database index (`0..=15`).
pub const MAX_DB_INDEX: u8 = 15;

/// Number of keyspace index stripes per `(namespace, cluster, db)` for bounded `SCAN`.
pub const KEYSPACE_STRIPES: u8 = 16;

/// Maximum raw user key length accepted before hex-encoding into DDB partition/sort keys.
pub const MAX_KEY_BYTES: usize = 512;

/// Maximum raw field or member length accepted before hex-encoding into DDB sort keys.
///
/// Bounded to 480 bytes so `ZS:{ver:016x}:{ordered_f64:016x}:{member_hex}` (37 + 960 = 997)
/// always fits within `MAX_SORT_KEY_BYTES` (1024).
pub const MAX_FIELD_BYTES: usize = 480;

/// Maximum number of keys or pairs accepted by a single multi-key command.
pub const MAX_CMD_KEYS: usize = 1_024;

/// Maximum length of `namespace` or `cluster` identifier.
pub const MAX_TENANT_SEGMENT_BYTES: usize = 128;

/// Primary key attribute names.
pub use contracts::table::kv_retirement::ATTR_PK;
pub use contracts::table::kv_retirement::ATTR_SK;

pub use super::generation::is_generation_watermark;
/// Metadata root sort key.
pub use contracts::table::kv_retirement::META_SK;

/// Permanent generation fence occupies the original root slot.
pub use contracts::table::kv_retirement::WATERMARK_SK;

/// Metadata and sub-row attribute names.
pub use contracts::table::kv_retirement::ATTR_TYPE;
pub use contracts::table::kv_retirement::ATTR_VERSION;
pub const ATTR_REV: &str = "r";
pub use contracts::table::kv_retirement::ATTR_EXP_MS;
pub use contracts::table::kv_retirement::ATTR_INCARNATION;
pub use contracts::table::kv_retirement::ATTR_TTL_SECS;
pub const ATTR_VAL: &str = "val";
pub const ATTR_HEAD: &str = "head";
pub const ATTR_TAIL: &str = "tail";
pub const ATTR_LEN: &str = "len";
pub const ATTR_RAW_KEY: &str = "k";
pub const ATTR_SCORE: &str = "sc";
pub const ATTR_MEMBER: &str = "m";

/// Standard error strings.
pub const ERR_WRONGTYPE: &str = "WRONGTYPE Operation against a key holding the wrong kind of value";
pub const ERR_NOAUTH: &str = "NOAUTH Authentication required.";

/// Tenant and logical DB keyspace isolation tuple.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Keyspace {
    /// Tenant namespace.
    pub namespace: String,
    /// KVStore cluster identifier within the namespace.
    pub cluster: String,
    /// Logical DB index (`0..=15`).
    pub db: u8,
}

pub(crate) fn validate_tenant(namespace: &str, cluster: &str) -> Result<(), RespValue> {
    for (segment, error) in [
        (namespace, "ERR invalid namespace"),
        (cluster, "ERR invalid cluster"),
    ] {
        if segment.is_empty() || segment.len() > MAX_TENANT_SEGMENT_BYTES || segment.contains(':') {
            return Err(RespValue::error(error));
        }
    }
    Ok(())
}

impl Keyspace {
    /// Scope for connections that have not selected another database.
    pub fn new(namespace: impl Into<String>, cluster: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            cluster: cluster.into(),
            db: 0,
        }
    }

    /// Validate keyspace bounds and delimiter safety fail-closed.
    pub fn validate(&self) -> Result<(), RespValue> {
        validate_tenant(&self.namespace, &self.cluster)?;
        if self.db > MAX_DB_INDEX {
            return Err(RespValue::error("ERR DB index is out of range"));
        }
        Ok(())
    }
}

/// Supported KVStore key data types (including durable deletion tombstone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    String,
    Hash,
    List,
    Set,
    ZSet,
    Deleted,
}

impl KeyType {
    /// Compact DDB attribute tag stored in `"t"`.
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::String => "S",
            Self::Hash => "H",
            Self::List => "L",
            Self::Set => "E",
            Self::ZSet => "Z",
            Self::Deleted => "D",
        }
    }

    /// Parse from DDB `"t"` attribute tag.
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "S" => Some(Self::String),
            "H" => Some(Self::Hash),
            "L" => Some(Self::List),
            "E" => Some(Self::Set),
            "Z" => Some(Self::ZSet),
            "D" => Some(Self::Deleted),
            _ => None,
        }
    }

    /// Lowercase name returned by the `TYPE` command.
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Hash => "hash",
            Self::List => "list",
            Self::Set => "set",
            Self::ZSet => "zset",
            Self::Deleted => "none",
        }
    }
}

/// Decoded metadata root row (`sk = "R"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMeta {
    pub kind: KeyType,
    pub version: u64,
    pub rev: u64,
    pub incarnation: u128,
    pub exp_ms: Option<u64>,
    pub val: Option<Vec<u8>>,
    pub head: i64,
    pub tail: i64,
    pub len: u64,
}

impl KeyMeta {
    pub(super) fn fresh(kind: KeyType, version: u64, prev: Option<&Self>) -> Self {
        KeyMeta {
            kind,
            version,
            rev: KeyMeta::next_rev(prev),
            incarnation: u128::from(version),
            exp_ms: None,
            val: None,
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// Deterministic millisecond liveness check (`kind != Deleted && exp_ms > now_ms`).
    pub const fn is_live(&self, now_ms: u64) -> bool {
        !matches!(self.kind, KeyType::Deleted) && is_live(self.exp_ms, now_ms)
    }

    /// A saturated revision no longer proves the absence of intervening edits.
    pub(super) fn same_fence(&self, other: &Self) -> bool {
        self.rev != u64::MAX
            && self.rev == other.rev
            && self.version == other.version
            && self.incarnation == other.incarnation
            && self.kind == other.kind
            && self.exp_ms == other.exp_ms
    }

    /// Monotonic revision bump for optimistic CAS concurrency control.
    pub const fn next_rev(prev: Option<&Self>) -> u64 {
        match prev {
            Some(m) => m.rev.saturating_add(1),
            None => 1,
        }
    }
}

/// Deterministic millisecond liveness check (`exp_ms > now_ms`).
pub const fn is_live(exp_ms: Option<u64>, now_ms: u64) -> bool {
    match exp_ms {
        Some(exp) => exp > now_ms,
        None => true,
    }
}

/// Compute `ttl_secs` for asynchronous `TtlReaper` cleanup (`exp_ms.div_ceil(1000)`).
pub const fn ttl_secs_for(exp_ms: u64) -> u64 {
    exp_ms.div_ceil(1_000)
}

/// Deterministic 64-bit FNV-1a hash modulo `KEYSPACE_STRIPES` (16).
pub fn key_stripe(raw_key: &[u8]) -> u8 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in raw_key {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash % u64::from(KEYSPACE_STRIPES)) as u8
}

/// Lowercase hex encode (SSOT via `model::hex`, strictly preserves raw-byte lexicographical order).
pub fn encode_key_bytes(raw: &[u8]) -> String {
    hex_encode(raw)
}

/// Lowercase hex decode (SSOT via `model::hex`).
pub fn decode_key_bytes(encoded: &str) -> Result<Vec<u8>, RespValue> {
    hex_decode(encoded).map_err(|_| RespValue::error("ERR corrupt key encoding"))
}

pub use contracts::table::kv_retirement::parse_subrow_version;
pub(super) use contracts::table::kv_retirement::{HASH, LIST, SET, ZM, ZS};

/// Build data partition key `d:{ns}:{cluster}:{db}:{key_hex}` with strict length validation.
pub fn data_pk(ks: &Keyspace, key: &[u8]) -> Result<String, RespValue> {
    ks.validate()?;
    if key.len() > MAX_KEY_BYTES {
        return Err(RespValue::error(format!(
            "ERR key length {} exceeds maximum {MAX_KEY_BYTES} bytes",
            key.len()
        )));
    }
    let pk = format!(
        "d:{}:{}:{}:{}",
        ks.namespace,
        ks.cluster,
        ks.db,
        encode_key_bytes(key)
    );
    if pk.len() > MAX_PARTITION_KEY_BYTES {
        return Err(RespValue::error("ERR partition key exceeds maximum length"));
    }
    Ok(pk)
}

/// Build 16-way striped keyspace index partition key `K:{ns}:{cluster}:{db}:{stripe:02}`.
pub fn stripe_pk(ks: &Keyspace, stripe: u8) -> Result<String, RespValue> {
    ks.validate()?;
    if stripe >= KEYSPACE_STRIPES {
        return Err(RespValue::error("ERR invalid keyspace stripe"));
    }
    let pk = format!("K:{}:{}:{}:{stripe:02}", ks.namespace, ks.cluster, ks.db);
    if pk.len() > MAX_PARTITION_KEY_BYTES {
        return Err(RespValue::error("ERR partition key exceeds maximum length"));
    }
    Ok(pk)
}

/// Validate a sort key against `MAX_SORT_KEY_BYTES`.
fn check_sk(sk: String) -> Result<String, RespValue> {
    if sk.len() > MAX_SORT_KEY_BYTES {
        return Err(RespValue::error("ERR sort key exceeds maximum length"));
    }
    Ok(sk)
}

pub(super) fn check_field_len(raw: &[u8]) -> Result<(), RespValue> {
    if raw.len() > MAX_FIELD_BYTES {
        return Err(RespValue::error(format!(
            "ERR field/member length {} exceeds maximum {MAX_FIELD_BYTES} bytes",
            raw.len()
        )));
    }
    Ok(())
}

/// Hash sub-row sort key `H:{ver_hex16}:{field_hex}`.
pub fn hash_sk(version: u64, field: &[u8]) -> Result<String, RespValue> {
    check_field_len(field)?;
    check_sk(format!("{HASH}{version:016x}:{}", encode_key_bytes(field)))
}

/// Hash version prefix `H:{ver_hex16}:`.
pub fn hash_prefix(version: u64) -> String {
    format!("{HASH}{version:016x}:")
}

/// List sub-row sort key `L:{ver_hex16}:{ordered_i64_hex16}`.
pub fn list_sk(version: u64, seq: i64) -> String {
    format!("{LIST}{version:016x}:{:016x}", ordered_i64(seq))
}

/// Set sub-row sort key `E:{ver_hex16}:{member_hex}`.
pub fn set_sk(version: u64, member: &[u8]) -> Result<String, RespValue> {
    check_field_len(member)?;
    check_sk(format!("{SET}{version:016x}:{}", encode_key_bytes(member)))
}

/// Set version prefix `E:{ver_hex16}:`.
pub fn set_prefix(version: u64) -> String {
    format!("{SET}{version:016x}:")
}

/// ZSet member sub-row sort key `ZM:{ver_hex16}:{member_hex}`.
pub fn zset_member_sk(version: u64, member: &[u8]) -> Result<String, RespValue> {
    check_field_len(member)?;
    check_sk(format!("{ZM}{version:016x}:{}", encode_key_bytes(member)))
}

/// ZSet score-order sub-row sort key `ZS:{ver_hex16}:{ordered_f64_hex16}:{member_hex}`.
///
/// Lowercase hex preserves exact raw-byte lexicographical tie-break order.
pub fn zset_score_sk(version: u64, score: f64, member: &[u8]) -> Result<String, RespValue> {
    check_field_len(member)?;
    check_sk(format!(
        "{ZS}{version:016x}:{:016x}:{}",
        ordered_f64(score),
        encode_key_bytes(member)
    ))
}

/// ZSet score-order prefix `ZS:{ver_hex16}:`.
pub fn zset_score_prefix(version: u64) -> String {
    format!("{ZS}{version:016x}:")
}

/// Build a DDB `TableKey` from string `pk` and `sk`.
pub fn table_key(pk: impl Into<String>, sk: impl Into<String>) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::String(sk.into())),
    }
}

fn s_attr(v: impl Into<String>) -> AttributeValue {
    AttributeValue::S(v.into())
}

fn n_attr(v: impl ToString) -> AttributeValue {
    AttributeValue::N(v.to_string())
}

/// Build an optimistic CAS `ConditionExpr` guarding metadata root `sk = "R"`.
///
/// When `prev` is `Some`, fences `(inc, r, v, t, exp_ms)` with a non-reused lifetime
/// identifier so tombstone removal + same-type recreation cannot satisfy a stale fence (ABA).
pub fn meta_cas_condition(prev: Option<&KeyMeta>) -> ConditionExpr {
    let Some(m) = prev else {
        return attr_not_exists_condition();
    };
    let mut values = BTreeMap::from([
        (
            ":expected_inc".to_owned(),
            s_attr(format!("{:032x}", m.incarnation)),
        ),
        (":expected_rev".to_owned(), n_attr(m.rev)),
        (":expected_ver".to_owned(), n_attr(m.version)),
        (":expected_type".to_owned(), s_attr(m.kind.as_tag())),
    ]);
    let exp_clause = match m.exp_ms {
        Some(exp_ms) => {
            values.insert(":expected_exp".to_owned(), n_attr(exp_ms));
            format!("{ATTR_EXP_MS} = :expected_exp")
        }
        None => format!("attribute_not_exists({ATTR_EXP_MS})"),
    };
    ConditionExpr {
        expression: format!(
            "{ATTR_INCARNATION} = :expected_inc AND {ATTR_REV} = :expected_rev AND {ATTR_VERSION} = :expected_ver AND {ATTR_TYPE} = :expected_type AND {exp_clause}"
        ),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: values,
    }
}

/// Build an `attribute_not_exists(pk)` condition expression.
pub fn attr_not_exists_condition() -> ConditionExpr {
    ConditionExpr {
        expression: format!("attribute_not_exists({ATTR_PK})"),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

/// Hash fields and list elements share a binary row with a type-specific sort key.
pub(super) fn binary_item(pk: &str, sk: String, val: Vec<u8>) -> Item {
    Item::from([
        (ATTR_PK.into(), AttributeValue::S(pk.to_owned())),
        (ATTR_SK.into(), AttributeValue::S(sk)),
        (ATTR_VAL.into(), AttributeValue::B(val)),
    ])
}

/// Serialize `KeyMeta` into a DDB `Item` for `sk = "R"`.
/// Moves the payload into the row, leaving the generation and CAS fields available.
pub fn meta_item(pk: String, meta: &mut KeyMeta) -> Item {
    let mut item = BTreeMap::from([
        (ATTR_PK.to_owned(), s_attr(pk)),
        (ATTR_SK.to_owned(), s_attr(META_SK)),
        (ATTR_TYPE.to_owned(), s_attr(meta.kind.as_tag())),
        (ATTR_VERSION.to_owned(), n_attr(meta.version)),
        (ATTR_REV.to_owned(), n_attr(meta.rev)),
        (
            ATTR_INCARNATION.to_owned(),
            s_attr(format!("{:032x}", meta.incarnation)),
        ),
    ]);
    if let Some(exp_ms) = meta.exp_ms {
        item.insert(ATTR_EXP_MS.to_owned(), n_attr(exp_ms));
        item.insert(ATTR_TTL_SECS.to_owned(), n_attr(ttl_secs_for(exp_ms)));
    }
    if let Some(val) = meta.val.take() {
        item.insert(ATTR_VAL.to_owned(), AttributeValue::B(val));
    }
    match meta.kind {
        KeyType::List => {
            item.insert(ATTR_HEAD.to_owned(), n_attr(meta.head));
            item.insert(ATTR_TAIL.to_owned(), n_attr(meta.tail));
            item.insert(ATTR_LEN.to_owned(), n_attr(meta.len));
        }
        KeyType::Hash | KeyType::Set | KeyType::ZSet => {
            item.insert(ATTR_LEN.to_owned(), n_attr(meta.len));
        }
        KeyType::String | KeyType::Deleted => {}
    }
    item
}

/// Parse a DDB metadata item (`sk = "R"`) into `KeyMeta`.
pub fn parse_meta(mut item: Item) -> Result<KeyMeta, RespValue> {
    let tag = match item.get(ATTR_TYPE) {
        Some(AttributeValue::S(s)) => s.as_str(),
        _ => return Err(RespValue::error("ERR corrupt key metadata: missing type")),
    };
    let kind = KeyType::from_tag(tag)
        .ok_or_else(|| RespValue::error("ERR corrupt key metadata: unknown type"))?;
    let version = get_u64_attr(&item, ATTR_VERSION)?
        .ok_or_else(|| RespValue::error("ERR corrupt key metadata: missing version"))?;
    let rev = get_u64_attr(&item, ATTR_REV)?
        .ok_or_else(|| RespValue::error("ERR corrupt key metadata: missing revision"))?;
    let incarnation = match item.get(ATTR_INCARNATION) {
        Some(AttributeValue::S(s)) if s.len() == 32 => u128::from_str_radix(s, 16)
            .map_err(|_| RespValue::error("ERR corrupt key metadata: invalid incarnation"))?,
        _ => {
            return Err(RespValue::error(
                "ERR corrupt key metadata: missing incarnation",
            ));
        }
    };
    let exp_ms = get_u64_attr(&item, ATTR_EXP_MS)?;
    let val = match item.remove(ATTR_VAL) {
        Some(AttributeValue::B(b)) => Some(b),
        None => None,
        _ => return Err(RespValue::error("ERR corrupt key metadata: invalid value")),
    };
    let (head, tail) = if kind == KeyType::List {
        (
            get_i64_attr(&item, ATTR_HEAD)?
                .ok_or_else(|| RespValue::error("ERR corrupt key metadata: missing head"))?,
            get_i64_attr(&item, ATTR_TAIL)?
                .ok_or_else(|| RespValue::error("ERR corrupt key metadata: missing tail"))?,
        )
    } else {
        (0, 0)
    };
    let len = match kind {
        KeyType::String | KeyType::Deleted => 0,
        KeyType::List | KeyType::Hash | KeyType::Set | KeyType::ZSet => {
            get_u64_attr(&item, ATTR_LEN)?
                .ok_or_else(|| RespValue::error("ERR corrupt key metadata: missing length"))?
        }
    };
    Ok(KeyMeta {
        kind,
        version,
        rev,
        incarnation,
        exp_ms,
        val,
        head,
        tail,
        len,
    })
}

/// Build a keyspace stripe index item for `SCAN`.
pub fn key_index_item(
    ks: &Keyspace,
    key: &[u8],
    version: u64,
    exp_ms: Option<u64>,
) -> Result<Item, RespValue> {
    if key.len() > MAX_KEY_BYTES {
        return Err(RespValue::error(format!(
            "ERR key length {} exceeds maximum {MAX_KEY_BYTES} bytes",
            key.len()
        )));
    }
    let pk = stripe_pk(ks, key_stripe(key))?;
    let sk = check_sk(encode_key_bytes(key))?;
    let mut item = BTreeMap::new();
    item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk));
    item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk));
    item.insert(ATTR_RAW_KEY.to_owned(), AttributeValue::B(key.to_vec()));
    item.insert(
        ATTR_VERSION.to_owned(),
        AttributeValue::N(version.to_string()),
    );
    if let Some(exp) = exp_ms {
        item.insert(ATTR_EXP_MS.to_owned(), AttributeValue::N(exp.to_string()));
        item.insert(
            ATTR_TTL_SECS.to_owned(),
            AttributeValue::N(ttl_secs_for(exp).to_string()),
        );
    }
    Ok(item)
}

/// Build the `TableKey` for a keyspace stripe index entry.
pub fn key_index_key(ks: &Keyspace, key: &[u8]) -> Result<TableKey, RespValue> {
    if key.len() > MAX_KEY_BYTES {
        return Err(RespValue::error(format!(
            "ERR key length {} exceeds maximum {MAX_KEY_BYTES} bytes",
            key.len()
        )));
    }
    let pk = stripe_pk(ks, key_stripe(key))?;
    let sk = check_sk(encode_key_bytes(key))?;
    Ok(table_key(pk, sk))
}

/// Extract optional `u64` attribute from a DDB `Item`.
pub fn get_u64_attr(item: &Item, name: &str) -> Result<Option<u64>, RespValue> {
    match item.get(name) {
        None => Ok(None),
        Some(AttributeValue::N(s)) => s
            .parse::<u64>()
            .map(Some)
            .map_err(|_| RespValue::error(format!("ERR corrupt numeric attribute '{name}'"))),
        _ => Err(RespValue::error(format!(
            "ERR corrupt attribute type for '{name}'"
        ))),
    }
}

/// Extract optional `i64` attribute from a DDB `Item`.
pub fn get_i64_attr(item: &Item, name: &str) -> Result<Option<i64>, RespValue> {
    match item.get(name) {
        None => Ok(None),
        Some(AttributeValue::N(s)) => s
            .parse::<i64>()
            .map(Some)
            .map_err(|_| RespValue::error(format!("ERR corrupt integer attribute '{name}'"))),
        _ => Err(RespValue::error(format!(
            "ERR corrupt attribute type for '{name}'"
        ))),
    }
}

/// Parse an ASCII base-10 `i64` command argument.
pub fn parse_i64_arg(raw: &[u8]) -> Result<i64, RespValue> {
    let s = std::str::from_utf8(raw)
        .map_err(|_| RespValue::error("ERR value is not an integer or out of range"))?;
    s.parse::<i64>()
        .map_err(|_| RespValue::error("ERR value is not an integer or out of range"))
}

/// Parse an ASCII `f64` command argument, rejecting `NaN` fail-closed and normalizing `-0.0`.
pub fn parse_f64_arg(raw: &[u8]) -> Result<f64, RespValue> {
    let s =
        std::str::from_utf8(raw).map_err(|_| RespValue::error("ERR value is not a valid float"))?;
    let v = match s.to_ascii_lowercase().as_str() {
        "inf" | "+inf" | "infinity" | "+infinity" => f64::INFINITY,
        "-inf" | "-infinity" => f64::NEG_INFINITY,
        _ => s
            .parse::<f64>()
            .map_err(|_| RespValue::error("ERR value is not a valid float"))?,
    };
    if v.is_nan() {
        return Err(RespValue::error("ERR value is not a valid float"));
    }
    Ok(if v == 0.0 { 0.0 } else { v })
}

/// Normalize Redis-style inclusive `[start, stop]` indices (supporting negatives) against `len`.
pub fn normalize_range(start: i64, stop: i64, len: u64) -> Option<(usize, usize)> {
    let len_i64 = i64::try_from(len).ok()?;
    if len_i64 == 0 {
        return None;
    }
    let s = if start < 0 {
        (len_i64 + start).max(0)
    } else {
        start
    };
    let e = if stop < 0 {
        len_i64 + stop
    } else {
        stop.min(len_i64 - 1)
    };
    if s > e || s >= len_i64 || e < 0 {
        return None;
    }
    Some((usize::try_from(s).ok()?, usize::try_from(e).ok()?))
}

#[cfg(test)]
mod owned_values;

#[test]
fn metadata_requires_writer_fields_even_when_zero() {
    for kind in [
        KeyType::String,
        KeyType::Deleted,
        KeyType::List,
        KeyType::Hash,
        KeyType::Set,
        KeyType::ZSet,
    ] {
        let mut meta = KeyMeta::fresh(kind, 0, None);
        meta.rev = 0;
        let item = meta_item("pk".into(), &mut meta);
        assert_eq!(parse_meta(item.clone()), Ok(meta));
        for field in [ATTR_REV, ATTR_HEAD, ATTR_TAIL, ATTR_LEN] {
            if !item.contains_key(field) {
                continue;
            }
            let mut bad = item.clone();
            bad.remove(field);
            assert!(parse_meta(bad.clone()).is_err(), "{kind:?} {field}");
            for value in [
                AttributeValue::S("0".into()),
                AttributeValue::N("bad".into()),
            ] {
                bad.insert(field.into(), value);
                assert!(parse_meta(bad.clone()).is_err(), "{kind:?} {field}");
            }
        }
    }
}
