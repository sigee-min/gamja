//! Single-authority DynamoDB keyspace schema, key encoding, and expiry rules.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use contracts::table::order_key::{ordered_f64, ordered_i64};
use contracts::table::{
    AttributeValue, Item, KeyScalar, MAX_PARTITION_KEY_BYTES, MAX_SORT_KEY_BYTES, TableKey,
};
use model::hex::{decode_vec as hex_decode, encode as hex_encode, encode_into as hex_encode_into};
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
pub(super) const MAX_CMD_KEYS: usize = 1_024;

/// Maximum length of `namespace` or `cluster` identifier.
const MAX_TENANT_SEGMENT_BYTES: usize = 128;

pub use self::row::{ATTR_HEAD, ATTR_TAIL, ATTR_VAL, get_u64_attr, meta_item, parse_meta};
pub(super) use self::row::{
    ATTR_LEN, ATTR_REV, attr_not_exists_condition, binary_item, meta_cas_condition, take_bytes,
};
use self::row::{insert_expiry, n_attr, s_attr};
pub use super::generation::is_generation_watermark;
/// Primary key, metadata root/watermark, and shared metadata attribute names.
pub use contracts::table::kv_retirement::{
    ATTR_EXP_MS, ATTR_INCARNATION, ATTR_PK, ATTR_SK, ATTR_TTL_SECS, ATTR_TYPE, ATTR_VERSION,
    META_SK, WATERMARK_SK,
};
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

mod metadata;
mod row;

pub(super) use self::metadata::is_live;
pub use self::metadata::{KeyMeta, KeyType, ttl_secs_for};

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

fn check_len(raw: &[u8], max: usize, label: &str) -> Result<(), RespValue> {
    if raw.len() > max {
        return Err(RespValue::error(format!(
            "ERR {label} length {} exceeds maximum {max} bytes",
            raw.len()
        )));
    }
    Ok(())
}

fn check_key_len(len: usize, max: usize, label: &str) -> Result<(), RespValue> {
    if len > max {
        return Err(RespValue::error(format!(
            "ERR {label} key exceeds maximum length"
        )));
    }
    Ok(())
}

/// Build data partition key `d:{ns}:{cluster}:{db}:{key_hex}` with strict length validation.
pub fn data_pk(ks: &Keyspace, key: &[u8]) -> Result<String, RespValue> {
    ks.validate()?;
    check_len(key, MAX_KEY_BYTES, "key")?;
    let (ns, cl, db) = (ks.namespace.as_str(), ks.cluster.as_str(), ks.db);
    let db_len = 1 + usize::from(db >= 10) + usize::from(db >= 100);
    let mut pk = String::with_capacity(5 + ns.len() + cl.len() + db_len + key.len() * 2);
    let _ = write!(&mut pk, "d:{ns}:{cl}:{db}:");
    hex_encode_into(&mut pk, key);
    check_key_len(pk.len(), MAX_PARTITION_KEY_BYTES, "partition")?;
    Ok(pk)
}

/// Build 16-way striped keyspace index partition key `K:{ns}:{cluster}:{db}:{stripe:02}`.
pub fn stripe_pk(ks: &Keyspace, stripe: u8) -> Result<String, RespValue> {
    ks.validate()?;
    if stripe >= KEYSPACE_STRIPES {
        return Err(RespValue::error("ERR invalid keyspace stripe"));
    }
    let pk = format!("K:{}:{}:{}:{stripe:02}", ks.namespace, ks.cluster, ks.db);
    check_key_len(pk.len(), MAX_PARTITION_KEY_BYTES, "partition")?;
    Ok(pk)
}

pub(super) fn check_field_len(raw: &[u8]) -> Result<(), RespValue> {
    check_len(raw, MAX_FIELD_BYTES, "field/member")
}

/// Enforce the single signed-RESP collection length bound (`0..=i64::MAX`).
pub(super) fn check_collection_len(len: u64) -> Result<u64, RespValue> {
    i64::try_from(len)
        .map(|_| len)
        .map_err(|_| RespValue::error("ERR collection length overflow"))
}

fn check_sk_tail(prefix_len: usize, has_score: bool, raw: &[u8]) -> Result<usize, RespValue> {
    check_field_len(raw)?;
    let tail_len = usize::from(has_score) * 17 + raw.len() * 2;
    check_key_len(
        prefix_len.saturating_add(tail_len),
        MAX_SORT_KEY_BYTES,
        "sort",
    )?;
    Ok(tail_len)
}

fn write_sort_sk_tail(sk: &mut String, score: Option<u64>, raw: &[u8]) {
    if let Some(ordered) = score {
        hex_encode_into(sk, &ordered.to_be_bytes());
        sk.push(':');
    }
    hex_encode_into(sk, raw);
}

fn sort_sk(prefix: &str, ver: u64, score: Option<u64>, raw: &[u8]) -> Result<String, RespValue> {
    let prefix_len = prefix.len() + 17;
    let tail_len = check_sk_tail(prefix_len, score.is_some(), raw)?;
    let mut sk = String::with_capacity(prefix_len + tail_len);
    sk.push_str(prefix);
    hex_encode_into(&mut sk, &ver.to_be_bytes());
    sk.push(':');
    write_sort_sk_tail(&mut sk, score, raw);
    Ok(sk)
}

/// Compare `actual` against `ZS:{ver}:{score}:{member}` reusing `buf` (prefixed with `zset_score_prefix(ver)`).
pub(super) fn zset_score_sk_matches(
    buf: &mut String,
    prefix_len: usize,
    score: f64,
    member: &[u8],
    actual: &str,
) -> bool {
    debug_assert!(buf.len() >= prefix_len);
    buf.truncate(prefix_len);
    let Ok(tail_len) = check_sk_tail(prefix_len, true, member) else {
        return false;
    };
    if actual.len() != prefix_len + tail_len || !actual.as_bytes().starts_with(buf.as_bytes()) {
        return false;
    }
    buf.reserve(tail_len);
    write_sort_sk_tail(buf, Some(ordered_f64(score)), member);
    actual.as_bytes()[prefix_len..] == buf.as_bytes()[prefix_len..]
}

/// Hash sub-row sort key `H:{ver_hex16}:{field_hex}`.
pub fn hash_sk(version: u64, field: &[u8]) -> Result<String, RespValue> {
    sort_sk(HASH, version, None, field)
}

/// Hash version prefix `H:{ver_hex16}:`.
pub(super) fn hash_prefix(version: u64) -> String {
    format!("{HASH}{version:016x}:")
}

/// List sub-row sort key `L:{ver_hex16}:{ordered_i64_hex16}`.
pub fn list_sk(version: u64, seq: i64) -> String {
    format!("{LIST}{version:016x}:{:016x}", ordered_i64(seq))
}

/// Set sub-row sort key `E:{ver_hex16}:{member_hex}`.
pub(super) fn set_sk(version: u64, member: &[u8]) -> Result<String, RespValue> {
    sort_sk(SET, version, None, member)
}

/// Set version prefix `E:{ver_hex16}:`.
pub(super) fn set_prefix(version: u64) -> String {
    format!("{SET}{version:016x}:")
}

/// ZSet member sub-row sort key `ZM:{ver_hex16}:{member_hex}`.
pub(super) fn zset_member_sk(version: u64, member: &[u8]) -> Result<String, RespValue> {
    sort_sk(ZM, version, None, member)
}

/// ZSet score-order sub-row sort key `ZS:{ver_hex16}:{ordered_f64_hex16}:{member_hex}`.
///
/// Lowercase hex preserves exact raw-byte lexicographical tie-break order.
pub(super) fn zset_score_sk(version: u64, score: f64, member: &[u8]) -> Result<String, RespValue> {
    sort_sk(ZS, version, Some(ordered_f64(score)), member)
}

/// ZSet score-order prefix `ZS:{ver_hex16}:`.
pub(super) fn zset_score_prefix(version: u64) -> String {
    format!("{ZS}{version:016x}:")
}

/// Build a DDB `TableKey` from string `pk` and `sk`.
pub fn table_key(pk: impl Into<String>, sk: impl Into<String>) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::String(sk.into())),
    }
}

fn index_coords(ks: &Keyspace, key: &[u8]) -> Result<(String, String), RespValue> {
    check_len(key, MAX_KEY_BYTES, "key")?;
    let pk = stripe_pk(ks, key_stripe(key))?;
    let sk = encode_key_bytes(key);
    check_key_len(sk.len(), MAX_SORT_KEY_BYTES, "sort")?;
    Ok((pk, sk))
}

/// Build a keyspace stripe index item for `SCAN`.
pub(super) fn key_index_item(
    ks: &Keyspace,
    key: &[u8],
    version: u64,
    exp_ms: Option<u64>,
) -> Result<Item, RespValue> {
    let (pk, sk) = index_coords(ks, key)?;
    let mut item = BTreeMap::from([
        (ATTR_PK.to_owned(), s_attr(pk)),
        (ATTR_SK.to_owned(), s_attr(sk)),
        (ATTR_RAW_KEY.to_owned(), AttributeValue::B(key.to_vec())),
        (ATTR_VERSION.to_owned(), n_attr(version)),
    ]);
    insert_expiry(&mut item, exp_ms);
    Ok(item)
}

/// Build the `TableKey` for a keyspace stripe index entry.
pub fn key_index_key(ks: &Keyspace, key: &[u8]) -> Result<TableKey, RespValue> {
    let (pk, sk) = index_coords(ks, key)?;
    Ok(table_key(pk, sk))
}

/// Parse an ASCII base-10 `i64` command argument.
pub(super) fn parse_i64_arg(raw: &[u8]) -> Result<i64, RespValue> {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| RespValue::error("ERR value is not an integer or out of range"))
}

/// Parse ordered signed `[start, stop]` command arguments.
pub(super) fn parse_range_args(start: &[u8], stop: &[u8]) -> Result<(i64, i64), RespValue> {
    Ok((parse_i64_arg(start)?, parse_i64_arg(stop)?))
}

/// Parse an ASCII `f64` command argument, rejecting `NaN` fail-closed and normalizing `-0.0`.
pub(super) fn parse_f64_arg(raw: &[u8]) -> Result<f64, RespValue> {
    let err = || RespValue::error("ERR value is not a valid float");
    let s = std::str::from_utf8(raw).map_err(|_| err())?;
    let v = match s.to_ascii_lowercase().as_str() {
        "inf" | "+inf" | "infinity" | "+infinity" => f64::INFINITY,
        "-inf" | "-infinity" => f64::NEG_INFINITY,
        _ => s.parse::<f64>().map_err(|_| err())?,
    };
    if v.is_nan() {
        return Err(err());
    }
    Ok(if v == 0.0 { 0.0 } else { v })
}

/// Normalize Redis-style inclusive `[start, stop]` indices (supporting negatives) against `len`.
pub(super) fn normalize_range(start: i64, stop: i64, len: u64) -> Option<(usize, usize)> {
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
        if matches!(kind, KeyType::String | KeyType::Deleted) {
            continue;
        }
        for (head, tail, len, valid) in [
            (0, 0, 0, true),
            (0, i64::MAX, i64::MAX as u64, true),
            (i64::MIN, 0, i64::MAX as u64 + 1, false),
            (i64::MIN, i64::MAX, u64::MAX, false),
        ] {
            let mut ranged = KeyMeta::fresh(kind, 0, None);
            (ranged.rev, ranged.len) = (0, len);
            if kind == KeyType::List {
                (ranged.head, ranged.tail) = (head, tail);
            }
            let parsed = parse_meta(meta_item("pk".into(), &mut ranged));
            if valid {
                assert_eq!(parsed, Ok(ranged), "{kind:?} len={len}");
            } else {
                assert_eq!(
                    parsed,
                    Err(RespValue::error("ERR corrupt key metadata: invalid length")),
                    "{kind:?} len={len}"
                );
            }
        }
    }
}
