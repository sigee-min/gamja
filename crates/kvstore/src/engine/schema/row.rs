//! DynamoDB root metadata row codec, CAS conditions, and typed numeric readers.

use std::collections::BTreeMap;
use std::str::FromStr;

use contracts::table::kv_retirement::{
    ATTR_EXP_MS, ATTR_INCARNATION, ATTR_PK, ATTR_SK, ATTR_TTL_SECS, ATTR_TYPE, ATTR_VERSION,
    META_SK,
};
use contracts::table::{AttributeValue, ConditionExpr, Item};

use super::metadata::{KeyMeta, KeyType, ttl_secs_for};
use crate::resp::RespValue;

pub(in crate::engine) const ATTR_REV: &str = "r";
pub const ATTR_VAL: &str = "val";
pub const ATTR_HEAD: &str = "head";
pub const ATTR_TAIL: &str = "tail";
pub(in crate::engine) const ATTR_LEN: &str = "len";

pub(super) fn s_attr(v: impl Into<String>) -> AttributeValue {
    AttributeValue::S(v.into())
}

pub(super) fn n_attr(v: impl ToString) -> AttributeValue {
    AttributeValue::N(v.to_string())
}

fn fmt_inc(inc: u128) -> AttributeValue {
    s_attr(format!("{inc:032x}"))
}

pub(super) fn insert_expiry(item: &mut Item, exp_ms: Option<u64>) {
    if let Some(exp_ms) = exp_ms {
        item.insert(ATTR_EXP_MS.to_owned(), n_attr(exp_ms));
        item.insert(ATTR_TTL_SECS.to_owned(), n_attr(ttl_secs_for(exp_ms)));
    }
}

/// Build an optimistic CAS `ConditionExpr` guarding metadata root `sk = "R"`.
///
/// When `prev` is `Some`, fences `(inc, r, v, t, exp_ms)` with a non-reused lifetime
/// identifier so tombstone removal + same-type recreation cannot satisfy a stale fence (ABA).
pub(in crate::engine) fn meta_cas_condition(prev: Option<&KeyMeta>) -> ConditionExpr {
    let Some(m) = prev else {
        return attr_not_exists_condition();
    };
    let mut values = BTreeMap::from([
        (":expected_inc".to_owned(), fmt_inc(m.incarnation)),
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
pub(in crate::engine) fn attr_not_exists_condition() -> ConditionExpr {
    ConditionExpr {
        expression: format!("attribute_not_exists({ATTR_PK})"),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

/// Hash fields and list elements share a binary row with a type-specific sort key.
pub(in crate::engine) fn binary_item(pk: &str, sk: String, val: Vec<u8>) -> Item {
    Item::from([
        (ATTR_PK.into(), s_attr(pk)),
        (ATTR_SK.into(), s_attr(sk)),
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
        (ATTR_INCARNATION.to_owned(), fmt_inc(meta.incarnation)),
    ]);
    insert_expiry(&mut item, meta.exp_ms);
    if let Some(val) = meta.val.take() {
        item.insert(ATTR_VAL.to_owned(), AttributeValue::B(val));
    }
    if meta.kind == KeyType::List {
        item.insert(ATTR_HEAD.to_owned(), n_attr(meta.head));
        item.insert(ATTR_TAIL.to_owned(), n_attr(meta.tail));
    }
    if !matches!(meta.kind, KeyType::String | KeyType::Deleted) {
        item.insert(ATTR_LEN.to_owned(), n_attr(meta.len));
    }
    item
}

fn meta_err(detail: &str) -> RespValue {
    RespValue::error(format!("ERR corrupt key metadata: {detail}"))
}

/// Parse a DDB metadata item (`sk = "R"`) into `KeyMeta`.
pub fn parse_meta(mut item: Item) -> Result<KeyMeta, RespValue> {
    let tag = match item.get(ATTR_TYPE) {
        Some(AttributeValue::S(s)) => s.as_str(),
        _ => return Err(meta_err("missing type")),
    };
    let kind = KeyType::from_tag(tag).ok_or_else(|| meta_err("unknown type"))?;
    let req_u64 =
        |item: &Item, name, detail| get_u64_attr(item, name)?.ok_or_else(|| meta_err(detail));
    let version = req_u64(&item, ATTR_VERSION, "missing version")?;
    let rev = req_u64(&item, ATTR_REV, "missing revision")?;
    let incarnation = match item.get(ATTR_INCARNATION) {
        Some(AttributeValue::S(s)) if s.len() == 32 => {
            u128::from_str_radix(s, 16).map_err(|_| meta_err("invalid incarnation"))?
        }
        _ => return Err(meta_err("missing incarnation")),
    };
    let exp_ms = get_u64_attr(&item, ATTR_EXP_MS)?;
    let val = match item.remove(ATTR_VAL) {
        Some(AttributeValue::B(b)) => Some(b),
        None => None,
        _ => return Err(meta_err("invalid value")),
    };
    let (head, tail) = if kind == KeyType::List {
        (
            get_i64_attr(&item, ATTR_HEAD)?.ok_or_else(|| meta_err("missing head"))?,
            get_i64_attr(&item, ATTR_TAIL)?.ok_or_else(|| meta_err("missing tail"))?,
        )
    } else {
        (0, 0)
    };
    let len = match kind {
        KeyType::String | KeyType::Deleted => 0,
        KeyType::List | KeyType::Hash | KeyType::Set | KeyType::ZSet => {
            super::check_collection_len(req_u64(&item, ATTR_LEN, "missing length")?)
                .map_err(|_| meta_err("invalid length"))?
        }
    };
    if kind == KeyType::List && i128::from(tail) - i128::from(head) != i128::from(len) {
        return Err(meta_err("invalid list bounds"));
    }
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

/// Extract a required binary attribute from a DDB `Item`.
pub(in crate::engine) fn take_bytes(
    item: &mut Item,
    name: &str,
    err: &'static str,
) -> Result<Vec<u8>, RespValue> {
    match item.remove(name) {
        Some(AttributeValue::B(b)) => Ok(b),
        _ => Err(RespValue::error(err)),
    }
}

fn get_num_attr<T: FromStr>(item: &Item, name: &str, kind: &str) -> Result<Option<T>, RespValue> {
    match item.get(name) {
        None => Ok(None),
        Some(AttributeValue::N(s)) => s
            .parse::<T>()
            .map(Some)
            .map_err(|_| RespValue::error(format!("ERR corrupt {kind} attribute '{name}'"))),
        _ => Err(RespValue::error(format!(
            "ERR corrupt attribute type for '{name}'"
        ))),
    }
}

/// Extract optional `u64` attribute from a DDB `Item`.
pub fn get_u64_attr(item: &Item, name: &str) -> Result<Option<u64>, RespValue> {
    get_num_attr(item, name, "numeric")
}

/// Extract optional `i64` attribute from a DDB `Item`.
fn get_i64_attr(item: &Item, name: &str) -> Result<Option<i64>, RespValue> {
    get_num_attr(item, name, "integer")
}
