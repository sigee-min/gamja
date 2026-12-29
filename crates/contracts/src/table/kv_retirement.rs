//! Shared KVStore root, generation and retirement schema. The partition key
//! already contains namespace, cluster, database and the full binary key.
use super::{AttributeValue, Item};
use crate::slab::{
    ExtentPtr, SlabPort,
    release_intent::{RELEASE_INTENT_KEY_LEN, RELEASE_INTENT_PREFIX, decode_release_intent_items},
};

use model::{Error, Result};

pub const ATTR_PK: &str = "pk";
pub const ATTR_SK: &str = "sk";
pub const META_SK: &str = "R";
pub const WATERMARK_SK: &str = "M";
pub const ATTR_TYPE: &str = "t";
pub const ATTR_VERSION: &str = "v";
pub const ATTR_INCARNATION: &str = "inc";
pub const ATTR_EXP_MS: &str = "exp_ms";
pub const ATTR_TTL_SECS: &str = "ttl_secs";
pub const HIGH: &str = "high";
pub const HASH: &str = "H:";
pub const LIST: &str = "L:";
pub const SET: &str = "E:";
pub const ZM: &str = "ZM:";
pub const ZS: &str = "ZS:";
pub const SUBROW_PREFIXES: [&str; 5] = [HASH, LIST, SET, ZM, ZS];

/// Extract the 16-hex-digit generation from any collection sub-row sort key.
pub fn parse_subrow_version(sk: &str) -> Option<u64> {
    let rest = SUBROW_PREFIXES
        .iter()
        .find_map(|prefix| sk.strip_prefix(prefix))?;
    let hex = rest.get(..17)?.strip_suffix(':')?;
    hex.bytes().all(|b| b.is_ascii_hexdigit()).then_some(())?;
    u64::from_str_radix(hex, 16).ok()
}

/// A permanent watermark has no payload, TTL or root metadata.
pub fn watermark(item: &Item) -> Result<u64> {
    let high = number(item, HIGH)?;
    if high == 0
        || item.len() != 3
        || !matches!(item.get(ATTR_PK), Some(AttributeValue::S(_)))
        || !matches!(item.get(ATTR_SK), Some(AttributeValue::S(sk)) if sk == WATERMARK_SK)
    {
        return Err(Error::corruption("invalid KVStore watermark"));
    }
    Ok(high)
}

pub struct Retirement {
    pub incarnation: u128,
    pub through: u64,
}

pub fn number(item: &Item, attr: &str) -> Result<u64> {
    match item.get(attr) {
        Some(AttributeValue::N(n)) => n
            .parse()
            .map_err(|_| Error::corruption("invalid KVStore generation")),
        _ => Err(Error::corruption("missing KVStore generation")),
    }
}

impl Retirement {
    /// Fixed-width task suffix sorts after canonical slab release intents.
    pub fn suffix(&self) -> [u8; 25] {
        let mut suffix = [0xff; 25];
        suffix[1..17].copy_from_slice(&self.incarnation.to_be_bytes());
        suffix[17..].copy_from_slice(&self.through.to_be_bytes());
        suffix
    }

    pub fn bound(suffix: &[u8]) -> Result<u64> {
        if suffix.len() != 25 || suffix[0] != 0xff {
            return Err(Error::corruption("invalid retirement key"));
        }
        model::binary::read_u64_be(&suffix[17..])
    }

    pub fn from_root(root: &Item, through: u64) -> Result<Self> {
        let Some(AttributeValue::S(inc)) = root.get(ATTR_INCARNATION) else {
            return Err(Error::corruption("missing KVStore incarnation"));
        };
        if inc.len() != 32 || number(root, ATTR_VERSION)? > through {
            return Err(Error::corruption("unfenced KVStore retirement"));
        }
        Ok(Self {
            incarnation: u128::from_str_radix(inc, 16)
                .map_err(|_| Error::corruption("invalid KVStore incarnation"))?,
            through,
        })
    }
}

/// Immutable releases for standalone journaled CDC images.
pub const CDC_RELEASE_TAG: &[u8] = b"/cdc_release/";

/// Table-local queue key tag, following the table id.
pub const QUEUE_TAG: &[u8] = b"/kv_retire/";

/// The partition scalar ends in two zero bytes. Keep the canonical v1
/// intent intact and append the pin owner outside its token and payload.
pub fn release_suffix(key: &[u8]) -> Option<&[u8]> {
    let body = key
        .strip_prefix(super::TABLE_KEY_PREFIX)?
        .get(8..)?
        .strip_prefix(QUEUE_TAG)?;
    for len in [RELEASE_INTENT_KEY_LEN + 4, RELEASE_INTENT_KEY_LEN] {
        if let Some((pk, suffix)) = body.len().checked_sub(len).map(|i| body.split_at(i))
            && pk.ends_with(&[0, 0])
            && suffix.starts_with(RELEASE_INTENT_PREFIX)
        {
            return Some(suffix);
        }
    }
    None
}

/// A replicated acknowledgement must never consume another replica's
/// independent reference to the same content. Rows predating pin tracking
/// have only the original per-extent allocation namespace.
pub fn local_release_items(
    slab: &dyn SlabPort,
    suffix: &[u8],
    raw: &[u8],
) -> Result<Vec<([u8; 32], ExtentPtr)>> {
    let (intent, owner) = suffix
        .split_at_checked(RELEASE_INTENT_KEY_LEN)
        .ok_or_else(|| Error::corruption("truncated KVStore release key"))?;
    let owner = if owner.is_empty() {
        None
    } else {
        Some(model::binary::read_u32_be(owner)?)
    };
    let mut items = decode_release_intent_items(intent, raw)?;
    if let Some(local) = slab.pin_owner() {
        items.retain(|(_, ptr)| owner.unwrap_or((ptr.slab_id.slot.0 >> 32) as u32) == local);
    }
    Ok(items)
}
