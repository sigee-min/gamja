//! Project work from the physical CAS preimage. This also runs in prepare
//! sizing probes, before a participant can promise to commit a transaction.
use super::{
    projection::{ItemTransition, load_row_tx},
    write_tx::TableWriteTx,
};
use crate::keys;
use contracts::{
    slab::release_intent::build_release_intent_entry,
    table::{
        AttributeValue, Item, KeyScalar, TableId, TableKey, TableSchema, kv_retirement::*,
        platform_specs::KVSTORE_DATA_TABLE,
    },
};
use model::{Error, Result};

pub(crate) fn owns(schema: &TableSchema) -> bool {
    schema.name == KVSTORE_DATA_TABLE && schema.is_platform_managed()
}

pub(crate) fn slot(pk: &KeyScalar, sk: &str) -> TableKey {
    TableKey {
        pk: pk.clone(),
        sk: Some(KeyScalar::String(sk.into())),
    }
}

pub(crate) fn high(tx: &TableWriteTx, id: TableId, pk: &KeyScalar) -> Result<u64> {
    let (mark, _) = load_row_tx(tx, id, &slot(pk, WATERMARK_SK))?
        .ok_or_else(|| Error::corruption("missing KVStore watermark"))?;
    number(&mark, HIGH)
}

pub(crate) fn family(id: TableId, pk: &KeyScalar, tag: &str) -> Result<Vec<u8>> {
    let mut start = keys::row_pk_prefix(id, pk)?;
    start.extend(keys::encode_scalar_prefix(&KeyScalar::String(tag.into()))?);
    Ok(start)
}

pub(crate) fn generation(key: &TableKey) -> Result<u64> {
    let Some(KeyScalar::String(sk)) = &key.sk else {
        return Err(Error::corruption("invalid collection sort key"));
    };
    parse_subrow_version(sk).ok_or_else(|| Error::corruption("invalid collection generation"))
}

/// TTL can reach an old M root before any gateway adopts it. Replace it
/// directly with the permanent mark in the same transaction as its task.
pub(crate) fn expire_legacy(
    tx: &mut TableWriteTx,
    id: TableId,
    key: &TableKey,
    old: &Item,
) -> Result<Item> {
    let pk = &key.pk;
    let KeyScalar::String(name) = pk else {
        return Err(Error::corruption("invalid KVStore partition"));
    };
    let mut through = number(old, ATTR_VERSION)?;
    for tag in SUBROW_PREFIXES {
        let start = family(id, pk, tag)?;
        let end = keys::prefix_end(&start);
        let snap = tx.snapshot_ref().ok_or(Error::NotFound)?;
        if let Some((raw, _)) = snap.scan_reverse(end.as_deref(), 1)?.entries.first()
            && raw.starts_with(&start)
        {
            through = through.max(generation(&keys::decode_row_key(id, raw)?)?);
        }
    }
    enqueue(tx, id, pk, Retirement::from_root(old, through)?)?;
    Ok(Item::from([
        (ATTR_PK.into(), AttributeValue::S(name.clone())),
        (ATTR_SK.into(), AttributeValue::S(WATERMARK_SK.into())),
        (HIGH.into(), AttributeValue::N(through.to_string())),
    ]))
}

fn enqueue(tx: &mut TableWriteTx, id: TableId, pk: &KeyScalar, task: Retirement) -> Result<()> {
    let key = keys::kv_work_key(id, pk, &task.suffix())?;
    tx.put(&key, SUBROW_PREFIXES[0].as_bytes())
}

// A tag without a namespace denotes a reference acquired on every replica.
// Local pins retain their four-byte namespace, including imported split pins.
const REPLICATED_PIN: &[u8] = b"R";

pub(super) fn release_preimage(
    tx: &mut TableWriteTx,
    t: &ItemTransition<'_>,
    row_key: &[u8],
) -> Result<()> {
    let id = t.schema.id;
    let pk = &t.key.pk;
    if t.old.releases.is_empty() {
        return Ok(());
    }
    let pin = keys::kv_pin_key(id, t.key)?;
    let owner = tx.get(&pin)?;
    if owner.is_some() {
        tx.delete(&pin)?;
        if owner.as_deref() == Some(REPLICATED_PIN) {
            // The owner approval retires the reference on every replica.
            t.old.schedule_releases(tx);
            return Ok(());
        }
    }
    if let Some((intent, value)) = build_release_intent_entry(b"kvstore", row_key, &t.old.releases)?
    {
        // The canonical intent starts with 0x80. Tag barriers separately
        // so all earlier deletions are released before closing a barrier.
        let mut suffix = intent.to_vec();
        if let Some(owner) = owner {
            let [0, namespace @ ..] = owner.as_slice() else {
                return Err(Error::corruption("invalid KVStore pin owner"));
            };
            model::binary::read_u32_be(namespace)?;
            suffix.extend_from_slice(namespace);
        }
        tx.put_owned(keys::kv_work_key(id, pk, &suffix)?, value)?;
    }
    Ok(())
}

pub(super) fn record_pin(
    tx: &mut TableWriteTx,
    t: &ItemTransition<'_>,
    encoded: &[u8],
) -> Result<()> {
    if let Some(owner) = tx.slab_port().pin_owner()
        && !super::codec::decode_slab_row_ptrs(encoded)?.is_empty()
    {
        // A metadata tag keeps the owner distinct from slab row tags during drop.
        let mut value = [0; 5];
        value[1..].copy_from_slice(&owner.to_be_bytes());
        let pin = if tx.has_replicated_acquisitions() {
            REPLICATED_PIN
        } else {
            &value
        };
        tx.put(&keys::kv_pin_key(t.schema.id, t.key)?, pin)?;
    }
    Ok(())
}

pub(super) fn project(tx: &mut TableWriteTx, t: &ItemTransition<'_>) -> Result<()> {
    let id = t.schema.id;
    let pk = &t.key.pk;
    let Some(KeyScalar::String(sk)) = &t.key.sk else {
        return Ok(());
    };
    // First publication can discover orphaned rows. A legacy root
    // adopted in place may also have older children, even for strings.
    // Never include the generation being published in the scan.
    if sk == WATERMARK_SK
        && let Some(mark) = t.new_item
        && mark.contains_key(HIGH)
    {
        let next = match t.old.item.as_ref() {
            None => number(mark, HIGH)?,
            Some(old) if !old.contains_key(HIGH) => number(old, ATTR_VERSION)?,
            Some(_) => return Ok(()),
        };
        if next > 1 {
            enqueue(
                tx,
                id,
                pk,
                Retirement {
                    incarnation: u128::from(next - 1),
                    through: next - 1,
                },
            )?;
        }
    }
    if sk != META_SK {
        return Ok(());
    }
    let Some(old) = t.old.item.as_ref() else {
        return Ok(());
    };
    let version = number(old, ATTR_VERSION)?;
    let through = if let Some(new) = t.new_item {
        let next = number(new, ATTR_VERSION)?;
        if version == next {
            return Ok(());
        }
        next.checked_sub(1)
            .ok_or_else(|| Error::corruption("invalid KVStore replacement"))?
    } else {
        high(tx, id, pk)?
    };
    if through == version && matches!(old.get(ATTR_TYPE),Some(AttributeValue::S(tag)) if tag=="S") {
        return Ok(());
    }
    enqueue(tx, id, pk, Retirement::from_root(old, through)?)
}
