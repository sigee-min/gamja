use super::{
    CODEC_VERSION, QUARANTINE_WIRE, QuarantinedPrincipal, SHIELD_QUARANTINE_MAGIC,
    SHIELD_QUARANTINE_SCOPE,
};
use crate::binary_serde::encode_sealed;
use model::Result;

/// Metadata partition key value in `_gamja.shield.quarantine` storing monotonic revision state.
const SHIELD_QUARANTINE_META_SCOPE: &str = "meta";

/// Sort key value in `_gamja.shield.quarantine` (`scope = "meta"`) for the quarantine revision row.
const SHIELD_QUARANTINE_REVISION_KEY: &str = "revision";

/// Numeric attribute storing the monotonic quarantine partition revision counter.
pub(crate) const SHIELD_QUARANTINE_REVISION_ATTR: &str = "revision";

/// Encode a validated [`QuarantinedPrincipal`] into a BLAKE3-sealed binary frame (`GJSHQ1`).
fn encode_quarantined_principal(record: &QuarantinedPrincipal) -> Result<Vec<u8>> {
    record.validate()?;
    let t = &record.target;
    encode_sealed(
        SHIELD_QUARANTINE_MAGIC,
        CODEC_VERSION,
        160,
        &(
            &t.principal_id,
            &t.reason,
            &t.worm_lock_id,
            &record.incident_id,
            record.quarantined_at_ms,
            &record.quarantined_by,
        ),
        QUARANTINE_WIRE,
    )
}

/// Canonical `(scope = "active", principal_id)` key for `_gamja.shield.quarantine`.
pub fn quarantine_record_key(principal_id: &str) -> crate::table::TableKey {
    crate::table::TableKey {
        pk: crate::table::KeyScalar::String(SHIELD_QUARANTINE_SCOPE.to_owned()),
        sk: Some(crate::table::KeyScalar::String(principal_id.to_owned())),
    }
}

/// Canonical `_gamja.shield.quarantine` item storing a sealed binary `GJSHQ1` record payload.
pub fn quarantine_record_item(
    record: &QuarantinedPrincipal,
    ttl_secs: Option<u64>,
) -> Result<crate::table::Item> {
    use crate::table::AttributeValue;
    let raw = encode_quarantined_principal(record)?;
    let mut item = std::collections::BTreeMap::from([
        (
            "scope".to_owned(),
            AttributeValue::S(SHIELD_QUARANTINE_SCOPE.to_owned()),
        ),
        (
            "principal_id".to_owned(),
            AttributeValue::S(record.target.principal_id.clone()),
        ),
        ("record".to_owned(), AttributeValue::B(raw)),
    ]);
    if let Some(ttl) = ttl_secs {
        item.insert("ttl_secs".to_owned(), AttributeValue::N(ttl.to_string()));
    }
    Ok(item)
}

/// Canonical `(scope = "meta", principal_id = "revision")` key for the monotonic quarantine revision row.
pub fn quarantine_revision_key() -> crate::table::TableKey {
    crate::table::TableKey {
        pk: crate::table::KeyScalar::String(SHIELD_QUARANTINE_META_SCOPE.to_owned()),
        sk: Some(crate::table::KeyScalar::String(
            SHIELD_QUARANTINE_REVISION_KEY.to_owned(),
        )),
    }
}

/// Parse the monotonic revision counter from a `_gamja.shield.quarantine` revision metadata item.
pub fn parse_quarantine_revision(item: &crate::table::Item) -> Result<u64> {
    match item.get(SHIELD_QUARANTINE_REVISION_ATTR) {
        Some(crate::table::AttributeValue::N(raw)) => raw.parse::<u64>().map_err(|_| {
            model::Error::Corruption("invalid shield quarantine revision counter".into())
        }),
        _ => Err(model::Error::Corruption(
            "missing shield quarantine revision counter".into(),
        )),
    }
}

/// Canonical `TransactWriteAction` atomically incrementing the `_gamja.shield.quarantine` revision counter.
fn quarantine_revision_bump_action(
    table_id: crate::table::TableId,
) -> crate::table::TransactWriteAction {
    use crate::table::{AttributeValue, TransactWriteAction, UpdateExpr};
    TransactWriteAction::Update {
        table_id,
        key: quarantine_revision_key(),
        update: UpdateExpr {
            expression: format!("ADD {SHIELD_QUARANTINE_REVISION_ATTR} :one"),
            expr_attr_names: std::collections::BTreeMap::new(),
            expr_attr_values: std::collections::BTreeMap::from([(
                ":one".to_owned(),
                AttributeValue::N("1".to_owned()),
            )]),
        },
        condition: None,
    }
}

/// Build an atomic [`crate::table::TransactWriteReq`] that upserts a quarantine record and bumps the revision.
pub fn put_quarantine_record_transact(
    table_id: crate::table::TableId,
    record: &QuarantinedPrincipal,
    ttl_secs: Option<u64>,
) -> Result<crate::table::TransactWriteReq> {
    Ok(crate::table::TransactWriteReq {
        items: vec![
            crate::table::TransactWriteAction::Put {
                table_id,
                item: quarantine_record_item(record, ttl_secs)?,
                condition: None,
            }
            .into(),
            quarantine_revision_bump_action(table_id).into(),
        ],
        client_request_token: None,
    })
}

/// Build an atomic [`crate::table::TransactWriteReq`] that deletes a quarantine record and bumps the revision.
pub fn delete_quarantine_record_transact(
    table_id: crate::table::TableId,
    principal_id: &str,
) -> crate::table::TransactWriteReq {
    crate::table::TransactWriteReq {
        items: vec![
            crate::table::TransactWriteAction::Delete {
                table_id,
                key: quarantine_record_key(principal_id),
                condition: None,
            }
            .into(),
            quarantine_revision_bump_action(table_id).into(),
        ],
        client_request_token: None,
    }
}
