#![forbid(unsafe_code)]
//! Sealed binary codec and `_gamja.shield.quarantine` key/item builders for [`QuarantinedPrincipal`].

use super::types::{
    MAX_SHIELD_ID_BYTES, MAX_SHIELD_TEXT_BYTES, QuarantineTarget, QuarantinedPrincipal,
};
use model::{
    Result,
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
};

/// Partition key value in `_gamja.shield.quarantine` (`(scope, principal_id)`).
pub const SHIELD_QUARANTINE_SCOPE: &str = "active";

/// Metadata partition key value in `_gamja.shield.quarantine` storing monotonic revision state.
pub const SHIELD_QUARANTINE_META_SCOPE: &str = "meta";

/// Sort key value in `_gamja.shield.quarantine` (`scope = "meta"`) for the quarantine revision row.
pub const SHIELD_QUARANTINE_REVISION_KEY: &str = "revision";

/// Numeric attribute storing the monotonic quarantine partition revision counter.
pub const SHIELD_QUARANTINE_REVISION_ATTR: &str = "revision";

/// Sealed frame magic for [`QuarantinedPrincipal`] rows in `_gamja.shield.quarantine`.
pub const SHIELD_QUARANTINE_MAGIC: &[u8; 6] = &Magic::ShieldQuarantineRecord.as_6();

const CODEC_VERSION: u16 = 1;
const ENDIAN: Endian = Endian::Little;

/// Encode a validated [`QuarantinedPrincipal`] into a BLAKE3-sealed binary frame (`GJSHQ1`).
pub fn encode_quarantined_principal(record: &QuarantinedPrincipal) -> Result<Vec<u8>> {
    record.validate()?;
    seal_versioned_frame(SHIELD_QUARANTINE_MAGIC, CODEC_VERSION, ENDIAN, 160, |w| {
        w.write_str_u16(
            &record.target.principal_id,
            MAX_SHIELD_ID_BYTES,
            "quarantine_principal_id",
            ENDIAN,
        )?;
        w.write_str_u16(
            &record.target.reason,
            MAX_SHIELD_TEXT_BYTES,
            "quarantine_reason",
            ENDIAN,
        )?;
        w.write_opt_str_u16(
            record.target.worm_lock_id.as_deref(),
            MAX_SHIELD_ID_BYTES,
            "quarantine_worm_lock_id",
            ENDIAN,
        )?;
        w.write_str_u16(
            &record.incident_id,
            MAX_SHIELD_ID_BYTES,
            "quarantine_incident_id",
            ENDIAN,
        )?;
        w.write_u64(record.quarantined_at_ms, ENDIAN);
        w.write_str_u16(
            &record.quarantined_by,
            MAX_SHIELD_ID_BYTES,
            "quarantined_by",
            ENDIAN,
        )?;
        Ok(())
    })
}

/// Decode and validate a BLAKE3-sealed [`QuarantinedPrincipal`] binary frame (`GJSHQ1`).
pub fn decode_quarantined_principal(bytes: &[u8]) -> Result<QuarantinedPrincipal> {
    let mut r = open_sealed_frame(
        bytes,
        SHIELD_QUARANTINE_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "shield quarantine record",
    )?;
    let principal_id = r
        .read_str_u16(MAX_SHIELD_ID_BYTES, "quarantine_principal_id", ENDIAN)?
        .to_owned();
    let reason = r
        .read_str_u16(MAX_SHIELD_TEXT_BYTES, "quarantine_reason", ENDIAN)?
        .to_owned();
    let worm_lock_id = r
        .read_opt_str_u16(MAX_SHIELD_ID_BYTES, "quarantine_worm_lock_id", ENDIAN)?
        .map(str::to_owned);
    let incident_id = r
        .read_str_u16(MAX_SHIELD_ID_BYTES, "quarantine_incident_id", ENDIAN)?
        .to_owned();
    let quarantined_at_ms = r.read_u64(ENDIAN)?;
    let quarantined_by = r
        .read_str_u16(MAX_SHIELD_ID_BYTES, "quarantined_by", ENDIAN)?
        .to_owned();
    r.finish()?;
    let record = QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id,
            reason,
            worm_lock_id,
        },
        incident_id,
        quarantined_at_ms,
        quarantined_by,
    };
    record.validate()?;
    Ok(record)
}

/// Canonical `(scope = "active", principal_id)` key for `_gamja.shield.quarantine`.
#[cfg(feature = "table")]
pub fn quarantine_record_key(principal_id: &str) -> crate::table::TableKey {
    crate::table::TableKey {
        pk: crate::table::KeyScalar::String(SHIELD_QUARANTINE_SCOPE.to_owned()),
        sk: Some(crate::table::KeyScalar::String(principal_id.to_owned())),
    }
}

/// Canonical `_gamja.shield.quarantine` item storing a sealed binary `GJSHQ1` record payload.
#[cfg(feature = "table")]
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
#[cfg(feature = "table")]
pub fn quarantine_revision_key() -> crate::table::TableKey {
    crate::table::TableKey {
        pk: crate::table::KeyScalar::String(SHIELD_QUARANTINE_META_SCOPE.to_owned()),
        sk: Some(crate::table::KeyScalar::String(
            SHIELD_QUARANTINE_REVISION_KEY.to_owned(),
        )),
    }
}

/// Parse the monotonic revision counter from a `_gamja.shield.quarantine` revision metadata item.
#[cfg(feature = "table")]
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
#[cfg(feature = "table")]
pub fn quarantine_revision_bump_action(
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
#[cfg(feature = "table")]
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
#[cfg(feature = "table")]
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

