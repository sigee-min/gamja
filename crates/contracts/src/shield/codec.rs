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

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn quarantine_record_sealed_binary_codec_contract() {
        let sample = QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "user:mallory".into(),
                reason: "ransomware entropy burst".into(),
                worm_lock_id: Some("worm-lock-42".into()),
            },
            incident_id: "inc-2026-0001".into(),
            quarantined_at_ms: 1_700_000_123_456,
            quarantined_by: "controller".into(),
        };
        assert_codec_contract(
            &sample,
            encode_quarantined_principal,
            decode_quarantined_principal,
        );
        assert_rejects_legacy_json(decode_quarantined_principal);

        // Also prove legacy JSON of the exact record fails closed with Corruption.
        let json_bytes = serde_json::to_vec(&sample).unwrap();
        assert!(matches!(
            decode_quarantined_principal(&json_bytes),
            Err(model::Error::Corruption(_))
        ));
    }

    #[cfg(feature = "table")]
    #[test]
    fn quarantine_revision_transact_helpers_and_parser() {
        use crate::table::{AttributeValue, TableId, TransactWriteAction};
        use std::collections::BTreeMap;

        let sample = QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "user:mallory".into(),
                reason: "ransomware entropy burst".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-2026-0002".into(),
            quarantined_at_ms: 1_700_000_123_456,
            quarantined_by: "controller".into(),
        };
        let put_tx = put_quarantine_record_transact(TableId(7), &sample, Some(999)).unwrap();
        assert_eq!(put_tx.items.len(), 2);
        assert!(matches!(
            put_tx.items[0].as_ref(),
            TransactWriteAction::Put { .. }
        ));
        assert!(matches!(
            put_tx.items[1].as_ref(),
            TransactWriteAction::Update { .. }
        ));

        let del_tx = delete_quarantine_record_transact(TableId(7), "user:mallory");
        assert_eq!(del_tx.items.len(), 2);
        assert!(matches!(
            del_tx.items[0].as_ref(),
            TransactWriteAction::Delete { .. }
        ));
        assert!(matches!(
            del_tx.items[1].as_ref(),
            TransactWriteAction::Update { .. }
        ));

        let valid = BTreeMap::from([(
            SHIELD_QUARANTINE_REVISION_ATTR.to_owned(),
            AttributeValue::N("42".to_owned()),
        )]);
        assert_eq!(parse_quarantine_revision(&valid).unwrap(), 42);

        let missing = BTreeMap::new();
        assert!(matches!(
            parse_quarantine_revision(&missing),
            Err(model::Error::Corruption(_))
        ));
        let invalid = BTreeMap::from([(
            SHIELD_QUARANTINE_REVISION_ATTR.to_owned(),
            AttributeValue::N("not-a-u64".to_owned()),
        )]);
        assert!(matches!(
            parse_quarantine_revision(&invalid),
            Err(model::Error::Corruption(_))
        ));
    }
}
