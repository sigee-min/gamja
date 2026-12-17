//! Tamper-evident BLAKE3 hash-chained immutable append-only audit log (`32,768`-entry ring).
//!
//! Entries are ONLY appended inside atomic quorum-committed KV transactions; there is no
//! delete, overwrite, or truncate API exposed anywhere on the controller.

use contracts::{
    audit::{GENESIS_HASH, HashChain},
    controller::{
        AuditEntry, MAX_AUDIT_DETAIL_BYTES, MAX_AUDIT_FIELD_BYTES, MAX_AUDIT_LOG_RING, PeerRole,
        verify_audit_chain,
    },
};
use model::{Error, Result, text::truncate_utf8_in_place};
use serde::{Deserialize, Serialize};
use volume::kv::{ReadOnlyTable, Table};

/// Unhashed deterministic audit event input carried inside a replicated [`crate::store::ControllerCommand`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditInput {
    pub timestamp_ms: u64,
    pub actor: String,
    pub actor_role: PeerRole,
    pub action: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_digest: Option<String>,
    pub outcome: String,
    pub detail: String,
}

impl AuditInput {
    pub fn bounded(mut self) -> Self {
        truncate_utf8_in_place(&mut self.actor, MAX_AUDIT_FIELD_BYTES);
        truncate_utf8_in_place(&mut self.action, MAX_AUDIT_FIELD_BYTES);
        truncate_utf8_in_place(&mut self.target, MAX_AUDIT_FIELD_BYTES);
        if let Some(d) = &mut self.confirmation_digest {
            truncate_utf8_in_place(d, MAX_AUDIT_FIELD_BYTES);
        }
        truncate_utf8_in_place(&mut self.outcome, MAX_AUDIT_FIELD_BYTES);
        truncate_utf8_in_place(&mut self.detail, MAX_AUDIT_DETAIL_BYTES);
        self
    }
}

/// Append one immutable BLAKE3 hash-chained entry to `audit_table`, advancing `(head_seq, head_hash)`
/// and enforcing the bounded 32,768-entry retention ring by evicting only the oldest expired slot.
pub fn append_audit_entry(
    audit_table: &mut Table<'_, '_, &[u8], &[u8]>,
    head_seq: &mut u64,
    head_hash: &mut [u8; 32],
    input: AuditInput,
) -> Result<AuditEntry> {
    let input = input.bounded();
    let mut chain = HashChain::from_head(*head_seq, *head_hash);
    let entry = chain.append_with(|seq, prev_hash| {
        let mut entry = AuditEntry {
            seq,
            timestamp_ms: input.timestamp_ms,
            actor: input.actor,
            actor_role: input.actor_role,
            action: input.action,
            target: input.target,
            confirmation_digest: input.confirmation_digest,
            outcome: input.outcome,
            detail: input.detail,
            prev_hash,
            entry_hash: GENESIS_HASH,
        };
        entry.entry_hash = entry.compute_hash();
        let hash = entry.entry_hash;
        (entry, hash)
    })?;
    let seq = chain.seq();
    crate::store::AUDIT_LOG_TABLE.put_into(audit_table, seq.to_be_bytes().as_slice(), &entry)?;

    // Maintain bounded ring of MAX_AUDIT_LOG_RING latest entries.
    if seq > MAX_AUDIT_LOG_RING as u64 {
        let evict_seq = seq - MAX_AUDIT_LOG_RING as u64;
        let _ = audit_table.remove(evict_seq.to_be_bytes().as_slice())?;
    }

    *head_seq = chain.seq();
    *head_hash = chain.head_hash();
    Ok(entry)
}

/// Read up to `limit` audit entries strictly after `after_seq`, verifying every returned entry's
/// BLAKE3 hash chain before returning to callers.
pub fn list_audit_entries(
    audit_table: &ReadOnlyTable<&[u8], &[u8]>,
    after_seq: u64,
    limit: usize,
) -> Result<(Vec<AuditEntry>, bool)> {
    let start_seq = after_seq.saturating_add(1);
    let start_key = start_seq.to_be_bytes();
    let mut entries = Vec::with_capacity(limit.min(256));
    let mut has_more = false;

    let codec = crate::store::AUDIT_LOG_TABLE.codec();
    for row in audit_table.range(start_key.as_slice()..)? {
        let (_, val) = row?;
        let entry = codec.decode(val.value())?;
        if entries.len() >= limit {
            has_more = true;
            break;
        }
        entries.push(entry);
    }

    // Verify self-hashes and contiguous chain across returned slice.
    let expected_prev = if after_seq == 0 && entries.first().is_some_and(|e| e.seq == 1) {
        Some([0u8; 32])
    } else {
        None
    };
    verify_audit_chain(&entries, expected_prev)?;
    Ok((entries, has_more))
}

/// Verify the ENTIRE retained `audit_log` table end-to-end against `(expected_head_seq, expected_head_hash)`.
pub fn verify_stored_audit_chain(
    audit_table: &ReadOnlyTable<&[u8], &[u8]>,
    expected_head_seq: u64,
    expected_head_hash: [u8; 32],
) -> Result<usize> {
    let codec = crate::store::AUDIT_LOG_TABLE.codec();
    let mut entries = Vec::new();
    for row in audit_table.iter()? {
        let (k, v) = row?;
        let key_bytes: [u8; 8] = k
            .value()
            .try_into()
            .map_err(|_| Error::Corruption("corrupt audit_log key length".into()))?;
        let key_seq = u64::from_be_bytes(key_bytes);
        let entry = codec.decode(v.value())?;
        if entry.seq != key_seq {
            return Err(Error::Corruption("audit_log key/seq mismatch".into()));
        }
        entries.push(entry);
    }

    if expected_head_seq == 0 {
        if !entries.is_empty() || expected_head_hash != [0u8; 32] {
            return Err(Error::Corruption(
                "non-empty audit_log when head_seq is 0".into(),
            ));
        }
        return Ok(0);
    }

    let expected_genesis = entries
        .first()
        .is_some_and(|e| e.seq == 1)
        .then_some([0u8; 32]);
    verify_audit_chain(&entries, expected_genesis)?;

    let last = entries
        .last()
        .ok_or_else(|| Error::Corruption("audit_log empty despite nonzero head_seq".into()))?;
    if last.seq != expected_head_seq || last.entry_hash != expected_head_hash {
        return Err(Error::Corruption(
            "audit_log tail does not match persisted head_seq/head_hash".into(),
        ));
    }
    Ok(entries.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_input_requires_detail_and_preserves_optional_confirmation_digest() {
        let input = AuditInput {
            timestamp_ms: 1_700_000_000_000,
            actor: "admin".into(),
            actor_role: PeerRole::CliAdmin,
            action: "policy.update".into(),
            target: "default".into(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: String::new(),
        };
        contracts::test_support::assert_required_keys(
            &input,
            &[
                "timestamp_ms",
                "actor",
                "actor_role",
                "action",
                "target",
                "outcome",
                "detail",
            ],
            &[],
        );
        let mut with_unknown = serde_json::to_value(&input).unwrap();
        with_unknown["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<AuditInput>(with_unknown).is_err());
    }
}
