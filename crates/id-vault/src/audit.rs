//! Fail-closed `BLAKE3` hash-chained immutable audit log in `_gamja.vault.kms_audit`.
//!
//! Every token mint, secret R/W, KMS crypto call, PKI/SSH signature, and email verification
//! commits a `BLAKE3`-chained audit record BEFORE returning. If the commit fails, the
//! operation fails closed without releasing secret/token material.

use crate::tables::VaultStore;
use contracts::{
    audit::{AuditHashBuilder, HashChain},
    table::AttributeValue,
};
use model::{
    Error, Result,
    hex::{decode_array_lower, encode as hex_encode},
    time::now_ms,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

const PK_AUDIT_LOG: &str = "AUDIT_LOG";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub tenant: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

#[derive(Clone, Debug)]
pub struct AuditInput<'a> {
    pub tenant: &'a str,
    pub actor: &'a str,
    pub action: &'a str,
    pub target: &'a str,
    pub outcome: &'a str,
}

/// Upper bound on conditional appends lost to concurrent writers within one [`AuditLog::record`].
/// After a race, use a newer local commit or reload the durable tail.
const MAX_APPEND_RACES: usize = 8;

/// Fail-closed `BLAKE3` hash-chained audit writer and verifier.
///
/// Each writer discovers the durable log tail on its first append. A conditional insert
/// fences competing writers at the next sequence. The cache is only a hint.
pub struct AuditLog {
    store: VaultStore,
    head: Mutex<Option<HashChain>>,
}

impl AuditLog {
    pub fn new(store: VaultStore) -> Self {
        Self {
            store,
            head: Mutex::new(None),
        }
    }

    /// Commit an `"ok"` `BLAKE3`-linked audit record into `_gamja.vault.kms_audit`.
    pub(crate) fn ok(
        &self,
        tenant: &str,
        actor: &str,
        action: &str,
        target: &str,
    ) -> Result<AuditEvent> {
        self.record(AuditInput {
            tenant,
            actor,
            action,
            target,
            outcome: "ok",
        })
    }

    /// Commit a `BLAKE3`-linked audit record into `_gamja.vault.kms_audit`.
    pub fn record(&self, input: AuditInput<'_>) -> Result<AuditEvent> {
        for _ in 0..MAX_APPEND_RACES {
            // Drop the guard before any table call, including a cold tail read.
            let cached = *self.head.lock();
            let chain = match cached {
                Some(chain) => chain,
                None => self.load_tail()?,
            };
            let (next_seq, prev_hash) = chain.checked_next()?;
            let ts_ms = now_ms();
            let entry_hash = compute_entry_hash(&prev_hash, next_seq, ts_ms, &input);
            let event = AuditEvent {
                seq: next_seq,
                timestamp_ms: ts_ms,
                tenant: input.tenant.to_owned(),
                actor: input.actor.to_owned(),
                action: input.action.to_owned(),
                target: input.target.to_owned(),
                outcome: input.outcome.to_owned(),
                prev_hash_hex: hex_encode(&prev_hash),
                entry_hash_hex: hex_encode(&entry_hash),
            };
            let sk = sequence_key(next_seq);
            let tbl = self.store.ids.vault_kms_audit;
            let appended = self
                .store
                .put_json_if_absent(tbl, PK_AUDIT_LOG, &sk, &event, |item| {
                    item.insert("seq".to_owned(), AttributeValue::N(next_seq.to_string()));
                });
            // Another writer may have committed a later entry while this put was
            // in flight. Neither a late success nor a stale failure may replace it.
            let mut head = self.head.lock();
            if head.is_none_or(|current| current.seq() <= chain.seq()) {
                *head = appended
                    .as_ref()
                    .ok()
                    .map(|_| HashChain::from_head(next_seq, entry_hash));
            }
            match appended {
                Ok(()) => return Ok(event),
                Err(Error::Conflict(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "audit chain append lost to concurrent writers".into(),
        ))
    }

    /// Read the durable chain head: the newest `AUDIT_LOG` entry (zero-padded `seq` sort key).
    fn load_tail(&self) -> Result<HashChain> {
        let items =
            self.store
                .query_pk(self.store.ids.vault_kms_audit, PK_AUDIT_LOG, None, false, 1)?;
        let Some(item) = items.first() else {
            return Ok(HashChain::new());
        };
        let tail: AuditEvent = crate::tables::decode_payload(item)?;
        let entry_hash = decode_array_lower::<32>(&tail.entry_hash_hex, "audit entry hash")
            .map_err(|_| Error::corruption("audit log tail entry_hash is not a 32-byte hash"))?;
        Ok(HashChain::from_head(tail.seq, entry_hash))
    }

    pub fn list(&self, after_seq: u64, limit: usize) -> Result<Vec<AuditEvent>> {
        let mut out = Vec::new();
        if limit == 0 || after_seq == u64::MAX {
            return Ok(out);
        }
        self.visit(Some(after_seq), Some(limit), |ev| {
            out.push(ev);
            Ok(())
        })?;
        Ok(out)
    }

    fn visit(
        &self,
        after: Option<u64>,
        limit: Option<usize>,
        mut visit: impl FnMut(AuditEvent) -> Result<()>,
    ) -> Result<()> {
        let after_key = after.map(sequence_key);
        self.store.visit_pk_after(
            self.store.ids.vault_kms_audit,
            PK_AUDIT_LOG,
            after_key.as_deref(),
            limit,
            |item| {
                let event: AuditEvent = crate::tables::decode_payload(item)?;
                let key = sequence_key(event.seq);
                if !matches!(item.get("sk"), Some(AttributeValue::S(sk)) if sk == &key) {
                    return Err(Error::corruption("audit log sort key mismatch"));
                }
                visit(event)
            },
        )
    }

    /// Re-compute and verify the contiguous BLAKE3 hash chain from sequence 1.
    pub fn verify_chain(&self) -> Result<u64> {
        let mut chain = HashChain::new();
        self.visit(None, None, |ev| {
            let (expected_seq, expected_prev) = chain.checked_next()?;
            if ev.seq != expected_seq {
                return Err(Error::corruption("audit log sequence gap detected"));
            }
            if ev.prev_hash_hex != hex_encode(&expected_prev) {
                return Err(Error::corruption("audit log prev_hash mismatch"));
            }
            let recomputed = compute_entry_hash(
                &expected_prev,
                ev.seq,
                ev.timestamp_ms,
                &AuditInput {
                    tenant: &ev.tenant,
                    actor: &ev.actor,
                    action: &ev.action,
                    target: &ev.target,
                    outcome: &ev.outcome,
                },
            );
            if ev.entry_hash_hex != hex_encode(&recomputed) {
                return Err(Error::corruption("audit log entry_hash mismatch"));
            }
            chain.commit(ev.seq, recomputed);
            Ok(())
        })?;
        Ok(chain.seq())
    }
}

fn sequence_key(seq: u64) -> String {
    format!("{seq:020}")
}

pub(crate) fn compute_entry_hash(
    prev_hash: &[u8; 32],
    seq: u64,
    timestamp_ms: u64,
    input: &AuditInput<'_>,
) -> [u8; 32] {
    let mut h = AuditHashBuilder::new(b"gamja-vault-audit-v1");
    h.push_bytes(prev_hash)
        .push_u64_be(seq)
        .push_u64_be(timestamp_ms);
    for field in [
        input.tenant,
        input.actor,
        input.action,
        input.target,
        input.outcome,
    ] {
        h.push_str_u32_be(field);
    }
    h.finalize()
}
