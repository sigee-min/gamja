//! Tamper-evident append-only BLAKE3 hash chain for Autopilot decisions & executions.

use crate::{config::LlmProvider, policy::ActionTier};
use contracts::audit::{AuditHashBuilder, GENESIS_HASH, GENESIS_HASH_HEX, is_valid_blake3_hex};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::VecDeque;
use std::fmt;

thread_local! {
    static ENTRY_HASH_COUNT: Cell<u64> = const { Cell::new(0) };
    static TAIL_CLONE_COUNT: Cell<u64> = const { Cell::new(0) };
}

/// Deterministic per-thread counters of `(entry_hash_computations, recent_tail_clones)`.
#[doc(hidden)]
pub fn audit_work_counters() -> (u64, u64) {
    (
        ENTRY_HASH_COUNT.with(Cell::get),
        TAIL_CLONE_COUNT.with(Cell::get),
    )
}

/// Canonical zero genesis `prev_hash` (64 hex zeros).
pub const GENESIS_PREV_HASH: &str = GENESIS_HASH_HEX;

/// Default maximum number of [`AuditEntry`] records retained in memory by [`AuditLog`].
pub const DEFAULT_MAX_AUDIT_ENTRIES: usize = 4_096;

const HASH_DOMAIN: &[u8] = b"gamja.autopilot.audit.v1";

/// One immutable record in the Autopilot BLAKE3 audit chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub actor: String,
    pub tier: ActionTier,
    pub action: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Errors detected while verifying an [`AuditLog`] hash chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditIntegrityError {
    SequenceMismatch {
        expected: u64,
        actual: u64,
    },
    PrevHashMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },
    EntryHashMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },
    InvalidHexHash {
        seq: u64,
        field: &'static str,
    },
    InvalidCheckpoint {
        reason: &'static str,
    },
    HeadHashMismatch {
        expected: String,
        actual: String,
    },
}

impl fmt::Display for AuditIntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SequenceMismatch { expected, actual } => {
                write!(
                    f,
                    "audit sequence mismatch: expected {expected}, got {actual}"
                )
            }
            Self::PrevHashMismatch {
                seq,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "audit prev_hash mismatch at seq {seq}: expected {expected}, got {actual}"
                )
            }
            Self::EntryHashMismatch {
                seq,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "audit entry_hash mismatch at seq {seq}: expected {expected}, got {actual}"
                )
            }
            Self::InvalidHexHash { seq, field } => {
                write!(f, "invalid hex hash in audit entry seq {seq} field {field}")
            }
            Self::InvalidCheckpoint { reason } => write!(f, "invalid audit checkpoint: {reason}"),
            Self::HeadHashMismatch { expected, actual } => {
                write!(
                    f,
                    "audit head_hash mismatch: expected {expected}, got {actual}"
                )
            }
        }
    }
}

impl std::error::Error for AuditIntegrityError {}

/// Cryptographic anchor for evicted prefix entries in an [`AuditLog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    pub evicted_count: u64,
    pub anchor_seq: u64,
    pub anchor_hash: [u8; 32],
}

impl Default for AuditCheckpoint {
    fn default() -> Self {
        Self {
            evicted_count: 0,
            anchor_seq: 0,
            anchor_hash: GENESIS_HASH,
        }
    }
}

impl AuditCheckpoint {
    /// Hex-encoded 32-byte anchor digest (`GENESIS_PREV_HASH` when no entries were evicted).
    pub fn anchor_hash_hex(&self) -> String {
        model::hex::encode(&self.anchor_hash)
    }

    fn validate(&self) -> Result<(), AuditIntegrityError> {
        if self.evicted_count == 0 {
            if self.anchor_seq != 0 || self.anchor_hash != GENESIS_HASH {
                return Err(AuditIntegrityError::InvalidCheckpoint {
                    reason: "non-genesis anchor with zero evicted_count",
                });
            }
        } else {
            if self.anchor_seq != self.evicted_count {
                return Err(AuditIntegrityError::InvalidCheckpoint {
                    reason: "anchor_seq must equal evicted_count",
                });
            }
            if self.anchor_hash == GENESIS_HASH {
                return Err(AuditIntegrityError::InvalidCheckpoint {
                    reason: "genesis anchor_hash with non-zero evicted_count",
                });
            }
        }
        Ok(())
    }
}

/// O(1) cryptographic status summary of an [`AuditLog`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainSummary {
    pub total_entries: u64,
    pub retained_entries: usize,
    pub evicted_count: u64,
    pub checkpoint_seq: u64,
    pub checkpoint_hash: String,
    pub head_seq: Option<u64>,
    pub head_hash: String,
    pub verified: bool,
}

/// In-memory rollback guard for transactional single-entry audit appends.
#[derive(Clone, Debug)]
pub(crate) struct AuditRollbackToken {
    prev_len: usize,
    prev_checkpoint: AuditCheckpoint,
    prev_next_seq: u64,
    prev_head_hash: Option<String>,
    prev_chain_valid: bool,
    prev_last_verified_seq: u64,
    front_entry: Option<AuditEntry>,
}

#[derive(Deserialize)]
struct AuditLogWire {
    entries: VecDeque<AuditEntry>,
    checkpoint: AuditCheckpoint,
    next_seq: u64,
    head_hash: Option<String>,
    max_entries: usize,
}

/// Append-only BLAKE3 hash-chained audit log with a mandatory bounded sliding window
/// and verifiable cryptographic [`AuditCheckpoint`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "AuditLogWire")]
pub struct AuditLog {
    entries: VecDeque<AuditEntry>,
    checkpoint: AuditCheckpoint,
    next_seq: u64,
    head_hash: Option<String>,
    max_entries: usize,
    #[serde(skip)]
    chain_valid: bool,
    #[serde(skip)]
    last_verified_seq: u64,
}

impl From<AuditLogWire> for AuditLog {
    fn from(wire: AuditLogWire) -> Self {
        Self::restore(wire).0
    }
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_AUDIT_ENTRIES)
    }
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an empty [`AuditLog`] with a mandatory bounded window (`max_entries >= 1`).
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            checkpoint: AuditCheckpoint::default(),
            next_seq: 1,
            head_hash: None,
            max_entries: max_entries.max(1),
            chain_valid: true,
            last_verified_seq: 0,
        }
    }

    pub fn from_entries(entries: Vec<AuditEntry>) -> Self {
        Self::from_persisted(
            entries,
            AuditCheckpoint::default(),
            DEFAULT_MAX_AUDIT_ENTRIES,
        )
    }

    /// Restore an [`AuditLog`] from persisted retained entries and [`AuditCheckpoint`].
    pub fn from_persisted(
        entries: Vec<AuditEntry>,
        checkpoint: AuditCheckpoint,
        max_entries: usize,
    ) -> Self {
        Self::from_persisted_with_status(entries, checkpoint, max_entries).0
    }

    pub(crate) fn from_persisted_with_status(
        entries: Vec<AuditEntry>,
        checkpoint: AuditCheckpoint,
        max_entries: usize,
    ) -> (Self, Result<(), AuditIntegrityError>) {
        Self::restore(AuditLogWire {
            next_seq: entries.last().map_or(1, |e| e.seq.saturating_add(1)),
            head_hash: entries.last().map(|e| e.entry_hash.clone()),
            entries: entries.into(),
            checkpoint,
            max_entries,
        })
    }

    // Infallible constructors retain the full invalid log for inspection.
    // Engine recovery also needs the first error, before any prefix is evicted.
    fn restore(wire: AuditLogWire) -> (Self, Result<(), AuditIntegrityError>) {
        let mut log = Self {
            entries: wire.entries,
            checkpoint: wire.checkpoint,
            next_seq: wire.next_seq,
            head_hash: wire.head_hash,
            max_entries: wire.max_entries.max(1),
            chain_valid: false,
            last_verified_seq: 0,
        };
        let status = log.verify_chain();
        if status.is_ok() {
            log.chain_valid = true;
            log.last_verified_seq = log.head_seq().unwrap_or(0);
            log.evict_to(log.max_entries);
        }
        (log, status)
    }

    pub fn entries(&self) -> &VecDeque<AuditEntry> {
        &self.entries
    }

    pub fn last(&self) -> Option<&AuditEntry> {
        self.entries.back()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Update the bounded sliding window capacity (`>= 1`), evicting oldest entries if needed.
    pub fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries.max(1);
        self.evict_to(self.max_entries);
    }

    fn evict_to(&mut self, target_len: usize) {
        while self.entries.len() > target_len {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            if !self.advance_checkpoint(&evicted) {
                self.chain_valid = false;
            }
        }
    }

    pub fn checkpoint(&self) -> AuditCheckpoint {
        self.checkpoint
    }

    pub fn head_seq(&self) -> Option<u64> {
        self.entries.back().map(|e| e.seq)
    }

    pub fn head_hash(&self) -> &str {
        self.head_hash.as_deref().unwrap_or(GENESIS_PREV_HASH)
    }

    /// O(1) incrementally maintained hash-chain validity status.
    pub fn is_chain_valid(&self) -> bool {
        self.chain_valid
    }

    /// Sequence number of the last incrementally verified entry (`0` if empty or invalid).
    pub fn last_verified_seq(&self) -> u64 {
        self.last_verified_seq
    }

    /// Return up to `limit` most recent audit entries in chronological order in `O(min(len, limit))`.
    pub fn recent_tail(&self, limit: usize) -> Vec<AuditEntry> {
        let skip = self.entries.len().saturating_sub(limit);
        let tail: Vec<AuditEntry> = self.entries.iter().skip(skip).cloned().collect();
        TAIL_CLONE_COUNT.with(|c| c.set(c.get().saturating_add(tail.len() as u64)));
        tail
    }

    /// O(1) status summary without scanning or re-hashing retained entries.
    pub fn summary(&self) -> AuditChainSummary {
        AuditChainSummary {
            total_entries: self
                .checkpoint
                .evicted_count
                .saturating_add(self.entries.len() as u64),
            retained_entries: self.entries.len(),
            evicted_count: self.checkpoint.evicted_count,
            checkpoint_seq: self.checkpoint.anchor_seq,
            checkpoint_hash: self.checkpoint.anchor_hash_hex(),
            head_seq: self.head_seq(),
            head_hash: self.head_hash().to_owned(),
            verified: self.chain_valid,
        }
    }

    pub(crate) fn rollback_checkpoint(&self) -> AuditRollbackToken {
        AuditRollbackToken {
            prev_len: self.entries.len(),
            prev_checkpoint: self.checkpoint,
            prev_next_seq: self.next_seq,
            prev_head_hash: self.head_hash.clone(),
            prev_chain_valid: self.chain_valid,
            prev_last_verified_seq: self.last_verified_seq,
            front_entry: self.entries.front().cloned(),
        }
    }

    pub(crate) fn rollback(&mut self, token: AuditRollbackToken) {
        let evicted_delta = self
            .checkpoint
            .evicted_count
            .saturating_sub(token.prev_checkpoint.evicted_count);
        debug_assert!(evicted_delta <= 1);
        if evicted_delta == 1 {
            self.entries.pop_back();
            if let Some(evicted) = token.front_entry {
                self.entries.push_front(evicted);
            }
        } else {
            self.entries.truncate(token.prev_len);
        }
        self.checkpoint = token.prev_checkpoint;
        self.next_seq = token.prev_next_seq;
        self.head_hash = token.prev_head_hash;
        self.chain_valid = token.prev_chain_valid;
        self.last_verified_seq = token.prev_last_verified_seq;
    }

    fn advance_checkpoint(&mut self, evicted: &AuditEntry) -> bool {
        let Ok(anchor_hash) =
            model::hex::decode_array_exact::<32>(&evicted.entry_hash, "invalid blake3 hash")
        else {
            return false;
        };
        let expected_seq = self.checkpoint.anchor_seq.saturating_add(1);
        if evicted.seq != expected_seq {
            return false;
        }
        self.checkpoint = AuditCheckpoint {
            evicted_count: self.checkpoint.evicted_count.saturating_add(1),
            anchor_seq: evicted.seq,
            anchor_hash,
        };
        true
    }

    /// Append a new entry with `actor` (`decision-ai:<provider>:<model>`, `autopilot:{model}` or `human:{user}`), chaining `prev_hash`.
    pub fn append(
        &mut self,
        timestamp_ms: u64,
        actor: impl Into<String>,
        tier: ActionTier,
        action: impl Into<String>,
        status: impl Into<String>,
    ) -> &AuditEntry {
        self.append_internal(timestamp_ms, actor, tier, action, status, None)
    }

    /// Append a new entry with structured tamper-evident `detail` metadata (e.g., `evidence_hash`,
    /// `confidence_pct`, and Decision AI `reasoning`), chaining `prev_hash`.
    pub fn append_with_detail(
        &mut self,
        timestamp_ms: u64,
        actor: impl Into<String>,
        tier: ActionTier,
        action: impl Into<String>,
        status: impl Into<String>,
        detail: impl Into<String>,
    ) -> &AuditEntry {
        self.append_internal(
            timestamp_ms,
            actor,
            tier,
            action,
            status,
            Some(detail.into()),
        )
    }

    fn append_internal(
        &mut self,
        timestamp_ms: u64,
        actor: impl Into<String>,
        tier: ActionTier,
        action: impl Into<String>,
        status: impl Into<String>,
        detail: Option<String>,
    ) -> &AuditEntry {
        let seq = self.next_seq;
        let mut entry = AuditEntry {
            seq,
            timestamp_ms,
            actor: actor.into(),
            tier,
            action: action.into(),
            status: status.into(),
            detail,
            prev_hash: self.head_hash().to_owned(),
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_entry_hash(&entry);

        self.evict_to(self.max_entries.max(1).saturating_sub(1));

        let link_valid = self.chain_valid
            && seq == self.last_verified_seq.saturating_add(1)
            && is_valid_blake3_hex(&entry.prev_hash)
            && is_valid_blake3_hex(&entry.entry_hash);
        if link_valid {
            self.last_verified_seq = seq;
        } else {
            self.chain_valid = false;
        }

        self.next_seq = seq.saturating_add(1);
        self.head_hash = Some(entry.entry_hash.clone());
        let idx = self.entries.len();
        self.entries.push_back(entry);
        &self.entries[idx]
    }

    /// Format canonical AI actor string `autopilot:<model>`.
    pub fn autopilot_actor(model: &str) -> String {
        format!("autopilot:{model}")
    }

    /// Format canonical Decision AI actor string `decision-ai:openrouter:<model>` (or provider tag).
    pub fn decision_ai_actor(provider: LlmProvider, model: &str) -> String {
        let provider_tag = match provider {
            LlmProvider::OpenRouter => "openrouter",
            LlmProvider::OpenAiCompat => "openai_compat",
        };
        format!("decision-ai:{provider_tag}:{model}")
    }

    /// Format canonical human actor string `human:<user>`.
    pub fn human_actor(user: &str) -> String {
        format!("human:{user}")
    }

    /// Verify checkpoint invariants, sequence numbers, `prev_hash` linkage,
    /// BLAKE3 `entry_hash` digests, and `head_hash` consistency across the retained window.
    pub fn verify_chain(&self) -> Result<(), AuditIntegrityError> {
        self.checkpoint.validate()?;
        if self.checkpoint.evicted_count > 0 && self.entries.is_empty() {
            return Err(AuditIntegrityError::InvalidCheckpoint {
                reason: "non-zero evicted_count with empty retained window",
            });
        }
        let mut expected_prev = self.checkpoint.anchor_hash_hex();
        for (idx, entry) in self.entries.iter().enumerate() {
            let expected_seq = self
                .checkpoint
                .anchor_seq
                .saturating_add(idx as u64)
                .saturating_add(1);
            if entry.seq != expected_seq {
                return Err(AuditIntegrityError::SequenceMismatch {
                    expected: expected_seq,
                    actual: entry.seq,
                });
            }
            if !is_valid_blake3_hex(&entry.prev_hash) {
                return Err(AuditIntegrityError::InvalidHexHash {
                    seq: entry.seq,
                    field: "prev_hash",
                });
            }
            if !is_valid_blake3_hex(&entry.entry_hash) {
                return Err(AuditIntegrityError::InvalidHexHash {
                    seq: entry.seq,
                    field: "entry_hash",
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(AuditIntegrityError::PrevHashMismatch {
                    seq: entry.seq,
                    expected: expected_prev,
                    actual: entry.prev_hash.clone(),
                });
            }
            let expected_hash = compute_entry_hash(entry);
            if entry.entry_hash != expected_hash {
                return Err(AuditIntegrityError::EntryHashMismatch {
                    seq: entry.seq,
                    expected: expected_hash,
                    actual: entry.entry_hash.clone(),
                });
            }
            expected_prev = entry.entry_hash.clone();
        }
        let expected_head = (!self.entries.is_empty()).then_some(expected_prev.as_str());
        if self.head_hash.as_deref() != expected_head {
            return Err(AuditIntegrityError::HeadHashMismatch {
                expected: expected_head.unwrap_or("<none>").to_owned(),
                actual: self.head_hash.as_deref().unwrap_or("<none>").to_owned(),
            });
        }
        let expected_next_seq = self.entries.back().map_or(1, |e| e.seq.saturating_add(1));
        if self.next_seq != expected_next_seq {
            return Err(AuditIntegrityError::SequenceMismatch {
                expected: expected_next_seq,
                actual: self.next_seq,
            });
        }
        Ok(())
    }
}

fn compute_entry_hash(entry: &AuditEntry) -> String {
    ENTRY_HASH_COUNT.with(|c| c.set(c.get().saturating_add(1)));
    let mut h = AuditHashBuilder::new(HASH_DOMAIN);
    h.push_u64_le(entry.seq)
        .push_u64_le(entry.timestamp_ms)
        .push_bytes_u64_le(entry.actor.as_bytes())
        .push_bytes_u64_le(entry.tier.as_str().as_bytes())
        .push_bytes_u64_le(entry.action.as_bytes())
        .push_bytes_u64_le(entry.status.as_bytes())
        .push_opt_str_u64_le(entry.detail.as_deref())
        .push_bytes_u64_le(entry.prev_hash.as_bytes());
    h.finalize_hex()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_log_enforces_bounded_window_and_clamps_zero() {
        let log = AuditLog::default();
        assert_eq!(log.max_entries(), DEFAULT_MAX_AUDIT_ENTRIES);
        assert!(log.is_chain_valid());
        assert_eq!(log.last_verified_seq(), 0);
        assert_eq!(log.checkpoint(), AuditCheckpoint::default());

        let mut clamped = AuditLog::with_max_entries(0);
        assert_eq!(clamped.max_entries(), 1);
        for i in 1..=5u64 {
            clamped.append(
                1_700_000_000_000 + i,
                AuditLog::autopilot_actor("native"),
                ActionTier::Tier0ReadOnly,
                format!("op-{i}"),
                "ok",
            );
            assert_eq!(clamped.len(), 1);
            assert!(clamped.is_chain_valid());
            assert!(clamped.verify_chain().is_ok());
        }
        assert_eq!(clamped.checkpoint().evicted_count, 4);
        assert_eq!(clamped.checkpoint().anchor_seq, 4);
        assert_eq!(clamped.head_seq(), Some(5));
    }

    #[test]
    fn audit_chain_detail_tampering_eviction_and_checkpoint_roundtrip() {
        let mut log = AuditLog::new();
        let actor =
            AuditLog::decision_ai_actor(LlmProvider::OpenRouter, "anthropic/claude-sonnet-4");
        assert_eq!(actor, "decision-ai:openrouter:anthropic/claude-sonnet-4");
        log.append(
            1_700_000_000_000,
            AuditLog::autopilot_actor("google/gemini-2.5-flash"),
            ActionTier::Tier0ReadOnly,
            "get_cluster_health",
            "executed",
        );
        log.append_with_detail(
            1_700_000_001_000,
            actor,
            ActionTier::Tier2HumanApprovalRequired,
            "ForceFailover",
            "auto_approved_by_decision_ai",
            "evidence_hash=abc",
        );
        assert!(log.is_chain_valid());
        assert!(log.verify_chain().is_ok());

        for mutate in [
            (|e: &mut Vec<AuditEntry>| e[0].action = "delete_all".into())
                as fn(&mut Vec<AuditEntry>),
            |e| e[1].detail = Some("tampered".into()),
        ] {
            let mut t: Vec<_> = log.entries().iter().cloned().collect();
            mutate(&mut t);
            let tampered_log = AuditLog::from_entries(t);
            assert!(!tampered_log.is_chain_valid());
            assert!(matches!(
                tampered_log.verify_chain(),
                Err(AuditIntegrityError::EntryHashMismatch { .. })
            ));
        }

        let mut rolled = AuditLog::with_max_entries(16);
        for i in 1..=100u64 {
            let e = rolled.append(
                1_700_000_000_000 + i,
                AuditLog::autopilot_actor("native"),
                ActionTier::Tier0ReadOnly,
                format!("a-{i}"),
                "ok",
            );
            assert_eq!(e.seq, i);
            assert!(rolled.len() <= 16);
            assert!(rolled.is_chain_valid());
            assert_eq!(rolled.last_verified_seq(), i);
        }
        assert!(rolled.verify_chain().is_ok());
        assert_eq!(rolled.len(), 16);
        assert_eq!(rolled.checkpoint().evicted_count, 84);
        assert_eq!(rolled.checkpoint().anchor_seq, 84);
        assert_eq!(rolled.head_seq(), Some(100));
        assert_eq!(rolled.head_hash(), rolled.last().unwrap().entry_hash);
        let entries_vec: Vec<_> = rolled.entries().iter().cloned().collect();
        for w in entries_vec.windows(2) {
            assert!(w[1].seq == w[0].seq + 1 && w[1].prev_hash == w[0].entry_hash);
        }

        let mut rt: AuditLog =
            serde_json::from_str(&serde_json::to_string(&rolled).unwrap()).unwrap();
        assert_eq!(rt.max_entries(), 16);
        assert!(rt.is_chain_valid());
        assert!(rt.verify_chain().is_ok());
        assert_eq!(
            rt.append(
                1_700_000_000_101,
                AuditLog::human_actor("ops"),
                ActionTier::Tier2HumanApprovalRequired,
                "ForceFailover",
                "approved"
            )
            .seq,
            101
        );
        assert_eq!(rt.checkpoint().evicted_count, 85);
        assert!(rt.is_chain_valid());
        assert!(rt.verify_chain().is_ok());

        // Tamper retained entry 0 after eviction.
        let seq0 = rolled.entries[0].seq;
        let mut t1 = rolled.clone();
        t1.entries[0].action = "tampered".into();
        assert!(
            matches!(t1.verify_chain(), Err(AuditIntegrityError::EntryHashMismatch { seq, .. }) if seq == seq0)
        );

        // Tamper checkpoint anchor_hash to a wrong non-genesis digest.
        let mut t2 = rolled.clone();
        t2.checkpoint.anchor_hash[0] ^= 0xff;
        assert!(
            matches!(t2.verify_chain(), Err(AuditIntegrityError::PrevHashMismatch { seq, .. }) if seq == seq0)
        );

        // Tamper checkpoint anchor_hash back to zero genesis while evicted_count > 0.
        let mut t3 = rolled.clone();
        t3.checkpoint.anchor_hash = GENESIS_HASH;
        assert!(matches!(
            t3.verify_chain(),
            Err(AuditIntegrityError::InvalidCheckpoint { .. })
        ));

        // Tamper checkpoint anchor_seq mismatching evicted_count.
        let mut t4 = rolled;
        t4.checkpoint.anchor_seq += 1;
        assert!(matches!(
            t4.verify_chain(),
            Err(AuditIntegrityError::InvalidCheckpoint { .. })
        ));
    }

    #[test]
    fn rollback_restores_evicted_entry_and_checkpoint() {
        let mut log = AuditLog::with_max_entries(3);
        for i in 1..=3u64 {
            log.append(
                1_700_000_000_000 + i,
                "native",
                ActionTier::Tier0ReadOnly,
                format!("op-{i}"),
                "ok",
            );
        }
        assert_eq!(log.checkpoint().evicted_count, 0);
        let before = log.clone();
        let token = log.rollback_checkpoint();
        log.append(
            1_700_000_000_004,
            "native",
            ActionTier::Tier2HumanApprovalRequired,
            "ForceFailover",
            "approval_in_flight",
        );
        assert_eq!(log.checkpoint().evicted_count, 1);
        assert_eq!(log.head_seq(), Some(4));

        log.rollback(token);
        assert_eq!(log, before);
        assert!(log.is_chain_valid());
        assert!(log.verify_chain().is_ok());
    }

    #[test]
    fn corrupted_log_stays_invalid_across_subsequent_appends() {
        let mut log = AuditLog::with_max_entries(4);
        log.append(1, "native", ActionTier::Tier0ReadOnly, "op-1", "ok");
        let mut entries: Vec<_> = log.entries().iter().cloned().collect();
        entries[0].status = "tampered".into();
        let mut corrupted = AuditLog::from_persisted(entries, AuditCheckpoint::default(), 4);
        assert!(!corrupted.is_chain_valid());
        corrupted.append(2, "native", ActionTier::Tier0ReadOnly, "op-2", "ok");
        assert!(!corrupted.is_chain_valid());
        assert!(corrupted.verify_chain().is_err());
    }

    #[test]
    fn oversized_restore_verifies_before_evicting_and_enforces_limit() {
        let mut src = AuditLog::with_max_entries(32);
        for i in 1..=20u64 {
            src.append(
                1_700_000_000_000 + i,
                "native",
                ActionTier::Tier0ReadOnly,
                format!("op-{i}"),
                "ok",
            );
        }
        let entries: Vec<AuditEntry> = src.entries().iter().cloned().collect();

        // 1. Valid oversized restore via from_persisted trims to max_entries after verifying.
        let restored = AuditLog::from_persisted(entries.clone(), AuditCheckpoint::default(), 8);
        assert_eq!(restored.len(), 8);
        assert_eq!(restored.checkpoint().evicted_count, 12);
        assert_eq!(restored.checkpoint().anchor_seq, 12);
        assert_eq!(restored.head_seq(), Some(20));
        assert!(restored.is_chain_valid());
        assert!(restored.verify_chain().is_ok());

        // 2. Valid oversized restore via serde wire format also trims to max_entries.
        let mut wire = serde_json::to_value(&src).unwrap();
        wire["max_entries"] = serde_json::json!(8);
        let from_wire: AuditLog = serde_json::from_value(wire).unwrap();
        assert_eq!(from_wire.len(), 8);
        assert_eq!(from_wire.checkpoint().evicted_count, 12);
        assert!(from_wire.is_chain_valid());
        assert!(from_wire.verify_chain().is_ok());

        // 3. Corruption inside the prefix that would be evicted MUST be caught before eviction.
        let mut tampered = entries;
        tampered[2].status = "tampered".into();
        let bad_persisted =
            AuditLog::from_persisted(tampered.clone(), AuditCheckpoint::default(), 8);
        assert!(!bad_persisted.is_chain_valid());
        assert!(matches!(
            bad_persisted.verify_chain(),
            Err(AuditIntegrityError::EntryHashMismatch { seq: 3, .. })
        ));

        let mut bad_wire = serde_json::to_value(&src).unwrap();
        bad_wire["max_entries"] = serde_json::json!(8);
        bad_wire["entries"][2]["status"] = serde_json::json!("tampered");
        let bad_from_wire: AuditLog = serde_json::from_value(bad_wire).unwrap();
        assert!(!bad_from_wire.is_chain_valid());
        assert!(matches!(
            bad_from_wire.verify_chain(),
            Err(AuditIntegrityError::EntryHashMismatch { seq: 3, .. })
        ));
    }

    #[test]
    fn rejects_empty_window_with_non_genesis_or_checkpoint_only_history() {
        let non_genesis_seq = AuditCheckpoint {
            evicted_count: 0,
            anchor_seq: 1,
            anchor_hash: GENESIS_HASH,
        };
        let log_bad_seq = AuditLog::from_persisted(Vec::new(), non_genesis_seq, 8);
        assert!(!log_bad_seq.is_chain_valid());
        assert!(matches!(
            log_bad_seq.verify_chain(),
            Err(AuditIntegrityError::InvalidCheckpoint { .. })
        ));

        let non_genesis_hash = AuditCheckpoint {
            evicted_count: 0,
            anchor_seq: 0,
            anchor_hash: [0xAB; 32],
        };
        let log_bad_hash = AuditLog::from_persisted(Vec::new(), non_genesis_hash, 8);
        assert!(!log_bad_hash.is_chain_valid());
        assert!(matches!(
            log_bad_hash.verify_chain(),
            Err(AuditIntegrityError::InvalidCheckpoint { .. })
        ));

        let checkpoint_only = AuditCheckpoint {
            evicted_count: 5,
            anchor_seq: 5,
            anchor_hash: [0xCD; 32],
        };
        let log_ckpt_only = AuditLog::from_persisted(Vec::new(), checkpoint_only, 8);
        assert!(!log_ckpt_only.is_chain_valid());
        assert!(matches!(
            log_ckpt_only.verify_chain(),
            Err(AuditIntegrityError::InvalidCheckpoint { .. })
        ));
    }

    #[test]
    fn serialized_missing_or_null_head_hash_and_bad_next_seq_fail_verification() {
        let mut log = AuditLog::with_max_entries(8);
        log.append(1, "native", ActionTier::Tier0ReadOnly, "op-1", "ok");
        log.append(2, "native", ActionTier::Tier0ReadOnly, "op-2", "ok");

        // 1. Nonempty serialized log with null head_hash must fail and remain invalid on append.
        let mut null_head = serde_json::to_value(&log).unwrap();
        null_head["head_hash"] = serde_json::Value::Null;
        let mut restored: AuditLog = serde_json::from_value(null_head).unwrap();
        assert!(!restored.is_chain_valid());
        assert!(matches!(
            restored.verify_chain(),
            Err(AuditIntegrityError::HeadHashMismatch { .. })
        ));
        restored.append(3, "native", ActionTier::Tier0ReadOnly, "op-3", "ok");
        assert!(!restored.is_chain_valid());

        // 2. Nonempty serialized log with missing head_hash field must fail.
        let mut missing_head = serde_json::to_value(&log).unwrap();
        missing_head.as_object_mut().unwrap().remove("head_hash");
        let restored: AuditLog = serde_json::from_value(missing_head).unwrap();
        assert!(!restored.is_chain_valid());
        assert!(matches!(
            restored.verify_chain(),
            Err(AuditIntegrityError::HeadHashMismatch { .. })
        ));

        // 3. Nonempty serialized log with inconsistent next_seq must fail.
        let mut bad_next = serde_json::to_value(&log).unwrap();
        bad_next["next_seq"] = serde_json::json!(99);
        let restored: AuditLog = serde_json::from_value(bad_next).unwrap();
        assert!(!restored.is_chain_valid());
        assert!(matches!(
            restored.verify_chain(),
            Err(AuditIntegrityError::SequenceMismatch {
                expected: 3,
                actual: 99
            })
        ));

        // 4. Empty serialized log with non-null head_hash or wrong next_seq must fail.
        let empty = AuditLog::with_max_entries(8);
        let mut empty_bad_head = serde_json::to_value(&empty).unwrap();
        empty_bad_head["head_hash"] = serde_json::json!(GENESIS_PREV_HASH);
        let restored: AuditLog = serde_json::from_value(empty_bad_head).unwrap();
        assert!(!restored.is_chain_valid());
        assert!(matches!(
            restored.verify_chain(),
            Err(AuditIntegrityError::HeadHashMismatch { .. })
        ));

        let mut empty_bad_seq = serde_json::to_value(&empty).unwrap();
        empty_bad_seq["next_seq"] = serde_json::json!(2);
        let restored: AuditLog = serde_json::from_value(empty_bad_seq).unwrap();
        assert!(!restored.is_chain_valid());
        assert!(matches!(
            restored.verify_chain(),
            Err(AuditIntegrityError::SequenceMismatch {
                expected: 1,
                actual: 2
            })
        ));
    }

    #[test]
    fn ten_thousand_appends_stay_bounded_and_verifiable() {
        let mut log = AuditLog::default();
        let total = 12_000u64;
        let (hashes_before, clones_before) = audit_work_counters();
        for i in 1..=total {
            log.append(
                1_700_000_000_000 + i,
                "autopilot:native",
                ActionTier::Tier0ReadOnly,
                "heartbeat",
                "ok",
            );
            assert!(log.len() <= DEFAULT_MAX_AUDIT_ENTRIES);
            assert!(log.is_chain_valid());
            let _ = log.summary();
        }
        let (hashes_after, clones_after) = audit_work_counters();
        assert_eq!(hashes_after - hashes_before, total);
        assert_eq!(clones_after - clones_before, 0);
        let summary = log.summary();
        assert_eq!(summary.total_entries, total);
        assert_eq!(summary.retained_entries, DEFAULT_MAX_AUDIT_ENTRIES);
        assert_eq!(
            summary.evicted_count,
            total - DEFAULT_MAX_AUDIT_ENTRIES as u64
        );
        assert_eq!(summary.checkpoint_seq, summary.evicted_count);
        assert_eq!(summary.head_seq, Some(total));
        assert!(summary.verified);
        assert!(log.verify_chain().is_ok());
    }

    #[test]
    fn audit_log_wire_round_trips_and_rejects_missing_or_null_checkpoint_and_max_entries() {
        let empty = AuditLog::with_max_entries(5);
        let empty_json = serde_json::to_value(&empty).unwrap();
        let restored_empty: AuditLog = serde_json::from_value(empty_json.clone()).unwrap();
        assert_eq!(restored_empty, empty);
        assert_eq!(restored_empty.max_entries(), 5);
        assert!(restored_empty.is_chain_valid());

        let mut rolled = AuditLog::with_max_entries(3);
        for i in 1..=6u64 {
            rolled.append(
                1_700_000_000_000 + i,
                "autopilot:native",
                ActionTier::Tier0ReadOnly,
                format!("op-{i}"),
                "ok",
            );
        }
        let rolled_json = serde_json::to_value(&rolled).unwrap();
        let mut restored: AuditLog = serde_json::from_value(rolled_json.clone()).unwrap();
        assert_eq!(restored, rolled);
        assert_eq!(restored.max_entries(), 3);
        assert_eq!(restored.checkpoint().evicted_count, 3);
        assert!(restored.is_chain_valid());
        assert!(restored.verify_chain().is_ok());

        // Preserved retention and hash chain remain enforced after restart.
        let next = restored.append(
            1_700_000_000_007,
            "autopilot:native",
            ActionTier::Tier0ReadOnly,
            "op-7",
            "ok",
        );
        assert_eq!(next.seq, 7);
        assert_eq!(restored.len(), 3);
        assert_eq!(restored.checkpoint().evicted_count, 4);
        assert!(restored.is_chain_valid());
        assert!(restored.verify_chain().is_ok());

        for base in [&empty_json, &rolled_json] {
            for required in ["checkpoint", "max_entries"] {
                let mut omitted = base.clone();
                assert!(omitted.as_object_mut().unwrap().remove(required).is_some());
                assert!(
                    serde_json::from_value::<AuditLog>(omitted).is_err(),
                    "omitted {required} must fail decode"
                );

                let mut null_field = base.clone();
                null_field[required] = serde_json::Value::Null;
                assert!(
                    serde_json::from_value::<AuditLog>(null_field).is_err(),
                    "null {required} must fail decode"
                );
            }
        }
    }
}
