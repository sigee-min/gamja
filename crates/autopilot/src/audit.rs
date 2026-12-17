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
