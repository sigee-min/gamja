//! Bounded local BLAKE3 hash-chained audit ring for direct-agent admin mode,
//! backed by [`model::ring::BoundedRing`].

use crate::shared::now_ms;
use contracts::{
    audit::{GENESIS_HASH, HashChain},
    controller::{AuditEntry, AuditListReply, PeerRole},
};
use model::ring::BoundedRing;

const MAX_DIRECT_AUDIT_RING: usize = 1024;

pub(in crate::admin) struct DirectAuditRing {
    chain: HashChain,
    entries: BoundedRing<AuditEntry>,
}

impl Default for DirectAuditRing {
    fn default() -> Self {
        Self::with_capacity(MAX_DIRECT_AUDIT_RING)
    }
}

impl DirectAuditRing {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            chain: HashChain::new(),
            entries: BoundedRing::new(capacity),
        }
    }

    pub(super) fn append(
        &mut self,
        actor: String,
        action: String,
        target: String,
        confirmation_digest: String,
        outcome: String,
        detail: String,
    ) -> AuditEntry {
        let next_seq = self.chain.seq().saturating_add(1);
        let mut entry = AuditEntry {
            seq: next_seq,
            timestamp_ms: now_ms(),
            actor,
            actor_role: PeerRole::Console,
            action,
            target,
            confirmation_digest: Some(confirmation_digest),
            outcome,
            detail,
            prev_hash: self.chain.head_hash(),
            entry_hash: GENESIS_HASH,
        };
        entry.entry_hash = entry.compute_hash();
        self.chain.commit(next_seq, entry.entry_hash);
        self.entries.push_back(entry.clone());
        entry
    }

    pub(in crate::admin) fn list(&self, after_seq: u64, limit: usize) -> AuditListReply {
        let mut matched: Vec<AuditEntry> = self
            .entries
            .iter()
            .filter(|e| e.seq > after_seq)
            .take(limit + 1)
            .cloned()
            .collect();
        let has_more = matched.len() > limit;
        if has_more {
            matched.truncate(limit);
        }
        AuditListReply {
            entries: matched,
            head_seq: self.chain.seq(),
            head_hash: self.chain.head_hash(),
            has_more,
        }
    }
}

