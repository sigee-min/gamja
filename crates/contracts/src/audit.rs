//! Canonical BLAKE3 hash-chained tamper-evident audit log primitives shared across
//! `controller`, `console`, `id-vault`, and `autopilot`.

use model::{ChunkId, Error, Result};

/// Canonical 32-byte zero genesis hash for the start of any audit chain.
pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Canonical 64-character lowercase hex encoding of [`GENESIS_HASH`].
pub const GENESIS_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Returns `true` when `s` is a valid 64-character ASCII hex-encoded BLAKE3 digest.
#[inline]
pub fn is_valid_blake3_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Deterministic, domain-separated BLAKE3 digest builder for audit chain links.
pub struct AuditHashBuilder {
    buf: Vec<u8>,
}

impl AuditHashBuilder {
    /// Start a new domain-separated BLAKE3 hash computation.
    pub fn new(domain: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(domain.len() + 256);
        buf.extend_from_slice(domain);
        Self { buf }
    }

    /// Append raw bytes directly without a length prefix.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    /// Append a single tag byte.
    pub fn push_u8(&mut self, value: u8) -> &mut Self {
        self.buf.push(value);
        self
    }

    /// Append a big-endian `u64`.
    pub fn push_u64_be(&mut self, value: u64) -> &mut Self {
        self.buf.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Append a little-endian `u64`.
    pub fn push_u64_le(&mut self, value: u64) -> &mut Self {
        self.buf.extend_from_slice(&value.to_le_bytes());
        self
    }

    /// Append a UTF-8 string prefixed by its big-endian `u32` byte length.
    pub fn push_str_u32_be(&mut self, value: &str) -> &mut Self {
        let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(value.as_bytes());
        self
    }

    /// Append an optional UTF-8 string prefixed by a `0`/`1` presence byte and big-endian `u32` length.
    pub fn push_opt_str_u32_be(&mut self, value: Option<&str>) -> &mut Self {
        match value {
            Some(s) => {
                self.buf.push(1);
                self.push_str_u32_be(s);
            }
            None => self.buf.push(0),
        }
        self
    }

    /// Append a byte slice prefixed by its little-endian `u64` byte length.
    pub fn push_bytes_u64_le(&mut self, bytes: &[u8]) -> &mut Self {
        let len = bytes.len() as u64;
        self.buf.extend_from_slice(&len.to_le_bytes());
        self.buf.extend_from_slice(bytes);
        self
    }

    /// Append an optional UTF-8 string using presence-tag-when-present (`1u8` + `u64` LE length).
    pub fn push_opt_str_u64_le(&mut self, value: Option<&str>) -> &mut Self {
        if let Some(s) = value {
            self.buf.push(1);
            self.push_bytes_u64_le(s.as_bytes());
        }
        self
    }

    /// Finalize and return the 32-byte BLAKE3 digest.
    pub fn finalize(self) -> [u8; 32] {
        ChunkId::from_bytes(&self.buf).0
    }

    /// Finalize and return the 64-character lowercase hex BLAKE3 digest.
    pub fn finalize_hex(self) -> String {
        model::hex::encode(&self.finalize())
    }
}

/// Stateful monotonic BLAKE3 hash-chain head tracker (`seq`, `head_hash`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HashChain {
    seq: u64,
    head_hash: [u8; 32],
}

impl HashChain {
    /// Create a fresh chain starting at genesis (`seq = 0`, `head_hash = GENESIS_HASH`).
    pub const fn new() -> Self {
        Self {
            seq: 0,
            head_hash: GENESIS_HASH,
        }
    }

    /// Resume a chain from a persisted `(seq, head_hash)` pair.
    pub const fn from_head(seq: u64, head_hash: [u8; 32]) -> Self {
        Self { seq, head_hash }
    }

    /// Current committed sequence number (`0` before the first entry).
    pub const fn seq(&self) -> u64 {
        self.seq
    }

    /// Current committed 32-byte head digest (`GENESIS_HASH` when empty).
    pub const fn head_hash(&self) -> [u8; 32] {
        self.head_hash
    }

    /// Compute the next `(seq, prev_hash)` without mutating state, rejecting `u64::MAX` overflow.
    pub fn checked_next(&self) -> Result<(u64, [u8; 32])> {
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or(Error::ResourceExhausted("audit sequence overflow".into()))?;
        Ok((next_seq, self.head_hash))
    }

    /// Advance the chain head after a link has been durably accepted.
    pub fn commit(&mut self, seq: u64, entry_hash: [u8; 32]) {
        self.seq = seq;
        self.head_hash = entry_hash;
    }

    /// Construct a chained entry via `build(next_seq, prev_hash) -> (entry, entry_hash)` and
    /// advance the chain head atomically.
    pub fn append_with<T>(
        &mut self,
        build: impl FnOnce(u64, [u8; 32]) -> (T, [u8; 32]),
    ) -> Result<T> {
        let (next_seq, prev_hash) = self.checked_next()?;
        let (entry, entry_hash) = build(next_seq, prev_hash);
        self.commit(next_seq, entry_hash);
        Ok(entry)
    }
}

/// Trait implemented by any BLAKE3 hash-chained audit record for uniform integrity verification.
pub trait AuditChainLink {
    /// Monotonic 1-based sequence number of this entry.
    fn seq(&self) -> u64;
    /// Recorded digest of the immediately preceding link (or [`GENESIS_HASH`] for `seq == 1`).
    fn prev_hash(&self) -> [u8; 32];
    /// Recorded BLAKE3 digest of this link.
    fn entry_hash(&self) -> [u8; 32];
    /// Recompute the expected BLAKE3 digest from this link's immutable payload fields.
    fn compute_hash(&self) -> [u8; 32];

    /// Verify sequence validity (`>= 1`) and self-hash integrity.
    fn verify_self(&self) -> Result<()> {
        if self.seq() == 0 {
            return Err(Error::Corruption(
                "audit entry sequence must be >= 1".into(),
            ));
        }
        if self.compute_hash() != self.entry_hash() {
            return Err(Error::Corruption(
                format!(
                    "audit entry {} failed BLAKE3 hash integrity check",
                    self.seq()
                )
                .into(),
            ));
        }
        Ok(())
    }
}

/// Verify sequence continuity, `prev_hash` linkage, and BLAKE3 self-hashes across a contiguous
/// slice of [`AuditChainLink`] entries.
pub fn verify_hash_chain<T: AuditChainLink>(
    entries: &[T],
    expected_prev_hash: Option<[u8; 32]>,
) -> Result<()> {
    let mut prev_seq: Option<u64> = None;
    let mut prev_hash = expected_prev_hash;
    for entry in entries {
        entry.verify_self()?;
        if let Some(expected_seq) = prev_seq.and_then(|s| s.checked_add(1))
            && entry.seq() != expected_seq
        {
            return Err(Error::Corruption(
                format!(
                    "audit log sequence gap: expected {expected_seq}, got {}",
                    entry.seq()
                )
                .into(),
            ));
        }
        if let Some(expected) = prev_hash
            && entry.prev_hash() != expected
        {
            return Err(Error::Corruption(
                format!("audit log hash-chain broken at seq {}", entry.seq()).into(),
            ));
        }
        prev_seq = Some(entry.seq());
        prev_hash = Some(entry.entry_hash());
    }
    Ok(())
}
