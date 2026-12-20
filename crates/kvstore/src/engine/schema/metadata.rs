//! Key metadata, type tags, liveness/TTL checks, and CAS revision semantics.

/// Supported KVStore key data types (including durable deletion tombstone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    String,
    Hash,
    List,
    Set,
    ZSet,
    Deleted,
}

impl KeyType {
    /// Compact DDB attribute tag stored in `"t"`.
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::String => "S",
            Self::Hash => "H",
            Self::List => "L",
            Self::Set => "E",
            Self::ZSet => "Z",
            Self::Deleted => "D",
        }
    }

    /// Parse from DDB `"t"` attribute tag.
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "S" => Some(Self::String),
            "H" => Some(Self::Hash),
            "L" => Some(Self::List),
            "E" => Some(Self::Set),
            "Z" => Some(Self::ZSet),
            "D" => Some(Self::Deleted),
            _ => None,
        }
    }

    /// Lowercase name returned by the `TYPE` command.
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Hash => "hash",
            Self::List => "list",
            Self::Set => "set",
            Self::ZSet => "zset",
            Self::Deleted => "none",
        }
    }
}

/// Decoded metadata root row (`sk = "R"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMeta {
    pub kind: KeyType,
    pub version: u64,
    pub rev: u64,
    pub incarnation: u128,
    pub exp_ms: Option<u64>,
    pub val: Option<Vec<u8>>,
    pub head: i64,
    pub tail: i64,
    pub len: u64,
}

impl KeyMeta {
    pub(in crate::engine) fn fresh(kind: KeyType, version: u64, prev: Option<&Self>) -> Self {
        KeyMeta {
            kind,
            version,
            rev: KeyMeta::next_rev(prev),
            incarnation: u128::from(version),
            exp_ms: None,
            val: None,
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// Deterministic millisecond liveness check (`kind != Deleted && exp_ms > now_ms`).
    pub const fn is_live(&self, now_ms: u64) -> bool {
        !matches!(self.kind, KeyType::Deleted) && is_live(self.exp_ms, now_ms)
    }

    /// A saturated revision no longer proves the absence of intervening edits.
    pub(in crate::engine) fn same_fence(&self, other: &Self) -> bool {
        self.rev != u64::MAX
            && self.rev == other.rev
            && self.version == other.version
            && self.incarnation == other.incarnation
            && self.kind == other.kind
            && self.exp_ms == other.exp_ms
    }

    /// Monotonic revision bump for optimistic CAS concurrency control.
    pub const fn next_rev(prev: Option<&Self>) -> u64 {
        match prev {
            Some(m) => m.rev.saturating_add(1),
            None => 1,
        }
    }
}

/// Deterministic millisecond liveness check (`exp_ms > now_ms`).
pub const fn is_live(exp_ms: Option<u64>, now_ms: u64) -> bool {
    match exp_ms {
        Some(exp) => exp > now_ms,
        None => true,
    }
}

/// Compute `ttl_secs` for asynchronous `TtlReaper` cleanup (`exp_ms.div_ceil(1000)`).
pub const fn ttl_secs_for(exp_ms: u64) -> u64 {
    exp_ms.div_ceil(1_000)
}
