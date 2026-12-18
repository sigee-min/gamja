//! Erasure coding scheme definitions, profiles, and shard geometry calculations.

use crate::replication::{MAX_SEGMENT_BYTES, MAX_SHARDS_PER_STRIPE};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Erasure coding profile for a sealed Tier 2 segment stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErasureScheme {
    /// Systematic Reed-Solomon `RS(k, m)` over `GF(2^8)`.
    /// `RS(2, 1)` executes on pure XOR for 3-node clusters (1.5x overhead).
    Rs { data_shards: u8, parity_shards: u8 },
    /// Local Reconstruction Code `LRC(k, l, r)` over `GF(2^8)`.
    /// `LRC(12, 2, 2)` provides 1.33x overhead with half-bandwidth `k / l` local single-shard repair.
    Lrc {
        data_shards: u8,
        local_parities: u8,
        global_parities: u8,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(
    remote = "ErasureScheme",
    tag = "kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum ErasureSchemeJson {
    Rs {
        data_shards: u8,
        parity_shards: u8,
    },
    Lrc {
        data_shards: u8,
        local_parities: u8,
        global_parities: u8,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "ErasureScheme")]
enum ErasureSchemeBin {
    Rs {
        data_shards: u8,
        parity_shards: u8,
    },
    Lrc {
        data_shards: u8,
        local_parities: u8,
        global_parities: u8,
    },
}

impl Serialize for ErasureScheme {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            ErasureSchemeJson::serialize(self, s)
        } else {
            ErasureSchemeBin::serialize(self, s)
        }
    }
}

impl<'de> Deserialize<'de> for ErasureScheme {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        if d.is_human_readable() {
            ErasureSchemeJson::deserialize(d)
        } else {
            let scheme = ErasureSchemeBin::deserialize(d)?;
            scheme.validate().map_err(serde::de::Error::custom)?;
            Ok(scheme)
        }
    }
}

impl ErasureScheme {
    /// 3-node pure-XOR scheme (1.5x storage overhead, tolerates 1 node loss).
    pub const RS_2_1: Self = Self::Rs {
        data_shards: 2,
        parity_shards: 1,
    };

    /// 6-node Reed-Solomon scheme (1.5x storage overhead, tolerates 2 node losses).
    pub const RS_4_2: Self = Self::Rs {
        data_shards: 4,
        parity_shards: 2,
    };

    /// 10-node Reed-Solomon scheme (1.25x storage overhead, tolerates 2 node losses).
    pub const RS_8_2: Self = Self::Rs {
        data_shards: 8,
        parity_shards: 2,
    };

    /// 16-node LRC scheme (1.33x storage overhead, 6-shard local XOR single-shard repair).
    pub const LRC_12_2_2: Self = Self::Lrc {
        data_shards: 12,
        local_parities: 2,
        global_parities: 2,
    };

    pub fn validate(self) -> Result<()> {
        match self {
            Self::Rs {
                data_shards,
                parity_shards,
            } => {
                if data_shards == 0 || parity_shards == 0 {
                    return Err(Error::InvalidArgument(
                        "RS data_shards and parity_shards must be >= 1".into(),
                    ));
                }
                let total = usize::from(data_shards) + usize::from(parity_shards);
                if total > MAX_SHARDS_PER_STRIPE {
                    return Err(Error::InvalidArgument(
                        "RS total shards exceed MAX_SHARDS_PER_STRIPE".into(),
                    ));
                }
                Ok(())
            }
            Self::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => {
                if data_shards == 0 || local_parities == 0 || global_parities == 0 {
                    return Err(Error::InvalidArgument(
                        "LRC data_shards, local_parities, and global_parities must be >= 1".into(),
                    ));
                }
                if !data_shards.is_multiple_of(local_parities) {
                    return Err(Error::InvalidArgument(
                        "LRC data_shards must be evenly divisible by local_parities".into(),
                    ));
                }
                let total = usize::from(data_shards)
                    + usize::from(local_parities)
                    + usize::from(global_parities);
                if total > MAX_SHARDS_PER_STRIPE {
                    return Err(Error::InvalidArgument(
                        "LRC total shards exceed MAX_SHARDS_PER_STRIPE".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    pub const fn data_shards(self) -> usize {
        match self {
            Self::Rs { data_shards, .. } | Self::Lrc { data_shards, .. } => data_shards as usize,
        }
    }

    pub const fn parity_shards(self) -> usize {
        match self {
            Self::Rs { parity_shards, .. } => parity_shards as usize,
            Self::Lrc {
                local_parities,
                global_parities,
                ..
            } => local_parities as usize + global_parities as usize,
        }
    }

    pub const fn total_shards(self) -> usize {
        self.data_shards() + self.parity_shards()
    }

    /// Number of arbitrary simultaneous shard losses guaranteed recoverable by this code.
    pub const fn guaranteed_tolerable_losses(self) -> usize {
        match self {
            Self::Rs { parity_shards, .. } => parity_shards as usize,
            Self::Lrc {
                global_parities, ..
            } => global_parities as usize + 1,
        }
    }

    /// Exact padded shard byte length (`ceil(segment_bytes / k)`) for `segment_bytes`.
    pub fn shard_bytes_for(self, segment_bytes: u64) -> Result<u64> {
        self.validate()?;
        if segment_bytes == 0 || segment_bytes > MAX_SEGMENT_BYTES {
            return Err(Error::InvalidArgument(
                "segment_bytes must be within 1..=MAX_SEGMENT_BYTES".into(),
            ));
        }
        Ok(segment_bytes.div_ceil(self.data_shards() as u64))
    }
}

impl Default for ErasureScheme {
    fn default() -> Self {
        Self::RS_2_1
    }
}
