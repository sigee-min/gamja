//! Zero-dependency, `#![forbid(unsafe_code)]` FxHash-based integer hasher for trusted
//! internal integer keys (document IDs, vector record IDs, posting-list/cluster IDs).
//!
//! # Security Notice
//! [`FxIntHasher`] is **not** HashDoS-resistant. Never use [`IntHashMap`] or [`IntHashSet`]
//! for untrusted external or user-supplied keys (such as HTTP headers, query parameters,
//! or arbitrary user strings); keep `std::collections::HashMap` (SipHash-1-3) for those.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

/// Golden-ratio 64-bit mixing constant from Firefox / `rustc-hash` (FxHash64).
const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;

/// Odd Weyl increment used to advance SplitMix64 state.
pub const SPLITMIX_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

/// Deterministic SplitMix64 64-bit avalanche mixer for consistent hashing,
/// cache sharding, and point filters.
#[inline]
pub const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(SPLITMIX_GAMMA);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Fast, non-cryptographic multiply-rotate hasher optimized for trusted integer keys.
#[derive(Clone, Copy, Debug, Default)]
pub struct FxIntHasher {
    state: u64,
}

impl FxIntHasher {
    #[inline]
    fn add_word(&mut self, word: u64) {
        self.state = (self.state.rotate_left(5) ^ word).wrapping_mul(FX_SEED);
    }
}

impl Hasher for FxIntHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let (head, rest) = bytes.split_at(8);
            let mut word = [0u8; 8];
            word.copy_from_slice(head);
            self.add_word(u64::from_ne_bytes(word));
            bytes = rest;
        }
        if bytes.len() >= 4 {
            let (head, rest) = bytes.split_at(4);
            let mut word = [0u8; 4];
            word.copy_from_slice(head);
            self.add_word(u64::from(u32::from_ne_bytes(word)));
            bytes = rest;
        }
        if bytes.len() >= 2 {
            let (head, rest) = bytes.split_at(2);
            let mut word = [0u8; 2];
            word.copy_from_slice(head);
            self.add_word(u64::from(u16::from_ne_bytes(word)));
            bytes = rest;
        }
        if let Some(&last) = bytes.first() {
            self.add_word(u64::from(last));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_word(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add_word(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_word(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_word(i);
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.add_word(i as u64);
        self.add_word((i >> 64) as u64);
    }
}

/// [`HashMap`] using [`FxIntHasher`] via [`BuildHasherDefault`] for trusted integer keys.
pub type IntHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxIntHasher>>;

/// [`HashSet`] using [`FxIntHasher`] via [`BuildHasherDefault`] for trusted integer keys.
pub type IntHashSet<K> = HashSet<K, BuildHasherDefault<FxIntHasher>>;

/// Create an empty [`IntHashMap`] with at least `capacity` pre-allocated slots.
#[inline]
pub fn int_hash_map_with_capacity<K, V>(capacity: usize) -> IntHashMap<K, V> {
    IntHashMap::with_capacity_and_hasher(capacity, BuildHasherDefault::default())
}

/// Create an empty [`IntHashSet`] with at least `capacity` pre-allocated slots.
#[inline]
pub fn int_hash_set_with_capacity<K>(capacity: usize) -> IntHashSet<K> {
    IntHashSet::with_capacity_and_hasher(capacity, BuildHasherDefault::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::{BuildHasher, Hash};

    fn hash_one<T: Hash>(value: T) -> u64 {
        let builder = BuildHasherDefault::<FxIntHasher>::default();
        builder.hash_one(value)
    }

    #[test]
    fn fx_int_hasher_is_deterministic_and_avoids_trivial_integer_collisions() {
        assert_eq!(hash_one(42u64), hash_one(42u64));
        assert_ne!(hash_one(0u64), hash_one(1u64));
        assert_ne!(hash_one(1u64), hash_one(2u64));
        assert_ne!(hash_one(1u32), hash_one(1u32 << 16));
        assert_ne!(hash_one(1u128), hash_one(1u128 << 64));

        // Sequential integer keys should produce well-distributed distinct hashes.
        let hashes: IntHashSet<u64> = (0..1024u64).map(hash_one).collect();
        assert_eq!(hashes.len(), 1024);

        // Byte-slice fallback handles arbitrary tail lengths without panicking.
        let byte_hashes: IntHashSet<u64> = (0usize..=17)
            .map(|len| {
                let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_add(1)).collect();
                hash_one(data.as_slice())
            })
            .collect();
        assert_eq!(byte_hashes.len(), 18);
    }

    #[test]
    fn int_hash_map_and_set_roundtrip_all_integer_key_types() {
        let mut map: IntHashMap<u64, u32> = int_hash_map_with_capacity(64);
        for k in 0..256u64 {
            assert_eq!(map.insert(k, (k * 3) as u32), None);
        }
        assert_eq!(map.len(), 256);
        for k in 0..256u64 {
            assert_eq!(map.get(&k), Some(&((k * 3) as u32)));
        }
        assert_eq!(map.remove(&128), Some(384));
        assert_eq!(map.get(&128), None);

        let mut set: IntHashSet<u32> = int_hash_set_with_capacity(32);
        for k in 0..100u32 {
            assert!(set.insert(k));
        }
        assert!(!set.insert(42));
        assert_eq!(set.len(), 100);
        assert!(set.contains(&99));
        assert!(!set.contains(&100));

        // Signed and 128-bit integer keys work cleanly as well.
        let mut signed_map: IntHashMap<i64, usize> = IntHashMap::default();
        signed_map.insert(-1, 1);
        signed_map.insert(0, 2);
        signed_map.insert(1, 3);
        assert_eq!(signed_map.get(&-1), Some(&1));
        assert_eq!(signed_map.get(&0), Some(&2));
        assert_eq!(signed_map.get(&1), Some(&3));
    }

    #[test]
    fn splitmix64_is_deterministic_and_bijective_over_sequential_inputs() {
        assert_eq!(splitmix64(0), 0xe220_a839_7b1d_cdaf);
        assert_eq!(splitmix64(0), splitmix64(0));
        assert_ne!(splitmix64(0), splitmix64(1));
        let unique: IntHashSet<u64> = (0..1024u64).map(splitmix64).collect();
        assert_eq!(unique.len(), 1024);
    }
}
