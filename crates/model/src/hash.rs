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

