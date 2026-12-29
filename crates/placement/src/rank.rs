//! Weighted rendezvous scoring and deterministic 64-bit mixing for control-plane placement.
use model::ChunkId;

/// Limit ranking work per Pool and bound the largest relative weight.
pub const MAX_WEIGHT: u8 = 32;

/// Treat each unit of weight as an independent rendezvous ticket. Keep the
/// largest ticket, so adding a candidate never reorders existing candidates.
pub fn score(key: ChunkId, pool: [u8; 16], weight: u8) -> u64 {
    debug_assert!((1..=MAX_WEIGHT).contains(&weight));
    let mut input = [0u8; 49];
    input[..32].copy_from_slice(&key.0);
    input[32..48].copy_from_slice(&pool);
    (0..weight)
        .map(|ticket| {
            input[48] = ticket;
            let hash = ChunkId::from_bytes(&input);
            hash.0
                .split_first_chunk::<8>()
                .map_or(0, |(prefix, _)| u64::from_be_bytes(*prefix))
        })
        .max()
        .unwrap_or(0)
}

/// Block placement keys use durable volume identity and stripe position.
/// The physical shard owning a stripe may be assigned after ranking.
pub fn block_key(volume: [u8; 16], lane: u32) -> ChunkId {
    let mut input = [0u8; 21];
    input[0] = b'b';
    input[1..17].copy_from_slice(&volume);
    input[17..].copy_from_slice(&lane.to_be_bytes());
    ChunkId::from_bytes(&input)
}

use model::splitmix64;

/// Deterministic endian-independent 64-bit hash over an arbitrary byte slice.
#[inline]
pub(crate) fn hash64_bytes(domain: u64, bytes: &[u8]) -> u64 {
    let mut acc = domain ^ (bytes.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        acc = splitmix64(acc ^ u64::from_le_bytes(*chunk));
    }
    if !rem.is_empty() {
        let mut buf = [0u8; 8];
        buf[..rem.len()].copy_from_slice(rem);
        acc = splitmix64(acc ^ u64::from_le_bytes(buf));
    }
    acc
}

pub(crate) const RING_CHILD_MASK: u64 = 0xFF_FFFF;

pub(crate) fn build_ring<F>(
    ring_entries: &mut Vec<u64>,
    children: std::ops::Range<u32>,
    mut vnode_spec: F,
) -> std::ops::Range<u32>
where
    F: FnMut(u32) -> (u64, usize),
{
    let start = ring_entries.len();
    for child_idx in children {
        let (child_hash, vnodes) = vnode_spec(child_idx);
        for v in 0..vnodes {
            let token = splitmix64(child_hash ^ (v as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
            ring_entries
                .push((token & !RING_CHILD_MASK) | (u64::from(child_idx) & RING_CHILD_MASK));
        }
    }
    let end = ring_entries.len();
    ring_entries[start..end].sort_unstable();
    (start as u32)..(end as u32)
}

#[inline]
pub(crate) fn pick_child(
    ring_entries: &[u64],
    ring: &std::ops::Range<u32>,
    count: usize,
    first_idx: usize,
    seed: u64,
) -> Option<usize> {
    if count == 1 {
        return Some(first_idx);
    }
    if ring.is_empty() {
        return None;
    }
    let slice = &ring_entries[ring.start as usize..ring.end as usize];
    let key = seed & !RING_CHILD_MASK;
    let len = slice.len();
    let idx = if len < 64 {
        slice.partition_point(|&entry| entry < key)
    } else {
        let guess = ((((key >> 32) * (len as u64)) >> 32) as usize).min(len - 1);
        if slice[guess] < key {
            let mut i = guess + 1;
            while i < len && slice[i] < key {
                i += 1;
            }
            i
        } else {
            let mut i = guess;
            while i > 0 && slice[i - 1] >= key {
                i -= 1;
            }
            i
        }
    };
    let pos = if idx == len { 0 } else { idx };
    Some((slice[pos] & RING_CHILD_MASK) as usize)
}

/// Fold a 256-bit `ChunkId` into a 64-bit deterministic seed.
#[inline]
pub(crate) fn seed_from_chunk(key: ChunkId) -> u64 {
    let (chunks, _) = key.0.as_chunks::<8>();
    if let [c0, c1, c2, c3] = chunks {
        let w0 = u64::from_le_bytes(*c0);
        let w1 = u64::from_le_bytes(*c1);
        let w2 = u64::from_le_bytes(*c2);
        let w3 = u64::from_le_bytes(*c3);
        splitmix64(w0 ^ splitmix64(w1) ^ splitmix64(w2 ^ 0x517c_c1b7_2722_0a95) ^ w3)
    } else {
        0
    }
}
