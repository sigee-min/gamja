//! Leaf key-tag hashing and SIMD tag scanning.
//!
//! This is the only module in `tree` that permits `unsafe` code (strictly for SIMD vector loads).
#![deny(unsafe_op_in_unsafe_fn)]

use std::ops::ControlFlow;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Compute the 1-byte leaf tag for an inline key (`key.len() <= INLINE`).
/// Uses 64-bit FNV-1a followed by a SplitMix64 finalizer so trailing byte
/// differences (e.g. big-endian sector/inode numbers) avalanche cleanly.
#[inline]
pub(super) fn inline_key_tag(key: &[u8]) -> u8 {
    let mut h = FNV_OFFSET_BASIS;
    for &byte in key {
        h ^= u64::from(byte);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h >> 56) as u8
}

/// Compute the 1-byte leaf tag for a lookup key.
/// Inline keys (`<= INLINE`) use `inline_key_tag`; external keys (`> INLINE`) use
/// `blake3(key)[0]`, matching `Key::External.digest[0]` without overflow reads on encode/split.
#[inline]
pub(super) fn target_key_tag(key: &[u8]) -> u8 {
    if key.len() <= super::node::INLINE {
        inline_key_tag(key)
    } else {
        blake3::hash(key).as_bytes()[0]
    }
}

/// Scan `tags[..count]` for entries equal to `needle`, invoking `on_hit(index)` in ascending
/// index order. `tags` may include 32-byte zero padding beyond `count`; lanes `>= count` are
/// always masked out (including when `needle == 0`).
#[inline]
#[cfg_attr(
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ),
        target_arch = "x86_64"
    ),
    allow(unsafe_code)
)]
pub(super) fn scan_tags<T, E>(
    tags: &[u8],
    count: usize,
    needle: u8,
    on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    assert!(count <= tags.len(), "tag scan count exceeds slice length");
    if count == 0 {
        return Ok(ControlFlow::Continue(()));
    }

    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    {
        // SAFETY: `cfg(target_feature = "neon")` guarantees NEON is enabled on this target.
        unsafe { scan_tags_neon(tags, count, needle, on_hit) }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: `is_x86_feature_detected!("avx2")` verified AVX2 support at runtime.
            return unsafe { scan_tags_avx2(tags, count, needle, on_hit) };
        }
        #[cfg(target_feature = "sse2")]
        {
            // SAFETY: `cfg(target_feature = "sse2")` guarantees SSE2 is enabled on this target.
            unsafe { scan_tags_sse2(tags, count, needle, on_hit) }
        }
        #[cfg(not(target_feature = "sse2"))]
        {
            scan_tags_scalar_from(tags, count, 0, needle, on_hit)
        }
    }

    #[cfg(not(any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ),
        target_arch = "x86_64"
    )))]
    {
        scan_tags_scalar_from(tags, count, 0, needle, on_hit)
    }
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
#[target_feature(enable = "neon")]
#[allow(unsafe_code)]
unsafe fn scan_tags_neon<T, E>(
    tags: &[u8],
    count: usize,
    needle: u8,
    mut on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    use std::arch::aarch64::{
        vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8,
        vshrn_n_u16,
    };

    let needle_vec = vdupq_n_u8(needle);
    let mut offset = 0usize;
    while offset < count && offset + 16 <= tags.len() {
        // SAFETY: `offset + 16 <= tags.len()`, so `tags.as_ptr().add(offset)` points to
        // at least 16 readable bytes within `tags`, and `vld1q_u8` permits unaligned byte pointers.
        let chunk = unsafe { vld1q_u8(tags.as_ptr().add(offset)) };
        let cmp = vceqq_u8(chunk, needle_vec);
        // Little-endian 4-instruction movemask: each byte lane k maps to nibble k (bits 4*k..4*k+4).
        let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
        let mut mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow)) & 0x1111_1111_1111_1111;
        let remaining = count - offset;
        if remaining < 16 {
            mask &= (1u64 << (remaining * 4)) - 1;
        }
        while mask != 0 {
            let lane = (mask.trailing_zeros() >> 2) as usize;
            mask &= mask - 1;
            if let ControlFlow::Break(found) = on_hit(offset + lane)? {
                return Ok(ControlFlow::Break(found));
            }
        }
        offset += 16;
    }
    scan_tags_scalar_from(tags, count, offset, needle, on_hit)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(unsafe_code)]
unsafe fn scan_tags_avx2<T, E>(
    tags: &[u8],
    count: usize,
    needle: u8,
    mut on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    use std::arch::x86_64::{
        __m256i, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
    };

    let needle_vec = _mm256_set1_epi8(needle as i8);
    let mut offset = 0usize;
    while offset < count && offset + 32 <= tags.len() {
        // SAFETY: `offset + 32 <= tags.len()`, so reading 32 unaligned bytes from
        // `tags.as_ptr().add(offset)` is strictly in bounds; AVX2 was checked by the caller.
        let chunk = unsafe { _mm256_loadu_si256(tags.as_ptr().add(offset).cast::<__m256i>()) };
        let cmp = _mm256_cmpeq_epi8(chunk, needle_vec);
        let mut mask = _mm256_movemask_epi8(cmp) as u32;
        let remaining = count - offset;
        if remaining < 32 {
            mask &= (1u32 << remaining) - 1;
        }
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let ControlFlow::Break(found) = on_hit(offset + lane)? {
                return Ok(ControlFlow::Break(found));
            }
        }
        offset += 32;
    }
    scan_tags_scalar_from(tags, count, offset, needle, on_hit)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "sse2")]
#[allow(unsafe_code)]
unsafe fn scan_tags_sse2<T, E>(
    tags: &[u8],
    count: usize,
    needle: u8,
    mut on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    use std::arch::x86_64::{
        __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
    };

    let needle_vec = _mm_set1_epi8(needle as i8);
    let mut offset = 0usize;
    while offset < count && offset + 16 <= tags.len() {
        // SAFETY: `offset + 16 <= tags.len()`, so reading 16 unaligned bytes from
        // `tags.as_ptr().add(offset)` is strictly in bounds.
        let chunk = unsafe { _mm_loadu_si128(tags.as_ptr().add(offset).cast::<__m128i>()) };
        let cmp = _mm_cmpeq_epi8(chunk, needle_vec);
        let mut mask = _mm_movemask_epi8(cmp) as u32;
        let remaining = count - offset;
        if remaining < 16 {
            mask &= (1u32 << remaining) - 1;
        }
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let ControlFlow::Break(found) = on_hit(offset + lane)? {
                return Ok(ControlFlow::Break(found));
            }
        }
        offset += 16;
    }
    scan_tags_scalar_from(tags, count, offset, needle, on_hit)
}

#[inline]
fn scan_tags_scalar_from<T, E>(
    tags: &[u8],
    count: usize,
    start: usize,
    needle: u8,
    mut on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    if start >= count {
        return Ok(ControlFlow::Continue(()));
    }
    for (rel, &tag) in tags[start..count].iter().enumerate() {
        if tag == needle
            && let ControlFlow::Break(found) = on_hit(start + rel)?
        {
            return Ok(ControlFlow::Break(found));
        }
    }
    Ok(ControlFlow::Continue(()))
}

