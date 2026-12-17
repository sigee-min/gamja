//! Cache-line padding wrapper to prevent false sharing across CPU cores.

#![forbid(unsafe_code)]

use std::ops::{Deref, DerefMut};

/// Target cache-line alignment in bytes (`128` on Apple/ARM64 M-series & modern AArch64,
/// `64` on x86_64 and other architectures).
#[cfg(target_arch = "aarch64")]
pub const CACHE_LINE_ALIGN: usize = 128;

/// Target cache-line alignment in bytes (`128` on AArch64, `64` otherwise).
#[cfg(not(target_arch = "aarch64"))]
pub const CACHE_LINE_ALIGN: usize = 64;

/// Pads and aligns `T` to [`CACHE_LINE_ALIGN`] bytes to eliminate cross-core false sharing
/// on contended atomic counters, sharded locks, and router slots.
#[cfg_attr(target_arch = "aarch64", repr(align(128)))]
#[cfg_attr(not(target_arch = "aarch64"), repr(align(64)))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    /// Wraps `value` in a cache-line-aligned container.
    #[inline]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Unwraps the inner value.
    #[inline]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T> From<T> for CachePadded<T> {
    #[inline]
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

