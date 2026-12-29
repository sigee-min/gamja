//! Zero-`unsafe`, std-only fixed-capacity FIFO ring buffer (`BoundedRing<T>`).
//!
//! Automatically evicts the oldest front entry whenever pushing past `capacity.max(1)`,
//! preserving oldest-to-newest iteration and snapshot ordering.

use std::collections::VecDeque;

/// Fixed-capacity FIFO ring buffer that evicts the oldest entry when full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedRing<T> {
    capacity: usize,
    entries: VecDeque<T>,
}

impl<T> BoundedRing<T> {
    /// Creates an empty bounded ring retaining at most `capacity.max(1)` entries.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::new(),
        }
    }

    /// Creates an empty bounded ring preallocated for `capacity.max(1)` entries.
    pub fn with_preallocated(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            entries: VecDeque::with_capacity(cap),
        }
    }

    /// Returns the maximum number of retained entries (always `>= 1`).
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently stored entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the ring contains no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Appends `value` to the back of the ring, evicting and returning the oldest front
    /// entry if the ring was already at capacity.
    pub fn push_back(&mut self, value: T) -> Option<T> {
        let evicted = if self.entries.len() >= self.capacity {
            self.entries.pop_front()
        } else {
            None
        };
        self.entries.push_back(value);
        evicted
    }

    /// Removes and returns the oldest front entry.
    #[inline]
    pub fn pop_front(&mut self) -> Option<T> {
        self.entries.pop_front()
    }

    /// Returns a reference to the oldest front entry.
    #[inline]
    pub fn front(&self) -> Option<&T> {
        self.entries.front()
    }

    /// Returns a reference to the newest back entry.
    #[inline]
    pub fn back(&self) -> Option<&T> {
        self.entries.back()
    }

    /// Returns a mutable reference to the newest back entry.
    #[inline]
    pub fn back_mut(&mut self) -> Option<&mut T> {
        self.entries.back_mut()
    }

    /// Returns a reference to the entry at `index` (from oldest = `0`).
    #[inline]
    pub fn get(&self, index: usize) -> Option<&T> {
        self.entries.get(index)
    }

    /// Drops all entries while preserving the configured capacity.
    #[inline]
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Iterates entries in oldest-to-newest order.
    #[inline]
    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, T> {
        self.entries.iter()
    }

    /// Returns an oldest-to-newest cloned snapshot of all entries.
    pub fn snapshot(&self) -> Vec<T>
    where
        T: Clone,
    {
        self.entries.iter().cloned().collect()
    }
}
