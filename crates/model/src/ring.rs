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

    /// Returns `true` when the ring has reached its configured capacity.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.entries.len() >= self.capacity
    }

    /// Updates the maximum capacity (clamped to `>= 1`), evicting oldest front entries
    /// if the ring currently holds more than the new limit.
    pub fn set_capacity(&mut self, capacity: usize) {
        let cap = capacity.max(1);
        self.capacity = cap;
        while self.entries.len() > cap {
            self.entries.pop_front();
        }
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

    /// Alias for [`Self::push_back`].
    #[inline]
    pub fn push(&mut self, value: T) -> Option<T> {
        self.push_back(value)
    }

    /// Removes and returns the oldest front entry.
    #[inline]
    pub fn pop_front(&mut self) -> Option<T> {
        self.entries.pop_front()
    }

    /// Removes and returns the newest back entry.
    #[inline]
    pub fn pop_back(&mut self) -> Option<T> {
        self.entries.pop_back()
    }

    /// Returns a reference to the oldest front entry.
    #[inline]
    pub fn front(&self) -> Option<&T> {
        self.entries.front()
    }

    /// Returns a mutable reference to the oldest front entry.
    #[inline]
    pub fn front_mut(&mut self) -> Option<&mut T> {
        self.entries.front_mut()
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

    /// Retains only entries matching `predicate`, preserving FIFO order.
    #[inline]
    pub fn retain<F: FnMut(&T) -> bool>(&mut self, predicate: F) {
        self.entries.retain(predicate);
    }

    /// Iterates entries in oldest-to-newest order.
    #[inline]
    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, T> {
        self.entries.iter()
    }

    /// Mutably iterates entries in oldest-to-newest order.
    #[inline]
    pub fn iter_mut(&mut self) -> std::collections::vec_deque::IterMut<'_, T> {
        self.entries.iter_mut()
    }

    /// Drains all entries in oldest-to-newest order.
    #[inline]
    pub fn drain(&mut self) -> std::collections::vec_deque::Drain<'_, T> {
        self.entries.drain(..)
    }

    /// Returns an oldest-to-newest cloned snapshot of all entries.
    pub fn snapshot(&self) -> Vec<T>
    where
        T: Clone,
    {
        self.entries.iter().cloned().collect()
    }
}

impl<T> IntoIterator for BoundedRing<T> {
    type Item = T;
    type IntoIter = std::collections::vec_deque::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<'a, T> IntoIterator for &'a BoundedRing<T> {
    type Item = &'a T;
    type IntoIter = std::collections::vec_deque::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl<'a, T> IntoIterator for &'a mut BoundedRing<T> {
    type Item = &'a mut T;
    type IntoIter = std::collections::vec_deque::IterMut<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter_mut()
    }
}

