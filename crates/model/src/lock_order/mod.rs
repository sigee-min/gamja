//! Compile-time lock-level wrappers with debug-only strict ascending hierarchy checks.

// OrderedMutex/OrderedRwLock wrap std::sync::{Mutex, RwLock} to preserve fail-closed
// poisoning semantics and std::sync::Condvar interoperability.
#[allow(clippy::disallowed_types)]
use std::{
    fmt,
    ops::{Deref, DerefMut},
    sync::{
        Condvar, LockResult, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard,
        RwLockWriteGuard, TryLockError, TryLockResult, WaitTimeoutResult,
    },
    time::Duration,
};

#[cfg(debug_assertions)]
use std::sync::atomic::{AtomicU64, Ordering};

/// Lock-ordering domain identifying an independent resource instance (e.g. one `volume::Store`).
///
/// [`LockDomain::GLOBAL`] (`0`) participates in ordering checks against all domains. Distinct
/// nonzero domains created by [`LockDomain::fresh`] enforce strict ascending level checks within
/// the same domain (and against [`LockDomain::GLOBAL`]) while allowing same-level acquisition
/// across independent instances. Zero-sized and zero-cost in non-debug builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LockDomain {
    #[cfg(debug_assertions)]
    id: u64,
}

impl LockDomain {
    /// Global domain checked against all locks on the current thread.
    pub const GLOBAL: Self = Self {
        #[cfg(debug_assertions)]
        id: 0,
    };

    /// Allocate a fresh nonzero domain for an independent lock-owning instance.
    pub fn fresh() -> Self {
        #[cfg(debug_assertions)]
        {
            static NEXT_DOMAIN: AtomicU64 = AtomicU64::new(1);
            let id = NEXT_DOMAIN.fetch_add(1, Ordering::Relaxed);
            assert!(id != 0, "LockDomain counter wrapped");
            Self { id }
        }
        #[cfg(not(debug_assertions))]
        {
            Self {}
        }
    }

    #[cfg(debug_assertions)]
    const fn raw_id(self) -> u64 {
        self.id
    }
}

impl Default for LockDomain {
    fn default() -> Self {
        Self::GLOBAL
    }
}

#[cfg(debug_assertions)]
mod stack {
    use std::cell::RefCell;

    thread_local! {
        static HELD_LEVELS: RefCell<Vec<(u64, u8)>> = const { RefCell::new(Vec::new()) };
    }

    fn conflict_in(levels: &[(u64, u8)], domain: u64, level: u8) -> Option<(u64, u8)> {
        levels
            .iter()
            .rev()
            .copied()
            .find(|&(held_domain, held_level)| {
                (held_domain == domain || held_domain == 0 || domain == 0) && held_level >= level
            })
    }

    pub(super) fn assert_ascending(domain: u64, level: u8) {
        let conflict = HELD_LEVELS
            .try_with(|levels| conflict_in(&levels.borrow(), domain, level))
            .ok()
            .flatten();
        if let Some((outer_domain, outer_level)) = conflict {
            panic!(
                "lock-order violation: attempted to acquire level {level} (domain {domain}) while holding level {outer_level} (domain {outer_domain})"
            );
        }
    }

    pub(super) fn push(domain: u64, level: u8) {
        let _ = HELD_LEVELS.try_with(|levels| {
            let mut levels = levels.borrow_mut();
            if let Some((outer_domain, outer_level)) = conflict_in(&levels, domain, level) {
                panic!(
                    "lock-order violation: attempted to acquire level {level} (domain {domain}) while holding level {outer_level} (domain {outer_domain})"
                );
            }
            levels.push((domain, level));
        });
    }

    pub(super) fn pop(domain: u64, level: u8) {
        let _ = HELD_LEVELS.try_with(|levels| {
            let mut levels = levels.borrow_mut();
            if levels.last() == Some(&(domain, level)) {
                levels.pop();
            } else if let Some(index) = levels.iter().rposition(|&(held_domain, held_level)| {
                held_domain == domain && held_level == level
            }) {
                levels.remove(index);
            }
        });
    }
}

#[cfg(debug_assertions)]
struct StackSlot<const LEVEL: u8> {
    domain: u64,
}

#[cfg(debug_assertions)]
impl<const LEVEL: u8> StackSlot<LEVEL> {
    fn acquire(domain: u64) -> Self {
        stack::push(domain, LEVEL);
        Self { domain }
    }
}

#[cfg(debug_assertions)]
impl<const LEVEL: u8> Drop for StackSlot<LEVEL> {
    fn drop(&mut self) {
        stack::pop(self.domain, LEVEL);
    }
}

/// Mutex tagged with a static lock-order `LEVEL` (`0..=255`, strictly ascending per thread/domain).
pub struct OrderedMutex<const LEVEL: u8, T: ?Sized> {
    #[cfg(debug_assertions)]
    domain: u64,
    #[allow(clippy::disallowed_types)] // Deliberate fail-closed poisoning + Condvar wrapper.
    inner: Mutex<T>,
}

impl<const LEVEL: u8, T> OrderedMutex<LEVEL, T> {
    pub const fn new(value: T) -> Self {
        Self::new_in(LockDomain::GLOBAL, value)
    }

    #[allow(clippy::disallowed_types)] // Deliberate fail-closed poisoning + Condvar wrapper.
    pub const fn new_in(domain: LockDomain, value: T) -> Self {
        #[cfg(not(debug_assertions))]
        let _ = domain;
        Self {
            #[cfg(debug_assertions)]
            domain: domain.raw_id(),
            inner: Mutex::new(value),
        }
    }

    pub fn into_inner(self) -> LockResult<T> {
        self.inner.into_inner()
    }
}

impl<const LEVEL: u8, T: ?Sized> OrderedMutex<LEVEL, T> {
    fn domain_id(&self) -> u64 {
        #[cfg(debug_assertions)]
        {
            self.domain
        }
        #[cfg(not(debug_assertions))]
        {
            0
        }
    }

    pub fn lock(&self) -> LockResult<OrderedMutexGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.lock() {
            Ok(guard) => Ok(OrderedMutexGuard::from_inner(domain, guard)),
            Err(poison) => Err(PoisonError::new(OrderedMutexGuard::from_inner(
                domain,
                poison.into_inner(),
            ))),
        }
    }

    pub fn try_lock(&self) -> TryLockResult<OrderedMutexGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.try_lock() {
            Ok(guard) => Ok(OrderedMutexGuard::from_inner(domain, guard)),
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
            Err(TryLockError::Poisoned(poison)) => Err(TryLockError::Poisoned(PoisonError::new(
                OrderedMutexGuard::from_inner(domain, poison.into_inner()),
            ))),
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    pub fn get_mut(&mut self) -> LockResult<&mut T> {
        self.inner.get_mut()
    }
}

impl<const LEVEL: u8, T: Default> Default for OrderedMutex<LEVEL, T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<const LEVEL: u8, T> From<T> for OrderedMutex<LEVEL, T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<const LEVEL: u8, T: ?Sized + fmt::Debug> fmt::Debug for OrderedMutex<LEVEL, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrderedMutex")
            .field("level", &LEVEL)
            .field("inner", &&self.inner)
            .finish()
    }
}

/// RAII guard for [`OrderedMutex`].
///
/// Field declaration order matters: `inner` drops before `_slot` so the underlying mutex is
/// unlocked before popping the thread-local lock-order stack.
pub struct OrderedMutexGuard<'a, const LEVEL: u8, T: ?Sized + 'a> {
    inner: MutexGuard<'a, T>,
    #[cfg(debug_assertions)]
    _slot: StackSlot<LEVEL>,
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> OrderedMutexGuard<'a, LEVEL, T> {
    fn from_inner(_domain: u64, guard: MutexGuard<'a, T>) -> Self {
        Self {
            inner: guard,
            #[cfg(debug_assertions)]
            _slot: StackSlot::acquire(_domain),
        }
    }

    /// Wait on `condvar`, preserving the current thread's lock-order stack slot across the wait.
    pub fn wait(self, condvar: &Condvar) -> LockResult<Self>
    where
        T: Sized,
    {
        wait(condvar, self)
    }

    /// Wait with timeout on `condvar`, preserving the current thread's lock-order stack slot.
    pub fn wait_timeout(
        self,
        condvar: &Condvar,
        dur: Duration,
    ) -> LockResult<(Self, WaitTimeoutResult)>
    where
        T: Sized,
    {
        wait_timeout(condvar, self, dur)
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> Deref for OrderedMutexGuard<'a, LEVEL, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> DerefMut for OrderedMutexGuard<'a, LEVEL, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Debug + 'a> fmt::Debug
    for OrderedMutexGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Display + 'a> fmt::Display
    for OrderedMutexGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}

/// Wait on `condvar` using an [`OrderedMutexGuard`], preserving the lock-order stack slot
/// across the wait without popping or false-repushing.
pub fn wait<'a, const LEVEL: u8, T>(
    condvar: &Condvar,
    guard: OrderedMutexGuard<'a, LEVEL, T>,
) -> LockResult<OrderedMutexGuard<'a, LEVEL, T>> {
    let OrderedMutexGuard {
        inner,
        #[cfg(debug_assertions)]
        _slot,
    } = guard;
    match condvar.wait(inner) {
        Ok(new_guard) => Ok(OrderedMutexGuard {
            inner: new_guard,
            #[cfg(debug_assertions)]
            _slot,
        }),
        Err(poison) => Err(PoisonError::new(OrderedMutexGuard {
            inner: poison.into_inner(),
            #[cfg(debug_assertions)]
            _slot,
        })),
    }
}

/// Wait with timeout on `condvar` using an [`OrderedMutexGuard`], preserving the lock-order
/// stack slot across the wait without popping or false-repushing.
pub fn wait_timeout<'a, const LEVEL: u8, T>(
    condvar: &Condvar,
    guard: OrderedMutexGuard<'a, LEVEL, T>,
    dur: Duration,
) -> LockResult<(OrderedMutexGuard<'a, LEVEL, T>, WaitTimeoutResult)> {
    let OrderedMutexGuard {
        inner,
        #[cfg(debug_assertions)]
        _slot,
    } = guard;
    match condvar.wait_timeout(inner, dur) {
        Ok((new_guard, result)) => Ok((
            OrderedMutexGuard {
                inner: new_guard,
                #[cfg(debug_assertions)]
                _slot,
            },
            result,
        )),
        Err(poison) => {
            let (new_guard, result) = poison.into_inner();
            Err(PoisonError::new((
                OrderedMutexGuard {
                    inner: new_guard,
                    #[cfg(debug_assertions)]
                    _slot,
                },
                result,
            )))
        }
    }
}

/// RwLock tagged with a static lock-order `LEVEL` (`0..=255`, strictly ascending per thread/domain).
pub struct OrderedRwLock<const LEVEL: u8, T: ?Sized> {
    #[cfg(debug_assertions)]
    domain: u64,
    #[allow(clippy::disallowed_types)] // Deliberate fail-closed poisoning wrapper.
    inner: RwLock<T>,
}

impl<const LEVEL: u8, T> OrderedRwLock<LEVEL, T> {
    pub const fn new(value: T) -> Self {
        Self::new_in(LockDomain::GLOBAL, value)
    }

    #[allow(clippy::disallowed_types)] // Deliberate fail-closed poisoning wrapper.
    pub const fn new_in(domain: LockDomain, value: T) -> Self {
        #[cfg(not(debug_assertions))]
        let _ = domain;
        Self {
            #[cfg(debug_assertions)]
            domain: domain.raw_id(),
            inner: RwLock::new(value),
        }
    }

    pub fn into_inner(self) -> LockResult<T> {
        self.inner.into_inner()
    }
}

impl<const LEVEL: u8, T: ?Sized> OrderedRwLock<LEVEL, T> {
    fn domain_id(&self) -> u64 {
        #[cfg(debug_assertions)]
        {
            self.domain
        }
        #[cfg(not(debug_assertions))]
        {
            0
        }
    }

    pub fn read(&self) -> LockResult<OrderedRwLockReadGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.read() {
            Ok(guard) => Ok(OrderedRwLockReadGuard::from_inner(domain, guard)),
            Err(poison) => Err(PoisonError::new(OrderedRwLockReadGuard::from_inner(
                domain,
                poison.into_inner(),
            ))),
        }
    }

    pub fn try_read(&self) -> TryLockResult<OrderedRwLockReadGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.try_read() {
            Ok(guard) => Ok(OrderedRwLockReadGuard::from_inner(domain, guard)),
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
            Err(TryLockError::Poisoned(poison)) => Err(TryLockError::Poisoned(PoisonError::new(
                OrderedRwLockReadGuard::from_inner(domain, poison.into_inner()),
            ))),
        }
    }

    pub fn write(&self) -> LockResult<OrderedRwLockWriteGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.write() {
            Ok(guard) => Ok(OrderedRwLockWriteGuard::from_inner(domain, guard)),
            Err(poison) => Err(PoisonError::new(OrderedRwLockWriteGuard::from_inner(
                domain,
                poison.into_inner(),
            ))),
        }
    }

    pub fn try_write(&self) -> TryLockResult<OrderedRwLockWriteGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.try_write() {
            Ok(guard) => Ok(OrderedRwLockWriteGuard::from_inner(domain, guard)),
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
            Err(TryLockError::Poisoned(poison)) => Err(TryLockError::Poisoned(PoisonError::new(
                OrderedRwLockWriteGuard::from_inner(domain, poison.into_inner()),
            ))),
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    pub fn get_mut(&mut self) -> LockResult<&mut T> {
        self.inner.get_mut()
    }
}

impl<const LEVEL: u8, T: Default> Default for OrderedRwLock<LEVEL, T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<const LEVEL: u8, T> From<T> for OrderedRwLock<LEVEL, T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<const LEVEL: u8, T: ?Sized + fmt::Debug> fmt::Debug for OrderedRwLock<LEVEL, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrderedRwLock")
            .field("level", &LEVEL)
            .field("inner", &&self.inner)
            .finish()
    }
}

/// Shared read RAII guard for [`OrderedRwLock`].
pub struct OrderedRwLockReadGuard<'a, const LEVEL: u8, T: ?Sized + 'a> {
    inner: RwLockReadGuard<'a, T>,
    #[cfg(debug_assertions)]
    _slot: StackSlot<LEVEL>,
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> OrderedRwLockReadGuard<'a, LEVEL, T> {
    fn from_inner(_domain: u64, guard: RwLockReadGuard<'a, T>) -> Self {
        Self {
            inner: guard,
            #[cfg(debug_assertions)]
            _slot: StackSlot::acquire(_domain),
        }
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> Deref for OrderedRwLockReadGuard<'a, LEVEL, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Debug + 'a> fmt::Debug
    for OrderedRwLockReadGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Display + 'a> fmt::Display
    for OrderedRwLockReadGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}

/// Exclusive write RAII guard for [`OrderedRwLock`].
pub struct OrderedRwLockWriteGuard<'a, const LEVEL: u8, T: ?Sized + 'a> {
    inner: RwLockWriteGuard<'a, T>,
    #[cfg(debug_assertions)]
    _slot: StackSlot<LEVEL>,
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> OrderedRwLockWriteGuard<'a, LEVEL, T> {
    fn from_inner(_domain: u64, guard: RwLockWriteGuard<'a, T>) -> Self {
        Self {
            inner: guard,
            #[cfg(debug_assertions)]
            _slot: StackSlot::acquire(_domain),
        }
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> Deref for OrderedRwLockWriteGuard<'a, LEVEL, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> DerefMut for OrderedRwLockWriteGuard<'a, LEVEL, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Debug + 'a> fmt::Debug
    for OrderedRwLockWriteGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Display + 'a> fmt::Display
    for OrderedRwLockWriteGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}
