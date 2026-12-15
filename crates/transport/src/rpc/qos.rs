//! 3-tier deterministic QoS priority scheduler (`P0 > P1 > P2`) and `MemoryReserve`-backed
//! credit flow control for `GJRPC01` connections.

use super::frame::{CREDIT_UNIT_BYTES, QosTier, opcode};
use crate::server::{MemoryReserve, routes};
use crate::wire::{self, agent as agent_wire};
use model::{CachePadded, Error, Result};
use parking_lot::Mutex;
#[cfg(test)]
use std::time::Duration;
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
};
use tokio::sync::Notify;

/// Deterministically map a `:7000` route path to its `GJRPC01` opcode via [`routes::ROUTE_TABLE`].
pub fn opcode_for_route(path: &str) -> u8 {
    routes::lookup_by_path(path).map_or(opcode::CUSTOM_PATH, |route| route.opcode)
}

/// Deterministically map a `:7000` route path to its QoS tier (`P0` / `P1` / `P2`).
pub fn tier_for_route(path: &str) -> QosTier {
    routes::lookup_by_path(path).map_or(QosTier::P1, |route| route.qos)
}

/// Deterministically map a `:7000` route + optional request wire prefix to its QoS tier.
///
/// Inspects `/v1/agent/admin` command bytes so term-promotion / step-down / node-state
/// execute at `P0`, whereas background GC / reconcile / segment-seal / capacity run at `P2`.
pub fn tier_for_request(path: &str, wire_prefix: &[u8]) -> QosTier {
    if path == agent_wire::PATH_ADMIN
        && wire_prefix.len() >= wire::REQUEST_MAGIC.len() + 3
        && &wire_prefix[..wire::REQUEST_MAGIC.len()] == wire::REQUEST_MAGIC
    {
        let cmd = wire_prefix[wire::REQUEST_MAGIC.len() + 2];
        return match cmd {
            agent_wire::CMD_TRIGGER_ONLINE_GC
            | agent_wire::CMD_TRIGGER_RECONCILE
            | agent_wire::CMD_SEAL_SEGMENT
            | agent_wire::CMD_ANALYZE_CAPACITY => QosTier::P2,
            _ => QosTier::P0,
        };
    }
    tier_for_route(path)
}

/// Deterministically map a `GJRPC01` opcode to its QoS tier (`P0` / `P1` / `P2`).
pub fn tier_for_opcode(op: u8) -> QosTier {
    if op == opcode::CREDIT {
        return QosTier::P0;
    }
    routes::lookup_by_opcode(op).map_or(QosTier::P1, |route| route.qos)
}

/// Maximum buffered frames per non-critical QoS data tier (`P1`, `P2`) before shedding load.
/// `P0` frames (`FLAG_CREDIT`, quorum consensus, fencing) bypass this cap so control traffic
/// is never dropped under data-plane saturation.
pub const MAX_QOS_DATA_QUEUE_LEN: usize = 4096;

const EXTRA_RESET_SLOTS: usize = 1024;
// The initial overload response carries a small, header-only 503 response.
pub(super) const RESET_PAYLOAD_HEADROOM: usize = 8 * 1024;

struct QosQueue<T> {
    items: VecDeque<T>,
    payload_bytes: usize,
}

pub(crate) enum QueuePop<T> {
    Empty,
    Blocked,
    Ready(T),
}

/// Strict 3-tier priority queue (`P0 > P1 > P2`) feeding a multiplexed connection writer.
pub struct QosScheduler<T> {
    queues: [CachePadded<Mutex<QosQueue<T>>>; 3],
    payload_len: fn(&T) -> usize,
    data_byte_limit: usize,
    non_empty_mask: CachePadded<AtomicU8>,
    closed: AtomicBool,
    notify: Notify,
    close_notify: Notify,
}

impl<T> Default for QosScheduler<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> QosScheduler<T> {
    pub fn new() -> Self {
        Self::with_payload_budget(usize::MAX, |_| 0)
    }

    pub(crate) fn with_payload_budget(
        data_byte_limit: usize,
        payload_len: fn(&T) -> usize,
    ) -> Self {
        Self {
            queues: std::array::from_fn(|_| {
                CachePadded::new(Mutex::new(QosQueue {
                    items: VecDeque::new(),
                    payload_bytes: 0,
                }))
            }),
            payload_len,
            data_byte_limit,
            non_empty_mask: CachePadded::new(AtomicU8::new(0)),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
            close_notify: Notify::new(),
        }
    }

    pub fn push(&self, tier: QosTier, item: T) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("RPC mux connection closed".into()));
        }
        let idx = tier as usize;
        let bit = 1u8 << idx;
        {
            let mut queue = self.queues[idx].lock();
            if self.closed.load(Ordering::Acquire) {
                return Err(Error::OutcomeUnknown("RPC mux connection closed".into()));
            }
            let bytes = self.payload_charge(tier, &item);
            if tier != QosTier::P0
                && (queue.items.len() >= MAX_QOS_DATA_QUEUE_LEN
                    || bytes > self.data_byte_limit.saturating_sub(queue.payload_bytes))
            {
                return Err(Error::ResourceExhausted(
                    format!("GJRPC01 {tier:?} send queue exhausted").into(),
                ));
            }
            queue.payload_bytes += bytes;
            queue.items.push_back(item);
            // Set the tier bit while holding its shard mutex so consumers cannot observe an empty mask.
            self.non_empty_mask.fetch_or(bit, Ordering::SeqCst);
        }
        self.notify.notify_one();
        Ok(())
    }

    /// Drop queued items matching `should_drop` on `tier` and enqueue a terminal reset frame,
    /// with bounded frame and byte headroom for `FIN|ERROR` resets.
    pub fn push_reset_replacing(
        &self,
        tier: QosTier,
        item: T,
        mut should_drop: impl FnMut(&T) -> bool,
    ) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("RPC mux connection closed".into()));
        }
        let idx = tier as usize;
        let bit = 1u8 << idx;
        {
            let mut queue = self.queues[idx].lock();
            if self.closed.load(Ordering::Acquire) {
                return Err(Error::OutcomeUnknown("RPC mux connection closed".into()));
            }
            let mut removed_bytes = 0;
            queue.items.retain(|existing| {
                let drop = should_drop(existing);
                if drop {
                    removed_bytes += self.payload_charge(tier, existing);
                }
                !drop
            });
            queue.payload_bytes -= removed_bytes;
            let bytes = self.payload_charge(tier, &item);
            let reset_limit = self.data_byte_limit.saturating_add(RESET_PAYLOAD_HEADROOM);
            if queue.items.len() >= MAX_QOS_DATA_QUEUE_LEN + EXTRA_RESET_SLOTS
                || bytes > reset_limit - queue.payload_bytes
            {
                if queue.items.is_empty() {
                    self.non_empty_mask.fetch_and(!bit, Ordering::SeqCst);
                }
                return Err(Error::ResourceExhausted(
                    format!("GJRPC01 {tier:?} reset queue exhausted").into(),
                ));
            }
            queue.payload_bytes += bytes;
            queue.items.push_back(item);
            self.non_empty_mask.fetch_or(bit, Ordering::SeqCst);
        }
        self.notify.notify_one();
        Ok(())
    }

    fn payload_charge(&self, tier: QosTier, item: &T) -> usize {
        if tier == QosTier::P0 {
            return 0;
        }
        (self.payload_len)(item)
    }

    #[cfg(test)]
    pub fn try_pop(&self) -> Option<T> {
        match self.try_pop_if(|_| true) {
            QueuePop::Ready(item) => Some(item),
            QueuePop::Empty | QueuePop::Blocked => None,
        }
    }

    /// Leave a blocked head queued so it retains its byte charge and can still be reset.
    pub(crate) fn try_pop_if(&self, ready: impl FnOnce(&T) -> bool) -> QueuePop<T> {
        loop {
            let mask = self.non_empty_mask.load(Ordering::SeqCst);
            if mask == 0 {
                return QueuePop::Empty;
            }
            for tier in [QosTier::P0, QosTier::P1, QosTier::P2] {
                let idx = tier as usize;
                let bit = 1u8 << idx;
                if (mask & bit) == 0 {
                    continue;
                }
                let mut queue = self.queues[idx].lock();
                let Some(head) = queue.items.front() else {
                    self.non_empty_mask.fetch_and(!bit, Ordering::SeqCst);
                    continue;
                };
                if !ready(head) {
                    return QueuePop::Blocked;
                }
                return self
                    .pop_front(tier, &mut queue)
                    .map_or(QueuePop::Empty, QueuePop::Ready);
            }
        }
    }

    fn pop_front(&self, tier: QosTier, queue: &mut QosQueue<T>) -> Option<T> {
        let item = queue.items.pop_front();
        if let Some(item) = &item {
            queue.payload_bytes -= self.payload_charge(tier, item);
        }
        if queue.items.is_empty() {
            self.non_empty_mask
                .fetch_and(!(1u8 << tier as usize), Ordering::SeqCst);
        }
        item
    }

    #[cfg(test)]
    pub fn try_pop_p0(&self) -> Option<T> {
        let bit = 1u8 << (QosTier::P0 as usize);
        if (self.non_empty_mask.load(Ordering::SeqCst) & bit) == 0 {
            return None;
        }
        let mut queue = self.queues[QosTier::P0 as usize].lock();
        self.pop_front(QosTier::P0, &mut queue)
    }

    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    pub async fn closed(&self) {
        loop {
            let notified = self.close_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
            self.close_notify.notify_waiters();
        }
    }

    /// The writer owns final teardown after a graceful drain or a write failure.
    pub(crate) fn close_and_discard(&self) {
        self.close();
        for (idx, queue) in self.queues.iter().enumerate() {
            let mut queue = queue.lock();
            queue.items.clear();
            queue.payload_bytes = 0;
            self.non_empty_mask
                .fetch_and(!(1u8 << idx), Ordering::SeqCst);
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

/// Credit-based flow-control gate integrating [`MemoryReserve`] and 4 KiB window permits.
///
/// Tracks receive buffer budget (`available_bytes`) so overloaded receivers refuse/stall
/// excess frames before OOM, and tracks peer send window (`send_window_bytes`) so senders
/// pause when the peer's advertised credit window hits 0 until replenished via `FLAG_CREDIT`.
pub struct CreditGate {
    max_window_bytes: usize,
    available_bytes: AtomicUsize,
    send_window_bytes: AtomicUsize,
    memory_reserve: Option<Arc<MemoryReserve>>,
    send_notify: Notify,
}

impl CreditGate {
    pub fn new(initial_window_bytes: usize, memory_reserve: Option<Arc<MemoryReserve>>) -> Self {
        let cap = initial_window_bytes.max(CREDIT_UNIT_BYTES);
        Self {
            max_window_bytes: cap,
            available_bytes: AtomicUsize::new(cap),
            send_window_bytes: AtomicUsize::new(cap),
            memory_reserve,
            send_notify: Notify::new(),
        }
    }

    #[cfg(test)]
    pub fn available_bytes(&self) -> usize {
        self.available_bytes.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub fn send_window_bytes(&self) -> usize {
        self.send_window_bytes.load(Ordering::Acquire)
    }

    /// Current receive credit window in 4 KiB units (clamped to `u16::MAX`).
    pub fn window_units(&self) -> u16 {
        let bytes = self.available_bytes.load(Ordering::Acquire);
        (bytes / CREDIT_UNIT_BYTES).min(usize::from(u16::MAX)) as u16
    }

    /// Whether a nonempty receive lease still holds window space.
    pub(crate) fn has_pending_receive(&self) -> bool {
        self.available_bytes.load(Ordering::Acquire) < self.max_window_bytes
    }

    /// Non-blocking attempt to reserve `bytes` from receive window + `MemoryReserve`.
    pub fn try_reserve(self: &Arc<Self>, bytes: usize) -> Result<CreditLease> {
        self.try_reserve_buffer(bytes, bytes)
    }

    /// Reserve payload credit and the capacity of its backing buffer.
    ///
    /// A pending ingress slab can subsequently append payload without making
    /// a new allocation or retaining a separate memory guard for every frame.
    pub(crate) fn try_reserve_buffer(
        self: &Arc<Self>,
        bytes: usize,
        capacity: usize,
    ) -> Result<CreditLease> {
        if bytes > capacity || capacity > self.max_window_bytes {
            return Err(Error::ResourceExhausted(
                "frame exceeds connection credit window".into(),
            ));
        }
        self.try_charge(bytes)?;
        let mem = match &self.memory_reserve {
            Some(reserve) if capacity > 0 => match reserve(capacity) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    self.release(bytes);
                    return Err(err);
                }
            },
            _ => None,
        };
        Ok(CreditLease {
            gate: (capacity > 0).then(|| self.clone()),
            bytes,
            capacity,
            _memory: mem,
        })
    }

    fn try_charge(&self, bytes: usize) -> Result<()> {
        let mut cur = self.available_bytes.load(Ordering::Acquire);
        loop {
            if cur < bytes {
                return Err(Error::ResourceExhausted(
                    "GJRPC01 receive credit window exhausted".into(),
                ));
            }
            match self.available_bytes.compare_exchange_weak(
                cur,
                cur - bytes,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Non-blocking attempt to deduct `bytes` from the peer's advertised send credit window.
    pub fn try_consume_send_credit(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let charge = bytes.min(self.max_window_bytes);
        let mut cur = self.send_window_bytes.load(Ordering::Acquire);
        while cur >= charge {
            match self.send_window_bytes.compare_exchange_weak(
                cur,
                cur - charge,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }

    pub fn send_credit_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.send_notify.notified()
    }

    /// Consume `bytes` from the peer's advertised send credit window (backpressure when 0).
    #[cfg(test)]
    pub async fn consume_send_credit(&self, bytes: usize, timeout: Duration) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.send_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.try_consume_send_credit(bytes) {
                return Ok(());
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(Error::OutcomeUnknown(
                    "GJRPC01 peer send credit window remained 0".into(),
                ));
            }
        }
    }

    /// Apply a peer's absolute `credit_window` advertisement (4 KiB units, clamped to `max_window_bytes`).
    pub fn grant_send_credit(&self, units: u16) {
        let advertised = usize::from(units)
            .saturating_mul(CREDIT_UNIT_BYTES)
            .min(self.max_window_bytes);
        self.send_window_bytes.store(advertised, Ordering::Release);
        if advertised > 0 {
            self.send_notify.notify_waiters();
        }
    }

    fn release(&self, bytes: usize) {
        if bytes > 0 {
            let mut cur = self.available_bytes.load(Ordering::Acquire);
            loop {
                let next = cur.saturating_add(bytes).min(self.max_window_bytes);
                match self.available_bytes.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }
}

/// RAII lease holding connection receive credit and optional [`MemoryReserve`] guard.
#[must_use = "CreditLease releases receive credit and memory reserve when dropped"]
pub struct CreditLease {
    gate: Option<Arc<CreditGate>>,
    bytes: usize,
    capacity: usize,
    _memory: Option<Box<dyn Send + Sync>>,
}

impl std::fmt::Debug for CreditLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreditLease")
            .field("bytes", &self.bytes)
            .field("has_memory_guard", &self._memory.is_some())
            .finish()
    }
}

impl CreditLease {
    /// Extend a lease within its already reserved backing buffer capacity.
    pub(crate) fn try_extend(&mut self, bytes: usize) -> Result<()> {
        if bytes > self.capacity - self.bytes {
            return Err(Error::ResourceExhausted(
                "receive buffer capacity exhausted".into(),
            ));
        }
        if bytes != 0 {
            let gate = self.gate.as_ref().ok_or_else(|| {
                Error::ResourceExhausted("receive buffer capacity exhausted".into())
            })?;
            gate.try_charge(bytes)?;
            self.bytes += bytes;
        }
        Ok(())
    }

    fn release_inner(&mut self) {
        let bytes = std::mem::take(&mut self.bytes);
        self._memory = None;
        if let Some(gate) = self.gate.take() {
            gate.release(bytes);
        }
    }
}

impl Drop for CreditLease {
    fn drop(&mut self) {
        self.release_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_tier_scheduler_bounds_and_bitmask_invariants() {
        for (route, tier) in [
            ("/v1/repl/quorum/replicate", QosTier::P0),
            ("/v1/repl/quorum/fence", QosTier::P0),
            ("/v1/repl/quorum/vote", QosTier::P0),
            ("/v1/agent/status", QosTier::P0),
            ("/v1/control", QosTier::P0),
            ("/v1/table/op", QosTier::P1),
            ("/v1/block", QosTier::P1),
            ("/v1/objects/write", QosTier::P1),
            ("/v1/files/read", QosTier::P1),
            ("/v1/catalog", QosTier::P1),
            ("/v1/agent/telemetry", QosTier::P2),
            ("/v1/table/admin", QosTier::P2),
        ] {
            assert_eq!(tier_for_route(route), tier);
        }

        let s = QosScheduler::new();
        assert_eq!(s.non_empty_mask.load(Ordering::SeqCst), 0);
        for (t, v) in [
            (QosTier::P2, "p2-a"),
            (QosTier::P2, "p2-b"),
            (QosTier::P1, "p1-a"),
            (QosTier::P0, "p0-a"),
            (QosTier::P1, "p1-b"),
            (QosTier::P0, "p0-b"),
        ] {
            s.push(t, v).unwrap();
        }
        assert_eq!(s.non_empty_mask.load(Ordering::SeqCst), 0b111);
        assert_eq!(s.try_pop_p0(), Some("p0-a"));
        assert_eq!(s.try_pop_p0(), Some("p0-b"));
        assert_eq!(s.try_pop_p0(), None);
        assert_eq!(s.non_empty_mask.load(Ordering::SeqCst), 0b110);
        let rest: Vec<_> = std::iter::from_fn(|| s.try_pop()).collect();
        assert_eq!(rest, vec!["p1-a", "p1-b", "p2-a", "p2-b"]);
        assert_eq!(s.non_empty_mask.load(Ordering::SeqCst), 0);

        let sb = QosScheduler::new();
        for i in 0..MAX_QOS_DATA_QUEUE_LEN {
            sb.push(QosTier::P1, i).unwrap();
            sb.push(QosTier::P2, i).unwrap();
        }
        assert!(matches!(
            sb.push(QosTier::P1, 9999),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            sb.push(QosTier::P2, 9999),
            Err(Error::ResourceExhausted(_))
        ));
        for i in 0..16 {
            sb.push(QosTier::P0, i).unwrap();
        }
        assert_eq!(sb.try_pop_p0(), Some(0));
        while sb.try_pop_p0().is_some() {}
        assert_eq!(sb.try_pop(), Some(0));
        sb.push(QosTier::P1, 9999).unwrap();
    }

    #[test]
    fn reset_replacement_charges_only_retained_payload() {
        let sched = QosScheduler::with_payload_budget(16, |item: &(u32, usize)| item.1);
        let tier = QosTier::P1;
        sched.push(tier, (1, 8)).unwrap();
        sched.push(tier, (2, 8)).unwrap();
        sched
            .push_reset_replacing(tier, (1, 2), |item| item.0 == 1)
            .unwrap();
        sched.push(tier, (3, 6)).unwrap();
        assert!(matches!(
            sched.push(tier, (4, 1)),
            Err(Error::ResourceExhausted(_))
        ));
        sched.push(QosTier::P0, (5, usize::MAX)).unwrap();
        assert_eq!(sched.try_pop(), Some((5, usize::MAX)));

        // A reset can use the reserved headroom, but cannot exceed it.
        sched
            .push_reset_replacing(tier, (4, RESET_PAYLOAD_HEADROOM), |_| false)
            .unwrap();
        assert!(matches!(
            sched.push_reset_replacing(tier, (5, 1), |_| false),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(sched.try_pop(), Some((2, 8)));
        assert_eq!(sched.try_pop(), Some((1, 2)));
        assert_eq!(sched.try_pop(), Some((3, 6)));
        assert_eq!(sched.try_pop(), Some((4, RESET_PAYLOAD_HEADROOM)));
        sched.push(tier, (6, 16)).unwrap();
        assert!(matches!(
            sched.push_reset_replacing(tier, (6, 17 + RESET_PAYLOAD_HEADROOM), |_| true),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(sched.non_empty_mask.load(Ordering::SeqCst), 0);
        sched.push(tier, (7, 16)).unwrap();

        sched.close_and_discard();
        assert!(sched.try_pop().is_none());
        assert_eq!(sched.queues[tier as usize].lock().payload_bytes, 0);
        assert!(matches!(
            sched.push(tier, (8, 1)),
            Err(Error::OutcomeUnknown(_))
        ));
    }

    #[tokio::test]
    async fn credit_gate_enforces_backpressure_memory_reserve_and_nonblocking_send() {
        let denied = Arc::new(AtomicBool::new(false));
        let dc = denied.clone();
        let res: Arc<MemoryReserve> = Arc::new(move |_| {
            if dc.load(Ordering::Acquire) {
                Err(Error::ResourceExhausted("full".into()))
            } else {
                Ok(Box::new(()))
            }
        });
        let gate = Arc::new(CreditGate::new(8192, Some(res)));
        let (l1, l2) = (
            gate.try_reserve(4096).unwrap(),
            gate.try_reserve(4096).unwrap(),
        );
        assert_eq!((gate.available_bytes(), gate.window_units()), (0, 0));
        assert!(matches!(
            gate.try_reserve(4096),
            Err(Error::ResourceExhausted(_))
        ));

        drop(l1);
        let restored = gate.try_reserve(4096).unwrap();
        drop((l2, restored));
        assert_eq!(gate.available_bytes(), 8192);

        denied.store(true, Ordering::Release);
        assert!(matches!(
            gate.try_reserve(4096),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(gate.available_bytes(), 8192);

        assert!(gate.try_consume_send_credit(0) && gate.try_consume_send_credit(4096));
        assert!(!gate.try_consume_send_credit(8192) && gate.try_consume_send_credit(4096));
        assert!(!gate.try_consume_send_credit(1) && gate.send_window_bytes() == 0);
        let gs = gate.clone();
        let s =
            tokio::spawn(async move { gs.consume_send_credit(4096, Duration::from_secs(2)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        gate.grant_send_credit(1);
        s.await.unwrap().unwrap();
    }

    #[test]
    fn qos_scheduler_concurrent_producers_and_consumers_never_lose_or_duplicate_items() {
        const TOTAL: usize = 6000;
        let (sched, done, popped) = (
            Arc::new(QosScheduler::new()),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let barrier = Arc::new(std::sync::Barrier::new(9));
        let seen: Vec<AtomicBool> = (0..TOTAL).map(|_| AtomicBool::new(false)).collect();
        std::thread::scope(|scope| {
            for (ti, tier) in [QosTier::P0, QosTier::P1, QosTier::P2]
                .into_iter()
                .enumerate()
            {
                for p in 0..2 {
                    let (s, d, b, base) = (
                        sched.clone(),
                        done.clone(),
                        barrier.clone(),
                        (ti * 2 + p) * 1000,
                    );
                    scope.spawn(move || {
                        b.wait();
                        for i in 0..1000 {
                            s.push(tier, base + i).unwrap();
                        }
                        d.fetch_add(1, Ordering::Release);
                    });
                }
            }
            for c in 0..3 {
                let (s, d, b, cnt, sr) = (
                    sched.clone(),
                    done.clone(),
                    barrier.clone(),
                    popped.clone(),
                    &seen,
                );
                scope.spawn(move || {
                    b.wait();
                    loop {
                        if let Some(id) = if c == 2 { s.try_pop_p0() } else { s.try_pop() } {
                            assert!(!sr[id].swap(true, Ordering::AcqRel));
                            cnt.fetch_add(1, Ordering::AcqRel);
                        } else if d.load(Ordering::Acquire) == 6 {
                            while let Some(rem) = s.try_pop() {
                                assert!(!sr[rem].swap(true, Ordering::AcqRel));
                                cnt.fetch_add(1, Ordering::AcqRel);
                            }
                            break;
                        } else {
                            std::thread::yield_now();
                        }
                    }
                });
            }
        });
        assert_eq!(popped.load(Ordering::Acquire), TOTAL);
        assert!(
            seen.iter().all(|f| f.load(Ordering::Acquire))
                && sched.non_empty_mask.load(Ordering::SeqCst) == 0
        );
    }

    #[test]
    fn a54_absolute_credit_window_prevents_drift_handles_zero_and_clamps_saturation() {
        let gate = Arc::new(CreditGate::new(CREDIT_UNIT_BYTES * 8, None));
        assert_eq!(gate.send_window_bytes(), CREDIT_UNIT_BYTES * 8);

        // Repeatedly advertising 1 unit must hold the send window at 4 KiB (no additive drift).
        for _ in 0..32 {
            gate.grant_send_credit(1);
            assert_eq!(gate.send_window_bytes(), CREDIT_UNIT_BYTES);
        }

        // Zero advertisement throttles send window to 0 immediately.
        gate.grant_send_credit(0);
        assert_eq!(gate.send_window_bytes(), 0);
        assert!(!gate.try_consume_send_credit(1));

        // Oversized advertisement clamps cleanly to max_window_bytes without wrap/overflow.
        gate.grant_send_credit(u16::MAX);
        assert_eq!(gate.send_window_bytes(), CREDIT_UNIT_BYTES * 8);

        // Releasing receive credit never exceeds max_window_bytes.
        let lease = gate.try_reserve(CREDIT_UNIT_BYTES).unwrap();
        gate.release(CREDIT_UNIT_BYTES * 100);
        assert_eq!(gate.available_bytes(), CREDIT_UNIT_BYTES * 8);
        std::mem::forget(lease);
    }
}
