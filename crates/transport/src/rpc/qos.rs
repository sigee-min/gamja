//! 3-tier deterministic QoS priority scheduler (`P0 > P1 > P2`) and `MemoryReserve`-backed
//! credit flow control for `GJRPC01` connections.

use super::frame::{CREDIT_UNIT_BYTES, QosTier, opcode};
use crate::server::{MemoryReserve, agent as agent_srv, routes};
use crate::wire;
use model::{CachePadded, Error, Result};
use parking_lot::Mutex;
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
    if path == agent_srv::PATH_ADMIN
        && wire_prefix.len() >= wire::REQUEST_MAGIC.len() + 3
        && &wire_prefix[..wire::REQUEST_MAGIC.len()] == wire::REQUEST_MAGIC
    {
        return agent_srv::admin_qos(wire_prefix[wire::REQUEST_MAGIC.len() + 2]);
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

    /// Current receive credit window in 4 KiB units (clamped to `u16::MAX`).
    pub fn window_units(&self) -> u16 {
        let bytes = self.available_bytes.load(Ordering::Acquire);
        (bytes / CREDIT_UNIT_BYTES).min(usize::from(u16::MAX)) as u16
    }

    #[cfg(test)]
    pub fn available_bytes(&self) -> usize {
        self.available_bytes.load(Ordering::Acquire)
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
