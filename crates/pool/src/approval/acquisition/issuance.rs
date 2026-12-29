//! A floor excludes missing ordinals only after their writers have finished.
//! Submissions share the encoded guard. Rollover never waits for that guard
//! while holding the issuer mutex, and projection never takes this mutex.
use super::*;
pub(in crate::approval) use contracts::slab::acquisition::FLOOR;
use contracts::slab::acquisition::Operation;
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
const WINDOW: u64 = 64;

#[derive(Default)]
pub(super) struct Issuer {
    window: Option<Window>,
    next: u64,
    guard: Arc<[u8]>,
    sweeping: bool,
    epoch: u64,
    slots: HashMap<[u8; 32], Slot>,
}

struct Slot {
    holder: Weak<[u8; 32]>,
    expires: Instant,
    number: u64,
    ordinals: Vec<Acquisition>,
    submitting: bool,
}

#[derive(Clone, Copy)]
struct Window {
    shard: u32,
    term: u64,
    start: u64,
    salt: [u8; 16],
}
impl Window {
    fn encode(self) -> Vec<u8> {
        model::binary::seal_blake3_frame(
            FLOOR,
            &[
                self.shard.to_be_bytes().as_slice(),
                &self.term.to_be_bytes(),
                &self.start.to_be_bytes(),
                &self.salt,
            ]
            .concat(),
        )
    }
    fn decode(raw: &[u8]) -> Result<Self> {
        use model::binary::{BinaryReader, verify_blake3_frame};
        let mut r = BinaryReader::new(verify_blake3_frame(raw, FLOOR, 36)?, "issuance");
        let window = Self {
            shard: r.read_u32_be()?,
            term: r.read_u64_be()?,
            start: r.read_u64_be()?,
            salt: r.read_bytes()?,
        };
        r.finish()?;
        if window.start == 0 || window.start.checked_add(WINDOW).is_none() {
            return Err(Error::corruption("invalid acquisition window"));
        }
        Ok(window)
    }
    fn operation(self, n: u64) -> [u8; 32] {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&self.shard.to_be_bytes());
        id[4..8].copy_from_slice(b"ORD1");
        id[8..16].copy_from_slice(&self.term.to_be_bytes());
        id[16..24].copy_from_slice(&n.to_be_bytes());
        let binding = ChunkId::from_bytes(&[&self.salt[..], &id[..24]].concat());
        id[24..].copy_from_slice(&binding.0[..8]);
        id
    }
    fn closed(self, id: Acquisition) -> bool {
        let ([_, term, sequence, _], _) = id.operation.as_chunks::<8>() else {
            return false;
        };
        let n = u64::from_be_bytes(*sequence);
        let term = u64::from_be_bytes(*term);
        n > 0
            && n < self.start
            && term <= self.term
            && Self { term, ..self }.operation(n) == id.operation
    }
}

fn busy() -> Error {
    Error::conflict("acquisition window busy; retry")
}
impl Slot {
    fn active(&self) -> bool {
        self.holder.strong_count() != 0 && Instant::now() < self.expires
    }
}
impl Runtime {
    pub(super) fn recover_window(&self, term: AuthorityTerm) -> Result<()> {
        if self.pool().blob.fabric().is_none() {
            return Ok(());
        }
        let mut issuer = self.table_acquisitions.issuer.lock();
        if let Some(window) = issuer.window
            && issuer.epoch == term.0
        {
            return self.drain_pages(&mut issuer, window, term);
        }
        let snapshot = self.pool().store.snapshot()?;
        let previous = snapshot.get_with(FLOOR, Window::decode)?;
        let mut window = Window {
            shard: self.shard_id(),
            term: term.0,
            start: 1,
            salt: [0; 16],
        };
        if let Some(old) = previous {
            if old.shard != window.shard || (term.0 != 0 && old.term > term.0) {
                return Err(conflict());
            }
            window.term = old.term.max(term.0);
            window.start = old.start + WINDOW;
            window.salt = old.salt;
        } else {
            getrandom::fill(&mut window.salt).map_err(Error::backend)?;
        }
        let sweeping = self.write_page(previous, window, term)?;
        *issuer = Issuer {
            window: Some(window),
            guard: window.encode().into(),
            epoch: term.0,
            next: window.start,
            slots: HashMap::new(),
            sweeping,
        };
        self.drain_pages(&mut issuer, window, term)
    }
    fn drain_pages(&self, issuer: &mut Issuer, window: Window, term: AuthorityTerm) -> Result<()> {
        while issuer.sweeping {
            issuer.sweeping = self.write_page(Some(window), window, term)?;
        }
        Ok(())
    }
    fn write_page(
        &self,
        previous: Option<Window>,
        window: Window,
        term: AuthorityTerm,
    ) -> Result<bool> {
        window.start.checked_add(WINDOW).ok_or_else(conflict)?;
        let store = &self.pool().store;
        let fabric = self.pool().blob.fabric().ok_or_else(conflict)?;
        let before = previous.map(Window::encode);
        let after = window.encode();
        let guard = before
            .as_ref()
            .map_or(Op::AssertAbsent(FLOOR), |v| Op::AssertEq(FLOOR, v));
        let mut closed = Vec::new();
        let snapshot = store.snapshot()?;
        for token in fabric.terminal_page(window.shard, window.start) {
            let k = [PREFIX, &token].concat();
            let Some(v) = snapshot.get(&k)? else {
                fabric.removed_receipt(token);
                continue;
            };
            let Receipt(id, state) = Receipt::decode(&k, &v)?;
            if !window.closed(id) || !matches!(state, State::Retired(..) | State::Abandoned(_)) {
                return Err(conflict());
            }
            closed.push((k, v));
        }
        let mut ops = vec![guard, Op::Put(FLOOR, &after)];
        for (k, v) in &closed {
            ops.extend([Op::AssertEq(k, v), Op::Delete(k)]);
        }
        let encoded = encode_tkv1_ops(ops, 512)?;
        let batch = table_kv::ValidatedTableKvBatch::acquisition(store, encoded.into(), term)?;
        self.submit_kv_batch(0, batch)?.ok_or_else(conflict)?;
        Ok(!fabric.terminal_page(window.shard, window.start).is_empty())
    }
    pub(super) fn reserve_operation(&self, epoch: u64) -> Result<Operation> {
        if self.authority()?.1 != epoch {
            return Err(conflict());
        }
        let until = Instant::now() + Duration::from_millis(100);
        loop {
            let mut issuer = self
                .table_acquisitions
                .issuer
                .try_lock_until(until)
                .ok_or_else(busy)?;
            let mut window = issuer.window.ok_or_else(conflict)?;
            if issuer.epoch != epoch {
                return Err(conflict());
            }
            self.drain_pages(&mut issuer, window, AuthorityTerm(epoch))?;
            if issuer.next == window.start + WINDOW {
                let now = Instant::now();
                issuer
                    .slots
                    .retain(|_, s| s.holder.strong_count() > 0 && now < s.expires);
                let start = issuer
                    .slots
                    .values()
                    .map(|s| s.number)
                    .min()
                    .unwrap_or(issuer.next);
                if start == window.start || Arc::strong_count(&issuer.guard) > 1 {
                    drop(issuer);
                    if now >= until {
                        return Err(busy());
                    }
                    #[allow(clippy::disallowed_methods)]
                    // Synchronous backoff outside the issuer mutex.
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                let old = window;
                window.start = start;
                // Admit one writer after the first durable page. The next
                // reservation or recovery drains the remainder before issuing.
                issuer.sweeping = self.write_page(Some(old), window, AuthorityTerm(epoch))?;
                issuer.window = Some(window);
                issuer.guard = window.encode().into();
            }
            let number = issuer.next;
            let id = Arc::new(window.operation(number));
            issuer.next += 1;
            issuer.slots.insert(
                *id,
                Slot {
                    number,
                    holder: Arc::downgrade(&id),
                    expires: Instant::now() + Duration::from_secs(120),
                    ordinals: Vec::new(),
                    submitting: false,
                },
            );
            return Ok(id);
        }
    }
    pub(super) fn resume_operation(
        &self,
        epoch: u64,
        operation: [u8; 32],
    ) -> Result<Option<Operation>> {
        if self.authority()?.1 != epoch {
            return Err(conflict());
        }
        let issuer = self.table_acquisitions.issuer.lock();
        Ok(issuer
            .slots
            .get(&operation)
            .filter(|s| Instant::now() < s.expires)
            .and_then(|s| s.holder.upgrade()))
    }
    pub(super) fn finish_operation(&self, operation: [u8; 32]) {
        self.table_acquisitions
            .issuer
            .lock()
            .slots
            .remove(&operation);
    }
    pub(super) fn issued_window(&self, epoch: u64, operation: [u8; 32]) -> Result<Arc<[u8]>> {
        let issuer = self.table_acquisitions.issuer.lock();
        if issuer.epoch != epoch || !issuer.slots.get(&operation).is_some_and(Slot::active) {
            return Err(conflict());
        }
        Ok(issuer.guard.clone())
    }
    pub(super) fn stage(
        &self,
        epoch: u64,
        id: Acquisition,
        put: impl FnOnce(
            &SlabFabric,
            &mut dyn FnMut(ExtentPtr) -> Result<ExtentPtr>,
        ) -> Result<ExtentPtr>,
    ) -> Result<ExtentPtr> {
        let fabric = self.fence_acquisition(AuthorityTerm(epoch), id)?;
        let k = key(id);
        if let Some(receipt) = self
            .pool()
            .store
            .snapshot()?
            .get_with(&k, |v| Receipt::decode(&k, v))?
        {
            return match receipt {
                Receipt(bound, State::Committed(ptr, _)) if bound == id => Ok(ptr),
                _ => Err(conflict()),
            };
        }
        let mut issuer = self.table_acquisitions.issuer.lock();
        if issuer.epoch != epoch {
            return Err(conflict());
        }
        let slot = issuer.slots.get_mut(&id.operation).ok_or_else(conflict)?;
        if !slot.active() {
            return Err(conflict());
        }
        if let Some(bound) = slot.ordinals.get(id.ordinal as usize) {
            if *bound != id {
                return Err(conflict());
            }
            return fabric.acquisition_marker(&id.token()).ok_or_else(conflict);
        }
        if slot.submitting || id.ordinal as usize != slot.ordinals.len() {
            return Err(conflict());
        }
        if slot.ordinals.len() >= self.pool().store.limits().write_limit().operations {
            return Err(Error::ResourceExhausted("acquisition ordinal limit".into()));
        }
        slot.ordinals.push(id);
        drop(issuer);
        // Never block sealing on network I/O. Recheck the reservation under
        // the issuer lock at the only point that can install a local hold.
        put(fabric, &mut |ptr| {
            let issuer = self.table_acquisitions.issuer.lock();
            if !issuer.slots.get(&id.operation).is_some_and(Slot::active) {
                return Err(conflict());
            }
            self.fence_acquisition(AuthorityTerm(epoch), id)?
                .hold_unreceipted(id.token(), ptr)?;
            Ok(ptr)
        })
    }
    pub(super) fn check_stage(
        &self,
        term: AuthorityTerm,
        id: Acquisition,
        ptr: ExtentPtr,
        guard: &mut Option<Arc<[u8]>>,
    ) -> Result<()> {
        let mut issuer = self.table_acquisitions.issuer.lock();
        if issuer.epoch != term.0 {
            return Err(conflict());
        }
        let window = issuer.guard.clone();
        let slot = issuer.slots.get_mut(&id.operation).ok_or_else(conflict)?;
        if !slot.active()
            || slot.ordinals.get(id.ordinal as usize) != Some(&id)
            || self
                .fence_acquisition(term, id)?
                .acquisition_marker(&id.token())
                != Some(ptr)
            || guard.as_ref().is_some_and(|v| *v != window)
        {
            return Err(conflict());
        }
        slot.submitting = true;
        *guard = Some(window);
        Ok(())
    }
    pub(super) fn sealed(snapshot: &volume::Snapshot, id: Acquisition) -> Result<bool> {
        Ok(snapshot
            .get_with(FLOOR, Window::decode)?
            .is_some_and(|w| w.closed(id)))
    }
}

pub(in crate::approval) fn reconcile(store: &Store, fabric: &SlabFabric) -> Result<()> {
    let Some(w) = store.read_projection_value(FLOOR, Window::decode)? else {
        return Ok(());
    };
    fabric.reconcile_issuance(w.shard, w.start, |token| {
        let ledger = [PREFIX, token].concat();
        Ok(store
            .read_projection_value(&ledger, |v| Receipt::decode(&ledger, v))?
            .is_some())
    })
}
