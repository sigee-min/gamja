//! Watch ownership inventory: committed CR snapshots, Secret reference edges,
//! live namespace membership epochs, init catchup, staged relists, and per-CR retry backoff.

use super::watch::{NamespaceSyncState, NamespaceWatchPair};
use kube::{api::DynamicObject, core::ApiResource};
use kube_runtime::reflector::ObjectRef;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ops::Bound,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;

/// Maximum namespace watch pairs concurrently performing their initial LIST/snapshot.
/// Long-lived active streams never hold an admission slot.
pub(super) const MAX_CONCURRENT_INIT_PAIRS: usize = 8;
/// Maximum new namespace watch pairs admitted in a single scheduler poll turn
/// so startup bursts yield promptly to primary watch and already-active streams.
pub(super) const MAX_STARTS_PER_TURN: usize = 4;
/// Bound on coalesced namespace invalidation hints before switching to a resumable
/// ordered sweep, and maximum keys, diff entries, dependent edges, or new pending
/// references processed per outer scheduler poll turn.
pub(super) const MAX_DIRTY_NAMESPACES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RelatedKind {
    Secret = 0,
    ConfigMap = 1,
}

impl RelatedKind {
    pub(super) const ALL: [Self; 2] = [Self::Secret, Self::ConfigMap];
    pub(super) const ALL_BITS: u8 = Self::Secret.bit() | Self::ConfigMap.bit();

    pub(super) const fn idx(self) -> usize {
        self as usize
    }

    pub(super) const fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// Canonical identity key for a watched custom resource.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct CrKey {
    pub(super) namespace: String,
    pub(super) kind: &'static str,
    pub(super) name: String,
}

/// Committed watch ownership snapshot for one custom resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CrEntry {
    pub(super) uid: String,
    pub(super) birth_gen: u64,
    pub(super) secrets: BTreeSet<String>,
    pub(super) trigger_hash: Option<u64>,
}

impl CrEntry {
    fn same_snapshot(&self, other: &Self) -> bool {
        self.uid == other.uid
            && self.secrets == other.secrets
            && self.trigger_hash == other.trigger_hash
    }
}

#[derive(Clone, Debug)]
pub(super) struct LiveNs {
    pub(super) epoch: u64,
    pub(super) init: Arc<AtomicU8>,
}

#[derive(Clone, Copy, Debug)]
struct DelayEntry {
    birth_gen: u64,
    secs: u64,
}

type SecretRefs = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

#[derive(Clone, Copy)]
pub(super) struct PollBudget {
    pub(super) units: usize,
    pub(super) refs: usize,
}

impl PollBudget {
    pub(super) fn new() -> Self {
        Self {
            units: MAX_DIRTY_NAMESPACES,
            refs: MAX_DIRTY_NAMESPACES,
        }
    }

    pub(super) fn exhausted(self) -> bool {
        self.units == 0 || self.refs == 0
    }
}

pub(super) struct RefBatch<'a> {
    pub(super) gvk: &'a ApiResource,
    pub(super) budget: &'a mut PollBudget,
    pub(super) out: &'a mut VecDeque<ObjectRef<DynamicObject>>,
}

impl RefBatch<'_> {
    pub(super) fn push(&mut self, ns: &str, name: &str) {
        self.out
            .push_back(ObjectRef::new_with(name, self.gvk.clone()).within(ns));
        self.budget.refs -= 1;
    }
}

pub(super) fn after_cursor(cursor: Option<&str>) -> (Bound<&str>, Bound<&str>) {
    match cursor {
        Some(k) => (Bound::Excluded(k), Bound::Unbounded),
        None => (Bound::Unbounded, Bound::Unbounded),
    }
}

pub(super) fn take_at<'a, V>(
    it: &mut std::iter::Peekable<std::collections::btree_map::Range<'a, String, V>>,
    key: &str,
) -> Option<&'a V> {
    it.next_if(|(k, _)| k.as_str() == key).map(|(_, v)| v)
}

fn update_secret_edges(
    secret_refs: &mut SecretRefs,
    ns: &str,
    name: &str,
    old: &BTreeSet<String>,
    new: &BTreeSet<String>,
) {
    if old == new {
        return;
    }
    for secret in old.difference(new) {
        if let Some(by_secret) = secret_refs.get_mut(ns) {
            if let Some(crs) = by_secret.get_mut(secret) {
                crs.remove(name);
                if crs.is_empty() {
                    by_secret.remove(secret);
                }
            }
            if by_secret.is_empty() {
                secret_refs.remove(ns);
            }
        }
    }
    for secret in new.difference(old) {
        if !secret_refs.contains_key(ns) {
            secret_refs.insert(ns.to_owned(), BTreeMap::new());
        }
        if let Some(by_secret) = secret_refs.get_mut(ns) {
            if !by_secret.contains_key(secret) {
                by_secret.insert(secret.to_owned(), BTreeSet::new());
            }
            if let Some(crs) = by_secret.get_mut(secret) {
                crs.insert(name.to_owned());
            }
        }
    }
}

pub(super) struct StagedRelist {
    base_gen: u64,
    next_ns_epoch: u64,
    next_birth_gen: u64,
    committed: BTreeMap<CrKey, CrEntry>,
    secret_refs: SecretRefs,
    changed: BTreeMap<CrKey, DynamicObject>,
    live_namespaces: BTreeMap<String, LiveNs>,
    matched_existing_ns: usize,
    ns_added: bool,
}

fn namespace_empty(committed: &BTreeMap<CrKey, CrEntry>, ns: &str) -> bool {
    let probe = CrKey {
        namespace: ns.to_owned(),
        kind: "",
        name: String::new(),
    };
    committed
        .range(&probe..)
        .next()
        .is_none_or(|(k, _)| k.namespace != ns)
}

struct NamespaceInitState {
    epoch: u64,
    catchup: [BTreeMap<String, String>; 2],
}

pub(super) fn defer_drop<T: Send + 'static>(value: T) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(move || drop(value));
    }
}

fn prune_map_step<K: Ord + Clone, V>(
    map: &mut BTreeMap<K, V>,
    cursor: &mut Option<Option<K>>,
    budget: &mut usize,
    keep: impl Fn(&K, &V) -> bool,
) {
    let Some(pos) = cursor.as_mut() else {
        return;
    };
    if *budget == 0 {
        return;
    }
    let bound = match pos.as_ref() {
        Some(k) => (Bound::Excluded(k), Bound::Unbounded),
        None => (Bound::Unbounded, Bound::Unbounded),
    };
    let mut remove = Vec::new();
    let mut last = None;
    let mut exhausted = true;
    for (k, v) in map.range(bound) {
        if *budget == 0 {
            exhausted = false;
            break;
        }
        *budget -= 1;
        last = Some(k.clone());
        if !keep(k, v) {
            remove.push(k.clone());
        }
    }
    for k in remove {
        map.remove(&k);
    }
    if exhausted {
        *cursor = None;
    } else {
        *pos = last;
    }
}

#[derive(Default)]
pub(super) struct InventoryInner {
    generation: u64,
    next_ns_epoch: u64,
    next_birth_gen: u64,
    committed: BTreeMap<CrKey, CrEntry>,
    secret_refs: SecretRefs,
    pub(super) live_namespaces: BTreeMap<String, LiveNs>,
    ns_init: BTreeMap<String, NamespaceInitState>,
    dirty_namespaces: BTreeSet<String>,
    dirty_overflow: bool,
    delays: BTreeMap<CrKey, DelayEntry>,
    prune_delays: Option<Option<CrKey>>,
    prune_ns_init: Option<Option<String>>,
}

impl InventoryInner {
    fn mark_dirty(&mut self, ns: &str) {
        if self.dirty_overflow || self.dirty_namespaces.contains(ns) {
            return;
        }
        if self.dirty_namespaces.len() >= MAX_DIRTY_NAMESPACES {
            self.dirty_namespaces.clear();
            self.dirty_overflow = true;
            return;
        }
        self.dirty_namespaces.insert(ns.to_owned());
    }

    fn mark_dirty_all(&mut self) {
        self.dirty_namespaces.clear();
        self.dirty_overflow = true;
    }

    fn activate_namespace(&mut self, ns: &str) -> bool {
        if self.live_namespaces.contains_key(ns) {
            return false;
        }
        self.next_ns_epoch = self.next_ns_epoch.wrapping_add(1);
        let epoch = self.next_ns_epoch;
        self.live_namespaces.insert(
            ns.to_owned(),
            LiveNs {
                epoch,
                init: Arc::new(AtomicU8::new(0)),
            },
        );
        self.mark_dirty(ns);
        true
    }

    fn clear_delay(&mut self, key: &CrKey, birth_gen: u64) {
        if self
            .delays
            .get(key)
            .is_some_and(|d| d.birth_gen == birth_gen)
        {
            self.delays.remove(key);
        }
    }

    fn apply_live(&mut self, key: CrKey, mut entry: CrEntry) -> (bool, bool) {
        let next_gen = self.next_birth_gen.wrapping_add(1);
        if let Some(cur) = self.committed.get_mut(&key) {
            if cur.same_snapshot(&entry) {
                return (false, false);
            }
            let replaced_gen = (cur.uid != entry.uid).then_some(cur.birth_gen);
            if replaced_gen.is_some() {
                entry.birth_gen = next_gen;
                self.next_birth_gen = next_gen;
            } else {
                entry.birth_gen = cur.birth_gen;
            }
            update_secret_edges(
                &mut self.secret_refs,
                &key.namespace,
                &key.name,
                &cur.secrets,
                &entry.secrets,
            );
            *cur = entry;
            if let Some(old_gen) = replaced_gen {
                self.clear_delay(&key, old_gen);
            }
            self.generation = self.generation.wrapping_add(1);
            return (true, false);
        }
        entry.birth_gen = next_gen;
        self.next_birth_gen = next_gen;
        if !entry.secrets.is_empty() {
            update_secret_edges(
                &mut self.secret_refs,
                &key.namespace,
                &key.name,
                &BTreeSet::new(),
                &entry.secrets,
            );
        }
        let ns_changed = self.activate_namespace(&key.namespace);
        self.committed.insert(key, entry);
        self.generation = self.generation.wrapping_add(1);
        (true, ns_changed)
    }

    fn delete_live(&mut self, key: &CrKey, uid: &str) -> bool {
        if self.committed.get(key).is_none_or(|cur| cur.uid != uid) {
            return false;
        }
        let Some((owned_key, old)) = self.committed.remove_entry(key) else {
            return false;
        };
        if !old.secrets.is_empty() {
            update_secret_edges(
                &mut self.secret_refs,
                &owned_key.namespace,
                &owned_key.name,
                &old.secrets,
                &BTreeSet::new(),
            );
        }
        self.clear_delay(&owned_key, old.birth_gen);
        self.generation = self.generation.wrapping_add(1);
        let removed = namespace_empty(&self.committed, &owned_key.namespace)
            && self.live_namespaces.remove(&owned_key.namespace).is_some();
        if removed {
            self.ns_init.remove(&owned_key.namespace);
            self.mark_dirty(&owned_key.namespace);
        }
        removed
    }
}

/// Shared watch ownership inventory tracking committed CR identities, Secret reference edges,
/// live namespace membership epochs, staged relists, and per-CR retry backoff.
#[derive(Clone)]
pub(super) struct WatchInventory {
    pub(super) inner: Arc<parking_lot::RwLock<InventoryInner>>,
    wakeup: watch::Sender<u64>,
}

impl WatchInventory {
    pub(super) fn new() -> (Self, watch::Receiver<u64>) {
        let (wakeup, rx) = watch::channel(0u64);
        (
            Self {
                inner: Arc::new(parking_lot::RwLock::new(InventoryInner::default())),
                wakeup,
            },
            rx,
        )
    }

    fn notify_membership(&self) {
        self.wakeup.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub(super) fn begin_relist(&self) -> StagedRelist {
        let inner = self.inner.read();
        StagedRelist {
            base_gen: inner.generation,
            next_ns_epoch: inner.next_ns_epoch,
            next_birth_gen: inner.next_birth_gen,
            committed: BTreeMap::new(),
            secret_refs: SecretRefs::new(),
            changed: BTreeMap::new(),
            live_namespaces: BTreeMap::new(),
            matched_existing_ns: 0,
            ns_added: false,
        }
    }

    pub(super) fn stage_apply(
        &self,
        staged: &mut StagedRelist,
        key: CrKey,
        mut entry: CrEntry,
        obj: DynamicObject,
    ) -> bool {
        let had_staged = staged.committed.contains_key(&key);
        let had_staged_ns = staged.live_namespaces.contains_key(&key.namespace);
        let (stale, changed, is_new_ns_match, prev_live_ns, prev_birth_gen) = {
            let inner = self.inner.read();
            if inner.generation != staged.base_gen {
                (true, false, false, None, None)
            } else {
                let prev_committed = inner.committed.get(&key);
                let changed = prev_committed.is_none_or(|prev| !prev.same_snapshot(&entry));
                let prev_live_ns = (!had_staged_ns)
                    .then(|| inner.live_namespaces.get(&key.namespace).cloned())
                    .flatten();
                let is_new_ns_match = !had_staged_ns && prev_live_ns.is_some();
                let prev_birth_gen = prev_committed
                    .filter(|prev| prev.uid == entry.uid)
                    .map(|prev| prev.birth_gen);
                (
                    false,
                    changed,
                    is_new_ns_match,
                    prev_live_ns,
                    prev_birth_gen,
                )
            }
        };
        if stale {
            return false;
        }
        if !had_staged_ns {
            let live = prev_live_ns.unwrap_or_else(|| {
                staged.next_ns_epoch = staged.next_ns_epoch.wrapping_add(1);
                staged.ns_added = true;
                LiveNs {
                    epoch: staged.next_ns_epoch,
                    init: Arc::new(AtomicU8::new(0)),
                }
            });
            staged.live_namespaces.insert(key.namespace.clone(), live);
            staged.matched_existing_ns += usize::from(is_new_ns_match);
        }
        entry.birth_gen = prev_birth_gen.unwrap_or_else(|| {
            staged.next_birth_gen = staged.next_birth_gen.wrapping_add(1);
            staged.next_birth_gen
        });
        if changed {
            staged.changed.insert(key.clone(), obj);
        } else if had_staged {
            staged.changed.remove(&key);
        }
        let empty = BTreeSet::new();
        let prev_secrets = staged.committed.get(&key).map(|prev| &prev.secrets);
        if prev_secrets.map_or(!entry.secrets.is_empty(), |prev| prev != &entry.secrets) {
            update_secret_edges(
                &mut staged.secret_refs,
                &key.namespace,
                &key.name,
                prev_secrets.unwrap_or(&empty),
                &entry.secrets,
            );
        }
        staged.committed.insert(key, entry);
        true
    }

    pub(super) fn publish_relist(
        &self,
        staged: StagedRelist,
    ) -> Option<(BTreeMap<CrKey, DynamicObject>, bool)> {
        let mut inner = self.inner.write();
        if inner.generation != staged.base_gen {
            drop(inner);
            defer_drop(staged);
            return None;
        }
        let ns_dropped = staged.matched_existing_ns != inner.live_namespaces.len();
        let ns_changed = staged.ns_added || ns_dropped;
        inner.generation = staged.base_gen.wrapping_add(1);
        inner.next_ns_epoch = inner.next_ns_epoch.max(staged.next_ns_epoch);
        inner.next_birth_gen = inner.next_birth_gen.max(staged.next_birth_gen);
        let old_committed = std::mem::replace(&mut inner.committed, staged.committed);
        let old_secret_refs = std::mem::replace(&mut inner.secret_refs, staged.secret_refs);
        let old_live_ns = std::mem::replace(&mut inner.live_namespaces, staged.live_namespaces);
        let old_dirty = ns_changed.then(|| {
            inner.dirty_overflow = true;
            std::mem::take(&mut inner.dirty_namespaces)
        });
        if !inner.delays.is_empty() {
            inner.prune_delays = Some(None);
        }
        if !inner.ns_init.is_empty() {
            inner.prune_ns_init = Some(None);
        }
        let needs_prune = inner.prune_delays.is_some() || inner.prune_ns_init.is_some();
        drop(inner);
        if ns_changed {
            self.notify_membership();
        }
        defer_drop((old_committed, old_secret_refs, old_live_ns, old_dirty));
        Some((staged.changed, needs_prune))
    }

    pub(super) fn step_prune(&self, mut budget: usize) -> bool {
        let mut inner = self.inner.write();
        let InventoryInner {
            committed,
            live_namespaces,
            delays,
            ns_init,
            prune_delays,
            prune_ns_init,
            ..
        } = &mut *inner;
        prune_map_step(delays, prune_delays, &mut budget, |k, d| {
            committed
                .get(k)
                .is_some_and(|cur| cur.birth_gen == d.birth_gen)
        });
        prune_map_step(ns_init, prune_ns_init, &mut budget, |ns, state| {
            live_namespaces
                .get(ns)
                .is_some_and(|live| live.epoch == state.epoch)
        });
        prune_delays.is_some() || prune_ns_init.is_some()
    }

    pub(super) fn apply_live(&self, key: CrKey, entry: CrEntry) -> bool {
        let (wake, ns_changed) = self.inner.write().apply_live(key, entry);
        if ns_changed {
            self.notify_membership();
        }
        wake
    }

    pub(super) fn delete_live(&self, key: &CrKey, uid: &str) {
        if self.inner.write().delete_live(key, uid) {
            self.notify_membership();
        }
    }

    pub(super) fn should_apply_delete(&self, key: &CrKey, uid: &str) -> bool {
        self.inner
            .read()
            .committed
            .get(key)
            .is_some_and(|cur| cur.uid == uid)
    }

    pub(super) fn begin_reconcile(&self, key: &CrKey, uid: &str) -> Option<(u64, u8)> {
        let inner = self.inner.read();
        if inner.committed.get(key).is_none_or(|cur| cur.uid != uid) {
            return None;
        }
        let live = inner.live_namespaces.get(&key.namespace)?;
        Some((live.epoch, live.init.load(Ordering::Relaxed)))
    }

    pub(super) fn finish_reconcile_ok(
        &self,
        key: &CrKey,
        uid: &str,
        (epoch, start_done): (u64, u8),
        watch_owned_secrets: bool,
    ) -> Option<bool> {
        let mut inner = self.inner.write();
        let cur = inner.committed.get(key).filter(|cur| cur.uid == uid)?;
        let birth_gen = cur.birth_gen;
        let has_secret_refs = !cur.secrets.is_empty();
        inner.clear_delay(key, birth_gen);
        if start_done == RelatedKind::ALL_BITS {
            return Some(false);
        }
        let Some(live) = inner
            .live_namespaces
            .get(&key.namespace)
            .filter(|live| live.epoch == epoch)
        else {
            return Some(false);
        };
        let cur_done = live.init.load(Ordering::Relaxed);
        let relevant = RelatedKind::ConfigMap.bit()
            | if watch_owned_secrets || has_secret_refs {
                RelatedKind::Secret.bit()
            } else {
                0
            };
        let missed = relevant & !start_done;
        if missed == 0 {
            return Some(false);
        }
        let already_finished = missed & cur_done;
        let still_pending = missed & !cur_done;
        if still_pending != 0 {
            let needs_reset = inner
                .ns_init
                .get(&key.namespace)
                .is_none_or(|s| s.epoch != epoch);
            if needs_reset {
                inner.ns_init.insert(
                    key.namespace.clone(),
                    NamespaceInitState {
                        epoch,
                        catchup: Default::default(),
                    },
                );
            }
            if let Some(state) = inner
                .ns_init
                .get_mut(&key.namespace)
                .filter(|s| s.epoch == epoch)
            {
                for rel in RelatedKind::ALL {
                    if still_pending & rel.bit() != 0 {
                        state.catchup[rel.idx()].insert(key.name.clone(), uid.to_owned());
                    }
                }
            }
        }
        Some(already_finished != 0)
    }

    pub(super) fn take_init_catchup(
        &self,
        ns: &str,
        epoch: u64,
        rel: RelatedKind,
        kind: &'static str,
        batch: &mut RefBatch<'_>,
    ) -> Option<bool> {
        let mut inner = self.inner.write();
        let InventoryInner {
            committed,
            live_namespaces,
            ns_init,
            ..
        } = &mut *inner;
        let live = live_namespaces.get(ns).filter(|l| l.epoch == epoch)?;
        let cur_done = live.init.load(Ordering::Relaxed) | rel.bit();
        live.init.store(cur_done, Ordering::Relaxed);
        let Some(state) = ns_init.get_mut(ns).filter(|s| s.epoch == epoch) else {
            return Some(false);
        };
        let q = &mut state.catchup[rel.idx()];
        while !batch.budget.exhausted() {
            let Some((name, uid)) = q.pop_first() else {
                break;
            };
            batch.budget.units -= 1;
            let key = CrKey {
                namespace: ns.to_owned(),
                kind,
                name,
            };
            if committed.get(&key).is_some_and(|c| c.uid == uid) {
                batch.push(ns, &key.name);
            }
        }
        let has_more = !q.is_empty();
        if cur_done == RelatedKind::ALL_BITS && state.catchup.iter().all(BTreeMap::is_empty) {
            ns_init.remove(ns);
        }
        Some(has_more)
    }

    pub(super) fn take_secret_refs_batch(
        &self,
        ns: &str,
        epoch: u64,
        secret: &str,
        cursor: Option<&str>,
        batch: &mut RefBatch<'_>,
    ) -> Option<(Option<String>, bool)> {
        let inner = self.inner.read();
        if inner
            .live_namespaces
            .get(ns)
            .is_none_or(|live| live.epoch != epoch)
        {
            return None;
        }
        let Some(crs) = inner.secret_refs.get(ns).and_then(|m| m.get(secret)) else {
            return Some((None, false));
        };
        let max_count = batch.budget.units.min(batch.budget.refs);
        if max_count == 0 {
            return Some((cursor.map(str::to_owned), true));
        }
        let mut last: Option<&str> = None;
        let mut count = 0;
        for name in crs.range::<str, _>(after_cursor(cursor)) {
            if count >= max_count {
                batch.budget.units -= count;
                return Some((last.map(str::to_owned), true));
            }
            batch.push(ns, name);
            last = Some(name.as_str());
            count += 1;
        }
        batch.budget.units -= count;
        Some((None, false))
    }

    pub(super) fn is_live_namespace(&self, ns: &str, epoch: u64) -> bool {
        self.inner
            .read()
            .live_namespaces
            .get(ns)
            .is_some_and(|live| live.epoch == epoch)
    }

    pub(super) fn take_namespace_updates(
        &self,
        sync: &mut NamespaceSyncState,
        active: &BTreeMap<String, NamespaceWatchPair>,
        starting: &BTreeMap<String, NamespaceWatchPair>,
        pending: &BTreeMap<String, u64>,
    ) -> bool {
        sync.scratch.clear();
        {
            let mut inner = self.inner.write();
            if inner.dirty_overflow && !sync.active {
                inner.dirty_overflow = false;
                inner.dirty_namespaces.clear();
                sync.active = true;
                sync.cursor = None;
                sync.dirty_first = true;
            } else if !inner.dirty_namespaces.is_empty() && (!sync.active || sync.dirty_first) {
                sync.dirty_first = false;
                for _ in 0..MAX_DIRTY_NAMESPACES {
                    let Some(ns) = inner.dirty_namespaces.pop_first() else {
                        break;
                    };
                    let epoch = inner.live_namespaces.get(&ns).map(|live| live.epoch);
                    sync.scratch.push((ns, epoch));
                }
                return sync.active || inner.dirty_overflow || !inner.dirty_namespaces.is_empty();
            } else if sync.active {
                sync.dirty_first = true;
            } else {
                return false;
            }
        }

        let inner = self.inner.read();
        let start_bound = after_cursor(sync.cursor.as_deref());
        let mut live_it = inner
            .live_namespaces
            .range::<str, _>(start_bound)
            .peekable();
        let mut active_it = active.range::<str, _>(start_bound).peekable();
        let mut starting_it = starting.range::<str, _>(start_bound).peekable();
        let mut pending_it = pending.range::<str, _>(start_bound).peekable();

        let mut visited = 0usize;
        let mut exhausted = false;
        let mut last_key = String::new();
        while visited < MAX_DIRTY_NAMESPACES {
            let next_key = [
                live_it.peek().map(|(k, _)| k.as_str()),
                active_it.peek().map(|(k, _)| k.as_str()),
                starting_it.peek().map(|(k, _)| k.as_str()),
                pending_it.peek().map(|(k, _)| k.as_str()),
            ]
            .into_iter()
            .flatten()
            .min();
            let Some(key) = next_key else {
                exhausted = true;
                break;
            };
            last_key.clear();
            last_key.push_str(key);
            let desired = take_at(&mut live_it, &last_key).map(|live| live.epoch);
            let a_ep = take_at(&mut active_it, &last_key).map(|p| p.epoch);
            let s_ep = take_at(&mut starting_it, &last_key).map(|p| p.epoch);
            let p_ep = take_at(&mut pending_it, &last_key).copied();
            visited += 1;

            let unchanged = desired.is_some_and(|epoch| {
                matches!(
                    (a_ep, s_ep, p_ep),
                    (Some(e), None, None) | (None, Some(e), None) | (None, None, Some(e)) if e == epoch
                )
            });
            if !unchanged {
                sync.scratch.push((last_key.clone(), desired));
            }
        }
        if exhausted {
            sync.cursor = None;
            let more = inner.dirty_overflow || !inner.dirty_namespaces.is_empty();
            drop(inner);
            sync.active = false;
            more
        } else {
            sync.cursor = Some(last_key);
            true
        }
    }

    pub(super) fn record_failure(&self, key: &CrKey, uid: &str) -> Option<Duration> {
        let mut inner = self.inner.write();
        let cur = inner.committed.get(key)?;
        if cur.uid != uid {
            return None;
        }
        let birth_gen = cur.birth_gen;
        let d = inner
            .delays
            .entry(key.clone())
            .or_insert(DelayEntry { birth_gen, secs: 1 });
        if d.birth_gen != birth_gen {
            *d = DelayEntry { birth_gen, secs: 1 };
        }
        let delay = Duration::from_secs(d.secs);
        d.secs = (d.secs * 2).min(300);
        Some(delay)
    }

    pub(super) fn stop_all(&self) {
        let had_live = {
            let mut inner = self.inner.write();
            inner.generation = inner.generation.wrapping_add(1);
            let had_live = !inner.live_namespaces.is_empty();
            inner.live_namespaces.clear();
            inner.ns_init.clear();
            inner.mark_dirty_all();
            had_live
        };
        if had_live {
            self.notify_membership();
        }
    }
}
