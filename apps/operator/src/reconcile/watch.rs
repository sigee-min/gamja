//! Shared primary + per-namespace related watch pipeline for `GamjaStack` and `GamjaPreview`.

use super::{
    GROUP, VERSION, api_resource,
    inventory::{
        CrEntry, CrKey, MAX_CONCURRENT_INIT_PAIRS, MAX_DIRTY_NAMESPACES, MAX_STARTS_PER_TURN,
        PollBudget, RefBatch, RelatedKind, StagedRelist, WatchInventory, after_cursor, defer_drop,
        take_at,
    },
};
use crate::ControllerContext;
use futures_util::{FutureExt, Stream, StreamExt, stream};
use k8s_openapi::{
    api::core::v1::{ConfigMap, Secret},
    apimachinery::pkg::apis::meta::v1::OwnerReference,
};
use kube::{
    Api, Resource, ResourceExt,
    api::DynamicObject,
    core::{ApiResource, PartialObjectMeta},
};
use kube_runtime::{
    Config, Controller, Predicate, WatchStreamExt,
    controller::Action,
    predicates,
    reflector::{self, ObjectRef, store::Writer},
    watcher::{self, Event as WatchEvent},
};
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    ops::Bound,
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use tokio::sync::watch;

fn trigger_hash(obj: &DynamicObject) -> Option<u64> {
    predicates::generation
        .combine(predicates::annotations)
        .combine(|o: &DynamicObject| Some(u64::from(o.metadata.deletion_timestamp.is_some())))
        .hash_property(obj)
}

fn extract_cr<C: WatchedController>(obj: &DynamicObject) -> Option<(CrKey, CrEntry)> {
    let namespace = obj.namespace()?;
    let secrets = C::extract_stack_spec(obj)
        .and_then(|mut spec| {
            crate::secret_resolver::grouped(&mut spec)
                .ok()
                .map(|groups| groups.into_keys().collect())
        })
        .unwrap_or_default();
    Some((
        CrKey {
            namespace,
            kind: C::KIND,
            name: obj.name_any(),
        },
        CrEntry {
            uid: obj.uid().unwrap_or_default(),
            birth_gen: 0,
            secrets,
            trigger_hash: trigger_hash(obj),
        },
    ))
}

fn cr_key_uid(obj: &DynamicObject, kind: &'static str) -> Option<(CrKey, String)> {
    Some((
        CrKey {
            namespace: obj.namespace()?,
            kind,
            name: obj.name_any(),
        },
        obj.uid().unwrap_or_default(),
    ))
}

fn controller_owner_name<'a>(
    refs: &'a [OwnerReference],
    kind: &str,
    api_version: &str,
) -> Option<&'a str> {
    refs.iter()
        .find(|r| r.controller == Some(true) && r.kind == kind && r.api_version == api_version)
        .map(|r| r.name.as_str())
}

type RelatedMeta = (Option<String>, Option<String>);
type RelatedObj = (String, RelatedMeta);
type RelatedMetaStream =
    Pin<Box<dyn Stream<Item = Result<WatchEvent<RelatedObj>, watcher::Error>> + Send>>;

fn map_watch_event<K: Resource>(
    event: WatchEvent<PartialObjectMeta<K>>,
    kind: &'static str,
    api_version: &str,
) -> WatchEvent<RelatedObj> {
    let project = |obj: PartialObjectMeta<K>| {
        let owner =
            controller_owner_name(obj.owner_references(), kind, api_version).map(str::to_owned);
        (obj.name_any(), (obj.resource_version(), owner))
    };
    match event {
        WatchEvent::Init => WatchEvent::Init,
        WatchEvent::InitApply(obj) => WatchEvent::InitApply(project(obj)),
        WatchEvent::InitDone => WatchEvent::InitDone,
        WatchEvent::Apply(obj) => WatchEvent::Apply(project(obj)),
        WatchEvent::Delete(obj) => WatchEvent::Delete(project(obj)),
    }
}

struct DiffState {
    prev: BTreeMap<String, RelatedMeta>,
    cursor: Option<String>,
}

struct DependentCursor {
    name: String,
    scan_secrets: bool,
    secret_cursor: Option<String>,
    owners: [Option<String>; 2],
    owner_idx: u8,
}

impl DependentCursor {
    fn new(
        name: String,
        scan_secrets: bool,
        owner0: Option<String>,
        owner1: Option<String>,
    ) -> Option<Self> {
        if !scan_secrets && owner0.is_none() && owner1.is_none() {
            return None;
        }
        Some(Self {
            name,
            scan_secrets,
            secret_cursor: None,
            owners: [owner0, owner1],
            owner_idx: 0,
        })
    }
}

struct RelatedWatchTracker {
    inventory: WatchInventory,
    namespace: String,
    epoch: u64,
    kind: &'static str,
    rel: RelatedKind,
    match_secret_refs: bool,
    match_owner: bool,
    committed: BTreeMap<String, RelatedMeta>,
    staging: Option<BTreeMap<String, RelatedMeta>>,
    initialized: bool,
    catchup_more: bool,
    diff: Option<DiffState>,
    target: Option<DependentCursor>,
}

impl RelatedWatchTracker {
    fn is_live_namespace(&self) -> bool {
        self.inventory
            .is_live_namespace(&self.namespace, self.epoch)
    }

    fn clear_continuations(&mut self) {
        self.catchup_more = false;
        self.diff = None;
        self.target = None;
    }

    fn step_target(&mut self, batch: &mut RefBatch<'_>) -> bool {
        let Some(dep) = self.target.as_mut() else {
            return true;
        };
        if dep.scan_secrets {
            let Some((next_cursor, more)) = self.inventory.take_secret_refs_batch(
                &self.namespace,
                self.epoch,
                &dep.name,
                dep.secret_cursor.as_deref(),
                batch,
            ) else {
                return false;
            };
            dep.secret_cursor = next_cursor;
            dep.scan_secrets = more;
            if more {
                return true;
            }
        }
        while (dep.owner_idx as usize) < dep.owners.len() {
            let idx = dep.owner_idx as usize;
            let Some(owner) = dep.owners[idx].as_deref() else {
                dep.owner_idx += 1;
                continue;
            };
            let duplicate = idx == 1 && dep.owners[0].as_deref() == Some(owner);
            if batch.budget.units == 0 || (!duplicate && batch.budget.refs == 0) {
                return true;
            }
            if !self
                .inventory
                .is_live_namespace(&self.namespace, self.epoch)
            {
                return false;
            }
            batch.budget.units -= 1;
            if !duplicate {
                batch.push(&self.namespace, owner);
            }
            dep.owner_idx += 1;
        }
        self.target = None;
        true
    }

    fn step_diff(&mut self, budget: &mut PollBudget) {
        let Some(diff) = self.diff.as_mut() else {
            return;
        };
        let bound = after_cursor(diff.cursor.as_deref());
        let mut prev_it = diff.prev.range::<str, _>(bound).peekable();
        let mut next_it = self.committed.range::<str, _>(bound).peekable();
        let mut last_key = String::new();
        let mut exhausted = false;
        while budget.units > 0 && self.target.is_none() {
            let Some(key) = [
                prev_it.peek().map(|(k, _)| k.as_str()),
                next_it.peek().map(|(k, _)| k.as_str()),
            ]
            .into_iter()
            .flatten()
            .min() else {
                exhausted = true;
                break;
            };
            last_key.clear();
            last_key.push_str(key);
            let prev = take_at(&mut prev_it, &last_key);
            let cur = take_at(&mut next_it, &last_key);
            budget.units -= 1;
            if prev != cur {
                let (owner0, owner1) = if self.match_owner {
                    match (cur, prev) {
                        (Some(c), Some(p)) => (c.1.clone(), p.1.clone()),
                        (Some(c), None) => (c.1.clone(), None),
                        (None, Some(p)) => (p.1.clone(), None),
                        (None, None) => (None, None),
                    }
                } else {
                    (None, None)
                };
                self.target =
                    DependentCursor::new(last_key.clone(), self.match_secret_refs, owner0, owner1);
            }
        }
        if exhausted {
            self.diff = None;
        } else if !last_key.is_empty() {
            diff.cursor = Some(last_key);
        }
    }

    fn handle_event(
        &mut self,
        event: Result<WatchEvent<RelatedObj>, watcher::Error>,
        batch: &mut RefBatch<'_>,
    ) -> bool {
        let Ok(event) = event else {
            self.staging = None;
            return true;
        };
        match event {
            WatchEvent::Init => {
                self.staging = Some(BTreeMap::new());
            }
            WatchEvent::InitApply((name, meta)) => {
                self.staging
                    .get_or_insert_with(BTreeMap::new)
                    .insert(name, meta);
            }
            WatchEvent::InitDone => {
                let Some(next) = self.staging.take() else {
                    return true;
                };
                if self.initialized {
                    let prev = std::mem::replace(&mut self.committed, next);
                    self.diff = Some(DiffState { prev, cursor: None });
                } else {
                    self.initialized = true;
                    self.committed = next;
                    let Some(more) = self.inventory.take_init_catchup(
                        &self.namespace,
                        self.epoch,
                        self.rel,
                        self.kind,
                        batch,
                    ) else {
                        return false;
                    };
                    self.catchup_more = more;
                }
            }
            WatchEvent::Apply((name, meta)) => {
                let prev = self.committed.insert(name.clone(), meta.clone());
                let (owner0, owner1) = if self.match_owner {
                    (meta.1, prev.and_then(|p| p.1))
                } else {
                    (None, None)
                };
                self.target = DependentCursor::new(name, self.match_secret_refs, owner0, owner1);
            }
            WatchEvent::Delete((name, meta)) => {
                let prev = self.committed.remove(&name);
                let owner = if self.match_owner {
                    meta.1.or_else(|| prev.and_then(|p| p.1))
                } else {
                    None
                };
                self.target = DependentCursor::new(name, self.match_secret_refs, owner, None);
            }
        }
        true
    }
}

enum PollOutcome {
    Ready,
    Pending,
    Ended,
    Fenced,
}

struct TrackedWatcher {
    tracker: RelatedWatchTracker,
    stream: RelatedMetaStream,
    starting: bool,
    ended: bool,
}

impl TrackedWatcher {
    fn fence(&mut self, out: &mut VecDeque<ObjectRef<DynamicObject>>) -> PollOutcome {
        self.tracker.clear_continuations();
        out.clear();
        PollOutcome::Fenced
    }

    fn poll_next_ref(
        &mut self,
        cx: &mut Context<'_>,
        gvk: &ApiResource,
        budget: &mut PollBudget,
        pending_refs: &mut VecDeque<ObjectRef<DynamicObject>>,
    ) -> PollOutcome {
        let mut batch = RefBatch {
            gvk,
            budget,
            out: pending_refs,
        };
        loop {
            if !batch.out.is_empty() {
                return if self.tracker.is_live_namespace() {
                    PollOutcome::Ready
                } else {
                    self.fence(batch.out)
                };
            }
            if batch.budget.exhausted() {
                cx.waker().wake_by_ref();
                return PollOutcome::Pending;
            }
            if self.tracker.catchup_more {
                let Some(more) = self.tracker.inventory.take_init_catchup(
                    &self.tracker.namespace,
                    self.tracker.epoch,
                    self.tracker.rel,
                    self.tracker.kind,
                    &mut batch,
                ) else {
                    return self.fence(batch.out);
                };
                self.tracker.catchup_more = more;
                continue;
            }
            if self.tracker.target.is_some() {
                if !self.tracker.step_target(&mut batch) {
                    return self.fence(batch.out);
                }
                continue;
            }
            if self.tracker.diff.is_some() {
                if !self.tracker.is_live_namespace() {
                    return self.fence(batch.out);
                }
                self.tracker.step_diff(batch.budget);
                continue;
            }
            match self.stream.as_mut().poll_next(cx) {
                Poll::Pending => return PollOutcome::Pending,
                Poll::Ready(None) => {
                    self.starting = false;
                    return PollOutcome::Ended;
                }
                Poll::Ready(Some(event)) => {
                    if !self.tracker.is_live_namespace() {
                        return self.fence(batch.out);
                    }
                    batch.budget.units -= 1;
                    if matches!(&event, Ok(WatchEvent::InitDone) | Err(_)) {
                        self.starting = false;
                    }
                    if !self.tracker.handle_event(event, &mut batch) {
                        return self.fence(batch.out);
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct ReadyQueueState {
    ready: VecDeque<Arc<PairWake>>,
    waker: Option<Waker>,
    closed: bool,
}

#[derive(Default)]
struct ReadyQueue {
    state: parking_lot::Mutex<ReadyQueueState>,
}

impl ReadyQueue {
    fn register_waker(&self, waker: &Waker) {
        let mut state = self.state.lock();
        if state.waker.as_ref().is_none_or(|w| !w.will_wake(waker)) {
            state.waker = Some(waker.clone());
        }
    }

    fn push_ready_no_wake(&self, item: Arc<PairWake>) {
        if !item.queued.swap(true, Ordering::SeqCst) {
            self.state.lock().ready.push_back(item);
        }
    }

    fn pop(&self) -> Option<Arc<PairWake>> {
        self.state.lock().ready.pop_front()
    }

    fn has_ready(&self) -> bool {
        !self.state.lock().ready.is_empty()
    }
}

struct PairWake {
    ns: String,
    epoch: u64,
    queued: AtomicBool,
    queue: Weak<ReadyQueue>,
}

impl PairWake {
    fn enqueue(self: Arc<Self>) {
        if !self.queued.swap(true, Ordering::SeqCst) {
            let Some(queue) = self.queue.upgrade() else {
                return;
            };
            let waker = {
                let mut state = queue.state.lock();
                if state.closed {
                    None
                } else {
                    state.ready.push_back(self);
                    state.waker.take()
                }
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
}

impl Wake for PairWake {
    fn wake(self: Arc<Self>) {
        self.enqueue();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        Arc::clone(self).enqueue();
    }
}

pub(super) struct NamespaceWatchPair {
    pub(super) epoch: u64,
    wake: Arc<PairWake>,
    watchers: [TrackedWatcher; 2],
    pending_refs: VecDeque<ObjectRef<DynamicObject>>,
    next_watcher: usize,
}

impl NamespaceWatchPair {
    fn is_starting(&self) -> bool {
        self.watchers.iter().any(|w| w.starting)
    }

    fn poll_next_ref(
        &mut self,
        cx: &mut Context<'_>,
        gvk: &ApiResource,
        budget: &mut PollBudget,
    ) -> (Option<ObjectRef<DynamicObject>>, bool) {
        if let Some(item) = self.pending_refs.pop_front() {
            if !self.watchers[0].tracker.is_live_namespace() {
                self.pending_refs.clear();
                return (None, true);
            }
            return (Some(item), false);
        }
        let first = self.next_watcher;
        self.next_watcher = 1 - first;
        for idx in [first, 1 - first] {
            if budget.exhausted() {
                break;
            }
            let w = &mut self.watchers[idx];
            if w.ended {
                continue;
            }
            match w.poll_next_ref(cx, gvk, budget, &mut self.pending_refs) {
                PollOutcome::Ready => return (self.pending_refs.pop_front(), false),
                PollOutcome::Fenced => return (None, true),
                PollOutcome::Ended => w.ended = true,
                PollOutcome::Pending => {}
            }
        }
        (None, self.watchers.iter().all(|w| w.ended))
    }
}

#[derive(Default)]
pub(super) struct NamespaceSyncState {
    pub(super) active: bool,
    pub(super) cursor: Option<String>,
    pub(super) dirty_first: bool,
    pub(super) scratch: Vec<(String, Option<u64>)>,
}

struct NamespaceWatchScheduler {
    client: kube::Client,
    kind: &'static str,
    api_version: String,
    gvk: ApiResource,
    inventory: WatchInventory,
    watch_owned_secrets: bool,
    wakeup: Pin<Box<dyn Stream<Item = ()> + Send>>,
    need_sync: bool,
    sync: NamespaceSyncState,
    pending: BTreeMap<String, u64>,
    starting: BTreeMap<String, NamespaceWatchPair>,
    active: BTreeMap<String, NamespaceWatchPair>,
    ready: Arc<ReadyQueue>,
    start_cursor: Option<String>,
    starting_cursor: Option<String>,
    poll_active_first: bool,
}

impl NamespaceWatchScheduler {
    fn make_watcher<K>(&self, ns: &str, epoch: u64, rel: RelatedKind) -> TrackedWatcher
    where
        K: Resource<Scope = k8s_openapi::NamespaceResourceScope>
            + Clone
            + serde::de::DeserializeOwned
            + std::fmt::Debug
            + Send
            + 'static,
        K::DynamicType: Default,
    {
        let kind = self.kind;
        let api_version = self.api_version.clone();
        let stream = watcher::watcher(
            Api::<PartialObjectMeta<K>>::namespaced(self.client.clone(), ns),
            Default::default(),
        )
        .default_backoff()
        .map(move |res| res.map(|ev| map_watch_event(ev, kind, &api_version)))
        .boxed();
        TrackedWatcher {
            tracker: RelatedWatchTracker {
                inventory: self.inventory.clone(),
                namespace: ns.to_owned(),
                epoch,
                kind,
                rel,
                match_secret_refs: rel == RelatedKind::Secret,
                match_owner: rel == RelatedKind::ConfigMap || self.watch_owned_secrets,
                committed: BTreeMap::new(),
                staging: None,
                initialized: false,
                catchup_more: false,
                diff: None,
                target: None,
            },
            stream,
            starting: true,
            ended: false,
        }
    }

    fn make_pair(&self, ns: &str, epoch: u64) -> NamespaceWatchPair {
        NamespaceWatchPair {
            epoch,
            wake: Arc::new(PairWake {
                ns: ns.to_owned(),
                epoch,
                queued: AtomicBool::new(false),
                queue: Arc::downgrade(&self.ready),
            }),
            watchers: [
                self.make_watcher::<Secret>(ns, epoch, RelatedKind::Secret),
                self.make_watcher::<ConfigMap>(ns, epoch, RelatedKind::ConfigMap),
            ],
            pending_refs: VecDeque::new(),
            next_watcher: RelatedKind::Secret.idx(),
        }
    }

    fn apply_namespace_update(&mut self, ns: String, desired_epoch: Option<u64>) {
        let Some(epoch) = desired_epoch else {
            self.active.remove(&ns);
            self.starting.remove(&ns);
            self.pending.remove(&ns);
            return;
        };
        if self.active.get(&ns).is_some_and(|p| p.epoch == epoch)
            || self.starting.get(&ns).is_some_and(|p| p.epoch == epoch)
        {
            self.pending.remove(&ns);
            return;
        }
        if !self.inventory.is_live_namespace(&ns, epoch) {
            return;
        }
        self.active.remove(&ns);
        self.starting.remove(&ns);
        self.pending.insert(ns, epoch);
    }

    fn sync_desired(&mut self) -> bool {
        let more = self.inventory.take_namespace_updates(
            &mut self.sync,
            &self.active,
            &self.starting,
            &self.pending,
        );
        let mut scratch = std::mem::take(&mut self.sync.scratch);
        for (ns, desired_epoch) in scratch.drain(..) {
            self.apply_namespace_update(ns, desired_epoch);
        }
        self.sync.scratch = scratch;
        more
    }

    fn pop_next_pending(&mut self) -> Option<(String, u64)> {
        let next_key = self
            .pending
            .range::<str, _>(after_cursor(self.start_cursor.as_deref()))
            .next()
            .or_else(|| self.pending.iter().next())
            .map(|(ns, _)| ns.clone())?;
        let epoch = self.pending.remove(&next_key)?;
        self.start_cursor = Some(next_key.clone());
        Some((next_key, epoch))
    }

    fn poll_starting(
        &mut self,
        cx: &mut Context<'_>,
        budget: &mut PollBudget,
    ) -> Option<ObjectRef<DynamicObject>> {
        let start = self.starting_cursor.clone();
        let mut hit = None;
        let mut finished = Vec::new();
        let mut promoted = Vec::new();
        let mut step = |ns: &String, pair: &mut NamespaceWatchPair, budget: &mut PollBudget| {
            let was_starting = pair.is_starting();
            let before = *budget;
            let (item, dead) = pair.poll_next_ref(cx, &self.gvk, budget);
            let used = budget.units < before.units || budget.refs < before.refs;
            if dead {
                finished.push((ns.clone(), pair.epoch));
            } else if was_starting && !pair.is_starting() {
                promoted.push((ns.clone(), pair.epoch));
            }
            if item.is_some() || used {
                self.starting_cursor = Some(ns.clone());
            }
            item
        };
        for (ns, pair) in self
            .starting
            .range_mut::<str, _>(after_cursor(start.as_deref()))
        {
            if let Some(item) = step(ns, pair, budget) {
                hit = Some(item);
                break;
            }
            if budget.exhausted() {
                break;
            }
        }
        if hit.is_none()
            && !budget.exhausted()
            && let Some(k) = start.as_deref()
        {
            for (ns, pair) in self
                .starting
                .range_mut::<str, _>((Bound::Unbounded, Bound::Included(k)))
            {
                if let Some(item) = step(ns, pair, budget) {
                    hit = Some(item);
                    break;
                }
                if budget.exhausted() {
                    break;
                }
            }
        }
        for (ns, epoch) in finished {
            if self.starting.get(&ns).is_some_and(|p| p.epoch == epoch) {
                self.starting.remove(&ns);
            }
        }
        for (ns, epoch) in promoted {
            if self.starting.get(&ns).is_some_and(|p| p.epoch == epoch)
                && let Some(pair) = self.starting.remove(&ns)
            {
                let wake = Arc::clone(&pair.wake);
                self.active.insert(ns, pair);
                self.ready.push_ready_no_wake(wake);
            }
        }
        hit
    }

    fn poll_active(&mut self, budget: &mut PollBudget) -> Option<ObjectRef<DynamicObject>> {
        while !budget.exhausted() {
            let Some(wake) = self.ready.pop() else {
                break;
            };
            let Some(pair) = self
                .active
                .get_mut(&wake.ns)
                .filter(|p| p.epoch == wake.epoch)
            else {
                budget.units -= 1;
                continue;
            };
            wake.queued.store(false, Ordering::SeqCst);
            let pair_waker = Waker::from(Arc::clone(&wake));
            let mut pair_cx = Context::from_waker(&pair_waker);
            let (hit, dead) = pair.poll_next_ref(&mut pair_cx, &self.gvk, budget);
            if dead {
                self.active.remove(&wake.ns);
            } else if hit.is_some() || budget.exhausted() {
                self.ready.push_ready_no_wake(wake);
            }
            if hit.is_some() {
                return hit;
            }
        }
        None
    }
}

impl Stream for NamespaceWatchScheduler {
    type Item = ObjectRef<DynamicObject>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.ready.register_waker(cx.waker());
        while let Poll::Ready(Some(())) = this.wakeup.as_mut().poll_next(cx) {
            this.need_sync = true;
        }
        if this.need_sync {
            this.need_sync = this.sync_desired();
        }
        let mut started = 0;
        let mut checked = 0;
        while this.starting.len() < MAX_CONCURRENT_INIT_PAIRS
            && started < MAX_STARTS_PER_TURN
            && checked < MAX_DIRTY_NAMESPACES
        {
            let Some((ns, epoch)) = this.pop_next_pending() else {
                break;
            };
            checked += 1;
            if !this.inventory.is_live_namespace(&ns, epoch) {
                continue;
            }
            let pair = this.make_pair(&ns, epoch);
            this.starting.insert(ns, pair);
            started += 1;
        }
        let mut budget = PollBudget::new();
        let active_first = this.poll_active_first;
        this.poll_active_first = !this.poll_active_first;
        let mut item = None;
        for is_active in [active_first, !active_first] {
            if item.is_some() || budget.exhausted() {
                break;
            }
            item = if is_active {
                this.poll_active(&mut budget)
            } else {
                this.poll_starting(cx, &mut budget)
            };
        }
        if let Some(item) = item {
            Poll::Ready(Some(item))
        } else {
            if this.need_sync
                || budget.exhausted()
                || this.ready.has_ready()
                || (!this.pending.is_empty() && this.starting.len() < MAX_CONCURRENT_INIT_PAIRS)
            {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

impl Drop for NamespaceWatchScheduler {
    fn drop(&mut self) {
        let (ready, waker) = {
            let mut state = self.ready.state.lock();
            state.closed = true;
            (std::mem::take(&mut state.ready), state.waker.take())
        };
        drop((ready, waker));
    }
}

/// Build the bounded, coalesced per-namespace metadata-only related watch stream for Secrets and
/// ConfigMaps (never requesting cluster-wide Secret or ConfigMap access).
fn related_watch_stream(
    client: kube::Client,
    kind: &'static str,
    inventory: WatchInventory,
    wakeup: watch::Receiver<u64>,
    watch_owned_secrets: bool,
) -> Pin<Box<dyn Stream<Item = ObjectRef<DynamicObject>> + Send>> {
    Box::pin(NamespaceWatchScheduler {
        client,
        kind,
        api_version: format!("{GROUP}/{VERSION}"),
        gvk: api_resource(kind),
        inventory,
        watch_owned_secrets,
        wakeup: stream::unfold(wakeup, |mut rx| async move {
            rx.changed().await.ok().map(|()| ((), rx))
        })
        .boxed(),
        need_sync: true,
        sync: NamespaceSyncState::default(),
        pending: BTreeMap::new(),
        starting: BTreeMap::new(),
        active: BTreeMap::new(),
        ready: Arc::new(ReadyQueue::default()),
        start_cursor: None,
        starting_cursor: None,
        poll_active_first: false,
    })
}

/// Resource-specific boundary for the shared operator watch pipeline.
pub(crate) trait WatchedController: Clone + Send + Sync + 'static {
    const KIND: &'static str;
    const WATCH_OWNED_SECRETS: bool = false;

    fn extract_stack_spec(obj: &DynamicObject) -> Option<stack::spec::StackSpec>;
    fn reconcile_watched(
        &self,
        ctx: ControllerContext,
        ns: String,
        name: String,
        expected_uid: Option<&str>,
    ) -> impl Future<Output = Result<Option<Duration>, ()>> + Send;

    fn sweep_interval(&self) -> Option<Duration> {
        None
    }

    fn sweep_tick(&self, _ctx: &ControllerContext) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn reset_sweep(&self) {}
}

struct WatchState<C> {
    ctx: ControllerContext,
    controller: C,
    inventory: WatchInventory,
}

#[async_trait::async_trait]
impl<C: WatchedController> crate::ControllerSpec for C {
    fn kind(&self) -> &'static str {
        C::KIND
    }

    async fn run(
        &self,
        ctx: ControllerContext,
        shutdown: watch::Receiver<bool>,
    ) -> model::Result<()> {
        run_controller_watch(ctx, self.clone(), shutdown).await
    }
}

enum RelistPhase {
    Idle,
    Receiving(Box<StagedRelist>),
    Emitting(BTreeMap<CrKey, DynamicObject>),
}

struct PrimaryWatchStream<C: WatchedController, S> {
    stream: S,
    inventory: WatchInventory,
    phase: RelistPhase,
    prune_pending: bool,
    _marker: std::marker::PhantomData<fn() -> C>,
}

impl<C: WatchedController, S> PrimaryWatchStream<C, S> {
    fn new(stream: S, inventory: WatchInventory) -> Self {
        Self {
            stream,
            inventory,
            phase: RelistPhase::Idle,
            prune_pending: false,
            _marker: std::marker::PhantomData,
        }
    }

    fn discard_phase(&mut self) {
        let old = std::mem::replace(&mut self.phase, RelistPhase::Idle);
        if !matches!(old, RelistPhase::Idle) {
            defer_drop(old);
        }
    }

    fn pop_emitting(&mut self) -> Option<DynamicObject> {
        let RelistPhase::Emitting(changed) = &mut self.phase else {
            return None;
        };
        let obj = changed.pop_first().map(|(_, obj)| obj);
        if changed.is_empty() {
            self.phase = RelistPhase::Idle;
        }
        obj
    }

    fn handle_event(
        &mut self,
        event: Result<WatchEvent<DynamicObject>, watcher::Error>,
    ) -> Option<DynamicObject> {
        match event {
            Err(_) => {
                // Discard incomplete relist without stalling unrelated namespace watches.
                self.discard_phase();
            }
            Ok(WatchEvent::Init) => {
                self.discard_phase();
                self.phase = RelistPhase::Receiving(Box::new(self.inventory.begin_relist()));
            }
            Ok(WatchEvent::InitApply(obj)) => {
                if let RelistPhase::Receiving(staged) = &mut self.phase
                    && let Some((key, entry)) = extract_cr::<C>(&obj)
                    && !self.inventory.stage_apply(staged, key, entry, obj)
                {
                    self.discard_phase();
                }
            }
            Ok(WatchEvent::InitDone) => {
                if let RelistPhase::Receiving(staged) =
                    std::mem::replace(&mut self.phase, RelistPhase::Idle)
                    && let Some((changed, needs_prune)) = self.inventory.publish_relist(*staged)
                {
                    self.prune_pending |= needs_prune;
                    if !changed.is_empty() {
                        self.phase = RelistPhase::Emitting(changed);
                    }
                }
            }
            Ok(WatchEvent::Apply(obj)) => {
                if let Some((key, entry)) = extract_cr::<C>(&obj)
                    && self.inventory.apply_live(key, entry)
                {
                    return Some(obj);
                }
            }
            Ok(WatchEvent::Delete(obj)) => {
                if let Some((key, uid)) = cr_key_uid(&obj, C::KIND) {
                    self.inventory.delete_live(&key, &uid);
                }
            }
        }
        None
    }
}

impl<C: WatchedController, S> Stream for PrimaryWatchStream<C, S>
where
    S: Stream<Item = Result<WatchEvent<DynamicObject>, watcher::Error>> + Unpin,
{
    type Item = Result<DynamicObject, watcher::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(obj) = this.pop_emitting() {
            if this.prune_pending {
                this.prune_pending = this.inventory.step_prune(MAX_DIRTY_NAMESPACES - 1);
            }
            return Poll::Ready(Some(Ok(obj)));
        }
        if this.prune_pending {
            this.prune_pending = this.inventory.step_prune(MAX_DIRTY_NAMESPACES);
            if this.prune_pending {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        let mut remaining = MAX_DIRTY_NAMESPACES;
        while remaining > 0 {
            match Pin::new(&mut this.stream).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(event)) => {
                    remaining -= 1;
                    if let Some(obj) = this.handle_event(event).or_else(|| this.pop_emitting()) {
                        return Poll::Ready(Some(Ok(obj)));
                    }
                    if this.prune_pending {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Shared primary + per-namespace related watch loop for `GamjaStack` and `GamjaPreview`.
async fn run_controller_watch<C: WatchedController>(
    ctx: ControllerContext,
    controller: C,
    mut shutdown: watch::Receiver<bool>,
) -> model::Result<()> {
    let client = ctx.client.clone();
    let res = api_resource(C::KIND);
    let api = Api::<DynamicObject>::all_with(client.clone(), &res);
    let writer = Writer::new(res.clone());
    let reader = writer.as_reader();
    let (inventory, wakeup) = WatchInventory::new();

    // Drop obsolete deletes for reused names before they reach the reflector store.
    let del_guard = inventory.clone();
    let filtered = watcher::watcher(api, Default::default())
        .default_backoff()
        .filter(move |event| {
            let keep = match event {
                Ok(WatchEvent::Delete(obj)) => cr_key_uid(obj, C::KIND)
                    .is_some_and(|(key, uid)| del_guard.should_apply_delete(&key, &uid)),
                _ => true,
            };
            std::future::ready(keep)
        });

    let trigger = PrimaryWatchStream::<C, _>::new(
        Box::pin(reflector::reflector(writer, filtered)),
        inventory.clone(),
    );

    let related = related_watch_stream(
        client,
        C::KIND,
        inventory.clone(),
        wakeup,
        C::WATCH_OWNED_SECRETS,
    );
    let ctrl = Controller::for_stream_with(trigger, reader, res)
        .with_config(Config::default().concurrency(ctx.config.max_concurrent_reconciles as u16))
        .reconcile_on(related);
    let loop_ctx = ctx.clone();
    let loop_ctrl = controller.clone();
    let shutdown_inventory = inventory.clone();
    let state = Arc::new(WatchState {
        ctx,
        controller,
        inventory,
    });
    let events = ctrl.run(
        |obj, state: Arc<WatchState<C>>| {
            async move {
                let Some(uid) = obj.uid() else {
                    return Ok::<_, std::convert::Infallible>(Action::await_change());
                };
                let ns = obj.namespace().unwrap_or_default();
                let name = obj.name_any();
                let key = CrKey {
                    namespace: ns.clone(),
                    kind: C::KIND,
                    name: name.clone(),
                };
                let Some(start_init) = state.inventory.begin_reconcile(&key, &uid) else {
                    return Ok(Action::await_change());
                };
                let action = match state
                    .controller
                    .reconcile_watched(state.ctx.clone(), ns, name, Some(&uid))
                    .await
                {
                    Ok(hint) => match state.inventory.finish_reconcile_ok(
                        &key,
                        &uid,
                        start_init,
                        C::WATCH_OWNED_SECRETS,
                    ) {
                        Some(true) => Action::requeue(Duration::ZERO),
                        Some(false) => {
                            let resync = state
                                .ctx
                                .config
                                .jittered_resync_interval(getrandom::u64().unwrap_or_default());
                            Action::requeue(hint.map_or(resync, |h| h.min(resync)))
                        }
                        None => Action::await_change(),
                    },
                    Err(()) => match state.inventory.record_failure(&key, &uid) {
                        Some(delay) => Action::requeue(delay),
                        None => Action::await_change(),
                    },
                };
                Ok::<_, std::convert::Infallible>(action)
            }
            .boxed()
        },
        |_, err, _| match *err {},
        state,
    );

    let mut sweep_tick = if let Some(interval) = loop_ctrl.sweep_interval() {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so initial startup lets primary watches settle first.
        tick.tick().await;
        Some(tick)
    } else {
        None
    };

    struct SweepResetGuard<C: WatchedController>(C);
    impl<C: WatchedController> Drop for SweepResetGuard<C> {
        fn drop(&mut self) {
            self.0.reset_sweep();
        }
    }
    let _sweep_reset = SweepResetGuard(loop_ctrl.clone());
    let mut active_sweep: Option<Pin<Box<dyn Future<Output = ()> + Send>>> = None;

    tokio::pin!(events);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                shutdown_inventory.stop_all();
                return Ok(());
            }
            _ = async {
                match sweep_tick.as_mut() {
                    Some(tick) => { tick.tick().await; }
                    None => std::future::pending::<()>().await,
                }
            } => if active_sweep.is_none() {
                let (ctx, ctrl) = (loop_ctx.clone(), loop_ctrl.clone());
                active_sweep = Some(Box::pin(async move { ctrl.sweep_tick(&ctx).await }));
            },
            () = async {
                if let Some(fut) = active_sweep.as_mut() { fut.await; }
            }, if active_sweep.is_some() => active_sweep = None,
            event = events.next() => {
                if event.is_none() {
                    shutdown_inventory.stop_all();
                    return Err(model::Error::backend_message(format!("{} watcher stopped", C::KIND)));
                }
            }
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn namespace_watch_scheduler_releases_ready_queue_and_parent_waker_on_drop() {
    use super::inventory::LiveNs;
    use std::sync::atomic::AtomicU8;

    struct Sentinel(std::sync::atomic::AtomicUsize);
    impl Wake for Sentinel {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let (inventory, _) = WatchInventory::new();
    let (svc, _h) = tower_test::mock::pair::<
        http::Request<kube::client::Body>,
        http::Response<kube::client::Body>,
    >();
    let ready = Arc::new(ReadyQueue::default());
    let parent = Arc::new(Sentinel(0.into()));
    let pw = Waker::from(Arc::clone(&parent));
    ready.register_waker(&pw);
    let mut sched = NamespaceWatchScheduler {
        client: kube::Client::new(svc, "default"),
        kind: "GamjaStack",
        api_version: format!("{GROUP}/{VERSION}"),
        gvk: api_resource("GamjaStack"),
        inventory,
        watch_owned_secrets: true,
        wakeup: stream::pending().boxed(),
        need_sync: false,
        sync: NamespaceSyncState::default(),
        pending: BTreeMap::new(),
        starting: BTreeMap::new(),
        active: BTreeMap::new(),
        ready,
        start_cursor: None,
        starting_cursor: None,
        poll_active_first: false,
    };
    let mut weaks = Vec::new();
    for (ns, epoch) in [("promo", 1), ("live", 2)] {
        sched.inventory.inner.write().live_namespaces.insert(
            ns.into(),
            LiveNs {
                epoch,
                init: Arc::new(AtomicU8::new(RelatedKind::ALL_BITS)),
            },
        );
        let pair = sched.make_pair(ns, epoch);
        weaks.push(Arc::downgrade(&pair.wake));
        sched.ready.push_ready_no_wake(Arc::clone(&pair.wake));
        sched.active.insert(ns.into(), pair);
    }
    let stale_wake = Waker::from(Arc::clone(&sched.make_pair("live", 1).wake));
    let held_wake = Waker::from(Arc::clone(&sched.active["promo"].wake));
    let weak_q = Arc::downgrade(&sched.ready);
    let t = std::thread::spawn(move || (0..16).for_each(|_| stale_wake.wake_by_ref()));
    drop((pw, sched));
    t.join().expect("waker thread");
    held_wake.wake_by_ref();
    assert_eq!((weak_q.strong_count(), Arc::strong_count(&parent)), (0, 1));
    drop(held_wake);
    assert!(weaks.iter().all(|w| w.strong_count() == 0));
}
