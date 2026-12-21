//! Leader-only orphan sweep for `GamjaPreview` branch deployments whose CR no longer exists.
//!
//! Strictly destroys only registry deployments with `target = branch/*` and
//! `manager = operator:{thisClusterUID}/...` after the configured grace period (default 1 h).
//! Never touches `main`, another cluster's deployments, or CLI deployments.
//!
//! ## Bounded execution and state
//! - Discovery pages `GamjaStack` and `GamjaPreview` behind a barrier before listing or cleanup.
//! - Listing pages one server page at a time (`StackRegistryClient::list`) round-robin across
//!   accounts under [`SweepLimits`], keeping only unprocessed candidates from the active page.
//! - Unavoidable retained state:
//!   - `known_scopes` / `accounts`: O(active scopes/accounts) with monotonic scope revisions,
//!     tenant credentials only (never falls back to listing or broader credentials); destroyed
//!     orphan scopes are removed only when the revision still matches.
//!   - `first_missing`: per-account `BTreeMap` of missing preview targets for grace timers;
//!     pruned only for an account whose full listing pass completed cleanly without error.
//!   - `seen_cursors`: SHA-256 digests of continuation tokens capped at [`MAX_PAGES_PER_PASS`]
//!     (4096 × 32 B = 128 KiB worst case per active discovery/account).
//! - Locks are never held across `.await`; every async step revalidates captured epochs and scope.

use super::{KIND, PreviewController};
use crate::{
    ControllerContext,
    reconcile::{api_resource, build_public_client, parse_operator_manager, validate_role_arn},
};
use kube::{
    Api, ResourceExt,
    api::{DynamicObject, ListParams},
};
use model::crypto::sha256;
use stack::{
    deploy::destroy_branch,
    engine::{ApplyOptions, StackTarget},
    target::{BranchName, Target},
};
use stack_client::{StackDeployClient, StackRegistryClient};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ops::Bound,
    sync::Arc,
    time::Duration,
};
use transport::public_client::PublicClient;

/// Default interval between leader-only orphan sweeps (10 minutes).
pub const DEFAULT_ORPHAN_SWEEP_INTERVAL: Duration = Duration::from_secs(600);
/// Default grace period after a preview CR disappears before destroying its branch (1 hour).
pub const DEFAULT_ORPHAN_GRACE_PERIOD: Duration = Duration::from_secs(3600);
/// Hard cap on pages traversed per discovery kind or account listing pass.
const MAX_PAGES_PER_PASS: usize = 4096;
const DISCOVERY_KINDS: [(&str, &str, &str); 2] = [
    ("GamjaStack", "/spec/roleArn", "/spec/account"),
    (KIND, "/spec/stack/roleArn", "/spec/stack/account"),
];

/// Explicit per-tick bounds for orphan sweep discovery, listing, lookups, and cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SweepLimits {
    pub discovery_page_limit: u32,
    pub max_discovery_pages: usize,
    pub max_registry_pages: usize,
    pub max_candidates: usize,
    pub max_lookups: usize,
    pub max_cleanups: usize,
}

impl Default for SweepLimits {
    fn default() -> Self {
        Self {
            discovery_page_limit: 64,
            max_discovery_pages: 4,
            max_registry_pages: 4,
            max_candidates: 64,
            max_lookups: 16,
            max_cleanups: 4,
        }
    }
}

impl SweepLimits {
    fn normalized(self) -> Self {
        Self {
            discovery_page_limit: self.discovery_page_limit.max(1),
            max_discovery_pages: self.max_discovery_pages.max(1),
            max_registry_pages: self.max_registry_pages.max(1),
            max_candidates: self.max_candidates.max(1),
            max_lookups: self.max_lookups.max(2),
            max_cleanups: self.max_cleanups.max(1),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SweepScope {
    pub account: String,
    pub namespace: String,
    pub role_arn: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrphanCandidate {
    pub stack: String,
    pub branch: BranchName,
    pub manager: String,
    pub cr_namespace: String,
    pub cr_name: String,
}

/// Pure eligibility filter refusing non-branch targets (incl. `main`), `cli`, and other clusters.
pub fn orphan_candidate(
    this_cluster_uid: &str,
    registry_key: &str,
    manager: Option<&str>,
) -> Option<OrphanCandidate> {
    let (stack, raw_target) = registry_key.split_once('/')?;
    if stack.is_empty() {
        return None;
    }
    let Target::Branch(branch) = Target::parse(raw_target).ok()? else {
        return None;
    };
    let manager_str = manager?;
    let (cluster_uid, cr_namespace, cr_name) = parse_operator_manager(manager_str)?;
    (cluster_uid == this_cluster_uid).then(|| OrphanCandidate {
        stack: stack.to_owned(),
        branch,
        manager: manager_str.to_owned(),
        cr_namespace: cr_namespace.to_owned(),
        cr_name: cr_name.to_owned(),
    })
}

#[derive(Default)]
struct DiscoveryState {
    kind_idx: usize,
    cursor: Option<String>,
    resource_version: Option<String>,
    seen_cursors: BTreeSet<[u8; 32]>,
    staging: BTreeMap<String, BTreeSet<SweepScope>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccountStatus {
    Listing,
    Complete,
    Failed,
}

struct AccountSweep {
    scopes: Vec<SweepScope>,
    scope_idx: usize,
    epoch: u64,
    status: AccountStatus,
    cursor: Option<String>,
    seen_cursors: BTreeSet<[u8; 32]>,
    pending: VecDeque<OrphanCandidate>,
    client: Option<Arc<PublicClient>>,
    cleanup_cursor: Option<StackTarget>,
    cleanup_done: bool,
}

impl AccountSweep {
    fn new(scopes: Vec<SweepScope>, epoch: u64) -> Self {
        Self {
            scopes,
            scope_idx: 0,
            epoch,
            status: AccountStatus::Listing,
            cursor: None,
            seen_cursors: BTreeSet::new(),
            pending: VecDeque::new(),
            client: None,
            cleanup_cursor: None,
            cleanup_done: false,
        }
    }

    fn fail(&mut self, next_epoch: u64) {
        self.epoch = next_epoch;
        self.status = AccountStatus::Failed;
        self.cursor = None;
        self.seen_cursors.clear();
        self.pending.clear();
        self.client = None;
        self.cleanup_cursor = None;
        self.cleanup_done = false;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScopeEntry {
    scope: SweepScope,
    rev: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SelectedScope {
    scope: SweepScope,
    recorded_rev: Option<u64>,
}

/// Single scope decision owner used for candidate selection, registry verification, and cleanup.
/// Never falls back to an account listing client or a different namespace's role.
fn resolve_cleanup_scope(
    known_scopes: &BTreeMap<String, ScopeEntry>,
    target: &StackTarget,
    cand: &OrphanCandidate,
    acct_scopes: &[SweepScope],
) -> Result<SelectedScope, &'static str> {
    if let Some(entry) = known_scopes.get(&cand.manager) {
        if entry.scope.account != target.account
            || entry.scope.namespace != cand.cr_namespace
            || validate_role_arn(Some(&entry.scope.role_arn), Some(&target.account)).is_err()
        {
            return Err("recorded scope disagrees with candidate");
        }
        return Ok(SelectedScope {
            scope: entry.scope.clone(),
            recorded_rev: Some(entry.rev),
        });
    }
    let mut matches = acct_scopes.iter().filter(|s| {
        s.account == target.account
            && s.namespace == cand.cr_namespace
            && validate_role_arn(Some(&s.role_arn), Some(&target.account)).is_ok()
    });
    let Some(first) = matches.next() else {
        return Err("no authorized scope for candidate namespace after restart");
    };
    if matches.next().is_some() {
        return Err("ambiguous scopes for candidate namespace after restart");
    }
    Ok(SelectedScope {
        scope: first.clone(),
        recorded_rev: None,
    })
}

struct MissingEntry {
    first_seen_ms: u64,
    seen_epoch: u64,
    candidate: OrphanCandidate,
}

struct CleanupTask {
    epoch: u64,
    acct_epoch: u64,
    target: StackTarget,
    candidate: OrphanCandidate,
    selected: SelectedScope,
}

enum NextCleanup {
    Task(Box<CleanupTask>),
    Rejected {
        target: StackTarget,
        manager: String,
        reason: &'static str,
    },
}

enum SweepPhase {
    Discovering(DiscoveryState),
    Active {
        accounts: BTreeMap<String, AccountSweep>,
        next_account: Option<String>,
        next_cleanup_account: Option<String>,
    },
}

impl Default for SweepPhase {
    fn default() -> Self {
        Self::Discovering(DiscoveryState::default())
    }
}

#[derive(Default)]
pub(super) struct SweepState {
    epoch: u64,
    next_account_epoch: u64,
    next_scope_rev: u64,
    known_scopes: BTreeMap<String, ScopeEntry>,
    first_missing: BTreeMap<String, BTreeMap<StackTarget, MissingEntry>>,
    phase: SweepPhase,
    peak_buffered_rows: usize,
    peak_cleanup_visits: usize,
}

impl SweepState {
    fn alloc_account_epoch(&mut self) -> u64 {
        self.next_account_epoch = self.next_account_epoch.wrapping_add(1);
        self.next_account_epoch
    }

    fn alloc_scope_rev(&mut self) -> u64 {
        self.next_scope_rev = self.next_scope_rev.wrapping_add(1);
        self.next_scope_rev
    }

    fn account_if_current(
        &self,
        epoch: u64,
        account: &str,
        acct_epoch: u64,
    ) -> Option<&AccountSweep> {
        if self.epoch != epoch {
            return None;
        }
        let SweepPhase::Active { accounts, .. } = &self.phase else {
            return None;
        };
        accounts.get(account).filter(|a| a.epoch == acct_epoch)
    }

    fn account_mut_if_current(
        &mut self,
        epoch: u64,
        account: &str,
        acct_epoch: u64,
    ) -> Option<&mut AccountSweep> {
        if self.epoch != epoch {
            return None;
        }
        let SweepPhase::Active { accounts, .. } = &mut self.phase else {
            return None;
        };
        accounts.get_mut(account).filter(|a| a.epoch == acct_epoch)
    }

    fn fail_account(&mut self, account: &str) {
        let next_epoch = self.alloc_account_epoch();
        if let SweepPhase::Active { accounts, .. } = &mut self.phase
            && let Some(acct) = accounts.get_mut(account)
        {
            acct.fail(next_epoch);
        }
    }

    fn clear_missing(&mut self, epoch: u64, target: &StackTarget) {
        if self.epoch == epoch
            && let Some(entries) = self.first_missing.get_mut(&target.account)
        {
            entries.remove(target);
            if entries.is_empty() {
                self.first_missing.remove(&target.account);
            }
        }
    }

    fn is_cleanup_current(&self, task: &CleanupTask, now_ms: u64, grace_ms: u64) -> bool {
        let Some(acct) = self.account_if_current(task.epoch, &task.target.account, task.acct_epoch)
        else {
            return false;
        };
        if acct.status != AccountStatus::Complete {
            return false;
        }
        let missing_ok = self
            .first_missing
            .get(&task.target.account)
            .and_then(|m| m.get(&task.target))
            .is_some_and(|e| {
                e.seen_epoch == task.acct_epoch
                    && e.candidate.manager == task.candidate.manager
                    && now_ms.saturating_sub(e.first_seen_ms) >= grace_ms
            });
        missing_ok
            && resolve_cleanup_scope(
                &self.known_scopes,
                &task.target,
                &task.candidate,
                &acct.scopes,
            )
            .is_ok_and(|fresh| fresh == task.selected)
    }

    pub(super) fn register_scope(&mut self, key: String, scope: SweepScope) {
        if self
            .known_scopes
            .get(&key)
            .is_some_and(|cur| cur.scope == scope)
        {
            return;
        }
        let rev = self.alloc_scope_rev();
        let prev = self.known_scopes.insert(
            key,
            ScopeEntry {
                scope: scope.clone(),
                rev,
            },
        );
        if !matches!(self.phase, SweepPhase::Active { .. }) {
            return;
        }
        let prev_changed = prev.is_some();
        let affected: Vec<String> = prev
            .map(|p| p.scope.account)
            .into_iter()
            .chain([scope.account.clone()])
            .collect();
        for target_account in affected {
            let needs_reset = matches!(
                &self.phase,
                SweepPhase::Active { accounts, .. }
                    if accounts.get(&target_account).is_some_and(|a| {
                        prev_changed || !a.scopes.contains(&scope)
                    })
            );
            if needs_reset {
                self.fail_account(&target_account);
            }
        }
    }

    pub(super) fn reset(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.first_missing.clear();
        self.phase = SweepPhase::default();
    }

    fn abort_discovery(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        if let SweepPhase::Discovering(disc) = &mut self.phase {
            *disc = DiscoveryState::default();
        } else {
            self.phase = SweepPhase::default();
        }
    }

    fn finish_account_listing(&mut self, account: &str) {
        let SweepPhase::Active { accounts, .. } = &mut self.phase else {
            return;
        };
        let Some(acct) = accounts.get_mut(account) else {
            return;
        };
        let pass_epoch = acct.epoch;
        acct.status = AccountStatus::Complete;
        acct.cleanup_cursor = None;
        let empty = match self.first_missing.get_mut(account) {
            Some(entries) => {
                entries.retain(|_, entry| entry.seen_epoch == pass_epoch);
                entries.is_empty()
            }
            None => true,
        };
        if empty {
            self.first_missing.remove(account);
        }
        acct.cleanup_done = empty;
    }

    fn next_listing_account(&mut self, can_drain: bool, can_fetch: bool) -> Option<(String, bool)> {
        let SweepPhase::Active {
            accounts,
            next_account,
            ..
        } = &mut self.phase
        else {
            return None;
        };
        pick_round_robin(accounts, next_account, |_, acct| {
            let has_pending = !acct.pending.is_empty();
            (acct.status == AccountStatus::Listing
                && ((has_pending && can_drain) || (!has_pending && can_fetch)))
                .then_some(has_pending)
        })
    }

    fn next_cleanup_target(
        &mut self,
        now_ms: u64,
        grace_ms: u64,
        remaining_visits: &mut usize,
        turn_visits: &mut usize,
    ) -> Option<NextCleanup> {
        let SweepPhase::Active {
            accounts,
            next_cleanup_account,
            ..
        } = &mut self.phase
        else {
            return None;
        };
        while *remaining_visits > 0 {
            let Some((acct_name, ())) =
                pick_round_robin(accounts, next_cleanup_account, |_, acct| {
                    (acct.status == AccountStatus::Complete && !acct.cleanup_done).then_some(())
                })
            else {
                return None;
            };
            let acct = accounts.get_mut(&acct_name)?;
            let start = match acct.cleanup_cursor.as_ref() {
                Some(t) => Bound::Excluded(t),
                None => Bound::Unbounded,
            };
            let entries = self.first_missing.get(&acct_name);
            let Some((target, entry)) =
                entries.and_then(|m| m.range((start, Bound::Unbounded)).next())
            else {
                acct.cleanup_done = true;
                continue;
            };
            let target = target.clone();
            let done_after = entries
                .and_then(|m| m.range((Bound::Excluded(&target), Bound::Unbounded)).next())
                .is_none();
            acct.cleanup_cursor = Some(target.clone());
            acct.cleanup_done = done_after;
            *remaining_visits -= 1;
            *turn_visits += 1;
            if entry.seen_epoch != acct.epoch
                || now_ms.saturating_sub(entry.first_seen_ms) < grace_ms
            {
                continue;
            }
            let cand = entry.candidate.clone();
            return Some(
                match resolve_cleanup_scope(&self.known_scopes, &target, &cand, &acct.scopes) {
                    Ok(selected) => NextCleanup::Task(Box::new(CleanupTask {
                        epoch: self.epoch,
                        acct_epoch: acct.epoch,
                        target,
                        candidate: cand,
                        selected,
                    })),
                    Err(reason) => NextCleanup::Rejected {
                        target,
                        manager: cand.manager,
                        reason,
                    },
                },
            );
        }
        None
    }

    fn commit_discovery(&mut self) {
        let SweepPhase::Discovering(disc) = std::mem::take(&mut self.phase) else {
            return;
        };
        let mut unique = disc.staging;
        for entry in self.known_scopes.values() {
            unique
                .entry(entry.scope.account.clone())
                .or_default()
                .insert(entry.scope.clone());
        }
        let accounts = unique
            .into_iter()
            .map(|(account, scopes)| {
                let epoch = self.alloc_account_epoch();
                (
                    account,
                    AccountSweep::new(scopes.into_iter().collect(), epoch),
                )
            })
            .collect();
        self.phase = SweepPhase::Active {
            accounts,
            next_account: None,
            next_cleanup_account: None,
        };
    }
}

fn pick_round_robin<T>(
    accounts: &BTreeMap<String, AccountSweep>,
    cursor: &mut Option<String>,
    mut f: impl FnMut(&str, &AccountSweep) -> Option<T>,
) -> Option<(String, T)> {
    let start = cursor.as_deref().unwrap_or("");
    let found = accounts
        .range::<str, _>((Bound::Included(start), Bound::Unbounded))
        .chain(accounts.range::<str, _>((Bound::Unbounded, Bound::Excluded(start))))
        .find_map(|(k, v)| f(k, v).map(|out| (k.clone(), out)))?;
    *cursor = accounts
        .range::<str, _>((Bound::Excluded(found.0.as_str()), Bound::Unbounded))
        .next()
        .or_else(|| accounts.iter().next())
        .map(|(k, _)| k.clone());
    Some(found)
}

fn record_cursor(seen: &mut BTreeSet<[u8; 32]>, cursor: &str) -> bool {
    seen.len() < MAX_PAGES_PER_PASS && seen.insert(sha256(cursor.as_bytes()))
}

impl PreviewController {
    /// Register a known tenant credential scope for orphan sweep discovery.
    pub fn register_sweep_scope(&self, key: impl Into<String>, scope: SweepScope) {
        self.sweep.lock().register_scope(key.into(), scope);
    }

    /// Clear in-flight sweep cursors, discovery state, and grace timers conservatively.
    pub fn reset_sweep_state(&self) {
        self.sweep.lock().reset();
    }

    /// High-water mark of buffered candidate deployment rows across all accounts.
    pub fn peak_buffered_rows(&self) -> usize {
        self.sweep.lock().peak_buffered_rows
    }

    /// High-water mark of cleanup candidates examined in a single sweep turn.
    pub fn peak_cleanup_visits(&self) -> usize {
        self.sweep.lock().peak_cleanup_visits
    }

    /// Execute one bounded orphan sweep tick, returning the number of destroyed branches.
    pub async fn sweep_once(&self, ctx: &ControllerContext) -> usize {
        let mut budget = self.sweep_limits.normalized();
        let now_ms = self.clock.now_ms();
        let grace_ms = self.orphan_grace.as_millis().min(u64::MAX as u128) as u64;

        if !self.advance_discovery(ctx, &mut budget).await {
            return 0;
        }
        self.advance_listing(ctx, now_ms, &mut budget).await;
        let (destroyed, visits) = self
            .advance_cleanup(ctx, now_ms, grace_ms, &mut budget)
            .await;

        let mut state = self.sweep.lock();
        state.peak_cleanup_visits = state.peak_cleanup_visits.max(visits);
        let done = matches!(
            &state.phase,
            SweepPhase::Active { accounts, .. }
                if accounts.values().all(|a| {
                    a.status == AccountStatus::Failed
                        || (a.status == AccountStatus::Complete && a.cleanup_done)
                })
        );
        if done {
            state.phase = SweepPhase::default();
        }
        destroyed
    }

    async fn advance_discovery(&self, ctx: &ControllerContext, budget: &mut SweepLimits) -> bool {
        loop {
            let (epoch, kind_idx, cursor) = {
                let state = self.sweep.lock();
                match &state.phase {
                    SweepPhase::Active { .. } => return true,
                    SweepPhase::Discovering(disc) => {
                        if budget.max_discovery_pages == 0 {
                            return false;
                        }
                        (state.epoch, disc.kind_idx, disc.cursor.clone())
                    }
                }
            };
            let (kind, role_ptr, acct_ptr) = DISCOVERY_KINDS[kind_idx];
            let api = Api::<DynamicObject>::all_with(ctx.client.clone(), &api_resource(kind));
            let mut params = ListParams::default().limit(budget.discovery_page_limit);
            if let Some(tok) = cursor {
                params = params.continue_token(&tok);
            }
            budget.max_discovery_pages -= 1;
            let Ok(list) = api.list(&params).await else {
                let mut state = self.sweep.lock();
                if state.epoch == epoch {
                    state.abort_discovery();
                }
                return false;
            };

            let mut state = self.sweep.lock();
            if state.epoch != epoch {
                return false;
            }
            let page_rv = list.metadata.resource_version.filter(|s| !s.is_empty());
            let next = list.metadata.continue_.filter(|s| !s.is_empty());
            let SweepPhase::Discovering(disc) = &mut state.phase else {
                return true;
            };
            if disc.resource_version.is_some() && disc.resource_version != page_rv {
                state.abort_discovery();
                return false;
            }
            if disc.resource_version.is_none() {
                disc.resource_version = page_rv;
            }
            for obj in list.items {
                let Some(namespace) = obj.namespace() else {
                    continue;
                };
                let role_raw = obj.data.pointer(role_ptr).and_then(|v| v.as_str());
                let acct_raw = obj.data.pointer(acct_ptr).and_then(|v| v.as_str());
                if let Ok((role_arn, account)) = validate_role_arn(role_raw, acct_raw) {
                    disc.staging
                        .entry(account.clone())
                        .or_default()
                        .insert(SweepScope {
                            account,
                            namespace,
                            role_arn,
                        });
                }
            }
            match next {
                Some(tok) if record_cursor(&mut disc.seen_cursors, &tok) => {
                    disc.cursor = Some(tok);
                }
                Some(_) => {
                    state.abort_discovery();
                    return false;
                }
                None => {
                    disc.kind_idx += 1;
                    disc.cursor = None;
                    disc.resource_version = None;
                    disc.seen_cursors.clear();
                    if disc.kind_idx >= DISCOVERY_KINDS.len() {
                        state.commit_discovery();
                        return true;
                    }
                }
            }
        }
    }

    async fn advance_listing(
        &self,
        ctx: &ControllerContext,
        now_ms: u64,
        budget: &mut SweepLimits,
    ) {
        let preview_res = api_resource(KIND);
        loop {
            let can_drain = budget.max_candidates > 0 && budget.max_lookups > 0;
            let can_fetch = budget.max_registry_pages > 0 && budget.max_lookups > 0;
            let Some((account, has_pending)) =
                self.sweep.lock().next_listing_account(can_drain, can_fetch)
            else {
                break;
            };
            if has_pending {
                self.drain_one_candidate(ctx, &preview_res, &account, now_ms, budget)
                    .await;
            } else {
                self.fetch_one_registry_page(ctx, &account, budget).await;
            }
        }
    }

    async fn drain_one_candidate(
        &self,
        ctx: &ControllerContext,
        preview_res: &kube::core::ApiResource,
        account: &str,
        now_ms: u64,
        budget: &mut SweepLimits,
    ) {
        let (epoch, acct_epoch, cand) = {
            let mut state = self.sweep.lock();
            let epoch = state.epoch;
            let SweepPhase::Active { accounts, .. } = &mut state.phase else {
                return;
            };
            let Some(acct) = accounts.get_mut(account) else {
                return;
            };
            let Some(cand) = acct.pending.pop_front() else {
                return;
            };
            (epoch, acct.epoch, cand)
        };
        budget.max_candidates -= 1;
        budget.max_lookups -= 1;

        let target = StackTarget::new(account, &cand.stack, cand.branch.registry_target());
        let api = Api::<DynamicObject>::namespaced_with(
            ctx.client.clone(),
            &cand.cr_namespace,
            preview_res,
        );
        let lookup = api.get_opt(&cand.cr_name).await;

        let mut state = self.sweep.lock();
        let Some(complete) = state
            .account_if_current(epoch, account, acct_epoch)
            .map(|a| a.pending.is_empty() && a.cursor.is_none())
        else {
            return;
        };
        match lookup {
            Ok(Some(_)) => {
                state.clear_missing(epoch, &target);
            }
            // Never destroy on a transient K8s API error, and keep recorded missing entries alive.
            Err(_) => {
                if let Some(entry) = state
                    .first_missing
                    .get_mut(account)
                    .and_then(|m| m.get_mut(&target))
                {
                    entry.seen_epoch = acct_epoch;
                }
            }
            Ok(None) => {
                let entry = state
                    .first_missing
                    .entry(account.to_owned())
                    .or_default()
                    .entry(target)
                    .or_insert(MissingEntry {
                        first_seen_ms: now_ms,
                        seen_epoch: acct_epoch,
                        candidate: cand.clone(),
                    });
                entry.seen_epoch = acct_epoch;
                entry.candidate = cand;
            }
        }
        if complete {
            state.finish_account_listing(account);
        }
    }

    async fn fetch_one_registry_page(
        &self,
        ctx: &ControllerContext,
        account: &str,
        budget: &mut SweepLimits,
    ) {
        let (epoch, acct_epoch, scope, has_next_scope, cursor, cached_client) = {
            let mut state = self.sweep.lock();
            let SweepPhase::Active { accounts, .. } = &state.phase else {
                return;
            };
            let Some(acct) = accounts.get(account) else {
                return;
            };
            let Some(scope) = acct.scopes.get(acct.scope_idx).cloned() else {
                state.fail_account(account);
                return;
            };
            (
                state.epoch,
                acct.epoch,
                scope,
                acct.scope_idx + 1 < acct.scopes.len(),
                acct.cursor.clone(),
                acct.client.clone(),
            )
        };
        budget.max_registry_pages -= 1;

        let client = match cached_client {
            Some(c) => Ok(c),
            None => build_public_client(ctx, &scope.namespace, &scope.role_arn).await,
        };
        let page_result = match client {
            Ok(client) => StackRegistryClient::public(client.clone(), vec![])
                .list(account, String::new(), cursor.clone())
                .await
                .map(|res| (client, res))
                .ok(),
            Err(_) => None,
        };

        let mut state = self.sweep.lock();
        let Some(acct) = state.account_mut_if_current(epoch, account, acct_epoch) else {
            return;
        };
        let Some((client, (items, next))) = page_result else {
            if cursor.is_none() && has_next_scope {
                acct.scope_idx += 1;
                acct.client = None;
            } else {
                state.fail_account(account);
            }
            return;
        };
        let next = next.filter(|s| !s.is_empty());
        if next
            .as_deref()
            .is_some_and(|tok| !record_cursor(&mut acct.seen_cursors, tok))
        {
            state.fail_account(account);
            return;
        }
        acct.client = Some(client);
        acct.cursor = next;
        acct.pending.extend(
            items
                .into_iter()
                .filter_map(|(k, s)| orphan_candidate(&self.cluster_uid, &k, s.manager.as_deref())),
        );
        let finished = acct.pending.is_empty() && acct.cursor.is_none();
        if let SweepPhase::Active { accounts, .. } = &state.phase {
            let buffered = accounts.values().map(|a| a.pending.len()).sum();
            state.peak_buffered_rows = state.peak_buffered_rows.max(buffered);
        }
        if finished {
            state.finish_account_listing(account);
        }
    }

    async fn advance_cleanup(
        &self,
        ctx: &ControllerContext,
        now_ms: u64,
        grace_ms: u64,
        budget: &mut SweepLimits,
    ) -> (usize, usize) {
        let preview_res = api_resource(KIND);
        let mut destroyed = 0usize;
        let mut visits = 0usize;

        while budget.max_cleanups > 0 && budget.max_lookups >= 2 && budget.max_candidates > 0 {
            let Some(next) = self.sweep.lock().next_cleanup_target(
                now_ms,
                grace_ms,
                &mut budget.max_candidates,
                &mut visits,
            ) else {
                break;
            };
            let task = match next {
                NextCleanup::Task(task) => *task,
                NextCleanup::Rejected {
                    target,
                    manager,
                    reason,
                } => {
                    model::log::warn(
                        "gamja-operator",
                        "orphan preview cleanup skipped",
                        &[
                            model::log::Field::display("target", &target),
                            model::log::Field::str("manager", &manager),
                            model::log::Field::str("reason", reason),
                        ],
                    );
                    continue;
                }
            };
            budget.max_lookups -= 2;

            // Revalidate live CR absence immediately before destroy.
            let api = Api::<DynamicObject>::namespaced_with(
                ctx.client.clone(),
                &task.candidate.cr_namespace,
                &preview_res,
            );
            match api.get_opt(&task.candidate.cr_name).await {
                Ok(None) => {}
                Ok(Some(_)) => {
                    self.sweep.lock().clear_missing(task.epoch, &task.target);
                    continue;
                }
                Err(_) => continue,
            }

            let destroy_client = match build_public_client(
                ctx,
                &task.selected.scope.namespace,
                &task.selected.scope.role_arn,
            )
            .await
            {
                Ok(client) => client,
                Err(err) => {
                    model::log::warn(
                        "gamja-operator",
                        "orphan preview cleanup skipped: scope client failed",
                        &[
                            model::log::Field::display("target", &task.target),
                            model::log::Field::str("manager", &task.candidate.manager),
                            model::log::Field::str("namespace", &task.selected.scope.namespace),
                            model::log::Field::str("role_arn", &task.selected.scope.role_arn),
                            model::log::Field::str("error", err),
                        ],
                    );
                    continue;
                }
            };

            if !self
                .sweep
                .lock()
                .is_cleanup_current(&task, now_ms, grace_ms)
            {
                continue;
            }

            // Revalidate authoritative registry ownership and target immediately before destroy.
            let registry = StackRegistryClient::public(destroy_client.clone(), vec![]);
            let Ok((summary, _, _)) = registry.get(&task.target).await else {
                continue;
            };
            let key = format!("{}/{}", task.target.stack, task.target.target);
            if !orphan_candidate(&self.cluster_uid, &key, summary.manager.as_deref())
                .is_some_and(|fresh| fresh.manager == task.candidate.manager)
            {
                self.sweep.lock().clear_missing(task.epoch, &task.target);
                continue;
            }

            // Re-check leadership, account epoch, complete status, grace, and current scope right before destroy.
            if !self
                .sweep
                .lock()
                .is_cleanup_current(&task, now_ms, grace_ms)
            {
                continue;
            }

            budget.max_cleanups -= 1;
            let deploy_client =
                StackDeployClient::public(destroy_client).with_apply_options(ApplyOptions {
                    holder: format!("orphan-sweep-{}", self.cluster_uid),
                    ..Default::default()
                });
            let started = std::time::Instant::now();
            match destroy_branch(
                &deploy_client,
                &task.target.account,
                &task.candidate.stack,
                &task.candidate.branch,
                &task.candidate.manager,
            )
            .await
            {
                Ok(_) => {
                    let mut state = self.sweep.lock();
                    if state.epoch == task.epoch {
                        state.clear_missing(task.epoch, &task.target);
                        if state
                            .known_scopes
                            .get(&task.candidate.manager)
                            .is_some_and(|e| {
                                Some(e.rev) == task.selected.recorded_rev
                                    && e.scope == task.selected.scope
                            })
                        {
                            state.known_scopes.remove(&task.candidate.manager);
                        }
                    }
                    drop(state);
                    ctx.metrics.record_reconcile(
                        "GamjaPreviewOrphanSweep",
                        "Destroyed",
                        started.elapsed(),
                    );
                    destroyed += 1;
                }
                Err(err) => {
                    ctx.metrics.record_reconcile(
                        "GamjaPreviewOrphanSweep",
                        "Failed",
                        started.elapsed(),
                    );
                    model::log::warn(
                        "gamja-operator",
                        "orphan preview sweep failed",
                        &[
                            model::log::Field::display("target", &task.target),
                            model::log::Field::display("error", &err),
                        ],
                    );
                }
            }
        }
        (destroyed, visits)
    }
}
