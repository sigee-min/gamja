//! Leader-only orphan sweep for `GamjaPreview` branch deployments whose CR no longer exists.
//!
//! Strictly destroys only registry deployments with `target = branch/*` and
//! `manager = operator:{thisClusterUID}/...` after the configured grace period (default 1 h).
//! Never touches `main`, another cluster's deployments, or CLI deployments.
//!
//! ## Bounded execution and state
//! - Discovery pages `GamjaStack` and `GamjaPreview` with Kubernetes continuations and forms a
//!   barrier: listing and cleanup run only after a complete discovery pass succeeds.
//! - Deployment listing pages one server page at a time (`StackRegistryClient::list`) and rotates
//!   round-robin across accounts under explicit per-tick [`SweepLimits`]. Only unprocessed
//!   candidate rows from the active server page are buffered (`pending`, bounded by one page,
//!   independent of account size); non-candidate rows are discarded immediately.
//! - Unavoidable retained state:
//!   - `known_scopes` / `accounts`: O(active scopes/accounts), holding tenant credentials only
//!     (no fallback to broader credentials); destroyed orphan scopes are removed.
//!   - `first_missing`: O(currently missing preview targets) to preserve grace start times across
//!     ticks. Pruned only when an account completes a full listing pass without error.
//!   - `seen_cursor_digests`: SHA-256 digests of continuation tokens for the active pass, capped
//!     at [`MAX_PAGES_PER_PASS`] (4096 × 32 B = 128 KiB worst case per active discovery/account).
//! - Locks are never held across `.await`. Every async step validates its captured epoch (and
//!   account epoch/scopes) on completion, discarding stale results after resets or leadership loss.

use super::{KIND, PreviewController};
use crate::{
    ControllerContext,
    reconcile::{api_resource, build_public_client, parse_operator_manager, validate_role_arn},
};
use contracts::stack_rpc::Summary;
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

/// Explicit per-tick bounds for orphan sweep discovery, listing, lookups, and cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SweepLimits {
    /// Kubernetes list page size (`limit=`) for scope discovery.
    pub discovery_page_limit: u32,
    /// Maximum Kubernetes scope discovery list pages fetched per tick.
    pub max_discovery_pages: usize,
    /// Maximum registry `ListDeployments` pages fetched per tick across all accounts.
    pub max_registry_pages: usize,
    /// Maximum buffered candidate rows drained per tick.
    pub max_candidates: usize,
    /// Maximum live lookups (`get_opt` and cleanup `registry.get`) per tick.
    pub max_lookups: usize,
    /// Maximum `destroy_branch` cleanup operations per tick.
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

/// Pure eligibility filter for orphan sweep candidates.
///
/// Refuses:
/// - any non-branch target (including `main`),
/// - any deployment without a manager or managed by `cli`,
/// - any deployment managed by another cluster UID.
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
    if cluster_uid != this_cluster_uid {
        return None;
    }
    Some(OrphanCandidate {
        stack: stack.to_owned(),
        branch,
        manager: manager_str.to_owned(),
        cr_namespace: cr_namespace.to_owned(),
        cr_name: cr_name.to_owned(),
    })
}

const DISCOVERY_KINDS: [(&str, &str, &str); 2] = [
    ("GamjaStack", "/spec/roleArn", "/spec/account"),
    (KIND, "/spec/stack/roleArn", "/spec/stack/account"),
];

#[derive(Default)]
struct DiscoveryState {
    kind_idx: usize,
    cursor: Option<String>,
    resource_version: Option<String>,
    seen_cursors: BTreeSet<[u8; 32]>,
    staging: BTreeMap<String, BTreeSet<SweepScope>>,
}

impl DiscoveryState {
    fn reset(&mut self) {
        *self = Self::default();
    }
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
    pass_epoch: u64,
    started: bool,
    status: AccountStatus,
    cursor: Option<String>,
    seen_cursors: BTreeSet<[u8; 32]>,
    pending: VecDeque<OrphanCandidate>,
    client: Option<Arc<PublicClient>>,
    attempted: BTreeSet<StackTarget>,
}

impl AccountSweep {
    fn new(scopes: Vec<SweepScope>, epoch: u64) -> Self {
        Self {
            scopes,
            scope_idx: 0,
            epoch,
            pass_epoch: epoch,
            started: false,
            status: AccountStatus::Listing,
            cursor: None,
            seen_cursors: BTreeSet::new(),
            pending: VecDeque::new(),
            client: None,
            attempted: BTreeSet::new(),
        }
    }

    fn reset_pass(&mut self, next_epoch: u64, status: AccountStatus) {
        self.epoch = next_epoch;
        self.pass_epoch = next_epoch;
        self.started = false;
        self.status = status;
        self.cursor = None;
        self.seen_cursors.clear();
        self.pending.clear();
        self.client = None;
        self.attempted.clear();
    }

    fn active_scope(&self) -> Option<&SweepScope> {
        self.scopes.get(self.scope_idx)
    }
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
    recorded_scope: Option<SweepScope>,
    listing_client: Option<Arc<PublicClient>>,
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
    known_scopes: BTreeMap<String, SweepScope>,
    first_missing: BTreeMap<StackTarget, MissingEntry>,
    phase: SweepPhase,
    peak_buffered_rows: usize,
}

impl SweepState {
    fn alloc_account_epoch(&mut self) -> u64 {
        self.next_account_epoch = self.next_account_epoch.wrapping_add(1);
        self.next_account_epoch
    }

    pub(super) fn register_scope(&mut self, key: String, scope: SweepScope) {
        let prev = self.known_scopes.insert(key, scope.clone());
        if prev.as_ref() == Some(&scope) {
            return;
        }
        let affected_prev = prev.map(|p| p.account);
        if let SweepPhase::Active { accounts, .. } = &mut self.phase {
            for target_account in affected_prev.into_iter().chain([scope.account.clone()]) {
                if let Some(acct) = accounts.get_mut(&target_account)
                    && !acct.scopes.contains(&scope)
                {
                    let next_epoch = self.next_account_epoch.wrapping_add(1);
                    self.next_account_epoch = next_epoch;
                    acct.reset_pass(next_epoch, AccountStatus::Failed);
                }
            }
        }
    }

    pub(super) fn reset(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.first_missing.clear();
        self.phase = SweepPhase::default();
    }

    fn record_peak_buffer(&mut self) {
        let buffered = match &self.phase {
            SweepPhase::Discovering(_) => 0,
            SweepPhase::Active { accounts, .. } => accounts.values().map(|a| a.pending.len()).sum(),
        };
        self.peak_buffered_rows = self.peak_buffered_rows.max(buffered);
    }

    fn abort_discovery(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        if let SweepPhase::Discovering(disc) = &mut self.phase {
            disc.reset();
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
        let pass_epoch = acct.pass_epoch;
        acct.status = AccountStatus::Complete;
        self.first_missing
            .retain(|target, entry| target.account != account || entry.seen_epoch == pass_epoch);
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
        if accounts.is_empty() {
            return None;
        }
        let ordered: Vec<String> = accounts.keys().cloned().collect();
        let start = next_account
            .as_deref()
            .and_then(|name| ordered.iter().position(|k| k.as_str() >= name))
            .unwrap_or(0);
        for offset in 0..ordered.len() {
            let idx = (start + offset) % ordered.len();
            let key = &ordered[idx];
            let acct = &accounts[key];
            if acct.status != AccountStatus::Listing {
                continue;
            }
            let has_pending = !acct.pending.is_empty();
            if (has_pending && can_drain) || (!has_pending && can_fetch) {
                *next_account = Some(ordered[(idx + 1) % ordered.len()].clone());
                return Some((key.clone(), has_pending));
            }
        }
        None
    }

    fn next_cleanup_target(&mut self, now_ms: u64, grace_ms: u64) -> Option<CleanupTask> {
        let SweepPhase::Active {
            accounts,
            next_cleanup_account,
            ..
        } = &mut self.phase
        else {
            return None;
        };
        let ordered: Vec<String> = accounts.keys().cloned().collect();
        if ordered.is_empty() {
            return None;
        }
        let start = next_cleanup_account
            .as_deref()
            .and_then(|name| ordered.iter().position(|k| k.as_str() >= name))
            .unwrap_or(0);
        for offset in 0..ordered.len() {
            let idx = (start + offset) % ordered.len();
            let acct_name = &ordered[idx];
            let Some(acct) = accounts.get_mut(acct_name) else {
                continue;
            };
            if acct.status != AccountStatus::Complete {
                continue;
            }
            let Some((target, candidate)) = self.first_missing.iter().find_map(|(t, e)| {
                (t.account == *acct_name
                    && e.seen_epoch == acct.pass_epoch
                    && now_ms.saturating_sub(e.first_seen_ms) >= grace_ms
                    && !acct.attempted.contains(t))
                .then(|| (t.clone(), e.candidate.clone()))
            }) else {
                continue;
            };
            acct.attempted.insert(target.clone());
            *next_cleanup_account = Some(ordered[(idx + 1) % ordered.len()].clone());
            let recorded_scope = self.known_scopes.get(&candidate.manager).cloned();
            return Some(CleanupTask {
                epoch: self.epoch,
                acct_epoch: acct.epoch,
                target,
                candidate,
                recorded_scope,
                listing_client: acct.client.clone(),
            });
        }
        None
    }

    fn has_pending_cleanup(&self, now_ms: u64, grace_ms: u64) -> bool {
        let SweepPhase::Active { accounts, .. } = &self.phase else {
            return false;
        };
        self.first_missing.iter().any(|(target, entry)| {
            accounts.get(&target.account).is_some_and(|acct| {
                acct.status == AccountStatus::Complete
                    && entry.seen_epoch == acct.pass_epoch
                    && !acct.attempted.contains(target)
                    && now_ms.saturating_sub(entry.first_seen_ms) >= grace_ms
            })
        })
    }

    fn all_accounts_settled(&self) -> bool {
        match &self.phase {
            SweepPhase::Discovering(_) => false,
            SweepPhase::Active { accounts, .. } => accounts
                .values()
                .all(|a| a.status != AccountStatus::Listing),
        }
    }

    fn commit_discovery(&mut self) {
        let SweepPhase::Discovering(disc) = std::mem::take(&mut self.phase) else {
            return;
        };
        let mut unique = disc.staging;
        for scope in self.known_scopes.values() {
            unique
                .entry(scope.account.clone())
                .or_default()
                .insert(scope.clone());
        }
        let mut accounts = BTreeMap::new();
        for (account, scopes) in unique {
            let epoch = self.alloc_account_epoch();
            accounts.insert(
                account,
                AccountSweep::new(scopes.into_iter().collect(), epoch),
            );
        }
        self.phase = SweepPhase::Active {
            accounts,
            next_account: None,
            next_cleanup_account: None,
        };
    }
}

struct SweepBudget {
    discovery_pages: usize,
    registry_pages: usize,
    candidates: usize,
    lookups: usize,
    cleanups: usize,
}

impl SweepBudget {
    fn from_limits(limits: SweepLimits) -> Self {
        Self {
            discovery_pages: limits.max_discovery_pages,
            registry_pages: limits.max_registry_pages,
            candidates: limits.max_candidates,
            lookups: limits.max_lookups,
            cleanups: limits.max_cleanups,
        }
    }
}

fn check_and_record_cursor(seen: &mut BTreeSet<[u8; 32]>, cursor: &str) -> bool {
    if seen.len() >= MAX_PAGES_PER_PASS {
        return false;
    }
    seen.insert(sha256(cursor.as_bytes()))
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

    /// Execute one bounded orphan sweep tick.
    /// Returns the number of orphaned branch deployments destroyed in this tick.
    pub async fn sweep_once(&self, ctx: &ControllerContext) -> usize {
        let limits = self.sweep_limits.normalized();
        let mut budget = SweepBudget::from_limits(limits);
        let now_ms = self.clock.now_ms();
        let grace_ms = self.orphan_grace.as_millis().min(u64::MAX as u128) as u64;

        if !self
            .advance_discovery(ctx, limits.discovery_page_limit, &mut budget)
            .await
        {
            return 0;
        }
        self.advance_listing(ctx, now_ms, &mut budget).await;
        let destroyed = self
            .advance_cleanup(ctx, now_ms, grace_ms, &mut budget)
            .await;

        let mut state = self.sweep.lock();
        if state.all_accounts_settled() && !state.has_pending_cleanup(now_ms, grace_ms) {
            state.phase = SweepPhase::default();
        }
        destroyed
    }

    async fn advance_discovery(
        &self,
        ctx: &ControllerContext,
        page_limit: u32,
        budget: &mut SweepBudget,
    ) -> bool {
        loop {
            let (epoch, kind_idx, cursor) = {
                let state = self.sweep.lock();
                match &state.phase {
                    SweepPhase::Active { .. } => return true,
                    SweepPhase::Discovering(disc) => {
                        if budget.discovery_pages == 0 {
                            return false;
                        }
                        (state.epoch, disc.kind_idx, disc.cursor.clone())
                    }
                }
            };
            let (kind, role_ptr, acct_ptr) = DISCOVERY_KINDS[kind_idx];
            let api = Api::<DynamicObject>::all_with(ctx.client.clone(), &api_resource(kind));
            let mut params = ListParams::default().limit(page_limit);
            if let Some(tok) = cursor {
                params = params.continue_token(&tok);
            }
            budget.discovery_pages -= 1;
            let list = match api.list(&params).await {
                Ok(list) => list,
                Err(_) => {
                    let mut state = self.sweep.lock();
                    if state.epoch == epoch {
                        state.abort_discovery();
                    }
                    return false;
                }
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
                let Some(ns) = obj.namespace() else {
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
                            namespace: ns,
                            role_arn,
                        });
                }
            }
            match next {
                Some(tok) => {
                    if !check_and_record_cursor(&mut disc.seen_cursors, &tok) {
                        state.abort_discovery();
                        return false;
                    }
                    disc.cursor = Some(tok);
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
        budget: &mut SweepBudget,
    ) {
        let preview_res = api_resource(KIND);
        loop {
            let can_drain = budget.candidates > 0 && budget.lookups > 0;
            let can_fetch = budget.registry_pages > 0 && budget.lookups > 0;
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
        budget: &mut SweepBudget,
    ) {
        let (epoch, acct_epoch, pass_epoch, cand) = {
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
            (epoch, acct.epoch, acct.pass_epoch, cand)
        };
        budget.candidates -= 1;
        budget.lookups -= 1;

        let target = StackTarget::new(account, &cand.stack, cand.branch.registry_target());
        let api = Api::<DynamicObject>::namespaced_with(
            ctx.client.clone(),
            &cand.cr_namespace,
            preview_res,
        );
        let lookup = api.get_opt(&cand.cr_name).await;

        let mut state = self.sweep.lock();
        if state.epoch != epoch {
            return;
        }
        let still_same_pass = matches!(
            &state.phase,
            SweepPhase::Active { accounts, .. }
                if accounts.get(account).is_some_and(|a| a.epoch == acct_epoch)
        );
        if !still_same_pass {
            return;
        }
        match lookup {
            Ok(Some(_)) => {
                state.first_missing.remove(&target);
            }
            Err(_) => {
                // Never destroy on a transient Kubernetes API error, and do not prune
                // an already-recorded missing target while this listing pass continues.
                if let Some(entry) = state.first_missing.get_mut(&target) {
                    entry.seen_epoch = pass_epoch;
                }
            }
            Ok(None) => {
                let entry = state.first_missing.entry(target).or_insert(MissingEntry {
                    first_seen_ms: now_ms,
                    seen_epoch: pass_epoch,
                    candidate: cand.clone(),
                });
                entry.seen_epoch = pass_epoch;
                entry.candidate = cand;
            }
        }
        let complete = matches!(
            &state.phase,
            SweepPhase::Active { accounts, .. }
                if accounts.get(account).is_some_and(|a| {
                    a.epoch == acct_epoch && a.started && a.pending.is_empty() && a.cursor.is_none()
                })
        );
        if complete {
            state.finish_account_listing(account);
        }
    }

    async fn fetch_one_registry_page(
        &self,
        ctx: &ControllerContext,
        account: &str,
        budget: &mut SweepBudget,
    ) {
        let (epoch, acct_epoch, scope, has_next_scope, cursor, cached_client) = {
            let state = self.sweep.lock();
            let SweepPhase::Active { accounts, .. } = &state.phase else {
                return;
            };
            let Some(acct) = accounts.get(account) else {
                return;
            };
            let Some(scope) = acct.active_scope().cloned() else {
                let mut state = state;
                let next_epoch = state.alloc_account_epoch();
                if let SweepPhase::Active { accounts, .. } = &mut state.phase
                    && let Some(acct) = accounts.get_mut(account)
                {
                    acct.reset_pass(next_epoch, AccountStatus::Failed);
                }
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
        budget.registry_pages -= 1;

        let client = match cached_client {
            Some(c) => Ok(c),
            None => build_public_client(ctx, &scope.namespace, &scope.role_arn).await,
        };
        let page_result = match client {
            Ok(client) => {
                let registry = StackRegistryClient::public(client.clone(), vec![]);
                registry
                    .list(account, String::new(), cursor.clone())
                    .await
                    .map(|res| (client, res))
                    .map_err(|_| ())
            }
            Err(_) => Err(()),
        };

        let mut state = self.sweep.lock();
        if state.epoch != epoch {
            return;
        }
        let next_epoch = state.alloc_account_epoch();
        let finished = {
            let SweepPhase::Active { accounts, .. } = &mut state.phase else {
                return;
            };
            let Some(acct) = accounts.get_mut(account) else {
                return;
            };
            if acct.epoch != acct_epoch {
                return;
            }
            let Ok((client, (items, next))) = page_result else {
                if cursor.is_none() && has_next_scope {
                    acct.scope_idx += 1;
                    acct.client = None;
                } else {
                    acct.reset_pass(next_epoch, AccountStatus::Failed);
                }
                return;
            };
            let next = next.filter(|s| !s.is_empty());
            if let Some(tok) = next.as_deref()
                && !check_and_record_cursor(&mut acct.seen_cursors, tok)
            {
                acct.reset_pass(next_epoch, AccountStatus::Failed);
                return;
            }
            acct.started = true;
            acct.client = Some(client);
            acct.cursor = next;
            Self::enqueue_candidates(&self.cluster_uid, items, &mut acct.pending);
            acct.pending.is_empty() && acct.cursor.is_none()
        };
        state.record_peak_buffer();
        if finished {
            state.finish_account_listing(account);
        }
    }

    fn enqueue_candidates(
        cluster_uid: &str,
        items: Vec<(String, Summary)>,
        pending: &mut VecDeque<OrphanCandidate>,
    ) {
        for (key, summary) in items {
            if let Some(cand) = orphan_candidate(cluster_uid, &key, summary.manager.as_deref()) {
                pending.push_back(cand);
            }
        }
    }

    async fn advance_cleanup(
        &self,
        ctx: &ControllerContext,
        now_ms: u64,
        grace_ms: u64,
        budget: &mut SweepBudget,
    ) -> usize {
        let preview_res = api_resource(KIND);
        let mut destroyed = 0usize;

        while budget.cleanups > 0 && budget.lookups >= 2 {
            let Some(CleanupTask {
                epoch,
                acct_epoch,
                target,
                candidate: cand,
                recorded_scope,
                listing_client,
            }) = self.sweep.lock().next_cleanup_target(now_ms, grace_ms)
            else {
                break;
            };
            budget.lookups -= 2;

            // Revalidate live CR absence immediately before destroy.
            let api = Api::<DynamicObject>::namespaced_with(
                ctx.client.clone(),
                &cand.cr_namespace,
                &preview_res,
            );
            match api.get_opt(&cand.cr_name).await {
                Ok(Some(_)) => {
                    let mut state = self.sweep.lock();
                    if state.epoch == epoch {
                        state.first_missing.remove(&target);
                    }
                    continue;
                }
                Err(_) => continue,
                Ok(None) => {}
            }

            let destroy_client =
                match resolve_destroy_client(ctx, recorded_scope, listing_client).await {
                    Some(c) => c,
                    None => continue,
                };

            // Revalidate authoritative registry ownership and target immediately before destroy.
            let registry = StackRegistryClient::public(destroy_client.clone(), vec![]);
            match registry.get(&target).await {
                Ok((summary, _, _)) => {
                    let key = format!("{}/{}", target.stack, target.target);
                    let valid =
                        orphan_candidate(&self.cluster_uid, &key, summary.manager.as_deref())
                            .is_some_and(|fresh| fresh.manager == cand.manager);
                    if !valid {
                        let mut state = self.sweep.lock();
                        if state.epoch == epoch {
                            state.first_missing.remove(&target);
                        }
                        continue;
                    }
                }
                Err(_) => continue,
            }

            // Re-check epoch and grace fence after awaits before issuing destroy.
            let still_eligible = {
                let state = self.sweep.lock();
                state.epoch == epoch
                    && matches!(
                        &state.phase,
                        SweepPhase::Active { accounts, .. }
                            if accounts.get(&target.account).is_some_and(|a| {
                                a.epoch == acct_epoch && a.status == AccountStatus::Complete
                            })
                    )
                    && state
                        .first_missing
                        .get(&target)
                        .is_some_and(|entry| now_ms.saturating_sub(entry.first_seen_ms) >= grace_ms)
            };
            if !still_eligible {
                continue;
            }

            budget.cleanups -= 1;
            let deploy_client =
                StackDeployClient::public(destroy_client).with_apply_options(ApplyOptions {
                    holder: format!("orphan-sweep-{}", self.cluster_uid),
                    ..Default::default()
                });
            let started = std::time::Instant::now();
            match destroy_branch(
                &deploy_client,
                &target.account,
                &cand.stack,
                &cand.branch,
                &cand.manager,
            )
            .await
            {
                Ok(_) => {
                    let mut state = self.sweep.lock();
                    if state.epoch == epoch {
                        state.first_missing.remove(&target);
                        state.known_scopes.remove(&cand.manager);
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
                            model::log::Field::display("target", &target),
                            model::log::Field::display("error", &err),
                        ],
                    );
                }
            }
        }
        destroyed
    }
}

async fn resolve_destroy_client(
    ctx: &ControllerContext,
    recorded_scope: Option<SweepScope>,
    listing_client: Option<Arc<PublicClient>>,
) -> Option<Arc<PublicClient>> {
    if let Some(scope) = recorded_scope
        && let Ok(client) = build_public_client(ctx, &scope.namespace, &scope.role_arn).await
    {
        return Some(client);
    }
    listing_client
}
