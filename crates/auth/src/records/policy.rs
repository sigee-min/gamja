use super::Kind;
use crate::{
    AuthSessionLimits,
    table_store::{AuthTable, CounterStripeState, CounterStripeUpdate, INITIAL_POLICY_GENERATION},
};
use model::{Error, Result};
use std::collections::BTreeMap;

pub(crate) const COUNTER_STRIPES: usize = 16;
const MAX_RECONCILE_RETRIES: usize = 16;

// Fresh boot writes MASTER + all counter stripes in one `TransactWriteReq`, and policy
// transitions atomically update all counter stripes across all kinds in one `TransactWriteReq`.
const _: () =
    assert!(Kind::ALL.len() * COUNTER_STRIPES < contracts::table::MAX_TRANSACT_WRITE_ITEMS);

pub(super) type AllKindStripes = [[CounterStripeState; COUNTER_STRIPES]; Kind::ALL.len()];

pub(crate) fn stripe_pk(kind: Kind, stripe: usize) -> String {
    format!("cnt:{}:{stripe:02}", kind.stripe_tag())
}

pub(super) fn active_stripes(limit: u64) -> usize {
    if limit == 0 {
        return 0;
    }
    usize::try_from(limit)
        .unwrap_or(COUNTER_STRIPES)
        .clamp(1, COUNTER_STRIPES)
}

pub(super) fn stripe_cap(limit: u64, active: usize, stripe: usize) -> u64 {
    if stripe >= active || active == 0 {
        return 0;
    }
    let active_u64 = active as u64;
    let base = limit / active_u64;
    let rem = limit % active_u64;
    base + u64::from((stripe as u64) < rem)
}

pub(super) fn stripe_for_key(kind: Kind, key: &str, active: usize) -> usize {
    if active <= 1 {
        return 0;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in kind.stripe_tag().bytes().chain(*b":").chain(key.bytes()) {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    ((hash ^ (hash >> 32)) as usize) % active
}

pub(super) fn all_stripe_pks(kind: Kind) -> Vec<String> {
    (0..COUNTER_STRIPES)
        .map(|stripe| stripe_pk(kind, stripe))
        .collect()
}

fn extract_kind_stripes(
    map: &BTreeMap<String, CounterStripeState>,
    kind: Kind,
) -> Result<[CounterStripeState; COUNTER_STRIPES]> {
    let mut out = [CounterStripeState {
        count: 0,
        limit: 0,
        draining: false,
        generation: 0,
        seal: 0,
    }; COUNTER_STRIPES];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pk = stripe_pk(kind, idx);
        *slot = map.get(&pk).copied().ok_or_else(|| {
            Error::Corruption(
                "incompatible or incomplete auth counter stripe layout; fresh auth state is required"
                    .into(),
            )
        })?;
    }
    Ok(out)
}

pub(super) fn load_kind_stripes(
    store: &AuthTable,
    kind: Kind,
) -> Result<[CounterStripeState; COUNTER_STRIPES]> {
    let pks = all_stripe_pks(kind);
    let map = store.load_counter_stripes(&pks)?;
    extract_kind_stripes(&map, kind)
}

pub(super) fn sum_stripes(stripes: &[CounterStripeState; COUNTER_STRIPES]) -> Result<u64> {
    stripes.iter().try_fold(0u64, |acc, stripe| {
        acc.checked_add(stripe.count)
            .ok_or_else(|| Error::Corruption("authority count overflow".into()))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DurablePolicy {
    pub(super) limit: u64,
    pub(super) generation: u64,
    pub(super) draining: bool,
}

/// Returns `Ok(Some(policy))` when all 16 stripes agree on `(limit, generation, draining)`,
/// `Ok(None)` on a transient torn cross-shard `BatchGet` during an in-flight 2PC commit,
/// or `Err(Corruption)` if any stripe has an invalid generation (`< 1`).
pub(super) fn durable_policy(
    stripes: &[CounterStripeState; COUNTER_STRIPES],
) -> Result<Option<DurablePolicy>> {
    if stripes
        .iter()
        .any(|s| s.generation < INITIAL_POLICY_GENERATION)
    {
        return Err(Error::Corruption(
            "auth counter stripe has invalid 'policy_gen' state".into(),
        ));
    }
    let first = stripes[0];
    if stripes.iter().all(|s| {
        s.limit == first.limit && s.generation == first.generation && s.draining == first.draining
    }) {
        Ok(Some(DurablePolicy {
            limit: first.limit,
            generation: first.generation,
            draining: first.draining,
        }))
    } else {
        Ok(None)
    }
}

/// Coherent cluster-wide quota policy across all counted auth record families.
///
/// Every family shares one monotonic `generation` (matching `AuthSessionLimits::policy_epoch`),
/// and `Credential` and `DavCredential` always share `max_credentials`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DurablePolicySet {
    pub(super) generation: u64,
    pub(super) max_sessions: u64,
    pub(super) max_credentials: u64,
    pub(super) max_flows: u64,
    pub(super) max_static_keys: u64,
}

impl DurablePolicySet {
    pub(super) fn matches_limits(self, limits: &AuthSessionLimits) -> bool {
        self.max_sessions == limits.max_sessions
            && self.max_credentials == limits.max_credentials
            && self.max_flows == limits.max_flows
            && self.max_static_keys == limits.max_static_keys
    }
}

/// Validates that all 80 stripes across all 5 families form one coherent durable policy.
///
/// Returns `Ok(Some(policy))` when all families agree on a single `generation >= 1` and
/// `Credential`/`DavCredential` share one configured limit, `Ok(None)` on a transient torn
/// cross-shard `BatchGet` during an in-flight 2PC commit, or `Err(Corruption)` on invalid
/// generations or divergent `Credential`/`DavCredential` limits within the same generation.
pub(super) fn durable_policy_set(all_stripes: &AllKindStripes) -> Result<Option<DurablePolicySet>> {
    let mut per_kind = [DurablePolicy {
        limit: 0,
        generation: 0,
        draining: false,
    }; Kind::ALL.len()];
    for kind in Kind::ALL {
        let Some(policy) = durable_policy(&all_stripes[kind.index()])? else {
            return Ok(None);
        };
        per_kind[kind.index()] = policy;
    }
    let generation = per_kind[Kind::Session.index()].generation;
    if per_kind.iter().any(|p| p.generation != generation) {
        return Ok(None);
    }
    let cred_limit = per_kind[Kind::Credential.index()].limit;
    let dav_limit = per_kind[Kind::DavCredential.index()].limit;
    if cred_limit != dav_limit {
        return Err(Error::Corruption(
            "divergent credential and webdav credential quota limits".into(),
        ));
    }
    Ok(Some(DurablePolicySet {
        generation,
        max_sessions: per_kind[Kind::Session.index()].limit,
        max_credentials: cred_limit,
        max_flows: per_kind[Kind::Flow.index()].limit,
        max_static_keys: per_kind[Kind::StaticKey.index()].limit,
    }))
}

pub(super) fn is_valid_for_policy(
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    limit: u64,
    generation: u64,
    total: u64,
) -> bool {
    let active = active_stripes(limit);
    if total <= limit {
        stripes
            .iter()
            .all(|s| s.limit == limit && s.generation == generation && !s.draining)
            && (0..active).all(|s| stripes[s].count <= stripe_cap(limit, active, s))
            && (active..COUNTER_STRIPES).all(|s| stripes[s].count == 0)
    } else {
        stripes
            .iter()
            .all(|s| s.limit == limit && s.generation == generation && s.draining)
    }
}

/// Where the stripes of one class belong under `limit`, keeping their total.
pub(super) fn reconcile_target(
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    limit: u64,
    generation: u64,
    total: u64,
) -> [CounterStripeState; COUNTER_STRIPES] {
    let active = active_stripes(limit);
    let mut target = *stripes;
    if total <= limit {
        let mut excess = 0u64;
        for slot in &mut target[active..] {
            excess = excess.saturating_add(slot.count);
            slot.count = 0;
        }
        for (s, slot) in target.iter_mut().enumerate().take(active) {
            let cap = stripe_cap(limit, active, s);
            if slot.count > cap {
                excess = excess.saturating_add(slot.count - cap);
                slot.count = cap;
            }
        }
        for (s, slot) in target.iter_mut().enumerate().take(active) {
            if excess == 0 {
                break;
            }
            let cap = stripe_cap(limit, active, s);
            let room = cap.saturating_sub(slot.count);
            let take = room.min(excess);
            slot.count += take;
            excess -= take;
        }
        debug_assert_eq!(excess, 0);
        for slot in &mut target {
            slot.limit = limit;
            slot.draining = false;
            slot.generation = generation;
        }
    } else {
        // Aggregate exceeds new limit: keep exact per-stripe counts and mark ALL stripes
        // draining so fast-path creates remain fail-closed until total drains below `limit`.
        for slot in &mut target {
            slot.limit = limit;
            slot.draining = true;
            slot.generation = generation;
        }
    }

    target
}

/// Verify exact observed `(cnt, lim, draining, policy_gen, seal)` across ALL 16 stripes in one
/// atomic tx so concurrent creates, deletes, or overlapping startups cannot slip past this
/// snapshot.
pub(super) fn swap_stripes(
    kind: Kind,
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    target: &[CounterStripeState; COUNTER_STRIPES],
) -> Vec<CounterStripeUpdate> {
    (0..COUNTER_STRIPES)
        .map(|s| CounterStripeUpdate::Reconcile {
            pk: stripe_pk(kind, s),
            expected: stripes[s],
            target: target[s],
        })
        .collect()
}

fn build_reconcile_updates(
    kind: Kind,
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    limit: u64,
    generation: u64,
    total: u64,
) -> Vec<CounterStripeUpdate> {
    let target = reconcile_target(stripes, limit, generation, total);
    swap_stripes(kind, stripes, &target)
}

/// Authoritative boot-time quota policy transition planner across ALL counted families.
///
/// Enforces a single monotonic cluster-wide `policy_epoch`:
/// - `limits.policy_epoch < policy.generation`: rejected fail-closed (`Conflict`) so obsolete
///   startup configurations can never supersede a newer durable policy.
/// - `limits.policy_epoch == policy.generation`: rejected fail-closed (`Conflict`) if any
///   configured limit differs from the durable policy; otherwise preserves `policy.generation`
///   and emits atomic updates across all 80 stripes only when layout normalization is needed.
/// - `limits.policy_epoch > policy.generation`: atomically publishes all 5 families
///   (`Session`, `Credential`, `DavCredential`, `Flow`, `StaticKey`) to
///   `(kind.limit(limits), policy_epoch)` in one 80-stripe `TransactWriteReq`.
pub(super) fn plan_policy_transition(
    all_stripes: &AllKindStripes,
    policy: DurablePolicySet,
    limits: &AuthSessionLimits,
) -> Result<(u64, Vec<CounterStripeUpdate>)> {
    if limits.policy_epoch < INITIAL_POLICY_GENERATION {
        return Err(Error::InvalidArgument(
            "invalid authority quota policy epoch".into(),
        ));
    }
    if limits.policy_epoch < policy.generation {
        return Err(Error::Conflict(
            "obsolete authority quota policy epoch; refusing to supersede durable policy".into(),
        ));
    }
    if limits.policy_epoch == policy.generation && !policy.matches_limits(limits) {
        return Err(Error::Conflict(
            "conflicting authority quota limits for current policy epoch; advance policy_epoch to transition"
                .into(),
        ));
    }

    let target_gen = limits.policy_epoch;
    let mut totals = [0u64; Kind::ALL.len()];
    let mut all_valid = true;
    for kind in Kind::ALL {
        let stripes = &all_stripes[kind.index()];
        let total = sum_stripes(stripes)?;
        totals[kind.index()] = total;
        if !is_valid_for_policy(stripes, kind.limit(limits), target_gen, total) {
            all_valid = false;
        }
    }
    if all_valid {
        return Ok((target_gen, Vec::new()));
    }

    let mut updates = Vec::with_capacity(Kind::ALL.len() * COUNTER_STRIPES);
    for kind in Kind::ALL {
        let idx = kind.index();
        updates.extend(build_reconcile_updates(
            kind,
            &all_stripes[idx],
            kind.limit(limits),
            target_gen,
            totals[idx],
        ));
    }
    Ok((target_gen, updates))
}

/// Create-path drain-exit reconciliation planner.
///
/// Rejects stale writers whose `(limit, generation)` does not match the persisted policy and
/// preserves `(limit, generation)` unchanged when exiting the draining state.
pub(super) fn plan_drain_exit(
    kind: Kind,
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    limit: u64,
    generation: u64,
) -> Result<Vec<CounterStripeUpdate>> {
    let Some(policy) = durable_policy(stripes)? else {
        return Err(Error::Conflict(
            "concurrent auth counter policy transition in progress".into(),
        ));
    };
    if policy.limit != limit || policy.generation != generation {
        return Err(Error::Conflict(
            "stale authority quota policy generation; restart required".into(),
        ));
    }
    let total = sum_stripes(stripes)?;
    if total >= limit || is_valid_for_policy(stripes, limit, generation, total) {
        return Ok(Vec::new());
    }
    Ok(build_reconcile_updates(
        kind, stripes, limit, generation, total,
    ))
}

fn load_consistent_policy_set(store: &AuthTable) -> Result<(AllKindStripes, DurablePolicySet)> {
    let all_pks: Vec<String> = Kind::ALL.into_iter().flat_map(all_stripe_pks).collect();
    for attempt in 0..MAX_RECONCILE_RETRIES {
        let map = store.load_counter_stripes(&all_pks)?;
        if map.len() != all_pks.len() {
            return Err(Error::Corruption(
                "incompatible or incomplete auth counter stripe layout; fresh auth state is required"
                    .into(),
            ));
        }
        let mut all_stripes = [[CounterStripeState {
            count: 0,
            limit: 0,
            draining: false,
            generation: 0,
            seal: 0,
        }; COUNTER_STRIPES]; Kind::ALL.len()];
        for kind in Kind::ALL {
            all_stripes[kind.index()] = extract_kind_stripes(&map, kind)?;
        }
        if let Some(policy) = durable_policy_set(&all_stripes)? {
            return Ok((all_stripes, policy));
        }
        if attempt + 1 < MAX_RECONCILE_RETRIES {
            std::thread::yield_now();
            continue;
        }
    }
    Err(Error::Corruption(
        "inconsistent auth counter stripe policy metadata".into(),
    ))
}

pub(super) fn reconcile_limits(store: &AuthTable, limits: &AuthSessionLimits) -> Result<u64> {
    for attempt in 0..MAX_RECONCILE_RETRIES {
        let (all_stripes, policy) = load_consistent_policy_set(store)?;
        let (target_gen, updates) = plan_policy_transition(&all_stripes, policy, limits)?;
        if updates.is_empty() {
            return Ok(target_gen);
        }
        match store.apply_with_counters(&updates, &[]) {
            Ok(()) => return Ok(target_gen),
            Err(Error::Conflict(_)) if attempt + 1 < MAX_RECONCILE_RETRIES => continue,
            Err(error) => return Err(error),
        }
    }
    Err(Error::ResourceExhausted(
        "authority counter reconciliation contention".into(),
    ))
}

/// Read-only policy loader for stateless gateways (`Authority::open_readonly`).
///
/// Never mutates `_gamja.auth.sessions`; loads the coherent cluster-wide policy established by
/// the credential authority so legitimate STS/credential admissions succeed while stale
/// instances remain fenced off if the credential authority later transitions quotas.
pub(super) fn load_readonly_policy(
    store: &AuthTable,
    mut effective_limits: AuthSessionLimits,
) -> Result<(u64, AuthSessionLimits)> {
    let (_, policy) = load_consistent_policy_set(store)?;
    effective_limits.max_sessions = policy.max_sessions;
    effective_limits.max_credentials = policy.max_credentials;
    effective_limits.max_flows = policy.max_flows;
    effective_limits.max_static_keys = policy.max_static_keys;
    effective_limits.policy_epoch = policy.generation;
    Ok((policy.generation, effective_limits))
}
