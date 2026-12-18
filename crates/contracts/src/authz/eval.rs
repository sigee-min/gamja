//! Generic monomorphized IAM evaluator (`evaluate<T: Tracer>`, `evaluate_trust_policy`, `needs`).

use super::{
    condition::ContextNeeds,
    condition_eval::{ConditionOutcome, evaluate_condition},
    context::{Decision, DenyReason, EffectiveSet, IndexedDoc, RequestContext},
    policy::{CompiledPolicy, CompiledStatement, Effect},
    trace::{
        EvalStage, PolicySource, StageOutcome, StatementTraceEvent, Tracer, build_condition_trace,
    },
    vars::{MAX_EXPANSIONS_PER_STMT, ResolveOutcome, match_arn_tokens},
};
use std::borrow::Cow;

#[derive(Clone, Copy)]
struct MatchScope {
    effect: Effect,
    source: PolicySource,
    stage: EvalStage,
}

const INLINE_BOUNDARY_MEMO_CAP: usize = 8;

/// Stack-first per-evaluation memo for authoring namespace boundaries.
///
/// Avoids heap allocation for the common cases (0, 1, or up to 8 distinct boundaries)
/// and spills lazily to a `Vec` only when more than 8 distinct boundaries are evaluated
/// within a single `evaluate` call.
enum BoundaryMemo<'a> {
    Empty,
    One(&'a str, bool),
    Inline {
        entries: [(&'a str, bool); INLINE_BOUNDARY_MEMO_CAP],
        len: usize,
    },
    Heap(Vec<(&'a str, bool)>),
}

impl<'a> BoundaryMemo<'a> {
    #[inline]
    fn get(&self, namespace: &str) -> Option<bool> {
        match self {
            Self::Empty => None,
            Self::One(ns, allowed) => (*ns == namespace).then_some(*allowed),
            Self::Inline { entries, len } => entries[..*len]
                .iter()
                .find(|&&(ns, _)| ns == namespace)
                .map(|&(_, allowed)| allowed),
            Self::Heap(entries) => entries
                .iter()
                .find(|&&(ns, _)| ns == namespace)
                .map(|&(_, allowed)| allowed),
        }
    }

    #[inline]
    fn insert(&mut self, namespace: &'a str, allowed: bool) {
        match self {
            Self::Empty => *self = Self::One(namespace, allowed),
            Self::One(first_ns, first_allowed) => {
                let mut entries = [("", false); INLINE_BOUNDARY_MEMO_CAP];
                entries[0] = (*first_ns, *first_allowed);
                entries[1] = (namespace, allowed);
                *self = Self::Inline { entries, len: 2 };
            }
            Self::Inline { entries, len } => {
                if *len < INLINE_BOUNDARY_MEMO_CAP {
                    entries[*len] = (namespace, allowed);
                    *len += 1;
                } else {
                    let mut heap = Vec::with_capacity(INLINE_BOUNDARY_MEMO_CAP * 2);
                    heap.extend_from_slice(&entries[..*len]);
                    heap.push((namespace, allowed));
                    *self = Self::Heap(heap);
                }
            }
            Self::Heap(entries) => entries.push((namespace, allowed)),
        }
    }
}

/// Phase-1 pre-flight check reporting lazy-loaded resource context keys needed for `action`.
pub fn needs(effective: &EffectiveSet, action: &str) -> ContextNeeds {
    let action_lower = crate::iam_actions::normalize_action_service(action).to_ascii_lowercase();
    let mut out = ContextNeeds::default();
    let mut visit_doc = |indexed: &IndexedDoc| {
        for stmt_idx in indexed.index.candidates(&action_lower) {
            let stmt = &indexed.doc.policy.statements[stmt_idx];
            if action_matches(stmt, &action_lower) {
                for cond in &stmt.conditions {
                    out.record_key(&cond.key);
                }
            }
        }
    };
    for d in &effective.identity_docs {
        visit_doc(d);
    }
    for d in effective.namespace_boundaries.values() {
        visit_doc(d);
    }
    if let Some(ref d) = effective.permission_boundary {
        visit_doc(d);
    }
    if let Some(ref d) = effective.session_policy {
        visit_doc(d);
    }
    if let Some(ref d) = effective.resource_policy {
        visit_doc(d);
    }
    out
}

/// Evaluate an [`EffectiveSet`] for `req` using the canonical IAM evaluation order:
/// ExplicitDeny -> Identity/Resource Allows filtered by authoring namespace boundary ->
/// ImplicitDeny -> PermissionBoundary -> SessionPolicy -> Allow.
pub fn evaluate<T: Tracer>(
    effective: &EffectiveSet,
    req: &RequestContext<'_>,
    tracer: &mut T,
) -> Decision {
    let action_lower =
        crate::iam_actions::normalize_action_service(req.action).to_ascii_lowercase();

    // 1. Explicit Deny across every document in the effective set.
    let all_docs = effective
        .identity_docs
        .iter()
        .map(|d| (PolicySource::Identity, d))
        .chain(
            effective
                .namespace_boundaries
                .values()
                .map(|d| (PolicySource::Scp, d)),
        )
        .chain(
            effective
                .permission_boundary
                .iter()
                .map(|d| (PolicySource::PermissionBoundary, d)),
        )
        .chain(
            effective
                .session_policy
                .iter()
                .map(|d| (PolicySource::SessionPolicy, d)),
        )
        .chain(
            effective
                .resource_policy
                .iter()
                .map(|d| (PolicySource::Resource, d)),
        );

    for (source, indexed) in all_docs {
        let scope = MatchScope {
            effect: Effect::Deny,
            source,
            stage: EvalStage::ExplicitDeny,
        };
        if find_matching_statement(indexed, &action_lower, req, scope, tracer).is_some() {
            tracer.record_stage(
                EvalStage::ExplicitDeny,
                StageOutcome::Denied,
                "explicit deny matched",
            );
            return Decision::Deny(DenyReason::EXPLICIT_DENY);
        }
    }

    // 2. Candidate Allows from identity docs (filtered by authoring namespace boundary)
    //    and same-account resource policy (matching Principal).
    let mut has_allow = false;
    let mut blocked_by_authoring_boundary = false;
    let mut boundary_memo = BoundaryMemo::Empty;

    for indexed in &effective.identity_docs {
        let scope = MatchScope {
            effect: Effect::Allow,
            source: PolicySource::Identity,
            stage: EvalStage::IdentityAllow,
        };
        if find_matching_statement(indexed, &action_lower, req, scope, tracer).is_some() {
            if check_authoring_boundary(
                effective,
                &indexed.doc.authoring_namespace,
                &action_lower,
                req,
                &mut boundary_memo,
                tracer,
            ) {
                has_allow = true;
                if !T::ENABLED {
                    break;
                }
            } else {
                blocked_by_authoring_boundary = true;
            }
        }
    }

    if (T::ENABLED || !has_allow)
        && let Some(ref res_doc) = effective.resource_policy
    {
        let scope = MatchScope {
            effect: Effect::Allow,
            source: PolicySource::Resource,
            stage: EvalStage::ResourcePolicy,
        };
        if find_matching_statement(res_doc, &action_lower, req, scope, tracer).is_some() {
            if check_authoring_boundary(
                effective,
                &res_doc.doc.authoring_namespace,
                &action_lower,
                req,
                &mut boundary_memo,
                tracer,
            ) {
                has_allow = true;
            } else {
                blocked_by_authoring_boundary = true;
            }
        }
    }

    if !has_allow {
        if blocked_by_authoring_boundary {
            tracer.record_stage(
                EvalStage::AuthoringBoundary,
                StageOutcome::Denied,
                "blocked by authoring boundary",
            );
            return Decision::Deny(DenyReason::AUTHORING_BOUNDARY);
        }
        tracer.record_stage(
            EvalStage::FinalDecision,
            StageOutcome::Denied,
            "no matching allow",
        );
        return Decision::Deny(DenyReason::IMPLICIT_DENY);
    }

    // 3. Principal Permission Boundary (if attached).
    if let Some(ref pb) = effective.permission_boundary {
        let scope = MatchScope {
            effect: Effect::Allow,
            source: PolicySource::PermissionBoundary,
            stage: EvalStage::PermissionBoundary,
        };
        if find_matching_statement(pb, &action_lower, req, scope, tracer).is_none() {
            tracer.record_stage(
                EvalStage::PermissionBoundary,
                StageOutcome::Denied,
                "blocked by permission boundary",
            );
            return Decision::Deny(DenyReason::PERMISSION_BOUNDARY);
        }
    }

    // 4. Session Policy narrowing (STS / ServiceAccount, if attached).
    if let Some(ref sp) = effective.session_policy {
        let scope = MatchScope {
            effect: Effect::Allow,
            source: PolicySource::SessionPolicy,
            stage: EvalStage::SessionPolicy,
        };
        if find_matching_statement(sp, &action_lower, req, scope, tracer).is_none() {
            tracer.record_stage(
                EvalStage::SessionPolicy,
                StageOutcome::Denied,
                "blocked by session policy",
            );
            return Decision::Deny(DenyReason::SESSION_POLICY);
        }
    }

    tracer.record_stage(EvalStage::FinalDecision, StageOutcome::Allowed, "allowed");
    Decision::Allow
}

#[inline]
fn check_authoring_boundary<'a, T: Tracer>(
    effective: &'a EffectiveSet,
    namespace: &'a str,
    action_lower: &str,
    req: &RequestContext<'_>,
    memo: &mut BoundaryMemo<'a>,
    tracer: &mut T,
) -> bool {
    if effective.namespace_boundaries.is_empty() {
        return true;
    }
    if let Some(allowed) = memo.get(namespace) {
        return allowed;
    }
    let Some(boundary) = effective.namespace_boundaries.get(namespace) else {
        return true;
    };
    let scope = MatchScope {
        effect: Effect::Allow,
        source: PolicySource::Scp,
        stage: EvalStage::AuthoringBoundary,
    };
    let allowed = find_matching_statement(boundary, action_lower, req, scope, tracer).is_some();
    if !allowed {
        tracer.record_stage(
            EvalStage::AuthoringBoundary,
            StageOutcome::Blocked,
            namespace,
        );
    }
    // Under `!T::ENABLED`, an eligible allow immediately short-circuits the candidate loop,
    // so only blocked boundaries (or traced evaluations that continue scanning) need memoization.
    if T::ENABLED || !allowed {
        memo.insert(namespace, allowed);
    }
    allowed
}

/// Evaluate a Role Trust Policy (`sts:AssumeRole`, `sts:AssumeRoleWithWebIdentity`, `sts:TagSession`).
pub fn evaluate_trust_policy<T: Tracer>(
    trust_policy: &CompiledPolicy,
    doc_id: &str,
    req: &RequestContext<'_>,
    tracer: &mut T,
) -> Decision {
    let action_lower =
        crate::iam_actions::normalize_action_service(req.action).to_ascii_lowercase();
    if T::ENABLED {
        tracer.on_source(PolicySource::Resource, doc_id);
    }
    let deny_scope = MatchScope {
        effect: Effect::Deny,
        source: PolicySource::Resource,
        stage: EvalStage::TrustPolicy,
    };
    for stmt in &trust_policy.statements {
        if stmt.effect == Effect::Deny
            && evaluate_statement(stmt, &action_lower, req, doc_id, deny_scope, tracer)
        {
            tracer.record_stage(
                EvalStage::TrustPolicy,
                StageOutcome::Denied,
                "trust policy explicit deny",
            );
            return Decision::Deny(DenyReason::EXPLICIT_DENY);
        }
    }
    let allow_scope = MatchScope {
        effect: Effect::Allow,
        source: PolicySource::Resource,
        stage: EvalStage::TrustPolicy,
    };
    for stmt in &trust_policy.statements {
        if stmt.effect == Effect::Allow
            && evaluate_statement(stmt, &action_lower, req, doc_id, allow_scope, tracer)
        {
            tracer.record_stage(
                EvalStage::TrustPolicy,
                StageOutcome::Allowed,
                "trust policy allow",
            );
            return Decision::Allow;
        }
    }
    tracer.record_stage(
        EvalStage::TrustPolicy,
        StageOutcome::Denied,
        "trust policy implicit deny",
    );
    Decision::Deny(DenyReason::IMPLICIT_DENY)
}

#[inline]
fn find_matching_statement<'a, T: Tracer>(
    indexed: &'a IndexedDoc,
    action_lower: &str,
    req: &RequestContext<'_>,
    scope: MatchScope,
    tracer: &mut T,
) -> Option<Option<&'a str>> {
    if !T::ENABLED {
        for stmt_idx in indexed.index.candidates(action_lower) {
            let stmt = &indexed.doc.policy.statements[stmt_idx];
            if stmt.effect != scope.effect {
                continue;
            }
            if evaluate_statement(stmt, action_lower, req, &indexed.doc.doc_id, scope, tracer) {
                return Some(stmt.sid.as_deref());
            }
        }
        return None;
    }

    let mut source_opened = false;
    for stmt in &indexed.doc.policy.statements {
        if stmt.effect != scope.effect {
            continue;
        }
        if !source_opened {
            tracer.on_source(scope.source, &indexed.doc.doc_id);
            source_opened = true;
        }
        if evaluate_statement(stmt, action_lower, req, &indexed.doc.doc_id, scope, tracer) {
            return Some(stmt.sid.as_deref());
        }
    }
    None
}

#[inline]
fn evaluate_statement<T: Tracer>(
    stmt: &CompiledStatement,
    action_lower: &str,
    req: &RequestContext<'_>,
    policy_arn: &str,
    scope: MatchScope,
    tracer: &mut T,
) -> bool {
    if !T::ENABLED {
        if !action_matches(stmt, action_lower) {
            return false;
        }
        if let Some(ref pm) = stmt.principal {
            let p_ok = pm.matches(req.principal, stmt.effect);
            let effective_p_ok = if stmt.negated_principal { !p_ok } else { p_ok };
            if !effective_p_ok {
                return false;
            }
        }
        if !resource_matches(stmt, req) {
            return false;
        }
        return conditions_match(stmt, req, tracer);
    }

    let action_ok = action_matches(stmt, action_lower);
    let principal_ok = stmt.principal.as_ref().map(|pm| {
        let p_ok = pm.matches(req.principal, stmt.effect);
        if stmt.negated_principal { !p_ok } else { p_ok }
    });
    let resource_ok = resource_matches(stmt, req);
    let conditions_ok = if action_ok {
        conditions_match(stmt, req, tracer)
    } else {
        true
    };
    let matched = action_ok && principal_ok.unwrap_or(true) && resource_ok && conditions_ok;
    tracer.record_statement(StatementTraceEvent {
        stage: scope.stage,
        source: scope.source,
        policy_arn,
        sid: stmt.sid.as_deref(),
        effect: stmt.effect,
        action_match: action_ok,
        resource_match: resource_ok,
        principal_match: principal_ok,
        outcome: if matched {
            match stmt.effect {
                Effect::Deny => StageOutcome::Denied,
                Effect::Allow => StageOutcome::Matched,
            }
        } else {
            StageOutcome::NotMatched
        },
    });
    matched
}

fn action_matches(stmt: &CompiledStatement, action_lower: &str) -> bool {
    super::policy::action_set_matches(&stmt.actions, stmt.negated_actions, action_lower)
}

fn resource_matches(stmt: &CompiledStatement, req: &RequestContext<'_>) -> bool {
    let mut matched_any = false;
    let mut saw_unresolved = false;
    for tpl in &stmt.resources {
        match tpl.resolve(req.principal, req.target_role_name, MAX_EXPANSIONS_PER_STMT) {
            ResolveOutcome::Unresolved => {
                saw_unresolved = true;
            }
            ResolveOutcome::Resolved(variants) => {
                if variants
                    .iter()
                    .any(|toks| match_arn_tokens(toks, req.resource, true))
                {
                    matched_any = true;
                }
            }
        }
    }
    if stmt.effect == Effect::Deny {
        if saw_unresolved {
            return true;
        }
        return if stmt.negated_resources {
            !matched_any
        } else {
            matched_any
        };
    }
    if stmt.negated_resources {
        if saw_unresolved {
            return false;
        }
        !matched_any
    } else {
        matched_any
    }
}

fn conditions_match<T: Tracer>(
    stmt: &CompiledStatement,
    req: &RequestContext<'_>,
    tracer: &mut T,
) -> bool {
    let mut all_ok = true;
    for cond in &stmt.conditions {
        let owned_vals = req.resolve_condition_key(&cond.key);
        let refs: Vec<&str> = owned_vals.iter().map(Cow::as_ref).collect();
        let outcome = evaluate_condition(cond, &refs, req.principal, req.target_role_name);
        let cond_ok = match outcome {
            ConditionOutcome::Matched => true,
            ConditionOutcome::NotMatched => false,
            ConditionOutcome::UnresolvedVar => stmt.effect != Effect::Allow,
        };
        if T::ENABLED {
            tracer.on_condition(build_condition_trace(cond, &refs, outcome));
        }
        if !cond_ok {
            if !T::ENABLED {
                return false;
            }
            all_ok = false;
        }
    }
    all_ok
}
