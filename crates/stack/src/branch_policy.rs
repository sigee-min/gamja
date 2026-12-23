//! Branch IAM policy isolation: binds every branch role grant reaching a shared CoW
//! stack-branch member to its exact ARN plus `StringEquals gamja:BranchId`, while refusing
//! unsupported actions, ambiguous/unbound targets, and unrepresentable policies at plan time.

use crate::{
    engine::{PlanError, ResourceAddr, ResourceKind as K},
    target::BranchMemberEntry,
};
use contracts::{
    authz::{
        CONDITION_KEY_BRANCH_ID, CompiledActionPattern, PolicyKind, action_set_matches,
        arn::{
            Arn, arn_header_may_match, arn_partition_may_match, arn_service_may_match,
            canonical_service, normalize_account_to_namespace, split_arn_parts,
        },
        compile_policy, is_supported_branch_member_action,
    },
    branch_stack::MemberService,
    iam_actions::{ACTION_CATALOG, ActionSpec},
};
use model::pattern::glob_match;
use serde_json::{Map, Value};
use std::{borrow::Cow, collections::BTreeMap};

/// Non-`BranchId` placeholder emitted ONLY during read-only pre-create preview (`StackRef == None`).
///
/// Intentionally rejected by IAM `compile_policy` (`validate_branch_id`) so a preview graph can
/// never be deployed without an authoritative `StackMember.branch_id`.
const PENDING_BRANCH_ID_PLACEHOLDER: &str = "<pending-branch-id>";

/// Syntactically valid non-`main` `BranchId` substituted strictly in memory when running
/// `compile_policy` during read-only pre-create preview.
const PREVIEW_COMPILE_BRANCH_ID: &str = "stk/00000000000000000000000000/preview/00";

const DENY_MEMBER_REASON: &str =
    "Deny statements targeting stack-branch members cannot carry gamja:BranchId";
const NOT_ACTION_REASON: &str = "NotAction cannot be bounded to supported stack-branch actions";

const BIT_BUCKET: u8 = 1 << 0;
const BIT_TABLE: u8 = 1 << 1;
const BIT_RDB: u8 = 1 << 2;
const BIT_KV: u8 = 1 << 3;
const BIT_ALL: u8 = BIT_BUCKET | BIT_TABLE | BIT_RDB | BIT_KV;

/// A data resource present in `main`'s inventory that is NOT an active CoW member on this branch
/// (for example `onBranch = "skip"`, omitted from the branch spec, or an unsupported member kind).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MainDataResource {
    pub addr: ResourceAddr,
    pub physical: String,
}

enum MemberMatch {
    /// Resource pattern cannot match this resource at runtime.
    Disjoint,
    /// Resource pattern strictly targets ONLY this CoW member; carries the canonical Gamja ARN.
    Exact(String),
    /// Resource pattern may match this resource at runtime, but cannot be tied strictly to it.
    Ambiguous,
}

struct BoundMemberGrant<'a> {
    arns: Vec<String>,
    actions: Vec<String>,
    branch_id: &'a str,
}

enum ClassifiedStatement<'a> {
    /// Statement does not reach any CoW member or unbranched main data resource; preserve verbatim.
    Unrelated,
    /// Statement targets one or more CoW members (plus any non-member resources to split out).
    Bound {
        action_was_array: bool,
        member_grants: BTreeMap<ResourceAddr, BoundMemberGrant<'a>>,
        non_member_resources: Vec<String>,
    },
}

struct PolicyCtx<'a> {
    policy_addr: &'a ResourceAddr,
    region: &'a str,
    account: &'a str,
    members: &'a [BranchMemberEntry],
    unbranched_main_data: &'a [MainDataResource],
    has_stack_ref: bool,
}

impl PolicyCtx<'_> {
    fn unrepresentable(
        &self,
        resource: impl Into<String>,
        action: impl Into<String>,
        reason: impl Into<String>,
    ) -> PlanError {
        PlanError::BranchPolicyUnrepresentable {
            addr: self.policy_addr.clone(),
            resource: resource.into(),
            action: action.into(),
            reason: reason.into(),
        }
    }

    fn push_ambiguous(
        &self,
        errors: &mut Vec<PlanError>,
        effect: &str,
        is_not_action: bool,
        resource: String,
        action: String,
        deny_reason: impl Into<String>,
    ) {
        if effect == "Deny" {
            errors.push(self.unrepresentable(resource, action, deny_reason));
        } else if is_not_action {
            errors.push(self.unrepresentable(resource, action, NOT_ACTION_REASON));
        } else {
            errors.push(PlanError::BranchPolicyTargetAmbiguous {
                addr: self.policy_addr.clone(),
                resource,
                action,
            });
        }
    }
}

/// Canonical statement classifier shared by forward binding and inverse verification so both
/// directions agree on reachability, unrelated-statement preservation, and fail-closed rejections.
fn classify_statement<'a>(
    ctx: &PolicyCtx<'a>,
    obj: &Map<String, Value>,
) -> Result<ClassifiedStatement<'a>, Vec<PlanError>> {
    let effect = match obj.get("Effect").and_then(Value::as_str) {
        Some(e @ ("Allow" | "Deny")) => e,
        Some(other) => {
            return Err(vec![ctx.unrepresentable(
                "*",
                "*",
                format!("unsupported IAM statement Effect '{other}'"),
            )]);
        }
        None => {
            return Err(vec![ctx.unrepresentable(
                "*",
                "*",
                "IAM statement requires Effect ('Allow' or 'Deny')",
            )]);
        }
    };
    let ((is_not_action, action_was_array, actions), (is_not_resource, _, resources)) = match (
        parse_exclusive_string_list(obj, "Action", "NotAction"),
        parse_exclusive_string_list(obj, "Resource", "NotResource"),
    ) {
        (Ok(a), Ok(r)) => (a, r),
        (Err(msg), _) | (_, Err(msg)) => return Err(vec![ctx.unrepresentable("*", "*", msg)]),
    };

    // Compile the statement's normalized action set once and scan ACTION_CATALOG once.
    let action_reach = StatementActionReach::compile(is_not_action, &actions);
    let mut errors = Vec::new();

    // NotResource matches every resource outside the excluded set, so any action matching a
    // CoW member or main data kind cannot be bound to one member.
    if is_not_resource {
        let reaching = ctx
            .members
            .iter()
            .map(|m| m.addr.kind)
            .chain(ctx.unbranched_main_data.iter().map(|u| u.addr.kind))
            .find_map(|kind| action_reach.first_reaching(kind, None));
        if let Some(act) = reaching {
            ctx.push_ambiguous(
                &mut errors,
                effect,
                is_not_action,
                format!("NotResource({})", resources.join(", ")),
                act,
                DENY_MEMBER_REASON,
            );
            return Err(errors);
        }
        return Ok(ClassifiedStatement::Unrelated);
    }

    let mut member_grants: BTreeMap<ResourceAddr, BoundMemberGrant<'a>> = BTreeMap::new();
    let mut non_member_resources: Vec<String> = Vec::new();

    for res in &resources {
        let arn_parts = (res != "*").then(|| split_arn_parts(res)).flatten();
        let mut exact_hits: Vec<(&'a BranchMemberEntry, String)> = Vec::new();
        let mut ambiguous_member_kinds: Vec<K> = Vec::new();
        let mut unbranched_hits: Vec<&MainDataResource> = Vec::new();

        for m in ctx.members {
            match classify_resource_for_target(
                arn_parts,
                m.addr.kind,
                &m.physical,
                ctx.region,
                ctx.account,
            ) {
                MemberMatch::Disjoint => {}
                MemberMatch::Exact(canon) => exact_hits.push((m, canon)),
                MemberMatch::Ambiguous => ambiguous_member_kinds.push(m.addr.kind),
            }
        }
        for u in ctx.unbranched_main_data {
            if !matches!(
                classify_resource_for_target(
                    arn_parts,
                    u.addr.kind,
                    &u.physical,
                    ctx.region,
                    ctx.account
                ),
                MemberMatch::Disjoint
            ) {
                unbranched_hits.push(u);
            }
        }

        // Filter ambiguous / unbranched hits to those actually reached by the statement's actions
        // (so e.g. `Action: "sqs:SendMessage", Resource: "*"` stays allowed), plus any action
        // whose handler reaches a member via a non-member service ARN (e.g. `storage:AutoRagManage`
        // on `arn:gamja:storage:::autorag/*`) or an unknown action (fail closed).
        if let Some((_, act)) = action_reach.find_reaching(
            ambiguous_member_kinds.into_iter().map(|k| ((), k)),
            ctx.members.iter().map(|m| ((), m.addr.kind)),
            res,
        ) {
            ctx.push_ambiguous(
                &mut errors,
                effect,
                is_not_action,
                res.clone(),
                act,
                DENY_MEMBER_REASON,
            );
            continue;
        }

        if let Some((u, act)) = action_reach.find_reaching(
            unbranched_hits.into_iter().map(|u| (u, u.addr.kind)),
            ctx.unbranched_main_data.iter().map(|u| (u, u.addr.kind)),
            res,
        ) {
            ctx.push_ambiguous(
                &mut errors,
                effect,
                is_not_action,
                res.clone(),
                act,
                format!(
                    "Deny statements targeting main data resource `{}` cannot be isolated on a branch",
                    u.addr
                ),
            );
            continue;
        }

        if exact_hits.len() > 1 {
            let act = action_reach
                .first_reaching(exact_hits[0].0.addr.kind, None)
                .unwrap_or_else(|| actions[0].clone());
            errors.push(PlanError::BranchPolicyTargetAmbiguous {
                addr: ctx.policy_addr.clone(),
                resource: res.clone(),
                action: act,
            });
            continue;
        }

        let Some((member, canon_arn)) = exact_hits.pop() else {
            non_member_resources.push(res.clone());
            continue;
        };

        // Exact hit on a single CoW member.
        if effect == "Deny" {
            let act = action_reach
                .first_reaching(member.addr.kind, None)
                .unwrap_or_else(|| format_action_summary(is_not_action, &actions));
            errors.push(ctx.unrepresentable(canon_arn, act, DENY_MEMBER_REASON));
            continue;
        }
        if is_not_action {
            errors.push(ctx.unrepresentable(
                canon_arn,
                format_action_summary(true, &actions),
                NOT_ACTION_REASON,
            ));
            continue;
        }

        let reaching = action_reach.reaching_actions(member.addr.kind);
        let mut supported = Vec::new();
        for &act in &reaching {
            if act.contains(['*', '?']) || !member_supports_action(member.service, act) {
                errors.push(PlanError::BranchPolicyActionUnsupported {
                    addr: ctx.policy_addr.clone(),
                    target: member.addr.clone(),
                    action: act.to_owned(),
                });
            } else {
                supported.push(act.to_owned());
            }
        }
        if reaching.is_empty() {
            errors.push(PlanError::BranchPolicyActionUnsupported {
                addr: ctx.policy_addr.clone(),
                target: member.addr.clone(),
                action: actions[0].clone(),
            });
        }
        if reaching.is_empty() || supported.len() != reaching.len() {
            continue;
        }

        let branch_id = match member.branch_id.as_deref() {
            Some(id) => id,
            None if ctx.has_stack_ref => {
                errors.push(ctx.unrepresentable(
                    canon_arn,
                    supported[0].clone(),
                    format!(
                        "stack branch is missing authoritative branch_id for member `{}`",
                        member.addr
                    ),
                ));
                continue;
            }
            None => PENDING_BRANCH_ID_PLACEHOLDER,
        };

        let entry = member_grants
            .entry(member.addr.clone())
            .or_insert_with(|| BoundMemberGrant {
                arns: Vec::new(),
                actions: supported,
                branch_id,
            });
        if !entry.arns.contains(&canon_arn) {
            entry.arns.push(canon_arn);
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    if member_grants.is_empty() {
        return Ok(ClassifiedStatement::Unrelated);
    }
    Ok(ClassifiedStatement::Bound {
        action_was_array,
        member_grants,
        non_member_resources,
    })
}

fn process_statement(
    ctx: &PolicyCtx<'_>,
    stmt: Value,
    rewritten: &mut Vec<Value>,
    errors: &mut Vec<PlanError>,
) {
    let Some(obj) = stmt.as_object() else {
        errors.push(ctx.unrepresentable("*", "*", "IAM policy statement must be a JSON object"));
        return;
    };
    let classified = match classify_statement(ctx, obj) {
        Ok(classified) => classified,
        Err(errs) => {
            errors.extend(errs);
            return;
        }
    };
    let ClassifiedStatement::Bound {
        action_was_array,
        member_grants,
        non_member_resources,
    } = classified
    else {
        rewritten.push(stmt);
        return;
    };

    let total_pieces = member_grants.len() + usize::from(!non_member_resources.is_empty());
    let base_sid = obj.get("Sid").and_then(Value::as_str);
    let mut piece_idx = 0usize;
    let mut emit_piece = |res_list: &[String]| {
        piece_idx += 1;
        let mut out = clone_with_split_sid(obj, base_sid, total_pieces, piece_idx);
        out.insert("Resource".to_owned(), format_string_list(res_list, false));
        out
    };

    for grant in member_grants.into_values() {
        let mut out = emit_piece(&grant.arns);
        out.insert(
            "Action".to_owned(),
            format_string_list(&grant.actions, action_was_array),
        );
        if let Err(reason) = inject_branch_id_condition(&mut out, grant.branch_id) {
            errors.push(ctx.unrepresentable(
                grant.arns[0].clone(),
                grant.actions[0].clone(),
                reason,
            ));
            return;
        }
        rewritten.push(Value::Object(out));
    }

    if !non_member_resources.is_empty() {
        rewritten.push(Value::Object(emit_piece(&non_member_resources)));
    }
}

/// Bind every grant in `policy` (after `ref:` resolution) that reaches a CoW member to its exact
/// ARN plus `StringEquals gamja:BranchId`, preserving all existing conditions and leaving
/// branch-local grants untouched.
pub(crate) fn bind_branch_iam_policy(
    policy_addr: &ResourceAddr,
    policy: &mut Value,
    region: &str,
    account: &str,
    members: &[BranchMemberEntry],
    unbranched_main_data: &[MainDataResource],
    has_stack_ref: bool,
) -> Result<(), Vec<PlanError>> {
    if members.is_empty() && unbranched_main_data.is_empty() {
        return Ok(());
    }
    let ctx = PolicyCtx {
        policy_addr,
        region,
        account,
        members,
        unbranched_main_data,
        has_stack_ref,
    };
    let doc_err = |reason: String| vec![ctx.unrepresentable("*", "*", reason)];

    let doc_obj = policy
        .as_object_mut()
        .ok_or_else(|| doc_err("IAM policy must be a JSON object".into()))?;
    let statements = match doc_obj.get("Statement") {
        Some(Value::Array(list)) if !list.is_empty() => list.clone(),
        Some(Value::Array(_)) => {
            return Err(doc_err("IAM policy Statement cannot be empty".into()));
        }
        Some(stmt @ Value::Object(_)) => vec![stmt.clone()],
        Some(_) => {
            return Err(doc_err(
                "IAM policy Statement must be an object or array of objects".into(),
            ));
        }
        None => return Err(doc_err("IAM policy requires Statement".into())),
    };

    let mut errors = Vec::new();
    let mut rewritten = Vec::with_capacity(statements.len());
    for stmt in statements {
        process_statement(&ctx, stmt, &mut rewritten, &mut errors);
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    doc_obj.insert("Statement".to_owned(), Value::Array(rewritten));

    // A preview copy is dropped with this statement, before the compiler allocates.
    let json = if has_stack_ref {
        serde_json::to_string(policy)
    } else {
        serde_json::to_string(&preview_policy(policy))
    };
    compile_managed(json).map_err(doc_err)
}

/// Final compiler verification against Gamja's canonical PolicyKind::Managed rules.
fn compile_managed(json: serde_json::Result<String>) -> Result<(), String> {
    let raw = json.map_err(|err| format!("failed to serialize branch policy: {err}"))?;
    compile_policy(&raw, PolicyKind::Managed)
        .map_err(|err| format!("rewritten branch policy failed IAM compilation: {err}"))?;
    Ok(())
}

/// `policy` as a pre-create preview compiles it.
fn preview_policy(policy: &Value) -> Value {
    let mut preview = policy.clone();
    replace_pending_branch_ids(&mut preview, PREVIEW_COMPILE_BRANCH_ID);
    preview
}

/// Reconstructs the canonical pre-create IAM policy (with `<pending-branch-id>`) from a
/// post-create bound policy, proving via [`bind_branch_iam_policy`] that every substituted
/// `gamja:BranchId` matches the exact authoritative `branch_id` for its matched CoW member.
/// Returns `None` on missing, ambiguous, swapped, or foreign IDs or any round-trip mismatch.
pub(crate) fn unbind_created_branch_iam_policy<'a>(
    policy_addr: &ResourceAddr,
    post_create: &'a Value,
    region: &str,
    account: &str,
    members: &[BranchMemberEntry],
) -> Option<Cow<'a, Value>> {
    if members.is_empty() {
        return Some(Cow::Borrowed(post_create));
    }
    if members.iter().any(|m| m.branch_id.is_none()) {
        return None;
    }
    let ctx = PolicyCtx {
        policy_addr,
        region,
        account,
        members,
        unbranched_main_data: &[],
        has_stack_ref: true,
    };
    let mut prior = Cow::Borrowed(post_create);
    for (index, stmt) in post_create.get("Statement")?.as_array()?.iter().enumerate() {
        let branch_id = match classify_statement(&ctx, stmt.as_object()?).ok()? {
            ClassifiedStatement::Unrelated => continue,
            ClassifiedStatement::Bound {
                mut member_grants,
                non_member_resources,
                ..
            } if member_grants.len() == 1 && non_member_resources.is_empty() => {
                member_grants.pop_first()?.1.branch_id
            }
            ClassifiedStatement::Bound { .. } => return None,
        };
        let stmt = prior.to_mut().get_mut("Statement")?.get_mut(index)?;
        let obj = stmt.as_object_mut()?;
        let cond = obj.get_mut("Condition")?.as_object_mut()?;
        let eq = cond.get_mut("StringEquals")?.as_object_mut()?;
        if eq.remove(CONDITION_KEY_BRANCH_ID)?.as_str()? != branch_id {
            return None;
        }
        if eq.is_empty() {
            cond.remove("StringEquals");
        }
        if cond.is_empty() {
            obj.remove("Condition");
        }
    }
    let Cow::Owned(mut prior) = prior else {
        // No statement reaches a member, so both bindings keep every statement as it is and only
        // their compile checks remain. The preview differs only where a value is the placeholder.
        compile_managed(serde_json::to_string(post_create)).ok()?;
        let preview = preview_policy(post_create);
        if preview != *post_create {
            compile_managed(serde_json::to_string(&preview)).ok()?;
        }
        return Some(Cow::Borrowed(post_create));
    };
    let bind = |doc: &mut Value, ms: &[BranchMemberEntry], bound: bool| {
        bind_branch_iam_policy(policy_addr, doc, region, account, ms, &[], bound).ok()
    };
    let mut rebound = prior.clone();
    bind(&mut rebound, members, true)?;
    if rebound != *post_create {
        return None;
    }
    let pending: Vec<_> = members
        .iter()
        .map(|m| BranchMemberEntry {
            branch_id: None,
            ..m.clone()
        })
        .collect();
    bind(&mut prior, &pending, false)?;
    Some(Cow::Owned(prior))
}

fn clone_with_split_sid(
    obj: &Map<String, Value>,
    base_sid: Option<&str>,
    total_pieces: usize,
    piece_idx: usize,
) -> Map<String, Value> {
    let mut out = obj.clone();
    if total_pieces > 1
        && let Some(sid) = base_sid
    {
        let suffix = format!("_{piece_idx}");
        let mut end = sid.len().min(256usize.saturating_sub(suffix.len()));
        while end > 0 && !sid.is_char_boundary(end) {
            end -= 1;
        }
        out.insert(
            "Sid".to_owned(),
            Value::String(format!("{}{suffix}", &sid[..end])),
        );
    }
    out
}

fn parse_exclusive_string_list(
    obj: &Map<String, Value>,
    pos_key: &str,
    neg_key: &str,
) -> Result<(bool, bool, Vec<String>), String> {
    let (negated, key, value) = match (obj.get(pos_key), obj.get(neg_key)) {
        (Some(v), None) => (false, pos_key, v),
        (None, Some(v)) => (true, neg_key, v),
        _ => {
            return Err(format!(
                "IAM statement requires exactly one of {pos_key} or {neg_key}"
            ));
        }
    };
    let err = || format!("IAM statement {key} must be a non-empty string or array of strings");
    let (was_array, list) = match value {
        Value::String(s) if !s.is_empty() => (false, vec![s.clone()]),
        Value::Array(items) if !items.is_empty() => {
            let list = items
                .iter()
                .map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(err)?;
            (true, list)
        }
        _ => return Err(err()),
    };
    Ok((negated, was_array, list))
}

fn format_action_summary(is_not_action: bool, actions: &[String]) -> String {
    if is_not_action {
        format!("NotAction({})", actions.join(", "))
    } else {
        actions.first().cloned().unwrap_or_else(|| "*".to_owned())
    }
}

fn format_string_list(items: &[String], prefer_array: bool) -> Value {
    if !prefer_array && items.len() == 1 {
        Value::String(items[0].clone())
    } else {
        Value::Array(items.iter().cloned().map(Value::String).collect())
    }
}

fn inject_branch_id_condition(
    stmt: &mut Map<String, Value>,
    branch_id: &str,
) -> Result<(), String> {
    let cond_map = stmt
        .entry("Condition".to_owned())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "statement Condition must be a JSON object".to_owned())?;
    for (op, keys_val) in cond_map.iter() {
        let keys_map = keys_val
            .as_object()
            .ok_or_else(|| format!("Condition operator '{op}' must map to a JSON object"))?;
        if keys_map
            .keys()
            .any(|key| key.eq_ignore_ascii_case(CONDITION_KEY_BRANCH_ID))
        {
            return Err(format!(
                "statement already specifies {CONDITION_KEY_BRANCH_ID} under '{op}'"
            ));
        }
    }
    cond_map
        .entry("StringEquals".to_owned())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "Condition StringEquals must be a JSON object".to_owned())?
        .insert(
            CONDITION_KEY_BRANCH_ID.to_owned(),
            Value::String(branch_id.to_owned()),
        );
    Ok(())
}

fn replace_pending_branch_ids(value: &mut Value, replacement: &str) {
    match value {
        Value::String(s) if s == PENDING_BRANCH_ID_PLACEHOLDER => *s = replacement.to_owned(),
        Value::Array(items) => items
            .iter_mut()
            .for_each(|v| replace_pending_branch_ids(v, replacement)),
        Value::Object(map) => map
            .values_mut()
            .for_each(|v| replace_pending_branch_ids(v, replacement)),
        _ => {}
    }
}

/// Checks the shared supported-action contract in `crates/contracts/src/authz/branch.rs` directly.
fn member_supports_action(service: MemberService, action: &str) -> bool {
    match service {
        // A vector-indexed table in `StackSpec` is backed by `BranchScope::Table` in `gw-table`,
        // which enforces `gamja:BranchId` for both table and vector operations.
        MemberService::Vector => {
            is_supported_branch_member_action(MemberService::Vector, action)
                || is_supported_branch_member_action(MemberService::Table, action)
        }
        other => is_supported_branch_member_action(other, action),
    }
}

const fn data_kind_bit(kind: K) -> u8 {
    match kind {
        K::Bucket => BIT_BUCKET,
        K::Table => BIT_TABLE,
        K::RdbDatabase => BIT_RDB,
        K::KvCluster => BIT_KV,
        _ => 0,
    }
}

/// Compact bitmask summary of which stack data kinds an action or action set can reach,
/// both via member-identifying ARNs and via non-member service ARNs (`storage`, `shield`, or
/// fail-closed unknown actions/resource types).
#[derive(Clone, Copy, Default)]
struct ActionReach {
    any: u8,
    any_svc_arn: u8,
    storage_arn: u8,
    shield_arn: u8,
}

impl ActionReach {
    const NONE: Self = Self::new(0, 0, 0, 0);
    const FAIL_CLOSED: Self = Self::new(BIT_ALL, BIT_ALL, 0, 0);

    const fn new(any: u8, any_svc_arn: u8, storage_arn: u8, shield_arn: u8) -> Self {
        Self {
            any,
            any_svc_arn,
            storage_arn,
            shield_arn,
        }
    }

    const fn member(kinds: u8) -> Self {
        Self::new(kinds, 0, 0, 0)
    }

    fn merge(&mut self, other: Self) {
        self.any |= other.any;
        self.any_svc_arn |= other.any_svc_arn;
        self.storage_arn |= other.storage_arn;
        self.shield_arn |= other.shield_arn;
    }

    fn reaches(self, kind: K, service_arn: Option<&str>) -> bool {
        let bit = data_kind_bit(kind);
        if bit == 0 {
            return false;
        }
        match service_arn {
            None => (self.any & bit) != 0,
            Some(res) => {
                (self.any_svc_arn & bit) != 0
                    || ((self.storage_arn & bit) != 0 && service_arn_may_match(res, "storage"))
                    || ((self.shield_arn & bit) != 0 && service_arn_may_match(res, "shield"))
            }
        }
    }
}

/// Derive whether `spec` can reach a stack data kind from its canonical `ACTION_CATALOG`
/// `resource_type` (single source of truth); unrecognized entries return `FAIL_CLOSED`.
fn catalog_action_reach(spec: &ActionSpec) -> ActionReach {
    let Some((svc, _)) = spec.name.split_once(':') else {
        return ActionReach::FAIL_CLOSED;
    };
    match spec.resource_type {
        "bucket" | "object" => ActionReach::member(BIT_BUCKET),
        "table" | "index" => ActionReach::member(BIT_TABLE),
        "dbuser" => ActionReach::member(BIT_RDB),
        "cluster" => match svc {
            "rds-data" => ActionReach::member(BIT_RDB),
            "kvstore" => ActionReach::member(BIT_KV),
            "cluster" => ActionReach::NONE,
            _ => ActionReach::FAIL_CLOSED,
        },
        "account" => match svc {
            "s3" => ActionReach::member(BIT_BUCKET),
            "dynamodb" | "gamjavector" | "vector" => ActionReach::member(BIT_TABLE),
            "kvstore" => ActionReach::member(BIT_KV),
            "sqs" | "lambda" | "sts" | "iam" | "kms" | "secretsmanager" => ActionReach::NONE,
            _ => ActionReach::FAIL_CLOSED,
        },
        "autorag" => ActionReach::new(BIT_BUCKET | BIT_TABLE, 0, BIT_BUCKET | BIT_TABLE, 0),
        "projection" | "storage" => ActionReach::new(BIT_BUCKET, 0, BIT_BUCKET, 0),
        "shield" => ActionReach::new(BIT_BUCKET, 0, 0, BIT_BUCKET),
        "queue" | "function" | "esm" | "role" | "namespace" | "policy" | "service-account"
        | "static-key" | "idp" | "denial" | "secret" | "key" | "alias" | "registry"
        | "repository" | "share" | "volume" | "provider" | "stack" | "group" | "device"
        | "node" | "system" | "audit" | "autopilot" | "rpc" | "object-scope" | "catalog"
        | "platform-table" => ActionReach::NONE,
        _ => ActionReach::FAIL_CLOSED,
    }
}

fn service_arn_may_match(res: &str, expected_svc: &str) -> bool {
    if res == "*" {
        return true;
    }
    let Some([_, p1, p2, _, _, _]) = split_arn_parts(res) else {
        return true;
    };
    arn_partition_may_match(p1) && arn_service_may_match(p2, expected_svc)
}

/// Pre-computed data-kind reachability for one statement's `Action` or `NotAction` list,
/// built with one compiled action set and a single `ACTION_CATALOG` traversal.
struct StatementActionReach<'a> {
    is_not_action: bool,
    actions: &'a [String],
    per_action: Vec<ActionReach>,
    not_action: ActionReach,
}

impl<'a> StatementActionReach<'a> {
    fn compile(is_not_action: bool, actions: &'a [String]) -> Self {
        let compiled: Vec<CompiledActionPattern> = actions
            .iter()
            .map(|a| CompiledActionPattern::compile(a))
            .collect();
        let mut not_action = ActionReach::NONE;
        let mut per_action = if is_not_action {
            Vec::new()
        } else {
            vec![ActionReach::NONE; actions.len()]
        };
        let mut matched_any = vec![false; per_action.len()];

        let mut lower = String::new();
        for spec in ACTION_CATALOG {
            spec.name.clone_into(&mut lower);
            lower.make_ascii_lowercase();
            if is_not_action {
                if action_set_matches(&compiled, true, &lower) {
                    not_action.merge(catalog_action_reach(spec));
                }
            } else {
                let mut reach = None;
                for (idx, pat) in compiled.iter().enumerate() {
                    if pat.matches(&lower) {
                        matched_any[idx] = true;
                        let r = *reach.get_or_insert_with(|| catalog_action_reach(spec));
                        per_action[idx].merge(r);
                    }
                }
            }
        }

        // Unknown exact action or wildcard matching zero catalog actions fails closed.
        for (idx, matched) in matched_any.into_iter().enumerate() {
            if !matched {
                per_action[idx] = ActionReach::FAIL_CLOSED;
            }
        }

        Self {
            is_not_action,
            actions,
            per_action,
            not_action,
        }
    }

    fn first_reaching(&self, kind: K, service_arn: Option<&str>) -> Option<String> {
        if self.is_not_action {
            self.not_action
                .reaches(kind, service_arn)
                .then(|| format_action_summary(true, self.actions))
        } else {
            self.actions
                .iter()
                .zip(&self.per_action)
                .find(|(_, reach)| reach.reaches(kind, service_arn))
                .map(|(action, _)| action.clone())
        }
    }

    fn find_reaching<T>(
        &self,
        hits: impl IntoIterator<Item = (T, K)>,
        all: impl IntoIterator<Item = (T, K)>,
        res: &str,
    ) -> Option<(T, String)> {
        hits.into_iter()
            .find_map(|(t, k)| self.first_reaching(k, None).map(|a| (t, a)))
            .or_else(|| {
                all.into_iter()
                    .find_map(|(t, k)| self.first_reaching(k, Some(res)).map(|a| (t, a)))
            })
    }

    fn reaching_actions(&self, kind: K) -> Vec<&'a str> {
        self.actions
            .iter()
            .zip(&self.per_action)
            .filter(|(_, reach)| reach.reaches(kind, None))
            .map(|(action, _)| action.as_str())
            .collect()
    }
}

fn has_glob_or_var(s: &str) -> bool {
    s.contains(['*', '?']) || s.contains("${")
}

fn pattern_may_overlap(pattern: &str, exact: &str, prefix: &str) -> bool {
    if pattern.contains("${") {
        let cut = pattern
            .find("${")
            .into_iter()
            .chain(pattern.find(['*', '?']))
            .min()
            .unwrap_or(pattern.len());
        let lit = &pattern[..cut];
        exact.starts_with(lit) || lit.starts_with(exact)
    } else {
        glob_match(pattern, exact) || {
            let (p, t) = (pattern.as_bytes(), prefix.as_bytes());
            match p.iter().position(|&b| b == b'*') {
                Some(star) => (0..star.min(t.len())).all(|i| p[i] == b'?' || p[i] == t[i]),
                None => p.len() >= t.len() && (0..t.len()).all(|i| p[i] == b'?' || p[i] == t[i]),
            }
        }
    }
}

fn classify_named_segment(
    segment: &str,
    name: &str,
    exact_header: bool,
    make_exact_arn: impl FnOnce(Option<&str>) -> String,
) -> MemberMatch {
    let (pat_name, opt_sub) = match segment.split_once('/') {
        Some((n, s)) => (n, Some(s)),
        None => (segment, None),
    };
    if !has_glob_or_var(pat_name) {
        if pat_name != name {
            MemberMatch::Disjoint
        } else if exact_header {
            MemberMatch::Exact(make_exact_arn(opt_sub))
        } else {
            MemberMatch::Ambiguous
        }
    } else if glob_match(pat_name, name) || pattern_may_overlap(segment, name, &format!("{name}/"))
    {
        MemberMatch::Ambiguous
    } else {
        MemberMatch::Disjoint
    }
}

fn classify_resource_for_target(
    arn_parts: Option<[&str; 6]>,
    kind: K,
    physical: &str,
    region: &str,
    account: &str,
) -> MemberMatch {
    if data_kind_bit(kind) == 0 {
        return MemberMatch::Disjoint;
    }
    let Some(p) = arn_parts else {
        return MemberMatch::Ambiguous;
    };
    let hdr = [p[0], p[1], p[2], p[3], p[4]];
    let p5 = p[5];

    match kind {
        K::Bucket => {
            if !arn_header_may_match(hdr, ["arn", "gamja", "s3", "", ""]) {
                return MemberMatch::Disjoint;
            }
            let exact_header = (p[1] == "gamja" || p[1] == "aws")
                && p[2].eq_ignore_ascii_case("s3")
                && p[3].is_empty()
                && p[4].is_empty();
            classify_named_segment(p5, physical, exact_header, |opt_key| match opt_key {
                Some(key) => Arn::s3_object(physical, key).to_gamja_arn(),
                None => Arn::s3_bucket(physical).to_gamja_arn(),
            })
        }
        K::Table => {
            let norm_acct = normalize_account_to_namespace(account);
            // Cover stack target scope (account + root), Console User API fixed scope
            // (`us-east-1`/`root`), and Console Admin Op scope (`tables-console:::table/<table>`).
            let scope_matches = [
                ("table", region, norm_acct),
                ("vector", region, norm_acct),
                ("table", region, "root"),
                ("vector", region, "root"),
                ("table", "us-east-1", "root"),
                ("vector", "us-east-1", "root"),
                ("tables-console", "us-east-1", "root"),
                ("tables-console", "", ""),
            ]
            .into_iter()
            .any(|(svc, reg, acct)| arn_header_may_match(hdr, ["arn", "gamja", svc, reg, acct]));
            if !scope_matches {
                return MemberMatch::Disjoint;
            }
            if let Some(after_table) = p5.strip_prefix("table/") {
                let exact_header = (p[1] == "gamja" || p[1] == "aws")
                    && !has_glob_or_var(p[2])
                    && canonical_service(&p[2].to_ascii_lowercase()) == "table"
                    && p[3] == region
                    && !has_glob_or_var(p[4])
                    && normalize_account_to_namespace(p[4]) == norm_acct;
                classify_named_segment(after_table, physical, exact_header, |opt_sub| {
                    let base = Arn::table(region, account, physical).to_gamja_arn();
                    match opt_sub {
                        Some(sub) => format!("{base}/{sub}"),
                        None => base,
                    }
                })
            } else if has_glob_or_var(p5)
                && pattern_may_overlap(
                    p5,
                    &format!("table/{physical}"),
                    &format!("table/{physical}/"),
                )
            {
                MemberMatch::Ambiguous
            } else {
                MemberMatch::Disjoint
            }
        }
        K::RdbDatabase | K::KvCluster => {
            let is_rdb = kind == K::RdbDatabase;
            let svcs: &[&str] = if is_rdb {
                &["rdb", "rds-db"]
            } else {
                &["kvstore"]
            };
            if !svcs
                .iter()
                .any(|s| arn_header_may_match(hdr, ["arn", "gamja", s, region, account]))
            {
                return MemberMatch::Disjoint;
            }
            let cluster = format!("cluster:{physical}");
            let overlaps = pattern_may_overlap(p5, &cluster, &format!("{cluster}/"))
                || (is_rdb
                    && pattern_may_overlap(
                        p5,
                        &format!("dbuser:{physical}/"),
                        &format!("dbuser:{physical}/"),
                    ));
            if overlaps {
                MemberMatch::Ambiguous
            } else {
                MemberMatch::Disjoint
            }
        }
        _ => unreachable!(),
    }
}
