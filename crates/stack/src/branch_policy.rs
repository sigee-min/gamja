//! Branch IAM policy isolation: binds every branch role grant reaching a shared CoW
//! stack-branch member to its exact ARN plus `StringEquals gamja:BranchId`, while refusing
//! unsupported actions, ambiguous/unbound targets, and unrepresentable policies at plan time.

use crate::{
    engine::{PlanError, ResourceAddr, ResourceKind as K},
    target::BranchMemberEntry,
};
use contracts::{
    authz::{
        CONDITION_KEY_BRANCH_ID, CompiledActionPattern, PolicyKind,
        arn::{
            Arn, aws_wire_service, canonical_service, normalize_account_to_namespace,
            split_arn_parts,
        },
        compile_policy, is_supported_branch_member_action,
    },
    branch_stack::MemberService,
    iam_actions::{ACTION_CATALOG, ActionSpec, lookup_action, normalize_action_service},
};
use model::pattern::glob_match;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Non-`BranchId` placeholder emitted ONLY during read-only pre-create preview (`StackRef == None`).
///
/// Intentionally rejected by IAM `compile_policy` (`validate_branch_id`) so a preview graph can
/// never be deployed without an authoritative `StackMember.branch_id`.
const PENDING_BRANCH_ID_PLACEHOLDER: &str = "<pending-branch-id>";

/// Syntactically valid non-`main` `BranchId` substituted strictly in memory when running
/// `compile_policy` during read-only pre-create preview.
const PREVIEW_COMPILE_BRANCH_ID: &str = "stk/00000000000000000000000000/preview/00";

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

struct BoundMemberGrant {
    arns: Vec<String>,
    actions: Vec<String>,
    branch_id: String,
}

/// Bind every grant in `policy` (after `ref:` resolution) that reaches a CoW member to its exact
/// ARN plus `StringEquals gamja:BranchId`, preserving all existing conditions and leaving
/// branch-local grants untouched.
#[allow(clippy::too_many_arguments)]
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

    let mut errors = Vec::new();
    let Some(doc_obj) = policy.as_object_mut() else {
        return Err(vec![unrepresentable(
            policy_addr,
            "*",
            "*",
            "IAM policy must be a JSON object",
        )]);
    };
    let Some(raw_statements) = doc_obj.get("Statement") else {
        return Err(vec![unrepresentable(
            policy_addr,
            "*",
            "*",
            "IAM policy requires Statement",
        )]);
    };
    let statements: Vec<Value> = match raw_statements {
        Value::Array(list) => list.clone(),
        Value::Object(_) => vec![raw_statements.clone()],
        _ => {
            return Err(vec![unrepresentable(
                policy_addr,
                "*",
                "*",
                "IAM policy Statement must be an object or array of objects",
            )]);
        }
    };
    if statements.is_empty() {
        return Err(vec![unrepresentable(
            policy_addr,
            "*",
            "*",
            "IAM policy Statement cannot be empty",
        )]);
    }

    let mut rewritten = Vec::with_capacity(statements.len());
    for stmt in statements {
        process_statement(
            policy_addr,
            stmt,
            region,
            account,
            members,
            unbranched_main_data,
            has_stack_ref,
            &mut rewritten,
            &mut errors,
        );
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    doc_obj.insert("Statement".to_owned(), Value::Array(rewritten));

    // Final compiler verification against Gamja's canonical PolicyKind::Managed rules.
    let compiled_json = if has_stack_ref {
        serde_json::to_string(policy)
    } else {
        let mut preview_copy = policy.clone();
        replace_pending_branch_ids(&mut preview_copy, PREVIEW_COMPILE_BRANCH_ID);
        serde_json::to_string(&preview_copy)
    };
    match compiled_json {
        Ok(raw) => {
            if let Err(err) = compile_policy(&raw, PolicyKind::Managed) {
                return Err(vec![unrepresentable(
                    policy_addr,
                    "*",
                    "*",
                    format!("rewritten branch policy failed IAM compilation: {err}"),
                )]);
            }
        }
        Err(err) => {
            return Err(vec![unrepresentable(
                policy_addr,
                "*",
                "*",
                format!("failed to serialize branch policy: {err}"),
            )]);
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_statement(
    policy_addr: &ResourceAddr,
    stmt: Value,
    region: &str,
    account: &str,
    members: &[BranchMemberEntry],
    unbranched_main_data: &[MainDataResource],
    has_stack_ref: bool,
    rewritten: &mut Vec<Value>,
    errors: &mut Vec<PlanError>,
) {
    let Some(obj) = stmt.as_object() else {
        errors.push(unrepresentable(
            policy_addr,
            "*",
            "*",
            "IAM policy statement must be a JSON object",
        ));
        return;
    };

    let Some(effect) = obj.get("Effect").and_then(Value::as_str) else {
        errors.push(unrepresentable(
            policy_addr,
            "*",
            "*",
            "IAM statement requires Effect ('Allow' or 'Deny')",
        ));
        return;
    };
    if effect != "Allow" && effect != "Deny" {
        errors.push(unrepresentable(
            policy_addr,
            "*",
            "*",
            format!("unsupported IAM statement Effect '{effect}'"),
        ));
        return;
    }

    let (is_not_action, action_was_array, actions) = match (obj.get("Action"), obj.get("NotAction"))
    {
        (Some(v), None) => match parse_string_list(v) {
            Some((was_arr, list)) => (false, was_arr, list),
            None => {
                errors.push(unrepresentable(
                    policy_addr,
                    "*",
                    "*",
                    "IAM statement Action must be a non-empty string or array of strings",
                ));
                return;
            }
        },
        (None, Some(v)) => match parse_string_list(v) {
            Some((was_arr, list)) => (true, was_arr, list),
            None => {
                errors.push(unrepresentable(
                    policy_addr,
                    "*",
                    "*",
                    "IAM statement NotAction must be a non-empty string or array of strings",
                ));
                return;
            }
        },
        _ => {
            errors.push(unrepresentable(
                policy_addr,
                "*",
                "*",
                "IAM statement requires exactly one of Action or NotAction",
            ));
            return;
        }
    };

    let (is_not_resource, resources) = match (obj.get("Resource"), obj.get("NotResource")) {
        (Some(v), None) => match parse_string_list(v) {
            Some((_, list)) => (false, list),
            None => {
                errors.push(unrepresentable(
                    policy_addr,
                    "*",
                    "*",
                    "IAM statement Resource must be a non-empty string or array of strings",
                ));
                return;
            }
        },
        (None, Some(v)) => match parse_string_list(v) {
            Some((_, list)) => (true, list),
            None => {
                errors.push(unrepresentable(
                    policy_addr,
                    "*",
                    "*",
                    "IAM statement NotResource must be a non-empty string or array of strings",
                ));
                return;
            }
        },
        _ => {
            errors.push(unrepresentable(
                policy_addr,
                "*",
                "*",
                "IAM statement requires exactly one of Resource or NotResource",
            ));
            return;
        }
    };

    // NotResource matches every resource outside the excluded set, so any action matching a
    // CoW member or main data kind cannot be bound to one member.
    if is_not_resource {
        let mut reaching_action = None;
        for m in members {
            if let Some(act) = first_action_reaching_kind(is_not_action, &actions, m.addr.kind) {
                reaching_action = Some(act);
                break;
            }
        }
        if reaching_action.is_none() {
            for u in unbranched_main_data {
                if let Some(act) = first_action_reaching_kind(is_not_action, &actions, u.addr.kind)
                {
                    reaching_action = Some(act);
                    break;
                }
            }
        }
        if let Some(act) = reaching_action {
            let res_desc = format!("NotResource({})", resources.join(", "));
            if effect == "Deny" {
                errors.push(unrepresentable(
                    policy_addr,
                    res_desc,
                    act,
                    "Deny statements targeting stack-branch members cannot carry gamja:BranchId",
                ));
            } else if is_not_action {
                errors.push(unrepresentable(
                    policy_addr,
                    res_desc,
                    act,
                    "NotAction cannot be bounded to supported stack-branch actions",
                ));
            } else {
                errors.push(PlanError::BranchPolicyTargetAmbiguous {
                    addr: policy_addr.clone(),
                    resource: res_desc,
                    action: act,
                });
            }
            return;
        }
        rewritten.push(stmt);
        return;
    }

    let mut member_grants: BTreeMap<ResourceAddr, BoundMemberGrant> = BTreeMap::new();
    let mut non_member_resources: Vec<String> = Vec::new();
    let initial_errors = errors.len();

    for res in &resources {
        let mut exact_hits: Vec<(&BranchMemberEntry, String)> = Vec::new();
        let mut ambiguous_member_hits: Vec<&BranchMemberEntry> = Vec::new();
        let mut unbranched_hits: Vec<&MainDataResource> = Vec::new();

        for m in members {
            match classify_resource_for_member(res, m, region, account) {
                MemberMatch::Disjoint => {}
                MemberMatch::Exact(canon) => exact_hits.push((m, canon)),
                MemberMatch::Ambiguous => ambiguous_member_hits.push(m),
            }
        }
        for u in unbranched_main_data {
            if !matches!(
                classify_resource_for_main_data(res, u, region, account),
                MemberMatch::Disjoint
            ) {
                unbranched_hits.push(u);
            }
        }

        // Filter ambiguous / unbranched hits to those actually reached by the statement's actions
        // (so e.g. `Action: "sqs:SendMessage", Resource: "*"` stays allowed), plus any action
        // whose handler reaches a member via a non-member service ARN (e.g. `storage:AutoRagManage`
        // on `arn:gamja:storage:::autorag/*`) or an unknown action (fail closed).
        let mut reaching_ambiguous: Vec<(&BranchMemberEntry, String)> = ambiguous_member_hits
            .into_iter()
            .filter_map(|m| {
                first_action_reaching_kind(is_not_action, &actions, m.addr.kind).map(|act| (m, act))
            })
            .collect();
        for m in members {
            if !reaching_ambiguous.iter().any(|(hit, _)| hit.addr == m.addr)
                && let Some(act) = first_action_reaching_kind_via_service_arn(
                    is_not_action,
                    &actions,
                    res,
                    m.addr.kind,
                )
            {
                reaching_ambiguous.push((m, act));
            }
        }
        let mut reaching_unbranched: Vec<(&MainDataResource, String)> = unbranched_hits
            .into_iter()
            .filter_map(|u| {
                first_action_reaching_kind(is_not_action, &actions, u.addr.kind).map(|act| (u, act))
            })
            .collect();
        for u in unbranched_main_data {
            if !reaching_unbranched
                .iter()
                .any(|(hit, _)| hit.addr == u.addr)
                && let Some(act) = first_action_reaching_kind_via_service_arn(
                    is_not_action,
                    &actions,
                    res,
                    u.addr.kind,
                )
            {
                reaching_unbranched.push((u, act));
            }
        }

        if !reaching_ambiguous.is_empty() {
            let act = reaching_ambiguous[0].1.clone();
            if effect == "Deny" {
                errors.push(unrepresentable(
                    policy_addr,
                    res.clone(),
                    act,
                    "Deny statements targeting stack-branch members cannot carry gamja:BranchId",
                ));
            } else if is_not_action {
                errors.push(unrepresentable(
                    policy_addr,
                    res.clone(),
                    act,
                    "NotAction cannot be bounded to supported stack-branch actions",
                ));
            } else {
                errors.push(PlanError::BranchPolicyTargetAmbiguous {
                    addr: policy_addr.clone(),
                    resource: res.clone(),
                    action: act,
                });
            }
            continue;
        }

        if !reaching_unbranched.is_empty() {
            let (u, act) = &reaching_unbranched[0];
            if effect == "Deny" {
                errors.push(unrepresentable(
                    policy_addr,
                    res.clone(),
                    act.clone(),
                    format!(
                        "Deny statements targeting main data resource `{}` cannot be isolated on a branch",
                        u.addr
                    ),
                ));
            } else if is_not_action {
                errors.push(unrepresentable(
                    policy_addr,
                    res.clone(),
                    act.clone(),
                    "NotAction cannot be bounded to supported stack-branch actions",
                ));
            } else {
                errors.push(PlanError::BranchPolicyTargetAmbiguous {
                    addr: policy_addr.clone(),
                    resource: res.clone(),
                    action: act.clone(),
                });
            }
            continue;
        }

        if exact_hits.len() > 1 {
            let act =
                first_action_reaching_kind(is_not_action, &actions, exact_hits[0].0.addr.kind)
                    .unwrap_or_else(|| actions[0].clone());
            errors.push(PlanError::BranchPolicyTargetAmbiguous {
                addr: policy_addr.clone(),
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
            let act = first_action_reaching_kind(is_not_action, &actions, member.addr.kind)
                .unwrap_or_else(|| format_action_summary(is_not_action, &actions));
            errors.push(unrepresentable(
                policy_addr,
                canon_arn,
                act,
                "Deny statements targeting stack-branch members cannot carry gamja:BranchId",
            ));
            continue;
        }

        if is_not_action {
            errors.push(unrepresentable(
                policy_addr,
                canon_arn,
                format_action_summary(true, &actions),
                "NotAction cannot be bounded to supported stack-branch actions",
            ));
            continue;
        }

        let reaching: Vec<&str> = actions
            .iter()
            .map(String::as_str)
            .filter(|a| action_pattern_reaches_kind(a, member.addr.kind))
            .collect();

        if reaching.is_empty() {
            errors.push(PlanError::BranchPolicyActionUnsupported {
                addr: policy_addr.clone(),
                target: member.addr.clone(),
                action: actions[0].clone(),
            });
            continue;
        }

        let mut supported = Vec::new();
        let mut had_unsupported = false;
        for act in reaching {
            if act.contains(['*', '?']) || !member_supports_action(member.service, act) {
                errors.push(PlanError::BranchPolicyActionUnsupported {
                    addr: policy_addr.clone(),
                    target: member.addr.clone(),
                    action: act.to_owned(),
                });
                had_unsupported = true;
            } else {
                supported.push(act.to_owned());
            }
        }
        if had_unsupported {
            continue;
        }

        // Validate existing Condition does not conflict with gamja:BranchId.
        if let Err(reason) = validate_existing_condition(obj) {
            errors.push(unrepresentable(
                policy_addr,
                canon_arn,
                supported[0].clone(),
                reason,
            ));
            continue;
        }

        let branch_id = match &member.branch_id {
            Some(id) => id.clone(),
            None if has_stack_ref => {
                errors.push(unrepresentable(
                    policy_addr,
                    canon_arn,
                    supported[0].clone(),
                    format!(
                        "stack branch is missing authoritative branch_id for member `{}`",
                        member.addr
                    ),
                ));
                continue;
            }
            None => PENDING_BRANCH_ID_PLACEHOLDER.to_owned(),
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

    if errors.len() > initial_errors {
        return;
    }

    if member_grants.is_empty() {
        rewritten.push(stmt);
        return;
    }

    let total_pieces = member_grants.len() + usize::from(!non_member_resources.is_empty());
    let base_sid = obj.get("Sid").and_then(Value::as_str).map(str::to_owned);
    let mut piece_idx = 0usize;

    for grant in member_grants.into_values() {
        piece_idx += 1;
        let mut out = obj.clone();
        out.insert(
            "Action".to_owned(),
            format_action_value(&grant.actions, action_was_array),
        );
        out.insert("Resource".to_owned(), format_resource_value(&grant.arns));
        if total_pieces > 1
            && let Some(sid) = &base_sid
        {
            out.insert("Sid".to_owned(), Value::String(split_sid(sid, piece_idx)));
        }
        if let Err(reason) = inject_branch_id_condition(&mut out, &grant.branch_id) {
            errors.push(unrepresentable(
                policy_addr,
                grant.arns[0].clone(),
                grant.actions[0].clone(),
                reason,
            ));
            return;
        }
        rewritten.push(Value::Object(out));
    }

    if !non_member_resources.is_empty() {
        piece_idx += 1;
        let mut out = obj.clone();
        out.insert(
            "Resource".to_owned(),
            format_resource_value(&non_member_resources),
        );
        if total_pieces > 1
            && let Some(sid) = &base_sid
        {
            out.insert("Sid".to_owned(), Value::String(split_sid(sid, piece_idx)));
        }
        rewritten.push(Value::Object(out));
    }
}

fn unrepresentable(
    addr: &ResourceAddr,
    resource: impl Into<String>,
    action: impl Into<String>,
    reason: impl Into<String>,
) -> PlanError {
    PlanError::BranchPolicyUnrepresentable {
        addr: addr.clone(),
        resource: resource.into(),
        action: action.into(),
        reason: reason.into(),
    }
}

fn parse_string_list(v: &Value) -> Option<(bool, Vec<String>)> {
    match v {
        Value::String(s) if !s.is_empty() => Some((false, vec![s.clone()])),
        Value::Array(items) if !items.is_empty() => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str()?;
                if s.is_empty() {
                    return None;
                }
                out.push(s.to_owned());
            }
            Some((true, out))
        }
        _ => None,
    }
}

fn format_action_summary(is_not_action: bool, actions: &[String]) -> String {
    if is_not_action {
        format!("NotAction({})", actions.join(", "))
    } else {
        actions.first().cloned().unwrap_or_else(|| "*".to_owned())
    }
}

fn format_action_value(actions: &[String], prefer_array: bool) -> Value {
    if !prefer_array && actions.len() == 1 {
        Value::String(actions[0].clone())
    } else {
        Value::Array(actions.iter().cloned().map(Value::String).collect())
    }
}

fn format_resource_value(resources: &[String]) -> Value {
    if resources.len() == 1 {
        Value::String(resources[0].clone())
    } else {
        Value::Array(resources.iter().cloned().map(Value::String).collect())
    }
}

fn split_sid(base: &str, index: usize) -> String {
    let suffix = format!("_{index}");
    let max_prefix = 256usize.saturating_sub(suffix.len());
    let prefix = if base.len() <= max_prefix {
        base
    } else {
        let mut end = max_prefix;
        while end > 0 && !base.is_char_boundary(end) {
            end -= 1;
        }
        &base[..end]
    };
    format!("{prefix}{suffix}")
}

fn validate_existing_condition(stmt: &Map<String, Value>) -> Result<(), String> {
    let Some(cond_val) = stmt.get("Condition") else {
        return Ok(());
    };
    let Some(cond_map) = cond_val.as_object() else {
        return Err("statement Condition must be a JSON object".into());
    };
    for (op, keys_val) in cond_map {
        let Some(keys_map) = keys_val.as_object() else {
            return Err(format!(
                "Condition operator '{op}' must map to a JSON object"
            ));
        };
        for key in keys_map.keys() {
            if key.eq_ignore_ascii_case(CONDITION_KEY_BRANCH_ID) {
                return Err(format!(
                    "statement already specifies {CONDITION_KEY_BRANCH_ID} under '{op}'"
                ));
            }
        }
    }
    Ok(())
}

fn inject_branch_id_condition(
    stmt: &mut Map<String, Value>,
    branch_id: &str,
) -> Result<(), String> {
    validate_existing_condition(stmt)?;
    let cond_val = stmt
        .entry("Condition".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(cond_map) = cond_val.as_object_mut() else {
        return Err("statement Condition must be a JSON object".into());
    };
    let eq_val = cond_map
        .entry("StringEquals".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(eq_map) = eq_val.as_object_mut() else {
        return Err("Condition StringEquals must be a JSON object".into());
    };
    eq_map.insert(
        CONDITION_KEY_BRANCH_ID.to_owned(),
        Value::String(branch_id.to_owned()),
    );
    Ok(())
}

fn replace_pending_branch_ids(value: &mut Value, replacement: &str) {
    match value {
        Value::String(s) if s == PENDING_BRANCH_ID_PLACEHOLDER => {
            *s = replacement.to_owned();
        }
        Value::Array(items) => {
            for item in items {
                replace_pending_branch_ids(item, replacement);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                replace_pending_branch_ids(v, replacement);
            }
        }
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

/// Bitmask of stack data kinds (`Bucket`, `Table`, `RdbDatabase`, `KvCluster`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DataKindMask(u8);

impl DataKindMask {
    const NONE: Self = Self(0);
    const BUCKET: Self = Self(1 << 0);
    const TABLE: Self = Self(1 << 1);
    const RDB: Self = Self(1 << 2);
    const KV: Self = Self(1 << 3);
    const ALL: Self = Self(Self::BUCKET.0 | Self::TABLE.0 | Self::RDB.0 | Self::KV.0);

    const fn of(kind: K) -> Self {
        match kind {
            K::Bucket => Self::BUCKET,
            K::Table => Self::TABLE,
            K::RdbDatabase => Self::RDB,
            K::KvCluster => Self::KV,
            _ => Self::NONE,
        }
    }

    const fn contains(self, kind: K) -> bool {
        let bit = Self::of(kind).0;
        bit != 0 && (self.0 & bit) != 0
    }

    const fn is_empty(self) -> bool {
        self.0 == 0
    }

    const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// How an [`ActionSpec`] from [`ACTION_CATALOG`] can reach stack data members and how its IAM
/// `Resource` ARN scopes that reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActionDataReach {
    /// Audited as unable to return or modify contents of any bucket, table, rdb, or kv member.
    None,
    /// Reaches data kinds via a member-identifying ARN (s3, table/dynamodb/vector/tables-console,
    /// rds-data/rds-db, kvstore). Disjoint member ARNs (such as branch-local resources) do not match.
    MemberArn(DataKindMask),
    /// Reaches data kinds via an action whose IAM `Resource` ARN does not identify the member
    /// (for example `arn:gamja:storage:::autorag/<id>`, `arn:gamja:storage:::projection/<id>`,
    /// or `*` where the target bucket/table comes from the request payload). Any `Resource`
    /// matching `arn_service` (or any `Resource` at all when `arn_service` is `None`) reaches
    /// every member of `kinds`.
    ServiceArn {
        kinds: DataKindMask,
        arn_service: Option<&'static str>,
    },
}

impl ActionDataReach {
    const fn reaches(self, kind: K) -> bool {
        match self {
            Self::None => false,
            Self::MemberArn(kinds) | Self::ServiceArn { kinds, .. } => kinds.contains(kind),
        }
    }

    fn reaches_via_service_arn(self, res: &str, kind: K) -> bool {
        match self {
            Self::ServiceArn { kinds, arn_service } => {
                kinds.contains(kind) && service_arn_may_match(res, arn_service)
            }
            Self::None | Self::MemberArn(_) => false,
        }
    }
}

/// Derive whether `spec` can reach a stack data kind from its canonical `ACTION_CATALOG`
/// `resource_type` (single source of truth).
///
/// Returns `None` for any unrecognized `resource_type` or unrecognized `(resource_type, service)`
/// pair so callers fail closed.
fn classify_catalog_action(spec: &ActionSpec) -> Option<ActionDataReach> {
    let (svc, _) = spec.name.split_once(':')?;
    match spec.resource_type {
        // Direct member-ARN data resource types.
        "bucket" | "object" => Some(ActionDataReach::MemberArn(DataKindMask::BUCKET)),
        "table" | "index" => Some(ActionDataReach::MemberArn(DataKindMask::TABLE)),
        "dbuser" => Some(ActionDataReach::MemberArn(DataKindMask::RDB)),
        // `cluster` is shared by RDB (`rds-data`), KV (`kvstore`), and cluster admin (`cluster`).
        "cluster" => match svc {
            "rds-data" => Some(ActionDataReach::MemberArn(DataKindMask::RDB)),
            "kvstore" => Some(ActionDataReach::MemberArn(DataKindMask::KV)),
            "cluster" => Some(ActionDataReach::None),
            _ => None,
        },
        // `account` is shared by account-level list actions across data and non-data services.
        "account" => match svc {
            "s3" => Some(ActionDataReach::MemberArn(DataKindMask::BUCKET)),
            "dynamodb" | "gamjavector" | "vector" => {
                Some(ActionDataReach::MemberArn(DataKindMask::TABLE))
            }
            "kvstore" => Some(ActionDataReach::MemberArn(DataKindMask::KV)),
            "sqs" | "lambda" | "sts" | "iam" | "kms" | "secretsmanager" => {
                Some(ActionDataReach::None)
            }
            _ => None,
        },
        // Cross-member storage/shield control-plane resource types whose handlers can read or
        // mutate main bucket/table contents without a caller-side s3/dynamodb/gamjavector check,
        // authorized against non-member ARNs (`arn:gamja:storage:::...`, `*`).
        "autorag" => Some(ActionDataReach::ServiceArn {
            kinds: DataKindMask::BUCKET.union(DataKindMask::TABLE),
            arn_service: Some("storage"),
        }),
        "projection" | "storage" => Some(ActionDataReach::ServiceArn {
            kinds: DataKindMask::BUCKET,
            arn_service: Some("storage"),
        }),
        "shield" => Some(ActionDataReach::ServiceArn {
            kinds: DataKindMask::BUCKET,
            arn_service: Some("shield"),
        }),
        // Explicitly audited non-member resource types (handlers cannot return or change
        // bucket, table, rdb, or kv member contents without a member-scoped IAM check).
        "queue" | "function" | "esm" | "role" | "namespace" | "policy" | "service-account"
        | "static-key" | "idp" | "denial" | "secret" | "key" | "alias" | "registry"
        | "repository" | "share" | "volume" | "provider" | "stack" | "group" | "device"
        | "node" | "system" | "audit" | "autopilot" | "rpc" | "object-scope" | "catalog"
        | "platform-table" => Some(ActionDataReach::None),
        // Unknown resource_type -> fail closed.
        _ => None,
    }
}

fn catalog_action_reach(spec: &ActionSpec) -> ActionDataReach {
    classify_catalog_action(spec).unwrap_or(ActionDataReach::ServiceArn {
        kinds: DataKindMask::ALL,
        arn_service: None,
    })
}

fn service_arn_may_match(res: &str, arn_service: Option<&str>) -> bool {
    let Some(expected_svc) = arn_service else {
        return true;
    };
    if res == "*" {
        return true;
    }
    let Some([_, p1, p2, _, _, _]) = split_arn_parts(res) else {
        return true;
    };
    partition_may_match(p1) && service_may_match(p2, expected_svc)
}

fn action_pattern_reaches_kind(action_pattern: &str, kind: K) -> bool {
    if DataKindMask::of(kind).is_empty() {
        return false;
    }
    let normalized = normalize_action_service(action_pattern);
    let pat = normalized.as_ref();
    if !pat.contains(['*', '?']) {
        return match lookup_action(pat) {
            Some(spec) => catalog_action_reach(spec).reaches(kind),
            // Unknown action fails closed for any data kind.
            None => true,
        };
    }
    let compiled = CompiledActionPattern::compile(pat);
    let mut matched_any = false;
    for spec in ACTION_CATALOG {
        if compiled.matches(&spec.name.to_ascii_lowercase()) {
            matched_any = true;
            if catalog_action_reach(spec).reaches(kind) {
                return true;
            }
        }
    }
    // Unrecognized wildcard pattern matching zero catalog actions fails closed.
    !matched_any
}

fn action_pattern_reaches_kind_via_service_arn(action_pattern: &str, res: &str, kind: K) -> bool {
    if DataKindMask::of(kind).is_empty() {
        return false;
    }
    let normalized = normalize_action_service(action_pattern);
    let pat = normalized.as_ref();
    if !pat.contains(['*', '?']) {
        return match lookup_action(pat) {
            Some(spec) => catalog_action_reach(spec).reaches_via_service_arn(res, kind),
            // Unknown action fails closed on any resource.
            None => true,
        };
    }
    let compiled = CompiledActionPattern::compile(pat);
    let mut matched_any = false;
    for spec in ACTION_CATALOG {
        if compiled.matches(&spec.name.to_ascii_lowercase()) {
            matched_any = true;
            if catalog_action_reach(spec).reaches_via_service_arn(res, kind) {
                return true;
            }
        }
    }
    !matched_any
}

fn first_action_reaching_kind(is_not_action: bool, actions: &[String], kind: K) -> Option<String> {
    if DataKindMask::of(kind).is_empty() {
        return None;
    }
    if is_not_action {
        let compiled: Vec<CompiledActionPattern> = actions
            .iter()
            .map(|a| CompiledActionPattern::compile(normalize_action_service(a).as_ref()))
            .collect();
        let any_unexcluded = ACTION_CATALOG.iter().any(|spec| {
            catalog_action_reach(spec).reaches(kind)
                && !compiled
                    .iter()
                    .any(|pat| pat.matches(&spec.name.to_ascii_lowercase()))
        });
        any_unexcluded.then(|| format_action_summary(true, actions))
    } else {
        actions
            .iter()
            .find(|a| action_pattern_reaches_kind(a, kind))
            .cloned()
    }
}

fn first_action_reaching_kind_via_service_arn(
    is_not_action: bool,
    actions: &[String],
    res: &str,
    kind: K,
) -> Option<String> {
    if DataKindMask::of(kind).is_empty() {
        return None;
    }
    if is_not_action {
        let compiled: Vec<CompiledActionPattern> = actions
            .iter()
            .map(|a| CompiledActionPattern::compile(normalize_action_service(a).as_ref()))
            .collect();
        let any_unexcluded = ACTION_CATALOG.iter().any(|spec| {
            catalog_action_reach(spec).reaches_via_service_arn(res, kind)
                && !compiled
                    .iter()
                    .any(|pat| pat.matches(&spec.name.to_ascii_lowercase()))
        });
        any_unexcluded.then(|| format_action_summary(true, actions))
    } else {
        actions
            .iter()
            .find(|a| action_pattern_reaches_kind_via_service_arn(a, res, kind))
            .cloned()
    }
}

fn partition_may_match(pat: &str) -> bool {
    pat.contains("${")
        || pat == "*"
        || pat == "gamja"
        || pat == "aws"
        || glob_match(pat, "gamja")
        || glob_match(pat, "aws")
}

fn service_may_match(pat: &str, canonical_target: &str) -> bool {
    if pat.contains("${") {
        return true;
    }
    let lower = pat.to_ascii_lowercase();
    let canon = canonical_service(&lower);
    if glob_match(canon, canonical_target) {
        return true;
    }
    let wire = aws_wire_service(canonical_target);
    wire != canonical_target && glob_match(canon, wire)
}

fn section_may_match(pat: &str, target: &str) -> bool {
    pat.contains("${") || glob_match(pat, target)
}

fn account_may_match(pat: &str, target_account: &str) -> bool {
    if pat.contains("${") || pat == "*" {
        return true;
    }
    let p_norm = normalize_account_to_namespace(pat);
    let t_norm = normalize_account_to_namespace(target_account);
    glob_match(p_norm, t_norm)
}

/// Returns `true` if glob `pattern` (containing `*` and/or `?`, no `${`) can match ANY string
/// that begins with `prefix`.
fn glob_can_match_prefix(pattern: &str, prefix: &str) -> bool {
    let p = pattern.as_bytes();
    let t = prefix.as_bytes();
    if let Some(star) = p.iter().position(|&b| b == b'*') {
        let len = star.min(t.len());
        (0..len).all(|i| p[i] == b'?' || p[i] == t[i])
    } else {
        p.len() >= t.len() && (0..t.len()).all(|i| p[i] == b'?' || p[i] == t[i])
    }
}

fn var_pattern_can_match_prefix(pattern: &str, target: &str) -> bool {
    let cut = pattern
        .find("${")
        .into_iter()
        .chain(pattern.find(['*', '?']))
        .min()
        .unwrap_or(pattern.len());
    let lit = &pattern[..cut];
    target.starts_with(lit) || lit.starts_with(target)
}

fn classify_s3_resource(res: &str, bucket: &str) -> MemberMatch {
    if res == "*" {
        return MemberMatch::Ambiguous;
    }
    let Some([_, p1, p2, p3, p4, p5]) = split_arn_parts(res) else {
        return MemberMatch::Ambiguous;
    };
    if !partition_may_match(p1)
        || !service_may_match(p2, "s3")
        || !section_may_match(p3, "")
        || !account_may_match(p4, "")
    {
        return MemberMatch::Disjoint;
    }

    let (pat_bucket, opt_key) = match p5.split_once('/') {
        Some((b, k)) => (b, Some(k)),
        None => (p5, None),
    };
    if !pat_bucket.contains(['*', '?']) && !pat_bucket.contains("${") {
        if pat_bucket != bucket {
            return MemberMatch::Disjoint;
        }
        let exact_header = (p1 == "gamja" || p1 == "aws")
            && p2.eq_ignore_ascii_case("s3")
            && p3.is_empty()
            && p4.is_empty();
        if exact_header {
            let arn = match opt_key {
                Some(key) => Arn::s3_object(bucket, key).to_gamja_arn(),
                None => Arn::s3_bucket(bucket).to_gamja_arn(),
            };
            MemberMatch::Exact(arn)
        } else {
            MemberMatch::Ambiguous
        }
    } else if pat_bucket.contains("${") {
        if var_pattern_can_match_prefix(pat_bucket, bucket) {
            MemberMatch::Ambiguous
        } else {
            MemberMatch::Disjoint
        }
    } else {
        let bucket_prefix = format!("{bucket}/");
        if glob_match(p5, bucket)
            || glob_match(pat_bucket, bucket)
            || glob_can_match_prefix(p5, &bucket_prefix)
        {
            MemberMatch::Ambiguous
        } else {
            MemberMatch::Disjoint
        }
    }
}

fn classify_table_resource(
    res: &str,
    table: &str,
    target_region: &str,
    target_account: &str,
) -> MemberMatch {
    if res == "*" {
        return MemberMatch::Ambiguous;
    }
    let Some([_, p1, p2, p3, p4, p5]) = split_arn_parts(res) else {
        return MemberMatch::Ambiguous;
    };
    if !partition_may_match(p1) {
        return MemberMatch::Disjoint;
    }
    let norm_acct = normalize_account_to_namespace(target_account);
    // 1. Stack target scope (`table`/`dynamodb`/`vector`/`gamjavector` in `target_region`,
    //    `target_account` or `root`).
    let matches_stack_scope = (service_may_match(p2, "table") || service_may_match(p2, "vector"))
        && section_may_match(p3, target_region)
        && (account_may_match(p4, norm_acct)
            || (norm_acct != "root" && account_may_match(p4, "root")));
    // 2. Console User API fixed scope (`user_tables_ops::table_arn` / `TablePathSegment`:
    //    fixed region `us-east-1`, account `root`), covering `table`/`dynamodb`/`vector`/
    //    `gamjavector` and `tables-console` regardless of the stack's own region or account.
    let matches_console_user_scope = (service_may_match(p2, "table")
        || service_may_match(p2, "vector")
        || service_may_match(p2, "tables-console"))
        && section_may_match(p3, "us-east-1")
        && account_may_match(p4, "root");
    // 3. Console Admin Op scope (`ConsoleAdminOp::TableSplitPartition`/`TableCompactVectors`:
    //    `arn:gamja:tables-console:::table/<table>`).
    let matches_console_admin_scope = service_may_match(p2, "tables-console")
        && section_may_match(p3, "")
        && account_may_match(p4, "");
    if !matches_stack_scope && !matches_console_user_scope && !matches_console_admin_scope {
        return MemberMatch::Disjoint;
    }

    if let Some(after_table) = p5.strip_prefix("table/") {
        let (pat_table, opt_sub) = match after_table.split_once('/') {
            Some((t, s)) => (t, Some(s)),
            None => (after_table, None),
        };
        if !pat_table.contains(['*', '?']) && !pat_table.contains("${") {
            if pat_table != table {
                return MemberMatch::Disjoint;
            }
            let exact_header = (p1 == "gamja" || p1 == "aws")
                && !p2.contains(['*', '?'])
                && !p2.contains("${")
                && canonical_service(&p2.to_ascii_lowercase()) == "table"
                && p3 == target_region
                && !p4.contains(['*', '?'])
                && !p4.contains("${")
                && normalize_account_to_namespace(p4) == norm_acct;
            if exact_header {
                let base = Arn::table(target_region, target_account, table).to_gamja_arn();
                let arn = match opt_sub {
                    Some(sub) => format!("{base}/{sub}"),
                    None => base,
                };
                MemberMatch::Exact(arn)
            } else {
                MemberMatch::Ambiguous
            }
        } else if pat_table.contains("${") {
            if var_pattern_can_match_prefix(pat_table, table) {
                MemberMatch::Ambiguous
            } else {
                MemberMatch::Disjoint
            }
        } else {
            let table_prefix = format!("{table}/");
            if glob_match(after_table, table)
                || glob_match(pat_table, table)
                || glob_can_match_prefix(after_table, &table_prefix)
            {
                MemberMatch::Ambiguous
            } else {
                MemberMatch::Disjoint
            }
        }
    } else {
        let exact_res = format!("table/{table}");
        let res_prefix = format!("table/{table}/");
        if p5.contains("${") {
            if var_pattern_can_match_prefix(p5, &exact_res) {
                MemberMatch::Ambiguous
            } else {
                MemberMatch::Disjoint
            }
        } else if p5.contains(['*', '?']) {
            if glob_match(p5, &exact_res) || glob_can_match_prefix(p5, &res_prefix) {
                MemberMatch::Ambiguous
            } else {
                MemberMatch::Disjoint
            }
        } else {
            MemberMatch::Disjoint
        }
    }
}

fn classify_rdb_or_kv_resource(
    res: &str,
    canonical_svc: &str,
    alt_svc: Option<&str>,
    physical: &str,
    target_region: &str,
    target_account: &str,
) -> MemberMatch {
    if res == "*" {
        return MemberMatch::Ambiguous;
    }
    let Some([_, p1, p2, p3, p4, p5]) = split_arn_parts(res) else {
        return MemberMatch::Ambiguous;
    };
    let svc_hit = service_may_match(p2, canonical_svc)
        || alt_svc.is_some_and(|alt| service_may_match(p2, alt));
    if !partition_may_match(p1)
        || !svc_hit
        || !section_may_match(p3, target_region)
        || !account_may_match(p4, target_account)
    {
        return MemberMatch::Disjoint;
    }
    let cluster_res = format!("cluster:{physical}");
    let dbuser_prefix = format!("dbuser:{physical}/");
    if p5.contains("${") {
        if var_pattern_can_match_prefix(p5, &cluster_res)
            || (alt_svc.is_some() && var_pattern_can_match_prefix(p5, &dbuser_prefix))
        {
            MemberMatch::Ambiguous
        } else {
            MemberMatch::Disjoint
        }
    } else if glob_match(p5, &cluster_res)
        || glob_can_match_prefix(p5, &format!("{cluster_res}/"))
        || (alt_svc.is_some() && glob_can_match_prefix(p5, &dbuser_prefix))
    {
        MemberMatch::Ambiguous
    } else {
        MemberMatch::Disjoint
    }
}

fn classify_resource_for_member(
    res: &str,
    member: &BranchMemberEntry,
    region: &str,
    account: &str,
) -> MemberMatch {
    match member.service {
        MemberService::S3 => classify_s3_resource(res, &member.physical),
        MemberService::Table | MemberService::Vector => {
            classify_table_resource(res, &member.physical, region, account)
        }
        MemberService::Rdb => classify_rdb_or_kv_resource(
            res,
            "rdb",
            Some("rds-db"),
            &member.physical,
            region,
            account,
        ),
        MemberService::Kv => {
            classify_rdb_or_kv_resource(res, "kvstore", None, &member.physical, region, account)
        }
    }
}

fn classify_resource_for_main_data(
    res: &str,
    item: &MainDataResource,
    region: &str,
    account: &str,
) -> MemberMatch {
    match item.addr.kind {
        K::Bucket => classify_s3_resource(res, &item.physical),
        K::Table => classify_table_resource(res, &item.physical, region, account),
        K::RdbDatabase => {
            classify_rdb_or_kv_resource(res, "rdb", Some("rds-db"), &item.physical, region, account)
        }
        K::KvCluster => {
            classify_rdb_or_kv_resource(res, "kvstore", None, &item.physical, region, account)
        }
        _ => MemberMatch::Disjoint,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Guard test: every action in `ACTION_CATALOG` must have an explicit, audited branch-isolation
    /// decision. Adding a new catalog action (even under an existing `resource_type`) or changing
    /// an action's `resource_type` so its classification drifts fails this test until audited.
    #[test]
    fn every_catalog_action_has_explicit_branch_isolation_decision() {
        const MEMBER_BUCKET: ActionDataReach = ActionDataReach::MemberArn(DataKindMask::BUCKET);
        const MEMBER_TABLE: ActionDataReach = ActionDataReach::MemberArn(DataKindMask::TABLE);
        const MEMBER_RDB: ActionDataReach = ActionDataReach::MemberArn(DataKindMask::RDB);
        const MEMBER_KV: ActionDataReach = ActionDataReach::MemberArn(DataKindMask::KV);
        const STORAGE_BUCKET_TABLE: ActionDataReach = ActionDataReach::ServiceArn {
            kinds: DataKindMask::BUCKET.union(DataKindMask::TABLE),
            arn_service: Some("storage"),
        };
        const STORAGE_BUCKET: ActionDataReach = ActionDataReach::ServiceArn {
            kinds: DataKindMask::BUCKET,
            arn_service: Some("storage"),
        };
        const SHIELD_BUCKET: ActionDataReach = ActionDataReach::ServiceArn {
            kinds: DataKindMask::BUCKET,
            arn_service: Some("shield"),
        };

        let audited_groups: &[(ActionDataReach, &[&str])] = &[
            (
                MEMBER_BUCKET,
                &[
                    "s3:GetObject",
                    "s3:GetObjectVersion",
                    "s3:GetObjectAttributes",
                    "s3:GetObjectTagging",
                    "s3:HeadObject",
                    "s3:PutObject",
                    "s3:PutObjectTagging",
                    "s3:DeleteObject",
                    "s3:DeleteObjects",
                    "s3:DeleteObjectTagging",
                    "s3:AbortMultipartUpload",
                    "s3:ListAllMyBuckets",
                    "s3:ListBucket",
                    "s3:ListBucketVersions",
                    "s3:ListBucketMultipartUploads",
                    "s3:ListMultipartUploadParts",
                    "s3:GetBucketLocation",
                    "s3:HeadBucket",
                    "s3:CreateBucket",
                    "s3:DeleteBucket",
                    "s3:GetBucketPolicy",
                    "s3:PutBucketPolicy",
                    "s3:DeleteBucketPolicy",
                    "s3:GetBucketNotification",
                    "s3:PutBucketNotification",
                    "s3:GetBucketAutoIndex",
                    "s3:PutBucketAutoIndex",
                ],
            ),
            (
                MEMBER_TABLE,
                &[
                    "dynamodb:CreateTable",
                    "dynamodb:DescribeTable",
                    "dynamodb:ListTables",
                    "dynamodb:UpdateTable",
                    "dynamodb:DeleteTable",
                    "dynamodb:GetItem",
                    "dynamodb:PutItem",
                    "dynamodb:UpdateItem",
                    "dynamodb:DeleteItem",
                    "dynamodb:Query",
                    "dynamodb:Scan",
                    "dynamodb:BatchGetItem",
                    "dynamodb:BatchWriteItem",
                    "dynamodb:TransactGetItems",
                    "dynamodb:TransactWriteItems",
                    "dynamodb:ListStreams",
                    "dynamodb:DescribeStream",
                    "dynamodb:GetShardIterator",
                    "dynamodb:GetRecords",
                    "vector:Query",
                    "vector:QueryVectors",
                    "vector:HybridSearch",
                    "vector:MultiVectorSearch",
                    "vector:Search",
                    "vector:GetVectors",
                    "vector:DescribeIndex",
                    "vector:ListIndexes",
                    "vector:CompactVectors",
                    "vector:UpsertVectors",
                    "vector:PutVectors",
                    "vector:UpdateVectors",
                    "vector:CreateIndex",
                    "vector:DeleteVectors",
                    "vector:DeleteIndex",
                    "gamjavector:Query",
                    "gamjavector:QueryVectors",
                    "gamjavector:HybridSearch",
                    "gamjavector:MultiVectorSearch",
                    "gamjavector:Search",
                    "gamjavector:GetVectors",
                    "gamjavector:DescribeIndex",
                    "gamjavector:ListIndexes",
                    "gamjavector:CompactVectors",
                    "gamjavector:UpsertVectors",
                    "gamjavector:PutVectors",
                    "gamjavector:UpdateVectors",
                    "gamjavector:CreateIndex",
                    "gamjavector:DeleteVectors",
                    "gamjavector:DeleteIndex",
                    "tables-console:List",
                    "tables-console:Describe",
                    "tables-console:Create",
                    "tables-console:Delete",
                    "tables-console:Query",
                    "tables-console:Write",
                    "tables-console:Branch",
                    "tables-console:Split",
                    "tables-console:Compact",
                    "peer:CompactVectors",
                ],
            ),
            (
                MEMBER_RDB,
                &[
                    "rds-db:connect",
                    "rds-data:ExecuteStatement",
                    "rds-data:BatchExecuteStatement",
                    "rds-data:BeginTransaction",
                    "rds-data:CommitTransaction",
                    "rds-data:RollbackTransaction",
                ],
            ),
            (
                MEMBER_KV,
                &[
                    "kvstore:Connect",
                    "kvstore:CreateCluster",
                    "kvstore:DescribeClusters",
                    "kvstore:DeleteCluster",
                    "kvstore:ModifyCluster",
                    "kvstore:ListClusters",
                    "kvstore:TagResource",
                    "kvstore:UntagResource",
                    "kvstore:ListTags",
                ],
            ),
            (
                STORAGE_BUCKET_TABLE,
                &["storage:AutoRagList", "storage:AutoRagManage"],
            ),
            (
                STORAGE_BUCKET,
                &[
                    "storage:Status",
                    "storage:ListBuckets",
                    "storage:ListShares",
                    "storage:TriggerGc",
                    "storage:Scrub",
                    "storage:IlmGet",
                    "storage:IlmPut",
                    "storage:QuotaGet",
                    "storage:QuotaPut",
                    "storage:ProjectionList",
                    "storage:ProjectionManage",
                ],
            ),
            (
                SHIELD_BUCKET,
                &[
                    "shield:Status",
                    "shield:PolicyGet",
                    "shield:PolicyPut",
                    "shield:QuarantineList",
                    "shield:Quarantine",
                    "shield:Unquarantine",
                    "shield:WormSeal",
                    "shield:WormRestore",
                    "shield:WormDelete",
                ],
            ),
            (
                ActionDataReach::None,
                &[
                    // rag (embedding provider config only)
                    "rag:CreateEmbeddingProvider",
                    "rag:GetEmbeddingProvider",
                    "rag:ListEmbeddingProviders",
                    "rag:DeleteEmbeddingProvider",
                    // sqs
                    "sqs:CreateQueue",
                    "sqs:DeleteQueue",
                    "sqs:GetQueueUrl",
                    "sqs:GetQueueAttributes",
                    "sqs:SetQueueAttributes",
                    "sqs:ListQueues",
                    "sqs:PurgeQueue",
                    "sqs:SendMessage",
                    "sqs:SendMessageBatch",
                    "sqs:ReceiveMessage",
                    "sqs:DeleteMessage",
                    "sqs:DeleteMessageBatch",
                    "sqs:ChangeMessageVisibility",
                    "sqs:ChangeMessageVisibilityBatch",
                    "sqs:AddPermission",
                    "sqs:RemovePermission",
                    "sqs:TagQueue",
                    "sqs:UntagQueue",
                    "sqs:ListQueueTags",
                    "sqs:ListDeadLetterSourceQueues",
                    "sqs:StartMessageMoveTask",
                    "sqs:CancelMessageMoveTask",
                    "sqs:ListMessageMoveTasks",
                    // lambda
                    "lambda:CreateFunction",
                    "lambda:GetFunction",
                    "lambda:GetFunctionConfiguration",
                    "lambda:ListFunctions",
                    "lambda:UpdateFunctionCode",
                    "lambda:UpdateFunctionConfiguration",
                    "lambda:DeleteFunction",
                    "lambda:InvokeFunction",
                    "lambda:PublishVersion",
                    "lambda:ListVersionsByFunction",
                    "lambda:CreateAlias",
                    "lambda:GetAlias",
                    "lambda:ListAliases",
                    "lambda:UpdateAlias",
                    "lambda:DeleteAlias",
                    "lambda:TagResource",
                    "lambda:UntagResource",
                    "lambda:ListTags",
                    "lambda:PutFunctionEventInvokeConfig",
                    "lambda:GetFunctionEventInvokeConfig",
                    "lambda:UpdateFunctionEventInvokeConfig",
                    "lambda:DeleteFunctionEventInvokeConfig",
                    "lambda:ListFunctionEventInvokeConfigs",
                    "lambda:CreateEventSourceMapping",
                    "lambda:GetEventSourceMapping",
                    "lambda:UpdateEventSourceMapping",
                    "lambda:DeleteEventSourceMapping",
                    "lambda:ListEventSourceMappings",
                    "lambda:AddPermission",
                    "lambda:RemovePermission",
                    "lambda:GetPolicy",
                    "lambda:ListInvocations",
                    "lambda:GetInvocation",
                    "lambda:ListDeadLetters",
                    "lambda:RedriveDeadLetters",
                    // sts
                    "sts:AssumeRole",
                    "sts:AssumeRoleWithWebIdentity",
                    "sts:TagSession",
                    "sts:SetSourceIdentity",
                    "sts:GetCallerIdentity",
                    // iam
                    "iam:CreateNamespace",
                    "iam:GetNamespace",
                    "iam:ListNamespaces",
                    "iam:UpdateNamespace",
                    "iam:DeleteNamespace",
                    "iam:PutNamespaceBoundary",
                    "iam:DeleteNamespaceBoundary",
                    "iam:CreatePolicy",
                    "iam:GetPolicy",
                    "iam:ListPolicies",
                    "iam:UpdatePolicy",
                    "iam:DeletePolicy",
                    "iam:CreateRole",
                    "iam:GetRole",
                    "iam:ListRoles",
                    "iam:UpdateRole",
                    "iam:DeleteRole",
                    "iam:AttachRolePolicy",
                    "iam:DetachRolePolicy",
                    "iam:GetRolePolicy",
                    "iam:PutRolePolicy",
                    "iam:DeleteRolePolicy",
                    "iam:PassRole",
                    "iam:CreateServiceAccount",
                    "iam:GetServiceAccount",
                    "iam:ListServiceAccounts",
                    "iam:DeleteServiceAccount",
                    "iam:RotateServiceAccount",
                    "iam:CreateAccessKey",
                    "iam:ListAccessKeys",
                    "iam:DeleteAccessKey",
                    "iam:CreateUser",
                    "iam:CreateGroup",
                    "iam:AddUserToGroup",
                    "iam:CreateOAuthClient",
                    "iam:ManageEmailSettings",
                    "iam:SimulatePrincipalPolicy",
                    "iam:GetAccountSummary",
                    "iam:ListAccessDenials",
                    "iam:GetAccessDenial",
                    // registry + ecr
                    "registry:Discover",
                    "registry:Catalog",
                    "registry:Pull",
                    "registry:Push",
                    "registry:Delete",
                    "ecr:GetAuthorizationToken",
                    "ecr:CreateRepository",
                    "ecr:DescribeRepositories",
                    "ecr:DeleteRepository",
                    "ecr:ListImages",
                    "ecr:DescribeImages",
                    "ecr:BatchGetImage",
                    "ecr:BatchDeleteImage",
                    "ecr:BatchCheckLayerAvailability",
                    "ecr:PutImage",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:InitiateLayerUpload",
                    "ecr:UploadLayerPart",
                    "ecr:CompleteLayerUpload",
                    // webdav + share lifecycle (ContainerKind::Share, disjoint from S3/Table/RDB/KV)
                    "webdav:Read",
                    "webdav:List",
                    "webdav:Write",
                    "webdav:Delete",
                    "webdav:Lock",
                    "storage:CreateShare",
                    "storage:DeleteShare",
                    // volumes (block CSI subsystem, disjoint from S3/Table/RDB/KV)
                    "volumes:List",
                    "volumes:Get",
                    "volumes:Create",
                    "volumes:Delete",
                    "volumes:Attach",
                    "volumes:Detach",
                    "volumes:Snapshot",
                    "volumes:Branch",
                    "volumes:Merge",
                    "volumes:Promote",
                    // devices, nodes, replication, system, cluster, audit, autopilot
                    "devices:List",
                    "devices:Get",
                    "devices:Add",
                    "devices:Remove",
                    "devices:Replace",
                    "devices:Drain",
                    "devices:Format",
                    "devices:Operate",
                    "nodes:List",
                    "nodes:Get",
                    "nodes:Cordon",
                    "nodes:Uncordon",
                    "nodes:Drain",
                    "nodes:Maintenance",
                    "nodes:Decommission",
                    "nodes:Enroll",
                    "nodes:Revoke",
                    "replication:Status",
                    "replication:ListGroups",
                    "replication:StepDown",
                    "replication:Promote",
                    "replication:Reconcile",
                    "replication:ForceRecover",
                    "replication:RebalanceThrottle",
                    "replication:ScrubIops",
                    "replication:SealSegment",
                    "replication:ChangeErasurePolicy",
                    "system:Status",
                    "system:Health",
                    "system:Metrics",
                    "system:Doctor",
                    "system:ConfigGet",
                    "system:ConfigPut",
                    "system:Upgrade",
                    "cluster:Snapshot",
                    "cluster:Topology",
                    "cluster:JoinTokenIssue",
                    "cluster:JoinTokenList",
                    "cluster:JoinTokenRevoke",
                    "cluster:RackDrain",
                    "cluster:EventsRead",
                    "cluster:HooksManage",
                    "cluster:ExternalAuthGet",
                    "cluster:ExternalAuthPut",
                    "audit:List",
                    "audit:Export",
                    "audit:Verify",
                    "autopilot:Status",
                    "autopilot:ListActions",
                    "autopilot:Approve",
                    "autopilot:Reject",
                    "autopilot:Configure",
                    "autopilot:Ingest",
                    // stack & branch (branch merge/rollback require member write permission carrying gamja:BranchId)
                    "stack:GetStack",
                    "stack:ListStacks",
                    "stack:PlanStack",
                    "stack:ApplyStack",
                    "stack:DestroyStack",
                    "branch:CreateBranch",
                    "branch:GetBranch",
                    "branch:ListRestorePoints",
                    "branch:DeleteRestorePoint",
                    "branch:ListBranches",
                    "branch:DeleteBranch",
                    "branch:DiffBranch",
                    "branch:MergeBranch",
                    "branch:RollbackBranch",
                    // peer (SPIFFE mTLS PEER_POLICIES only, never evaluated for STS RoleSession)
                    "peer:RpcInvoke",
                    "peer:AgentAdmin",
                    "peer:BlockAdmin",
                    "peer:ObjectScope",
                    "peer:CatalogCreate",
                    "peer:CatalogDelete",
                    "peer:Consensus",
                    "peer:PlatformTableRead",
                    "peer:PlatformTableWrite",
                    // gamja:InspectPlatformTable (platform `_gamja.*` schema/metrics only, rejects user tables)
                    "gamja:InspectPlatformTable",
                    // secretsmanager, kms, pki, ssh
                    "secretsmanager:CreateSecret",
                    "secretsmanager:PutSecretValue",
                    "secretsmanager:GetSecretValue",
                    "secretsmanager:UpdateSecret",
                    "secretsmanager:DeleteSecret",
                    "secretsmanager:RestoreSecret",
                    "secretsmanager:DescribeSecret",
                    "secretsmanager:ListSecrets",
                    "secretsmanager:ListSecretVersionIds",
                    "secretsmanager:UpdateSecretVersionStage",
                    "secretsmanager:TagResource",
                    "secretsmanager:UntagResource",
                    "secretsmanager:GetRandomPassword",
                    "kms:CreateKey",
                    "kms:CreateAlias",
                    "kms:UpdateAlias",
                    "kms:DeleteAlias",
                    "kms:ListAliases",
                    "kms:DescribeKey",
                    "kms:ListKeys",
                    "kms:Encrypt",
                    "kms:Decrypt",
                    "kms:GenerateDataKey",
                    "kms:GenerateDataKeyWithoutPlaintext",
                    "kms:ReEncryptFrom",
                    "kms:ReEncryptTo",
                    "kms:Sign",
                    "kms:Verify",
                    "kms:GetPublicKey",
                    "kms:EnableKeyRotation",
                    "kms:GetKeyRotationStatus",
                    "kms:TagResource",
                    "kms:UntagResource",
                    "pki:IssueCertificate",
                    "ssh:SignKey",
                ],
            ),
        ];

        let mut expected: BTreeMap<&str, ActionDataReach> = BTreeMap::new();
        for &(reach, actions) in audited_groups {
            for &name in actions {
                assert!(
                    expected.insert(name, reach).is_none(),
                    "duplicate audited decision for catalog action `{name}`"
                );
            }
        }

        let mut missing = Vec::new();
        let mut unclassified = Vec::new();
        let mut drifted = Vec::new();
        for spec in ACTION_CATALOG {
            let actual = classify_catalog_action(spec);
            let Some(actual) = actual else {
                unclassified.push(format!(
                    "{} (resource_type={})",
                    spec.name, spec.resource_type
                ));
                continue;
            };
            match expected.remove(spec.name) {
                Some(exp) if exp == actual => {}
                Some(exp) => drifted.push(format!(
                    "{} (resource_type={}): expected {exp:?}, got {actual:?}",
                    spec.name, spec.resource_type
                )),
                None => missing.push(format!(
                    "{} (resource_type={}) => {actual:?}",
                    spec.name, spec.resource_type
                )),
            }
        }

        assert!(
            unclassified.is_empty(),
            "ACTION_CATALOG entries have no resource_type classification in branch_policy.rs: {unclassified:?}"
        );
        assert!(
            missing.is_empty(),
            "new ACTION_CATALOG entries have no audited branch-isolation decision (audit handler and update branch_policy.rs): {missing:?}"
        );
        assert!(
            drifted.is_empty(),
            "ACTION_CATALOG entries drifted from audited branch-isolation decision: {drifted:?}"
        );
        assert!(
            expected.is_empty(),
            "stale audited entries no longer present in ACTION_CATALOG: {:?}",
            expected.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn unknown_catalog_resource_type_and_unknown_action_fail_closed() {
        let unknown_rt = ActionSpec {
            name: "future-svc:ReadData",
            resource_type: "future-data",
            read_only: true,
            context_keys: &[],
        };
        assert_eq!(classify_catalog_action(&unknown_rt), None);
        let reach = catalog_action_reach(&unknown_rt);
        for kind in [K::Bucket, K::Table, K::RdbDatabase, K::KvCluster] {
            assert!(
                reach.reaches(kind),
                "unknown resource_type must reach {kind}"
            );
            assert!(
                reach.reaches_via_service_arn("arn:gamja:future-svc:::item/1", kind),
                "unknown resource_type must fail closed on arbitrary ARN for {kind}"
            );
            assert!(
                action_pattern_reaches_kind("future-svc:UnknownAction", kind),
                "unknown exact action must fail closed for {kind}"
            );
            assert!(
                action_pattern_reaches_kind("future-svc:*", kind),
                "unknown wildcard action must fail closed for {kind}"
            );
            assert!(
                action_pattern_reaches_kind_via_service_arn(
                    "future-svc:UnknownAction",
                    "arn:gamja:future-svc:::item/1",
                    kind,
                ),
                "unknown exact action must fail closed via service ARN for {kind}"
            );
        }

        // Unrecognized service using shared `cluster` or `account` resource_type also fails closed.
        let unknown_cluster = ActionSpec {
            name: "newdb:Query",
            resource_type: "cluster",
            read_only: true,
            context_keys: &[],
        };
        assert_eq!(classify_catalog_action(&unknown_cluster), None);
        assert!(catalog_action_reach(&unknown_cluster).reaches(K::Table));

        let unknown_account = ActionSpec {
            name: "newstore:ListAll",
            resource_type: "account",
            read_only: true,
            context_keys: &[],
        };
        assert_eq!(classify_catalog_action(&unknown_account), None);
        assert!(catalog_action_reach(&unknown_account).reaches(K::Bucket));
    }
}
