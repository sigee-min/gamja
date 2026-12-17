//! Deployment targets (`main` and `branch/<name>`) and branch target resolution.
//!
//! Supported copy-on-write stack-branch member kinds are declared as pure data in
//! [`SUPPORTED_BRANCH_MEMBER_KINDS`] so future services (#1483 RDB, #1486 KV) add a
//! kind in one place.

use crate::{
    branch_policy::{MainDataResource, bind_branch_iam_policy},
    engine::{DeploymentRecord, PlanError, ResourceAddr, ResourceKind, ResourceKind as K},
    lower::TargetResolver,
    spec::{OnBranch, StackSpec, Trust, ValidatedStack},
};
use contracts::branch_stack::{MemberService, MemberSpec, StackRef};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};

/// Maximum length of a branch target name (`[a-z0-9-]{1,20}`, no leading/trailing `-`, no `--`).
pub const MAX_BRANCH_NAME_LEN: usize = 20;

/// Error returned when parsing a [`BranchName`] or [`Target`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetError(pub String);

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TargetError {}

/// Validated branch target name matching `[a-z0-9-]{1,20}` with no leading/trailing `-`,
/// no `--`, and excluding `"main"`.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct BranchName(String);

impl BranchName {
    pub fn parse(raw: &str) -> Result<Self, TargetError> {
        if raw.is_empty() || raw.len() > MAX_BRANCH_NAME_LEN {
            return Err(TargetError(format!(
                "branch name must be 1..={MAX_BRANCH_NAME_LEN} characters matching [a-z0-9-] with no leading/trailing '-' or '--'"
            )));
        }
        if raw == "main" {
            return Err(TargetError("branch name cannot be 'main'".into()));
        }
        if raw.starts_with('-') || raw.ends_with('-') {
            return Err(TargetError(
                "branch name cannot start or end with '-'".into(),
            ));
        }
        if raw.contains("--") {
            return Err(TargetError("branch name cannot contain '--'".into()));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(TargetError("branch name must match [a-z0-9-]{1,20}".into()));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Registry target coordinate (`"branch/<name>"`).
    pub fn registry_target(&self) -> String {
        format!("branch/{}", self.0)
    }
}

impl AsRef<str> for BranchName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BranchName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Deployment target: either `main` or `branch/<name>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    Main,
    Branch(BranchName),
}

impl Target {
    pub fn parse(raw: &str) -> Result<Self, TargetError> {
        if raw == "main" {
            return Ok(Self::Main);
        }
        if let Some(name) = raw.strip_prefix("branch/") {
            return Ok(Self::Branch(BranchName::parse(name)?));
        }
        Err(TargetError(format!(
            "unsupported target '{raw}': expected 'main' or 'branch/<name>'"
        )))
    }

    pub fn as_registry_target(&self) -> String {
        match self {
            Self::Main => "main".to_owned(),
            Self::Branch(branch) => branch.registry_target(),
        }
    }

    pub fn branch(&self) -> Option<&BranchName> {
        match self {
            Self::Main => None,
            Self::Branch(branch) => Some(branch),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Main => f.write_str("main"),
            Self::Branch(branch) => write!(f, "branch/{branch}"),
        }
    }
}

/// Canonical stack-branch name stored in `StackBranchPort` for a `(stack, branch)` pair.
pub fn stack_branch_name(stack: &str, branch: &BranchName) -> String {
    format!("{stack}--{branch}")
}

/// Parses a canonical stack-branch name (`{stack}--{branch}`) back into `(stack, branch)`.
///
/// Because [`BranchName`] rejects `--` and leading/trailing `-`, splitting on the final `--`
/// has a single unambiguous answer even when `stack` itself contains `-` or `--`.
pub fn parse_stack_branch_name(raw: &str) -> Result<(&str, BranchName), TargetError> {
    let Some((stack, raw_branch)) = raw.rsplit_once("--") else {
        return Err(TargetError(format!(
            "invalid stack branch name '{raw}': expected '<stack>--<branch>'"
        )));
    };
    if contracts::validation::validate_segment_id(stack).is_err() {
        return Err(TargetError(format!(
            "invalid stack name '{stack}' in stack branch name '{raw}'"
        )));
    }
    let branch = BranchName::parse(raw_branch)?;
    Ok((stack, branch))
}

/// Canonical branch-local physical name for a resource not backed by a CoW stack-branch member.
///
/// FIFO SQS queues must retain their `.fifo` suffix, so `--{branch}` is inserted before `.fifo`.
pub fn branch_physical_name(
    kind: ResourceKind,
    base: &str,
    branch: &BranchName,
    fifo: bool,
) -> String {
    if kind == K::Queue
        && fifo
        && let Some(stem) = base.strip_suffix(".fifo")
    {
        return format!("{stem}--{branch}.fifo");
    }
    format!("{base}--{branch}")
}

/// Single-source descriptor for a data resource kind supported as a CoW stack-branch member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchMemberKind {
    pub kind: ResourceKind,
    pub service: MemberService,
    pub selector_hint: &'static str,
}

/// Supported CoW stack-branch member kinds.
///
/// RDB (#1483) and KV (#1486) add their kinds here in one place.
pub const SUPPORTED_BRANCH_MEMBER_KINDS: &[BranchMemberKind] = &[
    BranchMemberKind {
        kind: K::Bucket,
        service: MemberService::S3,
        selector_hint: "x-gamja-branch: ",
    },
    BranchMemberKind {
        kind: K::Table,
        service: MemberService::Table,
        selector_hint: "BranchName=",
    },
    BranchMemberKind {
        kind: K::Table,
        service: MemberService::Vector,
        selector_hint: "BranchName=",
    },
];

/// Returns `true` if `kind` is declared as a supported stack-branch member kind.
pub fn is_supported_branch_member_kind(kind: ResourceKind) -> bool {
    SUPPORTED_BRANCH_MEMBER_KINDS
        .iter()
        .any(|entry| entry.kind == kind)
}

/// Returns the data-plane branch selector prefix for `service` from [`SUPPORTED_BRANCH_MEMBER_KINDS`].
pub fn member_selector_hint(service: MemberService) -> &'static str {
    SUPPORTED_BRANCH_MEMBER_KINDS
        .iter()
        .find(|entry| entry.service == service)
        .map_or("", |entry| entry.selector_hint)
}

fn table_has_vector_indexes(spec: &StackSpec, logical: &str) -> bool {
    spec.tables.get(logical).is_some_and(|table| {
        !table.vector_indexes.is_empty()
            || !table.sparse_indexes.is_empty()
            || !table.multi_vector_indexes.is_empty()
    })
}

/// Resolves the [`MemberSpec`] for a data resource in `main`'s inventory using
/// [`SUPPORTED_BRANCH_MEMBER_KINDS`]. Returns `None` if the kind is not yet supported.
pub fn member_spec_for(
    spec: &StackSpec,
    addr: &ResourceAddr,
    physical: &str,
) -> Option<MemberSpec> {
    let entry = if addr.kind == K::Table && table_has_vector_indexes(spec, &addr.logical) {
        SUPPORTED_BRANCH_MEMBER_KINDS
            .iter()
            .find(|e| e.kind == K::Table && e.service == MemberService::Vector)
            .or_else(|| {
                SUPPORTED_BRANCH_MEMBER_KINDS
                    .iter()
                    .find(|e| e.kind == K::Table)
            })
    } else {
        SUPPORTED_BRANCH_MEMBER_KINDS
            .iter()
            .find(|e| e.kind == addr.kind)
    }?;
    Some(MemberSpec::new(entry.service, physical))
}

/// Returns `true` if `service` is one of the declared member services for `kind`.
fn kind_matches_service(kind: ResourceKind, service: MemberService) -> bool {
    SUPPORTED_BRANCH_MEMBER_KINDS
        .iter()
        .any(|e| e.kind == kind && e.service == service)
}

/// How a logical resource in a spec maps onto a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceDisposition {
    /// Deployed and reconciled in this target's [`crate::engine::ResourceGraph`].
    Deploy,
    /// Backed by a CoW stack-branch member from `main`; not reconciled in the branch graph.
    BranchMember,
    /// Omitted on this branch target (`onBranch = "skip"`).
    Skip,
}

/// Resolver options shared by `deploy_branch` and S13 preview.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolverOptions {
    /// Preview trust override (#1512): applied only to the branch copy of `outputs.appRole`.
    /// Defaults to `None`, preserving each role's trust policy from the spec.
    pub trust_override: Option<Trust>,
    /// Optional base stack name whose `main` deployment is the parent; defaults to `spec.name`.
    pub base_stack: Option<String>,
}

/// Metadata for one CoW stack-branch member resolved by [`BranchTarget`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchMemberEntry {
    pub addr: ResourceAddr,
    pub physical: String,
    pub service: MemberService,
    pub branch_id: Option<String>,
}

/// Returns the `onBranch` setting governing `addr` (nested sub-resources inherit their parent's).
pub(crate) fn resource_on_branch(spec: &StackSpec, addr: &ResourceAddr) -> OnBranch {
    match addr.kind {
        K::Bucket | K::BucketPolicy | K::AutoIndex => spec
            .buckets
            .get(&addr.logical)
            .map_or(OnBranch::Deploy, |b| b.on_branch),
        K::Table => spec
            .tables
            .get(&addr.logical)
            .map_or(OnBranch::Deploy, |t| t.on_branch),
        K::RdbDatabase => spec
            .rdb
            .get(&addr.logical)
            .map_or(OnBranch::Deploy, |db| db.on_branch),
        K::RdbRole => addr
            .logical
            .split_once(':')
            .and_then(|(db, _)| spec.rdb.get(db))
            .map_or(OnBranch::Deploy, |db| db.on_branch),
        K::KvCluster => spec
            .kv
            .get(&addr.logical)
            .map_or(OnBranch::Deploy, |kv| kv.on_branch),
        K::Queue => spec
            .queues
            .get(&addr.logical)
            .map_or(OnBranch::Deploy, |q| q.on_branch),
        K::Function => spec
            .functions
            .get(&addr.logical)
            .map_or(OnBranch::Deploy, |f| f.on_branch),
        K::Trigger => spec
            .triggers
            .get(&addr.logical)
            .map_or(OnBranch::Deploy, |t| t.on_branch),
        K::IamRole => spec
            .iam
            .roles
            .get(&addr.logical)
            .map_or(OnBranch::Deploy, |r| r.on_branch),
        K::IamPolicy => OnBranch::Deploy,
    }
}

/// Collects the canonical, sorted list of [`MemberSpec`]s to include in `StackBranchPort::create`
/// from the non-skipped data resources in `stack` that exist in `main`'s inventory.
pub fn collect_branch_members(
    stack: &ValidatedStack,
    main: &DeploymentRecord,
) -> Result<Vec<MemberSpec>, Vec<PlanError>> {
    let spec = stack.as_spec();
    let mut members = Vec::new();
    let mut errors = Vec::new();
    for path in stack.1.keys() {
        let Ok(addr) = crate::lower::address(path) else {
            continue;
        };
        if !addr.kind.is_data_kind() || resource_on_branch(spec, &addr) == OnBranch::Skip {
            continue;
        }
        let Some(main_item) = main.inventory().get(&addr) else {
            continue;
        };
        match member_spec_for(spec, &addr, main_item.physical.as_str()) {
            Some(member) => members.push(member),
            None => errors.push(PlanError::BranchMemberUnsupported {
                addr: addr.clone(),
                kind: addr.kind,
            }),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    members.sort();
    members.dedup();
    Ok(members)
}

/// Single [`TargetResolver`] implementation for branch targets (`target = "branch/<name>"`).
#[derive(Clone, Debug)]
pub struct BranchTarget {
    branch: BranchName,
    region: String,
    account: String,
    dispositions: BTreeMap<ResourceAddr, ResourceDisposition>,
    physicals: BTreeMap<ResourceAddr, String>,
    selectors: BTreeMap<ResourceAddr, String>,
    members: Vec<BranchMemberEntry>,
    unbranched_main_data: Vec<MainDataResource>,
    has_stack_ref: bool,
    errors: Vec<PlanError>,
    opts: ResolverOptions,
}

impl BranchTarget {
    /// Resolves a branch target against `main`'s inventory and a live [`StackRef`].
    pub fn resolve(
        stack: &ValidatedStack,
        main: &DeploymentRecord,
        branch: &StackRef,
    ) -> Result<Self, TargetError> {
        let (parsed_stack, branch_name) = parse_stack_branch_name(&branch.name)?;
        if parsed_stack != stack.as_spec().name {
            return Err(TargetError(format!(
                "stack branch '{}' belongs to stack '{}', expected '{}'",
                branch.name,
                parsed_stack,
                stack.as_spec().name
            )));
        }
        Ok(Self::resolve_with_options(
            stack,
            main,
            &branch_name,
            &branch.region,
            &branch.account,
            Some(branch),
            &ResolverOptions::default(),
        ))
    }

    /// Resolves a branch target with explicit coordinates, optional live [`StackRef`]
    /// (for read-only pre-create plans or compute-only stacks), and [`ResolverOptions`].
    pub fn resolve_with_options(
        stack: &ValidatedStack,
        main: &DeploymentRecord,
        branch_name: &BranchName,
        region: &str,
        account: &str,
        branch: Option<&StackRef>,
        opts: &ResolverOptions,
    ) -> Self {
        let spec = stack.as_spec();
        let mut dispositions = BTreeMap::new();
        let mut physicals = BTreeMap::new();
        let mut selectors = BTreeMap::new();
        let mut members = Vec::new();
        let mut errors = Vec::new();

        // First pass: resolve top-level data resources and non-nested resources.
        for path in stack.1.keys() {
            let Ok(addr) = crate::lower::address(path) else {
                continue;
            };
            if resource_on_branch(spec, &addr) == OnBranch::Skip {
                dispositions.insert(addr, ResourceDisposition::Skip);
                continue;
            }
            if matches!(addr.kind, K::BucketPolicy | K::AutoIndex | K::RdbRole) {
                continue;
            }
            let base = base_physical(spec, &addr);
            if addr.kind.is_data_kind() {
                if let Some(main_item) = main.inventory().get(&addr) {
                    let main_physical = main_item.physical.as_str();
                    if let Some(member_spec) = member_spec_for(spec, &addr, main_physical) {
                        let branch_id = branch.and_then(|s| {
                            s.members
                                .iter()
                                .find(|m| {
                                    m.resource == main_physical
                                        && kind_matches_service(addr.kind, m.service)
                                })
                                .map(|m| m.branch_id.as_str().to_owned())
                        });
                        if let Some(id) = &branch_id {
                            selectors.insert(addr.clone(), id.clone());
                        }
                        dispositions.insert(addr.clone(), ResourceDisposition::BranchMember);
                        physicals.insert(addr.clone(), main_physical.to_owned());
                        members.push(BranchMemberEntry {
                            addr,
                            physical: main_physical.to_owned(),
                            service: member_spec.service,
                            branch_id,
                        });
                    } else {
                        errors.push(PlanError::BranchMemberUnsupported {
                            addr: addr.clone(),
                            kind: addr.kind,
                        });
                        dispositions.insert(addr.clone(), ResourceDisposition::BranchMember);
                        physicals.insert(addr, main_physical.to_owned());
                    }
                } else {
                    let phys = branch_physical_name(addr.kind, &base, branch_name, false);
                    dispositions.insert(addr.clone(), ResourceDisposition::Deploy);
                    physicals.insert(addr, phys);
                }
            } else {
                let fifo =
                    addr.kind == K::Queue && spec.queues.get(&addr.logical).is_some_and(|q| q.fifo);
                let phys = branch_physical_name(addr.kind, &base, branch_name, fifo);
                dispositions.insert(addr.clone(), ResourceDisposition::Deploy);
                physicals.insert(addr, phys);
            }
        }

        // Second pass: nested sub-resources follow their parent's disposition.
        for path in stack.1.keys() {
            let Ok(addr) = crate::lower::address(path) else {
                continue;
            };
            if dispositions.contains_key(&addr) {
                continue;
            }
            match addr.kind {
                K::BucketPolicy | K::AutoIndex => {
                    let parent = ResourceAddr::new(K::Bucket, &addr.logical);
                    let parent_disp = dispositions
                        .get(&parent)
                        .copied()
                        .unwrap_or(ResourceDisposition::Deploy);
                    dispositions.insert(addr.clone(), parent_disp);
                    if let Some(parent_phys) = physicals.get(&parent).cloned() {
                        physicals.insert(addr, parent_phys);
                    }
                }
                K::RdbRole => {
                    let (db, role) = addr.logical.split_once(':').unwrap_or(("", &addr.logical));
                    let parent = ResourceAddr::new(K::RdbDatabase, db);
                    let parent_disp = dispositions
                        .get(&parent)
                        .copied()
                        .unwrap_or(ResourceDisposition::Deploy);
                    dispositions.insert(addr.clone(), parent_disp);
                    if parent_disp == ResourceDisposition::Deploy {
                        let phys = branch_physical_name(K::RdbRole, role, branch_name, false);
                        physicals.insert(addr, phys);
                    }
                }
                _ => {}
            }
        }

        // Track any data resources in main's inventory that are not active CoW members
        // (for example skipped, omitted from the branch spec, or unsupported kinds) so
        // branch IAM policies cannot reach them via literal ARNs or wildcards.
        let unbranched_main_data = main
            .inventory()
            .iter()
            .filter(|(addr, item)| {
                addr.kind.is_data_kind()
                    && !members
                        .iter()
                        .any(|m| m.addr == **addr && m.physical == item.physical.as_str())
            })
            .map(|(addr, item)| MainDataResource {
                addr: addr.clone(),
                physical: item.physical.as_str().to_owned(),
            })
            .collect();

        Self {
            branch: branch_name.clone(),
            region: region.to_owned(),
            account: account.to_owned(),
            dispositions,
            physicals,
            selectors,
            members,
            unbranched_main_data,
            has_stack_ref: branch.is_some(),
            errors,
            opts: opts.clone(),
        }
    }

    pub fn branch(&self) -> &BranchName {
        &self.branch
    }
}

fn base_physical(spec: &StackSpec, addr: &ResourceAddr) -> String {
    let override_name = match addr.kind {
        K::Bucket | K::BucketPolicy | K::AutoIndex => spec
            .buckets
            .get(&addr.logical)
            .and_then(|b| b.name.as_deref()),
        K::Table => spec
            .tables
            .get(&addr.logical)
            .and_then(|t| t.name.as_deref()),
        K::RdbDatabase => spec.rdb.get(&addr.logical).and_then(|d| d.name.as_deref()),
        K::RdbRole => addr.logical.split_once(':').map(|(_, r)| r),
        K::KvCluster => spec.kv.get(&addr.logical).and_then(|k| k.name.as_deref()),
        K::Queue => spec
            .queues
            .get(&addr.logical)
            .and_then(|q| q.name.as_deref()),
        K::Function => spec
            .functions
            .get(&addr.logical)
            .and_then(|f| f.name.as_deref()),
        K::Trigger => spec
            .triggers
            .get(&addr.logical)
            .and_then(|t| t.name.as_deref()),
        K::IamRole => spec
            .iam
            .roles
            .get(&addr.logical)
            .and_then(|r| r.name.as_deref()),
        K::IamPolicy => None,
    };
    override_name.unwrap_or(&addr.logical).to_owned()
}

impl TargetResolver for BranchTarget {
    fn target(&self) -> Target {
        Target::Branch(self.branch.clone())
    }

    fn region(&self) -> &str {
        &self.region
    }

    fn account(&self) -> &str {
        &self.account
    }

    fn physical(&self, addr: &ResourceAddr, name: Option<&str>) -> String {
        if let Some(resolved) = self.physicals.get(addr) {
            return resolved.clone();
        }
        let base = name.unwrap_or(&addr.logical);
        let fifo = addr.kind == K::Queue && base.ends_with(".fifo");
        branch_physical_name(addr.kind, base, &self.branch, fifo)
    }

    fn disposition(&self, addr: &ResourceAddr) -> ResourceDisposition {
        self.dispositions
            .get(addr)
            .copied()
            .unwrap_or(ResourceDisposition::Deploy)
    }

    fn branch_selector(&self, addr: &ResourceAddr) -> Option<&str> {
        self.selectors.get(addr).map(String::as_str)
    }

    fn branch_members(&self) -> &[BranchMemberEntry] {
        &self.members
    }

    fn plan_errors(&self) -> &[PlanError] {
        &self.errors
    }

    fn force_delete_policy(&self) -> bool {
        true
    }

    fn trust_override(&self) -> Option<&Trust> {
        self.opts.trust_override.as_ref()
    }

    fn bind_iam_policy(
        &self,
        addr: &ResourceAddr,
        policy: &mut Value,
    ) -> Result<(), Vec<PlanError>> {
        bind_branch_iam_policy(
            addr,
            policy,
            &self.region,
            &self.account,
            &self.members,
            &self.unbranched_main_data,
            self.has_stack_ref,
        )
    }

    fn validate_function_role(
        &self,
        addr: &ResourceAddr,
        role: &str,
        is_managed: bool,
    ) -> Result<(), PlanError> {
        if !is_managed && (!self.members.is_empty() || !self.unbranched_main_data.is_empty()) {
            return Err(PlanError::BranchPolicyUnrepresentable {
                addr: addr.clone(),
                resource: role.to_owned(),
                action: contracts::iam_actions::sts::ASSUME_ROLE.to_owned(),
                reason: "branch functions cannot use unmanaged external IAM role ARNs when branch isolation applies".into(),
            });
        }
        Ok(())
    }
}
