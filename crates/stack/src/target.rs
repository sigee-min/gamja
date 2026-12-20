//! Deployment targets (`main` and `branch/<name>`) and branch target resolution.
//!
//! Supported copy-on-write stack-branch member kinds are declared as pure data in
//! [`SUPPORTED_BRANCH_MEMBER_KINDS`] so future services (#1483 RDB, #1486 KV) add a
//! kind in one place.

mod members;
mod names;

pub use self::members::{
    BranchMemberKind, SUPPORTED_BRANCH_MEMBER_KINDS, is_supported_branch_member_kind,
    member_selector_hint, member_spec_for,
};
pub use self::names::{
    BranchName, MAX_BRANCH_NAME_LEN, Target, TargetError, branch_physical_name,
    parse_stack_branch_name, stack_branch_name,
};

use self::members::kind_matches_service;
use crate::{
    branch_policy::{MainDataResource, bind_branch_iam_policy},
    engine::{DeploymentRecord, PlanError, ResourceAddr, ResourceKind as K},
    lower::TargetResolver,
    spec::{OnBranch, StackSpec, Trust, ValidatedStack},
};
use contracts::branch_stack::{MemberService, MemberSpec, StackRef};
use serde_json::Value;
use std::collections::BTreeMap;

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

/// Returns `(base_physical, has_override, fifo, on_branch)` for `addr` (nested sub-resources
/// inherit their parent's `onBranch`). Single source of truth shared by `target` and `validate`.
pub(crate) fn resource_info<'a>(
    spec: &'a StackSpec,
    addr: &'a ResourceAddr,
) -> (&'a str, bool, bool, OnBranch) {
    let l = addr.logical.as_str();
    let found = match addr.kind {
        K::Bucket | K::BucketPolicy | K::AutoIndex => spec
            .buckets
            .get(l)
            .map(|b| (b.name.as_deref(), false, b.on_branch)),
        K::Table => spec
            .tables
            .get(l)
            .map(|t| (t.name.as_deref(), false, t.on_branch)),
        K::RdbDatabase => spec
            .rdb
            .get(l)
            .map(|d| (d.name.as_deref(), false, d.on_branch)),
        K::RdbRole => {
            let (db, role) = l.split_once(':').unwrap_or(("", l));
            let on_branch = spec.rdb.get(db).map_or(OnBranch::Deploy, |d| d.on_branch);
            return (role, false, false, on_branch);
        }
        K::KvCluster => spec
            .kv
            .get(l)
            .map(|k| (k.name.as_deref(), false, k.on_branch)),
        K::Queue => spec
            .queues
            .get(l)
            .map(|q| (q.name.as_deref(), q.fifo, q.on_branch)),
        K::Function => spec
            .functions
            .get(l)
            .map(|f| (f.name.as_deref(), false, f.on_branch)),
        K::Trigger => spec
            .triggers
            .get(l)
            .map(|t| (t.name.as_deref(), false, t.on_branch)),
        K::IamRole => spec
            .iam
            .roles
            .get(l)
            .map(|r| (r.name.as_deref(), false, r.on_branch)),
        K::IamPolicy => None,
    };
    found.map_or(
        (l, false, false, OnBranch::Deploy),
        |(name, fifo, on_branch)| (name.unwrap_or(l), name.is_some(), fifo, on_branch),
    )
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
        if !addr.kind.is_data_kind() || resource_info(spec, &addr).3 == OnBranch::Skip {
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
            let (base, _, fifo, on_branch) = resource_info(spec, &addr);
            if on_branch == OnBranch::Skip {
                dispositions.insert(addr, ResourceDisposition::Skip);
                continue;
            }
            if matches!(addr.kind, K::BucketPolicy | K::AutoIndex | K::RdbRole) {
                continue;
            }
            if addr.kind.is_data_kind()
                && let Some(main_item) = main.inventory().get(&addr)
            {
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
                    members.push(BranchMemberEntry {
                        addr: addr.clone(),
                        physical: main_physical.to_owned(),
                        service: member_spec.service,
                        branch_id,
                    });
                } else {
                    errors.push(PlanError::BranchMemberUnsupported {
                        addr: addr.clone(),
                        kind: addr.kind,
                    });
                }
                dispositions.insert(addr.clone(), ResourceDisposition::BranchMember);
                physicals.insert(addr, main_physical.to_owned());
            } else {
                let phys = branch_physical_name(
                    addr.kind,
                    base,
                    branch_name,
                    !addr.kind.is_data_kind() && fifo,
                );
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
