//! Lower the validator's checked pointer graph without rediscovering its edges.
use crate::{
    engine::{
        DeletionPolicy, EngineError, PlanError, ResourceAddr, ResourceGraph, ResourceKind as K,
        ResourceNode,
    },
    spec::{SECRET_ARN_SUFFIX, SecretRef, TriggerSource, Trust, ValidatedStack},
    target::{BranchMemberEntry, ResourceDisposition, Target},
};
use contracts::{
    authz::arn::Arn,
    iam_actions::{secretsmanager, sts},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub trait TargetResolver {
    fn target(&self) -> Target {
        Target::Main
    }
    fn region(&self) -> &str;
    fn account(&self) -> &str;
    fn physical(&self, addr: &ResourceAddr, name: Option<&str>) -> String;
    fn arn(&self, kind: K, physical: &str) -> Arn {
        let (r, a) = (self.region(), self.account());
        match kind {
            K::Bucket | K::BucketPolicy | K::AutoIndex => Arn::s3_bucket(physical),
            K::Table => Arn::table(r, a, physical),
            K::Queue => Arn::sqs_queue(r, a, physical),
            K::Function => Arn::function(r, a, physical, None),
            K::IamRole => Arn::iam_role(a, physical),
            K::IamPolicy => Arn::iam_policy(a, physical),
            K::RdbDatabase | K::RdbRole => Arn::rdb_cluster(r, a, physical),
            K::KvCluster => Arn::kvstore_cluster(r, a, physical),
            K::Trigger => Arn::function_event_source_mapping(r, a, physical),
        }
    }
    fn schedule_arn(&self, physical: &str) -> String {
        format!(
            "arn:gamja:scheduler:{}:{}:schedule/{physical}",
            self.region(),
            self.account()
        )
    }
    fn disposition(&self, _addr: &ResourceAddr) -> ResourceDisposition {
        ResourceDisposition::Deploy
    }
    fn branch_selector(&self, _addr: &ResourceAddr) -> Option<&str> {
        None
    }
    fn branch_members(&self) -> &[BranchMemberEntry] {
        &[]
    }
    fn plan_errors(&self) -> &[PlanError] {
        &[]
    }
    fn force_delete_policy(&self) -> bool {
        false
    }
    fn trust_override(&self) -> Option<&Trust> {
        None
    }
    fn bind_iam_policy(
        &self,
        _addr: &ResourceAddr,
        _policy: &mut Value,
    ) -> Result<(), Vec<PlanError>> {
        Ok(())
    }
    fn validate_function_role(
        &self,
        _addr: &ResourceAddr,
        _role: &str,
        _is_managed: bool,
    ) -> Result<(), PlanError> {
        Ok(())
    }
}
pub struct MainTarget<'a> {
    pub region: &'a str,
    pub account: &'a str,
}
impl TargetResolver for MainTarget<'_> {
    fn region(&self) -> &str {
        self.region
    }
    fn account(&self) -> &str {
        self.account
    }
    fn physical(&self, addr: &ResourceAddr, name: Option<&str>) -> String {
        name.unwrap_or(&addr.logical).to_owned()
    }
}

impl ResourceAddr {
    // Neither logical database names nor role identifiers permit a colon.
    const ROLE_SEPARATOR: char = ':';

    /// Build a database-scoped role address using the journal's component rules.
    pub fn rdb_role(database: &str, role: &str) -> model::Result<Self> {
        let addr = Self::new(
            K::RdbRole,
            format!("{database}{}{role}", Self::ROLE_SEPARATOR),
        );
        addr.validate_logical()?;
        Ok(addr)
    }

    /// Validate journal addresses with the same component limits as the spec.
    pub fn validate_logical(&self) -> model::Result<()> {
        if self.kind == K::RdbRole {
            let (database, role) =
                self.logical
                    .split_once(Self::ROLE_SEPARATOR)
                    .ok_or_else(|| {
                        model::Error::InvalidArgument("invalid database role address".into())
                    })?;
            crate::spec::validate_logical_name(database)?;
            contracts::validation::validate_segment_id(role)
        } else {
            crate::spec::validate_logical_name(&self.logical)
        }
    }
}

fn invalid(path: &str) -> EngineError {
    EngineError::Serialization(format!("invalid validated resource {path}"))
}
pub(crate) fn address(path: &str) -> Result<ResourceAddr, EngineError> {
    let parts = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
    let (kind, name) = match parts.as_slice() {
        ["buckets", n] => (K::Bucket, *n),
        ["buckets", n, "policy"] => (K::BucketPolicy, *n),
        ["buckets", n, "autoIndex"] => (K::AutoIndex, *n),
        ["tables", n] => (K::Table, *n),
        ["rdb", n] => (K::RdbDatabase, *n),
        ["rdb", db, "roles", n] => return ResourceAddr::rdb_role(db, n).map_err(|_| invalid(path)),
        ["kv", n] => (K::KvCluster, *n),
        ["queues", n] => (K::Queue, *n),
        ["functions", n] => (K::Function, *n),
        ["triggers", n] => (K::Trigger, *n),
        ["iam", "roles", n] => (K::IamRole, *n),
        ["iam", "policies", n] => (K::IamPolicy, *n),
        _ => return Err(invalid(path)),
    };
    Ok(ResourceAddr::new(kind, name))
}

fn resolve(policy: &mut Value, arns: &BTreeMap<String, String>) -> Result<(), EngineError> {
    let Some(statements) = policy.get_mut("Statement") else {
        return Ok(());
    };
    for stmt in many(statements) {
        if let Some(resources) = stmt.get_mut("Resource") {
            for value in many(resources) {
                if let Some(token) = value.as_str().and_then(|s| s.strip_prefix("ref:")) {
                    let key = token.strip_suffix("/*").unwrap_or(token);
                    let arn = arns.get(key).ok_or_else(|| invalid(key))?;
                    *value = Value::String(format!("{arn}{}", &token[key.len()..]));
                }
            }
        }
    }
    Ok(())
}
fn many(v: &mut Value) -> &mut [Value] {
    match v {
        Value::Array(a) => a.as_mut_slice(),
        _ => std::slice::from_mut(v),
    }
}

// Collect once across all deployed functions so a shared role receives one sorted,
// duplicate-free statement. Skipped functions never widen a branch role's secret grants.
fn prepare_functions(
    stack: &ValidatedStack,
    target: &dyn TargetResolver,
    root: &mut Value,
) -> Result<(), EngineError> {
    let spec = stack.as_spec();
    let mut grants = BTreeMap::<&str, BTreeSet<&str>>::new();
    for (name, function) in &spec.functions {
        if target.disposition(&ResourceAddr::new(K::Function, name)) != ResourceDisposition::Deploy
        {
            continue;
        }
        let desired = &mut root["functions"][name];
        let role = function
            .role
            .as_deref()
            .filter(|r| spec.iam.roles.contains_key(*r));
        for (key, reference) in &function.secrets {
            let SecretRef::SecretArn { secret_arn } = reference else {
                return Err(invalid(&format!("/functions/{name}/secrets")));
            };
            desired["env"][format!("{key}{SECRET_ARN_SUFFIX}")] = json!(secret_arn);
            if let Some(role) = role {
                grants.entry(role).or_default().insert(secret_arn.as_str());
            }
        }
        desired
            .as_object_mut()
            .ok_or_else(|| invalid(name))?
            .remove("secrets");
    }
    for (role, resources) in grants {
        root["iam"]["roles"][role]["inlinePolicy"] = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": secretsmanager::GET_SECRET_VALUE,
                "Resource": resources
            }]
        });
    }
    Ok(())
}

fn ksa_trust_document(namespace: &str, name: &str) -> Value {
    let subject = format!("system:serviceaccount:{namespace}:{name}");
    json!({"document": {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
            "Condition": {"StringEquals": {"gamja:sub": subject}}
        }]
    }})
}

pub fn lower(
    stack: &ValidatedStack,
    target: &dyn TargetResolver,
) -> Result<ResourceGraph, EngineError> {
    let mut root = serde_json::to_value(stack.as_spec()).map_err(|e| invalid(&e.to_string()))?;
    prepare_functions(stack, target, &mut root)?;
    let mut names = BTreeMap::new();
    let mut arns = BTreeMap::new();
    let mut addrs = BTreeMap::new();
    let mut plan_errors = target.plan_errors().to_vec();

    for path in stack.1.keys() {
        let addr = address(path)?;
        let disp = target.disposition(&addr);
        addrs.insert(path.as_str(), (addr.clone(), disp));
        if disp == ResourceDisposition::Skip {
            continue;
        }
        let resource = root.pointer(path).ok_or_else(|| invalid(path))?;
        let name = match addr.kind {
            K::RdbRole => path.rsplit('/').next(),
            K::AutoIndex | K::BucketPolicy => {
                stack.as_spec().buckets[&addr.logical].name.as_deref()
            }
            _ => resource.get("name").and_then(Value::as_str),
        };
        let physical = target.physical(&addr, name);
        let prefix = match addr.kind {
            K::RdbDatabase => "rdb",
            K::KvCluster => "kv",
            K::IamPolicy => "policy",
            K::IamRole => "role",
            k => k.as_str(),
        };
        arns.insert(
            format!("{prefix}.{}", addr.logical),
            target.arn(addr.kind, &physical).to_gamja_arn(),
        );
        names.insert(path, (addr, physical));
    }

    // Validate branch rules before constructing any nodes:
    // - Rule 4: triggers on stack-branch members fail unless skipped.
    // - Rule 5: references to skipped resources fail planning.
    for (path, edges) in &stack.1 {
        let (addr, disp) = &addrs[path.as_str()];
        if *disp != ResourceDisposition::Deploy {
            continue;
        }
        if addr.kind == K::Trigger {
            let source_addr = match &stack.as_spec().triggers[&addr.logical].source {
                TriggerSource::TableStream { table, .. } => {
                    Some(ResourceAddr::new(K::Table, table))
                }
                TriggerSource::S3 { bucket, .. } => Some(ResourceAddr::new(K::Bucket, bucket)),
                TriggerSource::Sqs { .. } | TriggerSource::Schedule { .. } => None,
            };
            if let Some(source) = source_addr
                && target.disposition(&source) == ResourceDisposition::BranchMember
            {
                plan_errors.push(PlanError::BranchEventSourceUnsupported {
                    addr: addr.clone(),
                    source,
                });
            }
        }
        if addr.kind == K::Function
            && let Some(role) = &stack.as_spec().functions[&addr.logical].role
        {
            let is_managed = arns.contains_key(&format!("role.{role}"));
            if let Err(err) = target.validate_function_role(addr, role, is_managed) {
                plan_errors.push(err);
            }
        }
        for dep_path in edges {
            let (dep_addr, dep_disp) = &addrs[dep_path.as_str()];
            if *dep_disp == ResourceDisposition::Skip {
                plan_errors.push(PlanError::BranchSkippedReference {
                    addr: addr.clone(),
                    target: dep_addr.clone(),
                });
            }
        }
    }
    if let Some(role) = &stack.as_spec().outputs.app_role {
        let role_addr = ResourceAddr::new(K::IamRole, role);
        if target.disposition(&role_addr) == ResourceDisposition::Skip {
            plan_errors.push(PlanError::BranchSkippedReference {
                addr: role_addr.clone(),
                target: role_addr,
            });
        }
    }

    // Resolve and bind IAM policies before emitting any graph nodes so unsupported actions,
    // ambiguous targets, and unrepresentable policies fail at plan time before any resource
    // or permission is created.
    let mut bound_iam_policies = BTreeMap::new();
    for (path, edges) in &stack.1 {
        let (addr, disp) = &addrs[path.as_str()];
        if *disp != ResourceDisposition::Deploy || addr.kind != K::IamPolicy {
            continue;
        }
        let references_skipped = edges
            .iter()
            .any(|dep| addrs[dep.as_str()].1 == ResourceDisposition::Skip);
        if references_skipped {
            continue;
        }
        let mut desired = root.pointer(path).ok_or_else(|| invalid(path))?.clone();
        resolve(&mut desired, &arns)?;
        match target.bind_iam_policy(addr, &mut desired) {
            Ok(()) => {
                bound_iam_policies.insert(path.as_str(), desired);
            }
            Err(errs) => plan_errors.extend(errs),
        }
    }
    if !plan_errors.is_empty() {
        plan_errors.sort_by(|a, b| {
            a.addr()
                .cmp(b.addr())
                .then_with(|| a.to_string().cmp(&b.to_string()))
        });
        plan_errors.dedup();
        return Err(EngineError::PlanErrors(plan_errors));
    }

    let mut nodes = vec![];
    for (path, edges) in &stack.1 {
        let (_, disp) = &addrs[path.as_str()];
        if *disp != ResourceDisposition::Deploy {
            continue;
        }
        let (addr, physical) = &names[path];
        let mut desired = root.pointer(path).ok_or_else(|| invalid(path))?.clone();
        match addr.kind {
            K::Bucket => {
                if let Some(o) = desired.as_object_mut() {
                    o.remove("policy");
                    o.remove("autoIndex");
                }
            }
            K::RdbDatabase => {
                if let Some(o) = desired.as_object_mut() {
                    o.remove("roles");
                }
            }
            K::RdbRole => {
                let db = path.split('/').nth(2).ok_or_else(|| invalid(path))?;
                let parent = &root["rdb"][db];
                desired["adminSecret"] = parent["adminSecret"].clone();
                desired["cluster"] = parent["cluster"].clone();
            }
            K::BucketPolicy => resolve(&mut desired, &arns)?,
            K::IamPolicy => {
                desired = bound_iam_policies
                    .remove(path.as_str())
                    .ok_or_else(|| invalid(path))?;
            }
            K::Function => {
                if let Some(role) = desired["role"].as_str()
                    && let Some(arn) = arns.get(&format!("role.{role}"))
                {
                    desired["role"] = json!(arn);
                }
                if desired["code"]["sha256"].is_string() {
                    desired["codeBucket"] = json!(stack.as_spec().code_bucket);
                }
            }
            K::IamRole => {
                if let Some(policies) = desired["policies"].as_array_mut() {
                    for policy in policies.iter_mut() {
                        let name = policy.as_str().ok_or_else(|| invalid(path))?;
                        *policy = json!(names[&format!("/iam/policies/{name}")].1);
                    }
                    policies.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                    policies.dedup();
                }
                let is_app_role =
                    stack.as_spec().outputs.app_role.as_deref() == Some(addr.logical.as_str());
                if is_app_role && let Some(override_trust) = target.trust_override() {
                    match override_trust {
                        Trust::KubernetesServiceAccount { namespace, name } => {
                            desired["trust"] = ksa_trust_document(namespace, name);
                        }
                        Trust::Document(_) | Trust::Principal { .. } => {
                            desired["trust"] = serde_json::to_value(override_trust)
                                .map_err(|e| invalid(&e.to_string()))?;
                            if let Some(p) = desired.pointer_mut("/trust/document") {
                                resolve(p, &arns)?;
                            }
                        }
                    }
                } else if let Trust::KubernetesServiceAccount { namespace, name } =
                    &stack.as_spec().iam.roles[&addr.logical].trust
                {
                    desired["trust"] = ksa_trust_document(namespace, name);
                } else if let Some(p) = desired.pointer_mut("/trust/document") {
                    resolve(p, &arns)?
                }
            }
            K::Trigger => {
                let fn_logical = desired["function"]
                    .as_str()
                    .ok_or_else(|| invalid(path))?
                    .to_owned();
                let fn_physical = names[&format!("/functions/{fn_logical}")].1.clone();
                let fn_arn = arns[&format!("function.{fn_logical}")].clone();
                desired["function"] = json!(fn_physical);
                desired["functionArn"] = json!(fn_arn);
                let is_s3 = desired["source"].get("s3").is_some();
                if let Some(q) = desired.get("onFailure").and_then(Value::as_str) {
                    desired["onFailure"] = json!(arns[&format!("queue.{q}")]);
                } else if !is_s3 {
                    desired["onFailure"] = json!("default-dlq");
                }
                if let Some(sqs) = desired
                    .pointer_mut("/source/sqs")
                    .and_then(Value::as_object_mut)
                {
                    let q = sqs
                        .get("queue")
                        .and_then(Value::as_str)
                        .ok_or_else(|| invalid(path))?
                        .to_owned();
                    sqs.insert("queue".into(), json!(names[&format!("/queues/{q}")].1));
                    sqs.insert("arn".into(), json!(arns[&format!("queue.{q}")]));
                } else if let Some(s3) = desired
                    .pointer_mut("/source/s3")
                    .and_then(Value::as_object_mut)
                {
                    let b = s3
                        .get("bucket")
                        .and_then(Value::as_str)
                        .ok_or_else(|| invalid(path))?
                        .to_owned();
                    s3.insert("bucket".into(), json!(names[&format!("/buckets/{b}")].1));
                } else if let Some(stream) = desired
                    .pointer_mut("/source/tableStream")
                    .and_then(Value::as_object_mut)
                {
                    let t = stream
                        .get("table")
                        .and_then(Value::as_str)
                        .ok_or_else(|| invalid(path))?
                        .to_owned();
                    stream.insert("table".into(), json!(names[&format!("/tables/{t}")].1));
                } else if let Some(sched) = desired
                    .pointer_mut("/source/schedule")
                    .and_then(Value::as_object_mut)
                {
                    sched.insert("arn".into(), json!(target.schedule_arn(physical)));
                }
            }
            _ => {}
        }
        let spec = stack.as_spec();
        let deletion = if target.force_delete_policy() {
            DeletionPolicy::Delete
        } else {
            match addr.kind {
                K::Bucket => spec.buckets[&addr.logical].deletion_policy,
                K::Table => spec.tables[&addr.logical].deletion_policy,
                K::RdbDatabase => spec.rdb[&addr.logical].deletion_policy,
                K::KvCluster => spec.kv[&addr.logical].deletion_policy,
                K::Queue => spec.queues[&addr.logical].deletion_policy,
                K::Function => spec.functions[&addr.logical].deletion_policy,
                K::Trigger => spec.triggers[&addr.logical].deletion_policy,
                K::IamRole => spec.iam.roles[&addr.logical].deletion_policy,
                K::BucketPolicy | K::AutoIndex | K::RdbRole | K::IamPolicy => {
                    addr.kind.default_deletion_policy()
                }
            }
        };
        let adopt = desired
            .get("adopt")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let deps = edges
            .iter()
            .filter_map(|p| {
                let (dep_addr, dep_disp) = &addrs[p.as_str()];
                (*dep_disp == ResourceDisposition::Deploy).then(|| dep_addr.clone())
            })
            .collect();
        nodes.push(ResourceNode::new(
            addr.clone(),
            physical.clone(),
            desired,
            deps,
            deletion,
            adopt,
        )?);
    }
    Ok(ResourceGraph::with_spec_digest(
        nodes,
        crate::spec::digest(stack).to_string().into(),
    )?)
}
