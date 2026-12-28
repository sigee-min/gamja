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
    let spec = stack.as_spec();
    let mut root = serde_json::to_value(spec).map_err(|e| invalid(&e.to_string()))?;
    prepare_functions(stack, target, &mut root)?;
    let mut physicals = BTreeMap::new();
    let mut arns = BTreeMap::new();
    let mut plan_errors = target.plan_errors().to_vec();

    for res in stack.resources() {
        let addr = &res.addr;
        if target.disposition(addr) == ResourceDisposition::Skip {
            continue;
        }
        let meta = spec.resource_meta(addr.kind, &addr.logical);
        let explicit_name = (addr.kind == K::RdbRole || meta.has_override).then_some(meta.physical);
        let physical = target.physical(addr, explicit_name);
        arns.insert(
            format!("{}.{}", addr.kind.ref_prefix(), addr.logical),
            target.arn(addr.kind, &physical).to_gamja_arn(),
        );
        physicals.insert((addr.kind, addr.logical.as_str()), physical);
    }

    // Validate branch rules and bind IAM policies before emitting any graph nodes so
    // triggers on branch members, skipped references, and unrepresentable policies all fail
    // at plan time before any resource or permission is created.
    let mut bound_iam_policies = BTreeMap::new();
    for res in stack.resources() {
        let addr = &res.addr;
        if target.disposition(addr) != ResourceDisposition::Deploy {
            continue;
        }
        if addr.kind == K::Trigger {
            let source_addr = match &spec.triggers[&addr.logical].source {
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
            && let Some(role) = &spec.functions[&addr.logical].role
            && let Err(err) = target.validate_function_role(
                addr,
                role,
                arns.contains_key(&format!("role.{role}")),
            )
        {
            plan_errors.push(err);
        }
        let mut has_skipped_dep = false;
        for dep in &res.deps {
            if target.disposition(dep) == ResourceDisposition::Skip {
                has_skipped_dep = true;
                plan_errors.push(PlanError::BranchSkippedReference {
                    addr: addr.clone(),
                    target: dep.clone(),
                });
            }
        }
        if addr.kind == K::IamPolicy && !has_skipped_dep {
            let mut desired = root
                .pointer(&res.path)
                .ok_or_else(|| invalid(&res.path))?
                .clone();
            resolve(&mut desired, &arns)?;
            match target.bind_iam_policy(addr, &mut desired) {
                Ok(()) => {
                    bound_iam_policies.insert(res.path.as_str(), desired);
                }
                Err(errs) => plan_errors.extend(errs),
            }
        }
    }
    if let Some(role) = &spec.outputs.app_role {
        let role_addr = ResourceAddr::new(K::IamRole, role);
        if target.disposition(&role_addr) == ResourceDisposition::Skip {
            plan_errors.push(PlanError::BranchSkippedReference {
                addr: role_addr.clone(),
                target: role_addr,
            });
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
    for res in stack.resources() {
        let addr = &res.addr;
        if target.disposition(addr) != ResourceDisposition::Deploy {
            continue;
        }
        let path = res.path.as_str();
        let physical = &physicals[&(addr.kind, addr.logical.as_str())];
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
                let (db, _) = addr.logical.split_once(':').ok_or_else(|| invalid(path))?;
                let parent = &root["rdb"][db];
                desired["adminSecret"] = parent["adminSecret"].clone();
                desired["cluster"] = parent["cluster"].clone();
            }
            K::BucketPolicy => resolve(&mut desired, &arns)?,
            K::IamPolicy => {
                desired = bound_iam_policies
                    .remove(path)
                    .ok_or_else(|| invalid(path))?;
            }
            K::Function => {
                if let Some(role) = desired["role"].as_str()
                    && let Some(arn) = arns.get(&format!("role.{role}"))
                {
                    desired["role"] = json!(arn);
                }
                if desired["code"]["sha256"].is_string() {
                    desired["codeBucket"] = json!(spec.code_bucket);
                }
            }
            K::IamRole => {
                if let Some(policies) = desired["policies"].as_array_mut() {
                    for policy in policies.iter_mut() {
                        let name = policy.as_str().ok_or_else(|| invalid(path))?;
                        *policy = json!(physicals[&(K::IamPolicy, name)]);
                    }
                    policies.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                    policies.dedup();
                }
                let override_trust = target
                    .trust_override()
                    .filter(|_| spec.outputs.app_role.as_deref() == Some(addr.logical.as_str()));
                match override_trust.unwrap_or(&spec.iam.roles[&addr.logical].trust) {
                    Trust::KubernetesServiceAccount { namespace, name } => {
                        desired["trust"] = ksa_trust_document(namespace, name);
                    }
                    effective => {
                        if override_trust.is_some() {
                            desired["trust"] = serde_json::to_value(effective)
                                .map_err(|e| invalid(&e.to_string()))?;
                        }
                        if let Some(p) = desired.pointer_mut("/trust/document") {
                            resolve(p, &arns)?;
                        }
                    }
                }
            }
            K::Trigger => {
                let trigger = &spec.triggers[&addr.logical];
                let fn_logical = trigger.function.as_str();
                desired["function"] = json!(physicals[&(K::Function, fn_logical)]);
                desired["functionArn"] = json!(arns[&format!("function.{fn_logical}")]);
                if let Some(q) = trigger.on_failure.as_deref() {
                    desired["onFailure"] = json!(arns[&format!("queue.{q}")]);
                } else if !matches!(trigger.source, TriggerSource::S3 { .. }) {
                    desired["onFailure"] = json!("default-dlq");
                }
                let (ptr, key, val) = match &trigger.source {
                    TriggerSource::Sqs { queue } => {
                        if let Some(sqs) = desired
                            .pointer_mut("/source/sqs")
                            .and_then(Value::as_object_mut)
                        {
                            sqs.insert("arn".into(), json!(arns[&format!("queue.{queue}")]));
                        }
                        (
                            "/source/sqs",
                            "queue",
                            physicals[&(K::Queue, queue.as_str())].clone(),
                        )
                    }
                    TriggerSource::S3 { bucket, .. } => (
                        "/source/s3",
                        "bucket",
                        physicals[&(K::Bucket, bucket.as_str())].clone(),
                    ),
                    TriggerSource::TableStream { table, .. } => (
                        "/source/tableStream",
                        "table",
                        physicals[&(K::Table, table.as_str())].clone(),
                    ),
                    TriggerSource::Schedule { .. } => {
                        ("/source/schedule", "arn", target.schedule_arn(physical))
                    }
                };
                if let Some(obj) = desired.pointer_mut(ptr).and_then(Value::as_object_mut) {
                    obj.insert(key.into(), json!(val));
                }
            }
            _ => {}
        }
        let deletion = if target.force_delete_policy() {
            DeletionPolicy::Delete
        } else {
            spec.resource_meta(addr.kind, &addr.logical).deletion_policy
        };
        let adopt = desired
            .get("adopt")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let deps = res
            .deps
            .iter()
            .filter(|dep| target.disposition(dep) == ResourceDisposition::Deploy)
            .cloned()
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
