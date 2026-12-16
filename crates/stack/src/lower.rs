//! Lower the validator's checked pointer graph without rediscovering its edges.
use crate::{
    engine::{
        DeletionPolicy, EngineError, ResourceAddr, ResourceGraph, ResourceKind as K, ResourceNode,
    },
    spec::{SECRET_ARN_SUFFIX, SecretRef, Trust, ValidatedStack},
};
use contracts::{
    authz::arn::Arn,
    iam_actions::{secretsmanager, sts},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub trait TargetResolver {
    fn physical(&self, addr: &ResourceAddr, name: Option<&str>) -> String;
    fn arn(&self, kind: K, physical: &str) -> Arn;
}
pub struct MainTarget<'a> {
    pub region: &'a str,
    pub account: &'a str,
}
impl TargetResolver for MainTarget<'_> {
    fn physical(&self, addr: &ResourceAddr, name: Option<&str>) -> String {
        name.unwrap_or(&addr.logical).to_owned()
    }
    fn arn(&self, kind: K, name: &str) -> Arn {
        let (r, a) = (self.region, self.account);
        match kind {
            K::Bucket | K::BucketPolicy | K::AutoIndex => Arn::s3_bucket(name),
            K::Table => Arn::table(r, a, name),
            K::Queue => Arn::sqs_queue(r, a, name),
            K::Function => Arn::function(r, a, name, None),
            K::IamRole => Arn::iam_role(a, name),
            K::IamPolicy => Arn::iam_policy(a, name),
            K::RdbDatabase | K::RdbRole => Arn::rdb_cluster(r, a, name),
            K::KvCluster => Arn::kvstore_cluster(r, a, name),
            K::Trigger => Arn::function_event_source_mapping(r, a, name),
        }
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

// Collect once across all functions so a shared role receives one sorted,
// duplicate-free statement. External role ARNs never create a managed edge.
fn prepare_functions(stack: &ValidatedStack, root: &mut Value) -> Result<(), EngineError> {
    let spec = stack.as_spec();
    let mut grants = BTreeMap::<&str, BTreeSet<&str>>::new();
    for (name, function) in &spec.functions {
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

pub fn lower(
    stack: &ValidatedStack,
    target: &dyn TargetResolver,
) -> Result<ResourceGraph, EngineError> {
    let mut root = serde_json::to_value(stack.as_spec()).map_err(|e| invalid(&e.to_string()))?;
    prepare_functions(stack, &mut root)?;
    let mut names = BTreeMap::new();
    let mut arns = BTreeMap::new();
    for path in stack.1.keys() {
        let addr = address(path)?;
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
    let mut nodes = vec![];
    for (path, edges) in &stack.1 {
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
            K::BucketPolicy | K::IamPolicy => resolve(&mut desired, &arns)?,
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
                if let Trust::KubernetesServiceAccount { namespace, name } =
                    &stack.as_spec().iam.roles[&addr.logical].trust
                {
                    let subject = format!("system:serviceaccount:{namespace}:{name}");
                    desired["trust"] = json!({"document": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
                            "Condition": {"StringEquals": {"gamja:sub": subject}}
                        }]
                    }});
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
                    let parsed = contracts::authz::parse_arn(&fn_arn).map_err(|_| invalid(path))?;
                    sched.insert(
                        "arn".into(),
                        json!(format!(
                            "arn:gamja:scheduler:{}:{}:schedule/{physical}",
                            parsed.region, parsed.namespace
                        )),
                    );
                }
            }
            _ => {}
        }
        let deletion = match desired.get("deletionPolicy").and_then(Value::as_str) {
            Some("retain") => DeletionPolicy::Retain,
            Some("delete") => DeletionPolicy::Delete,
            _ => addr.kind.default_deletion_policy(),
        };
        let adopt = desired
            .get("adopt")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let deps = edges.iter().map(|p| names[p].0.clone()).collect();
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
