use super::{
    FunctionSpec, NamedTableSpec, OnBranch, PolicyDocument, SecretRef, StackSpec, TableOwnership,
    TriggerSource, Trust, graph::Graph,
};
use crate::{
    engine::{ResourceKind as K, StackTarget},
    target::{BranchName, branch_physical_name, resource_on_branch, stack_branch_name},
};
use contracts::{
    authz::{validate_policy_name, validate_role_name},
    branch_stack::MAX_STACK_NAME_LEN,
    sqs::{is_system_queue_name, validate_queue_name},
    table::{MAX_TABLE_NAME_BYTES, TableName, is_platform_table_name},
    validation::{
        validate_bucket_name, validate_identifier, validate_identifier_with, validate_segment_id,
    },
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::LazyLock,
};

pub(crate) fn validate_logical_name(name: &str) -> model::Result<()> {
    validate_identifier_with(
        name,
        1,
        MAX_TABLE_NAME_BYTES,
        b"+=,@",
        "invalid logical name",
    )
}

pub const MAX_RESOURCES: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum SpecErrorKind {
    Parse,
    InputTooLarge,
    InvalidName,
    InvalidTable,
    InvalidAutoIndex,
    InvalidPolicy,
    InvalidSecretRef,
    UnresolvedReference,
    DependencyCycle,
    TooManyResources,
    DuplicateTrigger,
    EnvSecretConflict,
    PlaintextSecret,
    UnresolvedSecret,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpecError {
    /// RFC 6901 pointer, including escaped map keys; the empty string denotes the root.
    pub path: String,
    pub kind: SpecErrorKind,
    pub message: String,
}

impl SpecError {
    pub(super) fn new(path: &str, kind: SpecErrorKind, message: impl Into<String>) -> Self {
        Self {
            path: path.to_owned(),
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for SpecError {}

/// A validated snapshot, not a mutable borrow which could invalidate the proof.
#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedStack(
    StackSpec,
    pub(crate) std::collections::BTreeMap<String, Vec<String>>,
);

impl ValidatedStack {
    pub fn as_spec(&self) -> &StackSpec {
        &self.0
    }

    pub fn into_spec(self) -> StackSpec {
        self.0
    }
}

pub(super) fn pointer(parent: &str, field: &str) -> String {
    format!("{parent}/{}", field.replace('~', "~0").replace('/', "~1"))
}

#[derive(Default)]
struct Validator<'a> {
    errors: Vec<SpecError>,
    graph: Graph,
    parsed: std::slice::Iter<'a, Option<Value>>,
}

impl Validator<'_> {
    fn error(&mut self, path: &str, kind: SpecErrorKind, message: impl Into<String>) {
        self.errors.push(SpecError::new(path, kind, message));
    }

    fn name(
        &mut self,
        logical: &str,
        physical: Option<&str>,
        path: &str,
        valid: impl FnOnce(&str) -> bool,
    ) {
        // A logical name is used only as the local address. A physical override
        // must obey the kind-specific name rules independently.
        // Permit the union of public resource name characters in logical
        // addresses, including IAM names and 255-byte table names. The
        // effective physical name is checked against its specific kind.
        if validate_logical_name(logical).is_err() {
            self.error(path, SpecErrorKind::InvalidName, "invalid logical name");
        }
        if !valid(physical.unwrap_or(logical)) {
            let name_path = if physical.is_some() {
                pointer(path, "name")
            } else {
                path.to_owned()
            };
            self.error(
                &name_path,
                SpecErrorKind::InvalidName,
                "invalid physical name for resource kind",
            );
        }
    }

    fn resource(&mut self, parent: &str, logical: &str) -> String {
        let path = pointer(parent, logical);
        self.graph.add(&path);
        path
    }

    fn reference(&mut self, owner: Option<&str>, kind: &str, logical: &str, path: &str) {
        self.graph.reference(owner, kind, logical, path);
    }

    fn secret(&mut self, secret: &SecretRef, path: &str) {
        if let SecretRef::KubernetesSecret { secret_key_ref } = secret {
            let base = pointer(path, "secretKeyRef");
            if secret_key_ref.name.is_empty() {
                self.error(
                    &pointer(&base, "name"),
                    SpecErrorKind::InvalidSecretRef,
                    "secret name is required",
                );
            }
            if secret_key_ref.key.is_empty() {
                self.error(
                    &pointer(&base, "key"),
                    SpecErrorKind::InvalidSecretRef,
                    "secret key is required",
                );
            }
        }
    }

    fn policy(&mut self, policy: &PolicyDocument, path: &str, owner: &str) {
        let inline = matches!(policy, PolicyDocument::Object(_));
        let document = match policy {
            PolicyDocument::Object(value) => value,
            PolicyDocument::JsonString(_) => match self.parsed.next() {
                Some(Some(value)) => value,
                _ => {
                    self.error(
                        path,
                        SpecErrorKind::InvalidPolicy,
                        "policy must be a JSON document",
                    );
                    return;
                }
            },
        };
        let Some(object) = document.as_object() else {
            self.error(
                path,
                SpecErrorKind::InvalidPolicy,
                "policy must be a JSON object",
            );
            return;
        };
        // IAM compiles the document after logical resource tokens have been
        // resolved in S11. Only inspect the documented Resource positions here.
        // The JSON pointer for a serialized JSON document is the containing
        // string field itself; its internal keys are not wire-level fields.
        let statements = if inline {
            pointer(path, "Statement")
        } else {
            path.to_owned()
        };
        match object.get("Statement") {
            Some(Value::Array(items)) => {
                for (index, item) in items.iter().enumerate() {
                    let item_path = if inline {
                        pointer(&statements, &index.to_string())
                    } else {
                        statements.clone()
                    };
                    self.statement(item, &item_path, owner, inline);
                }
            }
            Some(item) => self.statement(item, &statements, owner, inline),
            None => {}
        }
    }

    fn statement(&mut self, statement: &Value, path: &str, owner: &str, inline: bool) {
        let resource_path = if inline {
            pointer(path, "Resource")
        } else {
            path.to_owned()
        };
        match statement.get("Resource") {
            Some(Value::String(raw)) => self.policy_ref(raw, &resource_path, owner),
            Some(Value::Array(items)) => {
                for (index, item) in items.iter().enumerate() {
                    if let Some(raw) = item.as_str() {
                        let item_path = if inline {
                            pointer(&resource_path, &index.to_string())
                        } else {
                            resource_path.clone()
                        };
                        self.policy_ref(raw, &item_path, owner);
                    }
                }
            }
            _ => {}
        }
    }

    fn policy_ref(&mut self, raw: &str, path: &str, owner: &str) {
        let Some(token) = raw.strip_prefix("ref:") else {
            return;
        };
        let token = token.strip_suffix("/*").unwrap_or(token);
        let Some((kind, logical)) = token.split_once('.') else {
            self.error(
                path,
                SpecErrorKind::UnresolvedReference,
                "invalid logical policy resource reference",
            );
            return;
        };
        let collection = match kind {
            "bucket" => "/buckets",
            "table" => "/tables",
            "rdb" => "/rdb",
            "kv" => "/kv",
            "queue" => "/queues",
            "function" => "/functions",
            "trigger" => "/triggers",
            "policy" => "/iam/policies",
            "role" => "/iam/roles",
            _ => {
                self.error(
                    path,
                    SpecErrorKind::UnresolvedReference,
                    "unknown logical policy resource kind",
                );
                return;
            }
        };
        self.reference(Some(owner), collection, logical, path);
    }

    fn data_resources(&mut self, spec: &StackSpec) {
        for (name, bucket) in &spec.buckets {
            let path = self.resource("/buckets", name);
            self.name(name, bucket.name.as_deref(), &path, |v| {
                valid_physical_name(K::Bucket, v, false)
            });
            if let Some(policy) = &bucket.policy {
                // The policy is applied to an existing bucket, not a prerequisite
                // for creating that bucket. A self-referencing policy is valid.
                let policy_path = self.resource(&path, "policy");
                self.reference(Some(&policy_path), "/buckets", name, &policy_path);
                self.policy(policy, &policy_path, &policy_path);
            }
            if let Some(index) = &bucket.auto_index {
                let index_path = self.resource(&path, "autoIndex");
                if let Err(err) = index
                    .request(bucket.name.as_deref().unwrap_or(name))
                    .validate()
                {
                    self.error(
                        &index_path,
                        SpecErrorKind::InvalidAutoIndex,
                        err.to_string(),
                    );
                }
                self.reference(Some(&index_path), "/buckets", name, &index_path);
            }
        }
        for (name, table) in &spec.tables {
            let path = self.resource("/tables", name);
            self.name(name, table.name.as_deref(), &path, |v| {
                valid_physical_name(K::Table, v, false)
            });
            if table.ownership != TableOwnership::User {
                self.error(
                    &pointer(&path, "ownership"),
                    SpecErrorKind::InvalidTable,
                    "stack tables must be user-owned",
                );
            }
            let contract = NamedTableSpec(name.clone(), table.clone())
                .into_contract_in_namespace("stack-validation");
            if let Err(error) = contract.validate() {
                self.error(&path, SpecErrorKind::InvalidTable, error.to_string());
            }
        }
        for (name, database) in &spec.rdb {
            let path = self.resource("/rdb", name);
            self.name(name, database.name.as_deref(), &path, |v| {
                valid_physical_name(K::RdbDatabase, v, false)
            });
            self.secret(&database.admin_secret, &pointer(&path, "adminSecret"));
            let roles_path = pointer(&path, "roles");
            for (role_name, role) in &database.roles {
                let role_path = self.resource(&roles_path, role_name);
                self.reference(Some(&role_path), "/rdb", name, &role_path);
                if validate_segment_id(role_name).is_err() {
                    self.error(
                        &role_path,
                        SpecErrorKind::InvalidName,
                        "invalid database role name",
                    );
                }
                if let Some(secret) = &role.password {
                    self.secret(secret, &pointer(&role_path, "password"));
                }
                for (index, parent) in role.member_of.iter().enumerate() {
                    let member_path = pointer(&pointer(&role_path, "memberOf"), &index.to_string());
                    self.reference(Some(&role_path), &roles_path, parent, &member_path);
                }
            }
        }
        for (name, cluster) in &spec.kv {
            let path = self.resource("/kv", name);
            self.name(name, cluster.name.as_deref(), &path, |v| {
                valid_physical_name(K::KvCluster, v, false)
            });
        }
        for (name, queue) in &spec.queues {
            let path = self.resource("/queues", name);
            self.name(name, queue.name.as_deref(), &path, |v| {
                valid_physical_name(K::Queue, v, queue.fifo)
            });
        }
    }

    fn execution_resources(&mut self, spec: &StackSpec) {
        for (name, function) in &spec.functions {
            let path = self.resource("/functions", name);
            self.name(name, function.name.as_deref(), &path, |v| {
                valid_physical_name(K::Function, v, false)
            });
            if let Some(role) = &function.role {
                let field = pointer(&path, "role");
                if role.starts_with("arn:") {
                    if contracts::authz::arn::canonical_role_key(role)
                        .and_then(|(_, name)| validate_role_name(&name))
                        .is_err()
                    {
                        self.error(
                            &field,
                            SpecErrorKind::InvalidName,
                            "invalid execution role ARN",
                        );
                    }
                } else {
                    self.reference(Some(&path), "/iam/roles", role, &field);
                }
            }
            self.function_secrets(function, &path);
        }
        let mut seen = BTreeSet::new();
        for (name, trigger) in &spec.triggers {
            let path = self.resource("/triggers", name);
            self.name(name, trigger.name.as_deref(), &path, |v| {
                valid_physical_name(K::Trigger, v, false)
            });
            self.reference(
                Some(&path),
                "/functions",
                &trigger.function,
                &pointer(&path, "function"),
            );
            if let Some(queue) = &trigger.on_failure {
                self.reference(Some(&path), "/queues", queue, &pointer(&path, "onFailure"));
            }
            let source_path = pointer(&path, "source");
            match &trigger.source {
                TriggerSource::Sqs { queue } => self.reference(
                    Some(&path),
                    "/queues",
                    queue,
                    &pointer(&pointer(&source_path, "sqs"), "queue"),
                ),
                TriggerSource::S3 { bucket, .. } => self.reference(
                    Some(&path),
                    "/buckets",
                    bucket,
                    &pointer(&pointer(&source_path, "s3"), "bucket"),
                ),
                TriggerSource::TableStream { table, .. } => self.reference(
                    Some(&path),
                    "/tables",
                    table,
                    &pointer(&pointer(&source_path, "tableStream"), "table"),
                ),
                TriggerSource::Schedule { .. } => {}
            }
            // Deduplicate by actual event-source mapping identity (physical
            // source/target names, excluding non-identifying source config such
            // as table-stream starting position). Event subscriptions are sets.
            let physical_function = spec
                .functions
                .get(&trigger.function)
                .and_then(|f| f.name.as_deref())
                .unwrap_or(&trigger.function);
            let source_identity = trigger_source_identity(spec, &trigger.source);
            if !seen.insert((source_identity, physical_function)) {
                self.error(
                    &source_path,
                    SpecErrorKind::DuplicateTrigger,
                    "source and function already define a trigger",
                );
            }
        }
    }

    fn function_secrets(&mut self, function: &FunctionSpec, path: &str) {
        for (key, value) in &function.env {
            let env_path = pointer(&pointer(path, "env"), key);
            if function.secrets.contains_key(key)
                || key
                    .strip_suffix(super::SECRET_ARN_SUFFIX)
                    .is_some_and(|name| function.secrets.contains_key(name))
            {
                self.error(
                    &env_path,
                    SpecErrorKind::EnvSecretConflict,
                    "env keys must not collide with secrets or their generated ARN variables",
                );
            }
            if SECRET_KEY.is_match(key) || SECRET_VALUE.is_match(value) {
                // Do not reflect a credential value in the diagnostic.
                self.error(
                    &env_path,
                    SpecErrorKind::PlaintextSecret,
                    "use a secret reference instead of plaintext env",
                );
            }
        }
        for (key, secret) in &function.secrets {
            self.secret(secret, &pointer(&pointer(path, "secrets"), key));
        }
    }

    fn identity_resources(&mut self, spec: &StackSpec) {
        for (name, policy) in &spec.iam.policies {
            let path = self.resource("/iam/policies", name);
            self.name(name, None, &path, |v| {
                valid_physical_name(K::IamPolicy, v, false)
            });
            self.policy(policy, &path, &path);
        }
        for (name, role) in &spec.iam.roles {
            let path = self.resource("/iam/roles", name);
            self.name(name, role.name.as_deref(), &path, |v| {
                valid_physical_name(K::IamRole, v, false)
            });
            if let Trust::KubernetesServiceAccount { namespace, name } = &role.trust
                && (!dns_label(namespace) || name.len() > 253 || !name.split('.').all(dns_label))
            {
                self.error(
                    &pointer(&path, "trust"),
                    SpecErrorKind::InvalidName,
                    "invalid Kubernetes service account",
                );
            }
            if let Trust::Document(policy) = &role.trust {
                self.policy(
                    policy,
                    &pointer(&pointer(&path, "trust"), "document"),
                    &path,
                );
            }
            for (index, policy) in role.policies.iter().enumerate() {
                self.reference(
                    Some(&path),
                    "/iam/policies",
                    policy,
                    &pointer(&pointer(&path, "policies"), &index.to_string()),
                );
            }
        }
        if let Some(role) = &spec.outputs.app_role {
            self.reference(None, "/iam/roles", role, "/outputs/appRole");
        }
        for (name, secret) in &spec.outputs.export_secrets {
            self.secret(secret, &pointer("/outputs/exportSecrets", name));
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum TriggerIdentity<'a> {
    Sqs {
        queue: &'a str,
    },
    S3 {
        bucket: &'a str,
        events: Vec<&'a str>,
        prefix: Option<&'a str>,
        suffix: Option<&'a str>,
    },
    TableStream {
        table: &'a str,
    },
    Schedule {
        expression: &'a str,
    },
}

fn trigger_source_identity<'a>(
    spec: &'a StackSpec,
    source: &'a TriggerSource,
) -> TriggerIdentity<'a> {
    match source {
        TriggerSource::Sqs { queue } => TriggerIdentity::Sqs {
            queue: spec
                .queues
                .get(queue)
                .and_then(|q| q.name.as_deref())
                .unwrap_or(queue),
        },
        TriggerSource::S3 {
            bucket,
            events,
            prefix,
            suffix,
        } => {
            let mut normalized_events: Vec<&str> = events.iter().map(String::as_str).collect();
            normalized_events.sort_unstable();
            normalized_events.dedup();
            TriggerIdentity::S3 {
                bucket: spec
                    .buckets
                    .get(bucket)
                    .and_then(|b| b.name.as_deref())
                    .unwrap_or(bucket),
                events: normalized_events,
                prefix: prefix.as_deref(),
                suffix: suffix.as_deref(),
            }
        }
        TriggerSource::TableStream { table, .. } => TriggerIdentity::TableStream {
            table: spec
                .tables
                .get(table)
                .and_then(|t| t.name.as_deref())
                .unwrap_or(table),
        },
        TriggerSource::Schedule { expression } => TriggerIdentity::Schedule {
            expression: expression.as_str(),
        },
    }
}

fn dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_physical_name(kind: K, v: &str, fifo: bool) -> bool {
    match kind {
        K::Bucket | K::BucketPolicy | K::AutoIndex => validate_bucket_name(v).is_ok(),
        K::Table => TableName::validate_str(v).is_ok() && !is_platform_table_name(v),
        K::RdbDatabase | K::RdbRole | K::Trigger => validate_segment_id(v).is_ok(),
        K::KvCluster => {
            simple_name(v, 63) && v.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        }
        K::Queue => !is_system_queue_name(v) && validate_queue_name(v, fifo).is_ok(),
        K::Function => simple_name(v, 64),
        K::IamPolicy => validate_policy_name(v).is_ok(),
        K::IamRole => validate_role_name(v).is_ok(),
    }
}

fn simple_name(name: &str, max: usize) -> bool {
    !name.contains('.') && validate_identifier(name, max, "invalid resource name").is_ok()
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|_| unreachable!("static secret detection regex"))
}
static SECRET_KEY: LazyLock<Regex> =
    LazyLock::new(|| regex("(?i)secret|password|passwd|token|api_?key|private_?key"));
static SECRET_VALUE: LazyLock<Regex> =
    LazyLock::new(|| regex("AKIA[A-Z0-9]{16}|-----BEGIN [A-Z0-9 ]+-----"));

/// Validate all independent stack invariants and collect deterministic diagnostics.
pub fn validate(spec: &StackSpec) -> Result<ValidatedStack, Vec<SpecError>> {
    if spec.resource_count() > MAX_RESOURCES {
        return Err(vec![SpecError::new(
            "",
            SpecErrorKind::TooManyResources,
            "stack exceeds 500 resources",
        )]);
    }
    let parsed = super::size::check(spec).map_err(|_| {
        vec![SpecError::new(
            "",
            SpecErrorKind::InputTooLarge,
            "canonical stack TOML exceeds 1 MiB",
        )]
    })?;
    let mut validator = Validator {
        parsed: parsed.iter(),
        ..Validator::default()
    };
    if validate_segment_id(&spec.name).is_err() {
        validator.error("/name", SpecErrorKind::InvalidName, "invalid stack name");
    }
    if let Some(bucket) = &spec.code_bucket
        && validate_bucket_name(bucket).is_err()
    {
        validator.error(
            "/codeBucket",
            SpecErrorKind::InvalidName,
            "invalid code bucket name",
        );
    }
    validator.data_resources(spec);
    validator.execution_resources(spec);
    validator.identity_resources(spec);
    let dependencies = validator.graph.check(&mut validator.errors);
    let mut output_keys = std::collections::BTreeSet::new();
    for path in dependencies.keys() {
        if let Ok(addr) = crate::lower::address(path) {
            for key in crate::outputs::reserved_keys(&addr) {
                if !output_keys.insert(key.clone()) {
                    validator.errors.push(SpecError::new(
                        path,
                        SpecErrorKind::InvalidName,
                        format!("duplicate output key {key}"),
                    ));
                    break;
                }
            }
        }
    }
    if validator.errors.is_empty() {
        let mut validated = spec.clone();
        let mut parsed = parsed.into_iter();
        super::codec::canonicalize_policies(&mut validated, |_| parsed.next().flatten());
        Ok(ValidatedStack(validated, dependencies))
    } else {
        validator.errors.sort_by(|a, b| a.path.cmp(&b.path));
        Err(validator.errors)
    }
}

/// Validates branch-target name length limits and physical name collisions locally,
/// before any remote call.
pub fn validate_for_branch(
    stack: &ValidatedStack,
    branch: &BranchName,
) -> Result<(), Vec<SpecError>> {
    let spec = stack.as_spec();
    let mut errors = Vec::new();
    if stack_branch_name(&spec.name, branch).len() > MAX_STACK_NAME_LEN {
        errors.push(SpecError::new(
            "/name",
            SpecErrorKind::InvalidName,
            "stack name with branch suffix exceeds stack branch name limit",
        ));
    }
    let account = spec.account.as_deref().unwrap_or("root");
    let target = StackTarget::new(account, &spec.name, branch.registry_target());
    // Per kind, track (base_physical, suffixed_physical, path) for collision checks.
    let mut per_kind: BTreeMap<K, Vec<(String, String, String)>> = BTreeMap::new();
    for path in stack.1.keys() {
        let Ok(addr) = crate::lower::address(path) else {
            continue;
        };
        if resource_on_branch(spec, &addr) == OnBranch::Skip {
            continue;
        }
        if crate::registry::Key::validate_address(&target, &addr).is_err() {
            errors.push(SpecError::new(
                path,
                SpecErrorKind::InvalidName,
                "branch resource address exceeds registry key limit",
            ));
        }
        if matches!(addr.kind, K::BucketPolicy | K::AutoIndex) {
            continue;
        }
        let (base, has_override, fifo) = match addr.kind {
            K::Bucket => {
                let b = &spec.buckets[&addr.logical];
                (
                    b.name.as_deref().unwrap_or(&addr.logical),
                    b.name.is_some(),
                    false,
                )
            }
            K::Table => {
                let t = &spec.tables[&addr.logical];
                (
                    t.name.as_deref().unwrap_or(&addr.logical),
                    t.name.is_some(),
                    false,
                )
            }
            K::RdbDatabase => {
                let d = &spec.rdb[&addr.logical];
                (
                    d.name.as_deref().unwrap_or(&addr.logical),
                    d.name.is_some(),
                    false,
                )
            }
            K::RdbRole => {
                let role = addr.logical.split_once(':').map_or("", |(_, r)| r);
                (role, false, false)
            }
            K::KvCluster => {
                let k = &spec.kv[&addr.logical];
                (
                    k.name.as_deref().unwrap_or(&addr.logical),
                    k.name.is_some(),
                    false,
                )
            }
            K::Queue => {
                let q = &spec.queues[&addr.logical];
                (
                    q.name.as_deref().unwrap_or(&addr.logical),
                    q.name.is_some(),
                    q.fifo,
                )
            }
            K::Function => {
                let f = &spec.functions[&addr.logical];
                (
                    f.name.as_deref().unwrap_or(&addr.logical),
                    f.name.is_some(),
                    false,
                )
            }
            K::Trigger => {
                let t = &spec.triggers[&addr.logical];
                (
                    t.name.as_deref().unwrap_or(&addr.logical),
                    t.name.is_some(),
                    false,
                )
            }
            K::IamPolicy => (addr.logical.as_str(), false, false),
            K::IamRole => {
                let r = &spec.iam.roles[&addr.logical];
                (
                    r.name.as_deref().unwrap_or(&addr.logical),
                    r.name.is_some(),
                    false,
                )
            }
            K::BucketPolicy | K::AutoIndex => continue,
        };
        let suffixed = branch_physical_name(addr.kind, base, branch, fifo);
        if !valid_physical_name(addr.kind, &suffixed, fifo) {
            let err_path = if has_override {
                pointer(path, "name")
            } else {
                path.clone()
            };
            errors.push(SpecError::new(
                &err_path,
                SpecErrorKind::InvalidName,
                format!(
                    "branch physical name `{suffixed}` exceeds or violates {} name rules",
                    addr.kind
                ),
            ));
        }
        per_kind
            .entry(addr.kind)
            .or_default()
            .push((base.to_owned(), suffixed, path.clone()));
    }
    for (kind, entries) in per_kind {
        let mut seen_suffixed: BTreeMap<&str, &str> = BTreeMap::new();
        let bases: BTreeMap<&str, &str> = entries
            .iter()
            .map(|(base, _, path)| (base.as_str(), path.as_str()))
            .collect();
        for (_, suffixed, path) in &entries {
            if let Some(other) = seen_suffixed.insert(suffixed.as_str(), path.as_str()) {
                errors.push(SpecError::new(
                    path,
                    SpecErrorKind::InvalidName,
                    format!("branch physical name `{suffixed}` collides with {other}"),
                ));
            }
            if kind.is_data_kind()
                && let Some(other) = bases.get(suffixed.as_str())
                && *other != path.as_str()
            {
                errors.push(SpecError::new(
                    path,
                    SpecErrorKind::InvalidName,
                    format!(
                        "branch physical name `{suffixed}` collides with main resource {other}"
                    ),
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        errors.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.message.cmp(&b.message)));
        Err(errors)
    }
}
