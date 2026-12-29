use super::{LogicalName, LogicalRef, SecretRef, SecretReference};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::BTreeMap};

/// The existing IAM manifest input, with AWS-style policy documents, rather
/// than a new policy AST. Resource refs are resolved before IAM compilation.
pub use contracts::authz::PolicyDocInput as PolicyDocument;

// The authz input lives in contracts, which intentionally does not depend on
// schemars. Describe its string/object wire representation at this boundary.
struct PolicySchema;

impl JsonSchema for PolicySchema {
    fn schema_name() -> Cow<'static, str> {
        "PolicyDocument".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "anyOf": [{"type": "string"}, {"type": "object"}] })
    }
}

pub use crate::engine::DeletionPolicy;

pub(super) const fn delete() -> DeletionPolicy {
    DeletionPolicy::Delete
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum OnBranch {
    #[default]
    Deploy,
    Skip,
}

// Expand common fields into the actual resource types: no Serde flatten on a
// closed struct (which would let unknown fields bypass the parser).
macro_rules! resource {
    ($(#[$meta:meta])* $name:ident $(<$s:ident>)?, $policy:literal, { $($fields:tt)* }) => {
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        $(#[$meta])*
        pub struct $name $(<$s: SecretReference = SecretRef>)? {
            #[serde(skip_serializing_if = "Option::is_none")]
            pub name: Option<String>,
            #[serde(default = $policy)]
            pub deletion_policy: DeletionPolicy,
            #[serde(default)]
            pub adopt: bool,
            #[serde(default)]
            pub on_branch: OnBranch,
            $($fields)*
        }
    };
}
pub(super) use resource;

resource!(BucketSpec, "DeletionPolicy::default", {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<PolicySchema>")]
    pub policy: Option<PolicyDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_index: Option<AutoIndexSpec>,
});

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AutoIndexSpec {
    #[serde(default = "contracts::serde_defaults::default_true")]
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_prefixes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_suffixes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_object_bytes: Option<u64>,
}

impl AutoIndexSpec {
    pub fn request(&self, bucket: &str) -> contracts::auto_rag::PutBucketAutoIndexReq {
        contracts::auto_rag::PutBucketAutoIndexReq {
            bucket: bucket.to_owned(),
            enabled: self.enabled,
            provider_id: self.provider_id.clone(),
            include_prefixes: self.include_prefixes.clone(),
            include_suffixes: self.include_suffixes.clone(),
            max_object_bytes: self.max_object_bytes,
            target_table: None,
            sparse_bm25: None,
        }
    }
}

resource!(#[serde(bound(deserialize = "S: Deserialize<'de>"))] RdbDatabaseSpec<S>, "DeletionPolicy::default", {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    pub admin_secret: S,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub roles: BTreeMap<LogicalName, RdbRoleSpec<S>>,
});

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[serde(bound(deserialize = "S: Deserialize<'de>"))]
pub struct RdbRoleSpec<S: SecretReference = SecretRef> {
    #[serde(default)]
    pub login: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<S>,
    #[serde(default)]
    pub member_of: Vec<LogicalRef>,
}

resource!(KvClusterSpec, "DeletionPolicy::default", {
    pub engine: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
});

resource!(QueueSpec, "delete", {
    #[serde(default)]
    pub fifo: bool,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
});

pub(crate) const SECRET_ARN_SUFFIX: &str = "_SECRET_ARN";

resource!(#[serde(bound(deserialize = "S: Deserialize<'de>"))] FunctionSpec<S>, "delete", {
    pub runtime: String,
    pub handler: String,
    pub code: CodeSource,
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u32,
    #[serde(default = "default_timeout_s")]
    pub timeout_s: u32,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub secrets: BTreeMap<String, S>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<LogicalRef>,
});

fn default_memory_mb() -> u32 {
    128
}

fn default_timeout_s() -> u32 {
    3
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged, rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum CodeSource {
    Path { path: String },
    S3 { bucket: String, key: String },
    Zip { sha256: String },
}

resource!(TriggerSpec, "delete", {
    pub function: LogicalRef,
    pub source: TriggerSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_failure: Option<LogicalRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_size: Option<u32>,
    #[serde(default = "contracts::serde_defaults::default_true")]
    pub enabled: bool,
});

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum TriggerSource {
    Sqs {
        queue: LogicalRef,
    },
    S3 {
        bucket: LogicalRef,
        events: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        suffix: Option<String>,
    },
    TableStream {
        table: LogicalRef,
        starting_position: StartingPosition,
    },
    Schedule {
        expression: String,
    },
}

impl TriggerSource {
    /// Single authority for a trigger source's referenced resource kind, JSON section, field, and logical name.
    pub(crate) fn source_binding(
        &self,
    ) -> Option<(
        crate::engine::ResourceKind,
        &'static str,
        &'static str,
        &str,
    )> {
        use crate::engine::ResourceKind as K;
        match self {
            Self::Sqs { queue } => Some((K::Queue, "sqs", "queue", queue)),
            Self::S3 { bucket, .. } => Some((K::Bucket, "s3", "bucket", bucket)),
            Self::TableStream { table, .. } => Some((K::Table, "tableStream", "table", table)),
            Self::Schedule { .. } => None,
        }
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum StartingPosition {
    Latest,
    TrimHorizon,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IamSpec {
    #[serde(default)]
    #[schemars(with = "BTreeMap<LogicalName, PolicySchema>")]
    pub policies: BTreeMap<LogicalName, PolicyDocument>,
    #[serde(default)]
    pub roles: BTreeMap<LogicalName, RoleSpec>,
}

resource!(RoleSpec, "delete", {
    pub trust: Trust,
    #[serde(default)]
    pub policies: Vec<LogicalRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_session_s: Option<u32>,
});

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Trust {
    KubernetesServiceAccount { namespace: String, name: String },
    Principal { arn: String },
    Document(#[schemars(with = "PolicySchema")] PolicyDocument),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[serde(bound(deserialize = "S: Deserialize<'de>"))]
pub struct OutputsSpec<S: SecretReference = SecretRef> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_role: Option<LogicalRef>,
    #[serde(default)]
    pub export_secrets: BTreeMap<String, S>,
}

impl<S: SecretReference> Default for OutputsSpec<S> {
    fn default() -> Self {
        Self {
            app_role: None,
            export_secrets: BTreeMap::new(),
        }
    }
}
