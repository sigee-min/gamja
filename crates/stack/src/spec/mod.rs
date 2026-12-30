//! The shared TOML/CRD specification; no I/O or service clients.

mod codec;
mod graph;
mod preview;
mod resources;
mod secret;
mod size;
mod table;
mod validate;

pub use codec::{
    MAX_SPEC_BYTES, SpecDigest, digest, json_schema, parse_toml, preview_json_schema, to_toml,
};
pub use preview::{
    DEFAULT_PREVIEW_TTL, MAX_PREVIEW_TTL, PreviewDuration, PreviewSpec, ValidatedPreview,
    validate_preview,
};
pub use resources::*;
pub use secret::*;
pub use table::*;
pub(crate) use validate::{MAX_RESOURCES, validate_logical_name};
pub use validate::{SpecError, SpecErrorKind, ValidatedStack, validate, validate_for_branch};

use crate::engine::ResourceKind;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

impl<S: SecretReference> RdbDatabaseSpec<S> {
    fn effective_cluster(&self) -> &str {
        self.cluster.as_deref().unwrap_or("default")
    }
}

/// Resolved spec metadata for one logical resource (nested sub-resources inherit parent fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResourceMeta<'a> {
    pub(crate) physical: &'a str,
    pub(crate) cluster: Option<&'a str>,
    pub(crate) has_override: bool,
    pub(crate) fifo: bool,
    pub(crate) on_branch: OnBranch,
    pub(crate) deletion_policy: DeletionPolicy,
}

pub type LogicalName = String;
/// The containing field determines the required resource kind.
pub type LogicalRef = LogicalName;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ApiVersion {
    #[serde(rename = "stack.gamja.io/v1alpha1")]
    V1Alpha1,
}

/// One wire form for gamja.toml and the Kubernetes CRD spec.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[serde(bound(deserialize = "S: Deserialize<'de>"))]
pub struct StackSpec<S: SecretReference = SecretRef> {
    pub api_version: ApiVersion,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_arn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_bucket: Option<String>,
    #[serde(default)]
    pub buckets: BTreeMap<LogicalName, BucketSpec>,
    #[serde(default)]
    pub tables: BTreeMap<LogicalName, TableSpec>,
    #[serde(default)]
    pub rdb: BTreeMap<LogicalName, RdbDatabaseSpec<S>>,
    #[serde(default)]
    pub kv: BTreeMap<LogicalName, KvClusterSpec>,
    #[serde(default)]
    pub queues: BTreeMap<LogicalName, QueueSpec>,
    #[serde(default)]
    pub functions: BTreeMap<LogicalName, FunctionSpec<S>>,
    #[serde(default)]
    pub triggers: BTreeMap<LogicalName, TriggerSpec>,
    #[serde(default)]
    pub iam: IamSpec,
    #[serde(default)]
    pub outputs: OutputsSpec<S>,
}

// Keep immutable size checks and snapshot normalization in the same wire
// order, including trust documents nested inside roles.
macro_rules! policy_iter {
    ($spec:ident, $values:ident, $borrow:ident, $($reference:tt)+) => {
        $spec.buckets.$values()
            .filter_map(|bucket| bucket.policy.$borrow())
            .chain($spec.iam.policies.$values())
            .chain($spec.iam.roles.$values().filter_map(|role| match $($reference)+ role.trust {
                Trust::Document(policy) => Some(policy),
                _ => None,
            }))
    };
}

impl StackSpec {
    fn resource_count(&self) -> usize {
        let top = self.buckets.len()
            + self.tables.len()
            + self.rdb.len()
            + self.kv.len()
            + self.queues.len()
            + self.functions.len()
            + self.triggers.len()
            + self.iam.policies.len()
            + self.iam.roles.len();
        if top > MAX_RESOURCES {
            return top;
        }
        top + self
            .buckets
            .values()
            .map(|b| usize::from(b.policy.is_some()) + usize::from(b.auto_index.is_some()))
            .sum::<usize>()
            + self.rdb.values().map(|db| db.roles.len()).sum::<usize>()
    }

    fn policies(&self) -> impl Iterator<Item = &PolicyDocument> {
        policy_iter!(self, values, as_ref, &)
    }

    fn policies_mut(&mut self) -> impl Iterator<Item = &mut PolicyDocument> {
        policy_iter!(self, values_mut, as_mut, &mut)
    }

    /// Single source of truth for a resource's physical base name, branch disposition, FIFO flag,
    /// and deletion policy (nested sub-resources inherit their parent's `onBranch` and bucket name).
    pub(crate) fn resource_meta<'a>(
        &'a self,
        kind: ResourceKind,
        logical: &'a str,
    ) -> ResourceMeta<'a> {
        use ResourceKind as K;
        let default_del = kind.default_deletion_policy();
        if kind == K::RdbRole {
            let (db, role) =
                crate::engine::ResourceAddr::split_rdb_role(logical).unwrap_or(("", logical));
            let parent = self.rdb.get(db);
            return ResourceMeta {
                cluster: parent.map(RdbDatabaseSpec::effective_cluster),
                physical: role,
                has_override: false,
                fifo: false,
                on_branch: parent.map_or(OnBranch::Deploy, |d| d.on_branch),
                deletion_policy: default_del,
            };
        }
        macro_rules! meta {
            ($map:expr) => {
                $map.get(logical)
                    .map(|r| (r.name.as_deref(), false, r.on_branch, r.deletion_policy))
            };
        }
        let mut cluster = None;
        let found = match kind {
            K::Bucket | K::BucketPolicy | K::AutoIndex => self.buckets.get(logical).map(|b| {
                let del = if kind == K::Bucket {
                    b.deletion_policy
                } else {
                    default_del
                };
                (b.name.as_deref(), false, b.on_branch, del)
            }),
            K::Table => meta!(self.tables),
            K::RdbDatabase => self.rdb.get(logical).map(|db| {
                cluster = Some(db.effective_cluster());
                (db.name.as_deref(), false, db.on_branch, db.deletion_policy)
            }),
            K::KvCluster => meta!(self.kv),
            K::Queue => self
                .queues
                .get(logical)
                .map(|q| (q.name.as_deref(), q.fifo, q.on_branch, q.deletion_policy)),
            K::Function => meta!(self.functions),
            K::Trigger => meta!(self.triggers),
            K::IamRole => meta!(self.iam.roles),
            K::IamPolicy | K::RdbRole => None,
        };
        let (name, fifo, on_branch, deletion_policy) =
            found.unwrap_or((None, false, OnBranch::Deploy, default_del));
        ResourceMeta {
            physical: name.unwrap_or(logical),
            cluster,
            has_override: name.is_some(),
            fifo,
            on_branch,
            deletion_policy,
        }
    }
}
