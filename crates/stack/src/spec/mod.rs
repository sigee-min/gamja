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
    DEFAULT_PREVIEW_TTL, DEFAULT_PREVIEW_TTL_SECS, MAX_PREVIEW_TTL, MAX_PREVIEW_TTL_SECS,
    PreviewDuration, PreviewSpec, ValidatedPreview, validate_preview,
};
pub use resources::*;
pub use secret::*;
pub use table::*;
pub(crate) use validate::validate_logical_name;
pub use validate::{
    MAX_RESOURCES, SpecError, SpecErrorKind, ValidatedStack, validate, validate_for_branch,
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
}
