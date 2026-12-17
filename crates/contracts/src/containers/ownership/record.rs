//! Persisted bucket owner wire format. Policy admission and all writes belong to auth.
use super::{super::BucketInstance, BUCKET_OWNER_S3_PREFIX};
use crate::table::{AttributeValue, GetItemReq, GetItemResp, KeyScalar, TableId, TableKey};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_AUTHZ_RECORD_BYTES: usize = 128 * 1024;
type Id = [u8; 16];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Holder {
    session: Id,
    admission: Id,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Barrier {
    // Prevent preimage reuse after publication or a voluntary holder release.
    pub incarnation: Id,
    // Zero denotes an outgoing absence. Only the policy row assigns revisions.
    pub closing: Option<u64>,
    pub holders: BTreeSet<Holder>,
}

impl Holder {
    pub fn new(session: Id, admission: Id) -> Self {
        Self { session, admission }
    }
    pub fn same_session(self, other: Self) -> bool {
        self.session == other.session
    }
}

impl std::fmt::Debug for Holder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Holder(..)")
    }
}

/// Lifecycle phase of a [`BucketOwnerRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BucketOwnerState {
    /// Ownership reserved prior to catalog bucket publication; not yet active.
    Creating,
    /// Bound to a live catalog bucket instance (`bucket_id: Some(...)`).
    Active,
    /// Bucket deletion in-flight for this specific `(bucket_id, generation)`.
    Deleting,
}

/// Persistent S3 bucket ownership metadata (`authz-bucket-owner/v1/s3/<bucket>`).
///
/// Bound to a specific bucket instance (`bucket_id`, `generation`) via a recoverable two-phase
/// lifecycle with leased per-attempt tokens (`attempt_id`, `lease_expires_at_ms`); independent of
/// optional, mutable bucket resource policies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketOwnerRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication: Option<Barrier>,
    pub bucket: String,
    pub owner_namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_id: Option<String>,
    /// Shared creation token persisted in both the catalog `Container` and this owner record so
    /// create activation and post-crash recovery can prove exact reservation identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_token: Option<String>,
    pub generation: u64,
    pub state: BucketOwnerState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at_ms: Option<u64>,
    pub created_at: u64,
}

impl BucketOwnerRecord {
    /// Control-plane callers that already check ownership must evaluate
    /// against the same active record, never an independently resolved name.
    pub fn active_instance(&self, name: &str) -> Result<BucketInstance> {
        if self.state != BucketOwnerState::Active {
            return Err(Error::Unauthorized);
        }
        self.bound_instance(name)
    }

    /// A stale catalog miss must never reclaim an owner whose parent
    /// was published after that observation.
    pub fn deleting_through(&self, name: &str, retired_through: u64) -> Result<bool> {
        Ok(self.state == BucketOwnerState::Deleting
            && self.bound_instance(name)?.revision <= retired_through)
    }

    fn bound_instance(&self, name: &str) -> Result<BucketInstance> {
        let id = self.bucket_id.as_deref().ok_or(Error::Unauthorized)?;
        let (ds, rev) = id.split_once(':').ok_or(Error::Unauthorized)?;
        let instance = BucketInstance {
            owner_generation: self.generation,
            dataset: model::DatasetId(ds.parse().map_err(|_| Error::Unauthorized)?),
            revision: rev.parse().map_err(|_| Error::Unauthorized)?,
        };
        if self
            .creation_token
            .as_deref()
            .and_then(|token| super::super::bucket_owner_generation(name, token))
            != Some(self.generation)
            || self.bucket != name
            || instance.revision == 0
            || instance.id() != id
            || self.generation == 0
        {
            return Err(Error::Unauthorized);
        }
        Ok(instance)
    }
}

pub fn bucket_owner_s3_key(bucket: &str) -> String {
    format!("{BUCKET_OWNER_S3_PREFIX}{bucket}")
}

/// Read the public active view without granting access to publication membership.
pub fn read_active_owner(
    id: TableId,
    bucket: &str,
    read: impl FnOnce(&GetItemReq) -> Result<GetItemResp>,
) -> Result<Option<BucketOwnerRecord>> {
    let Some(mut item) = read(&GetItemReq {
        table_id: id,
        key: TableKey {
            pk: KeyScalar::String("other".into()),
            sk: Some(KeyScalar::String(bucket_owner_s3_key(bucket))),
        },
        consistent_read: true,
        projection_expr: Some("val".into()),
        expr_attr_names: Default::default(),
    })?
    .item
    else {
        return Ok(None);
    };
    let Some(AttributeValue::B(raw)) = item.remove("val") else {
        return Err(Error::Corruption(
            "auth table item missing binary 'val'".into(),
        ));
    };
    if raw.len() > MAX_AUTHZ_RECORD_BYTES {
        return Err(Error::Corruption("authz record exceeds 128 KiB".into()));
    }
    let mut row: BucketOwnerRecord = serde_json::from_slice(&raw)
        .map_err(|_| Error::Corruption("corrupt authz JSON record".into()))?;
    row.publication = None;
    Ok((row.state == BucketOwnerState::Active && row.bucket_id.is_some()).then_some(row))
}

impl super::OwnerSource {
    /// Resolve only an existing table and project the binding to the exact catalog instance.
    pub fn verified_owner(
        &self,
        name: &str,
        instance: BucketInstance,
    ) -> Result<Option<(String, BucketInstance)>> {
        use crate::table::{
            EnsurePlatformTablesRequest, platform_specs::auth_resource_policies_spec,
        };
        crate::validation::validate_bucket_name(name)?;
        let reply = self
            .schema
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![auth_resource_policies_spec()],
            })?;
        let [table] = reply.tables.as_slice() else {
            return Err(Error::Unauthorized);
        };
        let Some(row) = read_active_owner(table.table_id, name, |req| (self.read)(req))? else {
            return Ok(None);
        };
        Ok(row.verified(name, instance))
    }
}

impl BucketOwnerRecord {
    fn verified(self, name: &str, expected: BucketInstance) -> Option<(String, BucketInstance)> {
        if self.active_instance(name).ok() != Some(expected)
            || crate::authz::validate_namespace(&self.owner_namespace).is_err()
        {
            return None;
        }
        Some((self.owner_namespace, expected))
    }
}

