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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const HISTORICAL: &str = r#"{"bucket":"ledger","owner_namespace":"acme","bucket_id":"8:3","creation_token":"ledger:7:2","generation":7,"state":"active","created_at":1}"#;

    fn read(raw: Vec<u8>) -> Result<Option<BucketOwnerRecord>> {
        read_active_owner(TableId(9), "ledger", |req| {
            assert_eq!(req.table_id, TableId(9));
            assert!(req.consistent_read);
            assert_eq!(req.key.pk, KeyScalar::String("other".into()));
            assert_eq!(
                req.key.sk,
                Some(KeyScalar::String("authz-bucket-owner/v1/s3/ledger".into()))
            );
            assert_eq!(req.projection_expr.as_deref(), Some("val"));
            Ok(GetItemResp {
                item: Some([("val".into(), AttributeValue::B(raw))].into()),
            })
        })
    }

    #[test]
    fn historical_owner_and_exact_instance() -> Result<()> {
        let owner = read(HISTORICAL.as_bytes().to_vec())?.ok_or(Error::NotFound)?;
        assert_eq!(
            serde_json::to_string(&owner).map_err(Error::backend)?,
            HISTORICAL
        );
        let instance = BucketInstance {
            dataset: model::DatasetId(8),
            revision: 3,
            owner_generation: 7,
        };
        assert_eq!(
            owner.clone().verified("ledger", instance),
            Some(("acme".to_owned(), instance))
        );
        for stale in [
            BucketInstance {
                dataset: model::DatasetId(7),
                ..instance
            },
            BucketInstance {
                revision: 2,
                ..instance
            },
            BucketInstance {
                owner_generation: 6,
                ..instance
            },
        ] {
            assert!(owner.clone().verified("ledger", stale).is_none());
        }
        for token in ["ledger:6:2", "other:7:2", "ledger:07:2", "ledger:7:0"] {
            let mut invalid = owner.clone();
            invalid.creation_token = Some(token.into());
            assert!(invalid.verified("ledger", instance).is_none());
        }
        for state in ["creating", "deleting"] {
            assert!(read(HISTORICAL.replace("active", state).into_bytes())?.is_none());
        }
        Ok(())
    }

    #[test]
    fn publication_is_validated_before_redaction() -> Result<()> {
        let mut row: serde_json::Value =
            serde_json::from_str(HISTORICAL).map_err(Error::backend)?;
        let id = [3u8; 16];
        row["publication"] =
            json!({"incarnation":id,"closing":4,"holders":[{"admission":id,"session":id}]});
        let view = read(row.to_string().into_bytes())?.ok_or(Error::NotFound)?;
        assert_eq!(
            serde_json::to_string(&view).map_err(Error::backend)?,
            HISTORICAL
        );
        row["publication"]["holders"][0]["session"] = json!([0]);
        assert!(read(row.to_string().into_bytes()).is_err());
        row["publication"] = json!({"incarnation":id,"holders":[],"unknown":true});
        assert!(read(row.to_string().into_bytes()).is_err());
        let mut raw = HISTORICAL.as_bytes().to_vec();
        raw.resize(MAX_AUTHZ_RECORD_BYTES, b' ');
        assert!(read(raw.clone())?.is_some());
        raw.push(b' ');
        assert!(read(raw).is_err());
        assert!(matches!(
            read_active_owner(TableId(9), "ledger", |_| Err(Error::Unauthorized)),
            Err(Error::Unauthorized)
        ));
        Ok(())
    }
}
