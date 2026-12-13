//! Container lifecycle values; implementations own their transactions and admission.
use model::{DatasetId, Result};
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Bucket,
    Share,
}
impl Kind {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Bucket => "bucket",
            Self::Share => "share",
        }
    }
}
/// Durable retirement records fence their dataset before any destructive owner work.
pub const RETIRE_RECORD_PREFIX: &str = "retire/";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetireKind {
    Bucket,
    Registry,
    Share,
}

impl RetireKind {
    pub const ALL: [Self; 3] = [Self::Bucket, Self::Registry, Self::Share];

    pub fn prefix(self) -> &'static str {
        match self {
            Self::Bucket => Kind::Bucket.prefix(),
            Self::Registry => "registry",
            Self::Share => Kind::Share.prefix(),
        }
    }

    pub fn record_key(self, dataset: u64) -> String {
        format!("{RETIRE_RECORD_PREFIX}{}/{dataset}", self.prefix())
    }

    pub fn decode_record_key(key: &str) -> Result<DatasetId> {
        let suffix = key
            .strip_prefix(RETIRE_RECORD_PREFIX)
            .ok_or_else(|| model::Error::corruption("invalid retirement record key"))?;
        let (kind, id) = suffix
            .split_once('/')
            .ok_or_else(|| model::Error::corruption("invalid retirement record key"))?;
        let dataset = id
            .parse::<u64>()
            .map_err(|_| model::Error::corruption("invalid retirement dataset key"))?;
        let kind = match kind {
            "bucket" => Self::Bucket,
            "registry" => Self::Registry,
            "share" => Self::Share,
            _ => return Err(model::Error::corruption("invalid retirement record kind")),
        };
        if kind.record_key(dataset) != key {
            return Err(model::Error::corruption(
                "noncanonical retirement record key",
            ));
        }
        Ok(DatasetId(dataset))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Container {
    pub kind: Kind,
    pub name: String,
    pub id: String,
    pub dataset: u64,
    pub revision: u64,
    pub slot: u32,
    pub read_only: bool,
    /// Optional creation token persisted with the container to bind external ownership records to
    /// the exact creation reservation that published this catalog instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_token: Option<String>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    pub kind: Kind,
    pub name: String,
    #[serde(default)]
    pub read_only: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: Option<u32>,
    #[serde(default)]
    pub creation_token: Option<String>,
}
/// The incarnation and guard are issued together. Keep the guard through use.
pub struct BucketAdmission {
    pub instance: BucketInstance,
    pub guard: Box<dyn Send + Sync>,
}

/// Control and admission directory for buckets and file shares.
///
/// Implementations own lifecycle transactions, active-container bounds, and per-dataset
/// lease tracking. Callers hold the guard returned by [`Directory::enter`] until request
/// completion so closing or deleted containers reject new work cleanly, and lookups for
/// missing containers return [`model::Error::NotFound`].
pub trait Directory: Send + Sync {
    fn bucket_instance(&self, name: &str) -> Result<BucketInstance> {
        let mut matches = self
            .containers(Kind::Bucket)?
            .into_iter()
            .filter(|c| c.name == name && c.kind == Kind::Bucket);
        let c = matches.next().ok_or(model::Error::NotFound)?;
        if matches.next().is_some() {
            return Err(model::Error::Unauthorized);
        }
        Ok(c.bucket_instance())
    }
    /// Remote implementations coalesce the guard with name resolution.
    fn admit_bucket(&self, name: &str) -> Result<BucketAdmission> {
        let instance = self.bucket_instance(name)?;
        let guard = self.enter(instance.dataset)?;
        if self.bucket_instance(name)? != instance {
            return Err(model::Error::Conflict(
                "bucket changed during admission".into(),
            ));
        }
        Ok(BucketAdmission { instance, guard })
    }
    /// Bounded by the service's fixed active-container limit.
    fn containers(&self, kind: Kind) -> Result<Vec<Container>>;
    fn create(&self, request: Create) -> Result<Container>;
    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()>;
    /// Hold through request completion; implementations must reject closing resources.
    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>>;
    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.containers(Kind::Bucket)?
            .into_iter()
            .find(|c| c.name == name)
            .map(|c| DatasetId(c.dataset))
            .ok_or(model::Error::NotFound)
    }
}

/// Lifecycle admission queries protocol-owned indexes through this port, never protocol records.
pub trait UploadActivity: Send + Sync {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct BucketInstance {
    pub dataset: DatasetId,
    pub revision: u64,
}
impl BucketInstance {
    pub fn id(self) -> String {
        format!("{}:{}", self.dataset.0, self.revision)
    }
}
impl Container {
    pub fn bucket_instance(&self) -> BucketInstance {
        BucketInstance {
            dataset: DatasetId(self.dataset),
            revision: self.revision,
        }
    }
    /// Stable S3 ownership identity across deletion and same-name recreation.
    pub fn bucket_instance_id(&self) -> String {
        self.bucket_instance().id()
    }
}

#[cfg(feature = "table")]
pub mod ownership {
    use super::Container;
    use crate::table::{GetItemReq, GetItemResp, PlatformTableEnsurePort, TransactWriteAction};
    use model::Result;
    use std::sync::Arc;

    type OwnerRead = dyn Fn(&GetItemReq) -> Result<GetItemResp> + Send + Sync;

    /// Trusted owner-side reads. A stack publisher supplies settled point reads.
    pub struct OwnerSource {
        pub schema: Arc<dyn PlatformTableEnsurePort>,
        pub read: Arc<OwnerRead>,
    }

    /// Internal planning only. The caller co-commits the returned conditional
    /// action with the deployment receipt. No action is accepted over RPC.
    pub trait BucketOwnership: Send + Sync {
        fn activate(
            &self,
            source: OwnerSource,
            bucket: &Container,
            account: &str,
        ) -> Result<(String, TransactWriteAction)>;
        fn remove(
            &self,
            source: OwnerSource,
            bucket: &Container,
            account: &str,
        ) -> Result<Vec<TransactWriteAction>>;
    }

    #[derive(Clone, Debug, serde::Serialize)]
    pub struct PolicyWrite {
        pub parent_id: String,
        pub expected_revision: Option<u64>,
        pub document: Option<String>,
    }

    /// Implemented by the trusted S3 adapter. Authorization is repeated on replay.
    pub trait BucketPolicy: Send + Sync {
        fn authorize(
            &self,
            principal: &crate::authz::Principal,
            bucket: &Container,
            action: &str,
        ) -> Result<()>;
        fn actions(
            &self,
            source: OwnerSource,
            bucket: &Container,
            principal: &crate::authz::Principal,
            write: &PolicyWrite,
        ) -> Result<Vec<TransactWriteAction>>;
    }
}
