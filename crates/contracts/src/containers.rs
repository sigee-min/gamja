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
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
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

/// Lifecycle lookups must account for parents temporarily hidden from admission.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum BucketLifecycle {
    /// Only revisions at or below the observed catalog epoch are proven
    /// retired. A stale miss cannot displace a newer Deleting owner.
    Absent {
        retired_through: u64,
    },
    Active(Container),
    Reserved(Container),
}

/// Control and admission directory for buckets and file shares.
///
/// Implementations own lifecycle transactions, active-container bounds, and per-dataset
/// lease tracking. Callers hold the guard returned by [`Directory::enter`] until request
/// completion so closing or deleted containers reject new work cleanly, and lookups for
/// missing containers return [`model::Error::NotFound`].
pub trait Directory: Send + Sync {
    /// Directories with publication reservations must override this lookup.
    /// Only a definitive absence permits recovery to retire ownership.
    fn bucket_lifecycle(&self, name: &str) -> Result<BucketLifecycle> {
        let mut matches = self
            .containers(Kind::Bucket)?
            .into_iter()
            .filter(|c| c.name == name && c.kind == Kind::Bucket);
        let live = matches.next();
        if matches.next().is_some() {
            return Err(model::Error::Unauthorized);
        }
        Ok(live.map_or(
            BucketLifecycle::Absent { retired_through: 0 },
            BucketLifecycle::Active,
        ))
    }

    fn bucket_instance(&self, name: &str) -> Result<BucketInstance> {
        match self.bucket_lifecycle(name)? {
            BucketLifecycle::Active(c) => c.bucket_instance(),
            _ => Err(model::Error::NotFound),
        }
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

mod dataset_id_serde {
    use model::DatasetId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &DatasetId, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_u64(id.0)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<DatasetId, D::Error> {
        u64::deserialize(d).map(DatasetId)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Deserialize, Serialize)]
pub struct BucketInstance {
    #[serde(with = "dataset_id_serde")]
    pub dataset: DatasetId,
    pub revision: u64,
    /// Zero means admission supplied no verifiable owner token. Such an
    /// instance can never select a stored resource policy.
    pub owner_generation: u64,
}

/// The ownership reservation and the catalog share this token format.
pub fn bucket_creation_token(
    bucket: &str,
    generation: u64,
    attempt: u64,
    nonce: [u8; 16],
) -> String {
    format!(
        "{bucket}:{generation:016x}{attempt:016x}{}",
        model::hex::encode(&nonce)
    )
}

pub fn bucket_attempt(bucket: &str, token: &str) -> Result<(u64, u64)> {
    let raw = token
        .strip_prefix(bucket)
        .and_then(|t| t.strip_prefix(':'))
        .filter(|t| {
            t.len() == 64
                && t.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or(model::Error::Unauthorized)?;
    let number = |s: &str| {
        u64::from_str_radix(s, 16)
            .ok()
            .filter(|n| *n != 0)
            .ok_or(model::Error::Unauthorized)
    };
    Ok((number(&raw[..16])?, number(&raw[16..32])?))
}
impl BucketInstance {
    pub fn id(self) -> String {
        format!("{}:{}", self.dataset.0, self.revision)
    }
}
impl Container {
    pub fn bucket_instance(&self) -> Result<BucketInstance> {
        Ok(BucketInstance {
            dataset: DatasetId(self.dataset),
            revision: self.revision,
            owner_generation: match &self.creation_token {
                Some(token) => bucket_attempt(&self.name, token)?.0,
                None => 0,
            },
        })
    }
    pub fn bucket_instance_id(&self) -> String {
        format!("{}:{}", self.dataset, self.revision)
    }
}

#[cfg(feature = "table")]
pub mod ownership {
    mod record;
    use super::Container;
    use crate::table::{GetItemReq, GetItemResp, PlatformTableEnsurePort, TransactWriteAction};
    use model::Result;
    pub use record::*;
    use std::sync::Arc;

    type OwnerRead = dyn Fn(&GetItemReq) -> Result<GetItemResp> + Send + Sync;

    /// Trusted owner-side reads. A stack publisher supplies settled point reads.
    pub struct OwnerSource {
        pub schema: Arc<dyn PlatformTableEnsurePort>,
        pub read: Arc<OwnerRead>,
    }

    // Auth table resolution normally allows provisioning or migration. A stack
    // policy plan may only inspect the existing tables, even on its first read.
    pub struct ExistingPolicyTables(pub Arc<dyn crate::table::PartitionDirectoryPort>);

    impl crate::table::PlatformTableEnsurePort for ExistingPolicyTables {
        fn ensure_platform_tables(
            &self,
            req: &crate::table::EnsurePlatformTablesRequest,
        ) -> Result<crate::table::EnsurePlatformTablesReply> {
            use crate::table::{
                EnsurePlatformTablesReply, EnsuredPlatformTable, TableName,
                platform_specs::{auth_policies_spec, auth_resource_policies_spec},
            };
            use model::Error;
            let changed = || Error::Conflict("bucket publication preimage changed".into());
            req.validate()?;
            let [spec] = req.tables.as_slice() else {
                return Err(changed());
            };
            if spec != &auth_resource_policies_spec() && spec != &auth_policies_spec() {
                return Err(Error::Unauthorized);
            }
            let schema = self
                .0
                .get_table_schema_by_name(&TableName::parse(&spec.name)?)?;
            if !spec.matches_existing(&schema) {
                return Err(changed());
            }
            Ok(EnsurePlatformTablesReply {
                tables: vec![EnsuredPlatformTable {
                    table_id: schema.id,
                    name: schema.name,
                    service: spec.service,
                    created: false,
                }],
            })
        }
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

    pub const BUCKET_OWNER_S3_PREFIX: &str = "authz-bucket-owner/v1/s3/";

    pub fn set_record_value(item: &mut crate::table::Item, value: Vec<u8>) {
        use crate::table::AttributeValue::B;
        item.insert(
            "rev".into(),
            B(model::ChunkId::from_bytes(&value).0.to_vec()),
        );
        item.insert("val".into(), B(value));
    }

    /// Exact revision guard used by auth record writes, including owner closure.
    pub fn revision_condition(rev: model::ChunkId) -> crate::table::ConditionExpr {
        crate::table::ConditionExpr {
            expression: "rev = :rev".into(),
            expr_attr_names: Default::default(),
            expr_attr_values: [(
                ":rev".into(),
                crate::table::AttributeValue::B(rev.0.to_vec()),
            )]
            .into(),
        }
    }

    /// Only a conditional put on this physical owner's exact preimage can
    /// cross the coordination boundary. The policy store owns the value.
    pub struct PolicyClose {
        bucket: String,
        instance: super::BucketInstance,
        action: TransactWriteAction,
    }

    impl PolicyClose {
        pub fn new(
            bucket: &str,
            instance: super::BucketInstance,
            previous: model::ChunkId,
            action: TransactWriteAction,
        ) -> Result<Self> {
            use crate::table::AttributeValue::{B, S};
            let key = bucket_owner_s3_key(bucket);
            if let TransactWriteAction::Put {
                item,
                condition: Some(condition),
                ..
            } = &action
                && item.len() == 6
                && item.get("key_bucket") == Some(&S("all".into()))
                && item.get("pk") == Some(&S("other".into()))
                && item.get("sk") == Some(&S(key.clone()))
                && item.get("full_key") == Some(&S(key))
                && let Some(B(value)) = item.get("val")
                && item.get("rev") == Some(&B(model::ChunkId::from_bytes(value).0.to_vec()))
                && condition == &revision_condition(previous)
            {
                return Ok(Self {
                    bucket: bucket.into(),
                    instance,
                    action,
                });
            }
            Err(model::Error::Unauthorized)
        }

        pub fn into_action(self, bucket: &Container) -> Result<TransactWriteAction> {
            if self.bucket != bucket.name || self.instance != bucket.bucket_instance()? {
                return Err(model::Error::Unauthorized);
            }
            Ok(self.action)
        }

        pub fn table_id(&self) -> crate::table::TableId {
            self.action.table_id()
        }
    }

    /// Coordination never carries final actions or a success receipt.
    pub enum PolicyPlan {
        Close(Box<PolicyClose>),
        Draining,
        Publish(Vec<TransactWriteAction>),
    }

    pub fn publication_pending() -> model::Error {
        model::Error::ResourceExhausted("bucket policy publication pending".into())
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
        ) -> Result<PolicyPlan>;
    }
}

pub fn validate_create(r: &Create) -> Result<()> {
    let name = &r.name;
    if !(3..=63).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || name.starts_with('-')
        || name.ends_with('-')
        || r.mode.is_some_and(|m| m > 0o777)
        || r.creation_token
            .as_deref()
            .is_some_and(|t| t.is_empty() || t.len() > 128 || t.chars().any(char::is_control))
        || (r.kind == Kind::Bucket
            && (r.read_only || r.uid.is_some() || r.gid.is_some() || r.mode.is_some()))
    {
        return Err(model::Error::InvalidArgument(
            "invalid container name or settings".into(),
        ));
    }
    Ok(())
}
