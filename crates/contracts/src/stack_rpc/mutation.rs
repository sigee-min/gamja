//! Public service requests carry intent only. A lease authenticates an attempt,
//! never the identity of a create. No policy conditions travel in this header.
use super::{Lease, StackTarget};
use crate::{
    iam_actions::{dynamodb, kvstore, lambda, rds_data, s3, sqs},
    public_api::ServiceId,
    validation::validate_segment_id,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
enum Rev {
    Never,
    NonZero,
    AllowZero,
    AlwaysZero,
}

macro_rules! define_kinds {
    ($( $(#[$doc:meta])* $v:ident: $svc:ident, $rev:ident $(, $mo:ident)?
        { $($p:ident => $perm:expr),+ $(,)? }; )+) => {
        #[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub enum Kind {
            $( $(#[$doc])* $v, )+
        }
        impl Kind {
            fn meta(self) -> (ServiceId, Rev, bool) {
                match self {
                    $( Self::$v => (ServiceId::$svc, Rev::$rev, define_kinds!(@flag $($mo)?)), )+
                }
            }
            fn permission(self, action: &Action) -> Result<&'static str> {
                match self {
                    $( Self::$v => match action {
                        Action::DisableRetain(_) => if self == Kind::AutoIndex { Ok(s3::PUT_BUCKET_AUTO_INDEX) } else { Err(Error::Unauthorized) },
                        $( define_kinds!(@act $p) => $perm, )+ }, )+
                }
            }
            pub fn iam_read_permission(self) -> Result<&'static str> {
                if self.meta().0 == ServiceId::Iam {
                    self.permission(&Action::Recover)
                } else {
                    Err(Error::Unauthorized)
                }
            }
        }
    };
    (@flag main_only) => { true };
    (@flag) => { false };
    (@act create) => { Action::Create };
    (@act update) => { Action::Update(_) };
    (@act delete) => { Action::Delete(_) };
    (@act recover) => { Action::Recover };
    (@act write) => { Action::Create | Action::Update(_) };
    (@act any) => { _ };
}

define_kinds! {
    Bucket: S3, Never {
        create => Ok(s3::CREATE_BUCKET), update => Err(Error::FeatureNotActive),
        delete => Ok(s3::DELETE_BUCKET), recover => Ok(s3::GET_BUCKET_LOCATION) };
    BucketPolicy: S3, NonZero { write => Ok(s3::PUT_BUCKET_POLICY),
        delete => Ok(s3::DELETE_BUCKET_POLICY), recover => Ok(s3::GET_BUCKET_POLICY) };
    Table: DynamoDb, AllowZero {
        create => Ok(dynamodb::CREATE_TABLE), update => Ok(dynamodb::UPDATE_TABLE),
        delete => Ok(dynamodb::DELETE_TABLE), recover => Ok(dynamodb::DESCRIBE_TABLE) };
    Queue: Sqs, NonZero {
        create => Ok(sqs::CREATE_QUEUE), update => Ok(sqs::SET_QUEUE_ATTRIBUTES),
        delete => Ok(sqs::DELETE_QUEUE), recover => Ok(sqs::GET_QUEUE_ATTRIBUTES) };
    Function: Lambda, Never {
        create => Ok(lambda::CREATE_FUNCTION), update => Ok(lambda::UPDATE_FUNCTION_CONFIGURATION),
        delete => Ok(lambda::DELETE_FUNCTION), recover => Ok(lambda::GET_FUNCTION) };
    /// The code subresource requires a different Lambda permission.
    FunctionCode: Lambda, Never {
        update => Ok(lambda::UPDATE_FUNCTION_CODE), any => Err(Error::FeatureNotActive) };
    EventSourceMapping: Lambda, Never {
        create => Ok(lambda::CREATE_EVENT_SOURCE_MAPPING),
        update => Ok(lambda::UPDATE_EVENT_SOURCE_MAPPING),
        delete => Ok(lambda::DELETE_EVENT_SOURCE_MAPPING),
        recover => Ok(lambda::GET_EVENT_SOURCE_MAPPING) };
    IamPolicy: Iam, NonZero { create => Ok("iam:CreatePolicy"), update => Ok("iam:UpdatePolicy"),
        delete => Ok("iam:DeletePolicy"), recover => Ok("iam:GetPolicy") };
    IamRole: Iam, NonZero { create => Ok("iam:CreateRole"), update => Ok("iam:UpdateRole"),
        delete => Ok("iam:DeleteRole"), recover => Ok("iam:GetRole") };
    RdbDatabase: RdsData, NonZero, main_only { any => Ok(rds_data::EXECUTE_STATEMENT) };
    RdbRole: RdsData, NonZero, main_only { any => Ok(rds_data::EXECUTE_STATEMENT) };
    KvCluster: Kvstore, NonZero, main_only {
        create => Ok(kvstore::CREATE_CLUSTER), update => Ok(kvstore::MODIFY_CLUSTER),
        delete => Ok(kvstore::DELETE_CLUSTER), recover => Ok(kvstore::DESCRIBE_CLUSTERS) };
    AutoIndex: S3, NonZero {
        recover => Ok(s3::GET_BUCKET_AUTO_INDEX), any => Ok(s3::PUT_BUCKET_AUTO_INDEX) };
    Trigger: S3, AlwaysZero {
        write => Ok(s3::PUT_BUCKET_NOTIFICATION), any => Err(Error::Unauthorized) };
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    Create,
    Update(String),
    DisableRetain(String),
    Delete(String),
    Recover,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MutationContext {
    pub target: StackTarget,
    pub lease: Lease,
    pub kind: Kind,
    pub logical: String,
    pub name: String,
    pub action: Action,
    pub expected_revision: Option<u64>,
    pub operation_id: String,
    pub dependencies: BTreeMap<String, String>,
    /// During recovery this is the original create payload digest.
    pub payload: [u8; 32],
}

impl MutationContext {
    pub fn retains_index(&self) -> bool {
        matches!(self.action, Action::DisableRetain(_))
            || (self.kind == Kind::AutoIndex && self.dependencies.contains_key("targetTable"))
    }

    pub fn disable_index(bucket: &str) -> crate::auto_rag::PutBucketAutoIndexReq {
        crate::auto_rag::PutBucketAutoIndexReq {
            bucket: bucket.into(),
            enabled: false,
            provider_id: None,
            target_table: None,
            sparse_bm25: None,
            include_prefixes: None,
            include_suffixes: None,
            max_object_bytes: None,
        }
    }

    /// Check the same signed parent at gateway admission and at the catalog owner.
    pub fn check_bucket_binding(&self, instance: crate::containers::BucketInstance) -> Result<()> {
        let id = instance.id();
        if instance.owner_generation == 0
            || instance.revision == 0
            || self.dependencies.get("bucket") != Some(&id)
            || (matches!(self.kind, Kind::AutoIndex | Kind::Trigger)
                && self.dependencies.get("bucketGeneration")
                    != Some(&instance.owner_generation.to_string()))
            || matches!(&self.action, Action::Delete(other) | Action::Update(other) | Action::DisableRetain(other) if other != &id)
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    pub fn service(&self) -> ServiceId {
        self.kind.meta().0
    }

    pub fn permission(&self) -> Result<&'static str> {
        self.kind.permission(&self.action)
    }

    pub fn validate_shape(&self) -> Result<()> {
        let (service, revision, main_only) = self.kind.meta();
        self.permission()?;
        self.target.validate_target()?;
        if main_only && self.target.target != "main" {
            return Err(Error::Unauthorized);
        }
        validate_segment_id(&self.target.account)?;
        validate_segment_id(&self.name)?;
        if self.kind == Kind::RdbRole {
            let (db, role) = self.logical.split_once(':').ok_or(Error::Unauthorized)?;
            validate_segment_id(db)?;
            validate_segment_id(role)?;
        } else {
            validate_segment_id(&self.logical)?;
        }
        model::hex::decode_array_lower::<32>(&self.operation_id, "invalid operation id")?;
        if service == ServiceId::RdsData {
            validate_segment_id(
                self.dependencies
                    .get("cluster")
                    .ok_or(Error::Unauthorized)?,
            )?;
        }
        let is_mutation = matches!(
            self.action,
            Action::Update(_) | Action::Delete(_) | Action::DisableRetain(_)
        );
        if self.retains_index() {
            let id = match &self.action {
                Action::DisableRetain(id) | Action::Update(id) => id,
                _ => return Err(Error::Unauthorized),
            };
            if self.dependencies.len() != 5
                || self.dependencies.get("bucket") != Some(id)
                || !self.dependencies.contains_key("incarnation")
                || !self.dependencies.contains_key("bucketGeneration")
                || !self.dependencies.contains_key("targetTable")
                || !self.dependencies.contains_key("generation")
                || self.payload
                    != ChunkId::from_bytes(
                        &serde_json::to_vec(&Self::disable_index(&self.name))
                            .map_err(Error::backend)?,
                    )
                    .0
            {
                return Err(Error::Unauthorized);
            }
        }
        if matches!(self.kind, Kind::Function | Kind::FunctionCode)
            && self.dependencies.contains_key("RevisionId") != is_mutation
        {
            return Err(Error::Unauthorized);
        }
        if self.kind == Kind::EventSourceMapping
            && (!self.dependencies.contains_key("sourceArn")
                || (if matches!(self.action, Action::Delete(_)) {
                    self.dependencies.len() != 1
                } else {
                    !self.dependencies.contains_key("functionId")
                })
                || matches!(&self.action, Action::Update(uuid) | Action::Delete(uuid)
                    if !super::function::valid_esm_uuid(uuid)))
        {
            return Err(Error::Unauthorized);
        }
        let rev_ok = match (revision, self.expected_revision) {
            (Rev::Never, None) | (Rev::AlwaysZero, Some(_)) => true,
            (Rev::NonZero, Some(1..)) | (Rev::AllowZero, Some(_)) => is_mutation,
            (Rev::NonZero | Rev::AllowZero, None) => !is_mutation,
            _ => false,
        };
        if !rev_ok
            || self.lease.token.trim().is_empty()
            || self.lease.holder.trim().is_empty()
            || self.lease.expires_at_ms == 0
            || self
                .dependencies
                .iter()
                .any(|(k, v)| k.trim().is_empty() || v.trim().is_empty())
            || matches!(&self.action, Action::Update(id) | Action::Delete(id) if id.trim().is_empty())
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    pub fn encode(&self, body: &[u8]) -> Result<String> {
        self.validate_shape()?;
        if self.action != Action::Recover && self.payload != ChunkId::from_bytes(body).0 {
            return Err(Error::Unauthorized);
        }
        Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(self).map_err(Error::backend)?))
    }

    pub fn decode(raw: &str, body: &[u8]) -> Result<Self> {
        let bytes = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| Error::Unauthorized)?;
        let context: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Unauthorized)?;
        // Reject ignored nested fields and duplicate dependency bindings.
        if context.encode(body)? != raw {
            return Err(Error::Unauthorized);
        }
        Ok(context)
    }

    /// Stable across reauthorization, lease changes, and read-only recovery.
    pub fn intent_digest(&self) -> Result<[u8; 32]> {
        let action = if self.action == Action::Recover {
            &Action::Create
        } else {
            &self.action
        };
        let bytes = serde_json::to_vec(&(
            &self.target,
            self.kind,
            &self.logical,
            &self.name,
            action,
            self.expected_revision,
            &self.dependencies,
            self.payload,
        ))
        .map_err(Error::backend)?;
        Ok(ChunkId::from_bytes(&bytes).0)
    }
}

use crate::{
    shield::{SHIELD_QUARANTINE_REVISION_ATTR, quarantine_revision_key},
    table::{
        AttributeValue, ConditionExpr, EnsurePlatformTableSpec, KeyScalar, TableId, TableKey,
        TransactWriteAction as Write,
        platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec,
            shield_quarantine_spec,
        },
    },
};

/// Both writer paths and the publication coordinator use these exact rows.
pub const WORKLOAD_CONTROL: &str = "WORKLOAD_OIDC_REVISION";
pub const DIRECTORY_CONTROL: &str = "SCIM_LOOKUP#META";
pub const DIRECTORY_READY: &str = "INDEX_V1";
pub const DIRECTORY_REVISION: &str = "DIRECTORY_REVISION";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct OperatorEpochs {
    issuer_payload: String,
    directory: String,
}

impl OperatorEpochs {
    fn validate(&self) -> Result<()> {
        if self.issuer_payload.is_empty()
            || self.issuer_payload.len() > 128
            || self.directory.len() != 32
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

/// Captured before credential resolution. Never part of stable intent or decoded
/// from a public request. The storage owner resolves every physical table.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochGuards {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operator: Option<OperatorEpochs>,
    policy: Option<u64>,
    resource: Option<u64>,
    credentials: Option<u64>,
    quarantine: Option<u64>,
    deadline: u64,
    /// Strictly larger competing deadline when `deadline` is solely the
    /// whole-second evidence window for a stack-bound IAM publication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    competing_deadline: Option<u64>,
}

/// A publication writes the operation receipt and the deployment header CAS.
pub const PUBLICATION_REGISTRY_ITEMS: usize = 2;

impl EpochGuards {
    const EPOCH_ITEMS: usize = 3;
    /// Reserve all epoch predicates plus quarantine when no owner write covers an epoch.
    pub const MAX_CHECKS: usize = Self::EPOCH_ITEMS + 1;

    /// A fresh publication deadline cannot authorize a lookup made under a different epoch.
    pub fn same_authority(&self, other: &Self) -> bool {
        self.operator == other.operator
            && self.policy == other.policy
            && self.resource == other.resource
            && self.credentials == other.credentials
            && self.quarantine == other.quarantine
    }

    pub fn policy_advance(&self) -> Result<u64> {
        self.policy
            .unwrap_or_default()
            .checked_add(1)
            .ok_or(Error::Unauthorized)
    }

    pub(super) fn policy_revision(&self) -> Option<[u8; 32]> {
        self.policy.map(|n| ChunkId::from_bytes(&n.to_be_bytes()).0)
    }

    pub(super) fn resource_revision(&self) -> Option<[u8; 32]> {
        self.resource
            .map(|n| ChunkId::from_bytes(&n.to_be_bytes()).0)
    }

    pub fn resource_advance(&self) -> Result<(u64, u64)> {
        let revision = self
            .resource
            .unwrap_or_default()
            .checked_add(1)
            .ok_or(Error::Unauthorized)?;
        Ok((
            revision,
            self.policy.unwrap_or_default().saturating_add(revision),
        ))
    }

    pub fn new(
        policy: Option<u64>,
        resource: Option<u64>,
        credentials: Option<u64>,
        quarantine: Option<u64>,
        deadline: u64,
    ) -> Result<Self> {
        if [policy, resource, credentials, quarantine].contains(&Some(u64::MAX)) {
            return Err(Error::Unauthorized);
        }
        Ok(Self {
            operator: None,
            policy,
            resource,
            credentials,
            quarantine,
            deadline,
            competing_deadline: None,
        })
    }

    pub fn with_competing_deadline(mut self, competing: u64) -> Self {
        if self.deadline != 0 && self.deadline < competing {
            self.competing_deadline = Some(competing);
        }
        self
    }

    /// Returns the tightest competing deadline iff `self.deadline` is strictly
    /// bounded by the whole-second evidence window alone (never a tie or shorter
    /// lease, sync, or credential deadline).
    pub fn sole_second_boundary_deadline(&self, lease_deadline: u64) -> Option<u64> {
        let competing = self.competing_deadline?.min(lease_deadline);
        (self.deadline != 0 && self.deadline < competing).then_some(competing)
    }

    pub fn is_sole_second_boundary_expiry(&self, now_ms: u64, lease_deadline: u64) -> bool {
        now_ms != 0
            && now_ms >= self.deadline
            && self
                .sole_second_boundary_deadline(lease_deadline)
                .is_some_and(|competing| now_ms < competing)
    }

    pub fn with_operator(mut self, issuer_payload: String, directory: String) -> Result<Self> {
        let epochs = OperatorEpochs {
            issuer_payload,
            directory,
        };
        epochs.validate()?;
        self.operator = Some(epochs);
        Ok(self)
    }

    pub fn is_operator(&self) -> bool {
        self.operator.is_some()
    }

    /// Return the original plan with exactly one predicate per key. Never
    /// replace a participant condition or send a second action on its epoch.
    pub fn guard(
        &self,
        mut plan: Vec<Write>,
        lease_deadline: u64,
        mut resolve: impl FnMut(EnsurePlatformTableSpec) -> Result<TableId>,
    ) -> Result<(Vec<Write>, u64)> {
        let epochs: [_; Self::EPOCH_ITEMS] = [
            (auth_policies_spec(), "epoch", self.policy),
            (auth_resource_policies_spec(), "epoch", self.resource),
            (auth_sessions_spec(), "revocation_epoch", self.credentials),
        ];
        for (spec, sort, value) in epochs {
            let table_id = resolve(spec)?;
            let key = TableKey {
                pk: KeyScalar::String("meta".into()),
                sk: Some(KeyScalar::String(sort.into())),
            };
            let condition = match value {
                Some(n) => crate::containers::ownership::revision_condition(ChunkId::from_bytes(
                    &n.to_be_bytes(),
                )),
                None => ConditionExpr {
                    expression: "attribute_not_exists(pk)".into(),
                    expr_attr_names: Default::default(),
                    expr_attr_values: Default::default(),
                },
            };
            let mut covered = false;
            for action in plan.iter().filter(|op| op.table_id() == table_id) {
                match action {
                    Write::Put {
                        item,
                        condition: existing,
                        ..
                    } if item.get("pk") == Some(&key.pk.to_attribute_value())
                        && item.get("sk")
                            == key.sk.as_ref().map(KeyScalar::to_attribute_value).as_ref() =>
                    {
                        if covered || existing.as_ref() != Some(&condition) {
                            return Err(Error::Unauthorized);
                        }
                        covered = true;
                    }
                    Write::ConditionCheck { key: other, .. }
                    | Write::Delete { key: other, .. }
                    | Write::Update { key: other, .. }
                        if other == &key =>
                    {
                        return Err(Error::Unauthorized);
                    }
                    _ => {}
                }
            }
            if !covered {
                plan.push(Write::ConditionCheck {
                    table_id,
                    key,
                    condition,
                });
            }
        }
        let table_id = resolve(shield_quarantine_spec())?;
        if plan.iter().any(|op| op.table_id() == table_id) {
            return Err(Error::Unauthorized);
        }
        let condition = match self.quarantine {
            None => ConditionExpr {
                expression: "attribute_not_exists(#scope)".into(),
                expr_attr_names: [("#scope".into(), "scope".into())].into(),
                expr_attr_values: Default::default(),
            },
            Some(n) => ConditionExpr {
                expression: "#revision = :revision".into(),
                expr_attr_names: [("#revision".into(), SHIELD_QUARANTINE_REVISION_ATTR.into())]
                    .into(),
                expr_attr_values: [(":revision".into(), AttributeValue::N(n.to_string()))].into(),
            },
        };
        plan.push(Write::ConditionCheck {
            table_id,
            key: quarantine_revision_key(),
            condition,
        });
        if let Some(operator) = &self.operator {
            operator.validate()?;
            let issuer = resolve(crate::table::platform_specs::idp_oidc_spec())?;
            let directory = resolve(crate::table::platform_specs::idp_directory_spec())?;
            if issuer == directory
                || plan
                    .iter()
                    .any(|op| op.table_id() == issuer || op.table_id() == directory)
            {
                return Err(Error::Unauthorized);
            }
            for (table_id, pk, sk, attr, value) in [
                (
                    issuer,
                    WORKLOAD_CONTROL,
                    WORKLOAD_CONTROL,
                    "payload",
                    operator.issuer_payload.as_str(),
                ),
                (
                    directory,
                    DIRECTORY_CONTROL,
                    DIRECTORY_REVISION,
                    "payload",
                    operator.directory.as_str(),
                ),
                (directory, DIRECTORY_CONTROL, DIRECTORY_READY, "v", "1"),
            ] {
                plan.push(Write::ConditionCheck {
                    table_id,
                    key: TableKey {
                        pk: KeyScalar::String(pk.into()),
                        sk: Some(KeyScalar::String(sk.into())),
                    },
                    condition: ConditionExpr {
                        expression: "#val = :expected".into(),
                        expr_attr_names: [("#val".into(), attr.into())].into(),
                        expr_attr_values: [(":expected".into(), AttributeValue::S(value.into()))]
                            .into(),
                    },
                });
            }
        }
        if plan.len() + PUBLICATION_REGISTRY_ITEMS > crate::table::MAX_TRANSACT_WRITE_ITEMS {
            return Err(Error::ResourceExhausted(
                "stack publication exceeds transaction capacity".into(),
            ));
        }
        Ok((plan, lease_deadline.min(self.deadline)))
    }
}

// Private service RPC envelope. The mTLS route determines which service can
// forward an evaluation. No IAM principal or arbitrary write is decoded.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evaluated<C = MutationContext> {
    pub session: super::publication::SigningSession,
    pub account: String,
    pub arn: String,
    pub userid: String,
    pub region: String,
    pub context: C,
    pub guards: EpochGuards,
}

#[derive(Serialize, Deserialize)]
pub enum Effect {
    InspectBucket,
    Bucket(Box<super::bucket::Projection>),
    CreateQueue {
        attributes: BTreeMap<String, String>,
        tags: BTreeMap<String, String>,
    },
    SetQueueAttributes(BTreeMap<String, String>),
    CreateTable {
        spec: Box<crate::table::TableSpec>,
        partitions: usize,
    },
    Stream(crate::table::TableSchemaUpdate),
    Delete,
    Recover,
    InspectReceipt,
    Iam(Box<super::iam::Projection>),
    Function(Box<super::function::Projection>),
    EventSourceMapping(Box<super::function::EsmProjection>),
    RecoverEsm(String),
    KvCluster(Vec<u8>),
    RdbChallenge {
        admin: String,
    },
    Rdb(Box<super::rdb::Admission>),
    Notification(Box<crate::notification::BucketNotificationConfig>),
    AutoIndex(Box<crate::auto_rag::PutBucketAutoIndexReq>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceCall {
    pub evaluation: Evaluated,
    pub effect: Effect,
}

#[derive(Serialize, Deserialize)]
pub enum ServiceReply {
    Candidate(crate::containers::Container),
    Missing,
    Published(String),
    Recovered {
        incarnation: String,
        revision: u64,
        binding: LiveBinding,
    },
    BucketNotEmpty,
    RdbChallenge {
        salt: String,
        iterations: u32,
        nonce: [u8; 32],
    },
    RdbState {
        catalog: Option<super::rdb::Catalog>,
        incarnation: Option<String>,
        revision: Option<u64>,
        applied: Option<super::rdb::PasswordVersion>,
    },
    /// Read-only planning result. No publication or receipt was attempted.
    FunctionCodeDigest(String),
    PublishedFunction {
        incarnation: String,
        code_sha256: String,
    },
    RecoveredFunction {
        /// Original S3 create pin confirmed by the receipt. The live
        /// revision below can have advanced since that publication.
        code_sha256: Option<String>,
        incarnation: String,
        arn: String,
        revision_id: String,
    },
    /// Private mTLS signal for stack-bound IAM publication: proven whole-second
    /// evidence-window expiry with confirmed no-effect abort. Never returned to
    /// public clients.
    SecondBoundaryExpired,
}

#[derive(Serialize, Deserialize)]
pub enum LiveBinding {
    Bucket {
        generation: u64,
    },
    Queue {
        url: String,
        arn: String,
    },
    Table(Box<crate::table::TableSchema>),
    Iam {
        arn: String,
    },
    KvCluster {
        arn: String,
    },
    EventSourceMapping {
        source_arn: String,
        function_arn: String,
    },
}

/// Both operations travel over the existing service-specific mTLS route.
#[derive(Serialize, Deserialize)]
pub enum PublicationRequest<P = ServiceCall> {
    Publish(P),
    ObserveFunction(Box<Evaluated<super::function::Observe>>),
    ObserveIam(Box<Evaluated<super::iam::Observe>>),
}

pub trait ServiceOwner: Send + Sync {
    fn observe_function(
        &self,
        _read: Evaluated<super::function::Observe>,
    ) -> Result<Option<super::function::LiveRow>> {
        Err(Error::Unauthorized)
    }

    fn observe_iam(
        &self,
        _read: Evaluated<super::iam::Observe>,
    ) -> Result<Option<super::iam::Observation<Vec<u8>>>> {
        Err(Error::Unauthorized)
    }

    fn execute(&self, request: ServiceCall) -> Result<ServiceReply>;
}

impl EpochGuards {
    pub fn check_deadline(&self, clock: &dyn model::time::Clock) -> Result<()> {
        if clock.now_ms() >= self.deadline
            || [
                self.policy,
                self.resource,
                self.credentials,
                self.quarantine,
            ]
            .contains(&Some(u64::MAX))
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

#[test]
fn serialized_deadline_resamples_the_verifying_clock() -> Result<()> {
    struct Fixed(u64);
    impl model::time::Clock for Fixed {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }
    let proof = EpochGuards::new(Some(1), Some(2), None, None, 1000)?;
    let bytes = super::encode(&proof)?;
    let restored: EpochGuards = super::decode(&bytes)?;
    restored.check_deadline(&Fixed(999))?;
    assert!(matches!(
        restored.check_deadline(&Fixed(1000)),
        Err(Error::Unauthorized)
    ));
    assert_eq!(super::encode(&restored)?, bytes);
    Ok(())
}

#[test]
fn storage_stack_service_and_permission_are_kind_bound() -> Result<()> {
    let mut c = MutationContext {
        target: StackTarget {
            account: "tenant".into(),
            stack: "demo".into(),
            target: "main".into(),
        },
        lease: Lease {
            holder: "worker".into(),
            token: "lease".into(),
            expires_at_ms: 1,
        },
        kind: Kind::KvCluster,
        logical: "cache".into(),
        name: "cache".into(),
        action: Action::Create,
        expected_revision: None,
        operation_id: "00".repeat(32),
        dependencies: BTreeMap::new(),
        payload: ChunkId::from_bytes(b"{}").0,
    };
    assert_eq!(c.service().sigv4_name(), "kvstore");
    for (action, permission, revision) in [
        (Action::Create, kvstore::CREATE_CLUSTER, None),
        (Action::Recover, kvstore::DESCRIBE_CLUSTERS, None),
        (
            Action::Update("physical".into()),
            kvstore::MODIFY_CLUSTER,
            Some(1),
        ),
        (
            Action::Delete("physical".into()),
            kvstore::DELETE_CLUSTER,
            Some(1),
        ),
    ] {
        c.action = action;
        c.expected_revision = revision;
        c.validate_shape()?;
        assert_eq!(c.permission()?, permission);
    }
    for kind in [Kind::RdbDatabase, Kind::RdbRole] {
        c.kind = kind;
        if kind == Kind::RdbRole {
            c.logical = "db:app".into();
        }
        c.dependencies.clear();
        assert!(c.validate_shape().is_err());
        c.dependencies.insert("cluster".into(), "db".into());
        assert_eq!(c.service(), ServiceId::RdsData);
        assert_eq!(c.permission()?, rds_data::EXECUTE_STATEMENT);
        let raw = c.encode(b"{}")?;
        assert!(MutationContext::decode(&raw, b"[]").is_err());
        let original = c.intent_digest()?;
        c.dependencies.insert("cluster".into(), "other".into());
        assert_ne!(original, c.intent_digest()?);
    }
    c.action = Action::DisableRetain("physical".into());
    for kind in [Kind::Bucket, Kind::Trigger, Kind::Table, Kind::RdbDatabase] {
        c.kind = kind;
        assert!(c.permission().is_err());
    }
    c.kind = Kind::AutoIndex;
    assert_eq!(c.permission()?, s3::PUT_BUCKET_AUTO_INDEX);
    Ok(())
}
