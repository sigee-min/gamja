//! Data drivers share signed dispatch and receipt validation. Each protocol owns
//! its request encoding, observation and explicit field comparison set.
mod bucket;
mod bucket_policy;
mod kv;
mod queue;
mod rdb;
mod table;
#[cfg(test)]
mod tests;
use async_trait::async_trait;
use contracts::{
    authz::Arn,
    headers, iam_actions,
    stack_rpc::{
        self,
        mutation::{Action, Kind, LiveBinding, MutationContext, ServiceReply},
    },
};
use http::{Method, Request};
use serde_json::{Value, json};
use stack::{
    engine::*,
    lower::{MainTarget, TargetResolver},
};
use std::sync::Arc;
use transport::{
    http_client::{Bytes, HttpResponse},
    public_client::{AwsErrorCode, PublicApiError, PublicClient, ServiceId},
};

type Result<T> = std::result::Result<T, DriverError>;
type Wire = Request<Bytes>;

pub struct DriverSet;
impl DriverSet {
    pub fn standard(client: Arc<PublicClient>) -> DriverRegistry {
        let mut registry = DriverRegistry::new();
        for kind in [
            Kind::Bucket,
            Kind::BucketPolicy,
            Kind::Table,
            Kind::Queue,
            Kind::RdbDatabase,
            Kind::RdbRole,
            Kind::KvCluster,
        ] {
            registry.register(Arc::new(Data {
                client: client.clone(),
                kind,
            }));
        }
        registry
    }
}
struct Data {
    client: Arc<PublicClient>,
    kind: Kind,
}

struct Publication<'a> {
    bindings: &'a [DependencyBinding],
    operation: &'a Digest,
    action: Action,
    revision: Option<u64>,
    request: Wire,
}

struct Observation {
    id: PhysicalId,
    revision: u64,
    fields: Value,
    bindings: Vec<DependencyBinding>,
}

impl Observation {
    fn live(self) -> Live {
        Live::Present {
            id: self.id,
            observed: self.fields,
            bindings: self.bindings,
            owned_marker: None,
        }
    }
}
fn invalid() -> DriverError {
    DriverError::failed("missing or inconsistent resource evidence")
}
fn failed(e: impl std::fmt::Display) -> DriverError {
    DriverError::failed(e.to_string())
}

fn api(e: PublicApiError, action: &str, arn: String) -> DriverError {
    use AwsErrorCode::*;
    match &e {
        PublicApiError::Response {
            status: http::StatusCode::FORBIDDEN,
            ..
        }
        | PublicApiError::Response {
            code: AccessDenied | AccessDeniedException,
            ..
        } => DriverError::AccessDenied {
            action: action.into(),
            arn,
        },
        PublicApiError::Response {
            code: BucketNotEmpty,
            ..
        } => DriverError::NotEmpty,
        PublicApiError::Response { code, .. } if code.is_conflict() => DriverError::Conflict,
        _ if e.retryable() => DriverError::retryable(e.to_string()),
        _ => failed(e),
    }
}

fn json_request(service: ServiceId, op: &str, body: Value) -> Result<Wire> {
    Request::post("/")
        .header(
            headers::amz::TARGET,
            service.amz_target(op).ok_or_else(invalid)?,
        )
        .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
        .body(canonical_json_bytes(&body).map_err(failed)?.into())
        .map_err(failed)
}

fn change(path: String, before: &Value, after: &Value, immutable: bool) -> Option<FieldChange> {
    (before != after).then(|| FieldChange {
        path,
        before: before.clone(),
        after: after.clone(),
        immutable,
    })
}

impl Data {
    fn is_rdb(&self) -> bool {
        matches!(self.kind, Kind::RdbRole | Kind::RdbDatabase)
    }
    async fn read(
        &self,
        service: ServiceId,
        req: Wire,
        action: &str,
        arn: String,
    ) -> Result<Option<HttpResponse>> {
        match self.client.call(service, req).await {
            Ok(r) => Ok(Some(r)),
            Err(PublicApiError::Response { code, status })
                if matches!(
                    status,
                    http::StatusCode::NOT_FOUND | http::StatusCode::BAD_REQUEST
                ) && matches!(
                    (action, code),
                    (
                        iam_actions::s3::LIST_BUCKET,
                        AwsErrorCode::NoSuchBucket | AwsErrorCode::NotFound
                    ) | (
                        iam_actions::s3::GET_BUCKET_POLICY,
                        // The S3 directory maps an absent parent to NoSuchKey.
                        AwsErrorCode::NoSuchBucketPolicy
                            | AwsErrorCode::NoSuchBucket
                            | AwsErrorCode::NoSuchKey
                    ) | (
                        iam_actions::sqs::GET_QUEUE_URL,
                        AwsErrorCode::QueueDoesNotExist
                    ) | (
                        iam_actions::kvstore::DESCRIBE_CLUSTERS,
                        AwsErrorCode::NotFound
                    ) | (
                        iam_actions::dynamodb::DESCRIBE_TABLE,
                        AwsErrorCode::ResourceNotFoundException
                    )
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(api(e, action, arn)),
        }
    }
    async fn observe(&self, node: &ResourceNode) -> Result<Option<Observation>> {
        match self.kind {
            Kind::Bucket => bucket::describe(self, node).await,
            Kind::BucketPolicy => bucket_policy::describe(self, node).await,
            Kind::Table => table::describe(self, node).await,
            Kind::KvCluster => kv::describe(self, node).await,
            Kind::Queue => queue::describe(self, node).await,
            _ => Err(invalid()),
        }
    }
    fn request(&self, node: &ResourceNode, action: &Action, account: &str) -> Result<Wire> {
        match self.kind {
            Kind::Bucket => bucket::request(node, action),
            Kind::BucketPolicy => bucket_policy::request(node, action),
            Kind::Table => table::request(node, action),
            Kind::KvCluster => kv::request(node, action),
            Kind::Queue => queue::request(node, action, account),
            _ => Err(invalid()),
        }
    }

    async fn publish(
        &self,
        node: &ResourceNode,
        bindings: &[DependencyBinding],
        operation: &Digest,
        action: Action,
        revision: Option<u64>,
        fence: &dyn MutationFence,
    ) -> Result<ServiceReply> {
        let request = if self.is_rdb() {
            rdb::request(node, &action, bindings)?
        } else {
            self.request(node, &action, &fence.target().account)?
        };
        let recover = action == Action::Recover;
        let response = self
            .dispatch(
                node,
                Publication {
                    request,
                    bindings,
                    operation,
                    action,
                    revision,
                },
                fence,
            )
            .await?;
        if self.is_rdb() {
            return rdb::reply(node, &response.body, recover);
        }
        stack_rpc::decode(&response.body).map_err(failed)
    }

    async fn dispatch(
        &self,
        node: &ResourceNode,
        publication: Publication<'_>,
        fence: &dyn MutationFence,
    ) -> Result<HttpResponse> {
        let Publication {
            bindings,
            operation,
            action,
            revision,
            request,
        } = publication;
        let target = fence.target();
        let create;
        let payload = if action == Action::Recover && !self.is_rdb() {
            create = self.request(node, &Action::Create, &target.account)?;
            create.body()
        } else {
            request.body()
        };
        let dependencies = if self.is_rdb() {
            [("cluster".into(), rdb::cluster(node)?.into())].into()
        } else {
            bindings
                .iter()
                .map(|b| {
                    let key = if self.kind == Kind::BucketPolicy
                        && b.addr == ResourceAddr::new(ResourceKind::Bucket, &node.addr.logical)
                    {
                        "bucket".to_owned()
                    } else {
                        b.addr.to_key()
                    };
                    (key, b.id.0.clone())
                })
                .collect()
        };
        let _guard = fence.publication_guard().await;
        let context = MutationContext {
            target: target.clone(),
            lease: fence.lease(),
            kind: self.kind,
            logical: node.addr.logical.clone(),
            name: node.physical.0.clone(),
            action,
            operation_id: operation.0.clone(),
            expected_revision: revision,
            dependencies,
            payload: model::ChunkId::from_bytes(payload).0,
        };
        let permission = context.permission().map_err(failed)?;
        if self.is_rdb() {
            stack_rpc::rdb::Request::parse(&context, request.body()).map_err(|_| invalid())?;
        }
        self.client
            .stack_resource(&context, request)
            .await
            .map_err(|e| {
                let scope = MainTarget {
                    account: &target.account,
                    region: self.client.region(),
                };
                api(
                    e,
                    permission,
                    scope
                        .arn(
                            node.addr.kind,
                            context
                                .dependencies
                                .get("cluster")
                                .map_or(node.physical.as_str(), String::as_str),
                        )
                        .to_gamja_arn(),
                )
            })
    }

    async fn existing(
        &self,
        node: &ResourceNode,
        id: &PhysicalId,
        update: Option<&[DependencyBinding]>,
        operation: Option<&Digest>,
        fence: &dyn MutationFence,
    ) -> Result<()> {
        let live;
        let (revision, bindings) = if self.replay_pending_delete() {
            let revision = node.desired["publication"]["revision"]
                .as_u64()
                .filter(|v| *v > 0)
                .ok_or_else(invalid)?;
            (Some(revision), update.unwrap_or_default())
        } else {
            let Some(found) = self.observe(node).await?.filter(|o| &o.id == id) else {
                return if update.is_none() {
                    Ok(())
                } else {
                    Err(DriverError::Conflict)
                };
            };
            live = found;
            (
                (self.kind != Kind::Bucket).then_some(live.revision),
                update.unwrap_or(&live.bindings),
            )
        };
        let action = if update.is_some() {
            Action::Update(id.0.clone())
        } else {
            Action::Delete(id.0.clone())
        };
        let op = canonical_json_digest(&(
            fence.target(),
            fence.lease().acquisition_id(),
            &node.addr,
            &action,
            revision,
        ))
        .map_err(failed)?;
        match self
            .publish(
                node,
                bindings,
                operation.unwrap_or(&op),
                action,
                revision,
                fence,
            )
            .await?
        {
            ServiceReply::Published(actual) if actual == id.0 => Ok(()),
            _ => Err(invalid()),
        }
    }
}

#[async_trait]
impl Driver for Data {
    fn kind(&self) -> ResourceKind {
        match self.kind {
            Kind::Bucket => ResourceKind::Bucket,
            Kind::BucketPolicy => ResourceKind::BucketPolicy,
            Kind::AutoIndex => ResourceKind::AutoIndex,
            Kind::Table => ResourceKind::Table,
            Kind::Queue => ResourceKind::Queue,
            Kind::KvCluster => ResourceKind::KvCluster,
            Kind::RdbRole => ResourceKind::RdbRole,
            Kind::RdbDatabase => ResourceKind::RdbDatabase,
            Kind::IamRole => ResourceKind::IamRole,
            Kind::IamPolicy => ResourceKind::IamPolicy,
            Kind::Function | Kind::FunctionCode => ResourceKind::Function,
        }
    }
    fn validate_adoption(&self, node: &ResourceNode) -> std::result::Result<(), PlanError> {
        if self.kind == Kind::Bucket && node.deletion == DeletionPolicy::Retain {
            Ok(())
        } else {
            Err(PlanError::AdoptionRequiresRetainedBucket {
                addr: node.addr.clone(),
            })
        }
    }

    fn recovery_requires_lease(&self) -> bool {
        true
    }
    fn binding_change_requires_replacement(&self, _: &ResourceNode) -> bool {
        false
    }
    fn replace_strategy(&self) -> ReplaceStrategy {
        ReplaceStrategy::DeleteBeforeCreate
    }

    fn observation_requires_lease(&self) -> bool {
        self.is_rdb()
    }
    fn replay_pending_delete(&self) -> bool {
        self.is_rdb() || self.kind == Kind::KvCluster
    }

    async fn describe(
        &self,
        node: &ResourceNode,
        id: Option<&PhysicalId>,
        review: &mut Review<'_>,
    ) -> Result<Live> {
        if self.is_rdb() {
            return rdb::describe(self, node, id, review).await;
        }
        if self.kind == Kind::KvCluster {
            return kv::review(self, node, id, review).await;
        }
        Ok(self
            .observe(node)
            .await?
            .filter(|o| id.is_none_or(|id| id == &o.id))
            .map_or(Live::Absent, Observation::live))
    }
    fn diff(&self, node: &ResourceNode, live: &Value) -> FieldDiff {
        let fields = match self.kind {
            Kind::Bucket => bucket::diff(node, live),
            Kind::BucketPolicy => bucket_policy::diff(node, live),
            Kind::Table => table::diff(node, live),
            Kind::RdbRole | Kind::RdbDatabase => rdb::diff(node, live),
            Kind::KvCluster => kv::diff(node, live),
            Kind::Queue => queue::diff(node, live),
            _ => {
                unreachable!("not registered as a data driver")
            }
        };
        FieldDiff::from_changes(fields)
    }
    async fn recover_create(
        &self,
        node: &ResourceNode,
        operation: &Digest,
        bindings: &[DependencyBinding],
        fence: Option<&dyn MutationFence>,
    ) -> Result<Live> {
        let fence = fence.ok_or_else(|| DriverError::failed("receipt recovery requires apply"))?;
        match self
            .publish(node, bindings, operation, Action::Recover, None, fence)
            .await?
        {
            ServiceReply::Missing => Ok(Live::Absent),
            ServiceReply::Published(id) if self.is_rdb() => Ok(Live::Present {
                id: id.into(),
                bindings: bindings.to_vec(),
                observed: Value::Null,
                owned_marker: None,
            }),
            ServiceReply::Recovered {
                incarnation,
                revision,
                binding,
            } => {
                let live = self.observe(node).await?.ok_or_else(invalid)?;
                if live.id.0 != incarnation || live.revision != revision {
                    return Err(DriverError::Conflict);
                }
                match (self.kind, binding) {
                    (Kind::Bucket | Kind::BucketPolicy, LiveBinding::Bucket { generation })
                        if generation > 0 => {}
                    (Kind::KvCluster, LiveBinding::KvCluster { arn })
                        if arn
                            == Arn::kvstore_cluster(
                                self.client.region(),
                                &fence.target().account,
                                node.physical.as_str(),
                            )
                            .to_gamja_arn() => {}
                    (Kind::Table, LiveBinding::Table(schema))
                        if schema.name == node.physical.0
                            && schema.physical_identity() == incarnation
                            && schema.schema_version == revision => {}
                    (Kind::Queue, LiveBinding::Queue { url, arn })
                        if contracts::sqs::parse_queue_url_parts(&url, "root").is_ok_and(
                            |(ns, name)| ns == fence.target().account && name == node.physical.0,
                        ) && incarnation.starts_with(&format!("{arn}/")) => {}
                    _ => return Err(invalid()),
                }
                Ok(live.live())
            }
            _ => Err(invalid()),
        }
    }
    async fn create(
        &self,
        node: &ResourceNode,
        bindings: &[DependencyBinding],
        operation: &Digest,
        fence: &dyn MutationFence,
    ) -> Result<PhysicalId> {
        match self
            .publish(node, bindings, operation, Action::Create, None, fence)
            .await?
        {
            ServiceReply::Published(id) if !id.is_empty() => Ok(id.into()),
            _ => Err(invalid()),
        }
    }
    async fn update(
        &self,
        node: &ResourceNode,
        id: &PhysicalId,
        operation: &Digest,
        _: &FieldDiff,
        bindings: &[DependencyBinding],
        fence: &dyn MutationFence,
    ) -> Result<()> {
        self.existing(node, id, Some(bindings), Some(operation), fence)
            .await
    }
    async fn delete(
        &self,
        node: &ResourceNode,
        id: &PhysicalId,
        operation: Option<&Digest>,
        fence: &dyn MutationFence,
    ) -> Result<()> {
        self.existing(node, id, None, operation, fence).await
    }
}
