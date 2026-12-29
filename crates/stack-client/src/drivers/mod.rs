//! Data drivers share signed dispatch and receipt validation. Each protocol owns
//! its request encoding, observation and explicit field comparison set.
mod auto_index;
mod bucket;
mod bucket_policy;
mod function;
mod iam;
mod kv;
mod queue;
mod rdb;
mod table;
mod trigger;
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
pub(crate) use trigger::check_destroy;

type Result<T> = std::result::Result<T, DriverError>;
type Wire = Request<Bytes>;

const LEASE: u8 = 1;
const REPLAY: u8 = 2;
type Spec = (Kind, ResourceKind, &'static str, u8, fn(&mut Diff<'_>));

macro_rules! drivers {
    ($($k:ident => $p:literal, $fl:expr, $f:expr;)+) => {
        const DRIVERS: &[Spec] = &[$((Kind::$k, ResourceKind::$k, $p, $fl, $f),)+];
    };
}

drivers! {
    AutoIndex    => "/buckets",      LEASE | REPLAY, auto_index::diff;
    IamRole      => "/iam/roles",    LEASE,          iam::diff_role;
    IamPolicy    => "/iam/policies", LEASE,          |d| d.cmp("", d.2, &d.1.desired, false);
    Function     => "/functions",    LEASE,          function::diff;
    Trigger      => "/triggers",     LEASE,          trigger::diff;
    Bucket       => "/buckets",      0,              |d| d.name();
    BucketPolicy => "/buckets",      0,              |d| d.cmp("policy", d.2, &d.1.desired, false);
    Table        => "/tables",       0,              table::diff;
    Queue        => "/queues",       0,              queue::diff;
    RdbDatabase  => "/rdb",          LEASE | REPLAY, |d| rdb::cmp_sorted(d, "extensions", true);
    RdbRole      => "/rdb",          LEASE | REPLAY, rdb::diff_role;
    KvCluster    => "/kv",           REPLAY,         kv::diff;
}

pub struct DriverSet;
impl DriverSet {
    pub fn standard(client: Arc<PublicClient>) -> DriverRegistry {
        DRIVERS.iter().fold(DriverRegistry::new(), |r, spec| {
            r.with_driver(Arc::new(Data {
                client: client.clone(),
                spec,
            }))
        })
    }
}
#[derive(Clone)]
struct Data {
    client: Arc<PublicClient>,
    spec: &'static Spec,
}

struct Diff<'a>(&'static str, &'a ResourceNode, &'a Value, Vec<FieldChange>);
impl Diff<'_> {
    fn push(&mut self, key: &str, before: &Value, after: Value, immutable: bool) {
        let log = self.1.addr.logical.as_str();
        let mut path = String::with_capacity(self.0.len() + log.len() + key.len() + 2);
        path.push_str(self.0);
        path.push('/');
        path.push_str(log);
        if !key.is_empty() {
            path.push('/');
            path.push_str(key);
        }
        if self.0 == "/rdb"
            && let Some(i) = path.find(':')
        {
            path.replace_range(i..=i, "/roles/");
        }
        if self.3.is_empty() {
            self.3.reserve_exact(1);
        }
        self.3.push(FieldChange {
            path,
            before: before.clone(),
            after,
            immutable,
        });
    }
    fn cmp(&mut self, key: &str, before: &Value, after: &Value, immutable: bool) {
        if before != after {
            self.push(key, before, after.clone(), immutable);
        }
    }
    fn key(&mut self, key: &str, immutable: bool) {
        self.cmp(key, &self.2[key], &self.1.desired[key], immutable);
    }
    fn name(&mut self) {
        let (before, after) = (&self.2["name"], self.1.physical.as_str());
        if before.as_str() != Some(after) {
            self.push("name", before, after.into(), true);
        }
    }
    fn fields(&mut self, keys: &[&str], immutable: bool) {
        for k in keys {
            self.key(k, immutable);
        }
    }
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

fn positive_u64(v: &Value) -> Result<u64> {
    v.as_u64().filter(|n| *n > 0).ok_or_else(invalid)
}

fn json_wire(builder: http::request::Builder, body: impl Into<Bytes>) -> Result<Wire> {
    builder
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(body.into())
        .map_err(failed)
}

fn expect_published(reply: ServiceReply, expected: &str) -> Result<()> {
    match reply {
        ServiceReply::Published(actual) if actual == expected => Ok(()),
        _ => Err(invalid()),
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

fn header_str<'a>(headers: &'a http::HeaderMap, key: &'static str) -> Result<&'a str> {
    headers
        .get(key)
        .and_then(|s| s.to_str().ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)
}

fn header_u64(headers: &http::HeaderMap, key: &'static str) -> Result<u64> {
    header_str(headers, key)?.parse().map_err(failed)
}

fn observation_request(path: String, encoded: String) -> Result<Wire> {
    // A read carries a live lease just like a publication.
    let mut value = http::HeaderValue::from_str(&encoded).map_err(failed)?;
    value.set_sensitive(true);
    Request::get(path)
        .header(headers::STACK_MUTATION, value)
        .body(Bytes::new())
        .map_err(failed)
}

fn text(v: &Value) -> Result<&str> {
    v.as_str().filter(|s| !s.is_empty()).ok_or_else(invalid)
}
fn resolve_arn(region: &str, account: &str, kind: ResourceKind, physical: &str) -> Arn {
    MainTarget { account, region }.arn(kind, physical)
}

struct Mutation<'a> {
    kind: Kind,
    logical: &'a str,
    name: String,
    action: Action,
    operation: &'a Digest,
    revision: Option<u64>,
    dependencies: Dependencies,
    payload: Option<&'a [u8]>,
    request: Wire,
}

type Dependencies = std::collections::BTreeMap<String, String>;
impl Data {
    fn kind(&self) -> Kind {
        self.spec.0
    }
    fn arn(&self, account: &str, kind: ResourceKind, physical: &str) -> Arn {
        resolve_arn(self.client.region(), account, kind, physical)
    }
    fn node_arn(&self, node: &ResourceNode, fence: &dyn MutationFence) -> Arn {
        self.arn(
            &fence.target().account,
            node.addr.kind,
            node.physical.as_str(),
        )
    }
    fn is_rdb(&self) -> bool {
        matches!(self.kind(), Kind::RdbRole | Kind::RdbDatabase)
    }
    async fn call(
        &self,
        service: ServiceId,
        req: Wire,
        action: &str,
        arn: String,
    ) -> Result<HttpResponse> {
        self.client
            .call(service, req)
            .await
            .map_err(|e| api(e, action, arn))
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
                    ) | (
                        iam_actions::lambda::GET_EVENT_SOURCE_MAPPING,
                        AwsErrorCode::ResourceNotFoundException
                    )
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(api(e, action, arn)),
        }
    }
    async fn observe(
        &self,
        node: &ResourceNode,
        account: Option<&str>,
    ) -> Result<Option<Observation>> {
        let name = node.physical.as_str();
        match self.kind() {
            Kind::Bucket => bucket::describe(self, name, false).await,
            Kind::BucketPolicy => bucket_policy::describe(self, node).await,
            Kind::Table => Ok(table::describe(self, name, account)
                .await?
                .map(|(obs, _)| obs)),
            Kind::KvCluster => kv::describe(self, node).await,
            Kind::Queue => queue::describe(self, name).await,
            _ => Err(invalid()),
        }
    }
    fn request(
        &self,
        kind: Kind,
        node: &ResourceNode,
        action: &Action,
        account: &str,
    ) -> Result<Wire> {
        match kind {
            Kind::AutoIndex => auto_index::request(node, action),
            Kind::IamRole | Kind::IamPolicy => iam::request(kind, node, action, account),
            Kind::Function | Kind::FunctionCode => function::request(kind, node, action),
            Kind::Bucket => bucket::request(node, action),
            Kind::BucketPolicy => bucket_policy::request(node, action),
            Kind::Table => table::request(node, action, account),
            Kind::KvCluster => kv::request(node, action),
            Kind::Queue => queue::request(node, action, account),
            _ => Err(invalid()),
        }
    }

    async fn send_mutation(
        &self,
        m: Mutation<'_>,
        fence: &dyn MutationFence,
        on_err: impl FnOnce(PublicApiError, &'static str) -> DriverError,
    ) -> Result<HttpResponse> {
        let _guard = fence.publication_guard().await;
        let payload = model::ChunkId::from_bytes(m.payload.unwrap_or(m.request.body())).0;
        let context = MutationContext {
            target: fence.target().clone(),
            lease: fence.lease(),
            kind: m.kind,
            logical: m.logical.to_owned(),
            name: m.name,
            action: m.action,
            operation_id: m.operation.0.clone(),
            expected_revision: m.revision,
            dependencies: m.dependencies,
            payload,
        };
        let permission = context.permission().map_err(failed)?;
        if matches!(m.kind, Kind::RdbRole | Kind::RdbDatabase) {
            stack_rpc::rdb::Request::parse(&context, m.request.body()).map_err(|_| invalid())?;
        }
        self.client
            .stack_resource(&context, m.request)
            .await
            .map_err(|e| on_err(e, permission))
    }

    async fn send_reply(
        &self,
        m: Mutation<'_>,
        fence: &dyn MutationFence,
        on_err: impl FnOnce(PublicApiError, &'static str) -> DriverError,
    ) -> Result<ServiceReply> {
        let response = self.send_mutation(m, fence, on_err).await?;
        stack_rpc::decode(&response.body).map_err(failed)
    }

    async fn publish(
        &self,
        kind: Kind,
        node: &ResourceNode,
        bindings: &[DependencyBinding],
        operation: &Digest,
        (action, revision): (Action, Option<u64>),
        fence: &dyn MutationFence,
    ) -> Result<ServiceReply> {
        let target = fence.target();
        let is_rdb = matches!(kind, Kind::RdbRole | Kind::RdbDatabase);
        let request = if is_rdb {
            rdb::request(node, &action, bindings)?
        } else {
            self.request(kind, node, &action, &target.account)?
        };
        let recover_wire = (action == Action::Recover && !is_rdb)
            .then(|| self.request(kind, node, &Action::Create, &target.account))
            .transpose()?;
        let dependencies = if kind == Kind::AutoIndex {
            auto_index::dependencies(self, node, bindings, &action).await?
        } else if matches!(
            kind,
            Kind::IamRole | Kind::IamPolicy | Kind::Function | Kind::FunctionCode
        ) {
            let mut deps = iam::dependencies(kind, bindings, &action)?;
            if matches!(kind, Kind::Function | Kind::FunctionCode) {
                function::bind(kind, node, &action, &mut deps)?;
            }
            deps
        } else if is_rdb {
            [("cluster".into(), rdb::cluster(node)?.into())].into()
        } else {
            bindings
                .iter()
                .map(|b| {
                    let key = if kind == Kind::BucketPolicy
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
        let arn = self
            .arn(
                &target.account,
                node.addr.kind,
                dependencies
                    .get("cluster")
                    .map_or(node.physical.as_str(), String::as_str),
            )
            .to_gamja_arn();
        let recover = action == Action::Recover;
        let mutation = Mutation {
            kind,
            logical: &node.addr.logical,
            name: node.physical.0.clone(),
            action,
            operation,
            revision,
            dependencies,
            payload: recover_wire.as_ref().map(|w| w.body().as_ref()),
            request,
        };
        if is_rdb {
            let response = self
                .send_mutation(mutation, fence, |e, perm| api(e, perm, arn))
                .await?;
            return rdb::reply(node, &response.body, recover);
        }
        self.send_reply(mutation, fence, |e, perm| api(e, perm, arn))
            .await
    }

    async fn existing(
        &self,
        node: &ResourceNode,
        id: &PhysicalId,
        update: Option<&[DependencyBinding]>,
        operation: Option<&Digest>,
        fence: &dyn MutationFence,
    ) -> Result<()> {
        let kind = self.kind();
        let iam = matches!(kind, Kind::IamPolicy | Kind::IamRole);
        let live;
        let (revision, bindings) = if self.replay_pending_delete() {
            let revision = positive_u64(&node.desired["publication"]["revision"])?;
            (Some(revision), update.unwrap_or_default())
        } else {
            let found = if iam {
                iam::observe(self, kind, node.physical.as_str(), fence).await?
            } else {
                self.observe(node, Some(&fence.target().account)).await?
            };
            let Some(found) = found.filter(|o| iam || &o.id == id) else {
                return if update.is_none() {
                    Ok(())
                } else {
                    Err(DriverError::Conflict)
                };
            };
            if &found.id != id {
                return Err(DriverError::Conflict);
            }
            live = found;
            let bindings = if iam {
                update.unwrap_or_default()
            } else {
                update.unwrap_or(&live.bindings)
            };
            ((kind != Kind::Bucket).then_some(live.revision), bindings)
        };
        let parent;
        let (action, bindings) = if update.is_some() {
            (Action::Update(id.0.clone()), bindings)
        } else if kind == Kind::AutoIndex {
            let destroy = node.desired["publication"]["destroy"]
                .as_bool()
                .ok_or_else(invalid)?;
            parent = [DependencyBinding {
                addr: auto_index::parent(node),
                id: id.clone(),
            }];
            (
                if destroy {
                    Action::DisableRetain(id.0.clone())
                } else {
                    Action::Update(id.0.clone())
                },
                parent.as_slice(),
            )
        } else {
            (Action::Delete(id.0.clone()), bindings)
        };
        let op = canonical_json_digest(&(
            fence.target(),
            fence.lease().acquisition_id(),
            &node.addr,
            &action,
            revision,
        ))
        .map_err(failed)?;
        expect_published(
            self.publish(
                kind,
                node,
                bindings,
                operation.unwrap_or(&op),
                (action, revision),
                fence,
            )
            .await?,
            &id.0,
        )
    }
}

#[async_trait]
impl Driver for Data {
    fn kind(&self) -> ResourceKind {
        self.spec.1
    }
    fn validate_adoption(&self, node: &ResourceNode) -> std::result::Result<(), PlanError> {
        if self.kind() == Kind::Bucket && node.deletion == DeletionPolicy::Retain {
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
        if self.kind() == Kind::Trigger {
            ReplaceStrategy::CreateBeforeDelete
        } else {
            ReplaceStrategy::DeleteBeforeCreate
        }
    }
    fn observation_requires_lease(&self) -> bool {
        self.spec.3 & LEASE != 0
    }
    fn commit_create_before_observation(&self) -> bool {
        self.kind() == Kind::Function
    }
    fn replay_pending_delete(&self) -> bool {
        self.spec.3 & REPLAY != 0
    }

    async fn describe(
        &self,
        node: &ResourceNode,
        id: Option<&PhysicalId>,
        review: &mut Review<'_>,
    ) -> Result<Live> {
        match self.kind() {
            Kind::AutoIndex => return auto_index::review(self, node, id, review).await,
            Kind::Function => return function::review(self, node, id, review).await,
            Kind::Trigger => return trigger::review(self, node, id, review).await,
            Kind::IamPolicy | Kind::IamRole => return iam::review(self, node, id, review).await,
            Kind::RdbRole | Kind::RdbDatabase => {
                return rdb::describe(self, node, id, review).await;
            }
            Kind::KvCluster => return kv::review(self, node, id, review).await,
            _ => {}
        }
        Ok(self
            .observe(node, review.fence.map(|f| f.target().account.as_str()))
            .await?
            .filter(|o| id.is_none_or(|id| id == &o.id))
            .map_or(Live::Absent, Observation::live))
    }
    fn diff(&self, node: &ResourceNode, live: &Value) -> FieldDiff {
        let mut diff = Diff(self.spec.2, node, live, Vec::new());
        (self.spec.4)(&mut diff);
        FieldDiff::from_changes(diff.3)
    }
    async fn recover_create(
        &self,
        node: &ResourceNode,
        operation: &Digest,
        bindings: &[DependencyBinding],
        fence: Option<&dyn MutationFence>,
    ) -> Result<Live> {
        let kind = self.kind();
        let fence = fence.ok_or_else(|| DriverError::failed("receipt recovery requires apply"))?;
        if kind == Kind::Trigger {
            return trigger::recover_create(self, node, operation, bindings, fence).await;
        }
        match self
            .publish(
                kind,
                node,
                bindings,
                operation,
                (Action::Recover, None),
                fence,
            )
            .await?
        {
            ServiceReply::Missing => Ok(Live::Absent),
            ServiceReply::RecoveredFunction {
                incarnation,
                arn,
                revision_id,
                code_sha256: Some(pin),
            } if kind == Kind::Function
                && !incarnation.is_empty()
                && !revision_id.is_empty()
                && arn == self.node_arn(node, fence).to_gamja_arn()
                && pin == node.desired["pin"] =>
            {
                Ok(recovered(incarnation, bindings))
            }
            ServiceReply::Recovered {
                incarnation,
                revision,
                binding: LiveBinding::Iam { arn },
            } if matches!(kind, Kind::IamPolicy | Kind::IamRole)
                && revision > 0
                && arn == self.node_arn(node, fence).to_gamja_arn()
                && iam::owner(&incarnation)? == arn =>
            {
                Ok(recovered(incarnation, bindings))
            }
            ServiceReply::Recovered {
                incarnation,
                revision: 1,
                binding: LiveBinding::Bucket { generation },
            } if kind == Kind::AutoIndex => {
                auto_index::recover(self, node, bindings, incarnation, generation).await
            }
            ServiceReply::Published(id) if self.is_rdb() => Ok(recovered(id, bindings)),
            ServiceReply::Recovered {
                incarnation,
                revision,
                binding,
            } => {
                let live = self
                    .observe(node, Some(&fence.target().account))
                    .await?
                    .ok_or_else(invalid)?;
                if live.id.0 != incarnation || live.revision != revision {
                    return Err(DriverError::Conflict);
                }
                match (kind, binding) {
                    (Kind::Bucket, LiveBinding::Bucket { generation })
                        if live.fields["ownerGeneration"] == generation => {}
                    (Kind::BucketPolicy, LiveBinding::Bucket { generation }) if generation > 0 => {}
                    (Kind::KvCluster, LiveBinding::KvCluster { arn })
                        if arn == self.node_arn(node, fence).to_gamja_arn() => {}
                    (Kind::Table, LiveBinding::Table(schema))
                        if schema.name == node.physical.0
                            && schema.ownership
                                == contracts::table::TableOwnership::user(
                                    &fence.target().account,
                                )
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
        let kind = self.kind();
        if kind == Kind::Trigger {
            return trigger::create(self, node, bindings, operation, fence).await;
        }
        match self
            .publish(
                kind,
                node,
                bindings,
                operation,
                (Action::Create, None),
                fence,
            )
            .await?
        {
            ServiceReply::PublishedFunction {
                incarnation,
                code_sha256,
            } if kind == Kind::Function
                && !incarnation.is_empty()
                && node.desired["pin"] == code_sha256 =>
            {
                Ok(incarnation.into())
            }
            ServiceReply::Published(id) if matches!(kind, Kind::IamRole | Kind::IamPolicy) => {
                if iam::owner(&id)? != self.node_arn(node, fence).to_gamja_arn() {
                    return Err(invalid());
                }
                Ok(id.into())
            }
            ServiceReply::Published(id) if kind == Kind::AutoIndex => {
                if !matches!(bindings,[b] if b.id.0==id) {
                    return Err(invalid());
                }
                Ok(id.into())
            }
            ServiceReply::Published(id) if kind != Kind::Function && !id.is_empty() => {
                Ok(id.into())
            }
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
        match self.kind() {
            Kind::Function => function::update(self, node, id, operation, bindings, fence).await,
            Kind::Trigger => trigger::update(self, node, id, operation, bindings, fence).await,
            _ => {
                self.existing(node, id, Some(bindings), Some(operation), fence)
                    .await
            }
        }
    }
    async fn delete(
        &self,
        node: &ResourceNode,
        id: &PhysicalId,
        operation: Option<&Digest>,
        fence: &dyn MutationFence,
    ) -> Result<()> {
        match self.kind() {
            Kind::Function => function::delete(self, node, id, operation, fence).await,
            Kind::Trigger => trigger::delete(self, node, id, operation, fence).await,
            _ => self.existing(node, id, None, operation, fence).await,
        }
    }
}

fn recovered(id: String, bindings: &[DependencyBinding]) -> Live {
    Live::Present {
        id: id.into(),
        bindings: bindings.to_vec(),
        observed: Value::Null,
        owned_marker: None,
    }
}
