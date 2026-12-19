//! AWS ECR JSON 1.1 protocol adapter backed directly by `crates/registry` storage.
//!
//! A name-only DeleteRepository targets the current repository. After an
//! ambiguous reply, replaying by name could delete a replacement. For safe
//! retries, pass the incarnation returned by CreateRepository or
//! DescribeRepositories as `expectedIncarnation` on the first request and
//! every retry. Keep `force` and the optional UUID `operationId` unchanged.
//! A busy force deletion leaves a durable fence. Maintenance resumes that
//! attempt and only removes the marker after upload retirement succeeds.
pub mod errors;
pub(crate) mod ops;
pub mod types;

pub use crate::storage::{ImageTagMutability, RepoRecord};
pub use errors::{ECR_CONTENT_TYPE, EcrError, EcrErrorCode};
pub use types::{
    AuthorizationData, EcrImage, EcrRepository, ImageDetail, ImageFailure, ImageIdentifier, Layer,
    LayerFailure,
};

use crate::ClientPeer;
use crate::{Action, EcrAuthzRequest, server::Gateway, wire::Reply};
use hyper::{Request, body::Body as _, body::Incoming};
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;
use types::{
    BatchCheckLayerAvailabilityReq, BatchDeleteImageReq, BatchGetImageReq, CreateRepositoryReq,
    DeleteRepositoryReq, DescribeImagesReq, DescribeRepositoriesReq, GetAuthorizationTokenReq,
    GetAuthorizationTokenResp, ListImagesReq, PutImageReq,
};

pub const ECR_TARGET_PREFIX: &str = "AmazonEC2ContainerRegistry_V20150921.";

/// Canonical classification of every supported AWS ECR JSON 1.1 operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcrOperation {
    GetAuthorizationToken,
    CreateRepository,
    DescribeRepositories,
    DeleteRepository,
    ListImages,
    DescribeImages,
    BatchGetImage,
    BatchDeleteImage,
    BatchCheckLayerAvailability,
    PutImage,
}

impl EcrOperation {
    /// Parse an `X-Amz-Target` action suffix (without [`ECR_TARGET_PREFIX`]).
    pub fn parse(action: &str) -> Option<Self> {
        Some(match action {
            "GetAuthorizationToken" => Self::GetAuthorizationToken,
            "CreateRepository" => Self::CreateRepository,
            "DescribeRepositories" => Self::DescribeRepositories,
            "DeleteRepository" => Self::DeleteRepository,
            "ListImages" => Self::ListImages,
            "DescribeImages" => Self::DescribeImages,
            "BatchGetImage" => Self::BatchGetImage,
            "BatchDeleteImage" => Self::BatchDeleteImage,
            "BatchCheckLayerAvailability" => Self::BatchCheckLayerAvailability,
            "PutImage" => Self::PutImage,
            _ => return None,
        })
    }

    /// Single source of truth: `(iam_action, is_control_plane, is_write)`.
    pub const fn classify(self) -> (&'static str, bool, bool) {
        use contracts::iam_actions::ecr;
        match self {
            Self::GetAuthorizationToken => (ecr::GET_AUTHORIZATION_TOKEN, true, false),
            Self::CreateRepository => (ecr::CREATE_REPOSITORY, true, true),
            Self::DescribeRepositories => (ecr::DESCRIBE_REPOSITORIES, true, false),
            Self::DeleteRepository => (ecr::DELETE_REPOSITORY, true, true),
            Self::ListImages => (ecr::LIST_IMAGES, true, false),
            Self::DescribeImages => (ecr::DESCRIBE_IMAGES, true, false),
            Self::BatchGetImage => (ecr::BATCH_GET_IMAGE, false, false),
            Self::BatchDeleteImage => (ecr::BATCH_DELETE_IMAGE, true, true),
            Self::BatchCheckLayerAvailability => {
                (ecr::BATCH_CHECK_LAYER_AVAILABILITY, false, false)
            }
            Self::PutImage => (ecr::PUT_IMAGE, false, true),
        }
    }

    pub const fn iam_action(self) -> &'static str {
        self.classify().0
    }

    pub const fn is_control_plane(self) -> bool {
        self.classify().1
    }

    pub const fn is_write(self) -> bool {
        self.classify().2
    }
}

/// Request-scoped ECR context injected by the gateway boundary so `crates/registry`
/// stays free of `auth`/`gateway-kit` dependencies and hardcoded ARN formatting.
pub trait EcrRequestContext: Send + Sync {
    fn registry_id(&self) -> &str;
    fn repository_uri(&self, repo: &str) -> String;
    fn repository_arn(&self, repo: &str) -> String;
}

/// Combined hexagonal port injected into [`crate::Config`] / [`crate::Gateway`] to enable
/// custom ECR context formatting and `GetAuthorizationToken` minting.
#[async_trait::async_trait]
pub trait EcrHook: Send + Sync {
    /// Wire context for a caller authorized under registry `account` ([`crate::EcrGrant::account`]).
    fn context(&self, headers: &http::HeaderMap, account: &str) -> Arc<dyn EcrRequestContext>;

    /// Authenticate the signed `GetAuthorizationToken` request (`body` is the buffered signed
    /// payload) and mint registry login tokens bound to the verified caller session.
    async fn get_authorization_token(
        &self,
        _peer: &ClientPeer,
        _headers: &http::HeaderMap,
        _body: &[u8],
        _registry_ids: Option<&[String]>,
    ) -> Result<Vec<AuthorizationData>, EcrError> {
        Err(EcrError::access_denied(
            "GetAuthorizationToken is not configured on this registry endpoint",
        ))
    }
}

struct DefaultEcrContext {
    host: String,
    account: String,
}

impl DefaultEcrContext {
    fn from_headers(headers: &http::HeaderMap, account: &str) -> Self {
        let host = headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            .unwrap_or("localhost")
            .to_owned();
        Self {
            host,
            account: account.to_owned(),
        }
    }
}

impl EcrRequestContext for DefaultEcrContext {
    fn registry_id(&self) -> &str {
        &self.account
    }

    fn repository_uri(&self, repo: &str) -> String {
        format!("{}/{repo}", self.host)
    }

    fn repository_arn(&self, repo: &str) -> String {
        format!("gamja:ecr:local:{}:repository/{repo}", self.registry_id())
    }
}

pub(crate) fn extract_target_action(request: &Request<Incoming>) -> Option<String> {
    if request.method() != http::Method::POST || request.uri().path() != "/" {
        return None;
    }
    let header = request.headers().get("x-amz-target")?.to_str().ok()?;
    let action = header.strip_prefix(ECR_TARGET_PREFIX)?;
    if action.is_empty() {
        return None;
    }
    Some(action.to_owned())
}

pub(crate) async fn handle(
    gateway: &Gateway,
    action: &str,
    request: Request<Incoming>,
    peer: &ClientPeer,
    permit: &contracts::stream_admission::Admission,
) -> Reply {
    match dispatch(gateway, action, request, peer, permit).await {
        Ok(reply) => reply,
        Err(err) => err.response(),
    }
}

/// Per-request authorization scope: one `authorize_ecr` call per operation, then the wire
/// context for the authorized registry account.
struct EcrCall<'a> {
    permit: &'a contracts::stream_admission::Admission,
    gateway: &'a Gateway,
    peer: &'a ClientPeer,
    headers: &'a http::HeaderMap,
    op: EcrOperation,
    operation: &'a str,
    body: &'a [u8],
}

impl EcrCall<'_> {
    async fn authorize(
        &self,
        action: Action,
        repositories: &[&str],
    ) -> Result<Arc<dyn EcrRequestContext>, EcrError> {
        let authorizer = self.gateway.state.authorizer().map_err(EcrError::from)?;
        let request = EcrAuthzRequest {
            operation: self.operation,
            action,
            repositories,
            body: self.body,
        };
        let grant = match authorizer
            .authorize_ecr(self.peer, self.headers, &request)
            .await
        {
            Ok(Some(grant)) if !grant.principal.is_empty() && grant.principal.len() <= 256 => grant,
            Ok(_) => {
                return Err(EcrError::unrecognized_client(
                    "registry authentication required",
                ));
            }
            Err(_) => return Err(EcrError::access_denied("registry access denied")),
        };
        self.permit
            .handoff(self.op.is_control_plane())
            .map_err(|_| EcrError::limit_exceeded("request capacity exceeded"))?;
        Ok(match self.gateway.state.config.ecr_hook.as_ref() {
            Some(hook) => hook.context(self.headers, &grant.account),
            None => Arc::new(DefaultEcrContext::from_headers(
                self.headers,
                &grant.account,
            )),
        })
    }
}

fn decode_body<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, EcrError> {
    let payload = if bytes.is_empty() { b"{}" } else { bytes };
    serde_json::from_slice(payload)
        .map_err(|err| EcrError::invalid_parameter(format!("invalid JSON request body: {err}")))
}

fn json_reply(value: &impl Serialize) -> Result<Reply, EcrError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| EcrError::server("failed to serialize ECR response"))?;
    Ok(errors::ecr_reply(200, bytes))
}

async fn dispatch(
    gateway: &Gateway,
    action: &str,
    request: Request<Incoming>,
    peer: &ClientPeer,
    permit: &contracts::stream_admission::Admission,
) -> Result<Reply, EcrError> {
    let (parts, body) = request.into_parts();
    let headers = parts.headers;

    // Fail closed before reading request body.
    let authorizer = gateway.state.authorizer().map_err(EcrError::from)?;
    match authorizer.admit_ecr(peer, &headers).await {
        Ok(true) => {}
        Ok(false) => {
            return Err(EcrError::unrecognized_client(
                "registry authentication required",
            ));
        }
        Err(_) => return Err(EcrError::access_denied("registry access denied")),
    }

    let max_bytes = gateway.state.config.max_manifest_bytes;
    let upper = body.size_hint().upper().unwrap_or(max_bytes as u64);
    if upper > max_bytes as u64 {
        return Err(EcrError::limit_exceeded("ECR request body exceeds limit"));
    }
    let charge = (upper as usize * 4)
        .saturating_add(65536)
        .min(max_bytes * 4);
    let _memory = gateway.json_memory_size(charge).await?;
    let bytes = crate::server::manifest_bytes(body, max_bytes).await?;
    let Some(op) = EcrOperation::parse(action) else {
        return Err(EcrError::unsupported_operation(format!(
            "unsupported ECR operation '{action}'"
        )));
    };
    let call = EcrCall {
        permit,
        gateway,
        peer,
        headers: &headers,
        op,
        operation: action,
        body: &bytes,
    };

    match op {
        EcrOperation::CreateRepository => {
            let req: CreateRepositoryReq = decode_body(&bytes)?;
            let ctx = call
                .authorize(Action::Push, &[req.repository_name.as_str()])
                .await?;
            let resp = run_ecr_work(gateway, move |state| {
                ops::create_repository(&state, ctx.as_ref(), req)
            })
            .await?;
            json_reply(&resp)
        }
        EcrOperation::DescribeRepositories => {
            let req: DescribeRepositoriesReq = decode_body(&bytes)?;
            let names: Vec<&str> = req
                .repository_names
                .iter()
                .flatten()
                .map(String::as_str)
                .collect();
            let ctx = if names.is_empty() {
                call.authorize(Action::Catalog, &[]).await?
            } else {
                call.authorize(Action::Pull, &names).await?
            };
            let resp = run_ecr_work(gateway, move |state| {
                ops::describe_repositories(&state, ctx.as_ref(), req)
            })
            .await?;
            json_reply(&resp)
        }
        EcrOperation::DeleteRepository => {
            let req: DeleteRepositoryReq = decode_body(&bytes)?;
            let ctx = call
                .authorize(Action::Delete, &[req.repository_name.as_str()])
                .await?;
            let resp = run_ecr_work(gateway, move |state| {
                ops::delete_repository(&state, ctx.as_ref(), req)
            })
            .await?;
            json_reply(&resp)
        }
        EcrOperation::ListImages => {
            let req: ListImagesReq = decode_body(&bytes)?;
            call.authorize(Action::Pull, &[req.repository_name.as_str()])
                .await?;
            let resp = run_ecr_work(gateway, move |state| ops::list_images(&state, req)).await?;
            json_reply(&resp)
        }
        EcrOperation::DescribeImages => {
            let req: DescribeImagesReq = decode_body(&bytes)?;
            let ctx = call
                .authorize(Action::Pull, &[req.repository_name.as_str()])
                .await?;
            let resp = run_ecr_work(gateway, move |state| {
                ops::describe_images(&state, ctx.as_ref(), req)
            })
            .await?;
            json_reply(&resp)
        }
        EcrOperation::BatchGetImage => {
            let req: BatchGetImageReq = decode_body(&bytes)?;
            let ctx = call
                .authorize(Action::Pull, &[req.repository_name.as_str()])
                .await?;
            let resp = run_ecr_work(gateway, move |state| {
                ops::batch_get_image(&state, ctx.as_ref(), req)
            })
            .await?;
            json_reply(&resp)
        }
        EcrOperation::BatchDeleteImage => {
            let req: BatchDeleteImageReq = decode_body(&bytes)?;
            call.authorize(Action::Delete, &[req.repository_name.as_str()])
                .await?;
            let resp =
                run_ecr_work(gateway, move |state| ops::batch_delete_image(&state, req)).await?;
            json_reply(&resp)
        }
        EcrOperation::BatchCheckLayerAvailability => {
            let req: BatchCheckLayerAvailabilityReq = decode_body(&bytes)?;
            call.authorize(Action::Pull, &[req.repository_name.as_str()])
                .await?;
            let resp = run_ecr_work(gateway, move |state| {
                ops::batch_check_layer_availability(&state, req)
            })
            .await?;
            json_reply(&resp)
        }
        EcrOperation::PutImage => {
            let req: PutImageReq = decode_body(&bytes)?;
            let ctx = call
                .authorize(Action::Push, &[req.repository_name.as_str()])
                .await?;
            let resp = run_ecr_work(gateway, move |state| {
                ops::put_image(&state, ctx.as_ref(), req)
            })
            .await?;
            json_reply(&resp)
        }
        EcrOperation::GetAuthorizationToken => {
            let req: GetAuthorizationTokenReq = decode_body(&bytes)?;
            let Some(hook) = gateway.state.config.ecr_hook.as_ref() else {
                return Err(EcrError::access_denied(
                    "GetAuthorizationToken is not configured on this registry endpoint",
                ));
            };
            let authorization_data = hook
                .get_authorization_token(peer, &headers, &bytes, req.registry_ids.as_deref())
                .await?;
            permit
                .handoff(op.is_control_plane())
                .map_err(|_| EcrError::limit_exceeded("request capacity exceeded"))?;
            json_reply(&GetAuthorizationTokenResp { authorization_data })
        }
    }
}

async fn run_ecr_work<T: Send + 'static>(
    gateway: &Gateway,
    work: impl FnOnce(Arc<crate::server::State>) -> Result<T, EcrError> + Send + 'static,
) -> Result<T, EcrError> {
    gateway
        .work(move |state| Ok(work(state)))
        .await
        .map_err(EcrError::from)?
}
