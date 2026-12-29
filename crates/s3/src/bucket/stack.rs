//! Stack requests never fall through to ordinary S3 execution.
use crate::{
    auto_index::{extract_bucket_from_path, read_bounded_body},
    server::{ClientTransportMeta, State, static_xml_error, storage_task},
};
use auth::{SigV4Request, authz::AuthzRequest};
use contracts::stack_rpc::mutation::ServiceReply;
use contracts::{
    RequestId, authz::Arn, containers::BucketLifecycle, iam_actions::s3,
    validation::MAX_CONFIG_BYTES,
};
use http::{Method, Request, Response, StatusCode};
use model::{Error, Result};
use s3s::Body;

pub type ResolveBucket = std::pin::Pin<
    Box<dyn Future<Output = Result<Option<contracts::containers::BucketInstance>>> + Send>,
>;

#[async_trait::async_trait]
pub trait StackPort: Send + Sync {
    async fn publish(
        &self,
        request: SigV4Request<'_>,
        check: AuthzRequest<'_>,
        resolve: ResolveBucket,
        dispatcher: Option<&dyn crate::notification::FunctionEventDispatcher>,
    ) -> Result<ServiceReply>;
}

pub(crate) async fn dispatch(
    request: Request<hyper::body::Incoming>,
    state: &State,
    transport: ClientTransportMeta,
    id: RequestId,
) -> Response<Body> {
    let (parts, body) = request.into_parts();
    let body = match read_bounded_body(body, MAX_CONFIG_BYTES).await {
        Ok(bytes) => bytes,
        Err(reply) => return *reply,
    };
    let result = async {
        let security = &state.config.security;
        let port = security.stack.as_ref().ok_or(Error::Unauthorized)?;
        let path = parts.uri.path();
        let query = parts.uri.query().unwrap_or("");
        let name = extract_bucket_from_path(path)?;
        let action = match (&parts.method, query) {
            (&Method::PUT | &Method::DELETE, crate::auto_index::AUTO_INDEX_QUERY_KEY) => {
                s3::PUT_BUCKET_AUTO_INDEX
            }
            (&Method::GET, crate::auto_index::AUTO_INDEX_QUERY_KEY) => s3::GET_BUCKET_AUTO_INDEX,
            (&Method::PUT, "notification") => s3::PUT_BUCKET_NOTIFICATION,
            (&Method::PUT, "") => s3::CREATE_BUCKET,
            (&Method::DELETE, "") => s3::DELETE_BUCKET,
            (&Method::GET, "location" | "location=") => s3::GET_BUCKET_LOCATION,
            (&Method::PUT, "policy" | "policy=") => s3::PUT_BUCKET_POLICY,
            (&Method::DELETE, "policy" | "policy=") => s3::DELETE_BUCKET_POLICY,
            (&Method::GET, "policy" | "policy=") => s3::GET_BUCKET_POLICY,
            _ => return Err(Error::Unauthorized),
        };
        if !body.is_empty()
            && !(parts.method == Method::PUT
                && matches!(
                    action,
                    s3::PUT_BUCKET_NOTIFICATION | s3::PUT_BUCKET_POLICY | s3::PUT_BUCKET_AUTO_INDEX
                ))
        {
            return Err(Error::Unauthorized);
        }
        let arn = Arn::s3_bucket(&name).to_gamja_arn();
        let mut check = AuthzRequest::new(action, &arn);
        check.source_ip = transport.source_ip;
        check.secure_transport = transport.secure_transport;
        check.request_id = Some(id);
        let admission = parts
            .extensions
            .get::<std::sync::Arc<contracts::stream_admission::Admission>>()
            .cloned()
            .ok_or(Error::Unauthorized)?;
        let dir = security.bucket_directory.clone();
        let resolve = async move {
            admission.handoff(true).map_err(|_| Error::Unauthorized)?;
            if action == s3::CREATE_BUCKET {
                return Ok(None);
            }
            match storage_task(move || dir.bucket_lifecycle(&name))
                .await
                .map_err(Error::backend)??
            {
                BucketLifecycle::Active(bucket) => Ok(Some(bucket.bucket_instance()?)),
                BucketLifecycle::Absent { .. }
                    if matches!(action, s3::GET_BUCKET_LOCATION | s3::DELETE_BUCKET) =>
                {
                    Ok(None)
                }
                _ => Err(Error::Unauthorized),
            }
        };
        port.publish(
            SigV4Request {
                method: parts.method.as_str(),
                path,
                query,
                headers: &parts.headers,
                body: &body,
            },
            check,
            Box::pin(resolve),
            security.function_dispatcher.as_deref(),
        )
        .await
    }
    .await
    .and_then(|reply| match reply {
        ServiceReply::BucketNotEmpty => Ok(None),
        reply => contracts::stack_rpc::encode(&reply).map(Some),
    });
    match result {
        Ok(None) => static_xml_error(StatusCode::CONFLICT, "BucketNotEmpty", None, id),
        Ok(Some(bytes)) => Response::new(Body::from(bytes::Bytes::from(bytes))),
        Err(Error::Unauthorized) => {
            static_xml_error(StatusCode::FORBIDDEN, "AccessDenied", None, id)
        }
        Err(Error::InvalidArgument(_)) => {
            static_xml_error(StatusCode::BAD_REQUEST, "InvalidArgument", None, id)
        }
        Err(Error::Conflict(_)) => {
            static_xml_error(StatusCode::CONFLICT, "OperationAborted", None, id)
        }
        Err(_) => static_xml_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            None,
            id,
        ),
    }
}
