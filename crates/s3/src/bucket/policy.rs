use crate::{
    Gateway,
    authentication::{authorize, resolve_actor_authority},
};
use auth::authz::UpsertResourcePolicyInput;
use model::Error;
use s3s::{S3Error, S3ErrorCode, S3Request, S3Response, S3Result, dto::*};

pub(crate) async fn get(
    gateway: &Gateway,
    req: S3Request<GetBucketPolicyInput>,
) -> S3Result<S3Response<GetBucketPolicyOutput>> {
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    let authorizer = require_authorizer(&gateway.state)?;
    let bucket = req.input.bucket;
    let record =
        tokio::task::spawn_blocking(move || authorizer.store().get_resource_policy(&bucket))
            .await
            .map_err(|_| s3s::s3_error!(ServiceUnavailable))?
            .map_err(map_policy_error)?;
    let Some(record) = record else {
        return Err(s3s::s3_error!(NoSuchBucketPolicy));
    };
    Ok(S3Response::new(GetBucketPolicyOutput {
        policy: Some(record.policy_json),
    }))
}

pub(crate) async fn put(
    gateway: &Gateway,
    req: S3Request<PutBucketPolicyInput>,
) -> S3Result<S3Response<PutBucketPolicyOutput>> {
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    let authorizer = require_authorizer(&gateway.state)?;
    let actor = resolve_actor_authority(&gateway.state, &req).await?;
    let input = UpsertResourcePolicyInput {
        bucket: req.input.bucket,
        authoring_namespace: actor.caller_namespace.clone(),
        policy_json: req.input.policy,
    };
    tokio::task::spawn_blocking(move || {
        authorizer.store().put_resource_policy(&actor, input)?;
        authorizer.invalidate_cache();
        Ok::<(), Error>(())
    })
    .await
    .map_err(|_| s3s::s3_error!(ServiceUnavailable))?
    .map_err(map_policy_error)?;
    Ok(S3Response::new(PutBucketPolicyOutput::default()))
}

pub(crate) async fn delete(
    gateway: &Gateway,
    req: S3Request<DeleteBucketPolicyInput>,
) -> S3Result<S3Response<DeleteBucketPolicyOutput>> {
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    let authorizer = require_authorizer(&gateway.state)?;
    let actor = resolve_actor_authority(&gateway.state, &req).await?;
    let bucket = req.input.bucket;
    tokio::task::spawn_blocking(move || {
        match authorizer.store().delete_resource_policy(&actor, &bucket) {
            Ok(_) | Err(Error::NotFound) => {
                authorizer.invalidate_cache();
                Ok(())
            }
            Err(err) => Err(err),
        }
    })
    .await
    .map_err(|_| s3s::s3_error!(ServiceUnavailable))?
    .map_err(map_policy_error)?;
    Ok(S3Response::new(DeleteBucketPolicyOutput::default()))
}

fn require_authorizer(
    state: &crate::server::State,
) -> S3Result<gateway_kit::security::GatewayAuthorizer> {
    state
        .config
        .security
        .authorizer
        .clone()
        .ok_or_else(|| s3s::s3_error!(NotImplemented, "Bucket policy store is not configured"))
}

fn map_policy_error(error: Error) -> S3Error {
    match error {
        Error::InvalidArgument(msg) => {
            S3Error::with_message(S3ErrorCode::MalformedPolicy, msg.to_string())
        }
        Error::Unauthorized => s3s::s3_error!(AccessDenied),
        other => crate::object::storage_error(other),
    }
}
