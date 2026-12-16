use crate::{Gateway, authentication::authorize};
use s3s::{S3Request, S3Response, S3Result, dto::*};
mod lifecycle;
mod ownership;
pub use ownership::{Ownership, PolicyPublisher};
mod listing;
mod policy;
pub(crate) mod stack;
pub(crate) use lifecycle::{create, delete, find_live_bucket};
pub(crate) use listing::{buckets, list};
pub(crate) use policy::{delete as delete_policy, get as get_policy, put as put_policy};
pub use stack::{ResolveBucket, StackPort};
pub(crate) async fn head(
    gateway: &Gateway,
    req: S3Request<HeadBucketInput>,
) -> S3Result<S3Response<HeadBucketOutput>> {
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    let mut reply = S3Response::new(HeadBucketOutput::default());
    if let Some(binding) = crate::authentication::instance(&req) {
        identify(&mut reply, binding, binding.revision)?;
        if req.credentials.is_some() && binding.owner_generation != 0 {
            reply.headers.insert(
                contracts::headers::BUCKET_OWNER_GENERATION,
                binding.owner_generation.into(),
            );
        }
    }
    Ok(reply)
}
fn identify<T>(
    reply: &mut S3Response<T>,
    binding: contracts::containers::BucketInstance,
    revision: u64,
) -> S3Result<()> {
    use contracts::headers::{RESOURCE_INCARNATION, RESOURCE_REVISION};
    reply.headers.insert(
        RESOURCE_INCARNATION,
        binding
            .id()
            .parse()
            .map_err(|_| s3s::s3_error!(InternalError))?,
    );
    reply.headers.insert(RESOURCE_REVISION, revision.into());
    Ok(())
}
pub(crate) async fn location(
    gateway: &Gateway,
    req: S3Request<GetBucketLocationInput>,
) -> S3Result<S3Response<GetBucketLocationOutput>> {
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    Ok(S3Response::new(GetBucketLocationOutput::default()))
}
