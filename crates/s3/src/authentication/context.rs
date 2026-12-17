use crate::{authentication::provider::S3AuthContext, server::State};
use auth::authz::{Authorizer, LazyResourceContext};
use contracts::{
    authz::{Arn, ContextNeeds, Principal},
    iam_actions::s3 as s3_act,
};
use model::{Error, encoding::percent_decode_form_utf8};
use std::borrow::Cow;

pub(super) fn action(operation: &str) -> Cow<'static, str> {
    match operation {
        "ListObjects" | "ListObjectsV2" | "HeadBucket" => Cow::Borrowed(s3_act::LIST_BUCKET),
        "ListObjectVersions" => Cow::Borrowed(s3_act::LIST_BUCKET_VERSIONS),
        "HeadObject" | "GetObject" => Cow::Borrowed(s3_act::GET_OBJECT),
        "PutObject"
        | "CreateMultipartUpload"
        | "UploadPart"
        | "CompleteMultipartUpload"
        | "CopyObject"
        | "UploadPartCopy" => Cow::Borrowed(s3_act::PUT_OBJECT),
        "DeleteObject" => Cow::Borrowed(s3_act::DELETE_OBJECT),
        "DeleteObjects" => Cow::Borrowed(s3_act::DELETE_OBJECTS),
        "CreateBucket" => Cow::Borrowed(s3_act::CREATE_BUCKET),
        "DeleteBucket" => Cow::Borrowed(s3_act::DELETE_BUCKET),
        "GetBucketLocation" => Cow::Borrowed(s3_act::GET_BUCKET_LOCATION),
        "AbortMultipartUpload" => Cow::Borrowed(s3_act::ABORT_MULTIPART_UPLOAD),
        "ListParts" => Cow::Borrowed(s3_act::LIST_MULTIPART_UPLOAD_PARTS),
        "ListMultipartUploads" => Cow::Borrowed(s3_act::LIST_BUCKET_MULTIPART_UPLOADS),
        "ListBuckets" => Cow::Borrowed(s3_act::LIST_ALL_MY_BUCKETS),
        "GetBucketPolicy" => Cow::Borrowed(s3_act::GET_BUCKET_POLICY),
        "PutBucketPolicy" => Cow::Borrowed(s3_act::PUT_BUCKET_POLICY),
        "DeleteBucketPolicy" => Cow::Borrowed(s3_act::DELETE_BUCKET_POLICY),
        "GetBucketNotificationConfiguration" => Cow::Borrowed(s3_act::GET_BUCKET_NOTIFICATION),
        "PutBucketNotificationConfiguration" => Cow::Borrowed(s3_act::PUT_BUCKET_NOTIFICATION),
        "GetObjectTagging" => Cow::Borrowed(s3_act::GET_OBJECT_TAGGING),
        "PutObjectTagging" => Cow::Borrowed(s3_act::PUT_OBJECT_TAGGING),
        "DeleteObjectTagging" => Cow::Borrowed(s3_act::DELETE_OBJECT_TAGGING),
        "GetObjectAttributes" => Cow::Borrowed(s3_act::GET_OBJECT_ATTRIBUTES),
        operation => Cow::Owned(format!("s3:{operation}")),
    }
}

pub(super) fn resource(bucket: Option<&str>, key: Option<&str>) -> String {
    match (bucket, key) {
        (Some(bucket), Some(key)) => Arn::s3_object(bucket, key).to_gamja_arn(),
        (Some(bucket), None) => Arn::s3_bucket(bucket).to_gamja_arn(),
        _ => "*".to_owned(),
    }
}

pub(super) fn extract_list_params(
    op: &str,
    query: Option<&str>,
) -> (Option<String>, Option<String>, Option<u64>) {
    let mut prefix = None;
    let mut delimiter = None;
    let mut max_keys = None;
    if let Some(query) = query {
        for pair in query.split('&').filter(|part| !part.is_empty()) {
            let (raw_key, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
            match raw_key {
                "prefix" => prefix = percent_decode_form_utf8(raw_val).ok(),
                "delimiter" => delimiter = percent_decode_form_utf8(raw_val).ok(),
                "max-keys" => {
                    max_keys = percent_decode_form_utf8(raw_val)
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok());
                }
                _ => {}
            }
        }
    }
    if prefix.is_none()
        && matches!(
            op,
            "ListObjects" | "ListObjectsV2" | "ListMultipartUploads" | "ListObjectVersions"
        )
    {
        prefix = Some(String::new());
    }
    (prefix, delimiter, max_keys)
}

pub(super) fn load_object_tags_lazy(
    state: &State,
    instance: Option<contracts::containers::BucketInstance>,
    key: Option<&str>,
    needs: &ContextNeeds,
) -> model::Result<LazyResourceContext> {
    if !(needs.needs_existing_object_tags || needs.needs_resource_tags) {
        return Ok(LazyResourceContext::default());
    }
    let (Some(instance), Some(key)) = (instance, key) else {
        return Ok(LazyResourceContext::default());
    };
    let dataset = instance.dataset;
    let info = match state.storage.head_object(dataset, key) {
        Ok(info) => info,
        Err(Error::NotFound) => return Ok(LazyResourceContext::default()),
        Err(err) => return Err(err),
    };
    let meta = crate::object::read_meta(&info)
        .map_err(|_| Error::Corruption("invalid object metadata".into()))?;
    Ok(LazyResourceContext {
        resource_tags: meta.metadata.clone(),
        existing_object_tags: meta.metadata,
        leading_keys: Vec::new(),
    })
}

pub(super) fn run_blocking_sync<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

pub(crate) fn check_anonymous_authorizer(
    authorizer: &Authorizer,
    ctx: &S3AuthContext<'_>,
) -> model::Result<bool> {
    run_blocking_sync(|| {
        let principal = Principal::anonymous();
        let decision =
            ctx.with_authz_request(None, |req| authorizer.authorize(&principal, &req))?;
        Ok(decision.is_allow())
    })
}

pub(super) struct S3BatchAuthMeta {
    pub instance: Option<contracts::containers::BucketInstance>,
    pub transport: crate::server::ClientTransportMeta,
    pub request_id: Option<contracts::RequestId>,
    pub branch_id: Option<String>,
}

pub(super) fn evaluate_authorizer_batch(
    state: &State,
    authorizer: &Authorizer,
    principal: &Principal,
    action: &str,
    bucket: &str,
    keys: &[&str],
    meta: S3BatchAuthMeta,
) -> model::Result<Vec<bool>> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let resources: Vec<String> = keys
        .iter()
        .map(|key| resource(Some(bucket), Some(key)))
        .collect();
    let loaders: Vec<_> = keys
        .iter()
        .map(|&key| {
            move |needs: &ContextNeeds| -> model::Result<LazyResourceContext> {
                load_object_tags_lazy(state, meta.instance, Some(key), needs)
            }
        })
        .collect();
    let mut allowed = Vec::with_capacity(keys.len());
    for (res_chunk, loader_chunk) in resources
        .chunks(auth::authz::MAX_CAPABILITIES_BATCH)
        .zip(loaders.chunks(auth::authz::MAX_CAPABILITIES_BATCH))
    {
        let reqs: Vec<auth::authz::AuthzRequest<'_>> = res_chunk
            .iter()
            .zip(loader_chunk.iter())
            .map(|(res, loader)| {
                let mut req = auth::authz::AuthzRequest::new(action, res);
                req.bucket_instance = meta.instance;
                req.source_ip = meta.transport.source_ip;
                req.secure_transport = meta.transport.secure_transport;
                req.request_id = meta.request_id;
                req.branch_id = meta.branch_id.as_deref();
                req.tag_loader = Some(loader as auth::authz::LazyTagLoader<'_>);
                req
            })
            .collect();
        for cap in authorizer.capabilities(principal, &reqs)? {
            allowed.push(cap.decision.is_allow());
        }
    }
    Ok(allowed)
}
