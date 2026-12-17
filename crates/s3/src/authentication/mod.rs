//! SigV4 signing lookup and current per-request authorization. No credential fallback in provider mode.
mod batch;
mod context;
pub mod provider;
mod token;

use crate::{
    authentication::provider::{S3AuthContext, S3LazyTagLoader},
    server::{ClientTransportMeta, State},
};
use auth::authz::ActorAuthority;
pub(crate) use batch::evaluate_batch_permissions;
pub(crate) use context::check_anonymous_authorizer;
use context::{action, extract_list_params, load_object_tags_lazy, resource, run_blocking_sync};
use contracts::{authz::ContextNeeds, containers::BucketInstance};
use model::DatasetId;
use s3s::{
    S3Request, S3Result,
    access::{S3Access, S3AccessContext},
};
use std::sync::Arc;

#[derive(Clone)]
struct Identity {
    _lease: Option<Arc<dyn Send + Sync>>,
    bucket: Option<String>,
    instance: Option<BucketInstance>,
    access_key: String,
    principal: String,
    session_token: Option<String>,
    branch_id: Option<String>,
    is_anonymous: bool,
}

pub(crate) struct Access(pub Arc<State>);

#[async_trait::async_trait]
impl S3Access for Access {
    async fn check(&self, context: &mut S3AccessContext<'_>) -> S3Result<()> {
        let transport = context
            .extensions_mut()
            .get::<ClientTransportMeta>()
            .copied()
            .unwrap_or_default();
        let req_id = context
            .extensions_mut()
            .get::<contracts::RequestId>()
            .copied();
        let permit = context
            .extensions_mut()
            .get::<Arc<contracts::stream_admission::Admission>>()
            .cloned();
        let bucket = context.s3_path().get_bucket_name();
        let key = context.s3_path().as_object().map(|(_, key)| key);
        let op = context.s3_op().name();
        let mutation = matches!(
            op,
            "CreateBucket"
                | "DeleteBucket"
                | "PutBucketPolicy"
                | "DeleteBucketPolicy"
                | "PutBucketNotificationConfiguration"
        );
        let control = mutation
            || matches!(
                op,
                "ListBuckets"
                    | "HeadBucket"
                    | "GetBucketLocation"
                    | "GetBucketPolicy"
                    | "GetBucketNotificationConfiguration"
            );
        let action = action(op);
        let resource = resource(bucket, key);
        let (s3_prefix, s3_delimiter, s3_max_keys) = extract_list_params(op, context.uri().query());

        let signed = if let Some(credentials) = context.credentials() {
            let access_key = credentials.access_key.clone();
            let session_token = token::extract(context.headers(), context.uri())?;
            let Some(provider) = &self.0.config.security.credential_provider else {
                return Err(s3s::s3_error!(AccessDenied));
            };
            let (credential, policy) = match provider::take_request_credential(&access_key) {
                Some(session) => (session.credential, Some(session.policy)),
                None => (
                    provider::lookup(provider.as_ref(), &access_key).await?,
                    None,
                ),
            };
            if credential
                .expires_at
                .is_some_and(|expiry| expiry <= crate::object::now())
            {
                return Err(s3s::s3_error!(ExpiredToken));
            }
            match (
                credential.session_token.as_deref(),
                session_token.as_deref(),
            ) {
                (Some(expected), Some(supplied))
                    if model::crypto::ct_eq(expected.as_bytes(), supplied.as_bytes()) => {}
                (None, None) => {}
                _ => return Err(s3s::s3_error!(InvalidToken)),
            }

            let policy = if mutation
                && let Some(live) = provider
                    .refresh_mutation(&access_key, &credential)
                    .await
                    .map_err(provider_error)?
            {
                Some(live.policy)
            } else {
                policy
            };
            Some((access_key, session_token, credential, policy, provider))
        } else {
            if bucket.is_none() || self.0.config.security.authorizer.is_none() {
                return Err(s3s::s3_error!(AccessDenied));
            }
            None
        };
        if self.0.config.security.plane.is_some() && permit.is_none() {
            return Err(s3s::s3_error!(ServiceUnavailable));
        }
        if let Some(permit) = permit {
            permit
                .handoff(signed.is_some() && control)
                .map_err(|_| s3s::s3_error!(SlowDown))?;
        }
        // Keep directory failures private until the caller has independently
        // established permission. A failed admission never reaches a handler.
        let mut lifecycle = None;
        let admission = match bucket {
            Some(name) if matches!(op, "CreateBucket" | "DeleteBucket") => {
                let dir = self.0.config.security.bucket_directory.clone();
                let name = name.to_owned();
                tokio::task::spawn_blocking(move || {
                    crate::bucket::find_live_bucket(dir.as_ref(), &name)
                })
                .await
                .map_err(|_| s3s::s3_error!(ServiceUnavailable))?
                .map(|observation| {
                    let instance = observation.live.as_ref().map(|c| c.bucket_instance());
                    lifecycle = Some(observation);
                    (instance, None)
                })
            }
            Some(name) => resolve_and_enter_bucket(&self.0, name, op).await,
            None => Ok((None, None)),
        };
        let instance = admission.as_ref().ok().and_then(|v| v.0);
        let loader_state = self.0.clone();

        let branch_id = resolve_authz_branch_id(
            &self.0,
            op,
            &action,
            bucket,
            signed.is_some(),
            context.headers(),
            context.uri(),
        )
        .await?;
        let loader_key = key.map(str::to_owned);
        let loader =
            move |needs: &ContextNeeds| -> model::Result<auth::authz::LazyResourceContext> {
                load_object_tags_lazy(&loader_state, instance, loader_key.as_deref(), needs)
            };
        let auth_ctx = S3AuthContext {
            bucket_instance: instance,
            action: &action,
            resource: &resource,
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
            s3_prefix: s3_prefix.as_deref(),
            s3_delimiter: s3_delimiter.as_deref(),
            s3_max_keys,
            branch_id: branch_id.as_deref(),
            tag_loader: Some(&loader as S3LazyTagLoader<'_>),
            request_id: req_id,
        };

        let (access_key, session_token, principal, is_anonymous, owner) =
            if let Some((access_key, session_token, credential, policy, provider)) = signed {
                let authorization = if let Some(policy) = policy {
                    run_blocking_sync(|| policy(&auth_ctx))
                } else {
                    provider
                        .authorize_context_with_owner(
                            &access_key,
                            session_token.as_deref(),
                            &auth_ctx,
                        )
                        .await
                }
                .map_err(provider_error)?;
                if !authorization.allowed {
                    return Err(s3s::s3_error!(AccessDenied));
                }
                (
                    access_key,
                    session_token,
                    credential.principal,
                    false,
                    authorization.owner,
                )
            } else {
                let authorizer = self
                    .0
                    .config
                    .security
                    .authorizer
                    .as_ref()
                    .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
                if !check_anonymous_authorizer(authorizer, &auth_ctx).map_err(provider_error)? {
                    return Err(s3s::s3_error!(AccessDenied));
                }
                (
                    String::new(),
                    None,
                    "anonymous".to_owned(),
                    true,
                    contracts::s3_events::S3EventOwner::Unverified,
                )
            };
        let (instance, lease) = admission?;
        let identity = Identity {
            _lease: lease,
            bucket: bucket.map(str::to_owned),
            instance,
            access_key,
            principal,
            session_token,
            branch_id,
            is_anonymous,
        };
        if let contracts::s3_events::S3EventOwner::Verified {
            bucket_generation, ..
        } = &owner
            && !instance.is_some_and(|i| {
                i.owner_generation != 0
                    && *bucket_generation == format!("{}:{}", i.id(), i.owner_generation)
            })
        {
            return Err(s3s::s3_error!(AccessDenied));
        }
        crate::server::bind_request_identity(&identity.principal, owner);
        if let Some(live) = lifecycle {
            context.extensions_mut().insert(live);
        }
        context.extensions_mut().insert(identity);
        Ok(())
    }
}

async fn resolve_authz_branch_id(
    state: &State,
    op: &str,
    action: &str,
    bucket: Option<&str>,
    signed: bool,
    headers: &http::HeaderMap,
    uri: &http::Uri,
) -> S3Result<Option<String>> {
    if !signed {
        return Ok(None);
    }
    let Some(bucket) = bucket else {
        return Ok(None);
    };
    let Some(branch_op) = contracts::authz::S3BranchOp::from_s3_op_name(op) else {
        return Ok(None);
    };
    if branch_op.iam_action() != action {
        return Ok(None);
    }
    // Single parsed selector from BranchMiddleware; never re-parse x-gamja-branch here.
    let Some(selector) =
        crate::server::current_request_scope::<contracts::branch::BranchSelector>()
    else {
        return Ok(None);
    };
    // Historical as-of reads can read main history outside the branch fork snapshot.
    if selector.as_of_ms.is_some() {
        return Ok(None);
    }
    let Some(raw_branch) = selector.branch_name.as_deref() else {
        return Ok(None);
    };
    if !auth::sigv4::is_sigv4_header_signed(headers, uri, contracts::headers::BRANCH) {
        return Ok(None);
    }
    let Ok(branch_id) = contracts::branch::BranchId::parse(raw_branch) else {
        return Ok(None);
    };
    if branch_id.is_main() {
        return Ok(None);
    }
    let Some(resolver) = state.config.security.branch_resolver.clone() else {
        return Ok(None);
    };
    let lookup_id = branch_id.clone();
    let branch = tokio::task::spawn_blocking(move || resolver.get_branch(&lookup_id))
        .await
        .map_err(|_| s3s::s3_error!(ServiceUnavailable))?
        .map_err(provider_error)?;
    let Some(branch) = branch else {
        return Ok(None);
    };
    let belongs_to_bucket = branch.branch_id == branch_id
        && branch.status == contracts::branch::BranchStatus::Active
        && matches!(&branch.scope, contracts::branch::BranchScope::Bucket(name) if name == bucket);
    Ok(belongs_to_bucket.then(|| branch.branch_id.as_str().to_owned()))
}

async fn resolve_and_enter_bucket(
    state: &State,
    bucket: &str,
    op: &str,
) -> S3Result<(Option<BucketInstance>, Option<Arc<dyn Send + Sync>>)> {
    let is_lifecycle = op == "CreateBucket" || op == "DeleteBucket";
    if !is_lifecycle {
        let directory = Arc::clone(&state.config.security.bucket_directory);
        let bucket_name = bucket.to_owned();
        let (dataset, lease) = tokio::task::spawn_blocking(move || {
            enter_bucket_directory(directory.as_ref(), &bucket_name)
        })
        .await
        .map_err(|_| s3s::s3_error!(ServiceUnavailable))??;
        return Ok((Some(dataset), Some(lease)));
    }
    Ok((None, None))
}

pub(crate) fn instance<T>(request: &S3Request<T>) -> Option<BucketInstance> {
    request
        .extensions
        .get::<Identity>()
        .and_then(|i| i.instance)
}

fn enter_bucket_directory(
    directory: &dyn contracts::containers::Directory,
    bucket: &str,
) -> S3Result<(BucketInstance, Arc<dyn Send + Sync>)> {
    let admission = directory.admit_bucket(bucket).map_err(|e| match e {
        model::Error::Conflict(_) => s3s::s3_error!(OperationAborted),
        other => crate::object::storage_error(other),
    })?;
    Ok((admission.instance, Arc::from(admission.guard)))
}

pub(crate) fn authorize<T>(
    state: &State,
    request: &S3Request<T>,
    bucket: &str,
    _write: bool,
) -> S3Result<DatasetId> {
    if state.internal
        && let Some(web) = request.extensions.get::<crate::multipart::web::Identity>()
    {
        if web.target.namespace != bucket {
            return Err(s3s::s3_error!(AccessDenied));
        }
        return Ok(DatasetId(web.target.dataset));
    }
    if let Some(identity) = request.extensions.get::<Identity>()
        && identity.is_anonymous
    {
        if identity.bucket.as_deref() == Some(bucket)
            && let Some(dataset) = identity.instance
        {
            return Ok(dataset.dataset);
        }
        return Err(s3s::s3_error!(AccessDenied));
    }
    let _ = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if state.config.security.credential_provider.is_none() {
        return Err(s3s::s3_error!(AccessDenied));
    }
    let identity = validated_identity(request)?;
    if identity.bucket.as_deref() == Some(bucket)
        && let Some(dataset) = identity.instance
    {
        return Ok(dataset.dataset);
    }
    #[cfg(test)]
    if identity.bucket.is_none() {
        return resolve_bucket(state, bucket);
    }
    Err(s3s::s3_error!(AccessDenied))
}

fn validated_identity<T>(request: &S3Request<T>) -> S3Result<&Identity> {
    let identity = request
        .extensions
        .get::<Identity>()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if request
        .credentials
        .as_ref()
        .is_none_or(|credentials| credentials.access_key != identity.access_key)
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(identity)
}

pub(crate) fn owner<T>(state: &State, request: &S3Request<T>) -> S3Result<String> {
    if state.internal
        && let Some(web) = request.extensions.get::<crate::multipart::web::Identity>()
    {
        return Ok(web.target.owner.clone());
    }
    if request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous)
    {
        return Ok("anonymous".to_owned());
    }
    if state.config.security.credential_provider.is_none() {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(validated_identity(request)?.principal.clone())
}

pub(crate) async fn resolve_actor_authority<T>(
    state: &State,
    request: &S3Request<T>,
) -> S3Result<ActorAuthority> {
    if request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous)
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    let Some(provider) = &state.config.security.credential_provider else {
        return Err(s3s::s3_error!(AccessDenied));
    };
    let identity = validated_identity(request)?;
    if let Some(principal) = provider
        .resolve_principal(&identity.access_key, identity.session_token.as_deref())
        .await
        .map_err(provider_error)?
    {
        return Ok(ActorAuthority::from_principal(&principal));
    }
    Ok(ActorAuthority::root())
}

#[doc(hidden)]
pub async fn authenticate_in_process<T>(
    gateway: &crate::Gateway,
    request: &mut S3Request<T>,
    bucket: &str,
    action: &str,
) -> model::Result<()> {
    let credentials = request
        .credentials
        .as_ref()
        .ok_or(model::Error::Unauthorized)?;
    let Some(provider) = &gateway.state.config.security.credential_provider else {
        return Err(model::Error::Unauthorized);
    };
    let res = resource(Some(bucket), None);
    let mut auth_ctx = S3AuthContext::new(action, &res);
    let cred = provider
        .lookup(&credentials.access_key)
        .await?
        .ok_or(model::Error::Unauthorized)?;
    if cred.session_token.is_some() || cred.expires_at.is_some_and(|t| t <= crate::object::now()) {
        return Err(model::Error::Unauthorized);
    }
    let (instance, lease) = resolve_and_enter_bucket(&gateway.state, bucket, "")
        .await
        .map_err(|_| model::Error::Unauthorized)?;
    auth_ctx.bucket_instance = instance;
    if !provider
        .authorize_context(&credentials.access_key, None, &auth_ctx)
        .await?
    {
        return Err(model::Error::Unauthorized);
    }

    request.extensions.insert(Identity {
        _lease: lease,
        bucket: Some(bucket.to_owned()),
        instance,
        access_key: credentials.access_key.clone(),
        principal: cred.principal,
        session_token: None,
        branch_id: None,
        is_anonymous: false,
    });
    Ok(())
}

pub(crate) async fn copy_source<T>(
    state: &State,
    request: &S3Request<T>,
    name: &str,
) -> S3Result<(BucketInstance, Arc<dyn Send + Sync>)> {
    if let Some(identity) = request.extensions.get::<Identity>()
        && identity.bucket.as_deref() == Some(name)
    {
        return identity
            .instance
            .zip(identity._lease.clone())
            .ok_or_else(|| s3s::s3_error!(AccessDenied));
    }
    let (binding, guard) = resolve_and_enter_bucket(state, name, "GetObject")
        .await
        .map_err(|err| {
            if err.code() == &s3s::S3ErrorCode::NoSuchKey {
                s3s::s3_error!(NoSuchBucket)
            } else {
                err
            }
        })?;
    binding
        .zip(guard)
        .ok_or_else(|| s3s::s3_error!(AccessDenied))
}

pub(crate) async fn allowed<T>(
    state: &State,
    request: &S3Request<T>,
    action: &str,
    bucket: Option<&str>,
    instance: BucketInstance,
    key: Option<&str>,
) -> S3Result<bool> {
    let transport = request
        .extensions
        .get::<ClientTransportMeta>()
        .copied()
        .unwrap_or_default();
    let res = resource(bucket, key);
    let loader_state = state;

    let loader_key = key.map(str::to_owned);
    let loader = move |needs: &ContextNeeds| -> model::Result<auth::authz::LazyResourceContext> {
        load_object_tags_lazy(loader_state, Some(instance), loader_key.as_deref(), needs)
    };
    let req_id = request.extensions.get::<contracts::RequestId>().copied();
    let auth_ctx = S3AuthContext {
        bucket_instance: Some(instance),
        action,
        resource: &res,
        source_ip: transport.source_ip,
        secure_transport: transport.secure_transport,
        s3_prefix: None,
        s3_delimiter: None,
        s3_max_keys: None,
        branch_id: None,
        tag_loader: Some(&loader as S3LazyTagLoader<'_>),
        request_id: req_id,
    };

    if request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous)
    {
        let Some(authorizer) = &state.config.security.authorizer else {
            return Ok(false);
        };
        return check_anonymous_authorizer(authorizer, &auth_ctx).map_err(provider_error);
    }

    let _ = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    let Some(provider) = &state.config.security.credential_provider else {
        return Err(s3s::s3_error!(AccessDenied));
    };
    let identity = validated_identity(request)?;
    provider
        .authorize_context(
            &identity.access_key,
            identity.session_token.as_deref(),
            &auth_ctx,
        )
        .await
        .map_err(provider_error)
}

/// Credential-provider failure: an unknown key is `InvalidAccessKeyId`, and a
/// provider fault or a concurrent provider update is `ServiceUnavailable` (the
/// request did not supply a failed precondition and may succeed on retry);
/// every other kind follows [`crate::object::storage_error`].
pub(crate) fn provider_error(error: model::Error) -> s3s::S3Error {
    use model::ErrorKind as K;
    match error.kind() {
        K::NotFound => s3s::s3_error!(InvalidAccessKeyId),
        K::Conflict | K::Corruption | K::Io | K::Backend => {
            s3s::s3_error!(error, ServiceUnavailable)
        }
        _ => crate::object::storage_error(error),
    }
}

pub(crate) fn resolve_bucket(state: &State, bucket: &str) -> S3Result<DatasetId> {
    let directory = &state.config.security.bucket_directory;
    let lookup = || {
        directory.bucket(bucket).map_err(|e| match e {
            model::Error::NotFound => s3s::s3_error!(NoSuchBucket),
            e => crate::object::storage_error(e),
        })
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(lookup)
        }
        _ => lookup(),
    }
}
pub(crate) fn lease<T>(request: &S3Request<T>) -> Option<Arc<dyn Send + Sync>> {
    request
        .extensions
        .get::<Identity>()
        .and_then(|i| i._lease.clone())
        .or_else(|| {
            request
                .extensions
                .get::<crate::multipart::web::Identity>()
                .and_then(|i| i.target.lease.clone())
        })
}

#[cfg(test)]
pub(crate) fn bind_test_bucket<T>(
    request: &mut S3Request<T>,
    bucket: &str,
    instance: BucketInstance,
) {
    let identity = request.extensions.get_mut::<Identity>().unwrap();
    identity.instance = Some(instance);
    identity.bucket = Some(bucket.into());
}
#[cfg(test)]
pub(crate) fn insert_test_identity<T>(
    request: &mut S3Request<T>,
    access_key: &str,
    principal: &str,
) {
    request.extensions.insert(Identity {
        _lease: None,
        bucket: None,
        instance: None,
        access_key: access_key.to_owned(),
        principal: principal.to_owned(),
        session_token: None,
        branch_id: None,
        is_anonymous: false,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::containers::{Container, Create, Directory, Kind};
    use parking_lot::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct TestDir {
        buckets: AtomicUsize,
        enters: AtomicUsize,
        next_ds: Mutex<Option<DatasetId>>,
        flip: AtomicBool,
        blocker: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }
    impl Directory for TestDir {
        fn containers(&self, _: Kind) -> model::Result<Vec<Container>> {
            Ok(Vec::new())
        }
        fn create(&self, _: Create) -> model::Result<Container> {
            Err(model::Error::InvalidArgument("unused".into()))
        }
        fn delete(&self, _: Kind, _: &str, _: u64) -> model::Result<()> {
            Ok(())
        }
        fn enter(&self, _: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
            self.enters.fetch_add(1, Ordering::SeqCst);
            if self.flip.load(Ordering::SeqCst) {
                *self.next_ds.lock() = Some(DatasetId(99));
            }
            Ok(Box::new(()))
        }
        fn bucket_instance(&self, name: &str) -> model::Result<BucketInstance> {
            Ok(BucketInstance {
                dataset: self.bucket(name)?,
                owner_generation: 0,
                revision: 1,
            })
        }
        fn bucket(&self, name: &str) -> model::Result<DatasetId> {
            self.buckets.fetch_add(1, Ordering::SeqCst);
            if let Some(rx) = self.blocker.lock().take() {
                let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
            }
            if let Some(ds) = *self.next_ds.lock() {
                return Ok(ds);
            }
            match name {
                "bucket-a" => Ok(DatasetId(11)),
                "bucket-b" => Ok(DatasetId(22)),
                _ => Err(model::Error::NotFound),
            }
        }
    }

    struct DummyProv;
    #[async_trait::async_trait]
    impl crate::CredentialProvider for DummyProv {
        async fn lookup(&self, ak: &str) -> model::Result<Option<crate::SigningCredential>> {
            Ok(Some(crate::SigningCredential {
                secret_key: "secret".into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{ak}"),
            }))
        }
        async fn authorize(
            &self,
            _: &str,
            _: Option<&str>,
            _: &str,
            _: &str,
        ) -> model::Result<bool> {
            Ok(true)
        }
    }

    struct DummyObj;
    impl contracts::ObjectService for DummyObj {
        fn head_object(&self, _: DatasetId, _: &str) -> model::Result<model::ObjectInfo> {
            Err(model::Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn std::io::Read,
            _: model::ObjectCondition,
            _: &[u8],
        ) -> model::Result<model::PutOutcome> {
            Err(model::Error::NotFound)
        }
        fn get_range(
            &self,
            _: &model::ObjectInfo,
            _: u64,
            _: u64,
            _: &mut dyn std::io::Write,
        ) -> model::Result<()> {
            Err(model::Error::NotFound)
        }
        fn delete_object(
            &self,
            _: DatasetId,
            _: &str,
            _: model::ObjectCondition,
        ) -> model::Result<()> {
            Err(model::Error::NotFound)
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> model::Result<model::ObjectPage> {
            Ok(model::ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> model::Result<()> {
            Err(model::Error::NotFound)
        }
    }

    fn make_state(dir: Arc<TestDir>) -> (tempfile::TempDir, Arc<State>) {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = crate::Config::new(crate::test_support::in_memory_persistent_state(), dir);
        cfg.security.credential_provider = Some(Arc::new(DummyProv));
        (
            tmp,
            crate::Gateway::new(Arc::new(DummyObj), cfg)
                .unwrap()
                .state
                .clone(),
        )
    }

    #[tokio::test]
    async fn actions_cached_identity_resolve_race_and_nonblocking_directory() {
        for (op, want) in [
            ("ListObjectsV2", "s3:ListBucket"),
            ("GetObject", "s3:GetObject"),
            ("PutObject", "s3:PutObject"),
            ("UploadPartCopy", "s3:PutObject"),
            ("DeleteObjects", "s3:DeleteObjects"),
            ("ListParts", "s3:ListMultipartUploadParts"),
            ("ListBuckets", "s3:ListAllMyBuckets"),
            ("GetObjectAttributes", "s3:GetObjectAttributes"),
        ] {
            let r = action(op);
            assert!(
                matches!(r, std::borrow::Cow::Borrowed(_)) && r.as_ref() == want,
                "{op}"
            );
        }
        let custom = action("CustomOperation");
        assert!(
            matches!(custom, std::borrow::Cow::Owned(_)) && custom.as_ref() == "s3:CustomOperation"
        );

        let dir = Arc::new(TestDir::default());
        let (_tmp, state) = make_state(dir.clone());
        let (ds, lease) = resolve_and_enter_bucket(&state, "bucket-a", "GetObject")
            .await
            .unwrap();
        assert_eq!(
            (
                ds.map(|i| i.dataset),
                lease.is_some(),
                dir.buckets.load(Ordering::SeqCst),
                dir.enters.load(Ordering::SeqCst)
            ),
            (Some(DatasetId(11)), true, 2, 1)
        );
        let mut req = S3Request {
            input: (),
            method: http::Method::GET,
            uri: http::Uri::from_static("/bucket-a/key"),
            headers: http::HeaderMap::new(),
            extensions: http::Extensions::new(),
            credentials: Some(s3s::auth::Credentials {
                access_key: "ak".into(),
                secret_key: "sk".into(),
            }),
            region: None,
            service: None,
            trailing_headers: None,
        };
        req.extensions.insert(Identity {
            _lease: lease,
            bucket: Some("bucket-a".into()),
            instance: ds,
            access_key: "ak".into(),
            principal: "user:ak".into(),
            session_token: None,
            branch_id: None,
            is_anonymous: false,
        });
        assert_eq!(
            (
                authorize(&state, &req, "bucket-a", false).unwrap(),
                dir.buckets.load(Ordering::SeqCst)
            ),
            (DatasetId(11), 2)
        );
        assert!(authorize(&state, &req, "bucket-b", false).is_err());
        assert_eq!(dir.buckets.load(Ordering::SeqCst), 2);

        let dir = Arc::new(TestDir::default());
        dir.flip.store(true, Ordering::SeqCst);
        let (_tmp, state) = make_state(dir.clone());
        let err = resolve_and_enter_bucket(&state, "bucket-a", "GetObject")
            .await
            .err()
            .unwrap();
        assert_eq!(
            (err.code(), dir.enters.load(Ordering::SeqCst)),
            (&s3s::S3ErrorCode::OperationAborted, 1)
        );
        let (ds, lease) = resolve_and_enter_bucket(&state, "bucket-a", "DeleteBucket")
            .await
            .unwrap();
        assert!(ds.is_none() && lease.is_none() && dir.enters.load(Ordering::SeqCst) == 1);
    }

    #[test]
    fn cold_directory_check_does_not_block_current_thread_tokio_reactor() {
        let dir = Arc::new(TestDir::default());
        let (tx, rx) = std::sync::mpsc::channel();
        *dir.blocker.lock() = Some(rx);
        let (_tmp, state) = make_state(dir.clone());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let task = tokio::spawn(async move {
                    resolve_and_enter_bucket(&state, "bucket-a", "GetObject").await
                });
                while dir.buckets.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
                tx.send(()).unwrap();
                let (ds, lease) = task.await.unwrap().unwrap();
                assert_eq!(
                    (ds.map(|i| i.dataset), lease.is_some()),
                    (Some(DatasetId(11)), true)
                );
            });
    }
}
