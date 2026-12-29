use crate::{Gateway, authentication::Creation};
use contracts::containers::{BucketLifecycle, Container, Create, Directory, Kind};
use gateway_kit::security::GatewayAuthorizer;
use s3s::{S3Request, S3Response, S3Result, dto::*};

#[derive(Clone, Default)]
pub(crate) struct Observation {
    pub(crate) live: Option<Container>,
}

pub(crate) async fn create(
    g: &Gateway,
    r: S3Request<CreateBucketInput>,
) -> S3Result<S3Response<CreateBucketOutput>> {
    if r.input.create_bucket_configuration.is_some() {
        return Err(s3s::s3_error!(InvalidLocationConstraint));
    }
    let authorizer = g.state.config.security.authorizer.clone();
    let creation = r.extensions.get::<Creation>().cloned();
    let dir = std::sync::Arc::clone(&g.state.config.security.bucket_directory);
    let expected = r
        .extensions
        .get::<Observation>()
        .cloned()
        .unwrap_or_default();
    let name = r.input.bucket;
    g.blocking(move || {
        create_checked(
            expected,
            dir.as_ref(),
            authorizer.as_ref(),
            &name,
            creation.as_ref(),
        )
    })
    .await?;
    Ok(S3Response::new(CreateBucketOutput::default()))
}

pub(crate) async fn delete(
    g: &Gateway,
    r: S3Request<DeleteBucketInput>,
) -> S3Result<S3Response<DeleteBucketOutput>> {
    let dir = std::sync::Arc::clone(&g.state.config.security.bucket_directory);
    let expected = r
        .extensions
        .get::<Observation>()
        .and_then(|o| o.live.clone());
    let name = r.input.bucket;
    g.blocking(move || {
        let current = expected.ok_or_else(|| s3s::s3_error!(NoSuchBucket))?;
        if current.name != name {
            return Err(s3s::s3_error!(OperationAborted));
        }
        dir.delete(Kind::Bucket, &name, current.revision)
            .map_err(|err| match err {
                model::Error::Conflict(_) => s3s::s3_error!(BucketNotEmpty),
                e => crate::object::storage_error(e),
            })
    })
    .await?;
    Ok(S3Response::new(DeleteBucketOutput::default()))
}

/// Two-phase bucket creation bound by a shared `creation_token`:
/// - If a live bucket already exists in the catalog, reconcile `Creating` -> `Active` ONLY if the
///   live bucket's `creation_token` matches the `Creating` ownership reservation.
/// - Otherwise reserve ownership (`Creating`, `generation + 1`, unique `creation_token`) BEFORE
///   calling `dir.create` with that exact `creation_token`, then activate with the catalog
///   instance ID `(dataset:revision)` and `creation_token`. Unknown activation preserves the binding.
fn create_checked(
    observation: Observation,
    dir: &dyn Directory,
    authorizer: Option<&GatewayAuthorizer>,
    name: &str,
    creation: Option<&Creation>,
) -> S3Result<()> {
    let current = observation.live;
    if current.as_ref().is_some_and(|c| c.name != name) {
        return Err(s3s::s3_error!(OperationAborted));
    }
    let Some(authorizer) = authorizer else {
        dir.create(Create {
            kind: Kind::Bucket,
            name: name.to_owned(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })
        .map_err(crate::object::storage_error)?;
        return Ok(());
    };
    let creation = creation.ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    let store = authorizer.store();
    if let Some(live) = current {
        let instance_id = live.bucket_instance_id();
        if let Some(healed) = store
            .reconcile_published_bucket_owner(name, &instance_id, live.creation_token.as_deref())
            .map_err(crate::object::storage_error)?
            && healed.owner_namespace == creation.namespace
            && healed.tenant_incarnation == creation.incarnation
        {
            return Ok(());
        }
        return Err(crate::object::storage_error(model::Error::Conflict(
            "bucket already exists".into(),
        )));
    }
    let reserved = super::ownership::reserve(authorizer.tables(), name, creation)
        .map_err(crate::object::storage_error)?;
    let token = reserved.creation_token.as_deref().ok_or_else(|| {
        crate::object::storage_error(model::Error::Corruption("missing creation token".into()))
    })?;
    let attempt_id = reserved.attempt_id.ok_or_else(|| {
        crate::object::storage_error(model::Error::Corruption("missing attempt id".into()))
    })?;
    let created = match dir.create(Create {
        kind: Kind::Bucket,
        name: name.to_owned(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: Some(token.to_owned()),
    }) {
        Ok(created) => created,
        Err(err) => {
            if matches!(err.kind(), model::ErrorKind::InvalidArgument) {
                let _ =
                    store.abort_bucket_owner_create(name, reserved.generation, attempt_id, token);
            } else {
                // Catalog may have durably persisted a pending `creating` record with `token`.
                // Only an attempt that has not acquired a claim can release the lease.
                let _ = store.release_bucket_owner_create_lease(
                    name,
                    reserved.generation,
                    attempt_id,
                    token,
                );
            }
            return Err(crate::object::storage_error(err));
        }
    };
    if created.name != name
        || created.creation_token.as_deref() != Some(token)
        || created.kind != Kind::Bucket
    {
        return Err(s3s::s3_error!(OperationAborted));
    }
    let instance_id = created.bucket_instance_id();
    store
        .activate_bucket_owner(name, reserved.generation, &instance_id, token)
        .map_err(crate::object::storage_error)?;
    Ok(())
}

pub(crate) fn find_live_bucket(dir: &dyn Directory, name: &str) -> S3Result<Observation> {
    match dir
        .bucket_lifecycle(name)
        .map_err(crate::object::storage_error)?
    {
        BucketLifecycle::Absent { .. } => Ok(Observation::default()),
        BucketLifecycle::Active(c) if c.kind == Kind::Bucket && c.name == name => {
            Ok(Observation { live: Some(c) })
        }
        _ => Err(s3s::s3_error!(OperationAborted)),
    }
}
