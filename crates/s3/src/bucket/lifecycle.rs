use crate::{Gateway, authentication::resolve_actor_authority};
use auth::authz::AuthzStore;
use contracts::containers::{BucketLifecycle, Container, Create, Directory, Kind};
use gateway_kit::security::GatewayAuthorizer;
use s3s::{S3Request, S3Response, S3Result, dto::*};

#[derive(Clone, Default)]
pub(crate) struct Observation {
    pub(crate) live: Option<Container>,
    retired_through: u64,
}

pub(crate) async fn create(
    g: &Gateway,
    r: S3Request<CreateBucketInput>,
) -> S3Result<S3Response<CreateBucketOutput>> {
    if r.input.create_bucket_configuration.is_some() {
        return Err(s3s::s3_error!(InvalidLocationConstraint));
    }
    let authorizer = g.state.config.security.authorizer.clone();
    let owner_namespace = if authorizer.is_some() {
        Some(
            resolve_actor_authority(&g.state, &r)
                .await?
                .caller_namespace,
        )
    } else {
        None
    };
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
            owner_namespace.as_deref(),
        )
    })
    .await?;
    Ok(S3Response::new(CreateBucketOutput::default()))
}

pub(crate) async fn delete(
    g: &Gateway,
    r: S3Request<DeleteBucketInput>,
) -> S3Result<S3Response<DeleteBucketOutput>> {
    let authorizer = g.state.config.security.authorizer.clone();
    let dir = std::sync::Arc::clone(&g.state.config.security.bucket_directory);
    let expected = r
        .extensions
        .get::<Observation>()
        .and_then(|o| o.live.clone());
    let name = r.input.bucket;
    g.blocking(move || {
        let store = authorizer.as_deref().map(auth::authz::Authorizer::store);
        delete_checked(
            expected,
            dir.as_ref(),
            store.map(std::sync::Arc::as_ref),
            &name,
        )
    })
    .await?;
    Ok(S3Response::new(DeleteBucketOutput::default()))
}

/// Two-phase bucket creation bound by a shared `creation_token`:
/// - If a live bucket already exists in the catalog, reconcile `Creating` -> `Active` ONLY if the
///   live bucket's `creation_token` matches the `Creating` ownership reservation.
/// - Otherwise reserve ownership (`Creating`, `generation + 1`, unique `creation_token`) BEFORE
///   calling `dir.create` with that exact `creation_token`, then activate with the catalog
///   instance ID `(dataset:revision)` and `creation_token`, rolling back on failure.
fn create_checked(
    observation: Observation,
    dir: &dyn Directory,
    authorizer: Option<&GatewayAuthorizer>,
    name: &str,
    owner_namespace: Option<&str>,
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
    let owner_namespace = owner_namespace.ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    let store = authorizer.store();
    if let Some(live) = current {
        let instance_id = live.bucket_instance_id();
        if let Some(healed) = store
            .reconcile_published_bucket_owner(name, &instance_id, live.creation_token.as_deref())
            .map_err(crate::object::storage_error)?
            && healed.owner_namespace == owner_namespace
        {
            return Ok(());
        }
        return Err(crate::object::storage_error(model::Error::Conflict(
            "bucket already exists".into(),
        )));
    }
    let reserved = super::ownership::reserve(
        authorizer.tables(),
        name,
        owner_namespace,
        observation.retired_through,
    )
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
                // Release the lease (fenced by `attempt_id`) so an immediate retry can resume with
                // the same `token` without clearing a newer attempt's live lease.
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
    let instance_id = created.bucket_instance_id();
    if let Err(err) = store.activate_bucket_owner(name, reserved.generation, &instance_id, token) {
        if created.creation_token.as_deref() == Some(token) {
            let _ = dir.delete(Kind::Bucket, name, created.revision);
        }
        let _ = store.abort_bucket_owner_create(name, reserved.generation, attempt_id, token);
        return Err(crate::object::storage_error(err));
    }
    Ok(())
}

/// Two-phase bucket deletion:
/// - Exclusively mark the bucket instance's ownership `Deleting` with a per-attempt token and
///   lease BEFORE `dir.delete`.
/// - On `dir.delete` failure:
///   - If the catalog confirms this exact instance is active or reserved -> restore `Active`.
///   - If the catalog confirms retirement of this revision -> finalize deletion.
///   - If the catalog lookup itself fails -> preserve the recoverable `Deleting` state (NEVER
///     finalize deletion on unknown lookup error) and return the error.
/// - On `dir.delete` success -> finalize deletion guarded by `(instance_id, generation, attempt_id)`.
fn delete_checked(
    current: Option<Container>,
    dir: &dyn Directory,
    store: Option<&AuthzStore>,
    name: &str,
) -> S3Result<()> {
    let c = current.ok_or_else(|| s3s::s3_error!(NoSuchBucket))?;
    if c.name != name {
        return Err(s3s::s3_error!(OperationAborted));
    }
    let instance_id = c.bucket_instance_id();
    let deleting_token = match store {
        Some(store) => store
            .mark_bucket_owner_deleting(name, &instance_id, c.creation_token.as_deref())
            .map_err(crate::object::storage_error)?,
        None => None,
    };
    if let Err(err) = dir.delete(Kind::Bucket, name, c.revision) {
        if let (Some(store), Some((generation, attempt_id))) = (store, deleting_token) {
            // A publication can hide the parent until projection, including
            // on abort. Only the durable lifecycle lookup can prove retirement.
            match dir.bucket_lifecycle(name) {
                Ok(BucketLifecycle::Active(live) | BucketLifecycle::Reserved(live))
                    if live.kind == Kind::Bucket
                        && live.name == name
                        && live.creation_token == c.creation_token
                        && live.bucket_instance() == c.bucket_instance() =>
                {
                    let _ = store.restore_bucket_owner_active(
                        name,
                        &instance_id,
                        generation,
                        attempt_id,
                    );
                }
                Ok(BucketLifecycle::Absent { retired_through })
                    if c.revision <= retired_through =>
                {
                    let _ = store.finalize_delete_bucket_owner(
                        name,
                        &instance_id,
                        generation,
                        attempt_id,
                    );
                }
                Ok(_) | Err(_) => {
                    // No retirement proof. Leave Deleting recoverable.
                }
            }
        }
        return Err(match err {
            model::Error::Conflict(_) => s3s::s3_error!(BucketNotEmpty),
            e => crate::object::storage_error(e),
        });
    }
    if let (Some(store), Some((generation, attempt_id))) = (store, deleting_token) {
        store
            .finalize_delete_bucket_owner(name, &instance_id, generation, attempt_id)
            .map_err(crate::object::storage_error)?;
    }
    Ok(())
}

pub(crate) fn find_live_bucket(dir: &dyn Directory, name: &str) -> S3Result<Observation> {
    match dir
        .bucket_lifecycle(name)
        .map_err(crate::object::storage_error)?
    {
        BucketLifecycle::Absent { retired_through } => Ok(Observation {
            live: None,
            retired_through,
        }),
        BucketLifecycle::Active(c) if c.kind == Kind::Bucket && c.name == name => Ok(Observation {
            live: Some(c),
            retired_through: 0,
        }),
        _ => Err(s3s::s3_error!(OperationAborted)),
    }
}

