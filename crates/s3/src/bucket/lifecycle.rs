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

#[cfg(test)]
mod tests {
    use super::*;
    fn create_with_ownership(
        dir: &dyn Directory,
        auth: Option<&GatewayAuthorizer>,
        name: &str,
        ns: Option<&str>,
    ) -> S3Result<()> {
        create_checked(find_live_bucket(dir, name)?, dir, auth, name, ns)
    }
    fn delete_with_ownership(
        dir: &dyn Directory,
        auth: Option<&AuthzStore>,
        name: &str,
    ) -> S3Result<()> {
        delete_checked(find_live_bucket(dir, name)?.live, dir, auth, name)
    }
    use auth::authz::BucketOwnerState;
    use contracts::{table::PlatformTableClient, test_support::MemTable};
    use model::{DatasetId, Error, Result};
    use parking_lot::Mutex;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    };

    #[derive(Default)]
    struct TestDirectory {
        buckets: Mutex<Vec<Container>>,
        pending_creating: Mutex<std::collections::HashMap<String, Option<String>>>,
        next_id: AtomicU64,
        fail_create: AtomicBool,
        fail_create_after_pending_write: AtomicBool,
        fail_delete_conflict: AtomicBool,
        fail_delete_io: AtomicBool,
        /// When non-zero, fail `containers()` calls after decrementing to 0.
        fail_list_after_n: AtomicUsize,
        fail_list: AtomicBool,
    }

    impl Directory for TestDirectory {
        fn bucket_lifecycle(&self, name: &str) -> Result<BucketLifecycle> {
            let retired_through = self.next_id.load(Ordering::SeqCst);
            Ok(self
                .containers(Kind::Bucket)?
                .into_iter()
                .find(|c| c.name == name)
                .map_or(
                    BucketLifecycle::Absent { retired_through },
                    BucketLifecycle::Active,
                ))
        }
        fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
            if self.fail_list.load(Ordering::SeqCst) {
                return Err(Error::backend_message("simulated catalog list failure"));
            }
            let remaining = self.fail_list_after_n.load(Ordering::SeqCst);
            if remaining > 0 && self.fail_list_after_n.fetch_sub(1, Ordering::SeqCst) == 1 {
                self.fail_list.store(true, Ordering::SeqCst);
            }
            Ok(self
                .buckets
                .lock()
                .iter()
                .filter(|c| c.kind == kind)
                .cloned()
                .collect())
        }

        fn create(&self, request: Create) -> Result<Container> {
            if self.fail_create.load(Ordering::SeqCst) {
                return Err(Error::backend_message("simulated catalog create failure"));
            }
            if self.fail_create_after_pending_write.load(Ordering::SeqCst) {
                // Simulate real catalog: persist `phase = "creating"` with `creation_token`
                // before `initialize()` fails.
                self.pending_creating
                    .lock()
                    .entry(request.name)
                    .or_insert(request.creation_token);
                return Err(Error::backend_message(
                    "simulated catalog initialize failure after writing creating",
                ));
            }
            let mut guard = self.buckets.lock();
            if guard
                .iter()
                .any(|c| c.kind == request.kind && c.name == request.name)
            {
                return Err(Error::Conflict("bucket already exists".into()));
            }
            let mut pending = self.pending_creating.lock();
            if let Some(existing_token) = pending.get(&request.name)
                && *existing_token != request.creation_token
            {
                return Err(Error::Conflict(
                    "pending creation has different token".into(),
                ));
            }
            pending.remove(&request.name);
            let seq = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
            let container = Container {
                kind: request.kind,
                name: request.name.clone(),
                id: request.name,
                dataset: seq,
                revision: seq,
                slot: 0,
                read_only: request.read_only,
                creation_token: request.creation_token,
            };
            guard.push(container.clone());
            Ok(container)
        }

        fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
            if self.fail_delete_io.load(Ordering::SeqCst) {
                return Err(Error::backend_message("simulated catalog delete failure"));
            }
            if self.fail_delete_conflict.load(Ordering::SeqCst) {
                return Err(Error::Conflict("bucket not empty".into()));
            }
            let mut guard = self.buckets.lock();
            let pos = guard
                .iter()
                .position(|c| c.kind == kind && c.name == name && c.revision == revision)
                .ok_or(Error::NotFound)?;
            guard.remove(pos);
            Ok(())
        }

        fn enter(&self, _dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
            Ok(Box::new(()))
        }
    }

    fn authz_store() -> GatewayAuthorizer {
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let store = Arc::new(AuthzStore::new(tables.clone(), Default::default()).unwrap());
        GatewayAuthorizer::for_test(
            Arc::new(auth::authz::Authorizer::new(
                store,
                Arc::new(contracts::QuarantineSet::default()),
                Arc::new(auth::authz::DenialEmitter::new(
                    std::time::Duration::from_secs(60),
                    None,
                )),
                120_000,
                4096,
            )),
            tables,
        )
    }

    #[tokio::test]
    async fn create_reserves_and_releases_only_on_the_authorizer_backend() {
        let persistent = crate::test_support::in_memory_persistent_state();
        let multipart = AuthzStore::new(persistent.tables.clone(), Default::default()).unwrap();
        let dir = Arc::new(TestDirectory::default());
        let auth = authz_store();
        let mut cfg = crate::Config::new(persistent.clone(), dir.clone());
        cfg.security.authorizer = Some(auth.clone());
        cfg.security.credential_provider =
            Some(crate::test_support::AllowAllTestProvider::arc("ak", "sk"));
        let gateway = Gateway::new(persistent.parts, cfg).unwrap();
        let request = || {
            let mut r = S3Request {
                input: CreateBucketInput::builder()
                    .bucket("orders".into())
                    .build()
                    .unwrap(),
                method: http::Method::PUT,
                uri: http::Uri::from_static("/orders"),
                headers: Default::default(),
                extensions: Default::default(),
                credentials: Some(s3s::auth::Credentials {
                    access_key: "ak".into(),
                    secret_key: "sk".into(),
                }),
                region: None,
                service: Some("s3".into()),
                trailing_headers: None,
            };
            crate::authentication::insert_test_identity(&mut r, "ak", "user:ak");
            r
        };
        dir.fail_create.store(true, Ordering::SeqCst);
        assert!(create(&gateway, request()).await.is_err());
        let released = auth
            .store()
            .get_bucket_owner_record("orders")
            .unwrap()
            .unwrap();
        assert_eq!(released.lease_expires_at_ms, Some(0));
        assert!(
            multipart
                .get_bucket_owner_record("orders")
                .unwrap()
                .is_none()
        );
        dir.fail_create.store(false, Ordering::SeqCst);
        create(&gateway, request()).await.unwrap();
        let active = auth.store().get_bucket_owner("orders").unwrap().unwrap();
        assert_eq!(active.creation_token, released.creation_token);
        assert_eq!(
            active.bucket_id,
            Some(dir.buckets.lock()[0].bucket_instance_id())
        );
        assert!(
            multipart
                .get_bucket_owner_record("orders")
                .unwrap()
                .is_none()
        );
        // A stale directory miss must still encounter the Active owner CAS guard.
        dir.buckets.lock().clear();
        assert!(create(&gateway, request()).await.is_err());
        assert!(dir.buckets.lock().is_empty());
        assert_eq!(
            auth.store().get_bucket_owner("orders").unwrap(),
            Some(active)
        );
    }

    #[test]
    fn stack_create_reclaims_released_retirement_conflict_under_cas() -> Result<()> {
        use contracts::{
            containers::ownership::{BucketOwnership, OwnerSource},
            table::TransactWriteReq,
        };
        let dir = TestDirectory::default();
        let auth = authz_store();
        let store = auth.store();
        let tables = auth.tables();
        // A retiring name is absent from listing but still conflicts on create.
        dir.pending_creating.lock().insert("orders".into(), None);
        assert!(create_with_ownership(&dir, Some(&auth), "orders", Some("racer")).is_err());
        let released = store.get_bucket_owner_record("orders")?.unwrap();
        assert_eq!(released.state, BucketOwnerState::Creating);
        assert_eq!(released.lease_expires_at_ms, Some(0));
        dir.pending_creating.lock().remove("orders");
        let candidate = Container {
            kind: Kind::Bucket,
            name: "orders".into(),
            id: "orders".into(),
            dataset: 73,
            revision: 12,
            slot: 0,
            read_only: false,
            creation_token: None,
        };
        let plan = || {
            let port = tables.tables().clone();
            crate::bucket::Ownership.activate(
                OwnerSource {
                    schema: tables.ensure().clone(),
                    read: Arc::new(move |req| port.get_item(req)),
                },
                &candidate,
                "acme",
            )
        };
        let apply = |action| {
            tables.tables().transact_write(&TransactWriteReq {
                items: vec![Arc::new(action)],
                client_request_token: None,
            })
        };
        let (_, stale) = plan()?;
        let live = store.reserve_bucket_owner("orders", "racer", None)?;
        assert!(plan().is_err());
        assert!(apply(stale).is_err());
        assert_eq!(store.get_bucket_owner_record("orders")?, Some(live.clone()));
        store.release_bucket_owner_create_lease(
            "orders",
            live.generation,
            live.attempt_id.unwrap(),
            live.creation_token.as_deref().unwrap(),
        )?;
        let (token, action) = plan()?;
        apply(action)?;
        let active = store.get_bucket_owner("orders")?.unwrap();
        assert_eq!(active.owner_namespace, "acme");
        assert_eq!(active.bucket_id, Some(candidate.bucket_instance_id()));
        assert_eq!(active.creation_token, Some(token));
        assert!(plan().is_err());
        Ok(())
    }

    #[test]
    fn interrupted_create_after_catalog_publish_recovers_only_for_matching_token() {
        let dir = TestDirectory::default();
        let auth = authz_store();
        let store = auth.store();

        // 1. Create 1 reserves (gen=1, token=t1), publishes bucket with token=t1, then crashes
        //    before activation.
        let r1 = store.reserve_bucket_owner("alpha", "team-a", None).unwrap();
        let t1 = r1.creation_token.clone().unwrap();
        let published = dir
            .create(Create {
                kind: Kind::Bucket,
                name: "alpha".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: Some(t1.clone()),
            })
            .unwrap();
        assert!(store.get_bucket_owner("alpha").unwrap().is_none());

        // Retry by team-a matches creation_token=t1 and heals to Active under team-a.
        create_with_ownership(&dir, Some(&auth), "alpha", Some("team-a")).unwrap();
        let active = store.get_bucket_owner("alpha").unwrap().unwrap();
        assert_eq!(active.owner_namespace, "team-a");
        assert_eq!(
            active.bucket_id.as_deref(),
            Some(published.bucket_instance_id().as_str())
        );
        assert_eq!(active.creation_token.as_deref(), Some(t1.as_str()));

        // Original slow creator activating with matching (gen, instance_id, token) is idempotent.
        let idempotent = store
            .activate_bucket_owner("alpha", r1.generation, &published.bucket_instance_id(), &t1)
            .unwrap();
        assert_eq!(idempotent, active);
    }

    #[test]
    fn expired_lease_superseded_while_catalog_create_in_flight_cannot_bind_wrong_owner() {
        let dir = TestDirectory::default();
        let auth = authz_store();
        let store = auth.store();

        // 1. Create 1 (team-a) reserves gen=1, token=t1 at t=1_000, then stalls before dir.create.
        let r1 = store
            .reserve_bucket_owner_at("race", "team-a", None, 1_000, 30_000)
            .unwrap();
        let t1 = r1.creation_token.clone().unwrap();

        // 2. Lease expires at t=31_000; Create 2 (team-b) supersedes with gen=2, token=t2.
        let r2 = store
            .reserve_bucket_owner_at("race", "team-b", None, 31_000, 30_000)
            .unwrap();
        let t2 = r2.creation_token.clone().unwrap();
        assert_ne!(t1, t2);

        // 3. Create 1's in-flight catalog create now completes with token=t1!
        let published1 = dir
            .create(Create {
                kind: Kind::Bucket,
                name: "race".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: Some(t1.clone()),
            })
            .unwrap();

        // 4. Create 2 (team-b) retries and sees the live bucket (token=t1), while AuthzStore
        //    holds team-b's Creating reservation (token=t2). Reconciliation MUST reject the token
        //    mismatch and MUST NOT bind team-b's reservation to team-a's published bucket!
        assert!(create_with_ownership(&dir, Some(&auth), "race", Some("team-b")).is_err());
        assert!(
            store.get_bucket_owner("race").unwrap().is_none(),
            "mismatched creation_token must never activate under wrong reservation"
        );

        // 5. Create 1's own activation fails with Conflict (superseded) and rolls back its bucket.
        assert!(
            store
                .activate_bucket_owner(
                    "race",
                    r1.generation,
                    &published1.bucket_instance_id(),
                    &t1,
                )
                .is_err()
        );
        dir.delete(Kind::Bucket, "race", published1.revision)
            .unwrap();
        store
            .abort_bucket_owner_create("race", r1.generation, r1.attempt_id.unwrap(), &t1)
            .unwrap();
        // Create 2's reservation (gen=2, token=t2) is untouched by Create 1's abort.
        let still_r2 = store.get_bucket_owner_record("race").unwrap().unwrap();
        assert_eq!(still_r2.generation, r2.generation);
        assert_eq!(still_r2.creation_token.as_deref(), Some(t2.as_str()));
    }

    #[test]
    fn delete_failure_with_followup_catalog_lookup_failure_preserves_recoverable_ownership() {
        let dir = TestDirectory::default();
        let auth = authz_store();
        let store = auth.store();

        create_with_ownership(&dir, Some(&auth), "zeta", Some("team-a")).unwrap();
        let live = dir.containers(Kind::Bucket).unwrap().pop().unwrap();
        let instance_id = live.bucket_instance_id();

        // First `containers()` succeeds (initial lookup in delete_with_ownership), then `dir.delete`
        // fails with I/O error AND the follow-up recovery `containers()` lookup ALSO fails!
        dir.fail_list_after_n.store(1, Ordering::SeqCst);
        dir.fail_delete_io.store(true, Ordering::SeqCst);
        assert!(delete_with_ownership(&dir, Some(store), "zeta").is_err());

        // Ownership record MUST still exist in recoverable `Deleting` state (NOT finalized/dropped!)
        // even though the bucket is still live in the catalog.
        let raw = store
            .get_bucket_owner_record("zeta")
            .unwrap()
            .expect("ownership record must be preserved when recovery lookup fails");
        assert_eq!(raw.state, BucketOwnerState::Deleting);
        assert_eq!(raw.owner_namespace, "team-a");
        assert_eq!(raw.bucket_id.as_deref(), Some(instance_id.as_str()));
        assert!(store.get_bucket_owner("zeta").unwrap().is_none());

        // Once catalog recovers and bucket is non-empty, a retry after lease expiry takes over
        // Deleting, observes BucketNotEmpty + confirmed live bucket, and restores Active!
        dir.fail_list.store(false, Ordering::SeqCst);
        dir.fail_delete_io.store(false, Ordering::SeqCst);
        dir.fail_delete_conflict.store(true, Ordering::SeqCst);
        let (gen2, attempt2) = store
            .mark_bucket_owner_deleting_at(
                "zeta",
                &instance_id,
                live.creation_token.as_deref(),
                raw.lease_expires_at_ms.unwrap() + 1,
                30_000,
            )
            .unwrap()
            .unwrap();
        store
            .restore_bucket_owner_active("zeta", &instance_id, gen2, attempt2)
            .unwrap();
        let recovered = store.get_bucket_owner("zeta").unwrap().unwrap();
        assert_eq!(recovered.owner_namespace, "team-a");
        assert_eq!(recovered.bucket_id.as_deref(), Some(instance_id.as_str()));
    }

    #[test]
    fn concurrent_deletes_and_recreation_race_preserve_exact_instance_ownership() {
        let dir = TestDirectory::default();
        let auth = authz_store();
        let store = auth.store();

        let stale = find_live_bucket(&dir, "delta").unwrap();
        create_with_ownership(&dir, Some(&auth), "delta", Some("team-a")).unwrap();
        let c1 = dir.containers(Kind::Bucket).unwrap().pop().unwrap();
        let id1 = c1.bucket_instance_id();

        let (gen_a, attempt_a) = store
            .mark_bucket_owner_deleting_at(
                "delta",
                &id1,
                c1.creation_token.as_deref(),
                1_000,
                30_000,
            )
            .unwrap()
            .unwrap();

        // The stale observation predates c1, so it cannot prove retirement
        // or replace Delete A's ownership and lease.
        let deleting = store.get_bucket_owner_record("delta").unwrap().unwrap();
        assert_eq!(deleting.state, BucketOwnerState::Deleting);
        assert!(create_checked(stale, &dir, Some(&auth), "delta", Some("racer")).is_err());
        assert_eq!(
            store.get_bucket_owner_record("delta").unwrap().unwrap(),
            deleting
        );

        // Concurrent Delete B is rejected while Delete A holds an unexpired lease.
        assert!(
            store
                .mark_bucket_owner_deleting_at(
                    "delta",
                    &id1,
                    c1.creation_token.as_deref(),
                    5_000,
                    30_000,
                )
                .is_err()
        );

        // Delete B takes over after lease expiry, removes c1; stale Delete A cannot restore Active.
        let (gen_b, attempt_b) = store
            .mark_bucket_owner_deleting_at(
                "delta",
                &id1,
                c1.creation_token.as_deref(),
                35_000,
                30_000,
            )
            .unwrap()
            .unwrap();
        dir.delete(Kind::Bucket, "delta", c1.revision).unwrap();
        store
            .restore_bucket_owner_active("delta", &id1, gen_a, attempt_a)
            .unwrap();
        assert!(store.get_bucket_owner("delta").unwrap().is_none());

        // Same-name recreation by team-b creates c2 (new dataset:revision + generation).
        create_with_ownership(&dir, Some(&auth), "delta", Some("team-b")).unwrap();
        let owner2 = store.get_bucket_owner("delta").unwrap().unwrap();
        assert_eq!(owner2.owner_namespace, "team-b");
        assert_eq!(owner2.generation, gen_b + 1);

        // Stale Delete B waking up to finalize c1 cannot remove c2's ownership.
        store
            .finalize_delete_bucket_owner("delta", &id1, gen_b, attempt_b)
            .unwrap();
        assert_eq!(store.get_bucket_owner("delta").unwrap().unwrap(), owner2);
    }

    #[test]
    fn interrupted_catalog_init_preserves_original_token_for_immediate_and_post_lease_retry() {
        let dir = TestDirectory::default();
        let auth = authz_store();
        let store = auth.store();

        // 1. Catalog writes pending `creating` record with token t1, then fails `initialize()`.
        dir.fail_create_after_pending_write
            .store(true, Ordering::SeqCst);
        assert!(create_with_ownership(&dir, Some(&auth), "initfail", Some("team-a")).is_err());

        // Owner reservation MUST retain the original token with its lease released (not deleted).
        let preserved = store
            .get_bucket_owner_record("initfail")
            .unwrap()
            .expect("Creating reservation must be preserved after catalog initialize failure");
        assert_eq!(preserved.state, BucketOwnerState::Creating);
        let original_token = preserved.creation_token.clone().unwrap();

        // Immediate retry by team-a reuses the exact original token, resumes the pending catalog
        // record, and activates ownership cleanly.
        dir.fail_create_after_pending_write
            .store(false, Ordering::SeqCst);
        create_with_ownership(&dir, Some(&auth), "initfail", Some("team-a")).unwrap();
        let active = store.get_bucket_owner("initfail").unwrap().unwrap();
        assert_eq!(active.owner_namespace, "team-a");
        assert_eq!(
            active.creation_token.as_deref(),
            Some(original_token.as_str())
        );

        // 2. Simulated hard crash after catalog wrote `creating` (lease expires naturally):
        //    same-owner retry after lease expiry still reuses the original token and succeeds.
        let r1 = store
            .reserve_bucket_owner_at("initcrash", "team-a", None, 1_000, 30_000)
            .unwrap();
        let t1 = r1.creation_token.clone().unwrap();
        dir.pending_creating
            .lock()
            .insert("initcrash".into(), Some(t1.clone()));
        let r2 = store
            .reserve_bucket_owner_at("initcrash", "team-a", None, 35_000, 30_000)
            .unwrap();
        assert_eq!(r2.generation, r1.generation);
        assert_eq!(r2.creation_token.as_deref(), Some(t1.as_str()));
        let created = dir
            .create(Create {
                kind: Kind::Bucket,
                name: "initcrash".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: r2.creation_token.clone(),
            })
            .unwrap();
        store
            .activate_bucket_owner(
                "initcrash",
                r2.generation,
                &created.bucket_instance_id(),
                &t1,
            )
            .unwrap();
        assert_eq!(
            store
                .get_bucket_owner("initcrash")
                .unwrap()
                .unwrap()
                .owner_namespace,
            "team-a"
        );
    }

    #[test]
    fn stale_create_attempt_release_and_abort_leave_replacement_lease_intact() {
        let auth = authz_store();
        let store = auth.store();

        // Attempt 1 (team-a) reserves (gen=1, attempt=1, token=t1) at t=1_000.
        let r1 = store
            .reserve_bucket_owner_at("fenced", "team-a", None, 1_000, 30_000)
            .unwrap();
        let t1 = r1.creation_token.clone().unwrap();
        let a1 = r1.attempt_id.unwrap();

        // Lease expires at t=35_000; same-owner retry (Attempt 2) preserves (gen=1, token=t1)
        // while advancing attempt_id=2 and setting a fresh live lease (until t=65_000).
        let r2 = store
            .reserve_bucket_owner_at("fenced", "team-a", None, 35_000, 30_000)
            .unwrap();
        assert_eq!(r2.generation, r1.generation);
        assert_eq!(r2.creation_token.as_deref(), Some(t1.as_str()));
        assert_ne!(r2.attempt_id, r1.attempt_id);
        let live_lease = r2.lease_expires_at_ms;

        // Delayed failure from stale Attempt 1 tries BOTH release_lease and abort with (gen=1, a1, t1).
        store
            .release_bucket_owner_create_lease("fenced", r1.generation, a1, &t1)
            .unwrap();
        store
            .abort_bucket_owner_create("fenced", r1.generation, a1, &t1)
            .unwrap();

        // Attempt 2's reservation, attempt_id, and live lease MUST remain completely intact!
        let current = store.get_bucket_owner_record("fenced").unwrap().unwrap();
        assert_eq!(current.state, BucketOwnerState::Creating);
        assert_eq!(current.generation, r2.generation);
        assert_eq!(current.attempt_id, r2.attempt_id);
        assert_eq!(current.creation_token.as_deref(), Some(t1.as_str()));
        assert_eq!(current.lease_expires_at_ms, live_lease);

        // Because Attempt 2's lease is still live at t=40_000, a competing create is still blocked.
        assert!(
            store
                .reserve_bucket_owner_at("fenced", "team-b", None, 40_000, 30_000)
                .is_err()
        );
    }
}
