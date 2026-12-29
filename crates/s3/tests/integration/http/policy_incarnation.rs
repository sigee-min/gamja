use super::*;
use auth::authz::{ActorAuthority, Authorizer, AuthzStore, DenialEmitter, store::PolicyCondition};
use contracts::containers::ownership::PolicyPlan;
use contracts::containers::{BucketInstance, BucketLifecycle, Container, Create, Directory, Kind};
use contracts::headers::{BUCKET_OWNER_GENERATION, RESOURCE_INCARNATION, RESOURCE_REVISION};

use contracts::ownership::{Claims, ContainerClaim};
struct Catalog {
    tables: PlatformTableClient,
    current: Mutex<Option<(Container, ContainerClaim)>>,
    next: AtomicU64,
    reads: AtomicU64,
    active: Arc<AtomicU64>,
}
impl Catalog {
    fn new(tables: &PlatformTableClient) -> Arc<Self> {
        Arc::new(Self {
            tables: tables.clone(),
            current: Mutex::default(),
            next: AtomicU64::default(),
            reads: AtomicU64::default(),
            active: Arc::default(),
        })
    }
}
struct Guard(Arc<AtomicU64>);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
impl Directory for Catalog {
    fn bucket_lifecycle(&self, name: &str) -> Result<BucketLifecycle> {
        Ok(self
            .containers(Kind::Bucket)?
            .into_iter()
            .find(|c| c.name == name)
            .map_or(
                BucketLifecycle::Absent {
                    retired_through: self.next.load(Ordering::SeqCst),
                },
                BucketLifecycle::Active,
            ))
    }
    fn containers(&self, _: Kind) -> Result<Vec<Container>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .current
            .lock()
            .unwrap()
            .iter()
            .map(|(c, _)| c.clone())
            .collect())
    }
    fn create(&self, r: Create) -> Result<Container> {
        let mut current = self.current.lock().unwrap();
        if current.is_some() {
            return Err(Error::Conflict("exists".into()));
        }
        let claim = Claims::open(&self.tables)?.bind_bucket(&r, [1; 16])?;
        let revision = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let c = Container {
            kind: r.kind,
            id: r.name.clone(),
            name: r.name,
            dataset: revision,
            revision,
            slot: 0,
            read_only: false,
            creation_token: r.creation_token,
        };
        *current = Some((c.clone(), claim));
        Ok(c)
    }
    fn enter(&self, ds: DatasetId) -> Result<Box<dyn Send + Sync>> {
        let current = self.current.lock().unwrap();
        if current.as_ref().is_none_or(|(c, _)| c.dataset != ds.0) {
            return Err(Error::NotFound);
        }
        self.active.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Guard(self.active.clone())))
    }
    fn delete(&self, _: Kind, name: &str, revision: u64) -> Result<()> {
        let mut current = self.current.lock().unwrap();
        let (c, claim) = current.as_ref().ok_or(Error::NotFound)?;
        if self.active.load(Ordering::SeqCst) != 0 || c.revision != revision || c.name != name {
            return Err(Error::Conflict("busy or replaced".into()));
        }
        let claims = Claims::open(&self.tables)?;
        let mut actions = claims.plan_delete(claim)?;
        actions.extend(claims.bucket_removal(c, &claim.tenant, Some(claim))?);
        self.tables
            .tables()
            .transact_write(&TransactWriteReq::untokenized(actions))?;
        *current = None;
        Ok(())
    }
}

fn gateway_auth(t: &PlatformTableClient) -> Arc<Authorizer> {
    Arc::new(Authorizer::new(
        Arc::new(AuthzStore::new(t.clone(), Default::default()).unwrap()),
        Arc::new(contracts::QuarantineSet::default()),
        Arc::new(DenialEmitter::new(Duration::from_secs(60), None)),
        120_000,
        1 << 20,
    ))
}

const OLD: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::test-bucket"},{"Effect":"Allow","Principal":{"Gamja":"anonymous"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::test-bucket"}]}"#;
const NEW: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:ListBucket","s3:GetBucketLocation"],"Resource":"arn:aws:s3:::test-bucket"},{"Effect":"Allow","Principal":{"Gamja":"anonymous"},"Action":["s3:ListBucket","s3:GetBucketLocation"],"Resource":"arn:aws:s3:::test-bucket"},{"Effect":"Deny","Principal":{"Gamja":"anonymous"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::test-bucket"},{"Effect":"Deny","Principal":"*","Action":"s3:ListBucket","Resource":"arn:aws:s3:::test-bucket"}]}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recreation_before_epoch_sync_fences_hits_fills_and_delayed_writes() -> Result<()> {
    let counted = Arc::new(CountingTable {
        inner: Arc::new(MemTable::new()),
        policy_pause: Mutex::default(),
        reads: AtomicU64::default(),
    });
    let tables = counted.into_client();
    let a = gateway_auth(&tables);
    provision(a.store(), "root");
    let b = gateway_auth(&tables);
    let dir = Catalog::new(&tables);
    let store = Arc::new(MemObjects::new());
    // Only B consumes the resource grant. Each gateway owns its own epoch tracker.
    let mut cfg = Config::new(memory_persistent_state(), dir.clone());
    let gate = Arc::new(Gate::default());
    cfg.security.credential_provider = Some(Arc::new(Delayed {
        gate: gate.clone(),
        inner: HttpAuthzProvider {
            authorizer: b.clone(),
            principal: http_principal(),
        },
    }));
    cfg.security.authorizer = Some(gateway_kit::security::GatewayAuthorizer::for_test(
        b.clone(),
        tables.clone(),
    ));
    let reader = Running::serve_config(store.clone(), cfg).await;
    let writer = Running::start_cfg(store, Path::new("."), |cfg| {
        cfg.security.bucket_directory = dir.clone();
        cfg.security.authorizer = Some(gateway_kit::security::GatewayAuthorizer::for_test(
            a.clone(),
            tables.clone(),
        ));
        cfg.security.credential_provider = Some(Arc::new(Writer));
    })
    .await;
    let bucket = "/test-bucket";
    assert_eq!(writer.put(bucket, b"").await, 200);
    assert!(matches!(
        writer.put("/test-bucket?policy", OLD.as_bytes()).await,
        200 | 204
    ));
    let old = dir.bucket_instance("test-bucket")?;
    let before = dir.reads.load(Ordering::SeqCst);
    for (index, secret) in [Some(SECRET), None, Some(SECRET), None]
        .into_iter()
        .enumerate()
    {
        if index == 2 {
            assert!(counted.reads.swap(0, Ordering::SeqCst) > 0);
        }
        let response = request(reader.address, "HEAD", bucket, vec![], &[], secret).await;
        assert_eq!(response.status, 200);
        assert_eq!(response.hdr(RESOURCE_INCARNATION), old.id());
        assert_eq!(response.hdr(RESOURCE_REVISION), old.revision.to_string());
        assert_eq!(
            response.headers.get(BUCKET_OWNER_GENERATION),
            secret.map(|_| old.owner_generation.into()).as_ref()
        );
    }
    assert_eq!(dir.reads.load(Ordering::SeqCst) - before, 8);
    assert_eq!(
        counted.reads.load(Ordering::SeqCst),
        0,
        "warm HTTP authorization performed a live read"
    );
    assert!(b.cache().effective_len() >= 2);
    let paused = b.store().local_epochs_handle().load_pair();
    let actor = ActorAuthority::root();
    let write = |binding: BucketInstance, condition, doc| {
        a.store()
            .write_bucket_policy(&actor, "test-bucket", binding, Some(condition), doc)
    };
    let epoch = a.store().epoch_pair()?;
    assert!(write(old, PolicyCondition::Create, Some(NEW.into())).is_err());
    assert!(write(old, PolicyCondition::Revision(99), None).is_err());
    assert_eq!(a.store().epoch_pair()?, epoch);
    // Pause B after it has read the policy and before returning its decision.
    gate.pause.store(true, Ordering::SeqCst);
    let addr = reader.address;
    let delayed = tokio::spawn(async move {
        request(addr, "HEAD", "/test-bucket", vec![], &[], Some(SECRET))
            .await
            .status
    });
    gate.started.notified().await;
    assert_eq!(dir.active.load(Ordering::SeqCst), 1);
    assert_eq!(writer.del(bucket).await, 409);
    gate.resume.notify_one();
    assert_eq!(delayed.await.unwrap(), 200);
    // Capture the old policy on a cold cache miss. Finish inserting it only
    // after the new bucket exists, just as a delayed lifecycle read could.
    let (started, waiting) = tokio::sync::oneshot::channel();
    let (resume, held) = std::sync::mpsc::channel();
    *counted.policy_pause.lock().unwrap() = Some(ReadPause {
        started,
        resume: held,
    });
    let filling = gateway_auth(&tables);
    let delayed_fill = {
        let filling = filling.clone();
        tokio::task::spawn_blocking(move || {
            let mut req = auth::authz::AuthzRequest::new(
                contracts::iam_actions::s3::DELETE_BUCKET,
                "arn:aws:s3:::test-bucket",
            );
            req.bucket_instance = Some(old);
            filling.authorize(&http_principal(), &req)
        })
    };
    waiting.await.unwrap();
    // Lifecycle operations intentionally have no admission guard. Pause after an
    // old grant, then let the replacement win before this delete can execute.
    gate.pause.store(true, Ordering::SeqCst);
    let delayed_delete = tokio::spawn(async move {
        request(addr, "DELETE", "/test-bucket", vec![], &[], Some(SECRET))
            .await
            .status
    });
    gate.started.notified().await;
    assert_eq!(dir.active.load(Ordering::SeqCst), 0);
    assert_eq!(writer.del(bucket).await, 204);
    assert_eq!(reader.put(bucket, b"").await, 403);
    assert_eq!(writer.put(bucket, b"").await, 200);
    let new = dir.bucket_instance("test-bucket")?;
    assert_ne!(old, new);
    let replaced = writer.req("HEAD", bucket).await;
    assert_eq!(replaced.status, 200);
    assert_eq!(new.owner_generation, old.owner_generation + 1);
    assert_ne!(replaced.hdr(RESOURCE_INCARNATION), old.id());
    assert_eq!(replaced.hdr(RESOURCE_INCARNATION), new.id());
    assert_eq!(
        replaced.hdr(BUCKET_OWNER_GENERATION),
        new.owner_generation.to_string()
    );
    gate.resume.notify_one();
    assert_eq!(delayed_delete.await.unwrap(), 409);
    assert_eq!(dir.bucket_instance("test-bucket")?, new);
    assert!(write(old, PolicyCondition::Create, Some(OLD.into())).is_err());
    let before = a.store().epoch_pair()?.1;
    write(new, PolicyCondition::Create, Some(NEW.into()))?;
    assert_eq!(a.store().epoch_pair()?.1, before + 1);
    resume.send(()).unwrap();
    assert!(delayed_fill.await.unwrap()?.is_allow());
    let mut replacement = auth::authz::AuthzRequest::new(
        contracts::iam_actions::s3::DELETE_BUCKET,
        "arn:aws:s3:::test-bucket",
    );
    replacement.bucket_instance = Some(new);
    assert!(
        !filling
            .authorize(&http_principal(), &replacement)?
            .is_allow()
    );
    assert_eq!(filling.store().local_epochs_handle().load_pair(), paused);
    assert!(
        b.store()
            .resource_policy_for("test-bucket", Some(old))
            .is_err()
    );
    for secret in [Some(SECRET), None] {
        for path in [bucket, "/missing-bucket"] {
            let response = request(reader.address, "HEAD", path, vec![], &[], secret).await;
            assert_eq!(response.status, 403);
            for header in [
                RESOURCE_INCARNATION,
                RESOURCE_REVISION,
                BUCKET_OWNER_GENERATION,
            ] {
                assert!(!response.headers.contains_key(header));
            }
        }
    }
    // A cache miss for the retired generation must fail closed even if the
    // replacement policy would allow the action for its own generation.
    let fresh = gateway_auth(&tables);
    let mut stale = auth::authz::AuthzRequest::new(
        contracts::iam_actions::s3::GET_BUCKET_LOCATION,
        "arn:aws:s3:::test-bucket",
    );
    stale.bucket_instance = Some(old);
    assert!(fresh.authorize(&http_principal(), &stale).is_err());
    assert_eq!(fresh.cache().effective_len(), 0);
    assert_eq!(reader.del(bucket).await, 403);
    for secret in [Some(SECRET), None] {
        assert_eq!(
            request(
                reader.address,
                "GET",
                "/test-bucket?location",
                vec![],
                &[],
                secret
            )
            .await
            .status,
            200
        );
    }
    assert_eq!(b.store().local_epochs_handle().load_pair(), paused);
    assert_eq!(writer.del(bucket).await, 204);
    assert!(a.store().get_resource_policy("test-bucket")?.is_none());
    reader.stop().await;
    writer.stop().await;
    Ok(())
}

async fn policy_reader(
    dir: Arc<Catalog>,
    tables: &PlatformTableClient,
    auth: &Arc<Authorizer>,
    gate: Arc<Gate>,
) -> Running {
    let mut cfg = Config::new(memory_persistent_state(), dir);
    cfg.security.credential_provider = Some(Arc::new(Delayed {
        gate,
        inner: HttpAuthzProvider {
            authorizer: auth.clone(),
            principal: http_principal(),
        },
    }));
    cfg.security.authorizer = Some(gateway_kit::security::GatewayAuthorizer::for_test(
        auth.clone(),
        tables.clone(),
    ));
    Running::serve_config(Arc::new(MemObjects::new()), cfg).await
}

fn parent(dir: &Catalog, store: &AuthzStore) -> Result<Container> {
    provision(store, "root");
    let owner = store.reserve_bucket_owner("test-bucket", "root", None)?;
    let c = dir.create(Create {
        kind: Kind::Bucket,
        name: owner.bucket,
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: owner.creation_token.clone(),
    })?;
    store.activate_bucket_owner(
        &c.name,
        owner.generation,
        &c.bucket_instance_id(),
        owner.creation_token.as_deref().unwrap(),
    )?;
    Ok(c)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_positive_generation_denies_signed_and_anonymous_before_cache_fill() -> Result<()> {
    use contracts::containers::ownership::{BucketPolicy, OwnerSource, PolicyWrite};
    let tables = mem_tables();
    let auth = gateway_auth(&tables);
    let store = auth.store();
    let dir = Catalog::new(&tables);
    let c = parent(&dir, store)?;
    let port = tables.tables().clone();
    let PolicyPlan::Publish(mut actions) = (s3::bucket::PolicyPublisher {
        authorizer: &auth,
        inline_policy: None,
        session_policy: None,
    })
    .actions(
        OwnerSource {
            schema: tables.ensure().clone(),
            read: Arc::new(move |req| port.get_item(req)),
        },
        &c,
        &http_principal(),
        &PolicyWrite {
            parent_id: c.bucket_instance_id(),
            expected_revision: None,
            document: Some(OLD.into()),
        },
    )?
    else {
        panic!("expected final policy plan")
    };
    // Keep the catalog, owner, bucket id, document and revision intact.
    let TransactWriteAction::Put { item, .. } = &mut actions[1] else {
        panic!("expected policy put")
    };
    let AttributeValue::B(raw) = item.get_mut("val").unwrap() else {
        panic!("expected policy bytes")
    };
    let mut row: auth::authz::ResourcePolicyRecord = serde_json::from_slice(raw).unwrap();
    assert_eq!(row.bucket_id, c.bucket_instance_id());
    row.owner_generation += 1;
    *raw = serde_json::to_vec(&row).unwrap();
    let rev = model::ChunkId::from_bytes(raw).0.to_vec();
    item.insert("rev".into(), AttributeValue::B(rev));
    tables.tables().transact_write(&TransactWriteReq {
        items: actions.into_iter().map(Arc::new).collect(),
        client_request_token: None,
    })?;
    assert!(matches!(
        store.get_resource_policy(&c.name),
        Err(Error::Unauthorized)
    ));
    let reader = policy_reader(dir, &tables, &auth, Arc::new(Gate::default())).await;
    for secret in [Some(SECRET), None] {
        assert_eq!(
            request(reader.address, "HEAD", "/test-bucket", vec![], &[], secret)
                .await
                .status,
            403
        );
        assert_eq!(auth.cache().effective_len(), 0);
    }
    reader.stop().await;
    Ok(())
}

struct Writer;
#[async_trait::async_trait]
impl s3::CredentialProvider for Writer {
    async fn resolve_principal(
        &self,
        key: &str,
        _: Option<&str>,
    ) -> Result<Option<contracts::authz::Principal>> {
        Ok((key == ACCESS).then(http_principal))
    }
    async fn lookup(&self, key: &str) -> Result<Option<s3::SigningCredential>> {
        Ok((key == ACCESS).then(|| s3::SigningCredential {
            secret_key: SECRET.into(),
            session_token: None,
            expires_at: None,
            principal: "writer".into(),
        }))
    }
    async fn authorize(&self, key: &str, _: Option<&str>, _: &str, _: &str) -> Result<bool> {
        Ok(key == ACCESS)
    }
}

#[derive(Default)]
struct Gate {
    pause: AtomicBool,
    started: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

struct Delayed {
    gate: Arc<Gate>,
    inner: HttpAuthzProvider,
}
#[async_trait::async_trait]
impl s3::CredentialProvider for Delayed {
    async fn lookup(&self, key: &str) -> Result<Option<s3::SigningCredential>> {
        self.inner.lookup(key).await
    }
    async fn authorize(
        &self,
        key: &str,
        token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        self.inner.authorize(key, token, action, resource).await
    }
    async fn authorize_context(
        &self,
        key: &str,
        token: Option<&str>,
        ctx: &s3::S3AuthContext<'_>,
    ) -> Result<bool> {
        let result = self.inner.authorize_context(key, token, ctx).await;
        if self.gate.pause.swap(false, Ordering::SeqCst) {
            self.gate.started.notify_one();
            self.gate.resume.notified().await;
        }
        result
    }
}
