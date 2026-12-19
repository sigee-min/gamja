//! Remote `contracts::containers::{Directory, UploadActivity}` client over `/v1/catalog`.

mod cache;
mod lease;

pub use lease::SharedDatasetLease;

use super::{AgentPool, ClientConfig, Connection, Target};
use crate::server::catalog as cat;
use cache::ResolutionCache;
use contracts::containers::{
    BucketAdmission, BucketInstance, BucketLifecycle, Container, Create, Directory, Kind,
    UploadActivity,
};
use lease::SharedLeaseManager;
use model::{DatasetId, Error, Result};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const DEFAULT_RESOLVE_TTL: Duration = Duration::from_secs(3);
const DEFAULT_LEASE_GRACE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
pub(super) struct CatalogTimings {
    pub(super) resolve_ttl: Duration,
    pub(super) lease_ttl_ms: u32,
    pub(super) grace_period: Duration,
}

impl Default for CatalogTimings {
    fn default() -> Self {
        Self {
            resolve_ttl: DEFAULT_RESOLVE_TTL,
            lease_ttl_ms: cat::DEFAULT_LEASE_TTL_MS,
            grace_period: DEFAULT_LEASE_GRACE,
        }
    }
}

#[derive(Clone)]
pub struct CatalogClient {
    target: Target,
    shared: Arc<CatalogClientShared>,
}

struct CatalogClientShared {
    generation: AtomicU64,
    resolution: ResolutionCache,
    leases: Arc<SharedLeaseManager>,
}

impl CatalogClient {
    /// Retire the cached grant before an exclusive catalog mutation. In-flight
    /// requests keep their leases until their last guard drops.
    pub fn release_cached_admission(&self, kind: Kind, name: &str) -> Result<()> {
        self.sync_generation();
        if let Some(dataset) = self.shared.resolution.invalidate(kind, name) {
            self.shared.leases.invalidate_and_release(dataset);
        } else {
            self.shared.leases.release_all_idle();
        }
        Ok(())
    }

    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub fn with_tls(
        config: ClientConfig,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer_tls(
            config,
            server_ca_pem,
            client_certificate_pem,
            client_key_pem,
        )?))
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<pki::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Self::with_timings(config, tls, CatalogTimings::default())
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self::from_target(Target::Direct(connection), CatalogTimings::default())
    }

    pub(crate) fn from_pool(pool: AgentPool) -> Self {
        Self::from_target(Target::Pooled(pool), CatalogTimings::default())
    }

    pub(super) fn with_timings(
        config: ClientConfig,
        tls: Option<pki::tls::ClientTlsConfig>,
        timings: CatalogTimings,
    ) -> Result<Self> {
        Ok(Self::from_target(
            Target::Direct(Connection::peer(config, tls)?),
            timings,
        ))
    }

    fn from_target(target: Target, timings: CatalogTimings) -> Self {
        let shared = Arc::new(CatalogClientShared {
            generation: AtomicU64::new(target.generation()),
            resolution: ResolutionCache::new(timings.resolve_ttl),
            leases: Arc::new(SharedLeaseManager::new(timings)),
        });
        Self { target, shared }
    }

    fn sync_generation(&self) {
        let generation = self.target.generation();
        if self.shared.generation.swap(generation, Ordering::AcqRel) != generation {
            self.shared.resolution.clear();
            self.shared.leases.retire_all();
        }
    }

    fn connection(&self) -> Result<Connection> {
        self.sync_generation();
        self.target.primary()
    }

    /// Resolve a container name (`Bucket` or `Share`) to its authoritative `DatasetId`,
    /// using the short-TTL resolution cache on warm hits.
    pub fn resolve(&self, kind: Kind, name: &str) -> Result<DatasetId> {
        Ok(self.resolve_instance(kind, name)?.dataset)
    }

    fn resolve_instance(&self, kind: Kind, name: &str) -> Result<BucketInstance> {
        self.sync_generation();
        if let Some(dataset) = self.shared.resolution.get(kind, name) {
            return Ok(dataset);
        }
        let conn = self.target.primary()?;
        match conn.call_json(cat::PATH, cat::CMD_RESOLVE, &(kind, name, 0u32)) {
            Ok(dataset) => {
                self.shared.resolution.insert(kind, name, dataset);
                Ok(dataset)
            }
            Err(Error::NotFound) => {
                self.shared.resolution.invalidate(kind, name);
                Err(Error::NotFound)
            }
            Err(err) => Err(err),
        }
    }

    /// Acquire a TTL-bounded server lease (`CMD 84`) with an explicit TTL in milliseconds.
    pub fn enter_with_ttl(&self, dataset: DatasetId, ttl_ms: u32) -> Result<RemoteCatalogLease> {
        let conn = self.connection()?;
        acquire_remote_lease(&conn, dataset, ttl_ms).map(|(lease, _)| lease)
    }

    /// Acquire a coalesced gateway-side shared dataset lease (`AtomicUsize` refcounted,
    /// renewed in background while active, and asynchronously released after short grace).
    pub fn enter_shared(&self, dataset: DatasetId) -> Result<SharedDatasetLease> {
        let conn = self.connection()?;
        self.shared.leases.enter(&conn, dataset)
    }
}

pub(super) fn acquire_remote_lease(
    connection: &Connection,
    dataset: DatasetId,
    ttl_ms: u32,
) -> Result<(RemoteCatalogLease, u32)> {
    let requested_at = std::time::Instant::now();
    let (lease_id, granted_ttl) =
        connection.call_json(cat::PATH, cat::CMD_LEASE_ENTER, &(dataset.0, ttl_ms))?;
    Ok((
        RemoteCatalogLease {
            connection: connection.clone(),
            requested_at,
            lease_id,
            released: false,
        },
        granted_ttl,
    ))
}

/// Active remote slot lease whose `Drop` releases the server-side guard (`CMD 85`).
///
/// When dropped on a Tokio reactor thread, release is offloaded asynchronously so
/// reactor workers never block on synchronous network RPC.
pub struct RemoteCatalogLease {
    connection: Connection,
    requested_at: std::time::Instant,
    lease_id: u64,
    released: bool,
}

impl RemoteCatalogLease {
    pub fn release(mut self) -> Result<()> {
        self.released = true;
        send_lease_release(&self.connection, self.lease_id)
    }
}

impl Drop for RemoteCatalogLease {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let connection = self.connection.clone();
        let lease_id = self.lease_id;
        if tokio::runtime::Handle::try_current().is_ok() {
            if let Ok(rt) = crate::rpc::rpc_runtime() {
                rt.spawn_blocking(move || {
                    let _ = send_lease_release(&connection, lease_id);
                });
            }
        } else {
            let _ = send_lease_release(&connection, lease_id);
        }
    }
}

fn send_lease_release(connection: &Connection, lease_id: u64) -> Result<()> {
    connection.call_json(cat::PATH, cat::CMD_LEASE_RELEASE, &lease_id)
}

impl Directory for CatalogClient {
    fn bucket_lifecycle(&self, name: &str) -> Result<BucketLifecycle> {
        let conn = self.connection()?;
        let state = conn.call_json(cat::PATH, cat::CMD_LIST, &(Kind::Bucket, Some(name)))?;
        if let BucketLifecycle::Active(c) = &state {
            self.shared
                .resolution
                .record_containers(Kind::Bucket, std::slice::from_ref(c));
        }
        Ok(state)
    }

    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        let conn = self.connection()?;
        let list: Vec<Container> =
            conn.call_json(cat::PATH, cat::CMD_LIST, &(kind, None::<&str>))?;
        if list.len() > cat::MAX_CATALOG_CONTAINERS {
            return Err(Error::Corruption(
                "remote catalog container list exceeds limit".into(),
            ));
        }
        self.shared.resolution.record_containers(kind, &list);
        Ok(list)
    }

    fn create(&self, request: Create) -> Result<Container> {
        let kind = request.kind;
        let name = request.name.clone();
        let conn = self.connection()?;
        let created = conn.call_json(cat::PATH, cat::CMD_CREATE, &request)?;
        self.shared.resolution.invalidate(kind, &name);
        Ok(created)
    }

    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        self.release_cached_admission(kind, name)?;
        let conn = self.connection()?;
        let res = conn.call_json(cat::PATH, cat::CMD_DELETE, &(kind, name, revision));
        self.shared.resolution.invalidate(kind, name);
        res
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        // Callers of `Directory::enter` (console usage scans, WebDAV, NFS) have no
        // `release_cached_admission` contract, so retaining an idle shared lease pins
        // the server gate across processes for `DEFAULT_LEASE_GRACE` and breaks exclusive
        // bucket mutations (stack triggers, policies, Auto-Index, delete).
        Ok(Box::new(
            self.enter_with_ttl(dataset, cat::DEFAULT_LEASE_TTL_MS)?,
        ))
    }

    fn admit_bucket(&self, name: &str) -> Result<BucketAdmission> {
        // A resolution alone is never an admission. Reuse only a live slot,
        // otherwise obtain both fields from the same peer in one round trip.
        self.sync_generation();
        let leases = &self.shared.leases;
        if let Some(instance) = self.shared.resolution.get(Kind::Bucket, name)
            && let Some(guard) = leases.try_fast_enter(instance.dataset)
        {
            return Ok(BucketAdmission {
                instance,
                guard: Box::new(guard),
            });
        }
        let conn = self.target.primary()?;
        let requested_at = std::time::Instant::now();
        let (instance, lease_id, ttl): (BucketInstance, u64, u32) = conn.call_json(
            cat::PATH,
            cat::CMD_RESOLVE,
            &(Kind::Bucket, name, cat::DEFAULT_LEASE_TTL_MS),
        )?;
        let lease = RemoteCatalogLease {
            connection: conn.clone(),
            requested_at,
            lease_id,
            released: false,
        };
        let guard = leases.enter_with_grant(&conn, instance.dataset, Some((lease, ttl)))?;
        self.shared.resolution.insert(Kind::Bucket, name, instance);
        Ok(BucketAdmission {
            instance,
            guard: Box::new(guard),
        })
    }

    fn bucket_instance(&self, name: &str) -> Result<BucketInstance> {
        self.resolve_instance(Kind::Bucket, name)
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.resolve(Kind::Bucket, name)
    }
}

impl UploadActivity for CatalogClient {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool> {
        self.connection()?
            .call_json(cat::PATH, cat::CMD_UPLOAD_ACTIVITY, &dataset.0)
    }
}
