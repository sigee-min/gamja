//! Remote `contracts::containers::{Directory, UploadActivity}` client over `/v1/catalog`.

mod cache;
mod lease;
#[cfg(test)]
mod tests;

pub use lease::SharedDatasetLease;

use super::{ClientConfig, Connection};
use crate::wire::{Encoder, catalog as cat_wire};
use cache::ResolutionCache;
use contracts::containers::{
    BucketAdmission, BucketInstance, Container, Create, Directory, Kind, UploadActivity,
};
use lease::SharedLeaseManager;
use model::{DatasetId, Error, Result};
use std::{sync::Arc, time::Duration};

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
            lease_ttl_ms: cat_wire::DEFAULT_LEASE_TTL_MS,
            grace_period: DEFAULT_LEASE_GRACE,
        }
    }
}

#[derive(Clone)]
pub struct CatalogClient {
    connection: Connection,
    shared: Arc<CatalogClientShared>,
}

struct CatalogClientShared {
    resolution: ResolutionCache,
    leases: Arc<SharedLeaseManager>,
}

impl CatalogClient {
    /// Retire the cached grant before an exclusive catalog mutation. In-flight
    /// requests keep their leases until their last guard drops.
    pub(super) fn release_cached_admission(&self, kind: Kind, name: &str) -> Result<()> {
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
        let tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::with_tls_config(config, Some(tls))
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<pki::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Self::with_timings(config, tls, CatalogTimings::default())
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self::from_connection_with_timings(connection, CatalogTimings::default())
    }

    pub(super) fn with_timings(
        config: ClientConfig,
        tls: Option<pki::tls::ClientTlsConfig>,
        timings: CatalogTimings,
    ) -> Result<Self> {
        let connection = Connection::peer(config, tls)?;
        Ok(Self::from_connection_with_timings(connection, timings))
    }

    fn from_connection_with_timings(connection: Connection, timings: CatalogTimings) -> Self {
        let shared = Arc::new(CatalogClientShared {
            resolution: ResolutionCache::new(timings.resolve_ttl),
            leases: Arc::new(SharedLeaseManager::new(timings)),
        });
        Self { connection, shared }
    }

    /// Resolve a container name (`Bucket` or `Share`) to its authoritative `DatasetId`,
    /// using the short-TTL resolution cache on warm hits.
    pub fn resolve(&self, kind: Kind, name: &str) -> Result<DatasetId> {
        Ok(self.resolve_instance(kind, name)?.dataset)
    }
    fn resolve_instance(
        &self,
        kind: Kind,
        name: &str,
    ) -> Result<contracts::containers::BucketInstance> {
        if let Some(dataset) = self.shared.resolution.get(kind, name) {
            return Ok(dataset);
        }
        let mut enc = Encoder::request(cat_wire::CMD_RESOLVE);
        cat_wire::encode_kind(&mut enc, kind);
        enc.string(name)?;
        enc.u32(0); // resolve only
        match self.connection.message(cat_wire::PATH, enc, |d| {
            Ok(contracts::containers::BucketInstance {
                dataset: cat_wire::decode_dataset(d)?,
                revision: d.u64()?,
                owner_generation: d.u64()?,
            })
        }) {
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
        acquire_remote_lease(&self.connection, dataset, ttl_ms).map(|(lease, _)| lease)
    }

    /// Acquire a coalesced gateway-side shared dataset lease (`AtomicUsize` refcounted,
    /// renewed in background while active, and asynchronously released after short grace).
    pub fn enter_shared(&self, dataset: DatasetId) -> Result<SharedDatasetLease> {
        self.shared.leases.enter(&self.connection, dataset)
    }
}

pub(super) fn acquire_remote_lease(
    connection: &Connection,
    dataset: DatasetId,
    ttl_ms: u32,
) -> Result<(RemoteCatalogLease, u32)> {
    let mut enc = Encoder::request(cat_wire::CMD_LEASE_ENTER);
    cat_wire::encode_dataset(&mut enc, dataset);
    enc.u32(ttl_ms);
    let requested_at = std::time::Instant::now();
    let (lease_id, granted_ttl) =
        connection.message(cat_wire::PATH, enc, |d| Ok((d.u64()?, d.u32()?)))?;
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
    let mut enc = Encoder::request(cat_wire::CMD_LEASE_RELEASE);
    enc.u64(lease_id);
    connection.message(cat_wire::PATH, enc, |_| Ok(()))
}

impl Directory for CatalogClient {
    fn bucket_lifecycle(&self, name: &str) -> Result<contracts::containers::BucketLifecycle> {
        let mut enc = Encoder::request(cat_wire::CMD_LIST);
        cat_wire::encode_kind(&mut enc, Kind::Bucket);
        cat_wire::encode_opt_string(&mut enc, Some(name))?;
        let state = self
            .connection
            .message(cat_wire::PATH, enc, cat_wire::decode_lifecycle)?;
        if let contracts::containers::BucketLifecycle::Active(c) = &state {
            self.shared
                .resolution
                .record_containers(Kind::Bucket, std::slice::from_ref(c));
        }
        Ok(state)
    }
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        let mut enc = Encoder::request(cat_wire::CMD_LIST);
        cat_wire::encode_kind(&mut enc, kind);
        cat_wire::encode_opt_string(&mut enc, None)?;
        let list = self.connection.message(cat_wire::PATH, enc, |d| {
            let count = d.u32()? as usize;
            if count > cat_wire::MAX_CATALOG_CONTAINERS {
                return Err(Error::Corruption(
                    "remote catalog container list exceeds limit".into(),
                ));
            }
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(cat_wire::decode_container(d)?);
            }
            Ok(out)
        })?;
        self.shared.resolution.record_containers(kind, &list);
        Ok(list)
    }

    fn create(&self, request: Create) -> Result<Container> {
        let kind = request.kind;
        let name = request.name.clone();
        let mut enc = Encoder::request(cat_wire::CMD_CREATE);
        cat_wire::encode_create(&mut enc, &request)?;
        let created = self
            .connection
            .message(cat_wire::PATH, enc, cat_wire::decode_container)?;
        self.shared.resolution.invalidate(kind, &name);
        Ok(created)
    }

    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        self.release_cached_admission(kind, name)?;
        let mut enc = Encoder::request(cat_wire::CMD_DELETE);
        cat_wire::encode_kind(&mut enc, kind);
        enc.string(name)?;
        enc.u64(revision);
        let res = self.connection.message(cat_wire::PATH, enc, |_| Ok(()));
        self.shared.resolution.invalidate(kind, name);
        res
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        let lease = self.enter_with_ttl(dataset, cat_wire::DEFAULT_LEASE_TTL_MS)?;
        Ok(Box::new(lease))
    }

    fn admit_bucket(&self, name: &str) -> Result<BucketAdmission> {
        // A resolution alone is never an admission. Reuse only a live slot,
        // otherwise obtain both fields from the same peer in one round trip.
        let leases = &self.shared.leases;
        if let Some(instance) = self.shared.resolution.get(Kind::Bucket, name)
            && let Some(guard) = leases.try_fast_enter(instance.dataset)
        {
            return Ok(BucketAdmission {
                instance,
                guard: Box::new(guard),
            });
        }
        let mut enc = Encoder::request(cat_wire::CMD_RESOLVE);
        cat_wire::encode_kind(&mut enc, Kind::Bucket);
        enc.string(name)?;
        enc.u32(cat_wire::DEFAULT_LEASE_TTL_MS);
        let requested_at = std::time::Instant::now();
        let (instance, lease_id, ttl) = self.connection.message(cat_wire::PATH, enc, |d| {
            let instance = BucketInstance {
                dataset: cat_wire::decode_dataset(d)?,
                revision: d.u64()?,
                owner_generation: d.u64()?,
            };
            Ok((instance, d.u64()?, d.u32()?))
        })?;
        let lease = RemoteCatalogLease {
            connection: self.connection.clone(),
            requested_at,
            lease_id,
            released: false,
        };
        let guard =
            leases.enter_with_grant(&self.connection, instance.dataset, Some((lease, ttl)))?;
        self.shared.resolution.insert(Kind::Bucket, name, instance);
        Ok(BucketAdmission {
            instance,
            guard: Box::new(guard),
        })
    }

    fn bucket_instance(&self, name: &str) -> Result<contracts::containers::BucketInstance> {
        self.resolve_instance(Kind::Bucket, name)
    }
    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.resolve(Kind::Bucket, name)
    }
}

impl UploadActivity for CatalogClient {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool> {
        let mut enc = Encoder::request(cat_wire::CMD_UPLOAD_ACTIVITY);
        cat_wire::encode_dataset(&mut enc, dataset);
        self.connection
            .message(cat_wire::PATH, enc, |d| match d.u8()? {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(Error::Corruption(
                    "invalid remote upload activity boolean".into(),
                )),
            })
    }
}
