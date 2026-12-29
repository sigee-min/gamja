use super::*;
pub type MemoryReserve = dyn Fn(usize) -> DomainResult<Box<dyn Send>> + Send + Sync;

/// Durable stateless backing for OCI registry uploads, staged chunks, and metadata.
#[derive(Clone)]
pub struct PersistentState {
    pub objects: Arc<dyn ObjectService>,
    pub tables: contracts::table::PlatformTableClient,
}

impl PersistentState {
    pub fn new(
        objects: Arc<dyn ObjectService>,
        tables: contracts::table::PlatformTableClient,
    ) -> Self {
        Self { objects, tables }
    }
}

pub struct Config {
    pub plane: Option<Arc<dyn contracts::stream_admission::PlaneAdmissionHook>>,
    pub dataset: DatasetId,
    pub public_origin: Option<String>,
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub storage_workers: usize,
    /// All reusable stream buffers, including frames retained by HTTP consumers.
    pub stream_buffer_bytes: usize,
    pub stream_buffer_count: usize,
    pub request_timeout: Duration,
    pub max_blob_bytes: u64,
    pub max_patch_bytes: u64,
    pub max_manifest_bytes: usize,
    pub manifest_memory_bytes: usize,
    pub max_uploads: u64,
    pub max_spool_bytes: u64,
    pub upload_ttl: Duration,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    pub ecr_hook: Option<Arc<dyn crate::ecr::EcrHook>>,
}
impl Config {
    /// Construct a stateless OCI registry configuration (zero local-disk spooling or locks).
    pub fn stateless(dataset: DatasetId) -> Self {
        Self {
            plane: None,
            dataset,
            public_origin: None,
            max_connections: 16,
            max_active_requests: 4,
            storage_workers: 2,
            stream_buffer_bytes: 64 * 1024,
            stream_buffer_count: 2,
            request_timeout: Duration::from_secs(300),
            max_blob_bytes: 20 * 1024 * 1024 * 1024,
            max_patch_bytes: 1024 * 1024 * 1024,
            max_manifest_bytes: 4 * 1024 * 1024,
            manifest_memory_bytes: 32 * 1024 * 1024,
            max_uploads: 4096,
            max_spool_bytes: 64 * 1024 * 1024 * 1024,
            upload_ttl: Duration::from_secs(86400),
            memory_reserve: None,
            ecr_hook: None,
        }
    }

    pub fn validate(&self) -> DomainResult<()> {
        if self.max_connections == 0
            || self.max_connections > 128
            || self.max_active_requests == 0
            || self.max_active_requests > 32
            || self.storage_workers == 0
            || self.storage_workers > 16
            || !(4096..=256 * 1024).contains(&self.stream_buffer_bytes)
            || !(1..=8).contains(&self.stream_buffer_count)
            || self.request_timeout.is_zero()
            || self.request_timeout > Duration::from_secs(86400)
            || self.max_blob_bytes == 0
            || self.max_blob_bytes > 1024u64.pow(4)
            || self.max_patch_bytes == 0
            || self.max_patch_bytes > self.max_blob_bytes
            || self.max_manifest_bytes < 4 * 1024 * 1024
            || self.max_manifest_bytes > 16 * 1024 * 1024
            || self.manifest_memory_bytes < self.max_manifest_bytes * 4
            || self.manifest_memory_bytes > 256 * 1024 * 1024
            || self.max_uploads == 0
            || self.max_uploads > 65536
            || self.max_spool_bytes < self.max_blob_bytes
            || self.max_spool_bytes > 1024u64.pow(4)
            || self.upload_ttl.is_zero()
            || self.upload_ttl > Duration::from_secs(7 * 86400)
        {
            return Err(model::Error::InvalidArgument(
                "invalid registry resource limits".into(),
            ));
        }
        if let Some(origin) = &self.public_origin {
            let url = url::Url::parse(origin).map_err(|_| {
                model::Error::InvalidArgument("invalid registry public origin".into())
            })?;
            if !matches!(url.scheme(), "https" | "http")
                || url.host_str().is_none()
                || url.username() != ""
                || url.password().is_some()
                || url.path() != "/"
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(model::Error::InvalidArgument(
                    "registry origin must be a clean HTTP(S) origin".into(),
                ));
            }
        }
        Ok(())
    }
}
