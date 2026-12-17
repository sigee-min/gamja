//! S3 gateway configuration, validation, and multipart workspace initialization.

use std::{sync::Arc, time::Duration};

use contracts::{ObjectService, table::PlatformTableClient};
use model::{Error, Result};

use super::staging::Quota;

/// Shared owner charge retained until the final stream frame is dropped.
pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send>> + Send + Sync;
pub type PutMemoryReserve = dyn Fn(usize) -> Result<Box<dyn std::any::Any + Send>> + Send + Sync;

#[derive(Clone)]
pub struct PersistentState {
    pub tables: PlatformTableClient,
    pub parts: Arc<dyn ObjectService>,
}

/// Port resolving a CoW branch identifier against the cluster branch catalog so S3 authorization
/// binds `gamja:BranchId` only to an active branch scoped to the target bucket.
pub trait BranchResolver: Send + Sync {
    fn get_branch(
        &self,
        branch_id: &contracts::branch::BranchId,
    ) -> Result<Option<contracts::branch::BranchRef>>;
}

#[derive(Clone)]
pub struct S3SecurityConfig {
    pub plane: Option<Arc<dyn crate::PlaneAdmissionHook>>,
    pub bucket_directory: Arc<dyn contracts::containers::Directory>,
    pub credential_provider: Option<Arc<dyn crate::CredentialProvider>>,
    pub authorizer: Option<gateway_kit::security::GatewayAuthorizer>,
    pub notification_store: Option<Arc<dyn crate::notification::NotificationConfigStore>>,
    pub notification_sink: Option<Arc<dyn crate::notification::SqsEventDispatcher>>,
    pub function_dispatcher: Option<Arc<dyn crate::notification::FunctionEventDispatcher>>,
    pub sse_kms: Option<Arc<dyn crate::SseKmsPort>>,
    pub stack: Option<Arc<dyn crate::bucket::StackPort>>,
    pub auto_index: Option<Arc<dyn crate::BucketAutoIndexPort>>,
    pub branch_resolver: Option<Arc<dyn BranchResolver>>,
}

impl S3SecurityConfig {
    pub fn new(bucket_directory: Arc<dyn contracts::containers::Directory>) -> Self {
        Self {
            plane: None,
            bucket_directory,
            credential_provider: None,
            authorizer: None,
            notification_store: None,
            notification_sink: None,
            function_dispatcher: None,
            sse_kms: None,
            stack: None,
            auto_index: None,
            branch_resolver: None,
        }
    }
}

#[derive(Clone)]
pub struct S3MultipartConfig {
    pub persistent_state: PersistentState,
    pub max_multipart_uploads: usize,
    pub multipart_ttl: Duration,
}

impl S3MultipartConfig {
    pub fn new(persistent_state: PersistentState) -> Self {
        Self {
            persistent_state,
            max_multipart_uploads: 1024,
            multipart_ttl: Duration::from_secs(86400),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3LimitsConfig {
    pub max_connections: usize,
    pub max_active_requests: usize,
    /// Bounded blocking publication/metadata work; standalone runtime capacity is caller-owned.
    pub storage_workers: usize,
    /// Bounded streaming GET worker pool.
    pub read_workers: usize,
    /// Reusable payload buffers including queued and in-flight frames.
    pub stream_buffer_bytes: usize,
    pub stream_buffer_count: usize,
    pub max_object_bytes: u64,
    /// Aggregate byte cap across in-flight staged request bodies and durable multipart uploads.
    pub max_spool_bytes: u64,
    pub request_timeout: Duration,
}

impl Default for S3LimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_active_requests: 4,
            storage_workers: 2,
            read_workers: 2,
            stream_buffer_bytes: 64 * 1024,
            stream_buffer_count: 2,
            max_object_bytes: 5 * 1024 * 1024 * 1024,
            max_spool_bytes: 16 * 1024 * 1024 * 1024,
            request_timeout: Duration::from_secs(300),
        }
    }
}

#[derive(Clone, Default)]
pub struct S3AdmissionConfig {
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    /// Preserve the native reservation's identity when publishing a verified buffered PUT.
    pub put_memory_reserve: Option<Arc<PutMemoryReserve>>,
    pub node_credits: Option<Arc<contracts::admission::Credits>>,
    /// Reserve bytes on ingress and acquire a node request slot for storage work.
    pub staged_credits: bool,
}

#[derive(Clone)]
pub struct Config {
    pub security: S3SecurityConfig,
    pub multipart: S3MultipartConfig,
    pub limits: S3LimitsConfig,
    pub admission: S3AdmissionConfig,
}

impl Config {
    pub fn new(
        persistent_state: PersistentState,
        bucket_directory: Arc<dyn contracts::containers::Directory>,
    ) -> Self {
        Self {
            security: S3SecurityConfig::new(bucket_directory),
            multipart: S3MultipartConfig::new(persistent_state),
            limits: S3LimitsConfig::default(),
            admission: S3AdmissionConfig::default(),
        }
    }
}

pub(super) fn validate(config: &Config, internal: bool) -> Result<()> {
    validate_limits(config, internal)
}

fn validate_limits(config: &Config, internal: bool) -> Result<()> {
    let sec = &config.security;
    let lim = &config.limits;
    let mp = &config.multipart;
    if (!internal && sec.credential_provider.is_none())
        || lim.max_connections == 0
        || lim.max_active_requests == 0
        || lim.storage_workers == 0
        || lim.storage_workers > 64
        || lim.read_workers == 0
        || lim.read_workers > 64
        || !(4096..=256 * 1024).contains(&lim.stream_buffer_bytes)
        || !(1..=8).contains(&lim.stream_buffer_count)
        || lim.max_object_bytes == 0
        || lim.max_object_bytes > i64::MAX as u64
        || lim.max_spool_bytes < lim.max_object_bytes
        || mp.max_multipart_uploads == 0
        || lim.request_timeout.is_zero()
        || mp.multipart_ttl.is_zero()
    {
        return Err(Error::InvalidArgument(
            "invalid S3 limits or credential configuration".into(),
        ));
    }
    Ok(())
}

pub(super) fn prepare_workspace(
    config: &Config,
) -> Result<(Arc<Quota>, crate::multipart::S3Tables)> {
    let mp = &config.multipart;
    let (tables, used) = crate::multipart::initialize(&mp.persistent_state)?;
    let quota = Arc::new(Quota::with_used(used, config.limits.max_spool_bytes)?);
    Ok((quota, tables))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        AllowAllTestProvider, StaticBucketDirectory, in_memory_persistent_state,
    };
    use model::DatasetId;

    #[test]
    fn mandatory_bucket_directory_resolves_live_buckets_and_rejects_missing() {
        let dir = StaticBucketDirectory::new([("alpha", DatasetId(10))]);
        let mut cfg = Config::new(in_memory_persistent_state(), dir);
        cfg.security.credential_provider = Some(AllowAllTestProvider::arc("ak", "sk"));
        let persistent = in_memory_persistent_state();
        let gw = crate::Gateway::new(persistent.parts, cfg).unwrap();

        assert_eq!(
            crate::authentication::resolve_bucket(&gw.state, "alpha").unwrap(),
            DatasetId(10)
        );
        let err = crate::authentication::resolve_bucket(&gw.state, "missing").unwrap_err();
        assert_eq!(err.code(), &s3s::S3ErrorCode::NoSuchBucket);
    }
}
