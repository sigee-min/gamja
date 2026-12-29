//! Bounded blocking-pool isolation and per-account/source rate throttling for Argon2id.

use crate::idp::crypto_auth::{
    hash_password as hash_password_sync, verify_password as verify_password_sync,
};
use model::{Error, Result, cache::ClockCache, time::now_secs};
use parking_lot::Mutex;
use std::{net::IpAddr, sync::Arc};
use tokio::sync::Semaphore;

/// Default maximum concurrent Argon2id operations on Tokio's blocking pool.
pub const DEFAULT_ARGON2_MAX_CONCURRENCY: usize = 4;
/// Default sliding-window limit per account per 60 seconds.
pub const DEFAULT_ACCOUNT_RATE_LIMIT: u32 = 20;
/// Default sliding-window limit per source IP per 60 seconds.
pub const DEFAULT_SOURCE_IP_RATE_LIMIT: u32 = 60;
const RATE_WINDOW_SECS: u64 = 60;
const MAX_RATE_BUCKETS: usize = 16_384;

#[derive(Clone, Copy)]
struct RateBucket {
    window_start: u64,
    count: u32,
}

/// Configuration for [`PasswordGuard`].
#[derive(Clone, Copy, Debug)]
pub struct PasswordGuardConfig {
    pub max_concurrency: usize,
    pub per_account_per_min: u32,
    pub per_source_ip_per_min: u32,
}

impl Default for PasswordGuardConfig {
    fn default() -> Self {
        Self {
            max_concurrency: DEFAULT_ARGON2_MAX_CONCURRENCY,
            per_account_per_min: DEFAULT_ACCOUNT_RATE_LIMIT,
            per_source_ip_per_min: DEFAULT_SOURCE_IP_RATE_LIMIT,
        }
    }
}

/// Isolates CPU-intensive Argon2id hashing/verification onto `tokio::task::spawn_blocking`
/// behind a bounded concurrency semaphore and bounded per-account/source-IP rate throttles.
#[derive(Clone)]
pub struct PasswordGuard {
    permits: Arc<Semaphore>,
    buckets: Arc<Mutex<ClockCache<String, RateBucket>>>,
    cfg: PasswordGuardConfig,
}

impl Default for PasswordGuard {
    fn default() -> Self {
        Self::new(PasswordGuardConfig::default())
    }
}

impl PasswordGuard {
    pub fn new(cfg: PasswordGuardConfig) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(cfg.max_concurrency.max(1))),
            buckets: Arc::new(Mutex::new(ClockCache::new(MAX_RATE_BUCKETS))),
            cfg,
        }
    }

    fn check_throttle(&self, account_key: &str, source_ip: Option<IpAddr>) -> Result<()> {
        let now = now_secs();
        let mut cache = self.buckets.lock();
        if !consume_bucket(
            &mut cache,
            format!("acct:{account_key}"),
            now,
            self.cfg.per_account_per_min,
        ) {
            return Err(Error::ResourceExhausted(
                "password verification rate limit exceeded".into(),
            ));
        }
        if let Some(ip) = source_ip
            && !consume_bucket(
                &mut cache,
                format!("ip:{ip}"),
                now,
                self.cfg.per_source_ip_per_min,
            )
        {
            return Err(Error::ResourceExhausted(
                "password verification rate limit exceeded".into(),
            ));
        }
        Ok(())
    }

    fn acquire_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.permits)
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("Argon2id worker pool saturated".into()))
    }

    /// Hash a password with Argon2id on the blocking pool under concurrency and rate bounds.
    pub async fn hash_password(
        &self,
        account_key: &str,
        source_ip: Option<IpAddr>,
        password: String,
    ) -> Result<String> {
        self.check_throttle(account_key, source_ip)?;
        let permit = self.acquire_permit()?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hash_password_sync(&password)
        })
        .await
        .map_err(|_| Error::backend_message("Argon2id blocking task failed"))?
    }

    /// Verify a candidate password against a PHC Argon2id hash on the blocking pool under
    /// concurrency and rate bounds.
    pub async fn verify_password(
        &self,
        account_key: &str,
        source_ip: Option<IpAddr>,
        phc_hash: String,
        candidate: String,
    ) -> Result<bool> {
        self.check_throttle(account_key, source_ip)?;
        let permit = self.acquire_permit()?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            verify_password_sync(&phc_hash, &candidate)
        })
        .await
        .map_err(|_| Error::backend_message("Argon2id blocking task failed"))
    }
}

fn consume_bucket(
    cache: &mut ClockCache<String, RateBucket>,
    key: String,
    now: u64,
    limit: u32,
) -> bool {
    if limit == 0 {
        return false;
    }
    let next = match cache.get(&key).copied() {
        Some(mut b) if now.saturating_sub(b.window_start) < RATE_WINDOW_SECS => {
            if b.count >= limit {
                return false;
            }
            b.count = b.count.saturating_add(1);
            b
        }
        _ => RateBucket {
            window_start: now,
            count: 1,
        },
    };
    cache.insert(key, next);
    true
}
