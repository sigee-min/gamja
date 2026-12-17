#![forbid(unsafe_code)]
//! Edge security controls: control-plane IP CIDR allowlist, bounded per-IP token-bucket
//! rate limiter, `X-Forwarded-*` spoofing sanitizer, and canonical `Host` preservation.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Instant;

use ipnet::IpNet;
use parking_lot::Mutex;

/// Fail-closed IP CIDR allowlist (used on `--role control` and for `trusted_outer_cidrs`).
#[derive(Clone, Debug, Default)]
pub struct CidrSet {
    nets: Vec<IpNet>,
}

impl CidrSet {
    pub fn new(nets: Vec<IpNet>) -> Self {
        Self { nets }
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let normalized = normalize_ip(ip);
        self.nets.iter().any(|net| net.contains(&normalized))
    }

    /// Control-plane allowlist check: empty list allows all; non-empty is fail-closed.
    pub fn allows_control_client(&self, ip: Option<IpAddr>) -> bool {
        if self.nets.is_empty() {
            return true;
        }
        ip.is_some_and(|addr| self.contains(addr))
    }

    /// Restricted-entry check: `true` only for a non-empty list containing `ip` (an empty
    /// list admits nobody, unlike [`Self::allows_control_client`]).
    pub fn restricts_to(&self, ip: Option<IpAddr>) -> bool {
        !self.nets.is_empty() && self.allows_control_client(ip)
    }
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) to IPv4 so CIDR checks match.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Configuration for the bounded per-IP token-bucket rate limiter.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RateLimitConfig {
    /// Sustained requests per second per client IP (0 disables rate limiting).
    pub requests_per_sec: f64,
    /// Maximum burst capacity per client IP.
    pub burst: f64,
    /// Maximum tracked distinct client IPs (hard memory bound).
    pub max_tracked_ips: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            requests_per_sec: 120.0,
            burst: 240.0,
            max_tracked_ips: 16_384,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

#[derive(Default)]
struct RateShard {
    buckets: HashMap<IpAddr, Bucket>,
    // Exactly one entry per bucket, including after a denied request.
    by_refill: BTreeSet<(Instant, IpAddr)>,
    #[cfg(test)]
    index_ops: usize,
}

impl RateShard {
    fn check_at(&mut self, ip: IpAddr, now: Instant, cap: usize, cfg: RateLimitConfig) -> bool {
        if let Some(bucket) = self.buckets.get(&ip) {
            self.by_refill.remove(&(bucket.last_refill, ip));
            #[cfg(test)]
            {
                self.index_ops += 1;
            }
        } else if self.buckets.len() >= cap
            && let Some((_, victim)) = self.by_refill.pop_first()
        {
            self.buckets.remove(&victim);
            #[cfg(test)]
            {
                self.index_ops += 1;
            }
        }
        self.by_refill.insert((now, ip));
        #[cfg(test)]
        {
            self.index_ops += 1;
        }
        let bucket = self.buckets.entry(ip).or_insert(Bucket {
            tokens: cfg.burst,
            last_refill: now,
        });

        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * cfg.requests_per_sec).min(cfg.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Sharded, memory-bounded per-IP token-bucket rate limiter.
///
/// Uses up to 64 independent shards to avoid global lock contention across cores and
/// distributes `max_tracked_ips` across shards so the total tracked entries never exceed
/// `cfg.max_tracked_ips`.
pub struct IpRateLimiter {
    cfg: RateLimitConfig,
    shards: Vec<(Mutex<RateShard>, usize)>,
}

const RATE_LIMITER_SHARDS: usize = 64;

impl IpRateLimiter {
    pub fn new(cfg: RateLimitConfig) -> Self {
        let num_shards = cfg.max_tracked_ips.clamp(1, RATE_LIMITER_SHARDS);
        let base = cfg.max_tracked_ips / num_shards;
        let rem = cfg.max_tracked_ips % num_shards;
        let shards = (0..num_shards)
            .map(|i| {
                let cap = base + usize::from(i < rem);
                (Mutex::new(RateShard::default()), cap)
            })
            .collect();
        Self { cfg, shards }
    }

    pub fn is_enabled(&self) -> bool {
        self.cfg.requests_per_sec > 0.0 && self.cfg.burst > 0.0
    }

    /// Current number of tracked client IPs across all shards.
    pub fn tracked_ip_count(&self) -> usize {
        self.shards
            .iter()
            .map(|(m, _)| m.lock().buckets.len())
            .sum()
    }

    /// Consume 1 token for `ip` at `now`. Returns `true` if allowed, `false` if rate-limited.
    pub fn check_at(&self, ip: IpAddr, now: Instant) -> bool {
        if !self.is_enabled() {
            return true;
        }
        let ip = normalize_ip(ip);
        let shard_idx = shard_for_ip(ip, self.shards.len());
        let (mutex, cap) = &self.shards[shard_idx];
        if *cap == 0 {
            return false;
        }
        mutex.lock().check_at(ip, now, *cap, self.cfg)
    }

    pub fn check(&self, ip: IpAddr) -> bool {
        self.check_at(ip, Instant::now())
    }
}

fn shard_for_ip(ip: IpAddr, num_shards: usize) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    match ip {
        IpAddr::V4(v4) => {
            for b in v4.octets() {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets() {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    (hash as usize) % num_shards
}

/// Derive the effective client IP for CIDR allowlists and per-IP rate limiting.
///
/// - When `peer_ip` is NOT in `trusted_outer_cidrs`, returns `peer_ip` directly (ignoring
///   any client-supplied `X-Forwarded-For`).
/// - When `peer_ip` IS in `trusted_outer_cidrs` (e.g. Cilium Ingress), walks
///   `X-Forwarded-For` right-to-left skipping trusted hops and returns the first untrusted
///   hop (the real end-client IP). Returns `None` fail-closed on a malformed entry.
pub fn resolve_effective_client_ip(
    peer_ip: Option<IpAddr>,
    trusted_outer_cidrs: &CidrSet,
    incoming_xff: Option<&str>,
) -> Option<IpAddr> {
    let peer = normalize_ip(peer_ip?);
    if !trusted_outer_cidrs.contains(peer) {
        return Some(peer);
    }
    let Some(xff) = incoming_xff.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some(peer);
    };
    let mut leftmost_trusted: Option<IpAddr> = None;
    for raw_hop in xff.rsplit(',') {
        let token = raw_hop.trim();
        if token.is_empty() {
            continue;
        }
        let Ok(parsed) = token.parse::<IpAddr>() else {
            return None;
        };
        let hop = normalize_ip(parsed);
        if trusted_outer_cidrs.contains(hop) {
            leftmost_trusted = Some(hop);
        } else {
            return Some(hop);
        }
    }
    leftmost_trusted.or(Some(peer))
}

/// Sanitized forwarding header outputs to apply to the upstream request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedForwardHeaders {
    pub x_forwarded_for: String,
    pub x_forwarded_proto: String,
    pub x_forwarded_host: Option<String>,
    pub strip_forwarded: bool,
}

/// Compute sanitized `X-Forwarded-*` headers.
///
/// - If `peer_ip` is NOT in `trusted_outer_cidrs`, all client-supplied `X-Forwarded-For`,
///   `X-Forwarded-Proto`, `X-Forwarded-Host`, and `Forwarded` headers are stripped/overwritten
///   with the actual connecting `peer_ip`, downstream scheme (`https`/`http`), and verbatim `Host`.
/// - If `peer_ip` IS in `trusted_outer_cidrs` (Ingress / L7 LB), `X-Forwarded-For` is replaced
///   by the single end-client IP from [`resolve_effective_client_ip`], `Forwarded` is stripped,
///   and existing `X-Forwarded-Proto`/`X-Forwarded-Host` are preserved (defaulting to local
///   values if absent). Gateways trust these headers only from `PeerRole::Edge` mTLS peers.
pub fn compute_forwarded_headers(
    peer_ip: Option<IpAddr>,
    trusted_outer_cidrs: &CidrSet,
    downstream_tls: bool,
    original_host: Option<&str>,
    incoming_xff: Option<&str>,
    incoming_xfp: Option<&str>,
    incoming_xfh: Option<&str>,
) -> SanitizedForwardHeaders {
    let default_proto = if downstream_tls { "https" } else { "http" };
    let peer_str = peer_ip.map(|ip| normalize_ip(ip).to_string());
    let trusted = peer_ip.is_some_and(|ip| trusted_outer_cidrs.contains(ip));

    if trusted {
        // Collapse the trusted outer hop's chain to the single resolved end-client IP so
        // upstream gateways never walk client-controlled `X-Forwarded-For` entries.
        let xff = resolve_effective_client_ip(peer_ip, trusted_outer_cidrs, incoming_xff)
            .map(|ip| ip.to_string())
            .or(peer_str)
            .unwrap_or_default();
        let xfp = incoming_xfp
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_proto)
            .to_string();
        let xfh = incoming_xfh
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(original_host)
            .map(str::to_string);
        SanitizedForwardHeaders {
            x_forwarded_for: xff,
            x_forwarded_proto: xfp,
            x_forwarded_host: xfh,
            strip_forwarded: true,
        }
    } else {
        SanitizedForwardHeaders {
            x_forwarded_for: peer_str.unwrap_or_default(),
            x_forwarded_proto: default_proto.to_string(),
            x_forwarded_host: original_host.map(str::to_string),
            strip_forwarded: true,
        }
    }
}

