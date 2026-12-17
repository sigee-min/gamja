//! Per-origin idle HTTP/1.1 connection pool, DNS/IP resolution, and TCP/TLS dialer.

use super::{
    HostResolver, HttpClientConfig, HttpClientError, TlsMode,
    wire::{ParsedUrl, tls_handshake_error},
};
use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use model::CachePadded;
use parking_lot::Mutex;
use pki::parse_server_name;
use std::{
    array::from_fn,
    collections::{HashMap, VecDeque, hash_map::DefaultHasher},
    hash::{Hash as _, Hasher as _},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const POOL_READY_GRACE: Duration = Duration::from_millis(50);
const POOL_SHARDS: usize = 16;

struct PooledConn {
    sender: SendRequest<Full<Bytes>>,
    last_used: Instant,
}

type IdleShard = CachePadded<Mutex<HashMap<String, VecDeque<PooledConn>>>>;

#[inline]
fn origin_shard(origin: &str) -> usize {
    let mut hasher = DefaultHasher::new();
    origin.hash(&mut hasher);
    let h = hasher.finish();
    ((h ^ (h >> 32)) as usize) & (POOL_SHARDS - 1)
}

#[derive(Clone)]
struct ScopedTls {
    host: String,
    port: u16,
    connector: TlsConnector,
}

#[derive(Clone)]
pub(super) struct ConnectionPool {
    tls: Option<TlsConnector>,
    scoped_tls: Option<ScopedTls>,
    resolver: Option<Arc<dyn HostResolver>>,
    idle_timeout: Duration,
    max_idle_per_host: usize,
    max_targets: usize,
    max_header_bytes: usize,
    idle: Arc<[IdleShard; POOL_SHARDS]>,
}

impl ConnectionPool {
    pub(super) fn new(cfg: &HttpClientConfig) -> model::Result<Self> {
        let (tls, scoped_tls) = match &cfg.tls {
            TlsMode::WebPki => (Some(TlsConnector::from(pki::client_tls_webpki()?)), None),
            TlsMode::WebPkiWithOriginCa { origin, tls } => {
                let parsed = super::parse_http_url(origin)?;
                if !parsed.is_https || parsed.path_and_query != "/" {
                    return Err(model::Error::InvalidArgument(
                        "origin-scoped CA requires an https:// origin".into(),
                    ));
                }
                (
                    Some(TlsConnector::from(pki::client_tls_webpki()?)),
                    Some(ScopedTls {
                        host: parsed.host,
                        port: parsed.port,
                        connector: TlsConnector::from(Arc::clone(tls)),
                    }),
                )
            }
            TlsMode::Custom(client_cfg) => (Some(TlsConnector::from(Arc::clone(client_cfg))), None),
            TlsMode::PlaintextOnly => (None, None),
        };
        Ok(Self {
            tls,
            scoped_tls,
            resolver: cfg.resolver.clone(),
            idle_timeout: cfg.pool_idle_timeout,
            max_idle_per_host: cfg.pool_max_idle_per_host,
            max_targets: cfg.pool_max_targets.max(1),
            max_header_bytes: cfg.max_header_bytes.max(4096),
            idle: Arc::new(from_fn(|_| CachePadded::new(Mutex::new(HashMap::new())))),
        })
    }

    fn shard_max_targets(&self, shard_idx: usize) -> usize {
        let base = self.max_targets / POOL_SHARDS;
        let rem = self.max_targets % POOL_SHARDS;
        (base + usize::from(shard_idx < rem)).max(1)
    }

    pub(super) fn pooling_enabled(&self) -> bool {
        self.max_idle_per_host > 0
    }

    pub(super) async fn checkout_or_connect(
        &self,
        parsed: &ParsedUrl,
        connect_timeout: Duration,
    ) -> std::result::Result<(SendRequest<Full<Bytes>>, bool), HttpClientError> {
        if self.pooling_enabled() {
            while let Some(mut sender) = self.pop_idle(&parsed.origin) {
                if !sender.is_closed() && sender.ready().await.is_ok() {
                    return Ok((sender, true));
                }
            }
        }
        let sender = self.connect_fresh(parsed, connect_timeout).await?;
        Ok((sender, false))
    }

    pub(super) async fn connect_fresh(
        &self,
        parsed: &ParsedUrl,
        connect_timeout: Duration,
    ) -> std::result::Result<SendRequest<Full<Bytes>>, HttpClientError> {
        let tls = if parsed.is_https {
            let connector = match &self.scoped_tls {
                Some(scoped)
                    if parsed.host.eq_ignore_ascii_case(&scoped.host)
                        && parsed.port == scoped.port =>
                {
                    &scoped.connector
                }
                _ => self.tls.as_ref().ok_or_else(|| {
                    HttpClientError::Tls("HTTPS requested on plaintext-only HTTP client".into())
                })?,
            };
            Some(connector)
        } else {
            None
        };

        let addrs = resolve_addrs(
            self.resolver.as_deref(),
            &parsed.host,
            parsed.port,
            parsed.is_https,
            connect_timeout,
        )
        .await?;

        let tcp = tokio::time::timeout(connect_timeout, connect_any(&addrs))
            .await
            .map_err(|_| connect_deadline("TCP connect"))??;
        let _ = streaming::net::configure_low_latency_tcp(&tcp);

        if let Some(connector) = tls {
            let server_name = parse_server_name(&parsed.host)
                .map_err(|_| HttpClientError::InvalidUrl("invalid TLS server name"))?;
            let tls_stream =
                tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| connect_deadline("TLS handshake"))?
                    .map_err(|e| tls_handshake_error(&e))?;
            handshake_http1(tls_stream, self.max_header_bytes, connect_timeout).await
        } else {
            handshake_http1(tcp, self.max_header_bytes, connect_timeout).await
        }
    }

    fn pop_idle(&self, origin: &str) -> Option<SendRequest<Full<Bytes>>> {
        let mut guard = self.idle[origin_shard(origin)].lock();
        let now = Instant::now();
        let mut selected = None;
        let mut remove_entry = false;
        if let Some(queue) = guard.get_mut(origin) {
            while let Some(conn) = queue.pop_back() {
                if now.duration_since(conn.last_used) > self.idle_timeout || conn.sender.is_closed()
                {
                    continue;
                }
                if conn.sender.is_ready() {
                    selected = Some(conn.sender);
                    break;
                }
            }
            if queue.is_empty() {
                remove_entry = true;
            }
        }
        if remove_entry {
            guard.remove(origin);
        }
        selected
    }

    pub(super) async fn maybe_checkin(&self, origin: &str, mut sender: SendRequest<Full<Bytes>>) {
        if !self.pooling_enabled() {
            return;
        }
        if !sender.is_closed() && !sender.is_ready() {
            let _ = tokio::time::timeout(POOL_READY_GRACE, sender.ready()).await;
        }
        if sender.is_closed() || !sender.is_ready() {
            return;
        }
        let shard_idx = origin_shard(origin);
        let shard_cap = self.shard_max_targets(shard_idx);
        let mut guard = self.idle[shard_idx].lock();
        let now = Instant::now();
        if !guard.contains_key(origin) && guard.len() >= shard_cap {
            guard.retain(|_, q| {
                q.retain(|c| {
                    now.duration_since(c.last_used) <= self.idle_timeout && !c.sender.is_closed()
                });
                !q.is_empty()
            });
            while guard.len() >= shard_cap
                && let Some(oldest) = guard
                    .iter()
                    .filter_map(|(k, q)| q.back().map(|c| (k.clone(), c.last_used)))
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k)
            {
                guard.remove(&oldest);
            }
        }
        let queue = guard.entry(origin.to_owned()).or_default();
        queue.retain(|c| {
            now.duration_since(c.last_used) <= self.idle_timeout && !c.sender.is_closed()
        });
        while queue.len() >= self.max_idle_per_host {
            queue.pop_front();
        }
        queue.push_back(PooledConn {
            sender,
            last_used: now,
        });
    }
}

async fn handshake_http1<S>(
    stream: S,
    max_header_bytes: usize,
    connect_timeout: Duration,
) -> std::result::Result<SendRequest<Full<Bytes>>, HttpClientError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = tokio::time::timeout(
        connect_timeout,
        http1::Builder::new()
            .max_buf_size(max_header_bytes)
            .handshake(TokioIo::new(stream)),
    )
    .await
    .map_err(|_| connect_deadline("HTTP/1.1 handshake"))?
    .map_err(|e| HttpClientError::Connect(format!("HTTP/1.1 handshake failed: {e}")))?;

    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .ready()
        .await
        .map_err(|e| HttpClientError::Connect(format!("HTTP/1.1 connection closed: {e}")))?;
    Ok(sender)
}

async fn resolve_addrs(
    custom: Option<&dyn HostResolver>,
    host: &str,
    port: u16,
    is_https: bool,
    timeout: Duration,
) -> std::result::Result<Vec<SocketAddr>, HttpClientError> {
    if let Some(resolver) = custom {
        let addrs = tokio::time::timeout(timeout, resolver.resolve(host, port, is_https))
            .await
            .map_err(|_| connect_deadline("DNS resolution"))??;
        if addrs.is_empty() {
            return Err(HttpClientError::Connect(
                "DNS resolver returned no addresses".into(),
            ));
        }
        return Ok(addrs);
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| connect_deadline("DNS resolution"))?
            .map_err(|e| HttpClientError::Connect(format!("DNS resolution failed: {e}")))?
            .collect();
    if addrs.is_empty() {
        return Err(HttpClientError::Connect(
            "DNS resolution returned no addresses".into(),
        ));
    }
    Ok(addrs)
}

/// A connect-phase deadline fires before any request byte is written.
fn connect_deadline(stage: &str) -> HttpClientError {
    HttpClientError::Connect(format!("{stage} timed out"))
}

async fn connect_any(addrs: &[SocketAddr]) -> std::result::Result<TcpStream, HttpClientError> {
    let mut last_err = None;
    for &addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(HttpClientError::Connect(match last_err {
        Some(err) => format!("TCP connect failed: {err}"),
        None => "TCP connect failed: no addresses".to_owned(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::{HttpClient, HttpRequest};
    use http_body_util::BodyExt;
    use hyper::{Request, Response, service::service_fn};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{net::TcpListener, task::JoinSet};

    #[test]
    fn pool_shards_are_cache_line_padded_and_scale_max_targets() {
        assert!(std::mem::align_of::<IdleShard>() >= model::CACHE_LINE_ALIGN);
        assert!(std::mem::size_of::<IdleShard>() >= model::CACHE_LINE_ALIGN);

        let default_pool = ConnectionPool::new(&HttpClientConfig::default()).unwrap();
        assert_eq!(default_pool.idle.len(), POOL_SHARDS);
        let default_total: usize = (0..POOL_SHARDS)
            .map(|idx| default_pool.shard_max_targets(idx))
            .sum();
        assert_eq!(default_total, 64);

        let odd_pool = ConnectionPool::new(&HttpClientConfig {
            pool_max_targets: 20,
            ..HttpClientConfig::default()
        })
        .unwrap();
        let odd_total: usize = (0..POOL_SHARDS)
            .map(|idx| odd_pool.shard_max_targets(idx))
            .sum();
        assert_eq!(odd_total, 20);

        let tiny_pool = ConnectionPool::new(&HttpClientConfig {
            pool_max_targets: 1,
            ..HttpClientConfig::default()
        })
        .unwrap();
        for idx in 0..POOL_SHARDS {
            assert_eq!(tiny_pool.shard_max_targets(idx), 1);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_multi_origin_pooling_reuses_and_shards_connections() {
        let mut servers = Vec::new();
        let mut origins = Vec::new();
        let mut accept_counts = Vec::new();

        for idx in 0..24usize {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepts = Arc::new(AtomicUsize::new(0));
            let accepts_srv = Arc::clone(&accepts);
            let handle = tokio::spawn(async move {
                loop {
                    let (stream, _) = streaming::net::accept_resilient(&listener).await;
                    accepts_srv.fetch_add(1, Ordering::SeqCst);
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                        let _ = req.into_body().collect().await;
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                            format!("origin-{idx}"),
                        ))))
                    });
                    tokio::spawn(async move {
                        let _ = crate::http_server::hardened_http1_builder()
                            .keep_alive(true)
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            });
            servers.push(handle);
            origins.push(format!("http://{addr}"));
            accept_counts.push(accepts);
        }

        let client = HttpClient::new(HttpClientConfig {
            tls: TlsMode::PlaintextOnly,
            pool_max_targets: 64,
            pool_max_idle_per_host: 4,
            ..HttpClientConfig::default()
        })
        .unwrap();

        // Warm one pooled connection per origin sequentially, then run concurrent bursts across all origins.
        for (idx, origin) in origins.iter().enumerate() {
            let resp = client
                .send(HttpRequest::get(format!("{origin}/warm")))
                .await
                .unwrap();
            assert_eq!(resp.body.as_ref(), format!("origin-{idx}").as_bytes());
        }

        let mut join = JoinSet::new();
        for round in 0..4usize {
            for (idx, origin) in origins.iter().enumerate() {
                let c = client.clone();
                let url = format!("{origin}/r{round}");
                join.spawn(async move {
                    let resp = c.send(HttpRequest::get(url)).await.unwrap();
                    assert_eq!(resp.body.as_ref(), format!("origin-{idx}").as_bytes());
                });
            }
        }
        while let Some(res) = join.join_next().await {
            res.unwrap();
        }

        let total_accepts: usize = accept_counts
            .iter()
            .map(|cnt| cnt.load(Ordering::SeqCst))
            .sum();
        assert!(
            total_accepts < origins.len() * 5,
            "expected connection reuse across 120 requests, got {total_accepts} accepts"
        );
        let populated_shards = client
            .pool
            .idle
            .iter()
            .filter(|shard| !shard.lock().is_empty())
            .count();
        assert!(
            populated_shards >= 6,
            "expected origins distributed across >=6 shards, got {populated_shards}"
        );

        for handle in servers {
            handle.abort();
        }
    }
}
