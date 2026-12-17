//! Live CloudEvents `:7000` extension RPC handler, multi-node fan-in client, and non-blocking
//! async producer publisher (`AsyncLiveEventPublisher`).

pub use contracts::events::{PATH_LIVE_EVENTS_POLL, PATH_LIVE_EVENTS_PUBLISH};

use super::{
    ExtRpcBinding, ExtRpcClient, RpcTarget, binary_call_on,
    handlers::{ADMIN_ROLES, ExtService, ServiceExtension, register_sync_routes},
    unexpected_rpc_reply,
};
use crate::{client::Connection, rpc::frame::QosTier, server::MultiplexRouter};
use contracts::events::{
    DEFAULT_LIVE_EVENT_RING_CAPACITY, LiveEventsCursor, LiveEventsPollRequest,
    LiveEventsPollResponse, LiveEventsRpcReq, LiveEventsRpcResp, MAX_LIVE_EVENTS_PUBLISH_BATCH,
    TraceCloudEvent, TraceEventPublisher, decode_live_events_req, decode_live_events_resp,
    encode_live_events_req, encode_live_events_resp,
};
use model::{BoundedRing, Error, Result, io::Class};
use parking_lot::Mutex;
use pki::PeerRole;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

const PUBLISHER_RETRY_BACKOFF: Duration = Duration::from_millis(250);

/// Sync handler implemented by `gamja-agent` for `/v1/events/{publish,poll}`.
pub trait LiveEventsRpcHandler: Send + Sync + 'static {
    fn handle(&self, req: LiveEventsRpcReq) -> Result<LiveEventsRpcResp>;
}

/// `:7000` extension mounting `/v1/events/publish` and `/v1/events/poll`.
pub type LiveEventsRpcExtension = ServiceExtension<dyn LiveEventsRpcHandler>;

impl ExtService for dyn LiveEventsRpcHandler {
    const NAME: &'static str = "live-events-rpc";

    fn register_routes(handler: &Arc<Self>, router: &mut MultiplexRouter) -> Result<()> {
        register_sync_routes::<LiveEventsService, _>(
            router,
            handler,
            LiveEventsRpcHandler::handle,
            &[
                (
                    PATH_LIVE_EVENTS_PUBLISH,
                    QosTier::P2,
                    Class::Background,
                    &[
                        PeerRole::Agent,
                        PeerRole::Controller,
                        PeerRole::Console,
                        PeerRole::GatewayFunction,
                        PeerRole::GatewayS3,
                        PeerRole::GatewaySqs,
                    ],
                    |_, _| true,
                ),
                (
                    PATH_LIVE_EVENTS_POLL,
                    QosTier::P2,
                    Class::Control,
                    &ADMIN_ROLES,
                    |_, _| true,
                ),
            ],
        )
    }
}

pub enum LiveEventsService {}

impl ExtRpcBinding for LiveEventsService {
    type Req = LiveEventsRpcReq;
    type Resp = LiveEventsRpcResp;

    fn encode_req(req: &LiveEventsRpcReq) -> Result<Vec<u8>> {
        encode_live_events_req(req)
    }

    fn decode_req(bytes: &[u8]) -> Result<LiveEventsRpcReq> {
        decode_live_events_req(bytes)
    }

    fn encode_resp(resp: &LiveEventsRpcResp) -> Result<Vec<u8>> {
        encode_live_events_resp(resp)
    }

    fn decode_resp(bytes: &[u8]) -> Result<LiveEventsRpcResp> {
        decode_live_events_resp(bytes)
    }

    fn rpc_path(req: &LiveEventsRpcReq) -> &'static str {
        req.rpc_path()
    }
}

/// Keep-alive `:7000` RPC client for publishing and fanning-in live CloudEvents across agent rings.
pub type LiveEventsClient = ExtRpcClient<LiveEventsService>;

impl LiveEventsClient {
    /// Publish a bounded batch of CloudEvents to the local/primary agent ring.
    pub fn publish_batch(&self, events: Vec<TraceCloudEvent>) -> Result<(u32, u64, u64)> {
        if events.is_empty() {
            return Ok((0, 0, 0));
        }
        match LiveEventsService::call(&self.target, &LiveEventsRpcReq::PublishBatch { events })? {
            LiveEventsRpcResp::Published {
                accepted,
                latest_seq,
                dropped_total,
            } => Ok((accepted, latest_seq, dropped_total)),
            _ => Err(unexpected_rpc_reply("LiveEventsRpcResp::Published")),
        }
    }

    /// Fan-in poll across every ready agent node in the pool using per-node sequence cursors.
    ///
    /// Returns one entry per node currently in the topology: `Some(resp)` for nodes that answered
    /// this poll and `None` for nodes still in the topology that were unready or failed transiently.
    pub fn poll_all_nodes(
        &self,
        base_req: &LiveEventsPollRequest,
        cursors: &BTreeMap<String, LiveEventsCursor>,
    ) -> Result<Vec<(String, Option<LiveEventsPollResponse>)>> {
        let topology_nodes = self.known_node_ids();
        let nodes = self.resolve_nodes()?;
        if nodes.is_empty() {
            return Err(Error::ResourceExhausted(
                "no gamja-agent endpoints available".into(),
            ));
        }

        let tasks: Vec<(String, Connection, Vec<u8>)> = nodes
            .into_iter()
            .map(|(node_id, conn)| {
                let mut req = base_req.clone();
                req.after = cursors.get(&node_id).cloned();
                let body = encode_live_events_req(&LiveEventsRpcReq::Poll(req))?;
                Ok((node_id, conn, body))
            })
            .collect::<Result<Vec<_>>>()?;

        let results: Vec<(String, Result<LiveEventsPollResponse>)> = if tasks.len() == 1 {
            let (node_id, conn, body) = tasks
                .into_iter()
                .next()
                .ok_or_else(|| Error::ResourceExhausted("no agent endpoint".into()))?;
            vec![(node_id, poll_single_node(&conn, body))]
        } else {
            model::exec::global_fanout_pool().map(tasks, |(node_id, conn, body)| {
                let res = poll_single_node(&conn, body);
                (node_id, res)
            })?
        };

        let mut replies = Vec::with_capacity(results.len().max(topology_nodes.len()));
        let mut seen = BTreeSet::new();
        let mut ok_count = 0usize;
        let mut last_err = None;
        for (node_id, res) in results {
            seen.insert(node_id.clone());
            match res {
                Ok(resp) => {
                    ok_count += 1;
                    replies.push((node_id, Some(resp)));
                }
                Err(err) => {
                    last_err = Some(err);
                    replies.push((node_id, None));
                }
            }
        }
        if ok_count == 0 {
            return Err(last_err.unwrap_or_else(|| {
                Error::ResourceExhausted("all live events ring polls failed".into())
            }));
        }
        for node_id in topology_nodes {
            if seen.insert(node_id.clone()) {
                replies.push((node_id, None));
            }
        }
        Ok(replies)
    }

    fn known_node_ids(&self) -> Vec<String> {
        match &self.target {
            RpcTarget::Direct(_) => vec!["direct".to_owned()],
            RpcTarget::Pooled(pool) => pool.endpoints().into_iter().map(|ep| ep.node_id).collect(),
        }
    }

    fn resolve_nodes(&self) -> Result<Vec<(String, Connection)>> {
        match &self.target {
            RpcTarget::Direct(conn) => Ok(vec![("direct".to_owned(), conn.clone())]),
            RpcTarget::Pooled(pool) => pool.all_ready_node_connections(),
        }
    }

    /// Spawn a non-blocking, drop-oldest async publisher draining to this client on `rt`.
    pub fn into_async_publisher(self, rt: tokio::runtime::Handle) -> Arc<AsyncLiveEventPublisher> {
        AsyncLiveEventPublisher::spawn(self, rt, DEFAULT_LIVE_EVENT_RING_CAPACITY)
    }
}

fn poll_single_node(conn: &Connection, body: Vec<u8>) -> Result<LiveEventsPollResponse> {
    match binary_call_on(conn, PATH_LIVE_EVENTS_POLL, body, decode_live_events_resp)? {
        LiveEventsRpcResp::Poll(resp) => Ok(resp),
        _ => Err(unexpected_rpc_reply("LiveEventsRpcResp::Poll")),
    }
}

/// Non-blocking, drop-oldest producer staging buffer that asynchronously drains batches of
/// [`TraceCloudEvent`]s to the local agent ring over `:7000`.
pub struct AsyncLiveEventPublisher {
    queue: Mutex<BoundedRing<TraceCloudEvent>>,
    dropped_total: AtomicU64,
    notify: Notify,
    stopped: AtomicBool,
}

impl AsyncLiveEventPublisher {
    /// Create and spawn a background drainer task on `rt`.
    pub fn spawn(
        client: LiveEventsClient,
        rt: tokio::runtime::Handle,
        capacity: usize,
    ) -> Arc<Self> {
        let publisher = Arc::new(Self {
            queue: Mutex::new(BoundedRing::new(capacity)),
            dropped_total: AtomicU64::new(0),
            notify: Notify::new(),
            stopped: AtomicBool::new(false),
        });
        let worker = Arc::clone(&publisher);
        rt.spawn(async move {
            worker.drain_loop(client).await;
        });
        publisher
    }

    /// Total events dropped locally because the producer staging ring reached capacity.
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    /// Signal the background drainer to flush remaining buffered events and exit.
    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    fn take_batch(&self, max_items: usize) -> Vec<TraceCloudEvent> {
        let mut guard = self.queue.lock();
        let n = guard.len().min(max_items);
        let mut batch = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(ev) = guard.pop_front() {
                batch.push(ev);
            }
        }
        batch
    }

    async fn drain_loop(self: Arc<Self>, client: LiveEventsClient) {
        loop {
            let batch = self.take_batch(MAX_LIVE_EVENTS_PUBLISH_BATCH);
            if batch.is_empty() {
                if self.stopped.load(Ordering::Acquire) {
                    break;
                }
                self.notify.notified().await;
                continue;
            }
            let rpc_client = client.clone();
            let res = tokio::task::spawn_blocking(move || rpc_client.publish_batch(batch)).await;
            if !matches!(res, Ok(Ok(_))) {
                // Best-effort live trace: back off briefly rather than spinning when agent is down.
                if self.stopped.load(Ordering::Acquire) {
                    break;
                }
                tokio::time::sleep(PUBLISHER_RETRY_BACKOFF).await;
            }
        }
    }
}

impl TraceEventPublisher for AsyncLiveEventPublisher {
    fn publish(&self, event: TraceCloudEvent) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        let evicted = self.queue.lock().push_back(event).is_some();
        if evicted {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
        }
        self.notify.notify_one();
    }
}
