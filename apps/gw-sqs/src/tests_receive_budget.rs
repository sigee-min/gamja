//! Deterministic regression tests for PR #625 ReceiveMessage memory accounting:
//! 1. Attribute-heavy replies through the real `SqsRpcClient` / `decode_rpc_response` decoder.
//! 2. Delayed RPC cancellation holding its reservation until transport cancellation finishes.
//! 3. Redrive-enabled (`maxReceiveCount=1`) queues preserving delivery attempts on budget rejection.

use crate::{
    auth_sigv4::SigV4Verifier,
    config::{
        MIN_INFLIGHT_RESPONSE_BYTES, RECEIVE_JSON_ADMISSION_BYTES, RECEIVE_XML_ADMISSION_BYTES,
    },
    error::SqsWireFormat,
    gateway::router::{SqsGatewayApp, SqsGatewayLimits},
};
use bytes::Bytes;
use contracts::sqs::{
    ChangeMessageVisibilityReq, CreateQueueReq, CreateQueueResp, DeleteMessageReq, GetQueueUrlReq,
    GetQueueUrlResp, MAX_SQS_DECODED_BYTES, MAX_SQS_WIRE_FRAME_BYTES, ReceiveMessageReq,
    ReceiveMessageResp, SQS_WIRE_MAGIC, SendMessageReq, SendMessageResp, SetQueueAttributesReq,
    SqsFuture, SqsMessage, SqsMessageAttributeValue, SqsPort, SqsRpcRequest, SqsRpcResponse,
    StartMessageMoveTaskReq, StartMessageMoveTaskResp, encode_rpc_response,
};
use http::StatusCode;
use http_body_util::BodyExt;
use model::binary::{Endian, seal_versioned_frame};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, oneshot};
use transport::{
    ClientConfig, CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
    ExtensionRoute, MultiplexRouter, MultiplexServices, QosTier, RpcServiceExtension, ServerConfig,
    ServerHandle, SqsRpcClient, start_multiplex,
};

struct ScriptedSqsRpcExtension {
    handler: Arc<dyn CustomRouteHandler>,
}

impl RpcServiceExtension for ScriptedSqsRpcExtension {
    fn name(&self) -> &str {
        "test-sqs-rpc"
    }

    fn register(&self, router: &mut MultiplexRouter) -> model::Result<()> {
        router.register(
            ExtensionRoute::new(
                "/v1/sqs/receive_message",
                ExtensionRbacPolicy::AnyAuthenticatedPeer,
                Arc::clone(&self.handler),
            )
            .with_qos(QosTier::P0),
        )?;
        Ok(())
    }
}

fn start_scripted_rpc_server(
    handler: Arc<dyn CustomRouteHandler>,
) -> (ServerHandle, Arc<SqsRpcClient>) {
    let services = MultiplexServices::default()
        .with_extension(&ScriptedSqsRpcExtension { handler })
        .expect("register test SQS RPC extension");
    const TOKEN: &str = "test-sqs-rpc-bearer-token-0123456789abcdef";
    let server = start_multiplex(ServerConfig::loopback(0, TOKEN), services)
        .expect("start loopback multiplex RPC server");
    let client =
        Arc::new(SqsRpcClient::with_config(ClientConfig::new(server.address(), TOKEN)).unwrap());
    (server, client)
}

fn make_app(backend: Arc<dyn SqsPort>, max_inflight_response_bytes: usize) -> Arc<SqsGatewayApp> {
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, None).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(8),
    )
    .unwrap();
    SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4096,
            max_inflight_body_bytes: 4096,
            max_inflight_response_bytes,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    )
}

#[tokio::test]
async fn attribute_heavy_reply_through_real_rpc_decoder_respects_budget() {
    struct AttrHeavyHandler {
        calls: AtomicUsize,
        valid_frame: Bytes,
        oversized_frame: Bytes,
    }
    impl CustomRouteHandler for AttrHeavyHandler {
        fn handle(&self, _ctx: ExtensionContext) -> CustomRouteFuture {
            let idx = self.calls.fetch_add(1, Ordering::AcqRel);
            let frame = if idx == 0 {
                self.valid_frame.clone()
            } else {
                self.oversized_frame.clone()
            };
            Box::pin(async move { Ok(frame) })
        }
    }

    // 1) Valid attribute-heavy reply: 10 messages carrying nested Vec<String> and Vec<Vec<u8>>
    // collections that fit within MAX_SQS_DECODED_BYTES.
    let valid_resp = SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
        messages: (0..10)
            .map(|i| SqsMessage {
                message_id: format!("ok-{i}"),
                receipt_handle: format!("rh-{i}"),
                md5_of_body: "d41d8cd98f00b204e9800998ecf8427e".into(),
                body: "b".repeat(1024),
                message_attributes: BTreeMap::from([(
                    "tags".into(),
                    SqsMessageAttributeValue {
                        data_type: "String.List".into(),
                        string_list_values: vec!["v".into(); 1_000],
                        binary_list_values: vec![vec![1]; 1_000],
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            })
            .collect(),
    });
    let valid_frame = Bytes::from(encode_rpc_response(&valid_resp).unwrap());

    // 2) Pathological attribute-heavy reply: well under the 24 MiB wire limit (~6 MiB JSON)
    // but expands past MAX_SQS_DECODED_BYTES (72 MiB) in 24-byte Vec<String> + Vec<Vec<u8>> slots
    // with Vec doubling capacity.
    let per_msg_elems = 150_000usize; // 10 * 2 * 262_144 * 24 = 120 MiB > 72 MiB
    let oversized_resp = SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
        messages: (0..10)
            .map(|i| SqsMessage {
                message_id: format!("boom-{i}"),
                receipt_handle: format!("rh-boom-{i}"),
                md5_of_body: "d41d8cd98f00b204e9800998ecf8427e".into(),
                message_attributes: BTreeMap::from([(
                    "heavy".into(),
                    SqsMessageAttributeValue {
                        data_type: "String.List".into(),
                        string_list_values: vec![String::new(); per_msg_elems],
                        binary_list_values: vec![Vec::new(); per_msg_elems],
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            })
            .collect(),
    });
    assert!(
        encode_rpc_response(&oversized_resp).is_err(),
        "SSOT encoder must reject oversized attribute-heavy ReceiveMessageResp"
    );
    // Simulate a rogue peer bypassing encode_rpc_response to verify SqsRpcClient's bounded
    // decoder still rejects pathological wire-valid frames mid-decode.
    let raw_json = serde_json::to_vec(&oversized_resp).unwrap();
    let oversized_frame = Bytes::from(
        seal_versioned_frame(SQS_WIRE_MAGIC, 1, Endian::Big, 5 + raw_json.len(), |w| {
            w.write_u8(2);
            w.write_bytes_u32(&raw_json, MAX_SQS_WIRE_FRAME_BYTES, "sqs_rpc", Endian::Big)
        })
        .unwrap(),
    );
    assert!(
        oversized_frame.len() < MAX_SQS_WIRE_FRAME_BYTES / 2,
        "wire frame {} should be far smaller than 24 MiB while decoded slots exceed {} MiB",
        oversized_frame.len(),
        MAX_SQS_DECODED_BYTES / (1024 * 1024)
    );

    let handler = Arc::new(AttrHeavyHandler {
        calls: AtomicUsize::new(0),
        valid_frame,
        oversized_frame,
    });
    let (_server, client) = start_scripted_rpc_server(handler);
    let app = make_app(client, MIN_INFLIGHT_RESPONSE_BYTES);
    let req = || {
        SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
            queue_url: "https://sqs.us-east-1.gamja.local/root/attr-heavy".into(),
            ..Default::default()
        })
    };

    // Call 1: valid attribute-heavy reply decodes and encodes cleanly.
    let ok = app
        .execute_request(req(), "ReceiveMessage", SqsWireFormat::Json10, "attr-ok")
        .await;
    assert_eq!(ok.status(), StatusCode::OK);
    let body = ok.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&body).unwrap().contains("\"ok-9\""));
    drop(body);
    assert_eq!(app.inflight_response_bytes(), 0);

    // Call 2: pathological attribute-heavy reply is rejected mid-decode before exceeding budget.
    let err = app
        .execute_request(req(), "ReceiveMessage", SqsWireFormat::Json10, "attr-boom")
        .await;
    assert_ne!(err.status(), StatusCode::OK);
    assert_eq!(app.inflight_response_bytes(), 0);
}

#[tokio::test]
async fn delayed_rpc_cancellation_holds_reservation_until_transport_finishes_then_admits_replacement()
 {
    struct DelayedHandler {
        calls: AtomicUsize,
        first_started: Arc<Notify>,
        release_first: Mutex<Option<oneshot::Receiver<()>>>,
    }
    impl CustomRouteHandler for DelayedHandler {
        fn handle(&self, _ctx: ExtensionContext) -> CustomRouteFuture {
            let call_num = self.calls.fetch_add(1, Ordering::AcqRel);
            if call_num == 0 {
                let started = Arc::clone(&self.first_started);
                let gate = self.release_first.lock().take();
                Box::pin(async move {
                    started.notify_waiters();
                    if let Some(rx) = gate {
                        let _ = rx.await;
                    }
                    let frame =
                        encode_rpc_response(&SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
                            messages: vec![SqsMessage {
                                message_id: "late-1".into(),
                                body: "late".into(),
                                ..Default::default()
                            }],
                        }))?;
                    Ok(Bytes::from(frame))
                })
            } else {
                Box::pin(async move {
                    let frame =
                        encode_rpc_response(&SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
                            messages: vec![SqsMessage {
                                message_id: "replacement-2".into(),
                                body: "ok".into(),
                                ..Default::default()
                            }],
                        }))?;
                    Ok(Bytes::from(frame))
                })
            }
        }
    }

    let first_started = Arc::new(Notify::new());
    let (release_tx, release_rx) = oneshot::channel();
    let handler = Arc::new(DelayedHandler {
        calls: AtomicUsize::new(0),
        first_started: Arc::clone(&first_started),
        release_first: Mutex::new(Some(release_rx)),
    });
    let (_server, client) = start_scripted_rpc_server(Arc::clone(&handler) as _);
    // Budget fits exactly one JSON ReceiveMessage admission.
    let app = make_app(client, RECEIVE_JSON_ADMISSION_BYTES);

    let req = || {
        SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
            queue_url: "https://sqs.us-east-1.gamja.local/root/delayed".into(),
            ..Default::default()
        })
    };

    let app_first = Arc::clone(&app);
    let first_task = tokio::spawn(async move {
        app_first
            .execute_request(req(), "ReceiveMessage", SqsWireFormat::Json10, "first")
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), first_started.notified())
        .await
        .expect("first RPC must reach server");
    assert_eq!(app.inflight_response_bytes(), RECEIVE_JSON_ADMISSION_BYTES);

    // While first RPC is in flight on RPC_RUNTIME, a replacement receive must be rejected.
    let blocked = app
        .execute_request(req(), "ReceiveMessage", SqsWireFormat::Json10, "blocked")
        .await;
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    assert_eq!(blocked.headers()["x-amzn-query-error"], "OverLimit;Sender");
    assert_eq!(handler.calls.load(Ordering::Acquire), 1);

    // Cancel the caller task; spawn_on_rpc aborts the RPC_RUNTIME task and releases the lease
    // only after the transport future drops.
    first_task.abort();
    let _ = first_task.await;

    tokio::time::timeout(Duration::from_secs(2), async {
        while app.inflight_response_bytes() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancelled RPC must finish aborting and release reservation");

    // Once cancellation has released the reservation, a replacement receive is admitted cleanly.
    let replacement = app
        .execute_request(req(), "ReceiveMessage", SqsWireFormat::Json10, "replace")
        .await;
    assert_eq!(replacement.status(), StatusCode::OK);
    let body = replacement.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("replacement-2")
    );
    drop(body);
    assert_eq!(app.inflight_response_bytes(), 0);
    drop(release_tx);
}

#[derive(Default)]
struct RedriveBackendState {
    source_ready: VecDeque<StoredMsg>,
    source_inflight: Vec<StoredMsg>,
    dlq_ready: VecDeque<StoredMsg>,
    helper_ready: VecDeque<StoredMsg>,
    max_receive_count: u32,
    pause_source_receive: Option<(Arc<Notify>, oneshot::Receiver<()>)>,
}

#[derive(Clone)]
struct StoredMsg {
    id: String,
    body: String,
    receive_count: u32,
}

struct RedriveStubBackend {
    state: Mutex<RedriveBackendState>,
}

impl RedriveStubBackend {
    fn new(max_receive_count: u32) -> Self {
        Self {
            state: Mutex::new(RedriveBackendState {
                max_receive_count,
                ..Default::default()
            }),
        }
    }

    fn expire_visibility_timeouts(&self) {
        let mut st = self.state.lock();
        let max_rc = st.max_receive_count;
        let inflight = std::mem::take(&mut st.source_inflight);
        for msg in inflight {
            if msg.receive_count >= max_rc {
                st.dlq_ready.push_back(msg);
            } else {
                st.source_ready.push_back(msg);
            }
        }
    }
}

impl SqsPort for RedriveStubBackend {
    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async move {
            let is_helper = req.queue_url.ends_with("/helper");
            let is_dlq = req.queue_url.ends_with("/dlq");
            if !is_helper && !is_dlq {
                let pause = self.state.lock().pause_source_receive.take();
                if let Some((entered, gate)) = pause {
                    entered.notify_waiters();
                    let _ = gate.await;
                }
            }
            let mut st = self.state.lock();
            let msg_opt = if is_helper {
                st.helper_ready.pop_front()
            } else if is_dlq {
                st.dlq_ready.pop_front()
            } else if let Some(mut msg) = st.source_ready.pop_front() {
                msg.receive_count += 1;
                st.source_inflight.push(msg.clone());
                Some(msg)
            } else {
                None
            };
            let messages = msg_opt
                .into_iter()
                .map(|m| SqsMessage {
                    message_id: m.id.clone(),
                    receipt_handle: format!("rh-{}-{}", m.id, m.receive_count),
                    md5_of_body: "d41d8cd98f00b204e9800998ecf8427e".into(),
                    body: m.body,
                    attributes: BTreeMap::from([(
                        "ApproximateReceiveCount".into(),
                        m.receive_count.to_string(),
                    )]),
                    ..Default::default()
                })
                .collect();
            Ok(ReceiveMessageResp { messages })
        })
    }

    contracts::reject_sqs_management!();
    contracts::reject_sqs_ops!(
        create_queue(CreateQueueReq) -> CreateQueueResp,
        get_queue_url(GetQueueUrlReq) -> GetQueueUrlResp,
        set_queue_attributes(SetQueueAttributesReq) -> (),
        send_message(SendMessageReq) -> SendMessageResp,
        delete_message(DeleteMessageReq) -> (),
        change_message_visibility(ChangeMessageVisibilityReq) -> (),
        start_message_move_task(StartMessageMoveTaskReq) -> StartMessageMoveTaskResp,
    );
}

#[tokio::test]
async fn redrive_max_receive_count_one_preserves_message_on_budget_rejection_and_contention() {
    let backend = Arc::new(RedriveStubBackend::new(1));
    {
        let mut st = backend.state.lock();
        st.helper_ready.push_back(StoredMsg {
            id: "hold-budget".into(),
            body: "h".repeat(1024 * 1024),
            receive_count: 0,
        });
        st.source_ready.push_back(StoredMsg {
            id: "order-1".into(),
            body: "'".repeat(2 * 1024 * 1024), // 12 MiB XML after &apos; escaping
            receive_count: 0,
        });
    }

    // Part A: A slow HTTP write holds 1 MiB of the minimum budget, leaving < RECEIVE_XML_ADMISSION_BYTES.
    // The receive on the maxReceiveCount=1 queue must reject BEFORE incrementing receive_count.
    let app = make_app(Arc::clone(&backend) as _, MIN_INFLIGHT_RESPONSE_BYTES);
    let helper_resp = app
        .execute_request(
            SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: "https://sqs.us-east-1.gamja.local/root/helper".into(),
                ..Default::default()
            }),
            "ReceiveMessage",
            SqsWireFormat::Json10,
            "hold",
        )
        .await;
    assert_eq!(helper_resp.status(), StatusCode::OK);
    let held_bytes = helper_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(app.inflight_response_bytes() >= 1024 * 1024);

    let rejected = app
        .execute_request(
            SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: "https://sqs.us-east-1.gamja.local/root/source".into(),
                ..Default::default()
            }),
            "ReceiveMessage",
            SqsWireFormat::QueryXml,
            "reject-before-commit",
        )
        .await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

    // Even after visibility expiry runs, order-1 must NOT be redriven to the DLQ!
    backend.expire_visibility_timeouts();
    {
        let st = backend.state.lock();
        assert!(
            st.dlq_ready.is_empty(),
            "budget rejection must not send message to DLQ"
        );
        assert_eq!(st.source_ready.len(), 1);
        assert_eq!(st.source_ready[0].receive_count, 0);
    }

    // Release the held response; order-1 is now delivered with ApproximateReceiveCount = 1.
    drop(held_bytes);
    let delivered = app
        .execute_request(
            SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: "https://sqs.us-east-1.gamja.local/root/source".into(),
                ..Default::default()
            }),
            "ReceiveMessage",
            SqsWireFormat::QueryXml,
            "deliver-1",
        )
        .await;
    assert_eq!(delivered.status(), StatusCode::OK);
    let xml = delivered.into_body().collect().await.unwrap().to_bytes();
    let xml_str = std::str::from_utf8(&xml).unwrap();
    assert!(xml_str.contains("<MessageId>order-1</MessageId>"));
    assert!(xml_str.contains("<Name>ApproximateReceiveCount</Name><Value>1</Value>"));
    drop(xml);
    assert!(backend.state.lock().dlq_ready.is_empty());

    // Part B: Under full contention (budget.available() == 0 when RPC returns), an already-admitted
    // XML receive must still succeed in encode_response using its upfront reservation.
    let entered = Arc::new(Notify::new());
    let (resume_tx, resume_rx) = oneshot::channel();
    {
        let mut st = backend.state.lock();
        st.source_inflight.clear();
        st.source_ready.push_back(StoredMsg {
            id: "order-2".into(),
            body: "'".repeat(2 * 1024 * 1024),
            receive_count: 0,
        });
        st.pause_source_receive = Some((Arc::clone(&entered), resume_rx));
    }
    let tight_app = make_app(
        Arc::clone(&backend) as _,
        RECEIVE_XML_ADMISSION_BYTES + RECEIVE_JSON_ADMISSION_BYTES,
    );
    let app_xml = Arc::clone(&tight_app);
    let xml_task = tokio::spawn(async move {
        app_xml
            .execute_request(
                SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                    queue_url: "https://sqs.us-east-1.gamja.local/root/source".into(),
                    ..Default::default()
                }),
                "ReceiveMessage",
                SqsWireFormat::QueryXml,
                "xml-admitted",
            )
            .await
    });
    entered.notified().await;

    // A second concurrent receive consumes the remaining RECEIVE_JSON_ADMISSION_BYTES so
    // response_budget.available() == 0 when xml_task's RPC returns.
    let entered2 = Arc::new(Notify::new());
    let (resume2_tx, resume2_rx) = oneshot::channel();
    backend.state.lock().pause_source_receive = Some((Arc::clone(&entered2), resume2_rx));
    let app_json = Arc::clone(&tight_app);
    let json_task = tokio::spawn(async move {
        app_json
            .execute_request(
                SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                    queue_url: "https://sqs.us-east-1.gamja.local/root/source".into(),
                    ..Default::default()
                }),
                "ReceiveMessage",
                SqsWireFormat::Json10,
                "json-contender",
            )
            .await
    });
    entered2.notified().await;
    assert_eq!(
        tight_app.inflight_response_bytes(),
        RECEIVE_XML_ADMISSION_BYTES + RECEIVE_JSON_ADMISSION_BYTES
    );

    // Resume xml_task while budget.available() == 0: encoding must still succeed with 200 OK!
    resume_tx.send(()).unwrap();
    let xml_resp = xml_task.await.unwrap();
    assert_eq!(xml_resp.status(), StatusCode::OK);
    let xml_body = xml_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&xml_body)
            .unwrap()
            .contains("<MessageId>order-2</MessageId>")
    );
    drop(xml_body);

    resume2_tx.send(()).unwrap();
    let _ = json_task.await.unwrap();
    assert_eq!(tight_app.inflight_response_bytes(), 0);
}
