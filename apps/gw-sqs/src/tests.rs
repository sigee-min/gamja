//! Dual wire (`awsJson1_0` + `2012-11-05` Query XML), SigV4 `"sqs"`, and HTTP/1.1 conformance
//! tests for `gamja-gw-sqs`.

use crate::{
    auth_sigv4::{
        SigV4Credentials, SigV4Request, SigV4Verifier, SqsAuthContext, SqsCaller, sign_v4,
    },
    config::{
        MAX_BODY_BYTES_CEILING, MAX_INFLIGHT_BODY_BYTES_CEILING,
        MAX_INFLIGHT_RESPONSE_BYTES_CEILING, MIN_BODY_BYTES, MIN_INFLIGHT_RESPONSE_BYTES,
        SqsGatewayConfig, default_max_inflight_response_bytes,
    },
    error::{SQS_JSON_CONTENT_TYPE, SqsWireFormat},
    gateway::router::{SqsGatewayApp, SqsGatewayLimits, serve_http},
};
use contracts::sqs::{
    AddPermissionReq, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
    ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp,
    ChangeMessageVisibilityBatchResultEntry, ChangeMessageVisibilityReq, CreateQueueReq,
    CreateQueueResp, DeleteMessageBatchReq, DeleteMessageBatchResp, DeleteMessageBatchResultEntry,
    DeleteMessageReq, DeleteQueueReq, GetQueueAttributesReq, GetQueueAttributesResp,
    GetQueueUrlReq, GetQueueUrlResp, ListDeadLetterSourceQueuesReq, ListDeadLetterSourceQueuesResp,
    ListMessageMoveTasksReq, ListMessageMoveTasksResp, ListQueueTagsReq, ListQueueTagsResp,
    ListQueuesReq, ListQueuesResp, MessageMoveTaskInfo, PurgeQueueReq, QueueAuthzInfo,
    ReceiveMessageReq, ReceiveMessageResp, RemovePermissionReq, SendMessageBatchReq,
    SendMessageBatchResp, SendMessageBatchResultEntry, SendMessageReq, SendMessageResp,
    SetQueueAttributesReq, SqsError, SqsFuture, SqsMessage, SqsPort, SqsRpcRequest,
    StartMessageMoveTaskReq, StartMessageMoveTaskResp, TagQueueReq, UntagQueueReq,
    parse_queue_url_parts,
};
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::BodyExt;
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch},
};

#[derive(Default)]
struct QueueEntry {
    url: String,
    arn: String,
    namespace: String,
    attributes: BTreeMap<String, String>,
    tags: BTreeMap<String, String>,
    policy: Option<String>,
    msgs: VecDeque<SqsMessage>,
    next_seq: u64,
}

#[derive(Default)]
pub(crate) struct StubSqsBackend {
    pub(crate) lookup_error: Mutex<Option<SqsError>>,
    pub(crate) sends: std::sync::atomic::AtomicUsize,
    queues: Mutex<HashMap<String, QueueEntry>>,
    receive_pause: Mutex<Option<oneshot::Receiver<()>>>,
}

impl StubSqsBackend {
    fn key(url: &str) -> Result<String, SqsError> {
        let (ns, name) = parse_queue_url_parts(url, "root")?;
        Ok(format!("{ns}/{name}"))
    }
}

impl SqsPort for StubSqsBackend {
    fn create_queue<'a>(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        Box::pin(async move {
            let ns = if req.namespace.is_empty() {
                "root"
            } else {
                req.namespace.as_str()
            };
            let pk = format!("{ns}/{}", req.queue_name);
            let account = if ns == "root" {
                contracts::authz::arn::AWS_ROOT_ACCOUNT_ALIAS
            } else {
                ns
            };
            let url = format!(
                "https://sqs.us-east-1.gamja.local/{account}/{}",
                req.queue_name
            );
            let arn = format!("arn:aws:sqs:us-east-1:{ns}:{}", req.queue_name);
            let mut g = self.queues.lock();
            g.entry(pk).or_insert_with(|| QueueEntry {
                url: url.clone(),
                arn: arn.clone(),
                namespace: ns.to_owned(),
                attributes: req.attributes.clone(),
                tags: req.tags.clone(),
                policy: req.attributes.get("Policy").cloned(),
                msgs: VecDeque::new(),
                next_seq: 1,
            });
            Ok(CreateQueueResp {
                queue_url: url,
                queue_arn: arn,
            })
        })
    }

    fn delete_queue<'a>(&'a self, req: &'a DeleteQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let k = Self::key(&req.queue_url)?;
            self.queues
                .lock()
                .remove(&k)
                .map(|_| ())
                .ok_or_else(SqsError::non_existent_queue)
        })
    }

    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        Box::pin(async move {
            let ns = req
                .queue_owner_aws_account_id
                .as_deref()
                .map(contracts::authz::arn::normalize_account_to_namespace)
                .unwrap_or(&req.namespace);
            let pk = format!("{ns}/{}", req.queue_name);
            let g = self.queues.lock();
            let q = g.get(&pk).ok_or_else(SqsError::non_existent_queue)?;
            Ok(GetQueueUrlResp {
                queue_url: q.url.clone(),
            })
        })
    }

    fn get_queue_attributes<'a>(
        &'a self,
        req: &'a GetQueueAttributesReq,
    ) -> SqsFuture<'a, GetQueueAttributesResp> {
        Box::pin(async move {
            let k = Self::key(&req.queue_url)?;
            let g = self.queues.lock();
            let q = g.get(&k).ok_or_else(SqsError::non_existent_queue)?;
            let mut attrs = q.attributes.clone();
            attrs.insert("QueueArn".into(), q.arn.clone());
            attrs.insert(
                "ApproximateNumberOfMessages".into(),
                q.msgs.len().to_string(),
            );
            Ok(GetQueueAttributesResp {
                generation: 1,
                revision: 1,
                attributes: attrs,
            })
        })
    }

    fn set_queue_attributes<'a>(&'a self, req: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let k = Self::key(&req.queue_url)?;
            let mut g = self.queues.lock();
            let q = g.get_mut(&k).ok_or_else(SqsError::non_existent_queue)?;
            for (ak, av) in &req.attributes {
                q.attributes.insert(ak.clone(), av.clone());
            }
            Ok(())
        })
    }

    fn list_queues<'a>(&'a self, req: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
        Box::pin(async move {
            let g = self.queues.lock();
            let prefix = req.queue_name_prefix.as_deref().unwrap_or("");
            let queue_urls = g
                .iter()
                .filter(|(pk, _)| {
                    pk.ends_with(prefix)
                        || pk.split('/').nth(1).is_some_and(|n| n.starts_with(prefix))
                })
                .map(|(_, q)| q.url.clone())
                .collect();
            Ok(ListQueuesResp {
                queue_urls,
                next_token: None,
            })
        })
    }

    fn purge_queue<'a>(&'a self, req: &'a PurgeQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let k = Self::key(&req.queue_url)?;
            let mut g = self.queues.lock();
            let q = g.get_mut(&k).ok_or_else(SqsError::non_existent_queue)?;
            q.msgs.clear();
            Ok(())
        })
    }

    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        Box::pin(async move {
            self.sends
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let k = Self::key(&req.queue_url)?;
            let mut g = self.queues.lock();
            let q = g.get_mut(&k).ok_or_else(SqsError::non_existent_queue)?;
            let id = q.next_seq;
            q.next_seq += 1;
            let msg_id = format!("msg-{id}");
            let receipt = format!("rh-{id}");
            let md5 = "5d41402abc4b2a76b9719d911017c592".to_owned();
            let sequence_number = req.message_group_id.as_ref().map(|_| format!("{id:020}"));
            q.msgs.push_back(SqsMessage {
                execution: None,
                message_id: msg_id.clone(),
                receipt_handle: receipt,
                md5_of_body: md5.clone(),
                body: req.message_body.clone(),
                attributes: BTreeMap::new(),
                md5_of_message_attributes: None,
                message_attributes: req.message_attributes.clone(),
            });
            Ok(SendMessageResp {
                message_id: msg_id,
                md5_of_message_body: md5,
                md5_of_message_attributes: None,
                md5_of_message_system_attributes: None,
                sequence_number,
            })
        })
    }

    fn send_message_batch<'a>(
        &'a self,
        req: &'a SendMessageBatchReq,
    ) -> SqsFuture<'a, SendMessageBatchResp> {
        Box::pin(async move {
            let mut successful = Vec::new();
            for entry in &req.entries {
                let single = self
                    .send_message(&SendMessageReq {
                        queue_url: req.queue_url.clone(),
                        message_body: entry.message_body.clone(),
                        ..Default::default()
                    })
                    .await?;
                successful.push(SendMessageBatchResultEntry {
                    id: entry.id.clone(),
                    message_id: single.message_id,
                    md5_of_message_body: single.md5_of_message_body,
                    md5_of_message_attributes: None,
                    md5_of_message_system_attributes: None,
                    sequence_number: single.sequence_number,
                });
            }
            Ok(SendMessageBatchResp {
                successful,
                failed: Vec::new(),
            })
        })
    }

    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async move {
            let pause = self.receive_pause.lock().take();
            if let Some(pause) = pause {
                pause.await.unwrap();
            }
            let k = Self::key(&req.queue_url)?;
            let max = req.max_number_of_messages.unwrap_or(1) as usize;
            let mut g = self.queues.lock();
            let q = g.get_mut(&k).ok_or_else(SqsError::non_existent_queue)?;
            let mut messages = Vec::new();
            while messages.len() < max {
                let Some(m) = q.msgs.pop_front() else {
                    break;
                };
                messages.push(m);
            }
            Ok(ReceiveMessageResp { messages })
        })
    }

    fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let _ = Self::key(&req.queue_url)?;
            Ok(())
        })
    }

    fn delete_message_batch<'a>(
        &'a self,
        req: &'a DeleteMessageBatchReq,
    ) -> SqsFuture<'a, DeleteMessageBatchResp> {
        Box::pin(async move {
            Ok(DeleteMessageBatchResp {
                successful: req
                    .entries
                    .iter()
                    .map(|e| DeleteMessageBatchResultEntry { id: e.id.clone() })
                    .collect(),
                failed: Vec::new(),
            })
        })
    }

    fn change_message_visibility<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let _ = Self::key(&req.queue_url)?;
            Ok(())
        })
    }

    fn change_message_visibility_batch<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, ChangeMessageVisibilityBatchResp> {
        Box::pin(async move {
            Ok(ChangeMessageVisibilityBatchResp {
                successful: req
                    .entries
                    .iter()
                    .map(|e| ChangeMessageVisibilityBatchResultEntry { id: e.id.clone() })
                    .collect(),
                failed: Vec::new(),
            })
        })
    }

    fn add_permission<'a>(&'a self, req: &'a AddPermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let k = Self::key(&req.queue_url)?;
            let mut g = self.queues.lock();
            let q = g.get_mut(&k).ok_or_else(SqsError::non_existent_queue)?;
            q.policy = Some(format!(r#"{{"Statement":[{{"Sid":"{}"}}]}}"#, req.label));
            Ok(())
        })
    }

    fn remove_permission<'a>(&'a self, _req: &'a RemovePermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async move { Ok(()) })
    }

    fn tag_queue<'a>(&'a self, req: &'a TagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let k = Self::key(&req.queue_url)?;
            let mut g = self.queues.lock();
            let q = g.get_mut(&k).ok_or_else(SqsError::non_existent_queue)?;
            q.tags.extend(req.tags.clone());
            Ok(())
        })
    }

    fn untag_queue<'a>(&'a self, req: &'a UntagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let k = Self::key(&req.queue_url)?;
            let mut g = self.queues.lock();
            let q = g.get_mut(&k).ok_or_else(SqsError::non_existent_queue)?;
            for tk in &req.tag_keys {
                q.tags.remove(tk);
            }
            Ok(())
        })
    }

    fn list_queue_tags<'a>(
        &'a self,
        req: &'a ListQueueTagsReq,
    ) -> SqsFuture<'a, ListQueueTagsResp> {
        Box::pin(async move {
            let k = Self::key(&req.queue_url)?;
            let g = self.queues.lock();
            let q = g.get(&k).ok_or_else(SqsError::non_existent_queue)?;
            Ok(ListQueueTagsResp {
                tags: q.tags.clone(),
            })
        })
    }

    fn list_dead_letter_source_queues<'a>(
        &'a self,
        _req: &'a ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, ListDeadLetterSourceQueuesResp> {
        Box::pin(async move { Ok(ListDeadLetterSourceQueuesResp::default()) })
    }

    fn start_message_move_task<'a>(
        &'a self,
        _req: &'a StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
        Box::pin(async move {
            Ok(StartMessageMoveTaskResp {
                task_handle: "mv-1".into(),
            })
        })
    }

    fn cancel_message_move_task<'a>(
        &'a self,
        _req: &'a CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, CancelMessageMoveTaskResp> {
        Box::pin(async move {
            Ok(CancelMessageMoveTaskResp {
                approximate_number_of_messages_moved: 0,
            })
        })
    }

    fn list_message_move_tasks<'a>(
        &'a self,
        req: &'a ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, ListMessageMoveTasksResp> {
        Box::pin(async move {
            Ok(ListMessageMoveTasksResp {
                results: vec![MessageMoveTaskInfo {
                    task_handle: Some("mv-1".into()),
                    status: "COMPLETED".into(),
                    source_arn: req.source_arn.clone(),
                    ..Default::default()
                }],
            })
        })
    }

    fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
        Box::pin(async move {
            if let Some(err) = self.lookup_error.lock().take() {
                return Err(err);
            }
            let k = Self::key(queue_url)?;
            let g = self.queues.lock();
            let q = g.get(&k).ok_or_else(SqsError::non_existent_queue)?;
            Ok(QueueAuthzInfo {
                queue_arn: q.arn.clone(),
                namespace: q.namespace.clone(),
                policy_json: q.policy.clone(),
            })
        })
    }
}

async fn send_raw_http(
    addr: std::net::SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let _ = stream.write_all(body).await;
    read_http_response(&mut stream).await
}

fn format_amz_date(secs: u64) -> String {
    let (sec, rem) = (secs % 60, secs / 60);
    let (min, rem) = (rem % 60, rem / 60);
    let (hr, z) = (rem % 24, (rem / 24) as i64 + 719_468);
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097) as u64);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    format!(
        "{:04}{m:02}{d:02}T{hr:02}{min:02}{sec:02}Z",
        yoe as i64 + era * 400 + i64::from(m <= 2)
    )
}

pub(crate) async fn make_sqs_test_authority() -> (Arc<auth::Authority>, String, String) {
    let tables = contracts::table::PlatformTableClient::from_unified(Arc::new(
        contracts::test_support::MemTable::new(),
    ));
    let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password = Some("GwSqs-Test-Admin-1234!".to_owned().into());
    let authority = auth::Authority::new(tables, cfg).await.unwrap();
    let sess = authority
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            "GwSqs-Test-Admin-1234!".to_owned().into(),
        )
        .await
        .unwrap();
    let created = authority
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "gw-sqs-test-key".into(),
                description: "gw-sqs unit test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"}]}"#
                        .to_owned(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let ak = created.access_key;
    let sk = created.secret_access_key.expose_secret().to_owned();
    (authority, ak, sk)
}

pub(crate) async fn send_signed_http(
    addr: std::net::SocketAddr,
    ak: &str,
    sk: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let host = addr.to_string();
    let amz_date = format_amz_date(model::time::now_secs());
    let target = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("X-Amz-Target"))
        .map(|(_, v)| *v);
    let payload_hash = auth::sigv4::sha256_hex(body);
    let auth_header = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "sqs",
        },
        "POST",
        path,
        &host,
        &amz_date,
        target,
        body,
    );
    let mut all_headers: Vec<(&str, &str)> = headers.to_vec();
    all_headers.push(("X-Amz-Date", &amz_date));
    all_headers.push(("X-Amz-Content-Sha256", &payload_hash));
    all_headers.push(("Authorization", &auth_header));
    send_raw_http(addr, path, &all_headers, body).await
}

#[test]
fn config_env_overrides_and_validation() {
    let cfg = SqsGatewayConfig::from_env_with(|k| match k {
        "GAMJA_SQS_BIND" => Some("127.0.0.1:8085".into()),
        "GAMJA_SQS_REGION" => Some("ap-northeast-2".into()),
        "GAMJA_SQS_MAX_BODY_BYTES" => Some("65536".into()),
        "GAMJA_SQS_MAX_INFLIGHT_BODY_BYTES" => Some("131072".into()),
        model::env::SQS_MAX_INFLIGHT_RESPONSE_BYTES => {
            Some(MIN_INFLIGHT_RESPONSE_BYTES.to_string())
        }
        "GAMJA_SQS_BODY_READ_TIMEOUT_SECONDS" => Some("5".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(cfg.base.bind.port(), 8085);
    assert_eq!(cfg.region, "ap-northeast-2");
    assert_eq!(cfg.max_body_bytes, 65_536);
    assert_eq!(cfg.max_inflight_body_bytes, 131_072);
    assert_eq!(cfg.max_inflight_response_bytes, MIN_INFLIGHT_RESPONSE_BYTES);
    assert_eq!(cfg.body_read_timeout_seconds, 5);

    // Reject below minimum single-request body limit.
    let bad = SqsGatewayConfig {
        max_body_bytes: MIN_BODY_BYTES - 1,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    // Reject above maximum single-request body limit.
    let bad = SqsGatewayConfig {
        max_body_bytes: MAX_BODY_BYTES_CEILING + 1,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    // Reject aggregate in-flight body ceiling smaller than max_body_bytes.
    let bad = SqsGatewayConfig {
        max_body_bytes: 8 * 1024 * 1024,
        max_inflight_body_bytes: 4 * 1024 * 1024,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    // Reject aggregate in-flight body ceiling exceeding safe hard ceiling.
    let bad = SqsGatewayConfig {
        max_inflight_body_bytes: MAX_INFLIGHT_BODY_BYTES_CEILING + 1,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    for max_inflight_response_bytes in [
        MIN_INFLIGHT_RESPONSE_BYTES - 1,
        MAX_INFLIGHT_RESPONSE_BYTES_CEILING + 1,
    ] {
        assert!(
            SqsGatewayConfig {
                max_inflight_response_bytes,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }

    // Reject zero body-read timeout or body-read timeout exceeding request timeout.
    let bad = SqsGatewayConfig {
        body_read_timeout_seconds: 0,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    let bad = SqsGatewayConfig {
        request_timeout_seconds: 10,
        body_read_timeout_seconds: 11,
        ..Default::default()
    };
    assert!(bad.validate().is_err());
}

#[tokio::test]
async fn receive_budget_admits_before_backend_and_tracks_emitted_bytes() {
    let backend = Arc::new(StubSqsBackend::default());
    let (resume, pause) = oneshot::channel();
    *backend.receive_pause.lock() = Some(pause);
    let created = backend
        .create_queue(&CreateQueueReq {
            queue_name: "receive-budget".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let queue_key = StubSqsBackend::key(&created.queue_url).unwrap();
    let messages = ['"', 'x', 'y']
        .into_iter()
        .map(|ch| SqsMessage {
            body: ch.to_string().repeat(if ch == '"' {
                3 * 1024 * 1024
            } else {
                8 * 1024 * 1024
            }),
            ..Default::default()
        })
        .collect();
    backend.queues.lock().get_mut(&queue_key).unwrap().msgs = messages;

    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, None).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(4),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend.clone(),
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4096,
            max_inflight_body_bytes: 4096,
            max_inflight_response_bytes: MIN_INFLIGHT_RESPONSE_BYTES,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        },
    );
    let receive = |fmt| {
        app.execute_request(
            SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: created.queue_url.clone(),
                ..Default::default()
            }),
            "ReceiveMessage",
            fmt,
            "budget-test",
        )
    };
    let first = receive(SqsWireFormat::QueryXml);
    tokio::pin!(first);
    let rejected = tokio::select! {
        biased;
        _ = &mut first => panic!("first receive must wait for the backend"),
        rejected = receive(SqsWireFormat::Json10) => rejected,
    };
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert_eq!(backend.queues.lock()[&queue_key].msgs.len(), 3);

    resume.send(()).unwrap();
    let xml = first.await;
    assert_eq!(xml.status(), StatusCode::OK);
    let bytes = xml
        .into_body()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(bytes.len() > 18 * 1024 * 1024);

    let rejected = receive(SqsWireFormat::QueryXml).await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    let err_xml = rejected
        .into_body()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(
        std::str::from_utf8(&err_xml)
            .unwrap()
            .contains("<Code>OverLimit</Code>")
    );
    // Rejection happened before calling the backend, so both remaining messages are preserved.
    assert_eq!(backend.queues.lock()[&queue_key].msgs.len(), 2);

    drop(bytes);
    let json = receive(SqsWireFormat::Json10).await;
    assert_eq!(json.status(), StatusCode::OK);
    let bytes = json
        .into_body()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(bytes.len() > 8 * 1024 * 1024);
    assert_eq!(backend.queues.lock()[&queue_key].msgs.len(), 1);
}

#[tokio::test]
async fn dual_wire_json_and_query_xml_conformance_over_http() {
    let backend: Arc<dyn SqsPort> = Arc::new(StubSqsBackend::default());
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(32),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4 * 1024 * 1024,
            max_inflight_body_bytes: 16 * 1024 * 1024,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http(
        listener,
        None,
        app,
        16,
        Duration::from_secs(5),
        Duration::from_secs(1),
        stop_rx,
    ));

    // 1. awsJson1_0: CreateQueue -> SendMessage -> ReceiveMessage -> Missing Queue error
    let (st, _, body) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.CreateQueue"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        br#"{"QueueName":"dual-wire-q","tags":{"env":"prod"}}"#,
    )
    .await;
    assert_eq!(st, 200);
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let q_url = created["QueueUrl"].as_str().unwrap().to_owned();

    let (st, _, _) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.SendMessage"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        serde_json::json!({
            "QueueUrl": q_url,
            "MessageBody": "hello",
            "MessageAttributes": {
                "trace": { "DataType": "String", "StringValue": "t1" }
            }
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(st, 200);

    // 2. Legacy 2012-11-05 Query XML: ReceiveMessage via QueueUrl inferred from URL path
    let (st, _, xml_body) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/000000000000/dual-wire-q",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        b"Action=ReceiveMessage&Version=2012-11-05&MaxNumberOfMessages=1&MessageAttributeName.1=All",
    )
    .await;
    assert_eq!(st, 200);
    let doc = xmltree::Element::parse(xml_body.as_bytes()).unwrap();
    assert_eq!(doc.name, "ReceiveMessageResponse");
    let rec_res = doc.get_child("ReceiveMessageResult").unwrap();
    let msg = rec_res.get_child("Message").unwrap();
    assert_eq!(
        msg.get_child("Body").unwrap().get_text().as_deref(),
        Some("hello")
    );

    // 3. Exact AWS error code on both protocols
    let (st, head, err_json) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.GetQueueUrl"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        br#"{"QueueName":"no-such-q"}"#,
    )
    .await;
    assert_eq!(st, 400);
    assert!(head.contains("AWS.SimpleQueueService.NonExistentQueue;Sender"));
    assert!(err_json.contains("QueueDoesNotExist"));

    let (st, _, err_xml) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        b"Action=GetQueueUrl&Version=2012-11-05&QueueName=no-such-q",
    )
    .await;
    assert_eq!(st, 400);
    let edoc = xmltree::Element::parse(err_xml.as_bytes()).unwrap();
    assert_eq!(edoc.name, "ErrorResponse");
    assert_eq!(
        edoc.get_child("Error")
            .unwrap()
            .get_child("Code")
            .unwrap()
            .get_text()
            .as_deref(),
        Some("AWS.SimpleQueueService.NonExistentQueue")
    );

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn sigv4_sqs_service_rejects_missing_or_wrong_scope() {
    let verifier = SigV4Verifier::new("us-east-1", 300, None).unwrap();
    let headers = HeaderMap::new();
    let err = authenticate_and_authorize(
        &verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: b"{}",
        },
        "sqs:ListQueues",
        false,
        SqsAuthContext {
            resource_arn: "*".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, contracts::sqs::SqsErrorCode::AccessDenied);

    let mut bad_headers = HeaderMap::new();
    let sig = sign_v4(
        SigV4Credentials {
            access_key: "AKIAEXAMPLENOTREAL",
            secret_key: "secret",
            region: "us-east-1",
            service: "s3",
        },
        "POST",
        "/",
        "127.0.0.1:8085",
        "20261207T000000Z",
        Some("AmazonSQS.ListQueues"),
        b"{}",
    );
    bad_headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&sig).unwrap(),
    );
    let err2 = authenticate_and_authorize(
        &verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &bad_headers,
            body: b"{}",
        },
        "sqs:ListQueues",
        false,
        SqsAuthContext {
            resource_arn: "*".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err2.code, contracts::sqs::SqsErrorCode::AccessDenied);
}

#[tokio::test]
async fn unsigned_sqs_request_enforces_anonymous_authorizer_and_staleness() {
    let (authority, _ak, _sk) = make_sqs_test_authority().await;
    let queue_arn = "arn:aws:sqs:us-east-1:root:public-q".to_owned();
    let tracker = Arc::new(gateway_kit::security::SecuritySyncTracker::new(
        model::time::now_ms(),
        60_000,
    ));
    let verifier = SigV4Verifier::new("us-east-1", 300, Some(authority))
        .unwrap()
        .with_sync_tracker(Arc::clone(&tracker));
    let headers = HeaderMap::new();

    // 1. No resource policy -> default-deny for anonymous caller.
    let denied = authenticate_and_authorize(
        &verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: b"{}",
        },
        "sqs:SendMessage",
        true,
        SqsAuthContext {
            resource_arn: queue_arn.clone(),
            resource_policy_namespace: Some("root".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(denied.code, contracts::sqs::SqsErrorCode::AccessDenied);

    // 2. Wildcard Principal "*" must still deny anonymous callers; explicit {"Gamja":"anonymous"} permits.
    let star_policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":"sqs:SendMessage","Resource":"{queue_arn}"}}]}}"#
    );
    let star_denied = authenticate_and_authorize(
        &verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: b"{}",
        },
        "sqs:SendMessage",
        true,
        SqsAuthContext {
            resource_arn: queue_arn.clone(),
            resource_policy_json: Some(star_policy),
            resource_policy_namespace: Some("root".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(star_denied.code, contracts::sqs::SqsErrorCode::AccessDenied);

    let public_policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"Gamja":"anonymous"}},"Action":"sqs:SendMessage","Resource":"{queue_arn}"}}]}}"#
    );
    let allowed = authenticate_and_authorize(
        &verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: b"{}",
        },
        "sqs:SendMessage",
        true,
        SqsAuthContext {
            resource_arn: queue_arn.clone(),
            resource_policy_json: Some(public_policy.clone()),
            resource_policy_namespace: Some("root".into()),
            ..Default::default()
        },
    )
    .await
    .expect("explicit queue resource policy must allow Principal::anonymous()");
    assert!(matches!(allowed, SqsCaller::Anonymous));

    // 3. Stale SecuritySyncTracker rejects unsigned requests even with allow-all queue policy.
    let stale_tracker = Arc::new(gateway_kit::security::SecuritySyncTracker::new(1, 1_000));
    let stale_verifier = verifier.with_sync_tracker(stale_tracker);
    let stale_err = authenticate_and_authorize(
        &stale_verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: b"{}",
        },
        "sqs:SendMessage",
        true,
        SqsAuthContext {
            resource_arn: queue_arn,
            resource_policy_json: Some(public_policy),
            resource_policy_namespace: Some("root".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(stale_err.code, contracts::sqs::SqsErrorCode::AccessDenied);
}

/// Authenticate then authorize, mirroring the router's caller-bound authorization order.
async fn authenticate_and_authorize(
    verifier: &SigV4Verifier,
    request: SigV4Request<'_>,
    action: &str,
    is_write: bool,
    ctx: SqsAuthContext,
) -> Result<SqsCaller, SqsError> {
    let caller = verifier.authenticate(request, is_write).await?;
    verifier.authorize(&caller, action, ctx).await?;
    Ok(caller)
}

async fn read_http_response(stream: &mut TcpStream) -> (u16, String, String) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) && !raw.is_empty() =>
            {
                break;
            }
            Err(err) => panic!("failed to read HTTP response: {err}"),
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, head.to_owned(), resp_body.to_owned())
}

async fn wait_for_app_state(
    app: &SqsGatewayApp,
    expected_inflight: usize,
    expected_permits: usize,
) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let preauth = app.plane().snapshot().preauth;
            let avail = preauth.capacity.saturating_sub(preauth.inflight);
            if app.inflight_body_bytes() == expected_inflight && avail == expected_permits as u64 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for expected gateway permit/budget state");
}

#[tokio::test]
async fn pre_auth_slow_and_chunked_incomplete_bodies_timeout_and_release_resources() {
    let backend: Arc<dyn SqsPort> = Arc::new(StubSqsBackend::default());
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(4),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4096,
            max_inflight_body_bytes: 8192,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_millis(120),
            request_timeout: Duration::from_secs(5),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http(
        listener,
        None,
        Arc::clone(&app),
        16,
        Duration::from_secs(5),
        Duration::from_secs(1),
        stop_rx,
    ));

    // 1. Content-Length declared incomplete body stalls -> 408 Request Timeout, zero leaks.
    let mut slow_cl = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nX-Amz-Target: AmazonSQS.ListQueues\r\nContent-Type: {SQS_JSON_CONTENT_TYPE}\r\nContent-Length: 2048\r\nConnection: close\r\n\r\n{{\"partial\":true"
    );
    slow_cl.write_all(req.as_bytes()).await.unwrap();
    let (status, _, body) = read_http_response(&mut slow_cl).await;
    assert_eq!(status, 408);
    assert!(body.contains("RequestTimeout"), "body={body}");
    wait_for_app_state(&app, 0, 4).await;

    // 2. Fragmented chunked incomplete body stalls -> 408 Request Timeout, zero leaks.
    let mut slow_chunked = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nX-Amz-Target: AmazonSQS.ListQueues\r\nContent-Type: {SQS_JSON_CONTENT_TYPE}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n"
    );
    slow_chunked.write_all(req.as_bytes()).await.unwrap();
    let (status, _, body) = read_http_response(&mut slow_chunked).await;
    assert_eq!(status, 408);
    assert!(body.contains("RequestTimeout"), "body={body}");
    wait_for_app_state(&app, 0, 4).await;

    // 3. Subsequent normal signed request succeeds immediately.
    let (st, _, _) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.ListQueues"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st, 200);
    wait_for_app_state(&app, 0, 4).await;

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn pre_auth_max_size_body_succeeds_and_oversized_rejected_without_leaking_budget() {
    let backend: Arc<dyn SqsPort> = Arc::new(StubSqsBackend::default());
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let max_body = 4096;
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(4),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: max_body,
            max_inflight_body_bytes: 8192,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(5),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http(
        listener,
        None,
        Arc::clone(&app),
        16,
        Duration::from_secs(5),
        Duration::from_secs(1),
        stop_rx,
    ));

    // Exact max_body_bytes JSON payload succeeds (whitespace-padded JSON object).
    let mut exact_payload = Vec::with_capacity(max_body);
    exact_payload.extend_from_slice(b"{");
    exact_payload.resize(max_body - 1, b' ');
    exact_payload.push(b'}');
    assert_eq!(exact_payload.len(), max_body);
    let (st, _, _) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.ListQueues"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        &exact_payload,
    )
    .await;
    assert_eq!(st, 200);
    wait_for_app_state(&app, 0, 4).await;

    // Oversized by 1 byte with Content-Length -> 413 Payload Too Large, zero budget leaked.
    let oversized = vec![b' '; max_body + 1];
    let (st, _, body) = send_raw_http(
        addr,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.ListQueues"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        &oversized,
    )
    .await;
    assert_eq!(st, 413);
    assert!(body.contains("OverLimit"), "body={body}");
    wait_for_app_state(&app, 0, 4).await;

    // Oversized chunked body -> 413 Payload Too Large, zero budget leaked.
    let mut chunked_stream = TcpStream::connect(addr).await.unwrap();
    let chunk_data = vec![b'a'; max_body + 1];
    let head = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nX-Amz-Target: AmazonSQS.ListQueues\r\nContent-Type: {SQS_JSON_CONTENT_TYPE}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
        chunk_data.len()
    );
    chunked_stream.write_all(head.as_bytes()).await.unwrap();
    let _ = chunked_stream.write_all(&chunk_data).await;
    let _ = chunked_stream.write_all(b"\r\n0\r\n\r\n").await;
    let (st, _, body) = read_http_response(&mut chunked_stream).await;
    assert_eq!(st, 413);
    assert!(body.contains("OverLimit"), "body={body}");
    wait_for_app_state(&app, 0, 4).await;

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn concurrent_aggregate_body_budget_enforces_ceiling_across_cancel_and_timeout() {
    let backend: Arc<dyn SqsPort> = Arc::new(StubSqsBackend::default());
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(8),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4096,
            max_inflight_body_bytes: 8192,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_millis(250),
            request_timeout: Duration::from_secs(5),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http(
        listener,
        None,
        Arc::clone(&app),
        16,
        Duration::from_secs(5),
        Duration::from_secs(1),
        stop_rx,
    ));

    // Two concurrent stalled 4096-byte bodies saturate the 8192-byte aggregate budget
    // while 6 active-request permits are still available.
    let partial_req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nX-Amz-Target: AmazonSQS.ListQueues\r\nContent-Type: {SQS_JSON_CONTENT_TYPE}\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n{{"
    );
    let mut s1 = TcpStream::connect(addr).await.unwrap();
    s1.write_all(partial_req.as_bytes()).await.unwrap();
    let mut s2 = TcpStream::connect(addr).await.unwrap();
    s2.write_all(partial_req.as_bytes()).await.unwrap();

    wait_for_app_state(&app, 8192, 6).await;

    // A 3rd request needing 64 bytes must be rejected immediately with 429 without exceeding ceiling.
    let (st, _, body) = send_raw_http(
        addr,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.ListQueues"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        &[b' '; 64],
    )
    .await;
    assert_eq!(st, 429);
    assert!(body.contains("OverLimit"), "body={body}");
    assert_eq!(app.inflight_body_bytes(), 8192);

    // Abruptly disconnect client 1 (cancellation) and let client 2 hit the body-read timeout.
    drop(s1);
    let (st2, _, body2) = read_http_response(&mut s2).await;
    assert_eq!(st2, 408);
    assert!(body2.contains("RequestTimeout"), "body={body2}");

    wait_for_app_state(&app, 0, 8).await;

    // After both release, a normal signed request is admitted and succeeds cleanly.
    let (st3, _, _) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.ListQueues"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st3, 200);
    wait_for_app_state(&app, 0, 8).await;

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn delete_message_batch_authorized_with_sqs_delete_message_only() {
    let backend: Arc<dyn SqsPort> = Arc::new(StubSqsBackend::default());
    let (authority, _, _) = make_sqs_test_authority().await;
    let sess = authority
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            "GwSqs-Test-Admin-1234!".to_owned().into(),
        )
        .await
        .unwrap();
    // Grant ONLY sqs:DeleteMessage (without sqs:DeleteMessageBatch) scoped to /root/orders.
    let allow_key = authority
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "sqs-delete-only".into(),
                description: "scoped DeleteMessage grant".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:DeleteMessage","Resource":"arn:aws:sqs:us-east-1:root:orders"}]}"#
                        .to_owned(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let deny_key = authority
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "sqs-receive-only".into(),
                description: "no DeleteMessage grant".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:ReceiveMessage","Resource":"arn:aws:sqs:us-east-1:root:orders"}]}"#
                        .to_owned(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();

    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(8),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4096,
            max_inflight_body_bytes: 8192,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http(
        listener,
        None,
        Arc::clone(&app),
        16,
        Duration::from_secs(5),
        Duration::from_secs(1),
        stop_rx,
    ));

    let payload = br#"{"QueueUrl":"/root/orders","Entries":[{"Id":"0","ReceiptHandle":"rh-1"}]}"#;
    let (st_ok, _, body_ok) = send_signed_http(
        addr,
        &allow_key.access_key,
        allow_key.secret_access_key.expose_secret(),
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.DeleteMessageBatch"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        payload,
    )
    .await;
    assert_eq!(
        st_ok, 200,
        "expected 200 with sqs:DeleteMessage grant: {body_ok}"
    );
    assert!(body_ok.contains("\"Successful\""), "body={body_ok}");

    let (st_denied, _, body_denied) = send_signed_http(
        addr,
        &deny_key.access_key,
        deny_key.secret_access_key.expose_secret(),
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.DeleteMessageBatch"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        payload,
    )
    .await;
    assert_eq!(
        st_denied, 403,
        "expected 403 without sqs:DeleteMessage grant: {body_denied}"
    );

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}
