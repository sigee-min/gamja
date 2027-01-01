use super::super::{ControllerContext, KubeBody, Mutex, json_response, k8s_status, mock_kube};
use super::*;
use crate::support::{ObjectCtl, controller_context};
use gamja_operator::stack_controller::StackController;
use serde_json::Value;
use std::collections::BTreeMap;

struct Cluster {
    cr: Value,
    outputs: BTreeMap<(String, String), Value>,
    cm_ctl: ObjectCtl,
    events: Vec<Value>,
    secret: &'static str,
    /// Fail the next finalizer patch, as a concurrent write would.
    conflict: bool,
    /// Take over the name once the outputs are next looked at.
    replacement: Option<Value>,
}
impl Cluster {
    fn respond(&mut self, method: &http::Method, path: &str, body: Value) -> Response<KubeBody> {
        if path.ends_with("/token") {
            return k8s_status(StatusCode::FORBIDDEN, "Forbidden", "no RoleBinding");
        }
        let ok = |v: &Value| json_response(StatusCode::OK, v);
        if path.ends_with("/secrets/source") {
            use base64::{Engine, engine::general_purpose::STANDARD};
            return ok(
                &json!({"metadata":{"name":"source"},"data":{"token":STANDARD.encode(self.secret)}}),
            );
        }
        assert!(!body.to_string().contains("sentinel-"));
        if path.ends_with("/events") {
            self.events.push(body.clone());
            return ok(&body);
        }
        if let Some((_, tail)) = path.split_once("/configmaps") {
            if let Some(next) = self.replacement.take() {
                self.cr = next;
            }
            return self
                .cm_ctl
                .handle(&mut self.outputs, method, "tenant-a", tail, body);
        }
        assert!(path.contains("/gamjastacks/shop"));
        if method == http::Method::PATCH {
            if !path.ends_with("/status") && std::mem::take(&mut self.conflict) {
                return k8s_status(StatusCode::CONFLICT, "Conflict", "conflict");
            }
            assert_eq!(
                body["metadata"]["resourceVersion"],
                self.cr["metadata"]["resourceVersion"]
            );
            if path.ends_with("/status") {
                for (k, v) in body["status"].as_object().expect("status") {
                    self.cr["status"][k] = v.clone();
                }
            } else {
                self.cr["metadata"]["finalizers"] = body["metadata"]["finalizers"].clone();
            }
            let rv = self.cr["metadata"]["resourceVersion"]
                .as_str()
                .expect("rv")
                .parse::<u32>()
                .expect("number");
            self.cr["metadata"]["resourceVersion"] = json!((rv + 1).to_string());
        }
        ok(&self.cr)
    }
}
pub(super) async fn exercise(
    calls: &std::sync::atomic::AtomicUsize,
    agent: &Agent,
    creds: &Arc<NamespaceCredentials>,
    endpoint: &str,
    client: Arc<PublicClient>,
    cli: Arc<PublicClient>,
    faults: &Faults,
) -> Result<()> {
    let cluster = Arc::new(Mutex::new(Cluster {
        cr: json!({"apiVersion":"stack.gamja.io/v1alpha1","kind":"GamjaStack","metadata":{"uid":"shop-uid","resourceVersion":"1","name":"shop","namespace":"tenant-a","generation":1},
        "spec":{"apiVersion":"stack.gamja.io/v1alpha1","name":"shop","roleArn":ROLE,
        "queues":{"work":{"attributes":{"DelaySeconds":"1"}},"keep":{"deletionPolicy":"retain"}},
        "outputs":{"exportSecrets":{"TOKEN":{"secretKeyRef":{"name":"source","key":"token"}}}}}}),
        outputs: BTreeMap::new(),
        cm_ctl: ObjectCtl::default(),
        events: vec![],
        secret: "sentinel-first",
        conflict: false,
        replacement: None,
    }));
    let shared = cluster.clone();
    let (client_k8s, task) = mock_kube("tenant-a", move |method, path, body| {
        shared.lock().respond(method, path, body)
    });
    let ctx = controller_context(client_k8s, endpoint, creds.clone())?;
    let controller = StackController {
        cluster_uid: "cluster-a".into(),
    };
    let run = || Box::pin(controller.reconcile(&ctx, "tenant-a", "shop"));
    let denied = ControllerContext {
        credentials: Arc::new(NamespaceCredentials::new(
            ctx.client.clone(),
            HttpClient::new(HttpClientConfig::default())?,
            endpoint,
            "gamja-sts",
        )),
        ..ctx.clone()
    };
    let original = cluster.lock().cr.clone();
    cluster.lock().cr["spec"]
        .as_object_mut()
        .expect("spec")
        .remove("roleArn");
    assert_eq!(run().await, Err("RoleArnRequired"));
    cluster.lock().cr["spec"]["roleArn"] = json!(ROLE);
    assert_eq!(
        Box::pin(controller.reconcile(&denied, "tenant-a", "shop")).await,
        Err("NamespaceNotEnrolled")
    );
    assert_eq!(
        cluster.lock().cr["status"]["conditions"][2]["reason"],
        "NamespaceNotEnrolled"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    Box::pin(super::super::assert_secret_ownership(&client)).await;
    let registry = stack_client::StackRegistryClient::public(client.clone(), vec![]);
    let local = stack_client::StackRegistryClient::public(
        cli,
        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()).finish()?,
    );
    let foreign = StackTarget::new("acme", "foreign", "main");
    let ttl = Duration::from_secs(60);
    let lease = local
        .acquire_lease(&foreign, "cli", LeaseIntent::Apply, ttl)
        .await
        .expect("cli lease");
    local
        .commit(&foreign, &lease, 1, &Digest("ab".repeat(32)))
        .await
        .expect("cli commit");
    local
        .release_lease(&foreign, &lease)
        .await
        .expect("cli release");
    cluster.lock().cr["spec"]["name"] = json!("foreign");
    assert_eq!(run().await, Err("ManagedElsewhere"));
    assert_eq!(
        cluster.lock().cr["status"]["conditions"][1]["reason"],
        "ManagedElsewhere"
    );
    let (summary, _, _) = local.get(&foreign).await.expect("unchanged");
    assert_eq!(summary.manager.as_deref(), Some("cli"));
    assert_eq!(summary.generation, 1);
    let reconcile_count = |result: &str| -> u64 {
        let prefix = format!(r#"reconcile_total{{kind="GamjaStack",result="{result}"}} "#);
        ctx.metrics
            .render_prometheus()
            .lines()
            .find_map(|line| line.strip_prefix(&prefix)?.parse().ok())
            .unwrap_or(0)
    };
    for (stack_name, status, payload, expected) in [
        (
            "report-denied",
            StatusCode::FORBIDDEN,
            br#"{"__type":"Rejected","message":"request rejected"}"#.as_slice(),
            "AccessDenied",
        ),
        (
            "report-denial-text",
            StatusCode::BAD_REQUEST,
            br#"{"__type":"QueueError","message":"AccessDenied forbidden"}"#.as_slice(),
            "ApplyFailed",
        ),
        (
            "report-ordinary",
            StatusCode::BAD_REQUEST,
            br#"{"__type":"QueueError","message":"ordinary boom"}"#.as_slice(),
            "ApplyFailed",
        ),
    ] {
        let mut cr = original.clone();
        cr["spec"]["name"] = json!(stack_name);
        cr["spec"].as_object_mut().expect("spec").remove("outputs");
        cluster.lock().cr = cr;
        *faults.create.lock() = Some((status, payload));
        let before = reconcile_count(expected);
        assert_eq!(run().await, Err(expected), "{stack_name}");
        assert_eq!(reconcile_count(expected), before + 1, "{stack_name}");
        let c = cluster.lock();
        let conditions = c.cr["status"]["conditions"].as_array().expect("conditions");
        assert_eq!(conditions[2]["status"], "True", "{stack_name}");
        for cond in conditions {
            assert_eq!(cond["reason"], expected, "{stack_name}");
            assert_eq!(cond["message"], expected, "{stack_name}");
        }
        let event = c.events.last().expect("warning event");
        assert_eq!(event["type"], "Warning", "{stack_name}");
        assert_eq!(event["reason"], expected, "{stack_name}");
        assert_eq!(event["message"], expected, "{stack_name}");
    }
    cluster.lock().cr = original.clone();
    cluster.lock().cr["spec"]["buckets"] =
        json!({"docs":{"name":"operator-docs","adopt":true,"autoIndex":{"enabled":true}}});
    let target = StackTarget::new("acme", "shop", "main");
    let sqs = agent.queues.sqs_client()?;
    let delay = async || {
        sqs.get_queue_attributes(&GetQueueAttributesReq {
            queue_url: "/acme/work".into(),
            attribute_names: vec!["All".into()],
        })
        .await
        .expect("queue")
        .attributes["DelaySeconds"]
            .clone()
    };
    for generation in 1..=2 {
        if generation == 2 {
            let mut c = cluster.lock();
            c.cr["metadata"]["generation"] = json!(generation);
            c.cr["spec"]["queues"]["work"]["attributes"]["DelaySeconds"] = json!("2");
            c.secret = "sentinel-second";
        }
        run().await.expect("apply");
        run().await.expect("stable");
        assert_eq!(delay().await, generation.to_string());
        let c = cluster.lock();
        let status = &c.cr["status"];
        assert_eq!(status["observedGeneration"], generation);
        assert_eq!(status["conditions"][0]["status"], "True");
        assert_eq!(
            status["secretVersions"][0]["version"]["revision"],
            generation
        );
        assert_eq!(
            c.outputs[&("tenant-a".into(), "shop-gamja".into())]["metadata"]["ownerReferences"][0]
                ["uid"],
            "shop-uid"
        );
    }
    assert!(reconcile_count("Reconciled") >= 4);
    sqs.set_queue_attributes(&contracts::sqs::SetQueueAttributesReq {
        queue_url: "/acme/work".into(),
        attributes: [("DelaySeconds".into(), "3".into())].into(),
    })
    .await
    .expect("external change");
    cluster.lock().cr["metadata"]["annotations"] = json!({"stack.gamja.io/drift-policy":"report"});
    run().await.expect("report");
    assert_eq!(
        cluster.lock().cr["status"]["conditions"][1]["reason"],
        "Drifted"
    );
    assert_eq!(delay().await, "3");
    cluster.lock().cr["metadata"]["annotations"] = json!({});
    run().await.expect("heal");
    assert_eq!(delay().await, "2");
    cluster.lock().cr["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
    let operator = stack_client::StackRegistryClient::public(client.clone(), vec![]).managed(
        "operator:cluster-a/tenant-a/shop".into(),
        false,
        true,
    );
    let lease = operator
        .acquire_lease(&target, "competing", LeaseIntent::Apply, ttl)
        .await
        .expect("competing destroy");
    for (fail_read, reason) in [(true, "PlanError"), (false, "StackBusy")] {
        registry.get(&target).await.expect("read deployment");
        registry
            .check_lease(&target, &lease)
            .await
            .expect("competing lease visible");
        *faults.registry_read.lock() = fail_read;
        assert_eq!(run().await, Err(reason));
        assert!(!*faults.registry_read.lock());
        assert_eq!(delay().await, "2");
        let c = cluster.lock();
        assert_eq!(
            c.cr["metadata"]["finalizers"],
            json!(["stack.gamja.io/cleanup"])
        );
        assert_eq!(c.cr["status"]["conditions"][2]["status"], "True");
    }
    operator
        .release_lease(&target, &lease)
        .await
        .expect("unblock");
    let output = cluster.lock().outputs.values().next().expect("out").clone();
    cluster.lock().conflict = true;
    assert_eq!(run().await, Err("Applying"));
    let interrupted = cluster.lock().cr.clone();
    let writes = || faults.writes.load(std::sync::atomic::Ordering::Relaxed);
    let destroyed = writes();
    run().await.expect("finish without a record");
    assert_eq!(writes(), destroyed);
    assert!(registry.find(&target).await.expect("read").is_none());
    let resolver = gamja_operator::secret_resolver::Resolver {
        client: &client,
        cluster_uid: "cluster-a",
        namespace: "tenant-a",
        uid: "shop-uid",
    };
    let version =
        serde_json::from_value(cluster.lock().cr["status"]["secretVersions"][0]["version"].clone())
            .expect("version");
    assert!(
        resolver
            .sync(
                "k8s/tenant-a/source/token",
                Some(&version),
                b"sentinel-second"
            )
            .await
            .is_err()
    );
    let (summary, record, _) = registry.get(&target).await.expect("registry");
    assert!(
        record.inventory().is_empty()
            && record.pending().is_empty()
            && record.retiring().is_empty()
    );
    assert!(summary.manager.is_none());
    for name in ["work", "keep"] {
        let found = sqs
            .get_queue_url(&GetQueueUrlReq {
                namespace: "acme".into(),
                queue_name: name.into(),
                ..Default::default()
            })
            .await;
        if name == "keep" {
            found.expect("retained");
        } else {
            assert_eq!(
                found.expect_err("deleted").code,
                contracts::sqs::SqsErrorCode::NonExistentQueue
            );
        }
    }
    {
        let c = cluster.lock();
        assert_eq!(c.cr["metadata"]["finalizers"], json!([]));
        assert!(c.outputs.is_empty());
        assert!(c.events.iter().any(|event| {
            event["reason"] == "IndexRetained"
                && event["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("rag.operator-docs"))
        }));
        assert!(
            !json!([c.events, c.cr, c.outputs])
                .to_string()
                .contains("sentinel-")
        );
    }
    let key = ("tenant-a".to_owned(), "shop-gamja".to_owned());
    for (case, expected) in [
        ("never-applied", Ok(())),
        ("read-failed", Err("PlanError")),
        ("partial", Err("ApplyFailed")),
        ("foreign", Err("ManagedElsewhere")),
        ("cleanup-conflict", Err("Applying")),
        ("replaced", Err("Applying")),
    ] {
        let mut cr = interrupted.clone();
        cr["status"]["deployment"]["name"] = json!(case);
        cluster.lock().cr = cr;
        let mut replacement = original.clone();
        replacement["metadata"]["uid"] = json!("next-uid");
        let mut kept = output.clone();
        match case {
            "read-failed" => *faults.registry_read.lock() = true,
            "partial" => {
                // A record that was opened and never committed.
                let t = StackTarget::new("acme", case, "main");
                let l = operator.acquire_lease(&t, "one", LeaseIntent::Apply, ttl);
                let l = l.await.expect("lease");
                operator.release_lease(&t, &l).await.expect("release");
            }
            "cleanup-conflict" => {
                let mut c = cluster.lock();
                c.outputs.insert(key.clone(), kept.clone());
                c.cm_ctl.fault = "rv";
            }
            "replaced" => {
                kept["metadata"]["ownerReferences"][0]["uid"] = json!("next-uid");
                let mut c = cluster.lock();
                c.outputs.insert(key.clone(), kept.clone());
                c.replacement = Some(replacement.clone());
            }
            _ => {}
        }
        let before = writes();
        assert_eq!(run().await, expected, "{case}");
        assert!(case == "partial" || writes() == before, "{case}");
        let finalizers = &cluster.lock().cr["metadata"]["finalizers"].clone();
        match case {
            "replaced" => {
                assert_eq!(cluster.lock().cr, replacement);
                assert_eq!(cluster.lock().outputs.remove(&key), Some(kept));
            }
            _ if expected.is_ok() => assert_eq!(*finalizers, json!([]), "{case}"),
            _ => assert_eq!(*finalizers, json!(["stack.gamja.io/cleanup"]), "{case}"),
        }
        if case == "cleanup-conflict" {
            run().await.expect("cleanup cleared");
            assert!(cluster.lock().outputs.is_empty());
        }
    }
    task.abort();
    Ok(())
}
