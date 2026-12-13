use super::*;
use async_trait::async_trait;
use s3::notification::{
    BucketNotificationConfig, FunctionEventDispatcher, NotificationConfigStore, NotificationFuture,
    SqsEventDispatcher,
};
use serde_json::Value;
use std::{collections::HashSet, pin::Pin};

#[derive(Default)]
struct MemNotifStore(parking_lot::Mutex<BTreeMap<String, BucketNotificationConfig>>);

impl NotificationConfigStore for MemNotifStore {
    fn get_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
    ) -> NotificationFuture<'a, Option<BucketNotificationConfig>> {
        let val = self.0.lock().get(bucket).cloned();
        Box::pin(async move { Ok(val) })
    }
    fn put_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
        cfg: &'a BucketNotificationConfig,
    ) -> NotificationFuture<'a, ()> {
        self.0.lock().insert(bucket.to_owned(), cfg.clone());
        Box::pin(async move { Ok(()) })
    }
}

#[derive(Default)]
struct RecordingSqs(parking_lot::Mutex<Vec<(String, String, String)>>);

impl SqsEventDispatcher for RecordingSqs {
    fn dispatch_event(
        &self,
        queue_arn: String,
        bucket: String,
        body_json: String,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        self.0.lock().push((queue_arn, bucket, body_json));
        Box::pin(async { Ok(()) })
    }
}

#[derive(Default)]
struct RecordingFunctionDispatcher {
    allowed_pairs: parking_lot::Mutex<HashSet<(String, String)>>,
    events: parking_lot::Mutex<Vec<(String, String, String, String)>>,
}

#[async_trait]
impl FunctionEventDispatcher for RecordingFunctionDispatcher {
    async fn dispatch_s3_event(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
        payload_json: String,
        _trace: Option<s3::notification::S3DispatchTrace>,
    ) -> std::result::Result<(), String> {
        self.events.lock().push((
            function_arn.to_owned(),
            source_bucket_arn.to_owned(),
            source_namespace.to_owned(),
            payload_json,
        ));
        Ok(())
    }

    async fn validate_s3_trigger(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        _source_namespace: &str,
    ) -> std::result::Result<(), String> {
        if self
            .allowed_pairs
            .lock()
            .contains(&(function_arn.to_owned(), source_bucket_arn.to_owned()))
        {
            Ok(())
        } else {
            Err("permission denied".to_owned())
        }
    }
}

/// Canonical internal `(function ARN, source bucket ARN)` pair the S3 gateway hands to the
/// function dispatcher; AWS wire spellings appear only in XML/JSON responses and event payloads.
fn internal_pair(fn_arn: &str, bucket: &str) -> (String, String) {
    (
        contracts::authz::parse_arn(fn_arn).unwrap().to_gamja_arn(),
        contracts::authz::Arn::s3_bucket(bucket).to_gamja_arn(),
    )
}

fn notification_xml(fn_arn: &str, queue_arn: Option<&str>) -> Vec<u8> {
    let queue_block = queue_arn
        .map(|q| {
            format!(
                "<QueueConfiguration>\
                 <Id>sqs-trigger</Id>\
                 <Queue>{q}</Queue>\
                 <Event>s3:ObjectCreated:Put</Event>\
                 </QueueConfiguration>"
            )
        })
        .unwrap_or_default();
    format!(
        "<NotificationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <CloudFunctionConfiguration>\
           <Id>fn-trigger</Id>\
           <CloudFunction>{fn_arn}</CloudFunction>\
           <Event>s3:ObjectCreated:*</Event>\
           <Event>s3:ObjectRemoved:Delete</Event>\
           <Filter><S3Key>\
             <FilterRule><Name>prefix</Name><Value>in/</Value></FilterRule>\
             <FilterRule><Name>suffix</Name><Value>.jpg</Value></FilterRule>\
           </S3Key></Filter>\
         </CloudFunctionConfiguration>\
         {queue_block}\
         </NotificationConfiguration>"
    )
    .into_bytes()
}

#[tokio::test]
async fn put_bucket_notification_validates_function_permission_over_http() {
    let fn_arn = "arn:aws:lambda:us-east-1:root:function:thumb";
    let sqs = Arc::new(RecordingSqs::default());
    let fn_disp = Arc::new(RecordingFunctionDispatcher::default());
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, Path::new("."), |cfg| {
        cfg.security.notification_store = Some(Arc::new(MemNotifStore::default()));
        cfg.security.notification_sink = Some(Arc::clone(&sqs) as Arc<dyn SqsEventDispatcher>);
        cfg.security.function_dispatcher =
            Some(Arc::clone(&fn_disp) as Arc<dyn FunctionEventDispatcher>);
    })
    .await;

    // Without permission -> 400 InvalidArgument.
    let xml = notification_xml(fn_arn, None);
    let denied = srv
        .call("PUT", "/test-bucket?notification", &xml, &[])
        .await;
    assert_eq!(denied.status, 400);
    assert!(
        String::from_utf8_lossy(&denied.body)
            .contains("Unable to validate the following destination configurations")
    );

    // Grant permission -> 200 OK and round-trips via GET ?notification.
    fn_disp
        .allowed_pairs
        .lock()
        .insert(internal_pair(fn_arn, "test-bucket"));
    let xml_both = notification_xml(fn_arn, Some("arn:aws:sqs:us-east-1:root:events"));
    let ok = srv
        .call("PUT", "/test-bucket?notification", &xml_both, &[])
        .await;
    assert_eq!(ok.status, 200);

    let got = srv.get("/test-bucket?notification").await;
    assert_eq!(got.status, 200);
    let body_str = String::from_utf8_lossy(&got.body);
    // Wire output renders the `root` namespace as the AWS default account.
    assert!(body_str.contains("arn:aws:lambda:us-east-1:000000000000:function:thumb"));
    assert!(body_str.contains("arn:aws:sqs:us-east-1:000000000000:events"));
    assert!(!body_str.contains("arn:gamja:"));

    srv.stop().await;
}

#[tokio::test]
async fn all_five_commit_hooks_invoke_function_with_v21_json_and_preserve_sqs() {
    let fn_arn = "arn:aws:lambda:us-east-1:root:function:thumb";
    let sqs = Arc::new(RecordingSqs::default());
    let fn_disp = Arc::new(RecordingFunctionDispatcher::default());
    fn_disp
        .allowed_pairs
        .lock()
        .insert(internal_pair(fn_arn, "test-bucket"));
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, Path::new("."), |cfg| {
        cfg.security.notification_store = Some(Arc::new(MemNotifStore::default()));
        cfg.security.notification_sink = Some(Arc::clone(&sqs) as Arc<dyn SqsEventDispatcher>);
        cfg.security.function_dispatcher =
            Some(Arc::clone(&fn_disp) as Arc<dyn FunctionEventDispatcher>);
    })
    .await;

    let xml = notification_xml(fn_arn, Some("arn:aws:sqs:us-east-1:root:events"));
    assert_eq!(
        srv.st("PUT", "/test-bucket?notification", &xml, &[]).await,
        200
    );

    // 1. PutObject (matching key) -> triggers both Function and SQS.
    assert_eq!(
        srv.st("PUT", "/test-bucket/in/a.jpg", b"hello", &[]).await,
        200
    );
    // Non-matching key -> triggers SQS (no filter) but NOT Function.
    assert_eq!(
        srv.st("PUT", "/test-bucket/other/b.png", b"skip", &[])
            .await,
        200
    );

    // 2. CopyObject (matching destination key).
    assert_eq!(
        srv.st(
            "PUT",
            "/test-bucket/in/copy.jpg",
            b"",
            &[("x-amz-copy-source", "/test-bucket/in/a.jpg")],
        )
        .await,
        200
    );

    // 3. CompleteMultipartUpload (matching key).
    let init = srv
        .call("POST", "/test-bucket/in/mp.jpg?uploads", b"", &[])
        .await;
    assert_eq!(init.status, 200);
    let init_xml = String::from_utf8_lossy(&init.body);
    let upload_id = init_xml
        .split("<UploadId>")
        .nth(1)
        .and_then(|s| s.split("</UploadId>").next())
        .unwrap()
        .to_owned();
    let part = srv
        .call(
            "PUT",
            &format!("/test-bucket/in/mp.jpg?partNumber=1&uploadId={upload_id}"),
            b"part1",
            &[],
        )
        .await;
    assert_eq!(part.status, 200);
    let etag = part
        .headers
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let complete_xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    assert_eq!(
        srv.st(
            "POST",
            &format!("/test-bucket/in/mp.jpg?uploadId={upload_id}"),
            complete_xml.as_bytes(),
            &[],
        )
        .await,
        200
    );

    // 4. DeleteObject (matching key).
    assert_eq!(
        srv.st("DELETE", "/test-bucket/in/a.jpg", b"", &[]).await,
        204
    );

    // 5. DeleteObjects (one matching, one non-matching).
    let del_xml = b"<Delete><Object><Key>in/copy.jpg</Key></Object><Object><Key>other/b.png</Key></Object></Delete>";
    let md5 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        md5::Md5::digest(del_xml),
    );
    assert_eq!(
        srv.st(
            "POST",
            "/test-bucket?delete",
            del_xml,
            &[("content-md5", md5.as_str())],
        )
        .await,
        200
    );

    // Verify all 5 matching Function events with v2.1 JSON schema.
    let fn_events = fn_disp.events.lock().clone();
    assert_eq!(
        fn_events.len(),
        5,
        "expected exactly 5 matching function events"
    );
    let expected = [
        ("ObjectCreated:Put", "in/a.jpg"),
        ("ObjectCreated:Copy", "in/copy.jpg"),
        ("ObjectCreated:CompleteMultipartUpload", "in/mp.jpg"),
        ("ObjectRemoved:Delete", "in/a.jpg"),
        ("ObjectRemoved:Delete", "in/copy.jpg"),
    ];
    let (internal_fn_arn, internal_bucket_arn) = internal_pair(fn_arn, "test-bucket");
    assert_eq!(internal_bucket_arn, "arn:gamja:s3:::test-bucket");
    for ((arn, bucket_arn, ns, payload), (exp_event, exp_key)) in fn_events.iter().zip(expected) {
        assert_eq!(*arn, internal_fn_arn);
        assert_eq!(*bucket_arn, internal_bucket_arn);
        assert_eq!(ns, "root");
        let parsed: Value = serde_json::from_str(payload).unwrap();
        let rec = &parsed["Records"][0];
        assert_eq!(rec["eventVersion"], "2.1");
        assert_eq!(rec["eventSource"], "aws:s3");
        assert_eq!(rec["eventName"], exp_event);
        assert_eq!(rec["s3"]["configurationId"], "fn-trigger");
        assert_eq!(rec["s3"]["bucket"]["name"], "test-bucket");
        assert_eq!(rec["s3"]["bucket"]["arn"], "arn:aws:s3:::test-bucket");
        assert_eq!(rec["s3"]["bucket"]["ownerIdentity"]["principalId"], "root");
        assert_eq!(rec["s3"]["object"]["key"], exp_key.replace('/', "%2F"));
        assert!(
            rec["requestParameters"]["sourceIPAddress"]
                .as_str()
                .is_some(),
            "missing requestParameters.sourceIPAddress"
        );
        assert!(
            !rec["responseElements"]["x-amz-request-id"]
                .as_str()
                .unwrap_or("")
                .is_empty(),
            "missing responseElements.x-amz-request-id"
        );
        assert!(
            !rec["responseElements"]["x-amz-id-2"]
                .as_str()
                .unwrap_or("")
                .is_empty(),
            "missing responseElements.x-amz-id-2"
        );
    }

    // Verify SQS received both PutObject events with existing SQS payload preserved (no regression).
    let sqs_events = sqs.0.lock().clone();
    assert_eq!(sqs_events.len(), 2);
    let sqs_parsed: Value = serde_json::from_str(&sqs_events[0].2).unwrap();
    assert!(sqs_parsed["Records"][0].get("requestParameters").is_none());

    srv.stop().await;
}

#[tokio::test]
async fn quiet_and_verbose_batch_deletes_both_emit_function_events() {
    let fn_arn = "arn:aws:lambda:us-east-1:root:function:thumb";
    let fn_disp = Arc::new(RecordingFunctionDispatcher::default());
    fn_disp
        .allowed_pairs
        .lock()
        .insert(internal_pair(fn_arn, "test-bucket"));
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, Path::new("."), |cfg| {
        cfg.security.notification_store = Some(Arc::new(MemNotifStore::default()));
        cfg.security.function_dispatcher =
            Some(Arc::clone(&fn_disp) as Arc<dyn FunctionEventDispatcher>);
    })
    .await;

    let xml = notification_xml(fn_arn, None);
    assert_eq!(
        srv.st("PUT", "/test-bucket?notification", &xml, &[]).await,
        200
    );
    assert_eq!(
        srv.st("PUT", "/test-bucket/in/verbose.jpg", b"v", &[])
            .await,
        200
    );
    assert_eq!(
        srv.st("PUT", "/test-bucket/in/quiet.jpg", b"q", &[]).await,
        200
    );
    fn_disp.events.lock().clear();

    // Verbose batch delete emits Function event and includes <Deleted>.
    let verbose_xml =
        b"<Delete><Quiet>false</Quiet><Object><Key>in/verbose.jpg</Key></Object></Delete>";
    let verbose_md5 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        md5::Md5::digest(verbose_xml),
    );
    let verbose_resp = srv
        .call(
            "POST",
            "/test-bucket?delete",
            verbose_xml,
            &[("content-md5", verbose_md5.as_str())],
        )
        .await;
    assert_eq!(verbose_resp.status, 200);
    assert!(String::from_utf8_lossy(&verbose_resp.body).contains("<Deleted>"));

    // Quiet batch delete omits <Deleted> from XML response but STILL emits Function event.
    let quiet_xml = b"<Delete><Quiet>true</Quiet><Object><Key>in/quiet.jpg</Key></Object></Delete>";
    let quiet_md5 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        md5::Md5::digest(quiet_xml),
    );
    let quiet_resp = srv
        .call(
            "POST",
            "/test-bucket?delete",
            quiet_xml,
            &[("content-md5", quiet_md5.as_str())],
        )
        .await;
    assert_eq!(quiet_resp.status, 200);
    assert!(!String::from_utf8_lossy(&quiet_resp.body).contains("<Deleted>"));

    let events = fn_disp.events.lock().clone();
    assert_eq!(
        events.len(),
        2,
        "both verbose and quiet deletes must emit events"
    );
    let keys: Vec<String> = events
        .iter()
        .map(|e| {
            let v: Value = serde_json::from_str(&e.3).unwrap();
            v["Records"][0]["s3"]["object"]["key"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(keys, vec!["in%2Fverbose.jpg", "in%2Fquiet.jpg"]);

    srv.stop().await;
}

struct MutableBucketDirectory {
    buckets: parking_lot::Mutex<Vec<contracts::containers::Container>>,
    next_rev: std::sync::atomic::AtomicU64,
}

impl MutableBucketDirectory {
    fn new(initial: &str) -> Self {
        Self {
            buckets: parking_lot::Mutex::new(vec![contracts::containers::Container {
                id: initial.to_owned(),
                dataset: 1,
                kind: contracts::containers::Kind::Bucket,
                name: initial.to_owned(),
                revision: 1,
                slot: 0,
                read_only: false,
                creation_token: None,
            }]),
            next_rev: std::sync::atomic::AtomicU64::new(2),
        }
    }

    fn recreate(&self, name: &str) -> contracts::containers::Container {
        let rev = self
            .next_rev
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut buckets = self.buckets.lock();
        buckets.retain(|c| c.name != name);
        let container = contracts::containers::Container {
            id: name.to_owned(),
            dataset: 1,
            kind: contracts::containers::Kind::Bucket,
            name: name.to_owned(),
            revision: rev,
            slot: 0,
            read_only: false,
            creation_token: None,
        };
        buckets.push(container.clone());
        container
    }
}

impl contracts::containers::Directory for MutableBucketDirectory {
    fn containers(
        &self,
        kind: contracts::containers::Kind,
    ) -> model::Result<Vec<contracts::containers::Container>> {
        Ok(self
            .buckets
            .lock()
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }

    fn bucket(&self, name: &str) -> model::Result<model::DatasetId> {
        self.buckets
            .lock()
            .iter()
            .find(|c| c.name == name)
            .map(|c| model::DatasetId(c.dataset))
            .ok_or(model::Error::NotFound)
    }

    fn enter(&self, _dataset: model::DatasetId) -> model::Result<Box<dyn Send + Sync + 'static>> {
        Ok(Box::new(()))
    }

    fn create(
        &self,
        req: contracts::containers::Create,
    ) -> model::Result<contracts::containers::Container> {
        let rev = self
            .next_rev
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let c = contracts::containers::Container {
            id: req.name.clone(),
            dataset: 1,
            kind: req.kind,
            name: req.name,
            revision: rev,
            slot: 0,
            read_only: req.read_only,
            creation_token: req.creation_token,
        };
        self.buckets.lock().push(c.clone());
        Ok(c)
    }

    fn delete(
        &self,
        _kind: contracts::containers::Kind,
        name: &str,
        _revision: u64,
    ) -> model::Result<()> {
        self.buckets.lock().retain(|c| c.name != name);
        Ok(())
    }
}

#[tokio::test]
async fn delete_and_recreate_bucket_invalidates_stale_function_subscription_preserving_sqs() {
    let fn_arn = "arn:aws:lambda:us-east-1:root:function:thumb";
    let sqs = Arc::new(RecordingSqs::default());
    let fn_disp = Arc::new(RecordingFunctionDispatcher::default());
    fn_disp
        .allowed_pairs
        .lock()
        .insert(internal_pair(fn_arn, "test-bucket"));
    let dir = Arc::new(MutableBucketDirectory::new("test-bucket"));
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, Path::new("."), |cfg| {
        cfg.security.bucket_directory =
            Arc::clone(&dir) as Arc<dyn contracts::containers::Directory>;
        cfg.security.notification_store = Some(Arc::new(MemNotifStore::default()));
        cfg.security.notification_sink = Some(Arc::clone(&sqs) as Arc<dyn SqsEventDispatcher>);
        cfg.security.function_dispatcher =
            Some(Arc::clone(&fn_disp) as Arc<dyn FunctionEventDispatcher>);
    })
    .await;

    let xml = notification_xml(fn_arn, Some("arn:aws:sqs:us-east-1:root:events"));
    assert_eq!(
        srv.st("PUT", "/test-bucket?notification", &xml, &[]).await,
        200
    );
    assert_eq!(
        srv.st("PUT", "/test-bucket/in/before.jpg", b"1", &[]).await,
        200
    );
    assert_eq!(fn_disp.events.lock().len(), 1);
    assert_eq!(sqs.0.lock().len(), 1);

    // Delete and recreate the same bucket name (new bucket instance revision).
    dir.recreate("test-bucket");

    // GET ?notification must NOT return the stale Function trigger, while SQS remains unchanged.
    let got = srv.get("/test-bucket?notification").await;
    assert_eq!(got.status, 200);
    let body = String::from_utf8_lossy(&got.body);
    assert!(
        !body.contains(":function:thumb"),
        "stale function rule leaked on GET"
    );
    assert!(body.contains("arn:aws:sqs:us-east-1:000000000000:events"));

    // Writing to the recreated bucket must NOT invoke the deleted bucket's Function trigger,
    // while existing SQS behavior is preserved.
    assert_eq!(
        srv.st("PUT", "/test-bucket/in/after.jpg", b"2", &[]).await,
        200
    );
    assert_eq!(
        fn_disp.events.lock().len(),
        1,
        "recreated bucket must not fire stale function subscription"
    );
    assert_eq!(sqs.0.lock().len(), 2, "SQS behavior must remain unchanged");

    srv.stop().await;
}

#[tokio::test]
async fn unverified_bucket_ownership_rejects_validation_and_skips_write_notification() {
    let table = Arc::new(contracts::test_support::MemTable::new());
    let client = contracts::table::PlatformTableClient::from_unified(table);
    let mut auth_cfg = auth::Config::new("http://127.0.0.1:8087").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    let authority = auth::Authority::new(client.clone(), auth_cfg)
        .await
        .unwrap();
    let authorizer = Arc::clone(authority.authorizer());

    let fn_arn = "arn:aws:lambda:us-east-1:team-a:function:thumb";
    let fn_disp = Arc::new(RecordingFunctionDispatcher::default());
    fn_disp
        .allowed_pairs
        .lock()
        .insert(internal_pair(fn_arn, "test-bucket"));
    let dir = Arc::new(MutableBucketDirectory::new("test-bucket"));
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, Path::new("."), |cfg| {
        cfg.security.bucket_directory =
            Arc::clone(&dir) as Arc<dyn contracts::containers::Directory>;
        cfg.security.authorizer = Some(gateway_kit::security::GatewayAuthorizer::for_test(
            authorizer.clone(),
            client,
        ));
        cfg.security.notification_store = Some(Arc::new(MemNotifStore::default()));
        cfg.security.function_dispatcher =
            Some(Arc::clone(&fn_disp) as Arc<dyn FunctionEventDispatcher>);
    })
    .await;

    let xml = notification_xml(fn_arn, None);

    // 1. Missing ownership record -> rejected (400), never falls back to "root".
    let missing = srv
        .call("PUT", "/test-bucket?notification", &xml, &[])
        .await;
    assert_eq!(missing.status, 400);

    // 2. Inactive (Creating) ownership record -> rejected (400).
    let reserved = authorizer
        .store()
        .reserve_bucket_owner("test-bucket", "team-a", None)
        .unwrap();
    let token = reserved.creation_token.clone().unwrap();
    let creating = srv
        .call("PUT", "/test-bucket?notification", &xml, &[])
        .await;
    assert_eq!(creating.status, 400);

    // 3. Active ownership bound to the actual live bucket instance ("1:1") -> accepted (200).
    authorizer
        .store()
        .activate_bucket_owner("test-bucket", reserved.generation, "1:1", &token)
        .unwrap();
    assert_eq!(
        srv.st("PUT", "/test-bucket?notification", &xml, &[]).await,
        200
    );

    // 4. If ownership becomes unverified (bucket instance mismatches active owner record),
    //    object write succeeds (200) while notification is skipped and failure counter increments.
    let failures_before = s3::notification::function_notification_failures();
    dir.recreate("test-bucket"); // live instance is now "1:2", owner record still points to "1:1"
    assert_eq!(
        srv.st("PUT", "/test-bucket/in/x.jpg", b"data", &[]).await,
        200
    );
    assert_eq!(fn_disp.events.lock().len(), 0);
    assert!(
        s3::notification::function_notification_failures() > failures_before,
        "expected skipped notification to record a failure"
    );

    srv.stop().await;
}

/// Real signer + real verifier + real resource-policy evaluator dispatcher exercising
/// the signed S3-to-Function protocol end to end.
struct SignedGatewayVerifierDispatcher {
    authority: Arc<auth::Authority>,
    resource_policy_json: String,
    function_namespace: String,
    invocation_queue: parking_lot::Mutex<Vec<(String, Value)>>,
}

#[async_trait]
impl FunctionEventDispatcher for SignedGatewayVerifierDispatcher {
    async fn dispatch_s3_event(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
        payload_json: String,
        _trace: Option<s3::notification::S3DispatchTrace>,
    ) -> std::result::Result<(), String> {
        let verified = self.sign_and_verify(
            function_arn,
            "Event",
            source_bucket_arn,
            source_namespace,
            payload_json.as_bytes(),
        )?;
        self.authorize_service(&verified, function_arn)?;
        let parsed: Value = serde_json::from_str(&payload_json).map_err(|e| e.to_string())?;
        self.invocation_queue
            .lock()
            .push((function_arn.to_owned(), parsed));
        Ok(())
    }

    async fn validate_s3_trigger(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
    ) -> std::result::Result<(), String> {
        let verified = self.sign_and_verify(
            function_arn,
            "DryRun",
            source_bucket_arn,
            source_namespace,
            b"{}",
        )?;
        self.authorize_service(&verified, function_arn)
    }
}

impl SignedGatewayVerifierDispatcher {
    fn sign_and_verify(
        &self,
        function_arn: &str,
        invocation_type: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
        body: &[u8],
    ) -> std::result::Result<auth::authz::VerifiedServiceInvocation, String> {
        let encoded = model::encoding::uri_encode(function_arn.as_bytes());
        let path = format!("/2015-03-31/functions/{encoded}/invocations");
        let claims = auth::authz::ServiceInvocationClaims {
            service_principal: "s3.amazonaws.com".to_owned(),
            source_arn: source_bucket_arn.to_owned(),
            source_account: source_namespace.to_owned(),
        };
        let now = model::time::now_secs();
        let signed = auth::authz::sign_service_invocation_headers(
            &self.authority,
            "POST",
            &path,
            invocation_type,
            &claims,
            body,
            now,
        )
        .map_err(|e| e.to_string())?;
        let mut headers = http::HeaderMap::new();
        for (name, val) in signed {
            headers.insert(
                http::header::HeaderName::from_static(name),
                http::HeaderValue::from_str(&val).map_err(|e| e.to_string())?,
            );
        }
        auth::authz::verify_service_invocation_headers(
            &self.authority,
            "POST",
            &path,
            invocation_type,
            &headers,
            body,
            now,
        )
        .map_err(|e| e.to_string())
    }

    fn authorize_service(
        &self,
        verified: &auth::authz::VerifiedServiceInvocation,
        function_arn: &str,
    ) -> std::result::Result<(), String> {
        if verified.claims.source_account != self.function_namespace {
            return Err("cross-namespace invocation denied".to_owned());
        }
        let mut req = auth::authz::AuthzRequest::new("lambda:InvokeFunction", function_arn);
        req.source_arn = Some(&verified.claims.source_arn);
        req.source_account = Some(&verified.claims.source_account);
        req.resource_policy_json = Some(&self.resource_policy_json);
        req.resource_policy_namespace = Some(&self.function_namespace);
        let decision = self
            .authority
            .authorizer()
            .authorize(&verified.principal, &req)
            .map_err(|e| e.to_string())?;
        if decision.is_allow() {
            Ok(())
        } else {
            Err("resource policy denied service invocation".to_owned())
        }
    }
}

#[tokio::test]
async fn end_to_end_signed_s3_to_function_path_validates_and_enqueues() {
    let table = Arc::new(contracts::test_support::MemTable::new());
    let client = contracts::table::PlatformTableClient::from_unified(table);
    let mut auth_cfg = auth::Config::new("http://127.0.0.1:8087").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    let authority = auth::Authority::new(client.clone(), auth_cfg)
        .await
        .unwrap();
    let authorizer = Arc::clone(authority.authorizer());

    let fn_arn = "arn:aws:lambda:us-east-1:team-a:function:thumb";
    let policy_json = serde_json::json!({
        "Version": "2012-10-17",
        "Id": "default",
        "Statement": [{
            "Sid": "allow-team-a-bucket",
            "Effect": "Allow",
            "Principal": { "Service": "s3.amazonaws.com" },
            "Action": "lambda:InvokeFunction",
            "Resource": fn_arn,
            "Condition": {
                "ArnLike": { "aws:SourceArn": "arn:aws:s3:::allowed-bucket" },
                "StringEquals": { "aws:SourceAccount": "team-a" }
            }
        }]
    })
    .to_string();

    let dispatcher = Arc::new(SignedGatewayVerifierDispatcher {
        authority: Arc::clone(&authority),
        resource_policy_json: policy_json,
        function_namespace: "team-a".to_owned(),
        invocation_queue: parking_lot::Mutex::new(Vec::new()),
    });

    use contracts::containers::Directory as _;
    let dir = Arc::new(MutableBucketDirectory::new("allowed-bucket"));
    let other_bucket = dir
        .create(contracts::containers::Create {
            kind: contracts::containers::Kind::Bucket,
            name: "other-bucket".to_owned(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })
        .unwrap();
    let cross_ns_bucket = dir
        .create(contracts::containers::Create {
            kind: contracts::containers::Kind::Bucket,
            name: "cross-ns-bucket".to_owned(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })
        .unwrap();

    // Activate verified bucket owners for all 3 buckets.
    for (bucket, ns, instance_id) in [
        ("allowed-bucket", "team-a", "1:1".to_owned()),
        (
            "other-bucket",
            "team-a",
            format!("{}:{}", other_bucket.dataset, other_bucket.revision),
        ),
        (
            "cross-ns-bucket",
            "team-b",
            format!("{}:{}", cross_ns_bucket.dataset, cross_ns_bucket.revision),
        ),
    ] {
        let res = authorizer
            .store()
            .reserve_bucket_owner(bucket, ns, None)
            .unwrap();
        let tok = res.creation_token.unwrap();
        authorizer
            .store()
            .activate_bucket_owner(bucket, res.generation, &instance_id, &tok)
            .unwrap();
    }

    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, Path::new("."), |cfg| {
        cfg.security.bucket_directory =
            Arc::clone(&dir) as Arc<dyn contracts::containers::Directory>;
        cfg.security.authorizer = Some(gateway_kit::security::GatewayAuthorizer::for_test(
            authorizer.clone(),
            client,
        ));
        cfg.security.notification_store = Some(Arc::new(MemNotifStore::default()));
        cfg.security.function_dispatcher =
            Some(Arc::clone(&dispatcher) as Arc<dyn FunctionEventDispatcher>);
    })
    .await;

    let xml = notification_xml(fn_arn, None);

    // 1. Mismatched source bucket ARN -> 400 InvalidArgument.
    assert_eq!(
        srv.st("PUT", "/other-bucket?notification", &xml, &[]).await,
        400
    );
    // 2. Mismatched namespace -> 400 InvalidArgument.
    assert_eq!(
        srv.st("PUT", "/cross-ns-bucket?notification", &xml, &[])
            .await,
        400
    );
    // 3. Permitted same-namespace bucket -> 200 OK.
    assert_eq!(
        srv.st("PUT", "/allowed-bucket?notification", &xml, &[])
            .await,
        200
    );

    // 4. Matching object write signs, verifies, authorizes, and reaches the Function queue.
    assert_eq!(
        srv.st("PUT", "/allowed-bucket/in/photo.jpg", b"img", &[])
            .await,
        200
    );
    let queued = dispatcher.invocation_queue.lock().clone();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].0, internal_pair(fn_arn, "allowed-bucket").0);
    let rec = &queued[0].1["Records"][0];
    assert_eq!(rec["eventVersion"], "2.1");
    assert_eq!(rec["eventName"], "ObjectCreated:Put");
    assert_eq!(rec["s3"]["bucket"]["name"], "allowed-bucket");
    assert_eq!(
        rec["s3"]["bucket"]["ownerIdentity"]["principalId"],
        "team-a"
    );
    assert_eq!(rec["s3"]["object"]["key"], "in%2Fphoto.jpg");

    srv.stop().await;
}
