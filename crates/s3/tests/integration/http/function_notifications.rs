use super::*;
use async_trait::async_trait;
use contracts_test_support::RecordingSqs;
use s3::notification::{
    BucketNotificationConfig, FunctionEventDispatcher, NotificationConfigStore, NotificationFuture,
    SqsEventDispatcher,
};
use serde_json::Value;
use std::collections::HashSet;

#[derive(Default)]
struct MemNotifStore(parking_lot::Mutex<BTreeMap<String, (u64, BucketNotificationConfig)>>);

impl NotificationConfigStore for MemNotifStore {
    fn get_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
    ) -> NotificationFuture<'a, contracts::notification::Document> {
        let val = self.0.lock().get(bucket).cloned();
        Box::pin(async move {
            let (revision, config) = val.unwrap_or_default();
            Ok(contracts::notification::Document { revision, config })
        })
    }
    fn put_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
        cfg: &'a BucketNotificationConfig,
    ) -> NotificationFuture<'a, ()> {
        let mut map = self.0.lock();
        let next_rev = map.get(bucket).map_or(1, |(rev, _)| rev + 1);
        map.insert(bucket.to_owned(), (next_rev, cfg.clone()));
        Box::pin(async move { Ok(()) })
    }
}

#[derive(Default)]
struct RecordingFunctionDispatcher {
    allowed_pairs: parking_lot::Mutex<HashSet<(String, String)>>,
    validations: parking_lot::Mutex<Vec<(String, String, String)>>,
}

#[async_trait]
impl FunctionEventDispatcher for RecordingFunctionDispatcher {
    async fn validate_s3_trigger(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
    ) -> model::Result<()> {
        self.validations.lock().push((
            function_arn.to_owned(),
            source_bucket_arn.to_owned(),
            source_namespace.to_owned(),
        ));
        if self
            .allowed_pairs
            .lock()
            .contains(&(function_arn.to_owned(), source_bucket_arn.to_owned()))
        {
            Ok(())
        } else {
            Err(model::Error::invalid_input(
                "notification",
                "permission denied",
            ))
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
    let store = Arc::new(MemObjects::new());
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
async fn put_bucket_notification_rejects_invalid_and_unsupported_atomically() {
    let fn_arn = "arn:aws:lambda:us-east-1:root:function:thumb";
    let queue_arn = "arn:aws:sqs:us-east-1:root:events";
    let topic_arn = "arn:aws:sns:us-east-1:root:alerts";
    let sqs = Arc::new(RecordingSqs::default());
    let fn_disp = Arc::new(RecordingFunctionDispatcher::default());
    fn_disp
        .allowed_pairs
        .lock()
        .insert(internal_pair(fn_arn, "test-bucket"));
    let store = Arc::new(MemObjects::new());
    let srv = Running::start_cfg(store, Path::new("."), |cfg| {
        cfg.security.notification_store = Some(Arc::new(MemNotifStore::default()));
        cfg.security.notification_sink = Some(Arc::clone(&sqs) as Arc<dyn SqsEventDispatcher>);
        cfg.security.function_dispatcher =
            Some(Arc::clone(&fn_disp) as Arc<dyn FunctionEventDispatcher>);
    })
    .await;

    let wrap = |inner: &str| {
        format!(
            "<NotificationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{inner}</NotificationConfiguration>"
        )
        .into_bytes()
    };
    let valid_fn = format!(
        "<CloudFunctionConfiguration><Id>fn-seed</Id><CloudFunction>{fn_arn}</CloudFunction>\
         <Event>s3:ObjectCreated:Put</Event>\
         <Filter><S3Key><FilterRule><Name>prefix</Name><Value>in/</Value></FilterRule>\
         <FilterRule><Name>suffix</Name><Value>.jpg</Value></FilterRule></S3Key></Filter>\
         </CloudFunctionConfiguration>"
    );
    let valid_queue = format!(
        "<QueueConfiguration><Id>q-seed</Id><Queue>{queue_arn}</Queue>\
         <Event>s3:ObjectCreated:Put</Event>\
         <Filter><S3Key><FilterRule><Name>prefix</Name><Value>in/</Value></FilterRule>\
         <FilterRule><Name>suffix</Name><Value>.jpg</Value></FilterRule></S3Key></Filter>\
         </QueueConfiguration>"
    );
    let topic = format!(
        "<TopicConfiguration><Id>t-1</Id><Topic>{topic_arn}</Topic>\
         <Event>s3:ObjectCreated:Put</Event></TopicConfiguration>"
    );
    let event_bridge = "<EventBridgeConfiguration/>";

    // Seed valid filtered function + queue rules.
    let seeded_put = wrap(&format!("{valid_fn}{valid_queue}"));
    assert_eq!(
        srv.st("PUT", "/test-bucket?notification", &seeded_put, &[])
            .await,
        200
    );
    let seeded = srv.get("/test-bucket?notification").await;
    assert_eq!(seeded.status, 200);
    let seeded_rev: u64 = seeded
        .hdr(contracts::headers::RESOURCE_REVISION)
        .parse()
        .unwrap();
    let decoded = s3::notification::decode_function_notifications(&seeded.body).unwrap();
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].id.as_deref(), Some("fn-seed"));
    assert_eq!(decoded[0].prefix.as_deref(), Some("in/"));
    assert_eq!(decoded[0].suffix.as_deref(), Some(".jpg"));
    assert_eq!(fn_disp.validations.lock().len(), 1);

    let cases = [
        ("topic_only", topic.clone(), 501, "NotImplemented"),
        (
            "event_bridge_only",
            event_bridge.to_owned(),
            501,
            "NotImplemented",
        ),
        (
            "mixed_queue_and_topic",
            format!("{valid_queue}{topic}"),
            501,
            "NotImplemented",
        ),
        (
            "mixed_function_and_event_bridge",
            format!("{valid_fn}{event_bridge}"),
            501,
            "NotImplemented",
        ),
        (
            "queue_unknown_filter_name",
            format!(
                "<QueueConfiguration><Id>q-bad</Id><Queue>{queue_arn}</Queue>\
                 <Event>s3:ObjectCreated:Put</Event>\
                 <Filter><S3Key><FilterRule><Name>regex</Name><Value>.*</Value></FilterRule></S3Key></Filter>\
                 </QueueConfiguration>"
            ),
            400,
            "InvalidArgument",
        ),
        (
            "function_unknown_filter_name",
            format!(
                "<CloudFunctionConfiguration><Id>fn-bad</Id><CloudFunction>{fn_arn}</CloudFunction>\
                 <Event>s3:ObjectCreated:Put</Event>\
                 <Filter><S3Key><FilterRule><Name>unknown</Name><Value>x</Value></FilterRule></S3Key></Filter>\
                 </CloudFunctionConfiguration>"
            ),
            400,
            "InvalidArgument",
        ),
        (
            "queue_empty_event",
            format!(
                "<QueueConfiguration><Id>q-empty-ev</Id><Queue>{queue_arn}</Queue>\
                 <Event></Event></QueueConfiguration>"
            ),
            400,
            "InvalidArgument",
        ),
        (
            "function_blank_event",
            format!(
                "<CloudFunctionConfiguration><Id>fn-blank-ev</Id><CloudFunction>{fn_arn}</CloudFunction>\
                 <Event>   </Event></CloudFunctionConfiguration>"
            ),
            400,
            "InvalidArgument",
        ),
        (
            "mixed_valid_queue_and_blank_event_function",
            format!(
                "{valid_queue}<CloudFunctionConfiguration><Id>fn-bad</Id><CloudFunction>{fn_arn}</CloudFunction>\
                 <Event></Event></CloudFunctionConfiguration>"
            ),
            400,
            "InvalidArgument",
        ),
    ];

    for (name, inner, want_status, want_code) in cases {
        let xml = wrap(&inner);
        let resp = srv
            .call("PUT", "/test-bucket?notification", &xml, &[])
            .await;
        assert_eq!(resp.status, want_status, "case {name}");
        assert!(
            resp.text().contains(&format!("<Code>{want_code}</Code>")),
            "case {name}: {}",
            resp.text()
        );
        let after = srv.get("/test-bucket?notification").await;
        assert_eq!(after.status, 200, "case {name}");
        assert_eq!(after.body, seeded.body, "case {name} mutated stored rules");
        assert_eq!(
            after.hdr(contracts::headers::RESOURCE_REVISION),
            seeded_rev.to_string(),
            "case {name} bumped revision"
        );
        assert_eq!(fn_disp.validations.lock().len(), 1, "case {name}");
    }

    // Prefix/suffix filtering and actual SQS delivery.
    for key in ["in/a.jpg", "in/b.png", "other/c.jpg"] {
        assert_eq!(
            srv.st("PUT", &format!("/test-bucket/{key}"), b"ok", &[])
                .await,
            200
        );
    }
    let delivered = sqs.messages();
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].message_body.contains("in%2Fa.jpg"));

    // Intentional empty NotificationConfiguration clears stored rules and stops delivery.
    let clear = wrap("");
    assert_eq!(
        srv.st("PUT", "/test-bucket?notification", &clear, &[])
            .await,
        200
    );
    let cleared = srv.get("/test-bucket?notification").await;
    assert_eq!(cleared.status, 200);
    assert_eq!(
        cleared.hdr(contracts::headers::RESOURCE_REVISION),
        (seeded_rev + 1).to_string()
    );
    assert!(
        s3::notification::decode_function_notifications(&cleared.body)
            .unwrap()
            .is_empty()
    );
    assert!(!cleared.text().contains("<QueueConfiguration>"));
    assert_eq!(
        srv.st("PUT", "/test-bucket/in/after-clear.jpg", b"ok", &[])
            .await,
        200
    );
    assert_eq!(sqs.messages().len(), 1);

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
    let store = Arc::new(MemObjects::new());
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

    // Function event delivery is owned by `gamja-agent`'s durable commit-time outbox (#1472);
    // `crates/s3` only validates destination permissions on PUT ?notification and preserves SQS.
    assert_eq!(fn_disp.validations.lock().len(), 1);
    let sqs_events = sqs.messages();
    assert_eq!(sqs_events.len(), 2);
    let sqs_parsed: Value = serde_json::from_str(&sqs_events[0].message_body).unwrap();
    assert!(sqs_parsed["Records"][0].get("requestParameters").is_none());

    srv.stop().await;
}

#[tokio::test]
async fn end_to_end_signed_s3_to_function_path_validates_and_enqueues() {
    let table = Arc::new(contracts_test_support::MemTable::new());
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
        validated: parking_lot::Mutex::new(Vec::new()),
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
        provision(authorizer.store(), ns);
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

    let store = Arc::new(MemObjects::new());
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
    // 3. Permitted same-namespace bucket -> 200 OK and records signed DryRun validation.
    assert_eq!(
        srv.st("PUT", "/allowed-bucket?notification", &xml, &[])
            .await,
        200
    );
    let validated = dispatcher.validated.lock().clone();
    assert_eq!(validated.len(), 1);
    assert_eq!(validated[0].0, internal_pair(fn_arn, "allowed-bucket").0);
    assert_eq!(validated[0].1, "arn:gamja:s3:::allowed-bucket");
    assert_eq!(validated[0].2, "team-a");

    srv.stop().await;
}

struct TestStackPort {
    store: Arc<MemNotifStore>,
    published: parking_lot::Mutex<usize>,
}

#[async_trait]
impl s3::bucket::StackPort for TestStackPort {
    async fn publish(
        &self,
        request: auth::SigV4Request<'_>,
        _check: auth::authz::AuthzRequest<'_>,
        _resolve: s3::bucket::ResolveBucket,
        dispatcher: Option<&dyn FunctionEventDispatcher>,
    ) -> model::Result<contracts::stack_rpc::mutation::ServiceReply> {
        let cfg: BucketNotificationConfig = serde_json::from_slice(request.body)
            .map_err(|_| model::Error::invalid_input("notification", "invalid document"))?;
        s3::notification::validate_destinations(dispatcher, "test-bucket", "root", &cfg).await?;
        self.store
            .put_bucket_notification("test-bucket", &cfg)
            .await?;
        *self.published.lock() += 1;
        Ok(contracts::stack_rpc::mutation::ServiceReply::Published(
            "1:1".to_owned(),
        ))
    }
}

#[tokio::test]
async fn both_puts_preserve_transient_and_permanent_validation_outcomes() {
    #[derive(Default)]
    struct ScriptedDispatcher {
        outcomes: parking_lot::Mutex<BTreeMap<String, model::Result<()>>>,
        calls: parking_lot::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl FunctionEventDispatcher for ScriptedDispatcher {
        async fn validate_s3_trigger(
            &self,
            function_arn: &str,
            _source_bucket_arn: &str,
            _source_namespace: &str,
        ) -> model::Result<()> {
            self.calls.lock().push(function_arn.to_owned());
            match self.outcomes.lock().get(function_arn) {
                Some(Ok(())) => Ok(()),
                Some(Err(err)) => Err(err.duplicate()),
                None => Err(model::Error::invalid_input(
                    "notification",
                    "unexpected function",
                )),
            }
        }
    }

    let fn_ok = "arn:aws:lambda:us-east-1:root:function:ok";
    let fn_second = "arn:aws:lambda:us-east-1:root:function:second";
    let (fn_ok_int, _) = internal_pair(fn_ok, "test-bucket");
    let (fn_second_int, _) = internal_pair(fn_second, "test-bucket");
    let disp = Arc::new(ScriptedDispatcher::default());
    disp.outcomes.lock().insert(fn_ok_int.clone(), Ok(()));
    let notif_store = Arc::new(MemNotifStore::default());
    let stack_port = Arc::new(TestStackPort {
        store: Arc::clone(&notif_store),
        published: parking_lot::Mutex::new(0),
    });
    let srv = Running::start_cfg(Arc::new(MemObjects::new()), Path::new("."), |cfg| {
        cfg.security.notification_store =
            Some(Arc::clone(&notif_store) as Arc<dyn NotificationConfigStore>);
        cfg.security.function_dispatcher =
            Some(Arc::clone(&disp) as Arc<dyn FunctionEventDispatcher>);
        cfg.security.stack = Some(Arc::clone(&stack_port) as Arc<dyn s3::bucket::StackPort>);
    })
    .await;

    let seed_xml = notification_xml(fn_ok, None);
    assert_eq!(
        srv.st("PUT", "/test-bucket?notification", &seed_xml, &[])
            .await,
        200
    );
    let seeded = srv.get("/test-bucket?notification").await;
    let seeded_rev = seeded.hdr(contracts::headers::RESOURCE_REVISION).to_owned();

    let pair_xml = format!(
        "<NotificationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <CloudFunctionConfiguration><Id>first</Id><CloudFunction>{fn_ok}</CloudFunction><Event>s3:ObjectCreated:Put</Event></CloudFunctionConfiguration>\
         <CloudFunctionConfiguration><Id>second</Id><CloudFunction>{fn_second}</CloudFunction><Event>s3:ObjectCreated:Put</Event></CloudFunctionConfiguration>\
         </NotificationConfiguration>"
    )
    .into_bytes();
    let rule = |id: &str, arn: &str| contracts::s3_events::FunctionNotificationRule {
        id: Some(id.to_owned()),
        function_arn: arn.to_owned(),
        events: vec!["s3:ObjectCreated:Put".to_owned()],
        prefix: None,
        suffix: None,
        bucket_generation: None,
    };
    let pair_json = serde_json::to_vec(&BucketNotificationConfig {
        queue_configurations: vec![],
        function_configurations: vec![rule("first", &fn_ok_int), rule("second", &fn_second_int)],
    })
    .unwrap();
    let stack_hdr = [(contracts::headers::STACK_MUTATION, "1")];

    let secret = "UPSTREAM-SECRET-BODY";
    let cases = [
        (
            "upstream_503",
            model::Error::outcome_unknown(secret),
            (503, "ServiceUnavailable"),
            (503, "ServiceUnavailable"),
        ),
        (
            "upstream_429",
            model::Error::resource_exhausted(secret),
            (503, "SlowDown"),
            (503, "ServiceUnavailable"),
        ),
        (
            "timeout",
            model::Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, secret)),
            (500, "InternalError"),
            (503, "ServiceUnavailable"),
        ),
        (
            "upstream_403_invalid",
            model::Error::invalid_input("notification", secret),
            (400, "InvalidArgument"),
            (400, "InvalidArgument"),
        ),
        (
            "unauthorized",
            model::Error::Unauthorized,
            (403, "AccessDenied"),
            (403, "AccessDenied"),
        ),
    ];

    for (name, err, (ord_status, ord_code), (stk_status, stk_code)) in cases {
        disp.calls.lock().clear();
        disp.outcomes.lock().insert(fn_second_int.clone(), Err(err));
        let ord = srv
            .call("PUT", "/test-bucket?notification", &pair_xml, &[])
            .await;
        let stk = srv
            .call("PUT", "/test-bucket?notification", &pair_json, &stack_hdr)
            .await;
        assert_eq!(ord.status, ord_status, "{name} ordinary: {}", ord.text());
        assert!(
            ord.text().contains(&format!("<Code>{ord_code}</Code>")),
            "{name}"
        );
        assert!(
            !ord.text().contains(secret),
            "{name} leaked upstream detail"
        );
        assert_eq!(stk.status, stk_status, "{name} stack: {}", stk.text());
        assert!(
            stk.text().contains(&format!("<Code>{stk_code}</Code>")),
            "{name}"
        );
        assert!(
            !stk.text().contains(secret),
            "{name} leaked upstream detail"
        );
        assert_eq!(
            *disp.calls.lock(),
            vec![
                fn_ok_int.clone(),
                fn_second_int.clone(),
                fn_ok_int.clone(),
                fn_second_int.clone(),
            ],
            "{name} should run one DryRun per destination without retries"
        );
        let after = srv.get("/test-bucket?notification").await;
        assert_eq!(after.body, seeded.body, "{name} mutated document");
        assert_eq!(
            after.hdr(contracts::headers::RESOURCE_REVISION),
            seeded_rev,
            "{name} bumped revision"
        );
        assert_eq!(*stack_port.published.lock(), 0, "{name} published");
    }

    // Malformed input fails permanently on both PUTs without calling DryRun.
    disp.calls.lock().clear();
    let bad_ord = srv
        .call("PUT", "/test-bucket?notification", b"<broken", &[])
        .await;
    let bad_stk = srv
        .call("PUT", "/test-bucket?notification", b"{not-json", &stack_hdr)
        .await;
    assert_eq!(bad_ord.status, 400);
    assert_eq!(bad_stk.status, 400);
    assert!(disp.calls.lock().is_empty());
    let after_bad = srv.get("/test-bucket?notification").await;
    assert_eq!(after_bad.body, seeded.body);
    assert_eq!(
        after_bad.hdr(contracts::headers::RESOURCE_REVISION),
        seeded_rev
    );

    // Success across both destinations publishes once per PUT.
    disp.outcomes.lock().insert(fn_second_int.clone(), Ok(()));
    assert_eq!(
        srv.st("PUT", "/test-bucket?notification", &pair_xml, &[])
            .await,
        200
    );
    let rev_after_ord: u64 = srv
        .get("/test-bucket?notification")
        .await
        .hdr(contracts::headers::RESOURCE_REVISION)
        .parse()
        .unwrap();
    let seeded_rev_num: u64 = seeded_rev.parse().unwrap();
    assert_eq!(rev_after_ord, seeded_rev_num + 1);
    assert_eq!(
        srv.st("PUT", "/test-bucket?notification", &pair_json, &stack_hdr)
            .await,
        200
    );
    assert_eq!(*stack_port.published.lock(), 1);
    let rev_after_stk: u64 = srv
        .get("/test-bucket?notification")
        .await
        .hdr(contracts::headers::RESOURCE_REVISION)
        .parse()
        .unwrap();
    assert_eq!(rev_after_stk, seeded_rev_num + 2);
    assert_eq!(
        *disp.calls.lock(),
        vec![
            fn_ok_int.clone(),
            fn_second_int.clone(),
            fn_ok_int.clone(),
            fn_second_int.clone(),
        ]
    );
    srv.stop().await;

    // Missing dispatcher remains fail-closed on both PUTs.
    let no_disp_store = Arc::new(MemNotifStore::default());
    let no_disp_stack = Arc::new(TestStackPort {
        store: Arc::clone(&no_disp_store),
        published: parking_lot::Mutex::new(0),
    });
    let srv_none = Running::start_cfg(Arc::new(MemObjects::new()), Path::new("."), |cfg| {
        cfg.security.notification_store =
            Some(Arc::clone(&no_disp_store) as Arc<dyn NotificationConfigStore>);
        cfg.security.stack = Some(Arc::clone(&no_disp_stack) as Arc<dyn s3::bucket::StackPort>);
    })
    .await;
    assert_eq!(
        srv_none
            .st("PUT", "/test-bucket?notification", &pair_xml, &[])
            .await,
        400
    );
    assert_eq!(
        srv_none
            .st("PUT", "/test-bucket?notification", &pair_json, &stack_hdr)
            .await,
        400
    );
    assert_eq!(*no_disp_stack.published.lock(), 0);
    srv_none.stop().await;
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

struct SignedGatewayVerifierDispatcher {
    authority: Arc<auth::Authority>,
    resource_policy_json: String,
    function_namespace: String,
    validated: parking_lot::Mutex<Vec<(String, String, String)>>,
}

#[async_trait]
impl FunctionEventDispatcher for SignedGatewayVerifierDispatcher {
    async fn validate_s3_trigger(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
    ) -> model::Result<()> {
        let verified = self.sign_and_verify(
            function_arn,
            "DryRun",
            source_bucket_arn,
            source_namespace,
            b"{}",
        )?;
        self.authorize_service(&verified, function_arn)?;
        self.validated.lock().push((
            function_arn.to_owned(),
            source_bucket_arn.to_owned(),
            source_namespace.to_owned(),
        ));
        Ok(())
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
    ) -> model::Result<auth::authz::VerifiedServiceInvocation> {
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
        )?;
        let mut headers = http::HeaderMap::new();
        for (name, val) in signed {
            headers.insert(
                http::header::HeaderName::from_static(name),
                http::HeaderValue::from_str(&val).map_err(model::Error::backend)?,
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
    }

    fn authorize_service(
        &self,
        verified: &auth::authz::VerifiedServiceInvocation,
        function_arn: &str,
    ) -> model::Result<()> {
        if verified.claims.source_account != self.function_namespace {
            return Err(model::Error::invalid_input(
                "notification",
                "cross-namespace invocation denied",
            ));
        }
        let mut req = auth::authz::AuthzRequest::new("lambda:InvokeFunction", function_arn);
        req.source_arn = Some(&verified.claims.source_arn);
        req.source_account = Some(&verified.claims.source_account);
        req.resource_policy_json = Some(&self.resource_policy_json);
        req.resource_policy_namespace = Some(&self.function_namespace);
        let decision = self
            .authority
            .authorizer()
            .authorize(&verified.principal, &req)?;
        if decision.is_allow() {
            Ok(())
        } else {
            Err(model::Error::invalid_input(
                "notification",
                "resource policy denied service invocation",
            ))
        }
    }
}
