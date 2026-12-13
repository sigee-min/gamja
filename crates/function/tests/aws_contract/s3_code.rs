use crate::support::*;
use async_trait::async_trait;
use bytes::Bytes;
use function::{
    FunctionError, FunctionResult,
    aws::{classify_request, dispatch, validation::MAX_ZIP_BYTES},
    ports::S3CodeFetcher,
};
use http::Method;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};

type ObjectMap = HashMap<(String, String), FunctionResult<Bytes>>;
type FetchCall = (String, String, String, usize);

#[derive(Clone, Default)]
struct MemS3Fetcher {
    objects: Arc<Mutex<ObjectMap>>,
    calls: Arc<Mutex<Vec<FetchCall>>>,
}

impl MemS3Fetcher {
    fn put(&self, bucket: &str, key: &str, result: FunctionResult<Bytes>) {
        self.objects
            .lock()
            .insert((bucket.to_owned(), key.to_owned()), result);
    }

    fn call_count(&self) -> usize {
        self.calls.lock().len()
    }
}

#[async_trait]
impl S3CodeFetcher for MemS3Fetcher {
    async fn fetch_zip(
        &self,
        namespace: &str,
        bucket: &str,
        key: &str,
        max_bytes: usize,
    ) -> FunctionResult<Bytes> {
        self.calls.lock().push((
            namespace.to_owned(),
            bucket.to_owned(),
            key.to_owned(),
            max_bytes,
        ));
        self.objects
            .lock()
            .get(&(bucket.to_owned(), key.to_owned()))
            .cloned()
            .unwrap_or_else(|| {
                Err(FunctionError::invalid(format!(
                    "Object s3://{bucket}/{key} not found"
                )))
            })
    }
}

fn create_s3_body(name: &str, code: Value) -> Value {
    json!({
        "FunctionName": name,
        "Runtime": "nodejs22.x",
        "Role": ROLE,
        "Handler": "index.handler",
        "Code": code,
    })
}

#[test]
fn classify_extracts_s3_code_arn_and_validates_dto_exclusivity() {
    let create = classify_request(
        &request(
            Method::POST,
            FUNCTIONS,
            create_s3_body(
                "fn",
                json!({
                    "S3Bucket": "deploy-bucket",
                    "S3Key": "releases/v1/fn.zip",
                    "S3ObjectVersion": "null",
                }),
            ),
        ),
        REGION,
        NS,
    )
    .unwrap();
    assert_eq!(create.authorization().action, "lambda:CreateFunction");
    assert_eq!(create.authorization().pass_role_arn.as_deref(), Some(ROLE));
    assert_eq!(
        create.authorization().s3_code_arn.as_deref(),
        Some("arn:gamja:s3:::deploy-bucket/releases/v1/fn.zip")
    );

    let update = classify_request(
        &request(
            Method::PUT,
            &format!("{FUNCTIONS}/fn/code"),
            json!({
                "S3Bucket": "deploy-bucket",
                "S3Key": "releases/v2/fn.zip",
            }),
        ),
        REGION,
        NS,
    )
    .unwrap();
    assert_eq!(update.authorization().action, "lambda:UpdateFunctionCode");
    assert_eq!(
        update.authorization().s3_code_arn.as_deref(),
        Some("arn:gamja:s3:::deploy-bucket/releases/v2/fn.zip")
    );

    let zip_create = classify_request(
        &request(Method::POST, FUNCTIONS, create_body("fn", "v1")),
        REGION,
        NS,
    )
    .unwrap();
    assert_eq!(zip_create.authorization().s3_code_arn, None);

    // Invalid combinations for both CreateFunction.Code and UpdateFunctionCode.
    let invalid_codes = [
        json!({}),
        json!({"S3Bucket": "deploy-bucket"}),
        json!({"S3Key": "fn.zip"}),
        json!({"ZipFile": zip("v1"), "S3Bucket": "deploy-bucket", "S3Key": "fn.zip"}),
        json!({"ZipFile": zip("v1"), "S3Bucket": "deploy-bucket"}),
        json!({"ZipFile": zip("v1"), "S3Key": "fn.zip"}),
        json!({"ZipFile": zip("v1"), "S3ObjectVersion": "null"}),
        json!({"S3Bucket": "", "S3Key": "fn.zip"}),
        json!({"S3Bucket": "UpperCase", "S3Key": "fn.zip"}),
        json!({"S3Bucket": "bad/bucket", "S3Key": "fn.zip"}),
        json!({"S3Bucket": "deploy-bucket", "S3Key": ""}),
        json!({"S3Bucket": "deploy-bucket", "S3Key": "/leading-slash.zip"}),
        json!({"S3Bucket": "deploy-bucket", "S3Key": "../escape.zip"}),
        json!({"S3Bucket": "deploy-bucket", "S3Key": "bad\0key.zip"}),
        json!({"S3Bucket": "deploy-bucket", "S3Key": "fn.zip", "S3ObjectVersion": "v1"}),
        json!({"S3Bucket": "deploy-bucket", "S3Key": "fn.zip", "S3ObjectVersion": ""}),
    ];

    for code in invalid_codes {
        let create_err = classify_request(
            &request(Method::POST, FUNCTIONS, create_s3_body("fn", code.clone())),
            REGION,
            NS,
        )
        .err()
        .unwrap_or_else(|| panic!("CreateFunction must reject {code}"));
        assert_eq!(create_err.status(), 400, "create {code}: {create_err}");
        assert_eq!(create_err.code(), "InvalidParameterValueException");

        let update_err = classify_request(
            &request(Method::PUT, &format!("{FUNCTIONS}/fn/code"), code.clone()),
            REGION,
            NS,
        )
        .err()
        .unwrap_or_else(|| panic!("UpdateFunctionCode must reject {code}"));
        assert_eq!(update_err.status(), 400, "update {code}: {update_err}");
        assert_eq!(update_err.code(), "InvalidParameterValueException");
    }

    let version_err = classify_request(
        &request(
            Method::POST,
            FUNCTIONS,
            create_s3_body(
                "fn",
                json!({"S3Bucket": "b", "S3Key": "k.zip", "S3ObjectVersion": "v1"}),
            ),
        ),
        REGION,
        NS,
    )
    .err()
    .unwrap();
    assert_eq!(
        version_err.public_message(),
        "S3ObjectVersion is not supported because S3 object versioning is not enabled"
    );
}

#[tokio::test]
async fn s3_code_create_update_publish_and_error_handling() {
    let h = Harness::new();
    let s3 = Arc::new(MemS3Fetcher::default());
    s3.put(
        "code-bucket",
        "v1.zip",
        Ok(Bytes::from_static(b"PK\x03\x04v1")),
    );
    s3.put(
        "code-bucket",
        "v2.zip",
        Ok(Bytes::from_static(b"PK\x03\x04v2")),
    );
    s3.put(
        "code-bucket",
        "not-zip.bin",
        Ok(Bytes::from_static(b"not a zip")),
    );
    s3.put(
        "code-bucket",
        "too-big.zip",
        Err(FunctionError::RequestTooLarge("exceeds 50 MiB".into())),
    );
    s3.put(
        "code-bucket",
        "denied.zip",
        Err(FunctionError::AccessDenied("AccessDenied".into())),
    );

    // Missing S3CodeFetcher returns 400 without writing metadata or blobs.
    let no_fetcher_req = request(
        Method::POST,
        FUNCTIONS,
        create_s3_body("fn", json!({"S3Bucket": "code-bucket", "S3Key": "v1.zip"})),
    );
    let resp = dispatch(&h.service, &no_fetcher_req, NS, None, |_| async { Ok(()) }).await;
    assert_error(&resp, 400, "InvalidParameterValueException", "no fetcher");
    assert!(h.bundles.0.lock().is_empty());

    // Non-ZIP payload from S3 is rejected before persisting any bundle.
    let bad_zip_req = request(
        Method::POST,
        FUNCTIONS,
        create_s3_body(
            "fn",
            json!({"S3Bucket": "code-bucket", "S3Key": "not-zip.bin"}),
        ),
    );
    let resp = dispatch(&h.service, &bad_zip_req, NS, Some(s3.clone()), |_| async {
        Ok(())
    })
    .await;
    assert_error(&resp, 400, "InvalidParameterValueException", "non-zip");
    assert!(h.bundles.0.lock().is_empty());

    // Oversized S3 object returns 413 RequestTooLargeException.
    let big_req = request(
        Method::POST,
        FUNCTIONS,
        create_s3_body(
            "fn",
            json!({"S3Bucket": "code-bucket", "S3Key": "too-big.zip"}),
        ),
    );
    let resp = dispatch(&h.service, &big_req, NS, Some(s3.clone()), |_| async {
        Ok(())
    })
    .await;
    assert_error(&resp, 413, "RequestTooLargeException", "oversized");
    assert!(h.bundles.0.lock().is_empty());

    // S3 403 maps to 403 AccessDeniedException.
    let denied_req = request(
        Method::POST,
        FUNCTIONS,
        create_s3_body(
            "fn",
            json!({"S3Bucket": "code-bucket", "S3Key": "denied.zip"}),
        ),
    );
    let resp = dispatch(&h.service, &denied_req, NS, Some(s3.clone()), |_| async {
        Ok(())
    })
    .await;
    assert_error(&resp, 403, "AccessDeniedException", "s3 403");
    assert!(h.bundles.0.lock().is_empty());

    // CreateFunction from S3 succeeds and stores an immutable copy in CodeBundleStore.
    let create_req = request(
        Method::POST,
        FUNCTIONS,
        create_s3_body("fn", json!({"S3Bucket": "code-bucket", "S3Key": "v1.zip"})),
    );
    let resp = dispatch(
        &h.service,
        &create_req,
        NS,
        Some(s3.clone()),
        |authz| async move {
            assert_eq!(
                authz.s3_code_arn.as_deref(),
                Some("arn:gamja:s3:::code-bucket/v1.zip")
            );
            Ok(())
        },
    )
    .await;
    assert_eq!(resp.status, 201);
    let last_call = s3.calls.lock().last().cloned().unwrap();
    assert_eq!(
        last_call,
        (
            NS.to_owned(),
            "code-bucket".to_owned(),
            "v1.zip".to_owned(),
            MAX_ZIP_BYTES
        )
    );
    assert_eq!(h.bundles.0.lock().len(), 1);

    // Duplicate CreateFunction returns 409 without fetching from S3 again.
    let calls_before = s3.call_count();
    let resp = dispatch(&h.service, &create_req, NS, Some(s3.clone()), |_| async {
        Ok(())
    })
    .await;
    assert_error(&resp, 409, "ResourceConflictException", "duplicate");
    assert_eq!(s3.call_count(), calls_before);

    // UpdateFunctionCode from S3 replaces $LATEST code and cleans up the previous blob.
    let update_req = request(
        Method::PUT,
        &format!("{FUNCTIONS}/fn/code"),
        json!({"S3Bucket": "code-bucket", "S3Key": "v2.zip", "Publish": true}),
    );
    let resp = dispatch(
        &h.service,
        &update_req,
        NS,
        Some(s3.clone()),
        |authz| async move {
            assert_eq!(
                authz.s3_code_arn.as_deref(),
                Some("arn:gamja:s3:::code-bucket/v2.zip")
            );
            Ok(())
        },
    )
    .await;
    assert_eq!(resp.status, 200);
    let updated: Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(updated["Version"], "1");
    // $LATEST + version 1 each own their own immutable bundle blob.
    assert_eq!(h.bundles.0.lock().len(), 2);

    // UpdateFunctionCode on a missing function returns 404 before calling S3.
    let calls_before = s3.call_count();
    let missing_req = request(
        Method::PUT,
        &format!("{FUNCTIONS}/missing/code"),
        json!({"S3Bucket": "code-bucket", "S3Key": "v2.zip"}),
    );
    let resp = dispatch(&h.service, &missing_req, NS, Some(s3.clone()), |_| async {
        Ok(())
    })
    .await;
    assert_error(&resp, 404, "ResourceNotFoundException", "missing fn");
    assert_eq!(s3.call_count(), calls_before);
}

fn tagged_create(count: usize, bytes: usize) -> Value {
    let mut body = create_s3_body("fn", json!({"S3Bucket":"code-bucket","S3Key":"v1.zip"}));
    body["Tags"] = Value::Object(
        (0..count)
            .map(|i| (format!("tag{i}"), json!("ok")))
            .collect(),
    );
    body["Environment"] = json!({"Variables":{"AA":"é","BB":"x".repeat(bytes-6)}});
    body
}

#[test]
fn create_metadata_is_bounded_during_classification() {
    for (field, oversized) in [
        ("Tags", tagged_create(51, 4096)["Tags"].take()),
        ("Environment", tagged_create(50, 4097)["Environment"].take()),
        ("Architectures", json!(vec!["arm64"; 1024])),
        ("Tags", tagged_create(4096, 4096)["Tags"].take()),
        ("Tags", json!({"key":"x".repeat(257)})),
    ] {
        let mut body = tagged_create(50, 4096);
        body[field] = oversized;
        let req = request(Method::POST, FUNCTIONS, body);
        assert!(classify_request(&req, REGION, NS).is_err(), "{field}");
    }
}

#[tokio::test]
async fn create_metadata_limits_precede_s3_fetch() {
    let h = Harness::new();
    let s3 = Arc::new(MemS3Fetcher::default());
    s3.put(
        "code-bucket",
        "v1.zip",
        Ok(Bytes::from_static(b"PK\x03\x04v1")),
    );
    for (count, bytes) in [(51, 4096), (50, 4097), (50, 4096)] {
        let req = request(Method::POST, FUNCTIONS, tagged_create(count, bytes));
        let response = dispatch(&h.service, &req, NS, Some(s3.clone()), |_| async { Ok(()) }).await;
        if count == 50 && bytes == 4096 {
            assert_eq!(response.status, 201);
            assert_eq!(s3.call_count(), 1);
        } else {
            assert_error(&response, 400, "InvalidParameterValueException", FUNCTIONS);
            assert_eq!(s3.call_count(), 0);
        }
    }
}

#[test]
fn metadata_limits_stop_parsing_before_invalid_tail() {
    // A full-map deserializer would report the malformed tail instead of the limit.
    let tags = tagged_create(50, 4096)["Tags"].to_string();
    let prefix = tags.strip_suffix('}').unwrap();
    for (body, expected) in [
        (r#"{"Tags":{"\u0061ws:key":!"#.to_owned(), "reserved"),
        (
            r#"{"Environment":{"Variables":{"\u0031A":!"#.to_owned(),
            "regular expression",
        ),
        (
            r#"{"Tags":{"a":"ok","\u0061":!"#.to_owned(),
            "duplicate metadata key",
        ),
        (format!(r#"{{"Tags":{prefix},"extra":!"#), "at most 50 tags"),
        (
            format!(
                r#"{{"Environment":{{"Variables":{{"AA":"{}","next":!"#,
                "x".repeat(4095)
            ),
            "4096 byte limit",
        ),
        (
            r#"{"Tags":{"a":"ok","a":!"#.to_owned(),
            "duplicate metadata key",
        ),
    ] {
        let req = raw_request(Method::POST, FUNCTIONS, body);
        let error = classify_request(&req, REGION, NS).err().unwrap();
        assert!(error.detail().contains(expected), "{error}");
    }
}

#[tokio::test]
async fn oversized_escaped_fields_never_fetch_code() {
    let h = Harness::new();
    let s3 = Arc::new(MemS3Fetcher::default());
    let base = tagged_create(1, 4096).to_string();
    for size in [4097, 100_000] {
        let excess = r"\u0061".repeat(size);
        for token in [r#""tag0""#, r#""ok""#, r#""AA""#, r#""é""#] {
            let body = base.replace(token, &format!(r#""{excess}""#));
            assert_ne!(body, base);
            let req = raw_request(Method::POST, FUNCTIONS, body);
            assert!(classify_request(&req, REGION, NS).is_err());
            let response =
                dispatch(&h.service, &req, NS, Some(s3.clone()), |_| async { Ok(()) }).await;
            assert_error(&response, 400, "InvalidParameterValueException", FUNCTIONS);
            assert_eq!(s3.call_count(), 0);
        }
    }
}
