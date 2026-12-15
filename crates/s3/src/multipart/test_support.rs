//! Assertions that require access to multipart quota accounting.
use super::copy_part;
use crate::Gateway;
use s3s::{S3Request, dto::*};
use std::collections::BTreeMap;

#[allow(clippy::unwrap_used, clippy::expect_used)]
pub async fn assert_zero_copy(
    inner: std::sync::Arc<dyn contracts::ObjectService>,
    parts: std::sync::Arc<dyn contracts::ObjectService>,
) {
    use std::sync::Arc;

    use base64::Engine;
    use contracts::ObjectService;
    use md5::{Digest as _, Md5};
    use sha2::Sha256;

    use crate::server::Config;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingUserObjects {
        inner: Arc<dyn contracts::ObjectService>,
        get_range_calls: AtomicUsize,
    }
    impl contracts::ObjectService for CountingUserObjects {
        fn cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
            self.inner.cloning()
        }
        fn publication(&self) -> Option<&dyn contracts::ObjectPublication> {
            self.inner.publication()
        }
        fn head_object(
            &self,
            dataset: model::DatasetId,
            key: &str,
        ) -> model::Result<model::ObjectInfo> {
            self.inner.head_object(dataset, key)
        }
        fn put_object(
            &self,
            dataset: model::DatasetId,
            key: &str,
            input: &mut dyn std::io::Read,
            condition: model::ObjectCondition,
            metadata: &[u8],
        ) -> model::Result<model::PutOutcome> {
            self.inner
                .put_object(dataset, key, input, condition, metadata)
        }
        fn put_object_bytes(
            &self,
            dataset: model::DatasetId,
            key: &str,
            bytes: &[u8],
            condition: model::ObjectCondition,
            metadata: &[u8],
        ) -> model::Result<model::PutOutcome> {
            self.inner
                .put_object_bytes(dataset, key, bytes, condition, metadata)
        }
        fn get_range(
            &self,
            object: &model::ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn std::io::Write,
        ) -> model::Result<()> {
            self.get_range_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.get_range(object, offset, length, output)
        }
        fn delete_object(
            &self,
            dataset: model::DatasetId,
            key: &str,
            condition: model::ObjectCondition,
        ) -> model::Result<()> {
            self.inner.delete_object(dataset, key, condition)
        }
        fn list_objects(
            &self,
            dataset: model::DatasetId,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> model::Result<model::ObjectPage> {
            self.inner.list_objects(dataset, prefix, after, limit)
        }
        fn rename_object(
            &self,
            dataset: model::DatasetId,
            source: &str,
            target: &str,
        ) -> model::Result<()> {
            self.inner.rename_object(dataset, source, target)
        }
    }

    let persistent = crate::server::PersistentState {
        tables: crate::test_support::mem_tables(),
        parts,
    };
    let storage = Arc::new(CountingUserObjects {
        inner,
        get_range_calls: AtomicUsize::new(0),
    });
    let mut cfg = Config::new(
        persistent,
        crate::test_support::StaticBucketDirectory::new([("bucket", model::DatasetId(1))]),
    );
    cfg.security.credential_provider = Some(crate::test_support::AllowAllTestProvider::arc(
        "key", "secret",
    ));
    let gw = Gateway::build(storage.clone(), cfg, false).unwrap();

    let payload: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let put_meta = crate::object::encode_meta(&contracts::object_meta::ObjectMeta {
        version: contracts::object_meta::S3_METADATA_VERSION,
        etag: model::hex::encode(&Md5::digest(&payload)),
        modified: 123,
        content_type: "application/octet-stream".into(),
        content_encoding: None,
        metadata: Default::default(),
        sse_kms: None,
        checksums: BTreeMap::from([(
            "sha256".into(),
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&payload)),
        )]),
    })
    .unwrap();
    storage
        .put_object_bytes(
            model::DatasetId(1),
            "source.bin",
            &payload,
            model::ObjectCondition::Any,
            &put_meta,
        )
        .unwrap();

    let mut create_req = S3Request {
        input: CreateMultipartUploadInput::builder()
            .bucket("bucket".into())
            .key("copied.bin".into())
            .build()
            .unwrap(),
        method: http::Method::POST,
        uri: http::Uri::from_static("/bucket/copied.bin?uploads"),
        headers: http::HeaderMap::new(),
        extensions: http::Extensions::new(),
        credentials: Some(s3s::auth::Credentials {
            access_key: "key".into(),
            secret_key: "secret".into(),
        }),
        region: None,
        service: None,
        trailing_headers: None,
    };
    crate::authenticate_in_process(&gw, &mut create_req, "bucket", "s3:PutObject")
        .await
        .unwrap();
    let upload_id = crate::multipart::create(&gw, create_req)
        .await
        .unwrap()
        .output
        .upload_id
        .unwrap();

    let mut copy_req = S3Request {
        input: UploadPartCopyInput::builder()
            .bucket("bucket".into())
            .key("copied.bin".into())
            .part_number(1)
            .upload_id(upload_id.clone())
            .copy_source(CopySource::Bucket {
                bucket: "bucket".into(),
                key: "source.bin".into(),
                version_id: None,
            })
            .build()
            .unwrap(),
        method: http::Method::PUT,
        uri: http::Uri::from_static("/bucket/copied.bin"),
        headers: http::HeaderMap::new(),
        extensions: http::Extensions::new(),
        credentials: Some(s3s::auth::Credentials {
            access_key: "key".into(),
            secret_key: "secret".into(),
        }),
        region: None,
        service: None,
        trailing_headers: None,
    };
    // Reserve unrelated live in-flight staging bytes from another request before
    // running the zero-copy part clone to verify copy_part never consumes them.
    let unrelated_live_staging = 200_000u64;
    gw.state.quota.reserve(unrelated_live_staging).unwrap();
    assert_eq!(gw.state.quota.inflight(), unrelated_live_staging);
    assert_eq!(gw.state.quota.durable(), crate::multipart::SESSION_CHARGE);

    crate::authenticate_in_process(&gw, &mut copy_req, "bucket", "s3:PutObject")
        .await
        .unwrap();
    let copy_out = copy_part(&gw, copy_req).await.unwrap().output;
    let part_result = copy_out.copy_part_result.expect("copy_part_result");
    assert_eq!(
        storage.get_range_calls.load(Ordering::Relaxed),
        0,
        "whole-object UploadPartCopy must clone without reading source payload"
    );
    let expected_durable =
        crate::multipart::SESSION_CHARGE + crate::multipart::PART_CHARGE + payload.len() as u64;
    assert_eq!(
        gw.state.quota.inflight(),
        unrelated_live_staging,
        "zero-copy UploadPartCopy must not consume unrelated live staging quota"
    );
    assert_eq!(gw.state.quota.durable(), expected_durable);
    assert_eq!(
        gw.state.quota.used(),
        expected_durable + unrelated_live_staging
    );
    assert!(crate::multipart::session::reconcile_durable_quota(
        &gw.state
    ));
    assert_eq!(gw.state.quota.inflight(), unrelated_live_staging);
    assert_eq!(gw.state.quota.durable(), expected_durable);
    gw.state.quota.release(unrelated_live_staging);
    assert_eq!(gw.state.quota.inflight(), 0);
    assert_eq!(gw.state.quota.used(), expected_durable);

    let mut complete_req = S3Request {
        input: CompleteMultipartUploadInput::builder()
            .bucket("bucket".into())
            .key("copied.bin".into())
            .upload_id(upload_id)
            .multipart_upload(Some(CompletedMultipartUpload {
                parts: Some(vec![CompletedPart {
                    part_number: Some(1),
                    e_tag: part_result.e_tag,
                    ..Default::default()
                }]),
            }))
            .build()
            .unwrap(),
        method: http::Method::POST,
        uri: http::Uri::from_static("/bucket/copied.bin"),
        headers: http::HeaderMap::new(),
        extensions: http::Extensions::new(),
        credentials: Some(s3s::auth::Credentials {
            access_key: "key".into(),
            secret_key: "secret".into(),
        }),
        region: None,
        service: None,
        trailing_headers: None,
    };
    crate::authenticate_in_process(&gw, &mut complete_req, "bucket", "s3:PutObject")
        .await
        .unwrap();
    crate::multipart::complete(&gw, complete_req).await.unwrap();
    assert_eq!(storage.get_range_calls.load(Ordering::Relaxed), 0);

    let copied_obj = storage
        .head_object(model::DatasetId(1), "copied.bin")
        .unwrap();
    let mut round_trip = Vec::new();
    storage
        .get_range(&copied_obj, 0, copied_obj.size, &mut round_trip)
        .unwrap();
    assert_eq!(round_trip, payload);
}
