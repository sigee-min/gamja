use super::resolve;
use crate::{
    blob::head_object_reply,
    server::Gateway,
    wire::{Error, Reply, Result},
};

pub(super) struct GetManifestCommand {
    pub(super) repo: String,
    pub(super) reference: String,
    pub(super) headers: http::HeaderMap,
    pub(super) head: bool,
}

impl GetManifestCommand {
    pub(super) async fn execute(self, gateway: &Gateway) -> Result<Reply> {
        let repo = self.repo;
        let reference = self.reference;
        let record = gateway
            .work(move |state| resolve(&state, &repo, &reference))
            .await?;
        validate_accept_header(&self.headers, &record.media)?;

        let key = record.key.clone();
        if !self.head {
            let opened = gateway.open_object(key).await?;
            if opened.read.object.size != record.size {
                return Err(Error::new(500, "UNKNOWN", "manifest size mismatch"));
            }
            return gateway.owned_object_reply(opened, record.media, record.digest, None);
        }

        let object = gateway
            .work(move |state| {
                state
                    .objects
                    .head_object(state.config.dataset, &key)
                    .map_err(Into::into)
            })
            .await?;
        if object.size != record.size {
            return Err(Error::new(500, "UNKNOWN", "manifest size mismatch"));
        }
        Ok(head_object_reply(
            object.size,
            &record.media,
            &record.digest,
            None,
        ))
    }
}

fn validate_accept_header(headers: &http::HeaderMap, media: &str) -> Result<()> {
    let Some(accept) = headers.get("accept") else {
        return Ok(());
    };
    let accept = accept.to_str().map_err(|_| Error::invalid_manifest())?;
    let acceptable = accept.split(',').any(|value| {
        let value = value.split_once(';').map_or(value, |(head, _)| head).trim();
        value == "*/*" || value == media || value == "application/*"
    });
    if !acceptable {
        return Err(Error::new(
            406,
            "MANIFEST_UNKNOWN",
            "manifest media type not acceptable",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{manifest::Record, storage, wire};
    use contracts::test_support::MemObjects;
    use http::{HeaderMap, HeaderValue, Method};
    use http_body_util::BodyExt;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    // Exercise both consumers of the shared HEAD reply before HTTP's own HEAD body suppression.
    // A denied stream reservation must reject nonempty GETs but never interfere with HEADs.
    fn head_reply_fixture() -> (Gateway, Arc<MemObjects>, Arc<AtomicBool>) {
        let objects = Arc::new(MemObjects::new());
        let allow_stream = Arc::new(AtomicBool::new(false));
        let allow = allow_stream.clone();
        let mut state = crate::server::test_state();
        state.objects = objects.clone();
        state.config.memory_reserve = Some(Arc::new(move |_| {
            if allow.load(Ordering::Relaxed) {
                Ok(Box::new(()))
            } else {
                Err(model::Error::ResourceExhausted("test stream budget".into()))
            }
        }));
        (
            Gateway {
                state: Arc::new(state),
            },
            objects,
            allow_stream,
        )
    }

    fn range_headers(range: Option<&'static str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(range) = range {
            headers.insert("range", HeaderValue::from_static(range));
        }
        headers
    }

    #[tokio::test]
    async fn blob_head_reply_preserves_range_headers_without_streaming() {
        let (gateway, objects, allow_stream) = head_reply_fixture();
        let dataset = gateway.state.config.dataset;
        crate::storage::repos::tests::legacy(&gateway.state, "repo");
        let digest = wire::sha(b"abcdefg");
        let empty_digest = wire::sha(b"");
        objects
            .put_bytes(dataset, &wire::blob_key("repo", &digest), b"abcdefg")
            .unwrap();
        objects
            .put_bytes(dataset, &wire::blob_key("repo", &empty_digest), b"")
            .unwrap();
        let blob = |method, digest: &str, headers| {
            gateway.blob("repo".into(), digest.into(), method, headers)
        };

        for (digest, range, status, content_range, expected) in [
            (&digest, None, 200, None, &b"abcdefg"[..]),
            (
                &digest,
                Some("bytes=2-4"),
                206,
                Some("bytes 2-4/7"),
                &b"cde"[..],
            ),
            (
                &digest,
                Some("bytes=5-"),
                206,
                Some("bytes 5-6/7"),
                &b"fg"[..],
            ),
            (
                &digest,
                Some("bytes=-2"),
                206,
                Some("bytes 5-6/7"),
                &b"fg"[..],
            ),
            (
                &digest,
                Some("bytes=6-99"),
                206,
                Some("bytes 6-6/7"),
                &b"g"[..],
            ),
            (
                &digest,
                Some("bytes=-99"),
                206,
                Some("bytes 0-6/7"),
                &b"abcdefg"[..],
            ),
            (&empty_digest, None, 200, None, &b""[..]),
        ] {
            allow_stream.store(false, Ordering::Relaxed);
            let head = blob(Method::HEAD, digest, range_headers(range))
                .await
                .unwrap();
            assert_eq!(head.status(), status);
            assert_eq!(head.headers()["content-type"], "application/octet-stream");
            assert_eq!(head.headers()["docker-content-digest"], digest.as_str());
            assert_eq!(head.headers()["content-length"], expected.len().to_string());
            assert_eq!(head.headers()["accept-ranges"], "bytes");
            assert_eq!(
                head.headers()
                    .get("content-range")
                    .map(|value| value.to_str().unwrap()),
                content_range,
            );
            let head_headers = head.headers().clone();
            assert!(
                head.into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );

            if !expected.is_empty() {
                let error = blob(Method::GET, digest, range_headers(range))
                    .await
                    .unwrap_err();
                assert_eq!(error.status, 429);
            }
            allow_stream.store(true, Ordering::Relaxed);
            let get = blob(Method::GET, digest, range_headers(range))
                .await
                .unwrap();
            assert_eq!(get.status(), status);
            assert_eq!(get.headers(), &head_headers);
            assert_eq!(
                get.into_body().collect().await.unwrap().to_bytes(),
                expected
            );
        }

        allow_stream.store(false, Ordering::Relaxed);
        for (digest, range, expected) in [
            (&digest, "bytes=7-", "bytes */7"),
            (&digest, "bytes=4-3", "bytes */7"),
            (&digest, "bytes=0-1,3-4", "bytes */7"),
            (&empty_digest, "bytes=0-", "bytes */0"),
        ] {
            for method in [Method::HEAD, Method::GET] {
                let error = blob(method, digest, range_headers(Some(range)))
                    .await
                    .unwrap_err();
                assert_eq!(error.status, 416);
                assert_eq!(error.response().headers()["content-range"], expected);
            }
        }
        let mut ambiguous = range_headers(Some("bytes=0-1"));
        ambiguous.append("range", HeaderValue::from_static("bytes=2-3"));
        for method in [Method::HEAD, Method::GET] {
            let error = blob(method, &digest, ambiguous.clone()).await.unwrap_err();
            assert_eq!(error.status, 416);
        }
        let missing = format!("sha256:{}", "c".repeat(64));
        for method in [Method::HEAD, Method::GET] {
            let error = blob(method, &missing, HeaderMap::new()).await.unwrap_err();
            assert_eq!((error.status, error.code), (404, "BLOB_UNKNOWN"));
        }
    }

    #[tokio::test]
    async fn manifest_head_reply_preserves_headers_and_metadata_checks_without_streaming() {
        let (gateway, objects, allow_stream) = head_reply_fixture();
        let dataset = gateway.state.config.dataset;
        let digest = format!("sha256:{}", "d".repeat(64));
        let key = wire::manifest_key("repo", &digest);
        let media = "application/vnd.oci.image.manifest.v1+json";
        let payload = br#"{"schemaVersion":2}"#;
        objects.put_bytes(dataset, &key, payload).unwrap();
        let record = Record {
            digest: digest.clone(),
            key: key.clone(),
            media: media.into(),
            size: payload.len() as u64,
            incarnation: "test".into(),
            subject: None,
            artifact_type: None,
            annotations: Default::default(),
            pushed_at_secs: 0,
        };
        storage::seed_manifest(&gateway.state, "repo", Some("latest"), &record).unwrap();
        let command = |head, reference: &str, accept| {
            // Manifest reads deliberately ignore Range as before.
            let mut headers = range_headers(Some("bytes=0-1"));
            headers.insert("accept", HeaderValue::from_static(accept));
            GetManifestCommand {
                repo: "repo".into(),
                reference: reference.into(),
                headers,
                head,
            }
        };
        for reference in ["latest", digest.as_str()] {
            allow_stream.store(false, Ordering::Relaxed);
            let head = command(true, reference, media)
                .execute(&gateway)
                .await
                .unwrap();
            assert_eq!(head.status(), 200);
            assert_eq!(head.headers()["content-type"], media);
            assert_eq!(head.headers()["content-length"], payload.len().to_string());
            assert_eq!(head.headers()["docker-content-digest"], digest.as_str());
            assert_eq!(head.headers()["accept-ranges"], "bytes");
            assert!(!head.headers().contains_key("content-range"));
            let head_headers = head.headers().clone();
            assert!(
                head.into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
            let denied = command(false, reference, media)
                .execute(&gateway)
                .await
                .unwrap_err();
            assert_eq!(denied.status, 429);
            allow_stream.store(true, Ordering::Relaxed);
            let get = command(false, reference, media)
                .execute(&gateway)
                .await
                .unwrap();
            assert_eq!(get.status(), 200);
            assert_eq!(get.headers(), &head_headers);
            assert_eq!(
                get.into_body().collect().await.unwrap().to_bytes(),
                &payload[..]
            );
        }
        allow_stream.store(false, Ordering::Relaxed);
        for head in [true, false] {
            let rejected = command(head, "latest", "text/plain")
                .execute(&gateway)
                .await
                .unwrap_err();
            assert_eq!(rejected.status, 406);
            let missing = command(head, "missing", media)
                .execute(&gateway)
                .await
                .unwrap_err();
            assert_eq!((missing.status, missing.code), (404, "MANIFEST_UNKNOWN"));
        }
        // Metadata mismatch is rejected before trying to stream, even with memory unavailable.
        objects.put_bytes(dataset, &key, b"short").unwrap();
        for head in [true, false] {
            let error = command(head, "latest", media)
                .execute(&gateway)
                .await
                .unwrap_err();
            assert_eq!(error.status, 500);
            assert_eq!(error.message, "manifest size mismatch");
        }
    }

    #[test]
    fn validate_accept_header_handles_wildcards_and_rejects_mismatch() {
        let mut headers = http::HeaderMap::new();
        assert!(
            validate_accept_header(&headers, "application/vnd.oci.image.manifest.v1+json").is_ok()
        );

        headers.insert(
            "accept",
            http::HeaderValue::from_static(
                "text/plain, application/vnd.oci.image.manifest.v1+json;q=0.9",
            ),
        );
        assert!(
            validate_accept_header(&headers, "application/vnd.oci.image.manifest.v1+json").is_ok()
        );

        headers.insert("accept", http::HeaderValue::from_static("text/plain"));
        let err = validate_accept_header(&headers, "application/vnd.oci.image.manifest.v1+json")
            .unwrap_err();
        assert_eq!(err.status, 406);
    }
}
