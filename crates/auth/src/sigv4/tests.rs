use super::*;

const AK: &str = "AKIAEXAMPLE123";
const SK: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const NOW: u64 = 1_700_000_000;
const AMZ_DATE: &str = "20231114T221320Z";

fn signed_headers(svc: &str, method: &str, path: &str, query: &str, body: &[u8]) -> HeaderMap {
    let hash = sha256_hex(body);
    let auth = sign_v4(
        SigV4Credentials {
            access_key: AK,
            secret_key: SK,
            region: "us-east-1",
            service: svc,
        },
        method,
        path,
        query,
        &[
            ("host", "127.0.0.1:8000"),
            (contracts::headers::amz::CONTENT_SHA256, &hash),
            (contracts::headers::amz::DATE, AMZ_DATE),
        ],
        AMZ_DATE,
        &hash,
    );
    let mut map = HeaderMap::new();
    for (k, v) in [
        ("host", "127.0.0.1:8000"),
        (contracts::headers::amz::CONTENT_SHA256, hash.as_str()),
        (contracts::headers::amz::DATE, AMZ_DATE),
        ("authorization", auth.as_str()),
    ] {
        map.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    map
}

fn req<'a>(
    method: &'a str,
    path: &'a str,
    query: &'a str,
    headers: &'a HeaderMap,
    body: &'a [u8],
) -> SigV4Request<'a> {
    SigV4Request {
        method,
        path,
        query,
        headers,
        body,
    }
}

#[test]
fn verifies_services_and_enforces_skew_digest_headers_and_signature() {
    let s3_v = SigV4Verifier::new("us-east-1", &["s3"], 300);
    let tbl_v = SigV4Verifier::new("us-east-1", &["dynamodb", "gamjavector"], 300);

    let s3_h = signed_headers(
        "s3",
        "PUT",
        "/bucket/my file.txt",
        "partNumber=1&uploadId=abc",
        b"hello",
    );
    let s3_r = req(
        "PUT",
        "/bucket/my file.txt",
        "uploadId=abc&partNumber=1",
        &s3_h,
        b"hello",
    );
    let ok = s3_v.verify_at(SK, s3_r, NOW).unwrap();
    assert_eq!((ok.access_key.as_str(), ok.service.as_str()), (AK, "s3"));
    assert_eq!(
        tbl_v.verify_at(SK, s3_r, NOW).unwrap_err().kind,
        SigV4ErrorKind::InvalidScope
    );

    for (svc, path, body) in [
        ("dynamodb", "/", br#"{"TableName":"t"}"#.as_slice()),
        (
            "gamjavector",
            "/v1/tables/t/vectors/query",
            b"{}".as_slice(),
        ),
    ] {
        let h = signed_headers(svc, "POST", path, "", body);
        assert!(
            tbl_v
                .verify_at(SK, req("POST", path, "", &h, body), NOW)
                .is_ok()
        );
    }

    let body = br#"{"TableName":"items"}"#;
    let h = signed_headers("dynamodb", "POST", "/", "", body);
    let mut bad_signed = h.clone();
    bad_signed.insert(
        "authorization",
        format!("AWS4-HMAC-SHA256 Credential={AK}/20231114/us-east-1/dynamodb/aws4_request, SignedHeaders=x-amz-date, Signature={}", "00".repeat(32))
            .parse()
            .unwrap(),
    );
    for (sk, hdrs, b, ts, expected) in [
        (
            SK,
            &h,
            body.as_slice(),
            NOW + 301,
            SigV4ErrorKind::ClockSkewExceeded,
        ),
        (
            SK,
            &h,
            br#"{"TableName":"evil"}"#.as_slice(),
            NOW,
            SigV4ErrorKind::PayloadDigestMismatch,
        ),
        (
            "wrong-secret",
            &h,
            body.as_slice(),
            NOW,
            SigV4ErrorKind::SignatureMismatch,
        ),
        (
            SK,
            &bad_signed,
            body.as_slice(),
            NOW,
            SigV4ErrorKind::MalformedAuthorization,
        ),
    ] {
        assert_eq!(
            tbl_v
                .verify_at(sk, req("POST", "/", "", hdrs, b), ts)
                .unwrap_err()
                .kind,
            expected
        );
    }
}

#[test]
fn presign_v4_matches_aws_official_s3_vector_and_handles_sts_sorting_and_encoding() {
    // Official AWS S3 SigV4 query presign test vector.
    let aws_url = presign_v4(SigV4PresignRequest {
        credentials: SigV4Credentials {
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            service: "s3",
        },
        session_token: None,
        method: "GET",
        endpoint: "https://examplebucket.s3.amazonaws.com",
        path: "/test.txt",
        extra_query: &[],
        extra_headers: &[],
        amz_date: "20130524T000000Z",
        expires_secs: 86_400,
    })
    .unwrap();
    assert_eq!(
        aws_url,
        "https://examplebucket.s3.amazonaws.com/test.txt?\
        X-Amz-Algorithm=AWS4-HMAC-SHA256&\
        X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&\
        X-Amz-Date=20130524T000000Z&\
        X-Amz-Expires=86400&\
        X-Amz-SignedHeaders=host&\
        X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
    );

    // Default :443 port normalizes to identical host & signature.
    let aws_url_443 = presign_v4(SigV4PresignRequest {
        credentials: SigV4Credentials {
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            service: "s3",
        },
        session_token: None,
        method: "GET",
        endpoint: "https://examplebucket.s3.amazonaws.com:443/",
        path: "/test.txt",
        extra_query: &[],
        extra_headers: &[],
        amz_date: "20130524T000000Z",
        expires_secs: 86_400,
    })
    .unwrap();
    assert_eq!(aws_url_443, aws_url);

    // STS session token + non-default port + special characters + extra query + extra header.
    let sts_url = presign_v4(SigV4PresignRequest {
        credentials: SigV4Credentials {
            access_key: "ASIATESTKEY123",
            secret_key: SK,
            region: "us-east-1",
            service: "s3",
        },
        session_token: Some("tok+/=123"),
        method: "put",
        endpoint: "http://127.0.0.1:9000",
        path: "/bucket-a/dir/my file+100%.txt",
        extra_query: &[("z-param", "val 1"), ("a-param", "hello/world")],
        extra_headers: &[("Content-Type", "  text/plain ; charset=utf-8  ")],
        amz_date: AMZ_DATE,
        expires_secs: 300,
    })
    .unwrap();
    let parsed = url::Url::parse(&sts_url).unwrap();
    assert_eq!(parsed.path(), "/bucket-a/dir/my%20file%2B100%25.txt");
    let raw_q = parsed.query().unwrap();
    let (signed_q, sig_hex) = raw_q.rsplit_once("&X-Amz-Signature=").unwrap();
    assert_eq!(sig_hex.len(), 64);
    assert!(signed_q.contains("X-Amz-Security-Token=tok%2B%2F%3D123"));
    assert!(signed_q.contains("X-Amz-SignedHeaders=content-type%3Bhost"));
    assert!(signed_q.starts_with(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&\
         X-Amz-Credential=ASIATESTKEY123%2F20231114%2Fus-east-1%2Fs3%2Faws4_request&\
         X-Amz-Date=20231114T221320Z&\
         X-Amz-Expires=300&\
         X-Amz-Security-Token=tok%2B%2F%3D123&\
         X-Amz-SignedHeaders=content-type%3Bhost&\
         a-param=hello%2Fworld&\
         z-param=val%201"
    ));

    // Independently verify signature against AWS SigV4 spec.
    let expected_canon = format!(
        "PUT\n/bucket-a/dir/my%20file%2B100%25.txt\n{signed_q}\n\
         content-type:text/plain ; charset=utf-8\nhost:127.0.0.1:9000\n\n\
         content-type;host\nUNSIGNED-PAYLOAD"
    );
    let expected_sts = format!(
        "AWS4-HMAC-SHA256\n{AMZ_DATE}\n20231114/us-east-1/s3/aws4_request\n{}",
        sha256_hex(expected_canon.as_bytes())
    );
    let k_signing = derive_signing_key(SK, "20231114", "us-east-1", "s3");
    let expected_sig = model::hex::encode(&model::crypto::hmac_sha256(
        &*k_signing,
        expected_sts.as_bytes(),
    ));
    assert_eq!(sig_hex, expected_sig);

    // IPv6 host + endpoint path prefix.
    let ipv6_url = presign_v4(SigV4PresignRequest {
        credentials: SigV4Credentials {
            access_key: AK,
            secret_key: SK,
            region: "us-east-1",
            service: "s3",
        },
        session_token: None,
        method: "GET",
        endpoint: "http://[::1]:9000/s3/",
        path: "/bucket-a/obj",
        extra_query: &[],
        extra_headers: &[],
        amz_date: AMZ_DATE,
        expires_secs: 60,
    })
    .unwrap();
    assert!(ipv6_url.starts_with("http://[::1]:9000/s3/bucket-a/obj?"));
}


fn gen_http_header_val(rng: &mut contracts::test_support::PropRng) -> String {
    const TOKENS: &[&str] = &[
        "",
        " ",
        "  ",
        "\t",
        "alpha",
        "beta-1",
        "val=42",
        "text/plain",
        "charset=utf-8",
        "x,y;z",
    ];
    let count = rng.gen_range(6);
    let mut out = String::new();
    for _ in 0..count {
        out.push_str(TOKENS[rng.gen_range(TOKENS.len())]);
    }
    out
}

fn gen_query_part(rng: &mut contracts::test_support::PropRng) -> String {
    const PIECES: &[&str] = &[
        "a",
        "b",
        "prefix",
        "partNumber",
        "val 1",
        "hello%20world",
        "c%2fd",
        "c%2Fd",
        "a+b",
        "100%25",
        "%ZZ",
        "tilde~1_2-3.4",
        "한글",
        "",
    ];
    let k = PIECES[rng.gen_range(PIECES.len() - 1)];
    let v = PIECES[rng.gen_range(PIECES.len())];
    if v.is_empty() && rng.next_bool() {
        k.to_owned()
    } else {
        format!("{k}={v}")
    }
}

#[test]
fn prop_sigv4_canonicalization_idempotence_order_invariance_and_roundtrip_verify() {
    use contracts::test_support::run_prop;

    const METHODS: &[&str] = &["GET", "PUT", "POST", "DELETE", "HEAD"];
    const SERVICES: &[&str] = &["s3", "dynamodb", "gamjavector"];

    run_prop(
        "prop_sigv4_canonicalization_idempotence_order_invariance_and_roundtrip_verify",
        140,
        0x5164_0001,
        |rng, _| {
            // 1. URI canonicalization is idempotent and always rooted at '/'.
            let raw_path = rng.path_edge_string(6);
            let canon_p1 = canonical_uri(&raw_path);
            let canon_p2 = canonical_uri(&canon_p1);
            assert!(canon_p1.starts_with('/'));
            assert_eq!(canon_p1, canon_p2);

            // 2. Query canonicalization is idempotent and invariant to parameter permutation.
            let q_count = rng.gen_range(7);
            let mut q_parts: Vec<String> = (0..q_count).map(|_| gen_query_part(rng)).collect();
            let q1 = q_parts.join("&");
            rng.shuffle(&mut q_parts);
            let q2 = q_parts.join("&");
            let cq1 = canonical_query(&q1);
            let cq2 = canonical_query(&q2);
            assert_eq!(cq1, cq2);
            assert_eq!(canonical_query(&cq1), cq1);

            // 3. Header value normalization is idempotent and collapses runs of whitespace.
            let raw_hdr = gen_http_header_val(rng);
            let norm1 = normalize_header_value(&raw_hdr);
            let norm2 = normalize_header_value(&norm1);
            assert_eq!(norm1, norm2);
            assert!(!norm1.starts_with(' ') && !norm1.ends_with(' ') && !norm1.contains("  "));

            // 4. Timestamp formatting & parsing round-trip across [1970, 2099].
            let ts = rng.gen_range_u64(0, 4_102_444_799);
            let amz_date = model::time::format_amz_date(ts);
            assert_eq!(parse_amz_date(&amz_date, &amz_date[..8]).unwrap(), ts);

            // 5. End-to-end SigV4 sign + verify determinism across permuted query & header order.
            let method = METHODS[rng.gen_range(METHODS.len())];
            let service = SERVICES[rng.gen_range(SERVICES.len())];
            let body = rng.bytes(128);
            let body_hash = sha256_hex(&body);
            let extra_val = gen_http_header_val(rng);

            let hdr_list_a = [
                ("Host", "127.0.0.1:8000"),
                ("x-amz-date", amz_date.as_str()),
                ("X-Amz-Content-Sha256", body_hash.as_str()),
                ("X-Custom-Meta", extra_val.as_str()),
            ];
            let hdr_list_b = [
                ("x-custom-meta", extra_val.as_str()),
                ("x-amz-content-sha256", body_hash.as_str()),
                ("host", "127.0.0.1:8000"),
                ("X-Amz-Date", amz_date.as_str()),
            ];
            let creds = SigV4Credentials {
                access_key: AK,
                secret_key: SK,
                region: "us-east-1",
                service,
            };
            let auth_a = sign_v4(
                creds,
                method,
                &raw_path,
                &q1,
                &hdr_list_a,
                &amz_date,
                &body_hash,
            );
            let auth_b = sign_v4(
                creds,
                method,
                &raw_path,
                &q2,
                &hdr_list_b,
                &amz_date,
                &body_hash,
            );
            assert_eq!(auth_a, auth_b);

            let mut map = HeaderMap::new();
            map.insert("host", "127.0.0.1:8000".parse().unwrap());
            map.insert(contracts::headers::amz::DATE, amz_date.parse().unwrap());
            map.insert(
                contracts::headers::amz::CONTENT_SHA256,
                body_hash.parse().unwrap(),
            );
            map.insert(
                "x-custom-meta",
                http::HeaderValue::from_str(&extra_val).unwrap(),
            );
            map.insert("authorization", auth_a.parse().unwrap());

            let verifier = SigV4Verifier::new("us-east-1", SERVICES, 300);
            let verified = verifier
                .verify_at(SK, req(method, &raw_path, &q2, &map, &body), ts)
                .unwrap();
            assert_eq!(verified.access_key, AK);
            assert_eq!(verified.service, service);
            assert_eq!(verified.epoch_secs, ts);

            // Mutating the last hex char of Signature must always fail with SignatureMismatch.
            let mut tampered = auth_a;
            let last = tampered.pop().unwrap();
            tampered.push(if last == '0' { '1' } else { '0' });
            map.insert("authorization", tampered.parse().unwrap());
            assert_eq!(
                verifier
                    .verify_at(SK, req(method, &raw_path, &q2, &map, &body), ts)
                    .unwrap_err()
                    .kind,
                SigV4ErrorKind::SignatureMismatch
            );

            // 6. Presigned URL generation is deterministic under query permutation.
            let mut extra_q: Vec<(String, String)> = (0..rng.gen_range(4))
                .map(|i| (format!("k{i}"), rng.utf8_edge_string(3)))
                .collect();
            let q_ref_a: Vec<(&str, &str)> = extra_q
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let url_a = presign_v4(SigV4PresignRequest {
                credentials: creds,
                session_token: rng.next_bool().then_some("sts+tok/=="),
                method,
                endpoint: "https://s3.example.test:443",
                path: &raw_path,
                extra_query: &q_ref_a,
                extra_headers: &[("X-Meta-One", extra_val.as_str()), ("X-Meta-Empty", "")],
                amz_date: &amz_date,
                expires_secs: 1 + rng.gen_range_u64(0, MAX_PRESIGN_EXPIRES_SECS - 1),
            })
            .unwrap();
            rng.shuffle(&mut extra_q);
            let q_ref_b: Vec<(&str, &str)> = extra_q
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let expires = url::Url::parse(&url_a)
                .unwrap()
                .query_pairs()
                .find(|(k, _)| k == "X-Amz-Expires")
                .unwrap()
                .1
                .parse::<u64>()
                .unwrap();
            let has_tok = url_a.contains("X-Amz-Security-Token=");
            let url_b = presign_v4(SigV4PresignRequest {
                credentials: creds,
                session_token: has_tok.then_some("sts+tok/=="),
                method,
                endpoint: "https://s3.example.test",
                path: &raw_path,
                extra_query: &q_ref_b,
                extra_headers: &[("x-meta-empty", "   "), ("x-meta-one", extra_val.as_str())],
                amz_date: &amz_date,
                expires_secs: expires,
            })
            .unwrap();
            assert_eq!(url_a, url_b);
        },
    );
}

#[test]
fn sigv4_debug_redacts_secret_key_session_token_and_auth_headers() {
    let creds = SigV4Credentials {
        access_key: AK,
        secret_key: SK,
        region: "us-east-1",
        service: "s3",
    };
    let creds_dbg = format!("{creds:?}");
    assert!(creds_dbg.contains(AK));
    assert!(creds_dbg.contains("[REDACTED]"));
    assert!(!creds_dbg.contains(SK));

    let session_tok = "sts-session-secret-token-xyz";
    let presign_req = SigV4PresignRequest {
        credentials: creds,
        session_token: Some(session_tok),
        method: "GET",
        endpoint: "https://s3.example.test",
        path: "/bucket/key",
        extra_query: &[],
        extra_headers: &[],
        amz_date: AMZ_DATE,
        expires_secs: 60,
    };
    let presign_dbg = format!("{presign_req:?}");
    assert!(presign_dbg.contains("[REDACTED]"));
    assert!(!presign_dbg.contains(SK));
    assert!(!presign_dbg.contains(session_tok));

    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        contracts::headers::amz::SECURITY_TOKEN,
        session_tok.parse().unwrap(),
    );
    let sig_req = req("POST", "/secret-op", "", &hdrs, b"sensitive-body");
    let req_dbg = format!("{sig_req:?}");
    assert!(!req_dbg.contains(session_tok));
    assert!(!req_dbg.contains("sensitive-body"));
}

#[test]
fn verification_failures_split_into_malformed_input_and_denial() {
    use model::ErrorKind;
    let cases = [
        (
            SigV4ErrorKind::MissingAuthorization,
            ErrorKind::Unauthorized,
        ),
        (SigV4ErrorKind::ClockSkewExceeded, ErrorKind::Unauthorized),
        (SigV4ErrorKind::SignatureMismatch, ErrorKind::Unauthorized),
        (SigV4ErrorKind::InvalidHeader, ErrorKind::InvalidArgument),
        (
            SigV4ErrorKind::MalformedAuthorization,
            ErrorKind::InvalidArgument,
        ),
        (SigV4ErrorKind::InvalidScope, ErrorKind::InvalidArgument),
        (SigV4ErrorKind::MissingDate, ErrorKind::InvalidArgument),
        (SigV4ErrorKind::InvalidDate, ErrorKind::InvalidArgument),
        (
            SigV4ErrorKind::PayloadDigestMismatch,
            ErrorKind::InvalidArgument,
        ),
        (
            SigV4ErrorKind::MissingSignedHeader,
            ErrorKind::InvalidArgument,
        ),
    ];
    for (kind, expected) in cases {
        assert_eq!(kind.error_kind(), expected, "{kind:?}");
        let error = model::Error::from(SigV4Error::new(kind, "detail"));
        assert_eq!(error.kind(), expected, "{kind:?}");
        if expected == ErrorKind::InvalidArgument {
            assert_eq!(error.message(), Some("detail"));
        }
    }
}

#[test]
fn sigv4_verifies_h2_authority_normalized_host_with_h1_parity() {
    let verifier = SigV4Verifier::new("us-east-1", &["s3"], 300);
    let body = b"h2-payload";
    let h1_headers = signed_headers("s3", "PUT", "/bucket/object.bin", "", body);

    // Simulate an HTTP/2 request where the client sent `:authority` and omitted `Host`:
    // before normalization SigV4 rejects missing signed `host` header; after inserting
    // `Host` from `:authority`, verification succeeds identically to HTTP/1.1.
    let mut h2_headers = h1_headers.clone();
    let authority = h2_headers
        .remove(http::header::HOST)
        .expect("signed_headers includes host");
    let err = verifier
        .verify_at(
            SK,
            req("PUT", "/bucket/object.bin", "", &h2_headers, body),
            NOW,
        )
        .unwrap_err();
    assert_eq!(err.kind, SigV4ErrorKind::MissingSignedHeader);

    h2_headers.insert(http::header::HOST, authority);
    let verified_h2 = verifier
        .verify_at(
            SK,
            req("PUT", "/bucket/object.bin", "", &h2_headers, body),
            NOW,
        )
        .expect("normalized H2 request should verify identically to H1.1");
    let verified_h1 = verifier
        .verify_at(
            SK,
            req("PUT", "/bucket/object.bin", "", &h1_headers, body),
            NOW,
        )
        .unwrap();
    assert_eq!(verified_h2.access_key, verified_h1.access_key);
    assert_eq!(verified_h2.service, verified_h1.service);
    assert_eq!(verified_h2.region, verified_h1.region);
    assert_eq!(verified_h2.epoch_secs, verified_h1.epoch_secs);
}

#[test]
fn repeated_control_headers_are_rejected_before_grouping() {
    let verifier = SigV4Verifier::new("us-east-1", &["s3"], 300);
    for name in [
        "authorization",
        contracts::headers::amz::DATE,
        contracts::headers::amz::CONTENT_SHA256,
    ] {
        let mut headers = signed_headers("s3", "GET", "/", "", &[]);
        let duplicate = headers[name].clone();
        headers.append(name, duplicate);
        assert_eq!(
            verifier
                .verify_at(SK, req("GET", "/", "", &headers, &[]), NOW)
                .unwrap_err()
                .kind,
            SigV4ErrorKind::InvalidHeader
        );
    }
}

#[test]
fn malformed_scopes_fail_closed_for_header_and_presigned_verification() {
    let verifier = SigV4Verifier::new("us-east-1", &["s3"], 300);
    let base_headers = signed_headers("s3", "GET", "/", "", &[]);
    let sig_hex = "00".repeat(32);

    for bad_scope in [
        "AK/20231114/s3/aws4_request",
        "AK/20231114/us-east-1/s3/aws4_request/extra",
        "AK/20231114//s3/aws4_request",
        "AK//us-east-1/s3/aws4_request",
        "/20231114/us-east-1/s3/aws4_request",
        "AK/20231114/us-east-1//aws4_request",
        "AK/20231114/us-east-1/s3/wrong",
    ] {
        let mut h = base_headers.clone();
        h.insert(
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={bad_scope}, SignedHeaders=host;x-amz-date, Signature={sig_hex}"
            )
            .parse()
            .unwrap(),
        );
        assert_eq!(
            verifier
                .parse_and_validate_at(req("GET", "/", "", &h, &[]), NOW)
                .unwrap_err()
                .kind,
            SigV4ErrorKind::InvalidScope,
            "header scope {bad_scope:?} must fail with InvalidScope"
        );

        let query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={bad_scope}&X-Amz-Date={AMZ_DATE}&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature={sig_hex}"
        );
        let mut presign_headers = HeaderMap::new();
        presign_headers.insert("host", "127.0.0.1:8000".parse().unwrap());
        assert_eq!(
            verifier
                .parse_and_validate_presigned_at(
                    SigV4PresignedRequest {
                        method: "GET",
                        path: "/",
                        query: &query,
                        headers: &presign_headers,
                        max_expires_secs: 60,
                        allowed_payload_hashes: &[UNSIGNED_PAYLOAD],
                    },
                    NOW,
                )
                .unwrap_err()
                .kind,
            SigV4ErrorKind::InvalidScope,
            "presigned scope {bad_scope:?} must fail with InvalidScope"
        );
    }

    let mut dup_cred = base_headers.clone();
    dup_cred.insert(
        "authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={AK}/20231114/us-east-1/s3/aws4_request, Credential={AK}/20231114/us-east-1/s3/aws4_request, SignedHeaders=host, Signature={sig_hex}"
        )
        .parse()
        .unwrap(),
    );
    assert_eq!(
        verifier
            .parse_and_validate_at(req("GET", "/", "", &dup_cred, &[]), NOW)
            .unwrap_err()
            .kind,
        SigV4ErrorKind::MalformedAuthorization
    );
}

