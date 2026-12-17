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
fn canonicalization_dates_whitespace_and_string_to_sign() {
    assert_eq!(canonical_uri(""), "/");
    assert_eq!(canonical_uri("/bucket/a b/c%2fd"), "/bucket/a%20b/c%2Fd");
    assert_eq!(
        canonical_query("b=2&a=hello%20world&a=1&flag"),
        "a=1&a=hello%20world&b=2&flag="
    );
    assert_eq!(
        parse_amz_date("20240229T000000Z", "20240229").unwrap(),
        1_709_164_800
    );
    for (raw, scope) in [
        ("20230229T000000Z", "20230229"),
        ("20231114\u{00e9}12345Z", "20231114"),
        ("2023111\u{00e9}T12345Z", "20231114"),
        ("20231114T1234\u{00e9}Z", "20231114"),
        ("한글날20231114Z", "20231114"),
        ("20231114T221320Z", "2023111\u{00e9}"),
    ] {
        assert_eq!(
            parse_amz_date(raw, scope).unwrap_err().kind,
            SigV4ErrorKind::InvalidDate
        );
    }
    for (raw, exp) in [
        ("", ""),
        ("   \t\n  ", ""),
        ("single", "single"),
        (
            "  alpha   beta\t\tgamma\n delta  ",
            "alpha beta gamma delta",
        ),
    ] {
        assert_eq!(normalize_header_value(raw), exp);
    }

    let body = b"payload-body";
    let hash = sha256_hex(body);
    let mut h = HeaderMap::new();
    h.insert("host", "127.0.0.1:8000".parse().unwrap());
    h.insert("x-amz-date", AMZ_DATE.parse().unwrap());
    h.insert("x-amz-content-sha256", hash.parse().unwrap());
    h.append("x-custom", "  first   val  ".parse().unwrap());
    h.append("x-custom", "\tsecond\tval ".parse().unwrap());

    let got = build_string_to_sign(
        req(
            "PUT",
            "/bucket/my file.txt",
            "b=2&a=hello%20world&a=1&flag",
            &h,
            body,
        ),
        &["X-Custom", "x-amz-date", "Host", "x-amz-content-sha256"],
        AMZ_DATE,
        "20231114",
        "us-east-1",
        "s3",
        &hash,
    )
    .unwrap();
    let canon = format!(
        "PUT\n/bucket/my%20file.txt\na=1&a=hello%20world&b=2&flag=\nhost:127.0.0.1:8000\nx-amz-content-sha256:{hash}\nx-amz-date:{AMZ_DATE}\nx-custom:first val,second val\n\nhost;x-amz-content-sha256;x-amz-date;x-custom\n{hash}"
    );
    assert_eq!(
        got,
        format!(
            "{SIGV4_ALGORITHM}\n{AMZ_DATE}\n20231114/us-east-1/s3/aws4_request\n{}",
            sha256_hex(canon.as_bytes())
        )
    );

    let root = build_string_to_sign(
        req("GET", "/", "", &h, &[]),
        &["host", "x-amz-date"],
        AMZ_DATE,
        "20231114",
        "us-east-1",
        "s3",
        &hash,
    )
    .unwrap();
    let rcanon =
        format!("GET\n/\n\nhost:127.0.0.1:8000\nx-amz-date:{AMZ_DATE}\n\nhost;x-amz-date\n{hash}");
    assert_eq!(
        root,
        format!(
            "{SIGV4_ALGORITHM}\n{AMZ_DATE}\n20231114/us-east-1/s3/aws4_request\n{}",
            sha256_hex(rcanon.as_bytes())
        )
    );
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

#[test]
fn format_amz_date_roundtrips_and_presign_v4_rejects_invalid_inputs() {
    for (ts, expected) in [
        (0u64, "19700101T000000Z"),
        (951_782_400, "20000229T000000Z"),
        (1_700_000_000, "20231114T221320Z"),
        (1_709_164_800, "20240229T000000Z"),
        (4_102_444_799, "20991231T235959Z"),
    ] {
        let formatted = model::time::format_amz_date(ts);
        assert_eq!(formatted, expected);
        assert_eq!(parse_amz_date(&formatted, &formatted[..8]).unwrap(), ts);
    }

    let base = SigV4PresignRequest {
        credentials: SigV4Credentials {
            access_key: AK,
            secret_key: SK,
            region: "us-east-1",
            service: "s3",
        },
        session_token: None,
        method: "GET",
        endpoint: "https://s3.example.test",
        path: "/bucket/key",
        extra_query: &[],
        extra_headers: &[],
        amz_date: AMZ_DATE,
        expires_secs: 300,
    };

    for bad in [
        SigV4PresignRequest {
            expires_secs: 0,
            ..base
        },
        SigV4PresignRequest {
            expires_secs: MAX_PRESIGN_EXPIRES_SECS + 1,
            ..base
        },
        SigV4PresignRequest {
            amz_date: "20230229T000000Z",
            ..base
        },
        SigV4PresignRequest {
            session_token: Some(""),
            ..base
        },
        SigV4PresignRequest {
            endpoint: "ftp://s3.example.test",
            ..base
        },
        SigV4PresignRequest {
            endpoint: "https://user@s3.example.test",
            ..base
        },
        SigV4PresignRequest {
            endpoint: "https://s3.example.test?foo=bar",
            ..base
        },
        SigV4PresignRequest { method: "", ..base },
        SigV4PresignRequest {
            extra_query: &[("X-Amz-Signature", "deadbeef")],
            ..base
        },
        SigV4PresignRequest {
            extra_headers: &[("bad header", "v")],
            ..base
        },
    ] {
        assert!(presign_v4(bad).is_err());
    }
}

fn dp_glob_oracle(pattern: &str, text: &str, ignore_ascii_case: bool) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            dp[i][j] = match p[i - 1] {
                '*' => dp[i - 1][j] || dp[i][j - 1],
                '?' => dp[i - 1][j - 1],
                c => {
                    let eq = if ignore_ascii_case {
                        c.eq_ignore_ascii_case(&t[j - 1])
                    } else {
                        c == t[j - 1]
                    };
                    eq && dp[i - 1][j - 1]
                }
            };
        }
    }
    dp[p.len()][t.len()]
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
fn fuzz_sigv4_and_iam_adversarial_headers_dates_presign_and_policies_never_panic() {
    use contracts::{
        authz::{PolicyKind, compile_policy},
        test_support::{assert_no_panic, run_prop},
    };
    use model::pattern::glob_match;

    let verifier = SigV4Verifier::new("us-east-1", &["s3", "dynamodb"], 300);

    // Duplicate control headers and non-ASCII header values must cleanly fail closed.
    let mut dup_headers = HeaderMap::new();
    dup_headers.append("authorization", "AWS4-HMAC-SHA256 a".parse().unwrap());
    dup_headers.append("authorization", "AWS4-HMAC-SHA256 b".parse().unwrap());
    dup_headers.insert("host", "127.0.0.1".parse().unwrap());
    dup_headers.insert("x-amz-date", AMZ_DATE.parse().unwrap());
    assert_eq!(
        verifier
            .verify_at(SK, req("GET", "/", "", &dup_headers, &[]), NOW)
            .unwrap_err()
            .kind,
        SigV4ErrorKind::InvalidHeader
    );

    let mut non_ascii = signed_headers("s3", "GET", "/", "", &[]);
    non_ascii.insert(
        "x-amz-date",
        http::HeaderValue::from_bytes(&[0xFF, 0xFE]).unwrap(),
    );
    assert_eq!(
        verifier
            .verify_at(SK, req("GET", "/", "", &non_ascii, &[]), NOW)
            .unwrap_err()
            .kind,
        SigV4ErrorKind::InvalidHeader
    );

    // Duplicate signed header names in SignedHeaders must be rejected.
    let mut dup_signed = signed_headers("s3", "GET", "/", "", &[]);
    dup_signed.insert(
        "authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={AK}/20231114/us-east-1/s3/aws4_request, SignedHeaders=host;host, Signature={}",
            "ab".repeat(32)
        )
        .parse()
        .unwrap(),
    );
    assert_eq!(
        verifier
            .verify_at(SK, req("GET", "/", "", &dup_signed, &[]), NOW)
            .unwrap_err()
            .kind,
        SigV4ErrorKind::MalformedAuthorization
    );

    const GLOB_CHARS: &[char] = &['*', '?', 'a', 'A', 'b', ':', '/', '-', '0'];

    run_prop(
        "fuzz_sigv4_and_iam_adversarial_headers_dates_presign_and_policies_never_panic",
        180,
        0x5164_F002,
        |rng, _| {
            let fuzz_str = rng.utf8_edge_string(12);
            let fuzz_path = rng.path_edge_string(6);
            let fuzz_query = rng.utf8_edge_string(10);

            assert_no_panic("sigv4 canonical & parse fuzz", || {
                let _ = canonical_uri(&fuzz_path);
                let _ = canonical_query(&fuzz_query);
                let _ = normalize_header_value(&fuzz_str);
                let _ = parse_amz_date(&fuzz_str, &rng.utf8_edge_string(4));
                let _ = canonical::parse_authorization(&fuzz_str);

                let auth_candidate = format!(
                    "AWS4-HMAC-SHA256 Credential={}/{}/{}/{}/aws4_request, SignedHeaders={}, Signature={}",
                    rng.utf8_edge_string(3),
                    rng.utf8_edge_string(3),
                    rng.utf8_edge_string(2),
                    rng.utf8_edge_string(2),
                    rng.utf8_edge_string(4),
                    rng.utf8_edge_string(6),
                );
                let _ = canonical::parse_authorization(&auth_candidate);

                let mut map = HeaderMap::new();
                if let Ok(hv) = http::HeaderValue::from_str(&fuzz_str) {
                    map.insert("authorization", hv.clone());
                    map.append("x-extra", hv);
                }
                if let Ok(hv) = http::HeaderValue::from_str(&auth_candidate) {
                    map.insert("authorization", hv);
                }
                map.insert("host", http::HeaderValue::from_static(""));
                let _ = verifier.verify_at(SK, req("GET", &fuzz_path, &fuzz_query, &map, &[]), NOW);

                let _ = presign_v4(SigV4PresignRequest {
                    credentials: SigV4Credentials {
                        access_key: &fuzz_str,
                        secret_key: SK,
                        region: "us-east-1",
                        service: "s3",
                    },
                    session_token: rng.next_bool().then_some(fuzz_str.as_str()),
                    method: &fuzz_str,
                    endpoint: &fuzz_str,
                    path: &fuzz_path,
                    extra_query: &[(&fuzz_str, &fuzz_query)],
                    extra_headers: &[(&fuzz_str, &fuzz_query)],
                    amz_date: &fuzz_str,
                    expires_secs: rng.boundary_u64(),
                });
            });

            // Glob matching equivalence against DP reference oracle (case-sensitive & ASCII-insensitive).
            let pat_len = rng.gen_range(10);
            let txt_len = rng.gen_range(12);
            let pattern: String = (0..pat_len)
                .map(|_| GLOB_CHARS[rng.gen_range(GLOB_CHARS.len())])
                .collect();
            let text: String = (0..txt_len)
                .map(|_| {
                    // Exclude wildcards from candidate text so glob semantics are exercised cleanly.
                    let idx = 2 + rng.gen_range(GLOB_CHARS.len() - 2);
                    GLOB_CHARS[idx]
                })
                .collect();
            assert_eq!(
                glob_match(&pattern, &text),
                dp_glob_oracle(&pattern, &text, false),
                "case-sensitive glob mismatch for pattern={pattern:?} text={text:?}"
            );
            assert_eq!(
                glob_match(&pattern.to_ascii_lowercase(), &text.to_ascii_lowercase()),
                dp_glob_oracle(&pattern, &text, true),
                "ascii-insensitive glob mismatch for pattern={pattern:?} text={text:?}"
            );

            // IAM JSON policy parser never panics on adversarial JSON input.
            let raw_policy = format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"{}","Action":"{}","Resource":"{}"}}]}}"#,
                if rng.next_bool() { "Allow" } else { "Deny" },
                pattern,
                fuzz_path.replace(['"', '\\'], "")
            );
            assert_no_panic("iam policy parse fuzz", || {
                let _ = compile_policy(&raw_policy, PolicyKind::Resource);
                let _ = compile_policy(&fuzz_str, PolicyKind::Inline);
            });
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
fn repeated_headers_match_independent_header_and_query_signatures() {
    let credentials = SigV4Credentials {
        access_key: AK,
        secret_key: SK,
        region: "us-east-1",
        service: "s3",
    };
    let verifier = SigV4Verifier::new("us-east-1", &["s3"], 300);
    // Python hashlib/hmac over literal canonical lines in SignedHeaders order.
    // x-orbit-73:z one,,a two (or a two,,z one), x-zone:north,south.
    for (first, last, signature, query_signature) in [
        (
            "  z   one ",
            "a\t two ",
            "8aa036a7530b204ee06b50fe2da92bc5c2f4be7b7b5d2d2faeeb634f80be4818",
            "9c3e528e8c559bc7f85ad4c6cb83ce714a7c37996d044181b7e622c03114f9c6",
        ),
        (
            "a\t two ",
            "  z   one ",
            "3b494154cd27a27a2d43e4156ee2884e3d724cffe80b69b89358ee6c8cffd1b4",
            "472cd0066f8d8e8db86f7e72d21f9346066e1a9d6ce0341458224698055b220b",
        ),
    ] {
        let pairs = [
            ("X-Zone", "north"),
            ("x-Orbit-73", first),
            ("Host", "example.org"),
            ("X-ORBIT-73", " \t"),
            ("x-zone", " south "),
            (contracts::headers::amz::DATE, AMZ_DATE),
            ("x-orbit-73", last),
        ];
        let auth = sign_v4(
            credentials,
            "GET",
            "/",
            "",
            &pairs,
            AMZ_DATE,
            EMPTY_BODY_SHA256,
        );
        assert_eq!(
            auth,
            format!(
                "AWS4-HMAC-SHA256 Credential={AK}/20231114/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date;x-orbit-73;x-zone, Signature={signature}"
            )
        );
        let url = presign_v4(SigV4PresignRequest {
            credentials,
            session_token: None,
            method: "GET",
            endpoint: "https://example.org",
            path: "/",
            extra_query: &[],
            extra_headers: &pairs,
            amz_date: AMZ_DATE,
            expires_secs: 60,
        })
        .unwrap();
        let query = url.split_once('?').unwrap().1;
        assert!(query.ends_with(&format!("&X-Amz-Signature={query_signature}")));

        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        let verify_query = |headers: &HeaderMap| {
            verifier
                .parse_and_validate_presigned_at(
                    SigV4PresignedRequest {
                        method: "GET",
                        path: "/",
                        query,
                        headers,
                        max_expires_secs: 60,
                        allowed_payload_hashes: &[UNSIGNED_PAYLOAD],
                    },
                    NOW,
                )?
                .verify_signature(SK)
        };
        verify_query(&headers).unwrap();
        headers.insert("authorization", auth.parse().unwrap());
        let verify =
            |headers: &HeaderMap| verifier.verify_at(SK, req("GET", "/", "", headers, &[]), NOW);
        verify(&headers).unwrap();

        headers.remove("x-orbit-73");
        for value in [last, "", first] {
            headers.append("x-orbit-73", value.parse().unwrap());
        }
        assert_eq!(
            verify(&headers).unwrap_err().kind,
            SigV4ErrorKind::SignatureMismatch
        );
        headers.remove("authorization");
        assert_eq!(
            verify_query(&headers).unwrap_err().kind,
            SigV4ErrorKind::SignatureMismatch
        );
    }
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

#[test]
fn sigv4_branch_signature_coverage_checks_headers_presign_and_payload() {
    let sig_hex = "a".repeat(64);
    let uri_plain: http::Uri = "/bucket/key".parse().unwrap();

    // Header-signed: x-gamja-branch signed vs unsigned.
    let mut signed_hdr = HeaderMap::new();
    signed_hdr.insert(
        "authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={AK}/20231114/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date;x-gamja-branch, Signature={sig_hex}"
        )
        .parse()
        .unwrap(),
    );
    assert!(is_sigv4_header_signed(
        &signed_hdr,
        &uri_plain,
        contracts::headers::BRANCH
    ));

    let mut unsigned_hdr = HeaderMap::new();
    unsigned_hdr.insert(
        "authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={AK}/20231114/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature={sig_hex}"
        )
        .parse()
        .unwrap(),
    );
    assert!(!is_sigv4_header_signed(
        &unsigned_hdr,
        &uri_plain,
        contracts::headers::BRANCH
    ));

    // Duplicate Authorization header fails closed.
    let mut dup_auth = signed_hdr.clone();
    dup_auth.append(
        "authorization",
        signed_hdr.get("authorization").unwrap().clone(),
    );
    assert!(!is_sigv4_header_signed(
        &dup_auth,
        &uri_plain,
        contracts::headers::BRANCH
    ));

    // Presigned query: x-gamja-branch covered (%3B and literal ';') vs omitted, duplicate, mixed.
    let empty_hdr = HeaderMap::new();
    let presigned_encoded: http::Uri =
        format!("/bucket/key?X-Amz-SignedHeaders=host%3Bx-gamja-branch&X-Amz-Signature={sig_hex}")
            .parse()
            .unwrap();
    assert!(is_sigv4_header_signed(
        &empty_hdr,
        &presigned_encoded,
        contracts::headers::BRANCH
    ));

    let presigned_missing: http::Uri =
        format!("/bucket/key?X-Amz-SignedHeaders=host&X-Amz-Signature={sig_hex}")
            .parse()
            .unwrap();
    assert!(!is_sigv4_header_signed(
        &empty_hdr,
        &presigned_missing,
        contracts::headers::BRANCH
    ));

    let presigned_dup: http::Uri = format!(
        "/bucket/key?X-Amz-SignedHeaders=host&X-Amz-SignedHeaders=host%3Bx-gamja-branch&X-Amz-Signature={sig_hex}"
    )
    .parse()
    .unwrap();
    assert!(!is_sigv4_header_signed(
        &empty_hdr,
        &presigned_dup,
        contracts::headers::BRANCH
    ));

    // Mixed Authorization header + presigned query fails closed.
    assert!(!is_sigv4_header_signed(
        &signed_hdr,
        &presigned_encoded,
        contracts::headers::BRANCH
    ));

    // Payload signing check rejects UNSIGNED-PAYLOAD and accepts omitted or hex digest.
    assert!(is_request_payload_signed(&empty_hdr));
    let mut unsigned_payload = HeaderMap::new();
    unsigned_payload.insert(
        contracts::headers::amz::CONTENT_SHA256,
        UNSIGNED_PAYLOAD.parse().unwrap(),
    );
    assert!(!is_request_payload_signed(&unsigned_payload));
    let mut signed_payload = HeaderMap::new();
    signed_payload.insert(
        contracts::headers::amz::CONTENT_SHA256,
        sha256_hex(b"{}").parse().unwrap(),
    );
    assert!(is_request_payload_signed(&signed_payload));
}
