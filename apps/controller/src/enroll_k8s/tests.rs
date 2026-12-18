use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use pki::generate_keypair_and_pop;

fn sign_k8s_jwt(
    kid: &str,
    enc: &EncodingKey,
    iss: &str,
    sub: &str,
    aud: &str,
    pod_name: Option<&str>,
) -> String {
    let mut hdr = Header::new(Algorithm::ES256);
    hdr.kid = Some(kid.to_owned());
    let exp = now_secs() + 600;
    let claims = serde_json::json!({
        "iss": iss,
        "sub": sub,
        "aud": [aud],
        "exp": exp,
        "kubernetes.io": {
            "namespace": "gamja",
            "pod": pod_name.map(|n| serde_json::json!({ "name": n }))
        }
    });
    encode(&hdr, &claims, enc).expect("sign test jwt")
}

fn jwk_entry(kid: &str, kp: &pki::GeneratedKeypair) -> serde_json::Value {
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(&kp.pubkey_sec1[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&kp.pubkey_sec1[33..65]),
    })
}

fn test_issuer() -> (K8sEnrollConfig, EncodingKey) {
    let issuer_kp = generate_keypair_and_pop(|pk| pk.to_vec()).expect("issuer keygen");
    let jwks = serde_json::json!({ "keys": [jwk_entry("k8s-sa-1", &issuer_kp)] }).to_string();
    let cfg = K8sEnrollConfig {
        enabled: true,
        namespace: "gamja".into(),
        fullname_prefix: "release".into(),
        audience: DEFAULT_K8S_ENROLL_AUDIENCE.into(),
        issuers: vec!["https://kubernetes.default.svc.cluster.local".into()],
        jwks_json: Some(jwks),
        jwks_file: None,
        jwks_url: None,
        allow_loopback_jwks: false,
    };
    let enc = EncodingKey::from_ec_der(&issuer_kp.key_pkcs8_der);
    (cfg, enc)
}

fn enroll_req_from_jwt(
    jwt: String,
    node_id: &str,
    dns_names: Vec<String>,
    ip_addrs: Vec<String>,
) -> (EnrollK8sRequest, pki::GeneratedKeypair) {
    let kp = generate_keypair_and_pop(|pk| enroll_k8s_pop_message(&jwt, pk)).expect("node keygen");
    let req = EnrollK8sRequest {
        jwt,
        node_id: node_id.to_owned(),
        dns_names,
        ip_addrs,
        pubkey_sec1: kp.pubkey_sec1.clone(),
        pop_signature: kp.pop_signature.clone(),
    };
    (req, kp)
}

fn build_enroll_req(
    enc: &EncodingKey,
    sa_component: &str,
    pod_name: Option<&str>,
    node_id: &str,
    dns_names: Vec<&str>,
    ip_addrs: Vec<&str>,
) -> EnrollK8sRequest {
    let sa = format!("system:serviceaccount:gamja:release-{sa_component}");
    let jwt = sign_k8s_jwt(
        "k8s-sa-1",
        enc,
        "https://kubernetes.default.svc.cluster.local",
        &sa,
        DEFAULT_K8S_ENROLL_AUDIENCE,
        pod_name,
    );
    enroll_req_from_jwt(
        jwt,
        node_id,
        dns_names.into_iter().map(str::to_owned).collect(),
        ip_addrs.into_iter().map(str::to_owned).collect(),
    )
    .0
}

#[test]
fn k8s_enrollment_rejects_unauthorized_dns_and_ip_sans_fail_closed() {
    let (cfg, enc) = test_issuer();

    // Unrelated service names, wrong namespace, localhost, external domain, wildcard.
    let bad_dns_cases = [
        "release-controller",
        "release-controller.gamja.svc.cluster.local",
        "release-gw-table",
        "release-gw-table.gamja.svc.cluster.local",
        "release-agent-headless",
        "release-gw-s3.other-ns.svc.cluster.local",
        "localhost",
        "evil.example.com",
        "*.gamja.svc.cluster.local",
    ];
    for bad_dns in bad_dns_cases {
        let req = build_enroll_req(
            &enc,
            "gw-s3",
            Some("release-gw-s3-0"),
            "fallback",
            vec![bad_dns],
            vec![],
        );
        assert!(
            matches!(
                verify_k8s_jwt_and_pop(&cfg, &req, None),
                Err(Error::Unauthorized)
            ),
            "expected gw-s3 enrollment to reject unauthorized DNS SAN `{bad_dns}`"
        );
    }

    // Caller-supplied node_id must NOT be accepted as a DNS SAN when JWT omits pod.name.
    let spoofed_node_req = build_enroll_req(
        &enc,
        "gw-s3",
        None,
        "release-controller",
        vec!["release-controller"],
        vec![],
    );
    assert!(matches!(
        verify_k8s_jwt_and_pop(&cfg, &spoofed_node_req, None),
        Err(Error::Unauthorized)
    ));

    // Non-loopback IP SANs without a matching observed peer IP are rejected fail-closed.
    for bad_ip in ["10.96.0.1", "192.168.1.5", "0.0.0.0", "fe80::1"] {
        let req = build_enroll_req(
            &enc,
            "gw-s3",
            Some("release-gw-s3-0"),
            "fallback",
            vec!["release-gw-s3"],
            vec![bad_ip],
        );
        assert!(
            matches!(
                verify_k8s_jwt_and_pop(&cfg, &req, None),
                Err(Error::Unauthorized)
            ),
            "expected gw-s3 enrollment to reject non-loopback IP SAN `{bad_ip}`"
        );
    }

    // ClientAuth-only roles reject any DNS or IP SAN (even own service name or loopback).
    for client_only in ["edge", "gw-nfs", "csi-node", "csi-controller"] {
        let dns_req = build_enroll_req(
            &enc,
            client_only,
            Some(&format!("release-{client_only}-0")),
            "fallback",
            vec![&format!("release-{client_only}")],
            vec![],
        );
        assert!(
            matches!(
                verify_k8s_jwt_and_pop(&cfg, &dns_req, None),
                Err(Error::Unauthorized)
            ),
            "expected clientAuth-only role `{client_only}` to reject DNS SAN"
        );

        let ip_req = build_enroll_req(
            &enc,
            client_only,
            Some(&format!("release-{client_only}-0")),
            "fallback",
            vec![],
            vec!["127.0.0.1"],
        );
        assert!(
            matches!(
                verify_k8s_jwt_and_pop(&cfg, &ip_req, None),
                Err(Error::Unauthorized)
            ),
            "expected clientAuth-only role `{client_only}` to reject IP SAN"
        );
    }
}
