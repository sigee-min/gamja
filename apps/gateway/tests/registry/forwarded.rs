//! #989: `gw-registry` honors `X-Forwarded-For` only from its verified `PeerRole::Edge` mTLS
//! peer (no proxy IP/CIDR trust), over HTTP/1.1 and HTTP/2: an `aws:SourceIp`-conditioned ECR
//! policy follows the Edge-forwarded client IP, and without it the Edge socket address
//! (`127.0.0.1`) is the client.

use super::{Harness, edge::ecr_request};
use http::header::HeaderValue;
use model::Result;
use serde_json::{Value, json};

const INSIDE: &str = "203.0.113.9";
const OUTSIDE: &str = "198.51.100.7";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_forwarded_client_ip_drives_source_ip_policy_over_h1_and_h2() -> Result<()> {
    let h = Harness::start().await?;
    let key = h
        .key(
            "ecr-client-net",
            json!([{
                "Effect": "Allow",
                "Action": "ecr:*",
                "Resource": "*",
                "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
            }]),
        )
        .await;
    let op = "DescribeRepositories";

    // HTTP/1.1 (Edge client): forwarded client IP is honored; the bare Edge hop is loopback.
    for (xff, want_ok) in [(Some(INSIDE), true), (Some(OUTSIDE), false), (None, false)] {
        let mut extra = vec![("x-forwarded-proto", "https")];
        extra.extend(xff.map(|ip| ("x-forwarded-for", ip)));
        let (status, body) = h.ecr_with(&key, op, json!({}), &extra).await;
        assert_eq!(status == 200, want_ok, "h1 xff={xff:?}: {status} {body}");
    }

    // HTTP/2 straight to the listener as the same verified Edge peer.
    let edge = gateway_kit::http::test_support::peer_tls_slot(
        h._mtls.pki(),
        pki::PeerRole::Edge,
        "edge-1",
    );
    for (xff, want_ok) in [(INSIDE, true), (OUTSIDE, false)] {
        let mut req = ecr_request(&key, op, &json!({}));
        req.headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static(xff));
        let resp = gateway_kit::http::test_support::h2_send(&edge, h.gw.registry_addr(), req).await;
        let status = resp.status();
        let body: Value = serde_json::from_slice(resp.body()).unwrap_or(Value::Null);
        assert_eq!(
            status.is_success(),
            want_ok,
            "h2 xff={xff}: {status} {body}"
        );
    }
    Ok(())
}
