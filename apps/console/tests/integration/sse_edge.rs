//! Console SSE through a live Control-role `gamja-edge` (`PeerRole::Edge`) dialing the admin
//! Console over cluster HTTP/2 + mTLS: the stream's first frame and a controller outbox event
//! published after subscription both arrive without buffering, while other streams on the same
//! client connection keep completing.

use crate::common::{Session, TlsClusterHarness, edge_slot};
use bytes::Bytes;
use contracts::events::{CloudEvent, EventSeverity, OutboxEventRecord};
use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
use http::{Method, Request, StatusCode, Version, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as _, Incoming};
use model::Result;
use std::time::Duration;

const PW: &str = "pw-sse-over-edge-test";

fn h2_get(authority: &str, path: &str, sess: &Session) -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_2)
        .uri(format!("http://{authority}{path}"))
        .header("x-forwarded-proto", "https")
        .header(header::COOKIE, &sess.cookie)
        .header(header::ORIGIN, &sess.origin)
        .header("x-csrf-token", &sess.csrf)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

async fn next_data(body: &mut Incoming) -> Bytes {
    tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .unwrap_or_else(|_| panic!("SSE frame must arrive without buffering"))
        .unwrap_or_else(|| panic!("SSE stream must stay open"))
        .unwrap()
        .into_data()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_sse_streams_live_outbox_events_through_control_edge_over_h2() -> Result<()> {
    let h = TlsClusterHarness::start(PW, None, false).await?;
    let adm = Session::login_local(&h.origin, PW).await;
    let console = h.node.admin.http_addr().to_string();
    let edge = EdgeUnderTest::start(EdgeRole::Control, edge_slot(), |up| {
        up.admin_console = UpstreamTarget::new(console, "localhost");
    })
    .await;
    let authority = h.origin.trim_start_matches("https://").to_owned();
    let mut sender = edge.h2c::<Full<Bytes>>().await;

    let resp = sender
        .send_request(h2_get(&authority, "/console/api/events/stream", &adm))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), Version::HTTP_2);
    assert!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"))
    );
    let mut body = resp.into_body();
    assert_eq!(&next_data(&mut body).await[..], b": connected\n\n");

    // A controller outbox event published after subscription is delivered live.
    h.outbox.lock().unwrap().push(OutboxEventRecord {
        seq: 1,
        event: CloudEvent::new(
            "evt-edge-1",
            "gamja/ctrl",
            "cluster.degraded",
            1_700_000_000_000,
            "cluster:main",
            EventSeverity::Warning,
            serde_json::json!({}),
        ),
        created_at_ms: 1_700_000_000_000,
    });
    let frame = loop {
        let data = next_data(&mut body).await;
        if !data.starts_with(b":") {
            break String::from_utf8(data.to_vec()).unwrap();
        }
    };
    assert!(frame.starts_with("id: 1\nevent: cloudevent\n"), "{frame}");
    assert!(frame.contains("evt-edge-1"), "{frame}");

    // The long-lived SSE stream never stalls another stream on the same edge connection.
    let other = tokio::time::timeout(
        Duration::from_secs(5),
        sender.send_request(h2_get(
            &authority,
            "/console/api/events/stream?once=1",
            &adm,
        )),
    )
    .await
    .expect("multiplexed request must not stall behind the SSE stream")
    .unwrap();
    assert_eq!(other.status(), StatusCode::OK);
    assert!(!body.is_end_stream(), "SSE stream must stay open");

    // Validate once enum and Last-Event-ID before opening an SSE subscription; verify both spellings and ordered resume.
    for (path, lid, want) in [
        ("/console/api/events/stream?once=typo", None, 400u16),
        ("/console/api/events/stream?once=", None, 400),
        ("/console/api/events/stream?once=TRUE", None, 400),
        (
            "/console/api/events/stream?once=0&since_seq=1",
            Some("bad"),
            400,
        ),
        (
            "/console/api/events/stream?once=false&since_seq=1",
            Some("18446744073709551616"),
            400,
        ),
    ] {
        let mut req = h2_get(&authority, path, &adm);
        if let Some(v) = lid {
            req.headers_mut()
                .insert("last-event-id", v.parse().unwrap());
        }
        let r = sender.send_request(req).await.unwrap();
        assert_eq!(r.status().as_u16(), want, "{path} lid={lid:?}");
        assert!(
            !r.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("text/event-stream"))
        );
    }
    for (path, lid) in [
        ("/console/api/events/stream?once=0", Some("1")),
        ("/console/api/events/stream?once=false&since_seq=1", None),
    ] {
        let mut req = h2_get(&authority, path, &adm);
        if let Some(v) = lid {
            req.headers_mut()
                .insert("last-event-id", v.parse().unwrap());
        }
        let r = sender.send_request(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        let mut b = r.into_body();
        assert_eq!(&next_data(&mut b).await[..], b": connected\n\n");
        assert!(!b.is_end_stream());
        drop(b);
    }
    drop(body);
    drop(sender);
    edge.stop().await;
    h.shutdown().await
}
