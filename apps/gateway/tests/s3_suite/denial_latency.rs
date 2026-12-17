//! Gateway deny-latency AC harness: compares p99 latency of denied S3 HTTP requests at
//! `gamja-gw-s3` with persistence enabled in both runs — low rate (queue unsaturated, zero drops)
//! versus during a 100k-denial flood (bounded queue saturated, drops counted).

use super::*;
use auth::authz::{ActorAuthority, AuthzRequest, UpsertNamespaceInput, UpsertRoleInput};
use contracts::{
    authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
    iam_actions::{s3 as s3_actions, sts},
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU8, AtomicUsize, Ordering},
    time::Instant,
};

const PROBE_PRINCIPALS: usize = 20;
const PROBE_ROUNDS: usize = 40;
const PROBE_REQUESTS: usize = PROBE_PRINCIPALS * PROBE_ROUNDS;
const FLOOD_MIN_DENIALS: usize = 100_000;
const INITIAL_FLOOD_PRINCIPALS: usize = 200;
const INITIAL_FLOOD_ROUNDS: usize = 100;
const SUSTAIN_FLOOD_PRINCIPALS: usize = 600;

const PROBES_RUNNING: u8 = 0;
const PROBES_SUCCEEDED: u8 = 1;
const PROBES_FAILED: u8 = 2;

struct ProbeCompletion<'a> {
    state: &'a AtomicU8,
    outcome: u8,
}

impl Drop for ProbeCompletion<'_> {
    fn drop(&mut self) {
        self.state.store(self.outcome, Ordering::Release);
    }
}

fn flood_should_stop(probe_state: &AtomicU8, total: usize) -> bool {
    match probe_state.load(Ordering::Acquire) {
        PROBES_FAILED => true,
        PROBES_SUCCEEDED => total >= FLOOD_MIN_DENIALS,
        _ => false,
    }
}

async fn run_flood_probes<T: Send + 'static>(
    mut completion: ProbeCompletion<'_>,
    flood: tokio::task::JoinHandle<Result<()>>,
    probes: impl Future<Output = Result<T>> + Send + 'static,
) -> Result<T> {
    // A probe assertion panic becomes a JoinError, so the flood still gets joined.
    let probes = tokio::spawn(probes)
        .await
        .map_err(Error::backend)
        .and_then(|result| result);
    if probes.is_ok() {
        completion.outcome = PROBES_SUCCEEDED;
    }
    drop(completion);
    let flood_result = flood.await.map_err(Error::backend);
    let result = probes?;
    flood_result??;
    Ok(result)
}

#[tokio::test]
async fn failed_or_panicking_probes_stop_and_join_the_flood() {
    for panic_probe in [false, true] {
        let state = Arc::new(AtomicU8::new(PROBES_RUNNING));
        let completion = ProbeCompletion {
            state: &state,
            outcome: PROBES_FAILED,
        };
        let flood_state = Arc::clone(&state);
        let (exited, mut flood_exited) = tokio::sync::oneshot::channel();
        let flood = tokio::task::spawn_blocking(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !flood_should_stop(&flood_state, 0) && Instant::now() < deadline {
                std::thread::yield_now();
            }
            exited.send(()).map_err(|_| Error::NotFound)?;
            Ok(())
        });
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            run_flood_probes(completion, flood, async move {
                assert!(!panic_probe, "synthetic probe panic");
                Err::<(), _>(Error::NotFound)
            }),
        )
        .await;
        assert!(matches!(result, Ok(Err(_))));
        assert_eq!(state.load(Ordering::Acquire), PROBES_FAILED);
        assert_eq!(flood_exited.try_recv(), Ok(()));
    }
}

fn representative_deny_policy_json() -> String {
    let mut statements = (0..48)
        .map(|i| {
            json!({
                "Sid": format!("AllowPrefix{i}"),
                "Effect": "Allow",
                "Action": s3_actions::GET_OBJECT,
                "Resource": format!("arn:aws:s3:::demo/public-{i}/*"),
            })
        })
        .collect::<Vec<_>>();
    statements.push(json!({
        "Sid": "DenyPrivate",
        "Effect": "Deny",
        "Action": s3_actions::GET_OBJECT,
        "Resource": "arn:aws:s3:::demo/private/*",
    }));
    json!({
        "Version": "2012-10-17",
        "Statement": statements,
    })
    .to_string()
}

fn flood_principal(index: usize) -> Result<Principal> {
    let session = format!("flood-{index}");
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!("arn:gamja:sts::acme:assumed-role/flood/{session}"),
        namespace: "acme".into(),
        userid: format!("flood:{session}"),
        role_name: Some("flood".into()),
        role_session_name: Some(session.clone()),
        source_identity: None,
        issuer: Some("https://idp.test".into()),
        sub: Some(session),
        aud: vec!["gamja".into()],
        tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::SigV4,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
}

async fn create_probe_keys(
    authority: &auth::Authority,
    count: usize,
    policy_json: &str,
) -> Result<Vec<(String, String)>> {
    let sess = authority
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            zeroize::Zeroizing::new("GwS3-Test-Admin-1234!".into()),
        )
        .await?;
    let mut keys = Vec::with_capacity(count);
    for i in 0..count {
        let created = authority
            .create_static_key(
                &sess.cookie,
                &sess.csrf_token,
                auth::static_key::CreateStaticKeyRequest {
                    name: format!("deny-probe-{i}"),
                    description: "gw-s3 deny latency probe".into(),
                    namespace: None,
                    role_arn: None,
                    policy_json: Some(policy_json.to_owned()),
                    expires_at: None,
                },
            )
            .await?;
        keys.push((
            created.access_key,
            created.secret_access_key.expose_secret().to_owned(),
        ));
    }
    Ok(keys)
}

fn build_signed_get(
    addr: SocketAddr,
    path: &str,
    ak: &str,
    sk: &str,
) -> Result<transport::http_client::HttpRequest> {
    let host = addr.to_string();
    let date = model::time::format_amz_date_utc(now_secs());
    let hash = sha256_hex(b"");
    let hdrs = [
        ("host", host.as_str()),
        (contracts::headers::amz::CONTENT_SHA256, hash.as_str()),
        (contracts::headers::amz::DATE, date.as_str()),
    ];
    let creds = SigV4Credentials {
        access_key: ak,
        secret_key: sk,
        region: "us-east-1",
        service: "s3",
    };
    let authz = sign_v4(creds, "GET", path, "", &hdrs, &date, &hash);
    let url = format!("https://{host}{path}");
    let method: http::Method = "GET"
        .parse()
        .map_err(|e| Error::InvalidArgument(format!("invalid method: {e}").into()))?;
    transport::http_client::HttpRequest::new(method, url)
        .header("host", &host)
        .map_err(Error::backend)?
        .header(contracts::headers::amz::DATE, &date)
        .map_err(Error::backend)?
        .header(contracts::headers::amz::CONTENT_SHA256, &hash)
        .map_err(Error::backend)?
        .header("authorization", &authz)
        .map_err(Error::backend)
}

fn p99_duration(samples: &mut [Duration]) -> Duration {
    samples.sort_unstable();
    samples[(samples.len() * 99).div_ceil(100) - 1]
}

async fn run_probe_sequence(
    client: &transport::http_client::HttpClient,
    addr: SocketAddr,
    probe_keys: &[(String, String)],
    rounds: usize,
) -> Result<Vec<Duration>> {
    let mut samples = Vec::with_capacity(probe_keys.len() * rounds);
    for _ in 0..rounds {
        for (ak, sk) in probe_keys {
            let req = build_signed_get(addr, "/demo/private/secret.bin", ak, sk)?;
            let start = Instant::now();
            let resp = client.send(req).await.map_err(Error::backend)?;
            let elapsed = start.elapsed();
            assert_eq!(resp.status, http::StatusCode::FORBIDDEN);
            assert!(
                resp.headers.get("x-amz-request-id").is_some(),
                "gateway 403 must carry x-amz-request-id"
            );
            samples.push(elapsed);
        }
    }
    Ok(samples)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run in release mode on an unloaded host to verify gateway deny p99 under 100k flood"]
async fn gateway_deny_p99_during_100k_flood_within_5_percent() -> Result<()> {
    let policy_json = representative_deny_policy_json();
    let flood_policy_json = policy_json.clone();
    let h = Harness::start_seeded(
        &["demo"],
        Duration::ZERO,
        |cfg| {
            cfg.base.drain_timeout_seconds = 30;
        },
        move |authority| {
            let root = ActorAuthority::root();
            authority.authz_store().upsert_namespace(
                &root,
                UpsertNamespaceInput {
                    namespace: "acme".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )?;
            authority.authz_store().upsert_role(
                &root,
                UpsertRoleInput {
                    namespace: "acme".into(),
                    name: "flood".into(),
                    description: None,
                    trust_policy_json: json!({
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": [sts::ASSUME_ROLE, sts::ASSUME_ROLE_WITH_WEB_IDENTITY],
                        }]
                    })
                    .to_string(),
                    attached_policies: Vec::new(),
                    inline_policy_json: Some(flood_policy_json),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )?;
            Ok(())
        },
    )
    .await?;

    let probe_keys = create_probe_keys(&h.seed_auth, PROBE_PRINCIPALS, &policy_json).await?;
    let total_flood_principals = INITIAL_FLOOD_PRINCIPALS + SUSTAIN_FLOOD_PRINCIPALS;
    let flood_principals = Arc::new(
        (0..total_flood_principals)
            .map(flood_principal)
            .collect::<Result<Vec<_>>>()?,
    );

    let addr = h.gw.s3_addr();
    let authority = h.gw.authority();
    let authorizer = Arc::clone(authority.authorizer());
    let writer = authority.denial_writer();

    // Warm up TLS keep-alive pool, EffectiveSetCache, and `_gamja.auth.denials` table ensure.
    let _ = run_probe_sequence(&h.client, addr, &probe_keys, 4).await?;
    let warm_flood = authorizer.authorize(
        &flood_principals[0],
        &AuthzRequest::new(s3_actions::GET_OBJECT, "arn:aws:s3:::demo/private/flood"),
    )?;
    assert!(!warm_flood.is_allow());
    assert!(writer.wait_drained(Duration::from_secs(10)).await);

    // Run 1: low rate, queue never saturated (800 probes << 8,192 capacity, 40/principal <= 100/s).
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let before_low = writer.metrics().snapshot();
    let mut low_rate_samples =
        run_probe_sequence(&h.client, addr, &probe_keys, PROBE_ROUNDS).await?;
    assert!(writer.wait_drained(Duration::from_secs(10)).await);
    let after_low = writer.metrics().snapshot();
    assert_eq!(after_low.dropped_total, before_low.dropped_total);
    assert_eq!(after_low.rate_limited_total, before_low.rate_limited_total);
    assert_eq!(
        after_low.written_total - before_low.written_total,
        PROBE_REQUESTS as u64
    );

    // Run 2: pre-saturate the 8,192-slot bounded queue with wave 1 (20,000 denials), then sustain
    // a concurrent flood to >= 100,000 total denials while measuring the exact same 800 probes.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let before_flood = writer.metrics().snapshot();
    let flood_req = AuthzRequest::new(s3_actions::GET_OBJECT, "arn:aws:s3:::demo/private/flood");
    for _ in 0..INITIAL_FLOOD_ROUNDS {
        for principal in &flood_principals[..INITIAL_FLOOD_PRINCIPALS] {
            let decision = authorizer.authorize(principal, &flood_req)?;
            assert!(!decision.is_allow());
        }
    }
    assert!(
        writer.metrics().dropped_total() > before_flood.dropped_total,
        "initial flood wave must saturate the denial queue before probes start"
    );

    let probe_state = Arc::new(AtomicU8::new(PROBES_RUNNING));
    let completion = ProbeCompletion {
        state: &probe_state,
        outcome: PROBES_FAILED,
    };
    let flood_done_count = Arc::new(AtomicUsize::new(
        INITIAL_FLOOD_PRINCIPALS * INITIAL_FLOOD_ROUNDS,
    ));
    let flood_authorizer = Arc::clone(&authorizer);
    let flood_principals_bg = Arc::clone(&flood_principals);
    let probe_state_bg = Arc::clone(&probe_state);
    let flood_done_count_bg = Arc::clone(&flood_done_count);

    let flood_handle = tokio::task::spawn_blocking(move || -> Result<()> {
        let req = AuthzRequest::new(s3_actions::GET_OBJECT, "arn:aws:s3:::demo/private/flood");
        let mut cursor = INITIAL_FLOOD_PRINCIPALS;
        loop {
            let principal = &flood_principals_bg[cursor % flood_principals_bg.len()];
            cursor = cursor.wrapping_add(1);
            let decision = flood_authorizer.authorize(principal, &req)?;
            assert!(!decision.is_allow());
            let total = flood_done_count_bg.fetch_add(1, Ordering::Relaxed) + 1;
            if flood_should_stop(&probe_state_bg, total) {
                break;
            }
            if total.is_multiple_of(256) {
                std::thread::yield_now();
            }
        }
        Ok(())
    });

    let probe_writer = Arc::clone(writer);
    let client = h.client.clone();
    let (mut flood_samples, probe_window_drops) =
        run_flood_probes(completion, flood_handle, async move {
            let drops_before_probes = probe_writer.metrics().dropped_total();
            let samples = run_probe_sequence(&client, addr, &probe_keys, PROBE_ROUNDS).await?;
            let probe_window_drops = probe_writer.metrics().dropped_total() - drops_before_probes;
            Ok((samples, probe_window_drops))
        })
        .await?;

    let after_flood = writer.metrics().snapshot();
    let flood_total = flood_done_count.load(Ordering::Acquire);
    let flood_drops = after_flood.dropped_total - before_flood.dropped_total;
    let flood_rate_limited = after_flood.rate_limited_total - before_flood.rate_limited_total;
    let flood_written = after_flood.written_total - before_flood.written_total;

    assert!(flood_total >= FLOOD_MIN_DENIALS);
    assert!(flood_drops > 0, "100k flood must record queue drops");
    assert!(
        flood_rate_limited > 0,
        "100k flood must exercise per-principal rate limiting"
    );
    assert!(
        flood_written > 0,
        "persistence must remain active and writing during flood run"
    );
    assert!(
        probe_window_drops > 0,
        "queue must remain saturated with drops during the gateway probe window"
    );

    let low_p99 = p99_duration(&mut low_rate_samples);
    let flood_p99 = p99_duration(&mut flood_samples);
    let delta_pct =
        ((flood_p99.as_secs_f64() - low_p99.as_secs_f64()) / low_p99.as_secs_f64()) * 100.0;
    eprintln!(
        "gateway deny p99 low_rate={low_p99:?}, flood_100k={flood_p99:?}, delta={delta_pct:+.2}%, \
         flood_denials={flood_total}, low_written={}, flood_written={flood_written}, \
         flood_dropped={flood_drops}, flood_rate_limited={flood_rate_limited}, \
         probe_window_drops={probe_window_drops}",
        after_low.written_total - before_low.written_total,
    );
    let budget = low_p99.as_nanos() * 105 / 100;
    assert!(
        flood_p99.as_nanos() <= budget,
        "gateway flood p99 ({flood_p99:?}) exceeded 5% budget over low-rate p99 ({low_p99:?}, budget={budget}ns)"
    );

    h.shutdown().await
}
