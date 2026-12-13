//! Unit and HTTP integration tests for `_gamja.auth.denials`, `DenialWriter`, trace capping,
//! per-principal rate limiting, TTL expiration, and `/auth/v1/denials` authorization & filtering.

use super::{
    AccessDenialStore, ActorAuthority, Authorizer, AuthzStore, DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC,
    DENIAL_QUEUE_CAPACITY, DenialEmitter, DenialRecordSink, DenialStoragePort, DenialWriter,
    EnqueueOutcome, ListDenialsQuery, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput,
    denial::denial_owner_id, types::AuthzRequest,
};
use crate::{
    AuthNetworkConfig, Authority, Config,
    http::front_door::FrontDoorTransport,
    identity::{Identity, IdentityProvider},
    session::Principal as SessionPrincipal,
};
use bytes::Bytes;
use contracts::{
    QuarantineSet, RequestId,
    authz::{
        Arn, AuthMethod, AuthenticatedPrincipalSpec, AuthzQuotas, ConditionTrace, Decision,
        DenyKind, DenyReason, Effect, EvalStage, EvalTrace, PolicySource, PolicySourceTrace,
        Principal, PrincipalKind, StageOutcome,
    },
    iam_actions::{iam, s3},
    table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, PutItemReq, ReturnValues,
        TableKey,
        denial::{
            ACCESS_DENIAL_TTL_SECS, AccessDenialRecord, MAX_DENIAL_PAGE_BYTES,
            trace::{MAX_DENIAL_TRACE_BYTES, compress_trace_raw, decode_trace, encode_trace},
        },
        platform_specs::{AUTH_DENIALS_TTL_ATTR, auth_denials_spec},
    },
    test_support::MemTable,
};
use http::Request;
use http_body_util::{BodyExt, Full};
use model::{Error, Result, time::Clock};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

struct MockClock {
    now_ms: AtomicU64,
}

impl MockClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            now_ms: AtomicU64::new(now_ms),
        })
    }

    fn set_ms(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::Release);
    }

    fn advance_ms(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::AcqRel);
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::Acquire)
    }
}

fn mem_tables() -> PlatformTableClient {
    let mem = Arc::new(MemTable::new());
    PlatformTableClient::new(mem.clone(), mem)
}

fn role_principal(ns: &str, role: &str, session: &str) -> Principal {
    test_principal(
        ns,
        role,
        session,
        session,
        "https://idp.test",
        AuthMethod::OidcCookie,
    )
}

fn test_principal(
    ns: &str,
    role: &str,
    session: &str,
    subject: &str,
    issuer: &str,
    method: AuthMethod,
) -> Principal {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!("arn:gamja:sts::{ns}:assumed-role/{role}/{session}"),
        namespace: ns.to_owned(),
        userid: format!("{role}:{session}"),
        role_name: Some(role.to_owned()),
        role_session_name: Some(session.to_owned()),
        source_identity: None,
        issuer: Some(issuer.to_owned()),
        sub: Some(subject.to_owned()),
        aud: Vec::new(),
        tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: method,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
    .unwrap()
}

fn trust_all_policy() -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": { "Federated": "https://idp.test" },
            "Action": ["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity"]
        }]
    })
    .to_string()
}

fn sample_denial(account: &str, principal_arn: &str, at_ms: u64) -> AccessDenialRecord {
    let req_id = RequestId::try_new().unwrap().to_string();
    AccessDenialRecord {
        account: account.to_owned(),
        request_id: req_id,
        at_ms,
        principal_arn: principal_arn.to_owned(),
        owner_id: None,
        action: s3::GET_OBJECT.to_owned(),
        resource: "arn:gamja:s3:::corp-bucket/secret.txt".to_owned(),
        service: "s3".to_owned(),
        deny_reason: DenyKind::ExplicitDeny,
        trace: EvalTrace {
            decision: Decision::Deny(DenyReason::EXPLICIT_DENY),
            deciding_stage: EvalStage::ExplicitDeny,
            sources: vec![PolicySourceTrace {
                source: PolicySource::Identity,
                policy_arn: format!("arn:gamja:iam::{account}:policy/deny-secret"),
                hidden: false,
                statements: vec![contracts::authz::StatementTrace {
                    sid: Some("DecidingExplicitDeny".into()),
                    effect: Effect::Deny,
                    action_match: true,
                    resource_match: true,
                    principal_match: None,
                    conditions: Vec::new(),
                    outcome: StageOutcome::Denied,
                }],
            }],
            truncated: false,
        },
        truncated: false,
        source_ip: Some("10.20.0.5".into()),
        context: None,
        ttl: AccessDenialRecord::ttl_for_at_ms(at_ms),
    }
}

fn incompressible_ascii(len: usize, mut seed: u64) -> String {
    const ALPHABET: &[u8] =
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+,-./:;<=>?@[]^_`{|}~";
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let idx = (seed as usize) % ALPHABET.len();
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn trace_with_noise(payload_chars: usize, seed: u64) -> EvalTrace {
    let chunk_size = 512usize;
    let mut statements = Vec::new();
    let mut remaining = payload_chars;
    let mut idx = 0u64;
    while remaining > 0 {
        let take = remaining.min(chunk_size);
        let noise = incompressible_ascii(take, seed.wrapping_add(idx.wrapping_mul(0x9e37_79b9)));
        statements.push(contracts::authz::StatementTrace {
            sid: Some(format!("NonDeciding{idx}")),
            effect: Effect::Allow,
            action_match: false,
            resource_match: false,
            principal_match: None,
            conditions: vec![ConditionTrace {
                operator: "StringEquals".into(),
                key: "aws:RequestedRegion".into(),
                if_exists: false,
                expected: vec![noise],
                actual: None,
                result: contracts::authz::ConditionOutcome::NotMatched,
            }],
            outcome: StageOutcome::NotMatched,
        });
        remaining -= take;
        idx += 1;
    }
    statements.push(contracts::authz::StatementTrace {
        sid: Some("DecidingExplicitDeny".into()),
        effect: Effect::Deny,
        action_match: true,
        resource_match: true,
        principal_match: None,
        conditions: Vec::new(),
        outcome: StageOutcome::Denied,
    });
    EvalTrace {
        decision: Decision::Deny(DenyReason::EXPLICIT_DENY),
        deciding_stage: EvalStage::ExplicitDeny,
        sources: vec![PolicySourceTrace {
            source: PolicySource::Identity,
            policy_arn: "arn:gamja:iam::acme:policy/large-policy".into(),
            hidden: false,
            statements,
        }],
        truncated: false,
    }
}

fn craft_trace_with_exact_compressed_len(target: usize) -> EvalTrace {
    let mut lo = target / 2;
    let mut hi = target * 2;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let len = compress_trace_raw(&trace_with_noise(mid, 0x1234_5678_9abc_def1))
            .unwrap()
            .len();
        if len < target {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    for salt in 1u64..=128 {
        let seed = 0x1234_5678_9abc_def1u64.wrapping_add(salt.wrapping_mul(0x517c_c1b7_2722_0a95));
        for delta in -24isize..=24 {
            let chars = lo.saturating_add_signed(delta);
            let candidate = trace_with_noise(chars, seed);
            let len = compress_trace_raw(&candidate).unwrap().len();
            if len == target {
                return candidate;
            }
        }
    }
    panic!("failed to craft trace with exact compressed length {target}");
}

#[test]
fn trace_cap_exact_64kib_and_64kib_plus_1_sets_truncated() -> Result<()> {
    let at_cap = craft_trace_with_exact_compressed_len(MAX_DENIAL_TRACE_BYTES);
    assert_eq!(compress_trace_raw(&at_cap)?.len(), MAX_DENIAL_TRACE_BYTES);
    let encoded_ok = encode_trace(&at_cap)?;
    assert!(!encoded_ok.truncated);
    assert_eq!(encoded_ok.bytes.len(), MAX_DENIAL_TRACE_BYTES);
    let decoded_ok = decode_trace(&encoded_ok.bytes)?;
    assert!(!decoded_ok.truncated);
    assert_eq!(decoded_ok, at_cap);

    let over_cap = craft_trace_with_exact_compressed_len(MAX_DENIAL_TRACE_BYTES + 1);
    assert_eq!(
        compress_trace_raw(&over_cap)?.len(),
        MAX_DENIAL_TRACE_BYTES + 1
    );
    let encoded_trunc = encode_trace(&over_cap)?;
    assert!(encoded_trunc.truncated);
    assert!(encoded_trunc.bytes.len() <= MAX_DENIAL_TRACE_BYTES);
    let decoded_trunc = decode_trace(&encoded_trunc.bytes)?;
    assert!(decoded_trunc.truncated);
    assert!(
        decoded_trunc.sources.iter().any(|src| {
            src.statements
                .iter()
                .any(|s| s.sid.as_deref() == Some("DecidingExplicitDeny"))
        }),
        "deciding explicit-deny statement must survive truncation"
    );

    let oversized = vec![0u8; MAX_DENIAL_TRACE_BYTES + 1];
    assert!(decode_trace(&oversized).is_err());
    Ok(())
}

#[test]
fn compressible_trace_over_decoded_cap_round_trips_after_pruning() -> Result<()> {
    let mut trace = sample_denial("acme", "example", 0).trace;
    let mut statement = trace.sources[0].statements[0].clone();
    statement.effect = Effect::Allow;
    statement.outcome = StageOutcome::NotMatched;
    statement.sid = Some("x".repeat(2048));
    trace.sources[0]
        .statements
        .extend(std::iter::repeat_n(statement, 1100));
    let raw = compress_trace_raw(&trace)?;
    assert!(raw.len() < MAX_DENIAL_TRACE_BYTES);
    assert!(decode_trace(&raw).is_err());

    let encoded = encode_trace(&trace)?;
    let decoded = decode_trace(&encoded.bytes)?;
    assert!(encoded.truncated && decoded.truncated);
    assert_eq!(
        decoded.sources[0].statements[0].sid.as_deref(),
        Some("DecidingExplicitDeny")
    );
    assert!(decoded.sources[0].statements.len() < trace.sources[0].statements.len());
    Ok(())
}

#[tokio::test]
async fn timed_out_drain_keeps_the_worker_for_a_second_call() -> Result<()> {
    struct BlockingStorage {
        entered: tokio::sync::Notify,
        release: parking_lot::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl DenialStoragePort for BlockingStorage {
        fn put_denial(&self, _: &AccessDenialRecord) -> Result<()> {
            self.entered.notify_one();
            self.release
                .lock()
                .recv_timeout(Duration::from_secs(5))
                .map_err(Error::backend)
        }
    }

    let (release, recv) = std::sync::mpsc::channel();
    let storage = Arc::new(BlockingStorage {
        entered: tokio::sync::Notify::new(),
        release: parking_lot::Mutex::new(recv),
    });
    let writer = DenialWriter::spawn(storage.clone());
    assert_eq!(
        writer.try_enqueue(sample_denial("acme", "example", 0)),
        EnqueueOutcome::Queued
    );
    tokio::time::timeout(Duration::from_secs(2), storage.entered.notified())
        .await
        .map_err(Error::backend)?;
    assert!(matches!(
        writer.flush_and_shutdown(Duration::from_millis(5)).await,
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(writer.pending_count(), 1);
    let second = writer.flush_and_shutdown(Duration::from_secs(2));
    tokio::pin!(second);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), &mut second)
            .await
            .is_err()
    );
    release.send(()).map_err(Error::backend)?;
    second.await?;
    assert_eq!(writer.metrics().written_total(), 1);
    assert_eq!(writer.pending_count(), 0);
    Ok(())
}

#[test]
fn full_queue_drops_without_blocking_and_increments_counter() {
    let clock = MockClock::new(1_700_000_000_000);
    let (writer, mut rx) = DenialWriter::new_unpolled(DENIAL_QUEUE_CAPACITY, u32::MAX, clock);
    let principal = "arn:gamja:sts::acme:assumed-role/worker/sess-1";

    for i in 0..DENIAL_QUEUE_CAPACITY {
        let outcome = writer.try_enqueue(sample_denial(
            "acme",
            principal,
            1_700_000_000_000 + i as u64,
        ));
        assert_eq!(outcome, EnqueueOutcome::Queued);
    }
    assert_eq!(writer.metrics().dropped_total(), 0);

    for i in 0..100 {
        let outcome = writer.try_enqueue(sample_denial(
            "acme",
            principal,
            1_700_000_010_000 + i as u64,
        ));
        assert_eq!(outcome, EnqueueOutcome::DroppedFull);
    }
    assert_eq!(writer.metrics().dropped_total(), 100);
    assert_eq!(writer.pending_count(), DENIAL_QUEUE_CAPACITY as u64);

    let prom = writer.metrics().render_prometheus();
    assert!(prom.contains("authz_denials_dropped_total 100\n"));

    // Keep rx alive until assertions finish so channel stayed open rather than closed.
    assert!(rx.try_recv().is_ok());
}

#[test]
fn per_principal_rate_limit_at_100_per_sec_boundary_with_paused_clock() {
    let clock = MockClock::new(1_700_000_000_000);
    let (writer, _rx) = DenialWriter::new_unpolled(
        DENIAL_QUEUE_CAPACITY,
        DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC,
        clock.clone(),
    );
    let alice = "arn:gamja:sts::acme:assumed-role/dev/alice";
    let bob = "arn:gamja:sts::acme:assumed-role/dev/bob";

    // Records 1..=100 for alice in second T succeed.
    for i in 0..100u64 {
        assert_eq!(
            writer.try_enqueue(sample_denial("acme", alice, 1_700_000_000_000 + i)),
            EnqueueOutcome::Queued
        );
    }
    assert_eq!(writer.metrics().rate_limited_total(), 0);

    // Record 101..=110 for alice in the same paused second are rate-limited and counted.
    for i in 0..10u64 {
        assert_eq!(
            writer.try_enqueue(sample_denial("acme", alice, 1_700_000_000_200 + i)),
            EnqueueOutcome::RateLimited
        );
    }
    assert_eq!(writer.metrics().rate_limited_total(), 10);
    assert_eq!(writer.metrics().dropped_total(), 0);

    // Bob in the exact same paused second has an independent 100/s allowance.
    for i in 0..100u64 {
        assert_eq!(
            writer.try_enqueue(sample_denial("acme", bob, 1_700_000_000_300 + i)),
            EnqueueOutcome::Queued
        );
    }
    assert_eq!(
        writer.try_enqueue(sample_denial("acme", bob, 1_700_000_000_500)),
        EnqueueOutcome::RateLimited
    );
    assert_eq!(writer.metrics().rate_limited_total(), 11);

    // Advancing the clock by 1 second resets alice's window cleanly.
    clock.advance_ms(1_000);
    for i in 0..100u64 {
        assert_eq!(
            writer.try_enqueue(sample_denial("acme", alice, 1_700_000_001_000 + i)),
            EnqueueOutcome::Queued
        );
    }
    assert_eq!(
        writer.try_enqueue(sample_denial("acme", alice, 1_700_000_001_500)),
        EnqueueOutcome::RateLimited
    );
    assert_eq!(writer.metrics().rate_limited_total(), 12);
    assert!(
        writer
            .metrics()
            .render_prometheus()
            .contains("authz_denials_rate_limited_total 12\n")
    );
}

#[tokio::test]
async fn decision_unchanged_when_sink_fails() -> Result<()> {
    struct FailingStorage;
    impl DenialStoragePort for FailingStorage {
        fn put_denial(&self, _record: &AccessDenialRecord) -> Result<()> {
            Err(Error::Io(std::io::Error::other(
                "simulated denial store outage",
            )))
        }
    }

    let clock = MockClock::new(1_700_000_000_000);
    let tables = mem_tables();
    let store = Arc::new(AuthzStore::new(tables, AuthzQuotas::default())?);
    let root = ActorAuthority::root();
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "acme".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "s3-policy".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AllowPublic",
                        "Effect": "Allow",
                        "Action": s3::GET_OBJECT,
                        "Resource": "arn:gamja:s3:::corp-bucket/public/*"
                    },
                    {
                        "Sid": "DenySecret",
                        "Effect": "Deny",
                        "Action": s3::GET_OBJECT,
                        "Resource": "arn:gamja:s3:::corp-bucket/secret/*"
                    }
                ]
            })
            .to_string(),
        },
    )?;
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "acme".into(),
            name: "reader".into(),
            description: None,
            trust_policy_json: trust_all_policy(),
            attached_policies: vec![Arn::iam_policy("acme", "s3-policy").to_gamja_arn()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let writer = Arc::new(DenialWriter::spawn_with_config(
        Arc::new(FailingStorage),
        DENIAL_QUEUE_CAPACITY,
        DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC,
        clock.clone(),
    ));
    let emitter = Arc::new(
        DenialEmitter::with_clock(Duration::from_secs(60), None, clock.clone())
            .with_record_sink(writer.clone()),
    );
    let authorizer = Authorizer::new(
        store,
        Arc::new(QuarantineSet::new()),
        emitter,
        120_000,
        4 * 1024 * 1024,
    )
    .with_clock(clock.clone());
    authorizer.record_security_sync();

    let principal = role_principal("acme", "reader", "alice");
    let allow_decision = authorizer.authorize(
        &principal,
        &AuthzRequest::new(s3::GET_OBJECT, "arn:gamja:s3:::corp-bucket/public/a.txt"),
    )?;
    assert_eq!(allow_decision, Decision::Allow);

    let req_id = RequestId::try_new().unwrap();
    let deny_decision = authorizer.authorize(
        &principal,
        &AuthzRequest::new(s3::GET_OBJECT, "arn:gamja:s3:::corp-bucket/secret/x.txt")
            .with_request_id(req_id),
    )?;
    assert_eq!(deny_decision.deny_kind(), Some(DenyKind::ExplicitDeny));
    assert!(deny_decision.trace().is_none());

    assert!(writer.wait_drained(Duration::from_secs(5)).await);
    assert_eq!(writer.metrics().write_errors_total(), 1);
    assert_eq!(writer.metrics().written_total(), 0);
    writer.flush_and_shutdown(Duration::from_secs(5)).await?;
    Ok(())
}

#[test]
fn ttl_is_set_to_7_days_and_records_expire_after_ttl() -> Result<()> {
    let tables = mem_tables();
    let t0_secs = 1_700_000_000u64;
    let t0_ms = t0_secs * 1_000 + 500;
    let clock = MockClock::new(t0_ms);
    let store = AccessDenialStore::with_clock(tables.clone(), clock.clone());

    let record = sample_denial("acme", "arn:gamja:sts::acme:assumed-role/dev/alice", t0_ms);
    let expected_ttl = t0_secs + ACCESS_DENIAL_TTL_SECS;
    assert_eq!(ACCESS_DENIAL_TTL_SECS, 7 * 86_400);
    assert_eq!(record.ttl, expected_ttl);
    store.put_denial(&record)?;

    // Verify raw table item persisted the canonical `ttl` attribute.
    let table_id = tables.ensure_table(&auth_denials_spec())?;
    let raw = tables
        .tables()
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("acme".into()),
                sk: Some(KeyScalar::String(record.request_id.clone())),
            },
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
        })?
        .item
        .expect("raw denial item must exist");
    assert_eq!(
        raw.get(AUTH_DENIALS_TTL_ATTR),
        Some(&AttributeValue::N(expected_ttl.to_string()))
    );

    // One second before TTL expiry: record is still returned.
    clock.set_ms((expected_ttl - 1) * 1_000);
    assert!(
        store
            .get_denial("acme", &record.request_id, |_| Ok(()))?
            .is_some()
    );
    assert_eq!(
        store
            .list_denials("acme", &ListDenialsQuery::default(), None, Ok)?
            .items
            .len(),
        1
    );

    // At TTL boundary: record has expired and is no longer returned.
    clock.set_ms(expected_ttl * 1_000);
    assert!(
        store
            .get_denial("acme", &record.request_id, |_| Ok(()))?
            .is_none()
    );
    assert!(
        store
            .list_denials("acme", &ListDenialsQuery::default(), None, Ok)?
            .items
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn default_denial_listing_respects_response_budget_and_preserves_cursor_order() -> Result<()>
{
    let tables = mem_tables();
    let origin = "http://127.0.0.1:9443";
    let auth = Authority::new(
        tables,
        Config::from_network(AuthNetworkConfig::from_parts(origin, true, None)?),
    )
    .await?;
    let mut record = sample_denial("root", "anonymous", model::time::now_ms());
    record.trace.sources[0].statements[0].sid = Some("repeated".repeat(160_000));
    let trace_size = serde_json::to_vec(&record.trace)
        .map_err(Error::backend)?
        .len();
    let row_count = 6;
    assert!(trace_size * row_count > MAX_DENIAL_PAGE_BYTES);
    let expected = (0..row_count)
        .rev()
        .map(|index| format!("denial-{index}"))
        .collect::<Vec<_>>();
    for id in &expected {
        record.request_id.clone_from(id);
        auth.denial_store().put_denial(&record)?;
    }

    let mut query = ListDenialsQuery::default();
    let mut seen = Vec::new();
    for _ in 0..row_count {
        let page = auth.list_access_denials(None, query.clone()).await?;
        let body = serde_json::to_vec(&page).map_err(Error::backend)?;
        assert!(body.len() <= MAX_DENIAL_PAGE_BYTES);
        assert!(!page.items.is_empty());
        seen.extend(page.items.into_iter().map(|record| record.request_id));
        query.page = page.next_page;
        if query.page.is_none() {
            break;
        }
    }
    assert_eq!(seen, expected);
    assert!(query.page.is_none());
    auth.quiesce(Duration::from_secs(2)).await?;
    Ok(())
}

#[tokio::test]
async fn denied_s3_get_object_self_read_cross_principal_trace_filter_and_cross_account()
-> Result<()> {
    let tables = mem_tables();
    let origin = "http://127.0.0.1:9443";
    let mut cfg = Config::from_network(AuthNetworkConfig::from_parts(origin, true, None)?);
    cfg.providers.oidc = Some(crate::OidcConfig::new("https://idp.test", "client-1"));
    let cloud_events = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let events_sink = Arc::clone(&cloud_events);
    cfg.ports.authz_denial_sink = Some(Arc::new(move |ev| {
        events_sink.lock().push(ev);
    }));
    let auth = Authority::new(tables.clone(), cfg).await?;
    let store = auth.authz_store();
    let root = ActorAuthority::root();

    for ns in ["acme", "beta"] {
        store.upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: ns.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
    }

    // Policy attached to alice: explicit Deny with Sid + readable policy permission on itself,
    // NO iam:GetAccessDenial or iam:ListAccessDenials.
    let deny_policy_arn = Arn::iam_policy("acme", "alice-s3-policy").to_gamja_arn();
    let hidden_policy_arn = Arn::iam_policy("acme", "corp-hidden-policy").to_gamja_arn();
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "alice-s3-policy".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "ReadOwnPolicy",
                        "Effect": "Allow",
                        "Action": iam::GET_POLICY,
                        "Resource": deny_policy_arn
                    },
                    {
                        "Sid": "DenyRestrictedPrefix",
                        "Effect": "Deny",
                        "Action": s3::GET_OBJECT,
                        "Resource": "arn:gamja:s3:::corp-bucket/restricted/*",
                        "Condition": {
                            "IpAddress": { "aws:SourceIp": "10.99.0.0/16" }
                        }
                    }
                ]
            })
            .to_string(),
        },
    )?;
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "corp-hidden-policy".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "SecretInternalRule",
                    "Effect": "Deny",
                    "Action": s3::DELETE_BUCKET,
                    "Resource": "arn:gamja:s3:::corp-bucket"
                }]
            })
            .to_string(),
        },
    )?;
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "denials-only".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "AllowDenialAudit",
                    "Effect": "Allow",
                    "Action": [iam::GET_ACCESS_DENIAL, iam::LIST_ACCESS_DENIALS],
                    "Resource": Arn::iam_denial("acme", "*").to_gamja_arn()
                }]
            })
            .to_string(),
        },
    )?;
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "denials-and-policies".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AllowDenialAudit",
                        "Effect": "Allow",
                        "Action": [iam::GET_ACCESS_DENIAL, iam::LIST_ACCESS_DENIALS],
                        "Resource": Arn::iam_denial("acme", "*").to_gamja_arn()
                    },
                    {
                        "Sid": "AllowReadAllPolicies",
                        "Effect": "Allow",
                        "Action": iam::GET_POLICY,
                        "Resource": "arn:gamja:iam::acme:policy/*"
                    }
                ]
            })
            .to_string(),
        },
    )?;
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "beta".into(),
            name: "beta-wildcard".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "BetaFullIam",
                    "Effect": "Allow",
                    "Action": iam::ALL,
                    "Resource": "*"
                }]
            })
            .to_string(),
        },
    )?;

    for (ns, name, policies) in [
        (
            "acme",
            "alice",
            vec![hidden_policy_arn.clone(), deny_policy_arn.clone()],
        ),
        ("acme", "bob", Vec::new()),
        (
            "acme",
            "auditor-blind",
            vec![Arn::iam_policy("acme", "denials-only").to_gamja_arn()],
        ),
        (
            "acme",
            "auditor-full",
            vec![Arn::iam_policy("acme", "denials-and-policies").to_gamja_arn()],
        ),
        (
            "beta",
            "beta-admin",
            vec![Arn::iam_policy("beta", "beta-wildcard").to_gamja_arn()],
        ),
    ] {
        store.upsert_role(
            &root,
            UpsertRoleInput {
                namespace: ns.into(),
                name: name.into(),
                description: None,
                trust_policy_json: trust_all_policy(),
                attached_policies: policies,
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
    }
    auth.sync_authz_epoch()?;

    let role_arn = Arn::iam_role("acme", "alice").to_gamja_arn();
    let issued = auth
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity: Identity {
                provider: IdentityProvider::Oidc,
                issuer: "https://idp.test".into(),
                subject: "alice-subj".into(),
                ..Identity::default()
            },
            token_exp: model::time::now_secs() + 3600,
            email_verified: None,
            role_arn: &role_arn,
            session_name: "sigv4-session-name",
            duration_seconds: None,
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?;
    let signing = auth
        .signing_session(&issued.credentials.access_key_id)
        .await?
        .expect("issued key must resolve");
    let alice_principal = signing
        .authz_principal()
        .expect("issued key must represent Alice");
    let req_id = RequestId::try_new().unwrap();
    let mut s3_req = AuthzRequest::new(
        s3::GET_OBJECT,
        "arn:gamja:s3:::corp-bucket/restricted/report.pdf",
    )
    .with_request_id(req_id);
    s3_req.source_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 99, 1, 7)));
    let decision = auth.authorizer().authorize(alice_principal, &s3_req)?;
    assert_eq!(decision.deny_kind(), Some(DenyKind::ExplicitDeny));
    // Gateways discard DenyReason content and only inspect `is_allow()`.
    assert!(!decision.is_allow());
    // CloudEvent sink still receives zero trace statements.
    assert_eq!(cloud_events.lock().len(), 1);
    assert!(
        !serde_json::to_string(&cloud_events.lock()[0])
            .unwrap()
            .contains("DenyRestrictedPrefix")
    );

    assert!(
        auth.denial_writer()
            .wait_drained(Duration::from_secs(5))
            .await
    );

    let http_get = |ns: &str, role: &str, subject: &str, uri: String| {
        let auth = auth.clone();
        let role_arn = Arn::iam_role(ns, role).to_gamja_arn();
        let subject = subject.to_owned();
        async move {
            let session = auth
                .create_session(SessionPrincipal::External {
                    identity: Box::new(Identity {
                        provider: IdentityProvider::Oidc,
                        issuer: "https://idp.test".into(),
                        subject,
                        ..Identity::default()
                    }),
                    role_arn,
                })
                .await?;
            let req = Request::get(&uri)
                .header("cookie", format!("gamja_session={}", session.cookie))
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = auth
                .handle_buffered_http_request(
                    req,
                    FrontDoorTransport::direct_plaintext(Ipv4Addr::LOCALHOST.into()),
                )
                .await;
            let status = resp.status().as_u16();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            Ok::<(u16, Bytes), Error>((status, bytes))
        }
    };

    // 1. Self-read allowed without iam:GetAccessDenial; trace names deciding statement and hides
    //    unreadable policies per D2 filter.
    let (status, body) = http_get(
        "acme",
        "alice",
        "alice-subj",
        format!("/auth/v1/denials/{req_id}"),
    )
    .await?;
    assert_eq!(status, 200);
    let rec: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(rec["is_owner"], true);
    assert!(rec.get("owner_id").is_none());
    assert_eq!(rec["request_id"], json!(req_id.to_string()));
    assert_eq!(rec["action"], json!(s3::GET_OBJECT));
    assert_eq!(
        rec["resource"],
        json!("arn:gamja:s3:::corp-bucket/restricted/report.pdf")
    );
    assert_eq!(rec["service"], json!("s3"));
    assert_eq!(rec["source_ip"], json!("10.99.1.7"));
    let at_ms = rec["at_ms"].as_u64().unwrap();
    assert_eq!(
        rec["ttl"].as_u64().unwrap(),
        AccessDenialRecord::ttl_for_at_ms(at_ms)
    );
    let sources = rec["trace"]["sources"].as_array().unwrap();
    let own_src = sources
        .iter()
        .find(|s| s["policy_arn"] == deny_policy_arn)
        .expect("alice readable policy must be present");
    assert!(
        own_src["statements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["sid"] == json!("DenyRestrictedPrefix")),
        "trace must name deciding statement DenyRestrictedPrefix: {own_src}"
    );
    let hidden_src = sources
        .iter()
        .find(|s| s["policy_arn"] == hidden_policy_arn)
        .expect("hidden policy must still appear redacted");
    assert_eq!(hidden_src["hidden"], json!(true));
    assert!(hidden_src.get("statements").is_none());

    // Self-list works without iam:ListAccessDenials.
    let (status, body) = http_get("acme", "alice", "alice-subj", "/auth/v1/denials".into()).await?;
    assert_eq!(status, 200);
    let list: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);

    // A console session for the same subject may read an STS denial even when its display ARN differs.
    let console_alice = role_principal("acme", "alice", "alice-subj");
    let filtered = auth
        .list_access_denials(
            Some(&console_alice),
            ListDenialsQuery {
                principal_arn: Some(alice_principal.arn().to_owned()),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(filtered.items[0].request_id, req_id.to_string());
    assert_ne!(console_alice.arn(), alice_principal.arn());
    let collision = test_principal(
        "acme",
        "alice",
        "sigv4-session-name",
        "alice-subj",
        "https://other-idp.test",
        AuthMethod::OidcCookie,
    );
    assert_eq!(collision.arn(), alice_principal.arn());
    assert!(matches!(
        auth.get_access_denial(Some(&collision), &req_id.to_string())
            .await,
        Err(Error::Unauthorized)
    ));
    // The denied IAM lookup can asynchronously create an audit row owned by the collision caller.
    let listing = auth
        .list_access_denials(
            Some(&collision),
            ListDenialsQuery {
                principal_arn: Some(alice_principal.arn().to_owned()),
                action: Some(s3::GET_OBJECT.to_owned()),
                ..Default::default()
            },
        )
        .await?;
    assert!(listing.items.is_empty());

    // 2. Cross-principal read denied without iam:GetAccessDenial / iam:ListAccessDenials.
    let (status, _) = http_get(
        "acme",
        "bob",
        "bob-subj",
        format!("/auth/v1/denials/{req_id}"),
    )
    .await?;
    assert_eq!(status, 401);
    let (status, body) = http_get(
        "acme",
        "bob",
        "bob-subj",
        format!(
            "/auth/v1/denials?principal_arn={}",
            model::encoding::uri_encode(alice_principal.arn().as_bytes())
        ),
    )
    .await?;
    assert_eq!(status, 200);
    let filtered: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(filtered["items"], json!([]));
    let (status, body) = http_get("acme", "bob", "bob-subj", "/auth/v1/denials".into()).await?;
    assert_eq!(status, 200);
    let bob_list: Value = serde_json::from_slice(&body).unwrap();
    let bob_arn = role_principal("acme", "bob", "bob-subj").arn().to_owned();
    assert!(
        bob_list["items"].as_array().unwrap().iter().all(|item| {
            item["principal_arn"] == json!(bob_arn)
                && item["request_id"] != json!(req_id.to_string())
        }),
        "bob must never see alice's denials: {bob_list}"
    );

    // 3. Cross-principal read WITH iam:GetAccessDenial applies D2 trace filter per reader.
    let (status, body) = http_get(
        "acme",
        "auditor-blind",
        "blind-subj",
        format!("/auth/v1/denials/{req_id}"),
    )
    .await?;
    assert_eq!(status, 200);
    let blind_rec: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(blind_rec["is_owner"], false);
    assert!(blind_rec.get("owner_id").is_none());
    for src in blind_rec["trace"]["sources"].as_array().unwrap() {
        assert_eq!(src["hidden"], json!(true));
        assert!(src.get("statements").is_none());
    }
    assert!(!blind_rec.to_string().contains("DenyRestrictedPrefix"));
    assert!(!blind_rec.to_string().contains("SecretInternalRule"));

    let (status, body) = http_get(
        "acme",
        "auditor-full",
        "full-subj",
        format!("/auth/v1/denials/{req_id}"),
    )
    .await?;
    assert_eq!(status, 200);
    let full_rec: Value = serde_json::from_slice(&body).unwrap();
    assert!(full_rec.to_string().contains("DenyRestrictedPrefix"));
    assert!(full_rec.to_string().contains("SecretInternalRule"));

    // 4. Cross-account isolation: beta-admin with `iam:*` on `*` can NEVER read acme's denial.
    let (status, _) = http_get(
        "beta",
        "beta-admin",
        "beta-subj",
        format!("/auth/v1/denials/{req_id}"),
    )
    .await?;
    assert_eq!(status, 404);
    let (status, _) = http_get(
        "beta",
        "beta-admin",
        "beta-subj",
        "/auth/v1/denials?account=acme".into(),
    )
    .await?;
    assert_eq!(status, 401);
    let (status, body) =
        http_get("beta", "beta-admin", "beta-subj", "/auth/v1/denials".into()).await?;
    assert_eq!(status, 200);
    let beta_list: Value = serde_json::from_slice(&body).unwrap();
    assert!(beta_list["items"].as_array().unwrap().is_empty());

    // 5. Filtering (action, since_ms) and cursor pagination (newest-first, no skips/dups).
    for (offset_ms, action) in [
        (1_000u64, s3::PUT_OBJECT),
        (2_000, s3::DELETE_OBJECT),
        (3_000, s3::PUT_OBJECT),
    ] {
        let mut r = sample_denial("acme", alice_principal.arn(), 1_900_000_000_000 + offset_ms);
        r.action = action.to_owned();
        r.ttl = AccessDenialRecord::ttl_for_at_ms(model::time::now_ms());
        auth.denial_store().put_denial(&r)?;
    }
    let (status, body) = http_get(
        "acme",
        "auditor-full",
        "full-subj",
        "/auth/v1/denials?action=s3:PutObject&since_ms=1900000001500".into(),
    )
    .await?;
    assert_eq!(status, 200);
    let filtered: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(filtered["items"].as_array().unwrap().len(), 1);

    let (status, body) = http_get(
        "acme",
        "auditor-full",
        "full-subj",
        "/auth/v1/denials?limit=2".into(),
    )
    .await?;
    assert_eq!(status, 200);
    let page1: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    let next = page1["next_page"].as_str().expect("next_page expected");
    let (status, body) = http_get(
        "acme",
        "auditor-full",
        "full-subj",
        format!("/auth/v1/denials?limit=2&page={next}"),
    )
    .await?;
    assert_eq!(status, 200);
    let page2: Value = serde_json::from_slice(&body).unwrap();
    let ids1: Vec<&str> = page1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["request_id"].as_str().unwrap())
        .collect();
    let ids2: Vec<&str> = page2["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["request_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids2.len(), 2);
    assert!(ids1.iter().all(|id| !ids2.contains(id)));

    // A self-read page can exhaust its scan budget without finding a visible record.
    // Populate a recent range with another issuer that shares the display ARN.
    for i in 0..20 {
        let mut record = sample_denial("acme", console_alice.arn(), model::time::now_ms());
        record.owner_id = denial_owner_id(&collision);
        record.request_id = format!("Z-foreign-{i:02}");

        auth.denial_store().put_denial(&record)?;
    }
    // A corrupt trace in another owner's row must not poison a self-read page.
    let table_id = tables.ensure_table(&auth_denials_spec())?;
    let mut corrupt = tables
        .tables()
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("acme".into()),
                sk: Some(KeyScalar::String("Z-foreign-19".into())),
            },
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
        })?
        .item
        .expect("foreign record");
    corrupt.insert("trace".into(), AttributeValue::B(vec![0]));
    tables.tables().put_item(&PutItemReq {
        table_id,
        item: corrupt,
        condition: None,
        return_values: ReturnValues::None,
    })?;

    let first = auth
        .list_access_denials(
            Some(&console_alice),
            ListDenialsQuery {
                limit: Some(1),
                ..Default::default()
            },
        )
        .await?;
    assert!(first.items.is_empty());
    let cursor = first
        .next_page
        .expect("bounded scan must return a continuation");
    assert!(cursor.starts_with("c1."));
    assert!(!cursor.contains("Z-foreign"));
    let query = ListDenialsQuery {
        limit: Some(1),
        page: Some(cursor),
        ..Default::default()
    };
    assert!(matches!(
        auth.list_access_denials(Some(&collision), query.clone())
            .await,
        Err(Error::InvalidArgument(_))
    ));
    let next = auth
        .list_access_denials(Some(&console_alice), query)
        .await?;

    assert_eq!(next.items[0].request_id, req_id.to_string());
    check_owner_scope(&auth).await?;
    check_owner_replay(&auth, &req_id.to_string()).await?;
    auth.last_security_sync_ms.store(0, Ordering::Release);
    assert!(matches!(
        auth.get_access_denial(Some(&console_alice), &req_id.to_string())
            .await,
        Err(Error::Unauthorized)
    ));

    auth.quiesce(Duration::from_secs(5)).await?;
    Ok(())
}

#[tokio::test]
async fn local_admin_can_read_legacy_detail_but_has_no_owner_identity() -> Result<()> {
    let mut cfg = Config::from_network(AuthNetworkConfig::from_parts(
        "http://127.0.0.1:9443",
        true,
        None,
    )?);
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Strong-Admin-Pass-9876!".into()));
    let auth = Authority::new(mem_tables(), cfg).await?;
    let session = auth.create_session(SessionPrincipal::LocalAdmin).await?;
    let row = sample_denial("root", "arn:gamja:iam::root:root", model::time::now_ms());
    auth.denial_store().put_denial(&row)?;
    let response = auth
        .handle_get_denial(&row.request_id, &session.cookie)
        .await?;
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let detail: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(detail["is_owner"], false);
    assert!(detail.get("owner_id").is_none());
    assert!(matches!(
        auth.handle_list_denials("own_only=true", &session.cookie)
            .await,
        Err(Error::Unauthorized)
    ));
    auth.quiesce(Duration::from_secs(5)).await?;
    Ok(())
}

async fn check_owner_scope(auth: &Authority) -> Result<()> {
    let viewer = role_principal("acme", "auditor-blind", "blind-subj");
    let other = test_principal(
        "acme",
        "auditor-blind",
        "blind-subj",
        "blind-subj",
        "https://other-idp.test",
        AuthMethod::OidcCookie,
    );
    assert_eq!(viewer.arn(), other.arn());
    let session = auth
        .create_session(SessionPrincipal::External {
            identity: Box::new(Identity {
                provider: IdentityProvider::Oidc,
                issuer: "https://idp.test".into(),
                subject: "blind-subj".into(),
                ..Identity::default()
            }),
            role_arn: Arn::iam_role("acme", "auditor-blind").to_gamja_arn(),
        })
        .await?;
    let cookie = &session.cookie;
    for invalid in [
        "own_only",
        "own_only=1",
        "own_only=True",
        "own_only=true&own%5Fonly=false",
    ] {
        assert!(matches!(
            auth.handle_list_denials(invalid, cookie).await,
            Err(Error::InvalidArgument(_))
        ));
    }
    for missing in [None, Some(&Principal::anonymous())] {
        assert!(matches!(
            auth.list_access_denials(
                missing,
                ListDenialsQuery {
                    own_only: true,
                    ..Default::default()
                }
            )
            .await,
            Err(Error::Unauthorized)
        ));
    }

    // Descending IDs put a different issuer, a legacy row and a filtered action first.
    for (id, owner, action) in [
        ("zz5", Some(&other), s3::GET_OBJECT),
        ("zz4", None, s3::GET_OBJECT),
        ("zz3", Some(&viewer), s3::PUT_OBJECT),
        ("zz2", Some(&viewer), s3::GET_OBJECT),
        ("zz1", Some(&viewer), s3::GET_OBJECT),
    ] {
        let mut row = sample_denial("acme", viewer.arn(), model::time::now_ms());
        row.owner_id = owner.and_then(denial_owner_id);
        row.request_id = id.into();
        row.action = action.into();
        auth.denial_store().put_denial(&row)?;
        let response = auth.handle_get_denial(id, cookie).await?;
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let detail: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(detail["is_owner"], matches!(id, "zz1" | "zz2" | "zz3"));
        assert!(detail.get("owner_id").is_none());
        assert_eq!(detail["trace"]["sources"][0]["hidden"], true);
        assert!(!detail.to_string().contains("DecidingExplicitDeny"));
        if id == "zz5" || id == "zz4" {
            assert!(matches!(
                auth.replay_access_denial(cookie, &session.csrf_token, id)
                    .await,
                Err(Error::NotFound)
            ));
        }
    }

    let list = |query: String| async move {
        let response = auth.handle_list_denials(&query, cookie).await?;
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Ok::<Value, Error>(serde_json::from_slice(&bytes).unwrap())
    };
    let base = format!(
        "limit=1&action={}&principal_arn={}",
        s3::GET_OBJECT,
        model::encoding::uri_encode(viewer.arn().as_bytes())
    );
    let own = format!("{base}&own_only=true");
    let default = list(base.clone()).await?;
    assert_eq!(default["items"][0]["request_id"], "zz5");
    let first = list(own.clone()).await?;
    assert_eq!(first["items"][0]["request_id"], "zz2");
    assert_eq!(first["items"][0]["trace"]["sources"][0]["hidden"], true);
    assert!(!first.to_string().contains("owner_id"));
    assert!(!first.to_string().contains("is_owner"));
    let cursor = first["next_page"].as_str().unwrap();
    let other_cursor = default["next_page"].as_str().unwrap();
    for query in [
        format!("{base}&page={cursor}"),
        format!("{own}&page={other_cursor}"),
    ] {
        assert!(matches!(list(query).await, Err(Error::InvalidArgument(_))));
    }
    let second = list(format!("{own}&page={cursor}")).await?;
    assert_eq!(second["items"][0]["request_id"], "zz1");
    Ok(())
}

async fn check_owner_replay(auth: &Authority, id: &str) -> Result<()> {
    let login = |ns: &str, role: &str, subject: &str| {
        auth.create_session(SessionPrincipal::External {
            identity: Box::new(Identity {
                provider: IdentityProvider::Oidc,
                issuer: "https://idp.test".into(),
                subject: subject.into(),
                ..Identity::default()
            }),
            role_arn: Arn::iam_role(ns, role).to_gamja_arn(),
        })
    };
    for (ns, role, sub) in [
        ("acme", "bob", "bob-subj"),
        ("acme", "auditor-full", "audit"),
        ("beta", "beta-admin", "alice-subj"),
    ] {
        let viewer = login(ns, role, sub).await?;
        for key in [id, "absent"] {
            assert!(matches!(
                auth.replay_access_denial(&viewer.cookie, &viewer.csrf_token, key)
                    .await,
                Err(Error::NotFound)
            ));
        }
    }
    let alice = login("acme", "alice", "alice-subj").await?;
    let principal = auth
        .console_action_principal(&alice.cookie, &alice.csrf_token, None)
        .await?;
    let resource = "arn:gamja:s3:::corp-bucket/restricted/report.pdf";
    let cookie_id = RequestId::try_new().unwrap();
    let mut request = AuthzRequest::new(s3::GET_OBJECT, resource).with_request_id(cookie_id);
    request.secure_transport = Some(true);
    assert!(
        !auth
            .authorizer()
            .authorize(&principal, &request)?
            .is_allow()
    );
    assert!(
        auth.denial_writer()
            .wait_drained(Duration::from_secs(5))
            .await
    );
    let cookie_id = cookie_id.to_string();
    let mut record = auth
        .get_access_denial(Some(&principal), &cookie_id)
        .await?
        .unwrap();
    assert_eq!(
        record.context.as_ref().unwrap().secure_transport,
        Some(true)
    );
    let written = auth.denial_writer().metrics().written_total();
    let denied = auth
        .replay_access_denial(&alice.cookie, &alice.csrf_token, id)
        .await?;
    assert!(denied["decision"].get("deny").is_some());
    assert!(
        denied["trace"]["sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["hidden"] == true && s.get("statements").is_none())
    );
    assert!(!denied.to_string().contains("SecretInternalRule"));
    record.context = None;
    record.request_id = "no-context".into();
    auth.denial_store().put_denial(&record)?;
    let legacy = auth
        .replay_access_denial(&alice.cookie, &alice.csrf_token, "no-context")
        .await?;
    assert_eq!(legacy["unreproduced"], json!(["request_context"]));
    auth.authz_store().upsert_policy(&ActorAuthority::root(), UpsertPolicyInput {
        namespace: "acme".into(), name: "alice-s3-policy".into(), description: None,
        policy_json: json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action": s3::GET_OBJECT, "Resource":resource}]}).to_string()
    })?;
    auth.sync_authz_epoch()?;
    for key in [id, cookie_id.as_str()] {
        let allowed = auth
            .replay_access_denial(&alice.cookie, &alice.csrf_token, key)
            .await?;
        assert_eq!(allowed["decision"], "allow");
        assert_eq!(allowed["unreproduced"], json!([]));
    }
    assert!(
        auth.denial_writer()
            .wait_drained(Duration::from_secs(5))
            .await
    );
    assert_eq!(auth.denial_writer().metrics().written_total(), written);
    Ok(())
}

#[test]
fn deny_moves_trace_into_sink_after_admission_and_skips_build_on_rejection() -> Result<()> {
    struct CountingSink {
        inner: Arc<DenialWriter>,
        builds: AtomicU64,
    }

    impl DenialRecordSink for CountingSink {
        fn record(&self, principal_arn: &str, build: &mut dyn FnMut() -> AccessDenialRecord) {
            self.inner.record(principal_arn, &mut || {
                self.builds.fetch_add(1, Ordering::AcqRel);
                build()
            });
        }
    }

    let clock = MockClock::new(1_700_000_000_000);
    let tables = mem_tables();
    let store = Arc::new(AuthzStore::new(tables, AuthzQuotas::default())?);
    let root = ActorAuthority::root();
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "acme".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "acme".into(),
            name: "reader".into(),
            description: None,
            trust_policy_json: trust_all_policy(),
            attached_policies: Vec::new(),
            inline_policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "AllowPublic",
                            "Effect": "Allow",
                            "Action": s3::GET_OBJECT,
                            "Resource": "arn:gamja:s3:::corp-bucket/public/*"
                        },
                        {
                            "Sid": "DenyPrivate",
                            "Effect": "Deny",
                            "Action": s3::GET_OBJECT,
                            "Resource": "arn:gamja:s3:::corp-bucket/private/*"
                        }
                    ]
                })
                .to_string(),
            ),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let (writer, mut rx) = DenialWriter::new_unpolled(1, 1, clock.clone());
    let writer = Arc::new(writer);
    let sink = Arc::new(CountingSink {
        inner: writer.clone(),
        builds: AtomicU64::new(0),
    });
    let emitter = Arc::new(
        DenialEmitter::with_clock(Duration::from_secs(60), None, clock.clone())
            .with_record_sink(sink.clone()),
    );
    let authorizer = Authorizer::new(
        store,
        Arc::new(QuarantineSet::new()),
        emitter,
        120_000,
        4 * 1024 * 1024,
    )
    .with_clock(clock.clone());
    authorizer.record_security_sync();

    let alice = role_principal("acme", "reader", "alice");
    let bob = role_principal("acme", "reader", "bob");

    // 1. Admitted deny moves the complete EvalTrace into the sink; caller gets decision + request id.
    let admitted_id = RequestId::try_new().map_err(Error::backend)?;
    let admitted = authorizer.authorize(
        &alice,
        &AuthzRequest::new(s3::GET_OBJECT, "arn:gamja:s3:::corp-bucket/private/secret")
            .with_request_id(admitted_id),
    )?;
    assert_eq!(admitted.deny_kind(), Some(DenyKind::ExplicitDeny));
    assert!(admitted.trace().is_none());
    assert_eq!(sink.builds.load(Ordering::Acquire), 1);

    // 2. Rate-limited deny must not invoke the trace/record builder.
    let rate_limited_id = RequestId::try_new().map_err(Error::backend)?;
    let rate_limited = authorizer.authorize(
        &alice,
        &AuthzRequest::new(s3::GET_OBJECT, "arn:gamja:s3:::corp-bucket/private/secret")
            .with_request_id(rate_limited_id),
    )?;
    assert_eq!(rate_limited.deny_kind(), Some(DenyKind::ExplicitDeny));
    assert!(rate_limited.trace().is_none());
    assert_eq!(sink.builds.load(Ordering::Acquire), 1);
    assert_eq!(writer.metrics().rate_limited_total(), 1);

    // 3. Queue-full deny for a distinct principal must not invoke the trace/record builder.
    let full_id = RequestId::try_new().map_err(Error::backend)?;
    let full = authorizer.authorize(
        &bob,
        &AuthzRequest::new(s3::GET_OBJECT, "arn:gamja:s3:::corp-bucket/private/secret")
            .with_request_id(full_id),
    )?;
    assert_eq!(full.deny_kind(), Some(DenyKind::ExplicitDeny));
    assert!(full.trace().is_none());
    assert_eq!(sink.builds.load(Ordering::Acquire), 1);
    assert_eq!(writer.metrics().dropped_total(), 1);

    // Verify the single admitted record carries the full, non-best-effort EvalTrace.
    let record = rx.try_recv().map_err(Error::backend)?;
    assert_eq!(record.request_id, admitted_id.to_string());
    assert_eq!(record.deny_reason, DenyKind::ExplicitDeny);
    assert_eq!(record.trace.deciding_stage, EvalStage::ExplicitDeny);
    assert!(
        record.trace.sources.iter().any(|src| {
            src.statements
                .iter()
                .any(|stmt| stmt.sid.as_deref() == Some("DenyPrivate"))
        }),
        "admitted denial must retain full statement trace"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run in release mode on an unloaded host to record deny-path p99 regression guard"]
async fn denial_persistence_p99_budget() -> Result<()> {
    use std::{hint::black_box, time::Instant};

    const BURST: usize = 64;
    const SAMPLES: usize = 48;
    let clock = MockClock::new(model::time::now_ms());
    let tables = mem_tables();
    let store = Arc::new(AuthzStore::new(tables.clone(), AuthzQuotas::default())?);
    let root = ActorAuthority::root();
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "acme".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    let mut statements = (0..48)
        .map(|i| {
            json!({
                "Sid": format!("AllowPrefix{i}"),
                "Effect": "Allow", "Action": s3::GET_OBJECT,
                "Resource": format!("arn:gamja:s3:::corp-bucket/public-{i}/*"),
            })
        })
        .collect::<Vec<_>>();
    statements.push(json!({
        "Sid": "DenyPrivate",
        "Effect": "Deny", "Action": s3::GET_OBJECT, "Resource": "arn:gamja:s3:::corp-bucket/private/*",
    }));
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "acme".into(),
            name: "bench".into(),
            description: None,
            trust_policy_json: trust_all_policy(),
            attached_policies: Vec::new(),
            inline_policy_json: Some(
                json!({"Version": "2012-10-17", "Statement": statements}).to_string(),
            ),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let build_authorizer = |sink: Option<Arc<DenialWriter>>| {
        let mut emitter = DenialEmitter::with_clock(Duration::from_secs(60), None, clock.clone());
        if let Some(writer) = sink {
            emitter = emitter.with_record_sink(writer);
        }
        let authorizer = Authorizer::new(
            store.clone(),
            Arc::new(QuarantineSet::new()),
            Arc::new(emitter),
            120_000,
            4 * 1024 * 1024,
        )
        .with_clock(clock.clone());
        authorizer.record_security_sync();
        authorizer
    };
    let writer = Arc::new(DenialWriter::spawn_with_config(
        Arc::new(AccessDenialStore::with_clock(tables, clock.clone())),
        BURST,
        u32::MAX,
        clock.clone(),
    ));
    let (saturated, _held_receiver) = DenialWriter::new_unpolled(1, u32::MAX, clock.clone());
    let saturated = Arc::new(saturated);
    let baseline = build_authorizer(None);
    let persistence = build_authorizer(Some(writer.clone()));
    let full_queue = build_authorizer(Some(saturated.clone()));
    let principal = role_principal("acme", "bench", "session");
    let evaluate = |authorizer: &Authorizer, samples: &mut Vec<Duration>| -> Result<()> {
        for _ in 0..BURST {
            // Mint the request ID outside the timed section, as the edge/S3 listener does.
            let id = RequestId::try_new().map_err(Error::backend)?;
            let req =
                AuthzRequest::new(s3::GET_OBJECT, "arn:gamja:s3:::corp-bucket/private/report")
                    .with_request_id(id);
            let start = Instant::now();
            let decision = black_box(authorizer.authorize(&principal, &req)?);
            samples.push(start.elapsed());
            assert_eq!(decision.deny_kind(), Some(DenyKind::ExplicitDeny));
        }
        Ok(())
    };

    let mut samples = [Vec::new(), Vec::new(), Vec::new()];
    let authorizers = [&baseline, &persistence, &full_queue];
    for i in 0..(SAMPLES + 4) {
        for slot in [i % 3, (i + 1) % 3, (i + 2) % 3] {
            evaluate(authorizers[slot], &mut samples[slot])?;
            if slot == 1 {
                assert!(writer.wait_drained(Duration::from_secs(5)).await);
            }
        }
        if i < 4 {
            for times in &mut samples {
                times.clear();
            }
        }
    }
    writer.flush_and_shutdown(Duration::from_secs(5)).await?;
    assert_eq!(
        writer.metrics().written_total(),
        ((SAMPLES + 4) * BURST) as u64
    );
    assert_eq!(
        saturated.metrics().dropped_total(),
        ((SAMPLES + 4) * BURST - 1) as u64
    );

    let p99 = samples.each_mut().map(|times| {
        times.sort_unstable();
        times[(times.len() * 99).div_ceil(100) - 1]
    });
    eprintln!(
        "deny p99 baseline={:?}, admitted={:?}, full_queue={:?}",
        p99[0], p99[1], p99[2]
    );
    Ok(())
}

#[test]
fn flood_100k_denials_never_blocks_and_counts_drops() -> Result<()> {
    let clock = MockClock::new(1_700_000_000_000);
    let (writer, mut rx) = DenialWriter::new_unpolled(
        DENIAL_QUEUE_CAPACITY,
        DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC,
        clock.clone(),
    );
    let writer = Arc::new(writer);

    let tables = mem_tables();
    let store = Arc::new(AuthzStore::new(tables, AuthzQuotas::default())?);
    let emitter = Arc::new(
        DenialEmitter::with_clock(Duration::from_secs(60), None, clock.clone())
            .with_record_sink(writer.clone()),
    );
    let authorizer = Authorizer::new(
        store,
        Arc::new(QuarantineSet::new()),
        emitter,
        120_000,
        4 * 1024 * 1024,
    )
    .with_clock(clock.clone());
    authorizer.record_security_sync();

    // 200 distinct principals * 500 denials each = 100,000 denials in the same second:
    // - 200 * 100 = 20,000 pass the per-principal 100/s limiter,
    // - 200 * 400 = 80,000 are counted as rate_limited_total,
    // - of the 20,000 passing the limiter, 8,192 fill the bounded queue and 11,808 are counted
    //   as dropped_total (authz_denials_dropped_total).
    let principals: Vec<Principal> = (0..200)
        .map(|i| role_principal("acme", "flood", &format!("p-{i}")))
        .collect();
    let req = AuthzRequest::new(s3::GET_OBJECT, "arn:gamja:s3:::corp-bucket/file.bin");
    for round in 0..500 {
        for p in &principals {
            let decision = authorizer.authorize(p, &req)?;
            assert!(
                !decision.is_allow(),
                "flood round {round} must never flip deny to allow"
            );
        }
    }

    let snap = writer.metrics().snapshot();
    assert_eq!(snap.rate_limited_total, 80_000);
    assert_eq!(snap.dropped_total, 20_000 - DENIAL_QUEUE_CAPACITY as u64);
    assert_eq!(writer.pending_count(), DENIAL_QUEUE_CAPACITY as u64);

    let mut drained = 0usize;
    while rx.try_recv().is_ok() {
        drained += 1;
    }
    assert_eq!(drained, DENIAL_QUEUE_CAPACITY);
    Ok(())
}
