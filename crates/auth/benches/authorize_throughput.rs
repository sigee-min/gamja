//! Release-mode throughput harness for `Authorizer::authorize` on the cached allow path
//! with authoring namespace boundaries.

use auth::authz::{
    ActorAuthority, Authorizer, AuthzRequest, AuthzStore, DenialEmitter, UpsertNamespaceInput,
    UpsertPolicyInput, UpsertRoleInput,
};
use contracts::{
    QuarantineSet,
    authz::{
        AuthMethod, AuthenticatedPrincipalSpec, AuthzQuotas, Decision, Principal, PrincipalKind,
    },
    iam_actions::{s3, sts},
    table::PlatformTableClient,
};
use contracts_test_support::MemTable;
use model::{Error, Result};
use serde_json::json;
use std::{
    collections::BTreeMap,
    hint::black_box,
    sync::Arc,
    time::{Duration, Instant},
};

const WARMUP_ITERS: usize = 10_000;
const SAMPLES: usize = 15;
const ITERS_PER_SAMPLE: usize = 100_000;
const SHARED_BLOCKED_POLICIES: usize = 8;

fn trust_all() -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": [sts::ASSUME_ROLE, sts::ASSUME_ROLE_WITH_WEB_IDENTITY]
        }]
    })
    .to_string()
}

fn role_principal(ns: &str, role: &str) -> Result<Principal> {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!("arn:gamja:sts::{ns}:assumed-role/{role}/bench-sess"),
        namespace: ns.into(),
        userid: format!("{role}:bench-sess"),
        role_name: Some(role.into()),
        role_session_name: Some("bench-sess".into()),
        source_identity: None,
        issuer: Some("https://idp.example.com".into()),
        sub: Some("bench-user".into()),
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

fn build_authorizer() -> Result<(Authorizer, Principal, Principal)> {
    let tables = PlatformTableClient::from_unified(Arc::new(MemTable::default()));
    let store = Arc::new(AuthzStore::new(tables, AuthzQuotas::default())?);
    let root = ActorAuthority::root();

    let allow_data_bucket = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowDataRead",
            "Effect": "Allow",
            "Action": s3::GET_OBJECT,
            "Resource": "arn:aws:s3:::data-bucket/*"
        }]
    })
    .to_string();

    // Namespace `acme`: boundary permits s3:GetObject on data-bucket/*.
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "acme".into(),
            display_name: None,
            description: None,
            boundary_policy_json: Some(allow_data_bucket.clone()),
        },
    )?;

    // Namespace `restricted`: boundary matches s3:* action candidates but only permits
    // sandbox-bucket/*, so it filters out candidate allows for data-bucket/*.
    let restricted_boundary = json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowSandboxOnly",
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": "arn:aws:s3:::sandbox-bucket/*"
            },
            {
                "Sid": "AllowArchiveOnly",
                "Effect": "Allow",
                "Action": s3::GET_OBJECT,
                "Resource": "arn:aws:s3:::archive-bucket/*"
            }
        ]
    })
    .to_string();
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "restricted".into(),
            display_name: None,
            description: None,
            boundary_policy_json: Some(restricted_boundary),
        },
    )?;

    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "allow-read".into(),
            description: None,
            policy_json: allow_data_bucket.clone(),
        },
    )?;

    let mut shared_attached = Vec::with_capacity(SHARED_BLOCKED_POLICIES + 1);
    for idx in 0..SHARED_BLOCKED_POLICIES {
        let name = format!("allow-{idx}");
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "restricted".into(),
                name: name.clone(),
                description: None,
                policy_json: allow_data_bucket.clone(),
            },
        )?;
        shared_attached.push(format!("restricted/{name}"));
    }
    shared_attached.push("acme/allow-read".into());

    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "acme".into(),
            name: "single-boundary-reader".into(),
            description: None,
            trust_policy_json: trust_all(),
            attached_policies: vec!["acme/allow-read".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3_600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "acme".into(),
            name: "shared-boundary-reader".into(),
            description: None,
            trust_policy_json: trust_all(),
            attached_policies: shared_attached,
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3_600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let denials = Arc::new(DenialEmitter::new(Duration::from_secs(60), None));
    let authorizer = Authorizer::new(
        store,
        Arc::new(QuarantineSet::new()),
        denials,
        3_600_000,
        1 << 20,
    );
    let single_principal = role_principal("acme", "single-boundary-reader")?;
    let shared_principal = role_principal("acme", "shared-boundary-reader")?;
    Ok((authorizer, single_principal, shared_principal))
}

fn run_batch(
    authorizer: &Authorizer,
    principal: &Principal,
    req: &AuthzRequest<'_>,
    iters: usize,
) -> Result<Duration> {
    let start = Instant::now();
    for _ in 0..iters {
        let decision = authorizer.authorize(black_box(principal), black_box(req))?;
        if black_box(decision) != Decision::Allow {
            return Err(Error::InvalidArgument(
                "benchmark expected Decision::Allow".into(),
            ));
        }
    }
    Ok(start.elapsed())
}

fn report(label: &str, sample_durations: &[Duration]) {
    let mut ops_samples: Vec<f64> = sample_durations
        .iter()
        .map(|d| ITERS_PER_SAMPLE as f64 / d.as_secs_f64())
        .collect();
    let mut ns_samples: Vec<f64> = sample_durations
        .iter()
        .map(|d| d.as_secs_f64() * 1e9 / ITERS_PER_SAMPLE as f64)
        .collect();

    let n = ops_samples.len() as f64;
    let mean_ops = ops_samples.iter().sum::<f64>() / n;
    let var_ops = ops_samples
        .iter()
        .map(|v| {
            let diff = v - mean_ops;
            diff * diff
        })
        .sum::<f64>()
        / (n - 1.0);
    let std_ops = var_ops.sqrt();

    let mean_ns = ns_samples.iter().sum::<f64>() / n;
    let var_ns = ns_samples
        .iter()
        .map(|v| {
            let diff = v - mean_ns;
            diff * diff
        })
        .sum::<f64>()
        / (n - 1.0);
    let std_ns = var_ns.sqrt();

    ops_samples.sort_by(f64::total_cmp);
    ns_samples.sort_by(f64::total_cmp);
    let median_ops = ops_samples[ops_samples.len() / 2];
    let min_ops = ops_samples[0];
    let max_ops = ops_samples[ops_samples.len() - 1];
    let median_ns = ns_samples[ns_samples.len() / 2];

    println!(
        "{label}: samples={SAMPLES} iters_per_sample={ITERS_PER_SAMPLE} total_iters={} | \
         throughput_mean={mean_ops:.0} ops/s stddev={std_ops:.0} ops/s ({:.2}%) \
         median={median_ops:.0} ops/s range=[{min_ops:.0}, {max_ops:.0}] | \
         latency_mean={mean_ns:.1} ns/op stddev={std_ns:.1} ns/op median={median_ns:.1} ns/op",
        SAMPLES * ITERS_PER_SAMPLE,
        (std_ops / mean_ops) * 100.0,
    );
}

fn main() -> Result<()> {
    let (authorizer, single_principal, shared_principal) = build_authorizer()?;
    let req = AuthzRequest::new(s3::GET_OBJECT, "arn:aws:s3:::data-bucket/report.parquet");

    // Warm EffectiveSetCache and branch predictors for both scenarios.
    let _ = run_batch(&authorizer, &single_principal, &req, WARMUP_ITERS)?;
    let _ = run_batch(&authorizer, &shared_principal, &req, WARMUP_ITERS)?;

    let mut single_durations = Vec::with_capacity(SAMPLES);
    let mut shared_durations = Vec::with_capacity(SAMPLES);

    // Interleave samples to minimize thermal/scheduler drift between scenarios.
    for _ in 0..SAMPLES {
        single_durations.push(run_batch(
            &authorizer,
            &single_principal,
            &req,
            ITERS_PER_SAMPLE,
        )?);
        shared_durations.push(run_batch(
            &authorizer,
            &shared_principal,
            &req,
            ITERS_PER_SAMPLE,
        )?);
    }

    report("case_a_allow_with_authoring_boundary", &single_durations);
    report(
        "case_b_shared_blocking_boundary_then_allow",
        &shared_durations,
    );
    Ok(())
}
