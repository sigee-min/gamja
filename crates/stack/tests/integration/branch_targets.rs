#![allow(clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use contracts::{
    branch::BranchId,
    branch_stack::{
        CreateStackReq, MemberService, MemberSpec, StackBranchError, StackMember, StackRef,
        StackState, stack_arn,
    },
};
use parking_lot::Mutex;
use serde_json::json;
use stack::{
    deploy::{
        BranchDeployClient, DeployError, StackBranchOwnershipError, deploy_branch, destroy_branch,
        drift_branch, plan_branch,
    },
    engine::{
        self, ApplyOptions, ApplyReport, DEFAULT_LEASE_TTL, DeletionPolicy, DeploymentRecord,
        DriverRegistry, EngineError, JournalEntry, Lease, LeaseIntent, PhysicalId, PhysicalName,
        Plan, PlanError, PlanOptions, ResourceAddr, ResourceGraph, ResourceKind,
        StackBranchBinding, StackStatePort, StackTarget, StateError,
    },
    lower::{MainTarget, TargetResolver, lower},
    outputs::Outputs,
    spec::{SpecErrorKind, ValidatedStack, parse_toml, validate, validate_for_branch},
    target::{
        BranchName, BranchTarget, ResolverOptions, SUPPORTED_BRANCH_MEMBER_KINDS, Target,
        branch_physical_name, collect_branch_members, parse_stack_branch_name, stack_branch_name,
    },
    test_support::{fake::FakeCluster, memory_state::InMemoryStackState},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
};

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "acme";
const ENDPOINT: &str = "https://edge.example";
const SECRET_ARN: &str = "arn:gamja:secretsmanager:us-east-1:acme:secret:shop/db";
const SKIPPED_SECRET_ARN: &str = "arn:gamja:secretsmanager:us-east-1:acme:secret:shop/admin";

fn fixture_spec() -> &'static str {
    r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
account = "acme"

[buckets.assets]
autoIndex = { enabled = true }

[tables.orders]
partitionKey = { name = "pk", type = "S" }
stream = "newAndOldImages"

[tables.embeddings]
partitionKey = { name = "id", type = "S" }
vectorIndexes = [{ name = "vec", vectorAttr = "emb", dimension = 4, metric = "cosine", quantization = "float32", nlist = 1 }]

[iam.policies.reader]
Version = "2012-10-17"
Statement = [{ Effect = "Allow", Action = ["s3:GetObject", "dynamodb:GetItem"], Resource = ["ref:bucket.assets/*", "ref:table.orders"] }]

[iam.roles.worker]
policies = ["reader"]
trust = { kubernetesServiceAccount = { namespace = "shop", name = "worker" } }

[functions.ingest]
runtime = "js"
handler = "index.handler"
code = { bucket = "code-bucket", key = "ingest.zip" }
role = "worker"
secrets = { DB_PASSWORD = { secretArn = "arn:gamja:secretsmanager:us-east-1:acme:secret:shop/db" } }

[triggers.on-order]
function = "ingest"
source = { tableStream = { table = "orders", startingPosition = "latest" } }
onBranch = "skip"

[triggers.tick]
function = "ingest"
source = { schedule = { expression = "rate(5 minutes)" } }

[outputs]
appRole = "worker"
"#
}

fn validated(toml: &str) -> ValidatedStack {
    validate(&parse_toml(toml).unwrap()).unwrap()
}

fn main_record_for(stack: &ValidatedStack) -> DeploymentRecord {
    let graph = lower(
        stack,
        &MainTarget {
            region: REGION,
            account: ACCOUNT,
        },
    )
    .unwrap();
    let mut record = DeploymentRecord::default();
    record.generation = 1;
    for (i, (addr, node)) in graph.nodes().iter().enumerate() {
        record
            .apply_journal(JournalEntry::Committed {
                context: serde_json::Value::Null,
                adopted: false,
                addr: addr.clone(),
                id: PhysicalId(format!("main-id-{i}")),
                digest: node.desired_digest.clone(),
                physical: node.physical.clone(),
                deletion: node.deletion,
                deps: node.deps.clone(),
                bindings: Vec::new(),
            })
            .unwrap();
    }
    record
}

fn fake_stack_ref_with_id(name: &str, stack_id: &str, members: &[MemberSpec]) -> StackRef {
    let stack_id = stack_id.to_owned();
    let members = members
        .iter()
        .enumerate()
        .map(|(idx, m)| StackMember {
            service: m.service,
            resource: m.resource.clone(),
            shard_id: 0,
            resource_id: format!("res-{idx}"),
            branch_id: BranchId::parse(format!("stk/{stack_id}/{}/{idx:02}", m.service)).unwrap(),
            base_timestamp_ms: 1_700_000_000_000,
            base_generation: 1,
        })
        .collect();
    StackRef {
        stack_id,
        name: name.to_owned(),
        account: ACCOUNT.to_owned(),
        region: REGION.to_owned(),
        arn: stack_arn(REGION, ACCOUNT, name),
        as_of_ms: 1_700_000_000_000,
        state: StackState::Ready,
        step: 0,
        members,
        created_at_ms: 1_700_000_000_000,
        updated_at_ms: 1_700_000_000_000,
        owner_principal: "arn:gamja:iam::acme:role/cli".to_owned(),
        owner: None,
        error: None,
    }
}

fn fake_stack_ref(name: &str, members: &[MemberSpec]) -> StackRef {
    fake_stack_ref_with_id(name, "01JBRANCHTEST0000000000001", members)
}

#[test]
fn branch_name_and_target_parsing() {
    for valid in ["a", "pr-1", "feat-123", "12345678901234567890"] {
        let parsed = BranchName::parse(valid).unwrap();
        assert_eq!(parsed.as_str(), valid);
        assert_eq!(parsed.registry_target(), format!("branch/{valid}"));
        assert_eq!(
            Target::parse(&format!("branch/{valid}")).unwrap(),
            Target::Branch(parsed)
        );
    }
    assert_eq!(Target::parse("main").unwrap(), Target::Main);
    assert_eq!(Target::Main.as_registry_target(), "main");

    for bad in [
        "",
        "main",
        "PR-1",
        "pr_1",
        "pr.1",
        "pr/1",
        "-pr",
        "pr-",
        "-",
        "--",
        "x--y",
        "a--b-c",
        "123456789012345678901", // 21 chars
    ] {
        assert!(BranchName::parse(bad).is_err(), "expected error for {bad}");
    }
    for bad_target in [
        "",
        "pr-1",
        "branches/pr-1",
        "branch/",
        "branch/main",
        "branch/x--y",
        "branch/-pr",
        "branch/pr-",
    ] {
        assert!(
            Target::parse(bad_target).is_err(),
            "expected error for {bad_target}"
        );
    }

    // Unambiguous stack-branch name parsing, including the colliding pair:
    // stack "app" + branch "x--y" is rejected, while stack "app--x" + branch "y" parses uniquely.
    assert!(BranchName::parse("x--y").is_err());
    let y = BranchName::parse("y").unwrap();
    let canonical = stack_branch_name("app--x", &y);
    assert_eq!(canonical, "app--x--y");
    assert_eq!(
        parse_stack_branch_name(&canonical).unwrap(),
        ("app--x", y.clone())
    );
    assert_eq!(
        parse_stack_branch_name("app---y").unwrap(),
        ("app-", y.clone())
    );
    for bad_sb in [
        "",
        "pr-1",
        "--pr-1",
        "shop--",
        "shop--main",
        "shop---",
        "shop--a--",
    ] {
        assert!(
            parse_stack_branch_name(bad_sb).is_err(),
            "expected parse_stack_branch_name error for {bad_sb}"
        );
    }

    // BranchTarget::resolve rejects names without the expected stack prefix or from another stack.
    let app_spec = validated(
        r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "app"
account = "acme"
[tables.orders]
partitionKey = { name = "pk", type = "S" }
"#,
    );
    let app_main = main_record_for(&app_spec);
    let app_x_spec = validated(
        r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "app--x"
account = "acme"
[tables.orders]
partitionKey = { name = "pk", type = "S" }
"#,
    );
    let app_x_main = main_record_for(&app_x_spec);
    let colliding_ref = fake_stack_ref(
        "app--x--y",
        &[MemberSpec::new(MemberService::Table, "orders")],
    );
    assert!(
        BranchTarget::resolve(&app_spec, &app_main, &colliding_ref).is_err(),
        "stack 'app' must reject stack branch 'app--x--y'"
    );
    let resolved_app_x = BranchTarget::resolve(&app_x_spec, &app_x_main, &colliding_ref).unwrap();
    assert_eq!(resolved_app_x.target(), Target::Branch(y));

    let unprefixed_ref = fake_stack_ref("pr-1", &[MemberSpec::new(MemberService::Table, "orders")]);
    assert!(
        BranchTarget::resolve(&app_spec, &app_main, &unprefixed_ref).is_err(),
        "BranchTarget::resolve must not accept a stack branch name without '<stack>--' prefix"
    );
    let other_stack_ref = fake_stack_ref(
        "other--pr-1",
        &[MemberSpec::new(MemberService::Table, "orders")],
    );
    assert!(
        BranchTarget::resolve(&app_spec, &app_main, &other_stack_ref).is_err(),
        "BranchTarget::resolve must reject a stack branch belonging to another stack"
    );
}

#[test]
fn branch_validation_rejects_oversized_names_and_collisions_before_remote_calls() {
    let long_branch = BranchName::parse("feature-123456789012").unwrap(); // 20 chars
    let short_branch = BranchName::parse("pr-1").unwrap();

    // Bucket limit is 63 bytes: 50 + "--" + 20 = 72 > 63 (rejected), 50 + "--" + 4 = 56 <= 63 (ok).
    let bucket_toml = format!(
        r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
[buckets.assets]
name = "{}"
"#,
        "b".repeat(50)
    );
    let bucket_stack = validated(&bucket_toml);
    assert!(validate_for_branch(&bucket_stack, &short_branch).is_ok());
    let errs = validate_for_branch(&bucket_stack, &long_branch).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.kind == SpecErrorKind::InvalidName && e.path == "/buckets/assets/name"),
        "{errs:?}"
    );

    // Function limit is 64 bytes: 60 + "--" + 4 = 66 > 64.
    let fn_toml = format!(
        r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
[functions.worker]
name = "{}"
runtime = "js"
handler = "index.handler"
code = {{ bucket = "b", key = "k.zip" }}
"#,
        "f".repeat(60)
    );
    let errs = validate_for_branch(&validated(&fn_toml), &short_branch).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.kind == SpecErrorKind::InvalidName && e.path == "/functions/worker/name"),
        "{errs:?}"
    );

    // FIFO queue keeps `.fifo` suffix: 75 + ".fifo" = 80 ok on main, 75 + "--pr-1.fifo" = 86 rejected.
    let fifo_ok = r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
[queues.jobs]
name = "jobs.fifo"
fifo = true
"#;
    assert!(validate_for_branch(&validated(fifo_ok), &short_branch).is_ok());
    assert_eq!(
        branch_physical_name(ResourceKind::Queue, "jobs.fifo", &short_branch, true),
        "jobs--pr-1.fifo"
    );
    let fifo_too_long = format!(
        r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
[queues.jobs]
name = "{}.fifo"
fifo = true
"#,
        "q".repeat(70)
    );
    let errs = validate_for_branch(&validated(&fifo_too_long), &short_branch).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.kind == SpecErrorKind::InvalidName && e.path == "/queues/jobs/name"),
        "{errs:?}"
    );

    // Table limit is 255 bytes: 250 + "--" + 4 = 256 > 255.
    let table_too_long = format!(
        r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
[tables.big]
name = "{}"
partitionKey = {{ name = "pk", type = "S" }}
"#,
        "t".repeat(250)
    );
    let errs = validate_for_branch(&validated(&table_too_long), &short_branch).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.kind == SpecErrorKind::InvalidName && e.path == "/tables/big/name"),
        "{errs:?}"
    );

    // Stack branch name `{stack}--{branch}` must stay <= 128 bytes.
    let stack_too_long = format!(
        r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "{}"
"#,
        "s".repeat(120)
    );
    let errs = validate_for_branch(&validated(&stack_too_long), &long_branch).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.kind == SpecErrorKind::InvalidName && e.path == "/name"),
        "{errs:?}"
    );

    // Physical name collision on branch: `orders` -> `orders--pr-1` collides with `orders-pr` named `orders--pr-1`.
    let collision_toml = r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
[tables.orders]
partitionKey = { name = "pk", type = "S" }
[tables.orders-pr]
name = "orders--pr-1"
partitionKey = { name = "pk", type = "S" }
"#;
    let errs = validate_for_branch(&validated(collision_toml), &short_branch).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.kind == SpecErrorKind::InvalidName && e.message.contains("collides")),
        "{errs:?}"
    );
}

#[test]
fn branch_target_resolution_lowering_outputs_and_iam_boundaries() {
    let main_stack = validated(fixture_spec());
    let main = main_record_for(&main_stack);

    // Branch spec adds:
    // - branch-local table `orders2` + IAM ref:table.orders2 in `reader`
    // - skipped function `admin-job` with a secret that must NOT be granted to `worker--pr-1`
    let branch_toml = format!(
        r#"
{}
[tables.orders2]
partitionKey = {{ name = "pk", type = "S" }}
deletionPolicy = "retain"

[functions.admin-job]
runtime = "js"
handler = "admin.handler"
code = {{ bucket = "code-bucket", key = "admin.zip" }}
role = "worker"
onBranch = "skip"
secrets = {{ ADMIN_KEY = {{ secretArn = "{SKIPPED_SECRET_ARN}" }} }}
"#,
        fixture_spec().replace(
            r#"Resource = ["ref:bucket.assets/*", "ref:table.orders"]"#,
            r#"Resource = ["ref:bucket.assets/*", "ref:table.orders", "ref:table.orders2"]"#,
        )
    );
    let branch_stack = validated(&branch_toml);
    let branch_name = BranchName::parse("pr-1").unwrap();

    // Supported member kinds come from data: bucket -> s3, table -> table, vector table -> vector.
    assert_eq!(SUPPORTED_BRANCH_MEMBER_KINDS.len(), 3);
    let members = collect_branch_members(&branch_stack, &main).unwrap();
    assert_eq!(
        members,
        vec![
            MemberSpec::new(MemberService::S3, "assets"),
            MemberSpec::new(MemberService::Table, "orders"),
            MemberSpec::new(MemberService::Vector, "embeddings"),
        ]
    );

    let stack_ref = fake_stack_ref(&stack_branch_name("shop", &branch_name), &members);
    let resolver = BranchTarget::resolve(&branch_stack, &main, &stack_ref).unwrap();
    assert_eq!(resolver.target(), Target::Branch(branch_name.clone()));
    assert_eq!(
        resolver.branch_selector(&ResourceAddr::new(ResourceKind::Bucket, "assets")),
        Some(stack_ref.members[0].branch_id.as_str())
    );
    assert_eq!(
        resolver.branch_selector(&ResourceAddr::new(ResourceKind::Table, "orders")),
        Some(stack_ref.members[1].branch_id.as_str())
    );
    assert_eq!(
        resolver.branch_selector(&ResourceAddr::new(ResourceKind::Table, "embeddings")),
        Some(stack_ref.members[2].branch_id.as_str())
    );
    assert_eq!(
        resolver.branch_selector(&ResourceAddr::new(ResourceKind::Table, "orders2")),
        None
    );

    let graph = lower(&branch_stack, &resolver).unwrap();

    // Main members and their bucket sub-resources are NEVER in the branch graph.
    for omitted in [
        ResourceAddr::new(ResourceKind::Bucket, "assets"),
        ResourceAddr::new(ResourceKind::AutoIndex, "assets"),
        ResourceAddr::new(ResourceKind::Table, "orders"),
        ResourceAddr::new(ResourceKind::Table, "embeddings"),
        ResourceAddr::new(ResourceKind::Trigger, "on-order"),
        ResourceAddr::new(ResourceKind::Function, "admin-job"),
    ] {
        assert!(
            graph.node(&omitted).is_none(),
            "unexpected node in branch graph: {omitted}"
        );
    }

    // Every deployed branch resource has deletionPolicy = delete.
    for node in graph.nodes().values() {
        assert_eq!(
            node.deletion,
            DeletionPolicy::Delete,
            "branch node {} must force deletionPolicy = delete",
            node.addr
        );
    }

    // Branch-local table `orders2` is `orders2--pr-1`.
    let orders2 = graph
        .node(&ResourceAddr::new(ResourceKind::Table, "orders2"))
        .unwrap();
    assert_eq!(orders2.physical.as_str(), "orders2--pr-1");

    // Branch IAM policy resolves ref: tokens to main members and branch-local `orders2--pr-1`,
    // without adding or widening any actions.
    let reader = graph
        .node(&ResourceAddr::new(ResourceKind::IamPolicy, "reader"))
        .unwrap();
    assert_eq!(reader.physical.as_str(), "reader--pr-1");
    assert_eq!(
        reader.desired["Statement"][0]["Resource"],
        json!([
            "arn:gamja:s3:::assets/*",
            "arn:gamja:table:us-east-1:acme:table/orders",
            "arn:gamja:table:us-east-1:acme:table/orders2--pr-1"
        ])
    );
    assert_eq!(
        reader.desired["Statement"][0]["Action"],
        json!(["s3:GetObject", "dynamodb:GetItem"])
    );

    // Branch role attaches `reader--pr-1`, keeps spec's own trust policy (default trust_override = None),
    // and ONLY gets the non-skipped function's secret grant (never the skipped function's secret).
    let worker = graph
        .node(&ResourceAddr::new(ResourceKind::IamRole, "worker"))
        .unwrap();
    assert_eq!(worker.physical.as_str(), "worker--pr-1");
    assert_eq!(worker.desired["policies"], json!(["reader--pr-1"]));
    assert_eq!(
        worker.desired["inlinePolicy"]["Statement"][0]["Resource"],
        json!([SECRET_ARN])
    );
    assert!(
        !worker.desired.to_string().contains(SKIPPED_SECRET_ARN),
        "skipped function secret must never leak into branch role"
    );
    assert_eq!(
        worker.desired["trust"]["document"]["Statement"][0]["Condition"]["StringEquals"]["gamja:sub"],
        json!("system:serviceaccount:shop:worker")
    );

    // Branch function & schedule trigger use `--pr-1`.
    let ingest = graph
        .node(&ResourceAddr::new(ResourceKind::Function, "ingest"))
        .unwrap();
    assert_eq!(ingest.physical.as_str(), "ingest--pr-1");
    assert_eq!(
        ingest.desired["role"],
        "arn:gamja:iam::acme:role/worker--pr-1"
    );
    let tick = graph
        .node(&ResourceAddr::new(ResourceKind::Trigger, "tick"))
        .unwrap();
    assert_eq!(tick.physical.as_str(), "tick--pr-1");
    assert_eq!(
        tick.desired["source"]["schedule"]["arn"],
        "arn:gamja:scheduler:us-east-1:acme:schedule/tick--pr-1"
    );

    // Outputs include branch metadata, deployed branch-local resources, and main CoW members.
    let outputs = Outputs::for_target(&branch_stack, &graph, &resolver, ENDPOINT, REGION);
    assert_eq!(outputs["GAMJA_ENDPOINT"], ENDPOINT);
    assert_eq!(outputs["AWS_REGION"], REGION);
    assert_eq!(outputs["GAMJA_STACK"], "shop");
    assert_eq!(outputs["GAMJA_TARGET"], "branch/pr-1");
    assert_eq!(outputs["GAMJA_BRANCH"], "pr-1");
    assert_eq!(outputs["GAMJA_BUCKET_ASSETS"], "assets");
    assert_eq!(outputs["GAMJA_BUCKET_ASSETS_ARN"], "arn:gamja:s3:::assets");
    assert_eq!(outputs["GAMJA_TABLE_ORDERS"], "orders");
    assert_eq!(outputs["GAMJA_TABLE_ORDERS2"], "orders2--pr-1");
    assert_eq!(
        outputs["GAMJA_TABLE_ORDERS2_ARN"],
        "arn:gamja:table:us-east-1:acme:table/orders2--pr-1"
    );
    assert_eq!(outputs["GAMJA_FUNCTION_INGEST"], "ingest--pr-1");
    assert_eq!(
        outputs["AWS_ROLE_ARN"],
        "arn:gamja:iam::acme:role/worker--pr-1"
    );
    assert!(!outputs.contains_key("GAMJA_TRIGGER_ON_ORDER"));
    assert!(!outputs.contains_key("GAMJA_FUNCTION_ADMIN_JOB"));
}

#[test]
fn branch_plan_errors_unsupported_members_event_sources_and_skipped_refs() {
    let branch_name = BranchName::parse("pr-1").unwrap();

    // 1. TableStream trigger on main member table fails with BranchEventSourceUnsupported.
    let raw_stream = fixture_spec().replace("onBranch = \"skip\"\n", "");
    let stack = validated(&raw_stream);
    let main = main_record_for(&stack);
    let resolver = BranchTarget::resolve_with_options(
        &stack,
        &main,
        &branch_name,
        REGION,
        ACCOUNT,
        None,
        &ResolverOptions::default(),
    );
    let Err(EngineError::PlanErrors(errs)) = lower(&stack, &resolver) else {
        panic!("expected PlanErrors for main member table-stream trigger");
    };
    assert_eq!(
        errs,
        vec![PlanError::BranchEventSourceUnsupported {
            addr: ResourceAddr::new(ResourceKind::Trigger, "on-order"),
            source: ResourceAddr::new(ResourceKind::Table, "orders"),
        }]
    );

    // 2. TableStream trigger on a branch-local table IS allowed.
    let branch_local_trigger = r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
account = "acme"
[tables.orders2]
partitionKey = { name = "pk", type = "S" }
stream = "newAndOldImages"
[functions.ingest]
runtime = "js"
handler = "index.handler"
code = { bucket = "b", key = "k.zip" }
[triggers.on-orders2]
function = "ingest"
source = { tableStream = { table = "orders2", startingPosition = "latest" } }
"#;
    let local_stack = validated(branch_local_trigger);
    let local_resolver = BranchTarget::resolve_with_options(
        &local_stack,
        &main,
        &branch_name,
        REGION,
        ACCOUNT,
        None,
        &ResolverOptions::default(),
    );
    let local_graph = lower(&local_stack, &local_resolver).unwrap();
    let trig = local_graph
        .node(&ResourceAddr::new(ResourceKind::Trigger, "on-orders2"))
        .unwrap();
    assert_eq!(
        trig.desired["source"]["tableStream"]["table"],
        "orders2--pr-1"
    );

    // 3. RDB and KV in main inventory fail with BranchMemberUnsupported { kind }.
    let rdb_kv_toml = format!(
        r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
account = "acme"
[rdb.appdb]
adminSecret = {{ secretArn = "{SECRET_ARN}" }}
[kv.cache]
engine = "redis"
"#
    );
    let rdb_kv_stack = validated(&rdb_kv_toml);
    let rdb_kv_main = main_record_for(&rdb_kv_stack);
    let rdb_kv_resolver = BranchTarget::resolve_with_options(
        &rdb_kv_stack,
        &rdb_kv_main,
        &branch_name,
        REGION,
        ACCOUNT,
        None,
        &ResolverOptions::default(),
    );
    let Err(EngineError::PlanErrors(errs)) = lower(&rdb_kv_stack, &rdb_kv_resolver) else {
        panic!("expected BranchMemberUnsupported for RDB & KV in main");
    };
    assert!(errs.contains(&PlanError::BranchMemberUnsupported {
        addr: ResourceAddr::new(ResourceKind::RdbDatabase, "appdb"),
        kind: ResourceKind::RdbDatabase,
    }));
    assert!(errs.contains(&PlanError::BranchMemberUnsupported {
        addr: ResourceAddr::new(ResourceKind::KvCluster, "cache"),
        kind: ResourceKind::KvCluster,
    }));

    // 4. Referencing an `onBranch = "skip"` resource fails with BranchSkippedReference.
    let skipped_ref_toml = r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
account = "acme"
[queues.jobs]
onBranch = "skip"
[functions.ingest]
runtime = "js"
handler = "index.handler"
code = { bucket = "b", key = "k.zip" }
[triggers.on-job]
function = "ingest"
source = { sqs = { queue = "jobs" } }
"#;
    let skipped_stack = validated(skipped_ref_toml);
    let skipped_resolver = BranchTarget::resolve_with_options(
        &skipped_stack,
        &main,
        &branch_name,
        REGION,
        ACCOUNT,
        None,
        &ResolverOptions::default(),
    );
    let Err(EngineError::PlanErrors(errs)) = lower(&skipped_stack, &skipped_resolver) else {
        panic!("expected BranchSkippedReference");
    };
    assert_eq!(
        errs,
        vec![PlanError::BranchSkippedReference {
            addr: ResourceAddr::new(ResourceKind::Trigger, "on-job"),
            target: ResourceAddr::new(ResourceKind::Queue, "jobs"),
        }]
    );
}

#[derive(Clone, Default)]
struct Faults {
    fail_before_create_stack_branch: Arc<Mutex<bool>>,
    race_foreign_before_create: Arc<Mutex<Option<String>>>,
    fail_journal_stack_branch_owned: Arc<Mutex<bool>>,
    fail_apply_before_start: Arc<Mutex<bool>>,
    fail_delete_stack_branch: Arc<Mutex<bool>>,
    replace_branch_before_delete: Arc<Mutex<Option<String>>>,
    fail_journal_stack_branch_cleared: Arc<Mutex<bool>>,
    fail_delete_deployment: Arc<Mutex<bool>>,
    fail_delete_id_once: Arc<Mutex<Option<PhysicalId>>>,
}

#[derive(Clone)]
struct StoredBranch {
    stack: StackRef,
    creation_token: Option<String>,
    as_of: contracts::branch::AsOfPoint,
}

#[derive(Clone)]
struct InMemoryDeployClient {
    state: InMemoryStackState,
    cluster: Arc<FakeCluster>,
    drivers: DriverRegistry,
    branches: Arc<Mutex<BTreeMap<String, StoredBranch>>>,
    last_create_req: Arc<Mutex<Option<CreateStackReq>>>,
    calls: Arc<AtomicUsize>,
    branch_creates: Arc<AtomicUsize>,
    next_branch_id: Arc<AtomicUsize>,
    faults: Faults,
}

impl InMemoryDeployClient {
    fn new() -> Self {
        let state = InMemoryStackState::new();
        let cluster = Arc::new(FakeCluster::new());
        let drivers = cluster.registry(&state);
        Self {
            state,
            cluster,
            drivers,
            branches: Arc::default(),
            last_create_req: Arc::default(),
            calls: Arc::default(),
            branch_creates: Arc::default(),
            next_branch_id: Arc::new(AtomicUsize::new(1)),
            faults: Faults::default(),
        }
    }

    fn insert_branch(
        &self,
        name: &str,
        stack_id: &str,
        members: &[MemberSpec],
        creation_token: Option<String>,
        as_of: contracts::branch::AsOfPoint,
    ) {
        self.branches.lock().insert(
            name.to_owned(),
            StoredBranch {
                stack: fake_stack_ref_with_id(name, stack_id, members),
                creation_token,
                as_of,
            },
        );
    }

    async fn deploy_main(&self, stack: &ValidatedStack) -> DeploymentRecord {
        let target = StackTarget::new(ACCOUNT, &stack.as_spec().name, "main");
        let graph = lower(
            stack,
            &MainTarget {
                region: REGION,
                account: ACCOUNT,
            },
        )
        .unwrap();
        let report = engine::apply(
            &target,
            &graph,
            &self.state,
            &self.drivers,
            &ApplyOptions::default(),
        )
        .await
        .unwrap();
        assert!(report.is_success());
        self.state.load(&target).await.unwrap()
    }

    fn live_ids(&self, kind: ResourceKind) -> BTreeSet<String> {
        self.cluster
            .live_resources()
            .into_iter()
            .filter(|(_, res)| res.kind == kind)
            .map(|(id, _)| id.0)
            .collect()
    }
}

#[async_trait]
impl BranchDeployClient for InMemoryDeployClient {
    fn endpoint(&self) -> &str {
        ENDPOINT
    }

    fn region(&self) -> &str {
        REGION
    }

    async fn load_deployment(&self, target: &StackTarget) -> Result<DeploymentRecord, StateError> {
        self.calls.fetch_add(1, SeqCst);
        self.state.load(target).await
    }

    async fn acquire_deployment_lease(
        &self,
        target: &StackTarget,
        manager: &str,
        _destroy: bool,
    ) -> Result<Lease, StateError> {
        self.calls.fetch_add(1, SeqCst);
        self.state
            .acquire_lease(target, manager, LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await
    }

    async fn release_deployment_lease(
        &self,
        target: &StackTarget,
        lease: &Lease,
    ) -> Result<(), StateError> {
        self.calls.fetch_add(1, SeqCst);
        self.state.release_lease(target, lease).await
    }

    async fn journal_deployment(
        &self,
        target: &StackTarget,
        lease: &Lease,
        entry: JournalEntry,
    ) -> Result<(), StateError> {
        self.calls.fetch_add(1, SeqCst);
        if matches!(entry, JournalEntry::StackBranchOwned { .. }) {
            let mut fail = self.faults.fail_journal_stack_branch_owned.lock();
            if *fail {
                *fail = false;
                return Err(StateError::Storage(
                    "simulated crash before recording stack_id".into(),
                ));
            }
        }
        if matches!(entry, JournalEntry::StackBranchCleared) {
            let mut fail = self.faults.fail_journal_stack_branch_cleared.lock();
            if *fail {
                *fail = false;
                return Err(StateError::Storage(
                    "simulated crash before clearing stack branch binding".into(),
                ));
            }
        }
        self.state.journal(target, lease, entry).await
    }

    async fn get_stack_branch(&self, name: &str) -> Result<Option<StackRef>, StackBranchError> {
        self.calls.fetch_add(1, SeqCst);
        Ok(self.branches.lock().get(name).map(|b| b.stack.clone()))
    }

    async fn create_stack_branch(&self, req: CreateStackReq) -> Result<StackRef, StackBranchError> {
        self.calls.fetch_add(1, SeqCst);
        *self.last_create_req.lock() = Some(req.clone());
        {
            let mut fail = self.faults.fail_before_create_stack_branch.lock();
            if *fail {
                *fail = false;
                return Err(StackBranchError::Internal(
                    "simulated crash after writing create intent before create_stack_branch".into(),
                ));
            }
        }
        if let Some(foreign_id) = self.faults.race_foreign_before_create.lock().take() {
            let foreign = fake_stack_ref_with_id(&req.name, &foreign_id, &req.members);
            self.branches.lock().insert(
                req.name.clone(),
                StoredBranch {
                    stack: foreign,
                    creation_token: Some("other-intent-token".into()),
                    as_of: req.as_of,
                },
            );
            return Err(StackBranchError::StackExists(req.name));
        }
        let mut sorted_req = req.members.clone();
        sorted_req.sort();
        let mut map = self.branches.lock();
        if let Some(existing) = map.get(&req.name) {
            let mut existing_specs: Vec<MemberSpec> = existing
                .stack
                .members
                .iter()
                .map(|m| MemberSpec::new(m.service, &m.resource))
                .collect();
            existing_specs.sort();
            if req.creation_token.is_some()
                && existing.creation_token == req.creation_token
                && existing_specs == sorted_req
                && existing.as_of == req.as_of
            {
                return Ok(existing.stack.clone());
            }
            return Err(StackBranchError::StackExists(req.name));
        }
        self.branch_creates.fetch_add(1, SeqCst);
        let seq = self.next_branch_id.fetch_add(1, SeqCst);
        let stack_id = format!("01JBRANCHTEST{seq:013}");
        let created = fake_stack_ref_with_id(&req.name, &stack_id, &sorted_req);
        map.insert(
            req.name,
            StoredBranch {
                stack: created.clone(),
                creation_token: req.creation_token,
                as_of: req.as_of,
            },
        );
        Ok(created)
    }

    async fn delete_stack_branch(
        &self,
        name: &str,
        expected_stack_id: &str,
    ) -> Result<(), StackBranchError> {
        self.calls.fetch_add(1, SeqCst);
        let mut fail = self.faults.fail_delete_stack_branch.lock();
        if *fail {
            *fail = false;
            return Err(StackBranchError::Internal(
                "simulated crash before stack branch delete".into(),
            ));
        }
        drop(fail);
        let mut map = self.branches.lock();
        if let Some(replacement_id) = self.faults.replace_branch_before_delete.lock().take() {
            let members: Vec<MemberSpec> = map
                .get(name)
                .map(|b| {
                    b.stack
                        .members
                        .iter()
                        .map(|m| MemberSpec::new(m.service, &m.resource))
                        .collect()
                })
                .unwrap_or_default();
            map.insert(
                name.to_owned(),
                StoredBranch {
                    stack: fake_stack_ref_with_id(name, &replacement_id, &members),
                    creation_token: Some("replacement-token".into()),
                    as_of: contracts::branch::AsOfPoint::Latest,
                },
            );
        }
        let Some(existing) = map.get(name) else {
            return Err(StackBranchError::StackNotFound(name.to_owned()));
        };
        if existing.stack.stack_id != expected_stack_id {
            return Err(StackBranchError::StackIdMismatch {
                name: name.to_owned(),
                expected: expected_stack_id.to_owned(),
                actual: existing.stack.stack_id.clone(),
            });
        }
        map.remove(name);
        Ok(())
    }

    async fn plan_target(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        _manager: &str,
        _destroy: bool,
    ) -> Result<Plan, EngineError> {
        self.calls.fetch_add(1, SeqCst);
        engine::plan(
            target,
            graph,
            &self.state,
            &self.drivers,
            &PlanOptions::default(),
        )
        .await
    }

    async fn apply_target(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        _spec: Option<&ValidatedStack>,
        _manager: &str,
        destroy: bool,
    ) -> Result<ApplyReport, EngineError> {
        self.calls.fetch_add(1, SeqCst);
        if !destroy {
            let mut fail = self.faults.fail_apply_before_start.lock();
            if *fail {
                *fail = false;
                return Err(EngineError::State(StateError::Storage(
                    "simulated crash after recording stack_id before apply".into(),
                )));
            }
        }
        if destroy && let Some(id) = self.faults.fail_delete_id_once.lock().take() {
            self.cluster.fail_next_delete(id);
        }
        engine::apply(
            target,
            graph,
            &self.state,
            &self.drivers,
            &ApplyOptions::default(),
        )
        .await
    }

    async fn delete_deployment(&self, target: &StackTarget) -> Result<(), StateError> {
        self.calls.fetch_add(1, SeqCst);
        let should_fail = {
            let mut fail = self.faults.fail_delete_deployment.lock();
            std::mem::take(&mut *fail)
        };
        if should_fail {
            return Err(StateError::Storage(
                "simulated crash before deployment record delete".into(),
            ));
        }
        // Reset target record in MemoryState to empty/absent.
        let record = self.state.load(target).await?;
        if !record.inventory().is_empty()
            || !record.pending().is_empty()
            || !record.retiring().is_empty()
            || record.stack_branch().is_some()
        {
            return Err(StateError::NotEmpty);
        }
        self.state.clear_target(target);
        Ok(())
    }
}

#[tokio::test]
async fn deploy_branch_and_destroy_branch_idempotency_safety_and_crash_resume() {
    let client = InMemoryDeployClient::new();
    let branch = BranchName::parse("pr-1").unwrap();
    let opts = ResolverOptions::default();

    // 1. Oversized name fails at validation BEFORE any client call.
    let bad_toml = format!(
        r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
account = "acme"
[buckets.assets]
name = "{}"
"#,
        "a".repeat(62)
    );
    let err = deploy_branch(&client, &validated(&bad_toml), &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::Validation(_)));
    assert_eq!(
        client.calls.load(SeqCst),
        0,
        "validation must make 0 remote calls"
    );

    // 2. Missing main deployment fails before creating any stack branch.
    let spec = validated(fixture_spec());
    let err = deploy_branch(&client, &spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::MainDeploymentMissing { .. }));
    assert_eq!(client.branch_creates.load(SeqCst), 0);

    // 3. Deploy main, then verify BranchEventSourceUnsupported fails BEFORE creating stack branch.
    let main_before = client.deploy_main(&spec).await;
    let main_bucket_ids = client.live_ids(ResourceKind::Bucket);
    let main_table_ids = client.live_ids(ResourceKind::Table);
    let main_fn_ids = client.live_ids(ResourceKind::Function);
    let bad_trigger_spec = validated(&fixture_spec().replace("onBranch = \"skip\"\n", ""));
    let plan = plan_branch(&client, &bad_trigger_spec, &branch, "cli", &opts)
        .await
        .unwrap();
    assert!(
        plan.errors
            .contains(&PlanError::BranchEventSourceUnsupported {
                addr: ResourceAddr::new(ResourceKind::Trigger, "on-order"),
                source: ResourceAddr::new(ResourceKind::Table, "orders"),
            })
    );
    let err = deploy_branch(&client, &bad_trigger_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DeployError::Engine(EngineError::PlanErrors(_))
    ));
    assert_eq!(client.branch_creates.load(SeqCst), 0);

    // 4. Deploy branch `pr-1` with added branch-local table `orders2`.
    let branch_toml = format!(
        r#"
{}
[tables.orders2]
partitionKey = {{ name = "pk", type = "S" }}
"#,
        fixture_spec()
    );
    let branch_spec = validated(&branch_toml);
    let first = deploy_branch(&client, &branch_spec, &branch, "cli", &opts)
        .await
        .unwrap();
    assert_eq!(client.branch_creates.load(SeqCst), 1);
    assert!(!first.apply.applied.is_empty());
    assert_eq!(first.hints.len(), 3);
    assert_eq!(first.outputs["GAMJA_TABLE_ORDERS2"], "orders2--pr-1");

    // Second deploy makes zero mutations and does not recreate the stack branch.
    let second = deploy_branch(&client, &branch_spec, &branch, "cli", &opts)
        .await
        .unwrap();
    assert_eq!(client.branch_creates.load(SeqCst), 1);
    assert!(second.apply.applied.is_empty());
    assert!(
        !drift_branch(&client, &branch_spec, &branch, "cli", &opts)
            .await
            .unwrap()
            .has_drift
    );

    // 5. Crash during Step 1 (branch resource delete), Step 2 (stack branch delete),
    //    and Step 3 (deployment record delete) — re-runs converge cleanly and never touch main!
    let branch_rec = client
        .state
        .load(&StackTarget::new(ACCOUNT, "shop", branch.registry_target()))
        .await
        .unwrap();
    let branch_fn_id = branch_rec.inventory()[&ResourceAddr::new(ResourceKind::Function, "ingest")]
        .id
        .clone();
    *client.faults.fail_delete_id_once.lock() = Some(branch_fn_id);
    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::ApplyFailed(_)));
    assert!(client.branches.lock().contains_key("shop--pr-1"));

    *client.faults.fail_delete_stack_branch.lock() = true;
    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::Branch(_)));
    assert!(client.branches.lock().contains_key("shop--pr-1"));

    *client.faults.fail_delete_deployment.lock() = true;
    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::State(_)));
    assert!(!client.branches.lock().contains_key("shop--pr-1"));

    // Final re-run completes Step 3 cleanly.
    let final_destroy = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(final_destroy.apply.is_none());
    assert!(!final_destroy.stack_branch_deleted);
    assert!(final_destroy.deployment_deleted);

    // Second destroy is a complete no-op.
    let noop_destroy = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(noop_destroy.apply.is_none());
    assert!(!noop_destroy.stack_branch_deleted);
    assert!(!noop_destroy.deployment_deleted);

    // Main's inventory and live resources are 100% unchanged.
    let main_after = client
        .state
        .load(&StackTarget::new(ACCOUNT, "shop", "main"))
        .await
        .unwrap();
    assert_eq!(main_after, main_before);
    assert_eq!(client.live_ids(ResourceKind::Bucket), main_bucket_ids);
    assert_eq!(client.live_ids(ResourceKind::Table), main_table_ids);
    assert_eq!(client.live_ids(ResourceKind::Function), main_fn_ids);

    // 6. Defense-in-depth: if a corrupted branch record overlaps main's inventory,
    //    destroy_branch fails closed with MainInventoryOverlap and touches nothing.
    let branch_target = StackTarget::new(ACCOUNT, "shop", branch.registry_target());
    let lease = client
        .state
        .acquire_lease(
            &branch_target,
            "corrupt-test",
            engine::LeaseIntent::Apply,
            engine::DEFAULT_LEASE_TTL,
        )
        .await
        .unwrap();
    let main_bucket_addr = ResourceAddr::new(ResourceKind::Bucket, "assets");
    let main_bucket = main_before.inventory()[&main_bucket_addr].clone();
    client
        .state
        .journal(
            &branch_target,
            &lease,
            JournalEntry::Committed {
                context: serde_json::Value::Null,
                adopted: false,
                addr: main_bucket_addr.clone(),
                id: main_bucket.id.clone(),
                digest: main_bucket.digest.clone(),
                physical: main_bucket.physical.clone(),
                deletion: DeletionPolicy::Delete,
                deps: vec![],
                bindings: vec![],
            },
        )
        .await
        .unwrap();
    client
        .state
        .release_lease(&branch_target, &lease)
        .await
        .unwrap();

    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::MainInventoryOverlap {
            addr: main_bucket_addr,
            physical: PhysicalName("assets".into()),
        }
    );
    assert_eq!(client.live_ids(ResourceKind::Bucket), main_bucket_ids);
}

#[tokio::test]
async fn stack_branch_ownership_rejection_colliding_pair_and_crash_recovery() {
    let client = InMemoryDeployClient::new();
    let opts = ResolverOptions::default();

    // 1. Colliding pair: stack `app--x` + branch `y` owns `app--x--y`, while stack `app`
    //    cannot parse branch `x--y` and cannot destroy `app--x--y`.
    let app_x_spec = validated(
        r#"
apiVersion = "stack.gamja.io/v1alpha1"
name = "app--x"
account = "acme"
[tables.app-orders]
partitionKey = { name = "pk", type = "S" }
[functions.app-worker]
runtime = "js"
handler = "index.handler"
code = { bucket = "code", key = "worker.zip" }
"#,
    );
    client.deploy_main(&app_x_spec).await;
    assert!(BranchName::parse("x--y").is_err());
    let branch_y = BranchName::parse("y").unwrap();
    let deployed_y = deploy_branch(&client, &app_x_spec, &branch_y, "cli", &opts)
        .await
        .unwrap();
    let owned_y_id = deployed_y.stack_branch.as_ref().unwrap().stack_id.clone();
    assert_eq!(deployed_y.stack_branch.as_ref().unwrap().name, "app--x--y");
    let rec_y = client
        .state
        .load(&StackTarget::new(
            ACCOUNT,
            "app--x",
            branch_y.registry_target(),
        ))
        .await
        .unwrap();
    assert_eq!(
        rec_y.stack_branch(),
        Some(&StackBranchBinding::Owned {
            name: "app--x--y".into(),
            stack_id: owned_y_id.clone(),
        })
    );
    destroy_branch(&client, ACCOUNT, "app--x", &branch_y, "cli")
        .await
        .unwrap();
    assert!(!client.branches.lock().contains_key("app--x--y"));

    // 2. Pre-existing branch belonging to another deployment (even with matching members) is
    //    rejected by deploy_branch, plan_branch, and destroy_branch with typed errors.
    let shop_spec = validated(fixture_spec());
    client.deploy_main(&shop_spec).await;
    let branch = BranchName::parse("pr-1").unwrap();
    let members = collect_branch_members(
        &shop_spec,
        &client
            .state
            .load(&StackTarget::new(ACCOUNT, "shop", "main"))
            .await
            .unwrap(),
    )
    .unwrap();
    let foreign_id = "01JFOREIGNBRANCH0000000001";
    client.insert_branch(
        "shop--pr-1",
        foreign_id,
        &members,
        None,
        contracts::branch::AsOfPoint::Latest,
    );

    let err = plan_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::MissingDeploymentRecord {
                live_stack_id: foreign_id.into(),
            },
        }
    );

    let err = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::MissingDeploymentRecord {
                live_stack_id: foreign_id.into(),
            },
        }
    );
    // Foreign branch untouched and no deployment record created.
    assert_eq!(
        client
            .branches
            .lock()
            .get("shop--pr-1")
            .unwrap()
            .stack
            .stack_id,
        foreign_id
    );
    let rec_absent = client
        .state
        .load(&StackTarget::new(ACCOUNT, "shop", branch.registry_target()))
        .await
        .unwrap();
    assert_eq!(rec_absent.generation, 0);
    assert!(rec_absent.stack_branch().is_none());

    // destroy_branch refuses when a live stack branch exists without a deployment record.
    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::MissingDeploymentRecord {
                live_stack_id: foreign_id.into(),
            },
        }
    );
    assert_eq!(
        client
            .branches
            .lock()
            .get("shop--pr-1")
            .unwrap()
            .stack
            .stack_id,
        foreign_id
    );

    // 3. Remove foreign branch, test concurrent StackExists race during deploy_branch:
    //    must clear PendingCreate intent and refuse to adopt the foreign branch on retry too.
    client.branches.lock().remove("shop--pr-1");
    let raced_foreign_id = "01JRACEDFOREIGN00000000002";
    *client.faults.race_foreign_before_create.lock() = Some(raced_foreign_id.into());
    let err = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::MissingRecordedStackId {
                live_stack_id: raced_foreign_id.into(),
            },
        }
    );
    // Retry must STILL refuse (intent was cleared on StackExists).
    let err = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::MissingDeploymentRecord {
                live_stack_id: raced_foreign_id.into(),
            },
        }
    );
    client.branches.lock().remove("shop--pr-1");

    // 4. Crash safety at EVERY deploy step:
    //    (a) Case b: Interrupt after PendingCreate intent is saved and before create reaches
    //        the server; another intent creates a branch with the SAME name and members.
    //        The rerun MUST refuse it (never adopt by name or members).
    let creates_before = client.branch_creates.load(SeqCst);
    *client.faults.fail_before_create_stack_branch.lock() = true;
    let err = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::Branch(_)));
    let branch_target = StackTarget::new(ACCOUNT, "shop", branch.registry_target());
    let first_token = match client
        .state
        .load(&branch_target)
        .await
        .unwrap()
        .stack_branch()
    {
        Some(StackBranchBinding::PendingCreate {
            name,
            creation_token,
            ..
        }) if name == "shop--pr-1" => creation_token.clone(),
        other => panic!("expected PendingCreate, got {other:?}"),
    };
    assert!(!client.branches.lock().contains_key("shop--pr-1"));

    // Another intent creates the same name and members with a different token.
    let other_intent_id = "01JOTHERINTENT000000000009";
    client.insert_branch(
        "shop--pr-1",
        other_intent_id,
        &members,
        Some("different-intent-token".into()),
        contracts::branch::AsOfPoint::Latest,
    );
    let err = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::MissingRecordedStackId {
                live_stack_id: other_intent_id.into(),
            },
        }
    );
    assert_eq!(
        client
            .branches
            .lock()
            .get("shop--pr-1")
            .unwrap()
            .stack
            .stack_id,
        other_intent_id
    );
    // Clean up the foreign branch; next deploy must mint a fresh creation token.
    client.branches.lock().remove("shop--pr-1");

    //    (b) Case a: Interrupt after PendingCreate is saved and after our create succeeds,
    //        before StackBranchOwned (stack_id) is journaled.
    *client.faults.fail_journal_stack_branch_owned.lock() = true;
    let err = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::State(_)));
    assert_eq!(client.branch_creates.load(SeqCst), creates_before + 1);
    let second_token = match client
        .state
        .load(&branch_target)
        .await
        .unwrap()
        .stack_branch()
    {
        Some(StackBranchBinding::PendingCreate {
            name,
            creation_token,
            ..
        }) if name == "shop--pr-1" => creation_token.clone(),
        other => panic!("expected PendingCreate, got {other:?}"),
    };
    assert_ne!(
        second_token, first_token,
        "fresh intent must mint a new creation token"
    );
    let created_id = client
        .branches
        .lock()
        .get("shop--pr-1")
        .unwrap()
        .stack
        .stack_id
        .clone();
    // Still PendingCreate (no recorded stack_id yet): destroy_branch MUST refuse!
    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::UnconfirmedCreateIntent {
                live_stack_id: created_id.clone(),
            },
        }
    );
    assert!(client.branches.lock().contains_key("shop--pr-1"));

    //    (c) Re-run deploy_branch: replays create with the persisted creation_token and as_of,
    //        recovers our exact created_id without creating a second stack branch, then crashes
    //        AFTER recording Owned and BEFORE apply_target starts.
    *client.faults.fail_apply_before_start.lock() = true;
    let err = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::Engine(_)));
    assert_eq!(
        client.branch_creates.load(SeqCst),
        creates_before + 1,
        "token replay recovery must not create a second stack branch"
    );
    assert_eq!(
        client
            .last_create_req
            .lock()
            .as_ref()
            .unwrap()
            .creation_token
            .as_deref(),
        Some(second_token.as_str())
    );
    assert_eq!(
        client
            .state
            .load(&branch_target)
            .await
            .unwrap()
            .stack_branch(),
        Some(&StackBranchBinding::Owned {
            name: "shop--pr-1".into(),
            stack_id: created_id.clone(),
        })
    );

    //    (d) Final deploy_branch re-run completes apply_target with zero extra branch creates.
    let deployed = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap();
    assert_eq!(client.branch_creates.load(SeqCst), creates_before + 1);
    assert_eq!(deployed.stack_branch.as_ref().unwrap().stack_id, created_id);
    let branch_fn_ids_before = client.live_ids(ResourceKind::Function);
    assert!(branch_fn_ids_before.len() >= 2); // main + branch ingest

    // 5. destroy_branch & deploy_branch refuse when live stack_id differs from recorded stack_id,
    //    BEFORE deleting any branch-local resource.
    let different_id = "01JDIFFERENTOWNER000000003";
    client.insert_branch(
        "shop--pr-1",
        different_id,
        &members,
        Some("different-owner".into()),
        contracts::branch::AsOfPoint::Latest,
    );
    let err = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::StackIdMismatch {
                recorded_stack_id: created_id.clone(),
                live_stack_id: different_id.into(),
            },
        }
    );
    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::StackIdMismatch {
                recorded_stack_id: created_id.clone(),
                live_stack_id: different_id.into(),
            },
        }
    );
    // ZERO branch resources were deleted and the foreign stack branch is untouched.
    assert_eq!(
        client.live_ids(ResourceKind::Function),
        branch_fn_ids_before
    );
    assert_eq!(
        client
            .branches
            .lock()
            .get("shop--pr-1")
            .unwrap()
            .stack
            .stack_id,
        different_id
    );

    // 6. destroy_branch & deploy_branch refuse when deployment record exists with NO recorded id,
    //    BEFORE deleting any branch-local resource.
    let lease = client
        .state
        .acquire_lease(&branch_target, "cli", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    client
        .state
        .journal(&branch_target, &lease, JournalEntry::StackBranchCleared)
        .await
        .unwrap();
    client
        .state
        .release_lease(&branch_target, &lease)
        .await
        .unwrap();
    let err = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::MissingRecordedStackId {
                live_stack_id: different_id.into(),
            },
        }
    );
    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::MissingRecordedStackId {
                live_stack_id: different_id.into(),
            },
        }
    );
    assert_eq!(
        client.live_ids(ResourceKind::Function),
        branch_fn_ids_before
    );
    assert_eq!(
        client
            .branches
            .lock()
            .get("shop--pr-1")
            .unwrap()
            .stack
            .stack_id,
        different_id
    );

    // 7. Replace the branch BETWEEN lookup and delete: stale conditional delete MUST fail,
    //    leaving the replacement intact and keeping the deployment record for reconciliation.
    client.insert_branch(
        "shop--pr-1",
        &created_id,
        &members,
        Some(second_token.clone()),
        contracts::branch::AsOfPoint::Latest,
    );
    let lease = client
        .state
        .acquire_lease(&branch_target, "cli", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    client
        .state
        .journal(
            &branch_target,
            &lease,
            JournalEntry::StackBranchOwned {
                name: "shop--pr-1".into(),
                stack_id: created_id.clone(),
            },
        )
        .await
        .unwrap();
    client
        .state
        .release_lease(&branch_target, &lease)
        .await
        .unwrap();

    let replacement_id = "01JREPLACEMENT000000000004";
    *client.faults.replace_branch_before_delete.lock() = Some(replacement_id.into());
    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: "shop--pr-1".into(),
            reason: StackBranchOwnershipError::StackIdMismatch {
                recorded_stack_id: created_id.clone(),
                live_stack_id: replacement_id.into(),
            },
        }
    );
    assert_eq!(
        client
            .branches
            .lock()
            .get("shop--pr-1")
            .unwrap()
            .stack
            .stack_id,
        replacement_id,
        "replacement branch must remain intact after stale delete mismatch"
    );
    assert_eq!(
        client
            .state
            .load(&branch_target)
            .await
            .unwrap()
            .stack_branch(),
        Some(&StackBranchBinding::Owned {
            name: "shop--pr-1".into(),
            stack_id: created_id.clone(),
        }),
        "deployment record must be preserved after conditional delete mismatch"
    );

    // 8. Restore matching stack_id on live branch; verify crash recovery on
    //    StackBranchCleared and delete_deployment, followed by a complete no-op second destroy.
    client.insert_branch(
        "shop--pr-1",
        &created_id,
        &members,
        Some(second_token),
        contracts::branch::AsOfPoint::Latest,
    );

    *client.faults.fail_journal_stack_branch_cleared.lock() = true;
    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::State(_)));
    assert!(!client.branches.lock().contains_key("shop--pr-1"));
    assert!(
        client
            .state
            .load(&branch_target)
            .await
            .unwrap()
            .stack_branch()
            .is_some()
    );

    *client.faults.fail_delete_deployment.lock() = true;
    let err = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::State(_)));
    assert!(
        client
            .state
            .load(&branch_target)
            .await
            .unwrap()
            .stack_branch()
            .is_none()
    );

    let finished = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(finished.apply.is_none());
    assert!(!finished.stack_branch_deleted);
    assert!(finished.deployment_deleted);

    let noop = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(noop.apply.is_none());
    assert!(!noop.stack_branch_deleted);
    assert!(!noop.deployment_deleted);
}

#[tokio::test]
async fn pending_create_retry_resends_persisted_as_of_and_rejects_unmatched_token() {
    let client = InMemoryDeployClient::new();
    let opts = ResolverOptions::default();
    let shop_spec = validated(fixture_spec());
    client.deploy_main(&shop_spec).await;
    let branch = BranchName::parse("pr-2").unwrap();
    let branch_target = StackTarget::new(ACCOUNT, "shop", branch.registry_target());
    let members = collect_branch_members(
        &shop_spec,
        &client
            .state
            .load(&StackTarget::new(ACCOUNT, "shop", "main"))
            .await
            .unwrap(),
    )
    .unwrap();
    let pinned_as_of = contracts::branch::AsOfPoint::TimestampMs(1_700_000_123_456);
    let token = "pinned-create-token-1".to_owned();
    let original_id = "01JPINNEDASOF0000000000001";

    // Simulate a crash after saving a TimestampMs PendingCreate intent and creating on the server.
    let lease = client
        .state
        .acquire_lease(&branch_target, "cli", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    client
        .state
        .journal(
            &branch_target,
            &lease,
            JournalEntry::StackBranchPendingCreate {
                name: "shop--pr-2".into(),
                creation_token: token.clone(),
                as_of: pinned_as_of,
                members: members.clone(),
            },
        )
        .await
        .unwrap();
    client
        .state
        .release_lease(&branch_target, &lease)
        .await
        .unwrap();
    client.insert_branch(
        "shop--pr-2",
        original_id,
        &members,
        Some(token.clone()),
        pinned_as_of,
    );

    let deployed = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap();
    assert_eq!(
        deployed.stack_branch.as_ref().unwrap().stack_id,
        original_id
    );
    assert_eq!(client.branch_creates.load(SeqCst), 0);
    let sent = client.last_create_req.lock().clone().unwrap();
    assert_eq!(sent.as_of, pinned_as_of);
    assert_eq!(sent.creation_token.as_deref(), Some(token.as_str()));
    assert_eq!(sent.members, members);
}

#[tokio::test]
async fn pending_create_replay_recovers_ownership_when_main_members_change_and_allows_destroy() {
    let client = InMemoryDeployClient::new();
    let opts = ResolverOptions::default();
    let shop_spec = validated(fixture_spec());
    let main_before = client.deploy_main(&shop_spec).await;
    let original_members = collect_branch_members(&shop_spec, &main_before).unwrap();

    let branch = BranchName::parse("pr-3").unwrap();
    let branch_target = StackTarget::new(ACCOUNT, "shop", branch.registry_target());

    // Interrupt after the server creates the stack branch and before ownership is journaled.
    *client.faults.fail_journal_stack_branch_owned.lock() = true;
    let err = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert!(matches!(err, DeployError::State(_)));
    assert_eq!(client.branch_creates.load(SeqCst), 1);
    let original_id = client
        .branches
        .lock()
        .get("shop--pr-3")
        .unwrap()
        .stack
        .stack_id
        .clone();
    let original_token = match client
        .state
        .load(&branch_target)
        .await
        .unwrap()
        .stack_branch()
    {
        Some(StackBranchBinding::PendingCreate {
            name,
            creation_token,
            members,
            ..
        }) if name == "shop--pr-3" => {
            assert_eq!(members, &original_members);
            creation_token.clone()
        }
        other => panic!("expected PendingCreate, got {other:?}"),
    };

    // Change main's data members before the crashed branch deploy is rerun.
    let updated_toml = format!(
        r#"
{}
[tables.invoices]
partitionKey = {{ name = "id", type = "S" }}
"#,
        fixture_spec()
    );
    let updated_spec = validated(&updated_toml);
    let main_after = client.deploy_main(&updated_spec).await;
    let updated_members = collect_branch_members(&updated_spec, &main_after).unwrap();
    assert_ne!(updated_members, original_members);

    // Rerun replays the exact persisted create request, records ownership with the original
    // stack_id, and reports the member mismatch against current main.
    let err = deploy_branch(&client, &updated_spec, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DeployError::BranchMemberMismatch {
            name: "shop--pr-3".into(),
        }
    );
    assert_eq!(client.branch_creates.load(SeqCst), 1);
    let sent = client.last_create_req.lock().clone().unwrap();
    assert_eq!(
        sent.creation_token.as_deref(),
        Some(original_token.as_str())
    );
    assert_eq!(sent.members, original_members);
    assert_eq!(
        client
            .state
            .load(&branch_target)
            .await
            .unwrap()
            .stack_branch(),
        Some(&StackBranchBinding::Owned {
            name: "shop--pr-3".into(),
            stack_id: original_id,
        })
    );

    // Because ownership was recovered, --destroy can cleanly remove the mismatched branch.
    let destroyed = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(destroyed.stack_branch_deleted);
    assert!(destroyed.deployment_deleted);
    assert!(!client.branches.lock().contains_key("shop--pr-3"));
    let cleared = client.state.load(&branch_target).await.unwrap();
    assert_eq!(cleared.generation, 0);
    assert!(cleared.stack_branch().is_none());
}
