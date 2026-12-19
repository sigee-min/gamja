#![allow(clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use contracts::{
    authz::{
        AuthMethod, AuthenticatedPrincipalSpec, AuthzDoc, CONDITION_KEY_BRANCH_ID, Decision,
        EffectiveSet, EffectiveSetInput, NoTrace, PolicyKind, Principal, PrincipalKind,
        RequestContext, compile_policy, evaluate,
    },
    branch::{AsOfPoint, BranchId},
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

fn stack_toml(name: &str, body: &str) -> String {
    format!(
        "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"{name}\"\naccount = \"{ACCOUNT}\"\n{body}"
    )
}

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

fn addr(kind: ResourceKind, logical: &str) -> ResourceAddr {
    ResourceAddr::new(kind, logical)
}

fn main_record_in(stack: &ValidatedStack, region: &str) -> DeploymentRecord {
    let graph = lower(
        stack,
        &MainTarget {
            region,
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

fn main_record_for(stack: &ValidatedStack) -> DeploymentRecord {
    main_record_in(stack, REGION)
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

fn resolve_default(
    stack: &ValidatedStack,
    main: &DeploymentRecord,
    branch: &BranchName,
) -> BranchTarget {
    BranchTarget::resolve_with_options(
        stack,
        main,
        branch,
        REGION,
        ACCOUNT,
        None,
        &ResolverOptions::default(),
    )
}

fn assert_ownership_err(err: DeployError, name: &str, reason: StackBranchOwnershipError) {
    assert_eq!(
        err,
        DeployError::StackBranchOwnership {
            name: name.into(),
            reason
        }
    );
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
        "123456789012345678901",
    ] {
        assert!(BranchName::parse(bad).is_err(), "expected error for {bad}");
    }
    for bad in [
        "",
        "pr-1",
        "branches/pr-1",
        "branch/",
        "branch/main",
        "branch/x--y",
        "branch/-pr",
        "branch/pr-",
    ] {
        assert!(Target::parse(bad).is_err(), "expected error for {bad}");
    }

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
            "expected error for {bad_sb}"
        );
    }

    let table_body = "[tables.orders]\npartitionKey = { name = \"pk\", type = \"S\" }\n";
    let app_spec = validated(&stack_toml("app", table_body));
    let app_main = main_record_for(&app_spec);
    let app_x_spec = validated(&stack_toml("app--x", table_body));
    let app_x_main = main_record_for(&app_x_spec);
    let orders_member = [MemberSpec::new(MemberService::Table, "orders")];

    let colliding_ref = fake_stack_ref("app--x--y", &orders_member);
    assert!(BranchTarget::resolve(&app_spec, &app_main, &colliding_ref).is_err());
    assert_eq!(
        BranchTarget::resolve(&app_x_spec, &app_x_main, &colliding_ref)
            .unwrap()
            .target(),
        Target::Branch(y)
    );
    for wrong_name in ["pr-1", "other--pr-1"] {
        let wrong_ref = fake_stack_ref(wrong_name, &orders_member);
        assert!(
            BranchTarget::resolve(&app_spec, &app_main, &wrong_ref).is_err(),
            "must reject {wrong_name}"
        );
    }
}

#[test]
fn branch_validation_rejects_oversized_names_and_collisions_before_remote_calls() {
    let long_branch = BranchName::parse("feature-123456789012").unwrap();
    let short_branch = BranchName::parse("pr-1").unwrap();

    let bucket_stack = validated(&stack_toml(
        "shop",
        &format!("[buckets.assets]\nname = \"{}\"\n", "b".repeat(50)),
    ));
    assert!(validate_for_branch(&bucket_stack, &short_branch).is_ok());
    assert!(
        validate_for_branch(&bucket_stack, &long_branch)
            .unwrap_err()
            .iter()
            .any(|e| e.kind == SpecErrorKind::InvalidName && e.path == "/buckets/assets/name")
    );

    let fifo_ok = validated(&stack_toml(
        "shop",
        "[queues.jobs]\nname = \"jobs.fifo\"\nfifo = true\n",
    ));
    assert!(validate_for_branch(&fifo_ok, &short_branch).is_ok());
    assert_eq!(
        branch_physical_name(ResourceKind::Queue, "jobs.fifo", &short_branch, true),
        "jobs--pr-1.fifo"
    );

    let cases: &[(&str, String, &BranchName, &str)] = &[
        (
            "shop",
            format!(
                "[functions.worker]\nname = \"{}\"\nruntime = \"js\"\nhandler = \"index.handler\"\ncode = {{ bucket = \"b\", key = \"k.zip\" }}\n",
                "f".repeat(60)
            ),
            &short_branch,
            "/functions/worker/name",
        ),
        (
            "shop",
            format!(
                "[queues.jobs]\nname = \"{}.fifo\"\nfifo = true\n",
                "q".repeat(70)
            ),
            &short_branch,
            "/queues/jobs/name",
        ),
        (
            "shop",
            format!(
                "[tables.big]\nname = \"{}\"\npartitionKey = {{ name = \"pk\", type = \"S\" }}\n",
                "t".repeat(250)
            ),
            &short_branch,
            "/tables/big/name",
        ),
    ];
    for (name, body, branch, path) in cases {
        let errs = validate_for_branch(&validated(&stack_toml(name, body)), branch).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.kind == SpecErrorKind::InvalidName && e.path == *path),
            "{errs:?}"
        );
    }

    let stack_too_long = validated(&stack_toml(&"s".repeat(120), ""));
    assert!(
        validate_for_branch(&stack_too_long, &long_branch)
            .unwrap_err()
            .iter()
            .any(|e| e.kind == SpecErrorKind::InvalidName && e.path == "/name")
    );

    let collision = validated(&stack_toml(
        "shop",
        "[tables.orders]\npartitionKey = { name = \"pk\", type = \"S\" }\n[tables.orders-pr]\nname = \"orders--pr-1\"\npartitionKey = { name = \"pk\", type = \"S\" }\n",
    ));
    assert!(
        validate_for_branch(&collision, &short_branch)
            .unwrap_err()
            .iter()
            .any(|e| e.kind == SpecErrorKind::InvalidName && e.message.contains("collides"))
    );
}

#[test]
fn branch_target_resolution_lowering_outputs_and_iam_boundaries() {
    let main_stack = validated(fixture_spec());
    let main = main_record_for(&main_stack);
    let branch_toml = format!(
        "{}\n[tables.orders2]\npartitionKey = {{ name = \"pk\", type = \"S\" }}\ndeletionPolicy = \"retain\"\n[functions.admin-job]\nruntime = \"js\"\nhandler = \"admin.handler\"\ncode = {{ bucket = \"code-bucket\", key = \"admin.zip\" }}\nrole = \"worker\"\nonBranch = \"skip\"\nsecrets = {{ ADMIN_KEY = {{ secretArn = \"{SKIPPED_SECRET_ARN}\" }} }}\n",
        fixture_spec().replace(
            r#"Resource = ["ref:bucket.assets/*", "ref:table.orders"]"#,
            r#"Resource = ["ref:bucket.assets/*", "ref:table.orders", "ref:table.orders2"]"#,
        )
    );
    let branch_stack = validated(&branch_toml);
    let branch_name = BranchName::parse("pr-1").unwrap();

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
    assert_eq!(resolver.target(), Target::Branch(branch_name));
    let (assets_bid, orders_bid, embeddings_bid) = (
        stack_ref.members[0].branch_id.as_str(),
        stack_ref.members[1].branch_id.as_str(),
        stack_ref.members[2].branch_id.as_str(),
    );
    assert_eq!(
        resolver.branch_selector(&addr(ResourceKind::Bucket, "assets")),
        Some(assets_bid)
    );
    assert_eq!(
        resolver.branch_selector(&addr(ResourceKind::Table, "orders")),
        Some(orders_bid)
    );
    assert_eq!(
        resolver.branch_selector(&addr(ResourceKind::Table, "embeddings")),
        Some(embeddings_bid)
    );
    assert_eq!(
        resolver.branch_selector(&addr(ResourceKind::Table, "orders2")),
        None
    );

    let graph = lower(&branch_stack, &resolver).unwrap();
    for omitted in [
        addr(ResourceKind::Bucket, "assets"),
        addr(ResourceKind::AutoIndex, "assets"),
        addr(ResourceKind::Table, "orders"),
        addr(ResourceKind::Table, "embeddings"),
        addr(ResourceKind::Trigger, "on-order"),
        addr(ResourceKind::Function, "admin-job"),
    ] {
        assert!(graph.node(&omitted).is_none(), "unexpected node: {omitted}");
    }
    for node in graph.nodes().values() {
        assert_eq!(
            node.deletion,
            DeletionPolicy::Delete,
            "branch node {} must force delete",
            node.addr
        );
    }
    assert_eq!(
        graph
            .node(&addr(ResourceKind::Table, "orders2"))
            .unwrap()
            .physical
            .as_str(),
        "orders2--pr-1"
    );

    let reader = graph
        .node(&addr(ResourceKind::IamPolicy, "reader"))
        .unwrap();
    assert_eq!(reader.physical.as_str(), "reader--pr-1");
    assert_eq!(
        reader.desired["Statement"],
        json!([
            { "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:gamja:s3:::assets/*", "Condition": { "StringEquals": { "gamja:BranchId": assets_bid } } },
            { "Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": "arn:gamja:table:us-east-1:acme:table/orders", "Condition": { "StringEquals": { "gamja:BranchId": orders_bid } } },
            { "Effect": "Allow", "Action": ["s3:GetObject", "dynamodb:GetItem"], "Resource": "arn:gamja:table:us-east-1:acme:table/orders2--pr-1" }
        ])
    );

    let worker = graph.node(&addr(ResourceKind::IamRole, "worker")).unwrap();
    assert_eq!(worker.physical.as_str(), "worker--pr-1");
    assert_eq!(worker.desired["policies"], json!(["reader--pr-1"]));
    assert_eq!(
        worker.desired["inlinePolicy"]["Statement"][0]["Resource"],
        json!([SECRET_ARN])
    );
    assert!(!worker.desired.to_string().contains(SKIPPED_SECRET_ARN));
    assert_eq!(
        worker.desired["trust"]["document"]["Statement"][0]["Condition"]["StringEquals"]["gamja:sub"],
        json!("system:serviceaccount:shop:worker")
    );

    let ingest = graph.node(&addr(ResourceKind::Function, "ingest")).unwrap();
    assert_eq!(ingest.physical.as_str(), "ingest--pr-1");
    assert_eq!(
        ingest.desired["role"],
        "arn:gamja:iam::acme:role/worker--pr-1"
    );
    let tick = graph.node(&addr(ResourceKind::Trigger, "tick")).unwrap();
    assert_eq!(tick.physical.as_str(), "tick--pr-1");
    assert_eq!(
        tick.desired["source"]["schedule"]["arn"],
        "arn:gamja:scheduler:us-east-1:acme:schedule/tick--pr-1"
    );

    let outputs = Outputs::for_target(&branch_stack, &graph, &resolver, ENDPOINT, REGION);
    for (k, v) in [
        ("GAMJA_ENDPOINT", ENDPOINT),
        ("AWS_REGION", REGION),
        ("GAMJA_STACK", "shop"),
        ("GAMJA_TARGET", "branch/pr-1"),
        ("GAMJA_BRANCH", "pr-1"),
        ("GAMJA_BUCKET_ASSETS", "assets"),
        ("GAMJA_BUCKET_ASSETS_ARN", "arn:gamja:s3:::assets"),
        ("GAMJA_BUCKET_ASSETS_BRANCH_ID", assets_bid),
        ("GAMJA_TABLE_ORDERS", "orders"),
        ("GAMJA_TABLE_ORDERS_BRANCH_ID", orders_bid),
        ("GAMJA_TABLE_EMBEDDINGS_BRANCH_ID", embeddings_bid),
        ("GAMJA_TABLE_ORDERS2", "orders2--pr-1"),
        (
            "GAMJA_TABLE_ORDERS2_ARN",
            "arn:gamja:table:us-east-1:acme:table/orders2--pr-1",
        ),
        ("GAMJA_FUNCTION_INGEST", "ingest--pr-1"),
        ("AWS_ROLE_ARN", "arn:gamja:iam::acme:role/worker--pr-1"),
    ] {
        assert_eq!(outputs[k], v, "output mismatch for {k}");
    }
    for absent in [
        "GAMJA_TABLE_ORDERS2_BRANCH_ID",
        "GAMJA_TRIGGER_ON_ORDER",
        "GAMJA_FUNCTION_ADMIN_JOB",
    ] {
        assert!(!outputs.contains_key(absent), "unexpected output {absent}");
    }

    let main_target = MainTarget {
        region: REGION,
        account: ACCOUNT,
    };
    let main_graph = lower(&main_stack, &main_target).unwrap();
    assert!(
        !main_graph
            .node(&addr(ResourceKind::IamPolicy, "reader"))
            .unwrap()
            .desired
            .to_string()
            .contains("gamja:BranchId")
    );
    let main_outputs =
        Outputs::for_target(&main_stack, &main_graph, &main_target, ENDPOINT, REGION);
    assert!(!main_outputs.keys().any(|key| key.ends_with("_BRANCH_ID")));
}

#[test]
fn branch_plan_errors_unsupported_members_event_sources_and_skipped_refs() {
    let branch_name = BranchName::parse("pr-1").unwrap();

    let stack = validated(&fixture_spec().replace("onBranch = \"skip\"\n", ""));
    let main = main_record_for(&stack);
    let Err(EngineError::PlanErrors(errs)) =
        lower(&stack, &resolve_default(&stack, &main, &branch_name))
    else {
        panic!("expected PlanErrors for main member table-stream trigger");
    };
    assert_eq!(
        errs,
        vec![PlanError::BranchEventSourceUnsupported {
            addr: addr(ResourceKind::Trigger, "on-order"),
            source: addr(ResourceKind::Table, "orders"),
        }]
    );

    let local_stack = validated(&stack_toml(
        "shop",
        "[tables.orders2]\npartitionKey = { name = \"pk\", type = \"S\" }\nstream = \"newAndOldImages\"\n[functions.ingest]\nruntime = \"js\"\nhandler = \"index.handler\"\ncode = { bucket = \"b\", key = \"k.zip\" }\n[triggers.on-orders2]\nfunction = \"ingest\"\nsource = { tableStream = { table = \"orders2\", startingPosition = \"latest\" } }\n",
    ));
    let local_graph = lower(
        &local_stack,
        &resolve_default(&local_stack, &main, &branch_name),
    )
    .unwrap();
    assert_eq!(
        local_graph
            .node(&addr(ResourceKind::Trigger, "on-orders2"))
            .unwrap()
            .desired["source"]["tableStream"]["table"],
        "orders2--pr-1"
    );

    let rdb_kv_stack = validated(&stack_toml(
        "shop",
        &format!(
            "[rdb.appdb]\nadminSecret = {{ secretArn = \"{SECRET_ARN}\" }}\n[kv.cache]\nengine = \"redis\"\n"
        ),
    ));
    let rdb_kv_main = main_record_for(&rdb_kv_stack);
    let Err(EngineError::PlanErrors(errs)) = lower(
        &rdb_kv_stack,
        &resolve_default(&rdb_kv_stack, &rdb_kv_main, &branch_name),
    ) else {
        panic!("expected BranchMemberUnsupported for RDB & KV in main");
    };
    assert!(errs.contains(&PlanError::BranchMemberUnsupported {
        addr: addr(ResourceKind::RdbDatabase, "appdb"),
        kind: ResourceKind::RdbDatabase
    }));
    assert!(errs.contains(&PlanError::BranchMemberUnsupported {
        addr: addr(ResourceKind::KvCluster, "cache"),
        kind: ResourceKind::KvCluster
    }));

    let skipped_stack = validated(&stack_toml(
        "shop",
        "[queues.jobs]\nonBranch = \"skip\"\n[functions.ingest]\nruntime = \"js\"\nhandler = \"index.handler\"\ncode = { bucket = \"b\", key = \"k.zip\" }\n[triggers.on-job]\nfunction = \"ingest\"\nsource = { sqs = { queue = \"jobs\" } }\n",
    ));
    let Err(EngineError::PlanErrors(errs)) = lower(
        &skipped_stack,
        &resolve_default(&skipped_stack, &main, &branch_name),
    ) else {
        panic!("expected BranchSkippedReference");
    };
    assert_eq!(
        errs,
        vec![PlanError::BranchSkippedReference {
            addr: addr(ResourceKind::Trigger, "on-job"),
            target: addr(ResourceKind::Queue, "jobs")
        }]
    );
}

#[derive(Default)]
struct Faults {
    fail_before_create_stack_branch: bool,
    race_foreign_before_create: Option<String>,
    fail_journal_stack_branch_owned: bool,
    fail_apply_before_start: bool,
    fail_delete_stack_branch: bool,
    replace_branch_before_delete: Option<String>,
    fail_journal_stack_branch_cleared: bool,
    fail_delete_deployment: bool,
    fail_delete_id_once: Option<PhysicalId>,
}

#[derive(Clone)]
struct StoredBranch {
    stack: StackRef,
    creation_token: Option<String>,
    as_of: AsOfPoint,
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
    faults: Arc<Mutex<Faults>>,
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
            faults: Arc::default(),
        }
    }

    fn insert_branch(
        &self,
        name: &str,
        stack_id: &str,
        members: &[MemberSpec],
        creation_token: Option<String>,
        as_of: AsOfPoint,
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

    fn branch_id(&self, name: &str) -> String {
        self.branches
            .lock()
            .get(name)
            .unwrap()
            .stack
            .stack_id
            .clone()
    }

    async fn recorded_binding(&self, target: &StackTarget) -> Option<StackBranchBinding> {
        self.state
            .load(target)
            .await
            .unwrap()
            .stack_branch()
            .cloned()
    }

    async fn journal_entry(&self, target: &StackTarget, manager: &str, entry: JournalEntry) {
        let lease = self
            .state
            .acquire_lease(target, manager, LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await
            .unwrap();
        self.state.journal(target, &lease, entry).await.unwrap();
        self.state.release_lease(target, &lease).await.unwrap();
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
        let err = {
            let mut f = self.faults.lock();
            if matches!(entry, JournalEntry::StackBranchOwned { .. })
                && std::mem::take(&mut f.fail_journal_stack_branch_owned)
            {
                Some("simulated crash before recording stack_id")
            } else if matches!(entry, JournalEntry::StackBranchCleared)
                && std::mem::take(&mut f.fail_journal_stack_branch_cleared)
            {
                Some("simulated crash before clearing stack branch binding")
            } else {
                None
            }
        };
        if let Some(msg) = err {
            return Err(StateError::Storage(msg.into()));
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
        let (fail, race) = {
            let mut f = self.faults.lock();
            (
                std::mem::take(&mut f.fail_before_create_stack_branch),
                f.race_foreign_before_create.take(),
            )
        };
        if fail {
            return Err(StackBranchError::Internal(
                "simulated crash before create_stack_branch".into(),
            ));
        }
        if let Some(foreign_id) = race {
            self.insert_branch(
                &req.name,
                &foreign_id,
                &req.members,
                Some("other-intent-token".into()),
                req.as_of,
            );
            return Err(StackBranchError::StackExists(req.name));
        }
        let mut sorted_req = req.members.clone();
        sorted_req.sort();
        let mut map = self.branches.lock();
        if let Some(existing) = map.get(&req.name) {
            let mut existing_specs: Vec<_> = existing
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
        let created =
            fake_stack_ref_with_id(&req.name, &format!("01JBRANCHTEST{seq:013}"), &sorted_req);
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
        let (fail, replacement) = {
            let mut f = self.faults.lock();
            (
                std::mem::take(&mut f.fail_delete_stack_branch),
                f.replace_branch_before_delete.take(),
            )
        };
        if fail {
            return Err(StackBranchError::Internal(
                "simulated crash before stack branch delete".into(),
            ));
        }
        let mut map = self.branches.lock();
        if let Some(replacement_id) = replacement {
            let members: Vec<_> = map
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
                    as_of: AsOfPoint::Latest,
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
        if !destroy && std::mem::take(&mut self.faults.lock().fail_apply_before_start) {
            return Err(EngineError::State(StateError::Storage(
                "simulated crash before apply".into(),
            )));
        }
        if destroy && let Some(id) = self.faults.lock().fail_delete_id_once.take() {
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
        if std::mem::take(&mut self.faults.lock().fail_delete_deployment) {
            return Err(StateError::Storage(
                "simulated crash before deployment record delete".into(),
            ));
        }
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

    let bad_spec = validated(&stack_toml(
        "shop",
        &format!("[buckets.assets]\nname = \"{}\"\n", "a".repeat(62)),
    ));
    assert!(matches!(
        deploy_branch(&client, &bad_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::Validation(_)
    ));
    assert_eq!(client.calls.load(SeqCst), 0);

    let spec = validated(fixture_spec());
    assert!(matches!(
        deploy_branch(&client, &spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::MainDeploymentMissing { .. }
    ));
    assert_eq!(client.branch_creates.load(SeqCst), 0);

    let main_before = client.deploy_main(&spec).await;
    let (main_buckets, main_tables, main_fns) = (
        client.live_ids(ResourceKind::Bucket),
        client.live_ids(ResourceKind::Table),
        client.live_ids(ResourceKind::Function),
    );
    let bad_trigger = validated(&fixture_spec().replace("onBranch = \"skip\"\n", ""));
    let plan = plan_branch(&client, &bad_trigger, &branch, "cli", &opts)
        .await
        .unwrap();
    assert!(
        plan.errors
            .contains(&PlanError::BranchEventSourceUnsupported {
                addr: addr(ResourceKind::Trigger, "on-order"),
                source: addr(ResourceKind::Table, "orders"),
            })
    );
    assert!(matches!(
        deploy_branch(&client, &bad_trigger, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::Engine(EngineError::PlanErrors(_))
    ));
    assert_eq!(client.branch_creates.load(SeqCst), 0);

    let branch_spec = validated(&format!(
        "{}\n[tables.orders2]\npartitionKey = {{ name = \"pk\", type = \"S\" }}\n",
        fixture_spec()
    ));
    let first = deploy_branch(&client, &branch_spec, &branch, "cli", &opts)
        .await
        .unwrap();
    assert_eq!(client.branch_creates.load(SeqCst), 1);
    assert!(!first.apply.applied.is_empty());
    assert_eq!(first.hints.len(), 3);
    assert_eq!(first.outputs["GAMJA_TABLE_ORDERS2"], "orders2--pr-1");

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

    let branch_target = StackTarget::new(ACCOUNT, "shop", branch.registry_target());
    let branch_fn_id = client.state.load(&branch_target).await.unwrap().inventory()
        [&addr(ResourceKind::Function, "ingest")]
        .id
        .clone();

    client.faults.lock().fail_delete_id_once = Some(branch_fn_id);
    assert!(matches!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        DeployError::ApplyFailed(_)
    ));
    assert!(client.branches.lock().contains_key("shop--pr-1"));

    client.faults.lock().fail_delete_stack_branch = true;
    assert!(matches!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        DeployError::Branch(_)
    ));
    assert!(client.branches.lock().contains_key("shop--pr-1"));

    client.faults.lock().fail_delete_deployment = true;
    assert!(matches!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        DeployError::State(_)
    ));
    assert!(!client.branches.lock().contains_key("shop--pr-1"));

    let final_destroy = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(
        final_destroy.apply.is_none()
            && !final_destroy.stack_branch_deleted
            && final_destroy.deployment_deleted
    );
    let noop_destroy = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(
        noop_destroy.apply.is_none()
            && !noop_destroy.stack_branch_deleted
            && !noop_destroy.deployment_deleted
    );

    assert_eq!(
        client
            .state
            .load(&StackTarget::new(ACCOUNT, "shop", "main"))
            .await
            .unwrap(),
        main_before
    );
    assert_eq!(client.live_ids(ResourceKind::Bucket), main_buckets);
    assert_eq!(client.live_ids(ResourceKind::Table), main_tables);
    assert_eq!(client.live_ids(ResourceKind::Function), main_fns);

    // Corrupted branch record overlapping main's inventory fails closed with MainInventoryOverlap.
    let main_bucket_addr = addr(ResourceKind::Bucket, "assets");
    let main_bucket = main_before.inventory()[&main_bucket_addr].clone();
    client
        .journal_entry(
            &branch_target,
            "corrupt-test",
            JournalEntry::Committed {
                context: serde_json::Value::Null,
                adopted: false,
                addr: main_bucket_addr.clone(),
                id: main_bucket.id,
                digest: main_bucket.digest,
                physical: main_bucket.physical,
                deletion: DeletionPolicy::Delete,
                deps: vec![],
                bindings: vec![],
            },
        )
        .await;
    assert_eq!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        DeployError::MainInventoryOverlap {
            addr: main_bucket_addr,
            physical: PhysicalName("assets".into())
        }
    );
    assert_eq!(client.live_ids(ResourceKind::Bucket), main_buckets);
}

#[tokio::test]
async fn stack_branch_ownership_rejection_colliding_pair_and_crash_recovery() {
    let client = InMemoryDeployClient::new();
    let opts = ResolverOptions::default();

    // 1. Colliding pair: `app--x` + branch `y` owns `app--x--y`.
    let app_x_spec = validated(&stack_toml(
        "app--x",
        "[tables.app-orders]\npartitionKey = { name = \"pk\", type = \"S\" }\n[functions.app-worker]\nruntime = \"js\"\nhandler = \"index.handler\"\ncode = { bucket = \"code\", key = \"worker.zip\" }\n",
    ));
    client.deploy_main(&app_x_spec).await;
    assert!(BranchName::parse("x--y").is_err());
    let branch_y = BranchName::parse("y").unwrap();
    let deployed_y = deploy_branch(&client, &app_x_spec, &branch_y, "cli", &opts)
        .await
        .unwrap();
    let owned_y_id = deployed_y.stack_branch.as_ref().unwrap().stack_id.clone();
    assert_eq!(deployed_y.stack_branch.as_ref().unwrap().name, "app--x--y");
    assert_eq!(
        client
            .recorded_binding(&StackTarget::new(
                ACCOUNT,
                "app--x",
                branch_y.registry_target()
            ))
            .await,
        Some(StackBranchBinding::Owned {
            name: "app--x--y".into(),
            stack_id: owned_y_id
        })
    );
    destroy_branch(&client, ACCOUNT, "app--x", &branch_y, "cli")
        .await
        .unwrap();
    assert!(!client.branches.lock().contains_key("app--x--y"));

    // 2. Pre-existing foreign branch rejected by plan/deploy/destroy.
    let shop_spec = validated(fixture_spec());
    let main_rec = client.deploy_main(&shop_spec).await;
    let branch = BranchName::parse("pr-1").unwrap();
    let branch_target = StackTarget::new(ACCOUNT, "shop", branch.registry_target());
    let members = collect_branch_members(&shop_spec, &main_rec).unwrap();
    let foreign_id = "01JFOREIGNBRANCH0000000001";
    client.insert_branch("shop--pr-1", foreign_id, &members, None, AsOfPoint::Latest);

    let missing_rec = StackBranchOwnershipError::MissingDeploymentRecord {
        live_stack_id: foreign_id.into(),
    };
    assert_ownership_err(
        plan_branch(&client, &shop_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        "shop--pr-1",
        missing_rec.clone(),
    );
    assert_ownership_err(
        deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        "shop--pr-1",
        missing_rec.clone(),
    );
    assert_eq!(client.branch_id("shop--pr-1"), foreign_id);
    assert_eq!(
        client.state.load(&branch_target).await.unwrap().generation,
        0
    );
    assert_ownership_err(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        "shop--pr-1",
        missing_rec,
    );
    assert_eq!(client.branch_id("shop--pr-1"), foreign_id);

    // 3. Concurrent StackExists race clears PendingCreate intent and refuses adoption.
    client.branches.lock().remove("shop--pr-1");
    let raced_id = "01JRACEDFOREIGN00000000002";
    client.faults.lock().race_foreign_before_create = Some(raced_id.into());
    assert_ownership_err(
        deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        "shop--pr-1",
        StackBranchOwnershipError::MissingRecordedStackId {
            live_stack_id: raced_id.into(),
        },
    );
    assert_ownership_err(
        deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        "shop--pr-1",
        StackBranchOwnershipError::MissingDeploymentRecord {
            live_stack_id: raced_id.into(),
        },
    );
    client.branches.lock().remove("shop--pr-1");

    // 4a. Crash after PendingCreate before create reaches server; foreign create with same members refused.
    let creates_before = client.branch_creates.load(SeqCst);
    client.faults.lock().fail_before_create_stack_branch = true;
    assert!(matches!(
        deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::Branch(_)
    ));
    let Some(StackBranchBinding::PendingCreate {
        name,
        creation_token: first_token,
        ..
    }) = client.recorded_binding(&branch_target).await
    else {
        panic!("expected PendingCreate");
    };
    assert_eq!(name, "shop--pr-1");
    assert!(!client.branches.lock().contains_key("shop--pr-1"));

    let other_intent_id = "01JOTHERINTENT000000000009";
    client.insert_branch(
        "shop--pr-1",
        other_intent_id,
        &members,
        Some("different-intent-token".into()),
        AsOfPoint::Latest,
    );
    assert_ownership_err(
        deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        "shop--pr-1",
        StackBranchOwnershipError::MissingRecordedStackId {
            live_stack_id: other_intent_id.into(),
        },
    );
    assert_eq!(client.branch_id("shop--pr-1"), other_intent_id);
    client.branches.lock().remove("shop--pr-1");

    // 4b. Crash after create succeeds and before StackBranchOwned is journaled; destroy refuses UnconfirmedCreateIntent.
    client.faults.lock().fail_journal_stack_branch_owned = true;
    assert!(matches!(
        deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::State(_)
    ));
    assert_eq!(client.branch_creates.load(SeqCst), creates_before + 1);
    let Some(StackBranchBinding::PendingCreate {
        creation_token: second_token,
        ..
    }) = client.recorded_binding(&branch_target).await
    else {
        panic!("expected PendingCreate");
    };
    assert_ne!(second_token, first_token);
    let created_id = client.branch_id("shop--pr-1");
    assert_ownership_err(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        "shop--pr-1",
        StackBranchOwnershipError::UnconfirmedCreateIntent {
            live_stack_id: created_id.clone(),
        },
    );

    // 4c-d. Replay recovers exact stack_id, then crash before apply, then converge.
    client.faults.lock().fail_apply_before_start = true;
    assert!(matches!(
        deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::Engine(_)
    ));
    assert_eq!(client.branch_creates.load(SeqCst), creates_before + 1);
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
        client.recorded_binding(&branch_target).await,
        Some(StackBranchBinding::Owned {
            name: "shop--pr-1".into(),
            stack_id: created_id.clone()
        })
    );

    let deployed = deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
        .await
        .unwrap();
    assert_eq!(client.branch_creates.load(SeqCst), creates_before + 1);
    assert_eq!(deployed.stack_branch.as_ref().unwrap().stack_id, created_id);
    let fns_before = client.live_ids(ResourceKind::Function);
    assert!(fns_before.len() >= 2);

    // 5. StackIdMismatch refused before deleting any resource.
    let different_id = "01JDIFFERENTOWNER000000003";
    client.insert_branch(
        "shop--pr-1",
        different_id,
        &members,
        Some("different-owner".into()),
        AsOfPoint::Latest,
    );
    let mismatch = StackBranchOwnershipError::StackIdMismatch {
        recorded_stack_id: created_id.clone(),
        live_stack_id: different_id.into(),
    };
    assert_ownership_err(
        deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        "shop--pr-1",
        mismatch.clone(),
    );
    assert_ownership_err(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        "shop--pr-1",
        mismatch,
    );
    assert_eq!(client.live_ids(ResourceKind::Function), fns_before);
    assert_eq!(client.branch_id("shop--pr-1"), different_id);

    // 6. Deployment record exists with no recorded stack_id -> MissingRecordedStackId.
    client
        .journal_entry(&branch_target, "cli", JournalEntry::StackBranchCleared)
        .await;
    let missing_id = StackBranchOwnershipError::MissingRecordedStackId {
        live_stack_id: different_id.into(),
    };
    assert_ownership_err(
        deploy_branch(&client, &shop_spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        "shop--pr-1",
        missing_id.clone(),
    );
    assert_ownership_err(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        "shop--pr-1",
        missing_id,
    );
    assert_eq!(client.live_ids(ResourceKind::Function), fns_before);

    // 7. Race replacement between lookup and conditional delete -> StackIdMismatch, replacement intact.
    client.insert_branch(
        "shop--pr-1",
        &created_id,
        &members,
        Some(second_token.clone()),
        AsOfPoint::Latest,
    );
    client
        .journal_entry(
            &branch_target,
            "cli",
            JournalEntry::StackBranchOwned {
                name: "shop--pr-1".into(),
                stack_id: created_id.clone(),
            },
        )
        .await;
    let replacement_id = "01JREPLACEMENT000000000004";
    client.faults.lock().replace_branch_before_delete = Some(replacement_id.into());
    assert_ownership_err(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        "shop--pr-1",
        StackBranchOwnershipError::StackIdMismatch {
            recorded_stack_id: created_id.clone(),
            live_stack_id: replacement_id.into(),
        },
    );
    assert_eq!(client.branch_id("shop--pr-1"), replacement_id);
    assert_eq!(
        client.recorded_binding(&branch_target).await,
        Some(StackBranchBinding::Owned {
            name: "shop--pr-1".into(),
            stack_id: created_id.clone()
        })
    );

    // 8. Crash recovery on StackBranchCleared and delete_deployment, then no-op destroy.
    client.insert_branch(
        "shop--pr-1",
        &created_id,
        &members,
        Some(second_token),
        AsOfPoint::Latest,
    );
    client.faults.lock().fail_journal_stack_branch_cleared = true;
    assert!(matches!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        DeployError::State(_)
    ));
    assert!(!client.branches.lock().contains_key("shop--pr-1"));
    assert!(client.recorded_binding(&branch_target).await.is_some());

    client.faults.lock().fail_delete_deployment = true;
    assert!(matches!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        DeployError::State(_)
    ));
    assert!(client.recorded_binding(&branch_target).await.is_none());

    let finished = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(
        finished.apply.is_none() && !finished.stack_branch_deleted && finished.deployment_deleted
    );
    let noop = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(noop.apply.is_none() && !noop.stack_branch_deleted && !noop.deployment_deleted);
}

#[tokio::test]
async fn pending_create_retry_resends_persisted_as_of_and_recovers_after_member_change() {
    let client = InMemoryDeployClient::new();
    let opts = ResolverOptions::default();
    let shop_spec = validated(fixture_spec());
    let main_before = client.deploy_main(&shop_spec).await;
    let members = collect_branch_members(&shop_spec, &main_before).unwrap();

    // Part A: Persisted TimestampMs PendingCreate replays exact as_of, token, and members.
    let pr2 = BranchName::parse("pr-2").unwrap();
    let pr2_target = StackTarget::new(ACCOUNT, "shop", pr2.registry_target());
    let pinned_as_of = AsOfPoint::TimestampMs(1_700_000_123_456);
    let token = "pinned-create-token-1".to_owned();
    let original_id = "01JPINNEDASOF0000000000001";
    client
        .journal_entry(
            &pr2_target,
            "cli",
            JournalEntry::StackBranchPendingCreate {
                name: "shop--pr-2".into(),
                creation_token: token.clone(),
                as_of: pinned_as_of,
                members: members.clone(),
            },
        )
        .await;
    client.insert_branch(
        "shop--pr-2",
        original_id,
        &members,
        Some(token.clone()),
        pinned_as_of,
    );

    let deployed = deploy_branch(&client, &shop_spec, &pr2, "cli", &opts)
        .await
        .unwrap();
    assert_eq!(
        deployed.stack_branch.as_ref().unwrap().stack_id,
        original_id
    );
    assert_eq!(client.branch_creates.load(SeqCst), 0);
    let sent = client.last_create_req.lock().clone().unwrap();
    assert_eq!(
        (sent.as_of, sent.creation_token.as_deref(), sent.members),
        (pinned_as_of, Some(token.as_str()), members.clone())
    );

    // Part B: PendingCreate replay recovers ownership when main members change, allowing destroy.
    let pr3 = BranchName::parse("pr-3").unwrap();
    let pr3_target = StackTarget::new(ACCOUNT, "shop", pr3.registry_target());
    client.faults.lock().fail_journal_stack_branch_owned = true;
    assert!(matches!(
        deploy_branch(&client, &shop_spec, &pr3, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::State(_)
    ));
    assert_eq!(client.branch_creates.load(SeqCst), 1);
    let pr3_id = client.branch_id("shop--pr-3");
    let Some(StackBranchBinding::PendingCreate {
        creation_token: pr3_token,
        members: saved_members,
        ..
    }) = client.recorded_binding(&pr3_target).await
    else {
        panic!("expected PendingCreate");
    };
    assert_eq!(saved_members, members);

    let updated_spec = validated(&format!(
        "{}\n[tables.invoices]\npartitionKey = {{ name = \"id\", type = \"S\" }}\n",
        fixture_spec()
    ));
    let main_after = client.deploy_main(&updated_spec).await;
    assert_ne!(
        collect_branch_members(&updated_spec, &main_after).unwrap(),
        members
    );

    assert_eq!(
        deploy_branch(&client, &updated_spec, &pr3, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::BranchMemberMismatch {
            name: "shop--pr-3".into()
        }
    );
    assert_eq!(client.branch_creates.load(SeqCst), 1);
    let sent = client.last_create_req.lock().clone().unwrap();
    assert_eq!(
        (sent.creation_token.as_deref(), sent.members),
        (Some(pr3_token.as_str()), members)
    );
    assert_eq!(
        client.recorded_binding(&pr3_target).await,
        Some(StackBranchBinding::Owned {
            name: "shop--pr-3".into(),
            stack_id: pr3_id
        })
    );

    let destroyed = destroy_branch(&client, ACCOUNT, "shop", &pr3, "cli")
        .await
        .unwrap();
    assert!(destroyed.stack_branch_deleted && destroyed.deployment_deleted);
    assert!(!client.branches.lock().contains_key("shop--pr-3"));
    assert_eq!(client.state.load(&pr3_target).await.unwrap().generation, 0);
}

#[tokio::test]
async fn branch_policy_isolation_binds_conditions_and_refuses_unsafe_grants() {
    let main_stack = validated(fixture_spec());
    let main = main_record_for(&main_stack);
    let branch = BranchName::parse("pr-iso").unwrap();
    let members = collect_branch_members(&main_stack, &main).unwrap();
    let stack_ref = fake_stack_ref(&stack_branch_name("shop", &branch), &members);
    let bid_for = |res: &str| {
        stack_ref
            .members
            .iter()
            .find(|m| m.resource == res)
            .unwrap()
            .branch_id
            .as_str()
            .to_owned()
    };
    let (assets_bid, orders_bid, embeddings_bid) =
        (bid_for("assets"), bid_for("orders"), bid_for("embeddings"));

    let rich_stack = validated(&stack_toml(
        "shop",
        r#"
[buckets.assets]
[buckets.scratch]
[tables.orders]
partitionKey = { name = "pk", type = "S" }
[tables.embeddings]
partitionKey = { name = "id", type = "S" }
vectorIndexes = [{ name = "vec", vectorAttr = "emb", dimension = 4, metric = "cosine", quantization = "float32", nlist = 1 }]
[tables.orders2]
partitionKey = { name = "pk", type = "S" }
[queues.jobs]
[iam.policies.primary]
Version = "2012-10-17"
Statement = [
  { Sid = "S3Cond", Effect = "Allow", Action = ["s3:ListBucket", "s3:GetObject", "s3:PutObject"], Resource = ["ref:bucket.assets", "ref:bucket.assets/*"], Condition = { Bool = { "aws:SecureTransport" = "true" }, StringEquals = { "aws:PrincipalTag/team" = "checkout" } } },
  { Sid = "VectorAndTable", Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:PutItem", "gamjavector:QueryVectors"], Resource = ["ref:table.embeddings"] },
  { Sid = "BranchLocalFull", Effect = "Allow", Action = ["s3:*", "dynamodb:DeleteTable"], Resource = ["ref:bucket.scratch/*", "ref:table.orders2"] },
  { Sid = "BranchLocalDeny", Effect = "Deny", Action = "dynamodb:DeleteItem", Resource = "ref:table.orders2" },
  { Sid = "UnrelatedWildcard", Effect = "Allow", Action = "sqs:SendMessage", Resource = "*" }
]
[iam.policies.secondary]
Version = "2012-10-17"
Statement = [
  { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::assets/uploads/*" },
  { Effect = "Allow", Action = "dynamodb:Query", Resource = "arn:aws:dynamodb:us-east-1:acme:table/orders" }
]
[iam.roles.worker]
policies = ["primary", "secondary"]
trust = { kubernetesServiceAccount = { namespace = "shop", name = "worker" } }
"#,
    ));
    let resolver = BranchTarget::resolve(&rich_stack, &main, &stack_ref).unwrap();
    let graph = lower(&rich_stack, &resolver).unwrap();
    let outputs = Outputs::for_target(&rich_stack, &graph, &resolver, ENDPOINT, REGION);

    assert_eq!(outputs["GAMJA_BUCKET_ASSETS_BRANCH_ID"], assets_bid);
    assert_eq!(outputs["GAMJA_TABLE_ORDERS_BRANCH_ID"], orders_bid);
    assert_eq!(outputs["GAMJA_TABLE_EMBEDDINGS_BRANCH_ID"], embeddings_bid);
    for absent in [
        "GAMJA_BUCKET_SCRATCH_BRANCH_ID",
        "GAMJA_TABLE_ORDERS2_BRANCH_ID",
        "GAMJA_QUEUE_JOBS_BRANCH_ID",
    ] {
        assert!(!outputs.contains_key(absent));
    }

    let primary = &graph
        .node(&addr(ResourceKind::IamPolicy, "primary"))
        .unwrap()
        .desired;
    assert_eq!(
        primary["Statement"][0],
        json!({
            "Sid": "S3Cond", "Effect": "Allow",
            "Action": ["s3:ListBucket", "s3:GetObject", "s3:PutObject"],
            "Resource": ["arn:gamja:s3:::assets", "arn:gamja:s3:::assets/*"],
            "Condition": { "Bool": { "aws:SecureTransport": "true" }, "StringEquals": { "aws:PrincipalTag/team": "checkout", CONDITION_KEY_BRANCH_ID: assets_bid } }
        })
    );
    assert_eq!(
        primary["Statement"][1]["Condition"]["StringEquals"][CONDITION_KEY_BRANCH_ID],
        json!(embeddings_bid)
    );
    for idx in [2, 3, 4] {
        assert!(primary["Statement"][idx].get("Condition").is_none());
    }

    let secondary = &graph
        .node(&addr(ResourceKind::IamPolicy, "secondary"))
        .unwrap()
        .desired;
    assert_eq!(
        secondary["Statement"][0]["Condition"]["StringEquals"][CONDITION_KEY_BRANCH_ID],
        json!(assets_bid)
    );
    assert_eq!(
        secondary["Statement"][0]["Resource"],
        json!("arn:gamja:s3:::assets/uploads/*")
    );
    assert_eq!(
        secondary["Statement"][1]["Condition"]["StringEquals"][CONDITION_KEY_BRANCH_ID],
        json!(orders_bid)
    );
    assert_eq!(
        secondary["Statement"][1]["Resource"],
        json!("arn:gamja:table:us-east-1:acme:table/orders")
    );

    let effective = EffectiveSet::build(EffectiveSetInput {
        identity_docs: [("primary", primary), ("secondary", secondary)]
            .into_iter()
            .map(|(id, doc)| AuthzDoc {
                doc_id: id.into(),
                authoring_namespace: ACCOUNT.into(),
                kind: PolicyKind::Managed,
                policy: Arc::new(compile_policy(&doc.to_string(), PolicyKind::Managed).unwrap()),
            })
            .collect(),
        permission_boundary: None,
        namespace_boundaries: BTreeMap::new(),
        session_policy: None,
        resource_policy: None,
    })
    .unwrap();
    let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::acme:assumed-role/worker--pr-iso/s1".into(),
        namespace: ACCOUNT.into(),
        userid: "worker--pr-iso:s1".into(),
        role_name: Some("worker--pr-iso".into()),
        role_session_name: Some("s1".into()),
        source_identity: None,
        issuer: None,
        sub: None,
        aud: Vec::new(),
        tags: BTreeMap::from([("team".into(), "checkout".into())]),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::SigV4,
        expires_at: Some(2_000_000_000),
        revocation_epoch: Some(1),
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
    .unwrap();

    for (action, resource, good_bid, sibling_bid, secure) in [
        (
            "s3:GetObject",
            "arn:gamja:s3:::assets/uploads/k.txt",
            outputs["GAMJA_BUCKET_ASSETS_BRANCH_ID"].as_str(),
            "stk/01JSIBLING0000000000000000/s3/00",
            true,
        ),
        (
            "dynamodb:Query",
            "arn:gamja:table:us-east-1:acme:table/orders",
            outputs["GAMJA_TABLE_ORDERS_BRANCH_ID"].as_str(),
            "stk/01JSIBLING0000000000000000/table/01",
            false,
        ),
    ] {
        let mk = |bid| {
            let r = RequestContext::new(&principal, action, resource, 1_700_000_000)
                .with_branch_id(bid);
            if secure {
                r.with_secure_transport(Some(true))
            } else {
                r
            }
        };
        assert_eq!(
            evaluate(&effective, &mk(Some(good_bid)), &mut NoTrace),
            Decision::Allow
        );
        for bad in [None, Some("main"), Some(sibling_bid)] {
            assert!(
                !evaluate(&effective, &mk(bad), &mut NoTrace).is_allow(),
                "expected denial for {action} bid={bad:?}"
            );
        }
    }
    let local_ok = RequestContext::new(
        &principal,
        "dynamodb:DeleteTable",
        "arn:gamja:table:us-east-1:acme:table/orders2--pr-iso",
        1_700_000_000,
    );
    assert_eq!(
        evaluate(&effective, &local_ok, &mut NoTrace),
        Decision::Allow
    );

    let plan_errs_for = |policy_stmt: &str| -> Vec<PlanError> {
        let st = validated(&stack_toml(
            "shop",
            &format!(
                "[buckets.assets]\n[tables.orders]\npartitionKey = {{ name = \"pk\", type = \"S\" }}\n[tables.embeddings]\npartitionKey = {{ name = \"id\", type = \"S\" }}\nvectorIndexes = [{{ name = \"vec\", vectorAttr = \"emb\", dimension = 4, metric = \"cosine\", quantization = \"float32\", nlist = 1 }}]\n[iam.policies.bad]\nVersion = \"2012-10-17\"\nStatement = [{policy_stmt}]\n[iam.roles.worker]\npolicies = [\"bad\"]\ntrust = {{ kubernetesServiceAccount = {{ namespace = \"shop\", name = \"worker\" }} }}\n"
            ),
        ));
        let res = BranchTarget::resolve(&st, &main, &stack_ref).unwrap();
        match lower(&st, &res) {
            Err(EngineError::PlanErrors(errs)) => errs,
            other => panic!("expected PlanErrors for {policy_stmt}, got {other:?}"),
        }
    };
    let bad_addr = addr(ResourceKind::IamPolicy, "bad");

    for (stmt, target, action) in [
        (
            r#"{ Effect = "Allow", Action = "s3:DeleteBucket", Resource = "ref:bucket.assets" }"#,
            addr(ResourceKind::Bucket, "assets"),
            "s3:DeleteBucket",
        ),
        (
            r#"{ Effect = "Allow", Action = "s3:GetObjectTagging", Resource = "ref:bucket.assets/*" }"#,
            addr(ResourceKind::Bucket, "assets"),
            "s3:GetObjectTagging",
        ),
        (
            r#"{ Effect = "Allow", Action = "s3:*", Resource = "ref:bucket.assets/*" }"#,
            addr(ResourceKind::Bucket, "assets"),
            "s3:*",
        ),
        (
            r#"{ Effect = "Allow", Action = "s3:Get*", Resource = "ref:bucket.assets/*" }"#,
            addr(ResourceKind::Bucket, "assets"),
            "s3:Get*",
        ),
        (
            r#"{ Effect = "Allow", Action = "*", Resource = "ref:bucket.assets/*" }"#,
            addr(ResourceKind::Bucket, "assets"),
            "*",
        ),
        (
            r#"{ Effect = "Allow", Action = "dynamodb:DeleteTable", Resource = "ref:table.orders" }"#,
            addr(ResourceKind::Table, "orders"),
            "dynamodb:DeleteTable",
        ),
        (
            r#"{ Effect = "Allow", Action = "dynamodb:BatchWriteItem", Resource = "ref:table.orders" }"#,
            addr(ResourceKind::Table, "orders"),
            "dynamodb:BatchWriteItem",
        ),
        (
            r#"{ Effect = "Allow", Action = "dynamodb:*", Resource = "ref:table.orders" }"#,
            addr(ResourceKind::Table, "orders"),
            "dynamodb:*",
        ),
        (
            r#"{ Effect = "Allow", Action = "dynamodb:Put*", Resource = "ref:table.orders" }"#,
            addr(ResourceKind::Table, "orders"),
            "dynamodb:Put*",
        ),
        (
            r#"{ Effect = "Allow", Action = "gamjavector:CompactVectors", Resource = "ref:table.embeddings" }"#,
            addr(ResourceKind::Table, "embeddings"),
            "gamjavector:CompactVectors",
        ),
    ] {
        assert!(
            plan_errs_for(stmt).contains(&PlanError::BranchPolicyActionUnsupported {
                addr: bad_addr.clone(),
                target,
                action: action.into()
            }),
            "stmt={stmt}"
        );
    }

    for (stmt, res, action) in [
        (
            r#"{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }"#,
            "*",
            "s3:GetObject",
        ),
        (
            r#"{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:gamja:s3:::*" }"#,
            "arn:gamja:s3:::*",
            "s3:GetObject",
        ),
        (
            r#"{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::asset*" }"#,
            "arn:aws:s3:::asset*",
            "s3:GetObject",
        ),
        (
            r#"{ Effect = "Allow", Action = "dynamodb:GetItem", Resource = "arn:gamja:table:us-east-1:acme:table/orders*" }"#,
            "arn:gamja:table:us-east-1:acme:table/orders*",
            "dynamodb:GetItem",
        ),
        (
            r#"{ Effect = "Allow", Action = "dynamodb:GetItem", Resource = "arn:gamja:table:*:acme:table/orders" }"#,
            "arn:gamja:table:*:acme:table/orders",
            "dynamodb:GetItem",
        ),
        (
            r#"{ Effect = "Allow", Action = "dynamodb:GetItem", Resource = "arn:gamja:table:us-east-1:*:table/orders" }"#,
            "arn:gamja:table:us-east-1:*:table/orders",
            "dynamodb:GetItem",
        ),
        (
            r#"{ Effect = "Allow", Action = "dynamodb:GetItem", Resource = "arn:gamja:table:us-east-1:root:table/orders" }"#,
            "arn:gamja:table:us-east-1:root:table/orders",
            "dynamodb:GetItem",
        ),
        (
            r#"{ Effect = "Allow", Action = "s3:GetObject", NotResource = "arn:gamja:s3:::other/*" }"#,
            "NotResource(arn:gamja:s3:::other/*)",
            "s3:GetObject",
        ),
    ] {
        assert!(
            plan_errs_for(stmt).contains(&PlanError::BranchPolicyTargetAmbiguous {
                addr: bad_addr.clone(),
                resource: res.into(),
                action: action.into()
            }),
            "stmt={stmt}"
        );
    }

    for stmt in [
        r#"{ Effect = "Deny", Action = "s3:DeleteObject", Resource = "ref:bucket.assets/*" }"#,
        r#"{ Effect = "Deny", Action = "dynamodb:DeleteItem", Resource = "*" }"#,
        r#"{ Effect = "Allow", NotAction = "sqs:SendMessage", Resource = "ref:bucket.assets/*" }"#,
        r#"{ Effect = "Allow", Action = "s3:GetObject", Resource = "ref:bucket.assets/*", Condition = { StringEquals = { "GAMJA:BRANCHID" = "stk/01JFAKE000000000000000000/s3/00" } } }"#,
    ] {
        assert!(plan_errs_for(stmt).iter().any(|e| matches!(e, PlanError::BranchPolicyUnrepresentable { addr, .. } if *addr == bad_addr)), "stmt={stmt}");
    }

    // Literal ARN to skipped main data resource refused; missing branch_id in StackRef fails closed; external role refused.
    let skipped_lit = validated(&stack_toml(
        "shop",
        "[buckets.assets]\nonBranch = \"skip\"\n[tables.orders]\npartitionKey = { name = \"pk\", type = \"S\" }\n[iam.policies.bad]\nVersion = \"2012-10-17\"\nStatement = [{ Effect = \"Allow\", Action = \"s3:GetObject\", Resource = \"arn:gamja:s3:::assets/*\" }]\n[iam.roles.worker]\npolicies = [\"bad\"]\ntrust = { kubernetesServiceAccount = { namespace = \"shop\", name = \"worker\" } }\n",
    ));
    let Err(EngineError::PlanErrors(errs)) = lower(
        &skipped_lit,
        &BranchTarget::resolve(&skipped_lit, &main, &stack_ref).unwrap(),
    ) else {
        panic!()
    };
    assert!(errs.contains(&PlanError::BranchPolicyTargetAmbiguous {
        addr: bad_addr.clone(),
        resource: "arn:gamja:s3:::assets/*".into(),
        action: "s3:GetObject".into()
    }));

    let mut incomplete_ref = stack_ref.clone();
    incomplete_ref.members.retain(|m| m.resource != "assets");
    let Err(EngineError::PlanErrors(errs)) = lower(
        &main_stack,
        &BranchTarget::resolve(&main_stack, &main, &incomplete_ref).unwrap(),
    ) else {
        panic!()
    };
    assert!(errs.iter().any(|e| matches!(e, PlanError::BranchPolicyUnrepresentable { addr, reason, .. } if addr.logical == "reader" && reason.contains("branch_id"))));

    let ext_role = validated(&stack_toml(
        "shop",
        "[buckets.assets]\n[functions.ingest]\nruntime = \"js\"\nhandler = \"index.handler\"\ncode = { bucket = \"code-bucket\", key = \"ingest.zip\" }\nrole = \"arn:gamja:iam::acme:role/external-admin\"\n",
    ));
    let Err(EngineError::PlanErrors(errs)) = lower(
        &ext_role,
        &BranchTarget::resolve(&ext_role, &main, &stack_ref).unwrap(),
    ) else {
        panic!()
    };
    assert!(errs.iter().any(|e| matches!(e, PlanError::BranchPolicyUnrepresentable { addr: a, resource, .. } if *a == addr(ResourceKind::Function, "ingest") && resource == "arn:gamja:iam::acme:role/external-admin")));

    // deploy_branch refuses unsupported action before creating any stack branch or deployment record.
    let client = InMemoryDeployClient::new();
    client.deploy_main(&main_stack).await;
    let unsupported = validated(&fixture_spec().replace(
        r#"Action = ["s3:GetObject", "dynamodb:GetItem"]"#,
        r#"Action = ["s3:DeleteBucket", "dynamodb:GetItem"]"#,
    ));
    let fail_branch = BranchName::parse("pr-unsupported").unwrap();
    let plan = plan_branch(
        &client,
        &unsupported,
        &fail_branch,
        "cli",
        &ResolverOptions::default(),
    )
    .await
    .unwrap();
    assert!(plan.changes.is_empty());
    assert!(
        plan.errors
            .contains(&PlanError::BranchPolicyActionUnsupported {
                addr: addr(ResourceKind::IamPolicy, "reader"),
                target: addr(ResourceKind::Bucket, "assets"),
                action: "s3:DeleteBucket".into()
            })
    );
    assert!(matches!(
        deploy_branch(
            &client,
            &unsupported,
            &fail_branch,
            "cli",
            &ResolverOptions::default()
        )
        .await
        .unwrap_err(),
        DeployError::Engine(EngineError::PlanErrors(_))
    ));
    assert_eq!(client.branch_creates.load(SeqCst), 0);
    assert!(
        !client
            .branches
            .lock()
            .contains_key(&stack_branch_name("shop", &fail_branch))
    );
    assert_eq!(
        client
            .state
            .load(&StackTarget::new(
                ACCOUNT,
                "shop",
                fail_branch.registry_target()
            ))
            .await
            .unwrap()
            .generation,
        0
    );

    // Output key collision with generated *_BRANCH_ID key is rejected.
    let collision_toml = stack_toml(
        "shop",
        "[tables.orders]\npartitionKey = { name = \"pk\", type = \"S\" }\n[tables.orders-branch-id]\npartitionKey = { name = \"pk\", type = \"S\" }\n",
    );
    assert!(
        validate(&parse_toml(&collision_toml).unwrap())
            .unwrap_err()
            .iter()
            .any(|e| e.kind == SpecErrorKind::InvalidName
                && e.message.contains("GAMJA_TABLE_ORDERS_BRANCH_ID"))
    );
}

#[test]
fn branch_policy_refuses_console_table_and_audited_data_bypasses() {
    let non_us_region = "eu-west-1";
    let base_body = "[buckets.assets]\n[tables.orders]\npartitionKey = { name = \"pk\", type = \"S\" }\n[tables.embeddings]\npartitionKey = { name = \"id\", type = \"S\" }\nvectorIndexes = [{ name = \"vec\", vectorAttr = \"emb\", dimension = 4, metric = \"cosine\", quantization = \"float32\", nlist = 1 }]\n";
    let base_stack = validated(&stack_toml("shop", base_body));
    let main = main_record_in(&base_stack, non_us_region);
    let mut stack_ref = fake_stack_ref(
        "shop--pr-console",
        &[
            MemberSpec::new(MemberService::S3, "assets"),
            MemberSpec::new(MemberService::Table, "orders"),
            MemberSpec::new(MemberService::Vector, "embeddings"),
        ],
    );
    stack_ref.region = non_us_region.to_owned();
    stack_ref.arn = stack_arn(non_us_region, ACCOUNT, "shop--pr-console");

    let lower_policy = |policy_stmt: &str| {
        let st = validated(&stack_toml(
            "shop",
            &format!(
                "{base_body}[iam.policies.bad]\nVersion = \"2012-10-17\"\nStatement = [{policy_stmt}]\n[iam.roles.worker]\npolicies = [\"bad\"]\ntrust = {{ kubernetesServiceAccount = {{ namespace = \"shop\", name = \"worker\" }} }}\n"
            ),
        ));
        let res = BranchTarget::resolve(&st, &main, &stack_ref).unwrap();
        lower(&st, &res)
    };
    let bad_addr = addr(ResourceKind::IamPolicy, "bad");

    for (action, res) in [
        ("tables-console:Query", "*"),
        ("tables-console:*", "*"),
        (
            "tables-console:Write",
            "arn:gamja:table:us-east-1:root:table/*",
        ),
        ("tables-console:Write", "arn:gamja:table:*:*:table/orders*"),
        ("tables-console:Write", "arn:gamja:tables-console:::table/*"),
        (
            "tables-console:Query",
            "arn:gamja:table:us-east-1:root:table/orders",
        ),
        (
            "tables-console:Query",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders",
        ),
        (
            "tables-console:Query",
            "arn:gamja:tables-console:us-east-1:root:table/orders",
        ),
        (
            "tables-console:Split",
            "arn:gamja:tables-console:::table/orders",
        ),
        (
            "gamjavector:HybridSearch",
            "arn:gamja:table:us-east-1:root:table/embeddings",
        ),
        (
            "dynamodb:GetItem",
            "arn:gamja:table:us-east-1:root:table/orders",
        ),
        ("storage:AutoRagManage", "*"),
        ("storage:AutoRagManage", "arn:gamja:storage:::autorag/p1"),
        ("storage:ProjectionManage", "*"),
        (
            "storage:ProjectionManage",
            "arn:gamja:storage:::projection/p1",
        ),
        ("storage:IlmPut", "*"),
        ("shield:WormRestore", "*"),
        ("shield:WormSeal", "*"),
    ] {
        let stmt = format!(r#"{{ Effect = "Allow", Action = "{action}", Resource = "{res}" }}"#);
        let Err(EngineError::PlanErrors(errs)) = lower_policy(&stmt) else {
            panic!("expected PlanErrors for {stmt}")
        };
        assert!(
            errs.contains(&PlanError::BranchPolicyTargetAmbiguous {
                addr: bad_addr.clone(),
                resource: res.into(),
                action: action.into()
            }),
            "stmt={stmt} errs={errs:?}"
        );
    }

    let Err(EngineError::PlanErrors(errs)) = lower_policy(
        r#"{ Effect = "Allow", Action = "tables-console:Query", Resource = "ref:table.orders" }"#,
    ) else {
        panic!()
    };
    assert!(errs.contains(&PlanError::BranchPolicyActionUnsupported {
        addr: bad_addr.clone(),
        target: addr(ResourceKind::Table, "orders"),
        action: "tables-console:Query".into()
    }));

    let Err(EngineError::PlanErrors(errs)) = lower_policy(
        r#"{ Effect = "Allow", NotAction = ["s3:*", "dynamodb:*", "gamjavector:*", "vector:*"], Resource = "*" }"#,
    ) else {
        panic!()
    };
    assert!(errs.iter().any(
        |e| matches!(e, PlanError::BranchPolicyUnrepresentable { addr, .. } if *addr == bad_addr)
    ));

    for safe_action in [
        "sqs:SendMessage",
        "branch:GetBranch",
        "webdav:Read",
        "rag:GetEmbeddingProvider",
        "volumes:Get",
        "gamja:InspectPlatformTable",
        "replication:Status",
    ] {
        let stmt = format!(r#"{{ Effect = "Allow", Action = "{safe_action}", Resource = "*" }}"#);
        let graph =
            lower_policy(&stmt).unwrap_or_else(|e| panic!("safe {safe_action} must pass: {e:?}"));
        assert!(
            !graph.nodes()[&bad_addr]
                .desired
                .to_string()
                .contains("gamja:BranchId")
        );
    }
}

#[test]
fn trust_override_applies_only_to_branch_app_role_and_emits_web_identity_token_file() {
    let stack = validated(&stack_toml(
        "shop",
        r#"
[iam.policies.read]
Version = "2012-10-17"
Statement = [{ Effect = "Allow", Action = "sqs:SendMessage", Resource = "*" }]
[iam.roles.app]
trust = { kubernetesServiceAccount = { namespace = "prod", name = "prod-app" } }
policies = ["read"]
[iam.roles.worker]
trust = { principal = { arn = "arn:gamja:iam::acme:role/lambda" } }
policies = ["read"]
[outputs]
appRole = "app"
"#,
    ));
    let main_target = MainTarget {
        region: REGION,
        account: ACCOUNT,
    };
    let main_graph = lower(&stack, &main_target).unwrap();
    assert!(
        !Outputs::for_target(&stack, &main_graph, &main_target, ENDPOINT, REGION)
            .contains_key("AWS_WEB_IDENTITY_TOKEN_FILE")
    );
    assert_eq!(
        main_graph
            .node(&addr(ResourceKind::IamRole, "app"))
            .unwrap()
            .desired["trust"]["document"]["Statement"][0]["Condition"]["StringEquals"]["gamja:sub"],
        json!("system:serviceaccount:prod:prod-app")
    );

    let main_record = main_record_for(&stack);
    let branch = BranchName::parse("pr-99").unwrap();
    let opts = ResolverOptions {
        trust_override: Some(stack::spec::Trust::KubernetesServiceAccount {
            namespace: "preview-99".into(),
            name: "preview-app".into(),
        }),
        base_stack: None,
    };
    let resolver = BranchTarget::resolve_with_options(
        &stack,
        &main_record,
        &branch,
        REGION,
        ACCOUNT,
        None,
        &opts,
    );
    let branch_graph = lower(&stack, &resolver).unwrap();

    let branch_app = branch_graph
        .node(&addr(ResourceKind::IamRole, "app"))
        .unwrap();
    assert_eq!(branch_app.physical.as_str(), "app--pr-99");
    assert_eq!(
        branch_app.desired["trust"]["document"]["Statement"][0]["Condition"]["StringEquals"]["gamja:sub"],
        json!("system:serviceaccount:preview-99:preview-app")
    );

    let branch_worker = branch_graph
        .node(&addr(ResourceKind::IamRole, "worker"))
        .unwrap();
    assert_eq!(branch_worker.physical.as_str(), "worker--pr-99");
    assert_eq!(
        branch_worker.desired["trust"],
        json!({"principal": {"arn": "arn:gamja:iam::acme:role/lambda"}})
    );

    let outputs = Outputs::for_target(&stack, &branch_graph, &resolver, ENDPOINT, REGION);
    assert_eq!(
        outputs["AWS_ROLE_ARN"],
        "arn:gamja:iam::acme:role/app--pr-99"
    );
    assert_eq!(
        outputs["AWS_WEB_IDENTITY_TOKEN_FILE"],
        stack::outputs::PREVIEW_WEB_IDENTITY_TOKEN_FILE
    );
}
