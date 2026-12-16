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
        BranchDeployClient, DeployError, deploy_branch, destroy_branch, drift_branch, plan_branch,
    },
    engine::{
        self, ApplyOptions, ApplyReport, DeletionPolicy, DeploymentRecord, DriverRegistry,
        EngineError, JournalEntry, PhysicalId, PhysicalName, Plan, PlanError, PlanOptions,
        ResourceAddr, ResourceGraph, ResourceKind, StackStatePort, StackTarget, StateError,
    },
    lower::{MainTarget, TargetResolver, lower},
    outputs::Outputs,
    spec::{SpecErrorKind, ValidatedStack, parse_toml, validate, validate_for_branch},
    target::{
        BranchName, BranchTarget, ResolverOptions, SUPPORTED_BRANCH_MEMBER_KINDS, Target,
        branch_physical_name, collect_branch_members, stack_branch_name,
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

fn fake_stack_ref(name: &str, members: &[MemberSpec]) -> StackRef {
    let stack_id = "01JBRANCHTEST0000000000001".to_owned();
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
        "123456789012345678901", // 21 chars
    ] {
        assert!(BranchName::parse(bad).is_err(), "expected error for {bad}");
    }
    for bad_target in ["", "pr-1", "branches/pr-1", "branch/", "branch/main"] {
        assert!(
            Target::parse(bad_target).is_err(),
            "expected error for {bad_target}"
        );
    }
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
    fail_delete_stack_branch: Arc<Mutex<bool>>,
    fail_delete_deployment: Arc<Mutex<bool>>,
    fail_delete_id_once: Arc<Mutex<Option<PhysicalId>>>,
}

#[derive(Clone)]
struct InMemoryDeployClient {
    state: InMemoryStackState,
    cluster: Arc<FakeCluster>,
    drivers: DriverRegistry,
    branches: Arc<Mutex<BTreeMap<String, StackRef>>>,
    calls: Arc<AtomicUsize>,
    branch_creates: Arc<AtomicUsize>,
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
            calls: Arc::default(),
            branch_creates: Arc::default(),
            faults: Faults::default(),
        }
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

    async fn get_stack_branch(&self, name: &str) -> Result<Option<StackRef>, StackBranchError> {
        self.calls.fetch_add(1, SeqCst);
        Ok(self.branches.lock().get(name).cloned())
    }

    async fn create_stack_branch(&self, req: CreateStackReq) -> Result<StackRef, StackBranchError> {
        self.calls.fetch_add(1, SeqCst);
        self.branch_creates.fetch_add(1, SeqCst);
        let mut map = self.branches.lock();
        if map.contains_key(&req.name) {
            return Err(StackBranchError::StackExists(req.name));
        }
        let created = fake_stack_ref(&req.name, &req.members);
        map.insert(req.name, created.clone());
        Ok(created)
    }

    async fn delete_stack_branch(&self, name: &str) -> Result<(), StackBranchError> {
        self.calls.fetch_add(1, SeqCst);
        let mut fail = self.faults.fail_delete_stack_branch.lock();
        if *fail {
            *fail = false;
            return Err(StackBranchError::Internal(
                "simulated crash before stack branch delete".into(),
            ));
        }
        drop(fail);
        self.branches
            .lock()
            .remove(name)
            .map(|_| ())
            .ok_or_else(|| StackBranchError::StackNotFound(name.to_owned()))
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
