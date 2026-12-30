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
        Digest, DriverRegistry, EngineError, JournalEntry, Lease, LeaseIntent, PhysicalId,
        PhysicalName, Plan, PlanError, PlanOptions, ResourceAddr, ResourceGraph, ResourceKind,
        StackBranchBinding, StackStatePort, StackTarget, StateError,
        apply::{BranchApplyContext, OwnedBranchTransition, apply_with_branch},
        canonical_json_digest as cjd,
        plan::BranchPlanContext,
    },
    lower::{MainTarget, TargetResolver, lower},
    outputs::{Outputs, PREVIEW_WEB_IDENTITY_TOKEN_FILE},
    spec::{SpecErrorKind, Trust, ValidatedStack, parse_toml, validate, validate_for_branch},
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

const FIXTURE_SPEC: &str = r#"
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
"#;

fn stack_toml(name: &str, body: &str) -> String {
    format!(
        "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"{name}\"\naccount = \"{ACCOUNT}\"\n{body}"
    )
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

fn fake_stack_ref_with_id(name: &str, stack_id: &str, members: &[MemberSpec]) -> StackRef {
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
        stack_id: stack_id.to_owned(),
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
fn branch_parsing_validation_lowering_outputs_and_plan_errors() {
    for valid in ["a", "pr-1", "12345678901234567890"] {
        let parsed = BranchName::parse(valid).unwrap();
        assert_eq!(
            Target::parse(&parsed.registry_target()).unwrap(),
            Target::Branch(parsed)
        );
    }
    assert_eq!(Target::parse("main").unwrap(), Target::Main);
    for bad in [
        "",
        "main",
        "PR-1",
        "pr_1",
        "-pr",
        "pr-",
        "x--y",
        "123456789012345678901",
    ] {
        assert!(BranchName::parse(bad).is_err(), "expected err: {bad}");
    }
    for bad in ["", "pr-1", "branch/", "branch/main", "branch/x--y"] {
        assert!(Target::parse(bad).is_err(), "expected err: {bad}");
    }

    let y = BranchName::parse("y").unwrap();
    assert_eq!(
        parse_stack_branch_name(&stack_branch_name("app--x", &y)).unwrap(),
        ("app--x", y.clone())
    );
    for bad in ["", "pr-1", "--pr-1", "shop--", "shop--main"] {
        assert!(parse_stack_branch_name(bad).is_err(), "expected err: {bad}");
    }

    let table_body = "[tables.orders]\npartitionKey = { name = \"pk\", type = \"S\" }\n";
    let (app_spec, app_x_spec) = (
        validated(&stack_toml("app", table_body)),
        validated(&stack_toml("app--x", table_body)),
    );
    let orders = [MemberSpec::new(MemberService::Table, "orders")];
    let colliding = fake_stack_ref("app--x--y", &orders);
    assert!(
        BranchTarget::resolve(&app_spec, &main_record_in(&app_spec, REGION), &colliding).is_err()
    );
    assert_eq!(
        BranchTarget::resolve(
            &app_x_spec,
            &main_record_in(&app_x_spec, REGION),
            &colliding
        )
        .unwrap()
        .target(),
        Target::Branch(y)
    );

    // Name bounds, FIFO suffix preservation, and branch collision detection.
    let short = BranchName::parse("pr-1").unwrap();
    let long = BranchName::parse("feature-123456789012").unwrap();
    assert_eq!(
        branch_physical_name(ResourceKind::Queue, "jobs.fifo", &short, true),
        "jobs--pr-1.fifo"
    );
    for (name, body, branch, path) in [
        (
            "shop",
            format!("[buckets.assets]\nname = \"{}\"\n", "b".repeat(50)),
            &long,
            "/buckets/assets/name",
        ),
        (
            "shop",
            format!(
                "[functions.w]\nname = \"{}\"\nruntime = \"js\"\nhandler = \"i.h\"\ncode = {{ bucket = \"b\", key = \"k.zip\" }}\n",
                "f".repeat(60)
            ),
            &short,
            "/functions/w/name",
        ),
        (
            "shop",
            format!(
                "[queues.jobs]\nname = \"{}.fifo\"\nfifo = true\n",
                "q".repeat(70)
            ),
            &short,
            "/queues/jobs/name",
        ),
        (
            "shop",
            format!(
                "[tables.big]\nname = \"{}\"\npartitionKey = {{ name = \"pk\", type = \"S\" }}\n",
                "t".repeat(250)
            ),
            &short,
            "/tables/big/name",
        ),
        (&"s".repeat(120), String::new(), &long, "/name"),
    ] {
        let errs = validate_for_branch(&validated(&stack_toml(name, &body)), branch).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.kind == SpecErrorKind::InvalidName && e.path == path),
            "{errs:?}"
        );
    }

    // Resolution, lowering, outputs, trust override, and plan errors.
    let main_stack = validated(FIXTURE_SPEC);
    let main = main_record_in(&main_stack, REGION);
    let branch_toml = format!(
        "{}\n[tables.big]\nname = '{}'\nonBranch = 'skip'\npartitionKey = {{ name = 'pk', type = 'S' }}\n[tables.orders2]\npartitionKey = {{ name = \"pk\", type = \"S\" }}\ndeletionPolicy = \"retain\"\n[functions.admin-job]\nruntime = \"js\"\nhandler = \"admin.handler\"\ncode = {{ bucket = \"code-bucket\", key = \"admin.zip\" }}\nrole = \"worker\"\nonBranch = \"skip\"\nsecrets = {{ ADMIN_KEY = {{ secretArn = \"{SKIPPED_SECRET_ARN}\" }} }}\n",
        FIXTURE_SPEC.replace(
            r#"Resource = ["ref:bucket.assets/*", "ref:table.orders"]"#,
            r#"Resource = ["ref:bucket.assets/*", "ref:table.orders", "ref:table.orders2"]"#,
        ),
        "t".repeat(250),
    );
    let branch_stack = validated(&branch_toml);
    assert_eq!(SUPPORTED_BRANCH_MEMBER_KINDS.len(), 3);
    validate_for_branch(&branch_stack, &short).unwrap();
    let members = collect_branch_members(&branch_stack, &main).unwrap();
    assert_eq!(
        members,
        vec![
            MemberSpec::new(MemberService::S3, "assets"),
            MemberSpec::new(MemberService::Table, "orders"),
            MemberSpec::new(MemberService::Vector, "embeddings"),
        ]
    );
    let stack_ref = fake_stack_ref(&stack_branch_name("shop", &short), &members);
    let resolver = BranchTarget::resolve_with_options(
        &branch_stack,
        &main,
        &short,
        REGION,
        ACCOUNT,
        Some(&stack_ref),
        &ResolverOptions {
            trust_override: Some(Trust::KubernetesServiceAccount {
                namespace: "preview-1".into(),
                name: "preview-app".into(),
            }),
            base_stack: None,
        },
    );
    let graph = lower(&branch_stack, &resolver).unwrap();
    for omitted in [
        addr(ResourceKind::Table, "big"),
        addr(ResourceKind::Bucket, "assets"),
        addr(ResourceKind::AutoIndex, "assets"),
        addr(ResourceKind::Table, "orders"),
        addr(ResourceKind::Table, "embeddings"),
        addr(ResourceKind::Trigger, "on-order"),
        addr(ResourceKind::Function, "admin-job"),
    ] {
        assert!(graph.node(&omitted).is_none(), "unexpected {omitted}");
    }
    assert!(
        graph
            .nodes()
            .values()
            .all(|n| n.deletion == DeletionPolicy::Delete)
    );
    let worker = graph.node(&addr(ResourceKind::IamRole, "worker")).unwrap();
    assert!(!worker.desired.to_string().contains(SKIPPED_SECRET_ARN));
    assert_eq!(
        worker.desired["trust"]["document"]["Statement"][0]["Condition"]["StringEquals"]["gamja:sub"],
        json!("system:serviceaccount:preview-1:preview-app")
    );
    let outputs = Outputs::for_target(&branch_stack, &graph, &resolver, ENDPOINT, REGION);
    for (k, v) in [
        ("GAMJA_TARGET", "branch/pr-1"),
        (
            "GAMJA_BUCKET_ASSETS_BRANCH_ID",
            stack_ref.members[0].branch_id.as_str(),
        ),
        (
            "GAMJA_TABLE_ORDERS_BRANCH_ID",
            stack_ref.members[1].branch_id.as_str(),
        ),
        (
            "GAMJA_TABLE_EMBEDDINGS_BRANCH_ID",
            stack_ref.members[2].branch_id.as_str(),
        ),
        ("GAMJA_TABLE_ORDERS2", "orders2--pr-1"),
        ("AWS_ROLE_ARN", "arn:gamja:iam::acme:role/worker--pr-1"),
        (
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            PREVIEW_WEB_IDENTITY_TOKEN_FILE,
        ),
    ] {
        assert_eq!(outputs[k], v, "output mismatch for {k}");
    }
    assert!(!outputs.contains_key("GAMJA_TABLE_ORDERS2_BRANCH_ID"));

    let main_target = MainTarget {
        region: REGION,
        account: ACCOUNT,
    };
    let main_graph = lower(&main_stack, &main_target).unwrap();
    assert!(
        !Outputs::for_target(&main_stack, &main_graph, &main_target, ENDPOINT, REGION)
            .contains_key("AWS_WEB_IDENTITY_TOKEN_FILE")
    );

    // Plan errors: unsupported main table-stream trigger, unsupported RDB/KV members, skipped ref.
    let bad_trigger = validated(&FIXTURE_SPEC.replace("onBranch = \"skip\"\n", ""));
    assert_eq!(
        lower(&bad_trigger, &resolve_default(&bad_trigger, &main, &short)).unwrap_err(),
        EngineError::PlanErrors(vec![PlanError::BranchEventSourceUnsupported {
            addr: addr(ResourceKind::Trigger, "on-order"),
            source: addr(ResourceKind::Table, "orders"),
        }])
    );
    let rdb_kv = validated(&stack_toml(
        "shop",
        &format!(
            "[rdb.appdb]\nadminSecret = {{ secretArn = \"{SECRET_ARN}\" }}\n[kv.cache]\nengine = \"redis\"\n"
        ),
    ));
    let Err(EngineError::PlanErrors(errs)) = lower(
        &rdb_kv,
        &resolve_default(&rdb_kv, &main_record_in(&rdb_kv, REGION), &short),
    ) else {
        panic!("expected BranchMemberUnsupported");
    };
    assert!(errs.contains(&PlanError::BranchMemberUnsupported {
        addr: addr(ResourceKind::RdbDatabase, "appdb"),
        kind: ResourceKind::RdbDatabase
    }));
    assert!(errs.contains(&PlanError::BranchMemberUnsupported {
        addr: addr(ResourceKind::KvCluster, "cache"),
        kind: ResourceKind::KvCluster
    }));
    let skipped = validated(&stack_toml(
        "shop",
        "[queues.jobs]\nonBranch = \"skip\"\n[functions.ingest]\nruntime = \"js\"\nhandler = \"i.h\"\ncode = { bucket = \"b\", key = \"k.zip\" }\n[triggers.on-job]\nfunction = \"ingest\"\nsource = { sqs = { queue = \"jobs\" } }\n",
    ));
    assert_eq!(
        lower(&skipped, &resolve_default(&skipped, &main, &short)).unwrap_err(),
        EngineError::PlanErrors(vec![PlanError::BranchSkippedReference {
            addr: addr(ResourceKind::Trigger, "on-job"),
            target: addr(ResourceKind::Queue, "jobs"),
        }])
    );
}

#[derive(Default)]
struct Faults {
    create_error: Option<StackBranchError>,
    race_foreign: Option<String>,
    fail_journal_owned: bool,
    fail_apply: bool,
    fail_delete_branch: bool,
    replace_before_delete: Option<String>,
    fail_journal_cleared: bool,
    fail_delete_deployment: bool,
    fail_delete_id: Option<PhysicalId>,
    on_release: Option<(StackTarget, bool)>,
}

#[derive(Clone)]
struct StoredBranch {
    stack: StackRef,
    token: Option<String>,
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
    next_id: Arc<AtomicUsize>,
    faults: Arc<Mutex<Faults>>,
    expected_digest: Option<Digest>,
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
            next_id: Arc::new(AtomicUsize::new(1)),
            faults: Arc::default(),
            expected_digest: None,
        }
    }

    fn insert_branch(
        &self,
        name: &str,
        id: &str,
        members: &[MemberSpec],
        token: Option<String>,
        as_of: AsOfPoint,
    ) {
        self.branches.lock().insert(
            name.to_owned(),
            StoredBranch {
                stack: fake_stack_ref_with_id(name, id, members),
                token,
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

    async fn journal_entry(&self, target: &StackTarget, entry: JournalEntry) {
        let lease = self
            .state
            .acquire_lease(target, "test", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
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
        assert!(
            engine::apply(
                &target,
                &graph,
                &self.state,
                &self.drivers,
                &ApplyOptions::default()
            )
            .await
            .unwrap()
            .is_success()
        );
        self.state.load(&target).await.unwrap()
    }

    fn live_ids(&self, kind: ResourceKind) -> BTreeSet<String> {
        self.cluster
            .live_resources()
            .into_iter()
            .filter(|(_, r)| r.kind == kind)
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

    async fn release_deployment_lease(&self, t: &StackTarget, l: &Lease) -> Result<(), StateError> {
        self.calls.fetch_add(1, SeqCst);
        self.state.release_lease(t, l).await?;
        let hook = self.faults.lock().on_release.take();
        if let Some((tgt, swap)) = hook {
            let (s, i, ttl) = (&self.state, LeaseIntent::Apply, DEFAULT_LEASE_TTL);
            let l = s.acquire_lease(&tgt, "d", i, ttl).await?;
            if swap {
                let name = format!("{}--{}", tgt.stack, &tgt.target[7..]);
                let stack_id = "01JSW1".into();
                s.journal(&tgt, &l, JournalEntry::StackBranchCleared)
                    .await?;
                s.journal(&tgt, &l, JournalEntry::StackBranchOwned { name, stack_id })
                    .await?;
            } else {
                let g = s.load(&tgt).await?.generation + 1;
                s.commit(&tgt, &l, g, &Digest::default()).await?;
            }
            s.release_lease(&tgt, &l).await?;
        }
        Ok(())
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
                && std::mem::take(&mut f.fail_journal_owned)
            {
                Some("crash before owned")
            } else if matches!(entry, JournalEntry::StackBranchCleared)
                && std::mem::take(&mut f.fail_journal_cleared)
            {
                Some("crash before cleared")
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
            (f.create_error.take(), f.race_foreign.take())
        };
        if let Some(error) = fail {
            return Err(error);
        }
        if let Some(foreign_id) = race {
            self.insert_branch(
                &req.name,
                &foreign_id,
                &req.members,
                Some("other".into()),
                req.as_of,
            );
            return Err(StackBranchError::StackExists(req.name));
        }
        let mut sorted = req.members.clone();
        sorted.sort();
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
                && existing.token == req.creation_token
                && existing_specs == sorted
                && existing.as_of == req.as_of
            {
                return Ok(existing.stack.clone());
            }
            return Err(StackBranchError::StackExists(req.name));
        }
        self.branch_creates.fetch_add(1, SeqCst);
        let seq = self.next_id.fetch_add(1, SeqCst);
        let created =
            fake_stack_ref_with_id(&req.name, &format!("01JBRANCHTEST{seq:013}"), &sorted);
        map.insert(
            req.name,
            StoredBranch {
                stack: created.clone(),
                token: req.creation_token,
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
        let (fail, repl) = {
            let mut f = self.faults.lock();
            (
                std::mem::take(&mut f.fail_delete_branch),
                f.replace_before_delete.take(),
            )
        };
        if fail {
            return Err(StackBranchError::Internal("crash before delete".into()));
        }
        let mut map = self.branches.lock();
        if let Some(repl_id) = repl {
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
                    stack: fake_stack_ref_with_id(name, &repl_id, &members),
                    token: Some("repl".into()),
                    as_of: AsOfPoint::Latest,
                },
            );
        }
        let existing = map
            .get(name)
            .ok_or_else(|| StackBranchError::StackNotFound(name.to_owned()))?;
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

    fn expected_plan_digest(&self) -> Option<&Digest> {
        self.expected_digest.as_ref()
    }
    async fn plan_target(
        &self,
        t: &StackTarget,
        g: &ResourceGraph,
        _m: &str,
        _d: bool,
        b: Option<&BranchPlanContext>,
    ) -> Result<Plan, EngineError> {
        self.calls.fetch_add(1, SeqCst);
        engine::plan::plan_with_branch(t, g, &self.state, &self.drivers, &PlanOptions::default(), b)
            .await
    }
    async fn apply_target(
        &self,
        t: &StackTarget,
        g: &ResourceGraph,
        _s: Option<&ValidatedStack>,
        _m: &str,
        d: bool,
        b: Option<&BranchApplyContext>,
    ) -> Result<ApplyReport, EngineError> {
        self.calls.fetch_add(1, SeqCst);
        if !d && std::mem::take(&mut self.faults.lock().fail_apply) {
            return Err(EngineError::State(StateError::Storage(
                "crash before apply".into(),
            )));
        }
        if d && let Some(id) = self.faults.lock().fail_delete_id.take() {
            self.cluster.fail_next_delete(id);
        }
        let opts = ApplyOptions {
            expected_plan_digest: self.expected_digest.clone(),
            ..ApplyOptions::default()
        };
        engine::apply::apply_with_branch(t, g, &self.state, &self.drivers, &opts, b).await
    }

    async fn delete_deployment(&self, target: &StackTarget) -> Result<(), StateError> {
        self.calls.fetch_add(1, SeqCst);
        if std::mem::take(&mut self.faults.lock().fail_delete_deployment) {
            return Err(StateError::Storage("crash before delete_deployment".into()));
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
async fn deploy_destroy_idempotency_crash_resume_and_main_overlap_guard() {
    let client = InMemoryDeployClient::new();
    let branch = BranchName::parse("pr-1").unwrap();
    let opts = ResolverOptions::default();

    let bad = validated(&stack_toml(
        "shop",
        &format!("[buckets.assets]\nname = \"{}\"\n", "a".repeat(62)),
    ));
    assert!(matches!(
        deploy_branch(&client, &bad, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::Validation(_)
    ));
    let function = "runtime = 'js'\nhandler = 'i.h'\ncode = { bucket = 'b', key = 'k.zip' }";
    let table = "partitionKey = { name = 'pk', type = 'S' }";
    for mode in ["onBranch = 'skip'", ""] {
        for (path, fields, base) in [("functions", function, "api"), ("tables", table, "orders")] {
            let body = format!(
                "[{path}.first]\nname = '{base}'\n{fields}\n[{path}.second]\nname = '{base}--pr-1'\n{fields}\n{mode}"
            );
            let collision = validated(&stack_toml("shop", &body));
            assert!(matches!(
                deploy_branch(&client, &collision, &branch, "cli", &opts).await,
                Err(DeployError::Validation(errors)) if errors.iter().any(|e|
                    e.kind == SpecErrorKind::InvalidName && e.path == format!("/{path}/first")
                    && e.message.contains(&format!("collides with main resource /{path}/second")))
            ));
        }
    }
    assert_eq!(client.calls.load(SeqCst), 0);

    let spec = validated(FIXTURE_SPEC);
    assert!(matches!(
        deploy_branch(&client, &spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::MainDeploymentMissing { .. }
    ));

    let main_before = client.deploy_main(&spec).await;
    let remote = |body: &str| validated(&stack_toml("remote", body));
    let remote_main = client
        .deploy_main(&remote(&format!(
            "[functions.old]\nname = 'api--pr-1'\n{function}"
        )))
        .await;
    let api = remote(&format!("[functions.api]\n{function}\n[queues.api]"));
    assert!(
        matches!(deploy_branch(&client, &api, &branch, "cli", &opts).await,
        Err(DeployError::MainInventoryOverlap { addr, .. }) if addr.kind == ResourceKind::Function)
    );

    let target = StackTarget::new(ACCOUNT, "remote", "main");
    let old_addr = addr(ResourceKind::Function, "old");
    let old = remote_main.inventory()[&old_addr].clone();
    let item = engine::InventoryItem {
        id: PhysicalId("new".into()),
        physical: PhysicalName("new".into()),
        ..old.clone()
    };
    let replacement = JournalEntry::ReplacementCreated {
        addr: old_addr.clone(),
        item,
        old: old.clone(),
    };
    let retired = JournalEntry::Retired {
        addr: old_addr.clone(),
        id: old.id.clone(),
    };
    let pending = |op, physical| {
        JournalEntry::Pending(engine::Pending {
            addr: addr(ResourceKind::Function, "pending"),
            op,
            physical,
            desired_digest: old.digest.clone(),
            desired: json!({}),
            operation_id: Digest::default(),
            deletion: old.deletion,
            deps: vec![],
            bindings: vec![],
        })
    };
    client.journal_entry(&target, replacement).await;
    let adopt = engine::PendingOp::Adopt {
        id: "adopted".into(),
    };
    client
        .journal_entry(&target, pending(adopt, "unrelated".into()))
        .await;
    let saved = serde_json::to_vec(&client.state.load(&target).await.unwrap()).unwrap();
    let before_main: DeploymentRecord = serde_json::from_slice(&saved).unwrap();
    let mutations = client.cluster.total_mutations();
    let remote_branch = StackTarget::new(ACCOUNT, "remote", branch.registry_target());
    for (id, physical) in [
        ("new".into(), "new".into()),
        ("adopted".into(), "other".into()),
        (old.id.clone(), PhysicalName("other".into())),
        (PhysicalId("other".into()), old.physical.clone()),
    ] {
        client
            .journal_entry(
                &remote_branch,
                JournalEntry::Committed {
                    context: serde_json::Value::Null,
                    adopted: false,
                    addr: old_addr.clone(),
                    id,
                    digest: old.digest.clone(),
                    physical: physical.clone(),
                    deletion: DeletionPolicy::Delete,
                    deps: vec![],
                    bindings: vec![],
                },
            )
            .await;
        let before = client.state.load(&remote_branch).await.unwrap();
        assert_eq!(
            destroy_branch(&client, ACCOUNT, "remote", &branch, "cli")
                .await
                .unwrap_err(),
            DeployError::MainInventoryOverlap {
                addr: old_addr.clone(),
                physical
            }
        );
        assert_eq!(client.state.load(&remote_branch).await.unwrap(), before);
        assert_eq!(client.state.load(&target).await.unwrap(), before_main);
        assert_eq!(client.cluster.total_mutations(), mutations);
    }

    let plan_api = || plan_branch(&client, &api, &branch, "cli", &opts);
    assert!(matches!(
        plan_api().await,
        Err(DeployError::MainInventoryOverlap { .. })
    ));
    client.journal_entry(&target, retired).await;
    destroy_branch(&client, ACCOUNT, "remote", &branch, "cli")
        .await
        .unwrap();
    plan_api().await.unwrap();
    client
        .journal_entry(
            &target,
            pending(engine::PendingOp::Create, old.physical.clone()),
        )
        .await;
    assert!(matches!(
        plan_api().await,
        Err(DeployError::MainInventoryOverlap { .. })
    ));
    let role = |context| JournalEntry::Committed {
        addr: ResourceAddr::rdb_role("old", "app--pr-1").unwrap(),
        context,
        id: PhysicalId("role-id".into()),
        physical: PhysicalName("app--pr-1".into()),
        digest: Digest::default(),
        deletion: DeletionPolicy::Delete,
        adopted: false,
        deps: vec![],
        bindings: vec![],
    };
    client
        .journal_entry(&target, role(json!({"cluster":"north"})))
        .await;
    let db = |name, cluster| {
        format!(
            "[rdb.{name}]\n{cluster}\nadminSecret = {{ secretArn = '{SECRET_ARN}' }}\nroles.app = {{}}\n"
        )
    };
    let roles = |cluster| remote(&(db("one", "cluster = 'east'") + &db("two", cluster)));
    let calls = client.calls.load(SeqCst);
    for (first, second) in [
        ("cluster = 'east'", "cluster = 'east'"),
        ("", ""),
        ("", "cluster = 'default'"),
    ] {
        let same = remote(&(db("one", first) + &db("two", second)));
        assert!(
            matches!(plan_branch(&client, &same, &branch, "cli", &opts).await,
            Err(DeployError::Validation(errors)) if errors.iter().any(|e| e.kind == SpecErrorKind::InvalidName && e.path == "/rdb/two/roles/app"))
        );
    }
    assert_eq!(client.calls.load(SeqCst), calls);
    for distinct in [roles("cluster = 'west'"), roles("")] {
        let plan = plan_branch(&client, &distinct, &branch, "cli", &opts)
            .await
            .unwrap();
        assert!(plan.errors.is_empty(), "{:?}", plan.errors);
    }
    for (scope, context) in [
        ("cluster = 'north'", json!({"cluster":"north"})),
        ("", json!({"cluster":"default"})),
        ("cluster = 'west'", json!(null)),
    ] {
        client.journal_entry(&target, role(context)).await;
        assert!(
            matches!(deploy_branch(&client, &roles(scope), &branch, "cli", &opts).await,
            Err(DeployError::MainInventoryOverlap { addr, .. }) if addr.kind == ResourceKind::RdbRole)
        );
    }

    let main_buckets = client.live_ids(ResourceKind::Bucket);
    let bad_trigger = validated(&FIXTURE_SPEC.replace("onBranch = \"skip\"\n", ""));
    assert!(
        !plan_branch(&client, &bad_trigger, &branch, "cli", &opts)
            .await
            .unwrap()
            .errors
            .is_empty()
    );
    assert!(matches!(
        deploy_branch(&client, &bad_trigger, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::Engine(EngineError::PlanErrors(_))
    ));
    assert_eq!(client.branch_creates.load(SeqCst), 0);

    let branch_spec = validated(&format!(
        "{FIXTURE_SPEC}\n[tables.orders2]\npartitionKey = {{ name = \"pk\", type = \"S\" }}\n"
    ));
    let first = deploy_branch(&client, &branch_spec, &branch, "cli", &opts)
        .await
        .unwrap();
    let outputs = stack::deploy::branch_outputs(&client, &branch_spec, &branch, &opts)
        .await
        .unwrap();
    assert_eq!(outputs, first.outputs);
    assert_eq!(
        (client.branch_creates.load(SeqCst), first.hints.len()),
        (1, 3)
    );
    assert!(
        deploy_branch(&client, &branch_spec, &branch, "cli", &opts)
            .await
            .unwrap()
            .apply
            .applied
            .is_empty()
    );
    assert!(
        !drift_branch(&client, &branch_spec, &branch, "cli", &opts)
            .await
            .unwrap()
            .has_drift
    );

    // Equivalent TOML and exported CRD StackSpec agree on identity, digest, drift, and errors.
    let (po, (st, dr)) = (PlanOptions::default(), (&client.state, &client.drivers));
    let mt = StackTarget::new(ACCOUNT, "shop", "main");
    let mc = MainTarget {
        region: REGION,
        account: ACCOUNT,
    };
    for s in [&branch_spec, &bad_trigger] {
        let v = serde_json::to_value(s.as_spec()).unwrap();
        let c = validate(&serde_json::from_value(v).unwrap()).unwrap();
        let (tg, cg) = (lower(s, &mc).unwrap(), lower(&c, &mc).unwrap());
        assert_eq!(tg.spec_digest(), cg.spec_digest());
        assert!(tg.nodes().keys().eq(cg.nodes().keys()));
        let md = engine::drift(&mt, &tg, st, dr, &po).await.unwrap();
        assert_eq!(md, engine::drift(&mt, &cg, st, dr, &po).await.unwrap());
        let bd = drift_branch(&client, s, &branch, "cli", &opts)
            .await
            .unwrap();
        assert_eq!(
            bd,
            drift_branch(&client, &c, &branch, "cli", &opts)
                .await
                .unwrap()
        );
    }

    let branch_target = StackTarget::new(ACCOUNT, "shop", branch.registry_target());
    let fn_id = client.state.load(&branch_target).await.unwrap().inventory()
        [&addr(ResourceKind::Function, "ingest")]
        .id
        .clone();
    client.faults.lock().fail_delete_id = Some(fn_id);
    assert!(matches!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        DeployError::ApplyFailed(_)
    ));
    client.faults.lock().fail_delete_branch = true;
    assert!(matches!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        DeployError::Branch(_)
    ));
    client.faults.lock().fail_delete_deployment = true;
    assert!(matches!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        DeployError::State(_)
    ));
    let done = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(done.apply.is_none() && !done.stack_branch_deleted && done.deployment_deleted);
    let noop = destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
        .await
        .unwrap();
    assert!(!noop.stack_branch_deleted && !noop.deployment_deleted);
    assert_eq!(
        client
            .state
            .load(&StackTarget::new(ACCOUNT, "shop", "main"))
            .await
            .unwrap(),
        main_before
    );

    assert_eq!(client.live_ids(ResourceKind::Bucket), main_buckets);
}

#[tokio::test]
async fn refused_and_uncertain_creates_retry_from_the_record() {
    let spec = validated(FIXTURE_SPEC);
    let corrected = validated(&format!(
        "{FIXTURE_SPEC}\n[tables.invoices]\npartitionKey = {{ name = \"id\", type = \"S\" }}\n"
    ));
    let branch = BranchName::parse("pr-1").unwrap();
    let target = StackTarget::new(ACCOUNT, "shop", branch.registry_target());
    let opts = ResolverOptions::default();
    let foreign = "01JRACEDFOREIGN00000000002";
    let mut hidden = Vec::new();
    for reason in ["StackExists", "MemberNotFound", "Internal"] {
        let client = InMemoryDeployClient::new();
        client.deploy_main(&spec).await;
        let missing = StackBranchError::MemberNotFound {
            service: MemberService::S3,
            resource: "assets".into(),
        };
        let ambiguous = StackBranchError::Internal("lost response".into());
        match reason {
            "StackExists" => client.faults.lock().race_foreign = Some(foreign.into()),
            "MemberNotFound" => client.faults.lock().create_error = Some(missing.clone()),
            _ => client.faults.lock().create_error = Some(ambiguous.clone()),
        }
        client.faults.lock().fail_journal_cleared = true;
        let err = deploy_branch(&client, &spec, &branch, "cli", &opts)
            .await
            .unwrap_err();
        let sent = client.last_create_req.lock().take().unwrap();
        assert!(matches!(
            client.recorded_binding(&target).await,
            Some(StackBranchBinding::PendingCreate { .. })
        ));
        if reason == "Internal" {
            assert_eq!(err, DeployError::Branch(ambiguous));
        } else if !matches!(&err, DeployError::State(StateError::Storage(msg)) if msg.contains(reason) && !msg.contains(sent.creation_token.as_ref().unwrap()))
        {
            hidden.push(reason);
        }
        let main = client.deploy_main(&corrected).await;
        if reason == "MemberNotFound" {
            client.faults.lock().create_error = Some(missing.clone());
        }
        let retry = deploy_branch(&client, &corrected, &branch, "retry", &opts)
            .await
            .unwrap_err();
        assert!(client.last_create_req.lock().take().unwrap() == sent);
        if reason == "Internal" {
            assert!(matches!(retry, DeployError::BranchMemberMismatch { .. }));
            continue;
        }
        assert_eq!(client.recorded_binding(&target).await, None);
        if reason == "StackExists" {
            assert_ownership_err(
                retry,
                "shop--pr-1",
                StackBranchOwnershipError::MissingRecordedStackId {
                    live_stack_id: foreign.into(),
                },
            );
            assert_eq!(client.branch_id("shop--pr-1"), foreign);
        } else {
            assert_eq!(retry, DeployError::Branch(missing));
            deploy_branch(&client, &corrected, &branch, "cli", &opts)
                .await
                .unwrap();
            let fresh = client.last_create_req.lock().take().unwrap();
            assert!(fresh.creation_token != sent.creation_token);
            assert_eq!(
                fresh.members,
                collect_branch_members(&corrected, &main).unwrap()
            );
        }
    }
    assert!(hidden.is_empty(), "{hidden:?}");
}

#[tokio::test]
async fn stack_branch_ownership_fencing_and_pending_create_recovery() {
    let client = InMemoryDeployClient::new();
    let opts = ResolverOptions::default();
    let spec = validated(FIXTURE_SPEC);
    let main_rec = client.deploy_main(&spec).await;
    let members = collect_branch_members(&spec, &main_rec).unwrap();
    let branch = BranchName::parse("pr-1").unwrap();

    // Pre-existing foreign branch rejected by plan/deploy/destroy.
    let foreign_id = "01JFOREIGNBRANCH0000000001";
    client.insert_branch("shop--pr-1", foreign_id, &members, None, AsOfPoint::Latest);
    let missing_rec = StackBranchOwnershipError::MissingDeploymentRecord {
        live_stack_id: foreign_id.into(),
    };
    assert_ownership_err(
        plan_branch(&client, &spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        "shop--pr-1",
        missing_rec.clone(),
    );
    assert_ownership_err(
        deploy_branch(&client, &spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        "shop--pr-1",
        missing_rec.clone(),
    );
    assert_ownership_err(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        "shop--pr-1",
        missing_rec,
    );
    client.branches.lock().remove("shop--pr-1");

    // Crash after create before StackBranchOwned -> destroy refuses UnconfirmedCreateIntent -> replay recovers exact stack_id.
    client.faults.lock().fail_journal_owned = true;
    assert!(matches!(
        deploy_branch(&client, &spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::State(_)
    ));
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
    client.faults.lock().fail_apply = true;
    assert!(matches!(
        deploy_branch(&client, &spec, &branch, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::Engine(_)
    ));
    let deployed = deploy_branch(&client, &spec, &branch, "cli", &opts)
        .await
        .unwrap();
    assert_eq!(deployed.stack_branch.as_ref().unwrap().stack_id, created_id);
    assert_eq!(client.branch_creates.load(SeqCst), 1);

    // StackIdMismatch & race replacement before delete refuse destructive action.
    let repl_id = "01JREPLACEMENT000000000004";
    client.faults.lock().replace_before_delete = Some(repl_id.into());
    assert_ownership_err(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        "shop--pr-1",
        StackBranchOwnershipError::StackIdMismatch {
            recorded_stack_id: created_id.clone(),
            live_stack_id: repl_id.into(),
        },
    );
    assert_eq!(client.branch_id("shop--pr-1"), repl_id);

    // Crash on StackBranchCleared recovers cleanly.
    client.insert_branch("shop--pr-1", &created_id, &members, None, AsOfPoint::Latest);
    client.faults.lock().fail_journal_cleared = true;
    assert!(matches!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap_err(),
        DeployError::State(_)
    ));
    assert!(
        destroy_branch(&client, ACCOUNT, "shop", &branch, "cli")
            .await
            .unwrap()
            .deployment_deleted
    );

    // Persisted TimestampMs PendingCreate replays exact as_of/token, and member drift still recovers ownership for destroy.
    let pr2 = BranchName::parse("pr-2").unwrap();
    let pr2_target = StackTarget::new(ACCOUNT, "shop", pr2.registry_target());
    let pinned_as_of = AsOfPoint::TimestampMs(1_700_000_123_456);
    client
        .journal_entry(
            &pr2_target,
            JournalEntry::StackBranchPendingCreate {
                name: "shop--pr-2".into(),
                creation_token: "tok-1".into(),
                as_of: pinned_as_of,
                members: members.clone(),
            },
        )
        .await;
    client.insert_branch(
        "shop--pr-2",
        "01JPINNED0000000000000001",
        &members,
        Some("tok-1".into()),
        pinned_as_of,
    );
    let dep2 = deploy_branch(&client, &spec, &pr2, "cli", &opts)
        .await
        .unwrap();
    assert_eq!(
        dep2.stack_branch.as_ref().unwrap().stack_id,
        "01JPINNED0000000000000001"
    );
    let sent = client.last_create_req.lock().clone().unwrap();
    assert_eq!(
        (sent.as_of, sent.creation_token.as_deref()),
        (pinned_as_of, Some("tok-1"))
    );

    let pr3 = BranchName::parse("pr-3").unwrap();
    let pr3_target = StackTarget::new(ACCOUNT, "shop", pr3.registry_target());
    client.faults.lock().fail_journal_owned = true;
    assert!(
        deploy_branch(&client, &spec, &pr3, "cli", &opts)
            .await
            .is_err()
    );
    let pr3_id = client.branch_id("shop--pr-3");
    let updated = validated(&format!(
        "{FIXTURE_SPEC}\n[tables.invoices]\npartitionKey = {{ name = \"id\", type = \"S\" }}\n"
    ));
    client.deploy_main(&updated).await;
    assert_eq!(
        deploy_branch(&client, &updated, &pr3, "cli", &opts)
            .await
            .unwrap_err(),
        DeployError::BranchMemberMismatch {
            name: "shop--pr-3".into()
        }
    );
    assert_eq!(
        client.recorded_binding(&pr3_target).await,
        Some(StackBranchBinding::Owned {
            name: "shop--pr-3".into(),
            stack_id: pr3_id
        })
    );
    assert!(
        destroy_branch(&client, ACCOUNT, "shop", &pr3, "cli")
            .await
            .unwrap()
            .deployment_deleted
    );
}

#[tokio::test]
async fn branch_policy_isolation_binds_conditions_and_refuses_unsafe_or_bypass_grants() {
    let main_stack = validated(FIXTURE_SPEC);
    let main = main_record_in(&main_stack, REGION);
    let branch = BranchName::parse("pr-iso").unwrap();
    let members = collect_branch_members(&main_stack, &main).unwrap();
    let stack_ref = fake_stack_ref(&stack_branch_name("shop", &branch), &members);
    let (assets_bid, orders_bid, embeddings_bid) = (
        stack_ref.members[0].branch_id.as_str(),
        stack_ref.members[1].branch_id.as_str(),
        stack_ref.members[2].branch_id.as_str(),
    );

    let rich = validated(&stack_toml(
        "shop",
        r#"
[buckets.assets]
[tables.orders]
partitionKey = { name = "pk", type = "S" }
[tables.embeddings]
partitionKey = { name = "id", type = "S" }
vectorIndexes = [{ name = "vec", vectorAttr = "emb", dimension = 4, metric = "cosine", quantization = "float32", nlist = 1 }]
[tables.orders2]
partitionKey = { name = "pk", type = "S" }
[iam.policies.primary]
Version = "2012-10-17"
Statement = [
  { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = ["ref:bucket.assets/*"], Condition = { Bool = { "aws:SecureTransport" = "true" } } },
  { Effect = "Allow", Action = ["dynamodb:Query"], Resource = ["arn:aws:dynamodb:us-east-1:acme:table/orders"] },
  { Effect = "Allow", Action = ["gamjavector:QueryVectors"], Resource = ["ref:table.embeddings"] },
  { Effect = "Allow", Action = ["dynamodb:DeleteTable"], Resource = ["ref:table.orders2"] },
  { Effect = "Allow", Action = "sqs:SendMessage", Resource = "*" }
]
[iam.roles.worker]
policies = ["primary"]
trust = { kubernetesServiceAccount = { namespace = "shop", name = "worker" } }
"#,
    ));
    let graph = lower(
        &rich,
        &BranchTarget::resolve(&rich, &main, &stack_ref).unwrap(),
    )
    .unwrap();
    let primary = &graph
        .node(&addr(ResourceKind::IamPolicy, "primary"))
        .unwrap()
        .desired;
    assert_eq!(
        primary["Statement"][0]["Condition"]["StringEquals"][CONDITION_KEY_BRANCH_ID],
        json!(assets_bid)
    );
    assert_eq!(
        primary["Statement"][1]["Condition"]["StringEquals"][CONDITION_KEY_BRANCH_ID],
        json!(orders_bid)
    );
    assert_eq!(
        primary["Statement"][2]["Condition"]["StringEquals"][CONDITION_KEY_BRANCH_ID],
        json!(embeddings_bid)
    );
    assert!(primary["Statement"][3].get("Condition").is_none());

    let effective = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![AuthzDoc {
            doc_id: "primary".into(),
            authoring_namespace: ACCOUNT.into(),
            kind: PolicyKind::Managed,
            policy: Arc::new(compile_policy(&primary.to_string(), PolicyKind::Managed).unwrap()),
        }],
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
        tags: BTreeMap::new(),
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
    for (action, resource, good_bid, sibling_bid) in [
        (
            "s3:GetObject",
            "arn:gamja:s3:::assets/k.txt",
            assets_bid,
            "stk/01JSIBLING0000000000000000/s3/00",
        ),
        (
            "dynamodb:Query",
            "arn:gamja:table:us-east-1:acme:table/orders",
            orders_bid,
            "stk/01JSIBLING0000000000000000/table/01",
        ),
    ] {
        let mk = |bid| {
            RequestContext::new(&principal, action, resource, 1_700_000_000)
                .with_branch_id(bid)
                .with_secure_transport(Some(true))
        };
        assert_eq!(
            evaluate(&effective, &mk(Some(good_bid)), &mut NoTrace),
            Decision::Allow
        );
        for bad in [None, Some("main"), Some(sibling_bid)] {
            assert!(
                !evaluate(&effective, &mk(bad), &mut NoTrace).is_allow(),
                "expected deny for {action} bid={bad:?}"
            );
        }
    }
    assert_eq!(
        evaluate(
            &effective,
            &RequestContext::new(
                &principal,
                "dynamodb:DeleteTable",
                "arn:gamja:table:us-east-1:acme:table/orders2--pr-iso",
                1_700_000_000
            ),
            &mut NoTrace
        ),
        Decision::Allow
    );

    // Fail-closed refusals: unsupported actions, ambiguous/console/audited bypasses, unrepresentable forms, external role, missing branch_id.
    let base = "[buckets.assets]\n[tables.orders]\npartitionKey = { name = \"pk\", type = \"S\" }\n[tables.embeddings]\npartitionKey = { name = \"id\", type = \"S\" }\nvectorIndexes = [{ name = \"vec\", vectorAttr = \"emb\", dimension = 4, metric = \"cosine\", quantization = \"float32\", nlist = 1 }]\n";
    let lower_stmt = |stmt: &str| {
        let st = validated(&stack_toml(
            "shop",
            &format!(
                "{base}[iam.policies.bad]\nVersion = \"2012-10-17\"\nStatement = [{stmt}]\n[iam.roles.worker]\npolicies = [\"bad\"]\ntrust = {{ kubernetesServiceAccount = {{ namespace = \"shop\", name = \"worker\" }} }}\n"
            ),
        ));
        lower(&st, &BranchTarget::resolve(&st, &main, &stack_ref).unwrap())
    };
    let bad_addr = addr(ResourceKind::IamPolicy, "bad");
    for (stmt, target, action) in [
        (
            r#"{ Effect = "Allow", Action = "s3:DeleteBucket", Resource = "ref:bucket.assets" }"#,
            addr(ResourceKind::Bucket, "assets"),
            "s3:DeleteBucket",
        ),
        (
            r#"{ Effect = "Allow", Action = "s3:*", Resource = "ref:bucket.assets/*" }"#,
            addr(ResourceKind::Bucket, "assets"),
            "s3:*",
        ),
        (
            r#"{ Effect = "Allow", Action = "dynamodb:DeleteTable", Resource = "ref:table.orders" }"#,
            addr(ResourceKind::Table, "orders"),
            "dynamodb:DeleteTable",
        ),
        (
            r#"{ Effect = "Allow", Action = "gamjavector:CompactVectors", Resource = "ref:table.embeddings" }"#,
            addr(ResourceKind::Table, "embeddings"),
            "gamjavector:CompactVectors",
        ),
        (
            r#"{ Effect = "Allow", Action = "tables-console:Query", Resource = "ref:table.orders" }"#,
            addr(ResourceKind::Table, "orders"),
            "tables-console:Query",
        ),
    ] {
        let Err(EngineError::PlanErrors(errs)) = lower_stmt(stmt) else {
            panic!("expected PlanErrors: {stmt}")
        };
        assert!(errs.contains(&PlanError::BranchPolicyActionUnsupported {
            addr: bad_addr.clone(),
            target,
            action: action.into()
        }));
    }
    for (action, res) in [
        ("s3:GetObject", "*"),
        ("s3:GetObject", "arn:aws:s3:::asset*"),
        (
            "dynamodb:GetItem",
            "arn:gamja:table:us-east-1:root:table/orders",
        ),
        ("tables-console:Query", "*"),
        (
            "tables-console:Write",
            "arn:gamja:table:us-east-1:root:table/*",
        ),
        ("storage:AutoRagManage", "*"),
        ("storage:ProjectionManage", "*"),
        ("shield:WormSeal", "*"),
    ] {
        let stmt = format!(r#"{{ Effect = "Allow", Action = "{action}", Resource = "{res}" }}"#);
        let Err(EngineError::PlanErrors(errs)) = lower_stmt(&stmt) else {
            panic!("expected PlanErrors: {stmt}")
        };
        assert!(errs.contains(&PlanError::BranchPolicyTargetAmbiguous {
            addr: bad_addr.clone(),
            resource: res.into(),
            action: action.into()
        }));
    }
    for stmt in [
        r#"{ Effect = "Deny", Action = "s3:DeleteObject", Resource = "ref:bucket.assets/*" }"#,
        r#"{ Effect = "Allow", NotAction = "sqs:SendMessage", Resource = "ref:bucket.assets/*" }"#,
        r#"{ Effect = "Allow", Action = "s3:GetObject", Resource = "ref:bucket.assets/*", Condition = { StringEquals = { "GAMJA:BRANCHID" = "stk/01JFAKE000000000000000000/s3/00" } } }"#,
    ] {
        let Err(EngineError::PlanErrors(errs)) = lower_stmt(stmt) else {
            panic!("expected PlanErrors: {stmt}")
        };
        assert!(errs.iter().any(|e| matches!(e, PlanError::BranchPolicyUnrepresentable { addr, .. } if *addr == bad_addr)));
    }
    let mut incomplete = stack_ref.clone();
    incomplete.members.retain(|m| m.resource != "assets");
    assert!(
        lower(
            &main_stack,
            &BranchTarget::resolve(&main_stack, &main, &incomplete).unwrap()
        )
        .is_err()
    );
    let ext_role = validated(&stack_toml(
        "shop",
        "[buckets.assets]\n[functions.ingest]\nruntime = \"js\"\nhandler = \"i.h\"\ncode = { bucket = \"b\", key = \"k.zip\" }\nrole = \"arn:gamja:iam::acme:role/external-admin\"\n",
    ));
    assert!(
        lower(
            &ext_role,
            &BranchTarget::resolve(&ext_role, &main, &stack_ref).unwrap()
        )
        .is_err()
    );
    assert!(
        lower_stmt(r#"{ Effect = "Allow", Action = "sqs:SendMessage", Resource = "*" }"#).is_ok()
    );

    // deploy_branch refuses unsupported action before creating any stack branch.
    let client = InMemoryDeployClient::new();
    let main_rec = client.deploy_main(&main_stack).await;
    let unsupported = validated(&FIXTURE_SPEC.replace(
        r#"Action = ["s3:GetObject", "dynamodb:GetItem"]"#,
        r#"Action = ["s3:DeleteBucket", "dynamodb:GetItem"]"#,
    ));
    assert!(matches!(
        deploy_branch(
            &client,
            &unsupported,
            &BranchName::parse("pr-bad").unwrap(),
            "cli",
            &ResolverOptions::default()
        )
        .await
        .unwrap_err(),
        DeployError::Engine(EngineError::PlanErrors(_))
    ));
    assert_eq!(client.branch_creates.load(SeqCst), 0);

    let (o, m, s) = (&ResolverOptions::default(), &members, &main_stack);
    let c = || client.branch_creates.load(SeqCst);
    let pl = |sp, b| plan_branch(&client, sp, b, "cli", o);
    let dp = |p: &Plan, sp, b| {
        let mut rc = client.clone();
        rc.expected_digest = Some(p.plan_digest.clone());
        async move { deploy_branch(&rc, sp, b, "cli", o).await }
    };
    let [bi, bm, bb, b2, b3, b4, b5] =
        ["r-iam", "r-mix", "r-bad", "r2", "r3", "r4", "r5"].map(|n| BranchName::parse(n).unwrap());
    let (pi, c0) = (pl(s, &bi).await.unwrap(), c());
    let ri = dp(&pi, s, &bi).await.unwrap();
    let id = ri.stack_branch.unwrap().members[0].branch_id.clone();
    let k = PhysicalId("iamPolicy:reader--r-iam".into());
    let doc = client.cluster.live_resources()[&k].observed.to_string();
    assert!(c() == c0 + 1 && ri.hints.len() == 3 && ri.apply.applied.len() == 4);
    assert!(!doc.contains("pending-branch-id") && doc.contains(id.as_str()));
    let pik = pl(s, &bi).await.unwrap();
    assert!(!pik.has_changes() && dp(&pik, s, &bi).await.unwrap().apply.applied.is_empty());
    let extra = r#"{ Effect = "Allow", Action = "sqs:SendMessage", Resource = "*" }"#;
    let mixed = validated(&FIXTURE_SPEC.replace(
        r#"Resource = ["ref:bucket.assets/*", "ref:table.orders"] }]"#,
        &format!(r#"Resource = ["ref:bucket.assets/*", "ref:table.orders"] }}, {extra}]"#),
    ));
    let pm = pl(&mixed, &bm).await.unwrap();
    let rm = dp(&pm, &mixed, &bm).await.unwrap();
    let ms = rm.stack_branch.unwrap();
    let km = PhysicalId("iamPolicy:reader--r-mix".into());
    assert_eq!(
        client.cluster.live_resources()[&km].observed,
        json!({
            "Version": "2012-10-17",
            "Statement": [
                { "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:gamja:s3:::assets/*", "Condition": { "StringEquals": { CONDITION_KEY_BRANCH_ID: ms.members[0].branch_id } } },
                { "Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": "arn:gamja:table:us-east-1:acme:table/orders", "Condition": { "StringEquals": { CONDITION_KEY_BRANCH_ID: ms.members[1].branch_id } } },
                { "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": "*" }
            ]
        })
    );
    let pmk = pl(&mixed, &bm).await.unwrap();
    let rmk = dp(&pmk, &mixed, &bm).await.unwrap();
    assert!(!pmk.has_changes() && rmk.apply.applied.is_empty());
    // Reject swapped, foreign, drifted, and missing BranchId substitutions.
    let tb = StackTarget::new(ACCOUNT, "shop", bb.registry_target());
    let pb = pl(s, &bb).await.unwrap();
    let (n, sid) = ("shop--r-bad", "01JBAD");
    let e = JournalEntry::StackBranchOwned {
        name: n.into(),
        stack_id: sid.into(),
    };
    client.journal_entry(&tb, e.clone()).await;
    let sbb = fake_stack_ref_with_id(n, sid, m);
    let rb = BranchTarget::resolve(s, &main_rec, &sbb).unwrap();
    let gb = lower(s, &rb).unwrap();
    let pol0 = client.live_ids(ResourceKind::IamPolicy).len();
    let tr = OwnedBranchTransition::new(None, n.into(), sid.into()).unwrap();
    let transition = tr.with_receipt(&sbb, REGION, rb.branch_members().to_vec());
    let plan = BranchPlanContext {
        target: tb.clone(),
        main_generation: main_rec.generation,
        members: m.clone(),
    };
    let bc = BranchApplyContext { plan, transition };
    let ba = addr(ResourceKind::IamPolicy, "reader");
    let opts = ApplyOptions::with_expected_plan(&pb);
    let ptr = "/Condition/StringEquals/gamja:BranchId";
    let (st, dr) = (&client.state, &client.drivers);
    for (p, v) in [
        (ptr, Some(json!(sbb.members[1].branch_id))),
        (ptr, Some(json!("stk/01JFOREIGN000000000000000/s3/00"))),
        ("/Action", Some(json!(["s3:PutObject"]))),
        ("Condition", None),
    ] {
        let mut nodes: Vec<_> = gb.nodes().values().cloned().collect();
        let n = nodes.iter_mut().find(|n| n.addr == ba).unwrap();
        let s0 = &mut n.desired["Statement"][0];
        if let Some(v) = v {
            *s0.pointer_mut(p).unwrap() = v;
        } else {
            s0.as_object_mut().unwrap().remove(p);
        }
        n.desired_digest = cjd(&n.desired).unwrap();
        let g = ResourceGraph::new(nodes).unwrap();
        let r = apply_with_branch(&tb, &g, st, dr, &opts, Some(&bc)).await;
        assert!(matches!(r, Err(EngineError::PlanStale { .. })));
    }
    assert_eq!(client.live_ids(ResourceKind::IamPolicy).len(), pol0);
    // Statements that grant no member are not rebound; both compile checks and the digest still decide.
    let preview = BranchTarget::resolve_with_options(s, &main_rec, &bb, REGION, ACCOUNT, None, o);
    let pg = lower(s, &preview).unwrap();
    let send = json!({ "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": "*" });
    let mut held = send.clone();
    held["Condition"] =
        json!({ "StringEquals": { "aws:userid": vec!["<pending-branch-id>"; 64] } });
    let (v12, v08) = ("2012-10-17", "2008-10-17");
    // (version, statements, adds a member grant, stale digest, pending create, accepted)
    for (version, stmts, grant, stale, pending, ok) in [
        (v12, vec![send.clone()], false, false, false, true),
        (v12, vec![send.clone()], true, false, false, true),
        (v08, vec![send.clone()], false, false, false, false),
        (v12, vec![held.clone()], false, false, false, true),
        // Fits the size limit as written, not once the preview ID replaces each placeholder.
        (v12, vec![held; 32], false, false, false, false),
        (v12, vec![send.clone()], false, true, false, false),
        // The pending-create retry compares without substitutions, so it takes the digest as stored.
        (v12, vec![send], false, true, true, true),
    ] {
        let graph = |g: &ResourceGraph| {
            let mut stmts = stmts.clone();
            stmts.extend(grant.then(|| g.nodes()[&ba].desired["Statement"][0].clone()));
            let mut node = g.nodes()[&ba].clone();
            node.desired = json!({ "Version": version, "Statement": stmts });
            node.desired_digest = if stale {
                "0".into()
            } else {
                cjd(&node.desired).unwrap()
            };
            node.deps.clear();
            ResourceGraph::with_spec_digest(vec![node], gb.spec_digest().clone()).unwrap()
        };
        let cl = InMemoryDeployClient::new();
        if pending {
            let entry = json!({ "entry": "stackBranchPendingCreate", "name": n, "members": m,
                "creation_token": "t", "as_of": AsOfPoint::Latest });
            cl.journal_entry(&tb, serde_json::from_value(entry).unwrap())
                .await;
        }
        let before = cl.recorded_binding(&tb).await;
        let (s2, d2, po) = (&cl.state, &cl.drivers, PlanOptions::default());
        let prior = graph(&pg);
        let pre = engine::plan::plan_with_branch(&tb, &prior, s2, d2, &po, Some(&bc.plan)).await;
        let opts = ApplyOptions::with_expected_plan(&pre.unwrap());
        cl.journal_entry(&tb, e.clone()).await;
        let proof = OwnedBranchTransition::new(before, n.into(), sid.into()).unwrap();
        let ctx = BranchApplyContext {
            plan: bc.plan.clone(),
            transition: proof.with_receipt(&sbb, REGION, rb.branch_members().to_vec()),
        };
        let got = apply_with_branch(&tb, &graph(&gb), s2, d2, &opts, Some(&ctx)).await;
        assert_eq!(got.is_ok(), ok, "{got:?}");
        assert!(matches!(got, Ok(_) | Err(EngineError::PlanStale { .. })));
    }
    // Receipt binding and plan-member equivalence: duplicates, wrong service/prefix, missing IDs, shuffled, >64.
    let bm = rb.branch_members().to_vec();
    let (mut db, mut dk, mut wp) = (sbb.clone(), sbb.clone(), sbb.clone());
    db.members[1].branch_id = db.members[0].branch_id.clone();
    (dk.members[1].service, dk.members[1].resource) =
        (dk.members[0].service, dk.members[0].resource.clone());
    wp.members[0].branch_id = BranchId::parse(format!("stk/{sid}/table/00")).unwrap();
    let (mut da, mut ws, mut wm, mut sh) = (bm.clone(), bm.clone(), bm.clone(), bm.clone());
    (da[1].addr, ws[0].service) = (da[0].addr.clone(), MemberService::Table);
    wm[0].branch_id = Some(wp.members[0].branch_id.as_str().into());
    sh.reverse();
    let (mut dss, mut dsn, mut dns, mut nkm) = (bm.clone(), bm.clone(), bm.clone(), bm.clone());
    for v in [&mut dss, &mut dsn, &mut dns] {
        (v[1].service, v[1].physical) = (v[0].service, v[0].physical.clone());
    }
    dss[1].branch_id = dss[0].branch_id.clone();
    (dsn[1].branch_id, dns[0].branch_id, dns[1].branch_id) = (None, None, bm[0].branch_id.clone());
    (nkm[0].physical, nkm[0].branch_id) = ("missing".into(), None);
    let big_m: Vec<_> = (0..65)
        .map(|i| MemberSpec::new(MemberService::S3, format!("b{i}")))
        .collect();
    let big_r = fake_stack_ref_with_id(n, sid, &big_m);
    let big_e: Vec<_> = big_r
        .members
        .iter()
        .map(|sm| stack::target::BranchMemberEntry {
            addr: addr(ResourceKind::Bucket, &sm.resource),
            physical: sm.resource.clone(),
            service: sm.service,
            branch_id: Some(sm.branch_id.as_str().into()),
        })
        .collect();
    let mut big_d = big_e.clone();
    big_d[64].addr = big_d[0].addr.clone();
    for (r, e, ok) in [
        (&sbb, sh, true),
        (&db, bm.clone(), false),
        (&dk, bm.clone(), false),
        (&sbb, da, false),
        (&sbb, ws, false),
        (&wp, wm, false),
        (&sbb, dss, false),
        (&sbb, dsn, true),
        (&sbb, dns, false),
        (&sbb, nkm, true),
        (&big_r, big_e, true),
        (&big_r, big_d, false),
    ] {
        let got = OwnedBranchTransition::new(None, r.name.clone(), r.stack_id.clone())
            .and_then(|t| t.with_receipt(r, REGION, e));
        assert_eq!(got.is_some(), ok);
    }
    let (mut bad_m, mut dup_m) = (m.clone(), m.clone());
    bad_m[0].service = MemberService::Table;
    dup_m[1] = dup_m[0].clone();
    for ms in [bad_m, dup_m] {
        let plan = BranchPlanContext {
            target: tb.clone(),
            main_generation: main_rec.generation,
            members: ms,
        };
        let c = BranchApplyContext {
            plan,
            transition: bc.transition.clone(),
        };
        assert!(matches!(
            apply_with_branch(&tb, &gb, st, dr, &opts, Some(&c)).await,
            Err(EngineError::PlanStale { .. })
        ));
    }
    // No-member branch, PendingCreate replay, foreign branch, and stale matrix.
    let (nm, c1) = (validated(&stack_toml("shop", "[queues.jobs]\n")), c());
    assert!(dp(&pl(&nm, &b2).await.unwrap(), &nm, &b2).await.is_ok() && c() == c1);
    let p3 = pl(s, &b3).await.unwrap();
    client.faults.lock().fail_journal_owned = true;
    assert!(dp(&p3, s, &b3).await.is_err());
    let id3 = client.branch_id("shop--r3");
    let r3 = dp(&pl(s, &b3).await.unwrap(), s, &b3).await.unwrap();
    assert_eq!((c(), r3.stack_branch.unwrap().stack_id), (c1 + 1, id3));
    let (c2, q0) = (c(), client.live_ids(ResourceKind::IamPolicy).len());
    client.insert_branch("shop--r4", "01JF", m, None, AsOfPoint::Latest);
    let e4 = dp(&p3, s, &b4).await.unwrap_err();
    assert!(matches!(e4, DeployError::StackBranchOwnership { .. }) && c() == c2);
    client.branches.lock().remove("shop--r4");
    let [t4, mt] =
        [b4.registry_target(), "main".into()].map(|t| StackTarget::new(ACCOUNT, "shop", t));
    let (p4, p5) = (pl(s, &b4).await.unwrap(), pl(s, &b5).await.unwrap());
    for (p, b, h) in [
        (&pi, &bi, None),
        (&pik, &b2, None),
        (&p4, &b4, Some((t4, true))),
        (&p5, &b5, Some((mt, false))),
    ] {
        client.faults.lock().on_release = h;
        let err = dp(p, s, b).await.unwrap_err();
        let stale = matches!(err, DeployError::Engine(EngineError::PlanStale { .. }));
        assert!(stale);
    }
    assert_eq!(client.live_ids(ResourceKind::IamPolicy).len(), q0);
    // Persisted JSON byte parity (absent/owned/pending x empty/populated) + round trips.
    let inv = r#"{"queue:q":{"id":"i1","digest":"d","physical":"q","deletion":"delete","deps":[],"bindings":[]}}"#;
    let p1 = r#"[{"addr":{"kind":"queue","logical":"q"},"op":{"op":"create"},"physical":"q","desiredDigest":"d","desired":{},"operationId":"o","deletion":"delete","deps":[],"bindings":[]}]"#;
    let r1 = r#"[{"addr":{"kind":"queue","logical":"q"},"old":{"id":"i2","digest":"d","physical":"q","deletion":"delete","deps":[],"bindings":[]}}]"#;
    let ow = r#"{"state":"owned","name":"shop--r","stack_id":"01J"}"#.to_owned();
    let pcv = r#"{"state":"pendingCreate","name":"shop--r","creation_token":"t","as_of":{"kind":"latest"},"members":[{"service":"s3","resource":"assets"}]}"#.to_owned();
    for (iv, ps, rs) in [("{}", "[]", "[]"), (inv, p1, r1)] {
        for sb in [None, Some(&ow), Some(&pcv)] {
            let s = sb.map_or(String::new(), |b| format!(r#","stackBranch":{b}"#));
            let h = r#"{"generation":0,"specDigest":"","appliedDigest":""#;
            let exp = format!(r#"{h}"{s},"inventory":{iv},"pending":{ps},"retiring":{rs}}}"#);
            let rec: DeploymentRecord = serde_json::from_str(&exp).unwrap();
            assert_eq!(serde_json::to_string(&rec).unwrap(), exp);
            assert_eq!(rec.stack_branch().is_some(), sb.is_some());
        }
    }
    // PendingCreate recovery, foreign receipt, rollback, and 20/200/2000 peak proof.
    let (apb, pwb) = (apply_with_branch, engine::plan::plan_with_branch);
    let (po, mut bad) = (PlanOptions::default(), ApplyOptions::default());
    bad.expected_plan_digest = Some("0".into());
    for (tag, sp, n, ops, hp, pc) in [
        ("r-pc", s, 0, 4, true, true),
        ("sp-0", &nm, 20, 21, false, false),
        ("sp-1", s, 200, 204, true, false),
        ("sp-2", s, 2000, 2004, true, false),
        ("sp-3", &mixed, 2000, 2004, true, false),
    ] {
        let (bn, sd) = (format!("shop--{tag}"), "01J");
        let bs = BranchName::parse(tag).unwrap();
        let ms = if hp { m.clone() } else { vec![] };
        let bt2 = StackTarget::new(ACCOUNT, "shop", bs.registry_target());
        let rf = fake_stack_ref_with_id(&bn, sd, &ms);
        let lr = BranchTarget::resolve(sp, &main_rec, &rf).unwrap();
        let op = pc.then_some(&rf);
        let pr = BranchTarget::resolve_with_options(sp, &main_rec, &bs, REGION, ACCOUNT, op, o);
        let mk_g = |t: &BranchTarget| {
            let b = lower(sp, t).unwrap();
            let mut v: Vec<_> = b.nodes().values().cloned().collect();
            for j in 0..n {
                let l = format!("q{j}");
                let (a, d) = (addr(ResourceKind::Queue, &l), DeletionPolicy::Delete);
                v.push(engine::ResourceNode::new(a, l, json!({}), vec![], d, false).unwrap());
            }
            ResourceGraph::with_spec_digest(v, b.spec_digest().clone()).unwrap()
        };
        let (lg, pg, cl) = (mk_g(&lr), mk_g(&pr), InMemoryDeployClient::new());
        let (s2, d2) = (&cl.state, &cl.drivers);
        let bpc = BranchPlanContext {
            target: bt2.clone(),
            main_generation: main_rec.generation,
            members: ms.clone(),
        };
        let jr = |v| cl.journal_entry(&bt2, serde_json::from_value(v).unwrap());
        if pc {
            jr(json!({"entry":"stackBranchPendingCreate","name":bn,"creation_token":"t","as_of":AsOfPoint::Latest,"members":ms})).await;
        }
        let pb = cl.recorded_binding(&bt2).await;
        let pre = pwb(&bt2, &pg, s2, d2, &po, Some(&bpc)).await.unwrap();
        jr(json!({"entry":"stackBranchOwned","name":bn,"stack_id":sd})).await;
        let cx = |r: Option<&StackRef>| {
            let transition = r.and_then(|r| {
                let t = OwnedBranchTransition::new(pb.clone(), bn.clone(), sd.into())?;
                t.with_receipt(r, REGION, lr.branch_members().to_vec())
            });
            let plan = bpc.clone();
            BranchApplyContext { plan, transition }
        };
        let (bc, ao) = (cx(Some(&rf)), ApplyOptions::with_expected_plan(&pre));
        if pc {
            let mut frf = rf.clone();
            frf.account = "other".into();
            let fx = cx(Some(&frf));
            for (op, c) in [(&bad, &bc), (&ao, &fx)] {
                let err = apb(&bt2, &lg, s2, d2, op, Some(c)).await;
                assert!(matches!(err, Err(EngineError::PlanStale { .. })));
            }
            let got = cl.recorded_binding(&bt2).await.unwrap();
            assert_eq!(got.stack_id(), Some(sd));
            let (lt, bm) = (AsOfPoint::Latest, lr.branch_members().to_vec());
            let mut over: Vec<_> = (0..64)
                .map(|i| MemberSpec::new(MemberService::S3, format!("b{i}")))
                .collect();
            over.push(over[0].clone());
            let (shuf, dup) = (
                vec![ms[2].clone(), ms[0].clone(), ms[1].clone()],
                vec![ms[2].clone(), ms[0].clone(), ms[1].clone(), ms[0].clone()],
            );
            let bad_m = vec![MemberSpec::new(MemberService::S3, "bad/name")];
            let mut want = None;
            for (tok, as_of, members, valid) in [
                ("t", lt, ms.clone(), true),
                ("t", lt, shuf, true),
                ("t", lt, dup, true),
                ("", lt, ms.clone(), false),
                ("t", AsOfPoint::Generation(1), ms.clone(), false),
                ("t", lt, vec![], false),
                ("t", lt, over, false),
                ("t", lt, bad_m, false),
            ] {
                let (name, creation_token) = (bn.clone(), tok.to_owned());
                let ent = JournalEntry::StackBranchPendingCreate {
                    name: name.clone(),
                    creation_token: creation_token.clone(),
                    as_of,
                    members: members.clone(),
                };
                let mut rec = DeploymentRecord::default();
                let jr = rec.apply_journal(ent);
                let raw = StackBranchBinding::PendingCreate {
                    name,
                    creation_token,
                    as_of,
                    members,
                };
                let tr = OwnedBranchTransition::new(Some(raw), bn.clone(), sd.into())
                    .and_then(|t| t.with_receipt(&rf, REGION, bm.clone()));
                let ctx = BranchApplyContext {
                    plan: bpc.clone(),
                    transition: tr,
                };
                if valid {
                    jr.unwrap();
                    assert_eq!(rec.stack_branch(), pb.as_ref());
                    let fc = InMemoryDeployClient::new();
                    let own = JournalEntry::StackBranchOwned {
                        name: bn.clone(),
                        stack_id: sd.into(),
                    };
                    fc.journal_entry(&bt2, own).await;
                    let rep = apb(&bt2, &lg, &fc.state, &fc.drivers, &ao, Some(&ctx))
                        .await
                        .unwrap();
                    assert_eq!(&rep, want.get_or_insert_with(|| rep.clone()));
                } else {
                    assert!(matches!(jr, Err(StateError::Storage(_))));
                    let err = apb(&bt2, &lg, s2, d2, &ao, Some(&ctx)).await;
                    assert!(matches!(err, Err(EngineError::PlanStale { .. })));
                }
            }
            let conf = JournalEntry::StackBranchPendingCreate {
                name: bn.clone(),
                creation_token: "other".into(),
                as_of: lt,
                members: ms.clone(),
            };
            for b in [pb.clone(), Some(got)] {
                let mut r =
                    DeploymentRecord::from_rows_with_branch(BTreeMap::new(), vec![], vec![], b)
                        .unwrap();
                assert!(matches!(
                    r.apply_journal(conf.clone()),
                    Err(StateError::Storage(_))
                ));
            }
        }
        let ok = apb(&bt2, &lg, s2, d2, &ao, Some(&bc)).await.unwrap();
        assert_eq!(ok.applied.len(), ops);
        if n == 2000 {
            let (bo, b2) = (bad.clone(), cx(None));
            let thr = std::thread::spawn(move || {
                let mut rb = tokio::runtime::Builder::new_current_thread();
                let rt = rb.enable_time().build().unwrap();
                let run = |c| {
                    let f = apb(&bt2, &lg, &cl.state, &cl.drivers, &bo, Some(c));
                    allocation_counter::measure(|| {
                        assert!(matches!(rt.block_on(f), Err(EngineError::PlanStale { .. })));
                    })
                    .bytes_max
                };
                (run(&bc), run(&b2))
            });
            let (pi, fi) = thr.join().unwrap();
            assert!(pi <= fi + 64 * 1024, "{tag}: prior={pi} fast={fi}");
        }
    }
}
