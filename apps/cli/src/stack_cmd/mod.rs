//! Stack commands operate as the caller on the signed public edge.
mod export;

use crate::{ArgCursor, LocalCommand, OutputFormat};
use flate2::{Compression, write::GzEncoder};
use model::{Error, Result, fs};
use serde_json::json;
use stack::{
    engine::{
        self, ApplyOptions, DriverError, EngineError, PLAN_FORMAT_V1, Plan, ResourceGraph,
        StackTarget, StateError,
    },
    lower::{MainTarget, lower},
    spec::{self, StackSpec},
};
use stack_client::{DriverSet, StackRegistryClient};
use std::{
    env,
    ffi::OsString,
    io::{self, IsTerminal, Write},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};
use transport::public_client::PublicClient;

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Plan,
    Apply,
    Drift,
    Destroy,
    Status,
    Export,
    Deploy,
}

struct Args {
    action: Action,
    file: PathBuf,
    json: bool,
    out: Option<PathBuf>,
    reviewed: Option<PathBuf>,
    yes: bool,
    takeover: bool,
    export: export::Options,
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidArgument(reason.into())
}

impl Args {
    fn parse(command: LocalCommand, args: &[OsString], format: OutputFormat) -> Result<Self> {
        use Action::*;
        let mut cursor = ArgCursor::new(args);
        let action = if command == LocalCommand::Deploy {
            Deploy
        } else {
            match cursor.next_flag()? {
                Some("plan") => Plan,
                Some("apply") => Apply,
                Some("drift") => Drift,
                Some("destroy") => Destroy,
                Some("status") => Status,
                Some("export") => Export,
                _ => {
                    return Err(invalid(
                        "expected stack plan, apply, drift, destroy, status or export",
                    ));
                }
            }
        };
        let mut opts = Self {
            action,
            file: "gamja.toml".into(),
            json: format == OutputFormat::Json,
            out: None,
            reviewed: None,
            yes: false,
            takeover: false,
            export: Default::default(),
        };
        let mut k8s = false;
        const VALUE: &str = "stack option requires a value";
        while let Some(flag) = cursor.next_flag()? {
            match (action, flag) {
                (_, "-f") => opts.file = cursor.next_path(VALUE)?,
                (Plan | Apply, "--target") if cursor.next_str(VALUE)? == "main" => (),
                (Plan | Drift, "--format") => {
                    opts.json = match cursor.next_str(VALUE)? {
                        "text" => false,
                        "json" => true,
                        _ => return Err(invalid("expected text or json")),
                    }
                }
                (Plan, "--out") => opts.out = Some(cursor.next_path(VALUE)?),
                (Apply, "--plan") => opts.reviewed = Some(cursor.next_path(VALUE)?),
                (Apply | Destroy | Deploy, "--yes") => opts.yes = true,
                (Apply, "--take-over") => opts.takeover = true,
                (Export, "--format") if cursor.next_str(VALUE)? == "k8s" => k8s = true,
                (Export, "--name") => opts.export.name = Some(cursor.next_string(VALUE)?),
                (Export, "--k8s-namespace") => {
                    opts.export.namespace = Some(cursor.next_string(VALUE)?)
                }
                (Export, "--role-arn") => opts.export.role = Some(cursor.next_string(VALUE)?),
                (Export, "--package-bucket") => {
                    opts.export.bucket = Some(cursor.next_string(VALUE)?)
                }
                _ => return Err(invalid("unsupported stack option or target")),
            }
        }
        if action == Export && !k8s {
            return Err(invalid("export requires --format k8s"));
        }
        if matches!(action, Apply | Deploy | Destroy) && !opts.yes && !io::stdin().is_terminal() {
            return Err(invalid("non-interactive changes require --yes"));
        }
        Ok(opts)
    }
}

pub(super) fn run(
    command: LocalCommand,
    args: &[OsString],
    context: Option<&str>,
    format: OutputFormat,
) -> Result<ExitCode> {
    let args = Args::parse(command, args, format)?;
    let input = fs::read_text(&args.file, spec::MAX_SPEC_BYTES)?;
    let spec = spec::parse_toml(&input).map_err(Error::backend)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(execute(args, spec, context))
}

fn client(context: Option<&str>) -> Result<Arc<PublicClient>> {
    let endpoint = env::var("GAMJA_ENDPOINT")
        .map_err(|_| invalid("set GAMJA_ENDPOINT to the public edge origin"))?;
    crate::edge_client_for(&endpoint, context).map(Arc::new)
}

fn validate(spec: &StackSpec) -> Result<spec::ValidatedStack> {
    spec::validate(spec).map_err(|errors| {
        Error::InvalidArgument(format!("invalid stack ({:?})", errors[0].kind).into())
    })
}

fn state_error(error: StateError) -> Error {
    match error {
        StateError::Storage(msg) if msg.starts_with("403") || msg.starts_with("401") => {
            invalid("AccessDenied")
        }
        StateError::ManagedElsewhere { .. } => {
            invalid("ManagedElsewhere (apply --take-over requires confirmation)")
        }
        StateError::Storage(_) => invalid("stack registry request failed"),
        _ => Error::backend(error),
    }
}

fn engine_error(error: EngineError) -> Error {
    match error {
        EngineError::State(e) => state_error(e),
        EngineError::PlanStale { .. } => invalid("PlanStale"),
        EngineError::Driver {
            source: DriverError::AccessDenied { .. },
            ..
        } => invalid("AccessDenied"),
        EngineError::Driver { .. } => invalid("stack resource request failed"),
        EngineError::Serialization(_) => invalid("invalid stack resource"),
        _ => Error::backend(error),
    }
}

async fn execute(args: Args, mut input: StackSpec, context: Option<&str>) -> Result<ExitCode> {
    use Action::*;
    if args.action == Export {
        return args.export.emit(input, &args.file, context).await;
    }
    let mut validated = validate(&input)?;
    let api = client(context)?;
    if args.action == Deploy && export::has_local_code(&input) {
        let bucket = input
            .code_bucket
            .clone()
            .ok_or_else(|| invalid("deploy requires codeBucket for local code"))?;
        export::package(&mut input, &args.file, &bucket, &api).await?;
        validated = validate(&input)?;
    }
    let account = input.account.as_deref().unwrap_or("root");
    let target = StackTarget::new(account, &input.name, "main");
    let destroying = args.action == Destroy;
    let mut compressed = vec![];
    let graph = if args.action == Status || destroying {
        let (summary, record, stored) = StackRegistryClient::public(api.clone(), vec![])
            .get(&target)
            .await
            .map_err(state_error)?;
        if args.action == Status {
            let inventory: Vec<_> = record
                .inventory()
                .iter()
                .map(|(addr, item)| json!({"addr":addr,"item":item}))
                .collect();
            println!(
                "{}",
                json!({
                    "target": target,
                    "summary": summary,
                    "inventory": inventory,
                    "pending": record.pending().len(),
                    "lastAppliedDigest": record.applied_digest
                })
            );
            return Ok(ExitCode::SUCCESS);
        }
        compressed = stored;
        // Prune strictly from the committed inventory, including its policies.
        ResourceGraph::new(vec![]).map_err(Error::backend)?
    } else {
        spec::ResolvedStackSpec::try_from(validated.clone())
            .map_err(|_| invalid("Kubernetes secrets require the operator"))?;
        lower(
            &validated,
            &MainTarget {
                account,
                region: api.region(),
            },
        )
        .map_err(engine_error)?
    };
    let observing = matches!(args.action, Plan | Drift);
    if !observing && compressed.is_empty() {
        let mut gzip = GzEncoder::new(vec![], Compression::fast());
        gzip.write_all(spec::to_toml(validated.as_spec()).as_bytes())?;
        compressed = gzip.finish()?;
    }
    let state = StackRegistryClient::public(api.clone(), compressed).managed(
        "cli".into(),
        args.takeover,
        destroying,
    );
    let drivers = DriverSet::standard(api);
    let observe = async || {
        engine::plan(&target, &graph, &state, &drivers, &Default::default())
            .await
            .map_err(engine_error)
    };
    if observing {
        let plan = observe().await?;
        return present(plan, &args);
    }
    let mut opts = ApplyOptions {
        holder: contracts::request_id::Ulid::try_new()
            .map_err(Error::backend)?
            .to_string(),
        ..Default::default()
    };
    if let Some(path) = &args.reviewed {
        let bytes = fs::read_bounded(path, 64 << 20)?;
        let saved: engine::Plan =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid plan"))?;
        if saved.format != PLAN_FORMAT_V1 || saved.has_errors() {
            return Err(invalid("invalid reviewed plan"));
        }
        opts.expected_plan_digest = Some(saved.plan_digest);
    }
    // A stale review must fail even before acquiring a lease. Apply checks again
    // under the fence to cover concurrent changes after this observation.
    if !args.yes || args.reviewed.is_some() {
        let plan = observe().await?;
        if opts
            .expected_plan_digest
            .as_ref()
            .is_some_and(|digest| *digest != plan.plan_digest)
        {
            return Err(invalid("PlanStale"));
        }
        if !args.yes {
            show(&plan);
            if plan.has_errors() {
                return Err(invalid("plan contains errors"));
            }
            let action = if destroying {
                "Destroy"
            } else if args.takeover {
                "Take over and apply"
            } else {
                "Apply"
            };
            eprint!(
                "{action} {account}/{} on main? Type yes to confirm: ",
                input.name
            );
            io::stdout().flush()?;
            io::stderr().flush()?;
            let mut reply = String::new();
            io::stdin().read_line(&mut reply)?;
            if reply.trim() != "yes" {
                return Err(invalid("cancelled"));
            }
            opts.expected_plan_digest = Some(plan.plan_digest);
        }
    }
    let report = Box::pin(engine::apply(&target, &graph, &state, &drivers, &opts))
        .await
        .map_err(engine_error)?;
    if let Some(failure) = report.failed {
        return Err(if failure.error.contains("AccessDenied") {
            invalid("AccessDenied")
        } else {
            invalid("stack mutation failed")
        });
    }
    if destroying {
        state.delete(&target).await.map_err(state_error)?;
    }
    println!(
        "{} generation {} ({} changes)",
        if destroying { "Destroyed" } else { "Applied" },
        report.generation,
        report.applied.len()
    );
    Ok(ExitCode::SUCCESS)
}

fn show(plan: &Plan) {
    for change in &plan.changes {
        println!(
            "{:?} {} → {} ({:?})",
            change.action, change.addr, change.physical, change.reason
        );
        for field in change.fields.iter() {
            println!("  {}", field.path);
        }
    }
    for error in &plan.errors {
        eprintln!("{error}");
    }
    println!(
        "Plan {} ({} recovery entries, {} retirements)",
        plan.plan_digest,
        plan.recovery_entries,
        plan.retire.len()
    );
}

fn present(mut plan: Plan, args: &Args) -> Result<ExitCode> {
    if !args.json {
        show(&plan);
    }
    if args.json || args.out.is_some() {
        // Keep paths and the engine digest, never persist arbitrary live or desired payloads.
        for change in &mut plan.changes {
            for field in Arc::make_mut(&mut change.fields) {
                field.before = json!("[redacted]");
                field.after = json!("[redacted]");
            }
        }
        let bytes = serde_json::to_vec_pretty(&plan).map_err(Error::backend)?;
        if let Some(path) = &args.out {
            fs::atomic_write(path, &bytes, Some(0o600))?;
        }
        if args.json {
            io::stdout().write_all(&bytes)?;
        }
    }
    Ok(if plan.has_errors() {
        ExitCode::FAILURE
    } else if plan.has_changes() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}
