#![forbid(unsafe_code)]
mod backend;
mod kv;
mod metrics;
mod settings;
mod suite;
mod vector;
mod workload;

use backend::Backend;
use bench::memory;
use metrics::{Row, Series};
use model::{DatasetId, OperationId, UploadRequest};
use pool::Finalization;
use serde::Serialize;
use std::{
    fs::{self, OpenOptions},
    io::{BufWriter, Read, Write},
    path::Path,
    process::ExitCode,
    time::Instant,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const LOCKFILE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"));
const DATASET: DatasetId = DatasetId(1);

fn main() -> ExitCode {
    let branch_frame_format = contracts::branch::BranchFrameFormatSource::new_gjbr02();
    match settings::arguments().and_then(|arguments| match arguments {
        None => {
            println!("{}", settings::USAGE);
            Ok(true)
        }
        Some(args) if args.vector_bench && args.suite_filter == "branch" => {
            let report = vector::run_branch(&args, branch_frame_format)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                vector::human_branch(&report);
            }
            Ok(true)
        }
        Some(args) if args.vector_bench => {
            let report = vector::run(&args, branch_frame_format)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                vector::human(&report);
            }
            Ok(report.errors == 0)
        }
        Some(args) if args.kv_bench => {
            let report = kv::run(&args)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                kv::human(&report);
            }
            Ok(report.errors == 0)
        }
        Some(args) if args.suite_bench => {
            let report = suite::run(&args, branch_frame_format)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                suite::human(&report);
            }
            Ok(report.errors == 0)
        }
        Some(args) => {
            let report = run(&args)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                human(&report);
            }
            Ok(report.errors == 0 && report.deferred_finalizations == 0)
        }
    }) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("gamja-bench: {error}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Serialize)]
struct Report {
    format_version: u32,
    backend: &'static str,
    benchmark_version: &'static str,
    compiler: &'static str,
    source_revision: &'static str,
    debug_assertions: bool,
    dependency_lock_blake3: String,
    os: &'static str,
    architecture: &'static str,
    started_unix_seconds: u64,
    settings: settings::Settings,
    sync_semantics: &'static str,
    load_model: &'static str,
    latency_population: &'static str,
    quantile_method: &'static str,
    os_cache_evicted: bool,
    initialization_ns: u64,
    empty_fresh_handle_open_ns: u64,
    populated_reopen_ns: u64,
    reopen_verification_ns: Option<u64>,
    inspection_ns: u64,
    workload_elapsed_ns: u64,
    attempted_iterations: u64,
    completed_iterations: u64,
    attempted_operations: u64,
    completed_operations: u64,
    errors: u64,
    deferred_finalizations: u64,
    completed_api_ops_per_second: f64,
    successful_payload_bytes_per_second: f64,
    put: metrics::Latency,
    whole_read: metrics::Latency,
    range_read: metrics::Latency,
    blob: serde_json::Value,
    native: NativeReport,
    disk: metrics::DiskBytes,
    memory: MemoryReport,
    raw_latencies: &'static str,
    limitations: Vec<&'static str>,
}
#[derive(Serialize)]
struct NativeReport {
    after_workload: serde_json::Value,
    after_reopen: serde_json::Value,
}
#[derive(Serialize)]
struct MemoryReport {
    sampling: memory::Sampling,
    before_init_rss_bytes: Option<u64>,
    after_init_rss_bytes: Option<u64>,
    after_workload_rss_bytes: Option<u64>,
    after_reopen_rss_bytes: Option<u64>,
    after_close_rss_bytes: Option<u64>,
    exact_latency_sample_capacity_bytes: u64,
}

fn nanos(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}
fn json_file(path: &Path, value: &impl Serialize) -> Result<()> {
    let file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let mut output = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut output, value)?;
    output.write_all(b"\n")?;
    output.flush()?;
    output.get_ref().sync_all()?;
    Ok(())
}
fn raw_row(output: &mut impl Write, row: &Row<'_>) -> Result<()> {
    serde_json::to_writer(&mut *output, row)?;
    output.write_all(b"\n")?;
    Ok(())
}

fn run(args: &settings::Args) -> Result<Report> {
    args.settings.validate()?;
    // Never reuse, empty, or remove a caller's existing directory.
    fs::create_dir(&args.directory)?;
    let data = args.directory.join("store");
    fs::create_dir(&data)?;
    json_file(&args.directory.join("settings.json"), &args.settings)?;
    let mut dependency_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(args.directory.join("dependencies.lock"))?;
    dependency_file.write_all(LOCKFILE.as_bytes())?;
    dependency_file.sync_all()?;
    let started_unix_seconds = model::time::now_secs();
    let sampler = memory::Sampler::start(args.settings.rss_sample_interval_ms)?;
    let before_init_rss_bytes = memory::current();
    sampler.observe(before_init_rss_bytes);
    let initial = Instant::now();
    memory::without_sampling(|| Backend::initialize(&data, &args.settings))?;
    let initialization_ns = nanos(initial);
    let after_init_rss_bytes = memory::current();
    sampler.observe(after_init_rss_bytes);
    let start = Instant::now();
    let storage = Backend::open(&data, &args.settings)?;
    let empty_fresh_handle_open_ns = nanos(start);
    let raw = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(args.directory.join("latencies.jsonl"))?;
    let mut raw = BufWriter::with_capacity(64 * 1024, raw);
    let mut put = Series::new(args.settings.iterations);
    let mut whole = Series::new(args.settings.iterations.div_ceil(2));
    let mut ranges = Series::new(args.settings.iterations / 2);
    let mut errors = 0;
    let mut deferred = 0;
    let mut attempted_iterations = 0;
    let mut completed_iterations = 0;
    let mut last_success = None;
    let active = Instant::now();
    for iteration in 0..args.settings.iterations {
        attempted_iterations += 1;
        let group = iteration % args.settings.unique_groups;
        let key = format!("bench/{iteration:08}");
        let request = UploadRequest {
            dataset_id: DATASET,
            operation_id: OperationId(iteration as u128 + 1),
            key: key.clone(),
            expected_generation: 0,
        };
        let mut input =
            workload::generator(args.settings.seed, group, 0).take(args.settings.object_bytes);
        let start = Instant::now();
        let result = storage.upload(&request, &mut input);
        let duration = nanos(start);
        match result {
            Ok(outcome) => {
                let (status, warning) = match outcome.finalization {
                    Finalization::Applied => ("ok", None),
                    Finalization::Deferred(error) => {
                        deferred += 1;
                        ("committed_deferred", Some(error.to_string()))
                    }
                };
                put.push(duration, args.settings.object_bytes, true);
                raw_row(
                    &mut raw,
                    &Row {
                        iteration,
                        operation: "put",
                        key: &key,
                        duration_ns: duration,
                        bytes: args.settings.object_bytes,
                        status,
                        error: warning,
                    },
                )?;
                last_success = Some((iteration, group));
            }
            Err(error) => {
                errors += 1;
                put.push(duration, 0, false);
                raw_row(
                    &mut raw,
                    &Row {
                        iteration,
                        operation: "put",
                        key: &key,
                        duration_ns: duration,
                        bytes: 0,
                        status: "error",
                        error: Some(error.to_string()),
                    },
                )?;
                if errors >= args.settings.max_errors as u64 {
                    break;
                }
                continue;
            }
        }
        let (operation, offset, length, series) = if iteration % 2 == 0 {
            ("whole_read", 0, args.settings.object_bytes, &mut whole)
        } else {
            (
                "range_read",
                workload::range_offset(
                    args.settings.seed,
                    iteration,
                    args.settings.object_bytes,
                    args.settings.range_bytes,
                ),
                args.settings.range_bytes,
                &mut ranges,
            )
        };
        let mut verify = workload::Verifier::new(args.settings.seed, group, offset, length);
        let start = Instant::now();
        let result = storage
            .read_range(DATASET, &key, offset, length, &mut verify)
            .and_then(|_| verify.finish().map_err(model::Error::from));
        let duration = nanos(start);
        let success = result.is_ok();
        series.push(duration, if success { length } else { 0 }, success);
        let error = result.err().map(|error| error.to_string());
        if success {
            completed_iterations += 1;
        } else {
            errors += 1;
        }
        raw_row(
            &mut raw,
            &Row {
                iteration,
                operation,
                key: &key,
                duration_ns: duration,
                bytes: if success { length } else { 0 },
                status: if success { "ok" } else { "error" },
                error,
            },
        )?;
        if errors >= args.settings.max_errors as u64 {
            break;
        }
    }
    let workload_elapsed_ns = nanos(active);
    raw.flush()?;
    let after_workload_rss_bytes = memory::current();
    sampler.observe(after_workload_rss_bytes);
    let inspection = Instant::now();
    let stats = storage.stats()?;
    let native_after_workload = storage.native_counters()?;
    let disk = metrics::disk(&data)?;
    let inspection_ns = nanos(inspection);
    let (storage, populated_reopen_ns) = memory::without_sampling(|| -> Result<_> {
        drop(storage);
        let reopening = Instant::now();
        let storage = Backend::open(&data, &args.settings)?;
        Ok((storage, nanos(reopening)))
    })?;
    let reopen_verification_ns = if let Some((iteration, group)) = last_success {
        let key = format!("bench/{iteration:08}");
        let mut verify =
            workload::Verifier::new(args.settings.seed, group, 0, args.settings.object_bytes);
        let start = Instant::now();
        let result = storage
            .read_range(DATASET, &key, 0, args.settings.object_bytes, &mut verify)
            .and_then(|_| verify.finish().map_err(model::Error::from));
        let duration = nanos(start);
        let success = result.is_ok();
        if !success {
            errors += 1;
        }
        raw_row(
            &mut raw,
            &Row {
                iteration,
                operation: "reopen_verify",
                key: &key,
                duration_ns: duration,
                bytes: if success {
                    args.settings.object_bytes
                } else {
                    0
                },
                status: if success { "ok" } else { "error" },
                error: result.err().map(|error| error.to_string()),
            },
        )?;
        Some(duration)
    } else {
        None
    };
    raw.flush()?;
    raw.get_ref().sync_all()?;
    let native_after_reopen = storage.native_counters()?;
    let after_reopen_rss_bytes = memory::current();
    sampler.observe(after_reopen_rss_bytes);
    memory::without_sampling(|| drop(storage));
    let after_close_rss_bytes = memory::current();
    sampler.observe(after_close_rss_bytes);
    let sampling = sampler.finish();
    let put = put.summarize();
    let whole_read = whole.summarize();
    let range_read = ranges.summarize();
    let attempted_operations = put.count + whole_read.count + range_read.count;
    let operation_errors = put.errors + whole_read.errors + range_read.errors;
    let completed_operations = attempted_operations - operation_errors;
    let payload_bytes =
        put.successful_bytes + whole_read.successful_bytes + range_read.successful_bytes;
    let seconds = workload_elapsed_ns as f64 / 1e9;
    let report = Report {
        format_version: 2,
        backend: "native-pool-image",
        benchmark_version: env!("CARGO_PKG_VERSION"),
        compiler: env!("BENCH_COMPILER"),
        source_revision: option_env!("GAMJA_SOURCE_REVISION").unwrap_or("unrecorded"),
        debug_assertions: cfg!(debug_assertions),
        dependency_lock_blake3: blake3::hash(LOCKFILE.as_bytes()).to_hex().to_string(),
        os: std::env::consts::OS,
        architecture: std::env::consts::ARCH,
        started_unix_seconds,
        settings: args.settings.clone(),
        sync_semantics: "Blob durable prepare + Metadata Immediate commit + Blob notification attempt; deferred notifications reported separately",
        load_model: "single-worker closed-loop; no arrival-rate model or warmup; growing namespace",
        latency_population: "all attempted operations, including failures; reopen verification is a separate phase",
        quantile_method: "exact nearest rank ceil(p*n); nanoseconds; empty populations are null",
        os_cache_evicted: false,
        initialization_ns,
        empty_fresh_handle_open_ns,
        populated_reopen_ns,
        reopen_verification_ns,
        inspection_ns,
        workload_elapsed_ns,
        attempted_iterations,
        completed_iterations,
        attempted_operations,
        completed_operations,
        errors,
        deferred_finalizations: deferred,
        completed_api_ops_per_second: if seconds > 0.0 {
            completed_operations as f64 / seconds
        } else {
            0.0
        },
        successful_payload_bytes_per_second: if seconds > 0.0 {
            payload_bytes as f64 / seconds
        } else {
            0.0
        },
        put,
        whole_read,
        range_read,
        blob: stats,
        native: NativeReport {
            after_workload: native_after_workload,
            after_reopen: native_after_reopen,
        },
        disk,
        memory: MemoryReport {
            sampling,
            before_init_rss_bytes,
            after_init_rss_bytes,
            after_workload_rss_bytes,
            after_reopen_rss_bytes,
            after_close_rss_bytes,
            exact_latency_sample_capacity_bytes: (2
                * args.settings.iterations
                * std::mem::size_of::<u64>())
                as u64,
        },
        raw_latencies: "latencies.jsonl",
        limitations: vec![
            "Native regular sparse image; no real block-device/O_DIRECT/cgroup/CSI behavior is measured. No GC workload is run.",
            "API IOPS are not device IOPS. Input generation, output verification, telemetry and RSS sampling add CPU/I/O overhead.",
            "Fresh handles and populated reopen do not evict OS or device caches; no cold-disk latency is claimed.",
            "RSS includes benchmark samples/verifier/sampler; sampled peak may miss spikes. macOS has no OS peak in this report.",
            "This is not a 30 MB idle, 100M-key, sustained-overload, power-loss or production p99 qualification.",
            "p99.9 of fewer than 1000 observations is effectively a maximum; sample counts must be considered.",
            "Disk allocation sums st_blocks where available and does not measure physical NAND writes, shared extents or device write amplification.",
        ],
    };
    json_file(&args.directory.join("result.json"), &report)?;
    Ok(report)
}

fn human(report: &Report) {
    println!("{} | {} | {}", report.backend, report.os, report.compiler);
    println!(
        "{} completed API operations, {} errors, {} deferred finalizations",
        report.completed_operations, report.errors, report.deferred_finalizations
    );
    println!(
        "API IOPS {:.2}; verified logical throughput {:.2} MiB/s",
        report.completed_api_ops_per_second,
        report.successful_payload_bytes_per_second / 1024.0 / 1024.0
    );
    for (name, latency) in [
        ("put", &report.put),
        ("whole_read", &report.whole_read),
        ("range_read", &report.range_read),
    ] {
        let display = |ns: Option<u64>| {
            ns.map(|ns| format!("{:.3}", ns as f64 / 1e6))
                .unwrap_or_else(|| "n/a".into())
        };
        println!(
            "{name}: n={} errors={} p50={} p95={} p99={} p99.9={} ms",
            latency.count,
            latency.errors,
            display(latency.p50_ns),
            display(latency.p95_ns),
            display(latency.p99_ns),
            display(latency.p999_ns)
        );
    }
    println!(
        "Storage apparent bytes {}; allocated bytes {:?}; sampled RSS peak {:?}; OS RSS peak {:?}",
        report.disk.apparent_file_bytes,
        report.disk.allocated_bytes,
        report.memory.sampling.observed_peak_rss_bytes,
        report.memory.sampling.os_peak_rss_bytes
    );
    let counters = &report.native.after_workload;
    println!(
        "Native generation {}; requested memory current {} / peak {} / limit {} bytes",
        counters["generation"],
        counters["requested_memory"]["used_bytes"],
        counters["requested_memory"]["peak_bytes"],
        counters["requested_memory"]["limits"]["memory_bytes"]
    );
    println!(
        "Saved result.json, latencies.jsonl, settings.json and dependencies.lock. Storage API measurements, not production SLO results."
    );
}
