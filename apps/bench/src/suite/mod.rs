//! Reproducible runtime hot-path benchmark suite (`--suite`).
//!
//! Measures `crates/vector`, `crates/volume` + `crates/pool`, `crates/table`, and `crates/s3`
//! in release mode with structured JSON and human-readable table output.

mod branch_bench;
mod s3_bench;
mod storage;
mod table_bench;
mod table_concurrent;
mod vector_kernels;

use crate::{Result, metrics::Series, settings::Args, vector::data::nanos};
use serde::Serialize;
use std::{fs, time::Instant};

#[derive(Debug, Clone, Serialize)]
pub struct BenchMetric {
    pub category: &'static str,
    pub name: &'static str,
    pub ops: u64,
    pub errors: u64,
    pub elapsed_ns: u64,
    pub ops_per_sec: f64,
    pub mb_per_sec: Option<f64>,
    pub mean_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
}

#[derive(Debug, Serialize)]
pub struct SuiteReport {
    pub format_version: u32,
    pub compiler: &'static str,
    pub source_revision: &'static str,
    pub debug_assertions: bool,
    pub os: &'static str,
    pub architecture: &'static str,
    pub started_unix_seconds: u64,
    pub seed: u64,
    pub filter: String,
    pub errors: u64,
    pub benchmarks: Vec<BenchMetric>,
}

pub(super) fn run_parallel_series(
    threads: usize,
    ops_per_thread: usize,
    bytes_per_op: u64,
    worker: impl Fn(usize, &mut Vec<(u64, bool)>) + Sync,
) -> (Series, u64) {
    let wall = Instant::now();
    let samples: Vec<Vec<(u64, bool)>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let w = &worker;
                scope.spawn(move || {
                    let mut local = Vec::with_capacity(ops_per_thread);
                    w(tid, &mut local);
                    local
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let elapsed = nanos(wall);
    let mut series = Series::new(threads * ops_per_thread);
    for local in samples {
        for (dt, ok) in local {
            series.push(dt, if ok { bytes_per_op } else { 0 }, ok);
        }
    }
    (series, elapsed)
}

pub(crate) fn summarize_metric(
    category: &'static str,
    name: &'static str,
    series: Series,
    elapsed_ns: u64,
    ops_scale: u64,
    bytes_per_op: Option<u64>,
) -> BenchMetric {
    let summary = series.summarize();
    let total_ops = summary.count.saturating_mul(ops_scale.max(1));
    let secs = (elapsed_ns as f64) / 1e9;
    let ops_per_sec = if secs > 0.0 {
        (total_ops as f64) / secs
    } else {
        0.0
    };
    let mb_per_sec = bytes_per_op.map(|b| {
        if secs > 0.0 {
            ((total_ops.saturating_mul(b)) as f64) / (1024.0 * 1024.0) / secs
        } else {
            0.0
        }
    });
    let scale = (ops_scale.max(1) as f64) * 1e3;
    BenchMetric {
        category,
        name,
        ops: total_ops,
        errors: summary.errors,
        elapsed_ns,
        ops_per_sec,
        mb_per_sec,
        mean_us: (summary.mean_ns.unwrap_or(0) as f64) / scale,
        p50_us: (summary.p50_ns.unwrap_or(0) as f64) / scale,
        p95_us: (summary.p95_ns.unwrap_or(0) as f64) / scale,
        p99_us: (summary.p99_ns.unwrap_or(0) as f64) / scale,
    }
}

pub fn run(args: &Args) -> Result<SuiteReport> {
    args.settings.validate()?;
    fs::create_dir(&args.directory)?;

    let filter = args.suite_filter.as_str();
    let mut benchmarks = Vec::new();

    if filter == "all" || filter == "vector" {
        benchmarks.extend(vector_kernels::run(args)?);
    }
    if filter == "all" || filter == "storage" {
        benchmarks.extend(storage::run(args)?);
    }
    if filter == "all" || filter == "table" {
        benchmarks.extend(table_bench::run(args)?);
    }
    if filter == "all" || filter == "s3" {
        benchmarks.extend(s3_bench::run(args)?);
    }
    if filter == "all" || filter == "branch" {
        benchmarks.extend(branch_bench::run(args)?);
    }

    let errors = benchmarks.iter().map(|m| m.errors).sum();
    let report = SuiteReport {
        format_version: 1,
        compiler: env!("BENCH_COMPILER"),
        source_revision: option_env!("GAMJA_SOURCE_REVISION").unwrap_or("unrecorded"),
        debug_assertions: cfg!(debug_assertions),
        os: std::env::consts::OS,
        architecture: std::env::consts::ARCH,
        started_unix_seconds: model::time::now_secs(),
        seed: args.settings.seed,
        filter: args.suite_filter.clone(),
        errors,
        benchmarks,
    };

    let bytes = serde_json::to_vec_pretty(&report)?;
    model::fs::atomic_write(&args.directory.join("suite_result.json"), &bytes, None)?;
    Ok(report)
}

pub fn human(report: &SuiteReport) {
    println!(
        "Gamja Runtime Benchmark Suite | {}/{} | {} | debug={}",
        report.os, report.architecture, report.compiler, report.debug_assertions
    );
    println!(
        "{:<10} {:<38} {:>12} {:>10} {:>10} {:>10} {:>10}",
        "Category", "Benchmark", "ops/s", "MiB/s", "P50 (us)", "P95 (us)", "P99 (us)"
    );
    println!("{}", "-".repeat(106));
    for row in &report.benchmarks {
        let mb = row
            .mb_per_sec
            .map(|v| format!("{v:>9.2}"))
            .unwrap_or_else(|| format!("{:>9}", "-"));
        println!(
            "{:<10} {:<38} {:>12.1} {:>10} {:>10.2} {:>10.2} {:>10.2}",
            row.category, row.name, row.ops_per_sec, mb, row.p50_us, row.p95_us, row.p99_us
        );
    }
    println!("{}", "-".repeat(106));
    println!(
        "Total benchmarks: {} | errors: {}",
        report.benchmarks.len(),
        report.errors
    );
}
