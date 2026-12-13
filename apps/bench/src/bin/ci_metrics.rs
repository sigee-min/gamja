//! Deterministic hot-path allocation & RSS metrics binary (`gamja-ci-metrics`).
//!
//! Wraps `std::alloc::System` with a lock-free `CountingAlloc` `#[global_allocator]`
//! (narrowly scoped `#[allow(unsafe_code)]` on the `GlobalAlloc` shim only), reuses
//! `bench::memory` for `VmRSS`/`VmHWM` SSOT, and emits versioned `schema_version: 1` JSON.

use bench::ci_metrics;
use serde::Serialize;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicU64, Ordering},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const SCHEMA_VERSION: u32 = 1;
const USAGE: &str = "\
Usage: gamja-ci-metrics [--json-out <PATH>] [--filter <scenario1,scenario2,...>]

Scenarios: codec, volume, table, s3, sqs, rdb
";

struct CountingAlloc {
    alloc_count: AtomicU64,
    dealloc_count: AtomicU64,
    alloc_bytes: AtomicU64,
    /// Exact process-wide live bytes (never zeroed across windows so pre-window frees
    /// cannot underflow or distort live accounting).
    live_bytes: AtomicU64,
    /// Process-wide `live_bytes` captured at the start of the active window.
    window_base_live: AtomicU64,
    /// Peak process-wide `live_bytes` observed during the active window.
    window_peak_live: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AllocSnapshot {
    alloc_count: u64,
    dealloc_count: u64,
    alloc_bytes: u64,
    live_bytes: u64,
    peak_live_bytes: u64,
}

impl CountingAlloc {
    const fn new() -> Self {
        Self {
            alloc_count: AtomicU64::new(0),
            dealloc_count: AtomicU64::new(0),
            alloc_bytes: AtomicU64::new(0),
            live_bytes: AtomicU64::new(0),
            window_base_live: AtomicU64::new(0),
            window_peak_live: AtomicU64::new(0),
        }
    }

    fn record_alloc(&self, size: u64) {
        self.alloc_count.fetch_add(1, Ordering::Relaxed);
        self.alloc_bytes.fetch_add(size, Ordering::Relaxed);
        let live = self
            .live_bytes
            .fetch_add(size, Ordering::Relaxed)
            .saturating_add(size);
        self.window_peak_live.fetch_max(live, Ordering::Relaxed);
    }

    fn record_dealloc(&self, size: u64) {
        self.dealloc_count.fetch_add(1, Ordering::Relaxed);
        self.sub_live(size);
    }

    fn record_realloc(&self, old_size: u64, new_size: u64) {
        self.alloc_count.fetch_add(1, Ordering::Relaxed);
        self.dealloc_count.fetch_add(1, Ordering::Relaxed);
        self.alloc_bytes.fetch_add(new_size, Ordering::Relaxed);
        if new_size >= old_size {
            let delta = new_size - old_size;
            let live = self
                .live_bytes
                .fetch_add(delta, Ordering::Relaxed)
                .saturating_add(delta);
            self.window_peak_live.fetch_max(live, Ordering::Relaxed);
        } else {
            self.sub_live(old_size - new_size);
        }
    }

    fn sub_live(&self, delta: u64) {
        let _ = self
            .live_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(delta))
            });
    }

    fn reset_window(&self) {
        let base = self.live_bytes.load(Ordering::SeqCst);
        self.alloc_count.store(0, Ordering::SeqCst);
        self.dealloc_count.store(0, Ordering::SeqCst);
        self.alloc_bytes.store(0, Ordering::SeqCst);
        self.window_base_live.store(base, Ordering::SeqCst);
        self.window_peak_live.store(base, Ordering::SeqCst);
    }

    fn snapshot(&self) -> AllocSnapshot {
        let base = self.window_base_live.load(Ordering::SeqCst);
        let window_peak = self.window_peak_live.load(Ordering::SeqCst);
        AllocSnapshot {
            alloc_count: self.alloc_count.load(Ordering::SeqCst),
            dealloc_count: self.dealloc_count.load(Ordering::SeqCst),
            alloc_bytes: self.alloc_bytes.load(Ordering::SeqCst),
            live_bytes: self.live_bytes.load(Ordering::SeqCst),
            peak_live_bytes: window_peak.saturating_sub(base),
        }
    }
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size() as u64);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size() as u64);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.record_dealloc(layout.size() as u64);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            self.record_realloc(layout.size() as u64, new_size as u64);
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc::new();

#[derive(Debug)]
struct CliArgs {
    json_out: Option<PathBuf>,
    filter: Option<Vec<String>>,
    help: bool,
}

#[derive(Debug, Serialize)]
struct Report {
    schema_version: u32,
    os: &'static str,
    arch: &'static str,
    build_profile: &'static str,
    process: ProcessMetrics,
    scenarios: Vec<ScenarioMetrics>,
}

#[derive(Debug, Serialize)]
struct ProcessMetrics {
    os_peak_rss_bytes: Option<u64>,
    rss_method: &'static str,
}

#[derive(Debug, Serialize)]
struct ScenarioMetrics {
    name: &'static str,
    ops: u64,
    alloc_count: u64,
    alloc_bytes: u64,
    peak_live_bytes: u64,
    rss_after_bytes: Option<u64>,
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliArgs> {
    let mut json_out = None;
    let mut filter = None;
    let mut help = false;
    let mut iter = args.into_iter().skip(1);

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                help = true;
            }
            "--json-out" => {
                let path = iter.next().ok_or("missing path argument for --json-out")?;
                if path.is_empty() {
                    return Err("--json-out path must not be empty".into());
                }
                json_out = Some(PathBuf::from(path));
            }
            "--filter" => {
                let raw = iter
                    .next()
                    .ok_or("missing scenario list argument for --filter")?;
                let names: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                if names.is_empty() {
                    return Err("--filter requires at least one scenario name".into());
                }
                filter = Some(names);
            }
            other => {
                return Err(format!("unknown argument: {other}").into());
            }
        }
    }

    Ok(CliArgs {
        json_out,
        filter,
        help,
    })
}

fn rss_method_label() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "linux_proc_vmhwm"
    }
    #[cfg(target_os = "macos")]
    {
        "macos_ps_rss"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        bench::memory::method()
    }
}

fn run(cli: CliArgs) -> Result<()> {
    let selected = ci_metrics::select_scenarios(cli.filter.as_deref())?;
    let mut results = Vec::with_capacity(selected.len());
    let branch_frame_format = contracts::branch::BranchFrameFormatSource::new_gjbr02();

    for scenario in selected {
        ALLOC.reset_window();
        let ops = (scenario.run)(&branch_frame_format)?;
        let snap = ALLOC.snapshot();
        let rss_after_bytes = bench::memory::current();
        results.push(ScenarioMetrics {
            name: scenario.name,
            ops,
            alloc_count: snap.alloc_count,
            alloc_bytes: snap.alloc_bytes,
            peak_live_bytes: snap.peak_live_bytes,
            rss_after_bytes,
        });
    }

    let report = Report {
        schema_version: SCHEMA_VERSION,
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        build_profile: if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        process: ProcessMetrics {
            os_peak_rss_bytes: bench::memory::os_peak(),
            rss_method: rss_method_label(),
        },
        scenarios: results,
    };

    let mut payload = serde_json::to_string_pretty(&report)?;
    payload.push('\n');
    if let Some(path) = cli.json_out {
        model::fs::atomic_write(&path, payload.as_bytes(), None)?;
    }
    print!("{payload}");
    Ok(())
}

fn main() -> ExitCode {
    match parse_args(std::env::args()) {
        Ok(cli) if cli.help => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(cli) => match run(cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("gamja-ci-metrics: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("gamja-ci-metrics: {err}\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counting_alloc_tracks_alloc_realloc_dealloc_without_underflow() {
        let counter = CountingAlloc::new();
        counter.record_alloc(128);
        counter.record_alloc(256);
        let s1 = counter.snapshot();
        assert_eq!(s1.alloc_count, 2);
        assert_eq!(s1.dealloc_count, 0);
        assert_eq!(s1.alloc_bytes, 384);
        assert_eq!(s1.live_bytes, 384);
        assert_eq!(s1.peak_live_bytes, 384);

        // Grow via realloc: +512 delta -> live 896, peak 896
        counter.record_realloc(256, 768);
        let s2 = counter.snapshot();
        assert_eq!(s2.alloc_count, 3);
        assert_eq!(s2.dealloc_count, 1);
        assert_eq!(s2.alloc_bytes, 1152);
        assert_eq!(s2.live_bytes, 896);
        assert_eq!(s2.peak_live_bytes, 896);

        // Shrink via realloc: -704 delta -> live 192, peak remains 896
        counter.record_realloc(768, 64);
        let s3 = counter.snapshot();
        assert_eq!(s3.live_bytes, 192);
        assert_eq!(s3.peak_live_bytes, 896);

        // Dealloc remaining 192 bytes -> live returns cleanly to 0
        counter.record_dealloc(192);
        let s4 = counter.snapshot();
        assert_eq!(s4.live_bytes, 0);
        assert_eq!(s4.peak_live_bytes, 896);

        counter.reset_window();
        let s5 = counter.snapshot();
        assert_eq!(s5.alloc_count, 0);
        assert_eq!(s5.dealloc_count, 0);
        assert_eq!(s5.alloc_bytes, 0);
        assert_eq!(s5.live_bytes, 0);
        assert_eq!(s5.peak_live_bytes, 0);
    }

    #[test]
    fn counting_alloc_preserves_live_bytes_when_pre_window_alloc_is_freed_in_window() {
        let counter = CountingAlloc::new();
        // Pre-window allocation of 1000 bytes.
        counter.record_alloc(1000);
        counter.reset_window();
        let base = counter.snapshot();
        assert_eq!(base.live_bytes, 1000);
        assert_eq!(base.peak_live_bytes, 0);

        // Allocate 256 bytes inside the window -> live 1256, net window peak 256.
        counter.record_alloc(256);
        let mid = counter.snapshot();
        assert_eq!(mid.live_bytes, 1256);
        assert_eq!(mid.peak_live_bytes, 256);

        // Free the 1000-byte pre-window allocation -> live must remain 256 (not 0).
        counter.record_dealloc(1000);
        let after_pre_free = counter.snapshot();
        assert_eq!(after_pre_free.live_bytes, 256);
        assert_eq!(after_pre_free.peak_live_bytes, 256);

        // Subsequent in-window allocation of 1024 bytes builds on exact live=256 -> live 1280,
        // net window peak = 1280 - 1000 = 280.
        counter.record_alloc(1024);
        let after_second = counter.snapshot();
        assert_eq!(after_second.live_bytes, 1280);
        assert_eq!(after_second.peak_live_bytes, 280);
    }

    #[test]
    fn parse_args_supports_json_out_and_filter() {
        let parsed = parse_args([
            "gamja-ci-metrics".to_string(),
            "--json-out".to_string(),
            "/tmp/out.json".to_string(),
            "--filter".to_string(),
            "codec, volume".to_string(),
        ])
        .unwrap();
        assert!(!parsed.help);
        assert_eq!(parsed.json_out, Some(PathBuf::from("/tmp/out.json")));
        assert_eq!(
            parsed.filter,
            Some(vec!["codec".to_string(), "volume".to_string()])
        );
    }

    #[test]
    fn parse_args_rejects_unknown_flag() {
        let err = parse_args(["gamja-ci-metrics".to_string(), "--bogus".to_string()]).unwrap_err();
        assert!(err.to_string().contains("unknown argument"));
    }
}
