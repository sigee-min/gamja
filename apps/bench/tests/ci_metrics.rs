#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "ci_metrics/s3_events.rs"]
mod s3_events;

use std::{
    process::Command,
    time::{Duration, Instant},
};

const EXPECTED_SCENARIOS: &[&str] = &["codec", "volume", "table", "s3", "sqs", "rdb"];

fn run_ci_metrics(args: &[&str]) -> (serde_json::Value, Duration) {
    let start = Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_gamja-ci-metrics"))
        .args(args)
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        output.status.success(),
        "gamja-ci-metrics failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    (json, elapsed)
}

#[test]
fn consecutive_runs_are_deterministic_and_complete_under_three_seconds() {
    let (run1, elapsed1) = run_ci_metrics(&[]);
    let (run2, elapsed2) = run_ci_metrics(&[]);

    // Both consecutive plain debug invocations must complete under the 3s CI budget.
    assert!(
        elapsed1 < Duration::from_secs(3),
        "gamja-ci-metrics first plain debug run took {elapsed1:?}, expected < 3s"
    );
    assert!(
        elapsed2 < Duration::from_secs(3),
        "gamja-ci-metrics second plain debug run took {elapsed2:?}, expected < 3s"
    );

    for report in [&run1, &run2] {
        assert_eq!(report["schema_version"], 1);
        assert_eq!(report["os"], std::env::consts::OS);
        assert_eq!(report["arch"], std::env::consts::ARCH);
        assert_eq!(
            report["build_profile"],
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
        );
        assert!(
            report["process"]["rss_method"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        #[cfg(target_os = "linux")]
        assert!(
            report["process"]["os_peak_rss_bytes"]
                .as_u64()
                .is_some_and(|b| b > 0),
            "Linux must report non-zero VmHWM via bench::memory::os_peak()"
        );
    }

    let s1 = run1["scenarios"].as_array().unwrap();
    let s2 = run2["scenarios"].as_array().unwrap();
    assert_eq!(s1.len(), EXPECTED_SCENARIOS.len());
    assert_eq!(s2.len(), EXPECTED_SCENARIOS.len());

    for (idx, expected_name) in EXPECTED_SCENARIOS.iter().enumerate() {
        let a = &s1[idx];
        let b = &s2[idx];
        assert_eq!(a["name"], *expected_name);
        assert_eq!(b["name"], *expected_name);

        let ops_a = a["ops"].as_u64().unwrap();
        let ops_b = b["ops"].as_u64().unwrap();
        let count_a = a["alloc_count"].as_u64().unwrap();
        let count_b = b["alloc_count"].as_u64().unwrap();
        let bytes_a = a["alloc_bytes"].as_u64().unwrap();
        let bytes_b = b["alloc_bytes"].as_u64().unwrap();
        let peak_a = a["peak_live_bytes"].as_u64().unwrap();

        assert!(ops_a > 0, "{expected_name}: ops must be > 0");
        assert!(count_a > 0, "{expected_name}: alloc_count must be > 0");
        assert!(bytes_a > 0, "{expected_name}: alloc_bytes must be > 0");
        assert!(peak_a > 0, "{expected_name}: peak_live_bytes must be > 0");

        assert_eq!(ops_a, ops_b, "{expected_name}: ops drifted across runs");
        assert_eq!(
            count_a, count_b,
            "{expected_name}: alloc_count drifted across runs"
        );
        assert_eq!(
            bytes_a, bytes_b,
            "{expected_name}: alloc_bytes drifted across runs"
        );
    }
}

#[test]
fn supports_filter_and_atomic_json_out_and_rejects_invalid_flags() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("metrics.json");
    let out_str = out_path.to_str().unwrap();

    let (report, _) = run_ci_metrics(&["--filter", "codec,rdb", "--json-out", out_str]);
    let scenarios = report["scenarios"].as_array().unwrap();
    assert_eq!(scenarios.len(), 2);
    assert_eq!(scenarios[0]["name"], "codec");
    assert_eq!(scenarios[1]["name"], "rdb");

    let written = model::fs::read_text(&out_path, 1024 * 1024).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(parsed, report);

    let bad_filter = Command::new(env!("CARGO_BIN_EXE_gamja-ci-metrics"))
        .args(["--filter", "nonexistent"])
        .output()
        .unwrap();
    assert!(!bad_filter.status.success());

    let bad_flag = Command::new(env!("CARGO_BIN_EXE_gamja-ci-metrics"))
        .args(["--unknown-flag"])
        .output()
        .unwrap();
    assert!(!bad_flag.status.success());
}

#[test]
fn sqs_fixture_pins_the_persisted_queue_generation() {
    use contracts::sqs::{CreateQueueReq, SqsPort};

    let dir = tempfile::tempdir().unwrap();
    let format = contracts::branch::BranchFrameFormatSource::new_gjbr02();
    let engine = bench::ci_metrics::open_sqs_fixture(dir.path(), &format).unwrap();
    let req = CreateQueueReq {
        queue_name: "ci-metrics-q".into(),
        ..Default::default()
    };
    bench::ci_metrics::build_current_thread_rt()
        .unwrap()
        .block_on(engine.create_queue(&req))
        .unwrap();
    let pk = sqs::catalog::SqsCatalog::queue_pk("root", &req.queue_name);
    assert_eq!(
        engine.queue_storage_key(&pk).unwrap(),
        format!("{pk}#{:016x}", 1_234_567_890_123_456_789_u64)
    );
}

#[test]
fn rdb_and_preceding_stores_have_stable_distinct_pin_cache_keys() {
    use bench::ci_metrics::StoreFixture::{Rdb, Sqs, Table, Volume};

    for (fixture, id) in [(Volume, 1_u128), (Table, 2), (Sqs, 3), (Rdb, 4)] {
        let dir = tempfile::tempdir().unwrap();
        let store = fixture.open(dir.path()).unwrap();
        assert_eq!(store.id(), id.to_be_bytes());
    }
}
