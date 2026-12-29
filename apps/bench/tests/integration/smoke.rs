use std::process::Command;

#[test]
fn real_roundtrip_writes_reproducible_measurements_and_refuses_existing_output() {
    let parent = tempfile::tempdir().unwrap();
    let output = parent.path().join("run");
    let capacity = 512 * 1024 * 1024u64;
    let result = Command::new(env!("CARGO_BIN_EXE_gamja-bench"))
        .arg(&output)
        .args([
            "--capacity-bytes",
            &capacity.to_string(),
            "--iterations",
            "4",
            "--bytes",
            "8192",
            "--groups",
            "2",
            "--range-bytes",
            "257",
            "--seed",
            "17",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["backend"], "native-pool-image");
    assert!(report["settings"].get("native").is_none());
    assert_eq!(report["settings"]["capacity_bytes"], capacity);
    assert_eq!(report["completed_iterations"], 4);
    assert_eq!(report["completed_operations"], 8);
    assert_eq!(report["errors"], 0);
    assert_eq!(report["deferred_finalizations"], 0);
    assert_eq!(report["put"]["count"], 4);
    assert_eq!(report["whole_read"]["count"], 2);
    assert_eq!(report["range_read"]["count"], 2);
    assert_eq!(report["blob"]["unique_chunks"], 2);
    assert_eq!(report["blob"]["committed_operations"], 4);
    assert!(report["populated_reopen_ns"].as_u64().unwrap() > 0);
    assert!(report["reopen_verification_ns"].as_u64().unwrap() > 0);
    let native = &report["native"];
    let before = &native["after_workload"];
    let reopened = &native["after_reopen"];
    assert_eq!(before["group"], reopened["group"]);
    assert!(reopened["generation"].as_u64().unwrap() >= before["generation"].as_u64().unwrap());
    assert_eq!(before["devices"][0]["image"], true);
    let btree_cap = before["devices"][0]["capacity"].as_u64().unwrap();
    assert!(
        btree_cap > 0 && btree_cap <= capacity,
        "unexpected btree_region capacity {btree_cap} for container {capacity}"
    );
    assert_eq!(before["buffered_io"], cfg!(not(target_os = "linux")));
    assert_eq!(before["fenced"], false);
    let memory = &before["requested_memory"];
    assert!(memory["used_bytes"].as_u64().unwrap() <= memory["peak_bytes"].as_u64().unwrap());
    assert!(
        memory["peak_bytes"].as_u64().unwrap()
            <= memory["limits"]["memory_bytes"].as_u64().unwrap()
    );
    assert_eq!(
        std::fs::metadata(output.join("store/pool.img"))
            .unwrap()
            .len(),
        capacity
    );
    assert!(!output.join("store/blob").exists());
    assert!(!output.join("store/pool.img.store-approval").exists());
    assert!(!output.join("store/pool.img.overlay.wal").exists());
    assert!(!output.join("store/pool.img.slab").exists());
    let apparent = report["disk"]["apparent_file_bytes"].as_u64().unwrap();
    assert!(
        apparent >= capacity && apparent - capacity <= 4 << 20,
        "unexpected apparent bytes {apparent} for capacity {capacity}"
    );
    #[cfg(unix)]
    assert!(report["disk"]["allocated_bytes"].as_u64().unwrap() < capacity);
    #[allow(clippy::disallowed_methods)]
    let saved = std::fs::read(output.join("result.json")).unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(saved, report);
    #[allow(clippy::disallowed_methods)]
    let latencies = std::fs::read_to_string(output.join("latencies.jsonl")).unwrap();
    let rows: Vec<serde_json::Value> = latencies
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 9);
    assert!(rows.iter().all(|row| row["status"] == "ok"));
    assert!(output.join("dependencies.lock").is_file());
    assert!(output.join("settings.json").is_file());
    let refused = Command::new(env!("CARGO_BIN_EXE_gamja-bench"))
        .arg(&output)
        .args(["--iterations", "1", "--bytes", "1"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    #[allow(clippy::disallowed_methods)]
    let after_refusal = std::fs::read_to_string(output.join("latencies.jsonl")).unwrap();
    assert_eq!(after_refusal, latencies);
}

#[test]
fn rejects_unbounded_workload_capacity_and_cache_bounds_before_creating_output() {
    let root = tempfile::tempdir().unwrap();
    for (index, args) in [
        vec!["--iterations", "100001"],
        vec!["--capacity-bytes", "1"],
        vec!["--native"],
        vec!["--capacity-bytes", "1099511631872"],
        vec!["--capacity-bytes", "268435457"],
        vec!["--cache-bytes", "67108864"],
        vec!["--suite", "--filter", "branch"],
    ]
    .iter()
    .enumerate()
    {
        let output = root.path().join(format!("invalid-{index}"));
        let result = Command::new(env!("CARGO_BIN_EXE_gamja-bench"))
            .arg(&output)
            .args(args)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(!output.exists());
    }
}

#[test]
fn suite_mode_emits_structured_json_for_vector_and_s3_filters() {
    let root = tempfile::tempdir().unwrap();
    for (filter, expected_min) in [("vector", 11usize), ("s3", 5usize)] {
        let output = root.path().join(format!("suite-{filter}"));
        let result = Command::new(env!("CARGO_BIN_EXE_gamja-bench"))
            .arg(&output)
            .args([
                "--suite",
                "--filter",
                filter,
                "--iterations",
                "16",
                "--seed",
                "42",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["errors"], 0);
        assert_eq!(report["filter"], filter);
        let rows = report["benchmarks"].as_array().unwrap();
        assert!(rows.len() >= expected_min);
        assert!(
            rows.iter()
                .all(|r| r["ops_per_sec"].as_f64().unwrap() > 0.0)
        );
        assert!(output.join("suite_result.json").is_file());
    }
}
