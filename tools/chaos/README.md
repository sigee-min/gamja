# Deterministic Chaos & Fault-Injection Harness (`tools/chaos`)

Reproducible fault-injection scenarios and runner harness.
All scenarios declare explicit resource bounds, deterministic fault parameters, recovery SLOs, and strict **RPO = 0** verification checks aligned with [AGENTS.md](../../AGENTS.md) and [tools/ci/README.md](../ci/README.md).

## Files

| File | Purpose |
| --- | --- |
| [scenarios.json](scenarios.json) | Machine-validated catalog of chaos scenarios, resource envelopes, SLOs, and RPO=0 invariants |
| [run_chaos.sh](run_chaos.sh) | Harness CLI (`--list`, `--dry-run`, `--scenario`, `--quick`, `--lab`) with `trap` resource cleanup |
| [README.md](README.md) | Scenario specifications, resource bounds, local vs. CI workflows, and invariants |

## Scenarios

| ID | Category | Fault & Mechanism | Key Recovery SLO | RPO = 0 Invariant |
| --- | --- | --- | --- | --- |
| `leader_kill` | Control-plane failover | `SIGKILL` on active controller leader mid-flight; 1-commit `Epoch E -> E+1` transition | Election `<= 1500 ms`, fence `<= 500 ms`, full recovery `<= 5000 ms` | Every client-acknowledged write before/after `SIGKILL` verifies with exact SHA-256 checksum; no dual writer |
| `network_partition_minority` | Network partition | Bidirectional `100%` drop isolating minority zone (`1/3` or `2/5`) | Minority fence `<= 1000 ms`, majority continuity `<= 500 ms`, rejoin `<= 3000 ms` | Minority rejects mutations fail-closed; majority commits cleanly; rejoined minority reconciles monotonically |
| `gray_failure_nvme_slow` | Storage gray failure | `450 ms +/- 100 ms` NVMe latency spike on 3/10 disks triggering cascading isolation brake `max(1, healthy/10)` | Detection `<= 2000 ms`, brake activation `<= 500 ms`, tail stabilization `<= 4000 ms` | Concurrent isolations capped at `1` (`max(1, 10/10)`); write-approval and `FLUSH` durability preserved |
| `bit_rot_corrupt_shard` | Data integrity | Silent 64-byte corruption at offset 4096 on 1 data shard (`k=4, m=2` erasure stripe) caught by P2 `BitRotScrubber` | Scrub detect `<= 3000 ms`, parity heal `<= 5000 ms`, `0` client corruptions | Zero corrupted reads returned to clients; parity reconstruction restores bit-for-bit shard checksum |
| `disk_full_quota_pressure` | Capacity & backpressure | Soft (`80%`) / Hard (`95%`) quota + `98%` physical fill across noisy vs. healthy tenants + ILM reclaim | Backpressure `<= 500 ms`, hard reject `<= 200 ms`, ILM reclaim `<= 5000 ms` | Hard-quota / `ENOSPC` errors fail closed without metadata corruption; healthy tenant stays isolated |
| `rolling_upgrade_under_load` | Upgrade & lifecycle | Feature-gate staged rolling restart (`batch=1`, `dual_read_before_write_promote`) under load + concurrent maintenance conflict | Node drain/restart `<= 8000 ms`, total rollout `<= 25000 ms`, `0` unretried corruptions | Continuous workload completes with zero lost writes; overlapping maintenance request is rejected by guard |

## Resource Limits & Execution Modes

`run_chaos.sh` supports two bounded profiles defined in [scenarios.json](scenarios.json) and aligned with [.config/nextest.toml](../../.config/nextest.toml):

| Mode | Flag | `GAMJA_TEST_FAST_SYNC` | Nextest Profile | Envelope Bounds | Intended Use |
| --- | --- | --- | --- | --- | --- |
| **Quick** | `--quick` | `1` (dev/test sim only) | `fast` | `<= 2` CPUs, `<= 512 MiB` RAM, `<= 512 MiB` disk, `30-50 s` timeout | Fast deterministic simulation / local process nemesis iteration |
| **Lab** | `--lab` (default) | `0` (real OS `fsync`/`fdatasync`) | `durability` | `<= 4` CPUs, `<= 6144 MiB` VM (`256 MiB`/container), `<= 8192 MiB` disk, `120-240 s` timeout | Real durability, `SIGKILL`, flush-barrier, and multi-node lab validation |

`GAMJA_TEST_FAST_SYNC=1` is strictly limited to `--quick` dev/test simulation runs; release builds reject `test-fast-sync` at compile time, and `--lab` always enforces real OS sync (`GAMJA_TEST_FAST_SYNC=0`).

## Running Locally vs. CI

### Local Validation & Quick Nemesis Loop

```sh
# 1. Validate scenarios.json and list all configured scenarios
./tools/chaos/run_chaos.sh --list

# 2. Preview exact nextest commands, resource bounds, and cleanup plan without running
./tools/chaos/run_chaos.sh --dry-run --quick --scenario leader_kill

# 3. Run a single scenario in fast deterministic mode
./tools/chaos/run_chaos.sh --quick --scenario bit_rot_corrupt_shard

# 4. Run the full suite in quick mode
./tools/chaos/run_chaos.sh --quick
```

### CI / Durability Gate (`GAMJA_TEST_FAST_SYNC=0`)

In Linux CI (or an isolated Colima Linux ARM64 VM with `4` vCPUs and `6 GiB` RAM):

```sh
# Require the wired chaos_nemesis integration target and run full durability checks
./tools/chaos/run_chaos.sh --lab --require-target

# Or run an individual scenario in lab durability mode
./tools/chaos/run_chaos.sh --lab --scenario leader_kill --require-target
```

When `chaos_nemesis` is not yet wired in Cargo workspace metadata (pre-Wave 2), `run_chaos.sh` validates `scenarios.json`, checks prerequisites (`cargo`, `cargo-nextest`, `python3`), and exits cleanly after printing the pre-check summary unless `--require-target` is passed.

## Cleanup Guarantees

`run_chaos.sh` installs a `trap cleanup EXIT INT TERM HUP` handler before creating temporary runtime directories or launching processes:

1. Sends `SIGTERM` (followed by `SIGKILL` after grace) to any child PIDs recorded by the run.
2. Removes only Docker containers, volumes, and networks labeled with the run's unique `gamja.chaos.run=<run_id>` or `com.docker.compose.project=<run_id>` (never executes global `docker system prune` or `docker volume prune`).
3. Deletes the temporary working directory created under `${TMPDIR:-/tmp}/gamja-chaos.*`.

## Deterministic Invariants Verified

1. **Monotonic single-commit fencing (`leader_kill`)**: `Epoch E -> E+1` commits once; stale leaders are fenced fail-closed and audit chains remain contiguous across `SIGKILL`.
2. **Fail-closed quorum (`network_partition_minority`)**: Minority partitions refuse writes; majority partitions preserve continuity; healed partitions reconcile epochs monotonically.
3. **Cascading isolation brake (`gray_failure_nvme_slow`)**: Simultaneous device isolations never exceed `max(1, healthy/10)` while write-approval and `FLUSH` ordering stay intact.
4. **Silent corruption defense (`bit_rot_corrupt_shard`)**: P2 `BitRotScrubber` detects silent on-disk bit flips and reconstructs shards via erasure parity (`k=4, m=2`) with `0` corrupted client reads.
5. **Quota & ENOSPC isolation (`disk_full_quota_pressure`)**: Soft (`80%`) triggers ILM reclamation, hard (`95%`) rejects writes fail-closed, and noisy-tenant backpressure does not degrade healthy tenants or corrupt metadata.
6. **Upgrade safety (`rolling_upgrade_under_load`)**: Feature-gate staged restarts (`dual_read_before_write_promote`) preserve in-flight writes while the maintenance conflict guard rejects overlapping maintenance actions.
