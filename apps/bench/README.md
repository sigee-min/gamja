# Storage API and Vector Benchmark (`gamja-bench`)

`apps/bench` provides three deterministic local benchmarks over a fresh sparse storage image:

1. **Storage API benchmark** (default): serial closed-loop `pool::Pool` object writes, whole reads, range reads, and populated reopen verification.
2. **Vector and Hybrid Search benchmark** (`--vector-bench`): seeded end-to-end `TableEngine` and `crates/vector` benchmarks covering Dense `SPFresh + RaBitQ4 + FastScan32`, Hybrid Dense + BM25 `RRF(k=60)`, `<1%` selectivity Payload `PreFilterExact` vs `PostFilterIvfBitmap`, ColBERT multi-vector `MaxSim` (`ExactF32` vs `RaBitQ4`), RaBitQ 1-bit -> 4-bit Cascade + Error-Bound Early-Stopping Rerank (`cascade_early_stopping`), Concurrent Micro-Batch GEMM Query Fusion (`concurrent_microbatch_gemm`), and Multi-Partition Pushdown + Selective Hydration (`multi_partition_pushdown`).
3. **KV Hotpath benchmark** (`--kv-bench`): `volume::Store` point reads (`BranchPage` + `MemoizedPage`), negative lookups (`PrefixFilter`), 4-thread `OverlayWal` `GroupCommitter` throughput, and reopen key verification.

## Running

```sh
# 1) Storage API benchmark (default: 100 iterations, 1 MiB objects, 1 GiB sparse image)
cargo run --release -p bench --bin gamja-bench -- /tmp/gamja-bench-storage \
  --capacity-bytes 1073741824 \
  --iterations 100 --bytes 1048576 --groups 10 --range-bytes 4096 --seed 1 --json

# 2) Vector and Hybrid Search benchmark
cargo run --release -p bench --bin gamja-bench -- /tmp/gamja-bench-vector --vector-bench --json

# Run only the changing-snapshot workload with retained history and 10,000 changed rows
cargo run --release -p bench --bin gamja-bench -- /tmp/gamja-bench-vector-branch \
  --vector-bench --filter branch --capacity-bytes 17179869184 --iterations 100 --seed 1 --json

# 3) KV Hotpath & OverlayWal Group Commit benchmark
cargo run --release -p bench --bin gamja-bench -- /tmp/gamja-bench-kv --kv-bench --json
```

The target directory must not exist, and its parent must exist. Existing directories are refused even when empty, and no artifacts are deleted automatically. A storage run writes `store/pool.img`, `settings.json`, `result.json`, `latencies.jsonl`, and `dependencies.lock`. A `--vector-bench` run creates a temporary `store/` directory inside the target path and prints human-readable or `--json` metrics. Both modes exit nonzero on errors or deferred finalizations.

`gamja-bench` always uses the `pool::Pool` raw COW storage format over a new regular sparse image. It never opens a caller-supplied device or existing image. Because it runs on a regular filesystem with OS caching, it does not measure Raw Block PVC, `O_DIRECT`, CSI, network, or multi-host NVMe latency.

## Storage Workload and Bounds

Each serial iteration durably uploads a new object, then alternates a whole-object read and a deterministic range read. All read bytes are verified against a BLAKE3-XOF stream. There is no concurrency, warmup, or open-loop arrival schedule. The namespace grows throughout the run, and timing includes XOF input generation, byte verification, and buffered `latencies.jsonl` / RSS sampling overhead.

- `--groups` controls how many deterministic input streams are reused, creating whole-object duplicates under distinct keys. Because BLAKE3-XOF emits pseudorandom bytes, it measures controlled deduplication mechanics rather than production compression ratios.
- Bounds: `1-100,000` iterations, `1 byte-1 GiB` per object, at most `1 TiB` logical writes, `1-iterations` groups, range `1-object_bytes`, metadata cache `64 KiB-256 MiB`, and page-aligned (`4 KiB`) capacity `256 MiB-1 TiB`. `gamja-bench` enforces the 32 MiB requested-memory Store budget and rejects `--cache-bytes` values above it.
- Defaults: `100` iterations, `1 MiB` objects, `groups=iterations`, `4 KiB` range reads, `seed=1`, `4 MiB` cache cap. Sixteen operation errors abort the run.

## `--vector-bench` Workloads

With `--vector-bench`, `gamja-bench` seeds deterministic corpora (`--seed` controls the RNG) and measures 100 queries per workload with exact Recall@10 against brute-force ground truth:

- `dense_rabitq4_fastscan32`: `dim=128`, `2,048` docs, `nprobe` and `oversample` over `TableEngine` (`SPFresh + FWHT + RaBitQ4 + FastScan32`).
- `hybrid_dense_bm25_rrf`: `2,048` docs combining dense ANN and sparse BM25 `Block-Max WAND` fused with `RRF(k=60)`.
- `payload_prefilter_vs_postfilter_lt_1pct`: `16/2,048` (`0.78125%`) selectivity comparing `PayloadPreFilterExact` (both raw `crates/vector` microbenchmark and `TableEngine` E2E) against `PostFilterIvfBitmap`.
- `multivec_maxsim`: `dim=64`, `256` docs with `40` tokens/doc and `4` query tokens comparing `ExactF32` vs `RaBitQ4` `MaxSim`.
- `cascade_early_stopping`: `2,048` docs, measuring Stage-1 1-bit binary pruning (`stage1_screened` -> `stage1_kept`), Stage-2 `FastScan32`/`FastScan64` scoring, and provable error-bound rerank early stopping (`rerank_early_stopped`).
- `concurrent_microbatch_gemm`: `32` threads x `100` queries (`3,200` total) through `MicroBatchFusion` across shared `AlignedBlock32` posting lists vs serial `0 us` low-concurrency bypass (`serial_bypassed_count`, `fused_batches`, `fused_queries`, `avg_batch_size`).
- `multi_partition_pushdown`: `4` `TableEngine` shards comparing unpushed `include_item=true` scatter-gather wire bytes/latency against parallel `include_item=false` pushdown + `O(K)` merge + selective `<= top_k` `BatchGet` hydration (`unpushed_wire_bytes` vs `pushdown_wire_bytes`, `payload_byte_savings_pct`, `speedup_p99_ratio`).

## Interpreting Results

- **Durability barriers**: Write latency includes Blob durable prepare, Metadata immediate commit, and attempted Blob notification. A durable commit whose notification fails is counted separately as `committed_deferred`. Native writes execute full COW root/witness flush barriers (`GAMJA_TEST_FAST_SYNC` is rejected in release builds).
- **Quantiles**: `p50`/`p95`/`p99`/`p99.9` use exact nearest rank `ceil(p*n)` across **all attempted operations**, including failures. Samples are capped at two ops per iteration (at most 1.6 MB of `u64` capacity).
- **Throughput and caches**: API IOPS count successful API calls, not physical NVMe IOPS. OS/device caches are not evicted between open and reopen phases.
- **Memory**: Linux reads `/proc/self/status` `VmRSS` and `VmHWM` (`kB * 1024`); macOS samples `ps -o rss= -p PID` (`KiB * 1024`, omitting compressed pages) and reports OS peak as `null`. Store `requested-memory` counters are separate from process RSS.
- **Scope**: Record `GAMJA_SOURCE_REVISION` at build time for reproducible reports. These single-process sparse-image runs do not prove a 30 MB idle bound, 100M-key scaling, sustainable overload p99, kernel NFS/S3 network throughput, or physical power-loss safety.
