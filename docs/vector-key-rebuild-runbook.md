# Signed-zero vector key offline rebuild runbook

Prerequisite for enabling the signed-zero-preserving vector B-tree key writer
(#3635 / held Draft PR #3641). This runbook covers offline maintenance tooling
added by #3642.

> Merging this tooling does **not** authorize operating on real user data or
> admitting an unverified store. Keep existing stores, snapshots, and immutable
> recovery copies intact.

## Background

Prior to #3635, `crates/rdb/src/storage/keys.rs` encoded `RdbValue::Vector`
components through `contracts::table::ordered_f64`, collapsing `-0.0f32`
(`0x80000000`) and `+0.0f32` (`0x00000000`) to the same key word
`0x8000_0000_0000_0000`. Stored `GJRDT1` tuples (`storage/tuple.rs`) preserve
raw `f32` bits, including TOAST-backed vectors.

Because old key bytes alone cannot reveal zero sign, every affected primary row
key, secondary B-tree index (unique values, non-unique PK suffixes, moved PK
pointers), branch/history key, `HIST_GEN` entry, and dependent vector index
record mapping (`pk_hash64`) must be rebuilt offline from hydrated tuples before
enabling the new writer.

The shared target-encoding leaf `rdb::storage::keys::ordered_vector_f32` maps
`-0.0f32` (`0x80000000`) to `0x7fff_ffff_ffff_ffffu64` and delegates all other
values to `ordered_f64`. Shared `ordered_f64` and `Float4`/`Float8` keys are
unchanged.

## Guarantees and non-goals

- Default mode is **read-only inventory** (`open_without_repair`).
- **No** in-place source rewrite, automatic startup conversion, dual reads,
  runtime format switch, or silent skipping of dependent owners.
- **No** replay of old-format key mutations into the rebuilt store.
- **Mixed or ambiguous states** (legacy and target keys together, or a
  signed-zero tombstone without a unique live pre-image) fail closed without
  choosing a winner.
- Existing immutable backups remain untouched. Every restore from a pre-#3635
  backup must pass through this offline rebuild and verification flow before
  writable admission.

## Commands

CLI entry point: `crates/rdb/src/bin/rdb_vector_key_rebuild.rs`
(`cargo build --release -p rdb --bin rdb_vector_key_rebuild`).

> Stores containing external `SlabFabric` TOAST pointers or persisted vector
> index directories require a real `SlabPort` (and `KvDurabilityPort` with
> `AcquisitionPort` for moved `BOUND` TOAST) via the Rust API
> (`rdb::maintenance::vector_key_rebuild::{inventory_store, rebuild_to_port, verify_store}`).
> The standalone CLI installs a fail-closed `InlineOnlySlab` so it never
> silently skips external extents. `rebuild_store` refuses a caller-supplied
> durability port with an acquisition ledger so KV and ledger commits never split
> across two stores.

### 1. Capture catalog pin (library / operator harness)

Capture a quiescent `CatalogPin` from `RdbCatalog` (`CatalogPin::capture`) and
write it with `CatalogPin::write_to_file` (`catalog.pin`). The capture verifies
that `schema_epoch` did not advance between the start and end of listing and
seals the pin with BLAKE3.

### 2. Read-only inventory (default)

```sh
rdb_vector_key_rebuild inventory \
  --source /path/to/source.img \
  --catalog /path/to/catalog.pin \
  --report /path/to/inventory.txt
```

Inspect the BLAKE3-sealed report fields:

- Source identity: `source_id`, `store_id`, `store_generation`, `commit_seq`,
  `main_last_gen`, `catalog_epoch`, `catalog_fingerprint`, `source_fingerprint`,
  `tool_revision`, `replay_boundary_seq`, `branches`, `snapshots`.
- Affected-object counts: `rows_scanned`, `rows_to_rewrite`,
  `rows_already_target`, `rows_unchanged`, `tombstones`, `history_entries`,
  `index_entries_scanned`, `index_entries_to_rewrite`, `vector_indexes`,
  `vector_records`, `sequences`, `toast_rows`.
- Pending work: `pending_row_rewrites`, `pending_index_rewrites`,
  `pending_vector_rebuilds`.
- Cost & timing: `estimated_peak_scratch_bytes`, `elapsed_ms`.
- Content proof: `source_checksum`.

Verify dry-run leaves the source byte-identical (e.g., `sha256sum` before/after).

### 3. Staged rebuild into a separate empty destination

```sh
rdb_vector_key_rebuild rebuild \
  --source /path/to/source.img \
  --catalog /path/to/catalog.pin \
  --inventory /path/to/inventory.txt \
  --dest /path/to/rebuilt.img \
  --report /path/to/verify.txt \
  --capacity-bytes <BYTES>
```

Requirements enforced by the tool:

- `--dest` must not match `--source` (canonical path check) and neither
  `--dest` nor `--dest.staging` may already exist.
- `--report` must be a fresh exclusive file (`O_CREAT | O_EXCL`) and must not
  alias `--source`, `--catalog`, `--inventory`, `--dest`, or `--dest.staging`
  (canonical and symlink checks). `<report>.staging` must also be fresh and
  distinct.
- `--inventory` must carry a valid BLAKE3 seal whose `store_id`,
  `store_generation`, `commit_seq`, `main_last_gen`, `catalog_epoch`,
  `catalog_fingerprint`, and `source_fingerprint` all match the source.
- Sufficient capacity for at least `2 * raw_bytes_scanned + 4 MiB` (and at least
  `16 MiB` minimum store image size).
- Snapshot scanning streams page-by-page under a hard raw-byte bound
  (`DEFAULT_MAX_RAW_BYTES = 256 MiB`) before hydration and tracks actual peak
  scratch independently of the final image length.
- Moved `BOUND` TOAST rows are rebound atomically per canonical scoped owner
  key (`user_key` for Main/MainHist, `branch_overlay_key` for Branch/BranchHist)
  with `Pending` guards held across `AcquisitionPort::commit_references` and
  acknowledged with authoritative published tokens only after commit succeeds;
  moved history `BOUND` TOAST rows without a live/tombstone scoped owner key in
  the batch fail closed with exit code `9`.
- The tool writes to `<dest>.staging`, closes it, reopens it read-only in
  isolation, verifies it under `InspectionMode::CertifiedTarget` (including
  internal `vector_idx` posting membership and real `pk_hash64` checks and
  `BOUND` TOAST `Committed` ledger receipts), writes `<report>.staging`
  exclusively with `status=staging_verified` and `publication=pending`,
  performs no-replace atomic publication (`fsync` staging -> `hard_link` ->
  checked `sync_dir` -> `unlink` staging -> checked `sync_dir`), and only then
  writes `--report` exclusively with `status=certified` and
  `publication=published` before removing `<report>.staging`.

The stdout/report records `rows_rewritten`, `index_entries_rewritten`,
`vector_indexes_rebuilt`, `peak_scratch_bytes`, and `elapsed_ms`.

### 4. Recheck certified output

```sh
rdb_vector_key_rebuild verify \
  --dest /path/to/rebuilt.img \
  --catalog /path/to/catalog.pin
```

Certified output must exit `0` with `pending_row_rewrites=0`,
`pending_index_rewrites=0`, and `pending_vector_rebuilds=0`.

## Exit codes

| Code | Label | Meaning / stop condition |
| --- | --- | --- |
| `0` | `ok` | Completed and verified. |
| `2` | `missing_input` | Omitted required flag, source image, catalog pin, inventory report, or destination parent dir. |
| `3` | `invalid_input` | Unknown or wrong-command flag, duplicate flag, stray operand, missing option value (including a following flag), invalid `--mode` or `--capacity-bytes`, malformed/unsealed report, bad catalog pin, or zero mapping bound. All CLI arguments are validated before any store, pin, inventory, or report I/O. |
| `4` | `duplicate_destination` | Destination equals source, destination/staging/report already exists, report aliases a protected input, or destination appeared before no-replace link. |
| `5` | `source_unsafe` | Non-quiescent store (pending clone/drop/merge/release-intent/outbox-claim/history-index), unknown key prefix/coverage, corrupt tuple, mismatched source key, stale/orphan index, or missing catalog table. |
| `6` | `stale_inventory` | Source generation, `commit_seq`, `main_last_gen`, `catalog_epoch`, or fingerprint drifted since inventory. |
| `7` | `collision_or_ambiguous` | PK/unique-index collision under target encoding, mapping bound exceeded, or ambiguous signed-zero tombstone/marker with 0 or >1 live candidates. |
| `8` | `mixed_state` | Legacy and target-encoded signed-zero keys coexist, or mode expectation violated. |
| `9` | `toast_error` | Legacy V1 TOAST without provable acquisition, unresolved TOAST extent, or moved `BOUND` TOAST without shard acquisition ledger. |
| `10` | `verification_failed` | Bijection, index correspondence, FK, vector index, branch/`AS OF`, sequence, or checksum check failed on reopened candidate. |
| `11` | `disk_exhausted` | Destination capacity insufficient or underlying `ENOSPC` / `ResourceExhausted`. |
| `12` | `injected_crash` | Deterministic test crash hook triggered. |
| `13` | `io_error` | Filesystem/store I/O failure. |
| `14` | `internal` | Unexpected invariant violation. |

## Restore drill (required before cutover)

1. Restore an immutable pre-#3635 backup into an isolated scratch directory.
2. Run `inventory` -> `rebuild` -> `verify` against the restored copy.
3. Reopen the rebuilt copy under the candidate writer in isolation and verify
   representative reads, opposite-sign coexistence, duplicate rejection,
   `UPDATE`/`DELETE`, `FOREIGN KEY`, `ON CONFLICT`, branch deletes, `AS OF`
   queries, and vector Top-K results across restart.
4. Keep the original immutable backup unmodified. Record the certified report
   digest alongside the restore drill log.

## Atomic cutover procedure (Step 5)

1. **Stop and fence all writers.** Drain in-flight transactions, background
   jobs, branch merges, clone/drop workflows, and replication catch-up. Fence
   all old-binary writers at the placement/epoch/process boundary so no legacy
   mutation can land after inventory.
2. **Preserve original generation and matching reader.** Keep the pre-cutover
   store image, catalog snapshot, slab state, and old binary intact for
   read-only inspection and pre-admission fallback.
3. **Run final inventory** on the fenced, quiescent source and verify zero
   pending intents/claims and matching catalog fingerprint.
4. **Run staged rebuild** into a separate empty destination image with
   `--inventory` pointing to the final inventory report.
5. **Confirm verification report** exists, has `status=certified`, matches the
   exact `source_fingerprint` and `dest_fingerprint`, and passes `verify` with
   zero pending rewrites.
6. **Atomic cutover.** Swap the store mount/path pointer from the old image to
   the certified rebuilt image while writers remain fenced. Never expose
   `<dest>.staging` or any unverified partial generation.
7. **Start candidate writer (#3635) only after cutover.** Do not start mixed
   old/new writers against the same generation.
8. **Run post-cutover smoke checks** before opening client traffic.

## Interruption and failure handling

- **Failure or crash before publication (exit != 0, `<dest>` absent):**
  The original source remains authoritative and untouched. Inspect the exit
  code and error. Remove `<dest>.staging` only after confirming no process
  holds it and verifying the original source checksum is unchanged; then rerun
  from a fresh staging copy (never reuse an unverified partial staging file).
- **Failure after publication but before any new writes resume:**
  Keep writers fenced, switch the pointer back to the preserved original
  generation with its matching old binary, and investigate.
- **After writes resume on the rebuilt generation:**
  **Blind rollback to the stale pre-cutover source is prohibited** — it would
  silently lose acknowledged writes committed after cutover. Instead, freeze
  traffic, take a consistent backup of the latest admitted generation, and
  recover forward from the latest admitted state (or replay acknowledged writes
  from the durable journal/outbox on top of a verified copy).
