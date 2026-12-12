---
name: gamja-architecture
description: Gamja Clean Architecture Layer Constitution, Single Source of Truth (SSOT) reuse catalog, binary codec contract requirements, structural hard-cut & anti-regression constitution, and pre-PR verification workflow. Read before designing or modifying crates, contracts, codecs, gateways, or Console UI code.
---

# Gamja Architecture Constitution

Gamja enforces Clean Architecture, strict MSA dependency isolation, and binary durability invariants as **executable compile-time and test-time proofs** rather than informal guidelines.

## 1. Layer Constitution (Strict Downward DAG)

Every workspace member is explicitly classified in `crates/contracts/tests/architecture.rs`. Normal (`[dependencies]`) edges must flow downward (`member.layer >= dep.layer`), and `L6Binaries` may never depend on other binaries.

| Layer | Crates | Responsibility |
| --- | --- | --- |
| `L0Foundation` | `model` | Zero-business-logic primitives, error taxonomy, binary framing/magic registry, `fs`, `time`, `cache`, `exec`, `encoding`, `hex`, `env`, `lock_order` |
| `L1Contracts` | `contracts`, `pki`, `erasure`, `vector`, `streaming` | Boundary ports/DTOs, PKI/mTLS primitives, Reed-Solomon erasure, SIMD vector kernels, streaming framing/net helpers |
| `L2CoreAndTransport` | `volume`, `kv`, `metadata`, `placement`, `transport` | Single-node durable storage core (`volume`, `kv`, `metadata`), cluster placement math, and wire RPC/HTTP transport (isolated from storage engines) |
| `L3StorageFabric` | `branch`, `replication`, `filesystem`, `objects`, `table` | Copy-on-write branching, quorum replication, POSIX filesystem, object engine, and table/Auto-RAG engine |
| `L4PoolAndControl` | `pool`, `auth`, `autopilot`, `gateway-kit`, `dashboard`, `hooks` | Multi-device storage pool orchestration, RBAC/OIDC/SigV4 auth, autopilot advisor, shared gateway harness, console dashboard assets, webhook/alert engine |
| `L5Protocols` | `s3`, `nfs`, `registry`, `webdav`, `function` | Protocol wire adapters over `contracts` ports (zero storage-engine dependencies) |
| `L6Binaries` | `gamja`, `gamja-agent`, `gamja-autopilot`, `gamja-console`, `gamja-controller`, `gamja-csi`, `gamja-gw-function`, `gamja-gw-nfs`, `gamja-gw-registry`, `gamja-gw-s3`, `gamja-gw-table`, `gamja-gw-webdav`, `bench` | MSA binary composition, configuration loading, and process entrypoints |

### Domain Isolation Invariants

- **`branch`**: depends only on `model`, `contracts`, `volume` (never `pool`, `table`, `replication`, `filesystem`, `objects`, or `transport`).
- **`replication`**: isolated from `pool`, `branch`, `filesystem`, `objects`, `table`, `transport`, and protocol/control crates.
- **`table`**: isolated from `pool`, `replication`, `filesystem`, `objects`, `transport`, and protocol/control crates.
- **`transport` vs. Storage**: `transport` never depends on storage engines or `gateway-kit`; storage engines (`volume`..`pool`) never depend on `transport`, `gateway-kit`, `auth`, `autopilot`, `dashboard`, `hooks`, or protocol crates.
- **Stateless Protocol Gateways**: `s3`, `nfs`, `registry`, `webdav`, `function` and `gamja-gw-*` binaries never link storage engines (`pool`, `replication`, `volume`, `kv`, `metadata`, `filesystem`, `objects`, `branch`, `erasure`, `table`, `vector`).
- **Storage-Core JSON Ban**: `volume`, `kv`, `metadata`, `branch`, `replication`, `filesystem`, `objects`, `table`, `vector`, and `erasure` must never add `serde_json` to `[dependencies]`. (`pool` keeps a documented exception for external backup manifest verification.)

## 2. SSOT Reuse Rules & Compiler Locks

Before writing new helper code, check the canonical SSOT in `AGENTS.md`:

- **Workspace dependencies**: Every external dependency in every member `Cargo.toml` must use `workspace = true` (no inline version literals). `reqwest` and `percent-encoding` are banned workspace-wide (`.config/deny.toml` + `architecture.rs`).
- **Crash-safe & bounded I/O (`clippy.toml`)**:
  - Use `model::fs::read_bounded` / `model::fs::read_text` instead of `std::fs::read` / `std::fs::read_to_string`.
  - Use `model::fs::atomic_write` instead of `std::fs::write`.
  - Use `model::time::{now_ms, now_secs, now_parts, Clock}` instead of `std::time::SystemTime::now`.
  - Use `parking_lot::{Mutex, RwLock}` instead of `std::sync::{Mutex, RwLock}` (annotate genuine fail-closed panic fences or `Condvar` bridges with `#[allow(clippy::disallowed_types)]` and a rationale comment on the same, immediately preceding, or immediately following line — enforced by `architecture.rs`).
  - Keep function arity `<= 7` (`too-many-arguments-threshold = 7`, i.e. `<= 6` explicit parameters on methods since Clippy counts `&self`); group related parameters into typed request/context structs instead of adding `#[allow(clippy::too_many_arguments)]`.
- **v0.5.0 Scale-Out & Gateway SSOT Locks (`architecture.rs`)**:
  - **Bounded Fan-Out Executor**: Use `model::exec::{FanoutPool, global_fanout_pool}` instead of raw `std::thread::scope` / `std::thread::spawn` / `thread::Builder::new` on hot paths (`apps/gw-table/src/mapper/`, `crates/table/src/engine/hybrid_search/`, `crates/replication/src/{reader,sealer}/`).
  - **Pooled Peer Connection & mTLS Client Cache (`ssot_guards.rs`)**: Use `transport::AgentPool` (`peer_connections`) and `transport::DirectPeerPool` (`agent_client` / `state_client` / `table_client`) as the single peer connection cache SSOT; direct `AgentClient::with_tls` / `StateClient::with_tls` / `TableClient::with_tls` in `apps/controller/src/`, duplicate `ClientCache` in `crates/transport/src/client/table_pooled/`, and `FallbackAgentCache` in `apps/console/src/` are forbidden.
  - **Keep-Alive Raft Consensus Client (`ssot_guards.rs`)**: Use `transport::ConsensusPeerClient` for controller Raft consensus RPCs; one-shot `request_vote_once`, `consensus_heartbeat_once`, `replicate_batch_once`, and `post_single_peer_json` are permanently banned.
  - **Single Table Schema/Directory Cache & Parallel Fan-Out (`ssot_guards.rs`)**: Use `transport::PooledTableClient` as the single schema (`TableName -> TableId -> Arc<TableSchema>`) and partition directory cache plus parallel `FanoutPool` scatter-gather; duplicate `apps/gw-table` `schemas_by_name` caches and Console serial `fn scatter_query` loops are banned.
  - **Role-Only Authz & Cryptographic SSOTs (`ssot_guards.rs`)**: Use `contracts::authz` and `auth::authz` (`Authorizer` + `AuthzStore`) exclusively for IAM authorization, `model::crypto::ct_eq` for constant-time comparisons, and `model::pattern::glob_match` for glob matching; purged legacy RBAC/Mapping/`iam_policy`/`admin_claim` symbols and duplicate `fn ct_eq` / `fn glob_match` definitions are permanently banned.
  - **DIP-Clean Gateway Security Sync (`ssot_guards.rs`)**: Use `gateway_kit::security::{sync_security_state, sync_security_state_tracked}` for unified quarantine, revocation-epoch, and authz-epoch sync across `apps/gw-*`; superseded `sync_quarantine*` and duplicate per-gateway `sync_*` wrappers are permanently banned.
  - **Unified Periodic Blocking Sync Task**: Use `gateway_kit::runtime::spawn_periodic_blocking_task` for stateless gateway background security/revocation sync loops.
- **Storage Engine KV Commit & Flat-Combining SSOT Locks (`ssot_guards.rs`)**:
  - **Pure KV WAL Commits & Zero-Copy Point Reads**: Use `volume::Store::commit_kv_ops` (with `volume::KvOp`) for all pure KV writes and `volume::Snapshot::get_with` for zero-copy overlay/inline point reads; legacy aliases (`put_overlay`, `delete_overlay`, `apply_overlay_batch`, `OverlayOp`) are permanently banned across `crates/` and `apps/`.
  - **Single-Table Flat-Combining Write Batching**: Use `table::engine::write_tx::combiner::TableWriteCoordinator` (with `TableWriteTx::with_savepoint` ACID isolation) for concurrent single-table OLTP writes and deadlock-free exclusive barriers.

| Storage SSOT Domain | Canonical SSOT | Enforced Invariant |
| --- | --- | --- |
| Pure KV atomic WAL commits & zero-copy point reads | `volume::Store::commit_kv_ops`, `volume::Snapshot::get_with` | `crates/table/src/engine/write_tx/codec.rs`, `crates/pool/src/approval/table_kv.rs`, `BranchOverlayView::write_batch`, `projection::catalog::sync`, and `auto_rag::worker` route pure KV commits through `commit_kv_ops(`; legacy overlay aliases and `transaction_wait`/`begin_write_wait` in `crates/pool/src/branch/overlay/write.rs` banned (`ssot_guards.rs`) |
| Single-table flat-combining write batching & savepoint isolation | `table::engine::write_tx::combiner::TableWriteCoordinator` | 64-shard flat-combining OLTP coalescing + `TableWriteTx::with_savepoint` rollback + deadlock-free exclusive shard barriers |
- **Unsafe & Hygiene**:
  - `#![forbid(unsafe_code)]` everywhere except documented SIMD kernels in `crates/vector/src/simd/`.
  - Zero production `#[allow(dead_code)]` or `#[allow(clippy::too_many_arguments)]`.
  - Production `.rs` files must remain `<= 620` production LOC (excluding `#[cfg(test)]` blocks and the narrow SIMD kernel allowlist).
- **Console Web (`crates/dashboard/web/src/`)**:
  - Use `useLatestRequest` for async state updates and `useCopyToClipboard` for clipboard writes.
  - Route all HTTP calls through `src/lib/api`; avoid `: any` / `as any`.
  - Colors and the type scale come only from the `@theme` design tokens in `src/styles/globals.css` (`bg-surface`, `text-ink`, `bg-rail`, `text-2xs`, `fill-series-2`, ...); never use raw hex colors or `text-[Npx]` sizes in TS/TSX (enforced by `architectureHygiene.test.ts`).
  - Data loads go through `useResource` (or keep an explicit `Error | null` state) and render with `components/shared/state` (`ResourceView`, `ErrorState`, `StaleNotice`, `TableStateRow`, `EmptyState`, `Skeleton`): a failed load is a persistent inline state, never just a toast or an empty list. Secondary requests use `settle()` instead of `.catch(() => null)`; an empty `catch` must carry a comment saying why the error is ignored. Toasts remain for user-action results.
  - User-action results and system events go through `components/shared/notifications` (`notify({ tone, title, detail, action, key, persist })` or the `toast()` shorthand). It owns the bottom-right stack: floating widgets such as Pilot call `useDockFootprint` so notifications stack above or beside them, and must not add their own `fixed ... bottom-*` overlays. Failed data loads never notify; they stay inline.

## 3. Binary Magic Registry & Codec Contract Helper

1. **Magic Constants**: Never declare raw `const *_MAGIC = b"GJ..."` or `b"GAMJA..."` outside `crates/model/src/binary/magic.rs`. Add new formats to `model::binary::Magic` (compile-time uniqueness proof over `Magic::ALL`) and reference `Magic::<Variant>`.
2. **Codec Contract Tests**: Every binary codec must test its invariants with `model::binary::contract`:
   - `assert_codec_contract(&sample, encode, decode)` (or `assert_sealed_codec_contract` / `assert_unchecksummed_codec_contract`) proves:
     1. Exact round-trip equality (`decode(&encoded) == Ok(sample)`)
     2. Every truncated prefix `0..encoded.len()` fails closed with `Err(Error::Corruption(_))`
     3. Single-byte bit-flips across magic header, payload, and checksum/trailer fail closed with `Err(Error::Corruption(_))`
     4. Trailing garbage bytes fail closed with `Err(Error::Corruption(_))`
   - Pair with `assert_rejects_legacy_json(decode)` for binary-only formats so legacy JSON payloads fail closed with `Err(Error::Corruption(_))`.

## 4. Pre-PR Verification Checklist

Run these checks before opening or updating a PR:

```bash
cargo fmt --all -- --check
bash tools/ci/dag.sh
cargo clippy --locked --workspace --all-targets -- -D warnings
GAMJA_TEST_FAST_SYNC=1 cargo nextest run --config-file .config/nextest.toml --locked -p contracts --test architecture --profile fast
GAMJA_TEST_FAST_SYNC=1 cargo nextest run --config-file .config/nextest.toml --locked -p <modified-crates> --profile fast --status-level fail
```

If deployment manifests or Helm charts changed, also run `mise run check deploy`. If Console frontend code changed, run `npm --prefix crates/dashboard/web test && npm --prefix crates/dashboard/web run build`.

## 5. Structural Hard-Cut & Anti-Regression Constitution (Zero Additive Layering)

Every PR must satisfy these four non-negotiable structural laws to prevent legacy residue, capability bypasses, schema pollution, and single-shard test blindness:

1. **Law 1 — Zero Additive Layering & Zero Dual-Backend Coexistence**:
   - Any migration of a storage format, WAL, index, RPC protocol, auth flow, cache, or router **must physically delete the superseded implementation, config toggles (`bool` / `Option` / `enum *Backend`), fallback branches, and `#[serde(alias)]` shims in the same PR**.
   - Never leave transitional dual-backend switches (such as `Option<Arc<dyn Directory>>`, `WalBackend::{File, Ring}`, `LocalSlabBackend::mixed`, `coordinated_io: bool`, or `OfflinePool` exceptions).
2. **Law 2 — Type-Level Capability Sealing (Compile-Time Prevention Over Post-Hoc Grep)**:
   - Application binaries (`apps/*`, except raw microbenchmarks in `apps/bench`) and stateless adapters must never hold or mutate raw `volume::Store` handles (`.raw_store()`, `.commit_kv_ops()`, `.transaction*()`). All durable KV mutations flow exclusively through shard-scoped replicated `KvDurabilityPort` / owner ports so Raft quorum replication and Follower write-fencing cannot be bypassed.
   - `contracts::table::TablePort` exposes **only** `O(1)` / `O(log N + K)` key and index operations (`GetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, `Batch*`, `Transact*`, `Query`). Full-table `Scan` is isolated in `contracts::table::TableScanPort`, injected **exclusively** into `apps/gw-table` (user DynamoDB `Scan` API) and `apps/console` (bounded operator browser).
3. **Law 3 — Schema & Keyspace Purity (Zero `"__*"` Smuggling, Zero Global Single-Row Hot Counters, Zero Local Primitive Copies)**:
   - Never smuggle foreign record types, operational queues, or system flags under magic sentinel keys (`"__quota__"`, `"__gc__"`, `"__repo__"`, `"__meta"`, `"__cu_*"`, `"__gamja_*"`) inside another table or user metadata map; define a dedicated typed `platform_specs` schema or typed wire field. Engine validators reject `"__*"` sentinel smuggling fail-closed.
   - Write-path quota, sequence, and rate counters must be striped (`N`-way shard keys or leased reservations), never serialized onto one cluster-wide hot row.
   - Never duplicate cross-cutting primitives locally (SigV4, `%XX`/form codecs, JWKS, SCRAM, `ct_eq`, `CatchupLog`, Raft election, 2PC coordinator, `ScopedSlabWrite`); hoist to the canonical owning crate in `AGENTS.md` first.
4. **Law 4 — Multi-Shard (`K >= 4`), Restart/Failover & Exact Zero-Residual Test Invariants**:
   - Stateful integration fixtures (`gamja-agent`, `pool`, `table`, `rdb`, `branch`, `replication`) must run with **`shard_count >= 4`** (never relying on `K = 1` single-shard coincidence) and verify survival across **process restart and Primary->Follower failover**.
   - Every delete, drop, expire, abort, split, and compaction test must assert **Exact Zero Residual** (`0` orphaned KV keys in `volume::Store` and `0` leaked refcounts/extents in `CasIndex`).
