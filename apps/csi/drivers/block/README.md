# Gamja Linux Block Path

`apps/csi/src/kernel_map.rs` encodes the controller-published `PublishGrant` into a kernel map. Authority over volume layout, writer generation, and shard epochs resides with the controller and owners. `map.c` validates the map and computes the stripe shift and lane shift. When splitting a request, a single map is pinned; the logical offset is mapped to a lane via shift and mask first to obtain that lane's owner and local byte offset. The lane array order is part of the placement output and is independent of shard ID order.

| Region | Length | Layout |
| --- | ---: | --- |
| Header | 88 B | magic 8 B, version 2 B, reserved 2 B, lane count 2 B, reserved 2 B, map epoch 8 B, attachment generation 8 B, volume bytes 8 B, stripe bytes 8 B, volume ID 16 B, writer ID 16 B, max transfer 4 B, reserved 4 B |
| Lane | 56 B | shard ID 4 B, port 2 B, IP family 1 B, reserved 1 B, owner epoch 8 B, IP 16 B, Pool ID 16 B, IPv6 scope 4 B, IPv6 flowinfo 4 B |

Integers are little-endian and IPs are in network byte order (IPv4 uses the first 4 B). Version 1 supports power-of-two lane counts from 2 to 64. Reserved fields are zero, and the map epoch equals the sum of lane epochs under the current publishing rule. `map_slot.c` publishes maps via RCU while preserving map references held by in-flight requests. Subsequent maps must keep the same layout and writer; individual lane epoch regressions and endpoint changes without an epoch bump are rejected. Reattaching after halting the queue requires a higher attachment generation.

Before publishing a subsequent map, the caller must quiesce the affected queue scope to drain in-flight I/O and separately verify persistent writer fencing on the previous owner. Full-map reattachment halts the volume queue, whereas single-shard relocation halts only the migrating lane.

`device.c` uses 32 `blk-mq` request tags shared across all disks on a worker and sends `READ`, `WRITE`, and `FLUSH` over authenticated owner sockets. Each disk shares a `128 KiB` buffer: two `<= 64 KiB` requests targeting different lanes run in parallel using half of the buffer each, while larger requests use the entire buffer. Requests on the same lane preserve submission order. A full `FLUSH` drains prior requests and must complete across all active lanes. If sending a `WRITE` payload fails before its outcome is confirmed, or if the owner returns `OutcomeUnknown`, that lane is blocked for the current volume grant. A blocked lane fails subsequent I/O and `FLUSH` requests while independent requests on other lanes continue. When reattaching the same kernel device, state is reset only after a grant with a higher attachment generation passes owner `FLUSH` verification.
Idle sockets are kept alive via `LIMIT` requests to the existing owner. `control.c` validates and retains kTLS sockets handed off by a privileged management process. TLS handshake and authentication must be completed by the management process prior to socket handoff. The connection helper sets `TCP_NODELAY` so trailing TLS fragments of a `WRITE` do not wait for delayed ACKs on preceding fragments.
[Linux TLS handshake](https://docs.kernel.org/networking/tls-handshake.html) · [Linux blk-mq](https://docs.kernel.org/block/blk-mq.html)

When replacing a worker's writer authority, halt the volume queue, persistently fence the previous writer, and then pass the new attachment generation together with the owner sockets.

When relocating a shard under the same writer, halt the target lane with `hold-lane`. Requests already admitted to that lane before the halt complete, and `FLUSH` is verified on the previous owner. Requests admitted after the halt wait in the queue and use the current map at execution time. Full `FLUSH` operations admitted before the halt execute in their existing order, and ordering constraints for new full `FLUSH` operations or requests spanning the migrating lane are preserved.

After fencing the previous owner and activating the same writer on the new owner, pass the single lane's epoch and authenticated socket with `rebind-lane`, then resume it with `resume-lane`. A successful rebind keeps the sockets and attachment generation of all other lanes intact; on failure, the target lane remains halted.

The CSI Node records a migrating lane in the volume record via `hold-lane-relocation` and can subsequently supply a follow-up grant with the same writer generation to `resume-relocation`. If the kernel map was replaced first while the node record still points to an older map, the node verifies the matching follow-up map before updating its record and resuming the queue.

In Kubernetes, socket network paths must outlive the CSI Pod. In testing, the CSI Node ran on the host worker network; sockets connected on a Pod network could not reach the owner once the Pod was deleted even though the kernel retained the reference.

CSI uses the Linux kernel block path (`/dev/gamja-block-control`, `/dev/gamja{minor}`) exclusively and fails closed if the kernel control device or kTLS is unavailable. `gamja-kernel-attach` in the deployment image sets up the kernel attachment. On CSI Node restart, it verifies the kernel's volume, writer, generation, and route together with the stored device number to take over the same device. Detachment also proceeds only when the current kernel map matches the stored grant.

On real Kubernetes PVCs, we verified `WRITE`/`FLUSH` on the same device after CSI Node termination as well as reattachment to another worker. During shard relocation with the volume queue halted, open devices and acknowledged data were preserved and the previous writer was fenced.

`tests::kernel_decoder_matches_published_placement_and_relocated_lane` compiles `apps/csi/drivers/block/tests/map_check.c` against `map.c` to validate the C address calculator against maps published from Rust. Kernel map replacement, pin preservation, and `WRITE`/`FLUSH` lane blocking with grant replacement were verified with the test module loaded on an isolated Linux arm64 6.8.0-117 worker.

## Request Latency Diagnostics

`gamja_block:gamja_block_request` records a single request's queue wait, workqueue scheduling, execution, and completion-prep timestamps. `gamja_block:gamja_block_owner_rpc` records the sequence number, Pool ID, epoch, elapsed duration, and `x-gamja-io-trace` value returned by the owner for each shard RPC under the same request ID. Multi-stripe requests and multi-lane `FLUSH` operations may emit multiple RPC records.

Both events are disabled by default. A trace ID is issued only for requests where tracing is enabled, and response IDs are parsed only when the owner RPC event is active. Missing, duplicated, or malformed IDs leave request success/failure unchanged and record a diagnostic ID of `0`.

Enabling both events in an isolated `tracefs` instance with a `snapshot:1 if elapsed_ns > 50000000` trigger on the request event preserves the ring buffer leading up to the first request exceeding `50 ms`, allowing correlation between kernel monotonic timestamps and Pool owner logs captured in the same window. Logs from before and after an owner restart must be separated per process.
