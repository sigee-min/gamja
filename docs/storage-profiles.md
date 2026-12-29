# Storage Profiles & Cold Tiering

Gamja enforces disk-class storage profiles end-to-end across foreground object writes, copies, multipart compositions, physical ILM transitions to Cold, repair, rebalance, and compaction using the validated per-disk inventory (`DiskInventoryRecord` / `MicroStoreDiskSettings`) and one typed, revisioned profile authority in the controller ops store.

Treat a disk restored from an older image as a replacement and format it anew before joining, because rollback can reuse slab generations and erase votes.

## Core Guarantees

- **Strict class selection**: `disk_class` is matched as a required label (`disk_class=<value>`), never a media preference.
- **Cold lane isolation**: Dedicated `tier_role = "cold"` disks are excluded from default hot/hybrid placement, metadata, and quorum lanes.
- **No silent degradation**: A requested minimum factor, scheme, write quorum, or distinct node count never silently degrades to `Single` or a weaker policy on multi-node deployments.
- **Bucket-incarnation binding**: Default bucket profiles bind to a verified bucket incarnation (`<dataset_id>:<revision>` + `owner_generation`), never a reusable bucket name alone. Deleting and recreating a bucket with the same name never inherits the previous incarnation's profile.
- **Per-version immutability**: Every admitted object version resolves its profile once and persists `ObjectMeta.storage_profile` (profile ID, revision, disk class, tier role, coding, write quorum, physical disk IDs, shard nodes/replicas, slab IDs, and verified BLAKE3 checksum).
- **Physical ILM transitions**: `TransitionCold` copies exact bytes for the source version to a dedicated slab on the destination profile, reads back and verifies the BLAKE3 checksum and placement targets, and atomically compare-and-publishes (`ObjectCondition::Version`). Success is counted only after durable publication. Historical marker-only state is unverified and never suppresses real relocation.

## Durability at ACK & Physical vs Usable Capacity

Measured on 4 KiB-aligned slab stripes (excluding small metadata/WAL overhead):

| Profile | Coding | Write Quorum (`q`) | Simultaneous Node Losses Tolerated at ACK | Distinct Eligible Hosts Required | Physical / Usable Capacity |
| --- | --- | --- | --- | --- | --- |
| `hot-rf3` | `RS(1, 2)` (3 full copies) | `2` (or `3`) | `1` at `q=2` (`2` at `q=3`) | `3` | `3.00x` |
| `warm-ec21` | `RS(2, 1)` | `3` | `1` at `q=3` | `3` | `1.50x` |
| `cold-rf1` (explicit ack) | `Single` (1 copy) | `1` | **`0`** (no redundancy) | `1` | `1.00x` |
| `adaptive` | Auto (`RS(2,1)` / `RS(4,2)` / `RS(8,2)` / `LRC(12,2,2)`) | `k + f` | `f` (`>= 1` on multi-node) | `>= 2` on HA | `1.25x–2.00x` |

> **Warning (Cold RF1 Risk)**
>
> RF1 stores a single unmirrored copy on one disk/node; a disk or node failure can make data unavailable or permanently lost; RF1 is not a backup.
>
> RF1 is allowed **only** for `tier_role = "cold"` payloads with explicit acknowledgement (`rf1_risk_ack.acknowledged = true` and `accepted_by`). It is never inferred from age, scarcity, or cluster degradation.

## Runnable Example (CLI)

```sh
# 1. Inspect disk-class profiles currently registered in controller ops state
gamja storage-profile list

# 2. Create an HA RF3 hot profile bound to nvme-hot disks
gamja storage-profile set hot-rf3 \
  --class nvme-hot \
  --tier hot \
  --protection rf3 \
  --expected-revision 0

# 3. Create an HA EC 2+1 warm/cold profile bound to hdd-cold disks
gamja storage-profile set cold-ec21 \
  --class hdd-cold \
  --tier cold \
  --protection rs2+1 \
  --expected-revision 0

# 4. Create an explicitly acknowledged Cold RF1 profile (opt-in only)
gamja storage-profile set cold-rf1 \
  --class hdd-cold \
  --tier cold \
  --protection rf1 \
  --ack-rf1-risk \
  --accepted-by ops@example.com \
  --expected-revision 0

# 5. Bind a verified bucket incarnation (replace dataset:rev with live bucket instance ID)
gamja storage-profile bind \
  --bucket logs \
  --incarnation 7:42 \
  --dataset-id 7 \
  --owner-generation 1 \
  --profile hot-rf3 \
  --profile-revision 1 \
  --expected-binding-revision 0

# 6. Configure an age-triggered ILM transition to an explicit Cold destination profile
gamja ilm set logs-to-cold \
  --dataset logs \
  --rule r1:archive/:cold=30@cold-ec21@1
```

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| `unknown or unavailable disk_class` | No healthy registered disk reports `disk_class` matching the profile's required label. | Verify `[[storage.microstore_disks]]` on each agent and confirm heartbeat inventory via controller topology snapshot. |
| `requires N distinct eligible nodes` | Fewer than `N` healthy distinct physical hosts satisfy the class, tier, and free-capacity requirements (same-host extra disks do not count as distinct hosts). | Add healthy eligible nodes or expand disk capacity; do not attempt to satisfy HA with pseudo-replicas on one host. |
| `Cold RF1 requires explicit rf1_risk_ack` | Attempted RF1 without `tier_role = "cold"` or without `acknowledged = true` and `accepted_by`. | Choose RF3/EC for durable workloads, or explicitly acknowledge the single-node loss risk for Cold payloads only. |
| `age-only ILM TransitionCold rule has no explicit non-RF1 Cold destination` | Rule omitted `target_profile_id`, bucket is not bound to a non-RF1 Cold profile, and no non-RF1 `default-cold` profile exists. | Pass `@<profile-id>@<rev>` in the ILM rule or bind an explicit non-RF1 Cold profile. RF1 is never inferred. |
| `stale storage profile revision` | Concurrent update changed the profile revision since your read. | Re-read with `gamja storage-profile get <id>` and retry with the current `expected_revision`. |
| `storage profile ... is referenced by bucket binding / ILM policy` | Cannot delete a profile still referenced by active bindings or lifecycle rules. | Rebind buckets / update ILM rules to a replacement profile before deleting. |
| Cold RF1 object returns I/O or unavailable error after node removal | Sole host holding the RF1 copy is down or removed. Expected fail-closed behavior with no silent reroute or false recovery. | Restore the original node/disk if intact; otherwise recover from external backups. |

## Verification Scope

- In-process and multi-agent integration harnesses verify mixed 4-node inventories (including an unlike extra disk), distinct hosts, per-disk byte deltas, checksum reads after reopen (RF3, EC 2+1, acknowledged Cold RF1), marker-only false-success rejection, interruption/recovery at all three fault points (`DuringCopy`, `AfterVerification`, `AfterPublicationBeforeCleanup`), validation rejections, and node removal behavior.

### Kubernetes pilot

For a new three-node cluster, [provision the ensemble PKI before starting the controllers](../tools/deploy/controller/README.md#install-from-ghcr-oci-registry-3-node-quorum-ha). The chart enables the daemon by default. Verify claim bindings, mounts and disk identities before starting the data plane.

- **Existing installation** — Verify the original volumes and expected pool IDs, including after a startup refusal. Never initialize a target that held data. Before upgrading, [back up and verify every member](../tools/deploy/helm/README.md#before-upgrading-existing-storage).
- **New installation** — Initialize only deliberately selected blank storage after the operator explicitly acknowledges data destruction. Keep the daemon disabled until preparation succeeds.
  - For a [homogeneous installation](../tools/deploy/helm/README.md#3-install-from-ghcr-oci-registry), wait for the one-off Job to succeed, then disable `formatJob` before starting workloads.
  - For an [explicit topology](../tools/deploy/helm/README.md#27-initializing-storage-for-an-explicit-topology), follow the manual per-claim procedure.

After startup, check StatefulSet and PVC scheduling in the release namespace before testing multi-pod drains (shown for `storage`).

```sh
kubectl -n storage get gamjastoragetopologies,statefulsets,pvc,pods -o wide
gamja storage-profile list
```

## Replacing a voting disk

Every agent starts as a follower. A configured primary, a manual promotion and a controller election all need a current majority on every lane and a committed entry in the new term before serving clients. A pair needs both members. If a majority is unavailable, preserve the original devices and restore connectivity before proceeding.

For a planned replacement, keep both the outgoing voter and its replacement reachable. Use a fresh store and a distinct replica ID for the replacement. Configure the existing voters and the learner as Tier 1 endpoints and give the learner the follower role. Set the same request on the participating agents, substituting the replica IDs from your deployment.

```toml
[replication.membership]
action = "replace"
retiring = "00000000000000000000000000000002"
learner = "00000000000000000000000000000003"
```

The learner takes a checkpoint and catches up with later decisions. It must prove its assigned bodies before joining the vote. While the two voter sets overlap, elections and writes need a majority of each. If either majority is lost, restore the missing members. Keep the original devices until every lane has applied the final configuration. Then remove the outgoing endpoint and the membership request.

To withdraw a learner before any lane enters joint membership, use `action = "withdraw"` with the same `learner` and omit `retiring`. Once a lane enters joint membership, finish the replacement.

A replacement needs at least as many disks as the retiring member. The group pairs their disk IDs in sorted order and records the destination of each historical disk ID. Use fresh member and disk IDs. Each member can list up to 64 disks. The group can retain up to 64 historical disk IDs. Enrollment checks that both the joint and final configurations fit the 3,800-byte record limit.

In a three-member group with equally sized inventories, one disk per member permits 64 replacements. Four disks permit 16 replacements and eight disks permit eight. An inventory change can change the remaining capacity.

To add a disk to an existing member, provision the corresponding lanes on the participating agents and submit its disk ID. A device with multiple shard targets needs one registration per target. Keep each request until every lane records the addition. Placement excludes that target until all lanes agree on its store. Finish registration before replacing the member. Removing a single disk requires relocation.

```toml
[replication.membership]
action = "add_disk"
member = "00000000000000000000000000000002"
disk = "00000000000000000000000000000005"
```
