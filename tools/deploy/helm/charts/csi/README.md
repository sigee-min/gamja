# Gamja Block CSI

This chart installs `block.gamja.io`, the controller, the Linux worker plugin,
and a `gamja-block` StorageClass. Applications request a raw Block PVC. Two
independent Gamja Block owners store the stripes. Each worker sends I/O directly
to those owners using the route and writer generation issued by the controller.

## Prepare the storage owners and workers

1. Prepare at least two independent Gamja Storage Agents (`gamja-agent:7000`) with
   SPIFFE mTLS enabled (enrolled via `gamja-controller` or static PKI).
   Each agent needs a distinct block shard number (`[block] shard = <n>`), an mTLS
   endpoint with a matching IP SAN for Linux kTLS (`apps/csi/drivers/block/connect.c`), and
   trust for `PeerRole::CsiController` and `PeerRole::CsiNode` certificates.
2. On eligible Linux workers, load the module from `apps/csi/drivers/block` with kTLS
   enabled and verify `/dev/gamja-block-control`. Place the worker's own
   `tls.crt` (`spiffe://gamja.local/role/csi-node/id/<worker>`), `tls.key`, and
   cluster `ca.crt` in `/etc/gamja-csi`. Use a different leaf certificate per worker.
   Give the node DaemonSet permission for a privileged container and bidirectional
   kubelet mount propagation.
3. Enable Kubernetes Projected ServiceAccount enrollment (`audience: gamja-enroll`)
   on `gamja-controller` so the CSI controller auto-enrolls a `PeerRole::CsiController`
   SPIFFE mTLS certificate and persists CSI metadata durably in `_gamja.csi.*` platform tables.

Example storage agent configuration for one existing Pool:

```toml
node_id = "gamja-agent-1"
devices = ["/data/pool.img"]
rpc_bind = "10.0.10.11:7000"
tls_dir = "/run/gamja/pki"

[block]
shard = 1
```

Set a distinct shard and endpoint in the second agent. Read the physical Pool UUID
with `gamja storage inspect-devices <agent.toml>` while that Pool is offline.
Use separate capacity budgets for the owners, leaving space for metadata and COW
rewrites.

The Node plugin uses the Linux kernel block driver (`/dev/gamja-block-control`
and `/dev/gamja{minor}`) exclusively. The Node pod runs on the worker network
for its kTLS owner sockets and validates the existing grant before adopting a
staged kernel device. If kernel control or kTLS is unavailable, staging fails
closed and returns the error to Kubernetes. Authentication and owner errors are
returned to Kubernetes.

## Install

Install this chart by itself for a CSI-only release. To include it with the
storage cluster, enable [`csi` in the root chart](../../README.md)
and nest the settings below under that key.

Build and publish the CSI image:

```sh
docker build -f tools/deploy/docker/csi/Dockerfile -t registry.example.com/gamja-csi:release .
```

Set `controller.clusterId` and `controller.controllerSeeds` in release values. The
CSI controller is stateless on Kubernetes — it enrolls via Projected ServiceAccount
tokens (`audience: gamja-enroll`), discovers active Block owners dynamically from
`gamja-controller`, and stores volume/snapshot state in `_gamja.csi.*` platform
tables with zero local PVC.

```yaml
image:
  repository: registry.example.com/gamja-csi
  tag: release
controller:
  clusterId: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
  controllerSeeds:
    - "https://gamja-controller.gamja-control.svc.cluster.local:7443"
node:
  selector:
    storage.gamja.io/gamja-block: "true"
```

Apply that label to the prepared workers before installing with this example.

```sh
helm upgrade --install gamja-csi ./tools/deploy/helm/charts/csi \
  -n storage --create-namespace -f block-values.yaml
```

The chart installs one stateless controller Deployment and one node plugin DaemonSet on
each selected worker. The StorageClass binds after a Pod is scheduled. This chart
discovers storage owners via `gamja-controller`; it can run in a separate namespace from them.

## Move one lane of an attached volume

Online lane relocation moves one stripe lane between COW Block owners. Add the exact successor to the
controller owner list and configure the source's relocation target under
`[block.relocation_target]` for an embedded owner or `[rpc.relocation_target]`
for a standalone owner. Preserve the controller ledger when updating its owner
list. Use the same relocation request throughout. Its TOML has a unique 32-digit hex
`id`, an `[intent]` with the current CSI node identity and writer generation,
and `[intent.change]` with the volume handle and exact source and destination
routes.

Run the following from the `csi` containers. These commands use the existing
private Unix sockets while Controller and Node keep serving.

| Container | Command |
| --- | --- |
| Controller | `gamja-csi relocate-lane /socket/csi.sock prepare request.toml` |
| Controller, optional | `gamja-csi relocate-lane /socket/csi.sock catch-up request.toml` |
| Node holding the device | `gamja-csi relocate-lane /plugin/csi.sock hold request.toml > held.json` |
| Controller | `gamja-csi relocate-lane /socket/csi.sock cut-over held.json > grant.json` |
| Node holding the device | `gamja-csi relocate-lane /plugin/csi.sock resume request.toml grant.json > resumed.json` |
| Controller | `gamja-csi relocate-lane /socket/csi.sock complete resumed.json` |

Transfer the generated receipt and grant files between the stated containers.
The Controller reserves destination capacity during `prepare` and blocks ordinary
attachment changes until `complete`. A retry of `cut-over` with the same hold
receipt recovers a partial cutover or returns the same published grant. Continue
with the same request after an interruption.

## Automatic recovery after worker power loss

Enable `failover` for workers with a Redfish management endpoint reachable from
the controller independently of the worker OS. Create a Secret in the release
namespace with `ca.crt` for the HTTPS endpoints and the configured username and
password keys. Use Redfish accounts with read access to their ComputerSystem
resources. Keep the controller and its ledger available when a worker goes down.

```yaml
failover:
  enabled: true
  pollSeconds: 2
  redfishSecret: gamja-redfish
  nodes:
    - name: worker-a
      nodeUid: "1d78cc2e-83c7-469d-98be-5aadea2614be"
      systemUuid: "c5fda95c-dd3f-451a-865d-777e7a0285e8"
      redfishUrl: https://bmc-worker-a.example.com/redfish/v1/Systems/1
      usernameKey: worker-a-user
      passwordKey: worker-a-password
```

Read the Node UID with `kubectl get node worker-a -o jsonpath='{.metadata.uid}'`.
Use the `UUID` reported by that worker's Redfish ComputerSystem. Update the
mapping after replacing a Kubernetes Node or its hardware.

For a worker with a Block CSI attachment, two fresh HTTPS reads must
report `PowerState: Off` for the expected system before the controller adds the
Kubernetes out-of-service taint. `NotReady`, an unknown power state, and an
unreachable management endpoint leave the attachment in place. The CSI
controller checks power again before abnormal detach, then waits for both
owners to durably revoke the old writer generation before granting its
successor. The workload controller must schedule a replacement using the
same PVC. Operators clear the out-of-service taint after the failed worker
has recovered and is safe to use again.

The delay before the second Redfish check defaults to `pollSeconds`.
Set `failover.powerConfirmMillis` separately when the power endpoint's
freshness supports a shorter confirmation interval. For example, `250`
checks again after 250 ms without increasing normal Redfish polling.

### Skip the PodGC wait for selected workloads

Set `failover.fastPodRecoveryNamespaces` to the existing namespaces in which
the CSI controller may finish eviction, and put the label
`storage.gamja.io/fast-failover: "true"` on the workload's Pod template.
Use a workload controller such as a StatefulSet to create the replacement.

The accelerator only handles Pods that Kubernetes has already marked for
deletion on the failed node. While an opted-in Pod is waiting to enter
termination, the CSI controller checks again within a short, bounded window
after confirming power loss. Every PVC must be bound to a Gamja raw Block PV.
ConfigMap, Secret, projected, downward API and emptyDir volumes are supported
alongside those PVCs. The controller checks the pinned Node UID, taint and
Redfish power immediately before submitting a zero-grace Pod deletion with
UID and resource-version preconditions. Native Pod finalizers and the normal
CSI detach and two-owner writer fence still apply. Kubernetes can then create
the replacement while the old Node's Ready condition still shows True.

### Shorten the replacement worker's volume status wait

Kubelet reports the volume in `Node.status.volumesInUse` before staging it.
The default 10-second node status computation period can delay this step
after Kubernetes confirms the attachment. On eligible Block CSI worker
pools you manage, install
[`worker/90-gamja-block-recovery.conf`](worker/90-gamja-block-recovery.conf)
in the kubelet's existing `--config-dir`, or set those fields in the
provider's kubelet configuration. Roll out the change through the worker
pool's normal kubelet restart or replacement procedure. Helm ships this
file with the chart for node provisioning.

The drop-in computes status every second and retains the stock five-minute
report interval for unchanged status. Keep your existing report interval
if it differs from the stock default. This raises kubelet status computation
frequency on those workers. Node leases and the CSI power and writer checks
continue to use their existing settings. Verify the effective worker profile
with `kubectl get --raw /api/v1/nodes/<worker>/proxy/configz`.

The CSI controller logs power confirmation, taint publication, each owner
revocation and writer grant. These timestamps distinguish power detection,
Kubernetes detach and owner fencing during recovery.

## Request a raw block device

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: gamja-data
spec:
  storageClassName: gamja-block
  volumeMode: Block
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 1Gi
```

In the consuming Pod, map the claim by device path:

```yaml
spec:
  containers:
    - name: application
      image: my-raw-block-application:release
      volumeDevices:
        - name: data
          devicePath: /dev/gamja-data
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: gamja-data
```

Use an application that accepts a raw device, and align direct I/O to 4 KiB.
Controller reservations, writer generation changes and owner fences persist across
controller restarts. `Retain` is the default reclaim policy. When explicitly using
`Delete`, the controller fences the volume and removes its COW sector records
before releasing the reservation.

The worker kernel driver uses bounded queues per device and continues I/O while
the CSI Node is stopped. On restart the Node adopts the exact staged grant. The
CSI driver supports single-node writer access and raw Block.

### Move a mounted kernel volume

The maintenance commands use an intent TOML with the current CSI `node` and
`generation`, and a `[change]` table containing `volume`, `[change.source]`, and
`[change.destination]`. The route tables carry the same fields as the configured
owners. The destination must be configured with the same shard and its successor
epoch. Stop CSI Node on the attached worker and stop the CSI controller before
opening their respective state with the maintenance commands. Keep the workload
Pod and PVC attached.

1. Run `gamja-csi hold-relocation <node.toml> <intent.toml>` on the attached worker. This
   freezes the device queue and flushes all active owners.
2. Run `gamja-csi fence-relocation <controller.toml> <intent.toml>` against the controller
   ledger. Once fencing succeeds, migrate the fenced shard data to the destination
   Pool before cutover (for live single-lane moves between running `gamja-agent`
   owners without stopping the CSI pods, prefer `gamja-csi relocate-lane` above).
3. Start the owners and capture the JSON from
   `gamja-csi publish-live-relocation <controller.toml> <intent.toml>`. The controller
   verifies the destination proof, publishes the new route, and grants the same
   worker the next writer generation.
4. Run `gamja-csi resume-relocation <node.toml> <intent.toml> <grant.json>` on the worker.
   The worker records the successor, replaces the paused device's connections,
   and resumes the same device. Use the new grant for the existing
   VolumeAttachment's `gamja.grant` attachment metadata before restoring the
   CSI controller and Node.

Retry a failed step with the same intent. The controller persists the fencing
phase and the worker persists its pending grant. During this maintenance path
the copy runs with the volume queue paused. The workload keeps its PVC and open
device across the transition.
