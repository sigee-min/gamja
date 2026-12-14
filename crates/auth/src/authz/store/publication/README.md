# Same-instance S3 policy publication

## Before the barrier

On the pre-barrier baseline eb49fc54e two gateways have independent authorization epoch trackers.
A policy commit advances the writer's local resource epoch. A reader that
already cached an effective set for that bucket instance can continue to
use it while its tracker is unchanged. After the reader observes an epoch
advance, its next cached evaluation selects a different key. A live control
check reads authoritative epochs and can advance the tracker before the
next background sync. Restart loses the in-memory effective sets.

The gateway schedules a one-second security tick. Failed stages do not
refresh the last complete sync timestamp. The configured staleness check
remains in place. Neither the tick nor that check bounds propagation from
the time a particular policy write commits.

## Publication

An active bucket owner carries session and admission identifiers. Its
exact conditional write serializes fills with publication. The policy
store still assigns the revision. Zero denotes absence during a drain.
A cold admission registers before loading policy. Effective keys include
the admission, policy revision and admitted instance. During evaluation
a local reference pins the grant. An acknowledgement requires exclusive
access to the slot and no outstanding evaluation references.

When other holders remain, the writer records a closed owner and returns
a retryable error. Policy and epoch stay unchanged. Gateway security sync
examines holders even without epoch advancement. The gateway can release
its own idle registrations and acknowledge a drain. Release rotates the owner
nonce so restoring the same holder set cannot revive an old registration
preimage. A disconnected holder
cannot be released by a successor. Restart creates a distinct session
with no grants. Without acknowledgement or independent proof, a permanently
lost session can block publication indefinitely.

An authorized retry, including one on another writer, verifies the owner
and policy again. The three existing conditional writes publish the new
owner incarnation, policy change and epoch together. No stale prepared
write may reuse the old owner preimage. Retirement of the bucket itself
uses the catalog lifecycle fence. A recreated instance cannot reuse an
old effective set.

## Local measurements

The initial four-test run of `GAMJA_TEST_FAST_SYNC=1 cargo test --locked -p auth --lib
authz::store::publication::tests:: -- --nocapture --test-threads=2`
used two independent authorities and a shared CountingMemTable. The
partition was modeled by withholding reader synchronization. A fresh
authority took over the writer role. This measures in-process table calls
and elapsed times, without network or durable replication latency.

| Operation | Reads | Transactions | Observed elapsed |
| --- | ---: | ---: | ---: |
| Two cold fills, two registered holders | 6 | 2 | |
| Warm hits | 0 | 0 | |
| Blocked replacement, one remaining holder | 2 | 1 | 228.500 µs |
| Successor retry after acknowledgement, zero holders | 4 | 1 | 224.542 µs |

These are individual observations. They exclude time between attempts and
provide no latency or propagation guarantee.

## Stack policy writes

The S3 adapter reads the settled owner and policy through the same planning
snapshot for each key. The agent resolves existing schemas without
provisioning or migration. The authorization store checks the actor, bucket
instance, creation token and expected policy revision. It returns one of
three results.

* With holders, a close carries a single conditional owner put. The agent
  checks the resource table and bucket identity. The existing deadline-bound
  transaction checks the deployment header etag and applies that exact owner
  CAS. A lease change or a concurrent publication invalidates the header
  condition. Neither the header nor a success receipt is written.
* A persisted close with outstanding holders returns a retryable failure
  without a second close. An ambiguous transaction result triggers a fresh
  settled read, including the lease and receipt, before the agent reports a
  drain. A failed read cannot certify a close.
* Without holders, the fresh plan contains the conditional owner, policy
  and epoch actions. The agent publishes them through the existing
  participant and receipt protocol. A closed owner prevents admission
  between the last acknowledgement and the commit. On the open fast path,
  a racing fill changes the owner preimage and defeats the final CAS.

Receipt lookup and completed replay repeat authorization and skip planning.
Replanning after a drain repeats all checks. A retry does not carry forward
an authorization decision or a prepared write from before the close.

## Replicated storage measurements

A local run of `GAMJA_TEST_FAST_SYNC=1 cargo test --locked -p gamja-agent
--lib decision::publication::bucket::policy:: -- --nocapture --test-threads=2`
used two four-shard nodes with a quorum coordinator and replica appliers.
The agent fixture supplies opaque owner values through the typed policy
port. The real S3 adapter and authorization store are exercised separately
in `crates/s3/tests/http/policy_incarnation.rs`.

The owner close took 129.586 ms. After primary step-down and promotion,
the successor still observed the pending holder. After acknowledgement,
the final publication took 295.925 ms. The measurements exclude the gap
between attempts, including leadership transfer. Another test promotes
after the commit decision and before any participant acknowledgement,
recovers delivery and verifies receipt replay. These observations provide
no upper bound on write latency, drain time or propagation.
