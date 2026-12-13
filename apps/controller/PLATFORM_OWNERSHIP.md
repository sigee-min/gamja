# Platform table ownership

The controller keeps name and ID reservations in the platform ID catalog.
A reservation may exist before replication starts. It neither creates a user
schema nor grants permission to serve any key. In particular, replaying a
version 1 reservation or adopting a local schema never places data.

## Initial assignment

For a fresh empty table the agent requests creation through the internal
platform ensure route. The request supplies the schema specification only.
The controller allocates the ID and proposes CreatePlatformTable with its
observed revision. Apply requires a new allocation, the same revision and
the same initial group selection used for new user partitions. It considers
committed groups in catalog order, selecting the first non-erasure quorum
group with an active primary and no sub-quorum fence. It never synthesizes
a group. Membership must be unambiguous across groups and the selected
group must prove its primary, term and quorum.
It checks the group's committed agent records using the replicated split
admission checks. A missing or ambiguous group makes placement unavailable.

The binding and epoch 1 unbounded partition enter the same Raft transaction.
The existing partition directory holds the only placement record. A retry
reads that record and does not reserve another partition. The agent must
confirm the current primary and term before installing the local schema.

## Recovery and routing

On restart or controller failover the existing snapshot loader and log replay
restore the ID index and directories independently. A linearizable lookup
joins them with the topology in one snapshot. A binding without a committed
cover remains unavailable even when only one group is currently visible.
Restore the original controller state containing the confirmed placement.
Do not infer it from a local schema, a split fence or the first agent to
retry. Clusters whose history contains only ID reservations have no automatic
backfill source.

The internal directory route accepts a platform ID only from the existing
controller and agent catalog roles. Platform clients request a directory
through the agent's service-authorized platform RPC. Both adapters use the
same half-open ranges. Promotion changes the primary and term. It preserves
the partition epoch and bounds. A range change requires the exact successor
of the current directory and a matching sealed split. An aborted target
cannot publish a range. This change initiates no split or data transfer.

The serving router checks primary identity, active term and settled local
bounds against the current directory before dispatch. The engine seal counter
advances independently of the controller epoch during acquire and release. A stale primary reports unavailable, while a moved
partition requests a directory refresh. The engine still enforces its
split fence during mutation. Controller-less embedded operation keeps its
local catalog and requires no controller.
