# Platform table cutover

Stop writers and coordinate the controller, agents and service binaries in one maintenance window. Before rollout, verify every shard against the platform table specifications of the target release. Retain a verified backup. Do not mix releases or start the new binaries on a store with unfinished schema changes, staged rows or outstanding release records from the retired engine.

An absent table is created atomically. An existing table must match its name, service, keys, indexes, TTL and default throughput, with no stream specification. Creation time, table ID and revision metadata are preserved. A mismatch returns a conflict and leaves the existing table and its rows untouched. Restarting does not repair or convert data.

Incompatible inputs include transaction decisions missing the pending index, function aliases missing the target index, and SQS queues or move tasks using older keys or ARN indexes. If any store is incompatible, stop the rollout. Resolve unfinished work using the originating release and supply compatible data before cutover. This release provides no automatic rewrite, deletion or checkpoint recovery.
