# S3 approval journal cutover

Upgrade every agent in a replica group together, including offline members and
standbys. Mixed versions cannot exchange the retired descriptor replacement
and stamp RPCs. The new binary accepts only `OBJ2` descriptors with bit 30
(`DESCRIPTOR_V2`) set in the big-endian length word. A missing bit, bad digest,
invalid length or malformed descriptor stops projection. A replicated suffix
may first be decoded when the replica learns the commit after restart.

## Before replacing binaries

1. Quiesce clients, background writers and promotions. Take a consistent backup
   of all stores, journal devices and catch-up archives. Keep the old binaries
   with the backup. Record object keys, versions, sizes and content hashes for
   comparison, including keys that must remain absent.
2. On the old release, bring every replica through the same committed order
   per shard. Resolve divergent tails through ordinary replication. Drain both
   approval lanes on **each** shard through normal checkpointing. Record equal
   durable, committed and projected orders and zero pending entries on both
   lanes. A zero pending count alone can hide an unprojected suffix.
3. With writes still stopped, inspect a consistent Store snapshot per shard
   using the old release's read-only snapshot APIs. Exhaust the prefix scan for
   `b"\x80volume/shard-ov/"` across all pages and require zero keys. Each suffix
   contains the two-byte lane ID and eight-byte sequence in big-endian order.
   Check that the old journal's active slot scan is empty. A format stamp
   alone proves neither condition. Do not remove batch-head records used by
   ordinary journal truncation.
4. Inspect retained catch-up batches and any restore images that may be used
   after the cut. Check embedded S3 decisions, including shard-routed records,
   against the V2 decoder. Never reintroduce an old frame via a lagging peer,
   snapshot or archive. If a store, lane or archive cannot be verified, or
   any check fails, stop the upgrade. Preserve the originals and resolve the
   discrepancy on the old release. Never edit proofs, clear keys or force
   checkpoint cursors.

## Restart and validation

Stop the old group and deploy the new release to all members before resuming
replication. Startup and promotion perform no descriptor conversion or cleanup
of historical data. Verify equal committed orders and compare the recorded
inventory and object bytes on every replica. Exercise a PUT, overwrite and
delete on each shard, fence the reads, promote a follower and restart. Verify
the last written bytes and absence of deleted keys before reopening traffic.
If recovery fails, keep traffic stopped and restore the complete coordinated
backup with its matching binaries. Do not roll an individual peer back.
