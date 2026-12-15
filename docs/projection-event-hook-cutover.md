# Projection, S3 event and hook cutover

Stop writes, hook dispatch and promotions. Back up stores, snapshots and
replay logs together. Check all replicas, including standbys and offline
members, before replacing agents and controllers as one fleet.

- Every projection reservation must use the dedicated projection route key.
  A raw key can belong to another subsystem. Startup leaves it alone and
  ignores old migration markers. Normal recovery still discovers actual
  projection records on their owning shards.
- All retained S3 object events must use sealed `GJS3EV01` version 3 frames
  with an explicit owner tag. Version 2 frames fail decoding.
- Hook registrations must carry their creation revision as the incarnation.
  Check that snapshots, replayable commands, pinned events and completion
  records agree on that identity. Logs that depend on generation zero are
  incompatible. Their commands can look identical to current commands, so
  successful decoding alone cannot establish compatibility.

If any prerequisite is uncertain, keep the previous fleet and storage together.
There is no automatic conversion or purge. Do not clear progress, recreate
hooks or change grants to force startup. Before resuming traffic, verify
projection ownership, hook incarnations, completion records and the dispatch
cursor against the backup.
