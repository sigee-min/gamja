# SPFresh and cold sparse cutover

Deploy the Table and RDB owners, replicas and recovery processes together.
Mixed versions are unsupported. Stop writes and index maintenance, let pending
publications finish, and take a consistent backup of the stores and slabs.
Verify a restored copy with the new binaries before switching traffic.

SPFresh directories and postings must both use version 2. Postings require
matching raw vector companions. Table directories carry a configured nlist
target and RDB directories use an unconfigured target. Cold sparse manifests
must use version 3, including the byte length and chunk count for each bucket.

Version 1 directories, embedded-vector version 1 postings, single-pointer
version 2 sparse manifests and incomplete or inconsistent records fail on
read. Opening an index does not convert or delete stored data. Old format
stamps are ignored. Normal recovery can still complete pending publications
and release retired extents.

Exercise every index, including cold buckets and postings outside typical
query probes. If a read fails, keep the original data offline and restore a
compatible backup or explicitly rebuild affected indexes from source rows
in a separate store. Compare ranked hits and scores before resuming writes.
For rollback, restore the pre-cutover backup with the matching binaries.
