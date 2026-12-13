# TOAST ownership and recovery

A slab ID records where bytes were written. It cannot tell which replica
later pinned them. Two references can have the same pointer even after
replay. Never choose a pin to release using placement, current leadership,
stripe visibility, a content hash, or a CAS count.

## What to retain

Keep each shard's approved acquisition ledger, pending-row index and row
versions together with each replica's MetaWal and checkpoint. A version 2
GJRDT1 row seals the operation ID (including its shard), original owner key
digest and preparation term. The position in the pointer table supplies the
ordinal. Each occurrence has its own acquisition token, even for repeated
chunks. Moving a frame into main or overlay history preserves those tokens.
An independent copy prepares new pins and publishes a new incarnation.

Each replica that applies an acquisition writes the original pointer and
token with the local increment. A checkpoint retains these local markers
and each settled acquisition paired with its release item. Relocation can
change the current CAS location without changing the marker. Never copy another replica's counts to rebuild
a missing marker.

## Recovery decisions

1. Bring the shard through normal approval replay and catch-up. The current
   writable authority resolves leftover transaction preparations on first
   acquisition access. A prepared or acquired row receipt still indexed as
   pending is conditionally abandoned. Publication removes the index entry
   with the committed receipt and row. A stale cancellation cannot undo it.
   Generic long-lived preparations are outside this sweep.
2. A prepare definitively abandoned before acquisition writes an absence
   fence. Absence of a marker alone is unknown. On missing or conflicting
   evidence, keep the source and pending obligation and restore the owning
   shard and local WAL from a consistent recovery point before retrying.
3. Retry an interrupted retirement with the same release item and original
   acquisition. Approval records the retirement with the guarded KV edits.
   Local settlement records the acquisition and release item together
   with the one allowed decrement in a single WAL frame. Independent
   tokens alone cannot establish a match. A swapped item or missing
   binding stops replay of that release. Replay checks every receipt even
   if the volume already contains the approval origin. An unresolved item must remain pending.
   Keep terminal receipts and markers to fence late replay.

## Legacy rows and DDL

Version 1 inline rows remain usable. Version 1 TOAST rows in live data,
overlays and either history retain readable pointers but contain no unique
owner proof. There is no automatic backfill. If reclamation reports
`legacy TOAST has no provable acquisition`, stop destructive maintenance on
the affected data. Preserve the row, history, pins and logs. Restore a
consistent backup with verified binding evidence if available. Otherwise
export readable values into fresh rows with new acquisitions and retain the
original data pending an explicit operator recovery decision. Rewriting a
pointer or guessing an owner can destroy unrelated data.

Version 3 identifies rows created by single-owner embedded adapters without
a replica namespace. Pointer-only reclaim is limited to those adapters.
Existing DDL paths that cannot transfer a bound reference to a durable
intent check all affected pages before changing rows or indexes. Branch
deletion checks both overlay spaces and the history that would become
eligible after unpinning. Explicit unpin checks every mounted shard before
removing any pin. These checks hold the store commit locks through cleanup.
Acquisition-aware DDL drain and release-intent admission remain in #1598.
