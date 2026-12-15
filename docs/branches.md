# Stack branches

Use the data edge URL and the same AWS credentials and region you use for signed requests to the cluster. A stack records one consistent cut across its members. Upgrade the entire fleet together before using [qualified GJBR02 branch records](../apps/website/content/docs/branching-time-travel.mdx). The caller needs the branch action and the corresponding data permissions for each member.

```sh
edge=https://data.example.org
gamja branch create trial --include s3:photos table:orders rdb:postgres --addr "$edge"
gamja branch list --prefix tri --addr "$edge"
gamja branch get trial --addr "$edge"
```

Create prints the state, completed step count and access hints on stderr. Use the generated branch ID for each member. The stack name identifies the whole group.

| Service | Select a writable branch | Read a historical cut |
| --- | --- | --- |
| S3 | Send the `x-gamja-branch` header | Send `x-gamja-as-of` |
| Table | Set `BranchName` | Set `AsOfMs` |
| RDB | Set the connection option `branch=<member-id>` | Create a stack with `--at` and use its database member |

Omit selectors to read main. Inspect changes before applying them.

```sh
gamja branch diff trial --format json --addr "$edge"
gamja branch diff trial --member table:orders --format table --addr "$edge"
gamja branch promote trial --addr "$edge"
```

Diff follows the response cursors. Each key identifies its service and object, record or SQL primary key. Promotion checks for conflicts before applying changes. A merge conflict exits nonzero and writes the conflicting keys as JSON to stderr. For a merge, choose `--strategy fail` (default), `prefer-main` or `prefer-branch`. Check the recorded state with `get` before resuming an interrupted operation. Use `gamja branch delete trial --addr "$edge"` to discard an unwanted branch.

## Restore points

Use the same set of members for every operation on a point. Duplicate members are invalid. The server scopes points to the caller's account and region and reserves `main`. The CLI resolves the point's backing stack ID before a fork or deletion. A stale, expired or mismatched point fails closed.

```sh
gamja branch restore-point create baseline --include s3:photos table:orders --addr "$edge"
gamja branch restore-point list --include s3:photos table:orders --addr "$edge"
gamja branch create replay --at baseline --include s3:photos table:orders --addr "$edge"
gamja branch rollback s3:photos table:orders --to baseline --addr "$edge"
gamja branch restore-point delete baseline --include s3:photos table:orders --addr "$edge"
```

Record the returned `safety_stack` before making further changes. Both `--at` and `--to` also accept UTC timestamps such as `2026-02-01T10:15:20.123Z`. Listing and deletion require `branch:ListRestorePoints` and `branch:DeleteRestorePoint` respectively.

## Signed HTTP API

POST JSON to `/branch/v1/<fresh ULID>`. Sign the exact path, host and payload with SigV4 service `branch` and the cluster region. ConsoleUser verifies the session and derives the account, principal and authorization context. For example, a get request carries `{"GetBranch":"trial"}` and returns a `StackRef`.

The wire contract is [BranchRequest](../crates/contracts/src/branch_stack/operations.rs). Use `CreateBranch`, `CreateBranchFromPoint`, `GetBranch`, `ListBranches`, `DiffBranch`, `MergeBranch`, `PromoteBranch`, `RollbackBranch`, `CreateRestorePoint`, `ListRestorePoints`, `DeleteRestorePoint` or `DeleteBranch`. Follow `next_cursor` on list responses and `next` on diff responses until absent or null. HTTP 409 with a `MergeConflict` body carries the affected service, resource and typed keys.
