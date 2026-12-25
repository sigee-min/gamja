# Signed Function and IAM publication

Sign the service request including the stack mutation header and the SHA-256 of the exact body.
Configure Console and Id Vault with the same `GAMJA_ID_VAULT_REGION` (default `us-east-1`).
Console verifies IAM against this value alone. For a single-region stack client, configure
Lambda and the other target services for that same region.

| Signing service | Collection | Item suffix | Create, recover, update, delete permissions |
| --- | --- | --- | --- |
| `iam` | `/auth/v1/authz/policies` | `/{account}/{name}` | `iam:CreatePolicy`, `iam:GetPolicy`, `iam:UpdatePolicy`, `iam:DeletePolicy` |
| `iam` | `/auth/v1/authz/roles` | `/{account}/{name}` | `iam:CreateRole`, `iam:GetRole`, `iam:UpdateRole`, `iam:DeleteRole` |
| `lambda` | `/2015-03-31/functions` | `/{name}` | `lambda:CreateFunction`, `lambda:GetFunction`, `lambda:UpdateFunctionConfiguration`, `lambda:DeleteFunction` |

POST the collection to create. GET the item to recover and DELETE it to remove it.
Console applies `CsrfOriginGuard::verify_mutation_origin` to IAM POST, PUT and DELETE.
Send an `Origin` matching the Console `public_origin` on these requests.
PUT the IAM item to update. For Lambda, PUT the item with suffix `/configuration`
or use kind `FunctionCode` with suffix `/code` and `lambda:UpdateFunctionCode`.
Use unqualified names without queries or version publication. The stack driver sends
S3 bucket and key references. For direct S3 sources the gateway resolves the ZIP digest
with the read-only `CodeSha256=Inspect` request. A packaged ZIP uses the supplied
digest and `stack-code/{stack}/{logical}/{sha256}.zip` in the configured code bucket.
Pin the base64 SHA-256 in the signed dependencies and preserve it for create recovery.
Only change code when the live ZIP digest differs.

Use signed IAM and Function observation GETs to plan and detect drift. Function
observations require a matching inventory entry for a live instance. After a lost
create reply, apply commits the recovered instance ID before requesting live state.
Keep the original request and code pin in the pending journal only.
Passing a role still requires `iam:PassRole`. Remove event source mappings before stack deletion.

Use the returned physical ID in update and delete actions. Supply the IAM row epoch
as `expected_revision`. For Function use the opaque `RevisionId` dependency instead,
matching the body revision on updates. Bind each referenced managed policy or execution
role by canonical ARN to its creation ID (ARN followed by a slash and the creation epoch).
Deletes have no managed references.

After a lost create reply, acquire a current lease and sign a fresh empty GET with action
`Recover`. Keep the original operation ID, stack target, kind, logical and physical names,
dependency bindings and create payload digest. The agent checks the durable receipt and
live incarnation. `Recovered` returns the IAM ARN and row epoch. `RecoveredFunction`
returns the function ARN and revision ID. Both include the physical incarnation.
`Missing` supplies no ownership evidence. A conflicting intent, stale lease or replaced
incarnation fails recovery. Never adopt a resource by name or infer absence from an error.

## Database and cluster publication for S7

Use a current main-target lease and an operation ID unique to the intended change.
A retry keeps the signed caller, target, logical and physical names, dependency map,
operation ID and body digest. A new lease requires fresh authorization. The agent
checks the receipt before planning an effect. A reused ID with a different intent
fails. Recovery always checks the live incarnation against the creation receipt.

### KV clusters

Sign the native cluster collection POST or item PATCH, DELETE or GET with service
`kvstore` and kind `kvCluster`. Supply no dependencies. Use the native JSON
body with explicit TLS on create, and sign an empty body for delete. The response
is a framed `ServiceReply`. Use the returned incarnation and current revision for
updates and deletes. An empty recovery GET keeps the original create digest.

### RDB catalog

Use service `rds-data` and POST to `/Execute` with a single dependency named
`cluster`. Use lowercase physical names and `database:role` for logical role
addresses. The signed JSON body contains `adminSecretArn` and one typed `plan`.
Use canonical same-account Gamja Secrets Manager ARNs. The administrator must
already have a login-enabled superuser on that cluster with a SCRAM verifier.
The gateway fetches credentials as the caller and proves possession against the
owner's read-only challenge. Never send SQL or plaintext credentials.

| Plan type | Fields | Action |
| --- | --- | --- |
| `database` | `extensions` lists the desired supported extensions | Create or update |
| `role` | `login`, `memberOf` mapping up to 32 role names to stack incarnation IDs, optional `password` | Create or update |
| `dropRole` | None | Delete |
| `dropDatabase` | `deletionPolicy` must be `delete` | Delete the exact owned main database |
| `observe` | Optional role `passwordSecretArn` | Recover with a distinct read ID |

Each write returns `incarnation`. For create recovery, resend the exact original
body with the original operation ID and action Recover. A missing receipt returns
`missing: true`. The observe plan reads live metadata and supplies no creation
evidence. It returns `incarnation`, `revision`, `currentVersionId` and `applied`.
A null incarnation means there is no live row. Foreign or unbound rows fail closed.

For a password-bearing role, set `password` to an object with `passwordSecretArn`
and the reviewed opaque `versionId`. Omitting the password clears the verifier.
The SecretString must contain a matching username and nonempty password.
A version mismatch requires replanning. Compare the current version with the
applied binding for that ARN to detect rotation.

The owner plans all supported steps before writing. Database creation includes
the public schema and extensions. Role changes include membership predicates and
the applied version. OID allocation, epoch advance, catalog effects, authorization
conditions, lease CAS and receipt share a single Table decision. After a crash
the decision settles before recovery, so there is no independently committed
DDL prefix to resume. Unsupported compound operations fail before publication.

Databases default to retain. For explicit deletion send the observed incarnation
in Delete and the observed revision in `expectedRevision`. The owner reserves
the operation ID and closes that database to SQL in one decision. Each bounded
reclaim page checks the current lease and admin authority. Its progress and
release obligations commit with the physical edits. The parent name stays
reserved until catalog removal and the terminal receipt commit together.

After an interruption, repeat the same Delete with a live lease, the original
operation ID and identical signed plan. Only a terminal receipt proves completion.
An absent database cannot replace that evidence. Replaying a completed Delete
returns its original incarnation even after the name has been reused.

## Bucket Auto-Index

Sign the exact S3 route `/{bucket}?gamja-auto-index` for kind `AutoIndex`.
Bind `bucket` to the live bucket physical ID and `bucketGeneration` to its
decimal owner generation in the signed dependencies. For PUT, serialize
`PutBucketAutoIndexReq` with `serde_json::to_vec` and sign those exact bytes.
Use the authorized status GET to obtain the current configuration revision
and incarnation. For updates and deletes, set `expected_revision` to that
revision and include the configuration's `incarnation` in the dependencies.
Filter edits and disabling also advance the revision.

Destroy retires managed Auto-Index with action `{"disableRetain":"<bucket physical ID>"}`.
Apply pruning uses signed Update. Both sign exactly `{"bucket":"shop-docs","enabled":false}`
for the example bucket, with `targetTable` and decimal `generation` added to the
three existing dependencies. Neither permits configuration edits. The plan and
successful result identify the retained bucket, disabled policy and backing table.
The original objects, chunks, vectors and active generation remain available.

Set the parent bucket and any managed backing table to `deletionPolicy = "retain"`
and apply that policy before destroy. A conflicting deletion blocks the plan.
On interruption, retry the same command with the original target and credentials.
A fresh lease reauthorizes the journaled operation, its original revision and its
exact signed body. If an identity changed, inspect status and inventory and
resolve ownership before retrying. Never recreate by name to clear a pending entry.
An ordinary explicit DELETE removes exclusively owned toggle resources.
Enrolled clusters support reads only on this signed route.

Use an empty GET with `Recover` only for a lost create reply. For a lost
update or delete reply, re-sign the identical operation with a current lease.
Preserve the original revision, incarnation, payload and operation ID.
Only a matching receipt proves success, even if the configuration is gone.
