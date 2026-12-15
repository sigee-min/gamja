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
Use unqualified names, no query, inline ZIP code and no version publication.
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
