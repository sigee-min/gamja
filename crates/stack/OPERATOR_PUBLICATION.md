# Operator publication authority

The stack registry and each resource publication enforce separate admission
checks. Only a directly verified workload can carry operator evidence through
STS. A manager string, RoleBinding or role name alone cannot establish enrollment.

## Evidence and invalidation

| Authority | Evidence checked at publication |
| --- | --- |
| Workload issuer and enrollment | The verified workload snapshot supplies the ready revision. The binding identifies the cluster UID, namespace, service account, audience, account and role. Replacement, including identical re-enrollment, invalidates prior evidence. Bootstrap cannot enroll an operator. |
| Primary issuer | The ready registry payload includes the active primary verifier digest. Verification, issuance and admission compare it to the local projection. A pending transition blocks publication. |
| Directory | Both SCIM writers advance the directory revision with user and lookup changes. The verifier reads the revision before live lookup. The transaction guards that revision even for a negative lookup, so a newly matching candidate invalidates admission. |
| Session and IAM | Existing expiry, revocation, quarantine, policy and resource policy checks still apply. Legacy and chained sessions carry no operator proof. |
| Deployment | The signed target, operation, deployment header, lease and ordinary per-effect IAM checks remain in force. |

## Primary settings changes

The writable Admin Console first conditionally marks the workload revision
pending. Its internal proposal binds the transition ID, expected Controller
revision and digest of the intended replacement. The Controller requires the
Console peer and validates the transition again at apply. It records a decision
with the settings revision in the same write.

A timeout leaves the gate pending. On restart the admin reads the pending
transition and Controller outcome. If there is no matching outcome, an abort
must consume the Controller revision before a delayed commit can be ruled out.
Only a matching persisted decision permits a conditional change to a fresh
ready revision. Generic workload recovery cannot acknowledge a primary change.
An unchanged periodic refresh does not rotate the revision.

## Publication and replay

Operator mutations include issuer and directory predicates in the same
transaction as the owner effects, header CAS and receipt. A successful receipt
lookup, replay or attempt recheck also requires a guarded decision under the
deadline. A promoted owner must revalidate current authority before returning
success.

## First enrollment after upgrade

The admin replacement reads the registry preimage before asking Controller
for its current runtime configuration. Enrollment requires a nonzero settings
revision and rejects a primary issuer collision. The replacement transaction
conditions on that exact registry preimage and stores the Controller revision
and primary digest alongside the new issuer generation. A pending, intervening
or reverted primary change prevents the stale replacement from committing.
Existing issuer rows and seed files grant no operator authority.
