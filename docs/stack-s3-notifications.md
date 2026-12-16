# Signed stack S3 notification PUT

## Read and merge

Use the ordinary signed S3 `GET /{bucket}?notification` with
`s3:GetBucketNotification`. Keep the XML document and the decimal
`x-gamja-resource-revision` from the same response. Zero means no row exists.
An empty configuration that has been written has a positive revision.
Obtain `x-gamja-resource-incarnation` and `x-gamja-bucket-owner-generation`
from the authorized bucket HEAD. Stop if the bucket identity differs from
the expected stack parent.

Preserve every queue and every other function rule, including order, event
lists and filters. Change only the function with ID `stack:{stack}:{trigger}`.
Omit that rule to remove it. Repeated IDs or a queue using that ID conflict.
A function owner must independently permit `s3.amazonaws.com` to invoke the
exact function for the source bucket ARN and source account. Every submitted
function goes through the signed destination DryRun. Stack publication never
edits that policy.

## Publish

Sign `PUT /{bucket}?notification` with SigV4 for S3 and include
`x-gamja-stack-mutation` in signed headers. This requires
`s3:PutBucketNotification` on that bucket and an apply lease. Ordinary S3
requests without the stack header continue to use XML.

The stack body is the exact `serde_json::to_vec` encoding of
`contracts::notification::BucketNotificationConfig`, with canonical Gamja
ARNs and no internal `bucket_generation`. For example,

```json
{"queue_configurations":[],"function_configurations":[{"id":"stack:shop:send","function_arn":"arn:gamja:function:us-east-1:root:function:next","events":["s3:ObjectCreated:Put"]}]}
```

Use `contracts::stack_rpc::mutation::MutationContext::encode` with these
values and the original body bytes.

| Field | Value |
| --- | --- |
| `kind`, `logical`, `name` | `Kind::Trigger`, trigger name, bucket name |
| `target`, `lease` | Exact stack target and live apply lease |
| `action` | `Create` or `Update(bucket_incarnation)`, including removal and drift repair |
| `expected_revision` | `Some(revision)` from GET, including zero for absence |
| `dependencies` | `bucket` is the incarnation and `bucketGeneration` is the decimal owner generation |
| `operation_id`, `payload` | Stable 64-character lowercase hex operation ID and `model::ChunkId::from_bytes(body).0` |

## Results and retries

* HTTP 200 carries `contracts::stack_rpc::decode::<ServiceReply>` with
  `Published(bucket_incarnation)`. The committed revision is the expected
  revision plus one. A later GET may already show another writer's version.
* HTTP 400 indicates invalid input or failed destination validation. Check
  the external function policy before retrying. HTTP 403 indicates denial,
  including an invalid signature, parent binding or destroy lease.
* HTTP 409 indicates a preimage or ownership conflict. Read again and merge
  from the current document. Give a changed intent a new operation ID.
* A lost reply or HTTP 503 leaves the outcome uncertain. Reauthorize and
  repeat the identical PUT with the same operation ID, target, bindings,
  expected revision and payload under a live lease. A conflicting reuse of
  an operation ID cannot commit and can also surface as an unconfirmed
  publication. Never change the operation's intent to resolve a lost reply.

Agent commits the conditional document replacement and receipt in the
lease-guarded transaction. Reservation recovery and exact replay refresh the
outbox from current storage. Replay returns the original incarnation without
reinstalling an older document. Delivery remains at least once.
