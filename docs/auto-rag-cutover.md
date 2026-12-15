# Auto-RAG policy cutover

Upgrade the agents, Console services and RPC clients together. Stop policy changes and drain work before switching versions. Take a consistent backup of the catalog and provider records.

On a supporting release, resolve all v1–v4 policies, inline credentials, pending ownership transfers and missing source bindings before upgrading. Verify that each policy is stored as a v5 provider policy and that the source account and bucket instance are current. Free-form policies need a final user or operator binding. Check the account's embedding provider and its role and secret references for credentialed requests. Keyless policies need no secret.

A v5 record retains the reserved owner flag, which must be false. Older frames and staged owners fail closed. The agent cannot publish a subscription snapshot from an incompatible catalog. It does not rewrite policies, create providers from old endpoints or delete legacy Console owner rows. The adoption, activation, preflight and rebind operations are unavailable.

If the catalog fails validation, stop the cutover and return to a supporting release with the consistent backup. Resolve the rejected entries there before upgrading the whole deployment. After restart, verify policy status, subscriptions and indexing before resuming writes.
