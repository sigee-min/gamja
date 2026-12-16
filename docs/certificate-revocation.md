# Peer Certificate Revocation at `gamja-controller`

`gamja-controller` supports audited, irreversible revocation of one issued peer certificate before its expiry, using the existing Raft-backed `ISSUED_CERTS_TABLE` record as the sole persisted authority.

## Authorization and Security Impact

- **CliAdmin-only certificate lookup and revocation**: `POST /v1/ctrl/certs/list` (`gamja cert list`) and `POST /v1/ctrl/certs/revoke` (`gamja cert revoke`) require an authenticated `PeerRole::CliAdmin` mTLS certificate. `Controller`, `Console`, `Autopilot`, and every other peer role receive `403`.
- **Existing `CliAdmin` holders**: Every holder of an existing `CliAdmin` certificate gains the certificate lookup and revocation power once the controller is upgraded.
- **`CliAdmin` join-token issuance restricted to `CliAdmin`**: Issuing a join token with role `cli_admin` via either `POST /v1/ctrl/tokens/issue` or `POST /v1/ctrl/admin/execute` now requires an authenticated `PeerRole::CliAdmin` peer. Any procedure, automation, or Console workflow that issued `CliAdmin` join tokens using `Console` or `Controller` credentials now fails with `403`. `Controller` and `Console` continue issuing join tokens for all other roles and listing or revoking tokens; `gamja-controller init` still mints the initial bootstrap `CliAdmin` certificate.
- **Pre-existing `CliAdmin` join tokens**: Any `CliAdmin` join tokens issued before this change stay redeemable until they expire or are revoked. Audit and revoke any unneeded pre-existing `CliAdmin` join tokens immediately after rollout:

```sh
# List all join tokens and inspect any active role="cli_admin" entries
gamja join-token list \
  --controller https://ctrl-1.internal:7443 \
  --pki-dir /etc/gamja/cli-admin-pki

# Revoke each unneeded CliAdmin join token by its 32-hex token_id
gamja join-token revoke <TOKEN_ID_32HEX> \
  --controller https://ctrl-1.internal:7443 \
  --pki-dir /etc/gamja/cli-admin-pki
```

## Operator Procedure

### 1. Identify the target from public certificate metadata

Query the controller for public metadata of persisted issued certificates (never private keys, PEM blobs, or secrets):

```sh
gamja cert list --node-id <NODE_ID> --active \
  --controller https://ctrl-1.internal:7443 \
  --pki-dir /etc/gamja/cli-admin-pki
```

Record the exact `issuer_ca_sha256_pin` (64 lowercase hex digits) and the target entry's `serial`, `role`, `node_id`, and `fingerprint` (32 lowercase hex digits).

### 2. Revoke the exact `(issuer, serial)` target

Submit the revocation with all verified target identifiers and an optional `--request-id` for safe idempotent retries:

```sh
gamja cert revoke \
  --serial <SERIAL> \
  --issuer-pin <ISSUER_CA_SHA256_PIN_64HEX> \
  --role <ROLE> \
  --node-id <NODE_ID> \
  --fingerprint <FINGERPRINT_32HEX> \
  --reason "<SHORT_REASON>" \
  --request-id "<UNIQUE_REQUEST_ID>" \
  --controller https://ctrl-1.internal:7443 \
  --pki-dir /etc/gamja/cli-admin-pki
```

Deterministic outcomes:

| Condition | Result |
| --- | --- |
| Active record matches active CA and `(serial, role, node_id, fingerprint)` | `200 OK`, `status: "revoked"`, returns `audit_seq` and `audit_hash`; state and audit entry commit atomically through Raft. |
| Exact `--request-id` replay of a committed revocation | `200 OK`, returns the identical cached `revoked` reply without appending a duplicate audit entry. |
| Matching record already revoked (new request) | `200 OK`, `status: "already_revoked"`, record preserved and never reset. |
| Unknown serial (including offline bootstrap certs not in `ISSUED_CERTS_TABLE`) | `404 NotFound`, no state or audit change. |
| Wrong active CA pin or stale `(role, node_id, fingerprint)` | `409 Conflict`, no state or audit change. |
| Non-`CliAdmin` mTLS caller | `403 Forbidden`, no state or audit change. |

### 3. Verify the immutable audit entry

```sh
gamja audit --limit 20 \
  --controller https://ctrl-1.internal:7443 \
  --pki-dir /etc/gamja/cli-admin-pki
```

Confirm a `cert_revoke` entry attributed to the `CliAdmin` caller's `node_id` and role, carrying the serial, fingerprint, active CA pin, and reason with no sensitive key or token material.

## Enforcement Boundaries and Scope Limits

- **Controller-only enforcement**: Once committed in Raft, the revoked serial is denied (`401`) on every subsequent authenticated `gamja-controller` request—including requests sent over already-open keep-alive connections, across leader changes and controller restarts—and on `POST /v1/ctrl/renew`, where renewal eligibility is serialized with revocation at commit. For registered `Autopilot` certificates, the in-memory `autopilot_certs` lookup is updated in the same commit so `latest_outbox_seq` stops working immediately without restarting the controller.
- **Fail-closed verification**: If the controller cannot establish current committed revocation status (for example, lost quorum on a partitioned replica or a storage read failure), authenticated requests fail closed rather than allowing potentially revoked credentials.
- **No cluster-wide TLS propagation**: Revocation at `gamja-controller` does **not** publish CRLs/OCSP or propagate revocation to direct peer-to-peer mTLS listeners (such as `:7000` data-plane RPCs between gateways and agents, or Console/Edge listeners). A revoked peer cannot renew its certificate or access controller APIs; if immediate cut-off of existing peer-to-peer data-plane sessions before natural certificate expiry is required, isolate or terminate the workload or perform a planned CA replacement.
- **No parallel denylist and no CA rotation**: `ISSUED_CERTS_TABLE` is the sole persisted issuance and revocation record. Revocation is irreversible for a serial and never resets a revoked record.
- **Effect on distinct serials and join tokens**:
  - Revoking serial `S` affects **only** serial `S`. Any previously issued distinct serial (for example, an earlier renewal committed before revocation, or another peer's certificate) stays valid unless explicitly revoked by its own serial. Inspect `gamja cert list --node-id <NODE_ID> --active` if you need to retire multiple serials for the same workload.
  - Revoking an issued certificate does **not** revoke the join token that enrolled it (unused capacity on a multi-use join token remains independent). Conversely, revoking a join token blocks future enrollments with that token without revoking certificates already enrolled from it.

## Recovery with a Separately Authorized Replacement

To restore a peer after revoking its certificate:

1. Issue a fresh single-use join token for the peer's role (for `cli-admin`, this must be run using another active `CliAdmin` certificate):
   ```sh
   gamja join-token issue <ROLE> --node-id <NODE_ID> --max-uses 1 --ttl 900 \
     --controller https://ctrl-1.internal:7443 \
     --pki-dir /etc/gamja/cli-admin-pki
   ```
2. Remove the retired leaf certificate and private key from the peer's PKI directory and re-enroll the peer with the new join token so it receives a fresh keypair and a new distinct serial.
3. Verify the replacement certificate appears as active (`revoked: false`) in `gamja cert list --node-id <NODE_ID>` while the retired serial remains `revoked: true` and permanently rejected.
