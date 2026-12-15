# User Console KV browser

Configure the user Console with one TLS RESP endpoint and the cluster names it can offer. For example, add this block to the Console TOML file.

```toml
[kvstore]
host = "kv.example.org"
port = 6379
region = "us-east-1"
clusters = ["orders", "sessions"]
ca_file = "/etc/gamja/kv-ca.pem"
```

Omit `ca_file` to use public Web PKI roots. Configure a stable gateway target for pagination. Numeric scan cursors live in the gateway process’s bounded cache. Restart the scan if the process changes or the cursor expires.

The Console checks each configured name (up to 100) by authenticating to the gateway as the caller. The catalog needs no list grant. The gateway must recognize the session issuer, and the mapped role must allow `kvstore:Connect` on the cluster ARN. A cookie request leases server-side credentials restricted to that action and releases them after the operation.

Choose **KV browser**, a cluster and a logical database. Enter a glob such as `user:*` and select **Scan keys**. A page can be empty while **Next keys** remains available. Open a key to see its type, remaining TTL in milliseconds and values. **Next values** continues a collection. Binary data appears in hex. Each value preview is limited to 256 KiB.
