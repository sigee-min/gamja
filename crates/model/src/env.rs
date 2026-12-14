#![forbid(unsafe_code)]
//! Canonical cross-service `GAMJA_*` environment variable keys.

// Cluster & direct transport bootstrap
pub const CONTROLLER: &str = "GAMJA_CONTROLLER";
pub const AGENT: &str = "GAMJA_AGENT";
pub const JOIN_TOKEN: &str = "GAMJA_JOIN_TOKEN";
pub const PKI_DIR: &str = "GAMJA_PKI_DIR";
pub const TLS_DIR: &str = "GAMJA_TLS_DIR";
pub const NODE_ID: &str = "GAMJA_NODE_ID";
pub const CERT_DNS: &str = "GAMJA_CERT_DNS";
pub const CERT_IPS: &str = "GAMJA_CERT_IPS";
pub const RENEW_BEFORE_SECS: &str = "GAMJA_RENEW_BEFORE_SECS";
pub const DISCOVER_WAIT_MS: &str = "GAMJA_DISCOVER_WAIT_MS";

// Shared daemon runtime, metrics & reverse-proxy origin security
pub const METRICS_BIND: &str = "GAMJA_METRICS_BIND";
pub const DRAIN_TIMEOUT_SECS: &str = "GAMJA_DRAIN_TIMEOUT_SECS";
pub const AGENT_WAIT_SECS: &str = "GAMJA_AGENT_WAIT_SECS";
pub const AUTHZ_BOOTSTRAP_FILE: &str = "GAMJA_AUTHZ_BOOTSTRAP_FILE";
pub const SECURITY_MAX_STALENESS_SECS: &str = "GAMJA_SECURITY_MAX_STALENESS_SECS";
pub const IO_WORKER_THREADS: &str = "GAMJA_IO_WORKER_THREADS";
pub const FANOUT_WORKERS: &str = "GAMJA_FANOUT_WORKERS";
pub const PREAUTH_MAX_CONCURRENT: &str = "GAMJA_PREAUTH_MAX_CONCURRENT";
pub const PREAUTH_RATE_LIMIT_RPS: &str = "GAMJA_PREAUTH_RATE_LIMIT_RPS";
pub const PREAUTH_BURST: &str = "GAMJA_PREAUTH_BURST";
pub const CP_MAX_CONCURRENT: &str = "GAMJA_CP_MAX_CONCURRENT";
pub const CP_RATE_LIMIT_RPS: &str = "GAMJA_CP_RATE_LIMIT_RPS";
pub const CP_BURST: &str = "GAMJA_CP_BURST";
pub const DP_MAX_CONCURRENT: &str = "GAMJA_DP_MAX_CONCURRENT";
pub const DP_RATE_LIMIT_RPS: &str = "GAMJA_DP_RATE_LIMIT_RPS";
pub const DP_BURST: &str = "GAMJA_DP_BURST";
pub const PUBLIC_ORIGIN: &str = "GAMJA_PUBLIC_ORIGIN";
pub const ALLOW_INSECURE_LOOPBACK: &str = "GAMJA_ALLOW_INSECURE_LOOPBACK";
pub const TRUSTED_PROXY_IPS: &str = "GAMJA_TRUSTED_PROXY_IPS";
pub const TRUSTED_PROXY_CIDRS: &str = "GAMJA_TRUSTED_PROXY_CIDRS";

// Service bind & cross-service endpoints / credentials
pub const AGENT_BIND: &str = "GAMJA_AGENT_BIND";
/// Agent-local JSON file mapping bucket auto-index provider IDs to embedding endpoints.
pub const AGENT_AUTO_RAG_PROVIDERS_FILE: &str = "GAMJA_AGENT_AUTO_RAG_PROVIDERS_FILE";
pub const DEVICES: &str = "GAMJA_DEVICES";
pub const METADATA_DIR: &str = "GAMJA_METADATA_DIR";
pub const NFS_DATASET: &str = "GAMJA_NFS_DATASET";
pub const AUTOPILOT_BIND: &str = "GAMJA_AUTOPILOT_BIND";
pub const AUTOPILOT_URL: &str = "GAMJA_AUTOPILOT_URL";
pub const CONSOLE_BIND: &str = "GAMJA_CONSOLE_BIND";
pub const CONSOLE_PASSWORD: &str = "GAMJA_CONSOLE_PASSWORD";
pub const S3_REGION: &str = "GAMJA_S3_REGION";
pub const S3_BIND: &str = "GAMJA_S3_BIND";
pub const S3_FUNCTION_ENDPOINT: &str = "GAMJA_S3_FUNCTION_ENDPOINT";
pub const NFS_BIND: &str = "GAMJA_NFS_BIND";
pub const REGISTRY_BIND: &str = "GAMJA_REGISTRY_BIND";
pub const REGISTRY_PUBLIC_ORIGIN: &str = "GAMJA_REGISTRY_PUBLIC_ORIGIN";
pub const REGISTRY_REGION: &str = "GAMJA_REGISTRY_REGION";
pub const WEBDAV_BIND: &str = "GAMJA_WEBDAV_BIND";
pub const TABLE_BIND: &str = "GAMJA_TABLE_BIND";
pub const SQS_BIND: &str = "GAMJA_SQS_BIND";
pub const SQS_REGION: &str = "GAMJA_SQS_REGION";
pub const SQS_ENDPOINT_BASE: &str = "GAMJA_SQS_ENDPOINT_BASE";
pub const SQS_MAX_INFLIGHT_RESPONSE_BYTES: &str = "GAMJA_SQS_MAX_INFLIGHT_RESPONSE_BYTES";
pub const FUNCTION_BIND: &str = "GAMJA_FUNCTION_BIND";
pub const FUNCTION_ENDPOINT: &str = "GAMJA_FUNCTION_ENDPOINT";
pub const FUNCTION_REGION: &str = "GAMJA_FUNCTION_REGION";
pub const FUNCTION_MAX_CONNECTIONS: &str = "GAMJA_FUNCTION_MAX_CONNECTIONS";
pub const FUNCTION_S3_ENDPOINT: &str = "GAMJA_FUNCTION_S3_ENDPOINT";
pub const FUNCTION_SQS_ENDPOINT: &str = "GAMJA_FUNCTION_SQS_ENDPOINT";
pub const FUNCTION_TABLE_ENDPOINT: &str = "GAMJA_FUNCTION_TABLE_ENDPOINT";
pub const RDB_ADDR: &str = "GAMJA_RDB_ADDR";
pub const RDB_BIND: &str = "GAMJA_RDB_BIND";
pub const RDB_TLS_MODE: &str = "GAMJA_RDB_TLS_MODE";
pub const RDB_DATA_API_ADDR: &str = "GAMJA_RDB_DATA_API_ADDR";
pub const RDB_DATA_API_BIND: &str = "GAMJA_RDB_DATA_API_BIND";
pub const RDB_REGION: &str = "GAMJA_RDB_REGION";
pub const RDB_CLUSTER: &str = "GAMJA_RDB_CLUSTER";
pub const RDB_BOOTSTRAP_PASSWORD: &str = "GAMJA_RDB_BOOTSTRAP_PASSWORD";
pub const RDB_IDLE_TX_TIMEOUT_MS: &str = "GAMJA_RDB_IDLE_TX_TIMEOUT_MS";
pub const KVSTORE_BIND: &str = "GAMJA_KVSTORE_BIND";
pub const KVSTORE_ADDR: &str = "GAMJA_KVSTORE_ADDR";
pub const KVSTORE_API_BIND: &str = "GAMJA_KVSTORE_API_BIND";
pub const KVSTORE_REGION: &str = "GAMJA_KVSTORE_REGION";
pub const KVSTORE_CLUSTER: &str = "GAMJA_KVSTORE_CLUSTER";
pub const ID_VAULT_BIND: &str = "GAMJA_ID_VAULT_BIND";
pub const ID_VAULT_URL: &str = "GAMJA_ID_VAULT_URL";
// Edge deployment and runtime
pub const EDGE_IMAGE: &str = "GAMJA_EDGE_IMAGE";
pub const EDGE_MEMORY: &str = "GAMJA_EDGE_MEMORY";
pub const EDGE_CONTROL_MEMORY: &str = "GAMJA_EDGE_CONTROL_MEMORY";
pub const EDGE_DATA_NODE_ID: &str = "GAMJA_EDGE_DATA_NODE_ID";
pub const EDGE_CONTROL_NODE_ID: &str = "GAMJA_EDGE_CONTROL_NODE_ID";
pub const EDGE_DATA_PUBLIC_IP: &str = "GAMJA_EDGE_DATA_PUBLIC_IP";
pub const EDGE_DATA_INTERNAL_IP: &str = "GAMJA_EDGE_DATA_INTERNAL_IP";
pub const EDGE_CONTROL_PUBLIC_IP: &str = "GAMJA_EDGE_CONTROL_PUBLIC_IP";
pub const EDGE_CONTROL_INTERNAL_IP: &str = "GAMJA_EDGE_CONTROL_INTERNAL_IP";
pub const EDGE_CONTROL_HTTPS_PORT: &str = "GAMJA_EDGE_CONTROL_HTTPS_PORT";
pub const EDGE_PGWIRE_PORT: &str = "GAMJA_EDGE_PGWIRE_PORT";
pub const EDGE_KVSTORE_TCP_PORT: &str = "GAMJA_EDGE_KVSTORE_TCP_PORT";
pub const EDGE_PUBLIC_HOST: &str = "GAMJA_EDGE_PUBLIC_HOST";
pub const EDGE_BIND: &str = "GAMJA_EDGE_BIND";
pub const EDGE_TLS_MODE: &str = "GAMJA_EDGE_TLS_MODE";
pub const EDGE_TLS_CERT: &str = "GAMJA_EDGE_TLS_CERT";
pub const EDGE_TLS_KEY: &str = "GAMJA_EDGE_TLS_KEY";
pub const EDGE_TLS_DIR: &str = "GAMJA_EDGE_TLS_DIR";
pub const EDGE_UPSTREAM_TLS: &str = "GAMJA_EDGE_UPSTREAM_TLS";
pub const EDGE_CONTROL_ALLOWED_CIDRS: &str = "GAMJA_EDGE_CONTROL_ALLOWED_CIDRS";
pub const EDGE_ID_VAULT_ADMIN_CIDRS: &str = "GAMJA_EDGE_ID_VAULT_ADMIN_CIDRS";
pub const EDGE_TRUSTED_OUTER_CIDRS: &str = "GAMJA_EDGE_TRUSTED_OUTER_CIDRS";
pub const EDGE_ADMIN_CONSOLE_HOST: &str = "GAMJA_EDGE_ADMIN_CONSOLE_HOST";
pub const EDGE_KVSTORE_UPSTREAM: &str = "GAMJA_EDGE_KVSTORE_UPSTREAM";
pub const EDGE_DATA_JOIN_TOKEN: &str = "GAMJA_EDGE_DATA_JOIN_TOKEN";
pub const EDGE_CONTROL_JOIN_TOKEN: &str = "GAMJA_EDGE_CONTROL_JOIN_TOKEN";
pub const EDGE_NFS_BIND: &str = "GAMJA_EDGE_NFS_BIND";
pub const EDGE_NFS_UPSTREAM: &str = "GAMJA_EDGE_NFS_UPSTREAM";
pub const EDGE_PGWIRE_BIND: &str = "GAMJA_EDGE_PGWIRE_BIND";
pub const EDGE_PGWIRE_UPSTREAM: &str = "GAMJA_EDGE_PGWIRE_UPSTREAM";
pub const EDGE_KVSTORE_TCP_BIND: &str = "GAMJA_EDGE_KVSTORE_TCP_BIND";
pub const EDGE_KVSTORE_TCP_UPSTREAM: &str = "GAMJA_EDGE_KVSTORE_TCP_UPSTREAM";
pub const EDGE_MAX_TCP_CONNECTIONS: &str = "GAMJA_EDGE_MAX_TCP_CONNECTIONS";
pub const EDGE_MAX_CONNS_PER_IP: &str = "GAMJA_EDGE_MAX_CONNS_PER_IP";
pub const EDGE_TCP_PREAUTH_TIMEOUT_MS: &str = "GAMJA_EDGE_TCP_PREAUTH_TIMEOUT_MS";
pub const EDGE_TCP_CONNECT_TIMEOUT_MS: &str = "GAMJA_EDGE_TCP_CONNECT_TIMEOUT_MS";
pub const KMS_ENDPOINT: &str = "GAMJA_KMS_ENDPOINT";
pub const K8S_ENROLL_TOKEN_FILE: &str = "GAMJA_K8S_ENROLL_TOKEN_FILE";
pub const VAULT_ADDR: &str = "GAMJA_VAULT_ADDR";
pub const VAULT_TOKEN: &str = "GAMJA_VAULT_TOKEN";

// Structured daemon logging
pub const LOG_FORMAT: &str = "GAMJA_LOG_FORMAT";
pub const LOG_LEVEL: &str = "GAMJA_LOG_LEVEL";

// CLI & CSI runtime keys
pub const CONTEXT: &str = "GAMJA_CONTEXT";
pub const CONTEXTS_FILE: &str = "GAMJA_CONTEXTS_FILE";
pub const CSI_NODE_NAME: &str = "GAMJA_CSI_NODE_NAME";

// Diagnostic & test I/O keys
pub const IO_REQUEST_TRACE: &str = "GAMJA_IO_REQUEST_TRACE";
pub const IO_REQUEST_TAIL_US: &str = "GAMJA_IO_REQUEST_TAIL_US";
pub const IO_JOINT_COW_PROBE: &str = "GAMJA_IO_JOINT_COW_PROBE";
pub const IO_READ_FAILURE_PROBE: &str = "GAMJA_IO_READ_FAILURE_PROBE";
pub const IO_JOURNAL_PHASE_PROBE: &str = "GAMJA_IO_JOURNAL_PHASE_PROBE";
pub const IO_JOURNAL_SLOW_US: &str = "GAMJA_IO_JOURNAL_SLOW_US";
pub const TEST_FAST_SYNC: &str = "GAMJA_TEST_FAST_SYNC";

/// Parse a canonical boolean flag or environment value (`1|true|yes|on` / `0|false|no|off`,
/// trimmed and ASCII case-insensitive).
pub fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_accepts_canonical_tokens_and_rejects_invalid() {
        for truthy in ["1", "true", "TRUE", " yes ", "On", "  ON\t"] {
            assert_eq!(parse_bool(truthy), Some(true), "{truthy:?}");
        }
        for falsy in ["0", "false", "FALSE", " no ", "Off", "  OFF\n"] {
            assert_eq!(parse_bool(falsy), Some(false), "{falsy:?}");
        }
        for bad in ["", "   ", "maybe", "2", "t", "f", "enabled"] {
            assert_eq!(parse_bool(bad), None, "{bad:?}");
        }
    }
}
