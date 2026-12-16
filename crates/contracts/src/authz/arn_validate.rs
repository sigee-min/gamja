//! Service-specific structural validation for parsed Gamja / AWS ARN resources.

use super::arn::canonical_service;
use model::{Error, Result};

fn has_unsafe_path_segments(path: &str) -> bool {
    path.split('/')
        .any(|seg| matches!(seg, "" | "." | "..") || seg.chars().any(char::is_control))
}

/// Validate a credential-issued STS RoleSessionName. Generic ARN resources also
/// represent non-credential principals, so only issued credentials require the
/// AWS 2..=64 byte alphabet in addition to the shared ARN path-segment rules.
pub fn validate_sts_session_name(session_name: &str) -> Result<()> {
    if !(2..=64).contains(&session_name.len())
        || !session_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
        || has_unsafe_path_segments(session_name)
    {
        return Err(Error::InvalidArgument(
            "invalid STS duration or role session name".into(),
        ));
    }
    Ok(())
}

/// Validate the resource segment of an ARN according to its canonical service.
pub(super) fn validate_resource_by_service(
    service: &str,
    region: &str,
    namespace: &str,
    resource: &str,
) -> Result<()> {
    if resource.is_empty() || resource.len() > 4096 || resource.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid ARN resource".into()));
    }
    match canonical_service(service) {
        "iam" => {
            if let Some(role) = resource.strip_prefix("role/") {
                if role.is_empty() || has_unsafe_path_segments(role) {
                    return Err(Error::InvalidArgument("invalid IAM role ARN".into()));
                }
            } else if let Some(user) = resource.strip_prefix("user/") {
                if user.is_empty() || has_unsafe_path_segments(user) {
                    return Err(Error::InvalidArgument("invalid IAM user ARN".into()));
                }
            } else if let Some(key) = resource.strip_prefix("static/") {
                if namespace != "root" || key.is_empty() || key.contains('/') {
                    return Err(Error::InvalidArgument("invalid IAM static key ARN".into()));
                }
            } else if let Some(rest) = resource
                .strip_prefix("policy/")
                .or_else(|| resource.strip_prefix("namespace/"))
                .or_else(|| resource.strip_prefix("service-account/"))
                .or_else(|| resource.strip_prefix("service/"))
                .or_else(|| resource.strip_prefix("denial/"))
            {
                if rest.is_empty() || has_unsafe_path_segments(rest) {
                    return Err(Error::InvalidArgument("invalid IAM resource ARN".into()));
                }
            } else {
                return Err(Error::InvalidArgument(
                    "unsupported IAM ARN resource".into(),
                ));
            }
        }
        "sts" => {
            let Some(tail) = resource.strip_prefix("assumed-role/") else {
                return Err(Error::InvalidArgument("invalid STS ARN resource".into()));
            };
            let Some((role, session)) = tail.split_once('/') else {
                return Err(Error::InvalidArgument(
                    "STS assumed-role ARN requires <role>/<session>".into(),
                ));
            };
            if role.is_empty() || session.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument(
                    "invalid STS assumed-role ARN".into(),
                ));
            }
        }
        "peer" => {
            let Some((role, node_id)) = resource.split_once('/') else {
                return Err(Error::InvalidArgument(
                    "peer ARN requires <role>/<node-id>".into(),
                ));
            };
            if role.is_empty() || node_id.is_empty() || node_id.contains('/') {
                return Err(Error::InvalidArgument("invalid peer ARN".into()));
            }
        }
        "s3" => {
            let (bucket, key) = match resource.split_once('/') {
                Some((b, k)) => (b, Some(k)),
                None => (resource, None),
            };
            if bucket.is_empty() || bucket.contains(['.', '/']) && bucket == ".." {
                return Err(Error::InvalidArgument("invalid S3 ARN bucket".into()));
            }
            if let Some(k) = key
                && k.split('/').any(|seg| seg == "..")
            {
                return Err(Error::InvalidArgument(
                    "S3 ARN key must not contain '..' segment".into(),
                ));
            }
        }
        "sqs" => {
            if resource.contains('/')
                || resource.contains(':')
                || resource.chars().any(char::is_whitespace)
                || matches!(resource, "." | "..")
            {
                return Err(Error::InvalidArgument("invalid SQS queue ARN".into()));
            }
        }
        "scheduler" => {
            let Some(name) = resource.strip_prefix("schedule/") else {
                return Err(Error::InvalidArgument(
                    "Scheduler ARN requires schedule/<name>".into(),
                ));
            };
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                || matches!(name, "." | "..")
            {
                return Err(Error::InvalidArgument("invalid Scheduler ARN name".into()));
            }
        }
        "table" => {
            let Some(tail) = resource.strip_prefix("table/") else {
                return Err(Error::InvalidArgument(
                    "Table/DynamoDB ARN requires table/<name>".into(),
                ));
            };
            if tail.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument("invalid Table/DynamoDB ARN".into()));
            }
            let mut segs = tail.split('/');
            let _table_name = segs.next();
            if let Some(sub) = segs.next() {
                let target = segs.next();
                if !matches!(sub, "index" | "stream") || target.is_none() || segs.next().is_some() {
                    return Err(Error::InvalidArgument(
                        "Table/DynamoDB ARN sub-resource must be /index/<name> or /stream/<label>"
                            .into(),
                    ));
                }
            }
        }
        "vector" => {
            let Some(tail) = resource
                .strip_prefix("index/")
                .or_else(|| resource.strip_prefix("table/"))
            else {
                return Err(Error::InvalidArgument(
                    "Vector ARN requires index/<name> or table/<name>".into(),
                ));
            };
            if tail.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument("invalid Vector ARN".into()));
            }
        }
        "registry" => {
            if region.is_empty() || namespace.is_empty() {
                return Err(Error::InvalidArgument(
                    "Registry/ECR ARN requires region and namespace".into(),
                ));
            }
            if resource == "catalog" {
                return Ok(());
            }
            let Some(repo) = resource.strip_prefix("repository/") else {
                return Err(Error::InvalidArgument(
                    "Registry/ECR ARN requires repository/<name> or catalog".into(),
                ));
            };
            if repo.is_empty() || has_unsafe_path_segments(repo) {
                return Err(Error::InvalidArgument("invalid Registry/ECR ARN".into()));
            }
        }
        "webdav" => {
            let Some(tail) = resource.strip_prefix("share/") else {
                return Err(Error::InvalidArgument(
                    "WebDAV ARN requires share/<name>".into(),
                ));
            };
            if tail.is_empty() || tail.split('/').any(|seg| seg == ".." || seg == ".") {
                return Err(Error::InvalidArgument("invalid WebDAV ARN".into()));
            }
        }
        "platform-table" => {
            let Some(tail) = resource.strip_prefix("service/") else {
                return Err(Error::InvalidArgument(
                    "PlatformTable ARN requires service/<service>/<table>".into(),
                ));
            };
            let Some((svc, tbl)) = tail.split_once('/') else {
                return Err(Error::InvalidArgument(
                    "PlatformTable ARN requires service/<service>/<table>".into(),
                ));
            };
            if svc.is_empty() || tbl.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument(
                    "invalid PlatformTable ARN resource".into(),
                ));
            }
        }
        "secretsmanager" => {
            let Some(tail) = resource.strip_prefix("secret:") else {
                return Err(Error::InvalidArgument(
                    "SecretsManager ARN requires secret:<name>".into(),
                ));
            };
            if tail.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument(
                    "invalid SecretsManager secret ARN".into(),
                ));
            }
        }
        "kms" => {
            let Some(tail) = resource
                .strip_prefix("key/")
                .or_else(|| resource.strip_prefix("alias/"))
            else {
                return Err(Error::InvalidArgument(
                    "KMS ARN requires key/<id> or alias/<name>".into(),
                ));
            };
            if tail.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument("invalid KMS ARN resource".into()));
            }
        }
        "pki" | "ssh" => {
            let Some(tail) = resource.strip_prefix("role/") else {
                return Err(Error::InvalidArgument(
                    "PKI/SSH ARN requires role/<name>".into(),
                ));
            };
            if tail.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument("invalid PKI/SSH role ARN".into()));
            }
        }
        "rds-db" => {
            let Some(tail) = resource.strip_prefix("dbuser:") else {
                return Err(Error::InvalidArgument(
                    "RDS IAM DB ARN requires dbuser:<cluster>/<dbuser>".into(),
                ));
            };
            let Some((cluster, dbuser)) = tail.split_once('/') else {
                return Err(Error::InvalidArgument(
                    "RDS IAM DB ARN requires dbuser:<cluster>/<dbuser>".into(),
                ));
            };
            if cluster.is_empty()
                || dbuser.is_empty()
                || dbuser.contains('/')
                || has_unsafe_path_segments(tail)
            {
                return Err(Error::InvalidArgument("invalid RDS IAM DB ARN".into()));
            }
        }
        "rdb" => {
            let Some(name) = resource
                .strip_prefix("cluster:")
                .or_else(|| resource.strip_prefix("db:"))
                .or_else(|| resource.strip_prefix("subgrp:"))
            else {
                return Err(Error::InvalidArgument(
                    "RDB/RDS ARN requires cluster:<name>, db:<name>, or subgrp:<name>".into(),
                ));
            };
            if name.is_empty() || name.contains('/') || has_unsafe_path_segments(name) {
                return Err(Error::InvalidArgument("invalid RDB/RDS ARN".into()));
            }
        }
        "kvstore" => {
            if let Some(tail) = resource.strip_prefix("user:") {
                let Some((cluster, user)) = tail.split_once('/') else {
                    return Err(Error::InvalidArgument(
                        "KVStore/ElastiCache user ARN requires user:<cluster>/<user>".into(),
                    ));
                };
                if cluster.is_empty()
                    || user.is_empty()
                    || user.contains('/')
                    || has_unsafe_path_segments(tail)
                {
                    return Err(Error::InvalidArgument(
                        "invalid KVStore/ElastiCache user ARN".into(),
                    ));
                }
            } else if let Some(name) = resource
                .strip_prefix("cluster:")
                .or_else(|| resource.strip_prefix("usergroup:"))
                .or_else(|| resource.strip_prefix("replicationgroup:"))
                .or_else(|| resource.strip_prefix("snapshot:"))
            {
                if name.is_empty() || name.contains('/') || has_unsafe_path_segments(name) {
                    return Err(Error::InvalidArgument(
                        "invalid KVStore/ElastiCache ARN".into(),
                    ));
                }
            } else {
                return Err(Error::InvalidArgument(
                    "KVStore/ElastiCache ARN requires cluster:<name>, user:<cluster>/<user>, usergroup:<name>, replicationgroup:<name>, or snapshot:<name>".into(),
                ));
            }
        }
        "stack" => {
            let parts: Vec<_> = resource.split('/').collect();
            if !matches!(parts.as_slice(), ["stack", _] | ["stack", _, "branch", _])
                || parts.contains(&"")
                || has_unsafe_path_segments(resource)
            {
                return Err(Error::InvalidArgument("invalid stack ARN".into()));
            }
        }
        "branch" => {
            let Some(name) = resource.strip_prefix("stack/") else {
                return Err(Error::InvalidArgument(
                    "Branch ARN requires stack/<name>".into(),
                ));
            };
            if name.is_empty() || has_unsafe_path_segments(name) {
                return Err(Error::InvalidArgument("invalid Branch stack ARN".into()));
            }
        }
        "function" => {
            if let Some(uuid) = resource.strip_prefix("event-source-mapping:") {
                if uuid.is_empty()
                    || uuid.len() > 128
                    || !uuid
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(Error::InvalidArgument(
                        "invalid Function/Lambda event source mapping ARN".into(),
                    ));
                }
                return Ok(());
            }
            let Some(tail) = resource.strip_prefix("function:") else {
                return Err(Error::InvalidArgument(
                    "Function/Lambda ARN requires function:<name>[:<qualifier>] or event-source-mapping:<uuid>".into(),
                ));
            };
            let (name, qualifier) = match tail.split_once(':') {
                Some((n, q)) => (n, Some(q)),
                None => (tail, None),
            };
            if name.is_empty() || name.contains('/') || has_unsafe_path_segments(name) {
                return Err(Error::InvalidArgument("invalid Function/Lambda ARN".into()));
            }
            if let Some(q) = qualifier
                && (q.is_empty()
                    || q.contains(':')
                    || q.contains('/')
                    || has_unsafe_path_segments(q))
            {
                return Err(Error::InvalidArgument(
                    "invalid Function/Lambda qualifier ARN".into(),
                ));
            }
        }
        _ => {
            if resource.split('/').any(|seg| seg == "..") {
                return Err(Error::InvalidArgument(
                    "ARN resource must not contain '..'".into(),
                ));
            }
        }
    }
    Ok(())
}
