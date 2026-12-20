//! Cluster input validation and engine normalization.

use model::{Error, Result};
use std::{collections::BTreeMap, net::IpAddr};

pub const CANONICAL_ENGINE: &str = "kvstore";
pub const MAX_CLUSTER_TAGS: usize = 50;
pub const MAX_TAG_KEY_LEN: usize = 128;
pub const MAX_TAG_VALUE_LEN: usize = 256;
pub const MAX_CLUSTER_ID_LEN: usize = 63;
pub const MAX_NAMESPACE_LEN: usize = 128;
pub const MAX_ENDPOINT_HOST_LEN: usize = 255;

pub(super) fn validate_cluster_ref(namespace: &str, cluster_id: &str) -> Result<()> {
    validate_namespace(namespace)?;
    validate_cluster_id(cluster_id)
}

pub fn validate_cluster_id(cluster_id: &str) -> Result<()> {
    let valid = !cluster_id.is_empty()
        && cluster_id.len() <= MAX_CLUSTER_ID_LEN
        && !cluster_id.starts_with("__")
        && cluster_id
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && cluster_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err(Error::InvalidArgument(
            "cluster_id must be 1..=63 ASCII alphanumeric, '-' or '_' chars".into(),
        ));
    }
    Ok(())
}

pub fn validate_namespace(namespace: &str) -> Result<()> {
    if namespace.is_empty()
        || namespace.len() > MAX_NAMESPACE_LEN
        || namespace.contains(':')
        || namespace.contains('/')
        || namespace.contains("..")
        || namespace.starts_with("__")
    {
        return Err(Error::InvalidArgument("invalid namespace".into()));
    }
    Ok(())
}

pub fn validate_tags(tags: &BTreeMap<String, String>) -> Result<()> {
    if tags.len() > MAX_CLUSTER_TAGS {
        return Err(Error::InvalidArgument(
            format!("cluster tags exceed maximum of {MAX_CLUSTER_TAGS}").into(),
        ));
    }
    for (k, v) in tags {
        validate_tag_key(k)?;
        if v.len() > MAX_TAG_VALUE_LEN {
            return Err(Error::InvalidArgument(
                format!("tag value exceeds {MAX_TAG_VALUE_LEN} bytes").into(),
            ));
        }
    }
    Ok(())
}

pub fn validate_tag_keys(keys: &[String]) -> Result<()> {
    if keys.len() > MAX_CLUSTER_TAGS {
        return Err(Error::InvalidArgument(
            format!("tag keys exceed maximum of {MAX_CLUSTER_TAGS}").into(),
        ));
    }
    for key in keys {
        validate_tag_key(key)?;
    }
    Ok(())
}

fn validate_tag_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > MAX_TAG_KEY_LEN || key.starts_with("__") {
        return Err(Error::InvalidArgument(
            format!("tag key must be 1..={MAX_TAG_KEY_LEN} bytes and not start with '__'").into(),
        ));
    }
    Ok(())
}

pub(super) fn normalize_engine(raw: Option<&str>) -> Result<String> {
    match raw.map(str::trim) {
        None | Some("kvstore") | Some("valkey") | Some("redis") => Ok(CANONICAL_ENGINE.to_owned()),
        Some(other) => Err(Error::InvalidArgument(
            format!("unsupported engine '{other}'; expected 'kvstore' or 'valkey'").into(),
        )),
    }
}

pub(super) fn valid_public_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        return !ip.is_unspecified()
            && !ip.is_multicast()
            && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    }
    !host.is_empty()
        && host.len() <= MAX_ENDPOINT_HOST_LEN
        && host.strip_suffix('.').unwrap_or(host).split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && label.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        // Do not accept malformed IP literals as DNS names.
        && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}
