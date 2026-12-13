//! Canonical row and trace wire format for the shared access-denial table.

pub mod trace;

use crate::{
    authz::{DenyKind, EvalTrace, validate_namespace},
    table::{AttributeValue, Item, validate_item_with_limit},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use self::trace::{decode_trace, encode_trace};

/// Retention period for stored access denials (7 days).
pub const ACCESS_DENIAL_TTL_SECS: u64 = 7 * 86_400;
pub const MAX_REQUEST_ID_LEN: usize = 128;
/// Maximum JSON body size for a denial list response.
pub const MAX_DENIAL_PAGE_BYTES: usize = 4 * 1024 * 1024;
// A 2 MiB decoded trace plus even the worst-case JSON escaping of this row fits one page.
const MAX_DENIAL_ITEM_BYTES: usize = 128 * 1024;
const MAX_INGEST_CLOCK_SKEW_SECS: u64 = 60;

pub const ATTR_ACCOUNT: &str = "account";
pub const ATTR_REQUEST_ID: &str = "request_id";
pub const ATTR_AT_MS: &str = "at_ms";
pub const ATTR_PRINCIPAL_ARN: &str = "principal_arn";
const ATTR_CONTEXT: &str = "context";
const ATTR_OWNER_ID: &str = "owner_id";
pub const ATTR_ACTION: &str = "action";
const ATTR_RESOURCE: &str = "resource";
const ATTR_SERVICE: &str = "service";
const ATTR_DENY_REASON: &str = "deny_reason";
const ATTR_TRACE: &str = "trace";
const ATTR_TRUNCATED: &str = "truncated";
const ATTR_SOURCE_IP: &str = "source_ip";
pub const ATTR_TTL: &str = "ttl";

/// Replayable condition inputs and presence flags. Never persist policy documents or tags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenialContext {
    pub secure_transport: Option<bool>,
    pub s3_prefix: Option<String>,
    pub s3_delimiter: Option<String>,
    pub session_policy: bool,
    pub resource_policy: bool,
    pub resource_tags: bool,
    pub incomplete: bool,
}

/// Persistent access-denial record stored in `_gamja.auth.denials`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessDenialRecord {
    pub account: String,
    pub request_id: String,
    pub at_ms: u64,
    pub principal_arn: String,
    #[serde(skip)]
    pub owner_id: Option<String>,
    pub action: String,
    pub resource: String,
    pub service: String,
    pub deny_reason: DenyKind,
    pub trace: EvalTrace,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<DenialContext>,
    pub ttl: u64,
}

impl AccessDenialRecord {
    /// Compute the 7-day Unix epoch-second TTL for a denial recorded at `at_ms`.
    pub const fn ttl_for_at_ms(at_ms: u64) -> u64 {
        (at_ms / 1_000).saturating_add(ACCESS_DENIAL_TTL_SECS)
    }

    /// Encode the canonical platform-table item.
    pub fn encode_item(&self) -> Result<Item> {
        let encoded = encode_trace(&self.trace)?;
        let mut attrs = BTreeMap::new();
        attrs.insert(
            ATTR_ACCOUNT.to_owned(),
            AttributeValue::S(self.account.clone()),
        );
        attrs.insert(
            ATTR_REQUEST_ID.to_owned(),
            AttributeValue::S(self.request_id.clone()),
        );
        attrs.insert(
            ATTR_AT_MS.to_owned(),
            AttributeValue::N(self.at_ms.to_string()),
        );
        attrs.insert(
            ATTR_PRINCIPAL_ARN.to_owned(),
            AttributeValue::S(self.principal_arn.clone()),
        );
        if let Some(owner_id) = &self.owner_id {
            attrs.insert(
                ATTR_OWNER_ID.to_owned(),
                AttributeValue::S(owner_id.clone()),
            );
        }
        attrs.insert(
            ATTR_ACTION.to_owned(),
            AttributeValue::S(self.action.clone()),
        );
        attrs.insert(
            ATTR_RESOURCE.to_owned(),
            AttributeValue::S(self.resource.clone()),
        );
        attrs.insert(
            ATTR_SERVICE.to_owned(),
            AttributeValue::S(self.service.clone()),
        );
        attrs.insert(
            ATTR_DENY_REASON.to_owned(),
            AttributeValue::S(deny_kind_as_str(self.deny_reason).to_owned()),
        );
        attrs.insert(ATTR_TRACE.to_owned(), AttributeValue::B(encoded.bytes));
        attrs.insert(
            ATTR_TRUNCATED.to_owned(),
            AttributeValue::Bool(encoded.truncated || self.truncated),
        );
        if let Some(ref source_ip) = self.source_ip {
            attrs.insert(
                ATTR_SOURCE_IP.to_owned(),
                AttributeValue::S(source_ip.clone()),
            );
        }
        if let Some(context) = &self.context {
            attrs.insert(
                ATTR_CONTEXT.into(),
                AttributeValue::S(
                    serde_json::to_string(context)
                        .map_err(|_| Error::InvalidArgument("invalid denial context".into()))?,
                ),
            );
        }
        attrs.insert(ATTR_TTL.to_owned(), AttributeValue::N(self.ttl.to_string()));
        Ok(attrs)
    }
}

pub fn validate_request_id(request_id: &str) -> Result<()> {
    if request_id.is_empty()
        || request_id.len() > MAX_REQUEST_ID_LEN
        || request_id.contains('/')
        || request_id.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument("invalid denial request ID".into()));
    }
    Ok(())
}

/// Validate untrusted gateway input using the same decoder as denial reads.
pub fn validate_gateway_insert(item: &Item, now_secs: u64) -> Result<()> {
    validate_item_with_limit(item, MAX_DENIAL_ITEM_BYTES)?;
    let record =
        decode_item(item).map_err(|error| Error::InvalidArgument(error.to_string().into()))?;
    if record.ttl != AccessDenialRecord::ttl_for_at_ms(record.at_ms)
        || record.ttl <= now_secs
        || record.at_ms / 1_000 > now_secs.saturating_add(MAX_INGEST_CLOCK_SKEW_SECS)
    {
        return Err(Error::InvalidArgument(
            "denial record is outside the retention window".into(),
        ));
    }
    Ok(())
}

pub fn item_owner_id(item: &Item) -> Option<&str> {
    match item.get(ATTR_OWNER_ID) {
        Some(AttributeValue::S(id)) => Some(id),
        _ => None,
    }
}

pub fn decode_item(item: &Item) -> Result<AccessDenialRecord> {
    if !item.keys().all(|name| {
        matches!(
            name.as_str(),
            ATTR_ACCOUNT
                | ATTR_REQUEST_ID
                | ATTR_AT_MS
                | ATTR_PRINCIPAL_ARN
                | ATTR_OWNER_ID
                | ATTR_ACTION
                | ATTR_RESOURCE
                | ATTR_SERVICE
                | ATTR_DENY_REASON
                | ATTR_TRACE
                | ATTR_TRUNCATED
                | ATTR_SOURCE_IP
                | ATTR_CONTEXT
                | ATTR_TTL
        )
    }) {
        return Err(Error::Corruption("unknown denial item attribute".into()));
    }
    let account = req_str(item, ATTR_ACCOUNT)?.to_owned();
    let request_id = req_str(item, ATTR_REQUEST_ID)?.to_owned();
    validate_namespace(&account).map_err(|_| Error::Corruption("invalid denial account".into()))?;
    validate_request_id(&request_id)
        .map_err(|_| Error::Corruption("invalid denial record request ID".into()))?;
    let at_ms = req_u64(item, ATTR_AT_MS)?;
    let principal_arn = req_str(item, ATTR_PRINCIPAL_ARN)?.to_owned();
    let action = req_str(item, ATTR_ACTION)?.to_owned();
    let resource = req_str(item, ATTR_RESOURCE)?.to_owned();
    let service = req_str(item, ATTR_SERVICE)?.to_owned();
    if [&principal_arn, &action, &resource, &service]
        .into_iter()
        .any(|value| value.is_empty())
    {
        return Err(Error::Corruption("empty required denial metadata".into()));
    }
    let owner = match item.get(ATTR_OWNER_ID) {
        Some(AttributeValue::S(id))
            if id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Some(id.clone())
        }
        None => None,
        _ => return Err(Error::Corruption("invalid denial owner ID".into())),
    };
    let deny_reason = parse_deny_kind(req_str(item, ATTR_DENY_REASON)?)?;
    let trace_bytes = match item.get(ATTR_TRACE) {
        Some(AttributeValue::B(bytes)) => bytes.as_slice(),
        _ => {
            return Err(Error::Corruption(
                "missing or invalid denial trace bytes".into(),
            ));
        }
    };
    let mut trace = decode_trace(trace_bytes)?;
    if trace.decision.deny_kind() != Some(deny_reason) || trace.decision.trace().is_some() {
        return Err(Error::Corruption("invalid denial trace decision".into()));
    }
    let truncated_attr = match item.get(ATTR_TRUNCATED) {
        Some(AttributeValue::Bool(b)) => *b,
        _ => {
            return Err(Error::Corruption(
                "invalid denial truncated attribute".into(),
            ));
        }
    };
    let truncated = truncated_attr || trace.truncated;
    trace.truncated = truncated;
    let source_ip = match item.get(ATTR_SOURCE_IP) {
        Some(AttributeValue::S(ip)) if ip.parse::<std::net::IpAddr>().is_ok() => Some(ip.clone()),
        None => None,
        _ => {
            return Err(Error::Corruption(
                "invalid denial source_ip attribute".into(),
            ));
        }
    };
    let ttl = req_u64(item, ATTR_TTL)?;
    Ok(AccessDenialRecord {
        account,
        request_id,
        at_ms,
        principal_arn,
        owner_id: owner,
        action,
        resource,
        service,
        deny_reason,
        trace,
        truncated,
        source_ip,
        context: item
            .get(ATTR_CONTEXT)
            .map(|_| {
                serde_json::from_str(req_str(item, ATTR_CONTEXT)?)
                    .map_err(|_| Error::Corruption("invalid denial context".into()))
            })
            .transpose()?,
        ttl,
    })
}

pub fn req_str<'a>(item: &'a Item, attr: &str) -> Result<&'a str> {
    match item.get(attr) {
        Some(AttributeValue::S(s)) => Ok(s),
        _ => Err(Error::Corruption(
            format!("missing or invalid string attribute '{attr}' in denial item").into(),
        )),
    }
}

pub fn req_u64(item: &Item, attr: &str) -> Result<u64> {
    match item.get(attr) {
        Some(AttributeValue::N(n)) => n.parse::<u64>().map_err(|_| {
            Error::Corruption(format!("invalid numeric attribute '{attr}' in denial item").into())
        }),
        _ => Err(Error::Corruption(
            format!("missing or invalid numeric attribute '{attr}' in denial item").into(),
        )),
    }
}

const fn deny_kind_as_str(kind: DenyKind) -> &'static str {
    match kind {
        DenyKind::Credential => "credential",
        DenyKind::Quarantine => "quarantine",
        DenyKind::Staleness => "staleness",
        DenyKind::ExplicitDeny => "explicit_deny",
        DenyKind::ImplicitDeny => "implicit_deny",
        DenyKind::AuthoringBoundary => "authoring_boundary",
        DenyKind::PermissionBoundary => "permission_boundary",
        DenyKind::SessionPolicy => "session_policy",
    }
}

fn parse_deny_kind(raw: &str) -> Result<DenyKind> {
    match raw {
        "credential" => Ok(DenyKind::Credential),
        "quarantine" => Ok(DenyKind::Quarantine),
        "staleness" => Ok(DenyKind::Staleness),
        "explicit_deny" => Ok(DenyKind::ExplicitDeny),
        "implicit_deny" => Ok(DenyKind::ImplicitDeny),
        "authoring_boundary" => Ok(DenyKind::AuthoringBoundary),
        "permission_boundary" => Ok(DenyKind::PermissionBoundary),
        "session_policy" => Ok(DenyKind::SessionPolicy),
        _ => Err(Error::Corruption(
            format!("unknown denial reason '{raw}'").into(),
        )),
    }
}

#[cfg(test)]
mod tests;
