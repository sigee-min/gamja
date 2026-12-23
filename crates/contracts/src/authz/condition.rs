//! IAM condition operators, condition keys, IPv4/IPv6 CIDR matching, and two-phase context needs.

use super::vars::{TemplateContext, VarTemplate};
use model::{Error, Result, time::parse_rfc3339_utc};
use std::{collections::BTreeSet, net::IpAddr};

/// Base IAM condition operator kind (before `ForAnyValue:` / `ForAllValues:` / `IfExists`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseOp {
    StringEquals,
    StringNotEquals,
    StringEqualsIgnoreCase,
    StringNotEqualsIgnoreCase,
    StringLike,
    StringNotLike,
    ArnEquals,
    ArnNotEquals,
    ArnLike,
    ArnNotLike,
    NumericEquals,
    NumericNotEquals,
    NumericLessThan,
    NumericLessThanEquals,
    NumericGreaterThan,
    NumericGreaterThanEquals,
    DateEquals,
    DateNotEquals,
    DateLessThan,
    DateLessThanEquals,
    DateGreaterThan,
    DateGreaterThanEquals,
    Bool,
    IpAddress,
    NotIpAddress,
    Null,
}

impl BaseOp {
    pub fn is_negated(self) -> bool {
        matches!(
            self,
            Self::StringNotEquals
                | Self::StringNotEqualsIgnoreCase
                | Self::StringNotLike
                | Self::ArnNotEquals
                | Self::ArnNotLike
                | Self::NumericNotEquals
                | Self::DateNotEquals
                | Self::NotIpAddress
        )
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "StringEquals" => Some(Self::StringEquals),
            "StringNotEquals" => Some(Self::StringNotEquals),
            "StringEqualsIgnoreCase" => Some(Self::StringEqualsIgnoreCase),
            "StringNotEqualsIgnoreCase" => Some(Self::StringNotEqualsIgnoreCase),
            "StringLike" => Some(Self::StringLike),
            "StringNotLike" => Some(Self::StringNotLike),
            "ArnEquals" => Some(Self::ArnEquals),
            "ArnNotEquals" => Some(Self::ArnNotEquals),
            "ArnLike" => Some(Self::ArnLike),
            "ArnNotLike" => Some(Self::ArnNotLike),
            "NumericEquals" => Some(Self::NumericEquals),
            "NumericNotEquals" => Some(Self::NumericNotEquals),
            "NumericLessThan" => Some(Self::NumericLessThan),
            "NumericLessThanEquals" => Some(Self::NumericLessThanEquals),
            "NumericGreaterThan" => Some(Self::NumericGreaterThan),
            "NumericGreaterThanEquals" => Some(Self::NumericGreaterThanEquals),
            "DateEquals" => Some(Self::DateEquals),
            "DateNotEquals" => Some(Self::DateNotEquals),
            "DateLessThan" => Some(Self::DateLessThan),
            "DateLessThanEquals" => Some(Self::DateLessThanEquals),
            "DateGreaterThan" => Some(Self::DateGreaterThan),
            "DateGreaterThanEquals" => Some(Self::DateGreaterThanEquals),
            "Bool" => Some(Self::Bool),
            "IpAddress" => Some(Self::IpAddress),
            "NotIpAddress" => Some(Self::NotIpAddress),
            "Null" => Some(Self::Null),
            _ => None,
        }
    }
}

/// Multi-value set quantifier for IAM conditions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetQualifier {
    Single,
    ForAnyValue,
    ForAllValues,
}

/// Parsed condition operator with optional set quantifier and `IfExists` modifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConditionOp {
    pub base: BaseOp,
    pub set: SetQualifier,
    pub if_exists: bool,
}

impl ConditionOp {
    pub fn parse(raw: &str) -> Result<Self> {
        let (set, rest) = if let Some(r) = raw.strip_prefix("ForAnyValue:") {
            (SetQualifier::ForAnyValue, r)
        } else if let Some(r) = raw.strip_prefix("ForAllValues:") {
            (SetQualifier::ForAllValues, r)
        } else {
            (SetQualifier::Single, raw)
        };
        let (if_exists, base_str) = if let Some(r) = rest.strip_suffix("IfExists") {
            (true, r)
        } else {
            (false, rest)
        };
        let base = BaseOp::parse(base_str).ok_or_else(|| {
            Error::InvalidArgument(format!("unsupported IAM condition operator '{raw}'").into())
        })?;
        if base == BaseOp::Null && (if_exists || set != SetQualifier::Single) {
            return Err(Error::InvalidArgument(
                "Null condition operator does not accept IfExists or set qualifiers".into(),
            ));
        }
        Ok(Self {
            base,
            set,
            if_exists,
        })
    }
}

/// Canonical validated IAM condition key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionKey {
    AwsSourceIp,
    AwsSourceArn,
    AwsSourceAccount,
    AwsSecureTransport,
    AwsCurrentTime,
    AwsEpochTime,
    AwsPrincipalArn,
    AwsPrincipalTag(String),
    AwsRequestTag(String),
    AwsTagKeys,
    AwsResourceTag(String),
    AwsUserId,
    GamjaNamespace,
    GamjaIssuer,
    GamjaSub,
    GamjaAud,
    GamjaClaim(String),
    GamjaTargetRoleName,
    GamjaAuthMethod,
    GamjaAllowConsoleAdmin,
    GamjaEmailVerified,
    GamjaBranchId,
    S3Prefix,
    S3Delimiter,
    S3MaxKeys,
    S3ExistingObjectTag(String),
    DynamoDbLeadingKeys,
    StsExternalId,
    StsRoleSessionName,
    StsSourceIdentity,
    IamPassedToService,
    OidcIssuerSub(String),
    OidcIssuerAud(String),
}

impl ConditionKey {
    /// Parse and validate a condition key; unknown keys fail closed at compile time.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.len() > 512 || raw.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("invalid IAM condition key".into()));
        }
        if let Some(static_key) = parse_static_condition_key(raw) {
            return Ok(static_key);
        }
        if let Some((prefix, suffix)) = raw.split_once('/')
            && !suffix.is_empty()
            && suffix.len() <= 128
            && !suffix.chars().any(char::is_control)
        {
            if prefix.eq_ignore_ascii_case("aws:PrincipalTag") {
                return Ok(Self::AwsPrincipalTag(suffix.to_owned()));
            }
            if prefix.eq_ignore_ascii_case("aws:RequestTag") {
                return Ok(Self::AwsRequestTag(suffix.to_owned()));
            }
            if prefix.eq_ignore_ascii_case("aws:ResourceTag") {
                return Ok(Self::AwsResourceTag(suffix.to_owned()));
            }
            if prefix.eq_ignore_ascii_case("s3:ExistingObjectTag") {
                return Ok(Self::S3ExistingObjectTag(suffix.to_owned()));
            }
            if prefix.eq_ignore_ascii_case("gamja:claim") {
                return Ok(Self::GamjaClaim(suffix.to_owned()));
            }
        }
        // Dynamic OIDC issuer keys: `<issuer-host-path>:sub` or `<issuer-host-path>:aud`
        if let Some((issuer_hp, claim)) = raw.rsplit_once(':')
            && matches!(claim, "sub" | "aud")
            && is_valid_issuer_host_path(issuer_hp)
        {
            return if claim == "sub" {
                Ok(Self::OidcIssuerSub(issuer_hp.to_owned()))
            } else {
                Ok(Self::OidcIssuerAud(issuer_hp.to_owned()))
            };
        }

        Err(Error::InvalidArgument(
            format!("unknown IAM condition key '{raw}'").into(),
        ))
    }

    pub fn template_context(&self) -> TemplateContext {
        match self {
            Self::S3Prefix | Self::DynamoDbLeadingKeys | Self::AwsSourceArn => {
                TemplateContext::PathOrArn
            }
            _ => TemplateContext::PlainValue,
        }
    }
}

fn parse_static_condition_key(raw: &str) -> Option<ConditionKey> {
    const TABLE: &[(&str, ConditionKey)] = &[
        ("aws:sourceip", ConditionKey::AwsSourceIp),
        ("aws:sourcearn", ConditionKey::AwsSourceArn),
        ("aws:sourceaccount", ConditionKey::AwsSourceAccount),
        ("aws:securetransport", ConditionKey::AwsSecureTransport),
        ("aws:currenttime", ConditionKey::AwsCurrentTime),
        ("aws:epochtime", ConditionKey::AwsEpochTime),
        ("aws:principalarn", ConditionKey::AwsPrincipalArn),
        ("aws:tagkeys", ConditionKey::AwsTagKeys),
        ("aws:userid", ConditionKey::AwsUserId),
        ("gamja:namespace", ConditionKey::GamjaNamespace),
        ("gamja:issuer", ConditionKey::GamjaIssuer),
        ("gamja:sub", ConditionKey::GamjaSub),
        ("gamja:aud", ConditionKey::GamjaAud),
        ("gamja:target_role_name", ConditionKey::GamjaTargetRoleName),
        ("gamja:authmethod", ConditionKey::GamjaAuthMethod),
        (
            "gamja:allow_console_admin",
            ConditionKey::GamjaAllowConsoleAdmin,
        ),
        ("gamja:email_verified", ConditionKey::GamjaEmailVerified),
        ("gamja:branchid", ConditionKey::GamjaBranchId),
        ("s3:prefix", ConditionKey::S3Prefix),
        ("s3:delimiter", ConditionKey::S3Delimiter),
        ("s3:max-keys", ConditionKey::S3MaxKeys),
        ("dynamodb:leadingkeys", ConditionKey::DynamoDbLeadingKeys),
        ("sts:externalid", ConditionKey::StsExternalId),
        ("sts:rolesessionname", ConditionKey::StsRoleSessionName),
        ("sts:sourceidentity", ConditionKey::StsSourceIdentity),
        ("iam:passedtoservice", ConditionKey::IamPassedToService),
    ];
    TABLE
        .iter()
        .find(|(name, _)| raw.eq_ignore_ascii_case(name))
        .map(|(_, key)| key.clone())
}

fn is_valid_issuer_host_path(hp: &str) -> bool {
    if hp.is_empty()
        || hp.len() > 256
        || hp.chars().any(|c| c.is_whitespace() || c.is_control())
        || hp.contains(['*', '?'])
    {
        return false;
    }
    let reserved = [
        "aws",
        "gamja",
        "s3",
        "dynamodb",
        "sts",
        "iam",
        "lambda",
        "vector",
        "gamjavector",
        "registry",
        "webdav",
        "peer",
    ];
    if reserved.iter().any(|r| hp.eq_ignore_ascii_case(r)) {
        return false;
    }
    hp.contains('.') || hp.contains('/')
}

/// Pre-compiled CIDR representation (IPv4 or IPv6) with zero external crates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidrBlock {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrBlock {
    pub fn parse(raw: &str) -> Result<Self> {
        let (addr_str, prefix_opt) = match raw.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (raw, None),
        };
        let ip: IpAddr = addr_str.parse().map_err(|_| {
            Error::InvalidArgument(format!("invalid CIDR IP address '{raw}'").into())
        })?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_opt {
                    Some(p) => p.parse::<u32>().map_err(|_| {
                        Error::InvalidArgument(format!("invalid IPv4 CIDR '{raw}'").into())
                    })?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(Error::InvalidArgument(
                        format!("IPv4 CIDR prefix > 32 in '{raw}'").into(),
                    ));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_opt {
                    Some(p) => p.parse::<u32>().map_err(|_| {
                        Error::InvalidArgument(format!("invalid IPv6 CIDR '{raw}'").into())
                    })?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(Error::InvalidArgument(
                        format!("IPv6 CIDR prefix > 128 in '{raw}'").into(),
                    ));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            (Self::V4 { network, mask }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| (u32::from(v4) & mask) == network),
            _ => false,
        }
    }
}

/// Pre-compiled right-hand side value for a condition check.
#[derive(Clone, Debug)]
pub enum CompiledConditionValue {
    Template(VarTemplate),
    Number(f64),
    DateEpochSecs(u64),
    Bool(bool),
    Cidr(CidrBlock),
}

impl CompiledConditionValue {
    pub fn compile(op: BaseOp, key: &ConditionKey, raw: &str) -> Result<Self> {
        match op {
            BaseOp::NumericEquals
            | BaseOp::NumericNotEquals
            | BaseOp::NumericLessThan
            | BaseOp::NumericLessThanEquals
            | BaseOp::NumericGreaterThan
            | BaseOp::NumericGreaterThanEquals => {
                if raw.contains("${") {
                    return Ok(Self::Template(VarTemplate::compile(
                        raw,
                        TemplateContext::PlainValue,
                    )?));
                }
                Ok(Self::Number(parse_finite_f64(raw)?))
            }
            BaseOp::DateEquals
            | BaseOp::DateNotEquals
            | BaseOp::DateLessThan
            | BaseOp::DateLessThanEquals
            | BaseOp::DateGreaterThan
            | BaseOp::DateGreaterThanEquals => {
                if raw.contains("${") {
                    return Ok(Self::Template(VarTemplate::compile(
                        raw,
                        TemplateContext::PlainValue,
                    )?));
                }
                Ok(Self::DateEpochSecs(parse_date_secs(raw)?))
            }
            BaseOp::Bool | BaseOp::Null => Ok(Self::Bool(parse_bool(raw)?)),
            BaseOp::IpAddress | BaseOp::NotIpAddress => {
                if raw.contains("${") {
                    return Ok(Self::Template(VarTemplate::compile(
                        raw,
                        TemplateContext::PlainValue,
                    )?));
                }
                Ok(Self::Cidr(CidrBlock::parse(raw)?))
            }
            _ => Ok(Self::Template(VarTemplate::compile(
                raw,
                key.template_context(),
            )?)),
        }
    }
}

/// One compiled condition predicate `(op, key, values)`.
#[derive(Clone, Debug)]
pub struct CompiledCondition {
    pub op: ConditionOp,
    pub key: ConditionKey,
    pub values: Vec<CompiledConditionValue>,
}

/// Context key requirements reported by [`super::eval::needs`] so callers lazy-load resource tags only when needed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextNeeds {
    pub needs_resource_tags: bool,
    pub resource_tag_keys: BTreeSet<String>,
    pub needs_existing_object_tags: bool,
    pub existing_object_tag_keys: BTreeSet<String>,
    pub needs_leading_keys: bool,
    /// A statement in scope reads the evaluation clock.
    pub needs_current_time: bool,
}

impl ContextNeeds {
    pub fn record_key(&mut self, key: &ConditionKey) {
        // Exhaustive on purpose: a new key must say here whether it reads the clock.
        match key {
            ConditionKey::AwsCurrentTime | ConditionKey::AwsEpochTime => {
                self.needs_current_time = true;
            }
            ConditionKey::AwsResourceTag(k) => {
                self.needs_resource_tags = true;
                self.resource_tag_keys.insert(k.clone());
            }
            ConditionKey::S3ExistingObjectTag(k) => {
                self.needs_existing_object_tags = true;
                self.existing_object_tag_keys.insert(k.clone());
            }
            ConditionKey::DynamoDbLeadingKeys => {
                self.needs_leading_keys = true;
            }
            ConditionKey::AwsSourceIp
            | ConditionKey::AwsSourceArn
            | ConditionKey::AwsSourceAccount
            | ConditionKey::AwsSecureTransport
            | ConditionKey::AwsPrincipalArn
            | ConditionKey::AwsPrincipalTag(_)
            | ConditionKey::AwsRequestTag(_)
            | ConditionKey::AwsTagKeys
            | ConditionKey::AwsUserId
            | ConditionKey::GamjaNamespace
            | ConditionKey::GamjaIssuer
            | ConditionKey::GamjaSub
            | ConditionKey::GamjaAud
            | ConditionKey::GamjaClaim(_)
            | ConditionKey::GamjaTargetRoleName
            | ConditionKey::GamjaAuthMethod
            | ConditionKey::GamjaAllowConsoleAdmin
            | ConditionKey::GamjaEmailVerified
            | ConditionKey::GamjaBranchId
            | ConditionKey::S3Prefix
            | ConditionKey::S3Delimiter
            | ConditionKey::S3MaxKeys
            | ConditionKey::StsExternalId
            | ConditionKey::StsRoleSessionName
            | ConditionKey::StsSourceIdentity
            | ConditionKey::IamPassedToService
            | ConditionKey::OidcIssuerSub(_)
            | ConditionKey::OidcIssuerAud(_) => {}
        }
    }
}

pub fn parse_finite_f64(raw: &str) -> Result<f64> {
    let val = raw.trim().parse::<f64>().map_err(|_| {
        Error::InvalidArgument(format!("invalid numeric condition value '{raw}'").into())
    })?;
    if !val.is_finite() {
        return Err(Error::InvalidArgument(
            "numeric condition value must be finite".into(),
        ));
    }
    Ok(val)
}

pub fn parse_date_secs(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if trimmed.bytes().all(|b| b.is_ascii_digit()) && !trimmed.is_empty() {
        return trimmed.parse::<u64>().map_err(|_| {
            Error::InvalidArgument(format!("invalid epoch date value '{raw}'").into())
        });
    }
    parse_rfc3339_utc(trimmed)
}

pub fn parse_bool(raw: &str) -> Result<bool> {
    match raw {
        "true" | "True" => Ok(true),
        "false" | "False" => Ok(false),
        _ => Err(Error::InvalidArgument(
            format!("invalid boolean condition value '{raw}'").into(),
        )),
    }
}
