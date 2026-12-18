//! Dual AWS + Gamja ARN parsing, canonicalization, and section-aware wildcard matching.

use super::{arn_validate::validate_resource_by_service, quota::validate_namespace};
use model::{Error, Result, pattern::glob_match};

/// AWS-compatible 12-digit root account alias mapped canonically to Gamja `"root"`.
pub const AWS_ROOT_ACCOUNT_ALIAS: &str = "000000000000";

/// Single Source of Truth mapping `(aws_wire_service, gamja_canonical_service)` alias pairs.
const SERVICE_ALIASES: &[(&str, &str)] = &[
    ("ecr", "registry"),
    ("lambda", "function"),
    ("dynamodb", "table"),
    ("rds", "rdb"),
    ("gamjavector", "vector"),
    ("elasticache", "kvstore"),
];

/// Map an AWS or Gamja ARN service identifier to its canonical Gamja service name.
///
/// - `"ecr"` -> `"registry"`
/// - `"lambda"` -> `"function"`
/// - `"dynamodb"` -> `"table"`
/// - `"rds"` -> `"rdb"`
/// - `"gamjavector"` -> `"vector"`
/// - `"elasticache"` -> `"kvstore"`
/// - All other services (`"s3"`, `"sqs"`, `"iam"`, `"sts"`, `"kms"`, `"secretsmanager"`, `"rds-db"`, etc.) -> unchanged.
pub fn canonical_service(raw: &str) -> &str {
    for &(aws, gamja) in SERVICE_ALIASES {
        if raw.eq_ignore_ascii_case(aws) || raw.eq_ignore_ascii_case(gamja) {
            return gamja;
        }
    }
    raw
}

/// Map a canonical Gamja (or AWS) service identifier to its external AWS wire service name.
///
/// - `"registry"` -> `"ecr"`
/// - `"function"` -> `"lambda"`
/// - `"table"` -> `"dynamodb"`
/// - `"rdb"` -> `"rds"`
/// - `"vector"` -> `"gamjavector"`
/// - `"kvstore"` -> `"elasticache"`
/// - All other services -> unchanged.
pub fn aws_wire_service(canonical: &str) -> &str {
    for &(aws, gamja) in SERVICE_ALIASES {
        if canonical.eq_ignore_ascii_case(gamja) || canonical.eq_ignore_ascii_case(aws) {
            return aws;
        }
    }
    canonical
}

/// Recognized ARN partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Partition {
    Aws,
    Gamja,
}

impl Partition {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "aws" => Some(Self::Aws),
            "gamja" => Some(Self::Gamja),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::Gamja => "gamja",
        }
    }
}

/// Parsed, validated Gamja / AWS ARN (`arn:<partition>:<service>:<region>:<account>:<resource>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arn {
    pub partition: Partition,
    pub service: String,
    pub region: String,
    pub account: String,
    pub namespace: String,
    pub resource: String,
}

impl Arn {
    pub fn rag_provider(region: &str, account: &str, id: &str) -> Self {
        Self::gamja("rag", region, account, format!("provider/{id}"))
    }

    fn gamja(service: &str, region: &str, ns: &str, resource: String) -> Self {
        let normalized = normalize_account_to_namespace(ns).to_owned();
        Self {
            partition: Partition::Gamja,
            service: canonical_service(service).to_owned(),
            region: region.to_owned(),
            account: normalized.clone(),
            namespace: normalized,
            resource,
        }
    }

    /// Return the canonical Gamja service name for this ARN (e.g. `"ecr"` -> `"registry"`).
    pub fn canonical_service(&self) -> &str {
        canonical_service(&self.service)
    }

    /// Return the external AWS wire service name for this ARN (e.g. `"registry"` -> `"ecr"`).
    pub fn aws_wire_service(&self) -> &str {
        aws_wire_service(self.canonical_service())
    }

    /// Format the canonical ARN string preserving its parsed partition and normalized namespace.
    pub fn canonical_string(&self) -> String {
        format!(
            "arn:{}:{}:{}:{}:{}",
            self.partition.as_str(),
            self.service,
            self.region,
            self.namespace,
            self.resource
        )
    }

    /// Format the canonical internal Gamja ARN (`arn:gamja:<canonical_service>:<region>:<namespace>:<resource>`).
    ///
    /// Normalizes `"000000000000"` to `"root"`. Use for internal storage, cache keys, and `Authorizer` calls.
    pub fn to_gamja_arn(&self) -> String {
        format!(
            "arn:gamja:{}:{}:{}:{}",
            self.canonical_service(),
            self.region,
            normalize_account_to_namespace(&self.namespace),
            self.resource
        )
    }

    /// Format the external AWS wire ARN (`arn:aws:<aws_wire_service>:<region>:<aws_account>:<resource>`).
    ///
    /// Maps `"root"` to `"000000000000"` for account-scoped services while keeping S3 empty account (`arn:aws:s3:::...`).
    pub fn to_aws_arn(&self) -> String {
        format!(
            "arn:aws:{}:{}:{}:{}",
            self.aws_wire_service(),
            self.region,
            self.aws_account(),
            self.resource
        )
    }

    /// External AWS account field: `"root"` -> `"000000000000"`, empty for S3.
    pub fn aws_account(&self) -> &str {
        if self.canonical_service() == "s3" {
            return "";
        }
        let ns = normalize_account_to_namespace(&self.namespace);
        if ns == "root" {
            AWS_ROOT_ACCOUNT_ALIAS
        } else {
            ns
        }
    }

    /// Construct a canonical S3 bucket ARN (`arn:gamja:s3:::<bucket>`).
    pub fn s3_bucket(bucket: &str) -> Self {
        Self::gamja("s3", "", "", bucket.to_owned())
    }

    /// Construct a canonical S3 object ARN (`arn:gamja:s3:::<bucket>/<key>`).
    ///
    /// Preserves `key` verbatim (including any leading `'/'`) so `/dir/file.txt`
    /// and `dir/file.txt` remain distinct ARNs, matching S3 authorization semantics.
    pub fn s3_object(bucket: &str, key: &str) -> Self {
        Self::gamja("s3", "", "", format!("{bucket}/{key}"))
    }

    /// Construct a canonical SQS queue ARN (`arn:gamja:sqs:<region>:<ns>:<queue>`).
    pub fn sqs_queue(region: &str, ns: &str, queue: &str) -> Self {
        Self::gamja("sqs", region, ns, queue.to_owned())
    }

    /// Construct a canonical Table/DynamoDB ARN (`arn:gamja:table:<region>:<ns>:table/<table>`).
    pub fn table(region: &str, ns: &str, table: &str) -> Self {
        Self::gamja("table", region, ns, format!("table/{table}"))
    }

    /// Construct a canonical Function/Lambda ARN (`arn:gamja:function:<region>:<ns>:function:<name>[:<qualifier>]`).
    pub fn function(region: &str, ns: &str, name: &str, qualifier: Option<&str>) -> Self {
        let resource = match qualifier {
            Some(q) if !q.is_empty() => format!("function:{name}:{q}"),
            _ => format!("function:{name}"),
        };
        Self::gamja("function", region, ns, resource)
    }

    /// Construct a canonical Registry/ECR repository ARN (`arn:gamja:registry:<region>:<ns>:repository/<repo>`).
    pub fn registry_repo(region: &str, ns: &str, repo: &str) -> Self {
        Self::gamja("registry", region, ns, format!("repository/{repo}"))
    }

    /// Construct a canonical Registry/ECR catalog ARN (`arn:gamja:registry:<region>:<ns>:catalog`).
    pub fn registry_catalog(region: &str, ns: &str) -> Self {
        Self::gamja("registry", region, ns, "catalog".to_owned())
    }

    /// Construct a canonical RDB/RDS cluster ARN (`arn:gamja:rdb:<region>:<ns>:cluster:<cluster>`).
    pub fn rdb_cluster(region: &str, ns: &str, cluster: &str) -> Self {
        Self::gamja("rdb", region, ns, format!("cluster:{cluster}"))
    }

    /// Construct a canonical RDB/RDS IAM DB user ARN (`arn:gamja:rds-db:<region>:<ns>:dbuser:<cluster>/<dbuser>`).
    pub fn rdb_dbuser(region: &str, ns: &str, cluster: &str, dbuser: &str) -> Self {
        Self::gamja("rds-db", region, ns, format!("dbuser:{cluster}/{dbuser}"))
    }

    /// Construct a canonical KVStore/ElastiCache cluster ARN (`arn:gamja:kvstore:<region>:<ns>:cluster:<name>`).
    pub fn kvstore_cluster(region: &str, ns: &str, cluster: &str) -> Self {
        Self::gamja("kvstore", region, ns, format!("cluster:{cluster}"))
    }

    /// Construct a canonical KVStore/ElastiCache user ARN (`arn:gamja:kvstore:<region>:<ns>:user:<cluster>/<user>`).
    pub fn kvstore_user(region: &str, ns: &str, cluster: &str, user: &str) -> Self {
        Self::gamja("kvstore", region, ns, format!("user:{cluster}/{user}"))
    }

    /// Construct a canonical KVStore/ElastiCache user group ARN (`arn:gamja:kvstore:<region>:<ns>:usergroup:<name>`).
    pub fn kvstore_usergroup(region: &str, ns: &str, group: &str) -> Self {
        Self::gamja("kvstore", region, ns, format!("usergroup:{group}"))
    }

    /// Construct a canonical KVStore/ElastiCache replication group ARN (`arn:gamja:kvstore:<region>:<ns>:replicationgroup:<name>`).
    pub fn kvstore_replication_group(region: &str, ns: &str, group: &str) -> Self {
        Self::gamja("kvstore", region, ns, format!("replicationgroup:{group}"))
    }

    /// Construct a canonical KVStore/ElastiCache snapshot ARN (`arn:gamja:kvstore:<region>:<ns>:snapshot:<name>`).
    pub fn kvstore_snapshot(region: &str, ns: &str, snapshot: &str) -> Self {
        Self::gamja("kvstore", region, ns, format!("snapshot:{snapshot}"))
    }

    pub fn stack(region: &str, account: &str, name: &str, branch: Option<&str>) -> Self {
        let mut path = format!("stack/{name}");
        if let Some(b) = branch {
            path.push_str("/branch/");
            path.push_str(b);
        }
        Self::gamja("stack", region, account, path)
    }

    /// Construct a canonical Stack Branch ARN (`arn:gamja:branch:<region>:<ns>:stack/<name>`).
    ///
    /// Single Source of Truth for stack branch ARNs across control plane, gateways, and Console.
    pub fn branch_stack(region: &str, ns: &str, name: &str) -> Self {
        Self::gamja("branch", region, ns, format!("stack/{name}"))
    }

    /// Construct a canonical IAM role ARN (`arn:gamja:iam::<ns>:role/<role>`).
    pub fn iam_role(ns: &str, role: &str) -> Self {
        Self::gamja("iam", "", ns, format!("role/{role}"))
    }

    /// Construct a canonical IAM managed policy ARN (`arn:gamja:iam::<ns>:policy/<name>`).
    pub fn iam_policy(ns: &str, name: &str) -> Self {
        Self::gamja("iam", "", ns, format!("policy/{name}"))
    }

    /// Construct a canonical IAM namespace ARN (`arn:gamja:iam::<ns>:namespace/<ns>`).
    pub fn iam_namespace(ns: &str) -> Self {
        Self::gamja("iam", "", ns, format!("namespace/{ns}"))
    }

    /// Construct a canonical IAM access-denial ARN (`arn:gamja:iam::<ns>:denial/<request_id>`).
    pub fn iam_denial(ns: &str, request_id: &str) -> Self {
        Self::gamja("iam", "", ns, format!("denial/{request_id}"))
    }

    /// Construct a canonical STS assumed-role ARN (`arn:gamja:sts::<ns>:assumed-role/<role>/<session>`).
    pub fn sts_assumed_role(ns: &str, role: &str, session: &str) -> Self {
        Self::gamja("sts", "", ns, format!("assumed-role/{role}/{session}"))
    }

    /// Construct a canonical IAM user ARN (`arn:gamja:iam::<ns>:user/<user>`).
    pub fn iam_user(ns: &str, user: &str) -> Self {
        Self::gamja("iam", "", ns, format!("user/{user}"))
    }

    /// Construct a canonical Function/Lambda event source mapping ARN
    /// (`arn:gamja:function:<region>:<ns>:event-source-mapping:<uuid>`).
    pub fn function_event_source_mapping(region: &str, ns: &str, uuid: &str) -> Self {
        Self::gamja(
            "function",
            region,
            ns,
            format!("event-source-mapping:{uuid}"),
        )
    }

    /// Owned bucket/key of an S3 bucket or object ARN; any other ARN fails closed.
    ///
    /// S3 ARNs are global: a non-empty region or account/namespace section is rejected.
    pub fn s3_resource(&self) -> Result<S3ArnResource> {
        if self.canonical_service() != "s3" {
            return Err(Error::InvalidArgument("expected S3 ARN".into()));
        }
        if !self.region.is_empty() || !self.account.is_empty() {
            return Err(Error::InvalidArgument(
                "S3 ARN must not carry a region or account".into(),
            ));
        }
        let (bucket, key) = match self.resource.split_once('/') {
            Some((bucket, key)) => (bucket, Some(key.to_owned())),
            None => (self.resource.as_str(), None),
        };
        Ok(S3ArnResource {
            bucket: bucket.to_owned(),
            key,
        })
    }
}

/// Owned bucket and optional object key extracted from an S3 ARN in either partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3ArnResource {
    pub bucket: String,
    pub key: Option<String>,
}

/// Parse an `arn:{aws,gamja}:s3:::<bucket>[/<key>]` ARN into its owned bucket and key.
pub fn parse_s3_arn(raw: &str) -> Result<S3ArnResource> {
    parse_arn(raw)?.s3_resource()
}

/// Normalize an ARN account/namespace field (`"000000000000"` -> `"root"`).
pub fn normalize_account_to_namespace(account: &str) -> &str {
    if account == AWS_ROOT_ACCOUNT_ALIAS {
        "root"
    } else {
        account
    }
}

/// Parse and validate an AWS or Gamja ARN.
pub fn parse_arn(raw: &str) -> Result<Arn> {
    if raw.is_empty() || raw.len() > 4096 || raw.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(
            "invalid ARN length or characters".into(),
        ));
    }
    let mut parts = raw.splitn(6, ':');
    let Some("arn") = parts.next() else {
        return Err(Error::InvalidArgument("ARN must begin with 'arn:'".into()));
    };
    let partition = parts
        .next()
        .and_then(Partition::parse)
        .ok_or_else(|| Error::InvalidArgument("unsupported ARN partition".into()))?;
    let raw_service = parts
        .next()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .ok_or_else(|| Error::InvalidArgument("invalid ARN service".into()))?;
    let service = raw_service.to_ascii_lowercase();
    let region = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument("missing ARN region".into()))?;
    if region.chars().any(char::is_whitespace) {
        return Err(Error::InvalidArgument("invalid ARN region".into()));
    }
    let account = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument("missing ARN account/namespace".into()))?;
    let resource = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument("missing ARN resource".into()))?;

    let namespace = normalize_account_to_namespace(account);
    if !namespace.is_empty() {
        validate_namespace(namespace)?;
    }
    validate_resource_by_service(&service, region, namespace, resource)?;

    Ok(Arn {
        partition,
        service,
        region: region.to_owned(),
        account: account.to_owned(),
        namespace: namespace.to_owned(),
        resource: resource.to_owned(),
    })
}

/// Extract `(canonical_namespace, role_name)` from `arn:{aws,gamja}:iam::<ns-or-000000000000>:role/<name>`.
pub fn canonical_role_key(role_arn: &str) -> Result<(String, String)> {
    let parsed = parse_arn(role_arn)?;
    if parsed.service != "iam" || parsed.namespace.is_empty() {
        return Err(Error::InvalidArgument("expected IAM role ARN".into()));
    }
    let Some(role_name) = parsed.resource.strip_prefix("role/") else {
        return Err(Error::InvalidArgument(
            "expected IAM role/<name> ARN".into(),
        ));
    };
    Ok((parsed.namespace, role_name.to_owned()))
}

/// Format STS `AssumedRoleUser.Arn` in the partition matching `requested_role_arn` (`aws` vs `gamja`).
pub fn format_assumed_role_user_arn(
    requested_role_arn: &str,
    session_name: &str,
) -> Result<String> {
    if session_name.is_empty()
        || session_name.len() > 128
        || session_name.contains('/')
        || session_name.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument(
            "invalid STS role session name".into(),
        ));
    }
    let parsed = parse_arn(requested_role_arn)?;
    if parsed.service != "iam" || parsed.namespace.is_empty() {
        return Err(Error::InvalidArgument("expected IAM role ARN".into()));
    }
    let Some(role_name) = parsed.resource.strip_prefix("role/") else {
        return Err(Error::InvalidArgument(
            "expected IAM role/<name> ARN".into(),
        ));
    };
    let wire = format!(
        "arn:{}:sts::{}:assumed-role/{}/{}",
        parsed.partition.as_str(),
        parsed.account,
        role_name,
        session_name
    );
    parse_arn(&wire)?;
    Ok(wire)
}

/// Split an ARN string into its 6 `:`-delimited components (`arn:partition:service:region:account:resource`).
pub fn split_arn_parts(raw: &str) -> Option<[&str; 6]> {
    let mut parts = raw.splitn(6, ':');
    let p0 = parts.next()?;
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    let p4 = parts.next()?;
    let p5 = parts.next()?;
    if p0 != "arn" {
        return None;
    }
    Some([p0, p1, p2, p3, p4, p5])
}

fn partition_matches(pat: &str, cand: &str, allow_wildcards: bool) -> bool {
    if allow_wildcards && pat == "*" {
        return true;
    }
    if (pat == "aws" || pat == "gamja") && (cand == "aws" || cand == "gamja") {
        return true;
    }
    if allow_wildcards {
        glob_match(pat, cand)
    } else {
        pat == cand
    }
}

fn account_matches(pat: &str, cand: &str, allow_wildcards: bool) -> bool {
    if allow_wildcards && pat == "*" {
        return true;
    }
    let p_norm = normalize_account_to_namespace(pat);
    let c_norm = normalize_account_to_namespace(cand);
    if allow_wildcards {
        glob_match(p_norm, c_norm)
    } else {
        p_norm == c_norm
    }
}

fn section_matches(pat: &str, cand: &str, allow_wildcards: bool) -> bool {
    if allow_wildcards {
        glob_match(pat, cand)
    } else {
        pat == cand
    }
}

fn service_matches(pat: &str, cand: &str, allow_wildcards: bool) -> bool {
    let svc_pat = canonical_service(pat);
    let svc_cand = canonical_service(cand);
    if !allow_wildcards {
        return svc_pat == svc_cand;
    }
    if glob_match(svc_pat, svc_cand) {
        return true;
    }
    let wire_cand = aws_wire_service(svc_cand);
    wire_cand != svc_cand && glob_match(svc_pat, wire_cand)
}

/// Match the 5-section ARN header (`arn:partition:service:region:account`) with:
/// - dual `aws`/`gamja` partition equivalence,
/// - canonical service-alias normalization (`canonical_service`) and dual canonical/AWS-wire glob matching,
/// - `000000000000`/`root` namespace normalization.
pub(super) fn match_arn_header(
    pat_sections: [&str; 5],
    cand_sections: [&str; 5],
    allow_wildcards: bool,
) -> bool {
    if pat_sections[0] != "arn" || cand_sections[0] != "arn" {
        return false;
    }
    if !partition_matches(pat_sections[1], cand_sections[1], allow_wildcards)
        || !service_matches(pat_sections[2], cand_sections[2], allow_wildcards)
    {
        return false;
    }
    if canonical_service(cand_sections[2]) == "registry"
        && (cand_sections[3].is_empty() || cand_sections[4].is_empty())
    {
        return false;
    }
    section_matches(pat_sections[3], cand_sections[3], allow_wildcards)
        && account_matches(pat_sections[4], cand_sections[4], allow_wildcards)
}

/// Conservative partition-section match for an ARN pattern (`*`, `?`, `${...}`, `aws`/`gamja`).
pub fn arn_partition_may_match(pat: &str) -> bool {
    pat.contains("${")
        || partition_matches(pat, "gamja", true)
        || partition_matches(pat, "aws", true)
}

/// Conservative service-section match for an ARN pattern (`*`, `?`, `${...}`, aliases, case-insensitive).
pub fn arn_service_may_match(pat: &str, canonical_target: &str) -> bool {
    pat.contains("${") || service_matches(&pat.to_ascii_lowercase(), canonical_target, true)
}

/// Conservative 5-section ARN header overlap check (`arn:partition:service:region:account`),
/// treating unresolved `${...}` policy variables in any section as potentially matching.
pub fn arn_header_may_match(pat_sections: [&str; 5], cand_sections: [&str; 5]) -> bool {
    pat_sections[0] == "arn"
        && cand_sections[0] == "arn"
        && arn_partition_may_match(pat_sections[1])
        && arn_service_may_match(pat_sections[2], cand_sections[2])
        && (pat_sections[3].contains("${")
            || section_matches(pat_sections[3], cand_sections[3], true))
        && (pat_sections[4].contains("${")
            || account_matches(pat_sections[4], cand_sections[4], true))
}

/// Match an ARN pattern against a candidate ARN with dual `aws`/`gamja` partition,
/// `000000000000`/`root` namespace, and canonical service-alias normalization.
///
/// When `allow_wildcards` is `false` (`ArnEquals`/`ArnNotEquals`), `*` and `?` match literally.
pub fn match_arn(pattern: &str, candidate: &str, allow_wildcards: bool) -> bool {
    if allow_wildcards && pattern == "*" {
        return true;
    }
    let (Some(p), Some(c)) = (split_arn_parts(pattern), split_arn_parts(candidate)) else {
        return section_matches(pattern, candidate, allow_wildcards);
    };
    match_arn_header(
        [p[0], p[1], p[2], p[3], p[4]],
        [c[0], c[1], c[2], c[3], c[4]],
        allow_wildcards,
    ) && section_matches(p[5], c[5], allow_wildcards)
}

/// Conservative overlap check between a policy resource `pattern` and every ARN under
/// `prefix_arn` (an ARN whose resource is a literal prefix, e.g. `arn:gamja:s3:::bucket/`).
///
/// Headers are compared with the same partition/service-alias/namespace equivalence as
/// [`match_arn`], so `arn:aws:s3:::b/x*` and `arn:gamja:s3:::b/` overlap. Returns `true`
/// (may overlap) whenever the pattern cannot be proven disjoint: `*`, policy variables,
/// or text that is not a splittable ARN. Callers use it to decide that a `Deny` cannot
/// restrict any child of the prefix, so uncertainty must fail closed.
pub fn arn_pattern_may_overlap_prefix(pattern: &str, prefix_arn: &str) -> bool {
    if pattern == "*" || pattern.contains("${") {
        return true;
    }
    let (Some(p), Some(c)) = (split_arn_parts(pattern), split_arn_parts(prefix_arn)) else {
        return true;
    };
    if !match_arn_header(
        [p[0], p[1], p[2], p[3], p[4]],
        [c[0], c[1], c[2], c[3], c[4]],
        true,
    ) {
        return false;
    }
    let literal = p[5].find(['*', '?']).map_or(p[5], |idx| &p[5][..idx]);
    literal.starts_with(c[5]) || c[5].starts_with(literal)
}
