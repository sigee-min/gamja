//! Clock-injected [`RequestContext`], decision types, and indexed [`EffectiveSet`].

use super::{
    condition::ConditionKey,
    policy::{
        CompiledActionPattern, CompiledPolicy, PolicyKind, arc_allocation_bytes,
        vec_allocation_bytes,
    },
    principal::Principal,
};
use model::{Error, Result, time::format_rfc3339_utc};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    mem::size_of,
    net::IpAddr,
    sync::Arc,
};

pub use super::trace::{Decision, DenyKind, DenyReason};

/// Maximum number of policy documents permitted in a single [`EffectiveSet`].
pub const MAX_EFFECTIVE_DOCS: usize = 64;
/// Maximum total compiled statements permitted across an [`EffectiveSet`].
pub const MAX_EFFECTIVE_STATEMENTS: usize = 4_096;

#[doc(hidden)]
pub static EMPTY_TAGS: BTreeMap<String, String> = BTreeMap::new();

/// Single declaration of the 17 borrowed fields shared by [`RequestContext`]
/// and `auth::authz::AuthzRequest`.
#[doc(hidden)]
#[macro_export]
macro_rules! authz_shared_request {
    (
        @define $(#[$meta:meta])* $vis:vis struct $name:ident<$lt:lifetime>
        { $($ev:vis $ef:ident : $et:ty),* $(,)? }
        [$($of:ident : $ot:ty = $od:expr),+ $(,)?]
    ) => {
        $(#[$meta])*
        $vis struct $name<$lt> {
            pub action: &$lt str,
            pub resource: &$lt str,
            $(pub $of: $ot,)+
            $($ev $ef: $et,)*
        }
    };
    (
        @default $action:expr, $resource:expr, { $($ef:ident : $ed:expr),* $(,)? }
        [$($of:ident : $ot:ty = $od:expr),+ $(,)?]
    ) => {
        Self { action: $action, resource: $resource, $($of: $od,)+ $($ef: $ed,)* }
    };
    (
        @forward $target:ident, $src:expr, { $($ef:ident : $ev:expr),* $(,)? }
        [$($of:ident : $ot:ty = $od:expr),+ $(,)?]
    ) => {
        $target { action: $src.action, resource: $src.resource, $($of: $src.$of,)+ $($ef: $ev,)* }
    };
    ($mode:ident $($rest:tt)*) => {
        $crate::authz_shared_request! {
            @$mode $($rest)* [
                source_ip: Option<::std::net::IpAddr> = None,
                source_arn: Option<&'a str> = None,
                source_account: Option<&'a str> = None,
                secure_transport: Option<bool> = None,
                request_tags: &'a ::std::collections::BTreeMap<String, String> = &$crate::authz::context::EMPTY_TAGS,
                resource_tags: &'a ::std::collections::BTreeMap<String, String> = &$crate::authz::context::EMPTY_TAGS,
                existing_object_tags: &'a ::std::collections::BTreeMap<String, String> = &$crate::authz::context::EMPTY_TAGS,
                s3_prefix: Option<&'a str> = None,
                s3_delimiter: Option<&'a str> = None,
                s3_max_keys: Option<u64> = None,
                leading_keys: &'a [String] = &[],
                passed_to_service: Option<&'a str> = None,
                allow_console_admin: Option<bool> = None,
                email_verified: Option<bool> = None,
                branch_id: Option<&'a str> = None,
            ]
        }
    };
}

crate::authz_shared_request! {
    define
    /// Pure, clock-injected authorization request context (never calls `SystemTime::now()`).
    #[derive(Clone, Debug)]
    pub struct RequestContext<'a> {
        pub principal: &'a Principal,
        pub now_secs: u64,
        pub external_id: Option<&'a str>,
        pub target_role_name: Option<&'a str>,
    }
}

impl<'a> RequestContext<'a> {
    pub fn new(
        principal: &'a Principal,
        action: &'a str,
        resource: &'a str,
        now_secs: u64,
    ) -> Self {
        crate::authz_shared_request!(
            default action, resource, {
                principal: principal,
                now_secs: now_secs,
                external_id: None,
                target_role_name: None,
            }
        )
    }

    pub fn with_source_ip(mut self, ip: Option<IpAddr>) -> Self {
        self.source_ip = ip;
        self
    }

    pub fn with_source_arn(mut self, source_arn: Option<&'a str>) -> Self {
        self.source_arn = source_arn;
        self
    }

    pub fn with_source_account(mut self, source_account: Option<&'a str>) -> Self {
        self.source_account = source_account;
        self
    }

    pub fn with_secure_transport(mut self, secure: Option<bool>) -> Self {
        self.secure_transport = secure;
        self
    }

    pub fn with_request_tags(mut self, tags: &'a BTreeMap<String, String>) -> Self {
        self.request_tags = tags;
        self
    }

    pub fn with_resource_tags(mut self, tags: &'a BTreeMap<String, String>) -> Self {
        self.resource_tags = tags;
        self
    }

    pub fn with_existing_object_tags(mut self, tags: &'a BTreeMap<String, String>) -> Self {
        self.existing_object_tags = tags;
        self
    }

    pub fn with_s3_list(
        mut self,
        prefix: Option<&'a str>,
        delimiter: Option<&'a str>,
        max_keys: Option<u64>,
    ) -> Self {
        self.s3_prefix = prefix;
        self.s3_delimiter = delimiter;
        self.s3_max_keys = max_keys;
        self
    }

    pub fn with_leading_keys(mut self, keys: &'a [String]) -> Self {
        self.leading_keys = keys;
        self
    }

    pub fn with_external_id(mut self, external_id: Option<&'a str>) -> Self {
        self.external_id = external_id;
        self
    }

    pub fn with_target_role_name(mut self, role_name: Option<&'a str>) -> Self {
        self.target_role_name = role_name;
        self
    }

    pub fn with_passed_to_service(mut self, service: Option<&'a str>) -> Self {
        self.passed_to_service = service;
        self
    }

    pub fn with_allow_console_admin(mut self, allow: Option<bool>) -> Self {
        self.allow_console_admin = allow;
        self
    }

    pub fn with_email_verified(mut self, verified: Option<bool>) -> Self {
        self.email_verified = verified;
        self
    }

    pub fn with_branch_id(mut self, branch_id: Option<&'a str>) -> Self {
        self.branch_id = branch_id;
        self
    }

    pub(super) fn resolve_condition_key(&self, key: &ConditionKey) -> Vec<Cow<'_, str>> {
        match key {
            ConditionKey::AwsSourceIp => self
                .source_ip
                .map(|ip| vec![Cow::Owned(ip.to_string())])
                .unwrap_or_default(),
            ConditionKey::AwsSourceArn => self
                .source_arn
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::AwsSourceAccount => self
                .source_account
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::AwsSecureTransport => self
                .secure_transport
                .map(|b| vec![Cow::Borrowed(if b { "true" } else { "false" })])
                .unwrap_or_default(),
            ConditionKey::AwsCurrentTime => {
                vec![Cow::Owned(format_rfc3339_utc(self.now_secs))]
            }
            ConditionKey::AwsEpochTime => vec![Cow::Owned(self.now_secs.to_string())],
            ConditionKey::AwsPrincipalArn => vec![Cow::Borrowed(self.principal.arn())],
            ConditionKey::AwsPrincipalTag(k) => self
                .principal
                .tags()
                .get(k)
                .map(|v| vec![Cow::Borrowed(v.as_str())])
                .unwrap_or_default(),
            ConditionKey::AwsRequestTag(k) => self
                .request_tags
                .get(k)
                .map(|v| vec![Cow::Borrowed(v.as_str())])
                .unwrap_or_default(),
            ConditionKey::AwsTagKeys => self
                .request_tags
                .keys()
                .map(|k| Cow::Borrowed(k.as_str()))
                .collect(),
            ConditionKey::AwsResourceTag(k) => self
                .resource_tags
                .get(k)
                .map(|v| vec![Cow::Borrowed(v.as_str())])
                .unwrap_or_default(),
            ConditionKey::S3ExistingObjectTag(k) => self
                .existing_object_tags
                .get(k)
                .map(|v| vec![Cow::Borrowed(v.as_str())])
                .unwrap_or_default(),
            ConditionKey::AwsUserId => vec![Cow::Borrowed(self.principal.userid())],
            ConditionKey::GamjaNamespace => vec![Cow::Borrowed(self.principal.namespace())],
            ConditionKey::GamjaIssuer => self
                .principal
                .issuer()
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::GamjaSub => self
                .principal
                .sub()
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::GamjaAud => self
                .principal
                .aud()
                .iter()
                .map(|v| Cow::Borrowed(v.as_str()))
                .collect(),
            ConditionKey::GamjaClaim(k) => self
                .principal
                .claims()
                .get(k)
                .map(|vals| vals.iter().map(|v| Cow::Borrowed(v.as_str())).collect())
                .unwrap_or_default(),
            ConditionKey::GamjaTargetRoleName => self
                .target_role_name
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::GamjaAuthMethod => {
                vec![Cow::Borrowed(self.principal.auth_method().as_str())]
            }
            ConditionKey::GamjaAllowConsoleAdmin => self
                .allow_console_admin
                .map(|b| vec![Cow::Borrowed(if b { "true" } else { "false" })])
                .unwrap_or_default(),
            ConditionKey::GamjaEmailVerified => self
                .email_verified
                .map(|b| vec![Cow::Borrowed(if b { "true" } else { "false" })])
                .unwrap_or_else(|| {
                    self.principal
                        .claims()
                        .get("email_verified")
                        .and_then(|vals| vals.first())
                        .and_then(|v| {
                            if v.eq_ignore_ascii_case("true") {
                                Some(vec![Cow::Borrowed("true")])
                            } else if v.eq_ignore_ascii_case("false") {
                                Some(vec![Cow::Borrowed("false")])
                            } else {
                                None
                            }
                        })
                        .unwrap_or_default()
                }),
            ConditionKey::GamjaBranchId => self
                .branch_id
                .filter(|id| super::branch::is_valid_non_main_branch_id(id))
                .map(|id| vec![Cow::Borrowed(id)])
                .unwrap_or_default(),
            ConditionKey::S3Prefix => self
                .s3_prefix
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::S3Delimiter => self
                .s3_delimiter
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::S3MaxKeys => self
                .s3_max_keys
                .map(|n| vec![Cow::Owned(n.to_string())])
                .unwrap_or_default(),
            ConditionKey::DynamoDbLeadingKeys => self
                .leading_keys
                .iter()
                .map(|k| Cow::Borrowed(k.as_str()))
                .collect(),
            ConditionKey::StsExternalId => self
                .external_id
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::StsRoleSessionName => self
                .principal
                .role_session_name()
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::StsSourceIdentity => self
                .principal
                .source_identity()
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::IamPassedToService => self
                .passed_to_service
                .map(|v| vec![Cow::Borrowed(v)])
                .unwrap_or_default(),
            ConditionKey::OidcIssuerSub(hp) => {
                if issuer_matches_host_path(self.principal.issuer(), hp) {
                    self.principal
                        .sub()
                        .map(|v| vec![Cow::Borrowed(v)])
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
            ConditionKey::OidcIssuerAud(hp) => {
                if issuer_matches_host_path(self.principal.issuer(), hp) {
                    self.principal
                        .aud()
                        .iter()
                        .map(|v| Cow::Borrowed(v.as_str()))
                        .collect()
                } else {
                    Vec::new()
                }
            }
        }
    }
}

fn issuer_matches_host_path(issuer: Option<&str>, expected_host_path: &str) -> bool {
    let Some(raw) = issuer else {
        return false;
    };
    let stripped = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw)
        .trim_end_matches('/');
    stripped.eq_ignore_ascii_case(expected_host_path.trim_end_matches('/'))
}

/// Attached compiled policy document with authoring namespace provenance.
#[derive(Clone, Debug)]
pub struct AuthzDoc {
    pub doc_id: String,
    pub authoring_namespace: String,
    pub kind: PolicyKind,
    pub policy: Arc<CompiledPolicy>,
}

/// Per-document action prefix index enabling O(matching) statement lookup.
#[derive(Clone, Debug, Default)]
pub(super) struct ActionIndex {
    exact: BTreeMap<String, Vec<usize>>,
    service_wildcards: BTreeMap<String, Vec<usize>>,
    fallback: Vec<usize>,
}

impl ActionIndex {
    fn build(policy: &CompiledPolicy) -> Self {
        let mut idx = Self::default();
        for (i, stmt) in policy.statements.iter().enumerate() {
            if stmt.negated_actions {
                idx.fallback.push(i);
                continue;
            }
            let mut added_fallback = false;
            for pat in &stmt.actions {
                match pat {
                    CompiledActionPattern::Exact(act) => {
                        idx.exact.entry(act.clone()).or_default().push(i);
                    }
                    CompiledActionPattern::ServiceWildcard(svc) => {
                        idx.service_wildcards
                            .entry(svc.clone())
                            .or_default()
                            .push(i);
                    }
                    CompiledActionPattern::Any | CompiledActionPattern::Glob(_) => {
                        if !added_fallback {
                            idx.fallback.push(i);
                            added_fallback = true;
                        }
                    }
                }
            }
        }
        idx
    }

    fn heap_bytes(&self) -> usize {
        let index_map_bytes = |map: &BTreeMap<String, Vec<usize>>| {
            map.iter()
                .fold(btree_allocation_bytes(map), |bytes, (key, indices)| {
                    bytes
                        .saturating_add(key.capacity())
                        .saturating_add(indices.capacity().saturating_mul(size_of::<usize>()))
                })
        };
        index_map_bytes(&self.exact)
            .saturating_add(index_map_bytes(&self.service_wildcards))
            .saturating_add(self.fallback.capacity().saturating_mul(size_of::<usize>()))
    }

    pub(super) fn candidates(&self, action_lower: &str) -> Vec<usize> {
        let mut indices = BTreeSet::new();
        if let Some(exact) = self.exact.get(action_lower) {
            indices.extend(exact.iter().copied());
        }
        if let Some((svc, _)) = action_lower.split_once(':')
            && let Some(svc_list) = self.service_wildcards.get(svc)
        {
            indices.extend(svc_list.iter().copied());
        }
        indices.extend(self.fallback.iter().copied());
        indices.into_iter().collect()
    }
}

#[derive(Clone, Debug)]
pub(super) struct IndexedDoc {
    pub(super) doc: AuthzDoc,
    pub(super) index: ActionIndex,
}

impl IndexedDoc {
    fn heap_bytes(&self) -> usize {
        // Charge the entire policy for every retained reference, even when
        // another effective set or the compiled-policy cache also owns it.
        self.doc
            .policy
            .estimated_retained_bytes()
            .saturating_add(self.doc.doc_id.capacity())
            .saturating_add(self.doc.authoring_namespace.capacity())
            .saturating_add(self.index.heap_bytes())
    }
}

fn btree_allocation_bytes<K, V>(map: &BTreeMap<K, V>) -> usize {
    // Estimate standard B-tree nodes conservatively: 11 key/value slots,
    // 12 child pointers and room for metadata, with at least five entries
    // per non-root node. Round up to include a possibly sparse root.
    let node_bytes = 11 * size_of::<(K, V)>() + 16 * size_of::<usize>();
    map.len().div_ceil(5).saturating_mul(node_bytes)
}

/// Input bundle used to construct a validated [`EffectiveSet`].
#[derive(Clone, Debug, Default)]
pub struct EffectiveSetInput {
    pub identity_docs: Vec<AuthzDoc>,
    pub namespace_boundaries: BTreeMap<String, AuthzDoc>,
    pub permission_boundary: Option<AuthzDoc>,
    pub session_policy: Option<AuthzDoc>,
    pub resource_policy: Option<AuthzDoc>,
}

/// Bounded (`<= 64` docs / `<= 4096` stmts) pre-indexed policy set ready for hot-path evaluation.
#[derive(Clone, Debug)]
pub struct EffectiveSet {
    pub(super) identity_docs: Vec<IndexedDoc>,
    pub(super) namespace_boundaries: BTreeMap<String, IndexedDoc>,
    pub(super) permission_boundary: Option<IndexedDoc>,
    pub(super) session_policy: Option<IndexedDoc>,
    pub(super) resource_policy: Option<IndexedDoc>,
    total_docs: usize,
    total_statements: usize,
}

impl EffectiveSet {
    /// Build and validate a bounded [`EffectiveSet`] with per-action prefix indices.
    pub fn build(input: EffectiveSetInput) -> Result<Self> {
        let mut total_docs = 0usize;
        let mut total_statements = 0usize;
        let mut count_and_index = |doc: AuthzDoc| -> Result<IndexedDoc> {
            total_docs += 1;
            total_statements += doc.policy.statements.len();
            if total_docs > MAX_EFFECTIVE_DOCS {
                return Err(Error::InvalidArgument(
                    "effective policy set exceeds 64 documents".into(),
                ));
            }
            if total_statements > MAX_EFFECTIVE_STATEMENTS {
                return Err(Error::InvalidArgument(
                    "effective policy set exceeds 4096 compiled statements".into(),
                ));
            }
            let index = ActionIndex::build(&doc.policy);
            Ok(IndexedDoc { doc, index })
        };

        let mut identity_docs = Vec::with_capacity(input.identity_docs.len());
        for doc in input.identity_docs {
            identity_docs.push(count_and_index(doc)?);
        }

        let mut namespace_boundaries = BTreeMap::new();
        for (ns, doc) in input.namespace_boundaries {
            namespace_boundaries.insert(ns, count_and_index(doc)?);
        }

        let permission_boundary = input
            .permission_boundary
            .map(&mut count_and_index)
            .transpose()?;
        let session_policy = input.session_policy.map(&mut count_and_index).transpose()?;
        let resource_policy = input
            .resource_policy
            .map(&mut count_and_index)
            .transpose()?;

        Ok(Self {
            identity_docs,
            namespace_boundaries,
            permission_boundary,
            session_policy,
            resource_policy,
            total_docs,
            total_statements,
        })
    }

    /// Conservative retained allocation size when held by an `Arc`.
    /// Policies are charged in full independently of other cache entries.
    pub fn estimated_retained_bytes(&self) -> usize {
        let boundary_bytes = self.namespace_boundaries.iter().fold(
            btree_allocation_bytes(&self.namespace_boundaries),
            |bytes, (namespace, indexed)| {
                bytes
                    .saturating_add(namespace.capacity())
                    .saturating_add(indexed.heap_bytes())
            },
        );
        arc_allocation_bytes::<Self>()
            .saturating_add(vec_allocation_bytes(
                &self.identity_docs,
                IndexedDoc::heap_bytes,
            ))
            .saturating_add(boundary_bytes)
            .saturating_add(
                self.permission_boundary
                    .as_ref()
                    .map_or(0, IndexedDoc::heap_bytes),
            )
            .saturating_add(
                self.session_policy
                    .as_ref()
                    .map_or(0, IndexedDoc::heap_bytes),
            )
            .saturating_add(
                self.resource_policy
                    .as_ref()
                    .map_or(0, IndexedDoc::heap_bytes),
            )
    }

    pub fn total_docs(&self) -> usize {
        self.total_docs
    }

    pub fn total_statements(&self) -> usize {
        self.total_statements
    }
}
