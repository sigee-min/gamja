use crate::audit::AuditInput;
use contracts::{
    SecretString,
    agent::NodeState,
    controller::{
        AuditEntry, ControlDomainRevisions, IssuedCertSummary, PeerRole, RevokeCertStatus,
    },
    events::mask_secret,
    ops::{
        ControllerExternalAuthUpsertReq, ExternalAuthConfig, ExternalAuthRuntimeConfig,
        OidcExternalAuthConfig, OidcExternalAuthUpsertReq, SamlExternalAuthConfig,
        ScimExternalAuthConfig,
    },
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use model::{Error, ErrorKind, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use transport::control::GroupPromotionResult;

const fn default_cluster_epoch() -> u64 {
    1
}

/// Boxed payload for [`super::ControllerCommand::RevokeCert`].
///
/// Requires an exact match against the active cluster CA (`issuer_ca_sha256_pin`)
/// and the persisted issuance record (`serial`, `role`, `node_id`, `fingerprint`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeCertCmd {
    pub issuer_ca_sha256_pin: [u8; 32],
    pub serial: u64,
    pub role: PeerRole,
    pub node_id: String,
    pub fingerprint: [u8; 16],
    pub audit: AuditInput,
}

/// Authenticated source peer certificate serialized with `RenewCert` at commit time
/// so renewal eligibility is checked atomically against concurrent revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewSourceCert {
    pub serial: u64,
    pub fingerprint: [u8; 16],
    pub role: PeerRole,
    pub node_id: String,
}

/// Boxed payload for [`super::ControllerCommand::RestoreGroupQuorum`].
///
/// Carries only the observed group identity and conditional CAS predicates
/// (never a full `ReplicaGroupRecord`) so a stale quorum-restoration attempt
/// cannot overwrite a concurrently promoted leader, term, or membership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreGroupQuorumCmd {
    pub group_id: ReplicaGroupId,
    pub expected_term: AuthorityTerm,
    pub expected_leader: ReplicaId,
    pub expected_members: Vec<ReplicaId>,
    pub audit: AuditInput,
}

/// Boxed payload for [`super::ControllerCommand::AdvanceClusterEpoch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvanceClusterEpochCmd {
    pub failed_agents: Vec<ReplicaId>,
    pub reason: String,
    pub now_ms: u64,
    pub audit: AuditInput,
}

/// Boxed payload for [`super::ControllerCommand::RecordPromotionAudit`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordPromotionAuditCmd {
    pub epoch: u64,
    pub promotions: Vec<GroupPromotionResult>,
    pub reported_at_ms: u64,
    pub audit: AuditInput,
}

/// Boxed payload for [`super::ControllerCommand::RotateScimToken`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateScimTokenCmd {
    pub token_hash: String,
    pub token_masked: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "contracts::secret::serialize_option_exposed"
    )]
    pub static_bearer_token: Option<SecretString>,
    pub updated_at_ms: u64,
    pub audit: AuditInput,
}

/// Boxed payload for [`super::ControllerCommand::RestoreWormSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreWormSnapshotCmd {
    pub lock_id: String,
    pub target_scope: String,
    pub target_generation: u64,
    pub reason: String,
    pub now_ms: u64,
    pub audit: AuditInput,
}

/// Boxed payload for [`super::ControllerCommand::CreateGenerationTable`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGenerationTableCmd {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    pub schema: contracts::table::TableSchema,
    pub generation: contracts::table::TableGeneration,
    pub directory: contracts::table::PartitionDirectorySnapshot,
    pub replica_groups: Vec<contracts::controller::ReplicaGroupRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditInput>,
}

/// Persisted hidden generation table record stored in `TABLE_GENERATIONS_TABLE` keyed by `TableId`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredGenerationTable {
    pub schema: contracts::table::TableSchema,
    pub generation: contracts::table::TableGeneration,
}

/// Persisted SCIM 2.0 auth configuration holding the BLAKE3 token hash, masked preview,
/// and zeroized runtime bearer token (only returned to `PeerRole::Console` over mTLS).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredScimAuthConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_masked: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "contracts::secret::serialize_option_exposed"
    )]
    pub static_bearer_token: Option<SecretString>,
}

impl fmt::Debug for StoredScimAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredScimAuthConfig")
            .field("enabled", &self.enabled)
            .field("token_hash", &self.token_hash.as_ref().map(|_| "[HASH]"))
            .field("token_masked", &self.token_masked)
            .field("static_bearer_token", &self.static_bearer_token)
            .finish()
    }
}

/// Durable External Auth configuration (`OPS_STATE` table); secrets never appear in `Debug` or API getters.
///
/// Composes canonical [`contracts::ops`] types (`OidcExternalAuthUpsertReq`, which redacts
/// `client_secret` in `Debug` and zeroizes it on `Drop`, plus `SamlExternalAuthConfig`) alongside controller-private `StoredScimAuthConfig` holding
/// the BLAKE3 hash of the SCIM bearer token.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredExternalAuthConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_decision: Option<contracts::ops::auth::PrimaryDecision>,
    pub oidc: OidcExternalAuthUpsertReq,
    pub saml: SamlExternalAuthConfig,
    pub scim: StoredScimAuthConfig,
    pub revision: u64,
    pub updated_at_ms: u64,
}

impl StoredExternalAuthConfig {
    pub fn merge(
        self,
        mut req: ControllerExternalAuthUpsertReq,
        now_ms: u64,
        console: bool,
    ) -> Result<Self> {
        let current = self.to_runtime_config();
        if self.scim.token_hash.is_some() && current.scim_static_bearer_token.is_none() {
            // A hash-only credential is still provisioned.
            if let Some(b) = &mut req.bootstrap_secrets {
                b.scim_static_bearer_token = None;
            }
        }
        let current = req.merge_at_writer(current, now_ms, console)?;
        let cfg = current.config;
        let o = cfg.oidc;
        let token_hash = self.scim.token_hash.or_else(|| {
            current.scim_static_bearer_token.as_ref().map(|s| {
                blake3::hash(s.expose_secret().as_bytes())
                    .to_hex()
                    .to_string()
            })
        });
        Ok(Self {
            primary_decision: current.primary_decision,
            oidc: OidcExternalAuthUpsertReq {
                enabled: o.enabled,
                preset: o.preset,
                issuer_url: o.issuer_url,
                client_id: o.client_id,
                admin_claim: o.admin_claim,
                admin_value: o.admin_value,
                client_secret: current.oidc_client_secret,
            },
            saml: cfg.saml,
            scim: StoredScimAuthConfig {
                enabled: cfg.scim.enabled,
                token_hash,
                token_masked: cfg.scim.token_masked,
                static_bearer_token: current.scim_static_bearer_token,
            },
            revision: cfg.revision,
            updated_at_ms: cfg.updated_at_ms,
        })
    }

    pub fn to_masked_config(&self) -> ExternalAuthConfig {
        ExternalAuthConfig {
            oidc: OidcExternalAuthConfig {
                enabled: self.oidc.enabled,
                preset: self.oidc.preset,
                issuer_url: self.oidc.issuer_url.clone(),
                client_id: self.oidc.client_id.clone(),
                client_secret_masked: self
                    .oidc
                    .client_secret
                    .as_ref()
                    .map(|s| mask_secret(s.expose_secret())),
                admin_claim: self.oidc.admin_claim.clone(),
                admin_value: self.oidc.admin_value.clone(),
            },
            saml: self.saml.clone(),
            scim: ScimExternalAuthConfig {
                enabled: self.scim.enabled,
                token_masked: self.scim.token_masked.clone(),
                scim_endpoint: None,
            },
            workload_oidc_issuers: Vec::new(),
            revision: self.revision,
            updated_at_ms: self.updated_at_ms,
        }
    }

    pub fn to_runtime_config(&self) -> ExternalAuthRuntimeConfig {
        ExternalAuthRuntimeConfig {
            primary_decision: self.primary_decision.clone(),
            config: self.to_masked_config(),
            oidc_client_secret: self.oidc.client_secret.clone(),
            scim_static_bearer_token: self.scim.static_bearer_token.clone(),
        }
    }
}

/// Durable consensus, discovery revision, and audit-chain cursor persisted in `raft_meta`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaftMeta {
    pub current_term: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voted_for: Option<ReplicaId>,
    pub committed_order: u64,
    pub applied_order: u64,
    pub applied_term: u64,
    pub revision: u64,
    pub audit_head_seq: u64,
    pub audit_head_hash: [u8; 32],
    pub next_table_id: u64,
    pub next_partition_id: u64,
    pub cluster_epoch: u64,
    pub outbox_head_seq: u64,
    pub outbox_dispatch_cursor: u64,
    pub hook_dlq_head_seq: u64,
    pub domain_revisions: ControlDomainRevisions,
    /// Global revision at the last policy commit.
    pub shield_policy_revision: u64,
    pub dedup_head_seq: u64,
    /// First committed decision group and the revision that published it.
    /// Removal or loss of quorum must never elect a replacement.
    pub decision_home: Option<(ReplicaGroupId, u64)>,
}

impl Default for RaftMeta {
    fn default() -> Self {
        Self {
            current_term: 0,
            voted_for: None,
            committed_order: 0,
            applied_order: 0,
            applied_term: 0,
            revision: 0,
            audit_head_seq: 0,
            audit_head_hash: [0; 32],
            next_table_id: 0,
            next_partition_id: 0,
            cluster_epoch: default_cluster_epoch(),
            outbox_head_seq: 0,
            outbox_dispatch_cursor: 0,
            hook_dlq_head_seq: 0,
            domain_revisions: ControlDomainRevisions::default(),
            shield_policy_revision: 0,
            dedup_head_seq: 0,
            decision_home: None,
        }
    }
}

/// Boxed payload for [`super::ControllerCommand::Deduplicated`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeduplicatedCommand {
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_digest: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_json: Option<String>,
    pub command: super::ControllerCommand,
}

/// Persisted bounded client `request_id` deduplication record (`CLIENT_DEDUP_TABLE`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientDedupRecord {
    pub seq: u64,
    pub request_digest: [u8; 32],
    pub outcome: ApplyOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_json: Option<String>,
}

/// Atomic per-agent role/state update applied alongside a Tier 1 failover or recovery commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRoleUpdate {
    pub replica_id: ReplicaId,
    pub role: ReplicaRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_state: Option<NodeState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<AuthorityTerm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_order: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_ms: Option<u64>,
}

/// Result produced by deterministically applying one `ControllerCommand`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApplyOutcome {
    /// Masked at apply so a later edit or deletion cannot change the reply.
    HookUpserted {
        revision: u64,
        audit: Box<AuditEntry>,
        config: Box<contracts::events::HookConfig>,
    },
    Ok {
        revision: u64,
        audit: Option<Box<AuditEntry>>,
    },
    Rejected {
        kind: RejectedKind,
        message: String,
    },
    Batch(Vec<ApplyOutcome>),
    Placement {
        revision: u64,
        audit: Box<AuditEntry>,
        policy: Box<contracts::controller::PlacementPolicyRecord>,
    },
    /// Deterministic outcome of `RevokeCert`, committed atomically with any audit entry.
    CertRevoked {
        revision: u64,
        status: RevokeCertStatus,
        cert: Box<IssuedCertSummary>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditEntry>>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectedKind {
    NotFound,
    Unauthorized,
    Conflict,
    InvalidArgument,
    ResourceExhausted,
}

impl RejectedKind {
    /// Every rejectable kind; the domain of the [`Self::error_kind`] table.
    pub const ALL: [Self; 5] = [
        Self::NotFound,
        Self::Unauthorized,
        Self::Conflict,
        Self::InvalidArgument,
        Self::ResourceExhausted,
    ];

    /// Single `RejectedKind` -> [`ErrorKind`] table.
    pub const fn error_kind(self) -> ErrorKind {
        match self {
            Self::NotFound => ErrorKind::NotFound,
            Self::Unauthorized => ErrorKind::Unauthorized,
            Self::Conflict => ErrorKind::Conflict,
            Self::InvalidArgument => ErrorKind::InvalidArgument,
            Self::ResourceExhausted => ErrorKind::ResourceExhausted,
        }
    }

    /// Inverse of [`Self::error_kind`]: `None` for kinds that are infrastructure
    /// faults (`Corruption`, `OutcomeUnknown`, `Io`, `Backend`) and therefore can
    /// never be a deterministic apply rejection.
    pub const fn from_error_kind(kind: ErrorKind) -> Option<Self> {
        match kind {
            ErrorKind::NotFound => Some(Self::NotFound),
            ErrorKind::Unauthorized => Some(Self::Unauthorized),
            ErrorKind::Conflict => Some(Self::Conflict),
            ErrorKind::InvalidArgument => Some(Self::InvalidArgument),
            ErrorKind::ResourceExhausted => Some(Self::ResourceExhausted),
            ErrorKind::Corruption
            | ErrorKind::OutcomeUnknown
            | ErrorKind::Io
            | ErrorKind::Backend => None,
        }
    }

    /// Rebuild the domain error for this rejection, preserving its message.
    pub fn into_error(self, message: String) -> Error {
        Error::from_kind(self.error_kind(), message)
    }
}

impl ApplyOutcome {
    /// Apply persists the replacement verbatim. Bind it to this outcome even
    /// when another writer has already advanced the read snapshot.
    pub(crate) fn into_shield_policy_reply(
        self,
        policy: contracts::security_shield::ShieldPolicy,
    ) -> Result<contracts::security_shield::ShieldPolicyReply> {
        let (policy_revision, _) = self.into_result()?;
        Ok(contracts::security_shield::ShieldPolicyReply {
            policy,
            policy_revision,
        })
    }

    /// Validate every child before any post-commit action or success response.
    pub(crate) fn ensure_success(&self) -> Result<()> {
        match self {
            Self::Rejected { kind, message } => Err(kind.into_error(message.clone())),
            Self::Batch(items) => items.iter().try_for_each(Self::ensure_success),
            Self::Ok { .. }
            | Self::Placement { .. }
            | Self::HookUpserted { .. }
            | Self::CertRevoked { .. } => Ok(()),
        }
    }

    pub fn into_result(self) -> Result<(u64, Option<AuditEntry>)> {
        match self {
            Self::Placement {
                revision, audit, ..
            }
            | Self::HookUpserted {
                revision, audit, ..
            } => Ok((revision, Some(*audit))),
            Self::Ok { revision, audit }
            | Self::CertRevoked {
                revision, audit, ..
            } => Ok((revision, audit.map(|b| *b))),
            Self::Rejected { kind, message } => Err(kind.into_error(message)),
            Self::Batch(items) => {
                let mut last_ok = (0u64, None);
                for item in items {
                    last_ok = item.into_result()?;
                }
                Ok(last_ok)
            }
        }
    }
}

#[test]
fn stored_auth_requires_persisted_keys() {
    let config = StoredExternalAuthConfig::default();
    contracts::test_support::assert_required_keys(&config.scim, &["enabled"], &[]);
    contracts::test_support::assert_required_keys(
        &config,
        &["oidc", "saml", "scim", "revision", "updated_at_ms"],
        &[],
    );
}

#[test]
fn stored_external_auth_config_round_trips_and_rejects_unknown_fields() {
    use contracts::ops::{
        ExternalAuthBootstrapSecrets, ExternalAuthSection, OidcExternalAuthUpsertReq,
        SamlExternalAuthUpsertReq, ScimExternalAuthUpsertReq,
        auth::{PrimaryDecision, PrimaryTransition},
    };

    // 1. Default record preserves writer omissions (`primary_decision` and empty SCIM optionals).
    let default_cfg = StoredExternalAuthConfig::default();
    let default_val = serde_json::to_value(&default_cfg).unwrap();
    let default_obj = default_val.as_object().unwrap();
    assert!(!default_obj.contains_key("primary_decision"));
    let scim_obj = default_obj["scim"].as_object().unwrap();
    assert!(!scim_obj.contains_key("token_hash"));
    assert!(!scim_obj.contains_key("token_masked"));
    assert!(!scim_obj.contains_key("static_bearer_token"));
    assert_eq!(
        serde_json::from_value::<StoredExternalAuthConfig>(default_val.clone()).unwrap(),
        default_cfg
    );

    // 2. Populated record produced through the public upsert contract round-trips faithfully.
    let oidc_req = ControllerExternalAuthUpsertReq {
        primary_decision: None,
        expected_revision: 0,
        change: ExternalAuthSection::Oidc(OidcExternalAuthUpsertReq {
            enabled: true,
            issuer_url: "https://idp.example.com".to_owned(),
            client_id: "gamja-console".to_owned(),
            client_secret: Some(SecretString::new("oidc-secret-value".to_owned())),
            admin_claim: "groups".to_owned(),
            admin_value: "admins".to_owned(),
            ..OidcExternalAuthUpsertReq::default()
        }),
        bootstrap_secrets: None,
    };
    let current_rt = default_cfg.to_runtime_config();
    let preview = oidc_req
        .clone()
        .merge(current_rt.clone(), 1_700_000_000_000)
        .unwrap();
    let intended = current_rt.primary_change(&preview).unwrap().unwrap();
    let populated = default_cfg
        .merge(
            ControllerExternalAuthUpsertReq {
                primary_decision: Some(PrimaryDecision::Commit(PrimaryTransition {
                    id: "transition-id-000000000000000001".to_owned(),
                    expected_revision: 0,
                    intended,
                })),
                ..oidc_req
            },
            1_700_000_000_000,
            true,
        )
        .unwrap()
        .merge(
            ControllerExternalAuthUpsertReq {
                primary_decision: None,
                expected_revision: 1,
                change: ExternalAuthSection::Saml(SamlExternalAuthUpsertReq {
                    enabled: true,
                    idp_metadata_url: Some("https://idp.example.com/metadata.xml".to_owned()),
                    idp_metadata_xml: None,
                    sp_entity_id: Some("https://console.example.com/sp".to_owned()),
                }),
                bootstrap_secrets: None,
            },
            1_700_000_000_100,
            true,
        )
        .unwrap()
        .merge(
            ControllerExternalAuthUpsertReq {
                primary_decision: None,
                expected_revision: 2,
                change: ExternalAuthSection::Scim(ScimExternalAuthUpsertReq { enabled: true }),
                bootstrap_secrets: Some(ExternalAuthBootstrapSecrets {
                    oidc_client_secret: None,
                    scim_static_bearer_token: Some(SecretString::new(
                        "scim-bearer-token-1234".to_owned(),
                    )),
                }),
            },
            1_700_000_000_200,
            true,
        )
        .unwrap();
    let populated_val = serde_json::to_value(&populated).unwrap();
    assert_eq!(
        serde_json::from_value::<StoredExternalAuthConfig>(populated_val.clone()).unwrap(),
        populated
    );

    // 3. Unknown top-level field is rejected on both default and populated persisted records.
    for mut record in [default_val, populated_val] {
        record
            .as_object_mut()
            .unwrap()
            .insert("unexpected_field".to_owned(), serde_json::json!(true));
        let err = serde_json::from_value::<StoredExternalAuthConfig>(record).unwrap_err();
        assert!(
            err.to_string().contains("unknown field"),
            "expected unknown field rejection, got: {err}"
        );
    }
}
