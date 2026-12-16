use contracts::secret::REDACTED;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct ScimConfig {
    pub enabled: bool,
    pub static_bearer_token: Option<Zeroizing<String>>,
    pub max_users: u64,
    pub max_groups: u64,
    pub max_tokens: u64,
}

impl fmt::Debug for ScimConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScimConfig")
            .field("enabled", &self.enabled)
            .field(
                "static_bearer_token",
                &self.static_bearer_token.as_ref().map(|_| REDACTED),
            )
            .field("max_users", &self.max_users)
            .field("max_groups", &self.max_groups)
            .field("max_tokens", &self.max_tokens)
            .finish()
    }
}

impl Default for ScimConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ScimConfig {
    pub fn new() -> Self {
        Self {
            enabled: false,
            static_bearer_token: None,
            max_users: 512,
            max_groups: 128,
            max_tokens: 16,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_users == 0
            || self.max_users > 4096
            || self.max_groups == 0
            || self.max_groups > 512
            || self.max_tokens == 0
            || self.max_tokens > 64
            || self
                .static_bearer_token
                .as_ref()
                .is_some_and(|t| t.len() < 16 || t.len() > 256)
        {
            return Err(Error::InvalidArgument(
                "invalid SCIM configuration bounds".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimUserRecord {
    pub id: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub external_id: Option<String>,
    pub user_name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub display_name: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub email: Option<String>,
    pub active: bool,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
    pub revocation_gen: u64,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimGroupMember {
    pub value: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub display: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimGroupRecord {
    pub id: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub external_id: Option<String>,
    pub display_name: String,
    pub members: Vec<ScimGroupMember>,
    pub updated_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScimTokenRecord {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) prefix: String,
    pub(super) hash: String,
    pub(super) created_at: u64,
    pub(super) revoked: bool,
}

impl fmt::Debug for ScimTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScimTokenRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("prefix", &self.prefix)
            .field("hash", &REDACTED)
            .field("created_at", &self.created_at)
            .field("revoked", &self.revoked)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ScimTokenSummary {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub created_at: u64,
    pub revoked: bool,
}

#[derive(Clone, Serialize)]
pub struct ScimTokenIssued {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub token: String,
    pub created_at: u64,
}

impl fmt::Debug for ScimTokenIssued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScimTokenIssued")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("prefix", &self.prefix)
            .field("token", &REDACTED)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DirectorySnapshot {
    pub scim_enabled: bool,
    pub users: Vec<ScimUserSummary>,
    pub groups: Vec<ScimGroupRecord>,
    pub tokens: Vec<ScimTokenSummary>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScimUserSummary {
    pub id: String,
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub active: bool,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
    pub updated_at: u64,
}

#[derive(Clone, Debug)]
pub struct ScimEnrichment {
    pub user_id: String,
    pub active: bool,
    pub revocation_gen: u64,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
}

impl ScimEnrichment {
    /// True iff the user is active and has not crossed a durable per-user revocation generation
    /// boundary since the STS credential was issued.
    pub(crate) fn allows_sts_generation(&self, issued_gen: Option<u64>) -> bool {
        self.active && self.revocation_gen <= issued_gen.unwrap_or(0)
    }
}

#[cfg(any(feature = "scim-admin", test))]
#[derive(Deserialize)]
pub(super) struct ScimEmailInput {
    pub(super) value: String,
    #[serde(default)]
    pub(super) primary: bool,
}

#[cfg(any(feature = "scim-admin", test))]
#[derive(Deserialize)]
pub(super) struct ScimRoleInput {
    pub(super) value: String,
}

#[cfg(any(feature = "scim-admin", test))]
#[derive(Deserialize)]
pub(super) struct ScimGroupMemberInput {
    pub(super) value: String,
    #[serde(default)]
    pub(super) display: Option<String>,
}

#[cfg(any(feature = "scim-admin", test))]
impl From<ScimGroupMemberInput> for ScimGroupMember {
    fn from(input: ScimGroupMemberInput) -> Self {
        Self {
            value: input.value,
            display: input.display,
        }
    }
}

#[cfg(any(feature = "scim-admin", test))]
#[derive(Deserialize)]
pub(super) struct ScimUserInput {
    #[serde(rename = "userName")]
    pub(super) user_name: String,
    #[serde(rename = "externalId", default)]
    pub(super) external_id: Option<String>,
    #[serde(rename = "displayName", default)]
    pub(super) display_name: Option<String>,
    #[serde(default = "default_active")]
    pub(super) active: bool,
    #[serde(default)]
    pub(super) emails: Vec<ScimEmailInput>,
    #[serde(default)]
    pub(super) roles: Vec<ScimRoleInput>,
    #[serde(default)]
    pub(super) groups: Vec<ScimGroupMemberInput>,
}

#[cfg(any(feature = "scim-admin", test))]
#[derive(Deserialize)]
pub(super) struct ScimGroupInput {
    #[serde(rename = "displayName")]
    pub(super) display_name: String,
    #[serde(rename = "externalId", default)]
    pub(super) external_id: Option<String>,
    #[serde(default)]
    pub(super) members: Vec<ScimGroupMemberInput>,
}

#[cfg(any(feature = "scim-admin", test))]
#[derive(Deserialize)]
pub(super) struct ScimPatchRequest {
    #[serde(default)]
    pub(super) schemas: Vec<String>,
    #[serde(rename = "Operations", default)]
    pub(super) operations: Vec<ScimPatchOp>,
}

#[cfg(any(feature = "scim-admin", test))]
#[derive(Deserialize)]
pub(super) struct ScimPatchOp {
    pub(super) op: String,
    #[serde(default)]
    pub(super) path: Option<String>,
    #[serde(default)]
    pub(super) value: serde_json::Value,
}

#[cfg(any(feature = "scim-admin", test))]
fn default_active() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scim_types_debug_redacts_bearer_token_issued_token_and_hash() {
        let cfg = ScimConfig {
            enabled: true,
            static_bearer_token: Some(Zeroizing::new("scim-static-bearer-secret-123456".into())),
            ..ScimConfig::new()
        };
        let cfg_dbg = format!("{cfg:?}");
        assert!(cfg_dbg.contains(REDACTED));
        assert!(!cfg_dbg.contains("scim-static-bearer-secret-123456"));

        let issued = ScimTokenIssued {
            id: "tok-1".into(),
            name: "okta".into(),
            prefix: "gscim_ab".into(),
            token: "gscim_ab_verysecretissuedtokenvalue".into(),
            created_at: 100,
        };
        let issued_dbg = format!("{issued:?}");
        assert!(issued_dbg.contains(REDACTED));
        assert!(!issued_dbg.contains("verysecretissuedtokenvalue"));

        let record = ScimTokenRecord {
            id: "tok-1".into(),
            name: "okta".into(),
            prefix: "gscim_ab".into(),
            hash: "sha256-secret-digest-999999".into(),
            created_at: 100,
            revoked: false,
        };
        let rec_dbg = format!("{record:?}");
        assert!(rec_dbg.contains(REDACTED));
        assert!(!rec_dbg.contains("sha256-secret-digest-999999"));
    }

    #[test]
    fn scim_config_default_matches_new_and_validates() {
        let default_cfg = ScimConfig::default();
        let new_cfg = ScimConfig::new();

        let ScimConfig {
            enabled: def_enabled,
            static_bearer_token: def_token,
            max_users: def_users,
            max_groups: def_groups,
            max_tokens: def_tokens,
        } = &default_cfg;
        let ScimConfig {
            enabled: new_enabled,
            static_bearer_token: new_token,
            max_users: new_users,
            max_groups: new_groups,
            max_tokens: new_tokens,
        } = &new_cfg;

        assert_eq!(def_enabled, new_enabled);
        assert!(!def_enabled);
        assert_eq!(def_token.as_deref(), new_token.as_deref());
        assert!(def_token.is_none());
        assert_eq!(def_users, new_users);
        assert_eq!(def_groups, new_groups);
        assert_eq!(def_tokens, new_tokens);
        assert!(default_cfg.validate().is_ok());
        assert!(new_cfg.validate().is_ok());
    }

    #[test]
    fn scim_config_explicit_limits_and_bounds_validation() {
        let custom = ScimConfig {
            enabled: true,
            max_users: 1024,
            max_groups: 256,
            max_tokens: 32,
            ..ScimConfig::default()
        };
        assert_eq!(custom.max_users, 1024);
        assert_eq!(custom.max_groups, 256);
        assert_eq!(custom.max_tokens, 32);
        assert!(custom.validate().is_ok());

        let min_bounds = ScimConfig {
            max_users: 1,
            max_groups: 1,
            max_tokens: 1,
            ..ScimConfig::default()
        };
        assert!(min_bounds.validate().is_ok());

        let max_bounds = ScimConfig {
            max_users: 4096,
            max_groups: 512,
            max_tokens: 64,
            ..ScimConfig::default()
        };
        assert!(max_bounds.validate().is_ok());

        for invalid in [
            ScimConfig {
                max_users: 0,
                ..ScimConfig::default()
            },
            ScimConfig {
                max_users: 4097,
                ..ScimConfig::default()
            },
            ScimConfig {
                max_groups: 0,
                ..ScimConfig::default()
            },
            ScimConfig {
                max_groups: 513,
                ..ScimConfig::default()
            },
            ScimConfig {
                max_tokens: 0,
                ..ScimConfig::default()
            },
            ScimConfig {
                max_tokens: 65,
                ..ScimConfig::default()
            },
            ScimConfig {
                static_bearer_token: Some(Zeroizing::new("short-token-15!".into())),
                ..ScimConfig::default()
            },
            ScimConfig {
                static_bearer_token: Some(Zeroizing::new("a".repeat(257))),
                ..ScimConfig::default()
            },
        ] {
            assert!(matches!(invalid.validate(), Err(Error::InvalidArgument(_))));
        }
    }

    #[test]
    fn scim_records_require_all_always_written_keys_and_reject_unknown_fields() {
        let user = ScimUserRecord {
            id: "usr_1".into(),
            external_id: Some("ext-1".into()),
            user_name: "alice".into(),
            display_name: Some("Alice".into()),
            email: Some("alice@example.test".into()),
            active: true,
            groups: vec!["eng".into()],
            roles: vec!["reader".into()],
            revocation_gen: 1,
            updated_at: 100,
        };
        contracts::test_support::assert_required_keys(
            &user,
            &[
                "id",
                "user_name",
                "active",
                "groups",
                "roles",
                "revocation_gen",
                "updated_at",
            ],
            &["external_id", "display_name", "email"],
        );
        let mut bad_user = serde_json::to_value(&user).unwrap();
        bad_user["unknown"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ScimUserRecord>(bad_user).is_err());

        let member = ScimGroupMember {
            value: "usr_1".into(),
            display: Some("Alice".into()),
        };
        contracts::test_support::assert_required_keys(&member, &["value"], &["display"]);
        let mut bad_member = serde_json::to_value(&member).unwrap();
        bad_member["unknown"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ScimGroupMember>(bad_member).is_err());

        let group = ScimGroupRecord {
            id: "grp_1".into(),
            external_id: Some("ext-g".into()),
            display_name: "eng".into(),
            members: vec![member],
            updated_at: 100,
        };
        contracts::test_support::assert_required_keys(
            &group,
            &["id", "display_name", "members", "updated_at"],
            &["external_id"],
        );
        let mut bad_group = serde_json::to_value(&group).unwrap();
        bad_group["unknown"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ScimGroupRecord>(bad_group).is_err());
    }
}
