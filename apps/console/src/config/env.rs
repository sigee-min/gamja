//! Environment variable overrides for [`ConsoleConfig`].

use super::{
    ConsoleConfig,
    types::{SamlSettings, ScimSettings},
};
use gateway_kit::{BaseSpec, EnvReader};
use model::{Error, Result, env as gamja_env};
use std::path::PathBuf;

impl ConsoleConfig {
    pub(super) fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base
            .apply_env_without_planes(&env, &BaseSpec::CONSOLE)?;
        self.origin_view_mut()
            .apply_env(&env, &[gamja_env::PUBLIC_ORIGIN])?;
        env.set_opt_str("GAMJA_S3_ENDPOINT", &mut self.s3_endpoint);
        env.set_str("GAMJA_ID_VAULT_REGION", &mut self.id_vault_region);
        env.set_str(gamja_env::FUNCTION_REGION, &mut self.function_region);
        env.set_opt_str("GAMJA_TABLE_ENDPOINT", &mut self.table_endpoint);
        env.set_opt_str("GAMJA_WEBDAV_ENDPOINT", &mut self.webdav_endpoint);
        env.set_str("GAMJA_NFS_HOST", &mut self.nfs_public_host);
        env.set_parsed(
            "GAMJA_NFS_PORT",
            &mut self.nfs_public_port,
            "invalid GAMJA_NFS_PORT",
        )?;
        env.set_opt_str("GAMJA_REGISTRY_ENDPOINT", &mut self.registry_endpoint);
        env.set_str(gamja_env::REGISTRY_REGION, &mut self.registry_region);
        env.set_opt_str("GAMJA_RDB_ENDPOINT", &mut self.rdb_endpoint);
        env.set_opt_str(gamja_env::FUNCTION_ENDPOINT, &mut self.function_endpoint);
        env.set_opt_str(gamja_env::RDB_REGION, &mut self.rdb_region);
        env.set_parsed(
            "GAMJA_CONSOLE_INTERVAL_SECS",
            &mut self.interval_seconds,
            "invalid GAMJA_CONSOLE_INTERVAL_SECS",
        )?;
        env.set_parsed(
            "GAMJA_CONSOLE_HISTORY_SAMPLES",
            &mut self.history_samples,
            "invalid GAMJA_CONSOLE_HISTORY_SAMPLES",
        )?;
        self.apply_auth_env(&env)?;
        env.set_opt_str(gamja_env::AUTOPILOT_URL, &mut self.autopilot_url);
        Ok(())
    }

    fn apply_auth_env<F: Fn(&str) -> Option<String>>(&mut self, env: &EnvReader<F>) -> Result<()> {
        if let Some(v) = env.get("GAMJA_ADMIN_BOOTSTRAP_PASSWORD") {
            if env.has("GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE") {
                return Err(Error::InvalidArgument(
                    "GAMJA_ADMIN_BOOTSTRAP_PASSWORD and GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE are mutually exclusive".into(),
                ));
            }
            self.auth.bootstrap_admin_password = Some(contracts::SecretString::new(v));
        } else if let Some(v) = env.get("GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE") {
            let path = PathBuf::from(v);
            if !path.is_absolute() {
                return Err(Error::InvalidArgument(
                    "GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE must be an absolute path".into(),
                ));
            }
            self.auth.bootstrap_admin_password_file = Some(path);
        }
        if let (Some(entity_id), Some(sso_url)) = (
            env.get("GAMJA_SAML_ENTITY_ID"),
            env.get("GAMJA_SAML_SSO_URL"),
        ) {
            let mut core = auth::SamlCore::new(entity_id, sso_url);
            core.sp_entity_id = env.get("GAMJA_SAML_SP_ENTITY_ID");
            if let Some(v) = env.get("GAMJA_SAML_GROUPS_ATTR") {
                core.groups_attribute = v;
            }
            if let Some(v) = env.get("GAMJA_SAML_ROLES_ATTR") {
                core.roles_attribute = v;
            }
            if let Some(v) = env.get("GAMJA_SAML_EMAIL_ATTR") {
                core.email_attribute = v;
            }
            if let Some(v) = env.get("GAMJA_SAML_NAME_ATTR") {
                core.name_attribute = v;
            }
            core.label = env.get("GAMJA_SAML_LABEL");
            self.auth.saml = Some(SamlSettings {
                core,
                idp_certificate_pem: env.get("GAMJA_SAML_IDP_CERT_PEM"),
                idp_certificate_file: env.get("GAMJA_SAML_IDP_CERT_FILE").map(PathBuf::from),
                clock_skew_seconds: None,
            });
        }
        if let Some(enabled) = env.get_bool("GAMJA_SCIM_ENABLED")? {
            self.auth.scim = Some(ScimSettings {
                enabled,
                bearer_token_env: env.get("GAMJA_SCIM_BEARER_TOKEN_ENV"),
            });
        }
        Ok(())
    }
}
