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
        gateway_kit::bind_env!(self, &env;
            opt_str "GAMJA_S3_ENDPOINT" => s3_endpoint,
            str "GAMJA_ID_VAULT_REGION" => id_vault_region,
            str gamja_env::FUNCTION_REGION => function_region,
            opt_str "GAMJA_TABLE_ENDPOINT" => table_endpoint,
            opt_str "GAMJA_WEBDAV_ENDPOINT" => webdav_endpoint,
            str "GAMJA_NFS_HOST" => nfs_public_host,
            parse "GAMJA_NFS_PORT" => nfs_public_port,
            opt_str "GAMJA_REGISTRY_ENDPOINT" => registry_endpoint,
            str gamja_env::REGISTRY_REGION => registry_region,
            opt_str "GAMJA_RDB_ENDPOINT" => rdb_endpoint,
            opt_str gamja_env::FUNCTION_ENDPOINT => function_endpoint,
            opt_str gamja_env::RDB_REGION => rdb_region,
            parse "GAMJA_CONSOLE_INTERVAL_SECS" => interval_seconds,
            parse "GAMJA_CONSOLE_HISTORY_SAMPLES" => history_samples,
            |c, e| {
                if let Some(v) = e.get("GAMJA_ADMIN_BOOTSTRAP_PASSWORD") {
                    if e.has("GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE") {
                        return Err(Error::InvalidArgument(
                            "GAMJA_ADMIN_BOOTSTRAP_PASSWORD and GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE are mutually exclusive".into(),
                        ));
                    }
                    c.auth.bootstrap_admin_password = Some(contracts::SecretString::new(v));
                } else if let Some(v) = e.get("GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE") {
                    let path = PathBuf::from(v);
                    if !path.is_absolute() {
                        return Err(Error::InvalidArgument(
                            "GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE must be an absolute path".into(),
                        ));
                    }
                    c.auth.bootstrap_admin_password_file = Some(path);
                }
                if let (Some(entity_id), Some(sso_url)) = (
                    e.get("GAMJA_SAML_ENTITY_ID"),
                    e.get("GAMJA_SAML_SSO_URL"),
                ) {
                    let mut saml = SamlSettings {
                        core: auth::SamlCore::new(entity_id, sso_url),
                        idp_certificate_pem: None,
                        idp_certificate_file: None,
                        clock_skew_seconds: None,
                    };
                    gateway_kit::bind_env!(&mut saml, e;
                        opt_str "GAMJA_SAML_SP_ENTITY_ID" => core.sp_entity_id,
                        str "GAMJA_SAML_GROUPS_ATTR" => core.groups_attribute,
                        str "GAMJA_SAML_ROLES_ATTR" => core.roles_attribute,
                        str "GAMJA_SAML_EMAIL_ATTR" => core.email_attribute,
                        str "GAMJA_SAML_NAME_ATTR" => core.name_attribute,
                        opt_str "GAMJA_SAML_LABEL" => core.label,
                        opt_str "GAMJA_SAML_IDP_CERT_PEM" => idp_certificate_pem,
                        opt_path "GAMJA_SAML_IDP_CERT_FILE" => idp_certificate_file,
                    );
                    c.auth.saml = Some(saml);
                }
                if let Some(enabled) = e.get_bool("GAMJA_SCIM_ENABLED")? {
                    c.auth.scim = Some(ScimSettings {
                        enabled,
                        bearer_token_env: e.get("GAMJA_SCIM_BEARER_TOKEN_ENV"),
                    });
                }
            },
            opt_str gamja_env::AUTOPILOT_URL => autopilot_url,
        );
        Ok(())
    }
}
