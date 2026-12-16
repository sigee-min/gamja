//! Public bootstrap endpoint derivation from the resolved Compose environment.

use super::EnvFile;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Public endpoints and credential file location printed after `gamja up` / `gamja status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StackEndpoints {
    pub user_console_url: String,
    pub admin_console_url: String,
    pub s3_endpoint: String,
    pub admin_login_user: String,
    pub admin_password_file: PathBuf,
}

/// Derive the printed User Console URL, Admin Console URL, S3 endpoint, and admin password path
/// from `.env` (never reading or exposing the secret password content).
pub fn derive_endpoints(env_file: &EnvFile, admin_password_file: &Path) -> StackEndpoints {
    let public_host = env_file
        .get("GAMJA_PUBLIC_HOST")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "localhost".to_owned());
    let https_port = env_file
        .get("GAMJA_HTTPS_PORT")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "443".to_owned());
    let configured_public_origin = env_file
        .get("GAMJA_PUBLIC_ORIGIN")
        .filter(|v| !v.is_empty());

    let s3_endpoint = match configured_public_origin {
        Some(origin) if https_port == "443" || origin_has_explicit_port(&origin) => {
            origin.trim_end_matches('/').to_owned()
        }
        _ => format_https_origin(&public_host, &https_port),
    };

    let admin_host = env_file
        .get("GAMJA_ADMIN_HOST")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "admin.localhost".to_owned());
    let admin_port = env_file
        .get(model::env::EDGE_CONTROL_HTTPS_PORT)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "8445".to_owned());
    let admin_origin = env_file
        .get("GAMJA_ADMIN_ORIGIN")
        .filter(|v| !v.is_empty())
        .map(|v| v.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| format_https_origin(&admin_host, &admin_port));

    StackEndpoints {
        user_console_url: format!("{s3_endpoint}/console/"),
        admin_console_url: format!("{admin_origin}/console/"),
        s3_endpoint,
        admin_login_user: "admin".to_owned(),
        admin_password_file: admin_password_file.to_path_buf(),
    }
}

fn format_https_origin(host: &str, port: &str) -> String {
    if port == "443" {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    }
}

fn origin_has_explicit_port(origin: &str) -> bool {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    let authority = rest.split('/').next().unwrap_or("");
    authority.contains(':')
}
