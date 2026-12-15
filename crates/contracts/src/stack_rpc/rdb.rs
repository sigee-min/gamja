//! Typed signed Data API catalog plans. Only database deletion spans decisions.
use super::mutation::{Action, Kind, MutationContext};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordVersion {
    pub password_secret_arn: String,
    pub version_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub admin_secret_arn: String,
    pub plan: Plan,
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Plan {
    Database {
        extensions: Vec<String>,
    },
    Role {
        login: bool,
        member_of: BTreeMap<String, String>,
        password: Option<PasswordVersion>,
    },
    DropRole {},
    DropDatabase {
        deletion_policy: DeletePolicy,
    },
    Observe {
        password_secret_arn: Option<String>,
    },
}

/// Omission and retain cannot authorize a destructive plan.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeletePolicy {
    Delete,
}

/// Database publication and catalog DDL share the installed extension set.
pub fn extension_version(name: &str) -> Option<&'static str> {
    match name {
        "vector" => Some("0.7.4"),
        "aws_commons" => Some("1.2"),
        "aws_sqs" => Some("1.1"),
        _ => None,
    }
}

/// Nonsecret fields from the same catalog row as the ownership stamp.
#[derive(Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Catalog {
    Database {
        extensions: Vec<String>,
    },
    Role {
        login: bool,
        member_of: Vec<String>,
        has_password: bool,
    },
}

#[derive(Serialize, Deserialize)]
pub struct Admission {
    pub body: Vec<u8>,
    pub admin: String,
    pub proof: [u8; 32],
    pub role_verifier: Option<String>,
}

impl Request {
    pub fn parse(c: &MutationContext, body: &[u8]) -> Result<Self> {
        if c.dependencies.len() != 1 || model::ChunkId::from_bytes(body).0 != c.payload {
            return Err(Error::Unauthorized);
        }
        let cluster = c.dependencies.get("cluster").ok_or(Error::Unauthorized)?;
        if cluster != &cluster.to_ascii_lowercase() || c.name != c.name.to_ascii_lowercase() {
            return Err(Error::Unauthorized);
        }
        let req: Self = serde_json::from_slice(body).map_err(|_| Error::Unauthorized)?;
        let secret = |arn: &str| -> Result<()> {
            let a = crate::authz::parse_arn(arn)?;
            if a.namespace != c.target.account
                || a.service != "secretsmanager"
                || !a
                    .resource
                    .strip_prefix("secret:")
                    .is_some_and(|s| !s.is_empty())
                || arn != a.to_gamja_arn()
                || arn.contains(['*', '?'])
            {
                return Err(Error::Unauthorized);
            }
            Ok(())
        };
        secret(&req.admin_secret_arn)?;
        let password = match (&req.plan, c.kind, &c.action) {
            (
                Plan::Database { extensions },
                Kind::RdbDatabase,
                Action::Create | Action::Update(_) | Action::Recover,
            ) if extensions.len() <= 3 => None,
            (
                Plan::Role {
                    member_of,
                    password,
                    ..
                },
                Kind::RdbRole,
                Action::Create | Action::Update(_) | Action::Recover,
            ) if member_of.len() <= 32 => {
                if password
                    .as_ref()
                    .is_some_and(|p| p.version_id.is_empty() || p.version_id.len() > 256)
                {
                    return Err(Error::Unauthorized);
                }
                password.as_ref().map(|p| &p.password_secret_arn)
            }
            (
                Plan::DropDatabase {
                    deletion_policy: DeletePolicy::Delete,
                },
                Kind::RdbDatabase,
                Action::Delete(_),
            ) => None,
            (Plan::DropRole {}, Kind::RdbRole, Action::Delete(_)) => None,
            (
                Plan::Observe {
                    password_secret_arn,
                },
                Kind::RdbRole,
                Action::Recover,
            ) => password_secret_arn.as_ref(),
            (
                Plan::Observe {
                    password_secret_arn: None,
                },
                Kind::RdbDatabase,
                Action::Recover,
            ) => None,
            _ => return Err(Error::Unauthorized),
        };
        if let Some(arn) = password {
            secret(arn)?;
            if arn == &req.admin_secret_arn {
                return Err(Error::Unauthorized);
            }
        }
        Ok(req)
    }
}

#[derive(Serialize, Deserialize)]
pub struct Binding {
    pub account: String,
    pub stack: String,
    pub region: String,
    pub logical: String,
    pub incarnation: String,
    pub revision: u64,
    pub applied: Option<PasswordVersion>,
}
