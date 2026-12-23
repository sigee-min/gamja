//! Short OIDC-derived credentials for DAV clients whose password fields truncate JWTs.
use crate::{Authority, records::Kind, session::Principal, user::Access};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
struct Issued {
    principal: Principal,
    expires: u64,
}
#[derive(Debug, Serialize)]
pub(crate) struct Credential {
    username: &'static str,
    #[serde(serialize_with = "contracts::secret::serialize_exposed")]
    password: contracts::SecretString,
    expires_at: u64,
}
impl Authority {
    fn dav_credential_key(&self, password: &str) -> Result<String> {
        if password.len() != 48
            || !password.starts_with("dav1_")
            || !password[5..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(Error::Unauthorized);
        }
        let hash = model::hex::encode(&self.signature("dav-credential", password.as_bytes()));
        Ok(format!("auth/v1/davcredential/{hash}"))
    }
    pub(crate) async fn issue_dav_credential(
        &self,
        principal: Principal,
        access: &Access,
        until: u64,
    ) -> Result<Credential> {
        self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;
        let now = crate::now()?;
        let expires = until.min(now + self.config.limits.credential_max_ttl.as_secs());
        if expires <= now {
            return Err(Error::Unauthorized);
        }
        let password = format!("dav1_{}", crate::random(32)?);
        let key = self.dav_credential_key(&password)?;
        let owner = match &principal {
            Principal::LocalAdmin => None,
            Principal::External { identity, .. } => self.stored_directory_owner(identity).await?,
        };
        let record = Issued { principal, expires };
        self.create_counted(
            Kind::DavCredential,
            key.clone(),
            &record,
            self.config.limits.max_credentials,
        )
        .await?;
        if let Principal::External { identity, .. } = &record.principal
            && let Err(refused) = self.owner_unchanged(identity, owner.as_ref()).await
        {
            let raw = crate::records::encode(&record)?;
            self.delete_counted(Kind::DavCredential, &key, &raw).await?;
            return Err(refused);
        }
        Ok(Credential {
            username: "oidc",
            password: contracts::SecretString::new(password),
            expires_at: expires,
        })
    }
    pub(crate) async fn dav_credential_access(&self, password: &str) -> Result<Access> {
        let key = self.dav_credential_key(password)?;
        // Verification is read-only: expired records are reclaimed by the credential authority
        // (`create_counted` capacity pruning and the expiry maintenance sweep), never here.
        let (record, _) = self.json::<Issued>(key).await?.ok_or(Error::Unauthorized)?;
        if record.expires <= crate::now()? {
            return Err(Error::Unauthorized);
        }
        self.principal_access(&record.principal).await
    }
}
