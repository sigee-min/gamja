//! Durable, signed console sessions and browser-bound one-use OIDC flows.
mod access;
mod maintenance;

use crate::{
    Authority,
    identity::Identity,
    records::{Kind, Unresolved},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Principal {
    LocalAdmin,
    External {
        identity: Box<Identity>,
        role_arn: String,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Session {
    pub(super) principal: Principal,
    pub(super) expires: u64,
    pub(super) csrf: String,
}
#[derive(Serialize)]
pub struct ConsoleSession {
    pub is_admin: bool,
    pub permissions_revision: Option<String>,
    pub principal: String,
    pub provider: String,
    pub role: Option<String>,
    pub viewer_range: Option<serde_json::Value>,
    pub cookie: String,
    pub csrf_token: String,
    pub expires_at: u64,
}
/// What one maintenance page did. A pass is complete only when the last `next` is `None` and no
/// page of it reported an unresolved row.
pub struct Maintenance {
    pub next: Option<String>,
    pub deleted: usize,
    pub unresolved: usize,
}
pub struct LoginStart {
    pub authorization_url: String,
    pub pending_cookie: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Flow {
    pub nonce: String,
    pub verifier: String,
    pub binding: String,
    pub expires: u64,
}
const SESSIONS: &str = "auth/v1/session/";
pub(crate) const FLOWS: &str = "auth/v1/flow/";
impl Authority {
    pub(crate) async fn create_session(&self, mut principal: Principal) -> Result<ConsoleSession> {
        let owner = match &mut principal {
            Principal::LocalAdmin => None,
            Principal::External { identity, .. } => self.bind_directory_owner(identity).await?,
        };
        let (access, identity_opt) = self.principal_access_with_identity(&principal).await?;
        let provider = identity_opt
            .as_ref()
            .map_or_else(|| "local".to_owned(), |id| id.provider.as_str().to_owned());
        let id = crate::random(32)?;
        let expires = crate::now()?
            .checked_add(self.config.limits.session_ttl.as_secs())
            .ok_or(Error::Unauthorized)?;
        let csrf = crate::random(32)?;
        let key = format!("{SESSIONS}{id}");
        let session = Session {
            principal,
            expires,
            csrf: csrf.clone(),
        };
        self.create_counted(
            Kind::Session,
            key.clone(),
            &session,
            self.config.limits.max_sessions,
        )
        .await?;
        if let Principal::External { identity, .. } = &session.principal
            && !self.owner_unchanged(identity, owner.as_ref()).await
        {
            let raw = crate::records::encode(&session)?;
            self.delete_counted(Kind::Session, &key, &raw).await?;
            return Err(Error::Unauthorized);
        }
        let payload = format!("v1.{id}.{expires}");
        let signature =
            URL_SAFE_NO_PAD.encode(self.signature("console-session", payload.as_bytes()));
        Ok(ConsoleSession {
            is_admin: access.is_admin,
            permissions_revision: access.revision.clone(),
            principal: access.principal,
            provider,
            role: access.role,
            viewer_range: None,
            cookie: format!("{payload}.{signature}"),
            csrf_token: csrf,
            expires_at: expires,
        })
    }
    pub(super) async fn session(&self, cookie: &str) -> Result<(String, Session, Vec<u8>)> {
        if cookie.len() > 256 {
            return Err(Error::Unauthorized);
        }
        let fields: Vec<_> = cookie.split('.').collect();
        if fields.len() != 4 || fields[0] != "v1" || fields[1].len() != 43 {
            return Err(Error::Unauthorized);
        }
        let expires = fields[2].parse::<u64>().map_err(|_| Error::Unauthorized)?;
        let tag = URL_SAFE_NO_PAD
            .decode(fields[3])
            .map_err(|_| Error::Unauthorized)?;
        let payload = &cookie[..cookie.len() - fields[3].len() - 1];
        if !self.verify_signature("console-session", payload.as_bytes(), &tag) {
            return Err(Error::Unauthorized);
        }
        let key = format!("{SESSIONS}{}", fields[1]);
        let now = crate::now()?;
        // Session verification is read-only so read-only verifier authorities (`gw-webdav`) never
        // write `_gamja.auth.sessions`: expired records are reclaimed by `create_counted` capacity
        // pruning and the authority expiry maintenance sweep.
        if expires <= now {
            return Err(Error::Unauthorized);
        }
        let (session, raw) = self
            .json::<Session>(key.clone())
            .await?
            .ok_or(Error::Unauthorized)?;
        if session.expires != expires || session.expires <= now {
            return Err(Error::Unauthorized);
        }
        Ok((key, session, raw))
    }
    pub async fn logout(&self, cookie: &str, csrf: &str) -> Result<()> {
        let _permit = self.enter()?;
        let (key, _, raw) = self.checked_session(cookie, Some(csrf)).await?;
        self.delete_counted(Kind::Session, &key, &raw).await?;
        self.bump_revocation_epoch_async().await?;
        Ok(())
    }
    pub async fn oidc_start(&self) -> Result<LoginStart> {
        let _permit = self.enter()?;
        let ext = self.active_external_auth();
        let config = ext.oidc.as_ref().ok_or(Error::Unauthorized)?;
        let metadata = self
            .oidc_client
            .metadata(config, self.config.network.allow_insecure_loopback)
            .await?;
        let state = crate::random(32)?;
        let nonce = crate::random(32)?;
        let verifier = crate::random(32)?;
        let browser = crate::random(32)?;
        let binding = URL_SAFE_NO_PAD.encode(self.signature("oidc-browser", browser.as_bytes()));
        self.create_counted(
            Kind::Flow,
            format!("{FLOWS}{state}"),
            &Flow {
                nonce: nonce.clone(),
                verifier: verifier.clone(),
                binding,
                expires: crate::now()? + 300,
            },
            self.config.limits.max_flows,
        )
        .await?;
        let mut url =
            url::Url::parse(&metadata.authorization_endpoint).map_err(|_| Error::Unauthorized)?;
        let redirect = self.redirect()?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &config.client_id)
            .append_pair("redirect_uri", redirect.as_str())
            .append_pair("scope", &config.scopes.join(" "))
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair(
                "code_challenge",
                &URL_SAFE_NO_PAD.encode(crate::digest(verifier.as_bytes())),
            )
            .append_pair("code_challenge_method", "S256");
        Ok(LoginStart {
            authorization_url: url.into(),
            pending_cookie: browser,
        })
    }
    fn redirect(&self) -> Result<url::Url> {
        self.config
            .network
            .public_origin
            .join("auth/oidc/callback")
            .map_err(|_| Error::Unauthorized)
    }
    pub async fn oidc_callback(
        &self,
        state: &str,
        code: &str,
        browser: &str,
    ) -> Result<ConsoleSession> {
        let _permit = self.enter()?;
        if state.len() != 43 || browser.len() != 43 || code.is_empty() || code.len() > 4096 {
            return Err(Error::Unauthorized);
        }
        let key = format!("{FLOWS}{state}");
        let (flow, raw) = self
            .json::<Flow>(key.clone())
            .await?
            .ok_or(Error::Unauthorized)?;
        let binding = URL_SAFE_NO_PAD
            .decode(&flow.binding)
            .map_err(|_| Error::Unauthorized)?;
        if flow.expires <= crate::now()? {
            let _ = self.delete_counted(Kind::Flow, &key, &raw).await;
            return Err(Error::Unauthorized);
        }
        if !self.verify_signature("oidc-browser", browser.as_bytes(), &binding) {
            return Err(Error::Unauthorized);
        }
        self.delete_counted(Kind::Flow, &key, &raw).await?;
        let ext = self.active_external_auth();
        let config = ext.oidc.as_ref().ok_or(Error::Unauthorized)?;
        let redirect = self.redirect()?;
        let token = self
            .oidc_client
            .exchange(
                config,
                self.config.network.allow_insecure_loopback,
                redirect.as_str(),
                code,
                &flow.verifier,
            )
            .await?;
        let (identity, _) = self.verify_external(&token, Some(&flow.nonce)).await?;
        if let Some(role) = self
            .resolve_role_for_external_identity(
                &identity,
                contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
            )
            .await?
        {
            return self
                .create_session(Principal::External {
                    identity: Box::new(identity),
                    role_arn: role.arn(),
                })
                .await;
        }
        Err(Error::Unauthorized)
    }
    /// Bounded maintenance; callers retain the returned cursor between passes.
    pub async fn prune_expired(
        &self,
        prefix: &str,
        after: Option<String>,
        limit: usize,
    ) -> Result<Maintenance> {
        let kind = Kind::ALL
            .into_iter()
            .find(|kind| kind.ttl_prefix() == Some(prefix))
            .ok_or_else(|| Error::InvalidArgument("invalid authority maintenance table".into()))?;
        if limit == 0 || limit > 128 {
            return Err(Error::InvalidArgument(
                "maintenance batch must be1..=128".into(),
            ));
        }
        let _permit = self.enter()?;
        let mut unread = Unresolved::default();
        let (next, deleted) = self.prune_page(kind, after, limit, &mut unread).await?;
        if unread.count > 0 {
            unread.report(kind, next.is_some());
        }
        Ok(Maintenance {
            next,
            deleted,
            unresolved: unread.count,
        })
    }

    pub(crate) async fn prune_expired_for_kind(&self, kind: Kind) -> Result<usize> {
        if kind.ttl_prefix().is_none() {
            return Ok(0);
        }
        let _permit = self.enter()?;
        let shared = &self.expiry_cursors[kind.index()];
        let (mut turn, start) = shared.lock().clone();
        let mut unread = Unresolved::default();
        let mut cursor = start.clone();
        let (mut wrapped, mut covered, mut deleted) = (false, false, 0usize);
        for _ in 0..16 {
            let (next, page_deleted) = self.prune_page(kind, cursor, 128, &mut unread).await?;
            deleted = deleted.saturating_add(page_deleted);
            cursor = next;
            {
                // A caller that lost the turn never publishes again, so a late completion cannot
                // move the position back. A published `None` is where a full rotation ends.
                let mut latest = shared.lock();
                if latest.0 == turn {
                    turn += 1;
                    *latest = (turn, cursor.clone());
                }
            }
            // Past the last row, go on from the first one until the start is passed.
            covered = match cursor {
                None => wrapped || start.is_none(),
                Some(_) => wrapped && cursor >= start,
            };
            wrapped |= cursor.is_none();
            if covered || deleted > 0 {
                break;
            }
        }
        if unread.count > 0 {
            unread.report(kind, !covered && deleted == 0);
        }
        Ok(deleted)
    }

    /// The caller admits the work: a request holds a request slot, scheduled maintenance none.
    async fn prune_page(
        &self,
        kind: Kind,
        after: Option<String>,
        limit: usize,
        unread: &mut Unresolved,
    ) -> Result<(Option<String>, usize)> {
        #[derive(Deserialize)]
        struct ExpiryHeader {
            expires: u64,
        }
        let (rows, next) = self
            .read_rows::<ExpiryHeader>(kind, after, limit, unread)
            .await?;
        let now = crate::now()?;
        let mut deleted = 0usize;
        for (key, record, raw) in rows {
            if record.expires <= now {
                match self.delete_counted(kind, &key, &raw).await {
                    Ok(()) => deleted += 1,
                    Err(Error::Conflict(_)) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok((next, deleted))
    }
}
