//! Role-authorized HTTP/WebDAV access for native DAV clients and CSRF-protected console sessions.
use super::{
    front_door::{CsrfOriginGuard, ParsedAuthorization, single_header},
    *,
};
struct Permissions(crate::user::Access);
impl crate::webdav::Permissions for Permissions {
    fn allows(&self, share: &str, path: &str, action: &str) -> bool {
        self.0.allows_share("share", share, "")
            && (action == "share" || self.0.allows_share(action, share, path))
    }
    fn subtree(&self, share: &str, path: &str, actions: &[&str]) -> bool {
        self.0.allows_share("share", share, "")
            && actions.iter().all(|action| {
                let target = if path.is_empty() {
                    String::new()
                } else {
                    format!("{}/", path.trim_end_matches('/'))
                };
                self.0.allows_share(action, share, &target)
            })
    }
}
impl Authority {
    pub(super) async fn dav_response(
        &self,
        request: Request<Incoming>,
        transport: FrontDoorTransport,
    ) -> crate::webdav::Reply {
        let result = self.dav_authorized(request, transport).await;
        match result {
            Ok(response) => response,
            Err(error) => {
                if let Some((status, message)) = super::quarantine_denial(&error) {
                    return super::boxed_reply(text(status, message));
                }
                let status = match error {
                    Error::Conflict(_) | Error::ResourceExhausted(_) => 503,
                    _ => error.http_status(),
                };
                let mut r = text(status, "WebDAV request denied");
                if status == 401 {
                    r.headers_mut().insert(
                        http::header::WWW_AUTHENTICATE,
                        http::HeaderValue::from_static(
                            "Basic realm=\"Gamja WebDAV (OIDC token)\", charset=\"UTF-8\"",
                        ),
                    );
                }
                super::boxed_reply(r)
            }
        }
    }
    async fn dav_authorized(
        &self,
        request: Request<Incoming>,
        transport: FrontDoorTransport,
    ) -> Result<crate::webdav::Reply> {
        let admission = self.enter()?;
        let service = self.config.ports.webdav.clone().ok_or(Error::NotFound)?;
        transport.require_https_or_loopback(true)?;
        let headers = request.headers();
        let origin_guard = CsrfOriginGuard::new(
            &self
                .config
                .network
                .public_origin
                .origin()
                .ascii_serialization(),
        )?;
        origin_guard.verify_optional_origin(headers)?;
        let access = if let Some(auth) = ParsedAuthorization::from_headers(headers)? {
            let (token, username) = match auth {
                ParsedAuthorization::Bearer(tok) => (tok.expose_secret().to_owned(), None),
                ParsedAuthorization::Basic(creds) => (
                    creds.password.expose_secret().to_owned(),
                    Some(creds.username),
                ),
            };
            if username.as_deref() == Some("oidc") && token.starts_with("dav1_") {
                self.dav_credential_access(&token).await?
            } else {
                let (mut identity, _) = self.verify_external(&token, None).await?;
                self.bind_directory_owner(&mut identity).await?;
                if username
                    .as_ref()
                    .is_some_and(|name| name != "oidc" && name != &identity.subject)
                {
                    return Err(Error::Unauthorized);
                }
                let role = self
                    .resolve_role_for_external_identity(
                        &identity,
                        contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
                    )
                    .await?
                    .ok_or(Error::Unauthorized)?;
                self.principal_access(&crate::session::Principal::External {
                    identity: Box::new(identity),
                    role_arn: role.arn(),
                })
                .await?
            }
        } else {
            let cookie = request_cookie(&request, contracts::headers::CONSOLE_SESSION_COOKIE)
                .ok_or(Error::Unauthorized)?;
            let write = !matches!(request.method().as_str(), "GET" | "HEAD" | "OPTIONS");
            let csrf = if write {
                origin_guard.verify_origin(headers)?;
                Some(single_header(headers, "x-csrf-token").ok_or(Error::Unauthorized)?)
            } else {
                None
            };
            self.session_access(&cookie, csrf).await?
        };
        let is_write = !matches!(
            request.method().as_str(),
            "GET" | "HEAD" | "OPTIONS" | "PROPFIND"
        );
        if is_write {
            self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;
        } else {
            self.check_read_allowed(&access.principal, Some(&access.upload_owner))?;
        }
        let owner = access.upload_owner.clone();
        let origin = origin_guard.public_origin().to_owned();
        service
            .handle(
                request,
                crate::webdav::Context {
                    owner,
                    origin,
                    permissions: Arc::new(Permissions(access)),
                    admission,
                },
            )
            .await
    }
}

impl Authority {
    pub(crate) async fn dav_credentials_response<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
    ) -> Result<Response<Full<Bytes>>> {
        let _request = self.enter()?;
        let (principal, access, expires) = if let Some(ParsedAuthorization::Bearer(tok)) =
            ParsedAuthorization::from_headers(request.headers())?
        {
            let (mut identity, expires) = self.verify_external(tok.expose_secret(), None).await?;
            self.bind_directory_owner(&mut identity).await?;
            let role = self
                .resolve_role_for_external_identity(
                    &identity,
                    contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
                )
                .await?
                .ok_or(Error::Unauthorized)?;
            let principal = crate::session::Principal::External {
                identity: Box::new(identity),
                role_arn: role.arn(),
            };
            let access = self.principal_access(&principal).await?;
            (principal, access, expires)
        } else {
            let ctx = self
                .resolve_checked_session_context(cookie, Some(csrf))
                .await?;
            (ctx.session.principal, ctx.access, ctx.session.expires)
        };
        json(
            &self
                .issue_dav_credential(principal, &access, expires)
                .await?,
        )
    }
}
