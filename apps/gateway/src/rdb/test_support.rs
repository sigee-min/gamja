use crate::rdb::data_api::{
    error::DataApiError,
    secret::{ResolvedDbSecret, SecretLookupCreds, SecretResolver},
};
use std::{future::Future, pin::Pin};
use zeroize::Zeroizing;

/// Configurable test [`SecretResolver`] for RDS Data API tests.
pub struct StubSecretResolver {
    fixed: Option<(String, String)>,
}

impl StubSecretResolver {
    /// Derive the DB role from the `secret_arn` suffix (after `/` or `:`, stripping `"app-"`),
    /// rejecting `"unresolved"` with `access_denied("secret unavailable")`.
    pub fn role_from_arn() -> Self {
        Self { fixed: None }
    }

    /// Always resolve to fixed `(username, password)` credentials regardless of `secret_arn`.
    pub fn fixed(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            fixed: Some((username.into(), password.into())),
        }
    }
}

impl SecretResolver for StubSecretResolver {
    fn resolve_db_secret<'a>(
        &'a self,
        secret_arn: &'a str,
        _creds: &'a SecretLookupCreds,
    ) -> Pin<
        Box<dyn Future<Output = std::result::Result<ResolvedDbSecret, DataApiError>> + Send + 'a>,
    > {
        let fixed = self.fixed.clone();
        Box::pin(async move {
            if let Some((username, password)) = fixed {
                return Ok(ResolvedDbSecret {
                    username,
                    password: Zeroizing::new(password),
                });
            }
            let role = secret_arn
                .rsplit(['/', ':'])
                .next()
                .unwrap_or_default()
                .trim_start_matches("app-");
            if role == "unresolved" {
                return Err(DataApiError::access_denied("secret unavailable"));
            }
            Ok(ResolvedDbSecret {
                username: role.into(),
                password: Zeroizing::new("fixture-password".into()),
            })
        })
    }
}
