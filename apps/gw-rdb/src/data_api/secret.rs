//! AWS Secrets Manager `secretArn` validation and DB credential resolution for RDS Data API.

use super::error::DataApiError;
use crate::auth::ScramVerifier;
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use bytes::Bytes;
use contracts::{
    authz::parse_arn,
    rdb::{RdbError, RdbErrorCode, RdbPort},
};
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use http::{Method, Request, Uri};
use http_body_util::Full;
use model::{
    Result,
    time::{format_amz_date_utc, now_secs},
};
use serde::Deserialize;
use serde_json::json;
use std::{future::Future, pin::Pin, time::Duration};
use zeroize::Zeroizing;

const SECRETS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const ROLE_LOOKUP_BACKEND_ERROR_MSG: &str =
    "RDS Data API role verification temporarily unavailable";
const SECRET_LOOKUP_BACKEND_ERROR_MSG: &str = "Secrets Manager lookup temporarily unavailable";

/// Verified SigV4 caller credentials forwarded to `gamja-id` `secretsmanager.GetSecretValue`.
#[derive(Clone)]
pub struct SecretLookupCreds {
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

/// Database credentials decoded from a Secrets Manager `{ "username", "password" }` payload.
#[derive(Clone, Deserialize)]
pub struct ResolvedDbSecret {
    pub username: String,
    #[serde(deserialize_with = "read_password")]
    pub password: Zeroizing<String>,
}

fn read_password<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

/// The planning path receives only a version. Applying always requires the reviewed version.
pub enum RolePasswordRequest<'a> {
    Observe,
    Apply { expected_version: &'a str },
}

pub enum RolePassword {
    Current(String),
    Verified {
        version: String,
        verifier: Zeroizing<String>,
    },
}

type Lookup<'a, T> =
    Pin<Box<dyn Future<Output = std::result::Result<T, DataApiError>> + Send + 'a>>;

/// DIP port resolving a Secrets Manager `secretArn` into database role credentials.
pub trait SecretResolver: Send + Sync {
    fn resolve_role_password<'a>(
        &'a self,
        _arn: &'a str,
        _role: &'a str,
        _request: RolePasswordRequest<'a>,
        _creds: &'a SecretLookupCreds,
    ) -> Lookup<'a, RolePassword> {
        Box::pin(async {
            Err(DataApiError::access_denied(
                "role password resolution unavailable",
            ))
        })
    }

    fn resolve_db_secret<'a>(
        &'a self,
        secret_arn: &'a str,
        creds: &'a SecretLookupCreds,
    ) -> Lookup<'a, ResolvedDbSecret>;
}

/// Validate that `secretArn` is a non-empty AWS or Gamja Secrets Manager secret ARN.
pub fn validate_secret_arn(secret_arn: Option<&str>) -> std::result::Result<&str, DataApiError> {
    let raw = secret_arn
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DataApiError::bad_request("secretArn is required"))?;
    let arn =
        parse_arn(raw).map_err(|e| DataApiError::bad_request(format!("invalid secretArn: {e}")))?;
    if arn.service != "secretsmanager" {
        return Err(DataApiError::bad_request(
            "secretArn must target service 'secretsmanager'",
        ));
    }
    let name = arn
        .resource
        .strip_prefix("secret:")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DataApiError::bad_request("secretArn resource must begin with 'secret:<name>'")
        })?;
    if name.chars().any(char::is_whitespace) {
        return Err(DataApiError::bad_request(
            "secretArn secret name must not contain whitespace",
        ));
    }
    Ok(raw)
}

fn map_role_lookup_error(err: RdbError) -> DataApiError {
    match err.code {
        RdbErrorCode::InvalidPassword | RdbErrorCode::InvalidAuthorization => {
            DataApiError::access_denied("database role from secretArn does not exist")
        }
        _ => {
            model::log::error(
                "gw-rdb",
                "database role lookup backend failure",
                &[
                    model::log::Field::str("sqlstate", err.sqlstate()),
                    model::log::Field::display("error", &err),
                ],
            );
            DataApiError::internal(ROLE_LOOKUP_BACKEND_ERROR_MSG)
        }
    }
}

/// Verify resolved `{username, password}` against `_gamja.rdb.roles` and return the DB role name.
pub async fn resolve_and_verify_db_user(
    resolver: Option<&dyn SecretResolver>,
    backend: &dyn RdbPort,
    cluster: &str,
    secret_arn: &str,
    creds: &SecretLookupCreds,
) -> std::result::Result<String, DataApiError> {
    let resolver = resolver
        .ok_or_else(|| DataApiError::access_denied("database secret resolver is not configured"))?;
    let secret = resolver.resolve_db_secret(secret_arn, creds).await?;
    let role = backend
        .get_role_auth_info(cluster, &secret.username)
        .await
        .map_err(map_role_lookup_error)?;
    if role.role_name != secret.username || !role.can_login {
        return Err(DataApiError::access_denied(
            "database role is not permitted to log in",
        ));
    }
    let raw = role
        .scram_verifier
        .as_deref()
        .ok_or_else(|| DataApiError::access_denied("database role has no SCRAM verifier"))?;
    let verifier = ScramVerifier::parse(raw)
        .map_err(|_| DataApiError::access_denied("malformed SCRAM verifier for secretArn role"))?;
    if !verifier.verify_cleartext(&secret.password) {
        return Err(DataApiError::access_denied(
            "invalid database credentials in secretArn",
        ));
    }
    Ok(role.role_name)
}

#[derive(Deserialize)]
struct SecretValue {
    #[serde(rename = "ARN")]
    arn: Option<String>,
    #[serde(rename = "VersionId")]
    version: Option<String>,
    #[serde(rename = "SecretString")]
    payload: contracts::SecretString,
}

impl SecretValue {
    fn decode(status: u16, body: Bytes) -> std::result::Result<Self, DataApiError> {
        let raw = Zeroizing::new(Vec::<u8>::from(body));
        match status {
            401 | 403 => Err(DataApiError::access_denied(
                "Secrets Manager denied GetSecretValue",
            )),
            404 => Err(DataApiError::not_found("secret not found")),
            429 | 500..=599 => {
                model::log::error(
                    "gw-rdb",
                    "Secrets Manager upstream transient failure",
                    &[model::log::Field::u64("status", u64::from(status))],
                );
                Err(DataApiError::internal(SECRET_LOOKUP_BACKEND_ERROR_MSG))
            }
            200..=299 => serde_json::from_slice(&raw)
                .map_err(|_| DataApiError::bad_request("invalid Secrets Manager response")),
            _ => Err(DataApiError::bad_request(
                "Secrets Manager returned an error",
            )),
        }
    }

    fn credentials(&self) -> std::result::Result<ResolvedDbSecret, DataApiError> {
        let parsed: ResolvedDbSecret = serde_json::from_str(self.payload.expose_secret())
            .map_err(|_| DataApiError::bad_request("invalid database secret payload"))?;
        if parsed.username.trim().is_empty() || parsed.password.is_empty() {
            return Err(DataApiError::bad_request(
                "database credentials must be non-empty",
            ));
        }
        Ok(parsed)
    }

    fn role_password(
        self,
        arn: &str,
        role: &str,
        request: RolePasswordRequest<'_>,
    ) -> std::result::Result<RolePassword, DataApiError> {
        let secret = self.credentials()?;
        if self.arn.as_deref() != Some(arn) || secret.username != role {
            return Err(DataApiError::access_denied(
                "role password binding mismatch",
            ));
        }
        let version = self
            .version
            .filter(|v| !v.is_empty() && v.len() <= 256)
            .ok_or_else(|| DataApiError::bad_request("missing or invalid password version"))?;
        match request {
            RolePasswordRequest::Observe => Ok(RolePassword::Current(version)),
            RolePasswordRequest::Apply { expected_version } if version == expected_version => {
                let verifier = contracts::rdb::hash_scram_sha256(secret.password.as_str())
                    .map_err(|_| DataApiError::bad_request("could not derive role verifier"))?;
                Ok(RolePassword::Verified {
                    version,
                    verifier: Zeroizing::new(verifier),
                })
            }
            _ => Err(DataApiError::bad_request(
                "password version changed, replan",
            )),
        }
    }
}

/// Secrets Manager resolver calling `gamja-id` (`secretsmanager.GetSecretValue`) over the shared
/// cluster mTLS HTTP/2 peer client (`https://` only; loopback `http://` only without mTLS).
#[derive(Clone)]
pub struct HttpSecretsManagerResolver {
    client: ClusterHttpClient,
    endpoint: Uri,
    host_header: String,
    region: String,
}

impl HttpSecretsManagerResolver {
    pub fn new(endpoint_url: &str, region: &str, tls: Option<ClusterTlsSlot>) -> Result<Self> {
        let parsed = transport::http_client::parse_http_url(endpoint_url)?;
        let endpoint: Uri = format!("{}/", parsed.origin)
            .parse()
            .map_err(|_| model::Error::InvalidArgument("invalid id-vault URL".into()))?;
        let client = ClusterHttpClient::new(
            tls,
            ClusterHttpClientConfig {
                request_timeout: SECRETS_REQUEST_TIMEOUT,
                max_response_bytes: 1024 * 1024,
                ..ClusterHttpClientConfig::default()
            },
        );
        client.check_endpoint(&endpoint)?;
        Ok(Self {
            client,
            endpoint,
            host_header: parsed.authority,
            region: region.to_owned(),
        })
    }

    async fn fetch_secret(
        &self,
        secret_arn: &str,
        creds: &SecretLookupCreds,
    ) -> std::result::Result<SecretValue, DataApiError> {
        let body_bytes = serde_json::to_vec(&json!({ "SecretId": secret_arn })).map_err(|e| {
            DataApiError::bad_request(format!("failed to encode secret request: {e}"))
        })?;
        let target = "secretsmanager.GetSecretValue";
        let amz_date = format_amz_date_utc(now_secs());
        let body_hash = sha256_hex(&body_bytes);

        let mut signed_headers: Vec<(&str, &str)> = vec![
            ("host", &self.host_header),
            ("x-amz-date", &amz_date),
            ("x-amz-target", target),
        ];
        if let Some(tok) = &creds.session_token {
            signed_headers.push(("x-amz-security-token", tok.as_str()));
        }
        let auth_hdr = sign_v4(
            SigV4Credentials {
                access_key: &creds.access_key,
                secret_key: creds.secret_key.as_str(),
                region: &self.region,
                service: "secretsmanager",
            },
            "POST",
            "/",
            "",
            &signed_headers,
            &amz_date,
            &body_hash,
        );

        // The signed `host` equals the URI authority, sent as HTTP/2 `:authority`.
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(self.endpoint.clone())
            .header("x-amz-date", &amz_date)
            .header("x-amz-target", target)
            .header("x-amz-content-sha256", &body_hash)
            .header("content-type", "application/x-amz-json-1.1")
            .header("authorization", &auth_hdr);
        if let Some(tok) = &creds.session_token {
            builder = builder.header("x-amz-security-token", tok.as_str());
        }
        let req = builder
            .body(Full::new(Bytes::from(body_bytes)))
            .map_err(|e| DataApiError::bad_request(e.to_string()))?;

        let resp = self.client.send(req).await.map_err(|err| {
            model::log::error(
                "gw-rdb",
                "Secrets Manager transport failure",
                &[model::log::Field::display("error", &err)],
            );
            DataApiError::internal(SECRET_LOOKUP_BACKEND_ERROR_MSG)
        })?;
        SecretValue::decode(resp.status().as_u16(), resp.into_body())
    }
}

impl SecretResolver for HttpSecretsManagerResolver {
    fn resolve_role_password<'a>(
        &'a self,
        arn: &'a str,
        role: &'a str,
        request: RolePasswordRequest<'a>,
        creds: &'a SecretLookupCreds,
    ) -> Lookup<'a, RolePassword> {
        Box::pin(async move {
            if validate_secret_arn(Some(arn))? != arn {
                return Err(DataApiError::bad_request("invalid role password ARN"));
            }
            self.fetch_secret(arn, creds)
                .await?
                .role_password(arn, role, request)
        })
    }

    fn resolve_db_secret<'a>(
        &'a self,
        secret_arn: &'a str,
        creds: &'a SecretLookupCreds,
    ) -> Lookup<'a, ResolvedDbSecret> {
        Box::pin(async move { self.fetch_secret(secret_arn, creds).await?.credentials() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RolePasswordRequest::{Apply, Observe};

    const ARN: &str = "arn:aws:secretsmanager:us-east-1:acme:secret:db";
    fn sample(version: Option<&str>, password: &str) -> Bytes {
        json!({"ARN":ARN,"VersionId":version,"SecretString":json!({"username":"App","password":password}).to_string()}).to_string().into()
    }

    #[test]
    fn password_version_is_checked_against_the_verified_payload()
    -> std::result::Result<(), DataApiError> {
        let value = |version, password| SecretValue::decode(200, sample(Some(version), password));
        assert!(
            matches!(value("01","old")?.role_password(ARN,"App",Observe)?,RolePassword::Current(v) if v=="01")
        );
        for (version, password, other) in [("01", "old", "new"), ("1", "new", "old")] {
            let RolePassword::Verified {
                version: actual,
                verifier,
            } = value(version, password)?.role_password(
                ARN,
                "App",
                Apply {
                    expected_version: version,
                },
            )?
            else {
                panic!("missing verifier")
            };
            assert_eq!(actual, version);
            let parsed = ScramVerifier::parse(&verifier)
                .map_err(|_| DataApiError::bad_request("invalid verifier"))?;
            assert!(parsed.verify_cleartext(password));
            assert!(!parsed.verify_cleartext(other));
        }
        Ok(())
    }

    #[test]
    fn password_failures_are_closed_and_redacted() {
        let marker = "do-not-export";
        let attempt = |status, body, arn, role| {
            SecretValue::decode(status, body).and_then(|v| {
                v.role_password(
                    arn,
                    role,
                    Apply {
                        expected_version: "01",
                    },
                )
            })
        };
        let good = sample(Some("01"), marker);
        for result in [
            attempt(403, good.clone(), ARN, "App"),
            attempt(
                500,
                json!({"message":marker}).to_string().into(),
                ARN,
                "App",
            ),
            attempt(200, good.clone(), ARN, "app"),
            attempt(200, good, "wrong", "App"),
            attempt(200, sample(None, marker), ARN, "App"),
            attempt(200, sample(Some("1"), marker), ARN, "App"),
            attempt(200, sample(Some("01"), ""), ARN, "App"),
            attempt(
                200,
                json!({"ARN":ARN,"VersionId":"01","SecretString":marker})
                    .to_string()
                    .into(),
                ARN,
                "App",
            ),
        ] {
            let Err(e) = result else {
                panic!("accepted invalid role password")
            };
            assert!(!format!("{e:?}").contains(marker));
        }
    }

    #[test]
    fn upstream_503_and_429_map_to_redacted_server_error_preserving_client_errors() {
        use crate::data_api::error::DataApiErrorKind;
        use http::StatusCode;

        const UPSTREAM_BODY: &str = "sensitive-upstream-backend-stacktrace";
        for status in [429u16, 503u16] {
            let err = SecretValue::decode(
                status,
                json!({ "message": UPSTREAM_BODY }).to_string().into(),
            )
            .err()
            .expect("transient upstream status must fail");
            assert_eq!(err.kind, DataApiErrorKind::InternalServerErrorException);
            assert_eq!(err.kind.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(err.message, SECRET_LOOKUP_BACKEND_ERROR_MSG);
            assert!(!err.message.contains(UPSTREAM_BODY));
        }

        assert_eq!(
            SecretValue::decode(401, Bytes::from_static(b"unauthorized"))
                .err()
                .unwrap()
                .kind,
            DataApiErrorKind::AccessDeniedException
        );
        assert_eq!(
            SecretValue::decode(403, Bytes::from_static(b"denied"))
                .err()
                .unwrap()
                .kind,
            DataApiErrorKind::AccessDeniedException
        );
        assert_eq!(
            SecretValue::decode(404, Bytes::from_static(b"missing"))
                .err()
                .unwrap()
                .kind,
            DataApiErrorKind::NotFoundException
        );
        assert_eq!(
            SecretValue::decode(400, Bytes::from_static(b"bad"))
                .err()
                .unwrap()
                .kind,
            DataApiErrorKind::BadRequestException
        );
    }
}
