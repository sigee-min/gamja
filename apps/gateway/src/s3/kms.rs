//! HTTP KMS client adapter for S3 `SSE-KMS` (`aws:kms`), delegating
//! `TrentService.GenerateDataKey` and `TrentService.Decrypt` to `gamja-id` via
//! the shared cluster mTLS `ClusterHttpClient` with AWS SigV4 (`service = "kms"`).

use crate::s3::config::KmsSettings;
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use base64::{Engine, engine::general_purpose::STANDARD};
use gateway_kit::http::{
    ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot, parse_and_validate_cluster_endpoint,
};
use model::{
    Error, Result,
    time::{format_amz_date_utc, now_secs},
};
use s3::{GeneratedDataKey, SseKmsPort};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};
use transport::http_client::{Bytes, HttpRequest, Method};
use zeroize::Zeroizing;

const DEFAULT_KMS_REGION: &str = "us-east-1";
const DEFAULT_KMS_KEY_ID: &str = "alias/gamja/s3";
const KMS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct HttpSseKmsAdapter {
    client: ClusterHttpClient,
    endpoint: String,
    host_header: String,
    region: String,
    default_key_id: String,
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
}

impl HttpSseKmsAdapter {
    pub(crate) fn from_settings(
        cfg: &KmsSettings,
        tls: Option<ClusterTlsSlot>,
    ) -> Result<Option<Self>> {
        let Some(raw_ep) = cfg
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let (parsed, _probe) = parse_and_validate_cluster_endpoint(raw_ep, Some(tls.is_some()))?;
        let ak = cfg
            .access_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::InvalidArgument(
                    "GAMJA_KMS_ACCESS_KEY_ID (or [kms].access_key_id) is required when KMS endpoint is set".into(),
                )
            })?;
        let sk = cfg
            .secret_access_key
            .as_ref()
            .map(|s| s.expose_secret().trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::InvalidArgument(
                    "GAMJA_KMS_SECRET_ACCESS_KEY (or [kms].secret_access_key) is required when KMS endpoint is set".into(),
                )
            })?;
        let client = ClusterHttpClient::new(
            tls,
            ClusterHttpClientConfig {
                request_timeout: KMS_REQUEST_TIMEOUT,
                max_response_bytes: 2 * 1024 * 1024,
                ..ClusterHttpClientConfig::default()
            },
        );
        let region = cfg
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_KMS_REGION)
            .to_owned();
        let default_key_id = cfg
            .default_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_KMS_KEY_ID)
            .to_owned();
        Ok(Some(Self {
            client,
            endpoint: parsed.origin,
            host_header: parsed.authority,
            region,
            default_key_id,
            access_key_id: ak.to_owned(),
            secret_access_key: Zeroizing::new(sk),
            session_token: cfg
                .session_token
                .as_ref()
                .map(|s| Zeroizing::new(s.expose_secret().to_owned())),
        }))
    }

    async fn call_kms(&self, op: &str, payload: &Value) -> Result<Value> {
        let body_bytes = serde_json::to_vec(payload).map_err(Error::backend)?;
        let target = format!("TrentService.{op}");
        let amz_date = format_amz_date_utc(now_secs());
        let body_hash = sha256_hex(&body_bytes);

        let mut signed_headers: Vec<(&str, &str)> = vec![
            ("host", &self.host_header),
            ("x-amz-date", &amz_date),
            ("x-amz-target", &target),
        ];
        if let Some(tok) = &self.session_token {
            signed_headers.push(("x-amz-security-token", tok.as_str()));
        }

        let auth_hdr = sign_v4(
            SigV4Credentials {
                access_key: &self.access_key_id,
                secret_key: self.secret_access_key.as_str(),
                region: &self.region,
                service: "kms",
            },
            "POST",
            "/",
            "",
            &signed_headers,
            &amz_date,
            &body_hash,
        );

        let mut req = HttpRequest::new(Method::POST, format!("{}/", self.endpoint))
            .body(Bytes::from(body_bytes))
            .timeout(KMS_REQUEST_TIMEOUT)
            .header("host", &self.host_header)?
            .header("x-amz-date", &amz_date)?
            .header("x-amz-target", &target)?
            .header("x-amz-content-sha256", &body_hash)?
            .header("content-type", "application/x-amz-json-1.1")?
            .header("authorization", &auth_hdr)?;
        if let Some(tok) = &self.session_token {
            req = req.header("x-amz-security-token", tok.as_str())?;
        }

        let resp = self.client.send_signed(req).await?;
        let status = resp.status.as_u16();
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|_| Error::backend_message("invalid JSON response from gamja-id KMS"))?;
        if (200..300).contains(&status) {
            return Ok(val);
        }
        if status == 401 || status == 403 {
            return Err(Error::Unauthorized);
        }
        if status == 404 {
            return Err(Error::NotFound);
        }
        let msg = val
            .get("message")
            .or_else(|| val.get("Message"))
            .and_then(Value::as_str)
            .unwrap_or("KMS request failed");
        Err(Error::backend_message(format!("KMS HTTP {status}: {msg}")))
    }
}

#[async_trait::async_trait]
impl SseKmsPort for HttpSseKmsAdapter {
    async fn generate_data_key(
        &self,
        key_id: Option<&str>,
        context: &BTreeMap<String, String>,
    ) -> Result<GeneratedDataKey> {
        let mut req = json!({
            "KeyId": key_id.unwrap_or(&self.default_key_id),
            "KeySpec": "AES_256",
            "NumberOfBytes": 32,
        });
        if !context.is_empty() {
            req["EncryptionContext"] = json!(context);
        }
        let resp = self.call_kms("GenerateDataKey", &req).await?;
        let resolved_kid = resp
            .get("KeyId")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::backend_message("KMS GenerateDataKey missing KeyId"))?
            .to_owned();
        let pt_b64 = resp
            .get("Plaintext")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::backend_message("KMS GenerateDataKey missing Plaintext"))?;
        let blob_b64 = resp
            .get("CiphertextBlob")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::backend_message("KMS GenerateDataKey missing CiphertextBlob"))?;
        let plaintext = Zeroizing::new(
            STANDARD
                .decode(pt_b64.as_bytes())
                .map_err(|_| Error::backend_message("invalid base64 Plaintext from KMS"))?,
        );
        let ciphertext_blob = STANDARD
            .decode(blob_b64.as_bytes())
            .map_err(|_| Error::backend_message("invalid base64 CiphertextBlob from KMS"))?;
        Ok(GeneratedDataKey {
            key_id: resolved_kid,
            plaintext,
            ciphertext_blob,
        })
    }

    async fn decrypt(
        &self,
        key_id: Option<&str>,
        ciphertext_blob: &[u8],
        context: &BTreeMap<String, String>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut req = json!({
            "CiphertextBlob": STANDARD.encode(ciphertext_blob),
        });
        if let Some(kid) = key_id {
            req["KeyId"] = Value::String(kid.to_owned());
        }
        if !context.is_empty() {
            req["EncryptionContext"] = json!(context);
        }
        let resp = self.call_kms("Decrypt", &req).await?;
        let pt_b64 = resp
            .get("Plaintext")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::backend_message("KMS Decrypt missing Plaintext"))?;
        let plaintext = Zeroizing::new(
            STANDARD
                .decode(pt_b64.as_bytes())
                .map_err(|_| Error::backend_message("invalid base64 Plaintext from KMS"))?,
        );
        Ok(plaintext)
    }
}
