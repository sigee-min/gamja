//! Namespace-bound Secrets Manager calls. Only the nonsecret version fence is journaled.
use crate::reconcile::{DENIED, SECRET};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{Request, StatusCode};
use k8s_openapi::api::core::v1::Secret;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use stack::spec::{SecretRef, StackSpec, ValidatedStack};
use std::collections::BTreeMap;
use transport::public_client::{PublicApiError, PublicClient, ServiceId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Version {
    pub incarnation: String,
    pub revision: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Missing,
    Changed,
    Rejected,
}

pub struct Resolver<'a> {
    pub client: &'a PublicClient,
    pub cluster_uid: &'a str,
    pub namespace: &'a str,
    pub uid: &'a str,
}

async fn secrets_manager_json(
    client: &PublicClient,
    op: &str,
    body: &Value,
) -> Result<Value, Option<PublicApiError>> {
    let req = Request::post("/")
        .header("content-type", "application/x-amz-json-1.1")
        .header("x-amz-target", format!("secretsmanager.{op}"))
        .body(bytes::Bytes::from(body.to_string()))
        .map_err(|_| None)?;
    let reply = client
        .call(ServiceId::SecretsManager, req)
        .await
        .map_err(Some)?;
    serde_json::from_slice(&reply.body).map_err(|_| None)
}

fn decode_secret_bytes(payload: &Value) -> Option<Vec<u8>> {
    match (
        payload["SecretString"].as_str(),
        payload["SecretBinary"].as_str(),
    ) {
        (Some(text), None) => Some(text.as_bytes().to_vec()),
        (None, Some(binary)) => STANDARD.decode(binary).ok(),
        _ => None,
    }
}

/// Fetch secret values for `stack.outputs.exportSecrets` using the deploy credentials.
pub(crate) async fn fetch_exported_secrets(
    client: &PublicClient,
    exports: &BTreeMap<String, SecretRef>,
) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
    let mut out = BTreeMap::new();
    for (env_key, reference) in exports {
        let SecretRef::SecretArn { secret_arn } = reference else {
            return Err(SECRET);
        };
        let payload = secrets_manager_json(
            client,
            "GetSecretValue",
            &json!({"SecretId": secret_arn.as_str()}),
        )
        .await
        .map_err(|err| match err {
            Some(PublicApiError::Response {
                status: StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED,
                ..
            }) => DENIED,
            _ => SECRET,
        })?;
        let bytes = decode_secret_bytes(&payload).ok_or(SECRET)?;
        out.insert(env_key.clone(), bytes);
    }
    Ok(out)
}

impl Resolver<'_> {
    async fn request(
        &self,
        op: &str,
        name: &str,
        expected: Option<&Version>,
        value: Option<&[u8]>,
    ) -> Result<Value, Failure> {
        let mut body = json!({"GamjaStackOwner":{"clusterUid":self.cluster_uid,"namespace":self.namespace,"uid":self.uid}});
        body[if op == "CreateSecret" {
            "Name"
        } else {
            "SecretId"
        }] = json!(name);
        if let Some(version) = expected {
            body["GamjaStackExpected"] = json!(version);
        }
        if let Some(bytes) = value {
            match std::str::from_utf8(bytes) {
                Ok(text) => body["SecretString"] = json!(text),
                Err(_) => body["SecretBinary"] = json!(STANDARD.encode(bytes)),
            }
        }
        secrets_manager_json(self.client, op, &body)
            .await
            .map_err(|err| match err {
                Some(PublicApiError::Response { code, .. }) if code.is_not_found() => {
                    Failure::Missing
                }
                _ => Failure::Rejected,
            })
    }

    /// A pending create may recover a lost reply only for this exact controller.
    /// Once journaled, a missing or replaced incarnation always blocks reconciliation.
    pub async fn sync(
        &self,
        name: &str,
        expected: Option<&Version>,
        value: &[u8],
    ) -> Result<(String, Version), Failure> {
        let result = match self.request("GetSecretValue", name, None, None).await {
            Err(Failure::Missing) if expected.is_none() => {
                self.request("CreateSecret", name, None, Some(value))
                    .await?
            }
            Err(err) => return Err(err),
            Ok(current) => {
                let live = version(&current)?;
                let existing = decode_secret_bytes(&current).ok_or(Failure::Rejected)?;
                let same = model::crypto::sha256(&existing) == model::crypto::sha256(value);
                if let Some(old) = expected {
                    if live != *old
                        && !(same
                            && old.incarnation == live.incarnation
                            && old.revision.checked_add(1) == Some(live.revision))
                    {
                        return Err(Failure::Changed);
                    }
                } else if live.revision != 1 {
                    return Err(Failure::Changed);
                }
                if same {
                    current
                } else {
                    self.request("PutSecretValue", name, Some(&live), Some(value))
                        .await?
                }
            }
        };
        Ok((
            result["ARN"].as_str().ok_or(Failure::Rejected)?.into(),
            version(&result)?,
        ))
    }

    pub async fn remove(&self, name: &str, expected: &Version) -> Result<(), Failure> {
        let current = self.request("DescribeSecret", name, None, None).await?;
        let live = version(&current)?;
        if current.get("DeletedDate").is_some() {
            return if live.incarnation == expected.incarnation
                && expected.revision.checked_add(1) == Some(live.revision)
            {
                Ok(())
            } else {
                Err(Failure::Changed)
            };
        }
        if live != *expected {
            return Err(Failure::Changed);
        }
        self.request("DeleteSecret", name, Some(expected), None)
            .await?;
        Ok(())
    }
}

fn version(reply: &Value) -> Result<Version, Failure> {
    let version: Version = serde_json::from_value(reply["GamjaStackExpected"].clone())
        .map_err(|_| Failure::Rejected)?;
    if version.incarnation.is_empty() || version.revision == 0 {
        return Err(Failure::Rejected);
    }
    Ok(version)
}

/// Group by Secret, then by key, so every consumer sees the same source snapshot.
pub(crate) fn grouped(
    spec: &mut StackSpec,
) -> Result<BTreeMap<String, BTreeMap<String, Vec<&mut SecretRef>>>, Failure> {
    let mut groups = BTreeMap::<String, BTreeMap<String, Vec<&mut SecretRef>>>::new();
    let db = spec.rdb.values_mut().flat_map(|db| {
        std::iter::once(&mut db.admin_secret)
            .chain(db.roles.values_mut().filter_map(|r| r.password.as_mut()))
    });
    for slot in db
        .chain(
            spec.functions
                .values_mut()
                .flat_map(|f| f.secrets.values_mut()),
        )
        .chain(spec.outputs.export_secrets.values_mut())
    {
        if let SecretRef::KubernetesSecret { secret_key_ref: r } = slot {
            if !r.name.split('.').all(|part| {
                !part.is_empty()
                    && part.len() <= 63
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            }) || r.name.len() > 253
                || r.key.is_empty()
                || r.key.len() > 253
                || !r
                    .key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(Failure::Rejected);
            }
            groups
                .entry(r.name.clone())
                .or_default()
                .entry(r.key.clone())
                .or_default()
                .push(slot);
        }
    }
    Ok(groups)
}

impl Resolver<'_> {
    /// The caller checkpoints the complete path set before writes, and each
    /// returned version before advancing to the next distinct key.
    pub async fn resolve(
        &self,
        kube: kube::Client,
        input: ValidatedStack,
        journal: &mut BTreeMap<String, Option<Version>>,
        checkpoint: &mut dyn Checkpoint,
    ) -> Result<ValidatedStack, Failure> {
        let mut spec = input.into_spec();
        let secrets = kube::Api::<Secret>::namespaced(kube, self.namespace);
        let groups = grouped(&mut spec)?;
        let path = |name: &str, key: &str| format!("k8s/{}/{name}/{key}", self.namespace);
        let before = journal.len();
        for (name, keys) in &groups {
            for key in keys.keys() {
                journal.entry(path(name, key)).or_default();
            }
        }
        if before != journal.len() {
            checkpoint.save(journal).await?;
        }
        for (name, keys) in groups {
            let data = secrets
                .get(&name)
                .await
                .map_err(|_| Failure::Rejected)?
                .data
                .ok_or(Failure::Missing)?;
            for (key, slots) in keys {
                let bytes = &data.get(&key).ok_or(Failure::Missing)?.0;
                let id = path(&name, &key);
                let previous = journal.get(&id).and_then(Option::as_ref);
                let (arn, live) = self.sync(&id, previous, bytes).await?;
                if previous != Some(&live) {
                    journal.insert(id, Some(live));
                    checkpoint.save(journal).await?;
                }
                let resolved = SecretRef::SecretArn {
                    secret_arn: arn.try_into().map_err(|_| Failure::Rejected)?,
                };
                for slot in slots {
                    *slot = resolved.clone();
                }
            }
        }
        stack::spec::validate(&spec).map_err(|_| Failure::Rejected)
    }
}

impl Resolver<'_> {
    pub(crate) async fn cleanup(
        &self,
        name: &str,
        expected: Option<&Version>,
    ) -> Result<(), Failure> {
        if let Some(expected) = expected {
            return self.remove(name, expected).await;
        }
        // A pending create may never have reached the server. Only the same
        // authenticated owner's first revision can complete this intent.
        let current = match self.request("DescribeSecret", name, None, None).await {
            Ok(v) => v,
            Err(Failure::Missing) => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut first = version(&current)?;
        first.revision = 1;
        self.remove(name, &first).await
    }
}

#[async_trait::async_trait]
pub trait Checkpoint: Send {
    async fn save(&mut self, entries: &BTreeMap<String, Option<Version>>) -> Result<(), Failure>;
}
