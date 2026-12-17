//! Secondary Secrets Manager operations: describe/list/versions/tags/random password.

use crate::{
    audit::AuditInput,
    authz_bridge::VerifiedCaller,
    json_fields::req_str,
    secrets::{
        SK_META, SK_VER_PREFIX, SecretMeta, SecretRequestOpts, SecretVersionRecord, SecretsManager,
        group_version_stages, meta_to_json, normalize_branch, parse_string_list, parse_tags_array,
        secret_pk,
    },
    tables::{ListRequest, decode_payload},
};
use contracts::{
    authz::MAX_PRINCIPAL_TAGS,
    iam_actions::secretsmanager as sm_act,
    table::{AttributeValue, Item},
};
use model::{Error, Result, time::now_ms};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

impl SecretMeta {
    pub(crate) fn assign_stage(&mut self, stage: &str, version_id: &str) {
        let displaced = self
            .version_stages
            .insert(stage.to_owned(), version_id.to_owned());
        if stage == "AWSCURRENT"
            && let Some(previous) = displaced
            && previous != version_id
        {
            self.version_stages
                .insert("AWSPREVIOUS".to_owned(), previous);
        }
    }
}

impl crate::secrets::VersionedSecret {
    pub(crate) fn into_vault_response(self) -> Result<Value> {
        let resp = self.aws;
        let raw_str = resp
            .get("SecretString")
            .and_then(Value::as_str)
            .ok_or(Error::NotFound)?;
        let data: Value =
            serde_json::from_str(raw_str).unwrap_or_else(|_| json!({ "value": raw_str }));
        Ok(json!({
            "request_id": resp.get("VersionId").cloned().unwrap_or(Value::Null),
            "data": {
                "data": data,
                "metadata": {
                    "version": self.version_num,
                    "created_time": resp.get("CreatedDate").cloned().unwrap_or(Value::Null),
                }
            }
        }))
    }
}

impl SecretsManager {
    pub fn vault_kv_get(
        &self,
        path: &str,
        caller: &VerifiedCaller,
        opts: &SecretRequestOpts,
    ) -> Result<Value> {
        let branch = normalize_branch(opts.branch.as_deref())?;
        let selected =
            self.get_secret_value(&json!({ "SecretId": path }), caller, &branch, opts.as_of_ms)?;
        selected.into_vault_response()
    }

    pub fn vault_kv_put(
        &self,
        path: &str,
        body: &Value,
        caller: &VerifiedCaller,
        opts: &SecretRequestOpts,
    ) -> Result<Value> {
        let data = body.get("data").unwrap_or(body);
        let secret_string = serde_json::to_string(data).map_err(Error::backend)?;
        let branch = normalize_branch(opts.branch.as_deref())?;
        let version_num = self.write_vault_secret(path, secret_string, caller, &branch)?;
        Ok(json!({
            "data": {
                "version": version_num,
                "destroyed": false,
            }
        }))
    }

    pub fn vault_kv_delete(
        &self,
        path: &str,
        caller: &VerifiedCaller,
        opts: &SecretRequestOpts,
    ) -> Result<Value> {
        let branch = normalize_branch(opts.branch.as_deref())?;
        self.delete_secret(
            &json!({ "SecretId": path, "ForceDeleteWithoutRecovery": true }),
            caller,
            &branch,
        )
    }

    pub(crate) fn describe_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        self.authz
            .authorize_caller(caller, sm_act::DESCRIBE_SECRET, &meta.arn, &meta.tags)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::DESCRIBE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        if body.get("GamjaStackOwner").is_some() {
            meta.check_owner(body, caller)?;
            return Ok(meta.with_version(meta_to_json(&meta)));
        }
        Ok(meta_to_json(&meta))
    }

    const SECRET_PAGE: (&'static str, &'static str, usize) = ("MaxResults", "NextToken", 100);

    pub(crate) fn list_secrets(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        self.authz
            .authorize_caller(caller, sm_act::LIST_SECRETS, "*", &BTreeMap::new())?;
        let tenant = caller.principal.namespace();
        let include_planned = body
            .get("IncludePlannedDeletion")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let gsi_pk = format!("SECRET#{tenant}");
        let sk_prefix = format!("{branch}#");
        let page = ListRequest::new(
            &self.keys,
            tenant,
            sm_act::LIST_SECRETS,
            &gsi_pk,
            Some(branch),
            body,
            Self::SECRET_PAGE,
        )?;
        let (out, next) = self.store.list_page(
            self.store.tenant_group(&gsi_pk, Some(&sk_prefix)),
            page,
            |item| {
                if !matches!(item.get("sk"),Some(AttributeValue::S(sk)) if sk == SK_META) {
                    return Ok(None);
                }
                let meta: SecretMeta = decode_payload(&item)?;
                Ok((meta.tenant == tenant
                    && meta.branch == branch
                    && (include_planned || meta.deleted_at_ms.is_none()))
                .then(|| meta_to_json(&meta)))
            },
        )?;
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: sm_act::LIST_SECRETS,
            target: "*",
            outcome: "ok",
        })?;
        let mut response = json!({});
        response["SecretList"] = Value::Array(out);
        if let Some(token) = next {
            response["NextToken"] = Value::String(token);
        }
        Ok(response)
    }

    pub(crate) fn list_version_ids(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        self.authz.authorize_caller(
            caller,
            sm_act::LIST_SECRET_VERSION_IDS,
            &meta.arn,
            &meta.tags,
        )?;
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        let page = ListRequest::new(
            &self.keys,
            &meta.tenant,
            sm_act::LIST_SECRET_VERSION_IDS,
            &pk,
            Some(branch),
            body,
            Self::SECRET_PAGE,
        )?;
        let (items, next) =
            self.store
                .list_page(self.store.versions(&pk, SK_VER_PREFIX), page, |item| {
                    Ok(Some(item))
                })?;
        let versions = version_summaries(items, &meta.version_stages)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::LIST_SECRET_VERSION_IDS,
            target: &meta.arn,
            outcome: "ok",
        })?;
        let mut out = json!({ "ARN": meta.arn, "Name": meta.name });
        out["Versions"] = Value::Array(versions);
        if let Some(token) = next {
            out["NextToken"] = Value::String(token);
        }
        Ok(out)
    }

    pub(crate) fn update_version_stage(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let stage = req_str(body, "VersionStage")?;
        let (mut meta, previous) =
            self.resolve_for_write(caller.principal.namespace(), branch, secret_id)?;
        self.authz.authorize_caller(
            caller,
            sm_act::UPDATE_SECRET_VERSION_STAGE,
            &meta.arn,
            &meta.tags,
        )?;
        if let Some(move_to) = body.get("MoveToVersionId").and_then(Value::as_str) {
            meta.assign_stage(stage, move_to);
        } else if let Some(remove_from) = body.get("RemoveFromVersionId").and_then(Value::as_str)
            && meta.version_stages.get(stage).map(String::as_str) == Some(remove_from)
        {
            meta.version_stages.remove(stage);
        }
        meta.last_changed_ms = now_ms();
        self.commit_secret(&meta, None, Some(previous))?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::UPDATE_SECRET_VERSION_STAGE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({ "ARN": meta.arn, "Name": meta.name }))
    }

    pub(crate) fn tag_resource(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let (mut meta, previous) =
            self.resolve_for_write(caller.principal.namespace(), branch, secret_id)?;
        let new_tags = parse_tags_array(body.get("Tags"))?;
        self.authz
            .authorize_caller(caller, sm_act::TAG_RESOURCE, &meta.arn, &new_tags)?;
        for (k, v) in new_tags {
            meta.tags.insert(k, v);
        }
        if meta.tags.len() > MAX_PRINCIPAL_TAGS {
            return Err(Error::InvalidArgument("too many secret tags".into()));
        }
        self.commit_secret(&meta, None, Some(previous))?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::TAG_RESOURCE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    pub(crate) fn untag_resource(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let (mut meta, previous) =
            self.resolve_for_write(caller.principal.namespace(), branch, secret_id)?;
        self.authz
            .authorize_caller(caller, sm_act::UNTAG_RESOURCE, &meta.arn, &meta.tags)?;
        for key in parse_string_list(body.get("TagKeys")).unwrap_or_default() {
            meta.tags.remove(&key);
        }
        self.commit_secret(&meta, None, Some(previous))?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::UNTAG_RESOURCE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    pub(crate) fn get_random_password(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
    ) -> Result<Value> {
        self.authz
            .authorize_caller(caller, sm_act::GET_RANDOM_PASSWORD, "*", &BTreeMap::new())?;
        let len = body
            .get("PasswordLength")
            .and_then(Value::as_u64)
            .unwrap_or(32)
            .clamp(4, 512) as usize;
        let exclude_punct = body
            .get("ExcludePunctuation")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let charset: &[u8] = if exclude_punct {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        } else {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+"
        };
        let mut rnd = Zeroizing::new(vec![0u8; len]);
        getrandom::fill(rnd.as_mut_slice())
            .map_err(|_| Error::backend_message("CSPRNG failure"))?;
        let pw: String = rnd
            .iter()
            .map(|b| charset[(*b as usize) % charset.len()] as char)
            .collect();
        self.audit.record(AuditInput {
            tenant: caller.principal.namespace(),
            actor: caller.principal.arn(),
            action: sm_act::GET_RANDOM_PASSWORD,
            target: "*",
            outcome: "ok",
        })?;
        Ok(json!({ "RandomPassword": pw }))
    }
}

fn version_summaries<'a>(
    items: Vec<Item>,
    stages: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> Result<Vec<Value>> {
    let grouped = group_version_stages(stages);
    let mut versions = Vec::with_capacity(items.len());
    for item in items {
        let ver: SecretVersionRecord = decode_payload(&item)?;
        let labels = grouped
            .get(ver.version_id.as_str())
            .map(Vec::as_slice)
            .unwrap_or_default();
        versions.push(json!({
            "VersionId": ver.version_id,
            "VersionStages": labels,
            "CreatedDate": (ver.created_at_ms as f64) / 1000.0,
        }));
    }
    Ok(versions)
}

