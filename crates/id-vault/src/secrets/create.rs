//! Atomic secret writes shared by the public API and the one-way import.

use super::*;
use crate::tables::encode_json_item;
use contracts::table::{
    ConditionExpr, MAX_PLATFORM_ITEM_BYTES, TransactWriteAction, TransactWriteReq,
};

pub(super) fn unchanged(raw: String) -> ConditionExpr {
    ConditionExpr {
        expression: "payload = :previous".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":previous".into(), AttributeValue::S(raw))]),
    }
}

impl SecretsManager {
    pub(crate) fn create_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let mut meta = self.authorize_secret_creation(body, caller, branch)?;
        if self.load_meta(&meta.tenant, branch, &meta.name)?.is_some() {
            return Err(Error::Conflict(
                format!("secret '{}' already exists", meta.name).into(),
            ));
        }
        if body.get("GamjaStackExpected").is_some() {
            return Err(Error::Unauthorized);
        }
        if let Some(controller) = StackController::from_request(body, caller, &meta.name)? {
            if body.get("ClientRequestToken").is_some()
                || !(body.get("SecretString").is_some() || body.get("SecretBinary").is_some())
            {
                return Err(Error::Unauthorized);
            }
            let mut random = [0; 16];
            getrandom::fill(&mut random).map_err(|_| Error::backend_message("CSPRNG failure"))?;
            meta.stack_binding = Some(StackBinding {
                controller,
                version: StackVersion {
                    incarnation: model::hex::encode(&random),
                    revision: 1,
                },
            });
        }
        let version = self.create_authorized_secret(body, caller, &mut meta)?;
        Ok(meta.with_version(
            json!({"ARN": meta.arn, "Name": meta.name, "VersionId": version.map(|v| v.version_id)}),
        ))
    }

    pub(crate) fn write_vault_secret(
        &self,
        path: &str,
        secret_string: String,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<u64> {
        let tenant = caller.principal.namespace();
        let req = json!({ "Name": path, "SecretString": secret_string });
        match self.load_for_write(tenant, branch, path)? {
            Some(meta) => {
                // Vault checks literal paths first, but existing ARN IDs target the named secret.
                let name = secret_name(path)?;
                let target = if name != path {
                    self.load_for_write(tenant, branch, name)?
                        .ok_or(Error::NotFound)?
                } else {
                    meta
                };
                self.put_secret_value(&req, caller, target)
                    .map(|v| v.version_num)
            }
            None => {
                let mut meta = self.authorize_secret_creation(&req, caller, branch)?;
                self.create_authorized_secret(&req, caller, &mut meta)?
                    .map(|v| v.version_num)
                    .ok_or_else(|| Error::corruption("missing Vault secret version"))
            }
        }
    }

    fn authorize_secret_creation(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<SecretMeta> {
        let name = req_str(body, "Name")?;
        validate_secret_name(name)?;
        let tenant = caller.principal.namespace();
        let mut meta = self.new_meta(tenant, &caller.account_id, branch, name);
        meta.tags = parse_tags_array(body.get("Tags"))?;
        self.authz
            .authorize_caller(caller, sm_act::CREATE_SECRET, &meta.arn, &meta.tags)?;
        Ok(meta)
    }

    fn create_authorized_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        meta: &mut SecretMeta,
    ) -> Result<Option<SecretVersionRecord>> {
        meta.description = body
            .get("Description")
            .and_then(Value::as_str)
            .map(str::to_owned);
        meta.kms_key_id = body
            .get("KmsKeyId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let version = self.prepare_initial_value(meta, body)?;
        self.commit_secret_creation(meta, version.as_ref())?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::CREATE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(version)
    }

    pub(super) fn prepare_initial_value(
        &self,
        meta: &mut SecretMeta,
        body: &Value,
    ) -> Result<Option<SecretVersionRecord>> {
        if body.get("SecretString").is_some() || body.get("SecretBinary").is_some() {
            let (plain, is_binary) = extract_secret_bytes(body)?;
            let requested_id = body.get("ClientRequestToken").and_then(Value::as_str);
            self.prepare_secret_version(
                meta,
                &plain,
                is_binary,
                requested_id,
                &["AWSCURRENT".to_owned()],
            )
            .map(Some)
        } else {
            Ok(None)
        }
    }

    pub(crate) fn resolve_for_write(
        &self,
        tenant: &str,
        branch: &str,
        id: &str,
    ) -> Result<(SecretMeta, String)> {
        let result = self.resolve_mutation(tenant, branch, id)?;
        if result.0.stack_binding.is_some() {
            return Err(Error::Unauthorized);
        }
        Ok(result)
    }

    pub(super) fn resolve_mutation(
        &self,
        tenant: &str,
        branch: &str,
        id: &str,
    ) -> Result<(SecretMeta, String)> {
        self.load_for_write(tenant, branch, secret_name(id)?)?
            .ok_or(Error::NotFound)
    }

    fn replayed_version(
        &self,
        meta: &SecretMeta,
        token: Option<&str>,
        plaintext: &[u8],
        is_binary: bool,
    ) -> Result<Option<SecretVersionRecord>> {
        let Some(id) = token.filter(|id| !id.is_empty()) else {
            return Ok(None);
        };
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        let Some(existing) = self.store.get_json::<SecretVersionRecord>(
            self.store.ids.vault_secrets,
            &pk,
            &format!("{SK_VER_PREFIX}{id}"),
        )?
        else {
            return Ok(None);
        };
        if existing.is_binary != is_binary
            || !model::crypto::ct_eq(
                self.open_secret_version(meta, &existing)?.as_slice(),
                plaintext,
            )
        {
            return Err(Error::Conflict(
                "version token already used for different contents".into(),
            ));
        }
        Ok(Some(existing))
    }

    pub(super) fn commit_value(
        &self,
        meta: &mut SecretMeta,
        body: &Value,
        previous: String,
        stages: &[String],
    ) -> Result<SecretVersionRecord> {
        let (plain, binary) = extract_secret_bytes(body)?;
        let token = body.get("ClientRequestToken").and_then(Value::as_str);
        if let Some(existing) = self.replayed_version(meta, token, &plain, binary)? {
            // The token may have appeared after authorization. Only report stages
            // from the same metadata snapshot, including its tags and deletion state.
            let (_, current) = self
                .load_for_write(&meta.tenant, &meta.branch, &meta.name)?
                .ok_or(Error::NotFound)?;
            if current != previous {
                return Err(Error::Conflict("secret changed during token replay".into()));
            }
            return Ok(existing);
        }
        let version = self.prepare_secret_version(meta, &plain, binary, token, stages)?;
        self.commit_secret(meta, Some(&version), Some(previous))?;
        Ok(version)
    }

    pub(super) fn load_for_write(
        &self,
        tenant: &str,
        branch: &str,
        name: &str,
    ) -> Result<Option<(SecretMeta, String)>> {
        self.store.get_json_with_raw(
            self.store.ids.vault_secrets,
            &secret_pk(tenant, branch, name),
            SK_META,
        )
    }

    pub(super) fn new_meta(
        &self,
        tenant: &str,
        account_id: &str,
        branch: &str,
        name: &str,
    ) -> SecretMeta {
        let now = now_ms();
        SecretMeta {
            stack_binding: None,
            tenant: tenant.to_owned(),
            branch: branch.to_owned(),
            name: name.to_owned(),
            arn: self.secret_arn(account_id, name),
            description: None,
            kms_key_id: None,
            tags: BTreeMap::new(),
            created_at_ms: now,
            last_changed_ms: now,
            deleted_at_ms: None,
            scheduled_deletion_ms: None,
            next_ver_num: 1,
            version_stages: BTreeMap::new(),
        }
    }

    /// The metadata is the uniqueness authority. Commit its conditional insert and initial
    /// version together so a lost race or failed creation leaves no orphan version behind.
    pub(super) fn commit_secret_creation(
        &self,
        meta: &SecretMeta,
        version: Option<&SecretVersionRecord>,
    ) -> Result<()> {
        self.commit_secret(meta, version, None)
    }

    // Match the exact metadata used to allocate the number, including its stage bindings.
    pub(crate) fn commit_secret(
        &self,
        meta: &SecretMeta,
        version: Option<&SecretVersionRecord>,
        previous: Option<String>,
    ) -> Result<()> {
        let table_id = self.store.ids.vault_secrets;
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        let absent = || ConditionExpr {
            expression: "attribute_not_exists(pk)".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        let mut items = vec![TransactWriteAction::Put {
            table_id,
            item: encode_json_item(&pk, SK_META, meta, |item| add_meta_index(meta, item))?,
            condition: Some(match previous {
                Some(raw) => unchanged(raw),
                None => absent(),
            }),
        }];
        if let Some(version) = version {
            items.push(TransactWriteAction::Put {
                table_id,
                item: encode_json_item(
                    &pk,
                    &format!("{SK_VER_PREFIX}{}", version.version_id),
                    version,
                    |_| {},
                )?,
                condition: Some(absent()),
            });
        }
        let req = TransactWriteReq::untokenized(items);
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        self.store.table.transact_write(&req)?;
        Ok(())
    }
}

