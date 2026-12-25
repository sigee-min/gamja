//! Provider rows share the metadata authority's policy gate. Deletion also
//! protects the serving generation while a replacement is being backfilled.
use super::AutoRagRuntime;
use crate::table_runtime::embedder::OpenAiCompatible;
use contracts::{
    auto_rag::AutoRagPolicy,
    embedding::{
        EmbeddingProviderKind as Kind, EmbeddingProviderSpec as Spec, ProviderRequest,
        validate_provider_id,
    },
    table::{platform_specs::rag_providers_spec, *},
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};
use table::auto_rag::{DeterministicV1, Embedder};

impl AutoRagRuntime {
    pub(super) fn resolve_embedder(
        &self,
        spec: Spec,
        policy: Option<&AutoRagPolicy>,
        deadline: Option<u64>,
    ) -> Result<Arc<dyn Embedder>> {
        match &spec.kind {
            Kind::Deterministic { .. } => Ok(Arc::new(DeterministicV1::from_spec(spec)?)),
            Kind::OpenAiCompatible { .. } => {
                let policy = policy.ok_or(Error::Unauthorized)?;
                let handle = self
                    .tokio_handle
                    .load_full()
                    .map(|h| (*h).clone())
                    .or_else(|| tokio::runtime::Handle::try_current().ok())
                    .ok_or_else(|| {
                        Error::backend_message("auto-rag Tokio runtime handle not attached")
                    })?;
                Ok(Arc::new(
                    OpenAiCompatible::from_spec(
                        spec,
                        handle,
                        self.secrets.load_full().ok_or(Error::Unauthorized)?,
                        &policy.source_bucket,
                        policy.source_owner.clone().ok_or(Error::Unauthorized)?,
                    )?
                    .with_deadline(deadline),
                ))
            }
        }
    }
}

fn key(account: &str, id: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(account.into()),
        sk: Some(KeyScalar::String(id.into())),
    }
}
fn decode(account: &str, item: Item) -> Result<Spec> {
    let Some(AttributeValue::B(raw)) = item.get("spec") else {
        return Err(Error::corruption("missing embedding provider"));
    };
    let spec: Spec =
        serde_json::from_slice(raw).map_err(|_| Error::corruption("invalid embedding provider"))?;
    spec.validate_endpoint(account, cfg!(test))?;
    if item.get("pk") != Some(&AttributeValue::S(account.into()))
        || item.get("sk") != Some(&AttributeValue::S(spec.provider_id.clone()))
    {
        return Err(Error::corruption("provider key mismatch"));
    }
    Ok(spec)
}

impl AutoRagRuntime {
    pub(super) fn provider_account<'a>(&self, policy: &'a AutoRagPolicy) -> Result<&'a str> {
        if let Some(owner) = &policy.source_owner {
            return Ok(&owner.account_id);
        }
        #[cfg(test)]
        if !self.zero_egress_worker().has_source() {
            return Ok("local");
        }
        Err(Error::Unauthorized)
    }

    pub(super) fn provider(&self, account: &str, id: &str) -> Result<Spec> {
        contracts::authz::validate_namespace(account)?;
        validate_provider_id(id)?;
        let db = self.providers.load();
        let item = db
            .tables()
            .get_item(&GetItemReq {
                table_id: db.ensure_table(&rag_providers_spec())?,
                key: key(account, id),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
            .ok_or(Error::NotFound)?;
        decode(account, item)
    }

    pub(super) fn providers_for(&self, account: &str) -> Result<Vec<Spec>> {
        contracts::authz::validate_namespace(account)?;
        let db = self.providers.load();
        let mut req = QueryReq {
            table_id: db.ensure_table(&rag_providers_spec())?,
            index_name: None,
            key_condition: KeyCondition {
                expression: "#pk = :pk".into(),
                expr_attr_names: BTreeMap::from([("#pk".into(), "pk".into())]),
                expr_attr_values: BTreeMap::from([(
                    ":pk".into(),
                    AttributeValue::S(account.into()),
                )]),
            },
            filter: None,
            selection: Default::default(),
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 100,
            exclusive_start_key: None,
        };
        let mut specs = Vec::new();
        loop {
            let page = db.tables().query(&req)?;
            for item in page.items {
                specs.push(decode(account, item)?);
            }
            req.exclusive_start_key = page.last_evaluated_key;
            if req.exclusive_start_key.is_none() {
                return Ok(specs);
            }
        }
    }

    pub(super) fn install_provider(&self, account: &str, mut spec: Spec) -> Result<Spec> {
        spec.validate_endpoint(account, cfg!(test))?;
        match self.provider(account, &spec.provider_id) {
            Ok(existing)
                if existing.kind == spec.kind
                    && existing.dims == spec.dims
                    && existing.max_input_tokens == spec.max_input_tokens =>
            {
                return Ok(existing);
            }
            Ok(_) => return Err(Error::conflict("embedding provider ID already in use")),
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
        spec.row_etag = contracts::Ulid::try_new()
            .map_err(Error::backend)?
            .to_string();
        let db = self.providers.load();
        db.tables().put_item(&PutItemReq {
            table_id: db.ensure_table(&rag_providers_spec())?,
            item: Item::from([
                ("pk".into(), AttributeValue::S(account.into())),
                ("sk".into(), AttributeValue::S(spec.provider_id.clone())),
                (
                    "spec".into(),
                    AttributeValue::B(serde_json::to_vec(&spec).map_err(Error::backend)?),
                ),
            ]),
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(pk)".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            return_values: ReturnValues::None,
        })?;
        Ok(spec)
    }

    pub(super) fn bound_provider(
        &self,
        account: &str,
        b: &EmbeddingBinding,
        dimension: u16,
    ) -> Result<Spec> {
        let spec = self.provider(account, &b.provider_id)?;
        if spec.row_etag != b.provider_etag || spec.dims != usize::from(dimension) {
            return Err(Error::conflict("stale embedding binding"));
        }
        Ok(spec)
    }

    /// Keep provider deletion fenced until the validated schema is durable.
    pub(crate) fn with_user_indexes<T>(
        &self,
        spec: &TableSpec,
        create: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let _gate = self.policy_gate.read();
        let account = spec.user_namespace().ok_or(Error::Unauthorized)?;
        for (b, dimension) in spec.embeddings() {
            if b.source.is_some()
                || self
                    .bound_provider(account, b, dimension)?
                    .credentials()
                    .is_some()
            {
                return Err(Error::Unauthorized);
            }
        }
        create()
    }

    pub(crate) fn provider_version(&self, policy: &AutoRagPolicy) -> Result<Option<String>> {
        policy
            .provider_id
            .as_ref()
            .map(|id| {
                let provider = self.provider(self.provider_account(policy)?, id)?;
                if Some(provider.dims) != policy.provider_dims {
                    return Err(Error::conflict("provider dimensions changed"));
                }
                Ok(provider.row_etag)
            })
            .transpose()
    }

    pub(super) fn bind_provider(
        &self,
        policy: &mut AutoRagPolicy,
        allow_secret: bool,
    ) -> Result<Option<String>> {
        let mut etag = None;
        policy.provider_dims = if let Some(id) = &policy.provider_id {
            let spec = self
                .provider(self.provider_account(policy)?, id)
                .map_err(|e| match e {
                    Error::NotFound => Error::InvalidArgument("unknown embedding provider".into()),
                    _ => e,
                })?;
            if !allow_secret && spec.credentials().is_some() {
                return Err(Error::Unauthorized);
            }
            etag = Some(spec.row_etag);
            Some(spec.dims)
        } else {
            None
        };
        Ok(etag)
    }

    pub(super) fn provider_request(
        &self,
        account: &str,
        request: ProviderRequest,
    ) -> Result<Vec<Spec>> {
        use ProviderRequest::*;
        match request {
            CreateEmbeddingProvider(mut spec) => {
                let _gate = self.policy_gate.write();
                spec.validate(account)?;
                spec.created_at_ms = model::time::now_ms();
                Ok(vec![self.install_provider(account, spec)?])
            }
            GetEmbeddingProvider { provider_id } => Ok(vec![self.provider(account, &provider_id)?]),
            ListEmbeddingProviders => self.providers_for(account),
            DeleteEmbeddingProvider { provider_id } => {
                let _gate = self.policy_gate.write();
                self.provider(account, &provider_id)?;
                let worker = self.zero_egress_worker();
                if worker.staged_provider_in_use(account, &provider_id)? {
                    return Err(Error::conflict("embedding provider in use"));
                }
                for policy in worker.list_policies()? {
                    if policy
                        .source_owner
                        .as_ref()
                        .is_some_and(|owner| owner.account_id != account)
                    {
                        continue;
                    }
                    if policy.provider_id.as_ref() == Some(&provider_id) {
                        return Err(Error::conflict("embedding provider in use"));
                    }
                    if let Some(job) = self.bucket_job_for_policy(&policy)? {
                        let schema = self.catalog_port().get_table_by_id(job.active_table_id)?;
                        let active = Self::serving_policy(&policy, &job, &schema)?;
                        if active.provider_id.as_ref() == Some(&provider_id) {
                            return Err(Error::conflict("embedding provider in use"));
                        }
                    }
                }
                self.remove_provider(account, &provider_id)?;
                Ok(Vec::new())
            }
        }
    }
    pub(super) fn remove_provider(&self, account: &str, id: &str) -> Result<()> {
        let db = self.providers.load();
        db.tables().delete_item(&DeleteItemReq {
            table_id: db.ensure_table(&rag_providers_spec())?,
            key: key(account, id),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }
}
