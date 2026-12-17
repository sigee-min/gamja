//! `BranchName`/`AsOfMs` request parsing and typed `:7000` RPC adapter for `gamja-gw-table`.

use crate::{
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    gateway::gateway_backend::LiveTableBackend,
};
pub use contracts::table::{BranchTableRpcReqRef, BranchTableRpcResp};
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchStatus},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    table::{
        DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
        MultiVectorQueryReq, MultiVectorQueryResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        ScanReq, ScanResp, TableBranchContext, TableName, TableSchema, UpdateItemReq,
        UpdateItemResp, VectorQueryReq, VectorQueryResp,
    },
};
use model::cache::ShardedCache;
use serde_json::Value;
use std::sync::Arc;

/// Parse optional canonical DynamoDB PascalCase `BranchName` and `AsOfMs` fields from JSON body.
pub fn parse_table_branch_context(
    body: &Value,
    is_write: bool,
) -> Result<Option<TableBranchContext>, DynamoError> {
    let Some(obj) = body.as_object() else {
        return Ok(None);
    };

    if obj.contains_key("branch_name") {
        return Err(DynamoError::validation(
            "unsupported field 'branch_name'; use canonical 'BranchName'",
        ));
    }
    if obj.contains_key("as_of_ms") {
        return Err(DynamoError::validation(
            "unsupported field 'as_of_ms'; use canonical 'AsOfMs'",
        ));
    }

    let branch_name = match obj.get("BranchName") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            let bid =
                BranchId::parse(trimmed).map_err(|e| DynamoError::validation(e.to_string()))?;
            if bid.is_main() {
                None
            } else {
                Some(bid.as_str().to_owned())
            }
        }
        Some(_) => {
            return Err(DynamoError::validation("BranchName must be a string"));
        }
    };

    let as_of_ms = match obj.get("AsOfMs") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => {
            let ts = n.as_u64().ok_or_else(|| {
                DynamoError::validation(
                    "AsOfMs must be a non-negative integer millisecond timestamp",
                )
            })?;
            Some(ts)
        }
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.eq_ignore_ascii_case("latest") {
                None
            } else if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                let ts = trimmed.parse::<u64>().map_err(|_| {
                    DynamoError::validation("AsOfMs string must fit in u64 milliseconds")
                })?;
                Some(ts)
            } else {
                return Err(DynamoError::validation(
                    "AsOfMs must be a Unix millisecond integer or 'latest'",
                ));
            }
        }
        Some(_) => {
            return Err(DynamoError::validation(
                "AsOfMs must be an integer millisecond timestamp or 'latest'",
            ));
        }
    };

    if branch_name.is_none() && as_of_ms.is_none() {
        return Ok(None);
    }
    if is_write && as_of_ms.is_some() {
        return Err(DynamoError::validation(
            "cannot mutate historical AsOfMs branch view",
        ));
    }
    Ok(Some(TableBranchContext {
        branch_name,
        as_of_ms,
    }))
}

/// Extension port for executing branch-qualified table & vector operations.
pub trait TableBranchPort: Send + Sync {
    /// Look up live branch catalog metadata (`GetBranch`) for exact resource-scope binding.
    fn get_branch(&self, _branch_id: &BranchId) -> Result<Option<BranchRef>, DynamoError> {
        Ok(None)
    }

    fn describe_table_branch(
        &self,
        table_name: &str,
        ctx: &TableBranchContext,
    ) -> Result<Arc<TableSchema>, DynamoError>;

    fn put_item_branch(
        &self,
        req: &PutItemReq,
        ctx: &TableBranchContext,
    ) -> Result<PutItemResp, DynamoError>;

    fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: &TableBranchContext,
    ) -> Result<GetItemResp, DynamoError>;

    fn update_item_branch(
        &self,
        req: &UpdateItemReq,
        ctx: &TableBranchContext,
    ) -> Result<UpdateItemResp, DynamoError>;

    fn delete_item_branch(
        &self,
        req: &DeleteItemReq,
        ctx: &TableBranchContext,
    ) -> Result<DeleteItemResp, DynamoError>;

    fn query_branch(
        &self,
        req: &QueryReq,
        ctx: &TableBranchContext,
    ) -> Result<QueryResp, DynamoError>;

    fn scan_branch(&self, req: &ScanReq, ctx: &TableBranchContext)
    -> Result<ScanResp, DynamoError>;

    fn vector_query_branch(
        &self,
        req: &VectorQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<VectorQueryResp, DynamoError>;

    fn hybrid_query_branch(
        &self,
        req: &HybridQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<HybridQueryResp, DynamoError>;

    fn multi_vector_query_branch(
        &self,
        req: &MultiVectorQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<MultiVectorQueryResp, DynamoError>;
}

fn internal_err(msg: &'static str) -> DynamoError {
    DynamoErrorMapper::from_model_error(model::Error::backend_message(msg))
}

pub(crate) fn ensure_branch_port(
    port: Option<&dyn TableBranchPort>,
) -> Result<&dyn TableBranchPort, DynamoError> {
    port.ok_or_else(|| {
        DynamoError::validation("branch selector requested, but backend does not support branching")
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct BranchFork {
    base_generation: u64,
    created_at_ms: u64,
}

#[derive(Clone)]
struct CachedBranchSchema {
    fork: BranchFork,
    schema: Arc<TableSchema>,
}

pub(crate) struct BranchSchemaCache(ShardedCache<(BranchId, TableName), CachedBranchSchema>);

impl BranchSchemaCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self(ShardedCache::new(capacity))
    }

    fn invalidate_branch(&self, branch_id: &BranchId) {
        self.0
            .retain(|(cached_branch, _), _| cached_branch != branch_id);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

impl LiveTableBackend {
    fn lookup_branch(&self, branch_id: &BranchId) -> Result<Option<BranchRef>, DynamoError> {
        let reply = self
            .pool
            .branch_client()
            .and_then(|client| client.call(&BranchRpcReq::GetBranch(branch_id.clone())))
            .map_err(DynamoErrorMapper::from_model_error);
        match reply {
            Ok(BranchRpcResp::Branch(branch)) => Ok(branch),
            Err(err) if err.code == DynamoErrorCode::ResourceNotFoundException => {
                self.branch_schemas.invalidate_branch(branch_id);
                Ok(None)
            }
            Err(err) => Err(err),
            Ok(_) => Err(internal_err("unexpected GetBranch response")),
        }
    }

    fn read_branch_fork(
        &self,
        branch_id: &BranchId,
        table_name: &TableName,
    ) -> Result<BranchFork, DynamoError> {
        match self.lookup_branch(branch_id)? {
            Some(branch)
                if branch.status != BranchStatus::Deleted
                    && matches!(&branch.scope, BranchScope::Table(name) if name == table_name.as_str()) =>
            {
                Ok(BranchFork {
                    base_generation: branch.base_generation,
                    created_at_ms: branch.created_at_ms,
                })
            }
            _ => {
                self.branch_schemas.invalidate_branch(branch_id);
                Err(DynamoError::not_found(format!(
                    "branch '{branch_id}' not found"
                )))
            }
        }
    }

    fn describe_branch_schema(
        &self,
        table_name: &TableName,
        ctx: &TableBranchContext,
    ) -> Result<Arc<TableSchema>, DynamoError> {
        let table_name = table_name.as_str().to_owned();
        match self.call_branch_rpc(
            BranchTableRpcReqRef::DescribeTable {
                ctx,
                table_name: &table_name,
            },
            ctx,
        )? {
            BranchTableRpcResp::TableSchema(schema) if schema.is_platform_managed() => {
                Err(DynamoError::access_denied(format!(
                    "access to platform-managed table '{table_name}' is forbidden"
                )))
            }
            BranchTableRpcResp::TableSchema(schema) => Ok(Arc::from(schema)),
            _ => Err(internal_err("unexpected branch DescribeTable response")),
        }
    }

    fn call_branch_rpc(
        &self,
        req: BranchTableRpcReqRef<'_>,
        ctx: &TableBranchContext,
    ) -> Result<BranchTableRpcResp, DynamoError> {
        let reply = self
            .pooled
            .call_branch_table(req)
            .map_err(DynamoErrorMapper::from_model_error);
        if matches!(&reply, Err(err) if err.code == DynamoErrorCode::ResourceNotFoundException)
            && let Some(name) = &ctx.branch_name
            && let Ok(branch_id) = BranchId::parse(name)
        {
            self.branch_schemas.invalidate_branch(&branch_id);
        }
        reply
    }
}

impl TableBranchPort for LiveTableBackend {
    fn get_branch(&self, branch_id: &BranchId) -> Result<Option<BranchRef>, DynamoError> {
        self.lookup_branch(branch_id)
    }

    fn describe_table_branch(
        &self,
        table_name: &str,
        ctx: &TableBranchContext,
    ) -> Result<Arc<TableSchema>, DynamoError> {
        if contracts::table::is_platform_table_name(table_name) {
            return Err(DynamoError::access_denied(format!(
                "access to platform-managed table '{table_name}' is forbidden"
            )));
        }
        let name = TableName::parse(table_name).map_err(DynamoErrorMapper::from_model_error)?;
        let Some(branch_id) = ctx
            .branch_name
            .as_deref()
            .map(BranchId::parse)
            .transpose()
            .map_err(DynamoErrorMapper::from_model_error)?
            .filter(|id| !id.is_main())
        else {
            return self.describe_branch_schema(&name, ctx);
        };

        // Branch deletion goes through the separate lifecycle API. Check the fork identity
        // before reusing a schema so deletion or name reuse is visible on the next request.
        let fork = self.read_branch_fork(&branch_id, &name)?;
        let key = (branch_id, name);
        if let Some(cached) = self.branch_schemas.0.get(&key) {
            if cached.fork == fork {
                return Ok(cached.schema);
            }
            self.branch_schemas.invalidate_branch(&key.0);
        }
        let schema = self.describe_branch_schema(&key.1, ctx)?;
        self.branch_schemas.0.insert(
            key,
            CachedBranchSchema {
                fork,
                schema: Arc::clone(&schema),
            },
        );
        Ok(schema)
    }

    fn put_item_branch(
        &self,
        req: &PutItemReq,
        ctx: &TableBranchContext,
    ) -> Result<PutItemResp, DynamoError> {
        match self.call_branch_rpc(BranchTableRpcReqRef::PutItem { req, ctx }, ctx)? {
            BranchTableRpcResp::PutItem(r) => Ok(r),
            _ => Err(internal_err("unexpected branch PutItem response")),
        }
    }

    fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: &TableBranchContext,
    ) -> Result<GetItemResp, DynamoError> {
        match self.call_branch_rpc(BranchTableRpcReqRef::GetItem { req, ctx }, ctx)? {
            BranchTableRpcResp::GetItem(r) => Ok(r),
            _ => Err(internal_err("unexpected branch GetItem response")),
        }
    }

    fn update_item_branch(
        &self,
        req: &UpdateItemReq,
        ctx: &TableBranchContext,
    ) -> Result<UpdateItemResp, DynamoError> {
        match self.call_branch_rpc(BranchTableRpcReqRef::UpdateItem { req, ctx }, ctx)? {
            BranchTableRpcResp::UpdateItem(r) => Ok(r),
            _ => Err(internal_err("unexpected branch UpdateItem response")),
        }
    }

    fn delete_item_branch(
        &self,
        req: &DeleteItemReq,
        ctx: &TableBranchContext,
    ) -> Result<DeleteItemResp, DynamoError> {
        match self.call_branch_rpc(BranchTableRpcReqRef::DeleteItem { req, ctx }, ctx)? {
            BranchTableRpcResp::DeleteItem(r) => Ok(r),
            _ => Err(internal_err("unexpected branch DeleteItem response")),
        }
    }

    fn query_branch(
        &self,
        req: &QueryReq,
        ctx: &TableBranchContext,
    ) -> Result<QueryResp, DynamoError> {
        match self.call_branch_rpc(BranchTableRpcReqRef::Query { req, ctx }, ctx)? {
            BranchTableRpcResp::Query(r) => Ok(r),
            _ => Err(internal_err("unexpected branch Query response")),
        }
    }

    fn scan_branch(
        &self,
        req: &ScanReq,
        ctx: &TableBranchContext,
    ) -> Result<ScanResp, DynamoError> {
        match self.call_branch_rpc(BranchTableRpcReqRef::Scan { req, ctx }, ctx)? {
            BranchTableRpcResp::Scan(r) => Ok(r),
            _ => Err(internal_err("unexpected branch Scan response")),
        }
    }

    fn vector_query_branch(
        &self,
        req: &VectorQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<VectorQueryResp, DynamoError> {
        match self.call_branch_rpc(BranchTableRpcReqRef::VectorQuery { req, ctx }, ctx)? {
            BranchTableRpcResp::VectorQuery(r) => Ok(r),
            _ => Err(internal_err("unexpected branch VectorQuery response")),
        }
    }

    fn hybrid_query_branch(
        &self,
        req: &HybridQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<HybridQueryResp, DynamoError> {
        match self.call_branch_rpc(BranchTableRpcReqRef::HybridQuery { req, ctx }, ctx)? {
            BranchTableRpcResp::HybridQuery(r) => Ok(r),
            _ => Err(internal_err("unexpected branch HybridQuery response")),
        }
    }

    fn multi_vector_query_branch(
        &self,
        req: &MultiVectorQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<MultiVectorQueryResp, DynamoError> {
        match self.call_branch_rpc(BranchTableRpcReqRef::MultiVectorQuery { req, ctx }, ctx)? {
            BranchTableRpcResp::MultiVectorQuery(r) => Ok(r),
            _ => Err(internal_err("unexpected branch MultiVectorQuery response")),
        }
    }
}
