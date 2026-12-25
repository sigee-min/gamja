//! Console API execution & scatter-gather merge for Hybrid and Multi-Vector table search.

mod builder;

pub use builder::{HybridSearchReq, HybridSearchResp, MultiVecSearchReq, MultiVecSearchResp};

use builder::build_multivec_query_req;
use contracts::table::{TableSchema, VectorSearchPort};
use model::Result;
use transport::{AgentPool, ControllerClient, PooledTableClient};

#[cfg(feature = "admin")]
pub fn execute_hybrid_search(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    input: HybridSearchReq,
) -> Result<HybridSearchResp> {
    let (schema, pooled) = prepare_table_search(pool, controller, table_name)?;
    let mut req = input.0;
    req.table_id = schema.id;
    req.validate()?;
    let result = pooled.hybrid_query(&req)?;
    Ok(HybridSearchResp {
        table: schema.name,
        table_id: schema.id.get(),
        result,
    })
}

pub fn execute_multivec_search(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    input: MultiVecSearchReq,
) -> Result<MultiVecSearchResp> {
    let (schema, pooled) = prepare_table_search(pool, controller, table_name)?;
    let req = build_multivec_query_req(schema.id, input)?;
    req.validate()?;
    let result = pooled.multi_vector_query(&req)?;
    Ok(MultiVecSearchResp {
        table: schema.name,
        table_id: schema.id.get(),
        result,
    })
}

fn prepare_table_search(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
) -> Result<(TableSchema, PooledTableClient)> {
    let (schema, dir) = super::resolve_table(pool, controller, table_name)?;
    let mut pooled = pool.pooled_table().with_cache_capacity(1);
    if let Some(ctrl) = controller {
        pooled = pooled.with_controller(ctrl.clone());
    }
    pooled.put_cached_schema(schema.clone())?;
    if let Some(snapshot) = dir.filter(|d| !d.partitions.is_empty()) {
        let _ = pooled.put_cached_directory(snapshot);
    }
    Ok((schema, pooled))
}
