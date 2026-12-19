//! Parallel scatter-gather for `VectorQuery`, `HybridQuery`, and `MultiVectorQuery`
//! across partitions via `model::exec::global_fanout_pool()`.

use super::{collect_fanout_results, dispatch_fanout};
use crate::client::{TableClient, table_pooled::PooledTableClient};
use contracts::table::{
    HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp, TableId,
    VectorQueryReq, VectorQueryResp, VectorSearchPort,
    merge::{
        fuse_global_hybrid_legs, merge_hybrid_responses, merge_multivec_responses,
        merge_vector_responses, needs_global_leg_normalization, split_hybrid_legs,
    },
};
use model::Result;
use std::sync::Arc;

impl PooledTableClient {
    fn scatter_gather_search<Req, Resp, F, M>(
        &self,
        table_id: TableId,
        req: &Req,
        rpc: F,
        merge: M,
    ) -> Result<Resp>
    where
        Req: Clone + Send + Sync + 'static,
        Resp: Send + 'static,
        F: Fn(&TableClient, &Req) -> Result<Resp> + Copy + Send + Sync + 'static,
        M: Fn(Vec<Resp>) -> Resp,
    {
        self.execute_with_dir_retry(table_id, |dir| {
            if dir.partitions.len() <= 1 {
                let client = self.single_partition_client(dir)?;
                return rpc(&client, req);
            }
            let mut jobs = Vec::with_capacity(dir.partitions.len());
            for part in &dir.partitions {
                jobs.push(self.client_for_range(part)?);
            }
            let req_arc = Arc::new(req.clone());
            let results = dispatch_fanout(jobs, move |client| rpc(&client, &req_arc))?;
            let resps = collect_fanout_results(results)?;
            Ok(merge(resps))
        })
    }

    pub(in crate::client::table_pooled) fn execute_vector_query_fanout(
        &self,
        req: &VectorQueryReq,
    ) -> Result<VectorQueryResp> {
        self.scatter_gather_search(
            req.table_id,
            req,
            |client, r| client.vector_query(r),
            // Preserves existing descending + dedup ranking; TableEngine/branch return distance asc.
            |resps| merge_vector_responses(resps, req.top_k, false, true).0,
        )
    }

    pub(in crate::client::table_pooled) fn execute_hybrid_query(
        &self,
        req: &HybridQueryReq,
    ) -> Result<HybridQueryResp> {
        if !needs_global_leg_normalization(req) {
            return self.scatter_gather_search(
                req.table_id,
                req,
                |client, r| client.hybrid_query(r),
                |resps| merge_hybrid_responses(resps, req.fusion, req.top_k),
            );
        }
        self.execute_with_dir_retry(req.table_id, |dir| {
            if dir.partitions.len() <= 1 {
                let client = self.single_partition_client(dir)?;
                return client.hybrid_query(req);
            }
            let (dense_req, sparse_req) = split_hybrid_legs(req);
            let dense_arc = Arc::new(dense_req);
            let sparse_arc = Arc::new(sparse_req);
            let mut jobs = Vec::with_capacity(dir.partitions.len() * 2);
            for part in &dir.partitions {
                let client = self.client_for_range(part)?;
                jobs.push((client.clone(), true));
                jobs.push((client, false));
            }
            let leg_resps =
                collect_fanout_results(dispatch_fanout(jobs, move |(client, is_dense)| {
                    let leg_req = if is_dense { &dense_arc } else { &sparse_arc };
                    client.hybrid_query(leg_req).map(|resp| (is_dense, resp))
                })?)?;
            let mut dense_resps = Vec::with_capacity(dir.partitions.len());
            let mut sparse_resps = Vec::with_capacity(dir.partitions.len());
            for (is_dense, resp) in leg_resps {
                if is_dense {
                    dense_resps.push(resp);
                } else {
                    sparse_resps.push(resp);
                }
            }
            Ok(fuse_global_hybrid_legs(
                dense_resps,
                sparse_resps,
                req.fusion,
                req.top_k,
            ))
        })
    }

    pub(in crate::client::table_pooled) fn execute_multi_vector_query(
        &self,
        req: &MultiVectorQueryReq,
    ) -> Result<MultiVectorQueryResp> {
        self.scatter_gather_search(
            req.table_id,
            req,
            |client, r| client.multi_vector_query(r),
            |resps| merge_multivec_responses(resps, req.top_k),
        )
    }
}
