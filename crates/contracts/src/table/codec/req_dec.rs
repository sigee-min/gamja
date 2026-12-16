//! Binary wire decoder for `TableRpcRequest`.

use super::{MAX_SCHEMA_FENCES, Reader, TableRpcRequest};
use crate::table::{
    dto::{
        AbortTransactReq, BatchGetReq, BatchGetTableKeys, BatchWriteOp, BatchWriteReq,
        BatchWriteTableOps, CommitTransactReq, CompactVectorsReq, MAX_BATCH_GET_ITEMS,
        MAX_BATCH_WRITE_ITEMS, MAX_TRANSACT_WRITE_ITEMS, PollCdcReq, PrepareTransactReq,
        TransactId, TransactWriteAction, TransactWriteReq, VectorQueryReq,
    },
    dto_gsi::{ApplyGsiBatchReq, GsiMutation, MAX_GSI_MUTATIONS_PER_BATCH},
    expr::{
        ConditionExpr, DeleteItemReq, FilterExpr, GetItemReq, KeyCondition, MAX_EXPR_ATTR_NAMES,
        MAX_EXPR_ATTR_VALUES, PutItemReq, QueryReq, ReturnValues, ScanReq, UpdateExpr,
        UpdateItemReq,
    },
    item::AttributeValue,
    partition::PartitionId,
    schema::{MAX_VECTOR_DIMENSION, TableId},
};
use model::Error;
use model::Result;
use std::collections::BTreeMap;

struct DecodedExprParts {
    expression: String,
    names: BTreeMap<String, String>,
    values: BTreeMap<String, AttributeValue>,
}

impl<'a> Reader<'a> {
    fn read_names_map(&mut self) -> Result<BTreeMap<String, String>> {
        let len = self.u32()? as usize;
        if len > MAX_EXPR_ATTR_NAMES || len > self.buf.len() {
            return Err(Error::corruption("expression attr names map exceeds bound"));
        }
        let mut map = BTreeMap::new();
        for _ in 0..len {
            let (k, v) = (self.str(255)?, self.str(255)?);
            if map.insert(k, v).is_some() {
                return Err(Error::corruption("duplicate expression attr name key"));
            }
        }
        Ok(map)
    }

    fn read_expr_parts(&mut self) -> Result<DecodedExprParts> {
        let expression = self.str(4096)?;
        let names = self.read_names_map()?;
        let vlen = self.u32()? as usize;
        if vlen > MAX_EXPR_ATTR_VALUES || vlen > self.buf.len() {
            return Err(Error::corruption(
                "expression attr values map exceeds bound",
            ));
        }
        let mut values = BTreeMap::new();
        for _ in 0..vlen {
            let k = self.str(255)?;
            let v = self.read_attr(0)?;
            if values.insert(k, v).is_some() {
                return Err(Error::corruption("duplicate expression attr value key"));
            }
        }
        Ok(DecodedExprParts {
            expression,
            names,
            values,
        })
    }

    fn read_cond(&mut self) -> Result<ConditionExpr> {
        let p = self.read_expr_parts()?;
        let c = ConditionExpr {
            expression: p.expression,
            expr_attr_names: p.names,
            expr_attr_values: p.values,
        };
        c.validate_with_limit(self.max_item_bytes)?;
        Ok(c)
    }

    fn read_filter(&mut self) -> Result<FilterExpr> {
        let p = self.read_expr_parts()?;
        let f = FilterExpr {
            expression: p.expression,
            expr_attr_names: p.names,
            expr_attr_values: p.values,
        };
        f.validate()?;
        Ok(f)
    }

    fn read_update(&mut self) -> Result<UpdateExpr> {
        let p = self.read_expr_parts()?;
        let u = UpdateExpr {
            expression: p.expression,
            expr_attr_names: p.names,
            expr_attr_values: p.values,
        };
        u.validate_with_limit(self.max_item_bytes)?;
        Ok(u)
    }

    fn read_rv(&mut self) -> Result<ReturnValues> {
        match self.u8()? {
            0 => Ok(ReturnValues::None),
            1 => Ok(ReturnValues::AllOld),
            2 => Ok(ReturnValues::AllNew),
            3 => Ok(ReturnValues::UpdatedOld),
            4 => Ok(ReturnValues::UpdatedNew),
            _ => Err(Error::corruption("unknown return values tag")),
        }
    }

    pub(crate) fn read_tx_action(&mut self) -> Result<TransactWriteAction> {
        let act = match self.u8()? {
            0 => TransactWriteAction::ConditionCheck {
                table_id: TableId(self.u64()?),
                key: self.read_key()?,
                condition: self.read_cond()?,
            },
            1 => TransactWriteAction::Put {
                table_id: TableId(self.u64()?),
                item: self.read_item()?,
                condition: self.opt(Self::read_cond)?,
            },
            2 => TransactWriteAction::Update {
                table_id: TableId(self.u64()?),
                key: self.read_key()?,
                update: self.read_update()?,
                condition: self.opt(Self::read_cond)?,
            },
            3 => TransactWriteAction::Delete {
                table_id: TableId(self.u64()?),
                key: self.read_key()?,
                condition: self.opt(Self::read_cond)?,
            },
            _ => return Err(Error::corruption("unknown transact write action tag")),
        };
        act.validate_with_limit(self.max_item_bytes)?;
        Ok(act)
    }

    pub(crate) fn read_batch_write_tables(&mut self) -> Result<Vec<BatchWriteTableOps>> {
        self.vec(MAX_BATCH_WRITE_ITEMS, |r| {
            Ok(BatchWriteTableOps {
                table_id: TableId(r.u64()?),
                ops: r.vec(MAX_BATCH_WRITE_ITEMS, |r| match r.u8()? {
                    0 => Ok(BatchWriteOp::Put(r.read_item()?)),
                    1 => Ok(BatchWriteOp::Delete(r.read_key()?)),
                    _ => Err(Error::corruption("unknown batch write op tag")),
                })?,
            })
        })
    }

    pub(super) fn read_fences(&mut self) -> Result<Vec<(TableId, u64)>> {
        let len = self.u32()? as usize;
        if len == 0 || len > MAX_SCHEMA_FENCES {
            return Err(Error::corruption("schema fence count out of bounds"));
        }
        let mut fences = Vec::with_capacity(len);
        for _ in 0..len {
            let table_id = self.read_table_id()?;
            let incarnation = self.u64()?;
            fences.push((table_id, incarnation));
        }
        Ok(fences)
    }

    pub(super) fn read_fenced_inner(&mut self) -> Result<Box<TableRpcRequest>> {
        let inner = self.read_rpc_req()?;
        if matches!(inner, TableRpcRequest::Fenced { .. }) {
            return Err(Error::corruption(
                "nested schema incarnation fences are not allowed",
            ));
        }
        Ok(Box::new(inner))
    }

    pub(super) fn read_table_id(&mut self) -> Result<TableId> {
        let id = TableId(self.u64()?);
        id.validate()?;
        Ok(id)
    }

    pub(super) fn read_put_item(&mut self) -> Result<PutItemReq> {
        let r = PutItemReq {
            table_id: TableId(self.u64()?),
            item: self.read_item()?,
            condition: self.opt(Self::read_cond)?,
            return_values: self.read_rv()?,
        };
        r.validate_with_limit(self.max_item_bytes)?;
        Ok(r)
    }

    pub(super) fn read_get_item(&mut self) -> Result<GetItemReq> {
        let r = GetItemReq {
            table_id: TableId(self.u64()?),
            key: self.read_key()?,
            consistent_read: self.bool()?,
            projection_expr: self.opt(|r| r.str(4096))?,
            expr_attr_names: self.read_names_map()?,
        };
        r.validate()?;
        Ok(r)
    }

    pub(super) fn read_update_item(&mut self) -> Result<UpdateItemReq> {
        let r = UpdateItemReq {
            table_id: TableId(self.u64()?),
            key: self.read_key()?,
            update: self.read_update()?,
            condition: self.opt(Self::read_cond)?,
            return_values: self.read_rv()?,
        };
        r.validate_with_limit(self.max_item_bytes)?;
        Ok(r)
    }

    pub(super) fn read_delete_item(&mut self) -> Result<DeleteItemReq> {
        let r = DeleteItemReq {
            table_id: TableId(self.u64()?),
            key: self.read_key()?,
            condition: self.opt(Self::read_cond)?,
            return_values: self.read_rv()?,
        };
        r.validate()?;
        Ok(r)
    }

    pub(super) fn read_query(&mut self) -> Result<QueryReq> {
        let table_id = TableId(self.u64()?);
        let index_name = self.opt(|r| r.str(255))?;
        let p = self.read_expr_parts()?;
        let r = QueryReq {
            table_id,
            index_name,
            key_condition: KeyCondition {
                expression: p.expression,
                expr_attr_names: p.names,
                expr_attr_values: p.values,
            },
            filter: self.opt(Self::read_filter)?,
            projection_expr: self.opt(|r| r.str(4096))?,
            expr_attr_names: self.read_names_map()?,
            consistent_read: self.bool()?,
            scan_index_forward: self.bool()?,
            limit: self.u32()? as usize,
            exclusive_start_key: self.opt(Self::read_query_cursor)?,
        };
        r.validate()?;
        Ok(r)
    }

    pub(super) fn read_scan(&mut self) -> Result<ScanReq> {
        let r = ScanReq {
            table_id: TableId(self.u64()?),
            index_name: self.opt(|r| r.str(255))?,
            filter: self.opt(Self::read_filter)?,
            projection_expr: self.opt(|r| r.str(4096))?,
            expr_attr_names: self.read_names_map()?,
            consistent_read: self.bool()?,
            segment: self.u32()?,
            total_segments: self.u32()?,
            limit: self.u32()? as usize,
            exclusive_start_key: self.opt(Self::read_key)?,
        };
        r.validate()?;
        Ok(r)
    }

    pub(super) fn read_batch_get(&mut self) -> Result<BatchGetReq> {
        let r = BatchGetReq {
            page_bytes: self.opt(Self::u32)?,
            tables: self.vec(MAX_BATCH_GET_ITEMS, |r| {
                Ok(BatchGetTableKeys {
                    table_id: TableId(r.u64()?),
                    keys: r.vec(MAX_BATCH_GET_ITEMS, Self::read_key)?,
                    consistent_read: r.bool()?,
                    projection_expr: r.opt(|r| r.str(4096))?,
                    expr_attr_names: r.read_names_map()?,
                })
            })?,
        };
        r.validate()?;
        Ok(r)
    }

    pub(super) fn read_batch_write(&mut self) -> Result<BatchWriteReq> {
        let r = BatchWriteReq {
            tables: self.read_batch_write_tables()?,
        };
        r.validate_with_limit(self.max_item_bytes)?;
        Ok(r)
    }

    pub(super) fn read_transact_write(&mut self) -> Result<TransactWriteReq> {
        let r = TransactWriteReq {
            client_request_token: self.opt(|r| r.str(64))?,
            items: self.vec(MAX_TRANSACT_WRITE_ITEMS, |r| {
                r.read_tx_action().map(Into::into)
            })?,
        };
        r.validate_with_limit(self.max_item_bytes)?;
        Ok(r)
    }

    pub(super) fn read_prepare_transact(&mut self) -> Result<PrepareTransactReq> {
        let r = PrepareTransactReq {
            decision_id: self.read_id()?,
            tx_id: TransactId(self.take()?),
            partition_id: PartitionId(self.u64()?),
            action: self.read_tx_action()?.into(),
        };
        r.validate_with_limit(self.max_item_bytes)?;
        Ok(r)
    }

    pub(super) fn read_commit_transact(&mut self) -> Result<CommitTransactReq> {
        let r = CommitTransactReq {
            decision_id: self.read_id()?,
            table_id: TableId(self.u64()?),
            tx_id: TransactId(self.take()?),
            partition_id: PartitionId(self.u64()?),
        };
        r.validate()?;
        Ok(r)
    }

    pub(super) fn read_abort_transact(&mut self) -> Result<AbortTransactReq> {
        let r = AbortTransactReq {
            decision_id: self.read_id()?,
            table_id: TableId(self.u64()?),
            tx_id: TransactId(self.take()?),
            partition_id: PartitionId(self.u64()?),
        };
        r.validate()?;
        Ok(r)
    }

    pub(super) fn read_vector_query(&mut self) -> Result<VectorQueryReq> {
        let r = VectorQueryReq {
            table_id: TableId(self.u64()?),
            index_name: self.str(255)?,
            partition_key: self.opt(|r| r.read_attr(0))?,
            vector: self.vec(MAX_VECTOR_DIMENSION as usize, Self::f32)?,
            top_k: self.u32()? as usize,
            nprobe: self.opt(|r| Ok(r.u32()? as usize))?,
            oversample: self.opt(|r| Ok(r.u32()? as usize))?,
            filter: self.opt(Self::read_filter)?,
            consistent_read: self.bool()?,
            include_vector: self.bool()?,
            include_item: self.bool()?,
        };
        r.validate()?;
        Ok(r)
    }

    pub(super) fn read_compact_vectors(&mut self) -> Result<CompactVectorsReq> {
        let r = CompactVectorsReq {
            table_id: TableId(self.u64()?),
            index_name: self.str(255)?,
            partition_id: self.opt(|r| Ok(PartitionId(r.u64()?)))?,
        };
        r.validate()?;
        Ok(r)
    }

    pub(super) fn read_poll_cdc(&mut self) -> Result<PollCdcReq> {
        let r = PollCdcReq {
            table_id: TableId(self.u64()?),
            partition_id: PartitionId(self.u64()?),
            after_sequence: self.u64()?,
            limit: self.u32()? as usize,
        };
        r.validate()?;
        Ok(r)
    }

    pub(super) fn read_apply_gsi_batch(&mut self) -> Result<ApplyGsiBatchReq> {
        let r = ApplyGsiBatchReq {
            directory_epoch: self.u64()?,
            table_id: TableId(self.u64()?),
            partition_id: PartitionId(self.u64()?),
            mutations: self.vec(MAX_GSI_MUTATIONS_PER_BATCH, |r| match r.u8()? {
                0 => Ok(GsiMutation::Put {
                    index_name: r.str(255)?,
                    gsi_pk: r.read_scalar()?,
                    gsi_sk: r.opt(Self::read_scalar)?,
                    base_key: r.read_key()?,
                    projected_item: r.read_item()?,
                }),
                1 => Ok(GsiMutation::Delete {
                    index_name: r.str(255)?,
                    gsi_pk: r.read_scalar()?,
                    gsi_sk: r.opt(Self::read_scalar)?,
                    base_key: r.read_key()?,
                }),
                _ => Err(Error::corruption("unknown gsi mutation tag")),
            })?,
        };
        r.validate_with_limit(self.max_item_bytes)?;
        Ok(r)
    }
}
