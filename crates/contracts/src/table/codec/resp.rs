//! Binary wire encoder and decoder for `TableRpcResponse`.

use super::{
    FrameKind, Reader, TableRpcResponse, TableWireVersion, Writer, decode_framed, encode_framed,
};
use crate::table::{
    dto::{
        BatchGetResp, BatchGetTableItems, BatchWriteResp, CompactVectorsResp, MAX_BATCH_GET_ITEMS,
        MAX_VECTOR_TOP_K, PollCdcResp, PrepareTransactResp, TableMetricsSnapshot,
        TransactWriteResp, VectorQueryResp, VectorSearchHit,
    },
    expr::{
        DeleteItemResp, GetItemResp, MAX_QUERY_LIMIT, PutItemResp, QueryResp, ScanResp,
        UpdateItemResp,
    },
    item::{Item, TableKey},
    partition::{PartitionDirectorySnapshot, PartitionRange},
    schema::{TableId, TableSchema},
};
use model::Error;
use model::Result;

/// Canonical wire discriminant tags for [`TableRpcResponse`], shared between encoder and decoder.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RespTag {
    PutItem = 0,
    GetItem = 1,
    UpdateItem = 2,
    DeleteItem = 3,
    Query = 4,
    Scan = 5,
    BatchGet = 6,
    BatchWrite = 7,
    TransactWrite = 8,
    PrepareTransact = 9,
    Ack = 10,
    VectorQuery = 11,
    CompactVectors = 12,
    TableSchema = 13,
    DirectorySnapshot = 14,
    PartitionRange = 15,
    PollCdc = 16,
    Metrics = 17,
    HybridQuery = 18,
    MultiVectorQuery = 19,
    TableList = 20,
    TableSchemaV2 = 21,
    TableListV2 = 22,
    TableSchemaV3 = 23,
    TableListV3 = 24,
    PollCdcV4 = 25,
    Decision = 26,
}

impl RespTag {
    const fn of(resp: &TableRpcResponse, version: TableWireVersion) -> Self {
        match resp {
            TableRpcResponse::PutItem(_) => Self::PutItem,
            TableRpcResponse::GetItem(_) => Self::GetItem,
            TableRpcResponse::UpdateItem(_) => Self::UpdateItem,
            TableRpcResponse::DeleteItem(_) => Self::DeleteItem,
            TableRpcResponse::Query(_) => Self::Query,
            TableRpcResponse::Scan(_) => Self::Scan,
            TableRpcResponse::BatchGet(_) => Self::BatchGet,
            TableRpcResponse::BatchWrite(_) => Self::BatchWrite,
            TableRpcResponse::TransactWrite(_) => Self::TransactWrite,
            TableRpcResponse::Decision(_) => Self::Decision,
            TableRpcResponse::PrepareTransact(_) => Self::PrepareTransact,
            TableRpcResponse::Ack => Self::Ack,
            TableRpcResponse::VectorQuery(_) => Self::VectorQuery,
            TableRpcResponse::CompactVectors(_) => Self::CompactVectors,
            TableRpcResponse::TableSchema(_) => match version {
                TableWireVersion::V1 => Self::TableSchema,
                TableWireVersion::V2 => Self::TableSchemaV2,
                TableWireVersion::V3 | TableWireVersion::V4 => Self::TableSchemaV3,
            },
            TableRpcResponse::DirectorySnapshot(_) => Self::DirectorySnapshot,
            TableRpcResponse::PartitionRange(_) => Self::PartitionRange,
            TableRpcResponse::PollCdc(_) => match version {
                TableWireVersion::V4 => Self::PollCdcV4,
                _ => Self::PollCdc,
            },
            TableRpcResponse::Metrics(_) => Self::Metrics,
            TableRpcResponse::HybridQuery(_) => Self::HybridQuery,
            TableRpcResponse::MultiVectorQuery(_) => Self::MultiVectorQuery,
            TableRpcResponse::TableList(_) => match version {
                TableWireVersion::V1 => Self::TableList,
                TableWireVersion::V2 => Self::TableListV2,
                TableWireVersion::V3 | TableWireVersion::V4 => Self::TableListV3,
            },
        }
    }

    fn decode(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::PutItem),
            1 => Ok(Self::GetItem),
            2 => Ok(Self::UpdateItem),
            3 => Ok(Self::DeleteItem),
            4 => Ok(Self::Query),
            5 => Ok(Self::Scan),
            6 => Ok(Self::BatchGet),
            7 => Ok(Self::BatchWrite),
            8 => Ok(Self::TransactWrite),
            9 => Ok(Self::PrepareTransact),
            10 => Ok(Self::Ack),
            11 => Ok(Self::VectorQuery),
            12 => Ok(Self::CompactVectors),
            13 => Ok(Self::TableSchema),
            14 => Ok(Self::DirectorySnapshot),
            15 => Ok(Self::PartitionRange),
            16 => Ok(Self::PollCdc),
            17 => Ok(Self::Metrics),
            18 => Ok(Self::HybridQuery),
            19 => Ok(Self::MultiVectorQuery),
            20 => Ok(Self::TableList),
            21 => Ok(Self::TableSchemaV2),
            22 => Ok(Self::TableListV2),
            23 => Ok(Self::TableSchemaV3),
            24 => Ok(Self::TableListV3),
            25 => Ok(Self::PollCdcV4),
            26 => Ok(Self::Decision),
            _ => Err(Error::corruption("unknown table RPC response tag")),
        }
    }
}

struct DecodedPage {
    items: Vec<Item>,
    last_evaluated_key: Option<TableKey>,
    scanned_count: usize,
}

/// Encodes a `TableRpcResponse` using an explicit negotiated [`TableWireVersion`].
pub fn encode_rpc_response_versioned(
    resp: &TableRpcResponse,
    version: TableWireVersion,
) -> Result<Vec<u8>> {
    encode_framed(FrameKind::RpcResponse, |w| {
        w.write_rpc_resp_versioned(resp, version)
    })
}

pub fn decode_rpc_response(bytes: &[u8]) -> Result<TableRpcResponse> {
    decode_framed(bytes, FrameKind::RpcResponse, |r| r.read_rpc_resp(None))
}

/// Decodes a response and requires generation metadata for a V4 CDC poll.
pub fn decode_rpc_response_versioned(
    bytes: &[u8],
    version: TableWireVersion,
) -> Result<TableRpcResponse> {
    decode_framed(bytes, FrameKind::RpcResponse, |r| {
        r.read_rpc_resp(Some(version))
    })
}

impl Writer<'_> {
    pub(crate) fn write_rpc_resp(&mut self, resp: &TableRpcResponse) -> Result<()> {
        self.write_rpc_resp_versioned(resp, TableWireVersion::V4)
    }

    pub(crate) fn write_rpc_resp_versioned(
        &mut self,
        resp: &TableRpcResponse,
        version: TableWireVersion,
    ) -> Result<()> {
        let tag = RespTag::of(resp, version);
        match resp {
            TableRpcResponse::PutItem(r) => self.write_opt_item_resp(tag, r.attributes.as_ref()),
            TableRpcResponse::GetItem(r) => self.write_opt_item_resp(tag, r.item.as_ref()),
            TableRpcResponse::UpdateItem(r) => self.write_opt_item_resp(tag, r.attributes.as_ref()),
            TableRpcResponse::DeleteItem(r) => self.write_opt_item_resp(tag, r.attributes.as_ref()),
            TableRpcResponse::Query(r) => self.write_page_resp(
                tag,
                &r.items,
                r.last_evaluated_key.as_ref(),
                r.scanned_count,
            ),
            TableRpcResponse::Scan(r) => self.write_page_resp(
                tag,
                &r.items,
                r.last_evaluated_key.as_ref(),
                r.scanned_count,
            ),
            TableRpcResponse::BatchGet(r) => self.write_batch_get_resp(r),
            TableRpcResponse::BatchWrite(r) => self.write_batch_write_resp(r),
            TableRpcResponse::TransactWrite(r) => self.write_transact_write_resp(r),
            TableRpcResponse::Decision(r) => {
                self.u8(tag as u8);
                self.write_decision_reply(r)
            }
            TableRpcResponse::PrepareTransact(r) => self.write_prepare_transact_resp(r),
            TableRpcResponse::Ack => {
                self.u8(tag as u8);
                Ok(())
            }
            TableRpcResponse::VectorQuery(r) => self.write_vector_query_resp(r),
            TableRpcResponse::CompactVectors(r) => self.write_compact_vectors_resp(r),
            TableRpcResponse::TableSchema(s) => self.write_validated_schema_resp(s, version),
            TableRpcResponse::DirectorySnapshot(d) => self.write_validated_directory_resp(d),
            TableRpcResponse::PartitionRange(p) => self.write_validated_partition_resp(p),
            TableRpcResponse::PollCdc(r) => self.write_poll_cdc_resp(tag, r),
            TableRpcResponse::Metrics(m) => self.write_metrics_resp(m),
            TableRpcResponse::HybridQuery(r) => {
                self.u8(tag as u8);
                self.write_hybrid_query_resp(r)
            }
            TableRpcResponse::MultiVectorQuery(r) => {
                self.u8(tag as u8);
                self.write_multi_vector_query_resp(r)
            }
            TableRpcResponse::TableList(tables) => {
                self.u8(tag as u8);
                self.vec(tables, |w, s| {
                    s.validate()?;
                    if !version.supports_stream_schema()
                        && (s.schema_version != 0 || s.stream_specification.is_some())
                    {
                        return Err(Error::Conflict(
                            "stream metadata requires table wire version 3".into(),
                        ));
                    }
                    match version {
                        TableWireVersion::V1 => w.write_schema_v1(s),
                        TableWireVersion::V2 => w.write_schema_v2(s),
                        TableWireVersion::V3 | TableWireVersion::V4 => w.write_schema_v3(s),
                    }
                })
            }
        }
    }

    // -- Item & Page responses -----------------------------------------------

    fn write_opt_item_resp(&mut self, tag: RespTag, item: Option<&Item>) -> Result<()> {
        self.u8(tag as u8);
        self.opt(item, Self::write_item)
    }

    fn write_page_resp(
        &mut self,
        tag: RespTag,
        items: &[Item],
        last_evaluated_key: Option<&TableKey>,
        scanned_count: usize,
    ) -> Result<()> {
        self.u8(tag as u8);
        self.vec(items, Self::write_item)?;
        self.opt(last_evaluated_key, Self::write_key)?;
        self.u32(scanned_count as u32);
        Ok(())
    }

    // -- Batch & Transaction responses ---------------------------------------

    fn write_batch_get_resp(&mut self, r: &BatchGetResp) -> Result<()> {
        self.u8(RespTag::BatchGet as u8);
        self.vec(&r.tables, |w, t| {
            w.u64(t.table_id.0);
            w.vec(&t.items, Self::write_item)?;
            w.vec(&t.unprocessed_keys, Self::write_key)
        })
    }

    fn write_batch_write_resp(&mut self, r: &BatchWriteResp) -> Result<()> {
        self.u8(RespTag::BatchWrite as u8);
        self.write_batch_write_tables(&r.unprocessed)
    }

    fn write_transact_write_resp(&mut self, r: &TransactWriteResp) -> Result<()> {
        self.u8(RespTag::TransactWrite as u8);
        self.u64(r.committed_at_ms);
        Ok(())
    }

    fn write_prepare_transact_resp(&mut self, r: &PrepareTransactResp) -> Result<()> {
        self.u8(RespTag::PrepareTransact as u8);
        self.bool(r.prepared);
        Ok(())
    }

    // -- Vector responses ----------------------------------------------------

    fn write_vector_query_resp(&mut self, r: &VectorQueryResp) -> Result<()> {
        self.u8(RespTag::VectorQuery as u8);
        self.vec(&r.hits, |w, hit| {
            w.write_key(&hit.key)?;
            w.opt(hit.item.as_ref(), Self::write_item)?;
            w.f32(hit.score)
        })?;
        self.u32(r.probed_lists as u32);
        Ok(())
    }

    fn write_compact_vectors_resp(&mut self, r: &CompactVectorsResp) -> Result<()> {
        self.u8(RespTag::CompactVectors as u8);
        self.u64(r.compacted_vectors);
        self.u64(r.segment_bytes);
        Ok(())
    }

    // -- Schema & Topology responses -----------------------------------------

    fn write_validated_schema_resp(
        &mut self,
        s: &TableSchema,
        version: TableWireVersion,
    ) -> Result<()> {
        s.validate()?;
        if !version.supports_stream_schema()
            && (s.schema_version != 0 || s.stream_specification.is_some())
        {
            return Err(Error::Conflict(
                "stream metadata requires table wire version 3".into(),
            ));
        }
        match version {
            TableWireVersion::V1 => {
                self.u8(RespTag::TableSchema as u8);
                self.write_schema_v1(s)
            }
            TableWireVersion::V2 => {
                self.u8(RespTag::TableSchemaV2 as u8);
                self.write_schema_v2(s)
            }
            TableWireVersion::V3 | TableWireVersion::V4 => {
                self.u8(RespTag::TableSchemaV3 as u8);
                self.write_schema_v3(s)
            }
        }
    }

    fn write_validated_directory_resp(&mut self, d: &PartitionDirectorySnapshot) -> Result<()> {
        d.validate()?;
        self.u8(RespTag::DirectorySnapshot as u8);
        self.write_directory(d)
    }

    fn write_validated_partition_resp(&mut self, p: &PartitionRange) -> Result<()> {
        p.validate()?;
        self.u8(RespTag::PartitionRange as u8);
        self.write_partition(p)
    }

    // -- CDC & Telemetry responses -------------------------------------------

    fn write_poll_cdc_resp(&mut self, tag: RespTag, r: &PollCdcResp) -> Result<()> {
        self.u8(tag as u8);
        self.write_poll_cdc_body(r, tag == RespTag::PollCdcV4)
    }

    fn write_metrics_resp(&mut self, m: &TableMetricsSnapshot) -> Result<()> {
        self.u8(RespTag::Metrics as u8);
        self.u64(m.table_id.0);
        self.u64(m.item_count);
        self.u64(m.total_bytes);
        self.u64(m.read_ops_total);
        self.u64(m.write_ops_total);
        self.u64(m.vector_queries_total);
        self.u64(m.cdc_events_pending);
        self.u64(m.captured_at_ms);
        Ok(())
    }
}

impl<'a> Reader<'a> {
    pub(crate) fn read_rpc_resp(
        &mut self,
        version: Option<TableWireVersion>,
    ) -> Result<TableRpcResponse> {
        match RespTag::decode(self.u8()?)? {
            RespTag::PutItem => Ok(TableRpcResponse::PutItem(PutItemResp {
                attributes: self.read_opt_item_resp()?,
            })),
            RespTag::GetItem => Ok(TableRpcResponse::GetItem(GetItemResp {
                item: self.read_opt_item_resp()?,
            })),
            RespTag::UpdateItem => Ok(TableRpcResponse::UpdateItem(UpdateItemResp {
                attributes: self.read_opt_item_resp()?,
            })),
            RespTag::DeleteItem => Ok(TableRpcResponse::DeleteItem(DeleteItemResp {
                attributes: self.read_opt_item_resp()?,
            })),
            RespTag::Query => {
                let page = self.read_page_resp(Self::read_query_cursor)?;
                Ok(TableRpcResponse::Query(QueryResp {
                    items: page.items,
                    last_evaluated_key: page.last_evaluated_key,
                    scanned_count: page.scanned_count,
                }))
            }
            RespTag::Scan => {
                let page = self.read_page_resp(Self::read_key)?;
                Ok(TableRpcResponse::Scan(ScanResp {
                    items: page.items,
                    last_evaluated_key: page.last_evaluated_key,
                    scanned_count: page.scanned_count,
                }))
            }
            RespTag::BatchGet => Ok(TableRpcResponse::BatchGet(self.read_batch_get_resp()?)),
            RespTag::BatchWrite => Ok(TableRpcResponse::BatchWrite(self.read_batch_write_resp()?)),
            RespTag::TransactWrite => Ok(TableRpcResponse::TransactWrite(
                self.read_transact_write_resp()?,
            )),
            RespTag::PrepareTransact => Ok(TableRpcResponse::PrepareTransact(
                self.read_prepare_transact_resp()?,
            )),
            RespTag::Decision => self.read_decision_reply().map(TableRpcResponse::Decision),
            RespTag::Ack => Ok(TableRpcResponse::Ack),
            RespTag::VectorQuery => Ok(TableRpcResponse::VectorQuery(
                self.read_vector_query_resp()?,
            )),
            RespTag::CompactVectors => Ok(TableRpcResponse::CompactVectors(
                self.read_compact_vectors_resp()?,
            )),
            RespTag::TableSchema => Ok(TableRpcResponse::TableSchema(Box::new(
                self.read_validated_schema_resp(false)?,
            ))),
            RespTag::TableSchemaV2 => Ok(TableRpcResponse::TableSchema(Box::new(
                self.read_validated_schema_resp(true)?,
            ))),
            RespTag::TableSchemaV3 => {
                let schema = self.read_schema_v3()?;
                schema.validate()?;
                Ok(TableRpcResponse::TableSchema(Box::new(schema)))
            }
            RespTag::DirectorySnapshot => Ok(TableRpcResponse::DirectorySnapshot(
                self.read_validated_directory_resp()?,
            )),
            RespTag::PartitionRange => Ok(TableRpcResponse::PartitionRange(
                self.read_validated_partition_resp()?,
            )),
            RespTag::PollCdc if version == Some(TableWireVersion::V4) => {
                Err(Error::backend_message(
                    "CDC generation metadata unavailable until the table node supports table wire V4",
                ))
            }
            RespTag::PollCdc => Ok(TableRpcResponse::PollCdc(self.read_poll_cdc_body(false)?)),
            RespTag::PollCdcV4 => Ok(TableRpcResponse::PollCdc(self.read_poll_cdc_body(true)?)),
            RespTag::Metrics => Ok(TableRpcResponse::Metrics(self.read_metrics_resp()?)),
            RespTag::HybridQuery => Ok(TableRpcResponse::HybridQuery(
                self.read_hybrid_query_resp()?,
            )),
            RespTag::MultiVectorQuery => Ok(TableRpcResponse::MultiVectorQuery(
                self.read_multi_vector_query_resp()?,
            )),
            RespTag::TableList => Ok(TableRpcResponse::TableList(self.vec(4096, |r| {
                let s = r.read_schema_v1()?;
                s.validate()?;
                Ok(s)
            })?)),
            RespTag::TableListV2 => Ok(TableRpcResponse::TableList(self.vec(4096, |r| {
                let s = r.read_schema_v2()?;
                s.validate()?;
                Ok(s)
            })?)),
            RespTag::TableListV3 => Ok(TableRpcResponse::TableList(self.vec(4096, |r| {
                let s = r.read_schema_v3()?;
                s.validate()?;
                Ok(s)
            })?)),
        }
    }

    // -- Item & Page responses -----------------------------------------------

    fn read_opt_item_resp(&mut self) -> Result<Option<Item>> {
        self.opt(Self::read_item)
    }

    fn read_page_resp(&mut self, cursor: fn(&mut Self) -> Result<TableKey>) -> Result<DecodedPage> {
        Ok(DecodedPage {
            items: self.vec(MAX_QUERY_LIMIT, Self::read_item)?,
            last_evaluated_key: self.opt(cursor)?,
            scanned_count: self.u32()? as usize,
        })
    }

    // -- Batch & Transaction responses ---------------------------------------

    fn read_batch_get_resp(&mut self) -> Result<BatchGetResp> {
        Ok(BatchGetResp {
            tables: self.vec(MAX_BATCH_GET_ITEMS, |r| {
                Ok(BatchGetTableItems {
                    table_id: TableId(r.u64()?),
                    items: r.vec(MAX_BATCH_GET_ITEMS, Self::read_item)?,
                    unprocessed_keys: r.vec(MAX_BATCH_GET_ITEMS, Self::read_key)?,
                })
            })?,
        })
    }

    fn read_batch_write_resp(&mut self) -> Result<BatchWriteResp> {
        Ok(BatchWriteResp {
            unprocessed: self.read_batch_write_tables()?,
        })
    }

    fn read_transact_write_resp(&mut self) -> Result<TransactWriteResp> {
        Ok(TransactWriteResp {
            committed_at_ms: self.u64()?,
        })
    }

    fn read_prepare_transact_resp(&mut self) -> Result<PrepareTransactResp> {
        Ok(PrepareTransactResp {
            prepared: self.bool()?,
        })
    }

    // -- Vector responses ----------------------------------------------------

    fn read_vector_query_resp(&mut self) -> Result<VectorQueryResp> {
        Ok(VectorQueryResp {
            hits: self.vec(MAX_VECTOR_TOP_K, |r| {
                Ok(VectorSearchHit {
                    key: r.read_key()?,
                    item: r.opt(Self::read_item)?,
                    score: r.f32()?,
                })
            })?,
            probed_lists: self.u32()? as usize,
        })
    }

    fn read_compact_vectors_resp(&mut self) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: self.u64()?,
            segment_bytes: self.u64()?,
        })
    }

    // -- Schema & Topology responses -----------------------------------------

    fn read_validated_schema_resp(&mut self, with_incarnation: bool) -> Result<TableSchema> {
        let s = if with_incarnation {
            self.read_schema_v2()?
        } else {
            self.read_schema_v1()?
        };
        s.validate()?;
        Ok(s)
    }

    fn read_validated_directory_resp(&mut self) -> Result<PartitionDirectorySnapshot> {
        let d = self.read_directory()?;
        d.validate()?;
        Ok(d)
    }

    fn read_validated_partition_resp(&mut self) -> Result<PartitionRange> {
        let p = self.read_partition()?;
        p.validate()?;
        Ok(p)
    }

    // -- CDC & Telemetry responses -------------------------------------------

    fn read_metrics_resp(&mut self) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id: TableId(self.u64()?),
            item_count: self.u64()?,
            total_bytes: self.u64()?,
            read_ops_total: self.u64()?,
            write_ops_total: self.u64()?,
            vector_queries_total: self.u64()?,
            cdc_events_pending: self.u64()?,
            captured_at_ms: self.u64()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        shared_ids::ReplicaGroupId,
        table::{
            codec::{
                TABLE_WIRE_MAGIC, TableWireVersion, decode_rpc_response, encode_rpc_response,
                encode_rpc_response_versioned,
            },
            dto::{BatchWriteOp, BatchWriteTableOps, CdcEventKind, TableStreamRecord},
            dto_hybrid::{
                ExecutionPath, HybridQueryResp, HybridScoredItem, MultiVectorQueryResp,
                QueryPlanInfo, ScoredTableItem,
            },
            item::{AttributeValue, KeyScalar},
            partition::PartitionId,
            schema::{
                AttributeType, KeyAttribute, KeySchema, ProvisionedThroughput, StreamGeneration,
                StreamSpecification, StreamViewType,
            },
        },
    };
    use std::collections::{BTreeMap, BTreeSet};

    const RPC_RESP_FRAME_KIND: u8 = 6;

    fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(TABLE_WIRE_MAGIC.len() + 2 + payload.len());
        out.extend_from_slice(TABLE_WIRE_MAGIC);
        out.push(RPC_RESP_FRAME_KIND);
        out.push(tag);
        out.extend_from_slice(payload);
        out
    }

    fn minimal_item() -> Item {
        BTreeMap::from([("k".to_owned(), AttributeValue::Bool(true))])
    }

    fn minimal_key() -> TableKey {
        TableKey {
            pk: KeyScalar::String("a".to_owned()),
            sk: None,
        }
    }

    fn minimal_schema() -> TableSchema {
        TableSchema {
            id: TableId(1),
            name: "tbl".to_owned(),
            ownership: crate::table::TableOwnership::User,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: vec![],
            gsis: vec![],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: ProvisionedThroughput {
                read_capacity_units: 5,
                write_capacity_units: 5,
            },
            created_at_ms: 100,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        }
    }

    fn minimal_partition() -> PartitionRange {
        PartitionRange {
            id: PartitionId(1),
            table_id: TableId(1),
            start_key: vec![],
            end_key: None,
            group_id: ReplicaGroupId([0x11; 16]),
            epoch: 2,
        }
    }

    #[test]
    fn wire_bytes_are_exact_for_primitive_and_composite_responses() {
        // PutItem(None): tag 0, opt=0
        let put_none = TableRpcResponse::PutItem(PutItemResp { attributes: None });
        assert_eq!(encode_rpc_response(&put_none).unwrap(), frame(0, &[0]));
        assert_eq!(decode_rpc_response(&frame(0, &[0])).unwrap(), put_none);

        // GetItem(None): tag 1, opt=0
        let get_none = TableRpcResponse::GetItem(GetItemResp { item: None });
        assert_eq!(encode_rpc_response(&get_none).unwrap(), frame(1, &[0]));
        assert_eq!(decode_rpc_response(&frame(1, &[0])).unwrap(), get_none);

        // UpdateItem(None): tag 2, opt=0
        let upd_none = TableRpcResponse::UpdateItem(UpdateItemResp { attributes: None });
        assert_eq!(encode_rpc_response(&upd_none).unwrap(), frame(2, &[0]));
        assert_eq!(decode_rpc_response(&frame(2, &[0])).unwrap(), upd_none);

        // DeleteItem(None): tag 3, opt=0
        let del_none = TableRpcResponse::DeleteItem(DeleteItemResp { attributes: None });
        assert_eq!(encode_rpc_response(&del_none).unwrap(), frame(3, &[0]));
        assert_eq!(decode_rpc_response(&frame(3, &[0])).unwrap(), del_none);

        // Query(empty, None, scanned=7): tag 4, items_len=0u32, last_key=0, scanned=7u32
        let query_empty = TableRpcResponse::Query(QueryResp {
            items: vec![],
            last_evaluated_key: None,
            scanned_count: 7,
        });
        let query_bytes = frame(4, &[0, 0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(encode_rpc_response(&query_empty).unwrap(), query_bytes);
        assert_eq!(decode_rpc_response(&query_bytes).unwrap(), query_empty);

        // Scan(empty, None, scanned=9): tag 5, items_len=0u32, last_key=0, scanned=9u32
        let scan_empty = TableRpcResponse::Scan(ScanResp {
            items: vec![],
            last_evaluated_key: None,
            scanned_count: 9,
        });
        let scan_bytes = frame(5, &[0, 0, 0, 0, 0, 0, 0, 0, 9]);
        assert_eq!(encode_rpc_response(&scan_empty).unwrap(), scan_bytes);
        assert_eq!(decode_rpc_response(&scan_bytes).unwrap(), scan_empty);

        // BatchGet(empty): tag 6, tables_len=0u32
        let bg_empty = TableRpcResponse::BatchGet(BatchGetResp { tables: vec![] });
        let bg_bytes = frame(6, &[0, 0, 0, 0]);
        assert_eq!(encode_rpc_response(&bg_empty).unwrap(), bg_bytes);
        assert_eq!(decode_rpc_response(&bg_bytes).unwrap(), bg_empty);

        // BatchWrite(empty): tag 7, unprocessed_len=0u32
        let bw_empty = TableRpcResponse::BatchWrite(BatchWriteResp {
            unprocessed: vec![],
        });
        let bw_bytes = frame(7, &[0, 0, 0, 0]);
        assert_eq!(encode_rpc_response(&bw_empty).unwrap(), bw_bytes);
        assert_eq!(decode_rpc_response(&bw_bytes).unwrap(), bw_empty);

        // TransactWrite(0x0102030405060708): tag 8 + big-endian u64
        let tx = TableRpcResponse::TransactWrite(TransactWriteResp {
            committed_at_ms: 0x0102_0304_0506_0708,
        });
        let tx_bytes = frame(8, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(encode_rpc_response(&tx).unwrap(), tx_bytes);
        assert_eq!(decode_rpc_response(&tx_bytes).unwrap(), tx);

        // PrepareTransact(true/false): tag 9 + 1/0
        let prep_t = TableRpcResponse::PrepareTransact(PrepareTransactResp { prepared: true });
        let prep_f = TableRpcResponse::PrepareTransact(PrepareTransactResp { prepared: false });
        assert_eq!(encode_rpc_response(&prep_t).unwrap(), frame(9, &[1]));
        assert_eq!(encode_rpc_response(&prep_f).unwrap(), frame(9, &[0]));
        assert_eq!(decode_rpc_response(&frame(9, &[1])).unwrap(), prep_t);
        assert_eq!(decode_rpc_response(&frame(9, &[0])).unwrap(), prep_f);

        // Ack: tag 10, no payload
        assert_eq!(
            encode_rpc_response(&TableRpcResponse::Ack).unwrap(),
            frame(10, &[])
        );
        assert_eq!(
            decode_rpc_response(&frame(10, &[])).unwrap(),
            TableRpcResponse::Ack
        );

        // VectorQuery(empty, probed=12): tag 11, hits_len=0u32, probed_lists=12u32
        let vq = TableRpcResponse::VectorQuery(VectorQueryResp {
            hits: vec![],
            probed_lists: 12,
        });
        let vq_bytes = frame(11, &[0, 0, 0, 0, 0, 0, 0, 12]);
        assert_eq!(encode_rpc_response(&vq).unwrap(), vq_bytes);
        assert_eq!(decode_rpc_response(&vq_bytes).unwrap(), vq);

        // CompactVectors(3, 4096): tag 12 + u64(3) + u64(4096)
        let cv = TableRpcResponse::CompactVectors(CompactVectorsResp {
            compacted_vectors: 3,
            segment_bytes: 4096,
        });
        let cv_bytes = frame(12, &[0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 16, 0]);
        assert_eq!(encode_rpc_response(&cv).unwrap(), cv_bytes);
        assert_eq!(decode_rpc_response(&cv_bytes).unwrap(), cv);

        // V4 PollCdc(empty, hwm=42): tag 25, records_len=0u32, hwm=42u64, generations_len=0u32
        let cdc_empty = TableRpcResponse::PollCdc(PollCdcResp {
            records: vec![],
            high_watermark: 42,
            stream_generations: vec![],
        });
        let cdc_bytes = frame(25, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 0]);
        assert_eq!(encode_rpc_response(&cdc_empty).unwrap(), cdc_bytes);
        assert_eq!(decode_rpc_response(&cdc_bytes).unwrap(), cdc_empty);

        // Metrics: tag 17 + 8 big-endian u64s
        let metrics = TableRpcResponse::Metrics(TableMetricsSnapshot {
            table_id: TableId(1),
            item_count: 2,
            total_bytes: 3,
            read_ops_total: 4,
            write_ops_total: 5,
            vector_queries_total: 6,
            cdc_events_pending: 7,
            captured_at_ms: 8,
        });
        let mut metrics_payload = Vec::with_capacity(64);
        for v in 1u64..=8 {
            metrics_payload.extend_from_slice(&v.to_be_bytes());
        }
        let metrics_bytes = frame(17, &metrics_payload);
        assert_eq!(encode_rpc_response(&metrics).unwrap(), metrics_bytes);
        assert_eq!(decode_rpc_response(&metrics_bytes).unwrap(), metrics);
    }

    #[test]
    fn all_response_variants_and_versioned_tags_roundtrip_deterministically() {
        let item = minimal_item();
        let key = minimal_key();
        let schema = minimal_schema();
        let mut v3_schema = schema.clone();
        v3_schema.schema_version = 1;
        v3_schema.stream_specification = Some(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewAndOldImages),
            label_ms: 1_700_000_000_000,
        });
        let part = minimal_partition();
        let dir = PartitionDirectorySnapshot {
            table_id: TableId(1),
            epoch: 2,
            partitions: vec![part.clone()],
        };
        let cdc_records = [
            CdcEventKind::Insert,
            CdcEventKind::Modify,
            CdcEventKind::Remove,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, kind)| TableStreamRecord {
            table_id: TableId(1),
            partition_id: PartitionId(1),
            sequence: i as u64 + 1,
            timestamp_ms: 1_700_000_000_000 + i as u64,
            kind,
            key: key.clone(),
            old_image: (kind != CdcEventKind::Insert).then(|| item.clone()),
            new_image: (kind != CdcEventKind::Remove).then(|| item.clone()),
        })
        .collect();

        let cases: Vec<(u8, TableRpcResponse)> = vec![
            (
                0,
                TableRpcResponse::PutItem(PutItemResp {
                    attributes: Some(item.clone()),
                }),
            ),
            (
                1,
                TableRpcResponse::GetItem(GetItemResp {
                    item: Some(item.clone()),
                }),
            ),
            (
                2,
                TableRpcResponse::UpdateItem(UpdateItemResp {
                    attributes: Some(item.clone()),
                }),
            ),
            (
                3,
                TableRpcResponse::DeleteItem(DeleteItemResp {
                    attributes: Some(item.clone()),
                }),
            ),
            (
                4,
                TableRpcResponse::Query(QueryResp {
                    items: vec![item.clone()],
                    last_evaluated_key: Some(key.clone()),
                    scanned_count: 2,
                }),
            ),
            (
                5,
                TableRpcResponse::Scan(ScanResp {
                    items: vec![item.clone()],
                    last_evaluated_key: Some(key.clone()),
                    scanned_count: 4,
                }),
            ),
            (
                6,
                TableRpcResponse::BatchGet(BatchGetResp {
                    tables: vec![BatchGetTableItems {
                        table_id: TableId(1),
                        items: vec![item.clone()],
                        unprocessed_keys: vec![key.clone()],
                    }],
                }),
            ),
            (
                7,
                TableRpcResponse::BatchWrite(BatchWriteResp {
                    unprocessed: vec![BatchWriteTableOps {
                        table_id: TableId(1),
                        ops: vec![
                            BatchWriteOp::Put(item.clone()),
                            BatchWriteOp::Delete(key.clone()),
                        ],
                    }],
                }),
            ),
            (
                8,
                TableRpcResponse::TransactWrite(TransactWriteResp {
                    committed_at_ms: 99,
                }),
            ),
            (
                9,
                TableRpcResponse::PrepareTransact(PrepareTransactResp { prepared: true }),
            ),
            (10, TableRpcResponse::Ack),
            (
                11,
                TableRpcResponse::VectorQuery(VectorQueryResp {
                    hits: vec![VectorSearchHit {
                        key: key.clone(),
                        item: Some(item.clone()),
                        score: 0.75,
                    }],
                    probed_lists: 4,
                }),
            ),
            (
                12,
                TableRpcResponse::CompactVectors(CompactVectorsResp {
                    compacted_vectors: 10,
                    segment_bytes: 2048,
                }),
            ),
            (
                23,
                TableRpcResponse::TableSchema(Box::new(v3_schema.clone())),
            ),
            (14, TableRpcResponse::DirectorySnapshot(dir)),
            (15, TableRpcResponse::PartitionRange(part)),
            (
                25,
                TableRpcResponse::PollCdc(PollCdcResp {
                    records: cdc_records,
                    high_watermark: 3,
                    stream_generations: vec![],
                }),
            ),
            (
                17,
                TableRpcResponse::Metrics(TableMetricsSnapshot {
                    table_id: TableId(1),
                    item_count: 10,
                    total_bytes: 1024,
                    read_ops_total: 20,
                    write_ops_total: 5,
                    vector_queries_total: 2,
                    cdc_events_pending: 1,
                    captured_at_ms: 1_700_000_000_000,
                }),
            ),
            (
                18,
                TableRpcResponse::HybridQuery(HybridQueryResp {
                    items: vec![HybridScoredItem {
                        key: key.clone(),
                        item: Some(item.clone()),
                        score: 0.5,
                        dense_rank: Some(1),
                        sparse_rank: None,
                    }],
                    plan: Some(QueryPlanInfo {
                        execution_path: ExecutionPath::HybridRrf,
                        estimated_candidates: 16,
                        selectivity_bps: 500,
                    }),
                }),
            ),
            (
                19,
                TableRpcResponse::MultiVectorQuery(MultiVectorQueryResp {
                    items: vec![ScoredTableItem {
                        key,
                        item: Some(item),
                        score: 1.25,
                    }],
                    plan: Some(QueryPlanInfo {
                        execution_path: ExecutionPath::MultiVectorMaxSim,
                        estimated_candidates: 8,
                        selectivity_bps: 1000,
                    }),
                }),
            ),
            (24, TableRpcResponse::TableList(vec![v3_schema.clone()])),
            (
                26,
                TableRpcResponse::Decision(crate::table::decision::DecisionReply::Absent),
            ),
        ];

        let mut seen_tags = BTreeSet::new();
        for (expected_tag, resp) in cases {
            assert!(seen_tags.insert(expected_tag));
            let encoded = encode_rpc_response(&resp).unwrap();
            assert_eq!(&encoded[..6], TABLE_WIRE_MAGIC);
            assert_eq!(encoded[6], RPC_RESP_FRAME_KIND);
            assert_eq!(encoded[7], expected_tag);
            let decoded = decode_rpc_response(&encoded).unwrap();
            assert_eq!(decoded, resp);
            // Re-encoding the decoded value must produce byte-identical output.
            assert_eq!(encode_rpc_response(&decoded).unwrap(), encoded);
        }

        // Cover every versioned schema/list and CDC wire tag.
        let versioned_cases: Vec<(TableWireVersion, u8, TableRpcResponse)> = vec![
            (
                TableWireVersion::V1,
                13,
                TableRpcResponse::TableSchema(Box::new(schema.clone())),
            ),
            (
                TableWireVersion::V1,
                20,
                TableRpcResponse::TableList(vec![schema.clone()]),
            ),
            (
                TableWireVersion::V2,
                21,
                TableRpcResponse::TableSchema(Box::new(schema.clone())),
            ),
            (
                TableWireVersion::V2,
                22,
                TableRpcResponse::TableList(vec![schema]),
            ),
            (
                TableWireVersion::V3,
                23,
                TableRpcResponse::TableSchema(Box::new(v3_schema.clone())),
            ),
            (
                TableWireVersion::V3,
                24,
                TableRpcResponse::TableList(vec![v3_schema]),
            ),
            (
                TableWireVersion::V3,
                16,
                TableRpcResponse::PollCdc(PollCdcResp {
                    records: vec![],
                    high_watermark: 9,
                    stream_generations: vec![],
                }),
            ),
            (
                TableWireVersion::V4,
                25,
                TableRpcResponse::PollCdc(PollCdcResp {
                    records: vec![],
                    high_watermark: 9,
                    stream_generations: vec![
                        StreamGeneration {
                            label_ms: 1_700_000_000_001,
                            view_type: StreamViewType::OldImage,
                            enabled: false,
                            activation_seq: 1,
                            closure_seq: Some(4),
                        },
                        StreamGeneration {
                            label_ms: 1_700_000_000_002,
                            view_type: StreamViewType::NewAndOldImages,
                            enabled: true,
                            activation_seq: 7,
                            closure_seq: None,
                        },
                    ],
                }),
            ),
        ];
        for (version, expected_tag, resp) in versioned_cases {
            seen_tags.insert(expected_tag);
            let encoded = encode_rpc_response_versioned(&resp, version).unwrap();
            assert_eq!(&encoded[..6], TABLE_WIRE_MAGIC);
            assert_eq!(encoded[6], RPC_RESP_FRAME_KIND);
            assert_eq!(encoded[7], expected_tag);
            let decoded = decode_rpc_response(&encoded).unwrap();
            assert_eq!(decoded, resp);
            assert_eq!(
                encode_rpc_response_versioned(&decoded, version).unwrap(),
                encoded
            );
        }

        let valid_tags: BTreeSet<u8> = (0u8..=u8::MAX)
            .filter(|&tag| RespTag::decode(tag).is_ok())
            .collect();
        assert_eq!(seen_tags, valid_tags);
    }

    #[test]
    fn corrupt_response_tags_and_cdc_kinds_are_rejected() {
        assert!(decode_rpc_response(&frame(26, &[])).is_err());
        assert!(decode_rpc_response(&frame(26, &[4])).is_err());
        assert!(decode_rpc_response(&frame(27, &[])).is_err());
        assert!(decode_rpc_response(&frame(255, &[])).is_err());
        assert!(decode_rpc_response(&frame(9, &[2])).is_err());
        assert!(decode_rpc_response(&frame(10, &[0])).is_err());

        // PollCdc with 1 record whose CdcEventKind tag is invalid (3).
        let mut bad_cdc = Vec::new();
        bad_cdc.extend_from_slice(&1u32.to_be_bytes()); // records.len() = 1
        bad_cdc.extend_from_slice(&1u64.to_be_bytes()); // table_id
        bad_cdc.extend_from_slice(&1u64.to_be_bytes()); // partition_id
        bad_cdc.extend_from_slice(&1u64.to_be_bytes()); // sequence
        bad_cdc.extend_from_slice(&1u64.to_be_bytes()); // timestamp_ms
        bad_cdc.push(3); // invalid CdcEventKind tag
        assert!(decode_rpc_response(&frame(16, &bad_cdc)).is_err());
    }
}
