//! Binary wire encoder and decoder for `TableRpcResponse`.

use super::{FrameKind, Reader, Writer, decode_framed};
use crate::table::{
    decision::DecisionReply,
    dto::{
        BatchGetResp, BatchGetTableItems, BatchWriteResp, CompactVectorsResp, MAX_BATCH_GET_ITEMS,
        MAX_VECTOR_TOP_K, PollCdcResp, PrepareTransactResp, TableMetricsSnapshot,
        TransactWriteResp, VectorQueryResp, VectorSearchHit,
    },
    dto_hybrid::{HybridQueryResp, MultiVectorQueryResp},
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
use serde::{Deserialize, Serialize};

// Declaration order is Serde order. The explicit V4 tags leave 13, 16 and 20–22 reserved.
// Ack has no payload and extracts as ().
macro_rules! table_responses {
    ($w:ident, $r:ident; $( $tag:literal => $variant:ident $(($value:ident: $ty:ty) {
        $write:expr, $read:expr
    })?; )*) => {
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub enum TableRpcResponse {
            $( $variant $(($ty))?, )*
        }

        impl Writer<'_> {
            pub(crate) fn write_rpc_resp(&mut self, resp: &TableRpcResponse) -> Result<()> {
                let $w = self;
                match resp {
                    $( TableRpcResponse::$variant $(($value))? => {
                        $w.u8($tag);
                        $( $write?; )?
                        Ok(())
                    } )*
                }
            }
        }

        impl Reader<'_> {
            pub(crate) fn read_rpc_resp(&mut self) -> Result<TableRpcResponse> {
                let $r = self;
                match $r.u8()? {
                    $( $tag => Ok(TableRpcResponse::$variant $(($read?))?), )*
                    _ => Err(Error::corruption("unknown table RPC response tag")),
                }
            }
        }

        $(
            impl TryFrom<TableRpcResponse> for table_responses!(@payload $($ty)?) {
                type Error = Error;

                fn try_from(response: TableRpcResponse) -> Result<Self> {
                    match response {
                        TableRpcResponse::$variant $(($value))? => Ok(($($value)?)),
                        _ => Err(Error::corruption("unexpected table RPC response variant")),
                    }
                }
            }
        )*
    };
    (@payload $ty:ty) => { $ty };
    (@payload) => { () };
}

table_responses! {
    w, r;
    26 => Decision(value: DecisionReply) {
        w.write_decision_reply(value),
        r.read_decision_reply()
    };
    0 => PutItem(value: PutItemResp) {
        w.write_opt_item_resp(value.attributes.as_ref()),
        r.read_opt_item_resp().map(|attributes| PutItemResp { attributes })
    };
    1 => GetItem(value: GetItemResp) {
        w.write_opt_item_resp(value.item.as_ref()),
        r.read_opt_item_resp().map(|item| GetItemResp { item })
    };
    2 => UpdateItem(value: UpdateItemResp) {
        w.write_opt_item_resp(value.attributes.as_ref()),
        r.read_opt_item_resp().map(|attributes| UpdateItemResp { attributes })
    };
    3 => DeleteItem(value: DeleteItemResp) {
        w.write_opt_item_resp(value.attributes.as_ref()),
        r.read_opt_item_resp().map(|attributes| DeleteItemResp { attributes })
    };
    4 => Query(value: QueryResp) {
        w.write_page_resp(&value.items, value.last_evaluated_key.as_ref(), value.scanned_count),
        r.read_page_resp(Self::read_query_cursor).map(|page| QueryResp {
            items: page.items,
            last_evaluated_key: page.last_evaluated_key,
            scanned_count: page.scanned_count,
        })
    };
    5 => Scan(value: ScanResp) {
        w.write_page_resp(&value.items, value.last_evaluated_key.as_ref(), value.scanned_count),
        r.read_page_resp(Self::read_key).map(|page| ScanResp {
            items: page.items,
            last_evaluated_key: page.last_evaluated_key,
            scanned_count: page.scanned_count,
        })
    };
    6 => BatchGet(value: BatchGetResp) {
        w.write_batch_get_resp(value),
        r.read_batch_get_resp()
    };
    7 => BatchWrite(value: BatchWriteResp) {
        w.write_batch_write_resp(value),
        r.read_batch_write_resp()
    };
    8 => TransactWrite(value: TransactWriteResp) {
        w.write_transact_write_resp(value),
        r.read_transact_write_resp()
    };
    9 => PrepareTransact(value: PrepareTransactResp) {
        w.write_prepare_transact_resp(value),
        r.read_prepare_transact_resp()
    };
    10 => Ack;
    11 => VectorQuery(value: VectorQueryResp) {
        w.write_vector_query_resp(value),
        r.read_vector_query_resp()
    };
    12 => CompactVectors(value: CompactVectorsResp) {
        w.write_compact_vectors_resp(value),
        r.read_compact_vectors_resp()
    };
    23 => TableSchema(value: Box<TableSchema>) {
        w.write_validated_schema_resp(value),
        r.read_validated_schema_resp().map(Box::new)
    };
    14 => DirectorySnapshot(value: PartitionDirectorySnapshot) {
        w.write_validated_directory_resp(value),
        r.read_validated_directory_resp()
    };
    15 => PartitionRange(value: PartitionRange) {
        w.write_validated_partition_resp(value),
        r.read_validated_partition_resp()
    };
    25 => PollCdc(value: PollCdcResp) {
        w.write_poll_cdc_body(value),
        r.read_poll_cdc_body()
    };
    17 => Metrics(value: TableMetricsSnapshot) {
        w.write_metrics_resp(value),
        r.read_metrics_resp()
    };
    18 => HybridQuery(value: HybridQueryResp) {
        w.write_hybrid_query_resp(value),
        r.read_hybrid_query_resp()
    };
    19 => MultiVectorQuery(value: MultiVectorQueryResp) {
        w.write_multi_vector_query_resp(value),
        r.read_multi_vector_query_resp()
    };
    24 => TableList(value: Vec<TableSchema>) {
        w.vec(value, Self::write_validated_schema_resp),
        r.vec(4096, Self::read_validated_schema_resp)
    };
}

struct DecodedPage {
    items: Vec<Item>,
    last_evaluated_key: Option<TableKey>,
    scanned_count: usize,
}

pub fn decode_rpc_response(bytes: &[u8]) -> Result<TableRpcResponse> {
    decode_framed(bytes, FrameKind::RpcResponse, |r| r.read_rpc_resp())
}

impl Writer<'_> {
    // -- Item & Page responses -----------------------------------------------

    fn write_opt_item_resp(&mut self, item: Option<&Item>) -> Result<()> {
        self.opt(item, Self::write_item)
    }

    fn write_page_resp(
        &mut self,
        items: &[Item],
        last_evaluated_key: Option<&TableKey>,
        scanned_count: usize,
    ) -> Result<()> {
        self.vec(items, Self::write_item)?;
        self.opt(last_evaluated_key, Self::write_key)?;
        self.u32(scanned_count as u32);
        Ok(())
    }

    // -- Batch & Transaction responses ---------------------------------------

    fn write_batch_get_resp(&mut self, r: &BatchGetResp) -> Result<()> {
        self.vec(&r.tables, |w, t| {
            w.u64(t.table_id.0);
            w.vec(&t.items, Self::write_item)?;
            w.vec(&t.unprocessed_keys, Self::write_key)
        })
    }

    fn write_batch_write_resp(&mut self, r: &BatchWriteResp) -> Result<()> {
        self.write_batch_write_tables(&r.unprocessed)
    }

    fn write_transact_write_resp(&mut self, r: &TransactWriteResp) -> Result<()> {
        self.u64(r.committed_at_ms);
        Ok(())
    }

    fn write_prepare_transact_resp(&mut self, r: &PrepareTransactResp) -> Result<()> {
        self.bool(r.prepared);
        Ok(())
    }

    // -- Vector responses ----------------------------------------------------

    fn write_vector_query_resp(&mut self, r: &VectorQueryResp) -> Result<()> {
        self.vec(&r.hits, |w, hit| {
            w.write_key(&hit.key)?;
            w.opt(hit.item.as_ref(), Self::write_item)?;
            w.f32(hit.score)
        })?;
        self.u32(r.probed_lists as u32);
        Ok(())
    }

    fn write_compact_vectors_resp(&mut self, r: &CompactVectorsResp) -> Result<()> {
        self.u64(r.compacted_vectors);
        self.u64(r.segment_bytes);
        Ok(())
    }

    // -- Schema & Topology responses -----------------------------------------

    fn write_validated_schema_resp(&mut self, s: &TableSchema) -> Result<()> {
        s.validate()?;
        self.write_schema(s)
    }

    fn write_validated_directory_resp(&mut self, d: &PartitionDirectorySnapshot) -> Result<()> {
        d.validate()?;
        self.write_directory(d)
    }

    fn write_validated_partition_resp(&mut self, p: &PartitionRange) -> Result<()> {
        p.validate()?;
        self.write_partition(p)
    }

    // -- CDC & Telemetry responses -------------------------------------------

    fn write_metrics_resp(&mut self, m: &TableMetricsSnapshot) -> Result<()> {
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

    fn read_validated_schema_resp(&mut self) -> Result<TableSchema> {
        let schema = self.read_schema()?;
        schema.validate()?;
        Ok(schema)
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
            codec::{TABLE_WIRE_MAGIC, decode_rpc_response, encode_rpc_response},
            dto::{BatchWriteOp, BatchWriteTableOps, CdcEventKind, PollCdcResp, TableStreamRecord},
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
    fn all_response_variants_and_tags_roundtrip_deterministically() {
        let item = minimal_item();
        let key = minimal_key();
        let mut schema = minimal_schema();
        schema.incarnation = 42;
        schema.schema_version = 1;
        schema.stream_specification = Some(StreamSpecification {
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
            (23, TableRpcResponse::TableSchema(Box::new(schema.clone()))),
            (14, TableRpcResponse::DirectorySnapshot(dir)),
            (15, TableRpcResponse::PartitionRange(part)),
            (
                25,
                TableRpcResponse::PollCdc(PollCdcResp {
                    records: cdc_records,
                    high_watermark: 3,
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
            (24, TableRpcResponse::TableList(vec![schema.clone()])),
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
            assert_eq!(
                crate::table::encode_platform_rpc_response(&resp).unwrap(),
                encoded
            );
            assert_eq!(
                crate::table::decode_platform_rpc_response(&encoded).unwrap(),
                resp
            );
            let decoded = decode_rpc_response(&encoded).unwrap();
            assert_eq!(decoded, resp);
            // Re-encoding the decoded value must produce byte-identical output.
            assert_eq!(encode_rpc_response(&decoded).unwrap(), encoded);
        }

        for tag in (0..=u8::MAX).filter(|tag| !seen_tags.contains(tag)) {
            assert!(matches!(decode_rpc_response(&frame(tag, &[])),
                Err(Error::Corruption(message)) if message == "unknown table RPC response tag"));
        }
    }

    #[test]
    fn extraction_rejects_other_valid_replies() {
        let put = TableRpcResponse::PutItem(PutItemResp { attributes: None });
        assert!(matches!(
            GetItemResp::try_from(put.clone()),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(<()>::try_from(put), Err(Error::Corruption(_))));
        assert!(matches!(
            PutItemResp::try_from(TableRpcResponse::Ack),
            Err(Error::Corruption(_))
        ));
    }

    #[test]
    fn original_v4_schema_list_and_generation_frames() {
        // Captured before removing negotiation. The list contains the same schema.
        let schema: &[u8] = &[
            71, 74, 84, 66, 48, 49, 6, 23, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 3, 116, 98, 108, 0, 0,
            0, 0, 2, 112, 107, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 100,
            0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 3, 0, 0, 1, 139, 207, 229,
            104, 0,
        ];
        let list = [b"GJTB01\x06\x18\0\0\0\x01".as_slice(), &schema[8..]].concat();
        let generations: &[u8] = &[
            71, 74, 84, 66, 48, 49, 6, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 2, 0, 0, 1,
            139, 207, 229, 104, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0,
            1, 139, 207, 229, 104, 2, 3, 1, 0, 0, 0, 0, 0, 0, 0, 7, 0,
        ];
        for bytes in [schema, &list, generations] {
            let response = decode_rpc_response(bytes).unwrap();
            assert_eq!(encode_rpc_response(&response).unwrap(), bytes);
            assert_eq!(
                crate::table::decode_platform_rpc_response(bytes).unwrap(),
                response
            );
            assert_eq!(
                crate::table::encode_platform_rpc_response(&response).unwrap(),
                bytes
            );
        }
        let TableRpcResponse::TableSchema(s) = decode_rpc_response(schema).unwrap() else {
            panic!("expected a schema response")
        };
        assert_eq!((s.incarnation, s.schema_version), (42, 1));
        assert_eq!(s.stream_specification.unwrap().label_ms, 1_700_000_000_000);
        let TableRpcResponse::PollCdc(poll) = decode_rpc_response(generations).unwrap() else {
            panic!("expected a CDC response")
        };
        assert_eq!(poll.high_watermark, 9);
        assert_eq!(poll.stream_generations[0].closure_seq, Some(4));
        assert_eq!(poll.stream_generations[1].activation_seq, 7);
        for bytes in [
            frame(16, &[0; 12]),
            frame(25, &[0; 12]),
            generations[..generations.len() - 1].to_vec(),
        ] {
            assert!(decode_rpc_response(&bytes).is_err());
            assert!(crate::table::decode_platform_rpc_response(&bytes).is_err());
        }
    }

    #[test]
    fn response_frame_limits_are_distinct() {
        use crate::table::{
            MAX_PLATFORM_WIRE_FRAME_BYTES, MAX_WIRE_FRAME_BYTES, decode_platform_rpc_response,
        };

        let mut padded_ack = frame(10, &[]);
        padded_ack.resize(MAX_WIRE_FRAME_BYTES + 1, 0);
        assert!(matches!(decode_rpc_response(&padded_ack),
            Err(Error::Corruption(message)) if message == "invalid table wire frame size"));
        assert!(matches!(decode_platform_rpc_response(&padded_ack),
            Err(Error::Corruption(message)) if message == "trailing bytes in table wire frame"));
        padded_ack.resize(MAX_PLATFORM_WIRE_FRAME_BYTES + 1, 0);
        assert!(matches!(decode_platform_rpc_response(&padded_ack),
            Err(Error::Corruption(message)) if message == "invalid table wire frame size"));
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
        assert!(decode_rpc_response(&frame(25, &bad_cdc)).is_err());
    }
}
