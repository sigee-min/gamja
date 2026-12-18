//! Binary `:7000` client for `TablePort`, `VectorSearchPort`, `StreamConsumerPort`,
//! `PartitionDirectoryPort`, and `TableSplitPort` (`/v1/table/*`).

use super::{ClientConfig, Connection};
use crate::{server::TableSplitPort, wire::table as table_wire};
use contracts::table::decision::{DecisionPort, DecisionReply, DecisionRequest};
use contracts::table::kv_branch::{Binding, KvBranchPort, Operation, Read, Selector};
use contracts::table::{
    BatchGetReq, BatchGetResp, BatchGetTableKeys, CompactVectorsReq, CompactVectorsResp,
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, MAX_PLATFORM_WIRE_FRAME_BYTES,
    MAX_WIRE_FRAME_BYTES, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
    PlatformTableEnsurePort, StreamConsumerPort, TableDdlPort, TableId, TableName, TablePort,
    TableRpcOp, TableRpcRequest, TableRpcResponse, TableScanPort, TableSchema, TableSchemaUpdate,
    TableSpec, TransactWriteReq, VectorSearchPort, decode_ensure_platform_tables_reply,
    decode_platform_rpc_response, decode_rpc_response, encode_ensure_platform_tables_request,
    encode_rpc_request, encode_rpc_request_fenced,
};
use model::{Error, Result};
use std::sync::Arc;

/// Synchronous binary client for `:7000` `/v1/table/{op,admin,split}` and
/// `/v1/platform-table/{rpc,ensure}` endpoints.
#[derive(Clone)]
pub struct TableClient {
    connection: Connection,
    is_platform: bool,
    split_primary: Option<table_wire::SplitPrimary>,
    schema_fences: Arc<[(TableId, u64)]>,
}

impl TableClient {
    pub fn call_branch_table(
        &self,
        req: contracts::table::BranchTableRpcReqRef<'_>,
    ) -> Result<contracts::table::BranchTableRpcResp> {
        crate::BranchTableClient::from_connection(self.connection.clone()).call(req)
    }

    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub fn platform_with_config(config: ClientConfig) -> Result<Self> {
        Ok(Self::with_config(config)?.with_platform())
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<pki::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer(config, tls)?))
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            connection,
            is_platform: false,
            split_primary: None,
            schema_fences: Arc::from([]),
        }
    }

    fn with_fences(&self, fences: &[(TableId, u64)]) -> Self {
        let mut cloned = self.clone();
        cloned.schema_fences = Arc::from(fences);
        cloned
    }

    /// Route `TablePort` / `PartitionDirectoryPort` calls exclusively through `QosTier::P0`
    /// `/v1/platform-table/rpc` with `16 MiB` item framing.
    pub fn with_platform(mut self) -> Self {
        self.is_platform = true;
        self
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        self.connection.shares_transport(&other.connection)
    }

    fn call_rpc_encoded<T: TryFrom<TableRpcResponse, Error = Error>, R>(
        &self,
        req: &R,
        response_cap: Option<usize>,
        encode: impl FnOnce(&R) -> Result<Vec<u8>>,
    ) -> Result<T> {
        let (path, cap, decode) = if self.is_platform {
            (
                table_wire::PATH_PLATFORM_RPC,
                MAX_PLATFORM_WIRE_FRAME_BYTES,
                decode_platform_rpc_response as fn(&[u8]) -> Result<TableRpcResponse>,
            )
        } else {
            (
                table_wire::PATH_OP,
                MAX_WIRE_FRAME_BYTES,
                decode_rpc_response as fn(&[u8]) -> Result<TableRpcResponse>,
            )
        };
        let limit = response_cap.map_or(cap, |grant| cap.min(grant));
        self.connection
            .call_binary(path, req, limit, encode, decode)?
            .try_into()
    }

    fn call_rpc_op<Op: TableRpcOp>(
        &self,
        req: &Op,
        response_cap: Option<usize>,
    ) -> Result<Op::Resp> {
        self.call_rpc_encoded(req, response_cap, |r| {
            r.encode_rpc_frame(&self.schema_fences, self.is_platform)
        })
    }

    fn call_op<T: TryFrom<TableRpcResponse, Error = Error>>(
        &self,
        req: &TableRpcRequest,
    ) -> Result<T> {
        let response_cap = match req {
            TableRpcRequest::BatchGet(batch) => batch.page_bytes.map(|grant| grant as usize),
            _ => None,
        };
        self.call_rpc_encoded(req, response_cap, |r| {
            encode_rpc_request_fenced(r, &self.schema_fences, self.is_platform)
        })
    }

    /// Pin split RPCs to the observed primary without modifying the pooled connection.
    pub fn with_split_primary(
        mut self,
        group: contracts::replication::ReplicaGroupId,
        leader: contracts::replication::ReplicaId,
        term: contracts::replication::AuthorityTerm,
    ) -> Self {
        self.split_primary = Some(table_wire::SplitPrimary {
            group,
            leader,
            term,
        });
        self
    }

    fn call_split(
        &self,
        req: &table_wire::TableSplitRequest,
    ) -> Result<table_wire::TableSplitResponse> {
        let limit = (self.connection.max_stream_bytes())
            .min(table_wire::MAX_SPLIT_FRAME_BYTES as u64) as usize;
        self.connection.call_binary(
            table_wire::PATH_SPLIT,
            req,
            limit,
            |r| table_wire::encode_split_request(r, self.split_primary),
            table_wire::decode_split_response,
        )
    }

    fn kv_call(&self, operation: Operation, body: Option<TableRpcRequest>) -> Result<Vec<u8>> {
        if !self.is_platform {
            return Err(Error::Unauthorized);
        }
        self.connection.raw_binary(
            table_wire::PATH_PLATFORM_RPC,
            operation.encode(body)?,
            MAX_PLATFORM_WIRE_FRAME_BYTES,
        )
    }
}

fn unexpected_resp() -> Error {
    Error::Corruption("unexpected table RPC response variant".into())
}

// Derive zero-clone straight-through port methods directly from `contracts::for_each_table_op!`.
macro_rules! table_client_port_method {
    (batch_get, ref, $req_ty:ty, $resp_ty:ty) => {
        fn batch_get(&self, req: &$req_ty) -> Result<$resp_ty> {
            self.call_rpc_op(req, req.page_bytes.map(|grant| grant as usize))
        }
    };
    ($method:ident, ref, $req_ty:ty, $resp_ty:ty) => {
        fn $method(&self, req: &$req_ty) -> Result<$resp_ty> {
            self.call_rpc_op(req, None)
        }
    };
    ($method:ident, copy, $req_ty:ty, $resp_ty:ty) => {
        fn $method(&self, req: &$req_ty) -> Result<$resp_ty> {
            self.call_rpc_op(req, None)
        }
    };
    ($method:ident, val, $req_ty:ty, $resp_ty:ty) => {
        fn $method(&self, req: $req_ty) -> Result<$resp_ty> {
            self.call_rpc_op(&req, None)
        }
    };
    (@ret $ty:ty) => {
        $ty
    };
    (@ret) => {
        ()
    };
}

macro_rules! filter_client_port {
    ($target:ident; $(
        $req_tag:literal => $req_var:ident($req_ty:ty)
        $( => resp $resp_tag:literal => $resp_var:ident $(($resp_ty:ty))? )?
        | $tgt:ident, $port:ident::$method:ident($mode:ident), $kind:ident;
    )*) => {
        $( filter_client_port!(@one $target, $port; $method, $mode, $req_ty, table_client_port_method!(@ret $($($resp_ty)?)?)); )*
    };
    (@one table, table; $m:ident, $mode:ident, $rt:ty, $pt:ty) => { table_client_port_method!($m, $mode, $rt, $pt); };
    (@one scan, scan; $m:ident, $mode:ident, $rt:ty, $pt:ty) => { table_client_port_method!($m, $mode, $rt, $pt); };
    (@one vector, vector; $m:ident, $mode:ident, $rt:ty, $pt:ty) => { table_client_port_method!($m, $mode, $rt, $pt); };
    (@one stream, stream; $m:ident, $mode:ident, $rt:ty, $pt:ty) => { table_client_port_method!($m, $mode, $rt, $pt); };
    (@one $a:ident, $b:ident; $m:ident, $mode:ident, $rt:ty, $pt:ty) => {};
}

macro_rules! impl_table_client_ports {
    ($(
        $req_tag:literal => $req_var:ident($req_ty:ty)
        $( => resp $resp_tag:literal => $resp_var:ident $(($resp_ty:ty))? )?
        | $tgt:ident, $port:ident::$method:ident($mode:ident), $kind:ident;
    )*) => {
        impl TablePort for TableClient {
            filter_client_port!(table; $(
                $req_tag => $req_var($req_ty)
                $( => resp $resp_tag => $resp_var $(($resp_ty))? )?
                | $tgt, $port::$method($mode), $kind;
            )*);

            fn batch_get_snapshot(&self, entry: &BatchGetTableKeys) -> Result<BatchGetResp> {
                self.batch_get(&BatchGetReq {
                    tables: vec![entry.clone()],
                    page_bytes: None,
                })
            }

            fn transact_write_before(&self, req: &TransactWriteReq, before_ms: u64) -> Result<()> {
                self.call_op(&TableRpcRequest::TransactWriteBefore(req.clone(), before_ms))
            }

            fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
                Some(Arc::new(self.with_fences(fences)))
            }
        }

        impl TableScanPort for TableClient {
            filter_client_port!(scan; $(
                $req_tag => $req_var($req_ty)
                $( => resp $resp_tag => $resp_var $(($resp_ty))? )?
                | $tgt, $port::$method($mode), $kind;
            )*);

            fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
                Some(Arc::new(self.with_fences(fences)))
            }
        }

        impl VectorSearchPort for TableClient {
            filter_client_port!(vector; $(
                $req_tag => $req_var($req_ty)
                $( => resp $resp_tag => $resp_var $(($resp_ty))? )?
                | $tgt, $port::$method($mode), $kind;
            )*);

            fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
                self.connection
                    .call_binary(
                        table_wire::PATH_ADMIN,
                        &TableRpcRequest::CompactVectors(req.clone()),
                        MAX_WIRE_FRAME_BYTES,
                        encode_rpc_request,
                        decode_rpc_response,
                    )?
                    .try_into()
            }

            fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn VectorSearchPort>> {
                Some(Arc::new(self.with_fences(fences)))
            }
        }

        impl StreamConsumerPort for TableClient {
            filter_client_port!(stream; $(
                $req_tag => $req_var($req_ty)
                $( => resp $resp_tag => $resp_var $(($resp_ty))? )?
                | $tgt, $port::$method($mode), $kind;
            )*);
        }
    };
}
contracts::for_each_table_op!(impl_table_client_ports);

impl DecisionPort for TableClient {
    fn decision(&self, request: &DecisionRequest) -> model::Result<DecisionReply> {
        if !request.is_valid() {
            return Ok(DecisionReply::Rejected);
        }
        self.call_op(&TableRpcRequest::Decision(request.clone()))
            .map_err(|_| Error::OutcomeUnknown("decision RPC failed".into()))
    }
}

impl PartitionDirectoryPort for TableClient {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        Ok(*self.call_op::<Box<TableSchema>>(&TableRpcRequest::GetTableSchema(table_id))?)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        Ok(*self
            .call_op::<Box<TableSchema>>(&TableRpcRequest::GetTableSchemaByName(name.clone()))?)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.call_op(&TableRpcRequest::GetDirectory(table_id))
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.call_op(&TableRpcRequest::RouteKey {
            table_id,
            pk_bytes: pk_bytes.to_vec(),
        })
    }
}

macro_rules! impl_table_split_client {
    ($(
        $req_var:ident, $method:ident ( $( $arg:ident : $mode:ident $port_ty:ty => $wire_ty:ty ),* $(,)? )
        $( => resp $resp_var:ident($resp_wire_ty:ty $(=> $resp_port_ty:ty)?) )?
        | $exec_kind:ident $(($($exec_args:tt)*))?;
    )*) => {
        impl TableSplitPort for TableClient {
            $(
                fn $method(
                    &self,
                    $( $arg: $port_ty, )*
                ) -> Result<impl_table_split_client!(@ret $($resp_wire_ty $(=> $resp_port_ty)?)?)> {
                    let req = table_wire::TableSplitRequest::$req_var {
                        $( $arg: impl_table_split_client!(@to_wire $mode, $arg), )*
                    };
                    impl_table_split_client!(@from_resp self.call_split(&req)? $(, $resp_var, $resp_wire_ty $(=> $resp_port_ty)?)?)
                }
            )*
        }
    };
    (@ret) => { () };
    (@ret $w:ty) => { $w };
    (@ret $_w:ty => $p:ty) => { $p };
    (@to_wire val, $a:ident) => { $a };
    (@to_wire clone, $a:ident) => { $a.clone() };
    (@to_wire boxed, $a:ident) => { Box::new($a.clone()) };
    (@to_wire bytes, $a:ident) => { $a.to_vec() };
    (@to_wire opt_bytes, $a:ident) => { $a.map(<[u8]>::to_vec) };
    (@to_wire page_u32, $a:ident) => { u32::try_from($a.max(1)).unwrap_or(u32::MAX) };
    (@from_resp $res:expr) => {
        match $res {
            table_wire::TableSplitResponse::Ack => Ok(()),
            _ => Err(unexpected_resp()),
        }
    };
    (@from_resp $res:expr, $rv:ident, $_w:ty) => {
        match $res {
            table_wire::TableSplitResponse::$rv(v) => Ok(v),
            _ => Err(unexpected_resp()),
        }
    };
    (@from_resp $res:expr, $rv:ident, $_w:ty => $p:ty) => {
        match $res {
            table_wire::TableSplitResponse::$rv(v) => Ok(v as $p),
            _ => Err(unexpected_resp()),
        }
    };
}
table_wire::for_each_split_op!(impl_table_split_client);

impl PlatformTableEnsurePort for TableClient {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        self.connection.call_binary(
            table_wire::PATH_PLATFORM_ENSURE,
            req,
            MAX_PLATFORM_WIRE_FRAME_BYTES,
            encode_ensure_platform_tables_request,
            decode_ensure_platform_tables_reply,
        )
    }
}

impl TableDdlPort for TableClient {
    fn update_table_schema(
        &self,
        table_id: TableId,
        expected_schema_version: u64,
        update: &TableSchemaUpdate,
    ) -> Result<TableSchema> {
        let schema: Box<TableSchema> = self.call_op(&TableRpcRequest::UpdateTableSchema {
            table_id,
            expected_schema_version,
            update: update.clone(),
        })?;
        if schema.id != table_id {
            return Err(unexpected_resp());
        }
        Ok(*schema)
    }

    fn create_table(&self, spec: &TableSpec) -> Result<TableSchema> {
        spec.validate()?;
        let schema: Box<TableSchema> =
            self.call_op(&TableRpcRequest::CreateTable(Box::new(spec.clone())))?;
        if schema.name != spec.name {
            return Err(unexpected_resp());
        }
        Ok(*schema)
    }

    fn list_tables(&self) -> Result<Vec<TableSchema>> {
        self.call_op(&TableRpcRequest::ListTables)
    }

    fn delete_table(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        self.call_op(&TableRpcRequest::DeleteTable(table_id))
    }
}

impl KvBranchPort for TableClient {
    fn bind(&self, selector: &Selector) -> Result<String> {
        String::from_utf8(self.kv_call(Operation::Bind(selector.clone()), None)?)
            .map_err(Error::backend)
    }
    fn read(&self, binding: &Binding, read: Read) -> Result<TableRpcResponse> {
        decode_platform_rpc_response(
            &self.kv_call(Operation::Read(binding.clone()), read.into_body())?,
        )
    }
    fn transact(&self, binding: &Binding, req: &TransactWriteReq) -> Result<()> {
        let body = TableRpcRequest::TransactWrite(req.clone());
        match decode_platform_rpc_response(
            &self.kv_call(Operation::Transact(binding.clone()), Some(body))?,
        )? {
            TableRpcResponse::Ack => Ok(()),
            _ => Err(Error::corruption("unexpected KV branch commit reply")),
        }
    }
}
