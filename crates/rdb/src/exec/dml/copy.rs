//! `COPY ... FROM STDIN` and bounded streaming `COPY ... TO STDOUT` execution.

mod csv;
mod text;
mod wire;

use crate::{
    exec::{RdbEngine, transaction::StatementSession},
    sql::ast::{CopyFormat, Expr, InsertStmt},
};
use contracts::rdb::{
    RdbCommandTag, RdbCopyOutResp, RdbError, RdbQueryResult, RdbResult, RdbValue,
};
use std::ops::ControlFlow;

fn format_spec(format: CopyFormat) -> &'static wire::FormatSpec {
    match format {
        CopyFormat::Csv => &csv::SPEC,
        CopyFormat::Text => &text::SPEC,
    }
}

pub(in crate::exec) struct CopyRequest {
    pub(in crate::exec) schema: Option<String>,
    pub(in crate::exec) table: String,
    pub(in crate::exec) columns: Option<Vec<String>>,
    pub(in crate::exec) format: CopyFormat,
    pub(in crate::exec) delimiter: char,
    pub(in crate::exec) header: bool,
}

impl RdbEngine {
    pub(in crate::exec) async fn exec_copy_in(
        &self,
        session: &StatementSession<'_>,
        req: CopyRequest,
        payload: &[u8],
    ) -> RdbResult<RdbQueryResult> {
        let text = std::str::from_utf8(payload)
            .map_err(|_| RdbError::invalid_text_rep("COPY payload must be valid UTF-8"))?;
        let mut rows = Vec::new();
        let mut skip_header = req.header;
        wire::decode_records(text, req.delimiter, format_spec(req.format), |fields| {
            session.check_timeout()?;
            if skip_header {
                skip_header = false;
                return Ok(());
            }
            rows.push(
                fields
                    .into_iter()
                    .map(|f| Expr::Literal(f.map_or(RdbValue::Null, RdbValue::Text)))
                    .collect(),
            );
            Ok(())
        })?;
        let insert = InsertStmt {
            schema: req.schema,
            table: req.table,
            columns: req.columns,
            rows,
            on_conflict: None,
            returning: Vec::new(),
        };
        let mut res = self
            .exec_write(session, crate::sql::Statement::Insert(insert), &[])
            .await?;
        res.command_tag = RdbCommandTag::Copy(res.rows_affected);
        Ok(res)
    }

    pub(in crate::exec) fn exec_copy_out(
        &self,
        session: &StatementSession<'_>,
        req: CopyRequest,
    ) -> RdbResult<RdbCopyOutResp> {
        let (db, tbl, _) =
            self.resolve_table_and_indexes(session, req.schema.as_deref(), &req.table)?;
        let col_indices: Vec<usize> = match req.columns {
            Some(names) => {
                super::resolve_unique_target_slots(&tbl, names.iter().map(String::as_str), "COPY")?
            }
            None => (0..tbl.columns.len()).collect(),
        };
        let mut out = Vec::new();
        let mut writer = wire::BoundedWriter::new(
            &mut out,
            req.delimiter,
            self.config.max_copy_out_bytes,
            format_spec(req.format),
        );
        let mut rows_exported = 0u64;
        if req.header {
            writer.write_record(col_indices.iter().map(|&i| Some(&tbl.columns[i].name)))?;
        }
        self.visit_table_rows_stream(
            session,
            session.tx_id,
            &db,
            &tbl,
            session.as_of,
            |_, vals| {
                writer.write_record(col_indices.iter().map(|&i| vals[i].to_pg_text_cow()))?;
                rows_exported += 1;
                Ok(ControlFlow::Continue(()))
            },
        )?;
        Ok(RdbCopyOutResp {
            payload: out,
            rows_exported,
        })
    }
}

#[cfg(test)]
mod tests;
