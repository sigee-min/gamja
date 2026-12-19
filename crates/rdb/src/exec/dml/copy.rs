//! `COPY ... FROM STDIN` and bounded streaming `COPY ... TO STDOUT` execution.

use crate::{
    exec::{RdbEngine, transaction::StatementSession},
    sql::ast::{Expr, InsertStmt},
};
use contracts::rdb::{
    RdbCommandTag, RdbCopyOutResp, RdbError, RdbQueryResult, RdbResult, RdbValue,
};
use std::ops::ControlFlow;

impl RdbEngine {
    pub(in crate::exec) async fn exec_copy_in(
        &self,
        session: &StatementSession<'_>,
        schema: Option<String>,
        table: String,
        columns: Option<Vec<String>>,
        delimiter: char,
        header: bool,
        payload: &[u8],
    ) -> RdbResult<RdbQueryResult> {
        let text = std::str::from_utf8(payload)
            .map_err(|_| RdbError::invalid_text_rep("COPY payload must be valid UTF-8"))?;
        let mut rows = Vec::new();
        let mut skip_header = header;
        for line in text.lines() {
            session.check_timeout()?;
            if line.is_empty() || line == "\\." {
                continue;
            }
            if skip_header {
                skip_header = false;
                continue;
            }
            let fields: Vec<Expr> = line
                .split(delimiter)
                .map(|field| {
                    if field == "\\N" {
                        Expr::Literal(RdbValue::Null)
                    } else {
                        Expr::Literal(RdbValue::Text(field.to_owned()))
                    }
                })
                .collect();
            rows.push(fields);
        }
        let insert = InsertStmt {
            schema,
            table,
            columns,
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
        schema: Option<String>,
        table: String,
        columns: Option<Vec<String>>,
        delimiter: char,
        header: bool,
    ) -> RdbResult<RdbCopyOutResp> {
        let (db, tbl, _) = self.resolve_table_and_indexes(session, schema.as_deref(), &table)?;
        let col_indices: Vec<usize> = match columns {
            Some(names) => names
                .iter()
                .map(|n| {
                    tbl.column_index(n).ok_or_else(|| {
                        RdbError::undefined_column(format!("column \"{n}\" does not exist"))
                    })
                })
                .collect::<RdbResult<Vec<_>>>()?,
            None => (0..tbl.columns.len()).collect(),
        };
        let max_bytes = self.config.max_copy_out_bytes;
        let mut out: Vec<u8> = Vec::new();
        let mut rows_exported = 0u64;
        let delim = delimiter.to_string();
        let push_line = |out: &mut Vec<u8>, line: &str| -> RdbResult<()> {
            let next_len = out.len().saturating_add(line.len()).saturating_add(1);
            if next_len > max_bytes {
                return Err(RdbError::out_of_memory(format!(
                    "COPY TO STDOUT export buffer exceeded {max_bytes} byte ceiling"
                )));
            }
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
            Ok(())
        };
        if header {
            let header_line = col_indices
                .iter()
                .map(|&i| tbl.columns[i].name.as_str())
                .collect::<Vec<_>>()
                .join(&delim);
            push_line(&mut out, &header_line)?;
        }
        self.visit_table_rows_stream(
            session,
            session.tx_id,
            &db,
            &tbl,
            session.as_of,
            |_, vals| {
                let line: Vec<String> = col_indices
                    .iter()
                    .map(|&i| vals[i].to_pg_text().unwrap_or_else(|| "\\N".into()))
                    .collect();
                push_line(&mut out, &line.join(&delim))?;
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
