//! In-memory `TablePort` + `PartitionDirectoryPort` + `PlatformTableEnsurePort` fake for tests.
//!
//! Acyclic modules: `key`/`expr` (leaves) <- `row` <- `tx` <- port boundary (`MemTable`).

use contracts::table::{
    AbortTransactReq, BatchGetReq, BatchGetResp, BatchGetTableItems, BatchGetTableKeys,
    BatchWriteOp, BatchWriteReq, BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp,
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable, GetItemReq,
    GetItemResp, Item, MAX_PLATFORM_ITEM_BYTES, PartitionDirectoryPort, PartitionDirectorySnapshot,
    PartitionId, PartitionRange, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
    PutItemReq, PutItemResp, QueryReq, QueryResp, ReplicaGroupId, ScanReq, ScanResp, TableConflict,
    TableId, TableMetricsSnapshot, TableName, TablePort, TableScanPort, TableSchema, TableSpec,
    TransactId, TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
    codec::BatchGetBudget,
    decision::{TX_TOKEN_TTL_MS, guarded_identity_with_limit},
    hash_transact_write_req_with_limit,
};
use model::{
    Error, Result,
    time::{Clock, SystemClock},
};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

mod key {
    use contracts::table::{Item, TableKey, TableSchema};
    use model::{Error, Result};

    pub(super) fn encode_item_key(schema: &TableSchema, item: &Item) -> Result<Vec<u8>> {
        TableKey::from_item(item, &schema.key_schema)?.encode_composite_key()
    }

    pub(super) fn encode_table_key(schema: &TableSchema, key: &TableKey) -> Result<Vec<u8>> {
        key.validate()?;
        let _ = key
            .pk
            .to_attribute_value()
            .as_key_scalar(schema.key_schema.partition_key.kind)?;
        match (&schema.key_schema.sort_key, &key.sk) {
            (Some(sk_attr), Some(sk)) => {
                let _ = sk.to_attribute_value().as_key_scalar(sk_attr.kind)?;
            }
            (None, None) => {}
            _ => return Err(Error::InvalidArgument("table key sort key mismatch".into())),
        }
        key.encode_composite_key()
    }
}

mod expr {
    use contracts::table::{
        AttributeValue, ConditionExpr, Item, TableKey, TableSchema, UpdateExpr, cmp_number_str,
    };
    use model::{Error, Result};
    use std::{cmp::Ordering, collections::BTreeMap};

    pub(super) fn resolve_name<'a>(raw: &'a str, names: &'a BTreeMap<String, String>) -> &'a str {
        names.get(raw).map(String::as_str).unwrap_or(raw)
    }

    fn extract_attr<'a>(
        item: &'a Item,
        raw_name: &str,
        names: &'a BTreeMap<String, String>,
    ) -> Option<&'a AttributeValue> {
        item.get(resolve_name(raw_name, names))
    }

    fn cmp_attr(a: &AttributeValue, b: &AttributeValue) -> Option<Ordering> {
        match (a, b) {
            (AttributeValue::S(x), AttributeValue::S(y)) => Some(x.cmp(y)),
            (AttributeValue::B(x), AttributeValue::B(y)) => Some(x.cmp(y)),
            (AttributeValue::N(x), AttributeValue::N(y)) => cmp_number_str(x, y).ok(),
            (AttributeValue::Bool(x), AttributeValue::Bool(y)) => Some(x.cmp(y)),
            (AttributeValue::Null, AttributeValue::Null) => Some(Ordering::Equal),
            _ => None,
        }
    }

    fn tokenize(s: &str) -> Vec<&str> {
        let (mut out, bytes, mut i) = (Vec::new(), s.as_bytes(), 0);
        let is_delim = |b| matches!(b, b'(' | b')' | b',' | b'=' | b'<' | b'>' | b'+' | b'-');
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
            } else if is_delim(b) {
                let len = if matches!(
                    (b, bytes.get(i + 1)),
                    (b'<' | b'>', Some(b'=')) | (b'<', Some(b'>'))
                ) {
                    2
                } else {
                    1
                };
                out.push(&s[i..i + len]);
                i += len;
            } else {
                let start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !is_delim(bytes[i]) {
                    i += 1;
                }
                out.push(&s[start..i]);
            }
        }
        out
    }

    fn next_tok<'a>(toks: &[&'a str], pos: &mut usize) -> Result<&'a str> {
        let tok = toks
            .get(*pos)
            .copied()
            .ok_or_else(|| Error::InvalidArgument("unexpected end of MemTable expr".into()))?;
        *pos += 1;
        Ok(tok)
    }

    fn expect_tok(toks: &[&str], pos: &mut usize, expected: &str) -> Result<()> {
        if toks.get(*pos).copied() == Some(expected) {
            *pos += 1;
            Ok(())
        } else {
            Err(Error::InvalidArgument(
                format!("expected '{expected}' in MemTable expr").into(),
            ))
        }
    }

    fn resolve_val<'a>(
        tok: &str,
        values: &'a BTreeMap<String, AttributeValue>,
    ) -> Result<&'a AttributeValue> {
        values
            .get(tok)
            .ok_or_else(|| Error::InvalidArgument(format!("missing expr value '{tok}'").into()))
    }

    struct Parser<'a> {
        toks: Vec<&'a str>,
        pos: usize,
        item: &'a Item,
        names: &'a BTreeMap<String, String>,
        values: &'a BTreeMap<String, AttributeValue>,
    }

    impl<'a> Parser<'a> {
        fn next(&mut self) -> Result<&'a str> {
            next_tok(&self.toks, &mut self.pos)
        }

        fn expect(&mut self, expected: &str) -> Result<()> {
            expect_tok(&self.toks, &mut self.pos, expected)
        }

        fn eat_kw(&mut self, kw: &str) -> bool {
            let hit = self
                .toks
                .get(self.pos)
                .is_some_and(|t| t.eq_ignore_ascii_case(kw));
            self.pos += usize::from(hit);
            hit
        }

        fn parse_or(&mut self) -> Result<bool> {
            let mut lhs = self.parse_and()?;
            while self.eat_kw("OR") {
                lhs = self.parse_and()? || lhs;
            }
            Ok(lhs)
        }

        fn parse_and(&mut self) -> Result<bool> {
            let mut lhs = self.parse_not()?;
            while self.eat_kw("AND") {
                lhs = self.parse_not()? && lhs;
            }
            Ok(lhs)
        }

        fn parse_not(&mut self) -> Result<bool> {
            if self.eat_kw("NOT") {
                return Ok(!self.parse_not()?);
            }
            self.parse_primary()
        }

        fn parse_primary(&mut self) -> Result<bool> {
            let tok = self.next()?;
            if tok == "(" {
                let v = self.parse_or()?;
                self.expect(")")?;
                return Ok(v);
            }
            if tok.eq_ignore_ascii_case("attribute_exists")
                || tok.eq_ignore_ascii_case("attribute_not_exists")
            {
                let negate = tok.eq_ignore_ascii_case("attribute_not_exists");
                self.expect("(")?;
                let attr = self.next()?;
                self.expect(")")?;
                return Ok(extract_attr(self.item, attr, self.names).is_some() != negate);
            }
            if tok.eq_ignore_ascii_case("attribute_type") || tok.eq_ignore_ascii_case("begins_with")
            {
                let is_type = tok.eq_ignore_ascii_case("attribute_type");
                self.expect("(")?;
                let attr = self.next()?;
                self.expect(",")?;
                let val_tok = self.next()?;
                self.expect(")")?;
                let actual = extract_attr(self.item, attr, self.names);
                if is_type {
                    let Some(val) = actual else {
                        return Ok(false);
                    };
                    let AttributeValue::S(code) = resolve_val(val_tok, self.values)? else {
                        return Err(Error::InvalidArgument(
                            "attribute_type second argument must be a string type code".into(),
                        ));
                    };
                    return Ok(matches!(
                        (val, code.as_str()),
                        (AttributeValue::S(_), "S")
                            | (AttributeValue::N(_), "N")
                            | (AttributeValue::B(_), "B")
                            | (AttributeValue::Bool(_), "BOOL")
                            | (AttributeValue::Null, "NULL")
                            | (AttributeValue::L(_), "L")
                            | (AttributeValue::M(_), "M")
                            | (AttributeValue::Ss(_), "SS")
                            | (AttributeValue::Ns(_), "NS")
                            | (AttributeValue::Bs(_), "BS")
                            | (AttributeValue::V(_), "V")
                            | (AttributeValue::SparseVector(_), "SV")
                            | (AttributeValue::MultiVector(_), "MV")
                    ));
                }
                let prefix = resolve_val(val_tok, self.values)?;
                return Ok(match (actual, prefix) {
                    (Some(AttributeValue::S(a)), AttributeValue::S(p)) => a.starts_with(p),
                    (Some(AttributeValue::B(a)), AttributeValue::B(p)) => a.starts_with(p),
                    _ => false,
                });
            }
            let op = *self.toks.get(self.pos).ok_or_else(|| {
                Error::InvalidArgument("incomplete predicate in MemTable expr".into())
            })?;
            self.pos += 1;
            if op.eq_ignore_ascii_case("BETWEEN") {
                let lo = resolve_val(self.next()?, self.values)?;
                if !self.eat_kw("AND") {
                    return Err(Error::InvalidArgument("expected AND in BETWEEN".into()));
                }
                let hi = resolve_val(self.next()?, self.values)?;
                let Some(lhs) = extract_attr(self.item, tok, self.names) else {
                    return Ok(false);
                };
                return Ok(
                    matches!(cmp_attr(lhs, lo), Some(Ordering::Greater | Ordering::Equal))
                        && matches!(cmp_attr(lhs, hi), Some(Ordering::Less | Ordering::Equal)),
                );
            }
            let rhs = resolve_val(self.next()?, self.values)?;
            let Some(lhs) = extract_attr(self.item, tok, self.names) else {
                return Ok(op == "<>");
            };
            let cmp = cmp_attr(lhs, rhs);
            Ok(match op {
                "=" => cmp == Some(Ordering::Equal),
                "<>" => cmp != Some(Ordering::Equal),
                "<" => cmp == Some(Ordering::Less),
                "<=" => matches!(cmp, Some(Ordering::Less | Ordering::Equal)),
                ">" => cmp == Some(Ordering::Greater),
                ">=" => matches!(cmp, Some(Ordering::Greater | Ordering::Equal)),
                other => {
                    return Err(Error::InvalidArgument(
                        format!("unsupported comparator '{other}'").into(),
                    ));
                }
            })
        }
    }

    pub(super) fn eval_expr_text(
        expr: &str,
        item: Option<&Item>,
        names: &BTreeMap<String, String>,
        values: &BTreeMap<String, AttributeValue>,
    ) -> Result<bool> {
        let empty = Item::new();
        let mut parser = Parser {
            toks: tokenize(expr),
            pos: 0,
            item: item.unwrap_or(&empty),
            names,
            values,
        };
        let out = parser.parse_or()?;
        if let Some(tok) = parser.toks.get(parser.pos) {
            return Err(Error::InvalidArgument(
                format!("unexpected token '{tok}' in MemTable expr").into(),
            ));
        }
        Ok(out)
    }

    pub(super) fn matches_filter(
        filter: Option<&contracts::table::FilterExpr>,
        item: &Item,
    ) -> Result<bool> {
        filter.map_or(Ok(true), |f| {
            eval_expr_text(
                &f.expression,
                Some(item),
                &f.expr_attr_names,
                &f.expr_attr_values,
            )
        })
    }

    pub(super) fn check_condition(cond: Option<&ConditionExpr>, item: Option<&Item>) -> Result<()> {
        match cond {
            Some(c)
                if !eval_expr_text(
                    &c.expression,
                    item,
                    &c.expr_attr_names,
                    &c.expr_attr_values,
                )? =>
            {
                Err(Error::Conflict("conditional check failed".into()))
            }
            _ => Ok(()),
        }
    }

    fn parse_i128(v: &AttributeValue) -> Result<i128> {
        match v {
            AttributeValue::N(s) => s
                .parse::<i128>()
                .map_err(|_| Error::InvalidArgument("MemTable ADD requires integer N".into())),
            _ => Err(Error::InvalidArgument(
                "MemTable arithmetic requires N".into(),
            )),
        }
    }

    pub(super) fn apply_update_expr(
        schema: &TableSchema,
        key: &TableKey,
        existing: Option<&Item>,
        update: &UpdateExpr,
    ) -> Result<Item> {
        let mut item = existing.cloned().unwrap_or_else(|| {
            let mut base = Item::new();
            base.insert(
                schema.key_schema.partition_key.name.clone(),
                key.pk.to_attribute_value(),
            );
            if let (Some(sk_attr), Some(sk_val)) = (&schema.key_schema.sort_key, &key.sk) {
                base.insert(sk_attr.name.clone(), sk_val.to_attribute_value());
            }
            base
        });
        let toks = tokenize(&update.expression);
        let (mut i, mut mode) = (0, "");
        let next_i128 = |pos: &mut usize| {
            parse_i128(resolve_val(
                next_tok(&toks, pos)?,
                &update.expr_attr_values,
            )?)
        };
        while let Some(&t) = toks.get(i) {
            if let Some(m) = ["SET", "REMOVE", "ADD"]
                .into_iter()
                .find(|k| t.eq_ignore_ascii_case(k))
            {
                mode = m;
                i += 1;
                continue;
            }
            if t == "," {
                i += 1;
                continue;
            }
            if !matches!(mode, "SET" | "ADD" | "REMOVE") {
                return Err(Error::InvalidArgument(
                    "unsupported update clause in MemTable".into(),
                ));
            }
            let target = resolve_name(next_tok(&toks, &mut i)?, &update.expr_attr_names).to_owned();
            match mode {
                "SET" => {
                    expect_tok(&toks, &mut i, "=")?;
                    let src_tok = next_tok(&toks, &mut i)?;
                    let base = if src_tok.starts_with(':') {
                        resolve_val(src_tok, &update.expr_attr_values)?.clone()
                    } else {
                        let src = resolve_name(src_tok, &update.expr_attr_names);
                        item.get(src).cloned().ok_or_else(|| {
                            Error::InvalidArgument("missing SET operand attribute".into())
                        })?
                    };
                    let val = if let Some(&op @ ("+" | "-")) = toks.get(i) {
                        let sign = if op == "+" { 1i128 } else { -1 };
                        i += 1;
                        AttributeValue::N(
                            (parse_i128(&base)? + sign * next_i128(&mut i)?).to_string(),
                        )
                    } else {
                        base
                    };
                    item.insert(target, val);
                }
                "ADD" => {
                    let delta = next_i128(&mut i)?;
                    let cur = item.get(&target).map(parse_i128).transpose()?.unwrap_or(0);
                    item.insert(target, AttributeValue::N((cur + delta).to_string()));
                }
                _ => {
                    item.remove(&target);
                }
            }
        }
        Ok(item)
    }
}

mod row {
    use super::{expr, key};
    use contracts::table::{
        ConditionExpr, Item, KeyScalar, KeySchema, MAX_QUERY_LIMIT, QueryReq, ReturnValues,
        ScanReq, TableKey, TableSchema, UpdateExpr, expr::scan_segment,
    };
    use model::{Error, Result};
    use std::{borrow::Cow, collections::BTreeMap};

    pub(super) type TableRows = BTreeMap<Vec<u8>, Item>;

    pub(super) enum Mutation {
        ConditionOnly,
        Put(Item),
        Delete,
    }

    pub(super) struct PreparedWrite {
        pub(super) enc_key: Vec<u8>,
        pub(super) mutation: Mutation,
    }

    pub(super) enum RowOp<'a> {
        ConditionCheck(&'a TableKey, &'a ConditionExpr),
        Put(&'a Item, Option<&'a ConditionExpr>),
        Update(&'a TableKey, &'a UpdateExpr, Option<&'a ConditionExpr>),
        Delete(&'a TableKey, Option<&'a ConditionExpr>),
    }

    pub(super) fn prepare_write_checked(
        schema: &TableSchema,
        rows: Option<&TableRows>,
        op: RowOp<'_>,
        check_key: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<PreparedWrite> {
        let (enc_key, cond) = match op {
            RowOp::Put(item, cond) => (key::encode_item_key(schema, item)?, cond),
            RowOp::ConditionCheck(k, cond) => (key::encode_table_key(schema, k)?, Some(cond)),
            RowOp::Update(k, _, cond) | RowOp::Delete(k, cond) => {
                (key::encode_table_key(schema, k)?, cond)
            }
        };
        check_key(&enc_key)?;
        let existing = rows.and_then(|r| r.get(&enc_key));
        expr::check_condition(cond, existing)?;
        let mutation = match op {
            RowOp::ConditionCheck(..) => Mutation::ConditionOnly,
            RowOp::Put(item, _) => Mutation::Put(item.clone()),
            RowOp::Update(k, update, _) => {
                Mutation::Put(expr::apply_update_expr(schema, k, existing, update)?)
            }
            RowOp::Delete(..) => Mutation::Delete,
        };
        Ok(PreparedWrite { enc_key, mutation })
    }

    pub(super) fn prepare_write(
        schema: &TableSchema,
        rows: Option<&TableRows>,
        op: RowOp<'_>,
    ) -> Result<PreparedWrite> {
        prepare_write_checked(schema, rows, op, |_| Ok(()))
    }

    pub(super) fn apply_mutation(
        rows: &mut TableRows,
        row_writes: &mut u64,
        entry: PreparedWrite,
    ) -> Option<Item> {
        match entry.mutation {
            Mutation::ConditionOnly => None,
            Mutation::Put(item) => {
                *row_writes += 1;
                rows.insert(entry.enc_key, item)
            }
            Mutation::Delete => {
                *row_writes += 1;
                rows.remove(&entry.enc_key)
            }
        }
    }

    pub(super) fn exec_write(
        schema: &TableSchema,
        rows: &mut TableRows,
        row_writes: &mut u64,
        op: RowOp<'_>,
        return_values: ReturnValues,
    ) -> Result<Option<Item>> {
        let prepared = prepare_write(schema, Some(rows), op)?;
        let (new, return_old) = match (return_values, &prepared.mutation) {
            (ReturnValues::AllNew | ReturnValues::UpdatedNew, Mutation::Put(item)) => {
                (Some(item.clone()), false)
            }
            (ReturnValues::AllOld | ReturnValues::UpdatedOld, _) => (None, true),
            _ => (None, false),
        };
        let old = apply_mutation(rows, row_writes, prepared);
        Ok(if return_old { old } else { new })
    }

    pub(super) fn project_item(
        item: &Item,
        projection: Option<&str>,
        names: &BTreeMap<String, String>,
    ) -> Item {
        let Some(expr) = projection else {
            return item.clone();
        };
        let mut out = Item::new();
        for raw in expr.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let name = expr::resolve_name(raw, names);
            if let Some(val) = item.get(name) {
                out.insert(name.to_owned(), val.clone());
            }
        }
        out
    }

    fn resolve_index<'a>(
        schema: &'a TableSchema,
        index_name: Option<&str>,
        consistent_read: bool,
    ) -> Result<(Cow<'a, KeySchema>, bool)> {
        let Some(idx) = index_name else {
            return Ok((Cow::Borrowed(&schema.key_schema), false));
        };
        if let Some(lsi) = schema.lsis.iter().find(|l| l.name == idx) {
            let ks = KeySchema {
                partition_key: schema.key_schema.partition_key.clone(),
                sort_key: Some(lsi.sort_key.clone()),
            };
            return Ok((Cow::Owned(ks), true));
        }
        let gsi = schema
            .gsis
            .iter()
            .find(|g| g.name == idx)
            .ok_or_else(|| Error::InvalidArgument("secondary index not found".into()))?;
        if consistent_read {
            return Err(Error::InvalidArgument(
                "consistent read is not supported on global secondary indexes".into(),
            ));
        }
        Ok((Cow::Borrowed(&gsi.key_schema), true))
    }

    fn cursor_pos(cursor: &TableKey, ks: &KeySchema, secondary: bool) -> Result<Vec<u8>> {
        if secondary {
            let Some(KeyScalar::Binary(pos)) = &cursor.sk else {
                return Err(Error::InvalidArgument(
                    "invalid secondary continuation key".into(),
                ));
            };
            if cursor.pk.kind() != ks.partition_key.kind
                || !pos.starts_with(&cursor.pk.encode_order_key()?)
            {
                return Err(Error::InvalidArgument(
                    "invalid secondary continuation key".into(),
                ));
            }
            return Ok(pos.clone());
        }
        cursor.validate()?;
        if cursor.pk.kind() != ks.partition_key.kind
            || cursor.sk.as_ref().map(KeyScalar::kind) != ks.sort_key.as_ref().map(|a| a.kind)
        {
            return Err(Error::InvalidArgument(
                "exclusive_start_key does not match table key schema".into(),
            ));
        }
        cursor.encode_composite_key()
    }

    pub(super) enum ReadMode<'a> {
        Query(&'a QueryReq),
        Scan(&'a ScanReq),
    }

    pub(super) fn read_page(
        schema: &TableSchema,
        rows: &TableRows,
        mode: ReadMode<'_>,
    ) -> Result<(Vec<Item>, Option<TableKey>, usize)> {
        let (index, consistent_read, kc, filter, proj, names, start, limit, fwd, seg) = match mode {
            ReadMode::Query(r) => (
                r.index_name.as_deref(),
                r.consistent_read,
                Some(&r.key_condition),
                r.filter.as_ref(),
                r.projection_expr.as_deref(),
                &r.expr_attr_names,
                r.exclusive_start_key.as_ref(),
                r.limit.min(MAX_QUERY_LIMIT),
                r.scan_index_forward,
                None,
            ),
            ReadMode::Scan(r) => {
                if r.index_name.is_some() {
                    return Err(Error::InvalidArgument(
                        "secondary index scan is not supported; use Query or base Scan".into(),
                    ));
                }
                (
                    None,
                    r.consistent_read,
                    None,
                    r.filter.as_ref(),
                    r.projection_expr.as_deref(),
                    &r.expr_attr_names,
                    r.exclusive_start_key.as_ref(),
                    r.limit.min(MAX_QUERY_LIMIT),
                    true,
                    (r.total_segments > 1).then_some((r.segment, r.total_segments)),
                )
            }
        };
        let (ks, secondary) = resolve_index(schema, index, consistent_read)?;
        let proj_names = proj.map(|_| {
            let mut merged = kc.map_or_else(BTreeMap::new, |c| c.expr_attr_names.clone());
            if let Some(f) = filter {
                merged.extend(f.expr_attr_names.clone());
            }
            merged.extend(names.clone());
            merged
        });
        let after = start.map(|k| cursor_pos(k, &ks, secondary)).transpose()?;
        let mut keyed = Vec::new();
        for item in rows.values() {
            let Ok(idx_key) = TableKey::from_item(item, &ks) else {
                continue;
            };
            if let Some((s, total)) = seg
                && scan_segment(&idx_key.encode_partition_key()?, total) != s
            {
                continue;
            }
            if let Some(c) = kc
                && !expr::eval_expr_text(
                    &c.expression,
                    Some(item),
                    &c.expr_attr_names,
                    &c.expr_attr_values,
                )?
            {
                continue;
            }
            let base_key = TableKey::from_item(item, &schema.key_schema)?;
            let mut pos = idx_key.encode_composite_key()?;
            if secondary {
                pos.extend_from_slice(&base_key.encode_composite_key()?);
            }
            keyed.push((pos, idx_key.pk, base_key, item));
        }
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        if !fwd {
            keyed.reverse();
        }
        let (mut items, mut last, mut scanned, mut more) = (Vec::new(), None, 0, false);
        for (pos, idx_pk, base_key, item) in keyed {
            if after.as_deref().is_some_and(|a| {
                if fwd {
                    pos.as_slice() <= a
                } else {
                    pos.as_slice() >= a
                }
            }) {
                continue;
            }
            if scanned >= limit {
                more = true;
                break;
            }
            scanned += 1;
            last = Some(if secondary {
                TableKey {
                    pk: idx_pk,
                    sk: Some(KeyScalar::Binary(pos)),
                }
            } else {
                base_key
            });
            if expr::matches_filter(filter, item)? {
                items.push(project_item(
                    item,
                    proj,
                    proj_names.as_ref().unwrap_or(names),
                ));
            }
        }
        let keep = if kc.is_some() { more } else { scanned >= limit };
        Ok((items, keep.then_some(last).flatten(), scanned))
    }
}

mod tx {
    use super::row::{self, PreparedWrite, RowOp, TableRows};
    use contracts::table::{TableSchema, TransactWriteAction};
    use model::{Error, Result};

    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub(super) enum TokenKey {
        Ordinary(String),
        Guarded([u8; 16]),
    }

    pub(super) fn prepare_action(
        schema: &TableSchema,
        rows: Option<&TableRows>,
        action: &TransactWriteAction,
        check_key: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<PreparedWrite> {
        action.validate_with_limit(schema.max_item_bytes())?;
        use TransactWriteAction as A;
        let op = match action {
            A::ConditionCheck { key, condition, .. } => RowOp::ConditionCheck(key, condition),
            A::Put {
                item, condition, ..
            } => RowOp::Put(item, condition.as_ref()),
            A::Update {
                key,
                update,
                condition,
                ..
            } => RowOp::Update(key, update, condition.as_ref()),
            A::Delete { key, condition, .. } => RowOp::Delete(key, condition.as_ref()),
        };
        row::prepare_write_checked(schema, rows, op, check_key)
    }

    pub(super) fn check_decided(decided: Option<bool>, aborting: bool) -> Result<bool> {
        let Some(committed) = decided else {
            return Ok(false);
        };
        if committed != aborting {
            return Ok(true);
        }
        let state = if committed { "committed" } else { "aborted" };
        Err(Error::Conflict(
            format!("transaction conflict: transaction already {state}").into(),
        ))
    }
}

#[derive(Default)]
struct State {
    next_id: u64,
    schemas: BTreeMap<TableId, TableSchema>,
    names: BTreeMap<String, TableId>,
    rows: BTreeMap<TableId, row::TableRows>,
    row_writes: BTreeMap<TableId, u64>,
    prepared_2pc: BTreeMap<(TableId, PartitionId, TransactId), row::PreparedWrite>,
    locked_keys: BTreeMap<(TableId, Vec<u8>), TransactId>,
    decided_2pc: BTreeMap<(TableId, PartitionId, TransactId), bool>,
    tx_tokens: BTreeMap<tx::TokenKey, ([u8; 32], u64)>,
}

impl State {
    fn next_table_id(&mut self) -> TableId {
        self.next_id = self.next_id.saturating_add(1).max(1);
        TableId(self.next_id)
    }

    fn insert_table(&mut self, schema: TableSchema) {
        self.names.insert(schema.name.clone(), schema.id);
        self.rows.insert(schema.id, BTreeMap::new());
        self.schemas.insert(schema.id, schema);
    }

    fn table(&self, table_id: TableId) -> Result<(&TableSchema, &row::TableRows)> {
        Ok((
            self.schemas.get(&table_id).ok_or(Error::NotFound)?,
            self.rows.get(&table_id).ok_or(Error::NotFound)?,
        ))
    }

    fn table_mut(
        &mut self,
        table_id: TableId,
    ) -> Result<(&TableSchema, &mut row::TableRows, &mut u64)> {
        let schema = self.schemas.get(&table_id).ok_or(Error::NotFound)?;
        let rows = self.rows.get_mut(&table_id).ok_or(Error::NotFound)?;
        Ok((schema, rows, self.row_writes.entry(table_id).or_default()))
    }

    fn remove_table(&mut self, table_id: TableId) -> Result<TableSchema> {
        let schema = self.schemas.remove(&table_id).ok_or(Error::NotFound)?;
        self.names.remove(&schema.name);
        self.rows.remove(&table_id);
        Ok(schema)
    }
}

fn single_partition(table_id: TableId) -> PartitionRange {
    PartitionRange {
        id: PartitionId(1),
        table_id,
        start_key: Vec::new(),
        end_key: None,
        group_id: MemTable::GROUP_ID,
        epoch: 1,
    }
}

/// Thread-safe in-memory [`TablePort`] + [`PartitionDirectoryPort`] + [`PlatformTableEnsurePort`] fake.
pub struct MemTable {
    state: Mutex<State>,
    clock: Arc<dyn Clock>,
}

impl Default for MemTable {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }
}

impl MemTable {
    /// Advertise this owner in controller fixtures serving the in-memory directory.
    pub const GROUP_ID: ReplicaGroupId = ReplicaGroupId(1u128.to_be_bytes());

    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            state: Mutex::default(),
            clock,
        }
    }

    fn transact_write_impl(
        &self,
        req: &TransactWriteReq,
        before: Option<u64>,
    ) -> Result<TransactWriteResp> {
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let token_entry = if let Some(before_ms) = before {
            let (id, digest) =
                guarded_identity_with_limit(req, before_ms, MAX_PLATFORM_ITEM_BYTES)?;
            Some((tx::TokenKey::Guarded(id.0), digest))
        } else {
            req.client_request_token
                .as_deref()
                .map(|token| {
                    Ok::<_, Error>((
                        tx::TokenKey::Ordinary(token.to_owned()),
                        hash_transact_write_req_with_limit(req, MAX_PLATFORM_ITEM_BYTES)?,
                    ))
                })
                .transpose()?
        };

        let mut st = self.state.lock();
        let now_ms = self.clock.now_ms();
        if let Some((token_key, req_digest)) = &token_entry
            && let Some(&(stored_digest, ts)) = st.tx_tokens.get(token_key)
            && (before.is_some() || now_ms < ts.saturating_add(TX_TOKEN_TTL_MS))
        {
            TransactWriteReq::check_token_digest(&stored_digest, req_digest)?;
            return Ok(TransactWriteResp {
                committed_at_ms: ts,
            });
        }

        let mut seen_keys = BTreeSet::new();
        let mut staged = Vec::with_capacity(req.items.len());
        for action in &req.items {
            let table_id = action.table_id();
            let schema = st.schemas.get(&table_id).ok_or(Error::NotFound)?;
            let entry = tx::prepare_action(schema, st.rows.get(&table_id), action, |enc_key| {
                let lock_key = (table_id, enc_key.to_vec());
                if !seen_keys.insert(lock_key.clone()) {
                    return Err(Error::InvalidArgument(
                        "TransactWriteItems cannot target the same item key twice".into(),
                    ));
                }
                if st.locked_keys.contains_key(&lock_key) {
                    return Err(TableConflict::ItemLocked.into());
                }
                Ok(())
            })?;
            staged.push((table_id, entry));
        }

        if let Some(before_ms) = before
            && (now_ms == 0 || now_ms >= before_ms)
        {
            return Err(Error::Conflict("decision expired".into()));
        }

        for (table_id, entry) in staged {
            let (_, table_rows, writes) = st.table_mut(table_id)?;
            row::apply_mutation(table_rows, writes, entry);
        }
        if let Some((token_key, req_digest)) = token_entry {
            st.tx_tokens.insert(token_key, (req_digest, now_ms));
        }
        Ok(TransactWriteResp {
            committed_at_ms: now_ms,
        })
    }

    /// Count row writes, including a write followed by a delete of the same row.
    pub fn row_write_count(&self, table_id: TableId) -> u64 {
        self.state
            .lock()
            .row_writes
            .get(&table_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        let mut st = self.state.lock();
        if st.schemas.contains_key(&schema.id) || st.names.contains_key(&schema.name) {
            return Err(Error::Conflict("table already exists".into()));
        }
        st.next_id = st.next_id.max(schema.id.get());
        st.insert_table(schema.clone());
        Ok(())
    }

    pub fn create_table_spec(&self, spec: TableSpec) -> Result<TableSchema> {
        let mut st = self.state.lock();
        if st.names.contains_key(&spec.name) {
            return Err(Error::Conflict("table already exists".into()));
        }
        let schema = spec.into_schema(st.next_table_id());
        schema.validate()?;
        st.insert_table(schema.clone());
        Ok(schema)
    }

    pub fn list_tables(&self) -> Vec<TableSchema> {
        self.state.lock().schemas.values().cloned().collect()
    }

    pub fn snapshot_rows(&self) -> BTreeMap<TableId, Vec<Item>> {
        self.state
            .lock()
            .rows
            .iter()
            .map(|(&id, rows)| (id, rows.values().cloned().collect()))
            .collect()
    }

    pub fn delete_table(&self, table_id: TableId) -> Result<TableSchema> {
        self.state.lock().remove_table(table_id)
    }

    pub fn delete_table_by_name(&self, name: &str) -> Result<TableSchema> {
        let mut st = self.state.lock();
        let id = st.names.remove(name).ok_or(Error::NotFound)?;
        st.remove_table(id)
    }
}

impl TablePort for MemTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let mut st = self.state.lock();
        let (schema, table_rows, writes) = st.table_mut(req.table_id)?;
        req.validate_with_limit(schema.max_item_bytes())?;
        let attributes = row::exec_write(
            schema,
            table_rows,
            writes,
            row::RowOp::Put(&req.item, req.condition.as_ref()),
            req.return_values,
        )?;
        Ok(PutItemResp { attributes })
    }

    // The in-memory store publishes transactions under one mutex and
    // has no outstanding prepared participants.
    fn get_settled_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.get_item(req)
    }

    fn query_settled(&self, req: &QueryReq) -> Result<QueryResp> {
        self.query(req)
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        req.validate()?;
        let st = self.state.lock();
        let (schema, rows) = st.table(req.table_id)?;
        let item = rows
            .get(&key::encode_table_key(schema, &req.key)?)
            .map(|it| row::project_item(it, req.projection_expr.as_deref(), &req.expr_attr_names));
        Ok(GetItemResp { item })
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let mut st = self.state.lock();
        let (schema, table_rows, writes) = st.table_mut(req.table_id)?;
        req.validate_with_limit(schema.max_item_bytes())?;
        let attributes = row::exec_write(
            schema,
            table_rows,
            writes,
            row::RowOp::Update(&req.key, &req.update, req.condition.as_ref()),
            req.return_values,
        )?;
        Ok(UpdateItemResp { attributes })
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        req.validate()?;
        let mut st = self.state.lock();
        let (schema, table_rows, writes) = st.table_mut(req.table_id)?;
        let attributes = row::exec_write(
            schema,
            table_rows,
            writes,
            row::RowOp::Delete(&req.key, req.condition.as_ref()),
            req.return_values,
        )?;
        Ok(DeleteItemResp { attributes })
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        req.validate()?;
        let st = self.state.lock();
        let (schema, rows) = st.table(req.table_id)?;
        let (items, last_evaluated_key, scanned_count) =
            row::read_page(schema, rows, row::ReadMode::Query(req))?;
        Ok(QueryResp {
            items,
            last_evaluated_key,
            scanned_count,
        })
    }

    fn batch_get_snapshot(&self, entry: &BatchGetTableKeys) -> Result<BatchGetResp> {
        self.batch_get(&BatchGetReq {
            tables: vec![entry.clone()],
            page_bytes: None,
        })
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        req.validate()?;
        let st = self.state.lock();
        let mut max_item_bytes = 0usize;
        for entry in &req.tables {
            max_item_bytes = max_item_bytes.max(st.table(entry.table_id)?.0.max_item_bytes());
        }
        let mut budget = BatchGetBudget::new(req, max_item_bytes, usize::MAX)?;
        let mut tables = Vec::with_capacity(req.tables.len());
        for entry in &req.tables {
            let (schema, rows) = st.table(entry.table_id)?;
            let mut items = Vec::new();
            let mut pos = 0;
            for k in &entry.keys {
                let enc_key = key::encode_table_key(schema, k)?;
                if budget.stopped() {
                    continue;
                }
                let projected = rows.get(&enc_key).map(|it| {
                    row::project_item(it, entry.projection_expr.as_deref(), &entry.expr_attr_names)
                });
                let bytes = projected
                    .as_ref()
                    .map(BatchGetBudget::item_bytes)
                    .transpose()?
                    .unwrap_or_default();
                if !budget.admit(bytes)? {
                    continue;
                }
                if let Some(it) = projected {
                    items.push(it);
                }
                pos += 1;
            }
            tables.push(BatchGetTableItems {
                table_id: entry.table_id,
                items,
                unprocessed_keys: entry.keys[pos..].to_vec(),
            });
        }
        Ok(BatchGetResp { tables })
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        let mut st = self.state.lock();
        for entry in &req.tables {
            let (schema, table_rows, writes) = st.table_mut(entry.table_id)?;
            for op in &entry.ops {
                let row_op = match op {
                    BatchWriteOp::Put(item) => row::RowOp::Put(item, None),
                    BatchWriteOp::Delete(k) => row::RowOp::Delete(k, None),
                };
                let prepared = row::prepare_write(schema, None, row_op)?;
                row::apply_mutation(table_rows, writes, prepared);
            }
        }
        Ok(BatchWriteResp {
            unprocessed: Vec::new(),
        })
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.transact_write_impl(req, None)
    }

    fn transact_write_before(&self, req: &TransactWriteReq, before_ms: u64) -> Result<()> {
        self.transact_write_impl(req, Some(before_ms)).map(drop)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        let table_id = req.action.table_id();
        let tx_key = (table_id, req.partition_id, req.tx_id);
        let mut st = self.state.lock();
        if tx::check_decided(st.decided_2pc.get(&tx_key).copied(), false)?
            || st.prepared_2pc.contains_key(&tx_key)
        {
            return Ok(PrepareTransactResp { prepared: true });
        }
        let schema = st.schemas.get(&table_id).ok_or(Error::NotFound)?;
        let entry = tx::prepare_action(schema, st.rows.get(&table_id), &req.action, |enc_key| {
            if st
                .locked_keys
                .get(&(table_id, enc_key.to_vec()))
                .is_some_and(|&h| h != req.tx_id)
            {
                return Err(TableConflict::ItemLocked.into());
            }
            Ok(())
        })?;
        let lock_key = (table_id, entry.enc_key.clone());
        st.locked_keys.insert(lock_key, req.tx_id);
        st.prepared_2pc.insert(tx_key, entry);
        Ok(PrepareTransactResp { prepared: true })
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        let tx_key = (req.table_id, req.partition_id, req.tx_id);
        let mut st = self.state.lock();
        if tx::check_decided(st.decided_2pc.get(&tx_key).copied(), false)? {
            return Ok(());
        }
        if let Some(entry) = st.prepared_2pc.remove(&tx_key) {
            let locked_key = (req.table_id, entry.enc_key.clone());
            let (_, table_rows, writes) = st.table_mut(req.table_id)?;
            row::apply_mutation(table_rows, writes, entry);
            st.locked_keys.remove(&locked_key);
            st.decided_2pc.insert(tx_key, true);
        }
        Ok(())
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        let tx_key = (req.table_id, req.partition_id, req.tx_id);
        let mut st = self.state.lock();
        if tx::check_decided(st.decided_2pc.get(&tx_key).copied(), true)? {
            return Ok(());
        }
        if let Some(entry) = st.prepared_2pc.remove(&tx_key) {
            st.locked_keys.remove(&(req.table_id, entry.enc_key));
        }
        st.decided_2pc.insert(tx_key, false);
        Ok(())
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        let st = self.state.lock();
        let rows = st.rows.get(&table_id).ok_or(Error::NotFound)?;
        Ok(TableMetricsSnapshot {
            table_id,
            item_count: rows.len() as u64,
            ..TableMetricsSnapshot::default()
        })
    }
}

impl TableScanPort for MemTable {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        req.validate()?;
        let st = self.state.lock();
        let (schema, rows) = st.table(req.table_id)?;
        let (items, last_evaluated_key, scanned_count) =
            row::read_page(schema, rows, row::ReadMode::Scan(req))?;
        Ok(ScanResp {
            items,
            last_evaluated_key,
            scanned_count,
        })
    }
}

impl PartitionDirectoryPort for MemTable {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.state
            .lock()
            .schemas
            .get(&table_id)
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let st = self.state.lock();
        let id = st.names.get(name.as_str()).ok_or(Error::NotFound)?;
        st.schemas.get(id).cloned().ok_or(Error::NotFound)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![single_partition(table_id)],
        })
    }

    fn route_key(&self, table_id: TableId, _pk_bytes: &[u8]) -> Result<PartitionRange> {
        Ok(single_partition(table_id))
    }

    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.state
            .lock()
            .schemas
            .get(&table_id)
            .map(|s| s.is_platform_managed())
    }
}

impl PlatformTableEnsurePort for MemTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        let mut st = self.state.lock();
        let mut ensured = Vec::with_capacity(req.tables.len());
        for spec in &req.tables {
            let (table_id, name, created) = if let Some(&id) = st.names.get(&spec.name) {
                let existing = st.schemas.get(&id).ok_or(Error::NotFound)?;
                spec.validate_existing(existing)?;
                (id, existing.name.clone(), false)
            } else {
                let id = st.next_table_id();
                let schema = spec.to_table_schema(id, self.clock.now_ms())?;
                let name = schema.name.clone();
                st.insert_table(schema);
                (id, name, true)
            };
            ensured.push(EnsuredPlatformTable {
                table_id,
                name,
                service: spec.service,
                created,
            });
        }
        Ok(EnsurePlatformTablesReply { tables: ensured })
    }
}
