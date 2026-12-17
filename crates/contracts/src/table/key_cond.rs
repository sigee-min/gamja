//! Canonical `KeyConditionExpression` partition-key equality extractor.
//!
//! Single Source of Truth (SSOT) shared by `QueryReq` shard routing (`contracts::table::expr`)
//! and gateway `dynamodb:LeadingKeys` authorization (`apps/gw-table/src/leading_keys.rs`).
//! Resolves `#alias` attribute names before matching the effective partition key so aliases
//! whose text contains the partition-key name (e.g. `#tenant -> id`) never collide with the
//! real partition key.

use super::expr::{MAX_EXPR_BYTES, MAX_EXPR_DEPTH};

/// Extract the expression attribute value token (e.g. `:pk`) bound by an equality predicate
/// to `pk_name` in a DynamoDB `KeyConditionExpression`.
///
/// Resolves `#alias` references via `resolve_alias` before comparing against `pk_name`,
/// handling parenthesized clauses, `AND` conjunctions (at most two clauses), reversed
/// `:val = pk` comparisons, `BETWEEN`, and `begins_with`.
///
/// Returns `None` if the expression is malformed, contains an unresolved `#alias`, uses a
/// non-equality operator on `pk_name`, or has zero or duplicate partition-key equalities.
pub fn extract_key_condition_pk_value_token<'a, 'b, F>(
    expr: &'a str,
    pk_name: &str,
    resolve_alias: F,
) -> Option<&'a str>
where
    F: Fn(&str) -> Option<&'b str>,
{
    let tokens = tokenize_key_condition(expr)?;
    let mut parser = KeyCondParser {
        tokens: &tokens,
        pos: 0,
        resolve_alias,
        pk_name,
    };
    let mut clauses = Vec::with_capacity(2);
    parser.parse_expr(&mut clauses, 1)?;
    if parser.pos != parser.tokens.len() || clauses.len() > 2 {
        return None;
    }

    let mut pk_value_token = None;
    for clause in clauses {
        if let KeyClause::PkEq(val_token) = clause {
            if pk_value_token.is_some() {
                return None;
            }
            pk_value_token = Some(val_token);
        }
    }
    pk_value_token
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Ident(&'a str),
    AttrName(&'a str),
    AttrValue(&'a str),
    Eq,
    Cmp,
    LParen,
    RParen,
    Comma,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyClause<'a> {
    PkEq(&'a str),
    Other,
}

fn tokenize_key_condition(input: &str) -> Option<Vec<Token<'_>>> {
    if input.is_empty() || input.len() > MAX_EXPR_BYTES {
        return None;
    }
    let bytes = input.as_bytes();
    let mut idx = 0;
    let mut tokens = Vec::new();
    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }
        let b = bytes[idx];
        let token = match b {
            b'(' => {
                idx += 1;
                Token::LParen
            }
            b')' => {
                idx += 1;
                Token::RParen
            }
            b',' => {
                idx += 1;
                Token::Comma
            }
            b'=' => {
                if bytes.get(idx + 1) == Some(&b'=') {
                    return None;
                }
                idx += 1;
                Token::Eq
            }
            b'<' => {
                idx += if matches!(bytes.get(idx + 1), Some(b'=' | b'>')) {
                    2
                } else {
                    1
                };
                Token::Cmp
            }
            b'>' => {
                idx += if bytes.get(idx + 1) == Some(&b'=') {
                    2
                } else {
                    1
                };
                Token::Cmp
            }
            b'#' | b':' => {
                let start = idx;
                idx += 1;
                let body_start = idx;
                while idx < bytes.len() && is_ident_continue(bytes[idx]) {
                    idx += 1;
                }
                if idx == body_start {
                    return None;
                }
                let slice = &input[start..idx];
                if b == b'#' {
                    Token::AttrName(slice)
                } else {
                    Token::AttrValue(slice)
                }
            }
            _ if is_ident_start(b) => {
                let start = idx;
                idx += 1;
                while idx < bytes.len() && is_ident_continue(bytes[idx]) {
                    idx += 1;
                }
                Token::Ident(&input[start..idx])
            }
            _ => return None,
        };
        tokens.push(token);
    }
    (!tokens.is_empty()).then_some(tokens)
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_reserved_keyword(ident: &str) -> bool {
    ident.eq_ignore_ascii_case("AND")
        || ident.eq_ignore_ascii_case("OR")
        || ident.eq_ignore_ascii_case("NOT")
        || ident.eq_ignore_ascii_case("BETWEEN")
}

struct KeyCondParser<'a, 'p, 't, F> {
    tokens: &'t [Token<'a>],
    pos: usize,
    resolve_alias: F,
    pk_name: &'p str,
}

impl<'a, 'p, 't, 'b, F> KeyCondParser<'a, 'p, 't, F>
where
    F: Fn(&str) -> Option<&'b str>,
{
    fn peek(&self) -> Option<Token<'a>> {
        self.tokens.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<Token<'a>> {
        let tok = self.peek()?;
        self.pos += 1;
        Some(tok)
    }

    fn eat_keyword(&mut self, kw: &str) -> bool {
        if let Some(Token::Ident(ident)) = self.peek()
            && ident.eq_ignore_ascii_case(kw)
        {
            self.pos += 1;
            return true;
        }
        false
    }

    fn parse_attr_is_pk(&mut self) -> Option<bool> {
        match self.next()? {
            Token::AttrName(alias) => (self.resolve_alias)(alias).map(|name| name == self.pk_name),
            Token::Ident(ident) if !is_reserved_keyword(ident) => Some(ident == self.pk_name),
            _ => None,
        }
    }

    fn expect_attr_value(&mut self) -> Option<&'a str> {
        match self.next()? {
            Token::AttrValue(val) => Some(val),
            _ => None,
        }
    }

    fn parse_expr(&mut self, out: &mut Vec<KeyClause<'a>>, depth: usize) -> Option<()> {
        if depth > MAX_EXPR_DEPTH {
            return None;
        }
        self.parse_clause(out, depth)?;
        while self.eat_keyword("AND") {
            self.parse_clause(out, depth)?;
        }
        Some(())
    }

    fn parse_clause(&mut self, out: &mut Vec<KeyClause<'a>>, depth: usize) -> Option<()> {
        match self.peek()? {
            Token::LParen => {
                self.pos += 1;
                self.parse_expr(out, depth + 1)?;
                if self.next() != Some(Token::RParen) {
                    return None;
                }
                Some(())
            }
            Token::Ident(fn_name)
                if fn_name.eq_ignore_ascii_case("begins_with")
                    && self.tokens.get(self.pos + 1) == Some(&Token::LParen) =>
            {
                self.pos += 2;
                let is_pk = self.parse_attr_is_pk()?;
                if self.next() != Some(Token::Comma) {
                    return None;
                }
                let _prefix = self.expect_attr_value()?;
                if self.next() != Some(Token::RParen) {
                    return None;
                }
                if is_pk {
                    return None;
                }
                out.push(KeyClause::Other);
                Some(())
            }
            Token::AttrValue(val_token) => {
                self.pos += 1;
                let is_eq = match self.next()? {
                    Token::Eq => true,
                    Token::Cmp => false,
                    _ => return None,
                };
                let is_pk = self.parse_attr_is_pk()?;
                out.push(Self::classify_compare(is_pk, is_eq, val_token)?);
                Some(())
            }
            Token::AttrName(_) | Token::Ident(_) => {
                let is_pk = self.parse_attr_is_pk()?;
                if self.eat_keyword("BETWEEN") {
                    let _low = self.expect_attr_value()?;
                    if !self.eat_keyword("AND") {
                        return None;
                    }
                    let _high = self.expect_attr_value()?;
                    if is_pk {
                        return None;
                    }
                    out.push(KeyClause::Other);
                    return Some(());
                }
                let is_eq = match self.next()? {
                    Token::Eq => true,
                    Token::Cmp => false,
                    _ => return None,
                };
                let val_token = self.expect_attr_value()?;
                out.push(Self::classify_compare(is_pk, is_eq, val_token)?);
                Some(())
            }
            _ => None,
        }
    }

    fn classify_compare(is_pk: bool, is_eq: bool, val_token: &'a str) -> Option<KeyClause<'a>> {
        if is_pk {
            is_eq.then_some(KeyClause::PkEq(val_token))
        } else {
            Some(KeyClause::Other)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::table::{
        AttributeType, AttributeValue, GlobalSecondaryIndex, KeyAttribute, KeyCondition, KeyScalar,
        KeySchema, LocalSecondaryIndex, Projection, ProvisionedThroughput, QueryReq, TableId,
        TableOwnership, TableSchema,
    };
    use std::collections::BTreeMap;

    fn tenant_schema() -> TableSchema {
        TableSchema {
            id: TableId(1),
            name: "tenants".into(),
            ownership: TableOwnership::User,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "tenant".into(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "id".into(),
                    kind: AttributeType::String,
                }),
            },
            lsis: vec![LocalSecondaryIndex {
                name: "lsi_ts".into(),
                sort_key: KeyAttribute {
                    name: "ts".into(),
                    kind: AttributeType::Number,
                },
                projection: Projection::All,
            }],
            gsis: vec![GlobalSecondaryIndex {
                name: "by_org".into(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "org".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: Some(KeyAttribute {
                        name: "created_at".into(),
                        kind: AttributeType::String,
                    }),
                },
                projection: Projection::All,
            }],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: ProvisionedThroughput {
                read_capacity_units: 10,
                write_capacity_units: 10,
            },
            created_at_ms: 1_700_000_000_000,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        }
    }

    #[test]
    fn extract_partition_key_bytes_resolves_alias_collision_for_base_lsi_and_gsi() {
        let schema = tenant_schema();
        let expected_tenant = KeyScalar::String("tenant-a".into())
            .encode_order_key()
            .unwrap();
        let expected_org = KeyScalar::String("org-a".into())
            .encode_order_key()
            .unwrap();

        let make_req = |index_name: Option<&str>,
                        expression: &str,
                        names: BTreeMap<String, String>,
                        values: BTreeMap<String, AttributeValue>| {
            QueryReq {
                table_id: TableId(1),
                index_name: index_name.map(str::to_owned),
                key_condition: KeyCondition {
                    expression: expression.into(),
                    expr_attr_names: names,
                    expr_attr_values: values,
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
                scan_index_forward: true,
                limit: 10,
                exclusive_start_key: None,
            }
        };

        let collision_names = BTreeMap::from([
            ("#pk".into(), "tenant".into()),
            ("#tenant".into(), "id".into()),
        ]);
        let collision_values = BTreeMap::from([
            (":blocked".into(), AttributeValue::S("tenant-a".into())),
            (":allowed".into(), AttributeValue::S("tenant-b".into())),
        ]);

        // Exact issue #690 collision: #tenant aliases the sort key while #pk aliases tenant.
        for expr in [
            "#pk = :blocked AND #tenant = :allowed",
            "#tenant = :allowed AND #pk = :blocked",
            "(:allowed = #tenant) AND (:blocked = #pk)",
        ] {
            let req = make_req(
                None,
                expr,
                collision_names.clone(),
                collision_values.clone(),
            );
            assert_eq!(
                req.extract_base_partition_key_bytes(&schema),
                Some(expected_tenant.clone()),
                "base query expr={expr}"
            );
        }

        // Sort-key-only alias whose text contains the partition-key name must NOT match PK.
        let sk_only = make_req(
            None,
            "#tenant = :allowed",
            BTreeMap::from([("#tenant".into(), "id".into())]),
            BTreeMap::from([(":allowed".into(), AttributeValue::S("tenant-b".into()))]),
        );
        assert_eq!(sk_only.extract_base_partition_key_bytes(&schema), None);

        // LSI with colliding sort-key alias must still resolve base partition key.
        let lsi_req = make_req(
            Some("lsi_ts"),
            "#tenant > :min_ts AND #pk = :blocked",
            BTreeMap::from([
                ("#pk".into(), "tenant".into()),
                ("#tenant".into(), "ts".into()),
            ]),
            BTreeMap::from([
                (":blocked".into(), AttributeValue::S("tenant-a".into())),
                (":min_ts".into(), AttributeValue::N("100".into())),
            ]),
        );
        assert_eq!(
            lsi_req.extract_base_partition_key_bytes(&schema),
            Some(expected_tenant.clone())
        );

        // GSI with colliding sort-key alias (#org -> created_at) must resolve GSI PK (#gpk -> org).
        let gsi_req = make_req(
            Some("by_org"),
            "#org = :allowed AND #gpk = :blocked",
            BTreeMap::from([
                ("#gpk".into(), "org".into()),
                ("#org".into(), "created_at".into()),
            ]),
            BTreeMap::from([
                (":blocked".into(), AttributeValue::S("org-a".into())),
                (":allowed".into(), AttributeValue::S("org-b".into())),
            ]),
        );
        assert_eq!(gsi_req.extract_base_partition_key_bytes(&schema), None);
        assert_eq!(
            gsi_req.extract_gsi_partition_key_bytes(&schema),
            Some(("by_org", expected_org))
        );

        // Aliases supplied only on QueryReq.expr_attr_names also resolve canonically.
        let mut top_level_alias_req = make_req(
            None,
            "#pk = :blocked AND #tenant = :allowed",
            BTreeMap::new(),
            collision_values,
        );
        top_level_alias_req.expr_attr_names = collision_names;
        assert_eq!(
            top_level_alias_req.extract_base_partition_key_bytes(&schema),
            Some(expected_tenant)
        );
    }

    #[test]
    fn extract_partition_key_bytes_matches_engine_expr_depth_limit() {
        let schema = tenant_schema();
        let expected_tenant = KeyScalar::String("tenant-z".into())
            .encode_order_key()
            .unwrap();
        let wrap = |parens: usize| format!("{}#pk = :pk{}", "(".repeat(parens), ")".repeat(parens));
        let make_req = |expression: String| QueryReq {
            table_id: TableId(1),
            index_name: None,
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::from([("#pk".into(), "tenant".into())]),
                expr_attr_values: BTreeMap::from([(
                    ":pk".into(),
                    AttributeValue::S("tenant-z".into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        };

        // 16, 17, and MAX_EXPR_DEPTH - 1 (63) nested paren layers must all extract cleanly.
        for parens in [16, 17, super::MAX_EXPR_DEPTH - 1] {
            assert_eq!(
                make_req(wrap(parens)).extract_base_partition_key_bytes(&schema),
                Some(expected_tenant.clone()),
                "expected extraction at paren depth {parens}"
            );
        }
        // MAX_EXPR_DEPTH (64) nested paren layers exceed engine depth limit (top-level = 1).
        assert_eq!(
            make_req(wrap(super::MAX_EXPR_DEPTH)).extract_base_partition_key_bytes(&schema),
            None
        );
    }
}
