//! SQL column type grammar and modifier validation.

use super::Parser;
use crate::sql::token::Token;
use contracts::rdb::{RdbColumnType, RdbError, RdbResult};

impl Parser<'_> {
    pub(super) fn parse_column_type(&mut self) -> RdbResult<RdbColumnType> {
        let name = self.expect_ident()?;
        let mut base = match name.as_str() {
            "bool" | "boolean" => RdbColumnType::Bool,
            "int2" | "smallint" | "smallserial" => RdbColumnType::Int2,
            "int" | "int4" | "integer" | "serial" => RdbColumnType::Int4,
            "int8" | "bigint" | "bigserial" => RdbColumnType::Int8,
            "float4" | "real" => RdbColumnType::Float4,
            "float8" | "float" => RdbColumnType::Float8,
            "double" if self.consume_kw("PRECISION") => RdbColumnType::Float8,
            "double" => return Err(RdbError::undefined_object("type \"double\" does not exist")),
            "numeric" | "decimal" => {
                self.parse_optional_type_modifiers("numeric precision", 1, 1_000, true)?;
                RdbColumnType::Numeric
            }
            "text" | "citext" | "name" => RdbColumnType::Text,
            "varchar" | "char" | "character" => {
                if name == "character" {
                    let _ = self.consume_kw("VARYING");
                }
                self.parse_optional_type_modifiers("character length", 1, 10_485_760, false)?;
                RdbColumnType::Text
            }
            "bytea" => RdbColumnType::Bytea,
            "json" | "jsonb" => RdbColumnType::Jsonb,
            "uuid" => RdbColumnType::Uuid,
            "timestamp" | "timestamptz" => {
                self.parse_optional_type_modifiers("timestamp precision", 0, 6, false)?;
                let with_tz = name == "timestamptz" || self.consume_kw("WITH");
                if (name == "timestamp" && with_tz) || (!with_tz && self.consume_kw("WITHOUT")) {
                    self.expect_kw("TIME")?;
                    self.expect_kw("ZONE")?;
                }
                if with_tz {
                    RdbColumnType::Timestamptz
                } else {
                    RdbColumnType::Timestamp
                }
            }
            "vector" => RdbColumnType::Vector(
                self.parse_optional_type_modifiers("vector dimension", 1, 16_384, false)?
                    .map(|d| d as u32),
            ),
            other => return Err(RdbError::syntax(format!("unsupported SQL type '{other}'"))),
        };

        if self.consume_if(&Token::LBracket) {
            self.expect(&Token::RBracket)?;
            base = RdbColumnType::Array(Box::new(base));
        }
        Ok(base)
    }

    fn parse_optional_type_modifiers(
        &mut self,
        label: &str,
        min: i64,
        max: i64,
        allow_scale: bool,
    ) -> RdbResult<Option<i64>> {
        if !self.consume_if(&Token::LParen) {
            return Ok(None);
        }
        let first = self.expect_type_modifier_int(label, min, max)?;
        if allow_scale && self.consume_if(&Token::Comma) {
            self.expect_type_modifier_int("numeric scale", 0, first)?;
        }
        self.expect(&Token::RParen)?;
        Ok(Some(first))
    }

    fn expect_type_modifier_int(&mut self, label: &str, min: i64, max: i64) -> RdbResult<i64> {
        match self.advance() {
            Token::IntLit(n) if (min..=max).contains(&n) => Ok(n),
            other => Err(RdbError::syntax(format!(
                "invalid {label} modifier {other:?}; expected integer in {min}..={max}"
            ))),
        }
    }
}
