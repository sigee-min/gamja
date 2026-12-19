//! Precedence-climbing SQL expression parser (`OR`, `AND`, `NOT`, comparisons, `IN`, `BETWEEN`,
//! `LIKE`/`ILIKE`, `IS [NOT] NULL`, `||`, arithmetic, `->`/`->>`, `<->`/`<=>`/`<#>`, `::cast`,
//! `CASE WHEN`, functions, `ARRAY[...]`, `$1` params).

use super::Parser;
use crate::sql::{
    ast::{AggCall, AggFunc, BinaryOp, Expr, UnaryOp},
    token::Token,
};
use contracts::rdb::{RdbError, RdbErrorCode, RdbResult, RdbValue};

impl Parser<'_> {
    pub(super) fn parse_expr(&mut self) -> RdbResult<Expr> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> RdbResult<Expr> {
        let mut left = self.parse_and()?;
        while self.consume_kw("OR") {
            let right = self.parse_and()?;
            left = Expr::Binary {
                left: Box::new(left),
                op: BinaryOp::Or,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> RdbResult<Expr> {
        let mut left = self.parse_not()?;
        while self.consume_kw("AND") {
            let right = self.parse_not()?;
            left = Expr::Binary {
                left: Box::new(left),
                op: BinaryOp::And,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> RdbResult<Expr> {
        if self.consume_kw("NOT") {
            let inner = self.parse_not()?;
            return Ok(Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(inner),
            });
        }
        self.parse_comparison()
    }

    fn parse_comparison(&mut self) -> RdbResult<Expr> {
        let mut left = self.parse_concat()?;
        loop {
            if self.consume_kw("IS") {
                let negated = self.consume_kw("NOT");
                if self.consume_kw("NULL") {
                    left = Expr::IsNull {
                        expr: Box::new(left),
                        negated,
                    };
                    continue;
                }
                if self.consume_kw("TRUE") {
                    left = Expr::Binary {
                        left: Box::new(left),
                        op: if negated {
                            BinaryOp::NotEq
                        } else {
                            BinaryOp::Eq
                        },
                        right: Box::new(Expr::Literal(RdbValue::Bool(true))),
                    };
                    continue;
                }
                if self.consume_kw("FALSE") {
                    left = Expr::Binary {
                        left: Box::new(left),
                        op: if negated {
                            BinaryOp::NotEq
                        } else {
                            BinaryOp::Eq
                        },
                        right: Box::new(Expr::Literal(RdbValue::Bool(false))),
                    };
                    continue;
                }
                return Err(RdbError::syntax("expected NULL/TRUE/FALSE after IS"));
            }

            let negated = if self.peek().is_kw("NOT")
                && (self.peek_at(1).is_kw("IN")
                    || self.peek_at(1).is_kw("BETWEEN")
                    || self.peek_at(1).is_kw("LIKE")
                    || self.peek_at(1).is_kw("ILIKE"))
            {
                self.advance();
                true
            } else {
                false
            };

            if self.consume_kw("IN") {
                self.expect(&Token::LParen)?;
                let mut list = Vec::new();
                if self.peek() != &Token::RParen {
                    loop {
                        list.push(self.parse_expr()?);
                        if !self.consume_if(&Token::Comma) {
                            break;
                        }
                    }
                }
                self.expect(&Token::RParen)?;
                left = Expr::InList {
                    expr: Box::new(left),
                    list,
                    negated,
                };
                continue;
            }

            if self.consume_kw("BETWEEN") {
                let low = self.parse_concat()?;
                self.expect_kw("AND")?;
                let high = self.parse_concat()?;
                left = Expr::Between {
                    expr: Box::new(left),
                    low: Box::new(low),
                    high: Box::new(high),
                    negated,
                };
                continue;
            }

            if self.consume_kw("LIKE") || self.consume_kw("ILIKE") {
                let is_ilike = matches!(
                    self.tokens.get(self.pos.saturating_sub(1)),
                    Some(Token::Ident(s)) if s.eq_ignore_ascii_case("ILIKE")
                );
                let right = self.parse_concat()?;
                let mut node = Expr::Binary {
                    left: Box::new(left),
                    op: if is_ilike {
                        BinaryOp::ILike
                    } else {
                        BinaryOp::Like
                    },
                    right: Box::new(right),
                };
                if negated {
                    node = Expr::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(node),
                    };
                }
                left = node;
                continue;
            }

            let op = match self.peek() {
                Token::Eq => BinaryOp::Eq,
                Token::NotEq => BinaryOp::NotEq,
                Token::Lt => BinaryOp::Lt,
                Token::LtEq => BinaryOp::LtEq,
                Token::Gt => BinaryOp::Gt,
                Token::GtEq => BinaryOp::GtEq,
                _ => break,
            };
            self.advance();
            let right = self.parse_concat()?;
            left = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_concat(&mut self) -> RdbResult<Expr> {
        let mut left = self.parse_additive()?;
        loop {
            let op = match self.peek() {
                Token::Concat => BinaryOp::Concat,
                Token::VecL2 => BinaryOp::VecL2,
                Token::VecCosine => BinaryOp::VecCosine,
                Token::VecInner => BinaryOp::VecInner,
                _ => break,
            };
            self.advance();
            let right = self.parse_additive()?;
            left = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> RdbResult<Expr> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek() {
                Token::Plus => BinaryOp::Add,
                Token::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> RdbResult<Expr> {
        let mut left = self.parse_json_arrow()?;
        loop {
            let op = match self.peek() {
                Token::Star => BinaryOp::Mul,
                Token::Slash => BinaryOp::Div,
                Token::Percent => BinaryOp::Mod,
                _ => break,
            };
            self.advance();
            let right = self.parse_json_arrow()?;
            left = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_json_arrow(&mut self) -> RdbResult<Expr> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Token::Arrow => BinaryOp::JsonArrow,
                Token::ArrowText => BinaryOp::JsonArrowText,
                _ => break,
            };
            self.advance();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                left: Box::new(left),
                op,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> RdbResult<Expr> {
        if self.consume_if(&Token::Minus) {
            let inner = self.parse_unary()?;
            return Ok(Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(inner),
            });
        }
        if self.consume_if(&Token::Plus) {
            let inner = self.parse_unary()?;
            return Ok(Expr::Unary {
                op: UnaryOp::Pos,
                expr: Box::new(inner),
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> RdbResult<Expr> {
        let mut node = self.parse_primary()?;
        while self.consume_if(&Token::DoubleColon) {
            let target = self.parse_column_type()?;
            node = Expr::Cast {
                expr: Box::new(node),
                target,
            };
        }
        Ok(node)
    }

    fn parse_primary(&mut self) -> RdbResult<Expr> {
        if self.consume_if(&Token::LParen) {
            let first = self.parse_expr()?;
            if self.consume_if(&Token::Comma) {
                let mut elems = vec![first];
                loop {
                    elems.push(self.parse_expr()?);
                    if !self.consume_if(&Token::Comma) {
                        break;
                    }
                }
                self.expect(&Token::RParen)?;
                return Ok(Expr::Row(elems));
            }
            self.expect(&Token::RParen)?;
            return Ok(first);
        }
        if self.consume_kw("NULL") {
            return Ok(Expr::Literal(RdbValue::Null));
        }
        if self.consume_kw("TRUE") {
            return Ok(Expr::Literal(RdbValue::Bool(true)));
        }
        if self.consume_kw("FALSE") {
            return Ok(Expr::Literal(RdbValue::Bool(false)));
        }
        if self.consume_kw("CURRENT_TIMESTAMP") {
            return Ok(Expr::Function {
                schema: None,
                name: "now".into(),
                args: Vec::new(),
                star: false,
                distinct: false,
            });
        }
        if self.consume_kw("CURRENT_USER") {
            return Ok(Expr::Function {
                schema: None,
                name: "current_user".into(),
                args: Vec::new(),
                star: false,
                distinct: false,
            });
        }
        if self.consume_kw("CURRENT_SCHEMA") {
            if self.consume_if(&Token::LParen) {
                self.expect(&Token::RParen)?;
            }
            return Ok(Expr::Function {
                schema: None,
                name: "current_schema".into(),
                args: Vec::new(),
                star: false,
                distinct: false,
            });
        }
        if self.consume_kw("CASE") {
            return self.parse_case();
        }
        if self.consume_kw("CAST") {
            self.expect(&Token::LParen)?;
            let inner = self.parse_expr()?;
            self.expect_kw("AS")?;
            let target = self.parse_column_type()?;
            self.expect(&Token::RParen)?;
            return Ok(Expr::Cast {
                expr: Box::new(inner),
                target,
            });
        }
        if self.consume_kw("ARRAY") && self.consume_if(&Token::LBracket) {
            let mut elems = Vec::new();
            if self.peek() != &Token::RBracket {
                loop {
                    elems.push(self.parse_expr()?);
                    if !self.consume_if(&Token::Comma) {
                        break;
                    }
                }
            }
            self.expect(&Token::RBracket)?;
            return Ok(Expr::Array(elems));
        }

        match self.advance() {
            Token::IntLit(v) => Ok(Expr::Literal(RdbValue::Int8(v))),
            Token::FloatLit(v) => Ok(Expr::Literal(RdbValue::Float8(v))),
            Token::StringLit(s) => Ok(Expr::Literal(RdbValue::Text(s))),
            Token::Param(idx) => Ok(Expr::Param(idx)),
            Token::Ident(raw) => self.parse_ident_or_call(raw.to_ascii_lowercase()),
            Token::QuotedIdent(raw) => self.parse_ident_or_call(raw),
            other => Err(RdbError::syntax(format!(
                "unexpected token {other:?} in expression"
            ))),
        }
    }

    fn parse_ident_or_call(&mut self, first: String) -> RdbResult<Expr> {
        if self.consume_if(&Token::Dot) {
            let second = self.expect_ident()?;
            if self.consume_if(&Token::LParen) {
                return self.parse_fn_args(Some(first), second);
            }
            return Ok(Expr::Column {
                table: Some(first),
                name: second,
            });
        }
        if self.consume_if(&Token::LParen) {
            return self.parse_fn_args(None, first);
        }
        Ok(Expr::Column {
            table: None,
            name: first,
        })
    }

    fn parse_fn_args(&mut self, schema: Option<String>, name: String) -> RdbResult<Expr> {
        let (args, star, distinct) = if self.consume_if(&Token::Star) {
            self.expect(&Token::RParen)?;
            (Vec::new(), true, false)
        } else {
            let distinct = self.consume_kw("DISTINCT");
            let mut args = Vec::new();
            if self.peek() != &Token::RParen {
                loop {
                    args.push(self.parse_expr()?);
                    if !self.consume_if(&Token::Comma) {
                        break;
                    }
                }
            }
            self.expect(&Token::RParen)?;
            (args, false, distinct)
        };
        if schema.is_none()
            && let Some(func) = AggFunc::from_name(&name)
        {
            let call = if star {
                if func != AggFunc::Count {
                    return Err(RdbError::syntax(format!(
                        "{}(*) is not supported",
                        func.as_str()
                    )));
                }
                AggCall::CountStar
            } else {
                let [expr] = <[Expr; 1]>::try_from(args).map_err(|args| {
                    RdbError::syntax(format!(
                        "{}() requires exactly 1 argument, got {}",
                        func.as_str(),
                        args.len()
                    ))
                })?;
                AggCall::Expr {
                    func,
                    expr: Box::new(expr),
                    distinct,
                }
            };
            return Ok(Expr::Aggregate(call));
        }
        if star || distinct {
            return Err(if schema.is_some() {
                RdbError::new(
                    RdbErrorCode::UndefinedFunction,
                    format!("function {name}() does not exist"),
                )
            } else if star {
                RdbError::syntax(format!("{name}(*) is not supported"))
            } else {
                RdbError::syntax(format!("DISTINCT is not supported for {name}()"))
            });
        }
        if schema.is_none() && name.eq_ignore_ascii_case("row") {
            return Ok(Expr::Row(args));
        }
        Ok(Expr::Function {
            schema,
            name,
            args,
            star: false,
            distinct: false,
        })
    }

    fn parse_case(&mut self) -> RdbResult<Expr> {
        let operand = if !self.peek().is_kw("WHEN") {
            Some(Box::new(self.parse_expr()?))
        } else {
            None
        };
        let mut when_then = Vec::new();
        while self.consume_kw("WHEN") {
            let cond = self.parse_expr()?;
            self.expect_kw("THEN")?;
            let result = self.parse_expr()?;
            when_then.push((cond, result));
        }
        if when_then.is_empty() {
            return Err(RdbError::syntax("CASE must have at least one WHEN clause"));
        }
        let else_expr = if self.consume_kw("ELSE") {
            Some(Box::new(self.parse_expr()?))
        } else {
            None
        };
        self.expect_kw("END")?;
        Ok(Expr::Case {
            operand,
            when_then,
            else_expr,
        })
    }
}
