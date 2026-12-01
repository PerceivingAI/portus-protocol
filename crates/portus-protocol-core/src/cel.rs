//! Bounded deterministic CEL lexer, AST parser, and fail-closed evaluator (`PORTUS-SEC-009`).

use serde_json::{Map, Number, Value};

use crate::contracts::{IntentPacket, RoleContract};
use crate::errors::CoreError;

/// Maximum source length of a CEL expression (`PORTUS-SEC-009`).
pub const MAX_CEL_LENGTH: usize = 2048;
/// Maximum AST recursion depth (`PORTUS-SEC-009`).
pub const MAX_CEL_DEPTH: usize = 32;
/// Maximum string concatenation output length (`PORTUS-SEC-009`).
pub const MAX_CEL_STRING_RESULT_LENGTH: usize = 8192;

#[derive(Debug, Clone, PartialEq)]
enum CelTokenKind {
    Number(f64),
    String(String),
    Bool(bool),
    Null,
    Ident(String),
    Op(String),
    Punct(char),
    Eof,
}

#[derive(Debug, Clone)]
struct CelToken {
    kind: CelTokenKind,
    raw: String,
    position: usize,
}

/// Supported binary operators in the deterministic CEL subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CelBinaryOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

impl CelBinaryOp {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Or => "||",
            Self::And => "&&",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::In => "in",
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
        }
    }
}

/// Supported unary operators in the deterministic CEL subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CelUnaryOp {
    Not,
    Neg,
}

/// Typed AST node for bounded deterministic CEL expressions.
#[derive(Debug, Clone, PartialEq)]
pub enum CelAst {
    Literal(Value),
    Identifier(String),
    MemberAccess {
        object: Box<CelAst>,
        property: String,
    },
    IndexAccess {
        object: Box<CelAst>,
        index: Box<CelAst>,
    },
    UnaryOp {
        operator: CelUnaryOp,
        operand: Box<CelAst>,
    },
    BinaryOp {
        operator: CelBinaryOp,
        left: Box<CelAst>,
        right: Box<CelAst>,
    },
    TernaryOp {
        condition: Box<CelAst>,
        consequent: Box<CelAst>,
        alternate: Box<CelAst>,
    },
    CallExpr {
        callee: String,
        receiver: Option<Box<CelAst>>,
        args: Vec<CelAst>,
    },
    ListLiteral(Vec<CelAst>),
}

/// Outcome of validating a CEL expression string.
#[derive(Debug, Clone)]
pub struct CelValidationOutcome {
    pub valid: bool,
    pub error: Option<String>,
    pub ast: Option<CelAst>,
}

/// Outcome of evaluating a CEL expression against an activation context.
#[derive(Debug, Clone)]
pub struct CelEvaluationResult {
    pub passed: bool,
    pub result_value: Option<Value>,
    pub error: Option<String>,
}

fn is_forbidden_property(name: &str) -> bool {
    matches!(name, "__proto__" | "constructor" | "prototype")
}

fn is_allowed_global_function(name: &str) -> bool {
    matches!(name, "has" | "size" | "abs")
}

fn is_allowed_receiver_method(name: &str) -> bool {
    matches!(name, "size" | "startsWith" | "endsWith" | "contains")
}

#[allow(clippy::too_many_lines)]
fn tokenize_cel(source: &str) -> Result<Vec<CelToken>, CoreError> {
    if source.trim().is_empty() {
        return Err(CoreError::Cel("CEL expression must not be empty.".to_owned()));
    }
    if source.len() > MAX_CEL_LENGTH {
        return Err(CoreError::Cel(format!(
            "CEL expression length ({}) exceeds maximum of {MAX_CEL_LENGTH} characters.",
            source.len()
        )));
    }

    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];

        if ch.is_whitespace() {
            i += 1;
            continue;
        }

        if ch == '"' || ch == '\'' {
            let quote = ch;
            let start = i;
            i += 1;
            let mut str_val = String::new();
            let mut closed = false;

            while i < chars.len() {
                let cur = chars[i];
                if cur == '\\' {
                    if i + 1 >= chars.len() {
                        return Err(CoreError::Cel(format!(
                            "Unterminated escape sequence in string literal at position {start}."
                        )));
                    }
                    let next = chars[i + 1];
                    match next {
                        'n' => str_val.push('\n'),
                        'r' => str_val.push('\r'),
                        't' => str_val.push('\t'),
                        '\\' => str_val.push('\\'),
                        '"' => str_val.push('"'),
                        '\'' => str_val.push('\''),
                        other => str_val.push(other),
                    }
                    i += 2;
                    continue;
                }
                if cur == quote {
                    closed = true;
                    i += 1;
                    break;
                }
                str_val.push(cur);
                i += 1;
            }

            if !closed {
                return Err(CoreError::Cel(format!(
                    "Unterminated string literal starting at position {start}."
                )));
            }

            let raw: String = chars[start..i].iter().collect();
            tokens.push(CelToken {
                kind: CelTokenKind::String(str_val),
                raw,
                position: start,
            });
            continue;
        }

        if ch.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                i += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let raw: String = chars[start..i].iter().collect();
            let parsed = raw.parse::<f64>().map_err(|_| {
                CoreError::Cel(format!("Invalid numeric literal '{raw}' at position {start}."))
            })?;
            if !parsed.is_finite() {
                return Err(CoreError::Cel(format!(
                    "Invalid numeric literal '{raw}' at position {start}."
                )));
            }
            tokens.push(CelToken {
                kind: CelTokenKind::Number(parsed),
                raw,
                position: start,
            });
            continue;
        }

        if i + 1 < chars.len() {
            let two: String = [ch, chars[i + 1]].iter().collect();
            if matches!(two.as_str(), "||" | "&&" | "==" | "!=" | "<=" | ">=") {
                tokens.push(CelToken {
                    kind: CelTokenKind::Op(two.clone()),
                    raw: two,
                    position: i,
                });
                i += 2;
                continue;
            }
        }

        if matches!(ch, '<' | '>' | '!' | '+' | '-' | '*' | '/' | '%') {
            let s = ch.to_string();
            tokens.push(CelToken {
                kind: CelTokenKind::Op(s.clone()),
                raw: s,
                position: i,
            });
            i += 1;
            continue;
        }

        if matches!(ch, '.' | ',' | '(' | ')' | '[' | ']' | '?' | ':') {
            tokens.push(CelToken {
                kind: CelTokenKind::Punct(ch),
                raw: ch.to_string(),
                position: i,
            });
            i += 1;
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let kind = match word.as_str() {
                "true" => CelTokenKind::Bool(true),
                "false" => CelTokenKind::Bool(false),
                "null" => CelTokenKind::Null,
                "in" => CelTokenKind::Op("in".to_owned()),
                _ => {
                    if is_forbidden_property(&word) {
                        return Err(CoreError::Cel(format!(
                            "Forbidden identifier '{word}' at position {start}."
                        )));
                    }
                    CelTokenKind::Ident(word.clone())
                }
            };
            tokens.push(CelToken {
                kind,
                raw: word,
                position: start,
            });
            continue;
        }

        return Err(CoreError::Cel(format!(
            "Unexpected character '{ch}' at position {i} in CEL expression."
        )));
    }

    tokens.push(CelToken {
        kind: CelTokenKind::Eof,
        raw: String::new(),
        position: chars.len(),
    });
    Ok(tokens)
}

struct CelParser<'a> {
    tokens: &'a [CelToken],
    pos: usize,
}

impl<'a> CelParser<'a> {
    const fn new(tokens: &'a [CelToken]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn parse_root(&mut self) -> Result<CelAst, CoreError> {
        let expr = self.parse_conditional(1)?;
        let next = self.peek();
        if next.kind != CelTokenKind::Eof {
            return Err(CoreError::Cel(format!(
                "Unexpected token '{}' at position {}.",
                next.raw, next.position
            )));
        }
        Ok(expr)
    }

    fn check_depth(depth: usize) -> Result<(), CoreError> {
        if depth > MAX_CEL_DEPTH {
            return Err(CoreError::Cel(format!(
                "CEL expression nesting depth exceeds maximum of {MAX_CEL_DEPTH}."
            )));
        }
        Ok(())
    }

    fn peek(&self) -> &'a CelToken {
        &self.tokens[self.pos]
    }

    fn consume(&mut self) -> &'a CelToken {
        let tok = &self.tokens[self.pos];
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn match_punct(&mut self, expected: char) -> bool {
        if self.peek().kind == CelTokenKind::Punct(expected) {
            self.consume();
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, expected: char) -> Result<(), CoreError> {
        let tok = self.peek();
        if tok.kind != CelTokenKind::Punct(expected) {
            let found = if tok.raw.is_empty() {
                "EOF"
            } else {
                tok.raw.as_str()
            };
            return Err(CoreError::Cel(format!(
                "Expected '{expected}' at position {}, found '{found}'.",
                tok.position
            )));
        }
        self.consume();
        Ok(())
    }

    const MAX_CHAIN_LEN: usize = 64;

    fn parse_conditional(&mut self, depth: usize) -> Result<CelAst, CoreError> {
        Self::check_depth(depth)?;
        let condition = self.parse_logical_or(depth)?;
        if self.match_punct('?') {
            let consequent = self.parse_conditional(depth + 1)?;
            self.expect_punct(':')?;
            let alternate = self.parse_conditional(depth + 1)?;
            return Ok(CelAst::TernaryOp {
                condition: Box::new(condition),
                consequent: Box::new(consequent),
                alternate: Box::new(alternate),
            });
        }
        Ok(condition)
    }

    fn parse_logical_or(&mut self, depth: usize) -> Result<CelAst, CoreError> {
        Self::check_depth(depth)?;
        let mut left = self.parse_logical_and(depth)?;
        let mut chain = 0_usize;
        while matches!(&self.peek().kind, CelTokenKind::Op(op) if op == "||") {
            chain += 1;
            if chain > Self::MAX_CHAIN_LEN {
                return Err(CoreError::Cel(format!(
                    "CEL expression exceeds maximum chained operator limit ({}).",
                    Self::MAX_CHAIN_LEN
                )));
            }
            self.consume();
            let right = self.parse_logical_and(depth)?;
            left = CelAst::BinaryOp {
                operator: CelBinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_logical_and(&mut self, depth: usize) -> Result<CelAst, CoreError> {
        Self::check_depth(depth)?;
        let mut left = self.parse_relation(depth)?;
        let mut chain = 0_usize;
        while matches!(&self.peek().kind, CelTokenKind::Op(op) if op == "&&") {
            chain += 1;
            if chain > Self::MAX_CHAIN_LEN {
                return Err(CoreError::Cel(format!(
                    "CEL expression exceeds maximum chained operator limit ({}).",
                    Self::MAX_CHAIN_LEN
                )));
            }
            self.consume();
            let right = self.parse_relation(depth)?;
            left = CelAst::BinaryOp {
                operator: CelBinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_relation(&mut self, depth: usize) -> Result<CelAst, CoreError> {
        Self::check_depth(depth)?;
        let mut left = self.parse_additive(depth)?;
        let mut chain = 0_usize;
        loop {
            let op = match &self.peek().kind {
                CelTokenKind::Op(s) => match s.as_str() {
                    "==" => Some(CelBinaryOp::Eq),
                    "!=" => Some(CelBinaryOp::Ne),
                    "<" => Some(CelBinaryOp::Lt),
                    "<=" => Some(CelBinaryOp::Le),
                    ">" => Some(CelBinaryOp::Gt),
                    ">=" => Some(CelBinaryOp::Ge),
                    "in" => Some(CelBinaryOp::In),
                    _ => None,
                },
                _ => None,
            };
            let Some(operator) = op else { break };
            chain += 1;
            if chain > Self::MAX_CHAIN_LEN {
                return Err(CoreError::Cel(format!(
                    "CEL expression exceeds maximum chained operator limit ({}).",
                    Self::MAX_CHAIN_LEN
                )));
            }
            self.consume();
            let right = self.parse_additive(depth)?;
            left = CelAst::BinaryOp {
                operator,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self, depth: usize) -> Result<CelAst, CoreError> {
        Self::check_depth(depth)?;
        let mut left = self.parse_multiplicative(depth)?;
        let mut chain = 0_usize;
        loop {
            let op = match &self.peek().kind {
                CelTokenKind::Op(s) if s == "+" => Some(CelBinaryOp::Add),
                CelTokenKind::Op(s) if s == "-" => Some(CelBinaryOp::Sub),
                _ => None,
            };
            let Some(operator) = op else { break };
            chain += 1;
            if chain > Self::MAX_CHAIN_LEN {
                return Err(CoreError::Cel(format!(
                    "CEL expression exceeds maximum chained operator limit ({}).",
                    Self::MAX_CHAIN_LEN
                )));
            }
            self.consume();
            let right = self.parse_multiplicative(depth)?;
            left = CelAst::BinaryOp {
                operator,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self, depth: usize) -> Result<CelAst, CoreError> {
        Self::check_depth(depth)?;
        let mut left = self.parse_unary(depth)?;
        let mut chain = 0_usize;
        loop {
            let op = match &self.peek().kind {
                CelTokenKind::Op(s) if s == "*" => Some(CelBinaryOp::Mul),
                CelTokenKind::Op(s) if s == "/" => Some(CelBinaryOp::Div),
                CelTokenKind::Op(s) if s == "%" => Some(CelBinaryOp::Rem),
                _ => None,
            };
            let Some(operator) = op else { break };
            chain += 1;
            if chain > Self::MAX_CHAIN_LEN {
                return Err(CoreError::Cel(format!(
                    "CEL expression exceeds maximum chained operator limit ({}).",
                    Self::MAX_CHAIN_LEN
                )));
            }
            self.consume();
            let right = self.parse_unary(depth)?;
            left = CelAst::BinaryOp {
                operator,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<CelAst, CoreError> {
        Self::check_depth(depth)?;
        let op = match &self.peek().kind {
            CelTokenKind::Op(s) if s == "!" => Some(CelUnaryOp::Not),
            CelTokenKind::Op(s) if s == "-" => Some(CelUnaryOp::Neg),
            _ => None,
        };
        if let Some(operator) = op {
            self.consume();
            let operand = self.parse_unary(depth + 1)?;
            return Ok(CelAst::UnaryOp {
                operator,
                operand: Box::new(operand),
            });
        }
        self.parse_postfix(depth)
    }

    fn parse_postfix(&mut self, depth: usize) -> Result<CelAst, CoreError> {
        Self::check_depth(depth)?;
        let mut node = self.parse_primary(depth)?;
        let mut chain = 0_usize;
        loop {
            if self.match_punct('.') {
                chain += 1;
                if chain > Self::MAX_CHAIN_LEN {
                    return Err(CoreError::Cel(format!(
                        "CEL expression exceeds maximum postfix chain limit ({}).",
                        Self::MAX_CHAIN_LEN
                    )));
                }
                let tok = self.peek();
                let CelTokenKind::Ident(prop_name) = &tok.kind else {
                    return Err(CoreError::Cel(format!(
                        "Expected property identifier after '.' at position {}.",
                        tok.position
                    )));
                };
                let prop_name = prop_name.clone();
                let pos = tok.position;
                self.consume();

                if is_forbidden_property(&prop_name) {
                    return Err(CoreError::Cel(format!(
                        "Forbidden property '{prop_name}' at position {pos}."
                    )));
                }

                if self.match_punct('(') {
                    if !is_allowed_receiver_method(&prop_name) {
                        return Err(CoreError::Cel(format!(
                            "Unsupported receiver method '.{prop_name}()' at position {pos}."
                        )));
                    }
                    let args = self.parse_arg_list(depth + 1)?;
                    node = CelAst::CallExpr {
                        callee: prop_name,
                        receiver: Some(Box::new(node)),
                        args,
                    };
                } else {
                    node = CelAst::MemberAccess {
                        object: Box::new(node),
                        property: prop_name,
                    };
                }
                continue;
            }

            if self.match_punct('[') {
                chain += 1;
                if chain > Self::MAX_CHAIN_LEN {
                    return Err(CoreError::Cel(format!(
                        "CEL expression exceeds maximum postfix chain limit ({}).",
                        Self::MAX_CHAIN_LEN
                    )));
                }
                let index = self.parse_conditional(depth + 1)?;
                self.expect_punct(']')?;
                node = CelAst::IndexAccess {
                    object: Box::new(node),
                    index: Box::new(index),
                };
                continue;
            }

            break;
        }
        Ok(node)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<CelAst, CoreError> {
        Self::check_depth(depth)?;
        let tok = self.peek();
        match &tok.kind {
            CelTokenKind::Number(n) => {
                let n = *n;
                self.consume();
                let num = Number::from_f64(n).ok_or_else(|| {
                    CoreError::Cel("Non-finite numeric literal in CEL expression.".to_owned())
                })?;
                Ok(CelAst::Literal(Value::Number(num)))
            }
            CelTokenKind::String(s) => {
                let s = s.clone();
                self.consume();
                Ok(CelAst::Literal(Value::String(s)))
            }
            CelTokenKind::Bool(b) => {
                let b = *b;
                self.consume();
                Ok(CelAst::Literal(Value::Bool(b)))
            }
            CelTokenKind::Null => {
                self.consume();
                Ok(CelAst::Literal(Value::Null))
            }
            CelTokenKind::Punct('(') => {
                self.consume();
                let inner = self.parse_conditional(depth + 1)?;
                self.expect_punct(')')?;
                Ok(inner)
            }
            CelTokenKind::Punct('[') => {
                self.consume();
                let mut elements = Vec::new();
                if !self.match_punct(']') {
                    loop {
                        elements.push(self.parse_conditional(depth + 1)?);
                        if self.match_punct(',') {
                            if self.match_punct(']') {
                                break;
                            }
                            continue;
                        }
                        self.expect_punct(']')?;
                        break;
                    }
                }
                Ok(CelAst::ListLiteral(elements))
            }
            CelTokenKind::Ident(name) => {
                let name = name.clone();
                let pos = tok.position;
                self.consume();
                if self.match_punct('(') {
                    if !is_allowed_global_function(&name) {
                        return Err(CoreError::Cel(format!(
                            "Unsupported CEL function '{name}()' at position {pos}."
                        )));
                    }
                    let args = self.parse_arg_list(depth + 1)?;
                    if name == "has" && args.len() != 1 {
                        return Err(CoreError::Cel(format!(
                            "CEL macro 'has()' requires exactly 1 member-access argument at position {pos}."
                        )));
                    }
                    return Ok(CelAst::CallExpr {
                        callee: name,
                        receiver: None,
                        args,
                    });
                }
                Ok(CelAst::Identifier(name))
            }
            _ => {
                let found = if tok.raw.is_empty() {
                    "EOF"
                } else {
                    tok.raw.as_str()
                };
                Err(CoreError::Cel(format!(
                    "Unexpected token '{found}' at position {}.",
                    tok.position
                )))
            }
        }
    }

    fn parse_arg_list(&mut self, depth: usize) -> Result<Vec<CelAst>, CoreError> {
        let mut args = Vec::new();
        if self.match_punct(')') {
            return Ok(args);
        }
        loop {
            args.push(self.parse_conditional(depth + 1)?);
            if self.match_punct(',') {
                continue;
            }
            self.expect_punct(')')?;
            break;
        }
        Ok(args)
    }
}

/// Parses a CEL expression string into a bounded `CelAst`.
///
/// # Errors
/// Returns `CoreError::Cel` if tokenization or parsing fails or violates depth/length bounds.
pub fn parse_cel_expression(source: &str) -> Result<CelAst, CoreError> {
    let tokens = tokenize_cel(source)?;
    let mut parser = CelParser::new(&tokens);
    parser.parse_root()
}

/// Validates a `custom_cel_expression` string and returns a `CelValidationOutcome`.
#[must_use]
pub fn validate_cel_expression(source: &str) -> CelValidationOutcome {
    match parse_cel_expression(source) {
        Ok(ast) => CelValidationOutcome {
            valid: true,
            error: None,
            ast: Some(ast),
        },
        Err(err) => CelValidationOutcome {
            valid: false,
            error: Some(err.to_string()),
            ast: None,
        },
    }
}

/// Internal sentinel representing `undefined` (distinct from JSON `null`).
#[derive(Debug, Clone)]
enum EvalVal {
    Undefined,
    Value(Value),
}

impl EvalVal {
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Value(Value::Bool(b)) => Some(*b),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Value(Value::Number(n)) => n.as_f64(),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Value(Value::String(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    fn equals(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Undefined, Self::Undefined) => true,
            (Self::Value(a), Self::Value(b)) => json_strict_equal(a, b),
            _ => false,
        }
    }
}

#[allow(clippy::float_cmp)]
fn json_strict_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(fx), Some(fy)) => fx == fy,
            _ => x == y,
        },
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(l, r)| json_strict_equal(l, r))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|yv| json_strict_equal(v, yv)))
        }
        _ => false,
    }
}

fn get_safe_property(target: &EvalVal, prop: &str) -> EvalVal {
    if is_forbidden_property(prop) {
        return EvalVal::Undefined;
    }
    match target {
        EvalVal::Value(Value::Object(map)) => map
            .get(prop)
            .cloned()
            .map_or(EvalVal::Undefined, EvalVal::Value),
        _ => EvalVal::Undefined,
    }
}

const MAX_CEL_EVAL_DEPTH: usize = 128;

fn evaluate_has_macro(
    arg: &CelAst,
    context: &Map<String, Value>,
    eval_depth: usize,
) -> Result<bool, CoreError> {
    match arg {
        CelAst::Identifier(name) => {
            Ok(!is_forbidden_property(name) && context.contains_key(name))
        }
        CelAst::MemberAccess { object, property } => {
            if is_forbidden_property(property) {
                return Ok(false);
            }
            match evaluate_ast_inner(object, context, eval_depth + 1) {
                Ok(EvalVal::Value(Value::Object(map))) => Ok(map.contains_key(property)),
                _ => Ok(false),
            }
        }
        _ => Err(CoreError::Cel(
            "CEL 'has()' macro argument must be an identifier or member-access path (e.g. has(payload.data.po_reference))."
                .to_owned(),
        )),
    }
}

#[allow(clippy::too_many_lines)]
fn evaluate_binary(
    op: CelBinaryOp,
    left_node: &CelAst,
    right_node: &CelAst,
    context: &Map<String, Value>,
    eval_depth: usize,
) -> Result<EvalVal, CoreError> {
    if op == CelBinaryOp::And {
        let left_val = evaluate_ast_inner(left_node, context, eval_depth + 1)?
            .as_bool()
            .ok_or_else(|| {
                CoreError::Cel("Left operand of '&&' must evaluate to a boolean.".to_owned())
            })?;
        if !left_val {
            return Ok(EvalVal::Value(Value::Bool(false)));
        }
        let right_val = evaluate_ast_inner(right_node, context, eval_depth + 1)?
            .as_bool()
            .ok_or_else(|| {
                CoreError::Cel("Right operand of '&&' must evaluate to a boolean.".to_owned())
            })?;
        return Ok(EvalVal::Value(Value::Bool(right_val)));
    }

    if op == CelBinaryOp::Or {
        let left_val = evaluate_ast_inner(left_node, context, eval_depth + 1)?
            .as_bool()
            .ok_or_else(|| {
                CoreError::Cel("Left operand of '||' must evaluate to a boolean.".to_owned())
            })?;
        if left_val {
            return Ok(EvalVal::Value(Value::Bool(true)));
        }
        let right_val = evaluate_ast_inner(right_node, context, eval_depth + 1)?
            .as_bool()
            .ok_or_else(|| {
                CoreError::Cel("Right operand of '||' must evaluate to a boolean.".to_owned())
            })?;
        return Ok(EvalVal::Value(Value::Bool(right_val)));
    }

    let left = evaluate_ast_inner(left_node, context, eval_depth + 1)?;
    let right = evaluate_ast_inner(right_node, context, eval_depth + 1)?;

    match op {
        CelBinaryOp::Eq => Ok(EvalVal::Value(Value::Bool(left.equals(&right)))),
        CelBinaryOp::Ne => Ok(EvalVal::Value(Value::Bool(!left.equals(&right)))),
        CelBinaryOp::In => match right {
            EvalVal::Value(Value::Array(arr)) => {
                let found = match left {
                    EvalVal::Value(lv) => arr.iter().any(|item| json_strict_equal(item, &lv)),
                    EvalVal::Undefined => false,
                };
                Ok(EvalVal::Value(Value::Bool(found)))
            }
            EvalVal::Value(Value::Object(map)) => {
                let Some(key) = left.as_str() else {
                    return Err(CoreError::Cel(
                        "Right operand of 'in' must be a list or map/object.".to_owned(),
                    ));
                };
                Ok(EvalVal::Value(Value::Bool(
                    !is_forbidden_property(key) && map.contains_key(key),
                )))
            }
            _ => Err(CoreError::Cel(
                "Right operand of 'in' must be a list or map/object.".to_owned(),
            )),
        },
        CelBinaryOp::Lt | CelBinaryOp::Le | CelBinaryOp::Gt | CelBinaryOp::Ge => {
            if let (Some(l), Some(r)) = (left.as_f64(), right.as_f64()) {
                let res = match op {
                    CelBinaryOp::Lt => l < r,
                    CelBinaryOp::Le => l <= r,
                    CelBinaryOp::Gt => l > r,
                    CelBinaryOp::Ge => l >= r,
                    _ => false,
                };
                return Ok(EvalVal::Value(Value::Bool(res)));
            }
            if let (Some(l), Some(r)) = (left.as_str(), right.as_str()) {
                let res = match op {
                    CelBinaryOp::Lt => l < r,
                    CelBinaryOp::Le => l <= r,
                    CelBinaryOp::Gt => l > r,
                    CelBinaryOp::Ge => l >= r,
                    _ => false,
                };
                return Ok(EvalVal::Value(Value::Bool(res)));
            }
            Err(CoreError::Cel(format!(
                "Relational operator '{}' requires two numbers or two strings.",
                op.as_str()
            )))
        }
        CelBinaryOp::Add => {
            if let (Some(l), Some(r)) = (left.as_f64(), right.as_f64()) {
                let sum = l + r;
                let num = Number::from_f64(sum).ok_or_else(|| {
                    CoreError::Cel("Numeric overflow in CEL '+' operation.".to_owned())
                })?;
                return Ok(EvalVal::Value(Value::Number(num)));
            }
            if let (Some(l), Some(r)) = (left.as_str(), right.as_str()) {
                if l.len() + r.len() > MAX_CEL_STRING_RESULT_LENGTH {
                    return Err(CoreError::Cel(format!(
                        "CEL string concatenation exceeds maximum length of {MAX_CEL_STRING_RESULT_LENGTH} characters."
                    )));
                }
                return Ok(EvalVal::Value(Value::String(format!("{l}{r}"))));
            }
            Err(CoreError::Cel(
                "Operator '+' requires two numbers or two strings.".to_owned(),
            ))
        }
        CelBinaryOp::Sub | CelBinaryOp::Mul | CelBinaryOp::Div | CelBinaryOp::Rem => {
            let (Some(l), Some(r)) = (left.as_f64(), right.as_f64()) else {
                return Err(CoreError::Cel(format!(
                    "Arithmetic operator '{}' requires numeric operands.",
                    op.as_str()
                )));
            };
            let result = match op {
                CelBinaryOp::Sub => l - r,
                CelBinaryOp::Mul => l * r,
                CelBinaryOp::Div => {
                    if r == 0.0 {
                        return Err(CoreError::Cel(
                            "Division or modulo by zero in CEL expression.".to_owned(),
                        ));
                    }
                    l / r
                }
                CelBinaryOp::Rem => {
                    if r == 0.0 {
                        return Err(CoreError::Cel(
                            "Division or modulo by zero in CEL expression.".to_owned(),
                        ));
                    }
                    l % r
                }
                _ => 0.0,
            };
            let num = Number::from_f64(result).ok_or_else(|| {
                CoreError::Cel(format!("Numeric overflow in CEL '{}' operation.", op.as_str()))
            })?;
            Ok(EvalVal::Value(Value::Number(num)))
        }
        CelBinaryOp::Or | CelBinaryOp::And => unreachable!(),
    }
}

#[allow(clippy::too_many_lines)]
fn evaluate_ast_inner(
    node: &CelAst,
    context: &Map<String, Value>,
    eval_depth: usize,
) -> Result<EvalVal, CoreError> {
    if eval_depth > MAX_CEL_EVAL_DEPTH {
        return Err(CoreError::Cel(format!(
            "CEL expression exceeds maximum evaluation depth ({MAX_CEL_EVAL_DEPTH})."
        )));
    }
    match node {
        CelAst::Literal(v) => Ok(EvalVal::Value(v.clone())),
        CelAst::Identifier(name) => {
            if is_forbidden_property(name) {
                Ok(EvalVal::Undefined)
            } else {
                Ok(context
                    .get(name)
                    .cloned()
                    .map_or(EvalVal::Undefined, EvalVal::Value))
            }
        }
        CelAst::MemberAccess { object, property } => {
            let obj = evaluate_ast_inner(object, context, eval_depth + 1)?;
            if matches!(obj, EvalVal::Undefined | EvalVal::Value(Value::Null)) {
                return Err(CoreError::Cel(format!(
                    "Cannot access property '{property}' on null or undefined."
                )));
            }
            Ok(get_safe_property(&obj, property))
        }
        CelAst::IndexAccess { object, index } => {
            let obj = evaluate_ast_inner(object, context, eval_depth + 1)?;
            let idx = evaluate_ast_inner(index, context, eval_depth + 1)?;
            match obj {
                EvalVal::Value(Value::Array(arr)) => {
                    let Some(f) = idx.as_f64() else {
                        return Err(CoreError::Cel("List index out of bounds.".to_owned()));
                    };
                    if f.fract() != 0.0 || f < 0.0 {
                        return Err(CoreError::Cel(format!("List index out of bounds: {f}.")));
                    }
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let i = f as usize;
                    arr.get(i)
                        .cloned()
                        .map(EvalVal::Value)
                        .ok_or_else(|| CoreError::Cel(format!("List index out of bounds: {i}.")))
                }
                EvalVal::Value(Value::Object(_)) => {
                    let Some(key) = idx.as_str() else {
                        return Err(CoreError::Cel(
                            "Invalid index access target or key type.".to_owned(),
                        ));
                    };
                    Ok(get_safe_property(&obj, key))
                }
                _ => Err(CoreError::Cel(
                    "Invalid index access target or key type.".to_owned(),
                )),
            }
        }
        CelAst::ListLiteral(elements) => {
            let mut out = Vec::with_capacity(elements.len());
            for el in elements {
                match evaluate_ast_inner(el, context, eval_depth + 1)? {
                    EvalVal::Value(v) => out.push(v),
                    EvalVal::Undefined => out.push(Value::Null),
                }
            }
            Ok(EvalVal::Value(Value::Array(out)))
        }
        CelAst::UnaryOp { operator, operand } => {
            let val = evaluate_ast_inner(operand, context, eval_depth + 1)?;
            match operator {
                CelUnaryOp::Not => {
                    let b = val.as_bool().ok_or_else(|| {
                        CoreError::Cel("Unary '!' requires a boolean operand.".to_owned())
                    })?;
                    Ok(EvalVal::Value(Value::Bool(!b)))
                }
                CelUnaryOp::Neg => {
                    let n = val.as_f64().ok_or_else(|| {
                        CoreError::Cel("Unary '-' requires a numeric operand.".to_owned())
                    })?;
                    let num = Number::from_f64(-n)
                        .ok_or_else(|| CoreError::Cel("Numeric overflow in unary '-'.".to_owned()))?;
                    Ok(EvalVal::Value(Value::Number(num)))
                }
            }
        }
        CelAst::BinaryOp {
            operator,
            left,
            right,
        } => evaluate_binary(*operator, left, right, context, eval_depth + 1),
        CelAst::TernaryOp {
            condition,
            consequent,
            alternate,
        } => {
            let cond = evaluate_ast_inner(condition, context, eval_depth + 1)?
                .as_bool()
                .ok_or_else(|| {
                    CoreError::Cel("Ternary condition must evaluate to a boolean.".to_owned())
                })?;
            if cond {
                evaluate_ast_inner(consequent, context, eval_depth + 1)
            } else {
                evaluate_ast_inner(alternate, context, eval_depth + 1)
            }
        }
        CelAst::CallExpr {
            callee,
            receiver,
            args,
        } => {
            if let Some(recv_node) = receiver {
                let recv = evaluate_ast_inner(recv_node, context, eval_depth + 1)?;
                if callee == "size" {
                    if !args.is_empty() {
                        return Err(CoreError::Cel(".size() takes 0 arguments.".to_owned()));
                    }
                    let len = match recv {
                        EvalVal::Value(Value::String(s)) => s.chars().count(),
                        EvalVal::Value(Value::Array(a)) => a.len(),
                        EvalVal::Value(Value::Object(m)) => m.len(),
                        _ => {
                            return Err(CoreError::Cel(
                                ".size() receiver must be a string, list, or map.".to_owned(),
                            ));
                        }
                    };
                    return Ok(EvalVal::Value(Value::Number(Number::from(len))));
                }
                let Some(recv_str) = recv.as_str() else {
                    return Err(CoreError::Cel(format!(
                        "Receiver of '.{callee}()' must be a string."
                    )));
                };
                if args.len() != 1 {
                    return Err(CoreError::Cel(format!(
                        "'.{callee}()' requires exactly 1 string argument."
                    )));
                }
                let arg_val = evaluate_ast_inner(&args[0], context, eval_depth + 1)?;
                let Some(arg_str) = arg_val.as_str() else {
                    return Err(CoreError::Cel(format!(
                        "Argument to '.{callee}()' must be a string."
                    )));
                };
                let res = match callee.as_str() {
                    "startsWith" => recv_str.starts_with(arg_str),
                    "endsWith" => recv_str.ends_with(arg_str),
                    "contains" => recv_str.contains(arg_str),
                    _ => {
                        return Err(CoreError::Cel(format!(
                            "Unsupported receiver method '.{callee}()'."
                        )));
                    }
                };
                return Ok(EvalVal::Value(Value::Bool(res)));
            }

            match callee.as_str() {
                "has" => {
                    let arg = args.first().ok_or_else(|| {
                        CoreError::Cel("has() requires 1 argument.".to_owned())
                    })?;
                    Ok(EvalVal::Value(Value::Bool(evaluate_has_macro(
                        arg,
                        context,
                        eval_depth + 1,
                    )?)))
                }
                "size" => {
                    if args.len() != 1 {
                        return Err(CoreError::Cel("size() requires exactly 1 argument.".to_owned()));
                    }
                    let target = evaluate_ast_inner(&args[0], context, eval_depth + 1)?;
                    let len = match target {
                        EvalVal::Value(Value::String(s)) => s.chars().count(),
                        EvalVal::Value(Value::Array(a)) => a.len(),
                        EvalVal::Value(Value::Object(m)) => m.len(),
                        _ => {
                            return Err(CoreError::Cel(
                                "size() argument must be a string, list, or map.".to_owned(),
                            ));
                        }
                    };
                    Ok(EvalVal::Value(Value::Number(Number::from(len))))
                }
                "abs" => {
                    if args.len() != 1 {
                        return Err(CoreError::Cel(
                            "abs() requires exactly 1 numeric argument.".to_owned(),
                        ));
                    }
                    let target = evaluate_ast_inner(&args[0], context, eval_depth + 1)?;
                    let n = target.as_f64().ok_or_else(|| {
                        CoreError::Cel("abs() argument must be a number.".to_owned())
                    })?;
                    let num = Number::from_f64(n.abs()).ok_or_else(|| {
                        CoreError::Cel("Numeric overflow in abs().".to_owned())
                    })?;
                    Ok(EvalVal::Value(Value::Number(num)))
                }
                _ => Err(CoreError::Cel(format!(
                    "Unsupported CEL function '{callee}()'."
                ))),
            }
        }
    }
}

/// Builds the standard activation context for evaluating a `RoleContract`'s `custom_cel_expression`
/// against an `IntentPacket`.
///
/// # Errors
/// Returns `CoreError::Cel` if serialization to JSON fails.
pub fn build_cel_activation_context(
    packet: &IntentPacket,
    role: &RoleContract,
) -> Result<Map<String, Value>, CoreError> {
    let mut ctx = Map::new();
    ctx.insert(
        "packet".to_owned(),
        serde_json::to_value(packet).map_err(|e| CoreError::Cel(e.to_string()))?,
    );
    ctx.insert(
        "payload".to_owned(),
        serde_json::to_value(&packet.payload).map_err(|e| CoreError::Cel(e.to_string()))?,
    );
    ctx.insert("data".to_owned(), Value::Object(packet.payload.data.clone()));
    ctx.insert(
        "sender".to_owned(),
        serde_json::to_value(&packet.sender).map_err(|e| CoreError::Cel(e.to_string()))?,
    );
    ctx.insert(
        "target".to_owned(),
        serde_json::to_value(&packet.target).map_err(|e| CoreError::Cel(e.to_string()))?,
    );
    ctx.insert(
        "state_context".to_owned(),
        serde_json::to_value(&packet.state_context).map_err(|e| CoreError::Cel(e.to_string()))?,
    );
    ctx.insert(
        "gatekeeper".to_owned(),
        serde_json::to_value(&packet.gatekeeper).map_err(|e| CoreError::Cel(e.to_string()))?,
    );
    ctx.insert(
        "role".to_owned(),
        serde_json::to_value(role).map_err(|e| CoreError::Cel(e.to_string()))?,
    );
    Ok(ctx)
}

/// Parses and evaluates a CEL boolean expression against `context`.
/// Fail-closed: any parse error, runtime error, or non-boolean result yields `passed: false`.
#[must_use]
pub fn evaluate_cel_expression(
    expression: &str,
    context: &Map<String, Value>,
) -> CelEvaluationResult {
    let ast = match parse_cel_expression(expression) {
        Ok(ast) => ast,
        Err(err) => {
            return CelEvaluationResult {
                passed: false,
                result_value: None,
                error: Some(err.to_string()),
            };
        }
    };

    match evaluate_ast_inner(&ast, context, 0) {
        Ok(EvalVal::Value(Value::Bool(b))) => CelEvaluationResult {
            passed: b,
            result_value: Some(Value::Bool(b)),
            error: None,
        },
        Ok(EvalVal::Value(other)) => CelEvaluationResult {
            passed: false,
            result_value: Some(other),
            error: Some("CEL expression must evaluate to a boolean.".to_owned()),
        },
        Ok(EvalVal::Undefined) => CelEvaluationResult {
            passed: false,
            result_value: None,
            error: Some("CEL expression must evaluate to a boolean, got undefined.".to_owned()),
        },
        Err(err) => CelEvaluationResult {
            passed: false,
            result_value: None,
            error: Some(err.to_string()),
        },
    }
}
