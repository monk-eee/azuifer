//! The SQL subset of Query Blob Contents: `SELECT <items> FROM BlobStorage [alias] [WHERE <expr>]
//! [LIMIT n]` with comparison, boolean, arithmetic, `LIKE ... ESCAPE`, `BETWEEN`, `IN`,
//! `IS [NOT] NULL`, `IS [NOT] MISSING`, `CASE`, `CAST`, string and date functions, and the
//! aggregates COUNT, SUM, AVG, MIN and MAX (ADR-0027, ADR-0056).

use serde_json::Value as Json;

mod datetime;
mod eval;
mod lexer;
mod parse;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_ext;

use datetime::{DatePart, Timestamp};
pub(super) use eval::{Accumulator, Row, Scope};

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Value {
    Null,
    /// An absent JSON field, out-of-bounds array index, or absent CSV column.
    Missing,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Timestamp(Timestamp),
    /// A JSON object or array, kept whole for output.
    Json(Json),
}

impl Value {
    pub(super) fn is_null(&self) -> bool {
        matches!(self, Self::Null | Self::Missing)
    }

    pub(super) fn from_json(value: &Json) -> Self {
        match value {
            Json::Null => Self::Null,
            Json::Bool(flag) => Self::Bool(*flag),
            Json::Number(number) => number.as_i64().map_or_else(
                || Self::Float(number.as_f64().unwrap_or(f64::NAN)),
                Self::Int,
            ),
            Json::String(text) => Self::Str(text.clone()),
            other => Self::Json(other.clone()),
        }
    }

    pub(super) fn to_json(&self) -> Json {
        match self {
            Self::Null | Self::Missing => Json::Null,
            Self::Bool(flag) => Json::Bool(*flag),
            Self::Int(number) => Json::from(*number),
            Self::Float(number) => {
                serde_json::Number::from_f64(*number).map_or(Json::Null, Json::Number)
            }
            Self::Str(text) => Json::String(text.clone()),
            Self::Timestamp(ts) => Json::String(ts.to_iso8601()),
            Self::Json(value) => value.clone(),
        }
    }

    /// The text of a value in delimited output.
    pub(super) fn to_text(&self) -> String {
        match self {
            Self::Null | Self::Missing => String::new(),
            Self::Bool(flag) => flag.to_string(),
            Self::Int(number) => number.to_string(),
            Self::Float(number) => number.to_string(),
            Self::Str(text) => text.clone(),
            Self::Timestamp(ts) => ts.to_iso8601(),
            Self::Json(value) => value.to_string(),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct SqlError {
    pub(super) name: &'static str,
    pub(super) message: String,
    pub(super) fatal: bool,
}

fn parse_error<T>(message: impl Into<String>) -> Result<T, SqlError> {
    Err(SqlError {
        name: "ParseError",
        message: message.into(),
        fatal: true,
    })
}

fn runtime_error<T>(name: &'static str, message: impl Into<String>) -> Result<T, SqlError> {
    Err(SqlError {
        name,
        message: message.into(),
        fatal: true,
    })
}

// ------------------------------------------------------------------ syntax tree

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Part {
    Key(String),
    Index(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Op {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Concat,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CastType {
    Int,
    Float,
    Bool,
    Text,
    Timestamp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TrimSide {
    Both,
    Leading,
    Trailing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Agg {
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

#[derive(Clone, Debug, PartialEq)]
struct CaseExpr {
    operand: Option<Expr>,
    whens: Vec<(Expr, Expr)>,
    else_branch: Option<Expr>,
}

#[derive(Clone, Debug, PartialEq)]
struct TrimExpr {
    side: TrimSide,
    chars: Option<Expr>,
    expr: Expr,
}

#[derive(Clone, Debug, PartialEq)]
struct LikeExpr {
    expr: Expr,
    pattern: Expr,
    escape: Option<Expr>,
    negated: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct BetweenExpr {
    expr: Expr,
    low: Expr,
    high: Expr,
    negated: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum Expr {
    Literal(Value),
    Column(Vec<Part>),
    Negate(Box<Expr>),
    Not(Box<Expr>),
    Binary(Op, Box<Expr>, Box<Expr>),
    Like(Box<LikeExpr>),
    IsNull(Box<Expr>, bool),
    IsMissing(Box<Expr>, bool),
    Between(Box<BetweenExpr>),
    In(Box<Expr>, Vec<Expr>, bool),
    Case(Box<CaseExpr>),
    Trim(Box<TrimExpr>),
    Extract(DatePart, Box<Expr>),
    Cast(Box<Expr>, CastType),
    Function(String, Vec<Expr>),
    Aggregate(Agg, Option<Box<Expr>>),
}

#[derive(Debug, PartialEq)]
enum Item {
    Star,
    Expr(Expr, Option<String>),
}

#[derive(Debug)]
pub(super) struct Query {
    items: Vec<Item>,
    alias: Option<String>,
    filter: Option<Expr>,
    pub(super) limit: Option<u64>,
    aggregate: bool,
}

fn contains_aggregate(expr: &Expr) -> bool {
    match expr {
        Expr::Aggregate(..) => true,
        Expr::Literal(_) | Expr::Column(_) => false,
        Expr::Negate(inner)
        | Expr::Not(inner)
        | Expr::IsNull(inner, _)
        | Expr::IsMissing(inner, _)
        | Expr::Extract(_, inner)
        | Expr::Cast(inner, _) => contains_aggregate(inner),
        Expr::Binary(_, left, right) => contains_aggregate(left) || contains_aggregate(right),
        Expr::Like(like) => {
            contains_aggregate(&like.expr)
                || contains_aggregate(&like.pattern)
                || like.escape.as_ref().is_some_and(contains_aggregate)
        }
        Expr::Between(between) => [&between.expr, &between.low, &between.high]
            .iter()
            .any(|e| contains_aggregate(e)),
        Expr::In(value, list, _) => {
            contains_aggregate(value) || list.iter().any(contains_aggregate)
        }
        Expr::Case(case) => {
            case.operand.as_ref().is_some_and(contains_aggregate)
                || case
                    .whens
                    .iter()
                    .any(|(cond, result)| contains_aggregate(cond) || contains_aggregate(result))
                || case.else_branch.as_ref().is_some_and(contains_aggregate)
        }
        Expr::Trim(trim) => {
            trim.chars.as_ref().is_some_and(contains_aggregate) || contains_aggregate(&trim.expr)
        }
        Expr::Function(_, args) => args.iter().any(contains_aggregate),
    }
}
