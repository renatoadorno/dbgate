//! Decide o `LIMIT` exigido pela política a partir do AST, sem alterar o AST.

use std::ops::ControlFlow;

use sqlparser::ast::{
    Expr, GroupByExpr, LimitClause, Query, Select, SelectItem, SetExpr, Value, ValueWithSpan,
    Visit, Visitor,
};

use crate::core::error::{DbgateError, Result};
use crate::core::model::SecurityPolicy;
use crate::security::inspector::last_object_ident;
use crate::security::rewrite::LimitEdit;

/// Decide se a consulta precisa de `LIMIT` acrescentado ou reduzido para respeitar o teto.
pub fn plan_query_limit(
    query: &Query,
    policy: &SecurityPolicy,
    override_limit: Option<u64>,
) -> Result<Option<LimitEdit>> {
    let max_rows = effective_max_rows(policy.max_rows, override_limit)?;

    let Some(clause) = &query.limit_clause else {
        if is_guaranteed_single_row_query(query) {
            return Ok(None);
        }
        ensure_auto_limit(
            policy,
            max_rows,
            format!("consulta `SELECT` sem cláusula `LIMIT` (máximo permitido: {max_rows} linhas)"),
        )?;
        return Ok(Some(LimitEdit::Append { limit: max_rows }));
    };

    let limit_expr = match clause {
        LimitClause::LimitOffset {
            limit: Some(expr), ..
        }
        | LimitClause::OffsetCommaLimit { limit: expr, .. } => expr,
        LimitClause::LimitOffset { limit: None, .. } => {
            return Err(DbgateError::BlockedLimitExceeded {
                reason: "o MySQL exige `LIMIT` com quantidade literal (`LIMIT ALL` e `OFFSET` sem `LIMIT` não são aceitos)".to_string(),
                max_rows,
            });
        }
    };

    let Some((requested, literal)) = u64_literal(limit_expr) else {
        return Err(DbgateError::BlockedLimitExceeded {
            reason: "a cláusula `LIMIT` deve ser um número inteiro literal não negativo"
                .to_string(),
            max_rows,
        });
    };

    if requested <= max_rows {
        return Ok(None);
    }

    ensure_auto_limit(
        policy,
        max_rows,
        format!("`LIMIT {requested}` excede o máximo permitido de {max_rows} linhas"),
    )?;
    Ok(Some(LimitEdit::Replace {
        literal: literal.span,
        requested,
        limit: max_rows,
    }))
}

/// Linhas que o servidor produz no nível de fora para atender `LIMIT` e `OFFSET`; `None` sem
/// teto literal, como na agregação sem `GROUP BY`, que lê tudo para devolver uma linha.
pub fn outer_row_cap(query: &Query, edit: Option<LimitEdit>) -> Option<u64> {
    let (limit, offset) = match &query.limit_clause {
        None => (None, None),
        Some(LimitClause::LimitOffset { limit, offset, .. }) => {
            (limit.as_ref(), offset.as_ref().map(|offset| &offset.value))
        }
        Some(LimitClause::OffsetCommaLimit { offset, limit }) => (Some(limit), Some(offset)),
    };
    let limit = match edit {
        Some(edit) => edit.limit(),
        None => u64_literal(limit?)?.0,
    };
    let offset = match offset {
        Some(expr) => u64_literal(expr)?.0,
        None => 0,
    };
    Some(limit.saturating_add(offset))
}

fn effective_max_rows(policy_max: u64, override_limit: Option<u64>) -> Result<u64> {
    let max_rows = match override_limit {
        Some(requested) => requested.min(policy_max),
        None => policy_max,
    };

    if max_rows == 0 {
        return Err(DbgateError::invalid_input(
            "O limite efetivo de linhas (`max_rows`) deve ser maior que zero.",
            Option::<String>::None,
        ));
    }

    Ok(max_rows)
}

fn ensure_auto_limit(policy: &SecurityPolicy, max_rows: u64, reason: String) -> Result<()> {
    if policy.auto_limit {
        return Ok(());
    }
    Err(DbgateError::BlockedLimitExceeded { reason, max_rows })
}

pub(super) fn u64_literal(expr: &Expr) -> Option<(u64, &ValueWithSpan)> {
    let Expr::Value(literal) = expr else {
        return None;
    };
    let Value::Number(digits, _) = &literal.value else {
        return None;
    };
    let value = digits.parse::<u64>().ok()?;
    Some((value, literal))
}

/// Consulta sem `GROUP BY` com agregação na projeção sempre devolve no máximo uma linha
/// (agrupamento implícito do MySQL), desde que não haja função de janela.
fn is_guaranteed_single_row_query(query: &Query) -> bool {
    let SetExpr::Select(select) = query.body.as_ref() else {
        return false;
    };

    if select.from.is_empty() {
        return true;
    }

    if has_group_by(select) {
        return false;
    }

    let shape = inspect_projection(select);
    shape.has_top_level_aggregate && !shape.has_window_function
}

fn has_group_by(select: &Select) -> bool {
    match &select.group_by {
        GroupByExpr::All(_) => true,
        GroupByExpr::Expressions(exprs, _) => !exprs.is_empty(),
    }
}

#[derive(Default)]
struct ProjectionShape {
    subquery_depth: usize,
    has_top_level_aggregate: bool,
    has_window_function: bool,
}

impl Visitor for ProjectionShape {
    type Break = ();

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.subquery_depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.subquery_depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        let Expr::Function(func) = expr else {
            return ControlFlow::Continue(());
        };

        if func.over.is_some() {
            self.has_window_function = true;
            return ControlFlow::Break(());
        }

        if self.subquery_depth == 0
            && let Some(name) = last_object_ident(&func.name)
            && is_aggregate_function(&name.to_ascii_lowercase())
        {
            self.has_top_level_aggregate = true;
        }
        ControlFlow::Continue(())
    }
}

fn inspect_projection(select: &Select) -> ProjectionShape {
    let mut shape = ProjectionShape::default();
    for item in &select.projection {
        let expr = match item {
            SelectItem::UnnamedExpr(expr)
            | SelectItem::ExprWithAlias { expr, .. }
            | SelectItem::ExprWithAliases { expr, .. } => expr,
            SelectItem::QualifiedWildcard(_, _) | SelectItem::Wildcard(_) => continue,
        };
        if let ControlFlow::Break(()) = expr.visit(&mut shape) {
            return shape;
        }
    }
    shape
}

fn is_aggregate_function(name_lower: &str) -> bool {
    const AGGREGATE_FUNCTIONS: &[&str] = &[
        "count",
        "sum",
        "avg",
        "min",
        "max",
        "group_concat",
        "bit_and",
        "bit_or",
        "bit_xor",
        "std",
        "stddev",
        "stddev_pop",
        "stddev_samp",
        "var_pop",
        "var_samp",
        "variance",
        "json_arrayagg",
        "json_objectagg",
    ];

    for aggregate in AGGREGATE_FUNCTIONS {
        if *aggregate == name_lower {
            return true;
        }
    }
    false
}
