//! Controle inteligente e injeção segura de `LIMIT` sobre o AST de consultas `SELECT`.

use std::ops::ControlFlow;

use sqlparser::ast::{
    Expr, GroupByExpr, LimitClause, Query, SelectItem, SetExpr, Value, Visit, Visitor,
};

use crate::core::error::{DbgateError, Result};
use crate::core::model::SecurityPolicy;
use crate::security::inspector::last_object_ident;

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

/// Garante que a consulta respeite o teto de linhas, injetando ou reduzindo `LIMIT` quando permitido.
pub fn enforce_limit_on_query(
    query: &mut Query,
    policy: &SecurityPolicy,
    override_limit: Option<u64>,
    warnings: &mut Vec<String>,
) -> Result<Option<u64>> {
    let effective_max = compute_effective_max(policy.max_rows, override_limit)?;

    if query.limit_clause.is_none() && is_guaranteed_single_row_query(query) {
        return Ok(None);
    }

    match &mut query.limit_clause {
        None => apply_missing_limit(&mut query.limit_clause, policy, effective_max, warnings),
        Some(LimitClause::LimitOffset { limit, .. }) => {
            enforce_limit_offset_clause(limit, policy, effective_max, warnings)
        }
        Some(LimitClause::OffsetCommaLimit { limit, .. }) => {
            enforce_existing_limit_expr(limit, policy, effective_max, "LIMIT ..., ", warnings)
        }
    }
}

fn compute_effective_max(policy_max: u64, override_limit: Option<u64>) -> Result<u64> {
    let effective_max = match override_limit {
        Some(requested) => requested.min(policy_max),
        None => policy_max,
    };

    if effective_max == 0 {
        return Err(DbgateError::invalid_input(
            "O limite efetivo de linhas (`max_rows`) deve ser maior que zero.",
            Option::<String>::None,
        ));
    }

    Ok(effective_max)
}

fn apply_missing_limit(
    clause_slot: &mut Option<LimitClause>,
    policy: &SecurityPolicy,
    effective_max: u64,
    warnings: &mut Vec<String>,
) -> Result<Option<u64>> {
    if !policy.auto_limit {
        return Err(DbgateError::BlockedLimitExceeded {
            reason: format!(
                "consulta `SELECT` sem cláusula `LIMIT` (máximo permitido: {effective_max} linhas)"
            ),
            max_rows: effective_max,
        });
    }

    *clause_slot = Some(LimitClause::LimitOffset {
        limit: Some(number_expr(effective_max)),
        offset: None,
        limit_by: Vec::new(),
    });
    warnings.push(format!(
        "`LIMIT {effective_max}` aplicado automaticamente pela política de segurança."
    ));
    Ok(Some(effective_max))
}

fn enforce_limit_offset_clause(
    limit: &mut Option<Expr>,
    policy: &SecurityPolicy,
    effective_max: u64,
    warnings: &mut Vec<String>,
) -> Result<Option<u64>> {
    let Some(expr) = limit else {
        if !policy.auto_limit {
            return Err(DbgateError::BlockedLimitExceeded {
                reason: format!(
                    "cláusula `OFFSET` sem `LIMIT` explícito (máximo permitido: {effective_max} linhas)"
                ),
                max_rows: effective_max,
            });
        }
        *limit = Some(number_expr(effective_max));
        warnings.push(format!(
            "`LIMIT {effective_max}` aplicado automaticamente pela política de segurança."
        ));
        return Ok(Some(effective_max));
    };

    enforce_existing_limit_expr(expr, policy, effective_max, "LIMIT ", warnings)
}

fn enforce_existing_limit_expr(
    expr: &mut Expr,
    policy: &SecurityPolicy,
    effective_max: u64,
    label_prefix: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<u64>> {
    let Some(current) = extract_u64_literal(expr) else {
        return Err(DbgateError::BlockedLimitExceeded {
            reason: "a cláusula `LIMIT` deve ser um número inteiro literal não negativo"
                .to_string(),
            max_rows: effective_max,
        });
    };

    if current <= effective_max {
        return Ok(None);
    }

    if !policy.auto_limit {
        return Err(DbgateError::BlockedLimitExceeded {
            reason: format!(
                "`{label_prefix}{current}` excede o máximo permitido de {effective_max} linhas"
            ),
            max_rows: effective_max,
        });
    }

    *expr = number_expr(effective_max);
    warnings.push(format!(
        "`{label_prefix}{current}` reduzido automaticamente para {effective_max} pela política da conexão."
    ));
    Ok(Some(effective_max))
}

fn is_guaranteed_single_row_query(query: &Query) -> bool {
    let SetExpr::Select(select) = query.body.as_ref() else {
        return false;
    };

    if select.from.is_empty() {
        return true;
    }

    let has_group_by = match &select.group_by {
        GroupByExpr::All(_) => true,
        GroupByExpr::Expressions(exprs, _) => !exprs.is_empty(),
    };
    if has_group_by || select.projection.is_empty() {
        return false;
    }

    let mut has_aggregate = false;
    for item in &select.projection {
        let Some(expr) = projection_expr(item) else {
            return false;
        };
        if expr_contains_window_function(expr) {
            return false;
        }
        if expr_contains_aggregate(expr) {
            has_aggregate = true;
        } else if !expr_is_constant(expr) {
            return false;
        }
    }

    has_aggregate
}

fn projection_expr(item: &SelectItem) -> Option<&Expr> {
    match item {
        SelectItem::UnnamedExpr(expr)
        | SelectItem::ExprWithAlias { expr, .. }
        | SelectItem::ExprWithAliases { expr, .. } => Some(expr),
        SelectItem::QualifiedWildcard(_, _) | SelectItem::Wildcard(_) => None,
    }
}

struct WindowFunctionFinder;

impl Visitor for WindowFunctionFinder {
    type Break = ();

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(func) = expr
            && func.over.is_some()
        {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

fn expr_contains_window_function(expr: &Expr) -> bool {
    let mut finder = WindowFunctionFinder;
    match expr.visit(&mut finder) {
        ControlFlow::Break(()) => true,
        ControlFlow::Continue(()) => false,
    }
}

fn expr_contains_aggregate(expr: &Expr) -> bool {
    match expr {
        Expr::Function(func) => {
            if func.over.is_some() {
                return false;
            }
            let Some(name) = last_object_ident(&func.name) else {
                return false;
            };
            is_aggregate_function(&name.to_ascii_lowercase())
        }
        Expr::Nested(inner)
        | Expr::UnaryOp { expr: inner, .. }
        | Expr::Cast { expr: inner, .. } => expr_contains_aggregate(inner),
        Expr::BinaryOp { left, right, .. } => {
            expr_contains_aggregate(left) || expr_contains_aggregate(right)
        }
        _ => false,
    }
}

fn is_aggregate_function(name_lower: &str) -> bool {
    for agg in AGGREGATE_FUNCTIONS {
        if *agg == name_lower {
            return true;
        }
    }
    false
}

fn expr_is_constant(expr: &Expr) -> bool {
    if let Expr::Value(_) = expr {
        return true;
    }
    false
}

fn extract_u64_literal(expr: &Expr) -> Option<u64> {
    let Expr::Value(val_with_span) = expr else {
        return None;
    };
    let Value::Number(num_str, _) = &val_with_span.value else {
        return None;
    };
    num_str.parse::<u64>().ok()
}

fn number_expr(value: u64) -> Expr {
    Expr::Value(Value::Number(value.to_string(), false).with_empty_span())
}
