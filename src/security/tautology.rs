//! `WHERE` que vale para todas as linhas, o que no `UPDATE` ou no `DELETE` equivale a não
//! filtrar.
//!
//! É um freio contra o engano comum, não uma prova: `WHERE id IN (SELECT id FROM t)` também
//! pega tudo e passa. O teto de linhas afetadas, aplicado como `LIMIT` no próprio comando, é
//! o que segura o resto.

use std::ops::ControlFlow;

use sqlparser::ast::{BinaryOperator, Expr, Query, UnaryOperator, Value, Visit, Visitor};

/// Indica se o filtro deixa passar todas as linhas da tabela.
///
/// Uma condição sem coluna vale igual para toda linha. Sem conseguir calcular o valor
/// (`NOW() > '2020-01-01'`, `RAND() < 0.5`), o guard não arrisca.
pub fn selects_every_row(filter: &Expr) -> bool {
    match filter {
        Expr::Nested(inner) => selects_every_row(inner),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Or,
            right,
        } => selects_every_row(left) || selects_every_row(right),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => selects_every_row(left) && selects_every_row(right),
        Expr::BinaryOp { left, op, right } if compares_column_with_itself(left, op, right) => true,
        Expr::Like {
            negated: false,
            pattern,
            ..
        } if is_match_all_pattern(pattern) => true,
        _ if is_constant(filter) => evaluate(filter) != Some(false),
        _ => false,
    }
}

fn compares_column_with_itself(left: &Expr, op: &BinaryOperator, right: &Expr) -> bool {
    let reflexive = match op {
        BinaryOperator::Eq
        | BinaryOperator::GtEq
        | BinaryOperator::LtEq
        | BinaryOperator::Spaceship => true,
        _ => false,
    };
    reflexive && left == right && !is_constant(left)
}

fn is_match_all_pattern(pattern: &Expr) -> bool {
    let Expr::Value(literal) = pattern else {
        return false;
    };
    let (Value::SingleQuotedString(text) | Value::DoubleQuotedString(text)) = &literal.value else {
        return false;
    };
    if text.is_empty() {
        return false;
    }
    for ch in text.chars() {
        if ch != '%' {
            return false;
        }
    }
    true
}

/// Sem coluna da tabela e sem subquery: o valor não muda de uma linha para outra.
fn is_constant(expr: &Expr) -> bool {
    let mut probe = RowDependence;
    match expr.visit(&mut probe) {
        ControlFlow::Continue(()) => true,
        ControlFlow::Break(()) => false,
    }
}

/// Para na primeira coluna ou subquery. `@variavel` é da sessão, igual para toda linha.
struct RowDependence;

impl Visitor for RowDependence {
    type Break = ();

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        ControlFlow::Break(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Identifier(ident) if ident.value.starts_with('@') => ControlFlow::Continue(()),
            Expr::Identifier(_) | Expr::CompoundIdentifier(_) => ControlFlow::Break(()),
            _ => ControlFlow::Continue(()),
        }
    }
}

/// Valor de verdade de uma constante simples, como o MySQL calcula; `None` quando o guard não
/// sabe calcular.
fn evaluate(expr: &Expr) -> Option<bool> {
    match expr {
        Expr::Nested(inner) => evaluate(inner),
        Expr::Value(literal) => match &literal.value {
            Value::Boolean(value) => Some(*value),
            Value::Number(digits, _) => digits.parse::<f64>().ok().map(|number| number != 0.0),
            Value::Null => Some(false),
            _ => None,
        },
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr,
        } => evaluate(expr).map(|value| !value),
        Expr::BinaryOp { left, op, right } => evaluate_binary(left, op, right),
        _ => None,
    }
}

fn evaluate_binary(left: &Expr, op: &BinaryOperator, right: &Expr) -> Option<bool> {
    match op {
        BinaryOperator::And => Some(evaluate(left)? && evaluate(right)?),
        BinaryOperator::Or => Some(evaluate(left)? || evaluate(right)?),
        BinaryOperator::Eq if left == right => Some(true),
        _ => compare_numbers(number(left)?, op, number(right)?),
    }
}

fn compare_numbers(left: f64, op: &BinaryOperator, right: f64) -> Option<bool> {
    let outcome = match op {
        BinaryOperator::Eq => left == right,
        BinaryOperator::NotEq => left != right,
        BinaryOperator::Lt => left < right,
        BinaryOperator::LtEq => left <= right,
        BinaryOperator::Gt => left > right,
        BinaryOperator::GtEq => left >= right,
        _ => return None,
    };
    Some(outcome)
}

fn number(expr: &Expr) -> Option<f64> {
    let Expr::Value(literal) = expr else {
        return None;
    };
    let Value::Number(digits, _) = &literal.value else {
        return None;
    };
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use sqlparser::dialect::MySqlDialect;
    use sqlparser::parser::Parser;

    use super::selects_every_row;

    fn filter(condition: &str) -> sqlparser::ast::Expr {
        Parser::new(&MySqlDialect {})
            .try_with_sql(condition)
            .expect("tokens")
            .parse_expr()
            .expect("expressão válida")
    }

    #[test]
    fn flags_filters_that_keep_every_row() {
        for condition in [
            "1",
            "TRUE",
            "1 = 1",
            "'a' = 'a'",
            "NOT FALSE",
            "(1 = 1)",
            "id = id",
            "t.id <=> t.id",
            "id = 5 OR 1 = 1",
            "TRUE OR id = 5",
            "1 = 1 AND 2 = 2",
            "email LIKE '%'",
            "NOW() > '2020-01-01'",
            "RAND() < 0.5",
            "@flag = 1",
        ] {
            assert!(selects_every_row(&filter(condition)), "{condition}");
        }
    }

    #[test]
    fn lets_real_filters_through() {
        for condition in [
            "id = 5",
            "1 = 0",
            "FALSE OR id = 5",
            "TRUE AND id = 5",
            "id = 5 AND 1 = 1",
            "email LIKE 'a%'",
            "id <> id + 1",
            "status IN ('active', 'blocked')",
            "EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = customers.id)",
            "id IN (SELECT customer_id FROM orders)",
        ] {
            assert!(!selects_every_row(&filter(condition)), "{condition}");
        }
    }
}
