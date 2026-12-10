//! Regras da escrita controlada (`safe-write`): `INSERT`, `UPDATE` e `DELETE` numa tabela só,
//! com filtro que escolhe linhas e um freio de linhas que vale antes de o MySQL executar.
//!
//! O teto `max_affected_rows` entra no próprio comando: `UPDATE` e `DELETE` sem `LIMIT`
//! ganham `LIMIT teto+1`, e o `SELECT` de um `INSERT ... SELECT` também. Assim o servidor
//! para na linha seguinte ao teto, e a execução desfaz a transação quando chega nela, em vez
//! de alterar a tabela inteira para só então desfazer.

use std::ops::ControlFlow;

use sqlparser::ast::{
    Assignment, AssignmentTarget, Delete, Expr, FromTable, Insert, LimitClause, OnInsert, Query,
    SetExpr, Statement, TableFactor, TableObject, TableWithJoins, Update, visit_expressions,
};

use crate::core::context::ExecutionContext;
use crate::core::error::{DbgateError, Result};
use crate::core::model::SecurityPolicy;
use crate::security::inspector::{inspect_statement, last_object_ident, object_name_to_table_ref};
use crate::security::limit::u64_literal;
use crate::security::parser::parse_single_statement;
use crate::security::rewrite::{LimitEdit, build_effective_sql};
use crate::security::rules::{classify_statement, operation_label, validate_schema_and_tables};
use crate::security::tautology::selects_every_row;
use crate::security::{MutationDecision, StatementCategory, TableRef};

/// Teto de linhas e o maior `LIMIT` literal aceito numa passada da análise.
#[derive(Debug, Clone, Copy)]
struct Ceiling {
    max_affected_rows: u64,
    accepted_limit: u64,
}

impl Ceiling {
    /// O `LIMIT` que o guard acrescenta: uma linha acima do teto, para a execução saber que
    /// o teto foi passado.
    fn brake(self) -> u64 {
        self.max_affected_rows.saturating_add(1)
    }
}

struct MutationAnalysis {
    category: StatementCategory,
    target: TableRef,
    referenced_tables: Vec<TableRef>,
    limit_edit: Option<LimitEdit>,
}

struct Shape {
    target: TableRef,
    limit_edit: Option<LimitEdit>,
}

/// Avalia um `INSERT`, `UPDATE` ou `DELETE` sob as regras do perfil `safe-write`.
///
/// `sql` precisa ser exatamente o texto que gerou `statement`: o freio de `LIMIT` é
/// acrescentado a ele.
pub fn evaluate_mutation(
    sql: &str,
    statement: &Statement,
    policy: &SecurityPolicy,
    ctx: &ExecutionContext,
) -> Result<MutationDecision> {
    let max_affected_rows = policy.max_affected_rows;
    if max_affected_rows == 0 {
        return Err(DbgateError::invalid_input(
            "O teto de linhas afetadas (`max_affected_rows`) da conexão deve ser maior que zero.",
            Some("Ajuste com `dbgate conn edit <apelido> --max-affected-rows <n>`."),
        ));
    }
    let ceiling = Ceiling {
        max_affected_rows,
        accepted_limit: max_affected_rows,
    };

    let analysis = analyze_mutation(statement, policy, ceiling)?;
    let called_functions = called_functions(statement)?;
    let effective_sql = build_effective_sql(sql, analysis.limit_edit)?;
    if analysis.limit_edit.is_some() {
        verify_rewritten_mutation(&effective_sql, policy, ceiling, &analysis)?;
    }

    let mut warnings = Vec::new();
    if let Some(edit) = analysis.limit_edit {
        warnings.push(format!(
            "`LIMIT {}` acrescentado como freio: se a mutação passar de {max_affected_rows} linhas, ela é desfeita.",
            edit.limit()
        ));
    }

    Ok(MutationDecision {
        request_id: ctx.request_id,
        source: ctx.source,
        original_sql: sql.to_string(),
        effective_sql,
        category: analysis.category,
        target: analysis.target,
        referenced_tables: analysis.referenced_tables,
        written_columns: written_columns(statement),
        called_functions,
        max_affected_rows,
        limit_applied: analysis.limit_edit.map(LimitEdit::limit),
        warnings,
    })
}

/// Colunas que um `UPDATE` ou o `ON DUPLICATE KEY UPDATE` de um `INSERT` alteram em linhas que
/// já existem.
fn written_columns(statement: &Statement) -> Vec<String> {
    let assignments: &[Assignment] = match statement {
        Statement::Update(update) => &update.assignments,
        Statement::Insert(Insert {
            on: Some(OnInsert::DuplicateKeyUpdate(assignments)),
            ..
        }) => assignments,
        _ => &[],
    };
    let mut columns = Vec::with_capacity(assignments.len());
    for assignment in assignments {
        if let AssignmentTarget::ColumnName(name) = &assignment.target
            && let Some(column) = last_object_ident(name)
        {
            columns.push(column);
        }
    }
    columns
}

/// Nomes das funções que a mutação chama. Função armazenada grava numa transação `READ WRITE`
/// sem passar pela contagem do MySQL; com schema no nome, ela só pode ser armazenada e é
/// recusada aqui, e as demais o catálogo confere antes da execução.
fn called_functions(statement: &Statement) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let found = visit_expressions(statement, |expr| {
        let Expr::Function(function) = expr else {
            return ControlFlow::Continue(());
        };
        if function.name.0.len() > 1 {
            return ControlFlow::Break(stored_function_error(&function.name.to_string()));
        }
        if let Some(name) = last_object_ident(&function.name)
            && !names.contains(&name)
        {
            names.push(name);
        }
        ControlFlow::Continue(())
    });
    match found {
        ControlFlow::Break(err) => Err(err),
        ControlFlow::Continue(()) => Ok(names),
    }
}

/// Recusa a mutação que chama uma função armazenada.
pub fn stored_function_error(function: &str) -> DbgateError {
    shape_error(
        &format!(
            "a mutação chama a função armazenada `{function}`: o que ela grava fica fora da contagem e do teto de linhas afetadas."
        ),
        "Calcule o valor antes com `dbgate query` (tool `run_query`) e passe o resultado como literal.",
    )
}

fn analyze_mutation(
    statement: &Statement,
    policy: &SecurityPolicy,
    ceiling: Ceiling,
) -> Result<MutationAnalysis> {
    let category = classify_statement(statement);
    let shape = match statement {
        Statement::Insert(insert) => insert_shape(insert, ceiling)?,
        Statement::Update(update) => update_shape(update, ceiling)?,
        Statement::Delete(delete) => {
            if !policy.allow_delete {
                return Err(DbgateError::BlockedDeleteDisabled);
            }
            delete_shape(delete, ceiling)?
        }
        Statement::Query(query) if is_dml_body(&query.body) => {
            return Err(shape_error(
                "`WITH` antes de `INSERT`, `UPDATE` ou `DELETE` não é aceito.",
                "Leve a CTE para uma subquery dentro do `WHERE`.",
            ));
        }
        other => return Err(not_a_mutation(category, other)),
    };

    let report = inspect_statement(statement)?;
    validate_schema_and_tables(&report.referenced_tables, &report.explicit_schemas, policy)?;
    Ok(MutationAnalysis {
        category,
        target: shape.target,
        referenced_tables: report.referenced_tables,
        limit_edit: shape.limit_edit,
    })
}

/// O SQL enviado ao banco é o que vale: com o freio, ele precisa ser lido como a mesma
/// mutação, na mesma tabela, já sem nada a acrescentar.
fn verify_rewritten_mutation(
    effective_sql: &str,
    policy: &SecurityPolicy,
    ceiling: Ceiling,
    original: &MutationAnalysis,
) -> Result<()> {
    let statement = parse_single_statement(effective_sql, usize::MAX)
        .map_err(|_| DbgateError::BlockedUnsafeRewrite)?;
    let with_brake = Ceiling {
        accepted_limit: ceiling.brake(),
        ..ceiling
    };
    let rewritten = analyze_mutation(&statement, policy, with_brake)
        .map_err(|_| DbgateError::BlockedUnsafeRewrite)?;

    let is_same_mutation = rewritten.category == original.category
        && rewritten.target == original.target
        && rewritten.referenced_tables == original.referenced_tables
        && rewritten.limit_edit.is_none();
    if !is_same_mutation {
        return Err(DbgateError::BlockedUnsafeRewrite);
    }
    Ok(())
}

/// Aceita `INSERT ... VALUES`, `INSERT ... SELECT` e `INSERT ... SET col = valor`, que grava uma
/// linha. Do `ON ...`, só o `ON DUPLICATE KEY UPDATE` é do MySQL.
fn insert_shape(insert: &Insert, ceiling: Ceiling) -> Result<Shape> {
    let Insert {
        insert_token: _,
        optimizer_hints: _,
        or,
        ignore: _,
        into: _,
        table,
        table_alias,
        columns: _,
        by_name,
        overwrite,
        source,
        assignments,
        partitioned,
        after_columns,
        overriding,
        has_table_keyword,
        on,
        returning,
        output,
        replace_into,
        priority: _,
        insert_alias: _,
        settings,
        format_clause,
        multi_table_insert_type,
        multi_table_into_clauses,
        multi_table_when_clauses,
        multi_table_else_clause,
    } = insert;

    if *replace_into {
        return Err(shape_error(
            "`REPLACE` apaga a linha que colide com a chave e grava outra no lugar, um `DELETE` que a contagem não mostra.",
            "Use `INSERT ... ON DUPLICATE KEY UPDATE` ou um `UPDATE` com `WHERE`.",
        ));
    }
    let has_foreign_clause = or.is_some()
        || table_alias.is_some()
        || *by_name
        || *overwrite
        || partitioned.is_some()
        || !after_columns.is_empty()
        || overriding.is_some()
        || *has_table_keyword
        || returning.is_some()
        || output.is_some()
        || settings.is_some()
        || format_clause.is_some()
        || multi_table_insert_type.is_some()
        || !multi_table_into_clauses.is_empty()
        || !multi_table_when_clauses.is_empty()
        || multi_table_else_clause.is_some();
    if has_foreign_clause {
        return Err(foreign_syntax("INSERT"));
    }

    let has_upsert = match on {
        None => false,
        Some(OnInsert::DuplicateKeyUpdate(_)) => true,
        Some(_) => return Err(foreign_syntax("INSERT")),
    };
    let target = match table {
        TableObject::TableName(name) => object_name_to_table_ref(name),
        TableObject::TableFunction(_) | TableObject::TableQuery(_) => None,
    };
    let Some(target) = target else {
        return Err(foreign_syntax("INSERT"));
    };

    let limit_edit = match (source, assignments.is_empty()) {
        (None, false) => None,
        (Some(query), true) => insert_source_limit(query, has_upsert, ceiling)?,
        (None, true) | (Some(_), false) => return Err(foreign_syntax("INSERT")),
    };
    Ok(Shape { target, limit_edit })
}

fn insert_source_limit(
    query: &Query,
    has_upsert: bool,
    ceiling: Ceiling,
) -> Result<Option<LimitEdit>> {
    if let SetExpr::Values(values) = query.body.as_ref() {
        let rows = u64::try_from(values.rows.len()).unwrap_or(u64::MAX);
        if rows > ceiling.max_affected_rows {
            return Err(DbgateError::BlockedAffectedRows {
                reason: format!(
                    "o `INSERT` grava {rows} linhas, acima do teto de {} linhas afetadas.",
                    ceiling.max_affected_rows
                ),
                max_rows: ceiling.max_affected_rows,
            });
        }
        return Ok(None);
    }

    let Some(clause) = &query.limit_clause else {
        if has_upsert {
            return Err(DbgateError::BlockedAffectedRows {
                reason: "`INSERT ... SELECT` com `ON DUPLICATE KEY UPDATE` precisa de `LIMIT` no `SELECT`: o freio de linhas não tem onde entrar.".to_string(),
                max_rows: ceiling.max_affected_rows,
            });
        }
        return Ok(Some(LimitEdit::Append {
            limit: ceiling.brake(),
        }));
    };
    let limit = match clause {
        LimitClause::LimitOffset { limit, .. } => limit.as_ref(),
        LimitClause::OffsetCommaLimit { limit, .. } => Some(limit),
    };
    check_requested_limit(limit, ceiling)?;
    Ok(None)
}

fn update_shape(update: &Update, ceiling: Ceiling) -> Result<Shape> {
    let Update {
        update_token: _,
        optimizer_hints: _,
        table,
        on_cluster,
        assignments,
        from,
        selection,
        returning,
        output,
        or,
        order_by: _,
        limit,
        settings,
    } = update;

    if !table.joins.is_empty() || from.is_some() {
        return Err(multi_table_error("UPDATE"));
    }
    let has_foreign_clause = on_cluster.is_some()
        || returning.is_some()
        || output.is_some()
        || or.is_some()
        || settings.is_some();
    if has_foreign_clause || has_tuple_target(assignments) {
        return Err(foreign_syntax("UPDATE"));
    }

    let target = single_table(table, "UPDATE")?;
    require_row_filter("UPDATE", selection.as_ref())?;
    let limit_edit = dml_limit(limit.as_ref(), ceiling)?;
    Ok(Shape { target, limit_edit })
}

fn has_tuple_target(assignments: &[Assignment]) -> bool {
    for assignment in assignments {
        match assignment.target {
            AssignmentTarget::Tuple(_) => return true,
            AssignmentTarget::ColumnName(_) => {}
        }
    }
    false
}

fn delete_shape(delete: &Delete, ceiling: Ceiling) -> Result<Shape> {
    let Delete {
        delete_token: _,
        optimizer_hints: _,
        tables,
        from,
        on_cluster,
        using,
        selection,
        returning,
        output,
        order_by: _,
        limit,
        settings,
    } = delete;

    let (FromTable::WithFromKeyword(sources) | FromTable::WithoutKeyword(sources)) = from;
    let [source] = sources.as_slice() else {
        return Err(multi_table_error("DELETE"));
    };
    if !tables.is_empty() || using.is_some() || !source.joins.is_empty() {
        return Err(multi_table_error("DELETE"));
    }
    if on_cluster.is_some() || returning.is_some() || output.is_some() || settings.is_some() {
        return Err(foreign_syntax("DELETE"));
    }

    let target = single_table(source, "DELETE")?;
    require_row_filter("DELETE", selection.as_ref())?;
    let limit_edit = dml_limit(limit.as_ref(), ceiling)?;
    Ok(Shape { target, limit_edit })
}

fn single_table(table: &TableWithJoins, operation: &str) -> Result<TableRef> {
    let TableFactor::Table {
        name, args: None, ..
    } = &table.relation
    else {
        return Err(multi_table_error(operation));
    };
    object_name_to_table_ref(name).ok_or_else(|| foreign_syntax(operation))
}

fn require_row_filter(operation: &str, selection: Option<&Expr>) -> Result<()> {
    let Some(filter) = selection else {
        return Err(DbgateError::BlockedMissingWhere {
            operation: operation.to_string(),
        });
    };
    if selects_every_row(filter) {
        return Err(DbgateError::BlockedTautologicalWhere {
            operation: operation.to_string(),
        });
    }
    Ok(())
}

/// `LIMIT` de `UPDATE` ou `DELETE`: sem ele, o freio entra; com ele, precisa caber no teto.
fn dml_limit(limit: Option<&Expr>, ceiling: Ceiling) -> Result<Option<LimitEdit>> {
    if limit.is_none() {
        return Ok(Some(LimitEdit::Append {
            limit: ceiling.brake(),
        }));
    }
    check_requested_limit(limit, ceiling)?;
    Ok(None)
}

fn check_requested_limit(limit: Option<&Expr>, ceiling: Ceiling) -> Result<()> {
    let max_rows = ceiling.max_affected_rows;
    let Some((requested, _)) = limit.and_then(u64_literal) else {
        return Err(DbgateError::BlockedAffectedRows {
            reason: "o `LIMIT` da mutação precisa ser um número inteiro literal.".to_string(),
            max_rows,
        });
    };
    if requested > ceiling.accepted_limit {
        return Err(DbgateError::BlockedAffectedRows {
            reason: format!("`LIMIT {requested}` passa do teto de {max_rows} linhas afetadas."),
            max_rows,
        });
    }
    Ok(())
}

fn is_dml_body(body: &SetExpr) -> bool {
    match body {
        SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => true,
        SetExpr::Select(_)
        | SetExpr::Query(_)
        | SetExpr::SetOperation { .. }
        | SetExpr::Values(_)
        | SetExpr::Table(_) => false,
    }
}

fn not_a_mutation(category: StatementCategory, statement: &Statement) -> DbgateError {
    match category {
        StatementCategory::Select
        | StatementCategory::Show
        | StatementCategory::Describe
        | StatementCategory::Explain => DbgateError::invalid_input(
            "A escrita só executa `INSERT`, `UPDATE` ou `DELETE`.",
            Some("Leitura vai por `dbgate query` (tool `run_query`)."),
        ),
        StatementCategory::Insert
        | StatementCategory::Update
        | StatementCategory::Delete
        | StatementCategory::Ddl
        | StatementCategory::Dcl
        | StatementCategory::Transaction
        | StatementCategory::SessionAdmin
        | StatementCategory::Maintenance
        | StatementCategory::DynamicSql
        | StatementCategory::Unknown => DbgateError::BlockedStatementType {
            operation: operation_label(statement),
        },
    }
}

fn shape_error(reason: &str, hint: &str) -> DbgateError {
    DbgateError::BlockedMutationShape {
        reason: reason.to_string(),
        hint: hint.to_string(),
    }
}

fn multi_table_error(operation: &str) -> DbgateError {
    shape_error(
        &format!("`{operation}` em mais de uma tabela, com `JOIN` ou sobre subquery não é aceito."),
        "Altere uma tabela por vez e escolha as linhas com subquery no `WHERE`: `WHERE id IN (SELECT ...)`.",
    )
}

fn foreign_syntax(operation: &str) -> DbgateError {
    shape_error(
        &format!("forma de `{operation}` que o MySQL não usa ou que o guard não reconhece."),
        "Escreva o comando na forma simples do MySQL, numa tabela só.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::error::ErrorCode;

    #[test]
    fn rewritten_mutation_must_be_the_same_mutation_with_the_brake() {
        let policy = SecurityPolicy::default_readonly();
        let ceiling = Ceiling {
            max_affected_rows: 50,
            accepted_limit: 50,
        };
        let original = "UPDATE orders SET status = 'paid' WHERE id = 7";
        let statement = parse_single_statement(original, usize::MAX).expect("SQL válido");
        let analysis = analyze_mutation(&statement, &policy, ceiling).expect("mutação aceita");

        for corrupted in [
            "UPDATE customers SET status = 'paid' WHERE id = 7 LIMIT 51",
            "UPDATE orders SET status = 'paid' WHERE id = 7 -- LIMIT 51",
            "UPDATE orders SET status = 'paid' WHERE id = 7 LIMIT 52",
            "DELETE FROM orders WHERE id = 7 LIMIT 51",
        ] {
            let err = verify_rewritten_mutation(corrupted, &policy, ceiling, &analysis)
                .expect_err(corrupted);
            assert_eq!(err.code(), ErrorCode::BlockedUnsafeRewrite, "{corrupted}");
        }

        verify_rewritten_mutation(&format!("{original} LIMIT 51"), &policy, ceiling, &analysis)
            .expect("reescrita fiel deveria ser aceita");
    }

    #[test]
    fn qualified_functions_are_refused_and_the_others_go_to_the_catalog() {
        let qualified = parse_single_statement(
            "UPDATE orders SET status = 'x' WHERE id = 7 AND audit.purge() = 0",
            usize::MAX,
        )
        .expect("SQL válido");
        let plain = parse_single_statement(
            "UPDATE orders SET status = LOWER('X') WHERE id = 7 AND purge() = 0 AND lower(status) <> 'y'",
            usize::MAX,
        )
        .expect("SQL válido");

        let err = called_functions(&qualified).expect_err("função com schema");
        assert_eq!(err.code(), ErrorCode::BlockedMutationShape);
        assert!(err.to_string().contains("`audit.purge`"), "{err}");
        assert_eq!(
            called_functions(&plain).expect("funções sem schema"),
            ["LOWER", "purge", "lower"]
        );
    }
}
