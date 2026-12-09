//! Classificação de statements AST e aplicação das regras de política `readonly`.

use sqlparser::ast::Statement;

use crate::core::context::ExecutionContext;
use crate::core::error::{DbgateError, Result};
use crate::core::model::SecurityPolicy;
use crate::security::inspector::{
    inspect_statement, is_allowed_show_variable, is_show_table_status,
};
use crate::security::limit::{outer_row_cap, plan_query_limit};
use crate::security::parser::parse_single_statement;
use crate::security::rewrite::{LimitEdit, build_effective_sql};
use crate::security::tables::TablePolicy;
use crate::security::{GuardDecision, StatementCategory, TableRef};

struct ReadonlyAnalysis {
    category: StatementCategory,
    referenced_tables: Vec<TableRef>,
    limit_edit: Option<LimitEdit>,
    row_cap: Option<u64>,
}

/// Avalia um único `Statement` AST sob as regras de leitura segura (`readonly`).
///
/// `sql` precisa ser exatamente o texto que gerou `statement`: a edição de `LIMIT`
/// usa as posições do AST sobre ele.
pub fn evaluate_readonly(
    sql: &str,
    statement: &Statement,
    policy: &SecurityPolicy,
    ctx: &ExecutionContext,
    override_limit: Option<u64>,
) -> Result<GuardDecision> {
    if let Some(0) = override_limit {
        return Err(DbgateError::invalid_input(
            "O limite de linhas (`--limit`) deve ser maior que zero.",
            Some("Informe um valor inteiro positivo."),
        ));
    }

    let analysis = analyze_readonly(statement, policy, override_limit)?;
    let effective_sql = build_effective_sql(sql, analysis.limit_edit)?;
    if analysis.limit_edit.is_some() {
        verify_rewritten_sql(&effective_sql, policy, override_limit, &analysis)?;
    }

    let mut warnings = Vec::new();
    if let Some(edit) = analysis.limit_edit {
        warnings.push(edit.warning());
    }

    Ok(GuardDecision {
        request_id: ctx.request_id,
        source: ctx.source,
        original_sql: sql.to_string(),
        effective_sql,
        category: analysis.category,
        referenced_tables: analysis.referenced_tables,
        limit_applied: analysis.limit_edit.map(LimitEdit::limit),
        row_cap: analysis.row_cap,
        warnings,
    })
}

fn analyze_readonly(
    statement: &Statement,
    policy: &SecurityPolicy,
    override_limit: Option<u64>,
) -> Result<ReadonlyAnalysis> {
    let category = classify_statement(statement);
    ensure_readonly_category(category, statement)?;
    validate_explain_inner(statement)?;

    let report = inspect_statement(statement)?;
    validate_schema_and_tables(&report.referenced_tables, &report.explicit_schemas, policy)?;
    validate_show_table_status_allowlist(statement, policy)?;

    let limit_edit = plan_statement_limit(statement, policy, override_limit)?;
    let row_cap = match statement {
        Statement::Query(query) => outer_row_cap(query, limit_edit),
        _ => None,
    };
    Ok(ReadonlyAnalysis {
        category,
        referenced_tables: report.referenced_tables,
        limit_edit,
        row_cap,
    })
}

/// O SQL enviado ao banco é o que vale: depois da edição, ele precisa ser lido pelo guard
/// como a mesma consulta, sobre as mesmas tabelas e já dentro do teto.
fn verify_rewritten_sql(
    effective_sql: &str,
    policy: &SecurityPolicy,
    override_limit: Option<u64>,
    original: &ReadonlyAnalysis,
) -> Result<()> {
    let statement = parse_single_statement(effective_sql, usize::MAX)
        .map_err(|_| DbgateError::BlockedUnsafeRewrite)?;
    let rewritten = analyze_readonly(&statement, policy, override_limit)
        .map_err(|_| DbgateError::BlockedUnsafeRewrite)?;

    let is_same_query = rewritten.category == original.category
        && rewritten.referenced_tables == original.referenced_tables
        && rewritten.limit_edit.is_none();
    if !is_same_query {
        return Err(DbgateError::BlockedUnsafeRewrite);
    }
    Ok(())
}

fn ensure_readonly_category(category: StatementCategory, statement: &Statement) -> Result<()> {
    match category {
        StatementCategory::Select
        | StatementCategory::Show
        | StatementCategory::Describe
        | StatementCategory::Explain => Ok(()),
        StatementCategory::Insert
        | StatementCategory::Update
        | StatementCategory::Delete
        | StatementCategory::Maintenance => Err(DbgateError::BlockedReadonlyMode {
            operation: operation_label(statement),
        }),
        StatementCategory::Ddl
        | StatementCategory::Dcl
        | StatementCategory::Transaction
        | StatementCategory::SessionAdmin
        | StatementCategory::DynamicSql
        | StatementCategory::Unknown => Err(DbgateError::BlockedStatementType {
            operation: operation_label(statement),
        }),
    }
}

fn validate_explain_inner(statement: &Statement) -> Result<()> {
    let Statement::Explain {
        statement: inner, ..
    } = statement
    else {
        return Ok(());
    };

    if let Statement::Query(_) = inner.as_ref() {
        return Ok(());
    }

    let inner_category = classify_statement(inner);
    let operation = format!("EXPLAIN {}", operation_label(inner));
    match inner_category {
        StatementCategory::Insert
        | StatementCategory::Update
        | StatementCategory::Delete
        | StatementCategory::Maintenance => Err(DbgateError::BlockedReadonlyMode { operation }),
        StatementCategory::Select
        | StatementCategory::Show
        | StatementCategory::Describe
        | StatementCategory::Explain
        | StatementCategory::Ddl
        | StatementCategory::Dcl
        | StatementCategory::Transaction
        | StatementCategory::SessionAdmin
        | StatementCategory::DynamicSql
        | StatementCategory::Unknown => Err(DbgateError::BlockedStatementType { operation }),
    }
}

fn plan_statement_limit(
    statement: &Statement,
    policy: &SecurityPolicy,
    override_limit: Option<u64>,
) -> Result<Option<LimitEdit>> {
    if let Statement::Query(query) = statement {
        return plan_query_limit(query, policy, override_limit);
    }

    if let Statement::Explain {
        analyze: true,
        statement: inner,
        ..
    } = statement
        && let Statement::Query(query) = inner.as_ref()
    {
        return plan_query_limit(query, policy, override_limit);
    }

    Ok(None)
}

fn validate_show_table_status_allowlist(
    statement: &Statement,
    policy: &SecurityPolicy,
) -> Result<()> {
    if policy.allow_tables.is_empty() {
        return Ok(());
    }

    if let Statement::ShowVariable { variable } = statement
        && is_show_table_status(variable)
    {
        return Err(DbgateError::BlockedTableAccess {
            table: "*".to_string(),
            reason: "`SHOW TABLE STATUS` não é permitido quando `allow_tables` está restrita"
                .to_string(),
        });
    }

    Ok(())
}

pub(super) fn classify_statement(stmt: &Statement) -> StatementCategory {
    if let Some(category) = classify_read_or_dml(stmt) {
        return category;
    }
    classify_ddl_or_admin(stmt)
}

fn classify_read_or_dml(stmt: &Statement) -> Option<StatementCategory> {
    match stmt {
        Statement::Query(_) => Some(StatementCategory::Select),
        Statement::Explain { .. } => Some(StatementCategory::Explain),
        Statement::ExplainTable { .. } => Some(StatementCategory::Describe),
        Statement::ShowVariable { variable } => {
            if is_allowed_show_variable(variable) {
                Some(StatementCategory::Show)
            } else {
                Some(StatementCategory::Unknown)
            }
        }
        Statement::ShowTables { .. }
        | Statement::ShowColumns { .. }
        | Statement::ShowCreate { .. }
        | Statement::ShowStatus { .. }
        | Statement::ShowVariables { .. }
        | Statement::ShowDatabases { .. }
        | Statement::ShowSchemas { .. }
        | Statement::ShowCharset(_)
        | Statement::ShowViews { .. }
        | Statement::ShowCollation { .. }
        | Statement::ShowFunctions { .. }
        | Statement::ShowProcessList { .. } => Some(StatementCategory::Show),
        Statement::Insert(_) => Some(StatementCategory::Insert),
        Statement::Update { .. } | Statement::Merge { .. } => Some(StatementCategory::Update),
        Statement::Delete(_) => Some(StatementCategory::Delete),
        Statement::Analyze(_) | Statement::OptimizeTable { .. } => {
            Some(StatementCategory::Maintenance)
        }
        // Variantes restantes seguem para `classify_ddl_or_admin`.
        _ => None,
    }
}

fn classify_ddl_or_admin(stmt: &Statement) -> StatementCategory {
    match stmt {
        Statement::CreateTable(_)
        | Statement::CreateView { .. }
        | Statement::CreateIndex(_)
        | Statement::CreateDatabase { .. }
        | Statement::CreateSchema { .. }
        | Statement::CreateFunction(_)
        | Statement::CreateProcedure { .. }
        | Statement::CreateTrigger(_)
        | Statement::CreateUser(_)
        | Statement::AlterTable(_)
        | Statement::AlterIndex { .. }
        | Statement::AlterView { .. }
        | Statement::Drop { .. }
        | Statement::DropFunction(_)
        | Statement::DropProcedure { .. }
        | Statement::DropTrigger(_)
        | Statement::Truncate(_)
        | Statement::RenameTable(_) => StatementCategory::Ddl,
        Statement::Grant { .. } | Statement::Revoke { .. } => StatementCategory::Dcl,
        Statement::Prepare { .. } | Statement::Execute { .. } | Statement::Deallocate { .. } => {
            StatementCategory::DynamicSql
        }
        Statement::StartTransaction { .. }
        | Statement::Commit { .. }
        | Statement::Rollback { .. }
        | Statement::Savepoint { .. }
        | Statement::ReleaseSavepoint { .. } => StatementCategory::Transaction,
        Statement::Set(_)
        | Statement::Flush { .. }
        | Statement::Kill { .. }
        | Statement::LockTables { .. }
        | Statement::UnlockTables
        | Statement::Use(_)
        | Statement::Call(_)
        | Statement::LoadData { .. }
        | Statement::Copy { .. } => StatementCategory::SessionAdmin,
        // `sqlparser::ast::Statement` possui mais de 130 variantes dialetais; default deny.
        _ => StatementCategory::Unknown,
    }
}

pub(super) fn operation_label(stmt: &Statement) -> String {
    let text = stmt.to_string();
    let mut parts = Vec::new();
    for (idx, word) in text.split_whitespace().enumerate() {
        if idx >= 2 {
            break;
        }
        parts.push(word.to_ascii_uppercase());
    }
    parts.join(" ")
}

pub(super) fn validate_schema_and_tables(
    tables: &[TableRef],
    explicit_schemas: &[String],
    policy: &SecurityPolicy,
) -> Result<()> {
    let table_policy = TablePolicy::compile(policy)?;
    for schema in explicit_schemas {
        table_policy.check_schema(schema)?;
    }
    for table_ref in tables {
        table_policy.check(table_ref)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewritten_sql_that_changes_meaning_is_rejected() {
        let mut policy = SecurityPolicy::default_readonly();
        policy.deny_tables = vec!["*_secrets".to_string()];
        let original = r"SELECT * FROM t WHERE a = '\\' UNION SELECT * FROM t2 WHERE b = ' UNION SELECT * FROM app_secrets -- '";
        let statement = parse_single_statement(original, usize::MAX).expect("SQL original válido");
        let analysis = analyze_readonly(&statement, &policy, None).expect("SQL original aprovado");

        let corrupted = format!("{} LIMIT 500", original.replace(r"'\\'", r"'\'"));
        let err = verify_rewritten_sql(&corrupted, &policy, None, &analysis).unwrap_err();
        assert_eq!(
            err.code(),
            crate::core::error::ErrorCode::BlockedUnsafeRewrite
        );

        let faithful = format!("{original} LIMIT 500");
        verify_rewritten_sql(&faithful, &policy, None, &analysis)
            .expect("reescrita fiel deveria ser aceita");
    }
}
