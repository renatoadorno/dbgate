//! Classificação de statements AST e aplicação das regras de política `readonly`.

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use sqlparser::ast::Statement;

use crate::core::context::ExecutionContext;
use crate::core::error::{DbgateError, Result};
use crate::core::model::SecurityPolicy;
use crate::security::inspector::{inspect_statement, is_allowed_show_variable};
use crate::security::limit::plan_query_limit;
use crate::security::parser::parse_single_statement;
use crate::security::rewrite::{LimitEdit, build_effective_sql};
use crate::security::{GuardDecision, StatementCategory, TableRef};

struct ReadonlyAnalysis {
    category: StatementCategory,
    referenced_tables: Vec<TableRef>,
    limit_edit: Option<LimitEdit>,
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

    Ok(ReadonlyAnalysis {
        category,
        referenced_tables: report.referenced_tables,
        limit_edit: plan_statement_limit(statement, policy, override_limit)?,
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
        && variable.len() >= 2
        && variable[0].value.eq_ignore_ascii_case("TABLE")
        && variable[1].value.eq_ignore_ascii_case("STATUS")
    {
        return Err(DbgateError::BlockedTableAccess {
            table: "*".to_string(),
            reason: "`SHOW TABLE STATUS` não é permitido quando `allow_tables` está restrita"
                .to_string(),
        });
    }

    Ok(())
}

fn classify_statement(stmt: &Statement) -> StatementCategory {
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

fn operation_label(stmt: &Statement) -> String {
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

fn validate_schema_and_tables(
    tables: &[TableRef],
    explicit_schemas: &[String],
    policy: &SecurityPolicy,
) -> Result<()> {
    for schema in explicit_schemas {
        check_protected_schema(schema, policy)?;
    }

    let deny_set = build_glob_set(&policy.deny_tables)?;
    let allow_set = if policy.allow_tables.is_empty() {
        None
    } else {
        Some(build_glob_set(&policy.allow_tables)?)
    };

    for table_ref in tables {
        if let Some(schema) = &table_ref.schema {
            check_protected_schema(schema, policy)?;
        }
        check_table_policy(table_ref, &deny_set, allow_set.as_ref())?;
    }

    Ok(())
}

fn check_protected_schema(schema: &str, policy: &SecurityPolicy) -> Result<()> {
    if policy.block_mysql_system_schema && schema.eq_ignore_ascii_case("mysql") {
        return Err(DbgateError::BlockedSensitiveSchema {
            schema: "mysql".to_string(),
        });
    }
    Ok(())
}

fn check_table_policy(
    table_ref: &TableRef,
    deny_set: &GlobSet,
    allow_set: Option<&GlobSet>,
) -> Result<()> {
    let full_name = table_ref.display_name();
    if deny_set.is_match(&table_ref.table) || deny_set.is_match(&full_name) {
        return Err(DbgateError::BlockedTableAccess {
            table: full_name,
            reason: "tabela presente na lista de bloqueio (`deny_tables`)".to_string(),
        });
    }

    let Some(allow) = allow_set else {
        return Ok(());
    };

    if !allow.is_match(&table_ref.table) && !allow.is_match(&full_name) {
        return Err(DbgateError::BlockedTableAccess {
            table: full_name,
            reason: "tabela não autorizada na lista permitida (`allow_tables`)".to_string(),
        });
    }

    Ok(())
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            continue;
        }
        let glob = GlobBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .map_err(|err| {
                DbgateError::invalid_input(
                    format!("Padrão glob inválido na política de tabelas \"{pattern}\": {err}"),
                    Some("Use padrões glob válidos como `audit_*`, `*_secrets` ou nomes exatos."),
                )
            })?;
        builder.add(glob);
    }

    builder.build().map_err(|err| {
        DbgateError::invalid_input(
            format!("Falha ao compilar política de tabelas: {err}"),
            Option::<String>::None,
        )
    })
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
