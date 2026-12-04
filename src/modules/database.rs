//! Execução de consultas de leitura do usuário ou do agente e análise do plano.

use crate::core::error::{DbgateError, Result};
use crate::core::model::{CellValue, QueryResultSet};
use crate::modules::Session;
use crate::modules::rows::column_index;
use crate::security::StatementCategory;

/// Executa o SQL do chamador depois do Query Guard.
pub async fn run_query(
    session: &Session<'_>,
    sql: &str,
    limit: Option<u64>,
) -> Result<QueryResultSet> {
    session.guarded(sql, limit).await
}

/// Plano de execução do SQL que o dbgate de fato enviaria, já com o `LIMIT` da política.
pub async fn explain(session: &Session<'_>, sql: &str) -> Result<QueryResultSet> {
    let decision = session.validate(sql, None)?;
    if decision.category != StatementCategory::Select {
        return Err(DbgateError::invalid_input(
            format!(
                "`explain` analisa só consultas `SELECT`/`WITH`; recebeu \"{}\".",
                decision.category
            ),
            Some("Envie a consulta sem `EXPLAIN` na frente."),
        ));
    }

    let plan = session
        .guarded(&format!("EXPLAIN {}", decision.effective_sql), None)
        .await?;
    let mut warnings = decision.warnings;
    warnings.extend(plan_warnings(&plan));
    warnings.extend(plan.warnings);
    Ok(QueryResultSet { warnings, ..plan })
}

/// Alertas de custo lidos do `EXPLAIN` tradicional (5.7 e 8.0). O guard não aceita
/// `EXPLAIN FORMAT=...`, então o formato segue a variável `explain_format` do servidor.
fn plan_warnings(plan: &QueryResultSet) -> Vec<String> {
    let (Some(table_idx), Some(type_idx)) =
        (column_index(plan, "table"), column_index(plan, "type"))
    else {
        return vec![
            "O servidor devolveu o plano fora do formato tradicional (`explain_format`): os alertas de custo não foram calculados."
                .to_string(),
        ];
    };
    let rows_idx = column_index(plan, "rows");
    let extra_idx = column_index(plan, "Extra");

    let mut warnings = Vec::new();
    for row in &plan.rows {
        let table = text_at(row, Some(table_idx)).unwrap_or("?");
        if text_at(row, Some(type_idx)) == Some("ALL") {
            let estimate = match rows_idx.and_then(|idx| row.get(idx)) {
                Some(CellValue::Int(value)) => format!(" (~{value} linhas estimadas)"),
                Some(CellValue::Uint(value)) => format!(" (~{value} linhas estimadas)"),
                _ => String::new(),
            };
            warnings.push(format!(
                "Leitura completa (full table scan) em `{table}`{estimate}: considere um índice no filtro."
            ));
        }
        if text_at(row, extra_idx).is_some_and(|extra| extra.contains("join buffer")) {
            warnings.push(format!(
                "Junção com `{table}` sem índice usável (join buffer): confira a condição do `JOIN`."
            ));
        }
    }
    warnings
}

fn text_at(row: &[CellValue], idx: Option<usize>) -> Option<&str> {
    match row.get(idx?) {
        Some(CellValue::String(text)) => Some(text.as_str()),
        _ => None,
    }
}
