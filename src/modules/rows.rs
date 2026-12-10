//! Ajustes sobre resultados de catálogo antes do Output Engine: política de tabelas,
//! literais de SQL alheio e avisos.

use crate::core::error::{DbgateError, Result};
use crate::core::model::{CellValue, ColumnMeta, QueryResultSet};
use crate::security::literals::mask_literals;
use crate::security::tables::TablePolicy;

/// Aviso dos números lidos de `information_schema.TABLES`, que o 8.0 guarda em cache.
pub const TABLE_STATS_CACHE_WARNING: &str = "No MySQL 8.0, tamanhos e linhas estimadas vêm de um cache renovado a cada `information_schema_stats_expiry` segundos (padrão: 24 h); rode `ANALYZE TABLE` para atualizar uma tabela.";

/// Posição da coluna pelo nome exato do alias.
pub fn column_index(result: &QueryResultSet, name: &str) -> Option<usize> {
    result.columns.iter().position(|column| column.name == name)
}

/// Texto da célula, quando a coluna existe e o valor é texto.
pub fn text_at(row: &[CellValue], index: Option<usize>) -> Option<&str> {
    match row.get(index?)? {
        CellValue::String(text) => Some(text),
        CellValue::Null
        | CellValue::Bool(_)
        | CellValue::Int(_)
        | CellValue::Uint(_)
        | CellValue::Float(_)
        | CellValue::Decimal(_)
        | CellValue::Json(_)
        | CellValue::Bytes(_) => None,
    }
}

/// Em servidor sem distinção de maiúsculas, mais de uma linha pode casar com o nome pedido:
/// vence a grafia exata, senão a primeira.
pub fn exact_or_first<'r>(
    found: &'r QueryResultSet,
    name: Option<usize>,
    requested: &str,
) -> Option<&'r [CellValue]> {
    for row in &found.rows {
        if text_at(row, name) == Some(requested) {
            return Some(row);
        }
    }
    found.rows.first().map(Vec::as_slice)
}

/// Tira as linhas que citam tabela fora da política nas colunas indicadas.
///
/// O aviso sai sempre que a política esconde tabelas, tenha omitido linhas ou não: um aviso
/// só quando algo some deixaria o agente descobrir, filtro a filtro, o nome das negadas.
pub fn retain_permitted_tables(
    result: QueryResultSet,
    columns: &[&str],
    policy: &TablePolicy,
) -> QueryResultSet {
    let mut indexes = Vec::with_capacity(columns.len());
    for name in columns {
        if let Some(idx) = column_index(&result, name) {
            indexes.push(idx);
        }
    }

    let mut kept = Vec::with_capacity(result.rows.len());
    for row in result.rows {
        if row_is_permitted(&row, &indexes, policy) {
            kept.push(row);
        }
    }

    let mut warnings = result.warnings;
    if policy.hides_tables() {
        warnings.push(
            "A política da conexão (`allow_tables`/`deny_tables`) esconde tabelas: linhas delas não aparecem."
                .to_string(),
        );
    }
    QueryResultSet {
        row_count: kept.len(),
        rows: kept,
        warnings,
        ..result
    }
}

fn row_is_permitted(row: &[CellValue], indexes: &[usize], policy: &TablePolicy) -> bool {
    for idx in indexes {
        let Some(CellValue::String(table)) = row.get(*idx) else {
            continue;
        };
        if !policy.permits(table) {
            return false;
        }
    }
    true
}

/// Troca literais por `?` no SQL de outras sessões, nas colunas indicadas.
pub fn mask_sql_columns(result: QueryResultSet, columns: &[&str]) -> QueryResultSet {
    let mut indexes = Vec::with_capacity(columns.len());
    for name in columns {
        if let Some(idx) = column_index(&result, name) {
            indexes.push(idx);
        }
    }

    let mut rows = Vec::with_capacity(result.rows.len());
    for row in result.rows {
        let mut cells = Vec::with_capacity(row.len());
        for (idx, cell) in row.into_iter().enumerate() {
            let masked = match cell {
                CellValue::String(text) if indexes.contains(&idx) => {
                    CellValue::String(mask_literals(&text))
                }
                // Fora de UTF-8 não há como achar os literais: a prévia em hex os mostraria.
                CellValue::Bytes(_) if indexes.contains(&idx) => {
                    CellValue::String("<SQL fora de UTF-8 omitido>".to_string())
                }
                other => other,
            };
            cells.push(masked);
        }
        rows.push(cells);
    }
    QueryResultSet { rows, ..result }
}

/// Junta resultados de várias tabelas; com mais de uma, cada linha ganha `table_name` na frente.
pub fn stack_by_table(parts: Vec<(String, QueryResultSet)>) -> Result<QueryResultSet> {
    if parts.len() <= 1 {
        let Some((_, only)) = parts.into_iter().next() else {
            return Err(DbgateError::invalid_input(
                "Informe ao menos uma tabela.",
                None::<String>,
            ));
        };
        return Ok(only);
    }

    let connection = parts[0].1.connection.clone();
    let executed_sql = parts[0].1.executed_sql.clone();
    let mut columns = vec![ColumnMeta {
        name: "table_name".to_string(),
        type_name: "VARCHAR".to_string(),
        origin: None,
    }];
    let mut rows = Vec::new();
    let mut execution_ms = 0;
    let mut warnings: Vec<String> = Vec::new();
    let mut body_columns = Vec::new();
    for (table, part) in parts {
        if body_columns.is_empty() {
            body_columns = part.columns;
        }
        execution_ms += part.execution_ms;
        for warning in part.warnings {
            if !warnings.contains(&warning) {
                warnings.push(warning);
            }
        }
        for row in part.rows {
            let mut cells = Vec::with_capacity(row.len() + 1);
            cells.push(CellValue::String(table.clone()));
            cells.extend(row);
            rows.push(cells);
        }
    }
    columns.extend(body_columns);

    Ok(QueryResultSet {
        connection,
        columns,
        row_count: rows.len(),
        rows,
        execution_ms,
        executed_sql,
        limit_applied: None,
        warnings,
    })
}

/// Acrescenta um aviso ao resultado.
pub fn with_warning(result: QueryResultSet, warning: impl Into<String>) -> QueryResultSet {
    let mut warnings = result.warnings;
    warnings.push(warning.into());
    QueryResultSet { warnings, ..result }
}
