//! Ajustes sobre resultados de catálogo antes do Output Engine: política de tabelas,
//! literais de SQL alheio e avisos.

use crate::core::model::{CellValue, QueryResultSet};
use crate::security::literals::mask_literals;
use crate::security::tables::TablePolicy;

/// Posição da coluna pelo nome exato do alias.
pub fn column_index(result: &QueryResultSet, name: &str) -> Option<usize> {
    result.columns.iter().position(|column| column.name == name)
}

/// Tira as linhas que citam tabela fora da política nas colunas indicadas.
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

    let before = result.rows.len();
    let mut kept = Vec::with_capacity(before);
    for row in result.rows {
        if row_is_permitted(&row, &indexes, policy) {
            kept.push(row);
        }
    }
    let omitted = before - kept.len();

    let mut warnings = result.warnings;
    if omitted > 0 {
        warnings.push(
            "Linhas de tabelas fora da política da conexão (`allow_tables`/`deny_tables`) foram omitidas."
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
                other => other,
            };
            cells.push(masked);
        }
        rows.push(cells);
    }
    QueryResultSet { rows, ..result }
}

/// Acrescenta um aviso ao resultado.
pub fn with_warning(result: QueryResultSet, warning: impl Into<String>) -> QueryResultSet {
    let mut warnings = result.warnings;
    warnings.push(warning.into());
    QueryResultSet { warnings, ..result }
}
