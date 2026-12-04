//! Decodificação tipada de linhas `MySqlRow` para `ColumnMeta` e `CellValue`.

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use rust_decimal::Decimal;
use sqlx::mysql::MySqlRow;
use sqlx::{Column, ColumnOrigin, Row, TypeInfo, ValueRef};

use crate::core::model::{BytePreview, CellValue, ColumnMeta};

/// Extrai os metadados de coluna a partir de uma linha retornada pelo driver.
pub fn extract_columns(row: &MySqlRow) -> Vec<ColumnMeta> {
    let mut columns = Vec::with_capacity(row.columns().len());
    for col in row.columns() {
        let origin = match col.origin() {
            ColumnOrigin::Table(table_column) => Some(table_column.name.to_string()),
            ColumnOrigin::Expression | ColumnOrigin::Unknown => None,
        };
        columns.push(ColumnMeta {
            name: col.name().to_string(),
            type_name: col.type_info().name().to_string(),
            origin,
        });
    }
    columns
}

/// Tratamento das colunas que o servidor marca como binárias.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryColumns {
    /// Dado do usuário: binário vira prévia segura.
    Preview,
    /// O catálogo do MySQL 8 devolve nomes como `VARBINARY`: UTF-8 válido vira texto.
    TextWhenUtf8,
}

/// Decodifica todas as células de uma `MySqlRow`; célula ilegível é erro, nunca `NULL`.
pub fn decode_row(
    row: &MySqlRow,
    column_count: usize,
    binary: BinaryColumns,
) -> Result<Vec<CellValue>, sqlx::Error> {
    let mut values = Vec::with_capacity(column_count);
    for idx in 0..column_count {
        values.push(decode_cell(row, idx, binary)?);
    }
    Ok(values)
}

fn decode_cell(
    row: &MySqlRow,
    idx: usize,
    binary: BinaryColumns,
) -> Result<CellValue, sqlx::Error> {
    if row.try_get_raw(idx)?.is_null() {
        return Ok(CellValue::Null);
    }

    let type_name = row.columns()[idx].type_info().name().to_ascii_uppercase();

    if binary == BinaryColumns::TextWhenUtf8 && is_binary_type(&type_name) {
        return decode_bytes_as_text(row, idx);
    }

    if let Some(value) = decode_numeric_or_bool(row, idx, &type_name) {
        return Ok(value);
    }

    if let Some(value) = decode_temporal_or_structured(row, idx, &type_name) {
        return Ok(value);
    }

    decode_fallback(row, idx)
}

fn decode_numeric_or_bool(row: &MySqlRow, idx: usize, type_name: &str) -> Option<CellValue> {
    match type_name {
        "BOOLEAN" => row.try_get::<bool, _>(idx).ok().map(CellValue::Bool),
        "TINYINT UNSIGNED" | "SMALLINT UNSIGNED" | "MEDIUMINT UNSIGNED" | "INT UNSIGNED"
        | "BIGINT UNSIGNED" => row.try_get::<u64, _>(idx).ok().map(CellValue::Uint),
        "TINYINT" | "SMALLINT" | "MEDIUMINT" | "INT" | "BIGINT" => {
            row.try_get::<i64, _>(idx).ok().map(CellValue::Int)
        }
        // O sqlx só aceita YEAR como inteiro sem sinal quando a coluna traz a flag UNSIGNED,
        // que expressões como `CAST(x AS YEAR)` não trazem; o valor nunca é negativo.
        "YEAR" => row
            .try_get_unchecked::<u64, _>(idx)
            .ok()
            .map(CellValue::Uint),
        "FLOAT" => row
            .try_get::<f32, _>(idx)
            .ok()
            .map(|v| CellValue::Float(f64::from(v))),
        "DOUBLE" => row.try_get::<f64, _>(idx).ok().map(CellValue::Float),
        "DECIMAL" | "NEWDECIMAL" => row
            .try_get::<Decimal, _>(idx)
            .ok()
            .map(|d| CellValue::Decimal(d.to_string())),
        _ => None,
    }
}

fn decode_temporal_or_structured(row: &MySqlRow, idx: usize, type_name: &str) -> Option<CellValue> {
    match type_name {
        "JSON" => row
            .try_get::<serde_json::Value, _>(idx)
            .ok()
            .map(CellValue::Json),
        "DATE" => row
            .try_get::<NaiveDate, _>(idx)
            .ok()
            .map(|d| CellValue::String(d.format("%Y-%m-%d").to_string())),
        "DATETIME" => row
            .try_get::<NaiveDateTime, _>(idx)
            .ok()
            .map(|dt| CellValue::String(dt.format("%Y-%m-%dT%H:%M:%S%.f").to_string())),
        "TIMESTAMP" => row
            .try_get::<DateTime<Utc>, _>(idx)
            .ok()
            .map(|dt| CellValue::String(dt.to_rfc3339())),
        "TIME" => row
            .try_get::<NaiveTime, _>(idx)
            .ok()
            .map(|t| CellValue::String(t.format("%H:%M:%S%.f").to_string())),
        _ if is_binary_type(type_name) => row
            .try_get::<Vec<u8>, _>(idx)
            .ok()
            .map(|bytes| CellValue::Bytes(BytePreview::from_slice(&bytes))),
        _ => None,
    }
}

fn is_binary_type(type_name: &str) -> bool {
    matches!(
        type_name,
        "BLOB"
            | "TINYBLOB"
            | "MEDIUMBLOB"
            | "LONGBLOB"
            | "BINARY"
            | "VARBINARY"
            | "GEOMETRY"
            | "BIT"
    )
}

/// O tipo específico falhou (ex.: data zerada `0000-00-00`): tenta texto e depois bytes crus.
fn decode_fallback(row: &MySqlRow, idx: usize) -> Result<CellValue, sqlx::Error> {
    if let Ok(text) = row.try_get::<String, _>(idx) {
        return Ok(CellValue::String(text));
    }
    decode_bytes_as_text(row, idx)
}

fn decode_bytes_as_text(row: &MySqlRow, idx: usize) -> Result<CellValue, sqlx::Error> {
    let bytes = row.try_get::<Vec<u8>, _>(idx)?;
    match String::from_utf8(bytes) {
        Ok(text) => Ok(CellValue::String(text)),
        Err(err) => Ok(CellValue::Bytes(BytePreview::from_slice(err.as_bytes()))),
    }
}
