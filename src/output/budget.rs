//! Orçamento de contexto: encurta células e mede quantas linhas cabem no payload.

use serde::Serialize;
use serde_json::{Number, Value};

use crate::core::error::{DbgateError, Result};
use crate::core::model::{BytePreview, CellValue};

/// Célula pronta para serialização, marcando se perdeu conteúdo no caminho.
pub(crate) enum Shrunk {
    Intact(Value),
    Cut(Value),
}

/// Texto, JSON e binário longos viram um resumo com o tamanho original.
pub(crate) fn shrink_cell(cell: CellValue, max_chars: usize) -> Shrunk {
    match cell {
        CellValue::Null => Shrunk::Intact(Value::Null),
        CellValue::Bool(value) => Shrunk::Intact(Value::Bool(value)),
        CellValue::Int(value) => Shrunk::Intact(Value::from(value)),
        CellValue::Uint(value) => Shrunk::Intact(Value::from(value)),
        CellValue::Float(value) => Shrunk::Intact(float_value(value)),
        CellValue::Decimal(text) | CellValue::String(text) => shrink_text(text, max_chars),
        CellValue::Json(value) => shrink_json(value, max_chars),
        CellValue::Bytes(preview) => summarize_blob(&preview),
    }
}

/// JSON não representa `NaN` nem infinito; o texto preserva o valor.
fn float_value(value: f64) -> Value {
    let Some(number) = Number::from_f64(value) else {
        return Value::String(value.to_string());
    };
    Value::Number(number)
}

fn shrink_text(text: String, max_chars: usize) -> Shrunk {
    let total = text.chars().count();
    if total <= max_chars {
        return Shrunk::Intact(Value::String(text));
    }
    let mut cut: String = text.chars().take(max_chars).collect();
    cut.push_str(&format!("… [truncado: {total} caracteres]"));
    Shrunk::Cut(Value::String(cut))
}

fn shrink_json(value: Value, max_chars: usize) -> Shrunk {
    let text = value.to_string();
    if text.chars().count() <= max_chars {
        return Shrunk::Intact(value);
    }
    shrink_text(text, max_chars)
}

fn summarize_blob(preview: &BytePreview) -> Shrunk {
    const KIB: usize = 1024;
    const MIB: usize = KIB * KIB;

    if preview.is_complete() {
        return Shrunk::Intact(Value::String(preview.preview_hex.clone()));
    }
    let size = if preview.byte_len < MIB {
        format!("{} KB", preview.byte_len.div_ceil(KIB))
    } else {
        format!("{:.1} MB", preview.byte_len as f64 / MIB as f64)
    };
    Shrunk::Cut(Value::String(format!("<BLOB {size}>")))
}

/// Quantas linhas, em ordem, cabem no orçamento depois do envelope sem linhas.
pub(crate) fn rows_within_budget(
    rows: &[Vec<Value>],
    envelope_bytes: usize,
    max_bytes: usize,
) -> Result<usize> {
    const ROW_SEPARATOR_BYTES: usize = 1;
    let mut used = envelope_bytes;
    let mut fitting = 0;
    for row in rows {
        let row_bytes = serialized_len(row)? + ROW_SEPARATOR_BYTES;
        if used + row_bytes > max_bytes {
            break;
        }
        used += row_bytes;
        fitting += 1;
    }
    Ok(fitting)
}

/// Tamanho do valor em JSON compacto, a mesma forma entregue ao agente.
pub(crate) fn serialized_len<T: Serialize>(value: &T) -> Result<usize> {
    let bytes = serde_json::to_vec(value).map_err(|err| DbgateError::SerializationError {
        details: err.to_string(),
    })?;
    Ok(bytes.len())
}
