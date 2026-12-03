//! Formatadores do envelope: JSON para agentes e scripts, CSV/TSV para exportação e tabela
//! para leitura humana.

use owo_colors::{OwoColorize, Style};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::core::error::{DbgateError, Result};
use crate::core::model::{OutputFormat, RedactionAction};
use crate::output::redaction::{RedactedColumn, RedactionReason};
use crate::output::{ColumnSchema, ResultEnvelope};

/// Uso de cores ANSI na tabela.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorChoice {
    /// Saída num terminal que aceita cores.
    Enabled,
    /// Saída em pipe, arquivo ou com `NO_COLOR`.
    Disabled,
}

/// Texto principal e avisos que formatos sem metadados mandam por outro canal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// Conteúdo para a saída padrão.
    pub body: String,
    /// Avisos para a saída de erro; vazio quando o corpo já traz os metadados.
    pub notices: Vec<String>,
}

/// Renderiza o envelope no formato pedido.
pub fn render(
    envelope: &ResultEnvelope,
    format: OutputFormat,
    color: ColorChoice,
) -> Result<Rendered> {
    match format {
        OutputFormat::Compact => Ok(with_metadata(to_json(envelope, Layout::Minified)?)),
        OutputFormat::Json => Ok(with_metadata(render_json(envelope)?)),
        OutputFormat::Jsonl => Ok(Rendered {
            body: render_jsonl(envelope)?,
            notices: notices(envelope),
        }),
        OutputFormat::Csv => Ok(Rendered {
            body: render_delimited(envelope, Delimited::Csv),
            notices: notices(envelope),
        }),
        OutputFormat::Tsv => Ok(Rendered {
            body: render_delimited(envelope, Delimited::Tsv),
            notices: notices(envelope),
        }),
        OutputFormat::Table => Ok(Rendered {
            body: render_table(envelope, color),
            notices: notices(envelope),
        }),
    }
}

fn with_metadata(body: String) -> Rendered {
    Rendered {
        body,
        notices: Vec::new(),
    }
}

enum Layout {
    Minified,
    Indented,
}

fn to_json<T: Serialize>(value: &T, layout: Layout) -> Result<String> {
    let serialized = match layout {
        Layout::Minified => serde_json::to_string(value),
        Layout::Indented => serde_json::to_string_pretty(value),
    };
    serialized.map_err(|err| DbgateError::SerializationError {
        details: err.to_string(),
    })
}

fn render_json(envelope: &ResultEnvelope) -> Result<String> {
    let mut document =
        serde_json::to_value(envelope).map_err(|err| DbgateError::SerializationError {
            details: err.to_string(),
        })?;
    document["rows"] = Value::Array(row_objects(envelope));
    let mut body = to_json(&document, Layout::Indented)?;
    body.push('\n');
    Ok(body)
}

fn render_jsonl(envelope: &ResultEnvelope) -> Result<String> {
    let mut body = String::new();
    for object in row_objects(envelope) {
        body.push_str(&to_json(&object, Layout::Minified)?);
        body.push('\n');
    }
    Ok(body)
}

fn row_objects(envelope: &ResultEnvelope) -> Vec<Value> {
    let keys = unique_names(&envelope.columns);
    let mut objects = Vec::with_capacity(envelope.rows.len());
    for row in &envelope.rows {
        let mut object = Map::with_capacity(keys.len());
        for (key, cell) in keys.iter().zip(row) {
            object.insert(key.clone(), cell.clone());
        }
        objects.push(Value::Object(object));
    }
    objects
}

/// `SELECT a.id, b.id` repete o nome; num objeto a segunda coluna apagaria a primeira.
fn unique_names(columns: &[ColumnSchema]) -> Vec<String> {
    let mut names: Vec<String> = Vec::with_capacity(columns.len());
    for column in columns {
        let mut candidate = column.name.clone();
        let mut suffix = 2;
        while names.contains(&candidate) {
            candidate = format!("{}_{suffix}", column.name);
            suffix += 1;
        }
        names.push(candidate);
    }
    names
}

enum Delimited {
    Csv,
    Tsv,
}

fn render_delimited(envelope: &ResultEnvelope, kind: Delimited) -> String {
    let separator = match kind {
        Delimited::Csv => ",",
        Delimited::Tsv => "\t",
    };
    let mut header = Vec::with_capacity(envelope.columns.len());
    for column in &envelope.columns {
        header.push(delimited_text(&column.name, &kind));
    }
    let mut body = header.join(separator);
    body.push('\n');

    for row in &envelope.rows {
        let mut fields = Vec::with_capacity(row.len());
        for cell in row {
            fields.push(delimited_field(cell, &kind));
        }
        body.push_str(&fields.join(separator));
        body.push('\n');
    }
    body
}

/// CSV não distingue NULL de texto vazio; o TSV segue o `\N` do `LOAD DATA` do MySQL.
fn delimited_field(cell: &Value, kind: &Delimited) -> String {
    let Some(text) = cell_text(cell) else {
        return match kind {
            Delimited::Csv => String::new(),
            Delimited::Tsv => "\\N".to_string(),
        };
    };
    delimited_text(&text, kind)
}

fn delimited_text(text: &str, kind: &Delimited) -> String {
    match kind {
        Delimited::Csv => {
            if text.contains([',', '"', '\n', '\r']) {
                format!("\"{}\"", text.replace('"', "\"\""))
            } else {
                text.to_string()
            }
        }
        Delimited::Tsv => {
            let mut escaped = String::with_capacity(text.len());
            for ch in text.chars() {
                match ch {
                    '\\' => escaped.push_str("\\\\"),
                    '\t' => escaped.push_str("\\t"),
                    '\n' => escaped.push_str("\\n"),
                    '\r' => escaped.push_str("\\r"),
                    other => escaped.push(other),
                }
            }
            escaped
        }
    }
}

fn cell_text(cell: &Value) -> Option<String> {
    match cell {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            Some(cell.to_string())
        }
    }
}

fn render_table(envelope: &ResultEnvelope, color: ColorChoice) -> String {
    if envelope.total_rows == 0 {
        let message = format!(
            "Nenhum registro retornado ({} ms | conexão: {}).",
            envelope.execution_ms, envelope.connection
        );
        return format!("{}\n", paint(&message, Style::new().dimmed(), color));
    }

    let (cells, widths) = table_layout(envelope);
    let mut header = Vec::with_capacity(widths.len());
    let mut separator = Vec::with_capacity(widths.len());
    for (column, width) in envelope.columns.iter().zip(&widths) {
        header.push(format!("{:<width$}", column.name));
        separator.push("-".repeat(*width));
    }

    let mut body = String::new();
    body.push_str(&paint(&header.join(" | "), Style::new().bold(), color));
    body.push('\n');
    body.push_str(&paint(&separator.join("-+-"), Style::new().dimmed(), color));
    body.push('\n');
    for row in cells {
        let mut padded = Vec::with_capacity(row.len());
        for (text, width) in row.iter().zip(&widths) {
            padded.push(format!("{text:<width$}"));
        }
        body.push_str(&padded.join(" | "));
        body.push('\n');
    }
    body.push('\n');
    body.push_str(&paint(
        &table_footer(envelope),
        Style::new().dimmed(),
        color,
    ));
    body.push('\n');
    body
}

fn table_layout(envelope: &ResultEnvelope) -> (Vec<Vec<String>>, Vec<usize>) {
    const MAX_CELL_DISPLAY_WIDTH: usize = 60;

    let mut widths = Vec::with_capacity(envelope.columns.len());
    for column in &envelope.columns {
        widths.push(column.name.chars().count());
    }
    let mut cells = Vec::with_capacity(envelope.rows.len());
    for row in &envelope.rows {
        let mut texts = Vec::with_capacity(row.len());
        for (idx, cell) in row.iter().enumerate() {
            let raw = cell_text(cell).unwrap_or_else(|| "NULL".to_string());
            let text = fit_display(&raw, MAX_CELL_DISPLAY_WIDTH);
            if let Some(width) = widths.get_mut(idx) {
                *width = (*width).max(text.chars().count());
            }
            texts.push(text);
        }
        cells.push(texts);
    }
    (cells, widths)
}

fn fit_display(value: &str, max_chars: usize) -> String {
    let single_line = value.replace(['\n', '\r'], " ");
    if single_line.chars().count() <= max_chars {
        return single_line;
    }
    let mut kept: String = single_line.chars().take(max_chars - 1).collect();
    kept.push('…');
    kept
}

fn table_footer(envelope: &ResultEnvelope) -> String {
    let rows = if envelope.truncated {
        format!("{} de {}", envelope.returned_rows, envelope.total_rows)
    } else {
        envelope.returned_rows.to_string()
    };
    format!(
        "{rows} linha(s) em {} ms | conexão: {}",
        envelope.execution_ms, envelope.connection
    )
}

fn paint(text: &str, style: Style, color: ColorChoice) -> String {
    match color {
        ColorChoice::Enabled => text.style(style).to_string(),
        ColorChoice::Disabled => text.to_string(),
    }
}

/// Metadados que CSV, TSV, JSONL e tabela não carregam no corpo.
fn notices(envelope: &ResultEnvelope) -> Vec<String> {
    let mut notices = envelope.warnings.clone();
    if !envelope.redacted_columns.is_empty() {
        let mut labels = Vec::with_capacity(envelope.redacted_columns.len());
        for redacted in &envelope.redacted_columns {
            labels.push(redaction_label(redacted));
        }
        notices.push(format!("Valores protegidos: {}.", labels.join(", ")));
    }
    if envelope.truncated_cells > 0 {
        notices.push(format!(
            "{} célula(s) encurtada(s) pelo limite de caracteres.",
            envelope.truncated_cells
        ));
    }
    if envelope.truncated {
        notices.push(truncation_notice(envelope));
    }
    notices
}

fn truncation_notice(envelope: &ResultEnvelope) -> String {
    let shown = format!(
        "Mostrando {} de {} linhas.",
        envelope.returned_rows, envelope.total_rows
    );
    let (Some(result_id), Some(next_offset)) = (&envelope.result_id, envelope.next_offset) else {
        return shown;
    };
    format!("{shown} Continue com: dbgate results read {result_id} --offset {next_offset}")
}

fn redaction_label(redacted: &RedactedColumn) -> String {
    let action = match redacted.action {
        RedactionAction::Redact => "redact",
        RedactionAction::Mask => "mask",
        RedactionAction::Hash => "hash",
    };
    let reason = match redacted.reason {
        RedactionReason::ColumnName => None,
        RedactionReason::JsonKey => Some("json_key"),
        RedactionReason::Jwt => Some("jwt"),
        RedactionReason::PemPrivateKey => Some("pem_private_key"),
        RedactionReason::CardNumber => Some("card_number"),
    };
    match reason {
        Some(reason) => format!("{} ({action}, {reason})", redacted.column),
        None => format!("{} ({action})", redacted.column),
    }
}
