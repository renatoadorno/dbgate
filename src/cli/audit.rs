//! Subcomando `dbgate audit`: as últimas operações da trilha local, sem acesso ao banco.

use chrono::SecondsFormat;
use clap::Args;
use serde_json::{Value, json};

use crate::cli::result_output::{parse_alias, print_envelope, resolve_format};
use crate::core::error::Result;
use crate::core::model::{OutputFormat, OutputMode};
use crate::output::{ColumnSchema, ResultEnvelope};
use crate::security::audit::{AuditLog, AuditReading, AuditRecord};

/// Argumentos de `dbgate audit`.
#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Quantas operações mostrar, das mais recentes.
    #[arg(short = 'n', long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..))]
    pub tail: u64,

    /// Só as operações desta conexão.
    #[arg(short = 'c', long)]
    pub connection: Option<String>,

    /// Formato de saída (padrão: tabela resumida no terminal, JSONL completo em pipe).
    #[arg(short = 'f', long, value_enum)]
    pub format: Option<OutputFormat>,
}

/// Executa o subcomando `dbgate audit`.
pub fn execute(args: AuditArgs, output_mode: OutputMode) -> Result<()> {
    let alias = parse_alias(args.connection)?;
    let log = AuditLog::open_default()?;
    let tail = usize::try_from(args.tail).unwrap_or(usize::MAX);
    let filter = alias.as_ref().map(ToString::to_string);
    let reading = log.read_recent(filter.as_deref(), tail)?;
    let format = resolve_format(args.format, output_mode, OutputFormat::Jsonl);

    if reading.records.is_empty() && format == OutputFormat::Table {
        let scope = match &filter {
            Some(alias) => format!(" da conexão \"{alias}\""),
            None => String::new(),
        };
        println!(
            "Nenhuma operação{scope} na trilha ({}).",
            log.dir().display()
        );
        return Ok(());
    }
    let view = match format {
        OutputFormat::Table => AuditView::Summary,
        OutputFormat::Compact
        | OutputFormat::Json
        | OutputFormat::Jsonl
        | OutputFormat::Csv
        | OutputFormat::Tsv => AuditView::Full,
    };
    print_envelope(&audit_envelope(&reading, filter, view), format)
}

/// A tabela cabe no terminal; os demais formatos levam todos os campos para scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditView {
    Summary,
    Full,
}

fn audit_envelope(
    reading: &AuditReading,
    filter: Option<String>,
    view: AuditView,
) -> ResultEnvelope {
    let names: &[&str] = match view {
        AuditView::Summary => &[
            "ts",
            "source",
            "connection",
            "operation",
            "decision",
            "code",
            "rows",
            "duration_ms",
            "target",
        ],
        AuditView::Full => &[
            "ts",
            "request_id",
            "source",
            "connection",
            "environment",
            "operation",
            "decision",
            "code",
            "rows",
            "duration_ms",
            "sql",
            "sql_hash",
            "tables",
            "process_id",
        ],
    };
    let mut columns = Vec::with_capacity(names.len());
    for name in names {
        columns.push(ColumnSchema {
            name: (*name).to_string(),
            type_name: "TEXT".to_string(),
        });
    }
    let mut rows = Vec::with_capacity(reading.records.len());
    for record in &reading.records {
        rows.push(audit_row(record, view));
    }
    let mut warnings = Vec::new();
    if reading.unreadable > 0 {
        warnings.push(format!(
            "{} linha(s) da trilha ilegível(is) ficaram de fora.",
            reading.unreadable
        ));
    }
    ResultEnvelope {
        connection: filter.unwrap_or_else(|| "todas".to_string()),
        columns,
        total_rows: rows.len(),
        returned_rows: rows.len(),
        rows,
        truncated: false,
        next_offset: None,
        result_id: None,
        truncated_cells: 0,
        execution_ms: 0,
        limit_applied: None,
        redacted_columns: Vec::new(),
        warnings,
    }
}

fn audit_row(record: &AuditRecord, view: AuditView) -> Vec<Value> {
    let ts = record.ts.to_rfc3339_opts(SecondsFormat::Secs, true);
    let code = match record.code {
        Some(code) => json!(code),
        None => Value::Null,
    };
    match view {
        AuditView::Summary => vec![
            json!(ts),
            json!(record.source),
            json!(record.connection),
            json!(record.operation),
            json!(record.decision),
            code,
            json!(record.rows),
            json!(record.duration_ms),
            json!(summary_target(record)),
        ],
        AuditView::Full => vec![
            json!(ts),
            json!(record.request_id),
            json!(record.source),
            json!(record.connection),
            json!(record.environment),
            json!(record.operation),
            json!(record.decision),
            code,
            json!(record.rows),
            json!(record.duration_ms),
            json!(record.sql),
            json!(record.sql_hash),
            json!(record.tables),
            json!(record.process_id),
        ],
    }
}

/// O SQL (encurtado para caber na linha), o processo do `kill` ou as tabelas citadas.
fn summary_target(record: &AuditRecord) -> String {
    const MAX_TARGET_CHARS: usize = 60;
    if let Some(process_id) = record.process_id {
        return format!("processo {process_id}");
    }
    let Some(sql) = &record.sql else {
        return record.tables.join(", ");
    };
    let Some((cut, _)) = sql.char_indices().nth(MAX_TARGET_CHARS) else {
        return sql.clone();
    };
    format!("{}…", &sql[..cut])
}
