//! Subcomando `dbgate query` para execução de consultas protegidas pelo Query Guard.

use clap::Args;
use owo_colors::OwoColorize;

use crate::cli::json::print_json;
use crate::core::context::ExecutionContext;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{ConnectionAlias, OutputMode, QueryResultSet, SecurityPolicy};
use crate::db::mysql::MysqlPoolManager;
use crate::secrets::{ConnectionRepository, SecretStore};
use crate::security::{GuardDecision, QueryGuard};

/// Argumentos do subcomando `dbgate query`.
#[derive(Debug, Args)]
pub struct QueryArgs {
    /// Consulta SQL de leitura (`SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`).
    pub sql: String,

    /// Apelido da conexão cadastrada no cofre (se omitido, usa a conexão padrão).
    #[arg(short = 'c', long)]
    pub connection: Option<String>,

    /// Limite máximo de linhas para esta consulta (respeita o teto `max_rows` da conexão).
    #[arg(short = 'l', long)]
    pub limit: Option<u64>,

    /// Valida a consulta apenas no Query Guard sem executar no servidor MySQL.
    #[arg(long)]
    pub dry_run: bool,
}

/// Executa ou valida (`--dry-run`) uma consulta SQL sob a política `readonly`.
pub async fn execute<S: SecretStore>(
    args: QueryArgs,
    repo: &ConnectionRepository<S>,
    ctx: &ExecutionContext,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = match args.connection {
        Some(value) => Some(ConnectionAlias::parse(value)?),
        None => None,
    };

    if args.dry_run {
        let (policy, fallback_warning) = resolve_dry_run_policy(alias.as_ref(), repo)?;
        let decision = QueryGuard::validate_readonly(&args.sql, &policy, ctx, args.limit)?;
        let decision = with_warning(decision, fallback_warning);
        return render_guard_decision(&decision, output_mode);
    }

    repo.check_store()?;
    let config = repo.resolve(alias.as_ref())?;
    let decision = QueryGuard::validate_readonly(&args.sql, &config.security, ctx, args.limit)?;

    let pool_manager = MysqlPoolManager::new();
    let result = pool_manager.execute_readonly(&config, &decision).await;
    pool_manager.close_all().await;

    let result_set = result?;
    render_result_set(&result_set, output_mode)
}

/// Só a ausência de conexão padrão cai na política readonly padrão: qualquer outra falha do
/// cofre trocaria em silêncio as regras de tabela da conexão por uma política mais frouxa.
fn resolve_dry_run_policy<S: SecretStore>(
    alias: Option<&ConnectionAlias>,
    repo: &ConnectionRepository<S>,
) -> Result<(SecurityPolicy, Option<String>)> {
    match repo.resolve(alias) {
        Ok(config) => Ok((config.security, None)),
        Err(DbgateError::NoDefaultConnection) => Ok((
            SecurityPolicy::default_readonly(),
            Some(
                "Nenhuma conexão padrão definida: validado com a política readonly padrão, sem as regras de tabela de uma conexão."
                    .to_string(),
            ),
        )),
        Err(err) => Err(err),
    }
}

fn with_warning(decision: GuardDecision, warning: Option<String>) -> GuardDecision {
    let Some(warning) = warning else {
        return decision;
    };
    let mut warnings = decision.warnings;
    warnings.push(warning);
    GuardDecision {
        warnings,
        ..decision
    }
}

fn render_guard_decision(decision: &GuardDecision, mode: OutputMode) -> Result<()> {
    if mode == OutputMode::Json {
        return print_json(decision);
    }

    println!(
        "{} Consulta aprovada pelo Query Guard (modo readonly).",
        "✓".green().bold()
    );
    println!("  Categoria:      {}", decision.category);
    println!("  SQL efetivo:    {}", decision.effective_sql.cyan());
    if !decision.referenced_tables.is_empty() {
        let mut names = Vec::with_capacity(decision.referenced_tables.len());
        for table in &decision.referenced_tables {
            names.push(table.display_name());
        }
        println!("  Tabelas:        {}", names.join(", "));
    }
    if let Some(limit) = decision.limit_applied {
        println!("  Limite aplicado: {limit}");
    }
    for warning in &decision.warnings {
        println!("  {} {}", "!".yellow().bold(), warning.yellow());
    }
    Ok(())
}

fn render_result_set(result: &QueryResultSet, mode: OutputMode) -> Result<()> {
    if mode == OutputMode::Json {
        return print_json(result);
    }

    for warning in &result.warnings {
        eprintln!("{} {}", "!".yellow().bold(), warning.yellow());
    }

    if result.rows.is_empty() {
        println!(
            "{}",
            format!(
                "Nenhum registro retornado ({} ms | conexão: {}).",
                result.execution_ms, result.connection
            )
            .dimmed()
        );
        return Ok(());
    }

    render_human_table(result);
    println!(
        "\n{}",
        format!(
            "{} linha(s) retornada(s) em {} ms | conexão: {}",
            result.row_count, result.execution_ms, result.connection
        )
        .dimmed()
    );
    Ok(())
}

fn render_human_table(result: &QueryResultSet) {
    const MAX_CELL_DISPLAY_WIDTH: usize = 60;

    let (formatted_rows, widths) = prepare_table_layout(result, MAX_CELL_DISPLAY_WIDTH);
    print_table_header(result, &widths);

    for row in formatted_rows {
        let mut cells = Vec::with_capacity(row.len());
        for (idx, val) in row.iter().enumerate() {
            let truncated = truncate_display(val, MAX_CELL_DISPLAY_WIDTH);
            cells.push(format!("{:<width$}", truncated, width = widths[idx]));
        }
        println!("{}", cells.join(" | "));
    }
}

fn prepare_table_layout(
    result: &QueryResultSet,
    max_width: usize,
) -> (Vec<Vec<String>>, Vec<usize>) {
    let mut widths = Vec::with_capacity(result.columns.len());
    for col in &result.columns {
        widths.push(col.name.chars().count());
    }

    let mut formatted_rows = Vec::with_capacity(result.rows.len());
    for row in &result.rows {
        let mut formatted = Vec::with_capacity(row.len());
        for (idx, cell) in row.iter().enumerate() {
            let text = cell.to_string();
            let width = text.chars().count().min(max_width);
            if let Some(slot) = widths.get_mut(idx)
                && width > *slot
            {
                *slot = width;
            }
            formatted.push(text);
        }
        formatted_rows.push(formatted);
    }

    (formatted_rows, widths)
}

fn print_table_header(result: &QueryResultSet, widths: &[usize]) {
    let mut header_cells = Vec::with_capacity(result.columns.len());
    let mut separator_cells = Vec::with_capacity(widths.len());

    for (idx, col) in result.columns.iter().enumerate() {
        header_cells.push(format!("{:<width$}", col.name, width = widths[idx]));
        separator_cells.push("-".repeat(widths[idx]));
    }

    println!("{}", header_cells.join(" | ").bold());
    println!("{}", separator_cells.join("-+-").dimmed());
}

fn truncate_display(value: &str, max_chars: usize) -> String {
    let single_line = value.replace(['\n', '\r'], " ");
    let mut kept = String::new();
    let mut count = 0;

    for ch in single_line.chars() {
        count += 1;
        if count < max_chars {
            kept.push(ch);
        }
    }

    if count <= max_chars {
        return single_line;
    }

    kept.push('…');
    kept
}
