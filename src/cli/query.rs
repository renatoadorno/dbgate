//! Subcomando `dbgate query` para execução de consultas protegidas pelo Query Guard.

use clap::Args;
use owo_colors::OwoColorize;

use crate::cli::json::print_json;
use crate::cli::result_output::{parse_alias, run_tool};
use crate::core::context::ExecutionContext;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{ConnectionAlias, OutputFormat, OutputMode, OutputPolicy, SecurityPolicy};
use crate::modules::{Gateway, ToolRequest};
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

    /// Formato de saída (padrão: tabela no terminal, formato da conexão em pipe).
    #[arg(short = 'f', long, value_enum)]
    pub format: Option<OutputFormat>,
}

/// Executa ou valida (`--dry-run`) uma consulta SQL sob a política `readonly`.
pub async fn execute<S: SecretStore>(
    args: QueryArgs,
    gateway: &Gateway<S>,
    ctx: &ExecutionContext,
    output_mode: OutputMode,
) -> Result<()> {
    if args.dry_run {
        let alias = parse_alias(args.connection)?;
        let (security, output, fallback_warning) =
            resolve_dry_run_policy(alias.as_ref(), gateway.repository())?;
        let decision =
            QueryGuard::validate_with_redaction(&args.sql, &security, &output, ctx, args.limit)?;
        let decision = with_warning(decision, fallback_warning);
        return render_guard_decision(&decision, output_mode);
    }

    let request = ToolRequest::Query {
        sql: args.sql,
        limit: args.limit,
    };
    run_tool(
        gateway,
        ctx,
        args.connection,
        request,
        args.format,
        output_mode,
    )
    .await
}

/// Só a ausência de conexão padrão cai nas políticas padrão: qualquer outra falha do cofre
/// trocaria em silêncio as regras de tabela da conexão por uma política mais frouxa.
fn resolve_dry_run_policy<S: SecretStore>(
    alias: Option<&ConnectionAlias>,
    repo: &ConnectionRepository<S>,
) -> Result<(SecurityPolicy, OutputPolicy, Option<String>)> {
    match repo.resolve(alias) {
        Ok(config) => Ok((config.security, config.output, None)),
        Err(DbgateError::NoDefaultConnection) => Ok((
            SecurityPolicy::default_readonly(),
            OutputPolicy::default(),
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
