//! Subcomandos `dbgate kill` e `dbgate optimize`, do perfil `maintenance`.

use clap::Args;
use owo_colors::OwoColorize;

use crate::cli::json::print_json;
use crate::cli::result_output::parse_alias;
use crate::core::context::ExecutionContext;
use crate::core::error::Result;
use crate::core::model::OutputMode;
use crate::modules::{Gateway, KillReport, KillScope, OptimizeReport};
use crate::secrets::SecretStore;

/// Argumentos de `dbgate kill`.
#[derive(Debug, Args)]
pub struct KillArgs {
    /// Id do processo, como sai em `dbgate processlist`.
    pub process_id: u64,

    /// Apelido da conexão cadastrada no cofre (se omitido, usa a conexão padrão).
    #[arg(short = 'c', long)]
    pub connection: Option<String>,

    /// Derruba a sessão inteira (`KILL`) em vez de só a consulta (`KILL QUERY`); a transação aberta é desfeita.
    #[arg(long)]
    pub connection_kill: bool,
}

/// Argumentos de `dbgate optimize`.
#[derive(Debug, Args)]
pub struct OptimizeArgs {
    /// Tabela do banco da conexão.
    pub table: String,

    /// Apelido da conexão cadastrada no cofre (se omitido, usa a conexão padrão).
    #[arg(short = 'c', long)]
    pub connection: Option<String>,
}

/// Interrompe o processo pedido e mostra como ele estava.
pub async fn kill<S: SecretStore>(
    args: KillArgs,
    gateway: &Gateway<S>,
    ctx: &ExecutionContext,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = parse_alias(args.connection)?;
    let scope = if args.connection_kill {
        KillScope::Connection
    } else {
        KillScope::Query
    };
    let report = gateway
        .kill(ctx, alias.as_ref(), args.process_id, scope)
        .await;
    gateway.close().await;
    let report = report?;

    if output_mode == OutputMode::Json {
        return print_json(&report);
    }
    render_kill(&report);
    Ok(())
}

/// Reorganiza a tabela e mostra a resposta do servidor.
pub async fn optimize<S: SecretStore>(
    args: OptimizeArgs,
    gateway: &Gateway<S>,
    ctx: &ExecutionContext,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = parse_alias(args.connection)?;
    let report = gateway.optimize(ctx, alias.as_ref(), &args.table).await;
    gateway.close().await;
    let report = report?;

    if output_mode == OutputMode::Json {
        return print_json(&report);
    }
    render_optimize(&report);
    Ok(())
}

fn render_kill(report: &KillReport) {
    let action = match report.scope {
        KillScope::Query => "Consulta interrompida (KILL QUERY)",
        KillScope::Connection => "Sessão derrubada (KILL)",
    };
    println!(
        "{} {action}: processo {}.",
        "✓".green().bold(),
        report.process_id
    );
    if let Some(user) = &report.user {
        println!("  Usuário:  {user}");
    }
    if let Some(db) = &report.db {
        println!("  Banco:    {db}");
    }
    if let Some(command) = &report.command {
        let time = report
            .time_s
            .map(|seconds| format!(" há {seconds} s"))
            .unwrap_or_default();
        println!("  Comando:  {command}{time}");
    }
    if let Some(info) = &report.info {
        println!("  SQL:      {}", info.cyan());
    }
    print_warnings(&report.warnings);
}

fn render_optimize(report: &OptimizeReport) {
    let engine = report
        .engine
        .as_deref()
        .map(|engine| format!(" ({engine})"))
        .unwrap_or_default();
    println!(
        "{} `OPTIMIZE TABLE` em `{}`{engine} em {} ms.",
        "✓".green().bold(),
        report.table,
        report.execution_ms
    );
    for message in &report.messages {
        println!("  {}: {}", message.kind, message.text);
    }
    print_warnings(&report.warnings);
}

fn print_warnings(warnings: &[String]) {
    for warning in warnings {
        println!("  {} {}", "!".yellow().bold(), warning.yellow());
    }
}
