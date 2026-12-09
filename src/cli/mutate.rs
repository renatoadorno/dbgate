//! Subcomando `dbgate mutate`: escrita do perfil `safe-write` com teto de linhas.

use clap::Args;
use owo_colors::OwoColorize;

use crate::cli::json::print_json;
use crate::cli::result_output::parse_alias;
use crate::core::context::ExecutionContext;
use crate::core::error::Result;
use crate::core::model::OutputMode;
use crate::db::mysql::MutationMode;
use crate::modules::{Gateway, MutationReport};
use crate::secrets::SecretStore;

/// Argumentos de `dbgate mutate`.
#[derive(Debug, Args)]
pub struct MutateArgs {
    /// `INSERT`, `UPDATE` ou `DELETE` de uma tabela só.
    pub sql: String,

    /// Apelido da conexão cadastrada no cofre (se omitido, usa a conexão padrão).
    #[arg(short = 'c', long)]
    pub connection: Option<String>,

    /// Executa e desfaz: mostra quantas linhas mudariam, sem gravar.
    #[arg(long)]
    pub dry_run: bool,
}

/// Executa a escrita na conexão pedida e mostra o desfecho.
pub async fn execute<S: SecretStore>(
    args: MutateArgs,
    gateway: &Gateway<S>,
    ctx: &ExecutionContext,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = parse_alias(args.connection)?;
    let mode = if args.dry_run {
        MutationMode::DryRun
    } else {
        MutationMode::Apply
    };
    let report = gateway.mutate(ctx, alias.as_ref(), &args.sql, mode).await;
    gateway.close().await;
    let report = report?;

    if output_mode == OutputMode::Json {
        return print_json(&report);
    }
    render(&report);
    Ok(())
}

fn render(report: &MutationReport) {
    let operation = report.operation.to_string().to_ascii_uppercase();
    let rows = report.affected_rows;
    let headline = if report.committed {
        format!(
            "{operation} em `{}`: {rows} linha(s) afetada(s), gravado (COMMIT).",
            report.table
        )
    } else {
        format!(
            "Simulação de {operation} em `{}`: {rows} linha(s) seriam afetadas; nada foi gravado (ROLLBACK).",
            report.table
        )
    };
    println!("{} {headline}", "✓".green().bold());
    println!("  SQL executado: {}", report.executed_sql.cyan());
    println!(
        "  Teto:          {} linhas afetadas",
        report.max_affected_rows
    );
    if let Some(id) = report.last_insert_id {
        println!("  Id gerado:     {id}");
    }
    for warning in &report.warnings {
        println!("  {} {}", "!".yellow().bold(), warning.yellow());
    }
}
