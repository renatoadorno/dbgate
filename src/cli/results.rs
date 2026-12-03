//! Subcomando `dbgate results` para navegar e limpar o cache de resultados.

use clap::{Args, Subcommand};
use owo_colors::OwoColorize;
use serde::Serialize;

use crate::cli::json::print_json;
use crate::cli::result_output::{print_envelope, resolve_format, sweep_warning};
use crate::core::error::Result;
use crate::core::model::{OutputFormat, OutputMode};
use crate::output::spill::ResultCache;
use crate::output::{ChunkRequest, ResultEnvelope, read_chunk};

/// Argumentos do subcomando `dbgate results`.
#[derive(Debug, Args)]
pub struct ResultsArgs {
    /// Operação sobre o cache de resultados.
    #[command(subcommand)]
    pub command: ResultsCommand,
}

/// Operações sobre resultados que passaram do orçamento inline.
#[derive(Debug, Subcommand)]
pub enum ResultsCommand {
    /// Lê uma página de um resultado guardado no cache.
    Read(ReadArgs),
    /// Remove todos os resultados guardados no cache.
    Clean,
}

/// Argumentos de `dbgate results read`.
#[derive(Debug, Args)]
pub struct ReadArgs {
    /// Id devolvido pela consulta (`result_id`).
    pub result_id: String,

    /// Primeira linha da página (começa em 0).
    #[arg(long, default_value_t = 0)]
    pub offset: usize,

    /// Linhas da página, até o teto `max_inline_rows` da conexão.
    #[arg(short = 'l', long)]
    pub limit: Option<usize>,

    /// Colunas a projetar, separadas por vírgula.
    #[arg(long, value_delimiter = ',')]
    pub columns: Option<Vec<String>>,

    /// Formato de saída (padrão: tabela no terminal, compact em pipe).
    #[arg(short = 'f', long, value_enum)]
    pub format: Option<OutputFormat>,
}

#[derive(Serialize)]
struct CleanReport {
    removed: usize,
}

/// Executa o subcomando `dbgate results`.
pub fn execute(args: ResultsArgs, output_mode: OutputMode) -> Result<()> {
    match args.command {
        ResultsCommand::Read(read) => handle_read(read, output_mode),
        ResultsCommand::Clean => handle_clean(output_mode),
    }
}

fn handle_read(args: ReadArgs, output_mode: OutputMode) -> Result<()> {
    let ReadArgs {
        result_id,
        offset,
        limit,
        columns,
        format,
    } = args;
    let cache = ResultCache::open_default()?;
    let warning = sweep_warning(&cache);
    let envelope = read_chunk(
        &cache,
        &ChunkRequest {
            result_id,
            offset,
            limit,
            columns,
        },
    )?;
    let envelope = with_warning(envelope, warning);
    print_envelope(
        &envelope,
        resolve_format(format, output_mode, OutputFormat::default()),
    )
}

fn handle_clean(output_mode: OutputMode) -> Result<()> {
    let removed = ResultCache::open_default()?.clear()?;
    match output_mode {
        OutputMode::Json => print_json(&CleanReport { removed }),
        OutputMode::Human => {
            println!(
                "{} {removed} resultado(s) removido(s) do cache.",
                "✓".green().bold()
            );
            Ok(())
        }
    }
}

fn with_warning(envelope: ResultEnvelope, warning: Option<String>) -> ResultEnvelope {
    let Some(warning) = warning else {
        return envelope;
    };
    let mut warnings = envelope.warnings;
    warnings.push(warning);
    ResultEnvelope {
        warnings,
        ..envelope
    }
}
