//! Execução de uma operação do [`Gateway`], escolha de formato e impressão do envelope.

use std::io::{self, IsTerminal};

use owo_colors::OwoColorize;

use crate::cli::tools::JsonSchemaArgs;
use crate::core::context::ExecutionContext;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{ConnectionAlias, OutputFormat, OutputMode};
use crate::modules::{Gateway, ToolRequest};
use crate::output::ResultEnvelope;
use crate::output::format::{ColorChoice, render};
use crate::output::spill::ResultCache;
use crate::secrets::SecretStore;

/// Executa a operação na conexão pedida e imprime o envelope no formato resolvido.
pub(crate) async fn run_tool<S: SecretStore>(
    gateway: &Gateway<S>,
    ctx: &ExecutionContext,
    connection: Option<String>,
    request: ToolRequest,
    format: Option<OutputFormat>,
    mode: OutputMode,
) -> Result<()> {
    let alias = parse_alias(connection)?;
    sweep_cache(gateway.cache());
    let delivered = gateway.run(ctx, alias.as_ref(), &request).await;
    gateway.close().await;
    let delivered = delivered?;

    print_envelope(
        &delivered.envelope,
        resolve_format(format, mode, delivered.default_format),
    )?;
    sweep_cache(gateway.cache());
    Ok(())
}

/// Gera o JSON Schema da tabela; sai só em JSON (indentado no terminal ou com `-f json`).
pub(crate) async fn run_json_schema<S: SecretStore>(
    gateway: &Gateway<S>,
    ctx: &ExecutionContext,
    args: JsonSchemaArgs,
    mode: OutputMode,
) -> Result<()> {
    let layout = match resolve_format(args.target.format, mode, OutputFormat::Compact) {
        OutputFormat::Compact => JsonLayout::Minified,
        OutputFormat::Json | OutputFormat::Table => JsonLayout::Indented,
        OutputFormat::Jsonl | OutputFormat::Csv | OutputFormat::Tsv => {
            return Err(DbgateError::invalid_input(
                "`json-schema` sai só em JSON.",
                Some("Use `-f json` ou `-f compact`."),
            ));
        }
    };
    let alias = parse_alias(args.target.connection)?;
    sweep_cache(gateway.cache());
    let report = gateway
        .json_schema(ctx, alias.as_ref(), &args.table, args.samples)
        .await;
    gateway.close().await;
    let report = report?;

    let serialized = match layout {
        JsonLayout::Minified => serde_json::to_string(&report),
        JsonLayout::Indented => serde_json::to_string_pretty(&report),
    };
    let body = serialized.map_err(|err| DbgateError::SerializationError {
        details: err.to_string(),
    })?;
    println!("{body}");
    sweep_cache(gateway.cache());
    Ok(())
}

enum JsonLayout {
    Minified,
    Indented,
}

/// Converte o `-c <apelido>` opcional no tipo validado.
pub(crate) fn parse_alias(connection: Option<String>) -> Result<Option<ConnectionAlias>> {
    match connection {
        Some(value) => Ok(Some(ConnectionAlias::parse(value)?)),
        None => Ok(None),
    }
}

/// `--format` vence; `--json` pede JSON; no terminal vai tabela; em pipe, o padrão da conexão.
pub(crate) fn resolve_format(
    explicit: Option<OutputFormat>,
    mode: OutputMode,
    piped_default: OutputFormat,
) -> OutputFormat {
    if let Some(format) = explicit {
        return format;
    }
    match mode {
        OutputMode::Json => OutputFormat::Json,
        OutputMode::Human => {
            if io::stdout().is_terminal() {
                OutputFormat::Table
            } else {
                piped_default
            }
        }
    }
}

/// Corpo na saída padrão; avisos na saída de erro para não sujar CSV ou JSONL em pipe.
pub(crate) fn print_envelope(envelope: &ResultEnvelope, format: OutputFormat) -> Result<()> {
    let rendered = render(envelope, format, color_for(&io::stdout()))?;
    print!("{}", rendered.body);
    // JSONL sem linhas sai vazio: uma linha em branco quebraria quem lê linha a linha.
    if !rendered.body.is_empty() && !rendered.body.ends_with('\n') {
        println!();
    }

    for notice in &rendered.notices {
        print_notice(notice);
    }
    Ok(())
}

/// Falha na limpeza não impede a consulta: o aviso vai direto à saída de erro, fora do
/// envelope já medido pelo orçamento.
pub(crate) fn sweep_cache(cache: &ResultCache) {
    if let Err(err) = cache.sweep() {
        print_notice(&format!("Limpeza do cache de resultados falhou: {err}"));
    }
}

fn print_notice(notice: &str) {
    match color_for(&io::stderr()) {
        ColorChoice::Enabled => eprintln!("{} {}", "!".yellow().bold(), notice.yellow()),
        ColorChoice::Disabled => eprintln!("! {notice}"),
    }
}

/// `NO_COLOR` (no-color.org) desliga a cor mesmo num terminal.
fn color_for(stream: &impl IsTerminal) -> ColorChoice {
    let no_color = match std::env::var_os("NO_COLOR") {
        Some(value) => !value.is_empty(),
        None => false,
    };
    if stream.is_terminal() && !no_color {
        ColorChoice::Enabled
    } else {
        ColorChoice::Disabled
    }
}
