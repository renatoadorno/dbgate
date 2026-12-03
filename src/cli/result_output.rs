//! Escolha de formato e impressão do envelope de resultado na CLI.

use std::io::{self, IsTerminal};

use owo_colors::OwoColorize;

use crate::core::error::Result;
use crate::core::model::{OutputFormat, OutputMode};
use crate::output::ResultEnvelope;
use crate::output::format::{ColorChoice, render};
use crate::output::spill::ResultCache;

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
    if !rendered.body.ends_with('\n') {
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
