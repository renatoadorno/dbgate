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

    let notice_color = color_for(&io::stderr());
    for notice in &rendered.notices {
        match notice_color {
            ColorChoice::Enabled => eprintln!("{} {}", "!".yellow().bold(), notice.yellow()),
            ColorChoice::Disabled => eprintln!("! {notice}"),
        }
    }
    Ok(())
}

/// Falha na limpeza não impede a consulta: vira aviso para o usuário agir.
pub(crate) fn sweep_warning(cache: &ResultCache) -> Option<String> {
    match cache.sweep() {
        Ok(_) => None,
        Err(err) => Some(format!("Limpeza do cache de resultados falhou: {err}")),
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
