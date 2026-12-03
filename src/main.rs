use std::process::ExitCode;

use dbgate::cli::CliOutcome;
use dbgate::core::model::OutputMode;
use owo_colors::OwoColorize;

#[tokio::main]
async fn main() -> ExitCode {
    let CliOutcome {
        output_mode,
        result,
    } = dbgate::cli::run().await;

    let Err(err) = result else {
        return ExitCode::SUCCESS;
    };

    match output_mode {
        OutputMode::Json => {
            let envelope = err.to_envelope();
            match serde_json::to_string_pretty(&envelope) {
                Ok(serialized) => eprintln!("{serialized}"),
                Err(_) => eprintln!("{err}"),
            }
        }
        OutputMode::Human => {
            eprintln!("{} {err}", "Erro:".red().bold());
            if let Some(hint) = err.hint() {
                eprintln!("{} {hint}", "Dica:".cyan().bold());
            }
        }
    }

    ExitCode::FAILURE
}
