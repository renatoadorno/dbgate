//! Interface de linha de comando (`clap`) do binário `dbgate`.

pub mod conn;
mod json;
pub mod query;
mod result_output;
pub mod results;

use clap::{Parser, Subcommand};

use crate::core::context::ExecutionContext;
use crate::core::error::Result;
use crate::core::model::OutputMode;
use crate::modules::Gateway;
use crate::output::spill::ResultCache;
use crate::secrets::ConnectionRepository;
use crate::secrets::keyring_store::KeyringSecretStore;

/// Resultado completo de uma invocação da CLI.
pub struct CliOutcome {
    /// Modo de formatação selecionado pelo usuário (`Human` ou `Json`).
    pub output_mode: OutputMode,
    /// Resultado da execução do subcomando.
    pub result: Result<()>,
}

/// Gateway seguro em binário único (CLI + MCP) para agentes e humanos acessarem bancos MySQL.
#[derive(Debug, Parser)]
#[command(
    name = "dbgate",
    version,
    about = "Gateway seguro (CLI + MCP) para conexões e consultas MySQL",
    long_about = "Gateway open source em binário único (CLI + MCP) para conectar humanos e agentes de IA a bancos MySQL com credenciais no cofre do sistema, validação inteligente de consultas e controle de saída."
)]
pub struct Cli {
    /// Emite a saída em formato JSON estruturado (ideal para scripts e automação).
    #[arg(long, global = true)]
    pub json: bool,

    /// Subcomando principal a executar.
    #[command(subcommand)]
    pub command: Command,
}

/// Comandos de primeiro nível expostos pela CLI do `dbgate`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Gerencia conexões MySQL armazenadas no cofre do sistema operacional.
    Conn(conn::args::ConnArgs),

    /// Executa uma consulta SQL de leitura protegida pelo Query Guard.
    Query(query::QueryArgs),

    /// Lê por blocos ou limpa resultados que passaram do orçamento inline.
    Results(results::ResultsArgs),
}

/// Ponto de entrada principal da CLI.
pub async fn run() -> CliOutcome {
    let cli = Cli::parse();
    let output_mode = OutputMode::from_json_flag(cli.json);
    let ctx = ExecutionContext::cli();

    let result = match cli.command {
        Command::Conn(args) => {
            let repo = ConnectionRepository::new(KeyringSecretStore::new());
            conn::execute(args, &repo, output_mode).await
        }
        Command::Query(args) => match keyring_gateway() {
            Ok(gateway) => query::execute(args, &gateway, &ctx, output_mode).await,
            Err(err) => Err(err),
        },
        Command::Results(args) => results::execute(args, output_mode),
    };

    CliOutcome {
        output_mode,
        result,
    }
}

fn keyring_gateway() -> Result<Gateway<KeyringSecretStore>> {
    let repo = ConnectionRepository::new(KeyringSecretStore::new());
    Ok(Gateway::new(repo, ResultCache::open_default()?))
}
