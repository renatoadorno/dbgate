//! Interface de linha de comando (`clap`) do binário `dbgate`.

pub mod conn;
mod json;
pub mod query;
mod result_output;
pub mod results;
pub mod tools;

use clap::{Parser, Subcommand};

use crate::cli::result_output::{run_json_schema, run_tool};
use crate::core::context::ExecutionContext;
use crate::core::error::Result;
use crate::core::model::OutputMode;
use crate::modules::{Gateway, ToolRequest};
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

    /// Lista tabelas e views do banco da conexão.
    Tables(tools::TablesArgs),

    /// Mostra as colunas de uma ou mais tabelas.
    Schema(tools::SchemaArgs),

    /// Mostra os índices de uma tabela.
    Indexes(tools::TableArgs),

    /// Mostra as chaves estrangeiras que saem da tabela e que apontam para ela.
    Relations(tools::TableArgs),

    /// Mostra o plano de execução de uma consulta e alertas de custo.
    Explain(tools::ExplainArgs),

    /// Resume tabelas, views e tamanho do banco.
    Summary(tools::TargetArgs),

    /// Conta os registros de uma tabela (exato ou estimado).
    Count(tools::CountArgs),

    /// Gera o JSON Schema de uma tabela com amostra redigida.
    JsonSchema(tools::JsonSchemaArgs),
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
        Command::Tables(args) => run_read(args.into_parts(), &ctx, output_mode).await,
        Command::Schema(args) => run_read(args.into_parts(), &ctx, output_mode).await,
        Command::Indexes(args) => run_read(args.into_indexes(), &ctx, output_mode).await,
        Command::Relations(args) => run_read(args.into_relations(), &ctx, output_mode).await,
        Command::Explain(args) => run_read(args.into_parts(), &ctx, output_mode).await,
        Command::Summary(target) => {
            run_read((target, ToolRequest::DatabaseSummary), &ctx, output_mode).await
        }
        Command::Count(args) => run_read(args.into_parts(), &ctx, output_mode).await,
        Command::JsonSchema(args) => match keyring_gateway() {
            Ok(gateway) => run_json_schema(&gateway, &ctx, args, output_mode).await,
            Err(err) => Err(err),
        },
    };

    CliOutcome {
        output_mode,
        result,
    }
}

async fn run_read(
    (target, request): (tools::TargetArgs, ToolRequest),
    ctx: &ExecutionContext,
    output_mode: OutputMode,
) -> Result<()> {
    let gateway = keyring_gateway()?;
    run_tool(
        &gateway,
        ctx,
        target.connection,
        request,
        target.format,
        output_mode,
    )
    .await
}

fn keyring_gateway() -> Result<Gateway<KeyringSecretStore>> {
    let repo = ConnectionRepository::new(KeyringSecretStore::new());
    Ok(Gateway::new(repo, ResultCache::open_default()?))
}
