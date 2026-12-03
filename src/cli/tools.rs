//! Subcomandos de leitura e diagnóstico que viram um [`ToolRequest`] do Gateway.

use clap::Args;

use crate::core::model::OutputFormat;
use crate::modules::{TableListing, ToolRequest};

/// Conexão e formato, comuns a todos os subcomandos de leitura.
#[derive(Debug, Args)]
pub struct TargetArgs {
    /// Apelido da conexão cadastrada no cofre (se omitido, usa a conexão padrão).
    #[arg(short = 'c', long)]
    pub connection: Option<String>,

    /// Formato de saída (padrão: tabela no terminal, formato da conexão em pipe).
    #[arg(short = 'f', long, value_enum)]
    pub format: Option<OutputFormat>,
}

/// Argumentos de `dbgate tables`.
#[derive(Debug, Args)]
pub struct TablesArgs {
    /// Conexão e formato.
    #[command(flatten)]
    pub target: TargetArgs,

    /// Glob (`order*`, `*_log`) ou trecho do nome, sem diferenciar maiúsculas.
    #[arg(long)]
    pub filter: Option<String>,

    /// Mostra tipo, engine, linhas estimadas, tamanho e comentário.
    #[arg(long)]
    pub details: bool,

    /// Mostra todos os campos úteis do `information_schema.TABLES` (implica `--details`).
    #[arg(long)]
    pub verbose: bool,
}

impl TablesArgs {
    /// Separa o pedido da conexão e do formato.
    pub fn into_parts(self) -> (TargetArgs, ToolRequest) {
        let listing = match (self.details, self.verbose) {
            (_, true) => TableListing::VerboseDetails,
            (true, false) => TableListing::Details,
            (false, false) => TableListing::Names,
        };
        let request = ToolRequest::ListTables {
            filter: self.filter,
            listing,
        };
        (self.target, request)
    }
}

/// Argumentos de `dbgate schema`.
#[derive(Debug, Args)]
pub struct SchemaArgs {
    /// Conexão e formato.
    #[command(flatten)]
    pub target: TargetArgs,

    /// Tabelas a inspecionar (até 20).
    #[arg(required = true)]
    pub tables: Vec<String>,

    /// Mostra todos os campos do `information_schema.COLUMNS`.
    #[arg(long)]
    pub verbose: bool,
}

impl SchemaArgs {
    /// Separa o pedido da conexão e do formato.
    pub fn into_parts(self) -> (TargetArgs, ToolRequest) {
        let request = ToolRequest::TableSchema {
            tables: self.tables,
            verbose: self.verbose,
        };
        (self.target, request)
    }
}

/// Argumentos dos subcomandos que recebem uma única tabela.
#[derive(Debug, Args)]
pub struct TableArgs {
    /// Conexão e formato.
    #[command(flatten)]
    pub target: TargetArgs,

    /// Tabela a inspecionar.
    pub table: String,
}

/// Argumentos de `dbgate count`.
#[derive(Debug, Args)]
pub struct CountArgs {
    /// Conexão e formato.
    #[command(flatten)]
    pub target: TargetArgs,

    /// Tabela a contar.
    pub table: String,

    /// Usa a estimativa das estatísticas do InnoDB, sem varrer a tabela.
    #[arg(long)]
    pub estimate: bool,
}

impl CountArgs {
    /// Separa o pedido da conexão e do formato.
    pub fn into_parts(self) -> (TargetArgs, ToolRequest) {
        let request = ToolRequest::CountRecords {
            table: self.table,
            estimate: self.estimate,
        };
        (self.target, request)
    }
}

/// Argumentos de `dbgate explain`.
#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Conexão e formato.
    #[command(flatten)]
    pub target: TargetArgs,

    /// Consulta `SELECT`/`WITH` a analisar.
    pub sql: String,
}

impl ExplainArgs {
    /// Separa o pedido da conexão e do formato.
    pub fn into_parts(self) -> (TargetArgs, ToolRequest) {
        (self.target, ToolRequest::Explain { sql: self.sql })
    }
}

/// Argumentos de `dbgate json-schema`.
#[derive(Debug, Args)]
pub struct JsonSchemaArgs {
    /// Conexão e formato (`json` indentado ou `compact`).
    #[command(flatten)]
    pub target: TargetArgs,

    /// Tabela a descrever.
    pub table: String,

    /// Linhas de exemplo redigidas (0 desliga; teto `max_inline_rows`).
    #[arg(long, default_value_t = 3)]
    pub samples: u64,
}

impl TableArgs {
    /// Pedido de índices da tabela.
    pub fn into_indexes(self) -> (TargetArgs, ToolRequest) {
        (self.target, ToolRequest::TableIndexes { table: self.table })
    }

    /// Pedido de chaves estrangeiras da tabela.
    pub fn into_relations(self) -> (TargetArgs, ToolRequest) {
        (
            self.target,
            ToolRequest::TableRelations { table: self.table },
        )
    }
}
