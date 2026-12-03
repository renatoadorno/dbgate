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
