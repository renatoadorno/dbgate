//! Serviços de leitura e diagnóstico compartilhados pela CLI e pelo servidor MCP.
//!
//! Toda operação passa pelo mesmo caminho: resolve a conexão, abre a [`Session`], executa
//! (SQL externo pelo Query Guard, catálogo com parâmetros ligados) e entrega pelo Output
//! Engine.

pub mod data;
pub mod database;
pub mod inspection;
pub mod maintenance;
pub mod monitoring;
pub mod rows;
mod session;
mod views;

pub use inspection::TableListing;
pub use session::Session;

use serde::Serialize;
use serde_json::Value;

use crate::core::context::{ExecutionContext, ExecutionSource};
use crate::core::error::{DbgateError, Result};
use crate::core::model::{
    ConnectionAlias, ConnectionConfig, Environment, OutputFormat, QueryResultSet,
};
use crate::db::mysql::MysqlPoolManager;
use crate::output::redaction::SessionHasher;
use crate::output::spill::ResultCache;
use crate::output::{OutputEngine, ResultEnvelope};
use crate::secrets::{ConnectionRepository, SecretStore};

/// Operação de leitura pedida pela CLI ou por uma tool MCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolRequest {
    /// Consulta SQL de leitura do chamador.
    Query {
        /// SQL recebido.
        sql: String,
        /// Teto de linhas pedido, limitado por `max_rows`.
        limit: Option<u64>,
    },
    /// Tabelas e views do banco.
    ListTables {
        /// Glob (`*`, `?`) ou trecho do nome.
        filter: Option<String>,
        /// Nível de detalhe.
        listing: TableListing,
    },
    /// Colunas de uma ou mais tabelas.
    TableSchema {
        /// Tabelas pedidas.
        tables: Vec<String>,
        /// Todos os campos do `information_schema.COLUMNS`.
        verbose: bool,
    },
    /// Índices de uma tabela.
    TableIndexes {
        /// Tabela pedida.
        table: String,
    },
    /// Chaves estrangeiras de e para uma tabela.
    TableRelations {
        /// Tabela pedida.
        table: String,
    },
    /// Plano de execução de uma consulta de leitura.
    Explain {
        /// SQL a analisar.
        sql: String,
    },
    /// Resumo de tabelas e tamanho do banco.
    DatabaseSummary,
    /// Contagem de registros de uma tabela.
    CountRecords {
        /// Tabela pedida.
        table: String,
        /// Usa as estatísticas do catálogo em vez de `COUNT(*)`.
        estimate: bool,
    },
    /// Processos do servidor com o SQL mascarado.
    ProcessList {
        /// Inclui conexões ociosas (`Sleep`).
        include_idle: bool,
    },
    /// Transações esperando por trava e quem as bloqueia.
    LockWaits,
    /// Consultas do banco com a maior latência média.
    SlowestQueries {
        /// Quantas consultas listar, limitado por `max_rows`.
        limit: u64,
    },
    /// Tabelas com espaço livre reaproveitável.
    FragmentedTables,
    /// Índices sem leitura desde o último restart.
    UnusedIndexes,
    /// Índices cobertos por outro índice.
    RedundantIndexes,
}

/// JSON Schema de uma tabela com a amostra já protegida pelo Output Engine.
#[derive(Debug, Clone, Serialize)]
pub struct JsonSchemaReport {
    /// Apelido da conexão consultada.
    pub connection: String,
    /// Tabela descrita.
    pub table: String,
    /// Documento JSON Schema (draft 2020-12).
    pub json_schema: Value,
    /// Avisos sobre o documento.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Linhas de exemplo redigidas e dentro do orçamento.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub samples: Option<ResultEnvelope>,
}

/// Envelope pronto e o formato preferido da conexão para saída em pipe.
#[derive(Debug, Clone)]
pub struct Delivered {
    /// Resultado protegido e dentro do orçamento.
    pub envelope: ResultEnvelope,
    /// `default_format` da política de saída da conexão.
    pub default_format: OutputFormat,
}

/// Ponto único de execução: cofre, pools, cache e hasher da sessão do processo.
pub struct Gateway<S: SecretStore> {
    repo: ConnectionRepository<S>,
    pools: MysqlPoolManager,
    cache: ResultCache,
    hasher: SessionHasher,
}

impl<S: SecretStore> Gateway<S> {
    /// O hasher vive com o gateway: no MCP, o mesmo valor gera o mesmo hash em toda a sessão.
    pub fn new(repo: ConnectionRepository<S>, cache: ResultCache) -> Self {
        Self {
            repo,
            pools: MysqlPoolManager::new(),
            cache,
            hasher: SessionHasher::new(),
        }
    }

    /// Repositório de conexões do cofre.
    pub fn repository(&self) -> &ConnectionRepository<S> {
        &self.repo
    }

    /// Cache de resultados paginados.
    pub fn cache(&self) -> &ResultCache {
        &self.cache
    }

    /// Executa a operação e entrega o envelope protegido.
    pub async fn run(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
        request: &ToolRequest,
    ) -> Result<Delivered> {
        let config = self.resolve(ctx, connection)?;
        let session = Session::open(&config, ctx, &self.pools)?;
        let engine = OutputEngine::new(&config.output, &self.hasher)?;
        let result = dispatch(&session, request).await?;
        Ok(Delivered {
            envelope: engine.prepare(result, &self.cache)?,
            default_format: config.output.default_format,
        })
    }

    /// Gera o JSON Schema da tabela; a amostra fica limitada a `max_inline_rows`.
    pub async fn json_schema(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
        table: &str,
        samples: u64,
    ) -> Result<JsonSchemaReport> {
        let config = self.resolve(ctx, connection)?;
        let session = Session::open(&config, ctx, &self.pools)?;
        let engine = OutputEngine::new(&config.output, &self.hasher)?;
        let max_samples = u64::try_from(config.output.max_inline_rows).unwrap_or(u64::MAX);
        let parts = data::json_schema(&session, table, samples.min(max_samples)).await?;
        let samples = match parts.samples {
            Some(rows) => Some(engine.prepare(rows, &self.cache)?),
            None => None,
        };
        Ok(JsonSchemaReport {
            connection: config.alias.to_string(),
            table: parts.table,
            json_schema: parts.json_schema,
            warnings: parts.warnings,
            samples,
        })
    }

    /// Fecha os pools abertos.
    pub async fn close(&self) {
        self.pools.close_all().await;
    }

    /// A CLI só tem `prod` como padrão depois do `--allow-prod-default` de um humano; o agente
    /// precisa nomear a conexão de produção a cada chamada (ou ter o servidor travado nela).
    fn resolve(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
    ) -> Result<ConnectionConfig> {
        self.repo.check_store()?;
        let config = self.repo.resolve(connection)?;
        let is_implicit_prod = connection.is_none() && config.environment == Environment::Prod;
        if is_implicit_prod && ctx.source == ExecutionSource::Mcp {
            return Err(DbgateError::ProdFallbackBlocked {
                alias: config.alias.to_string(),
            });
        }
        Ok(config)
    }
}

async fn dispatch(session: &Session<'_>, request: &ToolRequest) -> Result<QueryResultSet> {
    match request {
        ToolRequest::Query { sql, limit } => database::run_query(session, sql, *limit).await,
        ToolRequest::ListTables { filter, listing } => {
            inspection::list_tables(session, filter.as_deref(), *listing).await
        }
        ToolRequest::TableSchema { tables, verbose } => {
            inspection::table_schema(session, tables, *verbose).await
        }
        ToolRequest::TableIndexes { table } => inspection::table_indexes(session, table).await,
        ToolRequest::TableRelations { table } => inspection::table_relations(session, table).await,
        ToolRequest::Explain { sql } => database::explain(session, sql).await,
        ToolRequest::DatabaseSummary => data::database_summary(session).await,
        ToolRequest::CountRecords { table, estimate } => {
            data::count_records(session, table, *estimate).await
        }
        ToolRequest::ProcessList { include_idle } => {
            monitoring::process_list(session, *include_idle).await
        }
        ToolRequest::LockWaits => monitoring::lock_waits(session).await,
        ToolRequest::SlowestQueries { limit } => monitoring::slowest_queries(session, *limit).await,
        ToolRequest::FragmentedTables => maintenance::fragmented_tables(session).await,
        ToolRequest::UnusedIndexes => maintenance::unused_indexes(session).await,
        ToolRequest::RedundantIndexes => maintenance::redundant_indexes(session).await,
    }
}
