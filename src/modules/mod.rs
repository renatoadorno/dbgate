//! Serviços compartilhados pela CLI e pelo servidor MCP: leitura, diagnóstico, escrita
//! controlada e manutenção.
//!
//! Toda operação passa pelo mesmo caminho: resolve a conexão, abre a [`Session`], executa
//! (SQL externo pelo Query Guard, catálogo com parâmetros ligados) e entrega pelo Output
//! Engine ou num relatório próprio, sempre registrada na trilha de auditoria.

pub mod admin;
pub mod data;
pub mod database;
pub mod inspection;
pub mod maintenance;
pub mod monitoring;
pub mod rows;
mod session;
mod views;
pub mod write;

pub use admin::{KillReport, KillScope, OptimizeMessage, OptimizeReport};
pub use inspection::TableListing;
pub use session::{Session, TableStorage};
pub use write::MutationReport;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use serde::Serialize;
use serde_json::Value;

use crate::core::context::{ExecutionContext, ExecutionSource};
use crate::core::error::{DbgateError, Result};
use crate::core::model::{
    ConnectionAlias, ConnectionConfig, Environment, OutputFormat, QueryResultSet,
};
use crate::db::mysql::{MutationMode, MysqlPoolManager};
use crate::output::redaction::SessionHasher;
use crate::output::spill::ResultCache;
use crate::output::{OutputEngine, ResultEnvelope};
use crate::secrets::{ConnectionRepository, SecretStore};
use crate::security::audit::{AuditLog, AuditOperation, AuditRecord, AuditSubject, AuditTarget};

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

impl ToolRequest {
    fn audit_subject(&self) -> AuditSubject<'_> {
        let (operation, sql, tables) = match self {
            Self::Query { sql, .. } => (AuditOperation::RunQuery, Some(sql.as_str()), Vec::new()),
            Self::Explain { sql } => (AuditOperation::ExplainQuery, Some(sql.as_str()), Vec::new()),
            Self::ListTables { listing, .. } => {
                let operation = match listing {
                    TableListing::Names => AuditOperation::ListTables,
                    TableListing::Details | TableListing::VerboseDetails => {
                        AuditOperation::ListTableDetails
                    }
                };
                (operation, None, Vec::new())
            }
            Self::TableSchema { tables, .. } => {
                let operation = match tables.len() {
                    1 => AuditOperation::GetTableSchema,
                    _ => AuditOperation::GetTablesSchema,
                };
                (operation, None, tables.clone())
            }
            Self::TableIndexes { table } => {
                (AuditOperation::GetTableIndexes, None, vec![table.clone()])
            }
            Self::TableRelations { table } => {
                (AuditOperation::GetTableRelations, None, vec![table.clone()])
            }
            Self::DatabaseSummary => (AuditOperation::GetDatabaseSummary, None, Vec::new()),
            Self::CountRecords { table, .. } => {
                (AuditOperation::CountTableRecords, None, vec![table.clone()])
            }
            Self::ProcessList { .. } => (AuditOperation::ShowProcessList, None, Vec::new()),
            Self::LockWaits => (AuditOperation::GetLockWaits, None, Vec::new()),
            Self::SlowestQueries { .. } => (AuditOperation::GetSlowestQueries, None, Vec::new()),
            Self::FragmentedTables => (AuditOperation::FindFragmentedTables, None, Vec::new()),
            Self::UnusedIndexes => (AuditOperation::FindUnusedIndexes, None, Vec::new()),
            Self::RedundantIndexes => (AuditOperation::FindRedundantIndexes, None, Vec::new()),
        };
        AuditSubject {
            operation,
            sql,
            tables,
            process_id: None,
        }
    }
}

/// Ponto único de execução: cofre, pools, cache e hasher da sessão do processo.
pub struct Gateway<S: SecretStore> {
    repo: ConnectionRepository<S>,
    pools: MysqlPoolManager,
    cache: ResultCache,
    hasher: SessionHasher,
    audit: Option<AuditLog>,
    audit_failure_reported: AtomicBool,
}

impl<S: SecretStore> Gateway<S> {
    /// O hasher vive com o gateway: no MCP, o mesmo valor gera o mesmo hash em toda a sessão.
    pub fn new(repo: ConnectionRepository<S>, cache: ResultCache) -> Self {
        Self {
            repo,
            pools: MysqlPoolManager::new(),
            cache,
            hasher: SessionHasher::new(),
            audit: None,
            audit_failure_reported: AtomicBool::new(false),
        }
    }

    /// Grava cada operação na trilha de auditoria.
    pub fn with_audit(self, audit: AuditLog) -> Self {
        Self {
            audit: Some(audit),
            ..self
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
        let started = Instant::now();
        let subject = request.audit_subject();
        let config = self.lookup_audited(ctx, connection, &subject, started)?;
        let delivered = self.deliver(ctx, connection, &config, request).await;
        let rows = delivered
            .as_ref()
            .map(|delivered| row_count(delivered.envelope.total_rows));
        self.record(ctx, subject, AuditTarget::resolved(&config), started, rows);
        delivered
    }

    /// Gera o JSON Schema da tabela; a amostra fica limitada a `max_inline_rows`.
    pub async fn json_schema(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
        table: &str,
        samples: u64,
    ) -> Result<JsonSchemaReport> {
        let started = Instant::now();
        let subject = AuditSubject {
            operation: AuditOperation::GenerateTableJsonSchema,
            sql: None,
            tables: vec![table.to_string()],
            process_id: None,
        };
        let config = self.lookup_audited(ctx, connection, &subject, started)?;
        let report = self
            .describe(ctx, connection, &config, table, samples)
            .await;
        let rows = report.as_ref().map(|report| match &report.samples {
            Some(samples) => row_count(samples.total_rows),
            None => 0,
        });
        self.record(ctx, subject, AuditTarget::resolved(&config), started, rows);
        report
    }

    /// Executa um `INSERT`, `UPDATE` ou `DELETE` do perfil `safe-write`; no `DryRun`, executa
    /// e desfaz.
    pub async fn mutate(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
        sql: &str,
        mode: MutationMode,
    ) -> Result<MutationReport> {
        let started = Instant::now();
        let operation = match mode {
            MutationMode::Apply => AuditOperation::RunMutation,
            MutationMode::DryRun => AuditOperation::DryRunMutation,
        };
        let subject = AuditSubject {
            operation,
            sql: Some(sql),
            tables: Vec::new(),
            process_id: None,
        };
        let config = self.lookup_audited(ctx, connection, &subject, started)?;
        let report = self.write(ctx, connection, &config, sql, mode).await;
        let rows = report.as_ref().map(|report| report.affected_rows);
        self.record(ctx, subject, AuditTarget::resolved(&config), started, rows);
        report
    }

    /// Interrompe a consulta (ou, pela CLI, a sessão) de outro processo; perfil `maintenance`.
    ///
    /// O SQL do `KILL` é do dbgate, não do chamador: a auditoria guarda o processo em campo
    /// próprio, que o mascaramento de literais não apaga.
    pub async fn kill(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
        process_id: u64,
        scope: KillScope,
    ) -> Result<KillReport> {
        let started = Instant::now();
        let operation = match scope {
            KillScope::Query => AuditOperation::KillQuery,
            KillScope::Connection => AuditOperation::KillConnection,
        };
        let subject = AuditSubject {
            operation,
            sql: None,
            tables: Vec::new(),
            process_id: Some(process_id),
        };
        let config = self.lookup_audited(ctx, connection, &subject, started)?;
        let report = async {
            let session = self.open_session(ctx, connection, &config)?;
            admin::kill(&session, process_id, scope).await
        }
        .await;
        let outcome = report.as_ref().map(|_| 0);
        self.record(
            ctx,
            subject,
            AuditTarget::resolved(&config),
            started,
            outcome,
        );
        report
    }

    /// Reorganiza uma tabela com `OPTIMIZE TABLE`; perfil `maintenance`.
    pub async fn optimize(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
        table: &str,
    ) -> Result<OptimizeReport> {
        let started = Instant::now();
        let subject = AuditSubject {
            operation: AuditOperation::OptimizeTable,
            sql: None,
            tables: vec![table.to_string()],
            process_id: None,
        };
        let config = self.lookup_audited(ctx, connection, &subject, started)?;
        let report = async {
            let session = self.open_session(ctx, connection, &config)?;
            admin::optimize(&session, table).await
        }
        .await;
        let outcome = report.as_ref().map(|_| 0);
        self.record(
            ctx,
            subject,
            AuditTarget::resolved(&config),
            started,
            outcome,
        );
        report
    }

    /// Fecha os pools abertos.
    pub async fn close(&self) {
        self.pools.close_all().await;
    }

    fn lookup(&self, connection: Option<&ConnectionAlias>) -> Result<ConnectionConfig> {
        self.repo.check_store()?;
        self.repo.resolve(connection)
    }

    /// Resolve a conexão; se nem isso der certo, a recusa já vai para a trilha.
    fn lookup_audited(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
        subject: &AuditSubject<'_>,
        started: Instant,
    ) -> Result<ConnectionConfig> {
        match self.lookup(connection) {
            Ok(config) => Ok(config),
            Err(err) => {
                let target = AuditTarget::requested(connection);
                self.record(ctx, subject.clone(), target, started, Err(&err));
                Err(err)
            }
        }
    }

    /// Sessão da chamada, depois de conferir se a origem pode cair na conexão pedida.
    fn open_session<'s>(
        &'s self,
        ctx: &'s ExecutionContext,
        connection: Option<&ConnectionAlias>,
        config: &'s ConnectionConfig,
    ) -> Result<Session<'s>> {
        check_origin(ctx, connection, config)?;
        Session::open(config, ctx, &self.pools)
    }

    async fn deliver(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
        config: &ConnectionConfig,
        request: &ToolRequest,
    ) -> Result<Delivered> {
        check_origin(ctx, connection, config)?;
        let session = Session::open(config, ctx, &self.pools)?;
        let engine = OutputEngine::new(&config.output, &self.hasher)?;
        let result = dispatch(&session, request).await?;
        Ok(Delivered {
            envelope: engine.prepare(result, &self.cache)?,
            default_format: config.output.default_format,
        })
    }

    async fn write(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
        config: &ConnectionConfig,
        sql: &str,
        mode: MutationMode,
    ) -> Result<MutationReport> {
        let session = self.open_session(ctx, connection, config)?;
        write::mutate(&session, sql, mode).await
    }

    async fn describe(
        &self,
        ctx: &ExecutionContext,
        connection: Option<&ConnectionAlias>,
        config: &ConnectionConfig,
        table: &str,
        samples: u64,
    ) -> Result<JsonSchemaReport> {
        check_origin(ctx, connection, config)?;
        let session = Session::open(config, ctx, &self.pools)?;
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

    /// A trilha não derruba a operação: sem ela, o resultado sai e o aviso vai uma vez ao stderr.
    fn record(
        &self,
        ctx: &ExecutionContext,
        subject: AuditSubject<'_>,
        target: AuditTarget,
        started: Instant,
        outcome: std::result::Result<u64, &DbgateError>,
    ) {
        let Some(audit) = &self.audit else {
            return;
        };
        let record = AuditRecord::new(ctx, subject, target, outcome, started.elapsed());
        let Err(err) = audit.append(&record) else {
            return;
        };
        if !self.audit_failure_reported.swap(true, Ordering::Relaxed) {
            eprintln!("dbgate: gravação da trilha de auditoria falhou: {err}");
        }
    }
}

/// A CLI só tem `prod` como padrão depois do `--allow-prod-default` de um humano; o agente
/// precisa nomear a conexão de produção a cada chamada (ou ter o servidor travado nela).
fn check_origin(
    ctx: &ExecutionContext,
    connection: Option<&ConnectionAlias>,
    config: &ConnectionConfig,
) -> Result<()> {
    let is_implicit_prod = connection.is_none() && config.environment == Environment::Prod;
    if is_implicit_prod && ctx.source == ExecutionSource::Mcp {
        return Err(DbgateError::ProdFallbackBlocked {
            alias: config.alias.to_string(),
        });
    }
    Ok(())
}

fn row_count(rows: usize) -> u64 {
    u64::try_from(rows).unwrap_or(u64::MAX)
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
