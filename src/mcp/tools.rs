//! Tools MCP de leitura: cada uma vira um [`ToolRequest`] do Gateway e sai pelo Output Engine.

use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ServerHandler, tool, tool_handler, tool_router};

use crate::core::context::ExecutionContext;
// `error::Result` qualificado: o código gerado por `#[tool_handler]` usa `Result` do prelude.
use crate::core::error::{self, DbgateError};
use crate::core::model::{ConnectionAlias, ConnectionListing, HostDisplay, OutputFormat};
use crate::mcp::params::{
    CountRecords, ExplainQuery, GenerateJsonSchema, ListTableDetails, ListTables, ProcessList,
    ReadChunk, RunQuery, SlowestQueries, Table, TableSchema, TablesSchema, Target,
};
use crate::modules::{Gateway, TableListing, ToolRequest};
use crate::output::format::{ColorChoice, render};
use crate::output::{ChunkRequest, ResultEnvelope, read_chunk};
use crate::secrets::SecretStore;

/// Servidor MCP somente leitura sobre o [`Gateway`] compartilhado com a CLI.
pub struct DbgateServer<S: SecretStore + 'static> {
    state: Arc<ServerState<S>>,
    tool_router: ToolRouter<Self>,
}

struct ServerState<S: SecretStore> {
    gateway: Gateway<S>,
    locked: Option<ConnectionAlias>,
}

impl<S: SecretStore + 'static> Clone for DbgateServer<S> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            tool_router: self.tool_router.clone(),
        }
    }
}

impl<S: SecretStore + 'static> DbgateServer<S> {
    /// `locked` trava a sessão numa conexão: as tools recusam qualquer outro apelido.
    pub fn new(gateway: Gateway<S>, locked: Option<ConnectionAlias>) -> Self {
        Self {
            state: Arc::new(ServerState { gateway, locked }),
            tool_router: Self::tool_router(),
        }
    }

    /// Fecha os pools abertos durante a sessão.
    pub async fn close(&self) {
        self.state.gateway.close().await;
    }

    fn connection(&self, requested: Option<String>) -> error::Result<Option<ConnectionAlias>> {
        let requested = match requested {
            Some(raw) => Some(ConnectionAlias::parse(raw)?),
            None => None,
        };
        let Some(locked) = &self.state.locked else {
            return Ok(requested);
        };
        match requested {
            None => Ok(Some(locked.clone())),
            Some(alias) if alias == *locked => Ok(Some(alias)),
            Some(alias) => Err(DbgateError::invalid_input(
                format!(
                    "Este servidor MCP está travado na conexão \"{locked}\"; \"{alias}\" não está disponível."
                ),
                Some("Omita `connection` ou use o apelido travado."),
            )),
        }
    }

    async fn deliver(&self, target: Target, request: ToolRequest) -> CallToolResult {
        let outcome = self.run(target, request).await;
        self.sweep();
        respond(outcome)
    }

    async fn run(&self, target: Target, request: ToolRequest) -> error::Result<String> {
        let alias = self.connection(target.connection)?;
        let delivered = self
            .state
            .gateway
            .run(&ExecutionContext::mcp(), alias.as_ref(), &request)
            .await?;
        render_text(
            &delivered.envelope,
            target.format.unwrap_or(delivered.default_format),
        )
    }

    /// Host mascarado: o agente não precisa do endereço para escolher a conexão.
    fn list_connections_text(&self) -> error::Result<String> {
        let repo = self.state.gateway.repository();
        repo.check_store()?;
        let listing = repo.list_summaries(HostDisplay::Masked)?;
        let listing = match &self.state.locked {
            Some(locked) => only_locked(listing, locked),
            None => listing,
        };
        to_json(&listing)
    }

    fn read_chunk_text(&self, params: ReadChunk) -> error::Result<String> {
        let result_id = params.result_id.clone();
        let envelope = read_chunk(
            self.state.gateway.cache(),
            &ChunkRequest {
                result_id: params.result_id,
                offset: params.offset,
                limit: params.limit,
                columns: params.columns,
            },
        )?;
        // O cache é do usuário e compartilhado com a CLI: travado, o servidor só lê o que é seu.
        if let Some(locked) = &self.state.locked
            && envelope.connection != locked.as_str()
        {
            return Err(DbgateError::ResultNotFound { result_id });
        }
        render_text(&envelope, params.format.unwrap_or(OutputFormat::Compact))
    }

    async fn json_schema_text(&self, params: GenerateJsonSchema) -> error::Result<String> {
        const DEFAULT_SAMPLES: u64 = 3;
        let alias = self.connection(params.connection)?;
        let report = self
            .state
            .gateway
            .json_schema(
                &ExecutionContext::mcp(),
                alias.as_ref(),
                &params.table,
                params.samples.unwrap_or(DEFAULT_SAMPLES),
            )
            .await?;
        to_json(&report)
    }

    /// stdout é o canal do protocolo: o aviso de limpeza vai para stderr.
    fn sweep(&self) {
        if let Err(err) = self.state.gateway.cache().sweep() {
            eprintln!("dbgate: limpeza do cache de resultados falhou: {err}");
        }
    }
}

#[tool_router]
impl<S: SecretStore + 'static> DbgateServer<S> {
    #[tool(
        description = "Lista as conexões disponíveis (apelido, ambiente, banco, host mascarado e qual é a padrão). Use o apelido no parâmetro `connection` das outras tools.",
        annotations(read_only_hint = true)
    )]
    async fn list_connections(&self) -> CallToolResult {
        respond(self.list_connections_text())
    }

    #[tool(
        description = "Executa uma consulta SQL de leitura pelo Query Guard. Sem `LIMIT`, o dbgate injeta o teto da conexão; coluna sensível só sai sozinha na lista do SELECT e chega mascarada (`redacted_columns`). Resultado acima do orçamento traz `result_id` para `read_result_chunk`.",
        annotations(read_only_hint = true)
    )]
    async fn run_query(&self, Parameters(params): Parameters<RunQuery>) -> CallToolResult {
        let request = ToolRequest::Query {
            sql: params.sql,
            limit: params.limit,
        };
        self.deliver(params.target, request).await
    }

    #[tool(
        description = "Lê outra página, ou só algumas colunas, de um resultado truncado pelo `result_id`. Os resultados expiram do cache em minutos.",
        annotations(read_only_hint = true)
    )]
    async fn read_result_chunk(&self, Parameters(params): Parameters<ReadChunk>) -> CallToolResult {
        respond(self.read_chunk_text(params))
    }

    #[tool(
        description = "Mostra o plano de execução (`EXPLAIN`) da consulta que o dbgate de fato enviaria e alerta full table scan e junção sem índice.",
        annotations(read_only_hint = true)
    )]
    async fn explain_query(&self, Parameters(params): Parameters<ExplainQuery>) -> CallToolResult {
        self.deliver(params.target, ToolRequest::Explain { sql: params.sql })
            .await
    }

    #[tool(
        description = "Lista os nomes das tabelas e views do banco, com filtro opcional por glob ou trecho do nome.",
        annotations(read_only_hint = true)
    )]
    async fn list_tables(&self, Parameters(params): Parameters<ListTables>) -> CallToolResult {
        let request = ToolRequest::ListTables {
            filter: params.filter,
            listing: TableListing::Names,
        };
        self.deliver(params.target, request).await
    }

    #[tool(
        description = "Lista tabelas e views com tipo, engine, linhas estimadas, tamanho em MB e comentário; `verbose` traz todos os campos úteis.",
        annotations(read_only_hint = true)
    )]
    async fn list_table_details(
        &self,
        Parameters(params): Parameters<ListTableDetails>,
    ) -> CallToolResult {
        let listing = if params.verbose {
            TableListing::VerboseDetails
        } else {
            TableListing::Details
        };
        let request = ToolRequest::ListTables {
            filter: params.filter,
            listing,
        };
        self.deliver(params.target, request).await
    }

    #[tool(
        description = "Mostra as colunas de uma tabela: `column`, `type`, `nullable`, `key`, `default`, `extra` e `comment`; `verbose` traz todos os campos.",
        annotations(read_only_hint = true)
    )]
    async fn get_table_schema(
        &self,
        Parameters(params): Parameters<TableSchema>,
    ) -> CallToolResult {
        let request = ToolRequest::TableSchema {
            tables: vec![params.table],
            verbose: params.verbose,
        };
        self.deliver(params.target, request).await
    }

    #[tool(
        description = "Mostra as colunas de até 20 tabelas numa chamada, com a coluna `table_name` na frente.",
        annotations(read_only_hint = true)
    )]
    async fn get_tables_schema(
        &self,
        Parameters(params): Parameters<TablesSchema>,
    ) -> CallToolResult {
        let request = ToolRequest::TableSchema {
            tables: params.tables,
            verbose: params.verbose,
        };
        self.deliver(params.target, request).await
    }

    #[tool(
        description = "Mostra os índices de uma tabela com as colunas na ordem do índice, unicidade, tipo e cardinalidade.",
        annotations(read_only_hint = true)
    )]
    async fn get_table_indexes(&self, Parameters(params): Parameters<Table>) -> CallToolResult {
        let request = ToolRequest::TableIndexes {
            table: params.table,
        };
        self.deliver(params.target, request).await
    }

    #[tool(
        description = "Mostra as chaves estrangeiras que saem da tabela (`outgoing`) e as que apontam para ela (`incoming`), com `ON UPDATE`/`ON DELETE`.",
        annotations(read_only_hint = true)
    )]
    async fn get_table_relations(&self, Parameters(params): Parameters<Table>) -> CallToolResult {
        let request = ToolRequest::TableRelations {
            table: params.table,
        };
        self.deliver(params.target, request).await
    }

    #[tool(
        description = "Lista os processos do servidor MySQL, do mais antigo ao mais novo, com os literais do SQL trocados por `?`. Requer o privilégio `PROCESS` para ver outras sessões.",
        annotations(read_only_hint = true)
    )]
    async fn show_process_list(
        &self,
        Parameters(params): Parameters<ProcessList>,
    ) -> CallToolResult {
        let request = ToolRequest::ProcessList {
            include_idle: params.include_idle,
        };
        self.deliver(params.target, request).await
    }

    #[tool(
        description = "Mostra transações esperando por trava: quem espera, há quanto tempo, a tabela e quem bloqueia, com o SQL mascarado.",
        annotations(read_only_hint = true)
    )]
    async fn get_lock_waits(&self, Parameters(params): Parameters<Target>) -> CallToolResult {
        self.deliver(params, ToolRequest::LockWaits).await
    }

    #[tool(
        description = "Lista os formatos de consulta do banco com a maior latência média (ms), execuções e linhas examinadas. Requer acesso a `sys` ou `performance_schema`.",
        annotations(read_only_hint = true)
    )]
    async fn get_slowest_queries(
        &self,
        Parameters(params): Parameters<SlowestQueries>,
    ) -> CallToolResult {
        const DEFAULT_LIMIT: u64 = 10;
        let request = ToolRequest::SlowestQueries {
            limit: params.limit.unwrap_or(DEFAULT_LIMIT),
        };
        self.deliver(params.target, request).await
    }

    #[tool(
        description = "Lista tabelas com espaço livre reaproveitável (`free_mb`, `fragmentation_pct`). Só diagnostica; não roda `OPTIMIZE TABLE`.",
        annotations(read_only_hint = true)
    )]
    async fn find_fragmented_tables(
        &self,
        Parameters(params): Parameters<Target>,
    ) -> CallToolResult {
        self.deliver(params, ToolRequest::FragmentedTables).await
    }

    #[tool(
        description = "Lista índices sem nenhuma leitura desde o último restart do servidor. Confirme antes de remover: rotinas raras podem usá-los.",
        annotations(read_only_hint = true)
    )]
    async fn find_unused_indexes(&self, Parameters(params): Parameters<Target>) -> CallToolResult {
        self.deliver(params, ToolRequest::UnusedIndexes).await
    }

    #[tool(
        description = "Lista índices cobertos por outro índice com as mesmas colunas iniciais (`dominant_index_name`). Requer o schema `sys`.",
        annotations(read_only_hint = true)
    )]
    async fn find_redundant_indexes(
        &self,
        Parameters(params): Parameters<Target>,
    ) -> CallToolResult {
        self.deliver(params, ToolRequest::RedundantIndexes).await
    }

    #[tool(
        description = "Resume o banco: total de tabelas e views, tamanho de dados e índices em MB e linhas estimadas.",
        annotations(read_only_hint = true)
    )]
    async fn get_database_summary(&self, Parameters(params): Parameters<Target>) -> CallToolResult {
        self.deliver(params, ToolRequest::DatabaseSummary).await
    }

    #[tool(
        description = "Conta os registros de uma tabela com `COUNT(*)`, ou pela estimativa das estatísticas com `estimate` (rápido em tabelas grandes).",
        annotations(read_only_hint = true)
    )]
    async fn count_table_records(
        &self,
        Parameters(params): Parameters<CountRecords>,
    ) -> CallToolResult {
        let request = ToolRequest::CountRecords {
            table: params.table,
            estimate: params.estimate,
        };
        self.deliver(params.target, request).await
    }

    #[tool(
        description = "Gera o JSON Schema (draft 2020-12) das linhas de uma tabela pelo tipo de cada coluna, com linhas de exemplo já mascaradas.",
        annotations(read_only_hint = true)
    )]
    async fn generate_table_json_schema(
        &self,
        Parameters(params): Parameters<GenerateJsonSchema>,
    ) -> CallToolResult {
        let outcome = self.json_schema_text(params).await;
        self.sweep();
        respond(outcome)
    }
}

#[tool_handler]
impl<S: SecretStore + 'static> ServerHandler for DbgateServer<S> {
    fn get_info(&self) -> ServerConfig {
        const INSTRUCTIONS: &str = "Gateway somente leitura para MySQL. Comece por `list_connections` e `list_tables`. \
            Toda tool aceita `connection` (omitida, usa a conexão padrão) e `format` (padrão `compact`). \
            O SQL passa pelo Query Guard e as respostas pelo Output Engine: valores sensíveis chegam mascarados \
            e resultado grande traz `result_id` para `read_result_chunk`. Erros trazem `code` e `hint` dizendo como reformular.";
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("dbgate", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }
}

/// Erro de domínio vira resultado de tool com o envelope (`code`, `message`, `hint`): o
/// agente lê a dica e reformula, o que um erro de protocolo esconderia.
fn respond(outcome: error::Result<String>) -> CallToolResult {
    match outcome {
        Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
        Err(err) => {
            let text = match serde_json::to_string(&err.to_envelope()) {
                Ok(json) => json,
                Err(_) => err.to_string(),
            };
            CallToolResult::error(vec![ContentBlock::text(text)])
        }
    }
}

/// Formatos sem metadados (CSV, JSONL, tabela) levam os avisos no fim do texto.
fn render_text(envelope: &ResultEnvelope, format: OutputFormat) -> error::Result<String> {
    let rendered = render(envelope, format, ColorChoice::Disabled)?;
    let mut text = rendered.body;
    if rendered.notices.is_empty() {
        return Ok(text);
    }
    if !text.ends_with('\n') {
        text.push('\n');
    }
    for notice in &rendered.notices {
        text.push_str("! ");
        text.push_str(notice);
        text.push('\n');
    }
    Ok(text)
}

fn only_locked(listing: ConnectionListing, locked: &ConnectionAlias) -> ConnectionListing {
    let mut connections = Vec::new();
    for summary in listing.connections {
        if summary.alias == locked.as_str() {
            connections.push(summary);
        }
    }
    let mut unreadable = Vec::new();
    for entry in listing.unreadable {
        if entry.alias == locked.as_str() {
            unreadable.push(entry);
        }
    }
    ConnectionListing {
        connections,
        unreadable,
    }
}

fn to_json<T: serde::Serialize>(value: &T) -> error::Result<String> {
    serde_json::to_string(value).map_err(|err| DbgateError::SerializationError {
        details: err.to_string(),
    })
}
