//! Parâmetros das tools MCP. As descrições dos campos viram o JSON Schema que o agente lê.

use schemars::JsonSchema;
use serde::Deserialize;

use crate::core::model::OutputFormat;

/// Conexão e formato, aceitos por toda tool que consulta o banco.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct Target {
    /// Apelido da conexão (veja `list_connections`). Omitido, usa a conexão padrão.
    #[serde(default)]
    pub connection: Option<String>,
    /// Formato da resposta. Padrão `compact`: colunas uma vez e linhas como arrays.
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

/// Consulta de leitura.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunQuery {
    /// Um único comando `SELECT`, `WITH`, `SHOW`, `DESCRIBE` ou `EXPLAIN`.
    pub sql: String,
    /// Teto de linhas; o `max_rows` da conexão sempre vale.
    #[serde(default)]
    pub limit: Option<u64>,
    /// Conexão e formato.
    #[serde(flatten)]
    pub target: Target,
}

/// Escrita do perfil `safe-write`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunMutation {
    /// Um único `INSERT`, `UPDATE` ou `DELETE` de uma tabela só. `UPDATE` e `DELETE` precisam de
    /// `WHERE` que escolha as linhas, de preferência pela chave primária.
    pub sql: String,
    /// `true` executa e desfaz: devolve quantas linhas mudariam, sem gravar.
    #[serde(default)]
    pub dry_run: bool,
    /// Apelido da conexão (veja `list_connections`). Omitido, usa a conexão padrão.
    #[serde(default)]
    pub connection: Option<String>,
}

/// Processo cuja consulta será interrompida.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct KillProcess {
    /// Id do processo, como sai em `show_process_list`.
    pub process_id: u64,
    /// Apelido da conexão (veja `list_connections`). Omitido, usa a conexão padrão.
    #[serde(default)]
    pub connection: Option<String>,
}

/// Tabela a reorganizar.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct OptimizeTable {
    /// Nome da tabela no banco da conexão.
    pub table: String,
    /// Apelido da conexão (veja `list_connections`). Omitido, usa a conexão padrão.
    #[serde(default)]
    pub connection: Option<String>,
}

/// Consulta a analisar com `EXPLAIN`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExplainQuery {
    /// Consulta `SELECT`/`WITH`, sem `EXPLAIN` na frente.
    pub sql: String,
    /// Conexão e formato.
    #[serde(flatten)]
    pub target: Target,
}

/// Página de um resultado em cache.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadChunk {
    /// `result_id` devolvido por uma consulta truncada.
    pub result_id: String,
    /// Primeira linha da página (começa em 0).
    #[serde(default)]
    pub offset: usize,
    /// Linhas da página; o teto `max_inline_rows` da conexão sempre vale.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Só estas colunas, sem diferenciar maiúsculas.
    #[serde(default)]
    pub columns: Option<Vec<String>>,
    /// Formato da resposta. Padrão `compact`.
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

/// Filtro da listagem de tabelas.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListTables {
    /// Glob (`order*`, `*_log`) ou trecho do nome, sem diferenciar maiúsculas.
    #[serde(default)]
    pub filter: Option<String>,
    /// Conexão e formato.
    #[serde(flatten)]
    pub target: Target,
}

/// Filtro e detalhe da listagem de tabelas.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListTableDetails {
    /// Glob (`order*`, `*_log`) ou trecho do nome, sem diferenciar maiúsculas.
    #[serde(default)]
    pub filter: Option<String>,
    /// Todos os campos úteis do `information_schema.TABLES`.
    #[serde(default)]
    pub verbose: bool,
    /// Conexão e formato.
    #[serde(flatten)]
    pub target: Target,
}

/// Colunas de uma tabela.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct TableSchema {
    /// Nome da tabela, sem o schema.
    pub table: String,
    /// Todos os campos do `information_schema.COLUMNS`.
    #[serde(default)]
    pub verbose: bool,
    /// Conexão e formato.
    #[serde(flatten)]
    pub target: Target,
}

/// Colunas de várias tabelas.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct TablesSchema {
    /// De 1 a 20 tabelas, sem o schema.
    pub tables: Vec<String>,
    /// Todos os campos do `information_schema.COLUMNS`.
    #[serde(default)]
    pub verbose: bool,
    /// Conexão e formato.
    #[serde(flatten)]
    pub target: Target,
}

/// Uma tabela.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct Table {
    /// Nome da tabela, sem o schema.
    pub table: String,
    /// Conexão e formato.
    #[serde(flatten)]
    pub target: Target,
}

/// Contagem de registros.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CountRecords {
    /// Nome da tabela, sem o schema.
    pub table: String,
    /// Usa a estimativa das estatísticas do InnoDB, sem varrer a tabela.
    #[serde(default)]
    pub estimate: bool,
    /// Conexão e formato.
    #[serde(flatten)]
    pub target: Target,
}

/// JSON Schema de uma tabela.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GenerateJsonSchema {
    /// Nome da tabela, sem o schema.
    pub table: String,
    /// Linhas de exemplo redigidas (padrão 3; 0 desliga; teto `max_inline_rows`).
    #[serde(default)]
    pub samples: Option<u64>,
    /// Apelido da conexão (veja `list_connections`). Omitido, usa a conexão padrão.
    #[serde(default)]
    pub connection: Option<String>,
}

/// Processos do servidor.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProcessList {
    /// Inclui as conexões ociosas (`Sleep`).
    #[serde(default)]
    pub include_idle: bool,
    /// Conexão e formato.
    #[serde(flatten)]
    pub target: Target,
}

/// Consultas mais lentas.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SlowestQueries {
    /// Quantas consultas listar (padrão 10; teto `max_rows` da conexão).
    #[serde(default)]
    pub limit: Option<u64>,
    /// Conexão e formato.
    #[serde(flatten)]
    pub target: Target,
}
