//! Modelos de domínio de conexões, políticas e resultados de consulta.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::core::constants::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_MAX_AFFECTED_ROWS,
    DEFAULT_MAX_CELL_CHARS, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_EXAMINED_ROWS,
    DEFAULT_MAX_INLINE_ROWS, DEFAULT_MAX_PAYLOAD_BYTES, DEFAULT_MAX_QUERY_BYTES, DEFAULT_MAX_ROWS,
    DEFAULT_MYSQL_CHARSET, DEFAULT_QUERY_TIMEOUT_MS,
};
use crate::core::context::{ExecutionContext, ExecutionSource};
pub use crate::core::types::{
    ConnectionAlias, DatabaseName, DbUser, DefaultAssignment, DefaultStatus, DriverKind,
    Environment, Host, HostDisplay, OutputFormat, OutputMode, PreflightAction, PreflightMode,
    ProdDefaultPolicy, ProdWritePolicy, RedactionAction, SecretString, SecurityProfile, TlsMode,
    ValuePattern,
};

/// Regra de redação para colunas cujos nomes casam com o padrão glob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionRule {
    /// Padrão glob case-insensitive aplicado ao nome da coluna.
    pub column_pattern: String,
    /// Ação de mascaramento aplicada quando houver correspondência.
    pub action: RedactionAction,
}

/// Regra de redação disparada pelo conteúdo da célula.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueRedactionRule {
    /// Padrão de valor procurado no texto da célula.
    pub pattern: ValuePattern,
    /// Ação aplicada à célula inteira quando o padrão aparece.
    pub action: RedactionAction,
}

/// Parâmetros de pool e timeouts de rede e execução.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PoolConfig {
    /// Quantidade máxima de conexões abertas simultaneamente.
    pub max_connections: u32,
    /// Tempo limite para abertura de conexão em milissegundos.
    pub connect_timeout_ms: u64,
    /// Tempo máximo de ociosidade antes de encerrar conexão no pool.
    pub idle_timeout_ms: u64,
    /// Tempo limite de execução de consulta em milissegundos.
    pub query_timeout_ms: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
            query_timeout_ms: DEFAULT_QUERY_TIMEOUT_MS,
        }
    }
}

fn default_max_query_bytes() -> usize {
    DEFAULT_MAX_QUERY_BYTES
}

fn default_true() -> bool {
    true
}

/// Política de segurança vinculada à conexão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPolicy {
    /// Perfil aplicado quando a invocação vem da CLI.
    pub profile: SecurityProfile,
    /// Perfil aplicado quando a invocação vem do servidor MCP.
    pub mcp_profile: SecurityProfile,
    /// Teto máximo de linhas retornadas por consulta.
    pub max_rows: u64,
    /// Teto de linhas afetadas por mutação; acima dele a mutação é desfeita.
    pub max_affected_rows: u64,
    /// Libera `DELETE` no perfil `safe-write`, que sem isso aceita só `INSERT` e `UPDATE`.
    #[serde(default)]
    pub allow_delete: bool,
    /// Tamanho máximo em bytes de uma consulta SQL.
    #[serde(default = "default_max_query_bytes")]
    pub max_query_bytes: usize,
    /// Quando ativo, injeta ou reduz `LIMIT` automaticamente para `max_rows`.
    #[serde(default = "default_true")]
    pub auto_limit: bool,
    /// Bloqueia acesso direto ao schema de sistema `mysql.*`.
    #[serde(default = "default_true")]
    pub block_mysql_system_schema: bool,
    /// Preflight `EXPLAIN`; conexões gravadas antes dele (com `preflight_explain`) ficam em
    /// `auto`, o que liga o bloqueio nas de `prod`.
    #[serde(default)]
    pub preflight: PreflightMode,
    /// Teto de linhas examinadas estimadas pelo preflight.
    pub max_examined_rows: u64,
    /// Lista opcional de padrões glob de tabelas permitidas.
    pub allow_tables: Vec<String>,
    /// Lista de padrões glob de tabelas explicitamente bloqueadas.
    pub deny_tables: Vec<String>,
}

impl SecurityPolicy {
    /// Cria política segura padrão em modo somente leitura.
    pub fn default_readonly() -> Self {
        Self {
            profile: SecurityProfile::Readonly,
            mcp_profile: SecurityProfile::Readonly,
            max_rows: DEFAULT_MAX_ROWS,
            max_affected_rows: DEFAULT_MAX_AFFECTED_ROWS,
            allow_delete: false,
            max_query_bytes: DEFAULT_MAX_QUERY_BYTES,
            auto_limit: true,
            block_mysql_system_schema: true,
            preflight: PreflightMode::Auto,
            max_examined_rows: DEFAULT_MAX_EXAMINED_ROWS,
            allow_tables: Vec::new(),
            deny_tables: Vec::new(),
        }
    }

    /// Retorna o perfil configurado para a origem da execução.
    pub fn effective_profile(&self, source: ExecutionSource) -> SecurityProfile {
        match source {
            ExecutionSource::Cli => self.profile,
            ExecutionSource::Mcp => self.mcp_profile,
        }
    }

    /// Perfil que vale na execução: o da origem, ou `readonly` numa sessão travada em leitura.
    pub fn profile_for(&self, ctx: &ExecutionContext) -> SecurityProfile {
        if ctx.readonly {
            return SecurityProfile::Readonly;
        }
        self.effective_profile(ctx.source)
    }
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self::default_readonly()
    }
}

/// Política de controle de saída para agentes e CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputPolicy {
    /// Máximo de linhas devolvidas inline no payload.
    pub max_inline_rows: usize,
    /// Orçamento máximo de bytes do payload serializado.
    pub max_payload_bytes: usize,
    /// Comprimento máximo em caracteres de cada célula textual.
    pub max_cell_chars: usize,
    /// Formato preferencial de saída para agentes.
    pub default_format: OutputFormat,
    /// Regras de mascaramento de colunas sensíveis.
    pub redaction_rules: Vec<RedactionRule>,
    /// Regras disparadas pelo conteúdo das células; conexões antigas recebem o conjunto padrão.
    #[serde(default = "default_value_redaction_rules")]
    pub value_rules: Vec<ValueRedactionRule>,
}

impl Default for OutputPolicy {
    fn default() -> Self {
        Self {
            max_inline_rows: DEFAULT_MAX_INLINE_ROWS,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_cell_chars: DEFAULT_MAX_CELL_CHARS,
            default_format: OutputFormat::Compact,
            redaction_rules: default_redaction_rules(),
            value_rules: default_value_redaction_rules(),
        }
    }
}

/// Constrói a lista padrão de regras por padrão de valor.
pub fn default_value_redaction_rules() -> Vec<ValueRedactionRule> {
    vec![
        ValueRedactionRule {
            pattern: ValuePattern::Jwt,
            action: RedactionAction::Redact,
        },
        ValueRedactionRule {
            pattern: ValuePattern::PemPrivateKey,
            action: RedactionAction::Redact,
        },
        ValueRedactionRule {
            pattern: ValuePattern::CardNumber,
            action: RedactionAction::Mask,
        },
    ]
}

/// Constrói a lista padrão de regras de redação de colunas sensíveis.
pub fn default_redaction_rules() -> Vec<RedactionRule> {
    let presets = [
        ("*password*", RedactionAction::Redact),
        ("*passwd*", RedactionAction::Redact),
        ("*secret*", RedactionAction::Redact),
        ("*token*", RedactionAction::Redact),
        ("*api_key*", RedactionAction::Redact),
        ("*private_key*", RedactionAction::Redact),
        ("*credit_card*", RedactionAction::Mask),
        ("*cvv*", RedactionAction::Redact),
        ("*cpf*", RedactionAction::Mask),
    ];

    let mut rules = Vec::with_capacity(presets.len());
    for (pattern, action) in presets {
        rules.push(RedactionRule {
            column_pattern: pattern.to_string(),
            action,
        });
    }
    rules
}

/// Dados de entrada para montar uma nova `ConnectionConfig` sem duplicar inicializações.
#[derive(Debug, Clone)]
pub struct ConnectionDraft {
    /// Apelido único já validado.
    pub alias: ConnectionAlias,
    /// Nome amigável opcional (usa o apelido se ausente).
    pub display_name: Option<String>,
    /// Descrição curta opcional.
    pub description: Option<String>,
    /// Classificação do ambiente.
    pub environment: Environment,
    /// Host já validado.
    pub host: Host,
    /// Porta TCP do servidor MySQL.
    pub port: u16,
    /// Usuário já validado.
    pub user: DbUser,
    /// Senha protegida em memória.
    pub password: SecretString,
    /// Banco padrão já validado.
    pub database: DatabaseName,
    /// Charset opcional (usa `utf8mb4` por padrão).
    pub charset: Option<String>,
    /// Modo TLS explícito (usa o padrão do ambiente quando omitido).
    pub tls_mode: Option<TlsMode>,
    /// Caminho opcional de certificado CA.
    pub ca_cert_path: Option<String>,
    /// Parâmetros de pool e timeout.
    pub pool: PoolConfig,
}

/// Configuração completa de uma conexão em memória (inclui segredo protegido).
#[derive(Debug, Clone)]
pub struct ConnectionConfig {
    /// Apelido único no cofre.
    pub alias: ConnectionAlias,
    /// Nome amigável para exibição.
    pub display_name: String,
    /// Descrição da finalidade da conexão.
    pub description: String,
    /// Ambiente da conexão (`dev`, `staging` ou `prod`).
    pub environment: Environment,
    /// Driver do banco de dados.
    pub driver: DriverKind,
    /// Endereço do servidor.
    pub host: Host,
    /// Porta TCP do servidor.
    pub port: u16,
    /// Usuário de autenticação.
    pub user: DbUser,
    /// Senha protegida com limpeza automática de memória.
    pub password: SecretString,
    /// Nome do banco de dados padrão.
    pub database: DatabaseName,
    /// Codificação da sessão MySQL.
    pub charset: String,
    /// Modo TLS configurado.
    pub tls_mode: TlsMode,
    /// Caminho opcional do certificado CA.
    pub ca_cert_path: Option<String>,
    /// Configurações de pool e timeouts.
    pub pool: PoolConfig,
    /// Política de segurança das consultas.
    pub security: SecurityPolicy,
    /// Política de controle de saída.
    pub output: OutputPolicy,
    /// Data/hora de criação em UTC.
    pub created_at: DateTime<Utc>,
    /// Data/hora da última atualização em UTC.
    pub updated_at: DateTime<Utc>,
}

impl ConnectionConfig {
    /// Cria uma nova conexão segura a partir de um rascunho validado.
    pub fn from_draft(draft: ConnectionDraft) -> Self {
        let now = Utc::now();
        let display_name = match draft.display_name {
            Some(name) if !name.trim().is_empty() => name.trim().to_string(),
            Some(_) | None => draft.alias.as_str().to_string(),
        };
        let description = match draft.description {
            Some(text) => text.trim().to_string(),
            None => String::new(),
        };
        let charset = match draft.charset {
            Some(value) if !value.trim().is_empty() => value.trim().to_string(),
            Some(_) | None => DEFAULT_MYSQL_CHARSET.to_string(),
        };
        let tls_mode = match draft.tls_mode {
            Some(mode) => mode,
            None => draft.environment.default_tls_mode(),
        };

        Self {
            alias: draft.alias,
            display_name,
            description,
            environment: draft.environment,
            driver: DriverKind::Mysql,
            host: draft.host,
            port: draft.port,
            user: draft.user,
            password: draft.password,
            database: draft.database,
            charset,
            tls_mode,
            ca_cert_path: draft.ca_cert_path,
            pool: draft.pool,
            security: SecurityPolicy::default_readonly(),
            output: OutputPolicy::default(),
            created_at: now,
            updated_at: now,
        }
    }

    /// Gera visão completa e segura (sem campo de senha) para exibição e JSON.
    pub fn to_view(&self, status: DefaultStatus, host_display: HostDisplay) -> ConnectionView {
        ConnectionView {
            alias: self.alias.as_str().to_string(),
            display_name: self.display_name.clone(),
            description: self.description.clone(),
            environment: self.environment,
            driver: self.driver,
            host: self.host.display(host_display),
            port: self.port,
            user: self.user.as_str().to_string(),
            has_password: !self.password.is_empty(),
            database: self.database.as_str().to_string(),
            charset: self.charset.clone(),
            tls_mode: self.tls_mode,
            ca_cert_path: self.ca_cert_path.clone(),
            pool: self.pool.clone(),
            security: self.security.clone(),
            output: self.output.clone(),
            is_default: status.as_bool(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    /// Gera resumo compacto sem senha para listagens da CLI e do MCP.
    pub fn to_summary(
        &self,
        status: DefaultStatus,
        host_display: HostDisplay,
    ) -> ConnectionSummary {
        ConnectionSummary {
            alias: self.alias.as_str().to_string(),
            display_name: self.display_name.clone(),
            description: self.description.clone(),
            environment: self.environment,
            driver: self.driver,
            host: self.host.display(host_display),
            port: self.port,
            database: self.database.as_str().to_string(),
            tls_mode: self.tls_mode,
            profile: self.security.profile,
            mcp_profile: self.security.mcp_profile,
            is_default: status.as_bool(),
        }
    }
}

/// Visão completa e segura de uma conexão (sem campo de senha).
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionView {
    /// Apelido único da conexão.
    pub alias: String,
    /// Nome amigável da conexão.
    pub display_name: String,
    /// Descrição curta da conexão.
    pub description: String,
    /// Ambiente configurado.
    pub environment: Environment,
    /// Driver do banco.
    pub driver: DriverKind,
    /// Endereço do host (completo ou mascarado).
    pub host: String,
    /// Porta TCP.
    pub port: u16,
    /// Usuário de autenticação.
    pub user: String,
    /// Indica se existe senha configurada no cofre.
    pub has_password: bool,
    /// Nome do banco de dados padrão.
    pub database: String,
    /// Codificação da sessão.
    pub charset: String,
    /// Modo TLS configurado.
    pub tls_mode: TlsMode,
    /// Caminho opcional do certificado CA.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    /// Parâmetros de pool e timeouts.
    pub pool: PoolConfig,
    /// Política de segurança.
    pub security: SecurityPolicy,
    /// Política de controle de saída.
    pub output: OutputPolicy,
    /// Indica se é a conexão padrão.
    pub is_default: bool,
    /// Data/hora de criação em UTC.
    pub created_at: DateTime<Utc>,
    /// Data/hora da última atualização em UTC.
    pub updated_at: DateTime<Utc>,
}

/// Resumo enxuto de conexão para listagens da CLI e do servidor MCP.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionSummary {
    /// Apelido único da conexão.
    pub alias: String,
    /// Nome amigável.
    pub display_name: String,
    /// Descrição curta.
    pub description: String,
    /// Ambiente configurado.
    pub environment: Environment,
    /// Driver do banco.
    pub driver: DriverKind,
    /// Endereço do host (completo ou mascarado).
    pub host: String,
    /// Porta TCP.
    pub port: u16,
    /// Nome do banco de dados padrão.
    pub database: String,
    /// Modo TLS configurado.
    pub tls_mode: TlsMode,
    /// Perfil de segurança na CLI.
    pub profile: SecurityProfile,
    /// Perfil de segurança no MCP.
    pub mcp_profile: SecurityProfile,
    /// Indica se é a conexão padrão.
    pub is_default: bool,
}

/// Listagem do cofre: conexões legíveis e entradas do índice que não puderam ser lidas.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionListing {
    /// Conexões lidas com sucesso, na ordem do índice.
    pub connections: Vec<ConnectionSummary>,
    /// Entradas do índice ausentes ou corrompidas no cofre.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<UnreadableConnection>,
}

/// Entrada do índice cuja conexão não pôde ser lida do cofre.
#[derive(Debug, Clone, Serialize)]
pub struct UnreadableConnection {
    /// Apelido listado no índice.
    pub alias: String,
    /// Motivo da falha, sem trechos do payload armazenado.
    pub details: String,
}

/// Relatório estruturado do teste de conectividade (`dbgate conn test`).
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionTestReport {
    /// Apelido da conexão testada.
    pub alias: String,
    /// Endereço do servidor.
    pub host: String,
    /// Porta TCP.
    pub port: u16,
    /// Banco configurado.
    pub database: String,
    /// Modo TLS configurado na conexão.
    pub tls_mode: TlsMode,
    /// Indica se a sessão negociou criptografia TLS de fato.
    pub tls_active: bool,
    /// Cifra TLS negociada pelo servidor (`Ssl_cipher`), quando ativa.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cipher: Option<String>,
    /// Latência medida de conexão e consulta inicial em milissegundos.
    pub latency_ms: u128,
    /// Versão reportada pelo servidor MySQL.
    pub server_version: String,
    /// Usuário efetivo autenticado (`CURRENT_USER()`).
    pub current_user: String,
    /// Banco ativo na sessão (`DATABASE()`).
    pub active_database: Option<String>,
    /// Privilégios retornados por `SHOW GRANTS FOR CURRENT_USER()`.
    pub grants: Vec<String>,
    /// Indica se `performance_schema` está habilitado no servidor.
    pub performance_schema_enabled: bool,
    /// Indica se o schema `sys` está acessível para o usuário atual.
    pub sys_schema_accessible: bool,
    /// Avisos de segurança ou compatibilidade detectados no diagnóstico.
    pub warnings: Vec<String>,
}

/// Metadado de coluna retornado por uma consulta SQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ColumnMeta {
    /// Nome ou alias da coluna.
    pub name: String,
    /// Tipo SQL reportado pelo driver.
    pub type_name: String,
    /// Nome original na tabela quando a coluna vem direto dela; ausente para expressões.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

/// Valor tipado de célula preservando fidelidade dos tipos MySQL antes da formatação.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum CellValue {
    /// Valor nulo SQL.
    Null,
    /// Booleano.
    Bool(bool),
    /// Inteiro com sinal.
    Int(i64),
    /// Inteiro sem sinal.
    Uint(u64),
    /// Ponto flutuante.
    Float(f64),
    /// Decimal exato preservado como texto para evitar perda de precisão.
    Decimal(String),
    /// Texto ou representação formatada de data/hora.
    String(String),
    /// Documento JSON nativo.
    Json(serde_json::Value),
    /// Resumo seguro de dados binários.
    Bytes(BytePreview),
}

/// Representação segura de colunas binárias (`BLOB`/`BINARY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BytePreview {
    /// Tipo lógico do conteúdo binário.
    pub kind: &'static str,
    /// Quantidade total de bytes no campo.
    pub byte_len: usize,
    /// Prévia hexadecimal limitada para inspeção segura.
    pub preview_hex: String,
    #[serde(skip)]
    head: Vec<u8>,
}

impl BytePreview {
    /// Bytes mostrados na prévia; cobre um UUID em `BINARY(16)` inteiro.
    pub const MAX_PREVIEW_BYTES: usize = 16;

    /// Constrói uma prévia segura de uma fatia binária sem despejar o conteúdo completo.
    pub fn from_slice(bytes: &[u8]) -> Self {
        let mut preview_hex = String::from("0x");
        for (idx, byte) in bytes.iter().enumerate() {
            if idx >= Self::MAX_PREVIEW_BYTES {
                preview_hex.push_str("...");
                break;
            }
            preview_hex.push_str(&format!("{byte:02x}"));
        }

        Self {
            kind: "blob",
            byte_len: bytes.len(),
            preview_hex,
            head: bytes
                .iter()
                .take(Self::MAX_PREVIEW_BYTES)
                .copied()
                .collect(),
        }
    }

    /// Indica se a prévia contém o valor inteiro.
    pub fn is_complete(&self) -> bool {
        self.byte_len <= Self::MAX_PREVIEW_BYTES
    }

    /// Bytes exibidos na prévia, para procurar texto sensível dentro do binário.
    pub fn head(&self) -> &[u8] {
        &self.head
    }
}

impl fmt::Display for CellValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("NULL"),
            Self::Bool(value) => write!(f, "{value}"),
            Self::Int(value) => write!(f, "{value}"),
            Self::Uint(value) => write!(f, "{value}"),
            Self::Float(value) => write!(f, "{value}"),
            Self::Decimal(value) => f.write_str(value),
            Self::String(value) => f.write_str(value),
            Self::Json(value) => write!(f, "{value}"),
            Self::Bytes(preview) => write!(f, "<BLOB {} bytes>", preview.byte_len),
        }
    }
}

/// Resultado bruto estruturado retornado pela camada de banco após validação do Query Guard.
#[derive(Debug, Clone, Serialize)]
pub struct QueryResultSet {
    /// Apelido da conexão onde a consulta foi executada.
    pub connection: String,
    /// Metadados das colunas retornadas.
    pub columns: Vec<ColumnMeta>,
    /// Linhas decodificadas.
    pub rows: Vec<Vec<CellValue>>,
    /// Quantidade de linhas retornadas.
    pub row_count: usize,
    /// Tempo de execução em milissegundos.
    pub execution_ms: u128,
    /// SQL efetivamente enviado ao servidor MySQL.
    pub executed_sql: String,
    /// Limite injetado ou ajustado automaticamente pelo Query Guard, se houver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_applied: Option<u64>,
    /// Avisos emitidos durante validação ou execução.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}
