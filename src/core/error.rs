//! Erros tipados com códigos estruturados e dicas acionáveis em pt-BR.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Códigos padronizados de erro para CLI (`--json`) e servidor MCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// Entrada inválida fornecida pelo usuário ou agente.
    InvalidInput,
    /// Apelido de conexão fora do formato permitido.
    InvalidAlias,
    /// URI de conexão MySQL malformada ou com esquema não suportado.
    InvalidUri,
    /// Conexão solicitada não existe no cofre do sistema.
    ConnectionNotFound,
    /// Tentativa de cadastrar apelido já existente no cofre.
    ConnectionAlreadyExists,
    /// Nenhuma conexão informada e sem padrão configurado.
    NoDefaultConnection,
    /// Tentativa de definir conexão de produção como padrão sem confirmação explícita.
    ProdDefaultBlocked,
    /// Chamada MCP sem conexão que cairia na conexão padrão de produção.
    ProdFallbackBlocked,
    /// Cofre de credenciais do sistema operacional indisponível.
    KeyringUnavailable,
    /// Erro inesperado ao ler ou gravar no cofre do sistema.
    KeyringError,
    /// Falha ao serializar ou interpretar dados JSON.
    SerializationError,
    /// Falha ao estabelecer conexão de rede ou autenticação com o MySQL.
    DatabaseConnectionFailed,
    /// Tempo limite excedido ao conectar ou executar consulta no MySQL.
    DatabaseTimeout,
    /// Erro retornado pelo MySQL durante a execução da consulta.
    DatabaseQueryError,
    /// Erro de sintaxe SQL detectado pelo parser AST.
    SqlSyntaxError,
    /// Consulta excede o limite máximo de tamanho configurado.
    BlockedQueryTooLarge,
    /// Comentário executável (`/*! ... */`) ou optimizer hint perigoso detectado.
    BlockedExecutableComment,
    /// Múltiplos statements na mesma chamada SQL.
    BlockedMultipleStatements,
    /// Operação de escrita ou manutenção bloqueada em perfil somente leitura.
    BlockedReadonlyMode,
    /// Tipo de comando SQL proibido pela política de segurança.
    BlockedStatementType,
    /// Cláusula de bloqueio de leitura (`FOR UPDATE`/`FOR SHARE`/`LOCK IN SHARE MODE`).
    BlockedLockingRead,
    /// Exportação para arquivo ou variável via `SELECT ... INTO`.
    BlockedFileExport,
    /// Função SQL perigosa ou causadora de negação de serviço.
    BlockedDangerousFunction,
    /// Leitura direta de área de sistema: `mysql`, `performance_schema`, `sys` ou o SQL de
    /// outras sessões.
    BlockedSensitiveSchema,
    /// Acesso à tabela bloqueado por `deny_tables` ou ausente de `allow_tables`.
    BlockedTableAccess,
    /// Coluna protegida pela redação usada onde o valor sairia sem o nome dela.
    BlockedSensitiveColumn,
    /// Ausência ou excesso de cláusula `LIMIT` em modo estrito.
    BlockedLimitExceeded,
    /// O `LIMIT` da política não pôde ser aplicado sem alterar o significado do SQL.
    BlockedUnsafeRewrite,
    /// O preflight estimou mais linhas examinadas que o teto da conexão.
    BlockedExpensiveQuery,
    /// O preflight em modo de bloqueio não conseguiu ler o plano da consulta.
    PreflightFailed,
    /// Operação interativa cancelada pelo usuário.
    InteractiveCancelled,
    /// Resultado paginado expirado ou inexistente no cache.
    ResultNotFound,
    /// Falha ao ler ou gravar o cache de resultados.
    ResultCacheError,
    /// Falha ao ler ou gravar a trilha de auditoria.
    AuditLogError,
    /// Tabela pedida não existe no banco da conexão.
    TableNotFound,
    /// Nenhuma fonte de catálogo ou monitoramento respondeu.
    SourceUnavailable,
    /// O servidor MCP não conseguiu iniciar ou perdeu o transporte stdio.
    McpServerError,
}

impl ErrorCode {
    /// A política recusou o pedido (guard, preflight ou produção), sem falha de banco ou rede.
    pub fn is_policy_denial(self) -> bool {
        match self {
            Self::ProdFallbackBlocked
            | Self::BlockedQueryTooLarge
            | Self::BlockedExecutableComment
            | Self::BlockedMultipleStatements
            | Self::BlockedReadonlyMode
            | Self::BlockedStatementType
            | Self::BlockedLockingRead
            | Self::BlockedFileExport
            | Self::BlockedDangerousFunction
            | Self::BlockedSensitiveSchema
            | Self::BlockedTableAccess
            | Self::BlockedSensitiveColumn
            | Self::BlockedLimitExceeded
            | Self::BlockedUnsafeRewrite
            | Self::BlockedExpensiveQuery
            | Self::PreflightFailed => true,
            Self::InvalidInput
            | Self::InvalidAlias
            | Self::InvalidUri
            | Self::ConnectionNotFound
            | Self::ConnectionAlreadyExists
            | Self::NoDefaultConnection
            | Self::ProdDefaultBlocked
            | Self::KeyringUnavailable
            | Self::KeyringError
            | Self::SerializationError
            | Self::DatabaseConnectionFailed
            | Self::DatabaseTimeout
            | Self::DatabaseQueryError
            | Self::SqlSyntaxError
            | Self::InteractiveCancelled
            | Self::ResultNotFound
            | Self::ResultCacheError
            | Self::AuditLogError
            | Self::TableNotFound
            | Self::SourceUnavailable
            | Self::McpServerError => false,
        }
    }
}

/// Envelope estruturado de erro seguro para exibição em JSON ou retorno a agentes.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorEnvelope {
    /// Indica falha na operação.
    pub error: bool,
    /// Código padronizado do erro.
    pub code: ErrorCode,
    /// Mensagem descritiva em pt-BR.
    pub message: String,
    /// Sugestão acionável para corrigir ou contornar o problema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Erro principal do domínio `dbgate`.
#[derive(Debug, Error)]
pub enum DbgateError {
    /// Erro de validação de entrada.
    #[error("Entrada inválida: {message}")]
    InvalidInput {
        /// Descrição do erro de entrada.
        message: String,
        /// Dica opcional de correção.
        hint: Option<String>,
    },

    /// Apelido fora das regras de nomenclatura.
    #[error("Apelido de conexão inválido \"{alias}\": {reason}")]
    InvalidAlias {
        /// Apelido rejeitado.
        alias: String,
        /// Motivo da rejeição.
        reason: String,
    },

    /// URI de conexão inválida.
    #[error("URI MySQL inválida: {reason}")]
    InvalidUri {
        /// Motivo da rejeição da URI.
        reason: String,
    },

    /// Apelido inexistente no cofre.
    #[error("Conexão \"{alias}\" não encontrada no cofre do sistema.")]
    ConnectionNotFound {
        /// Apelido procurado.
        alias: String,
    },

    /// Apelido duplicado no cofre.
    #[error("Já existe uma conexão cadastrada com o apelido \"{alias}\".")]
    ConnectionAlreadyExists {
        /// Apelido duplicado.
        alias: String,
    },

    /// Sem conexão informada nem padrão definido.
    #[error("Nenhuma conexão foi informada e não há conexão padrão configurada.")]
    NoDefaultConnection,

    /// Proteção contra definir produção como conexão padrão acidentalmente.
    #[error(
        "A conexão \"{alias}\" está marcada como produção (prod) e não pode ser definida como padrão sem confirmação explícita."
    )]
    ProdDefaultBlocked {
        /// Apelido da conexão de produção.
        alias: String,
    },

    /// O agente precisa nomear a conexão de produção; a padrão não vale por omissão.
    #[error(
        "A conexão padrão \"{alias}\" é de produção (prod) e não é usada por uma chamada MCP sem `connection`."
    )]
    ProdFallbackBlocked {
        /// Apelido da conexão padrão de produção.
        alias: String,
    },

    /// Cofre do sistema operacional inacessível.
    #[error("Cofre de credenciais do sistema indisponível: {details}")]
    KeyringUnavailable {
        /// Detalhe técnico sanitizado.
        details: String,
    },

    /// Erro geral no cofre do sistema operacional.
    #[error("Falha ao acessar o cofre de credenciais do sistema: {details}")]
    KeyringError {
        /// Detalhe técnico sanitizado.
        details: String,
    },

    /// Falha de serialização ou desserialização JSON.
    #[error("Falha ao serializar ou ler dados estruturados: {details}")]
    SerializationError {
        /// Detalhe do erro de serialização.
        details: String,
    },

    /// Falha de conexão ao MySQL.
    #[error("Falha ao conectar ao banco MySQL: {details}")]
    DatabaseConnectionFailed {
        /// Detalhe técnico sanitizado (sem senha).
        details: String,
    },

    /// Timeout ao conectar ou executar consulta no MySQL.
    #[error("Tempo limite excedido ({timeout_ms} ms) ao comunicar com o banco MySQL.")]
    DatabaseTimeout {
        /// Limite configurado em milissegundos.
        timeout_ms: u64,
    },

    /// Erro retornado pelo servidor MySQL durante a consulta.
    #[error("Erro ao executar consulta no MySQL: {details}")]
    DatabaseQueryError {
        /// Detalhe técnico sanitizado.
        details: String,
    },

    /// Erro de sintaxe no parser SQL.
    #[error("Erro de sintaxe SQL: {details}")]
    SqlSyntaxError {
        /// Mensagem retornada pelo parser SQL.
        details: String,
    },

    /// Consulta excede o limite de bytes da política.
    #[error(
        "Consulta bloqueada: tamanho de {size_bytes} bytes excede o limite de {max_bytes} bytes."
    )]
    BlockedQueryTooLarge {
        /// Tamanho recebido em bytes.
        size_bytes: usize,
        /// Teto permitido em bytes.
        max_bytes: usize,
    },

    /// Bloqueio de comentário executável ou optimizer hint perigoso.
    #[error(
        "Consulta bloqueada: comentários executáveis do MySQL (`/*! ... */`) ou hints de alteração de sessão não são permitidos."
    )]
    BlockedExecutableComment,

    /// Bloqueio de múltiplos statements na mesma chamada.
    #[error(
        "Consulta bloqueada: múltiplos statements ({count}) em uma única chamada não são permitidos."
    )]
    BlockedMultipleStatements {
        /// Quantidade de statements encontrados.
        count: usize,
    },

    /// Bloqueio de escrita ou manutenção em perfil somente leitura.
    #[error(
        "Consulta bloqueada em modo somente leitura (`readonly`): operação \"{operation}\" não permitida."
    )]
    BlockedReadonlyMode {
        /// Operação identificada no SQL.
        operation: String,
    },

    /// Bloqueio de tipo de comando proibido.
    #[error(
        "Consulta bloqueada pela política de segurança: comando \"{operation}\" não é permitido."
    )]
    BlockedStatementType {
        /// Comando identificado no SQL.
        operation: String,
    },

    /// Bloqueio de leitura com trava de linhas.
    #[error(
        "Consulta bloqueada: cláusulas de bloqueio de linha (`FOR UPDATE` / `FOR SHARE` / `LOCK IN SHARE MODE`) não são permitidas em modo somente leitura."
    )]
    BlockedLockingRead,

    /// Bloqueio de `SELECT ... INTO`.
    #[error(
        "Consulta bloqueada: cláusulas `SELECT ... INTO` (como `INTO OUTFILE` ou `INTO DUMPFILE`) não são permitidas."
    )]
    BlockedFileExport,

    /// Bloqueio de função SQL perigosa.
    #[error("Consulta bloqueada: função de risco \"{function}\" não é permitida.")]
    BlockedDangerousFunction {
        /// Nome normalizado da função bloqueada.
        function: String,
    },

    /// Bloqueio de leitura direta de área de sistema.
    #[error(
        "Consulta bloqueada: \"{target}\" guarda dados internos do servidor ou de outras sessões e não pode ser lido direto."
    )]
    BlockedSensitiveSchema {
        /// Schema, tabela ou comando de sistema recusado.
        target: String,
    },

    /// Bloqueio por `deny_tables` ou ausência em `allow_tables`.
    #[error(
        "Consulta bloqueada: acesso à tabela \"{table}\" não autorizado pela política da conexão ({reason})."
    )]
    BlockedTableAccess {
        /// Nome da tabela ou `schema.tabela`.
        table: String,
        /// Motivo do bloqueio.
        reason: String,
    },

    /// Bloqueio de coluna protegida em posição que esconde o nome dela da redação.
    #[error(
        "Consulta bloqueada: \"{column}\" aparece em {place}; ali o valor de uma coluna protegida escapa da redação."
    )]
    BlockedSensitiveColumn {
        /// Coluna protegida, ou `*` quando o curinga pode trazê-la com outro nome.
        column: String,
        /// Parte da consulta onde ela apareceu.
        place: String,
    },

    /// Bloqueio por `LIMIT` ausente, não literal ou acima do teto em modo estrito.
    #[error("Consulta bloqueada: {reason}")]
    BlockedLimitExceeded {
        /// Descrição objetiva da violação de limite.
        reason: String,
        /// Limite máximo aceito pela política.
        max_rows: u64,
    },

    /// Reescrita de `LIMIT` recusada porque o SQL final não seria lido como a consulta validada.
    #[error(
        "Consulta bloqueada: não foi possível aplicar o `LIMIT` da política sem alterar o significado do SQL."
    )]
    BlockedUnsafeRewrite,

    /// Bloqueio pelo custo estimado no `EXPLAIN` do preflight.
    #[error(
        "Consulta bloqueada pelo preflight: o plano estima ~{estimated_rows} linhas examinadas, acima do teto de {max_rows} da conexão ({details})."
    )]
    BlockedExpensiveQuery {
        /// Linhas examinadas estimadas.
        estimated_rows: u64,
        /// Teto `max_examined_rows` da conexão.
        max_rows: u64,
        /// Tabelas que mais pesam na estimativa.
        details: String,
    },

    /// Em modo de bloqueio, uma consulta sem plano legível não roda: o custo ficaria sem teto.
    #[error("Consulta bloqueada: o preflight não conseguiu ler o plano da consulta ({details}).")]
    PreflightFailed {
        /// Erro do `EXPLAIN` ou do formato do plano, sanitizado.
        details: String,
    },

    /// Cancelamento interativo via Ctrl+C ou Esc.
    #[error("Operação cancelada pelo usuário.")]
    InteractiveCancelled,

    /// Resultado paginado expirado ou inexistente no cache.
    #[error("Resultado \"{result_id}\" não encontrado: expirou ou já foi removido do cache.")]
    ResultNotFound {
        /// Identificador pedido.
        result_id: String,
    },

    /// Falha de leitura ou escrita no cache de resultados.
    #[error("Falha no cache de resultados: {details}")]
    ResultCacheError {
        /// Detalhe técnico com o caminho envolvido.
        details: String,
    },

    /// Falha de leitura ou escrita na trilha de auditoria.
    #[error("Falha na trilha de auditoria: {details}")]
    AuditLogError {
        /// Detalhe técnico com o caminho envolvido.
        details: String,
    },

    /// Tabela ausente do banco configurado na conexão.
    #[error("Tabela \"{table}\" não encontrada no banco \"{database}\".")]
    TableNotFound {
        /// Nome pedido.
        table: String,
        /// Banco da conexão.
        database: String,
    },

    /// Todas as fontes de catálogo ou monitoramento recusaram a consulta.
    #[error("Fonte de dados indisponível neste servidor: {details}")]
    SourceUnavailable {
        /// Erro de cada fonte tentada, sanitizado.
        details: String,
    },

    /// Falha do transporte ou do protocolo do servidor MCP.
    #[error("Falha no servidor MCP: {details}")]
    McpServerError {
        /// Detalhe técnico do `rmcp`.
        details: String,
    },
}

/// Alias de resultado padrão do crate `dbgate`.
pub type Result<T> = std::result::Result<T, DbgateError>;

impl DbgateError {
    /// Constrói um erro de entrada inválida com dica opcional.
    pub fn invalid_input(message: impl Into<String>, hint: Option<impl Into<String>>) -> Self {
        Self::InvalidInput {
            message: message.into(),
            hint: hint.map(Into::into),
        }
    }

    /// Retorna o código estruturado associado ao erro.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidInput { .. } => ErrorCode::InvalidInput,
            Self::InvalidAlias { .. } => ErrorCode::InvalidAlias,
            Self::InvalidUri { .. } => ErrorCode::InvalidUri,
            Self::ConnectionNotFound { .. } => ErrorCode::ConnectionNotFound,
            Self::ConnectionAlreadyExists { .. } => ErrorCode::ConnectionAlreadyExists,
            Self::NoDefaultConnection => ErrorCode::NoDefaultConnection,
            Self::ProdDefaultBlocked { .. } => ErrorCode::ProdDefaultBlocked,
            Self::ProdFallbackBlocked { .. } => ErrorCode::ProdFallbackBlocked,
            Self::KeyringUnavailable { .. } => ErrorCode::KeyringUnavailable,
            Self::KeyringError { .. } => ErrorCode::KeyringError,
            Self::SerializationError { .. } => ErrorCode::SerializationError,
            Self::DatabaseConnectionFailed { .. } => ErrorCode::DatabaseConnectionFailed,
            Self::DatabaseTimeout { .. } => ErrorCode::DatabaseTimeout,
            Self::DatabaseQueryError { .. } => ErrorCode::DatabaseQueryError,
            Self::SqlSyntaxError { .. } => ErrorCode::SqlSyntaxError,
            Self::BlockedQueryTooLarge { .. } => ErrorCode::BlockedQueryTooLarge,
            Self::BlockedExecutableComment => ErrorCode::BlockedExecutableComment,
            Self::BlockedMultipleStatements { .. } => ErrorCode::BlockedMultipleStatements,
            Self::BlockedReadonlyMode { .. } => ErrorCode::BlockedReadonlyMode,
            Self::BlockedStatementType { .. } => ErrorCode::BlockedStatementType,
            Self::BlockedLockingRead => ErrorCode::BlockedLockingRead,
            Self::BlockedFileExport => ErrorCode::BlockedFileExport,
            Self::BlockedDangerousFunction { .. } => ErrorCode::BlockedDangerousFunction,
            Self::BlockedSensitiveSchema { .. } => ErrorCode::BlockedSensitiveSchema,
            Self::BlockedTableAccess { .. } => ErrorCode::BlockedTableAccess,
            Self::BlockedSensitiveColumn { .. } => ErrorCode::BlockedSensitiveColumn,
            Self::BlockedLimitExceeded { .. } => ErrorCode::BlockedLimitExceeded,
            Self::BlockedUnsafeRewrite => ErrorCode::BlockedUnsafeRewrite,
            Self::BlockedExpensiveQuery { .. } => ErrorCode::BlockedExpensiveQuery,
            Self::PreflightFailed { .. } => ErrorCode::PreflightFailed,
            Self::InteractiveCancelled => ErrorCode::InteractiveCancelled,
            Self::ResultNotFound { .. } => ErrorCode::ResultNotFound,
            Self::ResultCacheError { .. } => ErrorCode::ResultCacheError,
            Self::AuditLogError { .. } => ErrorCode::AuditLogError,
            Self::TableNotFound { .. } => ErrorCode::TableNotFound,
            Self::SourceUnavailable { .. } => ErrorCode::SourceUnavailable,
            Self::McpServerError { .. } => ErrorCode::McpServerError,
        }
    }

    /// Retorna uma dica acionável em pt-BR quando aplicável.
    pub fn hint(&self) -> Option<String> {
        if let Some(dynamic) = self.dynamic_hint() {
            return Some(dynamic);
        }
        static_hint_for_code(self.code()).map(str::to_string)
    }

    fn dynamic_hint(&self) -> Option<String> {
        match self {
            Self::InvalidInput { hint, .. } => hint.clone(),
            Self::ConnectionAlreadyExists { alias } => Some(format!(
                "Use `dbgate conn edit {alias}` para atualizar ou escolha outro apelido."
            )),
            Self::ProdDefaultBlocked { .. } => {
                Some("Se tiver certeza, repita o comando com `--allow-prod-default`.".to_string())
            }
            Self::ProdFallbackBlocked { alias } => Some(format!(
                "Passe `connection: \"{alias}\"` na tool ou trave o servidor com `dbgate mcp --connection {alias}`."
            )),
            Self::BlockedQueryTooLarge { max_bytes, .. } => Some(format!(
                "Reduza o tamanho da consulta para no máximo {max_bytes} bytes ou divida em consultas menores."
            )),
            Self::BlockedLimitExceeded { max_rows, .. } => Some(format!(
                "Adicione ou ajuste a cláusula `LIMIT` para no máximo {max_rows} linhas."
            )),
            Self::InvalidAlias { .. }
            | Self::InvalidUri { .. }
            | Self::ConnectionNotFound { .. }
            | Self::NoDefaultConnection
            | Self::KeyringUnavailable { .. }
            | Self::KeyringError { .. }
            | Self::SerializationError { .. }
            | Self::DatabaseConnectionFailed { .. }
            | Self::DatabaseTimeout { .. }
            | Self::DatabaseQueryError { .. }
            | Self::SqlSyntaxError { .. }
            | Self::BlockedExecutableComment
            | Self::BlockedMultipleStatements { .. }
            | Self::BlockedReadonlyMode { .. }
            | Self::BlockedStatementType { .. }
            | Self::BlockedLockingRead
            | Self::BlockedFileExport
            | Self::BlockedDangerousFunction { .. }
            | Self::BlockedSensitiveSchema { .. }
            | Self::BlockedTableAccess { .. }
            | Self::BlockedSensitiveColumn { .. }
            | Self::BlockedUnsafeRewrite
            | Self::BlockedExpensiveQuery { .. }
            | Self::PreflightFailed { .. }
            | Self::InteractiveCancelled
            | Self::ResultNotFound { .. }
            | Self::ResultCacheError { .. }
            | Self::AuditLogError { .. }
            | Self::TableNotFound { .. }
            | Self::SourceUnavailable { .. }
            | Self::McpServerError { .. } => None,
        }
    }

    /// Converte o erro no envelope estruturado para saída JSON ou MCP.
    pub fn to_envelope(&self) -> ErrorEnvelope {
        ErrorEnvelope {
            error: true,
            code: self.code(),
            message: self.to_string(),
            hint: self.hint(),
        }
    }
}

fn static_hint_for_code(code: ErrorCode) -> Option<&'static str> {
    if let Some(hint) = static_connection_hint(code) {
        return Some(hint);
    }
    if let Some(hint) = static_guard_hint(code) {
        return Some(hint);
    }
    static_output_hint(code)
}

fn static_connection_hint(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::InvalidAlias => Some(
            "Use apenas letras, números, ponto, hífen ou underscore (1 a 64 caracteres, começando com letra ou número).",
        ),
        ErrorCode::InvalidUri => Some(
            "Formato esperado: mysql://usuario:senha@host:3306/banco (envie via stdin para não expor credenciais no histórico).",
        ),
        ErrorCode::ConnectionNotFound => {
            Some("Execute `dbgate conn list` para ver os apelidos cadastrados.")
        }
        ErrorCode::NoDefaultConnection => Some(
            "Informe `-c <apelido>` ou defina um padrão seguro com `dbgate conn default <apelido>`.",
        ),
        ErrorCode::KeyringUnavailable => Some(
            "Verifique se o cofre do sistema (macOS Keychain, Secret Service no Linux ou Credential Manager no Windows) está ativo e desbloqueado.",
        ),
        ErrorCode::DatabaseConnectionFailed => Some(
            "Verifique endereço, porta, credenciais, firewall e modo TLS configurados com `dbgate conn show <apelido>`.",
        ),
        ErrorCode::DatabaseTimeout => Some(
            "Otimize a consulta com filtros/índices ou ajuste `--query-timeout-ms` com `dbgate conn edit`.",
        ),
        ErrorCode::InvalidInput
        | ErrorCode::ConnectionAlreadyExists
        | ErrorCode::ProdDefaultBlocked
        | ErrorCode::ProdFallbackBlocked
        | ErrorCode::KeyringError
        | ErrorCode::SerializationError
        | ErrorCode::DatabaseQueryError
        | ErrorCode::SqlSyntaxError
        | ErrorCode::BlockedQueryTooLarge
        | ErrorCode::BlockedExecutableComment
        | ErrorCode::BlockedMultipleStatements
        | ErrorCode::BlockedReadonlyMode
        | ErrorCode::BlockedStatementType
        | ErrorCode::BlockedLockingRead
        | ErrorCode::BlockedFileExport
        | ErrorCode::BlockedDangerousFunction
        | ErrorCode::BlockedSensitiveSchema
        | ErrorCode::BlockedTableAccess
        | ErrorCode::BlockedSensitiveColumn
        | ErrorCode::BlockedLimitExceeded
        | ErrorCode::BlockedUnsafeRewrite
        | ErrorCode::BlockedExpensiveQuery
        | ErrorCode::PreflightFailed
        | ErrorCode::InteractiveCancelled
        | ErrorCode::ResultNotFound
        | ErrorCode::ResultCacheError
        | ErrorCode::AuditLogError
        | ErrorCode::TableNotFound
        | ErrorCode::SourceUnavailable
        | ErrorCode::McpServerError => None,
    }
}

fn static_guard_hint(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::SqlSyntaxError => Some(
            "Revise a sintaxe MySQL da consulta e tente novamente com um único comando válido.",
        ),
        ErrorCode::BlockedExecutableComment => Some(
            "Remova comentários condicionais (`/*! ... */`) ou hints de alteração de sessão e escreva o SQL explicitamente.",
        ),
        ErrorCode::BlockedMultipleStatements => {
            Some("Envie apenas um único comando SQL por chamada.")
        }
        ErrorCode::BlockedReadonlyMode => Some(
            "Esta conexão permite apenas leituras (`SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`). Reescreva a consulta como leitura ou utilize outra conexão autorizada.",
        ),
        ErrorCode::BlockedStatementType => Some(
            "Comandos de alteração estrutural, permissões, arquivos, sessão ou SQL dinâmico são bloqueados por segurança.",
        ),
        ErrorCode::BlockedLockingRead => Some(
            "Remova `FOR UPDATE`, `FOR SHARE` ou `LOCK IN SHARE MODE` para executar uma leitura sem bloqueios.",
        ),
        ErrorCode::BlockedFileExport => {
            Some("Remova a cláusula `INTO` e leia os dados normalmente pelo retorno estruturado.")
        }
        ErrorCode::BlockedDangerousFunction => {
            Some("Remova funções de atraso, benchmark, trava ou leitura de arquivo do servidor.")
        }
        ErrorCode::BlockedSensitiveSchema => Some(
            "Processos, travas e consultas lentas saem com o SQL mascarado nas tools `show_process_list`, `get_lock_waits` e `get_slowest_queries` (na CLI, `processlist`, `locks` e `slow-queries`). Do `information_schema`, só as tabelas de catálogo são lidas direto.",
        ),
        ErrorCode::BlockedTableAccess => Some(
            "Verifique tabelas permitidas e bloqueadas da conexão com `dbgate conn show <apelido>`.",
        ),
        ErrorCode::BlockedSensitiveColumn => Some(
            "Use a coluna protegida sozinha na lista do SELECT principal (ela volta mascarada) ou em filtros (`WHERE`, `JOIN`, `GROUP BY`, `ORDER BY`, `COUNT`). Troque `*` por colunas explícitas em UNION, subquery na lista do SELECT e tabela derivada ou CTE com lista de colunas. No `EXPLAIN`, use o formato tradicional (sem `FORMAT` nem `ANALYZE`) ou a tool `explain_query`.",
        ),
        ErrorCode::BlockedUnsafeRewrite => Some(
            "Escreva a cláusula `LIMIT` explicitamente na consulta, dentro do teto `max_rows` da conexão.",
        ),
        ErrorCode::BlockedExpensiveQuery => Some(
            "Filtre por uma coluna indexada, reduza o intervalo ou use números prontos (`count --estimate`, `summary`). O teto muda com `dbgate conn edit <apelido> --max-examined-rows`.",
        ),
        ErrorCode::PreflightFailed => Some(
            "Em views, o `EXPLAIN` exige o privilégio `SHOW VIEW`. Para seguir sem o plano, a conexão precisa de `--preflight warn`.",
        ),
        ErrorCode::InvalidInput
        | ErrorCode::InvalidAlias
        | ErrorCode::InvalidUri
        | ErrorCode::ConnectionNotFound
        | ErrorCode::ConnectionAlreadyExists
        | ErrorCode::NoDefaultConnection
        | ErrorCode::ProdDefaultBlocked
        | ErrorCode::ProdFallbackBlocked
        | ErrorCode::KeyringUnavailable
        | ErrorCode::KeyringError
        | ErrorCode::SerializationError
        | ErrorCode::DatabaseConnectionFailed
        | ErrorCode::DatabaseTimeout
        | ErrorCode::DatabaseQueryError
        | ErrorCode::BlockedQueryTooLarge
        | ErrorCode::BlockedLimitExceeded
        | ErrorCode::InteractiveCancelled
        | ErrorCode::ResultNotFound
        | ErrorCode::ResultCacheError
        | ErrorCode::AuditLogError
        | ErrorCode::TableNotFound
        | ErrorCode::SourceUnavailable
        | ErrorCode::McpServerError => None,
    }
}

fn static_output_hint(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::ResultNotFound => Some(
            "Resultados ficam no cache por tempo limitado: execute a consulta de novo para obter outro `result_id`.",
        ),
        ErrorCode::ResultCacheError => Some(
            "Verifique as permissões do diretório de cache do dbgate ou limpe-o com `dbgate results clean`.",
        ),
        ErrorCode::AuditLogError => Some(
            "Verifique as permissões do diretório da trilha (`$XDG_STATE_HOME/dbgate/audit`, que deve ser do seu usuário).",
        ),
        ErrorCode::TableNotFound => {
            Some("Use `dbgate tables` (ou a tool `list_tables`) para ver os nomes disponíveis.")
        }
        ErrorCode::SourceUnavailable => Some(
            "Esses dados vêm de `information_schema`, `performance_schema` ou `sys`: confira com `dbgate conn test` se estão habilitados e se o usuário tem os privilégios (`PROCESS`, `SELECT`).",
        ),
        ErrorCode::InvalidInput
        | ErrorCode::InvalidAlias
        | ErrorCode::InvalidUri
        | ErrorCode::ConnectionNotFound
        | ErrorCode::ConnectionAlreadyExists
        | ErrorCode::NoDefaultConnection
        | ErrorCode::ProdDefaultBlocked
        | ErrorCode::ProdFallbackBlocked
        | ErrorCode::KeyringUnavailable
        | ErrorCode::KeyringError
        | ErrorCode::SerializationError
        | ErrorCode::DatabaseConnectionFailed
        | ErrorCode::DatabaseTimeout
        | ErrorCode::DatabaseQueryError
        | ErrorCode::SqlSyntaxError
        | ErrorCode::BlockedQueryTooLarge
        | ErrorCode::BlockedExecutableComment
        | ErrorCode::BlockedMultipleStatements
        | ErrorCode::BlockedReadonlyMode
        | ErrorCode::BlockedStatementType
        | ErrorCode::BlockedLockingRead
        | ErrorCode::BlockedFileExport
        | ErrorCode::BlockedDangerousFunction
        | ErrorCode::BlockedSensitiveSchema
        | ErrorCode::BlockedTableAccess
        | ErrorCode::BlockedSensitiveColumn
        | ErrorCode::BlockedLimitExceeded
        | ErrorCode::BlockedUnsafeRewrite
        | ErrorCode::BlockedExpensiveQuery
        | ErrorCode::PreflightFailed
        | ErrorCode::InteractiveCancelled
        | ErrorCode::McpServerError => None,
    }
}
