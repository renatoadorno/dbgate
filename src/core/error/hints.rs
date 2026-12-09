//! Dicas fixas por código de erro, separadas por área.

use super::ErrorCode;

/// Dica fixa do código, quando o erro não traz uma própria.
pub(super) fn static_hint_for_code(code: ErrorCode) -> Option<&'static str> {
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
        | ErrorCode::ProdWriteBlocked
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
        | ErrorCode::BlockedProfile
        | ErrorCode::BlockedMissingWhere
        | ErrorCode::BlockedTautologicalWhere
        | ErrorCode::BlockedDeleteDisabled
        | ErrorCode::BlockedAffectedRows
        | ErrorCode::BlockedMutationShape
        | ErrorCode::BlockedTableEngine
        | ErrorCode::BlockedSystemProcess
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
            "A consulta só aceita leitura (`SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`). Escrita vai por `dbgate mutate` (tool `run_mutation`), numa conexão com perfil `safe-write`.",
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
        ErrorCode::BlockedMissingWhere | ErrorCode::BlockedTautologicalWhere => Some(
            "Filtre por uma coluna que escolha as linhas, de preferência a chave primária: `WHERE id = 42`.",
        ),
        ErrorCode::BlockedDeleteDisabled => {
            Some("Só um humano libera, pela CLI: `dbgate conn edit <apelido> --allow-delete`.")
        }
        ErrorCode::BlockedTableEngine => Some(
            "O teto de linhas desfaz a escrita com `ROLLBACK`, que só funciona em InnoDB: view, MyISAM, MEMORY e CSV gravam na hora. Escreva direto na tabela InnoDB de origem.",
        ),
        ErrorCode::BlockedSystemProcess => Some(
            "O `kill` só interrompe sessões de cliente. Confira o id em `dbgate processlist` (tool `show_process_list`).",
        ),
        ErrorCode::InvalidInput
        | ErrorCode::InvalidAlias
        | ErrorCode::InvalidUri
        | ErrorCode::ConnectionNotFound
        | ErrorCode::ConnectionAlreadyExists
        | ErrorCode::NoDefaultConnection
        | ErrorCode::ProdDefaultBlocked
        | ErrorCode::ProdWriteBlocked
        | ErrorCode::ProdFallbackBlocked
        | ErrorCode::KeyringUnavailable
        | ErrorCode::KeyringError
        | ErrorCode::SerializationError
        | ErrorCode::DatabaseConnectionFailed
        | ErrorCode::DatabaseTimeout
        | ErrorCode::DatabaseQueryError
        | ErrorCode::BlockedQueryTooLarge
        | ErrorCode::BlockedLimitExceeded
        | ErrorCode::BlockedProfile
        | ErrorCode::BlockedAffectedRows
        | ErrorCode::BlockedMutationShape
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
        | ErrorCode::ProdWriteBlocked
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
        | ErrorCode::BlockedProfile
        | ErrorCode::BlockedMissingWhere
        | ErrorCode::BlockedTautologicalWhere
        | ErrorCode::BlockedDeleteDisabled
        | ErrorCode::BlockedAffectedRows
        | ErrorCode::BlockedMutationShape
        | ErrorCode::BlockedTableEngine
        | ErrorCode::BlockedSystemProcess
        | ErrorCode::InteractiveCancelled
        | ErrorCode::McpServerError => None,
    }
}
