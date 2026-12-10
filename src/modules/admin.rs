//! Manutenção do perfil `maintenance`: interromper processos e reorganizar tabelas. Nada aqui
//! grava dados de linha; cada comando roda numa conexão própria, fora do pool `READ ONLY`.

use serde::Serialize;

use crate::core::context::ExecutionSource;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{CellValue, SecurityProfile};
use crate::db::catalog::CatalogQuery;
use crate::db::mysql::{AdminCommand, AdminMessage};
use crate::modules::Session;
use crate::modules::rows::{column_index, mask_sql_columns, text_at};

/// O que o `kill` interrompe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KillScope {
    /// `KILL QUERY`: a consulta em curso; a sessão continua.
    Query,
    /// `KILL`: a sessão inteira, com a transação aberta desfeita. Só pela CLI.
    Connection,
}

impl KillScope {
    /// Comando enviado ao servidor para o processo dado.
    pub fn command(self, process_id: u64) -> AdminCommand {
        match self {
            Self::Query => AdminCommand::KillQuery(process_id),
            Self::Connection => AdminCommand::KillConnection(process_id),
        }
    }
}

/// Processo interrompido, como estava antes do `KILL`.
#[derive(Debug, Clone, Serialize)]
pub struct KillReport {
    /// Apelido da conexão.
    pub connection: String,
    /// Id do processo no servidor.
    pub process_id: u64,
    /// `query` ou `connection`.
    pub scope: KillScope,
    /// Usuário do processo.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Banco em uso pelo processo.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub db: Option<String>,
    /// Comando do processo (`Query`, `Sleep`...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Segundos no estado atual.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_s: Option<i64>,
    /// SQL em curso, com os literais trocados por `?`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<String>,
    /// Duração do `KILL`.
    pub execution_ms: u128,
    /// Avisos sobre o efeito do `KILL`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Resposta do servidor a um `OPTIMIZE TABLE`.
#[derive(Debug, Clone, Serialize)]
pub struct OptimizeMessage {
    /// `status`, `note`, `info` ou `warning`.
    pub kind: String,
    /// Texto do servidor.
    pub text: String,
}

/// Tabela reorganizada.
#[derive(Debug, Clone, Serialize)]
pub struct OptimizeReport {
    /// Apelido da conexão.
    pub connection: String,
    /// Tabela, com a grafia do catálogo.
    pub table: String,
    /// Engine da tabela.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// Respostas do servidor.
    pub messages: Vec<OptimizeMessage>,
    /// Duração do `OPTIMIZE TABLE`.
    pub execution_ms: u128,
    /// Avisos sobre o custo da operação.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Interrompe a consulta ou a sessão de outro processo, depois de conferir que ele existe e
/// é uma sessão de cliente.
pub async fn kill(session: &Session<'_>, process_id: u64, scope: KillScope) -> Result<KillReport> {
    let operation = match scope {
        KillScope::Query => "interromper consulta (`KILL QUERY`)",
        KillScope::Connection => "derrubar sessão (`KILL`)",
    };
    session.require_profile(SecurityProfile::Maintenance, operation)?;
    if scope == KillScope::Connection && session.context().source == ExecutionSource::Mcp {
        return Err(DbgateError::invalid_input(
            "Derrubar a sessão inteira (`KILL`) só vale pela CLI.",
            Some("Interrompa só a consulta, o padrão de `kill_process`."),
        ));
    }

    let process = find_process(session, process_id).await?;
    if let Some(kind) = system_thread(&process) {
        return Err(DbgateError::BlockedSystemProcess {
            id: process_id,
            kind: kind.to_string(),
        });
    }
    let run = session.execute_admin(&scope.command(process_id)).await?;

    let mut warnings = Vec::new();
    if scope == KillScope::Query && process.command.as_deref() == Some("Sleep") {
        warnings.push(
            "A sessão estava ociosa (`Sleep`): não havia consulta para interromper.".to_string(),
        );
    }
    Ok(KillReport {
        connection: session.config().alias.to_string(),
        process_id,
        scope,
        user: process.user,
        db: process.db,
        command: process.command,
        time_s: process.time_s,
        info: process.info,
        execution_ms: run.execution_ms,
        warnings,
    })
}

/// Roda `OPTIMIZE TABLE` numa tabela permitida pela política; em InnoDB, o servidor recria a
/// tabela e atualiza as estatísticas.
pub async fn optimize(session: &Session<'_>, raw_table: &str) -> Result<OptimizeReport> {
    session.require_profile(SecurityProfile::Maintenance, "`OPTIMIZE TABLE`")?;
    let table = session.resolve_table(raw_table).await?;
    let Some(storage) = session.table_storage(table.as_str()).await? else {
        return Err(DbgateError::TableNotFound {
            table: table.as_str().to_string(),
            database: session.config().database.as_str().to_string(),
        });
    };
    if storage.is_view {
        return Err(DbgateError::invalid_input(
            format!(
                "`{}` é uma view: `OPTIMIZE TABLE` vale para tabela.",
                storage.name
            ),
            Some("Otimize as tabelas que a view lê."),
        ));
    }

    let run = session
        .execute_admin(&AdminCommand::Optimize(table))
        .await?;
    let failures = failures(&run.messages);
    if !failures.is_empty() {
        return Err(DbgateError::DatabaseQueryError {
            details: format!("`OPTIMIZE TABLE` falhou: {}", failures.join("; ")),
        });
    }

    let mut warnings = Vec::new();
    if storage
        .engine
        .as_deref()
        .is_some_and(|engine| engine.eq_ignore_ascii_case("InnoDB"))
    {
        warnings.push(
            "Em InnoDB, `OPTIMIZE TABLE` recria a tabela inteira e roda `ANALYZE`: em tabela grande, leva tempo e precisa de espaço em disco do tamanho dela. Prefira fora do horário de pico.".to_string(),
        );
    }
    let mut messages = Vec::with_capacity(run.messages.len());
    for message in run.messages {
        messages.push(OptimizeMessage {
            kind: message.kind,
            text: message.text,
        });
    }
    Ok(OptimizeReport {
        connection: session.config().alias.to_string(),
        table: storage.name,
        engine: storage.engine,
        messages,
        execution_ms: run.execution_ms,
        warnings,
    })
}

/// Processo como a lista do servidor o mostra.
struct Process {
    user: Option<String>,
    db: Option<String>,
    command: Option<String>,
    time_s: Option<i64>,
    info: Option<String>,
}

async fn find_process(session: &Session<'_>, process_id: u64) -> Result<Process> {
    const PERFORMANCE_SCHEMA: &str = "SELECT USER AS `user`, DB AS db, COMMAND AS command, \
         TIME AS time_s, INFO AS info FROM performance_schema.processlist \
         WHERE ID = ? AND ID <> CONNECTION_ID()";
    const INFORMATION_SCHEMA: &str = "SELECT USER AS `user`, DB AS db, COMMAND AS command, \
         TIME AS time_s, INFO AS info FROM information_schema.PROCESSLIST \
         WHERE ID = ? AND ID <> CONNECTION_ID()";

    let sources = [
        CatalogQuery::new(PERFORMANCE_SCHEMA).bind_uint(process_id),
        CatalogQuery::new(INFORMATION_SCHEMA).bind_uint(process_id),
    ];
    let found = mask_sql_columns(session.first_available(&sources).await?, &["info"]);
    let Some(row) = found.rows.first() else {
        return Err(DbgateError::invalid_input(
            format!("O processo {process_id} não existe ou a conta do banco não o enxerga."),
            Some(
                "Confira os ids em `dbgate processlist` (tool `show_process_list`). Sem o privilégio `PROCESS`, só aparecem as sessões do próprio usuário.",
            ),
        ));
    };
    let text = |name: &str| text_at(row, column_index(&found, name)).map(str::to_string);
    let time_s = match column_index(&found, "time_s").and_then(|index| row.get(index)) {
        Some(CellValue::Int(seconds)) => Some(*seconds),
        Some(CellValue::Uint(seconds)) => i64::try_from(*seconds).ok(),
        Some(
            CellValue::Null
            | CellValue::Bool(_)
            | CellValue::Float(_)
            | CellValue::Decimal(_)
            | CellValue::String(_)
            | CellValue::Json(_)
            | CellValue::Bytes(_),
        )
        | None => None,
    };
    Ok(Process {
        user: text("user"),
        db: text("db"),
        command: text("command"),
        time_s,
        info: text("info"),
    })
}

/// Threads do próprio servidor: interromper a replicação ou o agendador de eventos tem efeito
/// fora da sessão que o usuário vê.
fn system_thread(process: &Process) -> Option<&'static str> {
    match (process.user.as_deref(), process.command.as_deref()) {
        (Some("event_scheduler"), _) => Some("o agendador de eventos do servidor"),
        (Some("system user"), _) => Some("uma thread de replicação ou interna do servidor"),
        (_, Some("Binlog Dump" | "Binlog Dump GTID")) => {
            Some("uma sessão de replicação (envio de binlog a uma réplica)")
        }
        (_, Some("Daemon")) => Some("uma thread interna do servidor"),
        _ => None,
    }
}

/// O `OPTIMIZE TABLE` não falha como erro SQL: devolve linhas `Error` e um `status`
/// `Operation failed`.
fn failures(messages: &[AdminMessage]) -> Vec<&str> {
    let mut failed = Vec::new();
    for message in messages {
        if message.kind.eq_ignore_ascii_case("error") {
            failed.push(message.text.as_str());
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: &str, text: &str) -> AdminMessage {
        AdminMessage {
            kind: kind.to_string(),
            text: text.to_string(),
        }
    }

    fn process(user: &str, command: &str) -> Process {
        Process {
            user: Some(user.to_string()),
            db: None,
            command: Some(command.to_string()),
            time_s: None,
            info: None,
        }
    }

    #[test]
    fn server_threads_are_told_apart_from_client_sessions() {
        let threads = [
            process("event_scheduler", "Sleep"),
            process("system user", "Connect"),
            process("repl", "Binlog Dump GTID"),
            process("repl", "Binlog Dump"),
            process("root", "Daemon"),
        ];
        for thread in &threads {
            assert!(
                system_thread(thread).is_some(),
                "{:?}/{:?}",
                thread.user,
                thread.command
            );
        }

        assert_eq!(system_thread(&process("app", "Query")), None);
        assert_eq!(system_thread(&process("app", "Sleep")), None);
    }

    #[test]
    fn only_error_rows_count_as_failures() {
        let rebuilt = [
            message(
                "note",
                "Table does not support optimize, doing recreate + analyze instead",
            ),
            message("status", "OK"),
        ];
        let failed = [
            message("Error", "Table 'app.t' doesn't exist"),
            message("status", "Operation failed"),
        ];

        assert!(failures(&rebuilt).is_empty());
        assert_eq!(failures(&failed), ["Table 'app.t' doesn't exist"]);
    }
}
