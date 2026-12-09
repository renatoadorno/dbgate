//! Comandos de manutenção (`KILL`, `OPTIMIZE TABLE`) numa conexão aberta só para eles, fora
//! do pool: o MySQL recusa `OPTIMIZE TABLE` em sessão `READ ONLY` (erro 1792), e liberar a
//! escrita numa conexão do pool arriscaria devolvê-la aberta para a leitura seguinte.

use std::time::{Duration, Instant};

use sqlx::mysql::{MySqlConnection, MySqlRow};
use sqlx::{Connection, Row};

use super::{build_connect_options, kill_running_query, map_query_error, statement_error};
use crate::core::error::{DbgateError, Result};
use crate::core::model::ConnectionConfig;
use crate::db::identifiers::TableName;

/// Comando de manutenção já aprovado pelo serviço.
#[derive(Debug, Clone)]
pub enum AdminCommand {
    /// `KILL QUERY <id>`: interrompe a consulta e mantém a sessão.
    KillQuery(u64),
    /// `KILL <id>`: derruba a sessão inteira.
    KillConnection(u64),
    /// `OPTIMIZE TABLE`: reorganiza a tabela (em InnoDB, recria e analisa).
    Optimize(TableName),
}

impl AdminCommand {
    /// SQL enviado ao servidor; id e nome vêm validados, nunca do texto do chamador.
    pub fn sql(&self) -> String {
        match self {
            Self::KillQuery(id) => format!("KILL QUERY {id}"),
            Self::KillConnection(id) => format!("KILL {id}"),
            Self::Optimize(table) => format!("OPTIMIZE TABLE {}", table.quoted()),
        }
    }
}

/// Linha de resposta de `OPTIMIZE TABLE` (`Msg_type`, `Msg_text`).
#[derive(Debug, Clone)]
pub struct AdminMessage {
    /// `status`, `note`, `info`, `warning` ou `Error`.
    pub kind: String,
    /// Texto do servidor.
    pub text: String,
}

/// Desfecho de um comando de manutenção.
#[derive(Debug, Clone)]
pub struct AdminRun {
    /// Respostas do servidor; vazio no `KILL`.
    pub messages: Vec<AdminMessage>,
    /// Duração do comando, sem a conexão.
    pub execution_ms: u128,
}

/// Executa o comando com o tempo limite de consulta da conexão; no limite, `KILL QUERY` por
/// outra conexão para o servidor desfazer o que estiver pela metade.
pub async fn execute_admin(config: &ConnectionConfig, command: &AdminCommand) -> Result<AdminRun> {
    let secret = config.password.expose_secret();
    let mut conn = connect(config).await?;
    let timeout = Duration::from_millis(config.pool.query_timeout_ms);

    let connection_id = match tokio::time::timeout(timeout, connection_id(&mut conn, secret)).await
    {
        Ok(id) => id?,
        Err(_) => {
            return Err(DbgateError::DatabaseTimeout {
                timeout_ms: config.pool.query_timeout_ms,
            });
        }
    };

    let started = Instant::now();
    let sql = command.sql();
    let outcome = tokio::time::timeout(
        timeout,
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).fetch_all(&mut conn),
    )
    .await;
    let rows = match outcome {
        Ok(Ok(rows)) => rows,
        Ok(Err(err)) => {
            let _ = conn.close().await;
            return Err(statement_error(err, secret));
        }
        Err(_) => {
            drop(conn);
            kill_running_query(config, connection_id).await;
            return Err(DbgateError::DatabaseTimeout {
                timeout_ms: config.pool.query_timeout_ms,
            });
        }
    };
    let execution_ms = started.elapsed().as_millis();
    let _ = conn.close().await;

    Ok(AdminRun {
        messages: messages(&rows),
        execution_ms,
    })
}

async fn connect(config: &ConnectionConfig) -> Result<MySqlConnection> {
    let options = build_connect_options(config);
    let timeout = Duration::from_millis(config.pool.connect_timeout_ms);
    match tokio::time::timeout(timeout, MySqlConnection::connect_with(&options)).await {
        Ok(Ok(conn)) => Ok(conn),
        Ok(Err(err)) => Err(map_query_error(err, config.password.expose_secret())),
        Err(_) => Err(DbgateError::DatabaseConnectionFailed {
            details: format!(
                "o servidor não respondeu em {} ms",
                config.pool.connect_timeout_ms
            ),
        }),
    }
}

async fn connection_id(conn: &mut MySqlConnection, secret: &str) -> Result<u64> {
    sqlx::query_scalar::<_, u64>("SELECT CONNECTION_ID()")
        .fetch_one(conn)
        .await
        .map_err(|err| map_query_error(err, secret))
}

/// `KILL` não devolve linhas; `OPTIMIZE TABLE` devolve `Table`, `Op`, `Msg_type`, `Msg_text`.
fn messages(rows: &[MySqlRow]) -> Vec<AdminMessage> {
    let mut found = Vec::with_capacity(rows.len());
    for row in rows {
        let (Ok(kind), Ok(text)) = (
            row.try_get::<String, _>("Msg_type"),
            row.try_get::<String, _>("Msg_text"),
        ) else {
            continue;
        };
        found.push(AdminMessage { kind, text });
    }
    found
}
