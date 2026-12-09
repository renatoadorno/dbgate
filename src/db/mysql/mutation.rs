//! Escrita aprovada pelo guard numa transação `READ WRITE` aberta só para ela. A sessão do
//! pool segue `READ ONLY`: fora dessa transação, nada grava.
//!
//! O plano sai de dentro da transação porque o MySQL recusa `EXPLAIN UPDATE` em sessão
//! `READ ONLY` (erro 1792). O teto de linhas é conferido antes do `COMMIT`, e o tempo limite
//! cobre o plano e a escrita, nunca o `COMMIT`: o desfecho não fica incerto por tempo.

use std::time::{Duration, Instant};

use serde_json::Value;
use sqlx::mysql::MySqlConnection;
use sqlx::pool::PoolConnection;
use sqlx::{Connection, MySql, Transaction};

use super::{
    MysqlPoolManager, acquire_connection, fetch_connection_id, kill_running_query, map_query_error,
    plan_from_cell,
};
use crate::core::error::{DbgateError, Result};
use crate::core::model::ConnectionConfig;
use crate::db::decode::{BinaryColumns, decode_row, extract_columns};
use crate::db::server_error;
use crate::security::{MutationDecision, StatementCategory};

/// Confere o plano lido dentro da transação, ou o motivo de não haver plano; um erro desfaz a
/// transação antes da escrita.
pub type PlanCheck<'a> =
    &'a (dyn Fn(std::result::Result<Value, String>) -> Result<Vec<String>> + Sync);

/// Grava de verdade ou só mede.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationMode {
    /// `COMMIT` quando a contagem cabe no teto.
    Apply,
    /// Executa e sempre desfaz: conta as linhas afetadas sem gravar.
    DryRun,
}

/// Desfecho de uma mutação que coube no teto.
#[derive(Debug, Clone)]
pub struct MutationRun {
    /// Linhas que o MySQL contou: casadas pelo `WHERE` no `UPDATE`, mesmo sem mudança, e 2
    /// por linha atualizada num `ON DUPLICATE KEY UPDATE`.
    pub affected_rows: u64,
    /// Primeiro `AUTO_INCREMENT` gerado por um `INSERT` gravado.
    pub last_insert_id: Option<u64>,
    /// `true` quando houve `COMMIT`.
    pub committed: bool,
    /// Duração do plano, da escrita e do fim da transação.
    pub execution_ms: u128,
    /// Alertas do preflight.
    pub plan_warnings: Vec<String>,
}

struct Executed {
    affected_rows: u64,
    last_insert_id: u64,
    plan_warnings: Vec<String>,
}

enum Interrupted {
    TimedOut,
    Failed(DbgateError),
}

impl MysqlPoolManager {
    /// Plano, escrita e teto de linhas numa transação própria, encerrada com `COMMIT` ou
    /// `ROLLBACK`.
    pub async fn execute_mutation(
        &self,
        config: &ConnectionConfig,
        decision: &MutationDecision,
        mode: MutationMode,
        preflight: Option<PlanCheck<'_>>,
    ) -> Result<MutationRun> {
        let managed = self.get_readonly_pool(config).await?;
        let timeout = Duration::from_millis(config.pool.query_timeout_ms);
        let mut conn = acquire_connection(&managed.pool, config).await?;
        let connection_id = fetch_connection_id(&mut conn, timeout, config).await?;
        let started = Instant::now();

        match run_transaction(&mut conn, config, decision, mode, preflight).await {
            Ok(run) => Ok(MutationRun {
                execution_ms: started.elapsed().as_millis(),
                ..run
            }),
            Err(Interrupted::Failed(err)) => Err(err),
            Err(Interrupted::TimedOut) => {
                // O `KILL QUERY` para a escrita em curso; a conexão descartada leva junto a
                // transação, que o servidor desfaz.
                conn.close_on_drop();
                drop(conn);
                kill_running_query(config, connection_id).await;
                Err(DbgateError::DatabaseTimeout {
                    timeout_ms: config.pool.query_timeout_ms,
                })
            }
        }
    }
}

async fn run_transaction(
    conn: &mut PoolConnection<MySql>,
    config: &ConnectionConfig,
    decision: &MutationDecision,
    mode: MutationMode,
    preflight: Option<PlanCheck<'_>>,
) -> std::result::Result<MutationRun, Interrupted> {
    let secret = config.password.expose_secret();
    let timeout = Duration::from_millis(config.pool.query_timeout_ms);
    let mut tx = conn
        .begin_with("START TRANSACTION READ WRITE")
        .await
        .map_err(|err| Interrupted::Failed(statement_error(err, secret)))?;

    let work = tokio::time::timeout(
        timeout,
        plan_and_execute(&mut tx, decision, preflight, secret),
    )
    .await;
    let executed = match work {
        Ok(Ok(executed)) => executed,
        Ok(Err(err)) => {
            if tx.rollback().await.is_err() {
                conn.close_on_drop();
            }
            return Err(Interrupted::Failed(err));
        }
        Err(_) => return Err(Interrupted::TimedOut),
    };

    let max_rows = decision.max_affected_rows;
    let over_ceiling = executed.affected_rows > max_rows;
    let committing = !over_ceiling && mode == MutationMode::Apply;
    let ended = if committing {
        tx.commit().await
    } else {
        tx.rollback().await
    };
    if let Err(err) = ended {
        // Descartar a conexão desfaz no servidor o que a transação ainda tiver aberto.
        conn.close_on_drop();
        if committing {
            return Err(Interrupted::Failed(DbgateError::DatabaseQueryError {
                details: format!(
                    "o `COMMIT` falhou ({}); confira na tabela se a escrita foi gravada",
                    statement_error(err, secret)
                ),
            }));
        }
    }
    if over_ceiling {
        return Err(Interrupted::Failed(DbgateError::BlockedAffectedRows {
            reason: format!(
                "a mutação passou de {max_rows} linhas afetadas (o MySQL contou {}) e foi desfeita com `ROLLBACK`; nada foi gravado.",
                executed.affected_rows
            ),
            max_rows,
        }));
    }

    let generated_id =
        committing && decision.category == StatementCategory::Insert && executed.last_insert_id > 0;
    Ok(MutationRun {
        affected_rows: executed.affected_rows,
        last_insert_id: generated_id.then_some(executed.last_insert_id),
        committed: committing,
        execution_ms: 0,
        plan_warnings: executed.plan_warnings,
    })
}

async fn plan_and_execute(
    tx: &mut Transaction<'_, MySql>,
    decision: &MutationDecision,
    preflight: Option<PlanCheck<'_>>,
    secret: &str,
) -> Result<Executed> {
    let mut plan_warnings = Vec::new();
    if let Some(check) = preflight {
        plan_warnings = check(read_plan(tx, &decision.effective_sql, secret).await)?;
    }
    let done = sqlx::query(sqlx::AssertSqlSafe(decision.effective_sql.as_str()))
        .execute(&mut **tx)
        .await
        .map_err(|err| statement_error(err, secret))?;
    Ok(Executed {
        affected_rows: done.rows_affected(),
        last_insert_id: done.last_insert_id(),
        plan_warnings,
    })
}

async fn read_plan(
    conn: &mut MySqlConnection,
    sql: &str,
    secret: &str,
) -> std::result::Result<Value, String> {
    let explain = format!("EXPLAIN FORMAT=JSON {sql}");
    let row = sqlx::query(sqlx::AssertSqlSafe(explain))
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| statement_error(err, secret).to_string())?;
    let Some(row) = row else {
        return plan_from_cell(None);
    };
    let columns = extract_columns(&row);
    let cells = decode_row(&row, columns.len(), BinaryColumns::TextWhenUtf8)
        .map_err(|err| statement_error(err, secret).to_string())?;
    plan_from_cell(cells.first())
}

/// Erro do servidor passa pelo filtro que omite valores de linha; o resto, pelo mapa geral.
fn statement_error(err: sqlx::Error, secret: &str) -> DbgateError {
    match err {
        sqlx::Error::Database(db_error) => DbgateError::DatabaseQueryError {
            details: server_error::describe(db_error.as_ref(), secret),
        },
        other => map_query_error(other, secret),
    }
}
