//! Pool lazy MySQL com sessão `READ ONLY`, streaming limitado e `KILL QUERY` em timeout.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use futures_util::TryStreamExt;
use sqlx::mysql::{
    MySqlConnectOptions, MySqlConnection, MySqlPool, MySqlPoolOptions, MySqlSslMode,
};
use sqlx::pool::PoolConnection;
use sqlx::{Connection, Executor, MySql};
use tokio::sync::RwLock;

use crate::core::error::{DbgateError, Result};
use crate::core::model::{CellValue, ColumnMeta, ConnectionConfig, QueryResultSet, TlsMode};
use crate::db::decode::{decode_row, extract_columns};
use crate::security::GuardDecision;

const NORMALIZE_SQL_MODE_QUERY: &str = "SET SESSION sql_mode = TRIM(BOTH ',' FROM REPLACE(REPLACE(CONCAT(',', @@SESSION.sql_mode, ','), ',ANSI_QUOTES,', ','), ',NO_BACKSLASH_ESCAPES,', ','))";

/// Monta as opções de conexão do `sqlx` para MySQL a partir do modelo de domínio.
pub fn build_connect_options(config: &ConnectionConfig) -> MySqlConnectOptions {
    let ssl_mode = match config.tls_mode {
        TlsMode::Disabled => MySqlSslMode::Disabled,
        TlsMode::Preferred => MySqlSslMode::Preferred,
        TlsMode::Required => MySqlSslMode::Required,
        TlsMode::VerifyCa => MySqlSslMode::VerifyCa,
        TlsMode::VerifyIdentity => MySqlSslMode::VerifyIdentity,
    };

    let mut options = MySqlConnectOptions::new()
        .host(config.host.as_str())
        .port(config.port)
        .username(config.user.as_str())
        .password(config.password.expose_secret())
        .database(config.database.as_str())
        .charset(&config.charset)
        .ssl_mode(ssl_mode);

    if let Some(ca_path) = &config.ca_cert_path
        && !ca_path.trim().is_empty()
    {
        options = options.ssl_ca(ca_path);
    }

    options
}

#[derive(Clone)]
struct ManagedPool {
    pool: MySqlPool,
    max_exec_time_unsupported: Arc<AtomicBool>,
}

/// Gerenciador de pools MySQL sob demanda (lazy) em modo somente leitura.
#[derive(Default)]
pub struct MysqlPoolManager {
    pools: RwLock<HashMap<String, ManagedPool>>,
}

impl MysqlPoolManager {
    /// Cria um gerenciador sem conexões abertas antecipadamente.
    pub fn new() -> Self {
        Self::default()
    }

    /// Executa uma consulta aprovada pelo `QueryGuard` via streaming em sessão `READ ONLY`.
    pub async fn execute_readonly(
        &self,
        config: &ConnectionConfig,
        decision: &GuardDecision,
    ) -> Result<QueryResultSet> {
        let managed = self.get_readonly_pool(config).await?;
        let timeout = Duration::from_millis(config.pool.query_timeout_ms);
        let max_rows = usize::try_from(config.security.max_rows).unwrap_or(usize::MAX);
        let started = Instant::now();

        let mut conn = acquire_connection(&managed.pool, config).await?;
        let connection_id = fetch_connection_id(&mut conn, timeout, config).await?;
        let bounded = run_timed_stream(
            conn,
            config,
            connection_id,
            &decision.effective_sql,
            timeout,
            max_rows,
        )
        .await?;

        let execution_ms = started.elapsed().as_millis();
        let warnings = collect_execution_warnings(
            decision,
            &managed.max_exec_time_unsupported,
            bounded.truncated,
            max_rows,
        );
        let row_count = bounded.rows.len();

        Ok(QueryResultSet {
            connection: config.alias.to_string(),
            columns: bounded.columns,
            rows: bounded.rows,
            row_count,
            execution_ms,
            executed_sql: decision.effective_sql.clone(),
            limit_applied: decision.limit_applied,
            warnings,
        })
    }

    /// Fecha ordenadamente todos os pools abertos.
    pub async fn close_all(&self) {
        let mut pools = Vec::new();
        {
            let mut guard = self.pools.write().await;
            for (_, managed) in guard.drain() {
                pools.push(managed.pool);
            }
        }

        for pool in pools {
            pool.close().await;
        }
    }

    async fn get_readonly_pool(&self, config: &ConnectionConfig) -> Result<ManagedPool> {
        let cache_key = format!("{}:ro", config.alias);

        {
            let guard = self.pools.read().await;
            if let Some(managed) = guard.get(&cache_key) {
                return Ok(managed.clone());
            }
        }

        let managed = create_readonly_pool(config);
        let mut guard = self.pools.write().await;
        let entry = guard.entry(cache_key).or_insert_with(|| managed.clone());
        Ok(entry.clone())
    }
}

fn create_readonly_pool(config: &ConnectionConfig) -> ManagedPool {
    let options = build_connect_options(config);
    let connect_timeout = Duration::from_millis(config.pool.connect_timeout_ms);
    let idle_timeout = Duration::from_millis(config.pool.idle_timeout_ms);
    let query_timeout_ms = config.pool.query_timeout_ms;
    let max_exec_time_unsupported = Arc::new(AtomicBool::new(false));
    let flag_for_hook = Arc::clone(&max_exec_time_unsupported);

    let pool = MySqlPoolOptions::new()
        .max_connections(config.pool.max_connections)
        .acquire_timeout(connect_timeout)
        .idle_timeout(Some(idle_timeout))
        .after_connect(move |conn, _meta| {
            let unsupported_flag = Arc::clone(&flag_for_hook);
            Box::pin(async move {
                conn.execute("SET SESSION TRANSACTION READ ONLY").await?;
                // Alinha interpretação de `\` e `"` com o scanner do Query Guard (sem ANSI_QUOTES/NO_BACKSLASH_ESCAPES).
                conn.execute(NORMALIZE_SQL_MODE_QUERY).await?;

                let result = sqlx::query("SET SESSION max_execution_time = ?")
                    .bind(query_timeout_ms)
                    .execute(&mut *conn)
                    .await;
                if result.is_err() {
                    unsupported_flag.store(true, Ordering::Relaxed);
                }
                Ok(())
            })
        })
        .connect_lazy_with(options);

    ManagedPool {
        pool,
        max_exec_time_unsupported,
    }
}

struct BoundedRows {
    columns: Vec<ColumnMeta>,
    rows: Vec<Vec<CellValue>>,
    truncated: bool,
}

async fn acquire_connection(
    pool: &MySqlPool,
    config: &ConnectionConfig,
) -> Result<PoolConnection<MySql>> {
    pool.acquire()
        .await
        .map_err(|err| map_query_error(err, config.password.expose_secret()))
}

async fn fetch_connection_id(
    conn: &mut PoolConnection<MySql>,
    timeout: Duration,
    config: &ConnectionConfig,
) -> Result<u64> {
    let outcome = tokio::time::timeout(
        timeout,
        sqlx::query_scalar::<_, u64>("SELECT CONNECTION_ID()").fetch_one(&mut **conn),
    )
    .await;

    match outcome {
        Ok(Ok(id)) => Ok(id),
        Ok(Err(err)) => Err(map_query_error(err, config.password.expose_secret())),
        Err(_) => Err(DbgateError::DatabaseTimeout {
            timeout_ms: config.pool.query_timeout_ms,
        }),
    }
}

async fn run_timed_stream(
    mut conn: PoolConnection<MySql>,
    config: &ConnectionConfig,
    connection_id: u64,
    effective_sql: &str,
    timeout: Duration,
    max_rows: usize,
) -> Result<BoundedRows> {
    let outcome = tokio::time::timeout(
        timeout,
        fetch_bounded_rows(&mut conn, effective_sql, max_rows),
    )
    .await;

    match outcome {
        Ok(Ok(data)) => Ok(data),
        Ok(Err(err)) => Err(map_query_error(err, config.password.expose_secret())),
        Err(_) => {
            drop(conn);
            kill_running_query(config, connection_id).await;
            Err(DbgateError::DatabaseTimeout {
                timeout_ms: config.pool.query_timeout_ms,
            })
        }
    }
}

async fn fetch_bounded_rows(
    conn: &mut PoolConnection<MySql>,
    effective_sql: &str,
    max_rows: usize,
) -> std::result::Result<BoundedRows, sqlx::Error> {
    let mut stream = sqlx::query(sqlx::AssertSqlSafe(effective_sql)).fetch(&mut **conn);
    let mut columns = Vec::new();
    let mut rows = Vec::new();
    let mut truncated = false;

    while let Some(row) = stream.try_next().await? {
        if columns.is_empty() {
            columns = extract_columns(&row);
        }
        if rows.len() >= max_rows {
            truncated = true;
            break;
        }
        rows.push(decode_row(&row, columns.len())?);
    }

    Ok(BoundedRows {
        columns,
        rows,
        truncated,
    })
}

async fn kill_running_query(config: &ConnectionConfig, connection_id: u64) {
    const KILL_TIMEOUT_MS: u64 = 3_000;
    let options = build_connect_options(config);
    let timeout = Duration::from_millis(KILL_TIMEOUT_MS);

    let Ok(Ok(mut killer)) =
        tokio::time::timeout(timeout, MySqlConnection::connect_with(&options)).await
    else {
        return;
    };

    let sql = format!("KILL QUERY {connection_id}");
    let _ = tokio::time::timeout(
        timeout,
        sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&mut killer),
    )
    .await;
    let _ = killer.close().await;
}

fn collect_execution_warnings(
    decision: &GuardDecision,
    max_exec_time_unsupported: &AtomicBool,
    truncated: bool,
    max_rows: usize,
) -> Vec<String> {
    let mut warnings = decision.warnings.clone();

    if max_exec_time_unsupported.load(Ordering::Relaxed) {
        warnings.push(
            "O servidor não aceitou `SET SESSION max_execution_time`; apenas o timeout do cliente com `KILL QUERY` está ativo."
                .to_string(),
        );
    }

    if truncated {
        warnings.push(format!(
            "Streaming interrompido defensivamente no limite de {max_rows} linhas pela política da conexão."
        ));
    }

    warnings
}

/// Remove qualquer ocorrência literal da senha em mensagens de erro vindas do driver.
pub fn sanitize_error(message: &str, secret: &str) -> String {
    if secret.is_empty() {
        return message.to_string();
    }
    message.replace(secret, "[REDACTED]")
}

fn map_query_error(err: sqlx::Error, secret: &str) -> DbgateError {
    let details = sanitize_error(&err.to_string(), secret);
    let is_connection_issue = match err {
        sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::Io(_)
        | sqlx::Error::Tls(_) => true,
        sqlx::Error::Configuration(_)
        | sqlx::Error::Database(_)
        | sqlx::Error::Protocol(_)
        | sqlx::Error::RowNotFound
        | sqlx::Error::TypeNotFound { .. }
        | sqlx::Error::ColumnIndexOutOfBounds { .. }
        | sqlx::Error::ColumnNotFound(_)
        | sqlx::Error::ColumnDecode { .. }
        | sqlx::Error::Decode(_)
        | sqlx::Error::AnyDriverError(_)
        | sqlx::Error::WorkerCrashed
        | sqlx::Error::Migrate(_)
        | sqlx::Error::InvalidArgument(_)
        | sqlx::Error::BeginFailed
        | sqlx::Error::InvalidSavePointStatement
        | sqlx::Error::Encode(_) => false,
        // `sqlx::Error` é `#[non_exhaustive]` na crate externa.
        _ => false,
    };

    if is_connection_issue {
        DbgateError::DatabaseConnectionFailed { details }
    } else {
        DbgateError::DatabaseQueryError { details }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_error_redacts_secret_occurrences() {
        let message = "Access denied using password 'my-secret-pass' on host";
        let sanitized = sanitize_error(message, "my-secret-pass");
        assert!(!sanitized.contains("my-secret-pass"));
        assert!(sanitized.contains("[REDACTED]"));
    }

    #[test]
    fn sanitize_error_keeps_message_when_secret_empty() {
        let message = "Connection refused";
        assert_eq!(sanitize_error(message, ""), message);
    }
}
