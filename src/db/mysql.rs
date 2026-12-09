//! Pool lazy MySQL com sessão `READ ONLY`, streaming limitado e `KILL QUERY` em timeout.

mod admin;
mod mutation;

pub use admin::{AdminCommand, AdminMessage, AdminRun, execute_admin};
pub use mutation::{MutationMode, MutationRun, PlanCheck};

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use futures_util::TryStreamExt;
use sqlx::mysql::{
    MySqlConnectOptions, MySqlConnection, MySqlDatabaseError, MySqlPool, MySqlPoolOptions,
    MySqlSslMode,
};
use sqlx::pool::PoolConnection;
use sqlx::{Connection, Executor, MySql};
use tokio::sync::RwLock;

use crate::core::error::{DbgateError, Result};
use crate::core::model::{CellValue, ColumnMeta, ConnectionConfig, QueryResultSet, TlsMode};
use crate::db::catalog::CatalogQuery;
use crate::db::decode::{BinaryColumns, decode_row, extract_columns};
use crate::db::server_error;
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
    fingerprint: u64,
}

/// Resume tudo o que o pool usa para conectar: um `conn edit` com o `dbgate mcp` aberto troca
/// o pool em vez de seguir no servidor, usuário ou senha antigos.
fn pool_fingerprint(config: &ConnectionConfig) -> u64 {
    let mut hasher = DefaultHasher::new();
    config.host.as_str().hash(&mut hasher);
    config.port.hash(&mut hasher);
    config.user.as_str().hash(&mut hasher);
    config.password.expose_secret().hash(&mut hasher);
    config.database.as_str().hash(&mut hasher);
    config.charset.hash(&mut hasher);
    config.tls_mode.hash(&mut hasher);
    config.ca_cert_path.hash(&mut hasher);
    config.pool.hash(&mut hasher);
    hasher.finish()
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
        let run = self
            .run(config, Statement::Guarded(&decision.effective_sql))
            .await
            .map_err(ExecFailure::into_error)?;
        Ok(run.into_result_set(
            config,
            decision.effective_sql.clone(),
            decision.limit_applied,
            decision.warnings.clone(),
        ))
    }

    /// Plano em JSON do SQL que o Query Guard aprovou; o `EXPLAIN` não executa a consulta.
    pub async fn explain_json(
        &self,
        config: &ConnectionConfig,
        effective_sql: &str,
    ) -> Result<serde_json::Value> {
        let sql = format!("EXPLAIN FORMAT=JSON {effective_sql}");
        let run = self
            .run(config, Statement::Guarded(&sql))
            .await
            .map_err(ExecFailure::into_error)?;
        let cell = run.rows.rows.first().and_then(|row| row.first());
        plan_from_cell(cell).map_err(|details| DbgateError::DatabaseQueryError { details })
    }

    /// Executa uma consulta fixa do dbgate ao catálogo, na mesma sessão `READ ONLY`.
    pub async fn fetch_catalog(
        &self,
        config: &ConnectionConfig,
        query: &CatalogQuery,
    ) -> Result<QueryResultSet> {
        let run = self
            .run(config, Statement::Catalog(query))
            .await
            .map_err(ExecFailure::into_error)?;
        Ok(run.into_result_set(config, query.sql().to_string(), None, Vec::new()))
    }

    /// Tenta as fontes em ordem (ex.: MySQL 8.0, depois 5.7): erro do servidor, como tabela
    /// ausente ou falta de privilégio, passa para a próxima; rede e timeout encerram.
    pub async fn fetch_first_available(
        &self,
        config: &ConnectionConfig,
        sources: &[CatalogQuery],
    ) -> Result<QueryResultSet> {
        let mut failures = Vec::with_capacity(sources.len());
        for source in sources {
            match self.run(config, Statement::Catalog(source)).await {
                Ok(run) => {
                    return Ok(run.into_result_set(
                        config,
                        source.sql().to_string(),
                        None,
                        Vec::new(),
                    ));
                }
                Err(ExecFailure::Server(details)) => failures.push(details),
                Err(ExecFailure::Fatal(err)) => return Err(err),
            }
        }
        Err(DbgateError::SourceUnavailable {
            details: failures.join(" | "),
        })
    }

    async fn run(
        &self,
        config: &ConnectionConfig,
        statement: Statement<'_>,
    ) -> std::result::Result<CompletedRun, ExecFailure> {
        let managed = self
            .get_readonly_pool(config)
            .await
            .map_err(ExecFailure::Fatal)?;
        let timeout = Duration::from_millis(config.pool.query_timeout_ms);
        let max_rows = usize::try_from(config.security.max_rows).unwrap_or(usize::MAX);
        let started = Instant::now();

        let mut conn = acquire_connection(&managed.pool, config)
            .await
            .map_err(ExecFailure::Fatal)?;
        let connection_id = fetch_connection_id(&mut conn, timeout, config)
            .await
            .map_err(ExecFailure::Fatal)?;
        let rows =
            run_timed_stream(conn, config, connection_id, statement, timeout, max_rows).await?;

        Ok(CompletedRun {
            rows,
            execution_ms: started.elapsed().as_millis(),
            max_exec_time_unsupported: managed.max_exec_time_unsupported.load(Ordering::Relaxed),
            max_rows,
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
        let fingerprint = pool_fingerprint(config);

        {
            let guard = self.pools.read().await;
            if let Some(managed) = guard.get(&cache_key)
                && managed.fingerprint == fingerprint
            {
                return Ok(managed.clone());
            }
        }

        let mut guard = self.pools.write().await;
        if let Some(managed) = guard.get(&cache_key)
            && managed.fingerprint == fingerprint
        {
            return Ok(managed.clone());
        }
        let managed = create_readonly_pool(config, fingerprint);
        let replaced = guard.insert(cache_key, managed.clone());
        drop(guard);

        // Fecha em segundo plano: `close` espera as consultas em curso no pool antigo.
        if let Some(stale) = replaced {
            tokio::spawn(async move { stale.pool.close().await });
        }
        Ok(managed)
    }
}

fn create_readonly_pool(config: &ConnectionConfig, fingerprint: u64) -> ManagedPool {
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
                // Desde o 8.0.32 o `EXPLAIN` sem `FORMAT` segue `explain_format`, e a árvore ou o
                // JSON citam valores de linhas. Servidor sem a variável já usa o tradicional.
                match conn
                    .execute("SET SESSION explain_format = TRADITIONAL")
                    .await
                {
                    Ok(_) => {}
                    Err(err) if is_unknown_system_variable(&err) => {}
                    Err(err) => return Err(err),
                }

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
        fingerprint,
    }
}

/// Plano do `EXPLAIN FORMAT=JSON`, que chega como JSON ou texto conforme a versão.
fn plan_from_cell(cell: Option<&CellValue>) -> std::result::Result<serde_json::Value, String> {
    let Some(cell) = cell else {
        return Err("o `EXPLAIN` não devolveu plano".to_string());
    };
    match cell {
        CellValue::Json(plan) => Ok(plan.clone()),
        CellValue::String(text) => {
            serde_json::from_str(text).map_err(|err| format!("plano em JSON ilegível: {err}"))
        }
        CellValue::Null
        | CellValue::Bool(_)
        | CellValue::Int(_)
        | CellValue::Uint(_)
        | CellValue::Float(_)
        | CellValue::Decimal(_)
        | CellValue::Bytes(_) => {
            Err("o `EXPLAIN` devolveu o plano num tipo inesperado".to_string())
        }
    }
}

fn is_unknown_system_variable(err: &sqlx::Error) -> bool {
    const ER_UNKNOWN_SYSTEM_VARIABLE: u16 = 1193;
    let sqlx::Error::Database(db_error) = err else {
        return false;
    };
    db_error
        .try_downcast_ref::<MySqlDatabaseError>()
        .is_some_and(|mysql| mysql.number() == ER_UNKNOWN_SYSTEM_VARIABLE)
}

#[derive(Clone, Copy)]
enum Statement<'a> {
    Guarded(&'a str),
    Catalog(&'a CatalogQuery),
}

/// `Server` separa a recusa do MySQL (fonte ausente, sem privilégio) das falhas que
/// encerram a operação, para o fallback entre fontes.
enum ExecFailure {
    Server(String),
    Fatal(DbgateError),
}

impl ExecFailure {
    fn into_error(self) -> DbgateError {
        match self {
            Self::Server(details) => DbgateError::DatabaseQueryError { details },
            Self::Fatal(err) => err,
        }
    }
}

struct BoundedRows {
    columns: Vec<ColumnMeta>,
    rows: Vec<Vec<CellValue>>,
    truncated: bool,
}

struct CompletedRun {
    rows: BoundedRows,
    execution_ms: u128,
    max_exec_time_unsupported: bool,
    max_rows: usize,
}

impl CompletedRun {
    fn into_result_set(
        self,
        config: &ConnectionConfig,
        executed_sql: String,
        limit_applied: Option<u64>,
        warnings: Vec<String>,
    ) -> QueryResultSet {
        let warnings = collect_execution_warnings(
            warnings,
            self.max_exec_time_unsupported,
            self.rows.truncated,
            self.max_rows,
        );
        QueryResultSet {
            connection: config.alias.to_string(),
            row_count: self.rows.rows.len(),
            columns: self.rows.columns,
            rows: self.rows.rows,
            execution_ms: self.execution_ms,
            executed_sql,
            limit_applied,
            warnings,
        }
    }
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
    statement: Statement<'_>,
    timeout: Duration,
    max_rows: usize,
) -> std::result::Result<BoundedRows, ExecFailure> {
    let outcome =
        tokio::time::timeout(timeout, fetch_bounded_rows(&mut conn, statement, max_rows)).await;

    match outcome {
        Ok(Ok(data)) => Ok(data),
        Ok(Err(sqlx::Error::Database(err))) => Err(ExecFailure::Server(server_error::describe(
            err.as_ref(),
            config.password.expose_secret(),
        ))),
        Ok(Err(err)) => Err(ExecFailure::Fatal(map_query_error(
            err,
            config.password.expose_secret(),
        ))),
        Err(_) => {
            drop(conn);
            kill_running_query(config, connection_id).await;
            Err(ExecFailure::Fatal(DbgateError::DatabaseTimeout {
                timeout_ms: config.pool.query_timeout_ms,
            }))
        }
    }
}

async fn fetch_bounded_rows(
    conn: &mut PoolConnection<MySql>,
    statement: Statement<'_>,
    max_rows: usize,
) -> std::result::Result<BoundedRows, sqlx::Error> {
    let (query, binary) = match statement {
        Statement::Guarded(effective_sql) => (
            sqlx::query(sqlx::AssertSqlSafe(effective_sql)),
            BinaryColumns::Preview,
        ),
        Statement::Catalog(catalog) => (catalog.to_query(), BinaryColumns::TextWhenUtf8),
    };
    let mut stream = query.fetch(&mut **conn);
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
        rows.push(decode_row(&row, columns.len(), binary)?);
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
    base: Vec<String>,
    max_exec_time_unsupported: bool,
    truncated: bool,
    max_rows: usize,
) -> Vec<String> {
    let mut warnings = base;

    if max_exec_time_unsupported {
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

/// Erro do servidor passa pelo filtro que omite valores de linha; o resto, pelo mapa geral.
fn statement_error(err: sqlx::Error, secret: &str) -> DbgateError {
    match err {
        sqlx::Error::Database(db_error) => DbgateError::DatabaseQueryError {
            details: server_error::describe(db_error.as_ref(), secret),
        },
        other => map_query_error(other, secret),
    }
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
