//! Diagnóstico de conectividade, TLS negociado, privilégios e recursos de monitoramento MySQL.

use std::future::Future;
use std::time::{Duration, Instant};

use sqlx::mysql::{MySqlConnection, MySqlRow};
use sqlx::{ColumnIndex, Connection, Row, ValueRef};

use crate::core::error::{DbgateError, Result};
use crate::core::model::{ConnectionConfig, ConnectionTestReport, Environment, TlsMode};
use crate::db::mysql::{build_connect_options, sanitize_error};

/// Testa conectividade real, TLS efetivo, privilégios do usuário e disponibilidade de `performance_schema`/`sys`.
pub async fn test_connection(config: &ConnectionConfig) -> Result<ConnectionTestReport> {
    let started = Instant::now();
    let mut conn = open_diagnostic_connection(config).await?;
    let probes = run_probes(&mut conn, config, started).await;
    let closed = conn.close().await;
    let probes = probes?;

    let (grants, grant_warning) = split_grants(probes.grants);
    let candidates = [
        tls_warning(config, probes.tls_cipher.as_deref()),
        grant_warning,
        availability_warning(
            &probes.performance_schema,
            MonitoringSource::PerformanceSchema,
        ),
        availability_warning(&probes.sys_schema, MonitoringSource::SysSchema),
        close_warning(config, closed),
    ];
    let mut warnings = Vec::new();
    for candidate in candidates {
        let Some(warning) = candidate else {
            continue;
        };
        warnings.push(warning);
    }

    Ok(ConnectionTestReport {
        alias: config.alias.to_string(),
        host: config.host.as_str().to_string(),
        port: config.port,
        database: config.database.as_str().to_string(),
        tls_mode: config.tls_mode,
        tls_active: probes.tls_cipher.is_some(),
        tls_cipher: probes.tls_cipher,
        latency_ms: probes.latency_ms,
        server_version: probes.metadata.version,
        current_user: probes.metadata.current_user,
        active_database: probes.metadata.active_database,
        grants,
        performance_schema_enabled: probes.performance_schema.is_available(),
        sys_schema_accessible: probes.sys_schema.is_available(),
        warnings,
    })
}

struct ProbeResults {
    latency_ms: u128,
    metadata: ServerMetadata,
    tls_cipher: Option<String>,
    grants: Result<Vec<String>>,
    performance_schema: Availability,
    sys_schema: Availability,
}

struct ServerMetadata {
    version: String,
    current_user: String,
    active_database: Option<String>,
}

enum Availability {
    Available,
    Unavailable(String),
}

impl Availability {
    fn is_available(&self) -> bool {
        match self {
            Self::Available => true,
            Self::Unavailable(_) => false,
        }
    }
}

#[derive(Clone, Copy)]
enum MonitoringSource {
    PerformanceSchema,
    SysSchema,
}

/// A sonda de `sys` roda por último: um timeout nela deixa a conexão no meio da consulta.
async fn run_probes(
    conn: &mut MySqlConnection,
    config: &ConnectionConfig,
    started: Instant,
) -> Result<ProbeResults> {
    let metadata = fetch_server_metadata(conn, config).await?;
    let latency_ms = started.elapsed().as_millis();
    let tls_cipher = fetch_tls_cipher(conn, config).await?;
    let grants = fetch_current_grants(conn, config).await;
    let performance_schema = probe_performance_schema(conn, config).await?;
    let sys_schema = probe_sys_schema(conn, config).await?;

    Ok(ProbeResults {
        latency_ms,
        metadata,
        tls_cipher,
        grants,
        performance_schema,
        sys_schema,
    })
}

async fn open_diagnostic_connection(config: &ConnectionConfig) -> Result<MySqlConnection> {
    let options = build_connect_options(config);
    let connect_timeout = Duration::from_millis(config.pool.connect_timeout_ms);

    let connect_result =
        tokio::time::timeout(connect_timeout, MySqlConnection::connect_with(&options))
            .await
            .map_err(|_| DbgateError::DatabaseTimeout {
                timeout_ms: config.pool.connect_timeout_ms,
            })?;

    connect_result.map_err(|err| DbgateError::DatabaseConnectionFailed {
        details: sanitize_error(&err.to_string(), config.password.expose_secret()),
    })
}

async fn run_query<T>(
    config: &ConnectionConfig,
    query: impl Future<Output = std::result::Result<T, sqlx::Error>>,
) -> Result<T> {
    let timeout = Duration::from_millis(config.pool.query_timeout_ms);
    let Ok(outcome) = tokio::time::timeout(timeout, query).await else {
        return Err(DbgateError::DatabaseTimeout {
            timeout_ms: config.pool.query_timeout_ms,
        });
    };
    outcome.map_err(|err| query_error(config, &err))
}

fn query_error(config: &ConnectionConfig, err: &sqlx::Error) -> DbgateError {
    DbgateError::DatabaseQueryError {
        details: sanitize_error(&err.to_string(), config.password.expose_secret()),
    }
}

/// Algumas versões do MySQL devolvem colunas de `SHOW` como binário: tenta texto e depois bytes.
fn read_text<I>(row: &MySqlRow, index: I, config: &ConnectionConfig) -> Result<String>
where
    I: ColumnIndex<MySqlRow> + Copy,
{
    if let Ok(text) = row.try_get::<String, I>(index) {
        return Ok(text);
    }
    let bytes = row
        .try_get::<Vec<u8>, I>(index)
        .map_err(|err| query_error(config, &err))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_optional_text<I>(
    row: &MySqlRow,
    index: I,
    config: &ConnectionConfig,
) -> Result<Option<String>>
where
    I: ColumnIndex<MySqlRow> + Copy,
{
    let raw = row
        .try_get_raw(index)
        .map_err(|err| query_error(config, &err))?;
    if raw.is_null() {
        return Ok(None);
    }
    Ok(Some(read_text(row, index, config)?))
}

async fn fetch_server_metadata(
    conn: &mut MySqlConnection,
    config: &ConnectionConfig,
) -> Result<ServerMetadata> {
    let row = run_query(
        config,
        sqlx::query(
            "SELECT VERSION() AS version, CURRENT_USER() AS current_user_name, DATABASE() AS active_db",
        )
        .fetch_one(&mut *conn),
    )
    .await?;

    Ok(ServerMetadata {
        version: read_text(&row, "version", config)?,
        current_user: read_text(&row, "current_user_name", config)?,
        active_database: read_optional_text(&row, "active_db", config)?,
    })
}

async fn fetch_tls_cipher(
    conn: &mut MySqlConnection,
    config: &ConnectionConfig,
) -> Result<Option<String>> {
    let row = run_query(
        config,
        sqlx::query("SHOW SESSION STATUS LIKE 'Ssl_cipher'").fetch_optional(&mut *conn),
    )
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };

    let cipher = read_text(&row, 1, config)?;
    let cipher = cipher.trim();
    if cipher.is_empty() {
        return Ok(None);
    }
    Ok(Some(cipher.to_string()))
}

async fn fetch_current_grants(
    conn: &mut MySqlConnection,
    config: &ConnectionConfig,
) -> Result<Vec<String>> {
    let rows = run_query(
        config,
        sqlx::query("SHOW GRANTS FOR CURRENT_USER()").fetch_all(&mut *conn),
    )
    .await?;

    let mut grants = Vec::with_capacity(rows.len());
    for row in &rows {
        grants.push(read_text(row, 0, config)?);
    }
    Ok(grants)
}

async fn probe_performance_schema(
    conn: &mut MySqlConnection,
    config: &ConnectionConfig,
) -> Result<Availability> {
    let row = run_query(
        config,
        sqlx::query("SHOW VARIABLES LIKE 'performance_schema'").fetch_optional(&mut *conn),
    )
    .await?;
    let Some(row) = row else {
        return Ok(Availability::Unavailable(
            "o servidor não expõe a variável `performance_schema`".to_string(),
        ));
    };

    let value = read_text(&row, 1, config)?;
    if value.eq_ignore_ascii_case("ON") || value == "1" {
        return Ok(Availability::Available);
    }
    Ok(Availability::Unavailable(format!(
        "`performance_schema` = {value}"
    )))
}

/// Erro do servidor aqui significa schema ausente ou sem privilégio, não falha do diagnóstico.
async fn probe_sys_schema(
    conn: &mut MySqlConnection,
    config: &ConnectionConfig,
) -> Result<Availability> {
    let timeout = Duration::from_millis(config.pool.query_timeout_ms);
    let outcome = tokio::time::timeout(
        timeout,
        sqlx::query("SELECT 1 FROM sys.statement_analysis LIMIT 1").fetch_optional(&mut *conn),
    )
    .await;

    match outcome {
        Ok(Ok(_)) => Ok(Availability::Available),
        Ok(Err(sqlx::Error::Database(err))) => Ok(Availability::Unavailable(sanitize_error(
            err.message(),
            config.password.expose_secret(),
        ))),
        Ok(Err(err)) => Err(query_error(config, &err)),
        Err(_) => Ok(Availability::Unavailable(
            "tempo limite excedido ao consultar `sys.statement_analysis`".to_string(),
        )),
    }
}

fn tls_warning(config: &ConnectionConfig, tls_cipher: Option<&str>) -> Option<String> {
    if config.environment == Environment::Prod && config.tls_mode == TlsMode::Disabled {
        return Some(
            "TLS está desabilitado em uma conexão marcada como produção (prod); recomenda-se usar `required` ou `verify-identity`."
                .to_string(),
        );
    }
    if tls_cipher.is_none() && config.tls_mode != TlsMode::Disabled {
        return Some(
            "A sessão foi estabelecida sem criptografia TLS (`Ssl_cipher` vazio); considere alterar o modo TLS para `required`."
                .to_string(),
        );
    }
    None
}

fn split_grants(grants: Result<Vec<String>>) -> (Vec<String>, Option<String>) {
    match grants {
        Ok(list) => {
            let warning = if has_elevated_privileges(&list) {
                Some(
                    "O usuário autenticado possui privilégios de escrita ou administração no MySQL; prefira uma conta somente leitura (menor privilégio)."
                        .to_string(),
                )
            } else {
                None
            };
            (list, warning)
        }
        Err(err) => (
            Vec::new(),
            Some(format!(
                "Não foi possível consultar privilégios via `SHOW GRANTS`: {err}"
            )),
        ),
    }
}

fn has_elevated_privileges(grants: &[String]) -> bool {
    const ELEVATED_TOKENS: &[&str] = &[
        "ALL PRIVILEGES",
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "SUPER",
        "GRANT OPTION",
    ];

    for grant in grants {
        let upper = grant.to_ascii_uppercase();
        for token in ELEVATED_TOKENS {
            if upper.contains(token) {
                return true;
            }
        }
    }
    false
}

fn availability_warning(availability: &Availability, source: MonitoringSource) -> Option<String> {
    let Availability::Unavailable(reason) = availability else {
        return None;
    };
    let warning = match source {
        MonitoringSource::PerformanceSchema => format!(
            "`performance_schema` indisponível ({reason}); recursos de monitoramento usarão fallback quando disponível."
        ),
        MonitoringSource::SysSchema => format!(
            "Schema `sys` inacessível ({reason}); consultas de queries lentas e índices não usados/redundantes podem exigir privilégios adicionais."
        ),
    };
    Some(warning)
}

fn close_warning(
    config: &ConnectionConfig,
    closed: std::result::Result<(), sqlx::Error>,
) -> Option<String> {
    let Err(err) = closed else {
        return None;
    };
    Some(format!(
        "A conexão de diagnóstico não foi encerrada de forma limpa: {}",
        sanitize_error(&err.to_string(), config.password.expose_secret())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_elevated_privileges_in_grants() {
        let readonly = vec![
            "GRANT USAGE ON *.* TO `ro`@`%`".to_string(),
            "GRANT SELECT ON `app`.* TO `ro`@`%`".to_string(),
        ];
        assert!(!has_elevated_privileges(&readonly));

        let admin = vec!["GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost`".to_string()];
        assert!(has_elevated_privileges(&admin));

        let writer = vec!["GRANT SELECT, UPDATE ON `app`.* TO `svc`@`%`".to_string()];
        assert!(has_elevated_privileges(&writer));
    }
}
