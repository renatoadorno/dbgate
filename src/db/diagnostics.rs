//! Diagnóstico de conectividade, TLS negociado, privilégios e recursos de monitoramento MySQL.

use std::time::{Duration, Instant};

use sqlx::mysql::MySqlConnection;
use sqlx::{Connection, Row};

use crate::core::error::{DbgateError, Result};
use crate::core::model::{ConnectionConfig, ConnectionTestReport, Environment, TlsMode};
use crate::db::mysql::{build_connect_options, sanitize_error};

/// Testa conectividade real, TLS efetivo, privilégios do usuário e disponibilidade de `performance_schema`/`sys`.
pub async fn test_connection(config: &ConnectionConfig) -> Result<ConnectionTestReport> {
    let query_timeout = Duration::from_millis(config.pool.query_timeout_ms);
    let started = Instant::now();
    let mut conn = open_diagnostic_connection(config).await?;

    let metadata = fetch_server_metadata(&mut conn, query_timeout, config).await?;
    let latency_ms = started.elapsed().as_millis();
    let tls_cipher = fetch_tls_cipher(&mut conn, query_timeout).await;
    let tls_active = tls_cipher.is_some();
    let grants_result = fetch_current_grants(&mut conn, query_timeout).await;
    let performance_schema_enabled = check_performance_schema(&mut conn, query_timeout).await;
    let sys_schema_accessible = check_sys_schema(&mut conn, query_timeout).await;
    let _ = conn.close().await;

    let mut warnings = Vec::new();
    append_tls_warnings(config, tls_active, &mut warnings);
    let grants = append_grant_warnings(grants_result, &mut warnings);
    append_monitoring_warnings(
        performance_schema_enabled,
        sys_schema_accessible,
        &mut warnings,
    );

    Ok(ConnectionTestReport {
        alias: config.alias.to_string(),
        host: config.host.as_str().to_string(),
        port: config.port,
        database: config.database.as_str().to_string(),
        tls_mode: config.tls_mode,
        tls_active,
        tls_cipher,
        latency_ms,
        server_version: metadata.version,
        current_user: metadata.current_user,
        active_database: metadata.active_database,
        grants,
        performance_schema_enabled,
        sys_schema_accessible,
        warnings,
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

struct ServerMetadata {
    version: String,
    current_user: String,
    active_database: Option<String>,
}

async fn fetch_server_metadata(
    conn: &mut MySqlConnection,
    timeout: Duration,
    config: &ConnectionConfig,
) -> Result<ServerMetadata> {
    let row = tokio::time::timeout(
        timeout,
        sqlx::query(
            "SELECT VERSION() AS version, CURRENT_USER() AS current_user_name, DATABASE() AS active_db",
        )
        .fetch_one(conn),
    )
    .await
    .map_err(|_| DbgateError::DatabaseTimeout {
        timeout_ms: config.pool.query_timeout_ms,
    })?
    .map_err(|err| DbgateError::DatabaseQueryError {
        details: sanitize_error(&err.to_string(), config.password.expose_secret()),
    })?;

    Ok(ServerMetadata {
        version: row.try_get("version").unwrap_or_default(),
        current_user: row.try_get("current_user_name").unwrap_or_default(),
        active_database: row.try_get("active_db").ok().flatten(),
    })
}

async fn fetch_tls_cipher(conn: &mut MySqlConnection, timeout: Duration) -> Option<String> {
    let outcome = tokio::time::timeout(
        timeout,
        sqlx::query("SHOW SESSION STATUS LIKE 'Ssl_cipher'").fetch_optional(conn),
    )
    .await;

    let Ok(Ok(Some(row))) = outcome else {
        return None;
    };

    let cipher: String = row.try_get(1).unwrap_or_default();
    let cipher = cipher.trim().to_string();
    if cipher.is_empty() {
        None
    } else {
        Some(cipher)
    }
}

async fn fetch_current_grants(
    conn: &mut MySqlConnection,
    timeout: Duration,
) -> std::result::Result<Vec<String>, String> {
    let outcome = tokio::time::timeout(
        timeout,
        sqlx::query("SHOW GRANTS FOR CURRENT_USER()").fetch_all(conn),
    )
    .await;

    let Ok(rows_result) = outcome else {
        return Err("tempo limite excedido ao consultar `SHOW GRANTS`".to_string());
    };

    let rows = match rows_result {
        Ok(rows) => rows,
        Err(err) => return Err(err.to_string()),
    };

    let mut grants = Vec::with_capacity(rows.len());
    for row in rows {
        if let Ok(text) = row.try_get::<String, _>(0) {
            grants.push(text);
        }
    }
    Ok(grants)
}

async fn check_performance_schema(conn: &mut MySqlConnection, timeout: Duration) -> bool {
    let outcome = tokio::time::timeout(
        timeout,
        sqlx::query("SHOW VARIABLES LIKE 'performance_schema'").fetch_optional(conn),
    )
    .await;

    let Ok(Ok(Some(row))) = outcome else {
        return false;
    };

    let value: String = row.try_get(1).unwrap_or_default();
    value.eq_ignore_ascii_case("ON") || value == "1"
}

async fn check_sys_schema(conn: &mut MySqlConnection, timeout: Duration) -> bool {
    let outcome = tokio::time::timeout(
        timeout,
        sqlx::query("SELECT 1 FROM sys.statement_analysis LIMIT 1").fetch_optional(conn),
    )
    .await;

    match outcome {
        Ok(Ok(_)) => true,
        Ok(Err(_)) | Err(_) => false,
    }
}

fn append_tls_warnings(config: &ConnectionConfig, tls_active: bool, warnings: &mut Vec<String>) {
    if config.environment == Environment::Prod && config.tls_mode == TlsMode::Disabled {
        warnings.push(
            "TLS está desabilitado em uma conexão marcada como produção (prod); recomenda-se usar `required` ou `verify-identity`."
                .to_string(),
        );
    } else if !tls_active && config.tls_mode != TlsMode::Disabled {
        warnings.push(
            "A sessão foi estabelecida sem criptografia TLS (`Ssl_cipher` vazio); considere alterar o modo TLS para `required`."
                .to_string(),
        );
    }
}

fn append_grant_warnings(
    grants_result: std::result::Result<Vec<String>, String>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let grants = match grants_result {
        Ok(list) => list,
        Err(reason) => {
            warnings.push(format!(
                "Não foi possível consultar privilégios via `SHOW GRANTS`: {reason}."
            ));
            return Vec::new();
        }
    };

    if has_elevated_privileges(&grants) {
        warnings.push(
            "O usuário autenticado possui privilégios de escrita ou administração no MySQL; prefira uma conta somente leitura (menor privilégio)."
                .to_string(),
        );
    }

    grants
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

fn append_monitoring_warnings(
    performance_schema_enabled: bool,
    sys_schema_accessible: bool,
    warnings: &mut Vec<String>,
) {
    if !performance_schema_enabled {
        warnings.push(
            "`performance_schema` está desabilitado ou inacessível; recursos de monitoramento usarão fallback quando disponível."
                .to_string(),
        );
    }
    if !sys_schema_accessible {
        warnings.push(
            "Schema `sys` não está acessível para este usuário; consultas de queries lentas e índices não usados/redundantes podem exigir privilégios adicionais."
                .to_string(),
        );
    }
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
