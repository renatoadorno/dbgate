//! Testes contra um MySQL real com `tests/fixtures/live_seed.sql` aplicado.
//! Rodam só com `cargo test --test mysql_live -- --ignored` e as variáveis `DBGATE_LIVE_*`.

use dbgate::core::context::ExecutionContext;
use dbgate::core::model::{
    BytePreview, CellValue, ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName,
    DbUser, Environment, Host, PoolConfig, SecretString, TlsMode,
};
use dbgate::db::diagnostics;
use dbgate::db::mysql::MysqlPoolManager;
use dbgate::security::QueryGuard;

fn env(name: &str) -> String {
    let Ok(value) = std::env::var(name) else {
        panic!("defina {name} para rodar os testes contra MySQL real");
    };
    value
}

fn live_config() -> ConnectionConfig {
    ConnectionConfig::from_draft(ConnectionDraft {
        alias: ConnectionAlias::parse("live").expect("alias válido"),
        display_name: None,
        description: None,
        environment: Environment::Dev,
        host: Host::parse(env("DBGATE_LIVE_HOST")).expect("host válido"),
        port: env("DBGATE_LIVE_PORT").parse().expect("porta numérica"),
        user: DbUser::parse(env("DBGATE_LIVE_USER")).expect("usuário válido"),
        password: SecretString::new(env("DBGATE_LIVE_PASSWORD")),
        database: DatabaseName::parse(env("DBGATE_LIVE_DATABASE")).expect("banco válido"),
        charset: None,
        tls_mode: Some(TlsMode::Preferred),
        ca_cert_path: None,
        pool: PoolConfig::default(),
    })
}

#[tokio::test]
#[ignore = "requer MySQL real: DBGATE_LIVE_HOST, _PORT, _USER, _PASSWORD e _DATABASE"]
async fn diagnostics_report_real_server_state() {
    let config = live_config();
    let report = diagnostics::test_connection(&config)
        .await
        .expect("o diagnóstico deveria passar no servidor real");

    assert!(
        report.server_version.starts_with("8."),
        "versão inesperada: {}",
        report.server_version
    );
    assert_eq!(report.current_user, "ro@%");
    assert_eq!(report.active_database.as_deref(), Some("app"));
    assert_eq!(
        report.grants,
        [
            "GRANT USAGE ON *.* TO `ro`@`%`",
            "GRANT SELECT ON `app`.* TO `ro`@`%`"
        ]
    );
    assert!(report.tls_active, "o MySQL 8 negocia TLS com `preferred`");
    assert!(report.performance_schema_enabled);
    assert!(!report.sys_schema_accessible, "o usuário `ro` não lê `sys`");

    let mut sys_warning = None;
    for warning in &report.warnings {
        if warning.starts_with("Schema `sys` inacessível (") {
            sys_warning = Some(warning.as_str());
        }
    }
    let Some(sys_warning) = sys_warning else {
        panic!(
            "faltou o aviso de `sys` com o motivo: {:?}",
            report.warnings
        );
    };
    assert!(
        sys_warning.contains("denied"),
        "o aviso deveria trazer o motivo do servidor: {sys_warning}"
    );
}

#[tokio::test]
#[ignore = "requer MySQL real: DBGATE_LIVE_HOST, _PORT, _USER, _PASSWORD e _DATABASE"]
async fn readonly_execution_decodes_real_column_types() {
    let config = live_config();
    let decision = QueryGuard::validate_readonly(
        "SELECT * FROM samples ORDER BY id",
        &config.security,
        &ExecutionContext::cli(),
        None,
    )
    .expect("o guard deveria aprovar a leitura");

    let manager = MysqlPoolManager::new();
    let result = manager.execute_readonly(&config, &decision).await;
    manager.close_all().await;
    let result = result.expect("a leitura deveria rodar no servidor real");

    assert_eq!(result.row_count, 2);
    assert_eq!(
        result.rows[0],
        [
            CellValue::Int(1),
            CellValue::String("ação".to_string()),
            CellValue::Decimal("12.50".to_string()),
            CellValue::String("2026-01-02".to_string()),
            CellValue::Json(serde_json::json!({"a": 1})),
            CellValue::Bytes(BytePreview::from_slice(&[0x00, 0xff, 0x10])),
            CellValue::Null,
            CellValue::Bool(true),
        ]
    );
    assert_eq!(
        result.rows[1][1],
        CellValue::String("barra \\ invertida".to_string())
    );
}

#[tokio::test]
#[ignore = "requer MySQL real: DBGATE_LIVE_HOST, _PORT, _USER, _PASSWORD e _DATABASE"]
async fn column_metadata_keeps_original_name_behind_alias() {
    let config = live_config();
    let decision = QueryGuard::validate_readonly(
        "SELECT label AS l, UPPER(label) AS u FROM samples ORDER BY id LIMIT 1",
        &config.security,
        &ExecutionContext::cli(),
        None,
    )
    .expect("o guard deveria aprovar a leitura");

    let manager = MysqlPoolManager::new();
    let result = manager.execute_readonly(&config, &decision).await;
    manager.close_all().await;
    let result = result.expect("a leitura deveria rodar no servidor real");

    assert_eq!(result.columns[0].name, "l");
    assert_eq!(result.columns[0].origin.as_deref(), Some("label"));
    assert_eq!(result.columns[1].name, "u");
    assert_eq!(
        result.columns[1].origin, None,
        "expressão não tem coluna de origem"
    );
}
