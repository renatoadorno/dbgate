//! Testes contra um MySQL real com `tests/fixtures/live_seed.sql` aplicado.
//! Rodam só com `cargo test --test mysql_live -- --ignored` e as variáveis `DBGATE_LIVE_*`.

use dbgate::core::context::ExecutionContext;
use dbgate::core::error::ErrorCode;
use dbgate::core::model::{
    BytePreview, CellValue, ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName,
    DbUser, Environment, Host, PoolConfig, SecretString, TlsMode,
};
use dbgate::db::catalog::CatalogQuery;
use dbgate::db::diagnostics;
use dbgate::db::mysql::MysqlPoolManager;
use dbgate::output::redaction::SessionHasher;
use dbgate::output::spill::{CacheLimits, ResultCache};
use dbgate::output::{ChunkRequest, OutputEngine, read_chunk};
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

#[tokio::test]
#[ignore = "requer MySQL real: DBGATE_LIVE_HOST, _PORT, _USER, _PASSWORD e _DATABASE"]
async fn catalog_binds_parameters_and_falls_back_between_sources() {
    let config = live_config();
    let manager = MysqlPoolManager::new();
    let hostile = CatalogQuery::new(
        "SELECT TABLE_NAME AS table_name FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?",
    )
    .bind_text("samples' OR '1'='1");
    let exact = CatalogQuery::new(
        "SELECT TABLE_NAME AS table_name FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?",
    )
    .bind_text("samples");
    let missing = CatalogQuery::new("SELECT 1 FROM performance_schema.no_such_table");

    let injected = manager.fetch_catalog(&config, &hostile).await;
    let fallback = manager
        .fetch_first_available(&config, &[missing.clone(), exact])
        .await;
    let exhausted = manager
        .fetch_first_available(&config, std::slice::from_ref(&missing))
        .await;
    manager.close_all().await;

    assert_eq!(injected.expect("catálogo").row_count, 0);
    assert_eq!(
        fallback.expect("a segunda fonte responde").rows,
        [[CellValue::String("samples".to_string())]]
    );
    let err = exhausted.expect_err("nenhuma fonte disponível");
    assert_eq!(err.code(), ErrorCode::SourceUnavailable);
    assert!(err.to_string().contains("no_such_table"), "{err}");
}

#[tokio::test]
#[ignore = "requer MySQL real: DBGATE_LIVE_HOST, _PORT, _USER, _PASSWORD e _DATABASE"]
async fn real_rows_flow_through_output_engine_and_cache() {
    let config = live_config();
    let decision = QueryGuard::validate_readonly(
        "SELECT id, label AS p, amount, payload, `raw`, maybe FROM samples ORDER BY id",
        &config.security,
        &ExecutionContext::cli(),
        None,
    )
    .expect("o guard deveria aprovar a leitura");
    let manager = MysqlPoolManager::new();
    let result = manager.execute_readonly(&config, &decision).await;
    manager.close_all().await;
    let result = result.expect("a leitura deveria rodar no servidor real");

    let dir = tempfile::tempdir().expect("tempdir");
    let cache = ResultCache::open(dir.path().join("results"), CacheLimits::default())
        .expect("cache temporário");
    let mut policy = config.output.clone();
    policy.max_inline_rows = 1;
    policy
        .redaction_rules
        .push(dbgate::core::model::RedactionRule {
            column_pattern: "label".to_string(),
            action: dbgate::core::model::RedactionAction::Mask,
        });
    let hasher = SessionHasher::new();
    let engine = OutputEngine::new(&policy, &hasher).expect("política válida");

    let envelope = engine.prepare(result, &cache).expect("pipeline");

    assert_eq!(envelope.total_rows, 2);
    assert_eq!(envelope.returned_rows, 1);
    assert_eq!(
        envelope.rows[0],
        [
            serde_json::json!(1),
            serde_json::json!("***"),
            serde_json::json!("12.50"),
            serde_json::json!({ "a": 1 }),
            serde_json::json!("0x00ff10"),
            serde_json::Value::Null,
        ],
        "o alias `p` não escapa da regra pelo nome original `label`"
    );
    let Some(result_id) = envelope.result_id else {
        panic!("a segunda linha deveria ir ao cache");
    };

    let page = read_chunk(
        &cache,
        &ChunkRequest {
            result_id,
            offset: 1,
            limit: None,
            columns: Some(vec!["p".to_string()]),
        },
    )
    .expect("página seguinte");
    assert_eq!(page.rows, [[serde_json::json!("***tida")]]);
}
