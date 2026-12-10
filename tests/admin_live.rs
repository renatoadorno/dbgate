//! Manutenção (`maintenance`) pelo `Gateway`: `kill` e `optimize`. As recusas de perfil e de
//! origem rodam sem banco; as demais pedem `scripts/live-tests.sh`. O `kill` usa sessões do
//! próprio `rw`, que o MySQL deixa interromper sem `CONNECTION_ADMIN`.

mod support;

use std::time::{Duration, Instant};

use dbgate::core::context::ExecutionContext;
use dbgate::core::error::{ErrorCode, Result};
use dbgate::core::model::{ConnectionAlias, ConnectionConfig, DatabaseName, SecurityProfile};
use dbgate::modules::{KillReport, KillScope, OptimizeMessage, OptimizeReport};
use dbgate::security::audit::{AuditDecision, AuditLog, AuditOperation};
use sqlx::Connection;
use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
use support::{AUDIT_SUBDIR, Endpoint, TestGateway, config, gateway_with};

const ALIAS: &str = "ops";
const WRITE_DATABASE: &str = "app_write";

fn maintainer(endpoint: Endpoint, adjust: impl FnOnce(&mut ConnectionConfig)) -> TestGateway {
    let mut config = config(ALIAS, endpoint);
    config.security.profile = SecurityProfile::Maintenance;
    config.security.mcp_profile = SecurityProfile::Maintenance;
    adjust(&mut config);
    gateway_with(vec![config])
}

/// `rw` no banco de escrita: dono das sessões que o teste interrompe e com `INSERT` para o
/// `OPTIMIZE TABLE`.
fn rw(adjust: impl FnOnce(&mut ConnectionConfig)) -> TestGateway {
    maintainer(
        Endpoint::live("DBGATE_LIVE_RW_USER", "DBGATE_LIVE_RW_PASSWORD"),
        |config| {
            config.database = DatabaseName::parse(WRITE_DATABASE).expect("banco válido");
            adjust(config);
        },
    )
}

/// Porta 1 recusa na hora: o teste prova que a recusa vem antes de qualquer conexão.
fn unreachable(adjust: impl FnOnce(&mut ConnectionConfig)) -> TestGateway {
    maintainer(
        Endpoint {
            host: "127.0.0.1".to_string(),
            port: 1,
            user: "agent".to_string(),
            password: "nunca-sai".to_string(),
            database: "app".to_string(),
        },
        adjust,
    )
}

fn alias() -> ConnectionAlias {
    ConnectionAlias::parse(ALIAS).expect("apelido válido")
}

fn mentions(warnings: &[String], text: &str) -> bool {
    for warning in warnings {
        if warning.contains(text) {
            return true;
        }
    }
    false
}

async fn kill(
    live: &TestGateway,
    ctx: &ExecutionContext,
    process_id: u64,
    scope: KillScope,
) -> Result<KillReport> {
    let report = live
        .gateway
        .kill(ctx, Some(&alias()), process_id, scope)
        .await;
    live.gateway.close().await;
    report
}

async fn optimize(live: &TestGateway, table: &str) -> Result<OptimizeReport> {
    let report = live
        .gateway
        .optimize(&ExecutionContext::cli(), Some(&alias()), table)
        .await;
    live.gateway.close().await;
    report
}

/// Conexão fora do dbgate, no banco das variáveis `DBGATE_LIVE_*` ou no indicado.
async fn raw(user_var: &str, password_var: &str, database: Option<&str>) -> MySqlConnection {
    let endpoint = Endpoint::live(user_var, password_var);
    let options = MySqlConnectOptions::new()
        .host(&endpoint.host)
        .port(endpoint.port)
        .username(&endpoint.user)
        .password(&endpoint.password)
        .database(database.unwrap_or(&endpoint.database));
    MySqlConnection::connect_with(&options)
        .await
        .expect("conexão direta ao MySQL de teste")
}

async fn raw_rw() -> (MySqlConnection, u64) {
    let mut conn = raw(
        "DBGATE_LIVE_RW_USER",
        "DBGATE_LIVE_RW_PASSWORD",
        Some(WRITE_DATABASE),
    )
    .await;
    let id = sqlx::query_scalar::<_, u64>("SELECT CONNECTION_ID()")
        .fetch_one(&mut conn)
        .await
        .expect("id da sessão");
    (conn, id)
}

#[tokio::test]
async fn maintenance_needs_its_own_profile_before_touching_the_server() {
    let writer = unreachable(|config| {
        config.security.profile = SecurityProfile::SafeWrite;
    });

    let killed = kill(&writer, &ExecutionContext::cli(), 42, KillScope::Query)
        .await
        .expect_err("`safe-write` não interrompe processo");
    let optimized = optimize(&writer, "orders")
        .await
        .expect_err("`safe-write` não otimiza tabela");

    assert_eq!(killed.code(), ErrorCode::BlockedProfile, "{killed}");
    assert_eq!(optimized.code(), ErrorCode::BlockedProfile, "{optimized}");
    assert!(killed.to_string().contains("maintenance"), "{killed}");
}

#[tokio::test]
async fn the_agent_only_interrupts_queries() {
    let ops = unreachable(|_| {});

    let connection = kill(&ops, &ExecutionContext::mcp(), 42, KillScope::Connection)
        .await
        .expect_err("`KILL` da sessão é só pela CLI");
    let locked = kill(
        &ops,
        &ExecutionContext::mcp_readonly(),
        42,
        KillScope::Query,
    )
    .await
    .expect_err("sessão MCP travada em leitura");

    assert_eq!(connection.code(), ErrorCode::InvalidInput, "{connection}");
    assert_eq!(locked.code(), ErrorCode::BlockedProfile, "{locked}");
}

/// O `SLEEP` vai pelo protocolo texto, para o processo aparecer como `Query` (consulta
/// preparada sairia `Execute`), e precisa estar em curso quando o `KILL QUERY` chegar.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn kill_query_stops_the_statement_and_keeps_the_session() {
    let live = rw(|_| {});
    let (mut sleeper, id) = raw_rw().await;
    let running = tokio::spawn(async move {
        let started = Instant::now();
        let _ = sqlx::raw_sql("SELECT SLEEP(20)")
            .fetch_all(&mut sleeper)
            .await;
        (sleeper, started.elapsed())
    });
    tokio::time::sleep(Duration::from_millis(500)).await;

    let report = kill(&live, &ExecutionContext::cli(), id, KillScope::Query)
        .await
        .expect("`KILL QUERY` na própria sessão do usuário");
    let (mut sleeper, elapsed) = running.await.expect("tarefa da consulta");

    assert!(elapsed < Duration::from_secs(10), "durou {elapsed:?}");
    assert_eq!(report.command.as_deref(), Some("Query"));
    assert!(
        report
            .info
            .as_deref()
            .is_some_and(|sql| sql.contains("SLEEP")),
        "{report:?}"
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    sqlx::query("SELECT 1")
        .execute(&mut sleeper)
        .await
        .expect("a sessão continua viva");
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn connection_kill_drops_the_session_and_idle_query_kill_warns() {
    let live = rw(|_| {});
    let (mut idle_query, query_id) = raw_rw().await;
    let (mut idle_session, session_id) = raw_rw().await;

    let query = kill(&live, &ExecutionContext::cli(), query_id, KillScope::Query)
        .await
        .expect("`KILL QUERY` em sessão ociosa");
    let session = kill(
        &live,
        &ExecutionContext::cli(),
        session_id,
        KillScope::Connection,
    )
    .await
    .expect("`KILL` da sessão pela CLI");

    assert_eq!(query.command.as_deref(), Some("Sleep"));
    assert!(mentions(&query.warnings, "ociosa"), "{:?}", query.warnings);
    assert_eq!(session.scope, KillScope::Connection);
    assert!(session.warnings.is_empty(), "{:?}", session.warnings);
    sqlx::query("SELECT 1")
        .execute(&mut idle_query)
        .await
        .expect("`KILL QUERY` não derruba a sessão");
    assert!(
        sqlx::query("SELECT 1")
            .execute(&mut idle_session)
            .await
            .is_err(),
        "a sessão derrubada não responde"
    );
}

/// O `ops` tem `PROCESS` e enxerga o agendador de eventos; a recusa vem antes do `KILL`.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn kill_refuses_server_threads_and_unknown_ids() {
    let ops = maintainer(
        Endpoint::live("DBGATE_LIVE_OPS_USER", "DBGATE_LIVE_OPS_PASSWORD"),
        |_| {},
    );
    let mut probe = raw("DBGATE_LIVE_OPS_USER", "DBGATE_LIVE_OPS_PASSWORD", None).await;
    let scheduler = sqlx::query_scalar::<_, u64>(
        "SELECT ID FROM performance_schema.processlist WHERE USER = 'event_scheduler'",
    )
    .fetch_one(&mut probe)
    .await
    .expect("o seed sobe com o agendador de eventos ligado");
    probe.close().await.expect("fechar conexão");

    let system = kill(&ops, &ExecutionContext::cli(), scheduler, KillScope::Query)
        .await
        .expect_err("thread do servidor");
    let unknown = kill(
        &ops,
        &ExecutionContext::cli(),
        4_000_000_000,
        KillScope::Query,
    )
    .await
    .expect_err("processo inexistente");

    assert_eq!(system.code(), ErrorCode::BlockedSystemProcess, "{system}");
    assert_eq!(unknown.code(), ErrorCode::InvalidInput, "{unknown}");
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn optimize_rebuilds_tables_and_refuses_views_and_denied_ones() {
    let live = rw(|_| {});
    let denied = rw(|config| config.security.deny_tables = vec!["legacy".to_string()]);

    let innodb = optimize(&live, "inserts").await.expect("tabela InnoDB");
    let myisam = optimize(&live, "legacy").await.expect("tabela MyISAM");
    let view = optimize(&live, "items_view").await.expect_err("view");
    let missing = optimize(&live, "nope")
        .await
        .expect_err("tabela inexistente");
    let blocked = optimize(&denied, "legacy")
        .await
        .expect_err("tabela negada pela política");

    let mut rebuilt = false;
    for OptimizeMessage { kind, text } in &innodb.messages {
        if kind == "status" && text == "OK" {
            rebuilt = true;
        }
    }
    assert_eq!(innodb.engine.as_deref(), Some("InnoDB"));
    assert!(rebuilt, "{:?}", innodb.messages);
    assert_eq!(innodb.warnings.len(), 1, "aviso do custo em InnoDB");
    assert!(myisam.warnings.is_empty(), "{:?}", myisam.warnings);
    assert_eq!(view.code(), ErrorCode::InvalidInput, "{view}");
    assert_eq!(missing.code(), ErrorCode::TableNotFound, "{missing}");
    assert_eq!(blocked.code(), ErrorCode::BlockedTableAccess, "{blocked}");
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn audit_records_maintenance_with_the_process_and_the_table() {
    let live = rw(|_| {});
    let (_idle, id) = raw_rw().await;

    kill(&live, &ExecutionContext::cli(), id, KillScope::Query)
        .await
        .expect("`KILL QUERY`");
    optimize(&live, "inserts").await.expect("`OPTIMIZE TABLE`");

    let audit = AuditLog::open(
        live._dir.path().join(AUDIT_SUBDIR),
        AuditLog::DEFAULT_MAX_FILE_BYTES,
    )
    .expect("trilha");
    let records = audit.read_recent(None, 10).expect("leitura").records;
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].operation, AuditOperation::KillQuery);
    assert_eq!(records[0].decision, AuditDecision::Allow);
    assert_eq!(records[0].process_id, Some(id));
    assert_eq!(records[0].sql, None);
    assert_eq!(records[1].operation, AuditOperation::OptimizeTable);
    assert_eq!(records[1].tables, ["inserts"]);
}
