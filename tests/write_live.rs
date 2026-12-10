//! Escrita pelo `Gateway` completo no banco `app_write` do seed, com o usuário `rw`. Rodam só
//! com `scripts/live-tests.sh`; cada teste usa o seu `bucket` ou a sua tabela, porque os testes
//! rodam em paralelo e não há `--fresh` entre execuções.

mod support;

use dbgate::core::context::ExecutionContext;
use dbgate::core::error::{ErrorCode, Result};
use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, DatabaseName, PreflightMode, SecurityProfile,
};
use dbgate::db::mysql::MutationMode;
use dbgate::modules::MutationReport;
use dbgate::security::audit::{AuditDecision, AuditLog, AuditOperation};
use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
use sqlx::{Connection, Row};
use support::{AUDIT_SUBDIR, Endpoint, TestGateway, config, gateway_with};

const WRITE_DATABASE: &str = "app_write";

fn writer(adjust: impl FnOnce(&mut ConnectionConfig)) -> TestGateway {
    let mut config = config(
        "write",
        Endpoint::live("DBGATE_LIVE_RW_USER", "DBGATE_LIVE_RW_PASSWORD"),
    );
    config.database = DatabaseName::parse(WRITE_DATABASE).expect("banco válido");
    config.security.profile = SecurityProfile::SafeWrite;
    config.security.mcp_profile = SecurityProfile::SafeWrite;
    config.security.max_affected_rows = 50;
    adjust(&mut config);
    gateway_with(vec![config])
}

async fn mutate(live: &TestGateway, sql: &str, mode: MutationMode) -> Result<MutationReport> {
    let alias = ConnectionAlias::parse("write").expect("alias válido");
    let report = live
        .gateway
        .mutate(&ExecutionContext::mcp(), Some(&alias), sql, mode)
        .await;
    live.gateway.close().await;
    report
}

fn mentions(warnings: &[String], text: &str) -> bool {
    for warning in warnings {
        if warning.contains(text) {
            return true;
        }
    }
    false
}

/// Conexão fora do dbgate, para conferir o que ficou gravado.
async fn raw() -> MySqlConnection {
    let endpoint = Endpoint::live("DBGATE_LIVE_RW_USER", "DBGATE_LIVE_RW_PASSWORD");
    let options = MySqlConnectOptions::new()
        .host(&endpoint.host)
        .port(endpoint.port)
        .username(&endpoint.user)
        .password(&endpoint.password)
        .database(WRITE_DATABASE);
    MySqlConnection::connect_with(&options)
        .await
        .expect("conexão direta ao MySQL de teste")
}

async fn count(sql: &str) -> i64 {
    let mut conn = raw().await;
    let total = sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_one(&mut conn)
        .await
        .expect("contagem")
        .get::<i64, _>(0);
    conn.close().await.expect("fechar conexão");
    total
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn update_within_the_ceiling_commits_with_brake_and_trigger_warning() {
    let live = writer(|_| {});
    let total = "SELECT CAST(SUM(qty) AS SIGNED) FROM items WHERE bucket = 'apply'";
    let before = count(total).await;

    let report = mutate(
        &live,
        "UPDATE items SET qty = qty + 1 WHERE bucket = 'apply'",
        MutationMode::Apply,
    )
    .await
    .expect("UPDATE dentro do teto");

    assert_eq!(report.affected_rows, 3);
    assert!(report.committed);
    assert!(!report.dry_run);
    assert_eq!(
        report.executed_sql,
        "UPDATE items SET qty = qty + 1 WHERE bucket = 'apply' LIMIT 51"
    );
    assert!(
        mentions(&report.warnings, "items_audit"),
        "aviso do trigger: {:?}",
        report.warnings
    );
    assert_eq!(count(total).await, before + 3);
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn over_the_ceiling_rolls_back_the_write_and_its_trigger() {
    let live = writer(|_| {});

    let err = mutate(
        &live,
        "UPDATE items SET note = 'cap' WHERE bucket = 'many'",
        MutationMode::Apply,
    )
    .await
    .expect_err("120 linhas passam do teto de 50");

    assert_eq!(err.code(), ErrorCode::BlockedAffectedRows, "{err}");
    assert!(err.to_string().contains("51"), "{err}");
    assert_eq!(
        count("SELECT COUNT(*) FROM items WHERE note = 'cap'").await,
        0
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM item_log WHERE item_id <= 120").await,
        0,
        "o trigger gravou dentro da transação desfeita"
    );
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn dry_run_counts_and_undoes() {
    let live = writer(|_| {});

    let report = mutate(
        &live,
        "UPDATE items SET qty = 999 WHERE bucket = 'dry'",
        MutationMode::DryRun,
    )
    .await
    .expect("simulação");

    assert_eq!(report.affected_rows, 5);
    assert!(!report.committed);
    assert!(report.dry_run);
    assert_eq!(count("SELECT COUNT(*) FROM items WHERE qty = 999").await, 0);
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn delete_needs_the_opt_in() {
    let blocked = writer(|_| {});
    let err = mutate(
        &blocked,
        "DELETE FROM inserts WHERE id = 1",
        MutationMode::Apply,
    )
    .await
    .expect_err("sem `allow_delete`");
    assert_eq!(err.code(), ErrorCode::BlockedDeleteDisabled);

    let live = writer(|config| config.security.allow_delete = true);
    mutate(
        &live,
        "INSERT INTO items (id, bucket) VALUES (9001, 'del') ON DUPLICATE KEY UPDATE bucket = 'del'",
        MutationMode::Apply,
    )
    .await
    .expect("linha a apagar");
    let report = mutate(
        &live,
        "DELETE FROM items WHERE id = 9001",
        MutationMode::Apply,
    )
    .await
    .expect("DELETE liberado");
    assert_eq!(report.affected_rows, 1);
    assert!(report.committed);
    assert_eq!(count("SELECT COUNT(*) FROM items WHERE id = 9001").await, 0);
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn cascading_foreign_keys_are_refused() {
    let live = writer(|config| config.security.allow_delete = true);

    for sql in [
        "DELETE FROM parents WHERE id = 1",
        "UPDATE parents SET id = 10 WHERE id = 1",
        "UPDATE parents SET ID = 10 WHERE id = 1",
    ] {
        let err = mutate(&live, sql, MutationMode::Apply)
            .await
            .expect_err(sql);
        assert_eq!(err.code(), ErrorCode::BlockedMutationShape, "{sql}: {err}");
        assert!(err.to_string().contains("`children`"), "{sql}: {err}");
    }
    mutate(
        &live,
        "UPDATE parents SET label = 'z' WHERE id = 2",
        MutationMode::Apply,
    )
    .await
    .expect("coluna fora da chave não cascateia");
    assert_eq!(count("SELECT COUNT(*) FROM children").await, 2);
}

/// Sem regra de tabela, a view não passa pela conferência das tabelas que ela lê e chega à
/// recusa de view da escrita. A view do `UPDATE` não lê a tabela alterada, o que o MySQL
/// recusaria com o erro 1443.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn stored_functions_and_views_are_refused() {
    let live = writer(|config| config.security.deny_tables.clear());
    let effects = "SELECT COUNT(*) FROM side_effects";
    let before = count(effects).await;

    for sql in [
        "UPDATE items SET note = 'f' WHERE id = 701 AND record_side_effect() = 0",
        "UPDATE items SET note = 'f' WHERE id = 701 AND RECORD_SIDE_EFFECT() = 0",
        "UPDATE items SET note = 'f' WHERE id = 701 AND app_write.record_side_effect() = 0",
        "UPDATE parents SET label = label WHERE id IN (SELECT id FROM items_effect WHERE id = 701)",
        "INSERT INTO inserts (label) SELECT 'f' FROM items_effect WHERE id = 701",
    ] {
        let err = mutate(&live, sql, MutationMode::DryRun)
            .await
            .expect_err(sql);
        assert_eq!(err.code(), ErrorCode::BlockedMutationShape, "{sql}: {err}");
    }
    assert_eq!(count(effects).await, before, "a função não pode ter rodado");

    mutate(
        &live,
        "UPDATE items SET note = LOWER('F') WHERE id = 701",
        MutationMode::DryRun,
    )
    .await
    .expect("função nativa segue aceita");
}

/// Sem regra de tabela, a view não passa pela conferência das tabelas que ela lê e chega à
/// checagem de engine.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn only_innodb_tables_take_writes() {
    let live = writer(|config| config.security.deny_tables.clear());

    for sql in [
        "UPDATE legacy SET label = 'y' WHERE id = 1",
        "UPDATE items_view SET note = 'v' WHERE id = 601",
    ] {
        let err = mutate(&live, sql, MutationMode::Apply)
            .await
            .expect_err(sql);
        assert_eq!(err.code(), ErrorCode::BlockedTableEngine, "{sql}: {err}");
    }
    assert_eq!(
        count("SELECT COUNT(*) FROM legacy WHERE label = 'y'").await,
        0
    );

    let err = mutate(
        &live,
        "UPDATE app.customers SET status = 'blocked' WHERE id = 1",
        MutationMode::Apply,
    )
    .await
    .expect_err("outro banco");
    assert_eq!(err.code(), ErrorCode::BlockedTableAccess, "{err}");
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn insert_reports_the_generated_id() {
    let live = writer(|_| {});

    let report = mutate(
        &live,
        "INSERT INTO inserts (label) VALUES ('novo')",
        MutationMode::Apply,
    )
    .await
    .expect("INSERT");

    assert_eq!(report.affected_rows, 1);
    let Some(id) = report.last_insert_id else {
        panic!("INSERT gravado deveria trazer o id gerado");
    };
    assert_eq!(
        count(&format!("SELECT COUNT(*) FROM inserts WHERE id = {id}")).await,
        1
    );

    let simulated = mutate(
        &live,
        "INSERT INTO inserts (label) VALUES ('simulado')",
        MutationMode::DryRun,
    )
    .await
    .expect("simulação de INSERT");
    assert!(simulated.last_insert_id.is_none());
    assert_eq!(
        count("SELECT COUNT(*) FROM inserts WHERE label = 'simulado'").await,
        0
    );
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn the_profile_of_the_origin_decides() {
    let live = writer(|config| config.security.mcp_profile = SecurityProfile::Readonly);

    let err = mutate(
        &live,
        "UPDATE items SET note = 'mcp' WHERE id = 601",
        MutationMode::Apply,
    )
    .await
    .expect_err("MCP em readonly");

    assert_eq!(err.code(), ErrorCode::BlockedProfile);
    assert_eq!(
        count("SELECT COUNT(*) FROM items WHERE note = 'mcp'").await,
        0
    );
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn preflight_reads_the_plan_inside_the_transaction_and_blocks() {
    let live = writer(|config| {
        config.security.preflight = PreflightMode::Block;
        config.security.max_examined_rows = 10;
    });

    let err = mutate(
        &live,
        "UPDATE items SET note = 'scan' WHERE qty = -1",
        MutationMode::Apply,
    )
    .await
    .expect_err("varredura da tabela inteira passa de 10 linhas");

    assert_eq!(err.code(), ErrorCode::BlockedExpensiveQuery, "{err}");
    assert_eq!(
        count("SELECT COUNT(*) FROM items WHERE note = 'scan'").await,
        0
    );
}

/// Outra sessão segura a linha: o `UPDATE` do dbgate espera a trava até o tempo acabar.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn timeout_kills_the_write_and_nothing_is_kept() {
    let live = writer(|config| config.pool.query_timeout_ms = 1_000);

    let mut holder = raw().await;
    let mut tx = holder.begin().await.expect("transação da outra sessão");
    sqlx::query("SELECT id FROM items WHERE id = 501 FOR UPDATE")
        .fetch_one(&mut *tx)
        .await
        .expect("trava da linha");

    let err = mutate(
        &live,
        "UPDATE items SET note = 'timeout' WHERE id = 501",
        MutationMode::Apply,
    )
    .await
    .expect_err("espera pela trava passa do tempo");
    tx.rollback().await.expect("solta a trava");
    holder.close().await.expect("fechar conexão");

    assert_eq!(err.code(), ErrorCode::DatabaseTimeout, "{err}");
    assert_eq!(
        count("SELECT COUNT(*) FROM items WHERE note = 'timeout'").await,
        0
    );
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn audit_records_writes_with_affected_rows() {
    let live = writer(|_| {});

    mutate(
        &live,
        "UPDATE items SET qty = qty WHERE id = 601",
        MutationMode::DryRun,
    )
    .await
    .expect("simulação");
    mutate(
        &live,
        "UPDATE items SET note = 'audit' WHERE bucket = 'many'",
        MutationMode::Apply,
    )
    .await
    .expect_err("acima do teto");

    let audit = AuditLog::open(
        live._dir.path().join(AUDIT_SUBDIR),
        AuditLog::DEFAULT_MAX_FILE_BYTES,
    )
    .expect("trilha");
    let records = audit.read_recent(None, 10).expect("leitura").records;
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].operation, AuditOperation::DryRunMutation);
    assert_eq!(records[0].decision, AuditDecision::Allow);
    assert_eq!(records[0].rows, Some(1));
    assert_eq!(
        records[0].sql.as_deref(),
        Some("UPDATE items SET qty = qty WHERE id = ?")
    );
    assert_eq!(records[1].operation, AuditOperation::RunMutation);
    assert_eq!(records[1].decision, AuditDecision::Deny);
    assert_eq!(records[1].code, Some(ErrorCode::BlockedAffectedRows));
}
