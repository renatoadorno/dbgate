//! Trilha de auditoria JSONL: uma linha por operação do `Gateway`, sem literais nem senha,
//! com rotação e leitura filtrada.

#[allow(
    dead_code,
    reason = "este binário não usa a parte do suporte que fala com MySQL real"
)]
mod support;

use std::fs;
use std::time::Duration;

use dbgate::core::context::{ExecutionContext, ExecutionSource};
use dbgate::core::error::{DbgateError, ErrorCode};
use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, DefaultAssignment, Environment, ProdDefaultPolicy,
};
use dbgate::modules::ToolRequest;
use dbgate::security::audit::{
    AuditDecision, AuditLog, AuditOperation, AuditRecord, AuditSubject, AuditTarget,
};
use support::{AUDIT_SUBDIR, Endpoint, TestGateway, config, gateway_with};
use tempfile::TempDir;

const PASSWORD: &str = "senha-que-nunca-sai";

/// Porta 1 recusa na hora; o pool repete a recusa até `connect_timeout_ms`, por isso o curto.
fn unreachable(alias: &str, environment: Environment) -> ConnectionConfig {
    const FAST_FAIL_MS: u64 = 300;
    let mut config = config(
        alias,
        Endpoint {
            host: "127.0.0.1".to_string(),
            port: 1,
            user: "agent".to_string(),
            password: PASSWORD.to_string(),
            database: "app".to_string(),
        },
    );
    config.environment = environment;
    config.pool.connect_timeout_ms = FAST_FAIL_MS;
    config
}

fn query(sql: &str) -> ToolRequest {
    ToolRequest::Query {
        sql: sql.to_string(),
        limit: None,
    }
}

fn alias(raw: &str) -> ConnectionAlias {
    ConnectionAlias::parse(raw).expect("apelido válido")
}

fn trail_dir(test: &TestGateway) -> std::path::PathBuf {
    test._dir.path().join(AUDIT_SUBDIR)
}

fn trail(test: &TestGateway) -> Vec<AuditRecord> {
    let log =
        AuditLog::open(trail_dir(test), AuditLog::DEFAULT_MAX_FILE_BYTES).expect("trilha do teste");
    let reading = log
        .read_recent(None, usize::MAX)
        .expect("leitura da trilha");
    assert_eq!(reading.unreadable, 0);
    reading.records
}

fn raw_trail(test: &TestGateway) -> String {
    fs::read_to_string(trail_dir(test).join("audit.jsonl")).expect("arquivo da trilha")
}

#[tokio::test]
async fn each_call_leaves_one_line_without_literals_or_password() {
    let test = gateway_with(vec![unreachable("dev-local", Environment::Dev)]);
    let ctx = ExecutionContext::mcp();

    let read = test
        .gateway
        .run(
            &ctx,
            None,
            &query(
                "SELECT  name\nFROM users WHERE email = 'ana@exemplo.com' AND cpf = 98765432100",
            ),
        )
        .await
        .expect_err("a porta 1 não responde");
    let _ = test
        .gateway
        .run(
            &ExecutionContext::cli(),
            Some(&alias("dev-local")),
            &ToolRequest::CountRecords {
                table: "orders".to_string(),
                estimate: true,
            },
        )
        .await;

    let records = trail(&test);
    let raw = raw_trail(&test);
    assert_eq!(records.len(), 2, "{raw}");
    let first = &records[0];
    assert_eq!(read.code(), ErrorCode::DatabaseConnectionFailed);
    assert_eq!(first.request_id, ctx.request_id);
    assert_eq!(first.source, ExecutionSource::Mcp);
    assert_eq!(first.connection.as_deref(), Some("dev-local"));
    assert_eq!(first.environment, Some(Environment::Dev));
    assert_eq!(first.operation, AuditOperation::RunQuery);
    assert_eq!(
        first.sql.as_deref(),
        Some("SELECT name FROM users WHERE email = ? AND cpf = ?")
    );
    assert_eq!(first.decision, AuditDecision::Error);
    assert_eq!(first.code, Some(ErrorCode::DatabaseConnectionFailed));
    assert_eq!(first.rows, None);

    let second = &records[1];
    assert_eq!(second.source, ExecutionSource::Cli);
    assert_eq!(second.operation, AuditOperation::CountTableRecords);
    assert_eq!(second.tables, ["orders"]);
    assert_eq!(second.sql, None);

    for secret in ["ana@exemplo.com", "98765432100", PASSWORD] {
        assert!(!raw.contains(secret), "{secret} vazou na trilha: {raw}");
    }
}

#[tokio::test]
async fn policy_refusals_are_denials_and_keep_the_target() {
    let test = gateway_with(vec![unreachable("dev-local", Environment::Dev)]);
    test.gateway
        .repository()
        .add(
            unreachable("prod-main", Environment::Prod),
            DefaultAssignment::SetAsDefault(ProdDefaultPolicy::Allow),
        )
        .expect("prod como padrão com opt-in");
    let mcp = ExecutionContext::mcp();
    let dev = alias("dev-local");

    let writes = test
        .gateway
        .run(&mcp, Some(&dev), &query("DELETE FROM users WHERE id = 7"))
        .await;
    let sleeps = test
        .gateway
        .run(&mcp, Some(&dev), &query("SELECT SLEEP(5)"))
        .await;
    let implicit_prod = test
        .gateway
        .run(&mcp, None, &ToolRequest::DatabaseSummary)
        .await;
    let unknown = test
        .gateway
        .run(&mcp, Some(&alias("nao-existe")), &ToolRequest::LockWaits)
        .await;
    for outcome in [&writes, &sleeps, &implicit_prod, &unknown] {
        assert!(outcome.is_err());
    }

    let records = trail(&test);
    let summary: Vec<_> = records
        .iter()
        .map(|record| {
            (
                record.connection.as_deref(),
                record.environment,
                record.decision,
                record.code,
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                Some("dev-local"),
                Some(Environment::Dev),
                AuditDecision::Deny,
                Some(ErrorCode::BlockedReadonlyMode)
            ),
            (
                Some("dev-local"),
                Some(Environment::Dev),
                AuditDecision::Deny,
                Some(ErrorCode::BlockedDangerousFunction)
            ),
            (
                Some("prod-main"),
                Some(Environment::Prod),
                AuditDecision::Deny,
                Some(ErrorCode::ProdFallbackBlocked)
            ),
            (
                Some("nao-existe"),
                None,
                AuditDecision::Error,
                Some(ErrorCode::ConnectionNotFound)
            ),
        ]
    );
}

#[test]
fn queries_of_the_same_shape_share_the_fingerprint() {
    let record = |sql: &str| {
        AuditRecord::new(
            &ExecutionContext::cli(),
            AuditSubject {
                operation: AuditOperation::RunQuery,
                sql: Some(sql),
                tables: Vec::new(),
                process_id: None,
            },
            AuditTarget::default(),
            Ok(1),
            Duration::from_millis(3),
        )
    };

    let first = record("SELECT * FROM t WHERE id = 1");
    let spaced = record("SELECT *\n  FROM t WHERE id = 99 -- outro valor");
    let other = record("SELECT * FROM t WHERE code = 1");

    assert!(first.sql_hash.is_some());
    assert_eq!(first.sql_hash, spaced.sql_hash);
    assert_ne!(first.sql_hash, other.sql_hash);
    assert_eq!(first.decision, AuditDecision::Allow);
    assert_eq!(first.rows, Some(1));
}

#[test]
fn huge_sql_is_stored_short_but_hashed_whole() {
    let long_tail = "a, ".repeat(2000);
    let record = |last: &str| {
        let sql = format!("SELECT {long_tail}{last} FROM t");
        AuditRecord::new(
            &ExecutionContext::cli(),
            AuditSubject {
                operation: AuditOperation::RunQuery,
                sql: Some(&sql),
                tables: Vec::new(),
                process_id: None,
            },
            AuditTarget::default(),
            Ok(0),
            Duration::ZERO,
        )
    };

    let first = record("b");
    let second = record("c");

    let stored = first.sql.as_deref().expect("SQL gravado");
    assert!(stored.ends_with('…'), "{stored}");
    assert!(stored.chars().count() <= 2049);
    assert_eq!(first.sql, second.sql);
    assert_ne!(first.sql_hash, second.sql_hash);
}

fn sample(connection: &str, rows: u64) -> AuditRecord {
    AuditRecord::new(
        &ExecutionContext::cli(),
        AuditSubject {
            operation: AuditOperation::GetDatabaseSummary,
            sql: None,
            tables: Vec::new(),
            process_id: None,
        },
        AuditTarget {
            connection: Some(connection.to_string()),
            environment: Some(Environment::Dev),
        },
        Ok(rows),
        Duration::ZERO,
    )
}

#[test]
fn rotation_keeps_one_previous_file_and_reading_spans_both() {
    let dir = TempDir::new().expect("tempdir");
    let line_bytes = serde_json::to_vec(&sample("a", 0)).expect("json").len() as u64 + 1;
    let log = AuditLog::open(dir.path().join("audit"), line_bytes * 3).expect("trilha");

    for rows in 0..8 {
        log.append(&sample("a", rows)).expect("gravação");
    }

    let reading = log.read_recent(None, 4).expect("leitura");
    let rows: Vec<_> = reading.records.iter().map(|record| record.rows).collect();
    assert_eq!(rows, [Some(4), Some(5), Some(6), Some(7)]);
    let mut files: Vec<_> = fs::read_dir(dir.path().join("audit"))
        .expect("diretório")
        .map(|entry| {
            entry
                .expect("entrada")
                .file_name()
                .into_string()
                .expect("utf8")
        })
        .collect();
    files.sort();
    assert_eq!(files, ["audit.jsonl", "audit.jsonl.1", "audit.lock"]);
    let all = log.read_recent(None, usize::MAX).expect("leitura");
    assert_eq!(
        all.records.len(),
        5,
        "as linhas 0 a 2 saíram na segunda rotação"
    );
}

#[test]
fn reading_filters_by_connection_and_counts_broken_lines() {
    let dir = TempDir::new().expect("tempdir");
    let log =
        AuditLog::open(dir.path().join("audit"), AuditLog::DEFAULT_MAX_FILE_BYTES).expect("trilha");
    log.append(&sample("a", 1)).expect("gravação");
    log.append(&sample("b", 2)).expect("gravação");
    let path = dir.path().join("audit").join("audit.jsonl");
    let mut text = fs::read_to_string(&path).expect("trilha");
    text.push_str("{\"linha\": cortada\n\n");
    fs::write(&path, text).expect("linha corrompida");
    log.append(&sample("a", 3)).expect("gravação");

    let only_a = log.read_recent(Some("a"), 10).expect("leitura");
    let last = log.read_recent(None, 1).expect("leitura");

    let rows: Vec<_> = only_a.records.iter().map(|record| record.rows).collect();
    assert_eq!(rows, [Some(1), Some(3)]);
    assert_eq!(only_a.unreadable, 1);
    assert_eq!(last.records.len(), 1);
    assert_eq!(last.records[0].rows, Some(3));
}

#[test]
fn empty_trail_reads_as_nothing() {
    let dir = TempDir::new().expect("tempdir");
    let log =
        AuditLog::open(dir.path().join("audit"), AuditLog::DEFAULT_MAX_FILE_BYTES).expect("trilha");

    let reading = log.read_recent(None, 20).expect("leitura");

    assert!(reading.records.is_empty());
    assert_eq!(reading.unreadable, 0);
}

#[cfg(unix)]
#[test]
fn trail_is_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("tempdir");
    let audit_dir = dir.path().join("audit");
    fs::create_dir(&audit_dir).expect("diretório aberto");
    fs::set_permissions(&audit_dir, fs::Permissions::from_mode(0o755)).expect("chmod");
    let log = AuditLog::open(audit_dir.clone(), AuditLog::DEFAULT_MAX_FILE_BYTES).expect("trilha");
    log.append(&sample("a", 1)).expect("gravação");

    let mode =
        |path: &std::path::Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode(&audit_dir), 0o700);
    assert_eq!(mode(&audit_dir.join("audit.jsonl")), 0o600);
    assert_eq!(mode(&audit_dir.join("audit.lock")), 0o600);
}

#[cfg(unix)]
#[test]
fn symlink_in_place_of_the_directory_is_refused() {
    let dir = TempDir::new().expect("tempdir");
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir(&elsewhere).expect("alvo");
    let link = dir.path().join("audit");
    std::os::unix::fs::symlink(&elsewhere, &link).expect("symlink");

    let err = AuditLog::open(link, AuditLog::DEFAULT_MAX_FILE_BYTES).expect_err("symlink");

    assert_eq!(err.code(), ErrorCode::AuditLogError);
}

#[tokio::test]
async fn broken_trail_does_not_change_the_answer() {
    let test = gateway_with(vec![unreachable("dev-local", Environment::Dev)]);
    let dir = trail_dir(&test);
    fs::remove_dir_all(&dir).expect("remove a trilha");
    fs::write(&dir, "não é diretório").expect("arquivo no lugar");

    let outcome = test
        .gateway
        .run(
            &ExecutionContext::mcp(),
            None,
            &ToolRequest::DatabaseSummary,
        )
        .await;

    let Err(err) = outcome else {
        panic!("a porta 1 não deveria responder");
    };
    assert_eq!(err.code(), ErrorCode::DatabaseConnectionFailed);
    assert!(!matches!(err, DbgateError::AuditLogError { .. }));
}
