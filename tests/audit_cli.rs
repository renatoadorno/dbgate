//! `dbgate audit` pelo binário: lê a trilha de `$XDG_STATE_HOME/dbgate/audit` sem tocar no
//! cofre nem no banco.

use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use dbgate::core::context::ExecutionContext;
use dbgate::core::error::DbgateError;
use dbgate::core::model::Environment;
use dbgate::security::audit::{AuditLog, AuditOperation, AuditRecord, AuditSubject, AuditTarget};
use serde_json::Value;
use tempfile::TempDir;

fn seed(state_home: &Path) {
    let log = AuditLog::open(
        state_home.join("dbgate").join("audit"),
        AuditLog::DEFAULT_MAX_FILE_BYTES,
    )
    .expect("trilha do teste");
    let blocked = DbgateError::BlockedExpensiveQuery {
        estimated_rows: 900_000,
        max_rows: 100_000,
        details: "`orders` ~900000".to_string(),
    };
    let entries: [(&str, Environment, &str, Result<u64, &DbgateError>); 3] = [
        ("dev-local", Environment::Dev, "SELECT 1", Ok(1)),
        (
            "prod-main",
            Environment::Prod,
            "SELECT * FROM orders WHERE note = 'cliente vip'",
            Err(&blocked),
        ),
        ("dev-local", Environment::Dev, "SELECT 2", Ok(1)),
    ];
    for (connection, environment, sql, outcome) in entries {
        let record = AuditRecord::new(
            &ExecutionContext::mcp(),
            AuditSubject {
                operation: AuditOperation::RunQuery,
                sql: Some(sql),
                tables: Vec::new(),
                process_id: None,
            },
            AuditTarget {
                connection: Some(connection.to_string()),
                environment: Some(environment),
            },
            outcome,
            Duration::from_millis(12),
        );
        log.append(&record).expect("gravação");
    }
}

fn audit(state_home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dbgate"))
        .arg("audit")
        .args(args)
        .env("XDG_STATE_HOME", state_home)
        .env("NO_COLOR", "1")
        .output()
        .expect("binário do dbgate")
}

fn stdout(output: &Output) -> String {
    assert!(
        output.status.success(),
        "saída {:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).expect("utf8")
}

#[test]
fn piped_output_is_full_jsonl_filtered_by_connection() {
    let state = TempDir::new().expect("tempdir");
    seed(state.path());

    let output = stdout(&audit(state.path(), &["-c", "dev-local", "-n", "5"]));
    let last = stdout(&audit(state.path(), &["-n", "1"]));

    let lines: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).expect("linha JSON"))
        .collect();
    assert_eq!(lines.len(), 2, "{output}");
    for line in &lines {
        assert_eq!(line["connection"], "dev-local");
        assert_eq!(line["sql"], "SELECT ?");
        assert_eq!(line["environment"], "dev");
        assert_eq!(line["decision"], "allow");
        assert!(line["request_id"].is_string());
    }
    assert_eq!(lines[0]["sql_hash"], lines[1]["sql_hash"]);
    assert_eq!(last.lines().count(), 1, "{last}");
}

#[test]
fn json_flag_returns_the_envelope_with_denials() {
    let state = TempDir::new().expect("tempdir");
    seed(state.path());

    let output = stdout(&audit(state.path(), &["--tail", "10"]));
    let json = stdout(
        &Command::new(env!("CARGO_BIN_EXE_dbgate"))
            .args(["--json", "audit", "-c", "prod-main"])
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("binário do dbgate"),
    );

    assert_eq!(output.lines().count(), 3);
    let document: Value = serde_json::from_str(&json).expect("envelope JSON");
    assert_eq!(document["total_rows"], 1);
    let row = &document["rows"][0];
    assert_eq!(row["decision"], "deny");
    assert_eq!(row["code"], "BLOCKED_EXPENSIVE_QUERY");
    assert_eq!(row["sql"], "SELECT * FROM orders WHERE note = ?");
    assert!(!json.contains("cliente vip"), "{json}");
}

#[test]
fn table_is_a_short_summary() {
    let state = TempDir::new().expect("tempdir");
    seed(state.path());

    let output = stdout(&audit(state.path(), &["-f", "table"]));

    let header = output.lines().next().expect("cabeçalho");
    assert!(header.contains("operation"), "{output}");
    assert!(header.contains("target"), "{output}");
    assert!(!header.contains("request_id"), "{output}");
    assert!(output.contains("BLOCKED_EXPENSIVE_QUERY"), "{output}");
}

#[test]
fn empty_trail_says_so_in_the_table() {
    let state = TempDir::new().expect("tempdir");

    let output = stdout(&audit(state.path(), &["-f", "table", "-c", "dev-local"]));
    let piped = stdout(&audit(state.path(), &[]));

    assert!(
        output.starts_with("Nenhuma operação da conexão \"dev-local\" na trilha"),
        "{output}"
    );
    assert_eq!(piped, "", "JSONL vazio para scripts");
}

#[test]
fn invalid_alias_is_refused() {
    let state = TempDir::new().expect("tempdir");

    let output = audit(state.path(), &["-c", "../fora"]);

    assert!(!output.status.success());
}
