//! Query Guard da escrita (`safe-write`): perfil, forma, filtro, freio de linhas, tabelas e
//! colunas protegidas nos valores gravados.

use dbgate::core::context::ExecutionContext;
use dbgate::core::error::{ErrorCode, Result};
use dbgate::core::model::{OutputPolicy, SecurityPolicy, SecurityProfile};
use dbgate::security::{MutationDecision, QueryGuard, StatementCategory};

fn safe_write() -> SecurityPolicy {
    let mut policy = SecurityPolicy::default_readonly();
    policy.profile = SecurityProfile::SafeWrite;
    policy.mcp_profile = SecurityProfile::SafeWrite;
    policy.max_affected_rows = 50;
    policy
}

fn with_delete() -> SecurityPolicy {
    let mut policy = safe_write();
    policy.allow_delete = true;
    policy
}

fn mutate_with(sql: &str, policy: &SecurityPolicy) -> Result<MutationDecision> {
    QueryGuard::validate_mutation(
        sql,
        policy,
        &OutputPolicy::default(),
        &ExecutionContext::mcp(),
    )
}

fn mutate(sql: &str) -> Result<MutationDecision> {
    mutate_with(sql, &with_delete())
}

fn assert_code(sql: &str, policy: &SecurityPolicy, expected: ErrorCode) {
    match mutate_with(sql, policy) {
        Ok(decision) => panic!(
            "`{sql}` deveria falhar com {expected:?}, passou como `{}`",
            decision.effective_sql
        ),
        Err(err) => assert_eq!(err.code(), expected, "`{sql}`: {err}"),
    }
}

#[test]
fn only_the_safe_write_profile_of_the_origin_writes() {
    let sql = "UPDATE orders SET status = 'paid' WHERE id = 7";
    for profile in [
        SecurityProfile::Readonly,
        SecurityProfile::Maintenance,
        SecurityProfile::Custom,
    ] {
        let mut policy = safe_write();
        policy.mcp_profile = profile;
        assert_code(sql, &policy, ErrorCode::BlockedProfile);
    }

    let mut cli_only = safe_write();
    cli_only.mcp_profile = SecurityProfile::Readonly;
    let output = OutputPolicy::default();
    QueryGuard::validate_mutation(sql, &cli_only, &output, &ExecutionContext::cli())
        .expect("a CLI usa `profile`, que é `safe-write`");
    let err = QueryGuard::validate_mutation(sql, &cli_only, &output, &ExecutionContext::mcp())
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::BlockedProfile);
}

#[test]
fn readonly_session_overrides_a_safe_write_profile() {
    let output = OutputPolicy::default();
    let readonly = ExecutionContext::mcp_readonly();

    let write = QueryGuard::validate_mutation(
        "UPDATE orders SET status = 'paid' WHERE id = 7",
        &safe_write(),
        &output,
        &readonly,
    )
    .unwrap_err();
    let read = QueryGuard::validate_with_redaction(
        "SELECT id FROM orders",
        &safe_write(),
        &output,
        &readonly,
        None,
    );

    assert_eq!(write.code(), ErrorCode::BlockedProfile);
    assert!(write.to_string().contains("readonly"), "{write}");
    read.expect("a sessão travada continua lendo");
}

#[test]
fn profile_is_checked_before_the_sql_is_read() {
    let policy = SecurityPolicy::default_readonly();
    assert_code("isto não é SQL", &policy, ErrorCode::BlockedProfile);
}

#[test]
fn accepts_single_table_mutations() {
    let update = mutate("UPDATE orders SET status = 'paid' WHERE id = 7").expect("UPDATE simples");
    assert_eq!(update.category, StatementCategory::Update);
    assert_eq!(update.target.table, "orders");
    assert_eq!(update.max_affected_rows, 50);

    let insert = mutate("INSERT INTO orders (id, status) VALUES (1, 'new'), (2, 'new')")
        .expect("INSERT com VALUES");
    assert_eq!(insert.category, StatementCategory::Insert);
    assert!(insert.limit_applied.is_none());

    let delete = mutate("DELETE FROM orders WHERE id = 7").expect("DELETE liberado");
    assert_eq!(delete.category, StatementCategory::Delete);

    for sql in [
        "INSERT INTO orders SET id = 3, status = 'new'",
        "INSERT IGNORE INTO orders (id) VALUES (4)",
        "INSERT INTO orders (id, status) VALUES (5, 'new') AS fresh ON DUPLICATE KEY UPDATE status = fresh.status",
        "UPDATE orders AS o SET o.status = 'paid' WHERE o.id = 7",
        "UPDATE app.orders SET status = 'paid' WHERE id = 7",
        "DELETE FROM orders AS o WHERE o.id = 7",
        "UPDATE orders SET total = total * 2 WHERE customer_id IN (SELECT id FROM customers WHERE vip = 1)",
    ] {
        mutate(sql).unwrap_or_else(|err| panic!("`{sql}` deveria passar: {err}"));
    }
}

#[test]
fn records_every_table_and_the_target() {
    let decision = mutate(
        "UPDATE orders SET status = 'late' WHERE customer_id IN (SELECT id FROM customers WHERE blocked = 1)",
    )
    .expect("UPDATE com subquery");
    assert_eq!(decision.target.table, "orders");
    let mut tables: Vec<_> = decision
        .referenced_tables
        .iter()
        .map(|table| table.table.as_str())
        .collect();
    tables.sort_unstable();
    assert_eq!(tables, ["customers", "orders"]);
}

#[test]
fn delete_needs_the_connection_opt_in() {
    assert_code(
        "DELETE FROM orders WHERE id = 7",
        &safe_write(),
        ErrorCode::BlockedDeleteDisabled,
    );
}

#[test]
fn update_and_delete_need_a_real_filter() {
    let policy = with_delete();
    for sql in [
        "UPDATE orders SET status = 'paid'",
        "DELETE FROM orders",
        "UPDATE orders SET status = 'paid' ORDER BY id LIMIT 5",
    ] {
        assert_code(sql, &policy, ErrorCode::BlockedMissingWhere);
    }
    for sql in [
        "UPDATE orders SET status = 'paid' WHERE 1 = 1",
        "UPDATE orders SET status = 'paid' WHERE TRUE",
        "UPDATE orders SET status = 'paid' WHERE id = id",
        "UPDATE orders SET status = 'paid' WHERE id = 7 OR 1",
        "DELETE FROM orders WHERE 1",
        "DELETE FROM orders WHERE note LIKE '%'",
    ] {
        assert_code(sql, &policy, ErrorCode::BlockedTautologicalWhere);
    }
}

#[test]
fn rejects_shapes_outside_single_table_dml() {
    let policy = with_delete();
    for sql in [
        "REPLACE INTO orders (id, status) VALUES (1, 'new')",
        "UPDATE orders o JOIN customers c ON c.id = o.customer_id SET o.status = 'late' WHERE c.blocked = 1",
        "DELETE o FROM orders o JOIN customers c ON c.id = o.customer_id WHERE c.blocked = 1",
        "DELETE FROM orders USING orders, customers WHERE orders.customer_id = customers.id",
        "WITH late AS (SELECT id FROM orders WHERE due < NOW()) UPDATE orders SET status = 'late' WHERE id IN (SELECT id FROM late)",
    ] {
        assert_code(sql, &policy, ErrorCode::BlockedMutationShape);
    }
}

#[test]
fn only_dml_goes_through_the_write_path() {
    let policy = with_delete();
    assert_code(
        "SELECT * FROM orders LIMIT 5",
        &policy,
        ErrorCode::InvalidInput,
    );
    for sql in [
        "DROP TABLE orders",
        "TRUNCATE TABLE orders",
        "ALTER TABLE orders ADD COLUMN x INT",
        "GRANT ALL ON *.* TO 'x'@'%'",
        "SET autocommit = 0",
        "CALL purge_orders()",
        "OPTIMIZE TABLE orders",
    ] {
        let err = mutate_with(sql, &policy).expect_err(sql);
        assert!(err.code().is_policy_denial(), "`{sql}`: {err}");
    }
    assert_code(
        "UPDATE orders SET status = 'a' WHERE id = 1; DELETE FROM orders WHERE id = 2",
        &policy,
        ErrorCode::BlockedMultipleStatements,
    );
}

#[test]
fn update_and_delete_get_a_brake_one_row_above_the_ceiling() {
    let update = mutate("UPDATE orders SET status = 'paid' WHERE id > 10;  -- fim").unwrap();
    assert_eq!(
        update.effective_sql,
        "UPDATE orders SET status = 'paid' WHERE id > 10 LIMIT 51"
    );
    assert_eq!(update.limit_applied, Some(51));
    assert_eq!(update.warnings.len(), 1);

    let delete = mutate("DELETE FROM orders WHERE id > 10 ORDER BY id").unwrap();
    assert_eq!(
        delete.effective_sql,
        "DELETE FROM orders WHERE id > 10 ORDER BY id LIMIT 51"
    );

    let within = mutate("UPDATE orders SET status = 'paid' WHERE id > 10 LIMIT 50").unwrap();
    assert_eq!(
        within.effective_sql,
        "UPDATE orders SET status = 'paid' WHERE id > 10 LIMIT 50"
    );
    assert!(within.limit_applied.is_none());
    assert!(within.warnings.is_empty());
}

#[test]
fn the_brake_keeps_backslash_literals_intact() {
    let sql = r"UPDATE orders SET note = 'a\\' WHERE id > 10";
    let decision = mutate(sql).expect("literal com barra invertida");
    assert_eq!(decision.effective_sql, format!("{sql} LIMIT 51"));
}

#[test]
fn limits_above_the_ceiling_are_refused_not_trimmed() {
    let policy = with_delete();
    for sql in [
        "UPDATE orders SET status = 'paid' WHERE id > 10 LIMIT 51",
        "DELETE FROM orders WHERE id > 10 LIMIT 1000",
        "INSERT INTO archive (id) SELECT id FROM orders WHERE id > 10 LIMIT 51",
        "INSERT INTO archive (id) SELECT id FROM orders WHERE id > 10 LIMIT 5, 51",
    ] {
        assert_code(sql, &policy, ErrorCode::BlockedAffectedRows);
    }
}

#[test]
fn insert_rows_are_counted_before_running() {
    let mut policy = safe_write();
    policy.max_affected_rows = 2;
    assert_code(
        "INSERT INTO orders (id) VALUES (1), (2), (3)",
        &policy,
        ErrorCode::BlockedAffectedRows,
    );
    mutate_with("INSERT INTO orders (id) VALUES (1), (2)", &policy).expect("duas linhas cabem");
}

#[test]
fn insert_select_gets_the_brake_on_its_source() {
    let decision = mutate("INSERT INTO archive (id) SELECT id FROM orders WHERE id > 10").unwrap();
    assert_eq!(
        decision.effective_sql,
        "INSERT INTO archive (id) SELECT id FROM orders WHERE id > 10 LIMIT 51"
    );
    assert_eq!(decision.target.table, "archive");

    mutate("INSERT INTO archive (id) SELECT id FROM orders WHERE id > 10 LIMIT 20 ON DUPLICATE KEY UPDATE id = archive.id")
        .expect("com `LIMIT` no `SELECT`, o upsert passa");
    assert_code(
        "INSERT INTO archive (id) SELECT id FROM orders WHERE id > 10 ON DUPLICATE KEY UPDATE id = archive.id",
        &with_delete(),
        ErrorCode::BlockedAffectedRows,
    );
}

#[test]
fn zero_ceiling_is_a_configuration_error() {
    let mut policy = safe_write();
    policy.max_affected_rows = 0;
    assert_code(
        "UPDATE orders SET status = 'paid' WHERE id = 7",
        &policy,
        ErrorCode::InvalidInput,
    );
}

#[test]
fn table_policy_covers_target_and_sources() {
    let mut policy = with_delete();
    policy.deny_tables = vec!["*_secrets".to_string()];
    for sql in [
        "UPDATE app_secrets SET value = 'x' WHERE id = 1",
        "INSERT INTO app_secrets (id) VALUES (1)",
        "DELETE FROM app_secrets WHERE id = 1",
        "UPDATE orders SET status = 'x' WHERE id IN (SELECT order_id FROM app_secrets)",
        "INSERT INTO orders (id) SELECT id FROM app_secrets LIMIT 1",
    ] {
        assert_code(sql, &policy, ErrorCode::BlockedTableAccess);
    }
    assert_code(
        "UPDATE mysql.user SET host = '%' WHERE user = 'root'",
        &policy,
        ErrorCode::BlockedSensitiveSchema,
    );
    assert_code(
        "UPDATE orders SET note = LOAD_FILE('/etc/passwd') WHERE id = 1",
        &policy,
        ErrorCode::BlockedDangerousFunction,
    );
}

#[test]
fn protected_columns_cannot_be_copied_elsewhere() {
    for sql in [
        "UPDATE users SET nickname = password WHERE id = 1",
        "UPDATE users SET nickname = CONCAT('x', password_hash) WHERE id = 1",
        "UPDATE users SET password = (SELECT api_token FROM users WHERE id = 2) WHERE id = 1",
        "UPDATE users SET password = (@copy := password) WHERE id = 1",
        "INSERT INTO notes (body) SELECT password FROM users LIMIT 1",
        "INSERT INTO notes SELECT * FROM users LIMIT 1",
        "INSERT INTO notes (body) VALUES ((SELECT password FROM users WHERE id = 1))",
        "INSERT INTO users (id, nickname) VALUES (1, 'a') ON DUPLICATE KEY UPDATE nickname = password",
        "INSERT INTO notes SET body = (SELECT api_token FROM users WHERE id = 1)",
    ] {
        assert_code(sql, &with_delete(), ErrorCode::BlockedSensitiveColumn);
    }
}

#[test]
fn protected_columns_can_be_written_and_filtered() {
    for sql in [
        "UPDATE users SET password = 'novo-hash' WHERE id = 1",
        "UPDATE users SET password = UPPER(password) WHERE id = 1",
        "UPDATE users SET nickname = 'x' WHERE password = 'abc'",
        "UPDATE users SET nickname = 'x' WHERE id IN (SELECT id FROM users WHERE api_token IS NULL)",
        "INSERT INTO users (id, password) VALUES (1, 'hash')",
        "INSERT INTO users (id, password) VALUES (1, 'hash') ON DUPLICATE KEY UPDATE password = VALUES(password)",
        "DELETE FROM users WHERE password = 'abc'",
    ] {
        mutate(sql).unwrap_or_else(|err| panic!("`{sql}` deveria passar: {err}"));
    }
}
