use dbgate::core::context::{ExecutionContext, ExecutionSource};
use dbgate::core::error::ErrorCode;
use dbgate::core::model::{SecurityPolicy, SecurityProfile};
use dbgate::security::{QueryGuard, StatementCategory};

fn default_policy() -> SecurityPolicy {
    SecurityPolicy::default_readonly()
}

#[test]
fn allows_valid_readonly_queries() {
    let policy = default_policy();
    let ctx = ExecutionContext::mcp();

    let d1 = QueryGuard::validate_readonly(
        "SELECT id, total FROM orders WHERE status = 'paid' LIMIT 10",
        &policy,
        &ctx,
        None,
    )
    .expect("SELECT com LIMIT deveria ser permitido");
    assert_eq!(d1.category, StatementCategory::Select);
    assert_eq!(d1.request_id, ctx.request_id);
    assert_eq!(d1.source, ExecutionSource::Mcp);
    assert!(d1.limit_applied.is_none());
    assert_eq!(d1.referenced_tables.len(), 1);
    assert_eq!(d1.referenced_tables[0].table, "orders");

    let d2 = QueryGuard::validate_readonly(
        "WITH recent AS (SELECT id, customer_id FROM orders WHERE created_at >= '2026-01-01') SELECT r.id FROM recent r LIMIT 25",
        &policy,
        &ctx,
        None,
    )
    .expect("CTE readonly deveria ser permitida");
    assert_eq!(d2.referenced_tables.len(), 1);
    assert_eq!(d2.referenced_tables[0].table, "orders");

    let d3 = QueryGuard::validate_readonly(
        "SELECT id FROM orders UNION ALL SELECT id FROM archived_orders LIMIT 50",
        &policy,
        &ctx,
        None,
    )
    .expect("UNION readonly deveria ser permitido");
    assert_eq!(d3.referenced_tables.len(), 2);

    for sql in [
        "SHOW TABLES",
        "SHOW CREATE TABLE orders",
        "SHOW VARIABLES LIKE 'version'",
        "SHOW INDEX FROM orders",
        "SHOW TABLE STATUS",
        "DESCRIBE orders",
        "EXPLAIN SELECT id FROM orders WHERE id = 1",
    ] {
        assert!(
            QueryGuard::validate_readonly(sql, &policy, &ctx, None).is_ok(),
            "consulta de inspeção `{sql}` deveria ser permitida"
        );
    }
}

#[test]
fn allows_executable_comment_marker_inside_string_literal() {
    let policy = default_policy();
    let ctx = ExecutionContext::mcp();

    let decision = QueryGuard::validate_readonly(
        "SELECT id FROM posts WHERE body LIKE '%/*!50000%' LIMIT 5",
        &policy,
        &ctx,
        None,
    )
    .expect("sequência dentro de literal string não deve gerar falso positivo");

    assert_eq!(decision.category, StatementCategory::Select);
}

#[test]
fn blocks_mysql_executable_comments_and_session_override_hints() {
    let policy = default_policy();
    let ctx = ExecutionContext::mcp();

    for sql in [
        "SELECT 1 /*!50000 UNION SELECT user FROM mysql.user */",
        "/*!50000 DROP TABLE orders */",
        "SELECT /*+ MAX_EXECUTION_TIME(0) */ * FROM orders LIMIT 10",
        "SELECT /*+ SET_VAR(max_execution_time=0) */ * FROM orders LIMIT 10",
        "SELECT 1--1 /*!50000 UNION SELECT id FROM orders */",
        "SELECT 1 --1 /*!50000 UNION SELECT id FROM orders */",
    ] {
        let err = QueryGuard::validate_readonly(sql, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedExecutableComment,
            "SQL `{sql}` deveria ser bloqueado como comentário executável/hint perigoso"
        );
    }
}

#[test]
fn blocks_multiple_statements_and_hidden_mutations() {
    let policy = default_policy();
    let ctx = ExecutionContext::mcp();

    for multi in [
        "SELECT 1; DROP TABLE orders",
        "SELECT id FROM orders LIMIT 1; SELECT id FROM users LIMIT 1",
    ] {
        let err = QueryGuard::validate_readonly(multi, &policy, &ctx, None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::BlockedMultipleStatements);
    }

    let hidden = "/* SELECT 1 */ DELETE FROM orders WHERE id = 1";
    let err = QueryGuard::validate_readonly(hidden, &policy, &ctx, None).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BlockedReadonlyMode);

    let only_comment = "/* apenas um comentario */";
    let err_empty = QueryGuard::validate_readonly(only_comment, &policy, &ctx, None).unwrap_err();
    assert_eq!(err_empty.code(), ErrorCode::InvalidInput);
}

#[test]
fn blocks_oversized_queries() {
    let mut policy = default_policy();
    policy.max_query_bytes = 64;
    let ctx = ExecutionContext::mcp();

    let huge = format!("SELECT '{}' FROM orders LIMIT 1", "a".repeat(120));
    let err = QueryGuard::validate_readonly(&huge, &policy, &ctx, None).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BlockedQueryTooLarge);
}

#[test]
fn blocks_dml_ddl_dcl_dynamic_sql_and_admin_statements() {
    let policy = default_policy();
    let ctx = ExecutionContext::mcp();

    for dml_or_maint in [
        "INSERT INTO orders (id) VALUES (1)",
        "REPLACE INTO orders (id) VALUES (1)",
        "UPDATE orders SET status = 'canceled' WHERE id = 1",
        "DELETE FROM orders WHERE id = 1",
        "OPTIMIZE TABLE orders",
    ] {
        let err = QueryGuard::validate_readonly(dml_or_maint, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedReadonlyMode,
            "esperado BlockedReadonlyMode para `{dml_or_maint}`"
        );
    }

    for forbidden in [
        "DROP TABLE orders",
        "TRUNCATE TABLE orders",
        "ALTER TABLE orders ADD COLUMN note VARCHAR(50)",
        "CREATE TABLE tmp_x (id INT)",
        "GRANT ALL PRIVILEGES ON *.* TO 'attacker'@'%'",
        "REVOKE SELECT ON app.* FROM 'ro'@'%'",
        "PREPARE stmt FROM 'DROP TABLE orders'",
        "EXECUTE stmt",
        "DEALLOCATE PREPARE stmt",
        "CALL sp_purge_old_data()",
        "SET GLOBAL read_only = OFF",
        "SET @x = 1",
        "USE other_database",
        "USE `other_database`",
        "FLUSH PRIVILEGES",
        "LOCK TABLES orders WRITE",
        "START TRANSACTION",
        "HANDLER orders OPEN",
        "SHUTDOWN",
        "DO SLEEP(5)",
        "SHOW GRANTS",
        "SHOW MASTER STATUS",
        "SHOW ENGINE INNODB STATUS",
    ] {
        let err = QueryGuard::validate_readonly(forbidden, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedStatementType,
            "esperado BlockedStatementType para `{forbidden}`"
        );
    }
}

#[test]
fn blocks_locking_reads_and_file_exports() {
    let policy = default_policy();
    let ctx = ExecutionContext::mcp();

    for locking_sql in [
        "SELECT * FROM orders WHERE id = 1 FOR UPDATE",
        "SELECT * FROM orders WHERE id = 1 FOR SHARE",
        "SELECT * FROM orders WHERE id = 1 LOCK IN SHARE MODE",
        "SELECT * FROM orders WHERE id = 1 FOR UPDATE NOWAIT",
        "SELECT * FROM orders WHERE id IN (SELECT order_id FROM order_items FOR UPDATE) LIMIT 5",
    ] {
        let err = QueryGuard::validate_readonly(locking_sql, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedLockingRead,
            "esperado BlockedLockingRead para `{locking_sql}`"
        );
    }

    for export_sql in [
        "SELECT * FROM users INTO OUTFILE '/tmp/users.csv'",
        "SELECT * FROM users INTO OUTFILE '/tmp/users.csv' FIELDS TERMINATED BY ','",
        "SELECT id FROM users INTO DUMPFILE '/tmp/users.bin'",
        "SELECT id INTO @v FROM orders LIMIT 1",
        "SELECT id FROM orders UNION SELECT id FROM t INTO OUTFILE '/tmp/x'",
    ] {
        let err = QueryGuard::validate_readonly(export_sql, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedFileExport,
            "esperado BlockedFileExport para `{export_sql}`"
        );
    }
}

#[test]
fn blocks_explain_on_mutations_and_dangerous_functions() {
    let policy = default_policy();
    let ctx = ExecutionContext::mcp();

    let err_explain_del = QueryGuard::validate_readonly(
        "EXPLAIN DELETE FROM orders WHERE id = 1",
        &policy,
        &ctx,
        None,
    )
    .unwrap_err();
    assert_eq!(err_explain_del.code(), ErrorCode::BlockedReadonlyMode);

    let err_explain_upd = QueryGuard::validate_readonly(
        "EXPLAIN UPDATE orders SET total = 0 WHERE id = 1",
        &policy,
        &ctx,
        None,
    )
    .unwrap_err();
    assert_eq!(err_explain_upd.code(), ErrorCode::BlockedReadonlyMode);

    for dangerous in [
        "SELECT SLEEP(10)",
        "SELECT id FROM orders WHERE SLEEP(1) = 0 LIMIT 1",
        "SELECT BENCHMARK(1000000, MD5('x'))",
        "SELECT LOAD_FILE('/etc/passwd')",
        "SELECT GET_LOCK('my_lock', 5)",
        "SELECT mysql.SLEEP(2)",
        "EXPLAIN ANALYZE SELECT SLEEP(3)",
        "SELECT SLEEP (5)",
    ] {
        let err = QueryGuard::validate_readonly(dangerous, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedDangerousFunction,
            "esperado BlockedDangerousFunction para `{dangerous}`"
        );
    }
}

#[test]
fn blocks_mysql_system_schema_and_show_metadata_bypasses() {
    let ctx = ExecutionContext::mcp();
    let mut policy = default_policy();
    policy.deny_tables = vec!["*_secrets".to_string(), "audit_*".to_string()];

    for sys_sql in [
        "SELECT user FROM mysql.user LIMIT 5",
        "SELECT * FROM MYSQL.global_priv LIMIT 5",
        "DESCRIBE mysql.user",
        "SHOW CREATE TABLE mysql.user",
        "SHOW TABLES FROM mysql",
        "SHOW COLUMNS FROM mysql.user",
        "SHOW INDEX FROM mysql.user",
        "SHOW INDEX FROM user FROM mysql",
        "SHOW TABLE STATUS FROM mysql",
        "SELECT * FROM `MySQL`.`User` LIMIT 1",
        "SELECT 1 FROM dual WHERE EXISTS (SELECT 1 FROM mysql.user)",
        "SELECT 1 UNION TABLE mysql.user",
    ] {
        let err = QueryGuard::validate_readonly(sys_sql, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedSensitiveSchema,
            "esperado BlockedSensitiveSchema para `{sys_sql}`"
        );
    }

    for denied in [
        "SELECT * FROM payment_secrets LIMIT 5",
        "SELECT o.id FROM orders o JOIN audit_events a ON a.order_id = o.id LIMIT 5",
        "SELECT id FROM orders WHERE id IN (SELECT ref_id FROM user_secrets) LIMIT 5",
        "DESCRIBE audit_logs",
        "SHOW CREATE TABLE app_secrets",
        "SHOW INDEX FROM app_secrets",
        "SHOW INDEX FROM app.app_secrets",
        "SELECT id FROM orders UNION TABLE payment_secrets",
    ] {
        let err = QueryGuard::validate_readonly(denied, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedTableAccess,
            "esperado BlockedTableAccess para `{denied}`"
        );
    }
}

#[test]
fn blocks_sources_that_carry_sql_of_other_sessions() {
    let ctx = ExecutionContext::mcp();
    let policy = default_policy();

    for sql in [
        "SHOW PROCESSLIST",
        "SHOW FULL PROCESSLIST",
        "SELECT INFO FROM information_schema.PROCESSLIST",
        "SELECT trx_query FROM INFORMATION_SCHEMA.innodb_trx",
        "SELECT lock_data FROM information_schema.INNODB_LOCKS",
        "SELECT SQL_TEXT FROM performance_schema.events_statements_history",
        "SELECT * FROM PERFORMANCE_SCHEMA.threads",
        "SELECT current_statement FROM sys.session",
        "SELECT * FROM `sys`.`x$processlist`",
        "SELECT sys.ps_thread_stack(1, FALSE)",
        "SELECT id FROM orders WHERE note IN (SELECT INFO FROM information_schema.PROCESSLIST)",
        "SELECT 1 UNION TABLE performance_schema.threads",
        "EXPLAIN SELECT * FROM performance_schema.threads",
    ] {
        let err = QueryGuard::validate_readonly(sql, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedSensitiveSchema,
            "esperado BlockedSensitiveSchema para `{sql}`: {err}"
        );
    }

    for sql in [
        "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()",
        "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_NAME = 'orders'",
        "SELECT app.order_total(id) FROM orders",
        "SELECT id FROM processlist",
    ] {
        if let Err(err) = QueryGuard::validate_readonly(sql, &policy, &ctx, None) {
            panic!("`{sql}` deveria passar: {err}");
        }
    }
}

#[test]
fn blocks_cte_shadowing_and_scope_leak_bypasses() {
    let ctx = ExecutionContext::mcp();
    let mut policy = default_policy();
    policy.deny_tables = vec!["*_secrets".to_string()];

    for bypass in [
        "WITH payment_secrets AS (SELECT * FROM payment_secrets) SELECT * FROM payment_secrets LIMIT 5",
        "WITH RECURSIVE payment_secrets AS (SELECT * FROM payment_secrets) SELECT * FROM payment_secrets LIMIT 5",
        "WITH RECURSIVE payment_secrets AS (SELECT id FROM payment_secrets UNION ALL SELECT id FROM payment_secrets) SELECT * FROM payment_secrets LIMIT 5",
        "SELECT 1 WHERE 1 IN (WITH user_secrets AS (SELECT 1) SELECT 1) UNION SELECT * FROM user_secrets LIMIT 5",
        "SELECT * FROM (WITH user_secrets AS (SELECT 1) SELECT 1) t UNION SELECT * FROM user_secrets LIMIT 5",
    ] {
        let err = QueryGuard::validate_readonly(bypass, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedTableAccess,
            "CTE bypass `{bypass}` deveria ser bloqueado"
        );
    }

    policy.allow_tables = vec!["orders".to_string(), "order_*".to_string()];

    let ok_cte = QueryGuard::validate_readonly(
        "WITH resumo AS (SELECT id FROM orders) SELECT r.id FROM resumo r JOIN order_items oi ON oi.order_id = r.id LIMIT 10",
        &policy,
        &ctx,
        None,
    );
    assert!(
        ok_cte.is_ok(),
        "CTE legítima com tabelas na allowlist deveria passar"
    );

    let ok_recursive = QueryGuard::validate_readonly(
        "WITH RECURSIVE tree AS (SELECT id, parent_id FROM orders WHERE parent_id IS NULL UNION ALL SELECT o.id, o.parent_id FROM orders o JOIN tree t ON o.parent_id = t.id) SELECT * FROM tree LIMIT 10",
        &policy,
        &ctx,
        None,
    );
    assert!(
        ok_recursive.is_ok(),
        "CTE recursiva legítima sobre tabela permitida deveria passar"
    );

    let multi_branch = QueryGuard::validate_readonly(
        "WITH RECURSIVE r AS (SELECT id AS n FROM orders WHERE parent_id IS NULL UNION ALL SELECT n + 1 FROM r WHERE n < 3 UNION ALL SELECT n FROM r WHERE n = 1) SELECT * FROM r LIMIT 10",
        &policy,
        &ctx,
        None,
    )
    .expect("CTE recursiva com vários ramos recursivos deveria passar");
    assert_eq!(multi_branch.referenced_tables.len(), 1);
    assert_eq!(multi_branch.referenced_tables[0].table, "orders");

    let err_not_allowed =
        QueryGuard::validate_readonly("SELECT id FROM customers LIMIT 5", &policy, &ctx, None)
            .unwrap_err();
    assert_eq!(err_not_allowed.code(), ErrorCode::BlockedTableAccess);

    let err_table_status =
        QueryGuard::validate_readonly("SHOW TABLE STATUS", &policy, &ctx, None).unwrap_err();
    assert_eq!(err_table_status.code(), ErrorCode::BlockedTableAccess);
}

#[test]
fn enforces_and_injects_limit_including_window_functions() {
    let ctx = ExecutionContext::mcp();
    let mut policy = default_policy();
    policy.max_rows = 200;
    policy.auto_limit = true;

    let d1 = QueryGuard::validate_readonly(
        "SELECT id FROM orders WHERE active = 1",
        &policy,
        &ctx,
        None,
    )
    .expect("deveria injetar LIMIT");
    assert_eq!(d1.limit_applied, Some(200));
    assert!(d1.effective_sql.to_ascii_uppercase().contains("LIMIT 200"));
    assert!(!d1.warnings.is_empty());

    let d2 = QueryGuard::validate_readonly("SELECT id FROM orders LIMIT 5000", &policy, &ctx, None)
        .expect("deveria reduzir LIMIT");
    assert_eq!(d2.limit_applied, Some(200));
    assert!(d2.effective_sql.to_ascii_uppercase().contains("LIMIT 200"));

    let d3 =
        QueryGuard::validate_readonly("SELECT id FROM orders LIMIT 50, 1000", &policy, &ctx, None)
            .expect("deveria reduzir LIMIT offset, count");
    assert_eq!(d3.limit_applied, Some(200));
    assert!(
        d3.effective_sql
            .to_ascii_uppercase()
            .contains("LIMIT 50, 200")
    );

    // Funções de janela retornam uma linha por registro e exigem LIMIT.
    for window_sql in [
        "SELECT COUNT(*) OVER () FROM big",
        "SELECT SUM(x) OVER (PARTITION BY y) FROM big",
        "SELECT COUNT(*) + SUM(x) OVER () FROM big",
    ] {
        let decision = QueryGuard::validate_readonly(window_sql, &policy, &ctx, None)
            .expect("auto_limit deveria injetar LIMIT em função de janela");
        assert_eq!(
            decision.limit_applied,
            Some(200),
            "esperado LIMIT automático para `{window_sql}`"
        );
    }

    let d_count =
        QueryGuard::validate_readonly("SELECT COUNT(*) AS total FROM orders", &policy, &ctx, None)
            .expect("COUNT(*) sem GROUP BY deveria passar sem reescrita");
    assert!(d_count.limit_applied.is_none());
    assert!(!d_count.effective_sql.to_ascii_uppercase().contains("LIMIT"));

    let d_ver = QueryGuard::validate_readonly("SELECT VERSION()", &policy, &ctx, None)
        .expect("SELECT VERSION() deveria passar sem LIMIT");
    assert!(d_ver.limit_applied.is_none());

    let d_u64_max = QueryGuard::validate_readonly(
        "SELECT id FROM orders LIMIT 18446744073709551615",
        &policy,
        &ctx,
        None,
    )
    .expect("LIMIT no teto de u64 deveria ser reduzido");
    assert_eq!(d_u64_max.effective_sql, "SELECT id FROM orders LIMIT 200");

    policy.auto_limit = false;
    for strict_missing in [
        "SELECT id FROM orders",
        "SELECT COUNT(*) OVER () FROM big",
        "SELECT SUM(x) OVER (PARTITION BY y) FROM big",
    ] {
        let err = QueryGuard::validate_readonly(strict_missing, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedLimitExceeded,
            "esperado BlockedLimitExceeded em modo estrito para `{strict_missing}`"
        );
    }

    let err_excess =
        QueryGuard::validate_readonly("SELECT id FROM orders LIMIT 999", &policy, &ctx, None)
            .unwrap_err();
    assert_eq!(err_excess.code(), ErrorCode::BlockedLimitExceeded);

    let ok_exact =
        QueryGuard::validate_readonly("SELECT id FROM orders LIMIT 100", &policy, &ctx, None);
    assert!(ok_exact.is_ok());
}

fn assert_rewrite_is_stable(sql: &str, policy: &SecurityPolicy, expected_effective: &str) {
    let ctx = ExecutionContext::mcp();
    let decision = QueryGuard::validate_readonly(sql, policy, &ctx, None)
        .unwrap_or_else(|err| panic!("`{sql}` deveria passar, mas falhou com {:?}", err.code()));
    assert_eq!(
        decision.effective_sql, expected_effective,
        "SQL efetivo de `{sql}`"
    );

    let revalidated = QueryGuard::validate_readonly(&decision.effective_sql, policy, &ctx, None)
        .unwrap_or_else(|err| {
            panic!(
                "SQL efetivo `{}` deveria passar no guard, mas falhou com {:?}",
                decision.effective_sql,
                err.code()
            )
        });
    assert_eq!(
        revalidated.limit_applied, None,
        "SQL efetivo `{}` não deveria precisar de nova reescrita",
        decision.effective_sql
    );
    assert_eq!(
        revalidated.referenced_tables, decision.referenced_tables,
        "SQL efetivo `{}` deveria referenciar as mesmas tabelas",
        decision.effective_sql
    );
}

#[test]
fn limit_rewrite_preserves_original_text_byte_for_byte() {
    let mut policy = default_policy();
    policy.max_rows = 200;
    policy.deny_tables = vec!["*_secrets".to_string()];

    let smuggling = r"SELECT * FROM t WHERE a = '\\' UNION SELECT * FROM t2 WHERE b = ' UNION SELECT * FROM app_secrets -- '";
    assert_rewrite_is_stable(smuggling, &policy, &format!("{smuggling} LIMIT 200"));

    let windows_path = r"SELECT id FROM files WHERE path LIKE 'C:\\temp\\%'";
    assert_rewrite_is_stable(windows_path, &policy, &format!("{windows_path} LIMIT 200"));

    assert_rewrite_is_stable(
        "SELECT id FROM orders -- comentário final",
        &policy,
        "SELECT id FROM orders LIMIT 200",
    );
    assert_rewrite_is_stable(
        "SELECT id FROM orders; -- fim",
        &policy,
        "SELECT id FROM orders LIMIT 200",
    );
    assert_rewrite_is_stable(
        "SELECT id FROM orders # comentário estilo MySQL",
        &policy,
        "SELECT id FROM orders LIMIT 200",
    );
    assert_rewrite_is_stable(
        r"SELECT id FROM t WHERE note = '\\' LIMIT 5000",
        &policy,
        r"SELECT id FROM t WHERE note = '\\' LIMIT 200",
    );
    assert_rewrite_is_stable(
        "SELECT 'ação' AS rótulo, id\nFROM orders\nLIMIT 10, 5000 -- fim",
        &policy,
        "SELECT 'ação' AS rótulo, id\nFROM orders\nLIMIT 10, 200",
    );
    assert_rewrite_is_stable(
        "EXPLAIN ANALYZE SELECT id FROM orders",
        &policy,
        "EXPLAIN ANALYZE SELECT id FROM orders LIMIT 200",
    );
}

#[test]
fn rejects_limit_forms_mysql_does_not_accept() {
    let policy = default_policy();
    let ctx = ExecutionContext::mcp();

    let err = QueryGuard::validate_readonly("SELECT id FROM orders LIMIT ALL", &policy, &ctx, None)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SqlSyntaxError);

    for sql in [
        "SELECT id FROM orders OFFSET 10",
        "SELECT id FROM orders LIMIT ?",
        "SELECT id FROM orders LIMIT @x",
        "SELECT id FROM orders LIMIT -1",
    ] {
        let err = QueryGuard::validate_readonly(sql, &policy, &ctx, None).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::BlockedLimitExceeded,
            "esperado BlockedLimitExceeded para `{sql}`"
        );
    }
}

#[test]
fn every_supported_profile_reads_and_custom_fails_closed() {
    for profile in [
        SecurityProfile::Readonly,
        SecurityProfile::SafeWrite,
        SecurityProfile::Maintenance,
    ] {
        let mut policy = default_policy();
        policy.mcp_profile = profile;
        QueryGuard::validate_readonly("SELECT 1", &policy, &ExecutionContext::mcp(), None)
            .unwrap_or_else(|err| panic!("`{profile}` deveria ler: {err}"));
    }

    let mut policy = default_policy();
    policy.profile = SecurityProfile::Custom;
    let mcp_ctx = ExecutionContext::mcp();
    assert!(QueryGuard::validate_readonly("SELECT 1", &policy, &mcp_ctx, None).is_ok());
    let cli_ctx = ExecutionContext::cli();
    let err = QueryGuard::validate_readonly("SELECT 1", &policy, &cli_ctx, None).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BlockedProfile);
}

#[test]
fn the_read_path_never_writes_even_under_safe_write() {
    let mut policy = default_policy();
    policy.mcp_profile = SecurityProfile::SafeWrite;
    let err = QueryGuard::validate_readonly(
        "UPDATE orders SET status = 'paid' WHERE id = 7",
        &policy,
        &ExecutionContext::mcp(),
        None,
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::BlockedReadonlyMode);
}
