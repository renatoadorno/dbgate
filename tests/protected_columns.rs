//! Colunas protegidas pela redação no SQL: só sozinhas no SELECT principal ou em filtros.

use dbgate::core::context::ExecutionContext;
use dbgate::core::error::{ErrorCode, Result};
use dbgate::core::model::{OutputPolicy, RedactionAction, RedactionRule, SecurityPolicy};
use dbgate::security::{GuardDecision, QueryGuard};

fn check_with(sql: &str, output: &OutputPolicy) -> Result<GuardDecision> {
    QueryGuard::validate_with_redaction(
        sql,
        &SecurityPolicy::default_readonly(),
        output,
        &ExecutionContext::mcp(),
        None,
    )
}

fn check(sql: &str) -> Result<GuardDecision> {
    check_with(sql, &OutputPolicy::default())
}

fn assert_blocked(sql: &str, column: &str, place: &str) {
    let Err(err) = check(sql) else {
        panic!("`{sql}` deveria ser bloqueado");
    };
    assert_eq!(
        err.code(),
        ErrorCode::BlockedSensitiveColumn,
        "`{sql}`: {err}"
    );
    let message = err.to_string();
    assert!(
        message.contains(&format!("\"{column}\"")) && message.contains(place),
        "`{sql}`: {message}"
    );
}

#[test]
fn protected_columns_pass_alone_in_the_result_or_in_filters() {
    for sql in [
        "SELECT id, api_token FROM customers",
        "SELECT api_token AS t FROM customers",
        "SELECT c.api_token, `password` FROM customers c",
        "SELECT * FROM customers",
        "SELECT c.* FROM customers c",
        "SELECT id FROM customers WHERE api_token LIKE 'tok%' ORDER BY password_hash",
        "SELECT status, COUNT(DISTINCT api_token) FROM customers GROUP BY status HAVING COUNT(api_token) > 1",
        "SELECT api_token IS NULL AS sem_token, password IS NOT NULL FROM customers",
        "SELECT c.id FROM customers c JOIN sessions s ON s.token = c.api_token",
        "SELECT id FROM customers WHERE api_token IN (SELECT token FROM sessions)",
        "SELECT id FROM customers c WHERE EXISTS (SELECT * FROM sessions s WHERE s.token = c.api_token)",
        "SELECT t.id, t.api_token FROM (SELECT * FROM customers) t",
        "WITH c AS (SELECT * FROM customers) SELECT api_token FROM c",
        "SELECT (SELECT COUNT(*) FROM sessions s WHERE s.token = c.api_token) AS n FROM customers c",
        "SELECT ROW_NUMBER() OVER w AS n FROM customers WINDOW w AS (ORDER BY api_token)",
        "SELECT id FROM orders UNION SELECT id FROM customers",
        "EXPLAIN SELECT api_token FROM customers",
        "SHOW COLUMNS FROM customers",
    ] {
        if let Err(err) = check(sql) {
            panic!("`{sql}` deveria passar: {err}");
        }
    }
}

#[test]
fn protected_columns_inside_expressions_are_blocked() {
    for (sql, column) in [
        ("SELECT CONCAT(api_token, '') FROM customers", "api_token"),
        ("SELECT UPPER(password) AS p FROM users", "password"),
        ("SELECT LOWER(`Password`) FROM users", "Password"),
        (
            "SELECT JSON_OBJECT('k', u.api_token) FROM customers u",
            "api_token",
        ),
        ("SELECT GROUP_CONCAT(api_token) FROM customers", "api_token"),
        ("SELECT SUBSTRING(cpf, 1, 3) FROM people", "cpf"),
        (
            "SELECT MATCH (api_token) AGAINST ('tok') FROM customers",
            "api_token",
        ),
        (
            "EXPLAIN SELECT CONCAT(api_token) FROM customers",
            "api_token",
        ),
    ] {
        assert_blocked(sql, column, "uma expressão da lista do SELECT");
    }
}

#[test]
fn renaming_paths_cannot_carry_protected_columns() {
    for (sql, column, place) in [
        (
            "SELECT email FROM customers UNION SELECT api_token FROM customers",
            "api_token",
            "um ramo de UNION",
        ),
        (
            "SELECT id, email FROM customers UNION ALL SELECT * FROM customers",
            "*",
            "um ramo de UNION",
        ),
        (
            "SELECT id FROM orders UNION TABLE customers",
            "*",
            "um ramo de UNION",
        ),
        (
            "SELECT p FROM (SELECT api_token AS p FROM customers) t",
            "api_token",
            "a lista de uma tabela derivada ou CTE",
        ),
        (
            "WITH x AS (SELECT api_token AS p FROM customers) SELECT p FROM x",
            "api_token",
            "a lista de uma tabela derivada ou CTE",
        ),
        (
            "SELECT p FROM (SELECT * FROM customers) AS t(a, b, c, d, e, p)",
            "*",
            "com lista de colunas",
        ),
        (
            "WITH x(a, b, c, d, e, p) AS (SELECT * FROM customers) SELECT p FROM x",
            "*",
            "com lista de colunas",
        ),
        (
            "SELECT (SELECT api_token FROM customers LIMIT 1) AS x",
            "api_token",
            "uma subquery na lista do SELECT",
        ),
        (
            "SELECT (SELECT * FROM vault LIMIT 1) AS x",
            "*",
            "uma subquery na lista do SELECT",
        ),
        (
            "SELECT t.v FROM customers c, LATERAL (SELECT c.api_token AS v) t",
            "api_token",
            "a lista de uma tabela derivada ou CTE",
        ),
        (
            "SELECT jt.x FROM customers c, JSON_TABLE(c.api_token, '$' COLUMNS (x TEXT PATH '$')) jt",
            "api_token",
            "uma função de tabela",
        ),
    ] {
        assert_blocked(sql, column, place);
    }
}

#[test]
fn assignment_cannot_stash_a_protected_value_anywhere() {
    for (sql, column) in [
        (
            "SELECT id FROM customers WHERE (@v := api_token) IS NOT NULL",
            "api_token",
        ),
        ("SELECT COUNT(@v := api_token) FROM customers", "api_token"),
        ("SELECT @v := password FROM users", "password"),
    ] {
        assert_blocked(sql, column, "uma atribuição a variável");
    }
}

#[test]
fn only_the_traditional_plan_is_explained() {
    for (sql, option) in [
        ("EXPLAIN ANALYZE SELECT id FROM orders", "ANALYZE"),
        ("EXPLAIN FORMAT=JSON SELECT id FROM orders", "FORMAT=JSON"),
        ("EXPLAIN FORMAT=TREE SELECT id FROM orders", "FORMAT=TREE"),
        ("DESC FORMAT=JSON SELECT id FROM orders", "FORMAT=JSON"),
    ] {
        assert_blocked(sql, option, "um EXPLAIN cujo plano cita valores");
    }
    for sql in ["EXPLAIN SELECT id FROM orders", "DESCRIBE customers"] {
        if let Err(err) = check(sql) {
            panic!("`{sql}` deveria passar: {err}");
        }
    }
}

#[test]
fn the_protected_set_follows_the_connection_rules() {
    let custom = OutputPolicy {
        redaction_rules: vec![RedactionRule {
            column_pattern: "email".to_string(),
            action: RedactionAction::Mask,
        }],
        ..OutputPolicy::default()
    };
    let unprotected = OutputPolicy {
        redaction_rules: Vec::new(),
        ..OutputPolicy::default()
    };

    let email = check_with("SELECT UPPER(email) FROM customers", &custom)
        .expect_err("`email` é protegida pela regra da conexão");
    assert_eq!(email.code(), ErrorCode::BlockedSensitiveColumn);
    check_with("SELECT CONCAT(api_token) FROM customers", &custom)
        .expect("sem `*token*` nas regras, `api_token` é coluna comum");
    check_with("SELECT CONCAT(password) FROM users", &unprotected)
        .expect("sem regras de redação nada é protegido");
}
