use dbgate::core::error::ErrorCode;
use dbgate::core::model::{BytePreview, CellValue, ColumnMeta, QueryResultSet, SecurityPolicy};
use dbgate::db::identifiers::{RequestedTable, quote_identifier, unqualified_table_name};
use dbgate::modules::inspection::table_filter_pattern;
use dbgate::modules::rows::{mask_sql_columns, retain_permitted_tables, stack_by_table};
use dbgate::security::TableRef;
use dbgate::security::literals::mask_literals;
use dbgate::security::tables::TablePolicy;

fn column(name: &str) -> ColumnMeta {
    ColumnMeta {
        name: name.to_string(),
        type_name: "VARCHAR".to_string(),
        origin: None,
    }
}

fn text(value: &str) -> CellValue {
    CellValue::String(value.to_string())
}

fn result(columns: &[&str], rows: Vec<Vec<CellValue>>) -> QueryResultSet {
    let mut metas = Vec::new();
    for name in columns {
        metas.push(column(name));
    }
    QueryResultSet {
        connection: "dev".to_string(),
        columns: metas,
        row_count: rows.len(),
        rows,
        execution_ms: 1,
        executed_sql: "SELECT 1".to_string(),
        limit_applied: None,
        warnings: Vec::new(),
    }
}

fn policy_denying(patterns: &[&str]) -> TablePolicy {
    let mut policy = SecurityPolicy::default_readonly();
    let mut deny = Vec::new();
    for pattern in patterns {
        deny.push(pattern.to_string());
    }
    policy.deny_tables = deny;
    TablePolicy::compile(&policy).expect("política válida")
}

#[test]
fn literals_in_foreign_sql_become_placeholders() {
    assert_eq!(
        mask_literals("UPDATE users SET password = 'hunter2' WHERE id = 42"),
        "UPDATE users SET password = ? WHERE id = ?"
    );
    assert_eq!(
        mask_literals(r#"SELECT "s3cr3t", 'it''s', 'a\'b', 0x1F, 1.5e3"#),
        "SELECT ?, ?, ?, ?, ?"
    );
}

#[test]
fn identifiers_with_digits_survive_masking() {
    assert_eq!(
        mask_literals("SELECT col2 FROM `t1` JOIN `odd``9` ON t1.a = `odd``9`.b2"),
        "SELECT col2 FROM `t1` JOIN `odd``9` ON t1.a = `odd``9`.b2"
    );
}

#[test]
fn truncated_literal_hides_the_rest() {
    assert_eq!(
        mask_literals("INSERT INTO t VALUES ('4111 1111 1111"),
        "INSERT INTO t VALUES (?"
    );
}

#[test]
fn comments_are_dropped_and_cannot_unmask_what_follows() {
    assert_eq!(
        mask_literals("SELECT /* fix ` */ * FROM t WHERE pw = 'hunter2' AND cpf = 12345678900"),
        "SELECT   * FROM t WHERE pw = ? AND cpf = ?"
    );
    assert_eq!(mask_literals("SELECT 1 /* senha=hunter2 */"), "SELECT ?  ");
    assert_eq!(
        mask_literals("# token abc123\nSELECT 2 -- cpf 123"),
        " \nSELECT ?  "
    );
    assert_eq!(
        mask_literals("UPDATE t SET a = 1--1"),
        "UPDATE t SET a = ?--?",
        "`--` sem espaço é subtração no MySQL"
    );
    assert_eq!(mask_literals("SELECT 1 /* sem fim 'x"), "SELECT ?  ");
}

#[test]
fn unclosed_identifier_hides_the_rest() {
    assert_eq!(
        mask_literals("SELECT `col FROM t WHERE pw = 'hunter2'"),
        "SELECT ?"
    );
}

#[test]
fn table_names_are_validated_before_reaching_sql() {
    assert_eq!(
        RequestedTable::parse("  orders ")
            .expect("nome válido")
            .as_str(),
        "orders"
    );
    for invalid in ["", "   ", "app.orders", "bad\nname", &"x".repeat(65)] {
        let err = RequestedTable::parse(invalid).expect_err("nome inválido deveria falhar");
        assert_eq!(err.code(), ErrorCode::InvalidInput, "entrada: {invalid:?}");
    }
}

#[test]
fn locked_table_names_lose_schema_and_quotes() {
    assert_eq!(unqualified_table_name("orders"), "orders");
    assert_eq!(unqualified_table_name("`app`.`orders`"), "orders");
    assert_eq!(
        unqualified_table_name("`app`.`orders` /* Partition `p0` */"),
        "orders"
    );
    assert_eq!(unqualified_table_name("`app`.`odd``name`"), "odd`name");
}

#[test]
fn identifiers_are_quoted_with_doubled_backticks() {
    assert_eq!(quote_identifier("orders"), "`orders`");
    assert_eq!(
        quote_identifier("x` FROM mysql.user -- "),
        "`x`` FROM mysql.user -- `"
    );
}

#[test]
fn table_policy_blocks_denied_and_unlisted_tables() {
    let mut policy = SecurityPolicy::default_readonly();
    policy.deny_tables = vec!["*_secrets".to_string()];
    policy.allow_tables = vec!["orders".to_string(), "app_*".to_string()];
    let tables = TablePolicy::compile(&policy).expect("política válida");

    assert!(tables.permits("ORDERS"));
    assert!(tables.permits("app_users"));
    assert!(!tables.permits("app_secrets"));
    assert!(!tables.permits("payments"));

    let system = TableRef {
        schema: Some("mysql".to_string()),
        table: "user".to_string(),
    };
    let err = tables.check(&system).expect_err("schema mysql bloqueado");
    assert_eq!(err.code(), ErrorCode::BlockedSensitiveSchema);
}

#[test]
fn catalog_rows_of_denied_tables_are_dropped_with_warning() {
    let listing = result(
        &["table_name", "referenced_table"],
        vec![
            vec![text("orders"), text("customers")],
            vec![text("api_secrets"), CellValue::Null],
            vec![text("invoices"), text("vault_secrets")],
        ],
    );

    let filtered = retain_permitted_tables(
        listing,
        &["table_name", "referenced_table"],
        &policy_denying(&["*_secrets"]),
    );

    assert_eq!(filtered.rows, vec![vec![text("orders"), text("customers")]]);
    assert_eq!(filtered.row_count, 1);
    assert_eq!(filtered.warnings.len(), 1);
}

#[test]
fn policy_warning_does_not_depend_on_what_was_dropped() {
    let policy = policy_denying(&["vault_*"]);
    let hit = result(&["table_name"], vec![vec![text("vault_keys")]]);
    let miss = result(&["table_name"], Vec::new());

    let hit = retain_permitted_tables(hit, &["table_name"], &policy);
    let miss = retain_permitted_tables(miss, &["table_name"], &policy);

    assert!(hit.rows.is_empty());
    assert_eq!(
        hit.warnings, miss.warnings,
        "o aviso não pode revelar se uma tabela negada casou com o filtro"
    );
    assert_eq!(miss.warnings.len(), 1);
}

#[test]
fn open_policy_means_no_warning() {
    let listing = result(&["table_name"], vec![vec![text("orders")]]);
    let filtered = retain_permitted_tables(listing, &["table_name"], &policy_denying(&[]));
    assert_eq!(filtered.rows.len(), 1);
    assert!(filtered.warnings.is_empty());
}

#[test]
fn table_filter_becomes_escaped_like_pattern() {
    assert_eq!(table_filter_pattern(None).expect("vazio"), "%");
    assert_eq!(table_filter_pattern(Some("  ")).expect("vazio"), "%");
    assert_eq!(
        table_filter_pattern(Some("order")).expect("trecho"),
        "%order%"
    );
    assert_eq!(
        table_filter_pattern(Some("order*")).expect("glob"),
        "order%"
    );
    assert_eq!(
        table_filter_pattern(Some("user_?")).expect("glob"),
        r"user\__"
    );
    assert_eq!(
        table_filter_pattern(Some(r"100%\x")).expect("trecho"),
        r"%100\%\\x%"
    );
    let err = table_filter_pattern(Some(&"a".repeat(129))).expect_err("longo demais");
    assert_eq!(err.code(), ErrorCode::InvalidInput);
}

#[test]
fn several_tables_are_stacked_with_their_name_first() {
    let orders = result(&["column"], vec![vec![text("id")], vec![text("total")]]);
    let customers = result(&["column"], vec![vec![text("email")]]);

    let single = stack_by_table(vec![("orders".to_string(), orders.clone())]).expect("uma");
    assert_eq!(single.columns.len(), 1, "uma tabela dispensa `table_name`");

    let stacked = stack_by_table(vec![
        ("orders".to_string(), orders),
        ("customers".to_string(), customers),
    ])
    .expect("duas");
    assert_eq!(stacked.columns[0].name, "table_name");
    assert_eq!(stacked.row_count, 3);
    assert_eq!(
        stacked.rows[2],
        vec![text("customers"), text("email")],
        "linhas mantêm a ordem das tabelas pedidas"
    );
}

#[test]
fn only_named_sql_columns_are_masked() {
    let processes = result(
        &["user", "info"],
        vec![
            vec![text("app'1"), text("SELECT * FROM t WHERE token = 'abc'")],
            vec![
                text("app"),
                CellValue::Bytes(BytePreview::from_slice(b"pw='\xff'")),
            ],
        ],
    );

    let masked = mask_sql_columns(processes, &["info"]);

    assert_eq!(
        masked.rows[0],
        vec![text("app'1"), text("SELECT * FROM t WHERE token = ?")]
    );
    assert!(
        matches!(&masked.rows[1][1], CellValue::String(text) if !text.contains("pw")),
        "SQL fora de UTF-8 não pode sair em hex: {:?}",
        masked.rows[1][1]
    );
}
