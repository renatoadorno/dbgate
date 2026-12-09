//! Ferramentas de leitura pelo `Gateway` completo (cofre em memória, MySQL real, Output
//! Engine). Rodam só com `cargo test --test tools_live -- --ignored` e as variáveis
//! `DBGATE_LIVE_*`; os usuários `ops` e `rw` do seed vêm de `DBGATE_LIVE_OPS_USER`/`_PASSWORD`
//! e `DBGATE_LIVE_RW_USER`/`_PASSWORD`.

mod support;

use std::time::Duration;

use dbgate::core::context::ExecutionContext;
use dbgate::core::error::{ErrorCode, Result};
use dbgate::core::model::{
    ConnectionConfig, Environment, PreflightMode, ProdDefaultPolicy, ProdWritePolicy,
};
use dbgate::modules::{TableListing, ToolRequest};
use dbgate::output::ResultEnvelope;
use dbgate::security::audit::{AuditDecision, AuditLog, AuditOperation};
use serde_json::{Value, json};
use sqlx::Connection;
use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
use support::{AUDIT_SUBDIR, Endpoint, TestGateway, config, gateway_with};

type Live = TestGateway;

impl Live {
    fn reader() -> Self {
        gateway_with(vec![config(
            "live",
            Endpoint::live("DBGATE_LIVE_USER", "DBGATE_LIVE_PASSWORD"),
        )])
    }

    fn ops() -> Self {
        gateway_with(vec![config(
            "live",
            Endpoint::live("DBGATE_LIVE_OPS_USER", "DBGATE_LIVE_OPS_PASSWORD"),
        )])
    }

    async fn run(&self, request: ToolRequest) -> Result<ResultEnvelope> {
        let delivered = self
            .gateway
            .run(&ExecutionContext::mcp(), None, &request)
            .await;
        self.gateway.close().await;
        delivered.map(|delivered| delivered.envelope)
    }
}

/// Conexão fora do dbgate, para simular outra sessão do servidor.
async fn raw_connection(user_var: &str, password_var: &str) -> MySqlConnection {
    let endpoint = Endpoint::live(user_var, password_var);
    let options = MySqlConnectOptions::new()
        .host(&endpoint.host)
        .port(endpoint.port)
        .username(&endpoint.user)
        .password(&endpoint.password)
        .database(&endpoint.database);
    MySqlConnection::connect_with(&options)
        .await
        .expect("conexão direta ao MySQL de teste")
}

fn texts(values: &[Value]) -> Vec<&str> {
    let mut found = Vec::new();
    for value in values {
        if let Some(text) = value.as_str() {
            found.push(text);
        }
    }
    found
}

fn column_names(envelope: &ResultEnvelope) -> Vec<&str> {
    let mut names = Vec::new();
    for column in &envelope.columns {
        names.push(column.name.as_str());
    }
    names
}

/// Resultado vazio não traz colunas: as colunas vêm da primeira linha lida.
fn column(envelope: &ResultEnvelope, name: &str) -> Vec<Value> {
    if envelope.rows.is_empty() {
        return Vec::new();
    }
    let Some(idx) = envelope.columns.iter().position(|col| col.name == name) else {
        panic!("coluna {name} ausente: {:?}", column_names(envelope));
    };
    let mut values = Vec::new();
    for row in &envelope.rows {
        values.push(row[idx].clone());
    }
    values
}

fn row_where<'a>(envelope: &'a ResultEnvelope, name: &str, value: &str) -> &'a [Value] {
    let Some(idx) = envelope.columns.iter().position(|col| col.name == name) else {
        panic!("coluna {name} ausente: {:?}", column_names(envelope));
    };
    for row in &envelope.rows {
        if row[idx] == json!(value) {
            return row;
        }
    }
    panic!("nenhuma linha com {name} = {value}: {:?}", envelope.rows);
}

fn cell<'a>(envelope: &ResultEnvelope, row: &'a [Value], name: &str) -> &'a Value {
    let Some(idx) = envelope.columns.iter().position(|col| col.name == name) else {
        panic!("coluna {name} ausente: {:?}", column_names(envelope));
    };
    &row[idx]
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn tables_listing_hides_denied_tables_and_filters_by_glob() {
    let live = Live::reader();

    let all = live
        .run(ToolRequest::ListTables {
            filter: None,
            listing: TableListing::Names,
        })
        .await
        .expect("listagem");
    let filtered = live
        .run(ToolRequest::ListTables {
            filter: Some("CUST*".to_string()),
            listing: TableListing::Names,
        })
        .await
        .expect("filtro glob");
    let details = live
        .run(ToolRequest::ListTables {
            filter: Some("vip".to_string()),
            listing: TableListing::Details,
        })
        .await
        .expect("detalhes");

    assert_eq!(
        column(&all, "table_name"),
        [
            json!("audit_log"),
            json!("customers"),
            json!("orders"),
            json!("samples"),
            json!("vip_customers")
        ]
    );
    assert_eq!(all.warnings.len(), 1, "omitir `vault_secrets` gera aviso");
    assert_eq!(column(&filtered, "table_name"), [json!("customers")]);
    assert_eq!(column(&details, "table_type"), [json!("VIEW")]);
    assert!(column(&details, "data_mb")[0].is_number() || column(&details, "data_mb")[0].is_null());
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn schema_covers_one_or_many_tables_and_refuses_blocked_ones() {
    let live = Live::reader();

    let single = live
        .run(ToolRequest::TableSchema {
            tables: vec!["customers".to_string()],
            verbose: false,
        })
        .await
        .expect("schema de uma tabela");
    let many = live
        .run(ToolRequest::TableSchema {
            tables: vec!["orders".to_string(), "customers".to_string()],
            verbose: true,
        })
        .await
        .expect("schema de duas tabelas");
    let blocked = live
        .run(ToolRequest::TableSchema {
            tables: vec!["vault_secrets".to_string()],
            verbose: false,
        })
        .await
        .expect_err("tabela negada");
    let missing = live
        .run(ToolRequest::TableSchema {
            tables: vec!["nope".to_string()],
            verbose: false,
        })
        .await
        .expect_err("tabela inexistente");

    assert_eq!(
        column_names(&single),
        [
            "column", "type", "nullable", "key", "default", "extra", "comment"
        ]
    );
    let vip = row_where(&single, "column", "is_vip");
    assert_eq!(cell(&single, vip, "type"), &json!("tinyint(1)"));
    assert_eq!(cell(&single, vip, "default"), &json!("0"));

    assert_eq!(column_names(&many)[0], "table_name");
    assert_eq!(column(&many, "table_name")[0], json!("orders"));
    assert!(column_names(&many).contains(&"collation"));

    assert_eq!(blocked.code(), ErrorCode::BlockedTableAccess);
    assert_eq!(missing.code(), ErrorCode::TableNotFound);
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn indexes_list_columns_in_index_order() {
    let live = Live::reader();

    let indexes = live
        .run(ToolRequest::TableIndexes {
            table: "customers".to_string(),
        })
        .await
        .expect("índices");

    assert_eq!(column(&indexes, "index_name")[0], json!("PRIMARY"));
    let unique = row_where(&indexes, "index_name", "uq_customers_email");
    assert_eq!(cell(&indexes, unique, "unique"), &json!("YES"));
    let composite = row_where(&indexes, "index_name", "idx_customers_status_created");
    assert_eq!(
        cell(&indexes, composite, "columns"),
        &json!("status,created_at")
    );
    assert_eq!(cell(&indexes, composite, "visible"), &json!("YES"));
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn summary_and_counts_respect_the_policy() {
    let live = Live::reader();

    let summary = live
        .run(ToolRequest::DatabaseSummary)
        .await
        .expect("resumo");
    let exact = live
        .run(ToolRequest::CountRecords {
            table: "customers".to_string(),
            estimate: false,
        })
        .await
        .expect("contagem exata");
    let estimate = live
        .run(ToolRequest::CountRecords {
            table: "customers".to_string(),
            estimate: true,
        })
        .await
        .expect("contagem estimada");
    let blocked = live
        .run(ToolRequest::CountRecords {
            table: "vault_secrets".to_string(),
            estimate: false,
        })
        .await
        .expect_err("tabela negada");

    assert_eq!(column(&summary, "database_name"), [json!("app")]);
    assert_eq!(column(&summary, "tables"), [json!(6)]);
    assert_eq!(column(&summary, "views"), [json!(1)]);
    assert_eq!(
        summary.warnings.len(),
        2,
        "cache de estatísticas e política: {:?}",
        summary.warnings
    );
    assert_eq!(column(&exact, "total"), [json!(3)]);
    assert_eq!(column_names(&estimate), ["estimated_total"]);
    assert!(
        estimate
            .warnings
            .iter()
            .any(|warning| warning.contains("information_schema_stats_expiry")),
        "{:?}",
        estimate.warnings
    );
    assert_eq!(blocked.code(), ErrorCode::BlockedTableAccess);
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn explain_flags_full_scans_and_refuses_non_select() {
    let live = Live::reader();

    let plan = live
        .run(ToolRequest::Explain {
            sql: "SELECT * FROM customers WHERE email LIKE '%a%'".to_string(),
        })
        .await
        .expect("plano");
    let refused = live
        .run(ToolRequest::Explain {
            sql: "SHOW TABLES".to_string(),
        })
        .await
        .expect_err("só SELECT");
    let denied = live
        .run(ToolRequest::Explain {
            sql: "SELECT * FROM vault_secrets".to_string(),
        })
        .await
        .expect_err("tabela negada também no explain");

    assert_eq!(column(&plan, "type"), [json!("ALL")]);
    assert_eq!(column(&plan, "table"), [json!("customers")]);
    let mut full_scan = false;
    for warning in &plan.warnings {
        full_scan |= warning.contains("full table scan");
    }
    assert!(
        full_scan,
        "faltou o alerta de full scan: {:?}",
        plan.warnings
    );
    assert_eq!(refused.code(), ErrorCode::InvalidInput);
    assert_eq!(denied.code(), ErrorCode::BlockedTableAccess);
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn json_schema_maps_column_types_and_redacts_samples() {
    let live = Live::reader();

    let report = live
        .gateway
        .json_schema(&ExecutionContext::mcp(), None, "customers", 2)
        .await;
    live.gateway.close().await;
    let report = report.expect("json schema");

    let props = &report.json_schema["properties"];
    assert_eq!(props["is_vip"]["type"], json!("boolean"));
    assert_eq!(props["status"]["enum"], json!(["active", "blocked"]));
    assert!(props["created_at"]["pattern"].is_string());
    assert_eq!(props["api_token"]["type"], json!(["string", "null"]));
    assert_eq!(
        report.json_schema["required"],
        json!(["id", "email", "status", "is_vip", "created_at", "api_token"])
    );

    let Some(samples) = report.samples else {
        panic!("a amostra foi pedida");
    };
    assert_eq!(samples.returned_rows, 2);
    let tokens = column(&samples, "api_token");
    assert!(
        !tokens.contains(&json!("tok-ana-123")),
        "token vazou na amostra: {tokens:?}"
    );
    assert_eq!(samples.redacted_columns[0].column, "api_token");
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn relations_show_both_directions_without_denied_tables() {
    let live = Live::reader();

    let customers = live
        .run(ToolRequest::TableRelations {
            table: "customers".to_string(),
        })
        .await
        .expect("relações de customers");
    let orders = live
        .run(ToolRequest::TableRelations {
            table: "orders".to_string(),
        })
        .await
        .expect("relações de orders");

    assert_eq!(
        column(&customers, "constraint_name"),
        [json!("fk_orders_customer")]
    );
    assert_eq!(column(&customers, "direction"), [json!("incoming")]);
    assert_eq!(
        customers.warnings.len(),
        1,
        "a FK de `vault_secrets` some com aviso"
    );

    let outgoing = row_where(&orders, "constraint_name", "fk_orders_customer");
    assert_eq!(cell(&orders, outgoing, "direction"), &json!("outgoing"));
    assert_eq!(
        cell(&orders, outgoing, "referenced_table"),
        &json!("customers")
    );
    assert_eq!(cell(&orders, outgoing, "on_update"), &json!("CASCADE"));
    assert_eq!(cell(&orders, outgoing, "on_delete"), &json!("RESTRICT"));
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn processlist_shows_other_sessions_with_masked_sql() {
    let mut other = raw_connection("DBGATE_LIVE_USER", "DBGATE_LIVE_PASSWORD").await;
    let sleeping = tokio::spawn(async move {
        sqlx::query("SELECT SLEEP(3) AS waited, 'cartão 4111 1111 1111 1111' AS note")
            .fetch_all(&mut other)
            .await
    });

    let ops = Live::ops();
    let mut seen = Vec::new();
    for _ in 0..25 {
        let processes = ops
            .run(ToolRequest::ProcessList {
                include_idle: false,
            })
            .await
            .expect("processlist");
        assert!(
            !column(&processes, "command").contains(&json!("Sleep")),
            "conexões ociosas ficam de fora sem `include_idle`"
        );
        let info = column(&processes, "info");
        for query in texts(&info) {
            assert!(!query.contains("4111"), "literal vazou: {query}");
            seen.push(query.to_string());
        }
        if seen.iter().any(|query| query.contains("SLEEP(?)")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    sleeping
        .await
        .expect("tarefa da outra sessão")
        .expect("SLEEP na outra sessão");

    assert!(
        seen.iter().any(|query| query.contains("SLEEP(?)")),
        "a consulta da outra sessão não apareceu: {seen:?}"
    );
}

/// Com `PROCESS` e `performance_schema`, essas fontes devolveriam o SQL da outra sessão com o
/// literal; só a tool de processlist o entrega, mascarado.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn agent_sql_cannot_read_other_sessions_statements() {
    let mut other = raw_connection("DBGATE_LIVE_USER", "DBGATE_LIVE_PASSWORD").await;
    let sleeping = tokio::spawn(async move {
        sqlx::query("SELECT SLEEP(2) AS waited, 'segredo-da-outra-sessao' AS note")
            .fetch_all(&mut other)
            .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let ops = Live::ops();
    for sql in [
        "SELECT INFO FROM information_schema.PROCESSLIST WHERE INFO LIKE '%SLEEP%'",
        "SELECT PROCESSLIST_INFO FROM performance_schema.threads WHERE PROCESSLIST_INFO LIKE '%SLEEP%'",
        "SHOW FULL PROCESSLIST",
    ] {
        let err = ops.run(query(sql)).await.expect_err("SQL de outra sessão");
        assert_eq!(
            err.code(),
            ErrorCode::BlockedSensitiveSchema,
            "{sql}: {err}"
        );
    }
    sleeping
        .await
        .expect("tarefa da outra sessão")
        .expect("SLEEP na outra sessão");
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn processlist_warns_when_the_account_may_lack_process() {
    let idle_only = || ToolRequest::ProcessList {
        include_idle: false,
    };
    let without = Live::reader()
        .run(idle_only())
        .await
        .expect("processlist sem PROCESS");
    let with = Live::ops()
        .run(idle_only())
        .await
        .expect("processlist com PROCESS");

    let mentions_process = |envelope: &ResultEnvelope| {
        envelope
            .warnings
            .iter()
            .any(|warning| warning.contains("`PROCESS`"))
    };
    assert!(mentions_process(&without), "{:?}", without.warnings);
    assert!(!mentions_process(&with), "{:?}", with.warnings);
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn lock_waits_show_who_blocks_whom_with_masked_sql() {
    let mut holder = raw_connection("DBGATE_LIVE_RW_USER", "DBGATE_LIVE_RW_PASSWORD").await;
    let mut holding = holder.begin().await.expect("transação que segura a trava");
    sqlx::query("UPDATE orders SET total = total WHERE id = 10")
        .execute(&mut *holding)
        .await
        .expect("trava na linha 10");

    let mut waiter = raw_connection("DBGATE_LIVE_RW_USER", "DBGATE_LIVE_RW_PASSWORD").await;
    let waiting = tokio::spawn(async move {
        let mut tx = waiter.begin().await?;
        sqlx::query("UPDATE orders SET note = 'cartão 4111 1111 1111 1111' WHERE id = 10")
            .execute(&mut *tx)
            .await?;
        tx.rollback().await
    });

    let ops = Live::ops();
    let mut waits = ops.run(ToolRequest::LockWaits).await;
    for _ in 0..50 {
        if matches!(&waits, Ok(found) if found.returned_rows > 0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        waits = ops.run(ToolRequest::LockWaits).await;
    }
    holding.rollback().await.expect("libera a trava");
    waiting
        .await
        .expect("tarefa da transação em espera")
        .expect("UPDATE em espera conclui depois da liberação");
    let waits = waits.expect("esperas por trava");

    assert_eq!(waits.returned_rows, 1, "{:?}", waits.rows);
    assert_eq!(column(&waits, "locked_table"), [json!("orders")]);
    let waiting_query = column(&waits, "waiting_query");
    let Some(query) = waiting_query[0].as_str() else {
        panic!("a consulta em espera deveria aparecer: {waiting_query:?}");
    };
    assert!(query.starts_with("UPDATE orders SET note = ?"), "{query}");
    assert!(!query.contains("4111"), "literal vazou: {query}");
    assert!(column(&waits, "blocking_thread")[0].is_number());
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn slowest_queries_need_statement_stats_and_come_normalized() {
    // Prepared statements (o caminho do sqlx) não geram digest: a consulta vai em texto.
    let mut app = raw_connection("DBGATE_LIVE_USER", "DBGATE_LIVE_PASSWORD").await;
    sqlx::raw_sql("SELECT * FROM customers WHERE email = 'ana@example.com'")
        .execute(&mut app)
        .await
        .expect("consulta que entra nas estatísticas");

    let ops = Live::ops();
    let slow = ops
        .run(ToolRequest::SlowestQueries { limit: 50 })
        .await
        .expect("consultas lentas");
    let zero = ops
        .run(ToolRequest::SlowestQueries { limit: 0 })
        .await
        .expect_err("limite zero");
    let without_access = Live::reader()
        .run(ToolRequest::SlowestQueries { limit: 5 })
        .await
        .expect_err("`ro` não lê `sys` nem `performance_schema`");

    assert_eq!(
        column_names(&slow),
        [
            "query",
            "db",
            "exec_count",
            "total_ms",
            "avg_ms",
            "max_ms",
            "rows_examined_avg",
            "rows_sent_avg",
            "full_scan"
        ]
    );
    let digests = column(&slow, "query");
    let queries = texts(&digests);
    let mut seen = false;
    for query in &queries {
        assert!(!query.contains("ana@example.com"), "literal vazou: {query}");
        seen |= query.contains("customers");
    }
    assert!(seen, "a consulta em `customers` não apareceu: {queries:?}");
    for db in column(&slow, "db") {
        assert_eq!(db, json!("app"));
    }
    assert_eq!(zero.code(), ErrorCode::InvalidInput);
    assert_eq!(without_access.code(), ErrorCode::SourceUnavailable);
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn maintenance_diagnostics_find_redundant_and_unused_indexes() {
    let ops = Live::ops();

    let redundant = ops
        .run(ToolRequest::RedundantIndexes)
        .await
        .expect("índices redundantes");
    let unused = ops
        .run(ToolRequest::UnusedIndexes)
        .await
        .expect("índices sem uso");
    let fragmented = ops
        .run(ToolRequest::FragmentedTables)
        .await
        .expect("fragmentação");

    let covered = row_where(&redundant, "redundant_index_name", "idx_customers_status");
    assert_eq!(
        cell(&redundant, covered, "dominant_index_name"),
        &json!("idx_customers_status_created")
    );
    for table in column(&unused, "table_name") {
        assert_ne!(
            table,
            json!("vault_secrets"),
            "tabela negada no diagnóstico"
        );
    }
    let (mut restart_warning, mut policy_warning) = (false, false);
    for warning in &unused.warnings {
        restart_warning |= warning.contains("restart");
        policy_warning |= warning.contains("esconde tabelas");
    }
    assert!(restart_warning, "{:?}", unused.warnings);
    assert!(
        policy_warning,
        "a política com `deny_tables` sempre avisa: {:?}",
        unused.warnings
    );
    let fragmented_tables = column(&fragmented, "table_name");
    assert!(
        fragmented_tables.contains(&json!("audit_log")),
        "o seed deixa `audit_log` fragmentada: {fragmented_tables:?}"
    );
    assert!(
        !fragmented_tables.contains(&json!("audit_secrets")),
        "tabela negada no diagnóstico"
    );
    let audit = row_where(&fragmented, "table_name", "audit_log");
    assert!(cell(&fragmented, audit, "free_mb").as_f64() > Some(0.0));
    assert!(
        fragmented
            .warnings
            .iter()
            .any(|warning| warning.contains("information_schema_stats_expiry")),
        "{:?}",
        fragmented.warnings
    );
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn views_answer_for_the_tables_they_read() {
    let through_view = || ToolRequest::Query {
        sql: "SELECT email FROM vip_customers".to_string(),
        limit: None,
    };

    // `ops` tem `SHOW VIEW`: a view sobre `customers` passa enquanto `customers` é permitida.
    let open = Live::ops()
        .run(through_view())
        .await
        .expect("view sobre tabela permitida");
    // `ro` não tem: sem ver as tabelas de origem, o dbgate não arrisca.
    let unverifiable = Live::reader()
        .run(through_view())
        .await
        .expect_err("view sem dependências visíveis");

    let mut hiding = config(
        "live",
        Endpoint::live("DBGATE_LIVE_OPS_USER", "DBGATE_LIVE_OPS_PASSWORD"),
    );
    hiding.security.deny_tables.push("customers".to_string());
    let hiding = gateway_with(vec![hiding]);
    let ctx = ExecutionContext::mcp();
    let query = hiding.run(through_view()).await;
    let count = hiding
        .run(ToolRequest::CountRecords {
            table: "vip_customers".to_string(),
            estimate: false,
        })
        .await;
    let samples = hiding
        .gateway
        .json_schema(&ctx, None, "vip_customers", 3)
        .await;
    hiding.gateway.close().await;

    assert_eq!(open.returned_rows, 1);
    assert_eq!(unverifiable.code(), ErrorCode::BlockedTableAccess);
    assert!(
        unverifiable.to_string().contains("SHOW VIEW"),
        "{unverifiable}"
    );
    for (what, outcome) in [
        ("query", query.map(drop)),
        ("count", count.map(drop)),
        ("json-schema", samples.map(drop)),
    ] {
        let Err(err) = outcome else {
            panic!("{what} leu `customers` pela view");
        };
        assert_eq!(err.code(), ErrorCode::BlockedTableAccess, "{what}: {err}");
    }
}

fn reader_with_preflight(mode: PreflightMode, max_examined_rows: u64) -> ConnectionConfig {
    let mut live = config(
        "live",
        Endpoint::live("DBGATE_LIVE_USER", "DBGATE_LIVE_PASSWORD"),
    );
    live.security.preflight = mode;
    live.security.max_examined_rows = max_examined_rows;
    live
}

fn query(sql: &str) -> ToolRequest {
    ToolRequest::Query {
        sql: sql.to_string(),
        limit: None,
    }
}

/// `audit_log` tem 100 linhas; o teto de 5 só deixa passar o que o `LIMIT` encurta.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn preflight_blocks_heavy_plans_and_lets_short_reads_through() {
    let live = gateway_with(vec![reader_with_preflight(PreflightMode::Block, 5)]);

    let streamed = live.run(query("SELECT id FROM audit_log LIMIT 1")).await;
    let sorted = live
        .run(query("SELECT id FROM audit_log ORDER BY pad LIMIT 1"))
        .await;
    let cartesian = live
        .run(query(
            "SELECT a.id FROM audit_log a JOIN audit_log b LIMIT 1",
        ))
        .await;
    let count = live
        .run(ToolRequest::CountRecords {
            table: "audit_log".to_string(),
            estimate: false,
        })
        .await;
    let explain = live
        .run(ToolRequest::Explain {
            sql: "SELECT id FROM audit_log ORDER BY pad".to_string(),
        })
        .await;

    assert_eq!(
        streamed.expect("o `LIMIT` encurta a leitura").returned_rows,
        1
    );
    // O plano nomeia cada tabela pelo alias da consulta.
    for (what, outcome, table) in [
        ("sorted", sorted, "`audit_log`"),
        ("cartesian", cartesian, "`b`"),
        ("count", count, "`audit_log`"),
    ] {
        let Err(err) = outcome else {
            panic!("{what} passou do teto de 5 linhas examinadas");
        };
        assert_eq!(
            err.code(),
            ErrorCode::BlockedExpensiveQuery,
            "{what}: {err}"
        );
        assert!(err.to_string().contains(table), "{what}: {err}");
    }
    assert!(
        explain.is_ok(),
        "`explain` só lê o plano: {:?}",
        explain.err()
    );

    let trail = AuditLog::open(
        live._dir.path().join(AUDIT_SUBDIR),
        AuditLog::DEFAULT_MAX_FILE_BYTES,
    )
    .expect("trilha do teste")
    .read_recent(None, usize::MAX)
    .expect("leitura da trilha")
    .records;
    let outcomes: Vec<_> = trail
        .iter()
        .map(|record| (record.operation, record.decision, record.code))
        .collect();
    let blocked = Some(ErrorCode::BlockedExpensiveQuery);
    assert_eq!(
        outcomes,
        [
            (AuditOperation::RunQuery, AuditDecision::Allow, None),
            (AuditOperation::RunQuery, AuditDecision::Deny, blocked),
            (AuditOperation::RunQuery, AuditDecision::Deny, blocked),
            (
                AuditOperation::CountTableRecords,
                AuditDecision::Deny,
                blocked
            ),
            (AuditOperation::ExplainQuery, AuditDecision::Allow, None),
        ]
    );
    assert_eq!(trail[0].rows, Some(1));
    assert_eq!(trail[0].environment, Some(Environment::Dev));
}

/// `ro` não tem `SHOW VIEW`, e o MySQL recusa o `EXPLAIN` de uma view sem ele.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn preflight_in_warn_mode_reports_and_unreadable_plans_follow_the_mode() {
    let warn = gateway_with(vec![reader_with_preflight(PreflightMode::Warn, 5)]);
    let mut blocking_view = reader_with_preflight(PreflightMode::Block, 100_000);
    blocking_view.security.deny_tables.clear();
    let mut warning_view = blocking_view.clone();
    warning_view.security.preflight = PreflightMode::Warn;
    let through_view = "SELECT email FROM vip_customers";

    let sorted = warn
        .run(query("SELECT id FROM audit_log ORDER BY pad LIMIT 1"))
        .await
        .expect("warn só alerta");
    let refused = gateway_with(vec![blocking_view])
        .run(query(through_view))
        .await
        .expect_err("sem plano, block não roda");
    let allowed = gateway_with(vec![warning_view])
        .run(query(through_view))
        .await
        .expect("sem plano, warn roda e avisa");

    assert!(
        sorted
            .warnings
            .iter()
            .any(|w| w.contains("acima do teto de 5")),
        "{:?}",
        sorted.warnings
    );
    assert_eq!(refused.code(), ErrorCode::PreflightFailed, "{refused}");
    assert_eq!(allowed.returned_rows, 1);
    assert!(
        allowed
            .warnings
            .iter()
            .any(|w| w.contains("Preflight sem plano")),
        "{:?}",
        allowed.warnings
    );
}

/// A redação reconhece o alias pelo nome de origem que o MySQL informa, inclusive através
/// de uma tabela derivada que mantém os nomes; o guard recusa o que esconderia esse nome.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn protected_columns_reach_the_agent_only_masked() {
    let live = Live::reader();

    let wrapped = live
        .run(query("SELECT CONCAT(api_token, '') AS t FROM customers"))
        .await
        .expect_err("expressão sobre coluna protegida");
    let aliased = live
        .run(query("SELECT api_token AS t FROM customers WHERE id = 1"))
        .await
        .expect("alias direto");
    let derived = live
        .run(query(
            "SELECT d.api_token AS t FROM (SELECT * FROM customers) d WHERE d.id = 1",
        ))
        .await
        .expect("derivada sem lista de colunas");
    let filtered = live
        .run(query(
            "SELECT id FROM customers WHERE api_token = 'tok-ana-123'",
        ))
        .await
        .expect("filtro por coluna protegida");

    assert_eq!(
        wrapped.code(),
        ErrorCode::BlockedSensitiveColumn,
        "{wrapped}"
    );
    for (what, envelope) in [("alias", &aliased), ("derivada", &derived)] {
        assert_eq!(envelope.returned_rows, 1, "{what}");
        assert_ne!(
            column(envelope, "t"),
            [json!("tok-ana-123")],
            "{what} vazou"
        );
    }
    assert_eq!(column(&filtered, "id"), [json!(1)]);
}

/// Lida por chave primária, `customers` vira constante, e o plano em árvore cita o valor de
/// `c.api_token` na condição do `JOIN`.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn explain_shows_only_the_traditional_plan() {
    let live = Live::reader();

    let tree = live
        .run(query(
            "EXPLAIN FORMAT=TREE SELECT o.id FROM orders o JOIN customers c ON o.note = c.api_token WHERE c.id = 1",
        ))
        .await
        .expect_err("plano em árvore");
    let session = live
        .run(query("SELECT @@SESSION.explain_format AS f"))
        .await
        .expect("formato da sessão");

    assert_eq!(tree.code(), ErrorCode::BlockedSensitiveColumn, "{tree}");
    assert_eq!(column(&session, "f"), [json!("TRADITIONAL")]);
}

/// O `EXTRACTVALUE` repete no erro o XPath inválido; a subquery escalar conta como XPath
/// constante, que o MySQL 8.0 exige.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn server_errors_do_not_echo_table_values() {
    let live = Live::reader();

    let leaking = live
        .run(query(
            "SELECT EXTRACTVALUE(1, CONCAT('~', (SELECT email FROM customers WHERE id = 1)))",
        ))
        .await
        .expect_err("XPath inválido");
    let unknown = live
        .run(query("SELECT nome FROM customers"))
        .await
        .expect_err("coluna inexistente");

    assert_eq!(leaking.code(), ErrorCode::DatabaseQueryError, "{leaking}");
    assert!(
        !leaking.to_string().contains("ana@example.com"),
        "{leaking}"
    );
    assert!(leaking.to_string().contains("1105 (HY000)"), "{leaking}");
    assert!(
        unknown.to_string().contains("Unknown column 'nome'"),
        "{unknown}"
    );
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn year_columns_and_expressions_come_as_numbers() {
    let live = Live::reader();

    let cast = live
        .run(ToolRequest::Query {
            sql: "SELECT CAST(2026 AS YEAR) AS fiscal".to_string(),
            limit: None,
        })
        .await
        .expect("YEAR de expressão");
    let report = live
        .gateway
        .json_schema(&ExecutionContext::mcp(), None, "audit_log", 1)
        .await;
    live.gateway.close().await;
    let report = report.expect("amostra com coluna YEAR");

    assert_eq!(column(&cast, "fiscal"), [json!(2026)]);
    assert_eq!(
        report.json_schema["properties"]["fiscal"]["type"],
        json!("integer")
    );
    let Some(samples) = report.samples else {
        panic!("a amostra foi pedida");
    };
    assert_eq!(column(&samples, "fiscal"), [json!(2026)]);
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn edited_connection_takes_effect_in_a_running_server() {
    let live = Live::reader();
    let ctx = ExecutionContext::mcp();
    let who = ToolRequest::Query {
        sql: "SELECT CURRENT_USER() AS who".to_string(),
        limit: None,
    };

    let before = live.gateway.run(&ctx, None, &who).await;
    let edited = config(
        "live",
        Endpoint::live("DBGATE_LIVE_OPS_USER", "DBGATE_LIVE_OPS_PASSWORD"),
    );
    live.gateway
        .repository()
        .update(edited, ProdDefaultPolicy::Deny, ProdWritePolicy::Deny)
        .expect("`conn edit` com o servidor aberto");
    let after = live.gateway.run(&ctx, None, &who).await;
    live.gateway.close().await;

    let before = before.expect("antes da edição").envelope;
    let after = after.expect("depois da edição").envelope;
    let user = |envelope: &ResultEnvelope| column(envelope, "who")[0].clone();
    assert_eq!(user(&before), json!("ro@%"));
    assert_eq!(
        user(&after),
        json!("ops@%"),
        "o pool antigo seguiu com o usuário de antes"
    );
}
