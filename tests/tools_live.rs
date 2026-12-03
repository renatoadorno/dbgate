//! Ferramentas de leitura pelo `Gateway` completo (cofre em memória, MySQL real, Output
//! Engine). Rodam só com `cargo test --test tools_live -- --ignored` e as variáveis
//! `DBGATE_LIVE_*`; os usuários `ops` e `rw` do seed vêm de `DBGATE_LIVE_OPS_USER`/`_PASSWORD`
//! e `DBGATE_LIVE_RW_USER`/`_PASSWORD`.

use std::time::Duration;

use dbgate::core::context::ExecutionContext;
use dbgate::core::error::{ErrorCode, Result};
use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName, DbUser, DefaultAssignment,
    Environment, Host, PoolConfig, ProdDefaultPolicy, SecretString, TlsMode,
};
use dbgate::modules::{Gateway, TableListing, ToolRequest};
use dbgate::output::ResultEnvelope;
use dbgate::output::spill::{CacheLimits, ResultCache};
use dbgate::secrets::{ConnectionRepository, InMemorySecretStore};
use serde_json::{Value, json};
use sqlx::Connection;
use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
use tempfile::TempDir;

fn env(name: &str) -> String {
    let Ok(value) = std::env::var(name) else {
        panic!("defina {name} para rodar os testes contra MySQL real");
    };
    value
}

fn config_for(user_var: &str, password_var: &str) -> ConnectionConfig {
    let mut config = ConnectionConfig::from_draft(ConnectionDraft {
        alias: ConnectionAlias::parse("live").expect("alias válido"),
        display_name: None,
        description: None,
        environment: Environment::Dev,
        host: Host::parse(env("DBGATE_LIVE_HOST")).expect("host válido"),
        port: env("DBGATE_LIVE_PORT").parse().expect("porta numérica"),
        user: DbUser::parse(env(user_var)).expect("usuário válido"),
        password: SecretString::new(env(password_var)),
        database: DatabaseName::parse(env("DBGATE_LIVE_DATABASE")).expect("banco válido"),
        charset: None,
        tls_mode: Some(TlsMode::Preferred),
        ca_cert_path: None,
        pool: PoolConfig::default(),
    });
    config.security.deny_tables = vec!["*_secrets".to_string()];
    config
}

struct Live {
    gateway: Gateway<InMemorySecretStore>,
    _cache_dir: TempDir,
}

impl Live {
    fn new(config: ConnectionConfig) -> Self {
        let cache_dir = TempDir::new().expect("tempdir");
        let cache = ResultCache::open(cache_dir.path().join("results"), CacheLimits::default())
            .expect("cache temporário");
        let repo = ConnectionRepository::new(InMemorySecretStore::new());
        repo.add(
            config,
            DefaultAssignment::SetAsDefault(ProdDefaultPolicy::Deny),
        )
        .expect("conexão no cofre em memória");
        Self {
            gateway: Gateway::new(repo, cache),
            _cache_dir: cache_dir,
        }
    }

    fn reader() -> Self {
        Self::new(config_for("DBGATE_LIVE_USER", "DBGATE_LIVE_PASSWORD"))
    }

    fn ops() -> Self {
        Self::new(config_for(
            "DBGATE_LIVE_OPS_USER",
            "DBGATE_LIVE_OPS_PASSWORD",
        ))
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
    let options = MySqlConnectOptions::new()
        .host(&env("DBGATE_LIVE_HOST"))
        .port(env("DBGATE_LIVE_PORT").parse().expect("porta numérica"))
        .username(&env(user_var))
        .password(&env(password_var))
        .database(&env("DBGATE_LIVE_DATABASE"));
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
    assert_eq!(column(&summary, "tables"), [json!(4)]);
    assert_eq!(column(&summary, "views"), [json!(1)]);
    assert_eq!(summary.warnings.len(), 1, "a política restringe tabelas");
    assert_eq!(column(&exact, "total"), [json!(3)]);
    assert_eq!(column_names(&estimate), ["estimated_total"]);
    assert_eq!(estimate.warnings.len(), 1);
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
    assert_eq!(props["created_at"]["format"], json!("date-time"));
    assert_eq!(props["api_token"]["type"], json!(["string", "null"]));
    assert_eq!(
        report.json_schema["required"],
        json!(["id", "email", "created_at"])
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
        sqlx::query("SELECT SLEEP(2) AS waited, 'cartão 4111 1111 1111 1111' AS note")
            .fetch_all(&mut other)
            .await
    });
    tokio::time::sleep(Duration::from_millis(400)).await;

    let processes = Live::ops()
        .run(ToolRequest::ProcessList {
            include_idle: false,
        })
        .await
        .expect("processlist");
    sleeping
        .await
        .expect("tarefa da outra sessão")
        .expect("SLEEP na outra sessão");

    let info = column(&processes, "info");
    let queries = texts(&info);
    let mut masked = false;
    for query in &queries {
        assert!(!query.contains("4111"), "literal vazou: {query}");
        masked |= query.contains("SLEEP(?)");
    }
    assert!(masked, "a consulta da outra sessão sumiu: {queries:?}");
    assert!(
        !column(&processes, "command").contains(&json!("Sleep")),
        "conexões ociosas ficam de fora sem `include_idle`"
    );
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
    tokio::time::sleep(Duration::from_millis(400)).await;

    let waits = Live::ops().run(ToolRequest::LockWaits).await;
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
    let (mut restart_warning, mut omitted_warning) = (false, false);
    for warning in &unused.warnings {
        restart_warning |= warning.contains("restart");
        omitted_warning |= warning.contains("fora da política");
    }
    assert!(restart_warning, "{:?}", unused.warnings);
    assert!(
        omitted_warning,
        "o índice de `vault_secrets` sai com aviso: {:?}",
        unused.warnings
    );
    for table in column(&fragmented, "table_name") {
        assert_ne!(
            table,
            json!("vault_secrets"),
            "tabela negada no diagnóstico"
        );
    }
}
