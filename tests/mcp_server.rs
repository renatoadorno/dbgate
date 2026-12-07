//! Servidor MCP de ponta a ponta: JSON-RPC em linhas sobre um `duplex`, como um cliente real
//! faria pelo stdio. O teste `#[ignore]` precisa do MySQL de `tests/fixtures/live_seed.sql`.

mod support;

use std::time::Duration;

use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, DefaultAssignment, Environment, ProdDefaultPolicy,
};
use dbgate::mcp::DbgateServer;
use rmcp::ServiceExt;
use serde_json::{Value, json};
use support::{Endpoint, TestGateway, config, gateway_with};
use tokio::io::{
    AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadHalf, WriteHalf,
};

struct McpClient {
    writer: WriteHalf<DuplexStream>,
    lines: Lines<BufReader<ReadHalf<DuplexStream>>>,
    next_id: u64,
    _cache_dir: tempfile::TempDir,
}

struct ToolReply {
    is_error: bool,
    text: String,
}

impl ToolReply {
    fn json(&self) -> Value {
        match serde_json::from_str(&self.text) {
            Ok(value) => value,
            Err(err) => panic!("resposta não é JSON ({err}): {}", self.text),
        }
    }
}

impl McpClient {
    async fn start(test: TestGateway, locked: Option<&str>) -> Self {
        let TestGateway {
            gateway,
            _cache_dir,
        } = test;
        let locked = locked.map(|alias| ConnectionAlias::parse(alias).expect("apelido válido"));
        let server = DbgateServer::new(gateway, locked);
        let (client_side, server_side) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            let running = server
                .serve(tokio::io::split(server_side))
                .await
                .expect("handshake MCP");
            running.waiting().await
        });

        let (reader, writer) = tokio::io::split(client_side);
        let mut client = Self {
            writer,
            lines: BufReader::new(reader).lines(),
            next_id: 0,
            _cache_dir,
        };
        let init = client
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "dbgate-tests", "version": "0"}
                }),
            )
            .await;
        assert_eq!(init["result"]["serverInfo"]["name"], json!("dbgate"));
        client
            .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        client
    }

    async fn send(&mut self, message: Value) {
        let mut line = message.to_string();
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .await
            .expect("escrita no servidor");
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = json!(self.next_id);
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        loop {
            let next = tokio::time::timeout(Duration::from_secs(10), self.lines.next_line());
            let Ok(read) = next.await else {
                panic!("sem resposta para {method}");
            };
            let Some(line) = read.expect("leitura do servidor") else {
                panic!("o servidor fechou antes de responder {method}");
            };
            let message: Value = serde_json::from_str(&line).expect("linha JSON-RPC");
            if message["id"] == id {
                return message;
            }
        }
    }

    async fn call(&mut self, tool: &str, arguments: Value) -> ToolReply {
        let response = self
            .request("tools/call", json!({"name": tool, "arguments": arguments}))
            .await;
        let result = &response["result"];
        let Some(text) = result["content"][0]["text"].as_str() else {
            panic!("{tool} sem conteúdo de texto: {response}");
        };
        ToolReply {
            is_error: result["isError"] == json!(true),
            text: text.to_string(),
        }
    }
}

fn offline(alias: &str) -> ConnectionConfig {
    config(
        alias,
        Endpoint {
            host: format!("db-{alias}.internal.example"),
            port: 3306,
            user: "agent".to_string(),
            password: "nunca-sai".to_string(),
            database: "app".to_string(),
        },
    )
}

#[tokio::test]
async fn tools_list_exposes_every_readonly_tool_with_its_parameters() {
    let mut client = McpClient::start(gateway_with(Vec::new()), None).await;

    let listed = client.request("tools/list", json!({})).await;
    let Some(tools) = listed["result"]["tools"].as_array() else {
        panic!("tools/list sem `tools`: {listed}");
    };

    let mut names = Vec::new();
    for tool in tools {
        let name = tool["name"].as_str().expect("nome da tool");
        assert_eq!(
            tool["annotations"]["readOnlyHint"],
            json!(true),
            "{name} deveria se declarar somente leitura"
        );
        assert!(
            tool["description"].as_str().is_some_and(|d| d.len() > 20),
            "{name} sem descrição"
        );
        names.push(name);
    }
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "count_table_records",
            "explain_query",
            "find_fragmented_tables",
            "find_redundant_indexes",
            "find_unused_indexes",
            "generate_table_json_schema",
            "get_database_summary",
            "get_lock_waits",
            "get_slowest_queries",
            "get_table_indexes",
            "get_table_relations",
            "get_table_schema",
            "get_tables_schema",
            "list_connections",
            "list_table_details",
            "list_tables",
            "read_result_chunk",
            "run_query",
            "show_process_list",
        ]
    );

    let mut run_query = &Value::Null;
    for tool in tools {
        if tool["name"] == json!("run_query") {
            run_query = &tool["inputSchema"];
        }
    }
    assert_eq!(run_query["required"], json!(["sql"]));
    for field in ["sql", "limit", "connection", "format"] {
        assert!(
            run_query["properties"].get(field).is_some(),
            "`run_query` sem o parâmetro {field}: {run_query}"
        );
    }
    assert!(
        run_query.to_string().contains("\"compact\""),
        "o formato deveria listar `compact`: {run_query}"
    );
}

#[tokio::test]
async fn tool_errors_come_back_as_results_with_code_and_hint() {
    let mut empty = McpClient::start(gateway_with(Vec::new()), None).await;
    let no_default = empty.call("run_query", json!({"sql": "SELECT 1"})).await;

    assert!(no_default.is_error);
    let envelope = no_default.json();
    assert_eq!(envelope["code"], json!("NO_DEFAULT_CONNECTION"));
    assert!(envelope["message"].is_string());

    let bad_chunk = empty
        .call("read_result_chunk", json!({"result_id": "não-é-uuid"}))
        .await;
    assert!(bad_chunk.is_error);
    assert!(bad_chunk.json()["code"].is_string());
}

#[tokio::test]
async fn locked_server_only_sees_its_connection() {
    let test = gateway_with(vec![offline("alpha"), offline("beta")]);
    let mut client = McpClient::start(test, Some("beta")).await;

    let listing = client.call("list_connections", json!({})).await;
    let other = client
        .call("get_database_summary", json!({"connection": "alpha"}))
        .await;

    assert!(!listing.is_error, "{}", listing.text);
    let connections = &listing.json()["connections"];
    assert_eq!(connections.as_array().map(Vec::len), Some(1));
    assert_eq!(connections[0]["alias"], json!("beta"));
    assert_ne!(
        connections[0]["host"],
        json!("db-beta.internal.example"),
        "o host vai mascarado ao agente"
    );
    assert!(!listing.text.contains("nunca-sai"));

    assert!(other.is_error);
    let envelope = other.json();
    assert_eq!(envelope["code"], json!("INVALID_INPUT"));
    assert!(envelope["hint"].is_string());
}

#[tokio::test]
async fn production_default_needs_an_explicit_connection_or_a_lock() {
    const FAST_FAIL_MS: u64 = 300;
    let mut prod = offline("prod-main");
    prod.environment = Environment::Prod;
    prod.pool.connect_timeout_ms = FAST_FAIL_MS;
    let open = gateway_with(Vec::new());
    open.gateway
        .repository()
        .add(
            prod.clone(),
            DefaultAssignment::SetAsDefault(ProdDefaultPolicy::Allow),
        )
        .expect("prod como padrão com opt-in");
    let locked = gateway_with(Vec::new());
    locked
        .gateway
        .repository()
        .add(prod, DefaultAssignment::KeepCurrent)
        .expect("prod no cofre");

    let mut open_client = McpClient::start(open, None).await;
    let refused = open_client.call("get_database_summary", json!({})).await;
    let mut locked_client = McpClient::start(locked, Some("prod-main")).await;
    let attempted = locked_client.call("get_database_summary", json!({})).await;

    assert!(refused.is_error);
    let envelope = refused.json();
    assert_eq!(envelope["code"], json!("PROD_FALLBACK_BLOCKED"));
    assert!(
        envelope["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("--connection prod-main")),
        "{envelope}"
    );
    assert_ne!(
        attempted.json()["code"],
        json!("PROD_FALLBACK_BLOCKED"),
        "o servidor travado já nomeia a conexão"
    );
}

#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn queries_flow_through_guard_output_engine_and_chunks() {
    let mut live = config(
        "live",
        Endpoint::live("DBGATE_LIVE_USER", "DBGATE_LIVE_PASSWORD"),
    );
    live.output.max_inline_rows = 2;
    let mut client = McpClient::start(gateway_with(vec![live]), None).await;

    let first = client
        .call(
            "run_query",
            json!({"sql": "SELECT id, email, api_token FROM customers ORDER BY id"}),
        )
        .await;
    assert!(!first.is_error, "{}", first.text);
    let page = first.json();
    assert_eq!(page["returned_rows"], json!(2));
    assert_eq!(page["truncated"], json!(true));
    assert_eq!(page["redacted_columns"][0]["column"], json!("api_token"));
    assert!(
        !first.text.contains("tok-ana-123"),
        "token vazou: {}",
        first.text
    );
    let Some(result_id) = page["result_id"].as_str() else {
        panic!("resultado truncado sem `result_id`: {page}");
    };

    let rest = client
        .call(
            "read_result_chunk",
            json!({"result_id": result_id, "offset": 2, "columns": ["id"]}),
        )
        .await;
    assert!(!rest.is_error, "{}", rest.text);
    assert_eq!(rest.json()["rows"], json!([[3]]));

    let csv = client
        .call(
            "run_query",
            json!({"sql": "SELECT id, api_token FROM customers ORDER BY id", "format": "csv"}),
        )
        .await;
    assert!(csv.text.starts_with("id,api_token\n"), "{}", csv.text);
    assert!(
        csv.text.contains("\n! "),
        "CSV leva os avisos no fim: {}",
        csv.text
    );

    let blocked = client
        .call("run_query", json!({"sql": "DELETE FROM customers"}))
        .await;
    assert!(blocked.is_error);
    let code = blocked.json()["code"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(code.starts_with("BLOCKED_"), "{code}");

    let denied = client
        .call("get_table_schema", json!({"table": "vault_secrets"}))
        .await;
    assert_eq!(denied.json()["code"], json!("BLOCKED_TABLE_ACCESS"));

    let schema = client
        .call(
            "generate_table_json_schema",
            json!({"table": "customers", "samples": 1}),
        )
        .await;
    assert!(!schema.is_error, "{}", schema.text);
    let report = schema.json();
    assert_eq!(
        report["json_schema"]["properties"]["is_vip"]["type"],
        json!("boolean")
    );
    assert_eq!(report["samples"]["returned_rows"], json!(1));
}
