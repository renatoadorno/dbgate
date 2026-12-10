//! Servidor MCP de ponta a ponta: JSON-RPC em linhas sobre um `duplex`, como um cliente real
//! faria pelo stdio. O teste `#[ignore]` precisa do MySQL de `tests/fixtures/live_seed.sql`.

mod support;

use std::time::Duration;

use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, DatabaseName, DefaultAssignment, Environment,
    ProdDefaultPolicy, SecurityProfile,
};
use dbgate::mcp::{DbgateServer, McpMode};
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
    _dir: tempfile::TempDir,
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
        Self::start_in(test, locked, McpMode::Standard).await
    }

    async fn start_in(test: TestGateway, locked: Option<&str>, mode: McpMode) -> Self {
        let TestGateway { gateway, _dir } = test;
        let locked = locked.map(|alias| ConnectionAlias::parse(alias).expect("apelido válido"));
        let server = DbgateServer::new(gateway, locked, mode);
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
            _dir,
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

const READ_TOOLS: [&str; 19] = [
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
];

const WRITE_TOOLS: [&str; 3] = ["kill_process", "optimize_table", "run_mutation"];

/// Tools que podem perder trabalho alheio ou gravar dados.
const DESTRUCTIVE_TOOLS: [&str; 2] = ["kill_process", "run_mutation"];

async fn list_tools(client: &mut McpClient) -> Vec<Value> {
    let listed = client.request("tools/list", json!({})).await;
    let Some(tools) = listed["result"]["tools"].as_array() else {
        panic!("tools/list sem `tools`: {listed}");
    };
    tools.clone()
}

/// Nomes em ordem, conferindo que cada tool se declara pelo que faz.
fn tool_names(tools: &[Value]) -> Vec<String> {
    let mut names = Vec::new();
    for tool in tools {
        let name = tool["name"].as_str().expect("nome da tool");
        let writes = WRITE_TOOLS.contains(&name);
        assert_eq!(
            tool["annotations"]["readOnlyHint"],
            json!(!writes),
            "{name}: `readOnlyHint` errado"
        );
        if writes {
            assert_eq!(
                tool["annotations"]["destructiveHint"],
                json!(DESTRUCTIVE_TOOLS.contains(&name)),
                "{name}: `destructiveHint` errado"
            );
        }
        assert!(
            tool["description"].as_str().is_some_and(|d| d.len() > 20),
            "{name} sem descrição"
        );
        names.push(name.to_string());
    }
    names.sort_unstable();
    names
}

fn input_schema<'t>(tools: &'t [Value], name: &str) -> &'t Value {
    for tool in tools {
        if tool["name"] == json!(name) {
            return &tool["inputSchema"];
        }
    }
    panic!("tool {name} fora da lista");
}

#[tokio::test]
async fn tools_list_exposes_every_tool_with_its_parameters() {
    let mut client = McpClient::start(gateway_with(Vec::new()), None).await;

    let tools = list_tools(&mut client).await;

    let mut expected = Vec::new();
    for name in READ_TOOLS {
        expected.push(name);
    }
    for name in WRITE_TOOLS {
        expected.push(name);
    }
    expected.sort_unstable();
    assert_eq!(tool_names(&tools), expected);

    let run_mutation = input_schema(&tools, "run_mutation");
    assert_eq!(run_mutation["required"], json!(["sql"]));
    for field in ["sql", "dry_run", "connection"] {
        assert!(
            run_mutation["properties"].get(field).is_some(),
            "`run_mutation` sem o parâmetro {field}: {run_mutation}"
        );
    }

    let run_query = input_schema(&tools, "run_query");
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
async fn readonly_session_hides_write_tools_and_reports_readonly_profiles() {
    let mut writer = offline("writer");
    writer.security.mcp_profile = SecurityProfile::SafeWrite;
    let mut client = McpClient::start_in(gateway_with(vec![writer]), None, McpMode::Readonly).await;

    let tools = list_tools(&mut client).await;
    let listing = client.call("list_connections", json!({})).await;
    let hidden = client
        .request(
            "tools/call",
            json!({"name": "run_mutation", "arguments": {"sql": "UPDATE t SET a = 1 WHERE id = 1"}}),
        )
        .await;

    assert_eq!(tool_names(&tools), READ_TOOLS);
    assert_eq!(
        listing.json()["connections"][0]["mcp_profile"],
        json!("readonly")
    );
    assert!(
        hidden.get("error").is_some() || hidden["result"]["isError"] == json!(true),
        "tool escondida não pode executar: {hidden}"
    );
}

#[tokio::test]
async fn mutation_needs_the_safe_write_profile_for_the_agent() {
    let mut cli_only = offline("cli-writer");
    cli_only.security.profile = SecurityProfile::SafeWrite;
    let mut client = McpClient::start(gateway_with(vec![cli_only]), None).await;

    let refused = client
        .call(
            "run_mutation",
            json!({"sql": "UPDATE orders SET status = 'paid' WHERE id = 1"}),
        )
        .await;

    assert!(refused.is_error);
    let envelope = refused.json();
    assert_eq!(envelope["code"], json!("BLOCKED_PROFILE"));
    assert!(
        envelope["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("--mcp-profile safe-write")),
        "{envelope}"
    );
}

#[tokio::test]
async fn maintenance_tools_need_the_maintenance_profile_for_the_agent() {
    let mut writer = offline("writer");
    writer.security.profile = SecurityProfile::Maintenance;
    writer.security.mcp_profile = SecurityProfile::SafeWrite;
    let mut client = McpClient::start(gateway_with(vec![writer]), None).await;

    let killed = client.call("kill_process", json!({"process_id": 42})).await;
    let optimized = client
        .call("optimize_table", json!({"table": "orders"}))
        .await;

    for refused in [killed, optimized] {
        assert!(refused.is_error);
        let envelope = refused.json();
        assert_eq!(envelope["code"], json!("BLOCKED_PROFILE"), "{envelope}");
        assert!(
            envelope["hint"]
                .as_str()
                .is_some_and(|hint| hint.contains("--mcp-profile maintenance")),
            "{envelope}"
        );
    }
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

/// Banco `app_write` do seed: o mesmo dos testes de `write_live`, numa tabela só de inserção.
#[tokio::test]
#[ignore = "requer MySQL real com tests/fixtures/live_seed.sql"]
async fn agent_writes_through_run_mutation_with_dry_run_first() {
    let mut writer = config(
        "writer",
        Endpoint::live("DBGATE_LIVE_RW_USER", "DBGATE_LIVE_RW_PASSWORD"),
    );
    writer.database = DatabaseName::parse("app_write").expect("banco válido");
    writer.security.mcp_profile = SecurityProfile::SafeWrite;
    let mut client = McpClient::start(gateway_with(vec![writer]), None).await;

    let inserted = client
        .call(
            "run_mutation",
            json!({"sql": "INSERT INTO inserts (label) VALUES ('via-mcp')"}),
        )
        .await;
    let simulated = client
        .call(
            "run_mutation",
            json!({
                "sql": "UPDATE inserts SET label = 'renamed' WHERE label = 'via-mcp'",
                "dry_run": true
            }),
        )
        .await;
    let renamed = client
        .call(
            "run_query",
            json!({"sql": "SELECT COUNT(*) AS n FROM inserts WHERE label = 'renamed'", "format": "json"}),
        )
        .await;

    assert!(!inserted.is_error, "{}", inserted.text);
    let insert = inserted.json();
    assert_eq!(insert["operation"], json!("insert"));
    assert_eq!(insert["affected_rows"], json!(1));
    assert_eq!(insert["committed"], json!(true));
    assert!(insert["last_insert_id"].as_u64().is_some_and(|id| id > 0));

    assert!(!simulated.is_error, "{}", simulated.text);
    let dry = simulated.json();
    assert_eq!(dry["dry_run"], json!(true));
    assert_eq!(dry["committed"], json!(false));
    assert!(dry["affected_rows"].as_u64().is_some_and(|rows| rows >= 1));
    assert!(
        renamed.text.contains("\"n\":0") || renamed.text.contains("\"n\": 0"),
        "a simulação não pode gravar: {}",
        renamed.text
    );
}
