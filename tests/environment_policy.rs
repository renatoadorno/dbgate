//! Política por ambiente (preflight) e por origem (queda na conexão padrão de produção).

#[allow(
    dead_code,
    reason = "este binário não usa a parte do suporte que fala com MySQL real"
)]
mod support;

use clap::Parser;
use dbgate::cli::{Cli, Command, conn};
use dbgate::core::context::ExecutionContext;
use dbgate::core::error::ErrorCode;
use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, DefaultAssignment, Environment, OutputMode, PreflightAction,
    PreflightMode, ProdDefaultPolicy, SecurityPolicy,
};
use dbgate::modules::ToolRequest;
use dbgate::secrets::{ConnectionRepository, InMemorySecretStore};
use support::{Endpoint, TestGateway, config, gateway_with};

/// Porta 1 recusa na hora; o pool repete a recusa até `connect_timeout_ms`, por isso o curto.
fn unreachable(alias: &str, environment: Environment) -> ConnectionConfig {
    const FAST_FAIL_MS: u64 = 300;
    let mut config = config(
        alias,
        Endpoint {
            host: "127.0.0.1".to_string(),
            port: 1,
            user: "agent".to_string(),
            password: "nunca-sai".to_string(),
            database: "app".to_string(),
        },
    );
    config.environment = environment;
    config.pool.connect_timeout_ms = FAST_FAIL_MS;
    config
}

fn gateway_with_prod_default() -> TestGateway {
    let test = gateway_with(Vec::new());
    test.gateway
        .repository()
        .add(
            unreachable("prod-main", Environment::Prod),
            DefaultAssignment::SetAsDefault(ProdDefaultPolicy::Allow),
        )
        .expect("prod como padrão com opt-in");
    test
}

async fn summary_code(
    test: &TestGateway,
    ctx: &ExecutionContext,
    connection: Option<&str>,
) -> ErrorCode {
    let alias = connection.map(|raw| ConnectionAlias::parse(raw).expect("apelido válido"));
    match test
        .gateway
        .run(ctx, alias.as_ref(), &ToolRequest::DatabaseSummary)
        .await
    {
        Ok(_) => panic!("a porta 1 não deveria responder"),
        Err(err) => err.code(),
    }
}

#[test]
fn auto_preflight_follows_the_environment() {
    let cases = [
        (PreflightMode::Auto, Environment::Dev, PreflightAction::Skip),
        (
            PreflightMode::Auto,
            Environment::Staging,
            PreflightAction::Warn,
        ),
        (
            PreflightMode::Auto,
            Environment::Prod,
            PreflightAction::Block,
        ),
        (
            PreflightMode::Block,
            Environment::Dev,
            PreflightAction::Block,
        ),
        (
            PreflightMode::Warn,
            Environment::Prod,
            PreflightAction::Warn,
        ),
        (PreflightMode::Off, Environment::Prod, PreflightAction::Skip),
    ];
    for (mode, environment, expected) in cases {
        assert_eq!(
            mode.action_for(environment),
            expected,
            "{mode} em {environment}"
        );
    }
}

#[test]
fn connection_saved_before_the_preflight_turns_auto() {
    let legacy = serde_json::json!({
        "profile": "readonly",
        "mcp_profile": "readonly",
        "max_rows": 500,
        "max_affected_rows": 50,
        "preflight_explain": false,
        "max_examined_rows": 100000,
        "allow_tables": [],
        "deny_tables": []
    });

    let policy: SecurityPolicy = serde_json::from_value(legacy).expect("política antiga legível");

    assert_eq!(policy.preflight, PreflightMode::Auto);
    assert!(policy.auto_limit);
}

#[tokio::test]
async fn conn_edit_sets_preflight_and_rejects_zero_ceiling() {
    let repo = ConnectionRepository::new(InMemorySecretStore::new());
    repo.add(
        unreachable("staging-ro", Environment::Staging),
        DefaultAssignment::KeepCurrent,
    )
    .expect("conexão no cofre");
    let alias = ConnectionAlias::parse("staging-ro").expect("apelido válido");

    let edit = |args: &'static [&'static str]| {
        let mut argv = vec!["dbgate", "--json", "conn", "edit", "staging-ro"];
        argv.extend_from_slice(args);
        let cli = Cli::try_parse_from(argv).expect("flags válidas");
        let Command::Conn(conn_args) = cli.command else {
            panic!("esperado comando Conn");
        };
        conn_args
    };

    conn::execute(
        edit(&["--preflight", "block", "--max-examined-rows", "5000"]),
        &repo,
        OutputMode::Json,
    )
    .await
    .expect("edição do preflight");
    let saved = repo.get(&alias).expect("conexão salva");
    assert_eq!(saved.security.preflight, PreflightMode::Block);
    assert_eq!(saved.security.max_examined_rows, 5000);

    let err = conn::execute(edit(&["--max-examined-rows", "0"]), &repo, OutputMode::Json)
        .await
        .expect_err("teto zero bloquearia tudo");
    assert_eq!(err.code(), ErrorCode::InvalidInput);
    assert_eq!(
        repo.get(&alias)
            .expect("conexão salva")
            .security
            .max_examined_rows,
        5000
    );
}

#[tokio::test]
async fn agent_must_name_the_production_connection() {
    let test = gateway_with_prod_default();

    let implicit = summary_code(&test, &ExecutionContext::mcp(), None).await;
    let explicit = summary_code(&test, &ExecutionContext::mcp(), Some("prod-main")).await;

    assert_eq!(implicit, ErrorCode::ProdFallbackBlocked);
    assert_eq!(explicit, ErrorCode::DatabaseConnectionFailed);
}

#[tokio::test]
async fn human_with_opt_in_falls_back_to_production() {
    let test = gateway_with_prod_default();

    let implicit = summary_code(&test, &ExecutionContext::cli(), None).await;

    assert_eq!(implicit, ErrorCode::DatabaseConnectionFailed);
}

#[tokio::test]
async fn implicit_fallback_to_other_environments_stays_open_to_the_agent() {
    let test = gateway_with(vec![unreachable("staging-ro", Environment::Staging)]);

    let implicit = summary_code(&test, &ExecutionContext::mcp(), None).await;

    assert_eq!(implicit, ErrorCode::DatabaseConnectionFailed);
}
