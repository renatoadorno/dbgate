use clap::Parser;
use dbgate::cli::{Cli, Command, conn};
use dbgate::core::error::{ErrorCode, Result};
use dbgate::core::model::{ConnectionAlias, Environment, HostDisplay, OutputMode, TlsMode};
use dbgate::secrets::{ConnectionRepository, InMemorySecretStore, SecretStore};

async fn run_conn<S: SecretStore>(repo: &ConnectionRepository<S>, args: &[&str]) -> Result<()> {
    let mut argv = vec!["dbgate", "--json"];
    argv.extend_from_slice(args);
    let cli = Cli::try_parse_from(argv).expect("argumentos de teste deveriam ser válidos");
    let Command::Conn(conn_args) = cli.command else {
        panic!("esperado comando Conn");
    };
    conn::execute(conn_args, repo, OutputMode::Json).await
}

#[tokio::test]
async fn editing_default_connection_to_prod_requires_opt_in() {
    let repo = ConnectionRepository::new(InMemorySecretStore::new());
    let main = ConnectionAlias::parse("main").expect("alias válido");
    let side = ConnectionAlias::parse("side").expect("alias válido");
    const ADD_DEV: [&str; 9] = [
        "--host",
        "127.0.0.1",
        "--user",
        "ro",
        "--database",
        "app",
        "--env",
        "dev",
        "--allow-empty-password",
    ];
    let main_args = [&["conn", "add", "main", "--set-default"][..], &ADD_DEV].concat();
    let side_args = [&["conn", "add", "side"][..], &ADD_DEV].concat();
    for args in [main_args, side_args] {
        run_conn(&repo, &args)
            .await
            .expect("deveria cadastrar a conexão dev");
    }

    let err = run_conn(&repo, &["conn", "edit", "main", "--env", "prod"])
        .await
        .expect_err("a conexão padrão não pode virar prod sem opt-in");
    assert_eq!(err.code(), ErrorCode::ProdDefaultBlocked);
    assert_eq!(repo.get(&main).unwrap().environment, Environment::Dev);

    run_conn(
        &repo,
        &[
            "conn",
            "edit",
            "main",
            "--env",
            "prod",
            "--allow-prod-default",
        ],
    )
    .await
    .expect("com opt-in explícito a conexão padrão pode virar prod");
    assert_eq!(repo.get(&main).unwrap().environment, Environment::Prod);

    run_conn(&repo, &["conn", "edit", "side", "--env", "prod"])
        .await
        .expect("conexão que não é padrão pode virar prod sem opt-in");
    assert_eq!(repo.get(&side).unwrap().environment, Environment::Prod);
}

#[tokio::test]
async fn cli_conn_lifecycle_via_flags_and_in_memory_store() {
    let repo = ConnectionRepository::new(InMemorySecretStore::new());
    let dev_alias = ConnectionAlias::parse("dev-local").expect("alias válido");

    let add_cli = Cli::try_parse_from([
        "dbgate",
        "--json",
        "conn",
        "add",
        "dev-local",
        "--host",
        "127.0.0.1",
        "--port",
        "3307",
        "--user",
        "dev_ro",
        "--database",
        "sample_db",
        "--env",
        "dev",
        "--tls",
        "disabled",
        "--allow-empty-password",
        "--set-default",
    ])
    .expect("deveria parsear comando add");

    let Command::Conn(add_args) = add_cli.command else {
        panic!("esperado comando Conn");
    };
    conn::execute(add_args, &repo, OutputMode::from_json_flag(add_cli.json))
        .await
        .expect("deveria cadastrar dev-local");

    let saved = repo.get(&dev_alias).expect("deveria existir no cofre");
    assert_eq!(saved.host.as_str(), "127.0.0.1");
    assert_eq!(saved.port, 3307);
    assert_eq!(saved.environment, Environment::Dev);
    assert_eq!(saved.tls_mode, TlsMode::Disabled);
    assert_eq!(repo.default_alias().unwrap(), Some(dev_alias.clone()));

    let prod_blocked_cli = Cli::try_parse_from([
        "dbgate",
        "--json",
        "conn",
        "add",
        "prod-main",
        "--host",
        "mysql.prod.internal",
        "--user",
        "prod_ro",
        "--database",
        "prod_db",
        "--env",
        "prod",
        "--allow-empty-password",
        "--set-default",
    ])
    .expect("deveria parsear comando add prod");

    let Command::Conn(prod_blocked_args) = prod_blocked_cli.command else {
        panic!("esperado comando Conn");
    };
    let err = conn::execute(
        prod_blocked_args,
        &repo,
        OutputMode::from_json_flag(prod_blocked_cli.json),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ProdDefaultBlocked);

    let edit_cli = Cli::try_parse_from([
        "dbgate",
        "--json",
        "conn",
        "edit",
        "dev-local",
        "--port",
        "3308",
        "--tls",
        "required",
    ])
    .expect("deveria parsear comando edit");

    let Command::Conn(edit_args) = edit_cli.command else {
        panic!("esperado comando Conn");
    };
    conn::execute(edit_args, &repo, OutputMode::from_json_flag(edit_cli.json))
        .await
        .expect("deveria atualizar dev-local");

    let edited = repo.get(&dev_alias).expect("deveria existir");
    assert_eq!(edited.port, 3308);
    assert_eq!(edited.tls_mode, TlsMode::Required);

    let remove_no_yes = Cli::try_parse_from(["dbgate", "--json", "conn", "remove", "dev-local"])
        .expect("deveria parsear remove");
    let Command::Conn(remove_args) = remove_no_yes.command else {
        panic!("esperado comando Conn");
    };
    let err_remove = conn::execute(
        remove_args,
        &repo,
        OutputMode::from_json_flag(remove_no_yes.json),
    )
    .await
    .unwrap_err();
    assert_eq!(err_remove.code(), ErrorCode::InvalidInput);

    let remove_yes =
        Cli::try_parse_from(["dbgate", "--json", "conn", "remove", "dev-local", "--yes"])
            .expect("deveria parsear remove --yes");
    let Command::Conn(remove_yes_args) = remove_yes.command else {
        panic!("esperado comando Conn");
    };
    conn::execute(
        remove_yes_args,
        &repo,
        OutputMode::from_json_flag(remove_yes.json),
    )
    .await
    .expect("deveria remover dev-local");

    assert!(
        repo.list_summaries(HostDisplay::Full)
            .unwrap()
            .connections
            .is_empty()
    );
    assert!(repo.default_alias().unwrap().is_none());
}

#[test]
fn cli_rejects_plaintext_password_flag() {
    let parsed = Cli::try_parse_from([
        "dbgate",
        "conn",
        "add",
        "local",
        "--host",
        "127.0.0.1",
        "--user",
        "root",
        "--database",
        "app",
        "--password",
        "nao-deveria-existir",
    ]);
    assert!(
        parsed.is_err(),
        "a CLI nunca deve aceitar `--password` em texto plano como argumento"
    );
}
