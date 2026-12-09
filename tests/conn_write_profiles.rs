//! `dbgate conn edit` com os perfis de escrita e a trava de produção (`--allow-prod-write`).

use clap::Parser;
use dbgate::cli::conn::args::ConnArgs;
use dbgate::cli::{Cli, Command, conn};
use dbgate::core::constants::DEFAULT_MYSQL_PORT;
use dbgate::core::error::{ErrorCode, Result};
use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName, DbUser, DefaultAssignment,
    Environment, Host, OutputMode, PoolConfig, ProdDefaultPolicy, ProdWritePolicy, SecretString,
    SecurityPolicy, SecurityProfile, TlsMode,
};
use dbgate::secrets::{ConnectionRepository, InMemorySecretStore};

type Repo = ConnectionRepository<InMemorySecretStore>;

fn repo_with(alias: &str, environment: Environment) -> Repo {
    let repo = ConnectionRepository::new(InMemorySecretStore::new());
    let config = ConnectionConfig::from_draft(ConnectionDraft {
        alias: ConnectionAlias::parse(alias).expect("apelido válido"),
        display_name: None,
        description: None,
        environment,
        host: Host::parse("db.example.internal").expect("host válido"),
        port: DEFAULT_MYSQL_PORT,
        user: DbUser::parse("app").expect("usuário válido"),
        password: SecretString::new("nunca-sai"),
        database: DatabaseName::parse("app").expect("banco válido"),
        charset: None,
        tls_mode: Some(TlsMode::Required),
        ca_cert_path: None,
        pool: PoolConfig::default(),
    });
    repo.add(config, DefaultAssignment::KeepCurrent)
        .expect("conexão no cofre");
    repo
}

fn parse(alias: &str, flags: &[&str]) -> std::result::Result<ConnArgs, clap::Error> {
    let mut argv = vec!["dbgate", "--json", "conn", "edit", alias];
    argv.extend_from_slice(flags);
    let cli = Cli::try_parse_from(argv)?;
    let Command::Conn(args) = cli.command else {
        panic!("esperado comando Conn");
    };
    Ok(args)
}

async fn edit(repo: &Repo, alias: &str, flags: &[&str]) -> Result<SecurityPolicy> {
    let args = parse(alias, flags).expect("flags válidas");
    conn::execute(args, repo, OutputMode::Json).await?;
    Ok(saved(repo, alias))
}

fn saved(repo: &Repo, alias: &str) -> SecurityPolicy {
    let alias = ConnectionAlias::parse(alias).expect("apelido válido");
    repo.get(&alias).expect("conexão salva").security
}

#[tokio::test]
async fn edit_sets_profiles_per_origin_and_the_write_knobs() {
    let repo = repo_with("staging-rw", Environment::Staging);

    let opened = edit(
        &repo,
        "staging-rw",
        &[
            "--profile",
            "safe-write",
            "--mcp-profile",
            "maintenance",
            "--max-affected-rows",
            "200",
            "--allow-delete",
        ],
    )
    .await
    .expect("staging sem trava");
    let closed = edit(&repo, "staging-rw", &["--allow-delete", "false"])
        .await
        .expect("desligar o DELETE");

    assert_eq!(opened.profile, SecurityProfile::SafeWrite);
    assert_eq!(opened.mcp_profile, SecurityProfile::Maintenance);
    assert_eq!(opened.max_affected_rows, 200);
    assert!(opened.allow_delete);
    assert!(!closed.allow_delete);
    assert_eq!(closed.profile, SecurityProfile::SafeWrite);
}

#[tokio::test]
async fn custom_profile_and_zero_ceiling_are_refused() {
    let repo = repo_with("dev", Environment::Dev);

    let custom = parse("dev", &["--profile", "custom"]).expect_err("perfil inexistente");
    let zero = edit(&repo, "dev", &["--max-affected-rows", "0"])
        .await
        .expect_err("teto zero");

    // Fora da CLI (cofre editado à mão, outro chamador do repositório) o cofre também recusa.
    let alias = ConnectionAlias::parse("dev").expect("apelido válido");
    let mut stored = repo.get(&alias).expect("conexão");
    stored.security.mcp_profile = SecurityProfile::Custom;
    let stored_custom = repo
        .update(stored, ProdDefaultPolicy::Deny, ProdWritePolicy::Allow)
        .expect_err("perfil inexistente no cofre");

    assert_eq!(custom.kind(), clap::error::ErrorKind::InvalidValue);
    assert_eq!(stored_custom.code(), ErrorCode::InvalidInput);
    assert_eq!(zero.code(), ErrorCode::InvalidInput);
    assert_eq!(
        saved(&repo, "dev").max_affected_rows,
        SecurityPolicy::default().max_affected_rows
    );
}

#[tokio::test]
async fn prod_needs_the_flag_to_widen_writes_and_nothing_to_narrow() {
    let repo = repo_with("prod-main", Environment::Prod);

    let blocked = edit(&repo, "prod-main", &["--mcp-profile", "safe-write"])
        .await
        .expect_err("perfil de escrita em prod sem a flag");
    assert_eq!(blocked.code(), ErrorCode::ProdWriteBlocked);
    assert!(blocked.to_string().contains("MCP"), "{blocked}");
    assert_eq!(
        saved(&repo, "prod-main").mcp_profile,
        SecurityProfile::Readonly
    );

    edit(
        &repo,
        "prod-main",
        &["--mcp-profile", "safe-write", "--allow-prod-write"],
    )
    .await
    .expect("com a flag");
    edit(&repo, "prod-main", &["--description", "principal"])
        .await
        .expect("mudança sem relação com a escrita");
    let delete = edit(&repo, "prod-main", &["--allow-delete"])
        .await
        .expect_err("`DELETE` em prod sem a flag");
    let higher = edit(&repo, "prod-main", &["--max-affected-rows", "5000"])
        .await
        .expect_err("teto maior em prod sem a flag");
    let lower = edit(&repo, "prod-main", &["--max-affected-rows", "10"])
        .await
        .expect("teto menor");
    let readonly = edit(&repo, "prod-main", &["--mcp-profile", "readonly"])
        .await
        .expect("voltar a readonly");

    assert_eq!(delete.code(), ErrorCode::ProdWriteBlocked);
    assert_eq!(higher.code(), ErrorCode::ProdWriteBlocked);
    assert_eq!(lower.max_affected_rows, 10);
    assert_eq!(readonly.mcp_profile, SecurityProfile::Readonly);
}

#[tokio::test]
async fn promoting_a_writer_to_prod_needs_the_flag() {
    let repo = repo_with("app", Environment::Staging);
    edit(&repo, "app", &["--profile", "safe-write"])
        .await
        .expect("staging sem trava");

    let err = edit(&repo, "app", &["--env", "prod"])
        .await
        .expect_err("escrita levada para prod");

    assert_eq!(err.code(), ErrorCode::ProdWriteBlocked);
    let alias = ConnectionAlias::parse("app").expect("apelido válido");
    assert_eq!(
        repo.get(&alias).expect("conexão").environment,
        Environment::Staging
    );
}
