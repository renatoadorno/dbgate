use std::sync::Arc;

use clap::Parser;
use dbgate::cli::{Cli, Command, conn};
use dbgate::core::constants::DEFAULT_MYSQL_PORT;
use dbgate::core::error::{ErrorCode, Result};
use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName, DbUser, DefaultAssignment,
    Environment, Host, HostDisplay, OutputMode, PoolConfig, SecretString,
};
use dbgate::secrets::{ConnectionRepository, InMemorySecretStore, SecretStore};
use zeroize::Zeroizing;

async fn run_conn<S: SecretStore>(repo: &ConnectionRepository<S>, args: &[&str]) -> Result<()> {
    let mut argv = vec!["dbgate", "--json"];
    argv.extend_from_slice(args);
    let cli = Cli::try_parse_from(argv).expect("argumentos de teste deveriam ser válidos");
    let Command::Conn(conn_args) = cli.command else {
        panic!("esperado comando Conn");
    };
    conn::execute(conn_args, repo, OutputMode::Json).await
}

const LEAKED_SECRET: &str = "senha-vazada-123";

struct SharedStore(Arc<InMemorySecretStore>);

impl SecretStore for SharedStore {
    fn check_health(&self) -> Result<()> {
        self.0.check_health()
    }

    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>> {
        self.0.get(key)
    }

    fn set(&self, key: &str, value: &str) -> Result<()> {
        self.0.set(key, value)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.0.delete(key)
    }
}

fn dev_connection(alias: &str) -> ConnectionConfig {
    ConnectionConfig::from_draft(ConnectionDraft {
        alias: ConnectionAlias::parse(alias).expect("alias válido"),
        display_name: None,
        description: None,
        environment: Environment::Dev,
        host: Host::parse("127.0.0.1").expect("host válido"),
        port: DEFAULT_MYSQL_PORT,
        user: DbUser::parse("ro").expect("usuário válido"),
        password: SecretString::new("senha-boa"),
        database: DatabaseName::parse("app").expect("banco válido"),
        charset: None,
        tls_mode: None,
        ca_cert_path: None,
        pool: PoolConfig::default(),
    })
}

fn repo_with_broken_entries() -> ConnectionRepository<SharedStore> {
    let shared = Arc::new(InMemorySecretStore::new());
    let repo = ConnectionRepository::new(SharedStore(Arc::clone(&shared)));
    repo.add(dev_connection("good"), DefaultAssignment::KeepCurrent)
        .expect("deveria cadastrar a conexão boa");

    shared
        .set(
            "conn:broken",
            &format!(r#"{{"port":"{LEAKED_SECRET}","password":"{LEAKED_SECRET}"}}"#),
        )
        .expect("deveria gravar payload corrompido");
    shared
        .set(
            "__index__",
            r#"{"schema_version":1,"aliases":["broken","ghost","good"],"default_alias":null}"#,
        )
        .expect("deveria gravar índice com entradas quebradas");
    repo
}

#[test]
fn listing_reports_unreadable_entries_without_leaking_their_payload() {
    let repo = repo_with_broken_entries();

    let listing = repo
        .list_summaries(HostDisplay::Full)
        .expect("entrada quebrada não pode derrubar a listagem inteira");

    let mut listed = Vec::new();
    for summary in &listing.connections {
        listed.push(summary.alias.as_str());
    }
    assert_eq!(listed, ["good"]);

    let mut unreadable = Vec::new();
    for entry in &listing.unreadable {
        assert!(
            !entry.details.contains(LEAKED_SECRET),
            "o motivo da entrada ilegível vazou o payload: {}",
            entry.details
        );
        unreadable.push(entry.alias.as_str());
    }
    assert_eq!(unreadable, ["broken", "ghost"]);

    let broken = ConnectionAlias::parse("broken").expect("alias válido");
    let err = repo
        .get(&broken)
        .expect_err("payload corrompido não pode ser lido");
    assert_eq!(err.code(), ErrorCode::SerializationError);
    assert!(
        !err.to_string().contains(LEAKED_SECRET),
        "o erro de leitura vazou o payload: {err}"
    );
}

#[tokio::test]
async fn unreadable_entries_block_reuse_and_can_be_removed() {
    let repo = repo_with_broken_entries();

    for alias in ["broken", "ghost"] {
        let err = run_conn(
            &repo,
            &[
                "conn",
                "add",
                alias,
                "--host",
                "127.0.0.1",
                "--user",
                "ro",
                "--database",
                "app",
                "--allow-empty-password",
            ],
        )
        .await
        .expect_err("apelido com entrada ilegível não pode ser sobrescrito pelo cadastro");
        assert_eq!(err.code(), ErrorCode::ConnectionAlreadyExists);

        run_conn(&repo, &["conn", "remove", alias, "--yes"])
            .await
            .expect("a entrada ilegível deveria ser removível pela CLI");
    }

    let listing = repo
        .list_summaries(HostDisplay::Full)
        .expect("deveria listar");
    assert_eq!(listing.connections.len(), 1);
    assert!(listing.unreadable.is_empty());
}
