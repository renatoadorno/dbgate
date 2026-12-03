use std::sync::Arc;

use dbgate::core::constants::DEFAULT_MYSQL_PORT;
use dbgate::core::error::{ErrorCode, Result};
use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName, DbUser, DefaultAssignment,
    Environment, Host, HostDisplay, PoolConfig, SecretString,
};
use dbgate::secrets::{ConnectionRepository, InMemorySecretStore, SecretStore};
use zeroize::Zeroizing;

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

#[test]
fn listing_reports_unreadable_entries_without_leaking_their_payload() {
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
