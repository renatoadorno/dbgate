use dbgate::cli::query::{self, QueryArgs};
use dbgate::core::context::ExecutionContext;
use dbgate::core::error::{DbgateError, ErrorCode, Result};
use dbgate::core::model::OutputMode;
use dbgate::modules::Gateway;
use dbgate::output::spill::{CacheLimits, ResultCache};
use dbgate::secrets::{ConnectionRepository, InMemorySecretStore, SecretStore};
use tempfile::TempDir;
use zeroize::Zeroizing;

struct UnavailableStore;

impl SecretStore for UnavailableStore {
    fn check_health(&self) -> Result<()> {
        Err(unavailable())
    }

    fn get(&self, _key: &str) -> Result<Option<Zeroizing<String>>> {
        Err(unavailable())
    }

    fn set(&self, _key: &str, _value: &str) -> Result<()> {
        Err(unavailable())
    }

    fn delete(&self, _key: &str) -> Result<()> {
        Err(unavailable())
    }
}

fn unavailable() -> DbgateError {
    DbgateError::KeyringUnavailable {
        details: "cofre bloqueado no teste".to_string(),
    }
}

fn gateway<S: SecretStore>(store: S, cache_dir: &TempDir) -> Gateway<S> {
    let cache = ResultCache::open(cache_dir.path().join("results"), CacheLimits::default())
        .expect("cache temporário");
    Gateway::new(ConnectionRepository::new(store), cache)
}

fn dry_run_args(sql: &str) -> QueryArgs {
    QueryArgs {
        sql: sql.to_string(),
        connection: None,
        limit: None,
        dry_run: true,
        format: None,
    }
}

#[tokio::test]
async fn dry_run_without_default_connection_uses_readonly_policy() {
    let cache_dir = TempDir::new().expect("diretório temporário");
    let gateway = gateway(InMemorySecretStore::new(), &cache_dir);

    query::execute(
        dry_run_args("SELECT id FROM orders"),
        &gateway,
        &ExecutionContext::cli(),
        OutputMode::Json,
    )
    .await
    .expect("sem conexão padrão, o dry-run deveria validar com a política readonly padrão");
}

#[tokio::test]
async fn dry_run_surfaces_vault_failure_instead_of_falling_back() {
    let cache_dir = TempDir::new().expect("diretório temporário");
    let gateway = gateway(UnavailableStore, &cache_dir);

    let err = query::execute(
        dry_run_args("SELECT id FROM orders"),
        &gateway,
        &ExecutionContext::cli(),
        OutputMode::Json,
    )
    .await
    .expect_err("com o cofre indisponível, o dry-run não pode trocar a política em silêncio");

    assert_eq!(err.code(), ErrorCode::KeyringUnavailable);
}
