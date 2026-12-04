//! Cofre em memória, cache temporário e conexões dos testes que passam pelo `Gateway`.

use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName, DbUser, DefaultAssignment,
    Environment, Host, PoolConfig, ProdDefaultPolicy, SecretString, TlsMode,
};
use dbgate::modules::Gateway;
use dbgate::output::spill::{CacheLimits, ResultCache};
use dbgate::secrets::{ConnectionRepository, InMemorySecretStore};
use tempfile::TempDir;

/// Variável obrigatória dos testes contra MySQL real.
pub fn env(name: &str) -> String {
    let Ok(value) = std::env::var(name) else {
        panic!("defina {name} para rodar os testes contra MySQL real");
    };
    value
}

/// Endereço e credenciais de uma conexão de teste.
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub database: String,
}

impl Endpoint {
    /// MySQL de teste das variáveis `DBGATE_LIVE_*`, com o usuário das variáveis dadas.
    pub fn live(user_var: &str, password_var: &str) -> Self {
        Self {
            host: env("DBGATE_LIVE_HOST"),
            port: env("DBGATE_LIVE_PORT").parse().expect("porta numérica"),
            user: env(user_var),
            password: env(password_var),
            database: env("DBGATE_LIVE_DATABASE"),
        }
    }
}

/// Conexão `dev` com as tabelas `*_secrets` negadas, como o seed espera.
pub fn config(alias: &str, endpoint: Endpoint) -> ConnectionConfig {
    let mut config = ConnectionConfig::from_draft(ConnectionDraft {
        alias: ConnectionAlias::parse(alias).expect("alias válido"),
        display_name: None,
        description: None,
        environment: Environment::Dev,
        host: Host::parse(endpoint.host).expect("host válido"),
        port: endpoint.port,
        user: DbUser::parse(endpoint.user).expect("usuário válido"),
        password: SecretString::new(endpoint.password),
        database: DatabaseName::parse(endpoint.database).expect("banco válido"),
        charset: None,
        tls_mode: Some(TlsMode::Preferred),
        ca_cert_path: None,
        pool: PoolConfig::default(),
    });
    config.security.deny_tables = vec!["*_secrets".to_string()];
    config
}

/// Gateway e o diretório do cache, que precisa viver tanto quanto ele.
pub struct TestGateway {
    pub gateway: Gateway<InMemorySecretStore>,
    pub _cache_dir: TempDir,
}

/// Cofre em memória com as conexões dadas; a primeira vira a padrão.
pub fn gateway_with(configs: Vec<ConnectionConfig>) -> TestGateway {
    let cache_dir = TempDir::new().expect("tempdir");
    let cache = ResultCache::open(cache_dir.path().join("results"), CacheLimits::default())
        .expect("cache temporário");
    let repo = ConnectionRepository::new(InMemorySecretStore::new());
    let mut assignment = DefaultAssignment::SetAsDefault(ProdDefaultPolicy::Deny);
    for config in configs {
        repo.add(config, assignment)
            .expect("conexão no cofre em memória");
        assignment = DefaultAssignment::KeepCurrent;
    }
    TestGateway {
        gateway: Gateway::new(repo, cache),
        _cache_dir: cache_dir,
    }
}
