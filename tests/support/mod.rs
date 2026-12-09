//! Cofre em memória, cache temporário e conexões dos testes que passam pelo `Gateway`.

use dbgate::core::model::{
    ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName, DbUser, DefaultAssignment,
    Environment, Host, PoolConfig, ProdDefaultPolicy, SecretString, TlsMode,
};
use dbgate::modules::Gateway;
use dbgate::output::spill::{CacheLimits, ResultCache};
use dbgate::secrets::{ConnectionRepository, InMemorySecretStore};
use dbgate::security::audit::AuditLog;
use tempfile::TempDir;

/// Variável obrigatória dos testes contra MySQL real.
pub fn env(name: &str) -> String {
    let Ok(value) = std::env::var(name) else {
        panic!("defina {name} ou rode scripts/live-tests.sh, que sobe o MySQL de teste");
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

/// Subdiretório de `TestGateway::_dir` com a trilha de auditoria.
pub const AUDIT_SUBDIR: &str = "audit";

/// Gateway e o diretório temporário do cache (`results/`) e da trilha (`audit/`), que
/// precisa viver tanto quanto ele.
pub struct TestGateway {
    pub gateway: Gateway<InMemorySecretStore>,
    pub _dir: TempDir,
}

/// Cofre em memória com as conexões dadas; a primeira vira a padrão.
pub fn gateway_with(configs: Vec<ConnectionConfig>) -> TestGateway {
    let dir = TempDir::new().expect("tempdir");
    let cache = ResultCache::open(dir.path().join("results"), CacheLimits::default())
        .expect("cache temporário");
    let audit = AuditLog::open(
        dir.path().join(AUDIT_SUBDIR),
        AuditLog::DEFAULT_MAX_FILE_BYTES,
    )
    .expect("trilha temporária");
    let repo = ConnectionRepository::new(InMemorySecretStore::new());
    let mut assignment = DefaultAssignment::SetAsDefault(ProdDefaultPolicy::Deny);
    for config in configs {
        repo.add(config, assignment)
            .expect("conexão no cofre em memória");
        assignment = DefaultAssignment::KeepCurrent;
    }
    TestGateway {
        gateway: Gateway::new(repo, cache).with_audit(audit),
        _dir: dir,
    }
}
