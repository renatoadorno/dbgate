//! Armazenamento seguro de conexões exclusivamente no cofre do sistema operacional.

pub mod keyring_store;
mod prod_write;
pub mod uri;

use std::collections::HashMap;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::error::Category;
use zeroize::{Zeroize, Zeroizing};

use crate::core::constants::MIN_TIMEOUT_MS;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{
    ConnectionAlias, ConnectionConfig, ConnectionListing, ConnectionView, DatabaseName, DbUser,
    DefaultAssignment, DefaultStatus, DriverKind, Environment, Host, HostDisplay, OutputPolicy,
    PoolConfig, ProdDefaultPolicy, ProdWritePolicy, SecretString, SecurityPolicy, SecurityProfile,
    TlsMode, UnreadableConnection,
};

/// Nome do serviço registrado no cofre do sistema operacional.
pub const SERVICE_NAME: &str = "dbgate";

const INDEX_KEY: &str = "__index__";
const CONN_KEY_PREFIX: &str = "conn:";
const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Contrato do backend de armazenamento seguro de credenciais.
pub trait SecretStore: Send + Sync {
    /// Verifica se o cofre está disponível e acessível.
    fn check_health(&self) -> Result<()>;

    /// Lê o valor associado à chave, retornando `None` quando inexistente.
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>>;

    /// Armazena ou substitui o valor associado à chave.
    fn set(&self, key: &str, value: &str) -> Result<()>;

    /// Remove a entrada associada à chave, se existir.
    fn delete(&self, key: &str) -> Result<()>;
}

/// Implementação em memória para testes isolados sem tocar no cofre da máquina.
#[derive(Debug, Default)]
pub struct InMemorySecretStore {
    entries: Mutex<HashMap<String, Zeroizing<String>>>,
}

impl InMemorySecretStore {
    /// Cria um cofre vazio em memória.
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for InMemorySecretStore {
    fn check_health(&self) -> Result<()> {
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>> {
        let guard = self.entries.lock().map_err(|_| DbgateError::KeyringError {
            details: "Falha ao adquirir trava do cofre em memória.".to_string(),
        })?;
        Ok(guard.get(key).cloned())
    }

    fn set(&self, key: &str, value: &str) -> Result<()> {
        let mut guard = self.entries.lock().map_err(|_| DbgateError::KeyringError {
            details: "Falha ao adquirir trava do cofre em memória.".to_string(),
        })?;
        guard.insert(key.to_string(), Zeroizing::new(value.to_string()));
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<()> {
        let mut guard = self.entries.lock().map_err(|_| DbgateError::KeyringError {
            details: "Falha ao adquirir trava do cofre em memória.".to_string(),
        })?;
        guard.remove(key);
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConnectionIndex {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    aliases: Vec<ConnectionAlias>,
    #[serde(default)]
    default_alias: Option<ConnectionAlias>,
}

impl Default for ConnectionIndex {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            aliases: Vec::new(),
            default_alias: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StoredConnection {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    alias: ConnectionAlias,
    display_name: String,
    description: String,
    environment: Environment,
    driver: DriverKind,
    host: Host,
    port: u16,
    user: DbUser,
    password: String,
    database: DatabaseName,
    charset: String,
    tls_mode: TlsMode,
    ca_cert_path: Option<String>,
    pool: PoolConfig,
    security: SecurityPolicy,
    output: OutputPolicy,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl Drop for StoredConnection {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl From<&ConnectionConfig> for StoredConnection {
    fn from(config: &ConnectionConfig) -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            alias: config.alias.clone(),
            display_name: config.display_name.clone(),
            description: config.description.clone(),
            environment: config.environment,
            driver: config.driver,
            host: config.host.clone(),
            port: config.port,
            user: config.user.clone(),
            password: config.password.expose_secret().to_string(),
            database: config.database.clone(),
            charset: config.charset.clone(),
            tls_mode: config.tls_mode,
            ca_cert_path: config.ca_cert_path.clone(),
            pool: config.pool.clone(),
            security: config.security.clone(),
            output: config.output.clone(),
            created_at: config.created_at,
            updated_at: config.updated_at,
        }
    }
}

impl From<StoredConnection> for ConnectionConfig {
    fn from(mut stored: StoredConnection) -> Self {
        let password = SecretString::new(std::mem::take(&mut stored.password));
        Self {
            alias: stored.alias.clone(),
            display_name: std::mem::take(&mut stored.display_name),
            description: std::mem::take(&mut stored.description),
            environment: stored.environment,
            driver: stored.driver,
            host: stored.host.clone(),
            port: stored.port,
            user: stored.user.clone(),
            password,
            database: stored.database.clone(),
            charset: std::mem::take(&mut stored.charset),
            tls_mode: stored.tls_mode,
            ca_cert_path: stored.ca_cert_path.take(),
            pool: stored.pool.clone(),
            security: stored.security.clone(),
            output: stored.output.clone(),
            created_at: stored.created_at,
            updated_at: stored.updated_at,
        }
    }
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

fn connection_key(alias: &ConnectionAlias) -> String {
    format!("{CONN_KEY_PREFIX}{alias}")
}

/// Valida limites numéricos de porta, pool e timeouts da conexão.
pub fn validate_connection(config: &ConnectionConfig) -> Result<()> {
    if config.port == 0 {
        return Err(DbgateError::invalid_input(
            "A porta deve estar entre 1 e 65535.",
            Some("A porta padrão do MySQL é 3306."),
        ));
    }

    if config.pool.max_connections == 0 {
        return Err(DbgateError::invalid_input(
            "`max_connections` deve ser maior que zero.",
            Option::<String>::None,
        ));
    }

    if config.pool.connect_timeout_ms < MIN_TIMEOUT_MS
        || config.pool.query_timeout_ms < MIN_TIMEOUT_MS
    {
        return Err(DbgateError::invalid_input(
            format!(
                "Os timeouts de conexão e consulta devem ser de pelo menos {MIN_TIMEOUT_MS} ms."
            ),
            Option::<String>::None,
        ));
    }

    if config.security.max_affected_rows == 0 {
        return Err(DbgateError::invalid_input(
            "`max_affected_rows` deve ser maior que zero.",
            Some("Para não escrever, deixe a conexão no perfil `readonly`."),
        ));
    }

    for profile in [config.security.profile, config.security.mcp_profile] {
        if profile == SecurityProfile::Custom {
            return Err(DbgateError::invalid_input(
                "O perfil `custom` ainda não existe.",
                Some("Use `readonly`, `safe-write` ou `maintenance`."),
            ));
        }
    }

    if config.security.max_examined_rows == 0 {
        return Err(DbgateError::invalid_input(
            "`max_examined_rows` deve ser maior que zero.",
            Some("Para não bloquear pelo plano, use `--preflight warn` ou `--preflight off`."),
        ));
    }

    Ok(())
}

/// Repositório de conexões respaldado exclusivamente pelo cofre do sistema.
pub struct ConnectionRepository<S: SecretStore> {
    store: S,
}

impl<S: SecretStore> ConnectionRepository<S> {
    /// Cria o repositório vinculado ao backend de cofre informado.
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// Verifica se o cofre subjacente está pronto para uso.
    pub fn check_store(&self) -> Result<()> {
        self.store.check_health()
    }

    /// Cadastra uma nova conexão no cofre; falha se o apelido já existir.
    pub fn add(&self, config: ConnectionConfig, assignment: DefaultAssignment) -> Result<()> {
        validate_connection(&config)?;

        let mut index = self.load_index()?;
        if contains_alias(&index.aliases, &config.alias) {
            return Err(DbgateError::ConnectionAlreadyExists {
                alias: config.alias.to_string(),
            });
        }

        let set_as_default = match assignment {
            DefaultAssignment::KeepCurrent => false,
            DefaultAssignment::SetAsDefault(policy) => {
                ensure_prod_default_allowed(&config, policy)?;
                true
            }
        };

        let now = Utc::now();
        let config = ConnectionConfig {
            created_at: now,
            updated_at: now,
            ..config
        };

        self.save_connection(&config)?;
        insert_sorted_alias(&mut index.aliases, config.alias.clone());
        if set_as_default {
            index.default_alias = Some(config.alias);
        }
        self.save_index(&index)
    }

    /// Atualiza uma conexão existente preservando `created_at`. A conexão padrão só passa a
    /// ser `prod` com `prod_default` autorizada, e a escrita numa `prod` só se amplia com
    /// `prod_write` autorizada.
    pub fn update(
        &self,
        config: ConnectionConfig,
        prod_default: ProdDefaultPolicy,
        prod_write: ProdWritePolicy,
    ) -> Result<()> {
        validate_connection(&config)?;

        let mut index = self.load_index()?;
        if index.default_alias.as_ref() == Some(&config.alias) {
            ensure_prod_default_allowed(&config, prod_default)?;
        }

        let existing = self.get(&config.alias)?;
        prod_write::ensure_prod_write_allowed(&existing, &config, prod_write)?;
        let config = ConnectionConfig {
            created_at: existing.created_at,
            updated_at: Utc::now(),
            ..config
        };

        self.save_connection(&config)?;

        if !contains_alias(&index.aliases, &config.alias) {
            insert_sorted_alias(&mut index.aliases, config.alias);
            self.save_index(&index)?;
        }

        Ok(())
    }

    /// Falha se o apelido já está no índice ou no cofre, mesmo com a entrada ilegível.
    pub fn ensure_alias_available(&self, alias: &ConnectionAlias) -> Result<()> {
        let index = self.load_index()?;
        let in_index = contains_alias(&index.aliases, alias);
        if in_index || self.store.get(&connection_key(alias))?.is_some() {
            return Err(DbgateError::ConnectionAlreadyExists {
                alias: alias.to_string(),
            });
        }
        Ok(())
    }

    /// Lê uma conexão completa do cofre pelo apelido.
    pub fn get(&self, alias: &ConnectionAlias) -> Result<ConnectionConfig> {
        let Some(payload) = self.store.get(&connection_key(alias))? else {
            return Err(DbgateError::ConnectionNotFound {
                alias: alias.to_string(),
            });
        };
        parse_stored_connection(alias, payload.as_str())
    }

    /// Resolve a conexão informada ou a conexão padrão cadastrada.
    pub fn resolve(&self, alias: Option<&ConnectionAlias>) -> Result<ConnectionConfig> {
        match alias {
            Some(target) => self.get(target),
            None => {
                let index = self.load_index()?;
                let Some(default_alias) = index.default_alias else {
                    return Err(DbgateError::NoDefaultConnection);
                };
                self.get(&default_alias)
            }
        }
    }

    /// Lista resumos seguros (sem senhas) e aponta as entradas do índice que não pôde ler;
    /// falha do próprio cofre interrompe a listagem.
    pub fn list_summaries(&self, host_display: HostDisplay) -> Result<ConnectionListing> {
        let index = self.load_index()?;
        let mut connections = Vec::with_capacity(index.aliases.len());
        let mut unreadable = Vec::new();

        for alias in &index.aliases {
            let Some(payload) = self.store.get(&connection_key(alias))? else {
                unreadable.push(UnreadableConnection {
                    alias: alias.to_string(),
                    details: "o índice lista o apelido, mas o cofre não tem a conexão".to_string(),
                });
                continue;
            };
            match parse_stored_connection(alias, payload.as_str()) {
                Ok(config) => {
                    let status = default_status_for(alias, index.default_alias.as_ref());
                    connections.push(config.to_summary(status, host_display));
                }
                Err(err) => unreadable.push(UnreadableConnection {
                    alias: alias.to_string(),
                    details: err.to_string(),
                }),
            }
        }

        Ok(ConnectionListing {
            connections,
            unreadable,
        })
    }

    /// Retorna visão detalhada e segura (sem senha) de uma conexão.
    pub fn get_view(
        &self,
        alias: &ConnectionAlias,
        host_display: HostDisplay,
    ) -> Result<ConnectionView> {
        let index = self.load_index()?;
        let config = self.get(alias)?;
        let status = default_status_for(alias, index.default_alias.as_ref());
        Ok(config.to_view(status, host_display))
    }

    /// Remove uma conexão do cofre e limpa o padrão se ela era a conexão padrão.
    pub fn remove(&self, alias: &ConnectionAlias) -> Result<()> {
        let mut index = self.load_index()?;
        let in_index = contains_alias(&index.aliases, alias);
        let in_store = self.store.get(&connection_key(alias))?.is_some();

        if !in_index && !in_store {
            return Err(DbgateError::ConnectionNotFound {
                alias: alias.to_string(),
            });
        }

        if in_store {
            self.store.delete(&connection_key(alias))?;
        }

        remove_alias(&mut index.aliases, alias);
        if index.default_alias.as_ref() == Some(alias) {
            index.default_alias = None;
        }
        self.save_index(&index)
    }

    /// Retorna o apelido da conexão padrão, se houver.
    pub fn default_alias(&self) -> Result<Option<ConnectionAlias>> {
        Ok(self.load_index()?.default_alias)
    }

    /// Define ou limpa a conexão padrão respeitando a política para produção.
    pub fn set_default(
        &self,
        alias: Option<&ConnectionAlias>,
        prod_policy: ProdDefaultPolicy,
    ) -> Result<()> {
        let mut index = self.load_index()?;

        let Some(target) = alias else {
            index.default_alias = None;
            return self.save_index(&index);
        };

        let config = self.get(target)?;
        ensure_prod_default_allowed(&config, prod_policy)?;
        insert_sorted_alias(&mut index.aliases, target.clone());
        index.default_alias = Some(target.clone());
        self.save_index(&index)
    }

    fn load_index(&self) -> Result<ConnectionIndex> {
        let Some(payload) = self.store.get(INDEX_KEY)? else {
            return Ok(ConnectionIndex::default());
        };

        serde_json::from_str(payload.as_str()).map_err(|err| DbgateError::SerializationError {
            details: format!("Índice de conexões corrompido no cofre: {err}"),
        })
    }

    fn save_index(&self, index: &ConnectionIndex) -> Result<()> {
        let payload =
            serde_json::to_string(index).map_err(|err| DbgateError::SerializationError {
                details: format!("Falha ao serializar índice de conexões: {err}"),
            })?;
        self.store.set(INDEX_KEY, &payload)
    }

    fn save_connection(&self, config: &ConnectionConfig) -> Result<()> {
        let stored = StoredConnection::from(config);
        let payload =
            serde_json::to_string(&stored).map_err(|err| DbgateError::SerializationError {
                details: format!("Falha ao serializar conexão \"{}\": {err}", config.alias),
            })?;
        let payload = Zeroizing::new(payload);
        self.store
            .set(&connection_key(&config.alias), payload.as_str())
    }
}

fn parse_stored_connection(alias: &ConnectionAlias, payload: &str) -> Result<ConnectionConfig> {
    let stored: StoredConnection =
        serde_json::from_str(payload).map_err(|err| DbgateError::SerializationError {
            details: format!(
                "conexão \"{alias}\" corrompida no cofre ({}, linha {}, coluna {})",
                describe_json_error(&err),
                err.line(),
                err.column()
            ),
        })?;
    Ok(ConnectionConfig::from(stored))
}

/// A mensagem do `serde_json` cita o valor que falhou, e o payload da conexão guarda a senha.
fn describe_json_error(err: &serde_json::Error) -> &'static str {
    match err.classify() {
        Category::Io => "falha de leitura",
        Category::Syntax => "JSON inválido",
        Category::Data => "campo com tipo ou valor inesperado",
        Category::Eof => "conteúdo truncado",
    }
}

fn ensure_prod_default_allowed(config: &ConnectionConfig, policy: ProdDefaultPolicy) -> Result<()> {
    let blocked = match (config.environment, policy) {
        (Environment::Prod, ProdDefaultPolicy::Deny) => true,
        (Environment::Prod, ProdDefaultPolicy::Allow) => false,
        (Environment::Dev | Environment::Staging, ProdDefaultPolicy::Deny) => false,
        (Environment::Dev | Environment::Staging, ProdDefaultPolicy::Allow) => false,
    };

    if blocked {
        return Err(DbgateError::ProdDefaultBlocked {
            alias: config.alias.to_string(),
        });
    }

    Ok(())
}

fn default_status_for(
    alias: &ConnectionAlias,
    default_alias: Option<&ConnectionAlias>,
) -> DefaultStatus {
    match default_alias {
        Some(current) if current == alias => DefaultStatus::Default,
        Some(_) | None => DefaultStatus::Regular,
    }
}

fn contains_alias(aliases: &[ConnectionAlias], target: &ConnectionAlias) -> bool {
    for existing in aliases {
        if existing == target {
            return true;
        }
    }
    false
}

fn insert_sorted_alias(aliases: &mut Vec<ConnectionAlias>, target: ConnectionAlias) {
    if contains_alias(aliases, &target) {
        return;
    }
    aliases.push(target);
    aliases.sort();
}

fn remove_alias(aliases: &mut Vec<ConnectionAlias>, target: &ConnectionAlias) {
    let mut kept = Vec::with_capacity(aliases.len());
    for existing in aliases.drain(..) {
        if &existing != target {
            kept.push(existing);
        }
    }
    *aliases = kept;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::constants::DEFAULT_MYSQL_PORT;
    use crate::core::error::ErrorCode;
    use crate::core::model::ConnectionDraft;

    fn sample_connection(alias: &str, environment: Environment) -> ConnectionConfig {
        ConnectionConfig::from_draft(ConnectionDraft {
            alias: ConnectionAlias::parse(alias).expect("alias válido"),
            display_name: Some(format!("Banco {alias}")),
            description: Some("Conexão de teste".to_string()),
            environment,
            host: Host::parse("db.example.internal").expect("host válido"),
            port: DEFAULT_MYSQL_PORT,
            user: DbUser::parse("readonly_user").expect("usuário válido"),
            password: SecretString::new("super-secret-password-999"),
            database: DatabaseName::parse("app_db").expect("banco válido"),
            charset: None,
            tls_mode: Some(TlsMode::Required),
            ca_cert_path: None,
            pool: PoolConfig::default(),
        })
    }

    #[test]
    fn crud_connections_in_memory_store() {
        let repo = ConnectionRepository::new(InMemorySecretStore::new());
        let alias = ConnectionAlias::parse("local-dev").expect("alias");

        let dev = sample_connection("local-dev", Environment::Dev);
        repo.add(
            dev,
            DefaultAssignment::SetAsDefault(ProdDefaultPolicy::Deny),
        )
        .expect("deveria adicionar dev");

        let loaded = repo.get(&alias).expect("deveria ler conexão");
        assert_eq!(loaded.host.as_str(), "db.example.internal");
        assert_eq!(loaded.password.expose_secret(), "super-secret-password-999");

        let resolved = repo.resolve(None).expect("deveria resolver default");
        assert_eq!(resolved.alias, alias);

        let listing = repo
            .list_summaries(HostDisplay::Full)
            .expect("deveria listar");
        assert_eq!(listing.connections.len(), 1);
        assert!(listing.connections[0].is_default);
        assert!(listing.unreadable.is_empty());

        let edited = ConnectionConfig {
            port: 3307,
            password: SecretString::new("rotated-pass"),
            ..loaded
        };
        repo.update(edited, ProdDefaultPolicy::Deny, ProdWritePolicy::Deny)
            .expect("deveria atualizar");

        let reloaded = repo.get(&alias).expect("deveria reler");
        assert_eq!(reloaded.port, 3307);
        assert_eq!(reloaded.password.expose_secret(), "rotated-pass");

        repo.remove(&alias).expect("deveria remover");
        assert!(repo.default_alias().expect("default").is_none());
        let err = repo.get(&alias).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConnectionNotFound);
    }

    #[test]
    fn duplicate_alias_is_rejected() {
        let repo = ConnectionRepository::new(InMemorySecretStore::new());
        repo.add(
            sample_connection("staging", Environment::Staging),
            DefaultAssignment::KeepCurrent,
        )
        .expect("primeira inserção");

        let err = repo
            .add(
                sample_connection("staging", Environment::Staging),
                DefaultAssignment::KeepCurrent,
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConnectionAlreadyExists);
    }

    #[test]
    fn prod_cannot_be_default_without_explicit_opt_in() {
        let repo = ConnectionRepository::new(InMemorySecretStore::new());
        let alias = ConnectionAlias::parse("prod-main").expect("alias");
        let prod = sample_connection("prod-main", Environment::Prod);

        let err = repo
            .add(
                prod.clone(),
                DefaultAssignment::SetAsDefault(ProdDefaultPolicy::Deny),
            )
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ProdDefaultBlocked);

        repo.add(prod, DefaultAssignment::KeepCurrent)
            .expect("add prod sem default");

        let err_default = repo
            .set_default(Some(&alias), ProdDefaultPolicy::Deny)
            .unwrap_err();
        assert_eq!(err_default.code(), ErrorCode::ProdDefaultBlocked);

        repo.set_default(Some(&alias), ProdDefaultPolicy::Allow)
            .expect("com opt-in explícito deve permitir");
        assert_eq!(repo.default_alias().expect("ler default"), Some(alias));
    }

    #[test]
    fn invalid_aliases_are_rejected() {
        for bad in [
            "",
            "-starts-dash",
            "has space",
            "a/b",
            "__index__",
            "default",
            "all",
        ] {
            assert!(
                ConnectionAlias::parse(bad).is_err(),
                "apelido `{bad}` deveria ser rejeitado"
            );
        }

        for good in ["dev", "prod_ro", "app-01.mysql", "A1"] {
            assert!(
                ConnectionAlias::parse(good).is_ok(),
                "apelido `{good}` deveria ser aceito"
            );
        }
    }

    #[test]
    fn password_never_leaks_in_debug_or_json_views() {
        let conn = sample_connection("audit-check", Environment::Dev);

        let debug_repr = format!("{conn:?}");
        assert!(!debug_repr.contains("super-secret-password-999"));
        assert!(debug_repr.contains("[REDACTED]"));

        let view = conn.to_view(DefaultStatus::Default, HostDisplay::Masked);
        let json = serde_json::to_string(&view).expect("serializar view");
        assert!(!json.contains("super-secret-password-999"));
        assert!(!json.contains("db.example.internal"));
        assert!(json.contains("db***...internal"));
    }
}
