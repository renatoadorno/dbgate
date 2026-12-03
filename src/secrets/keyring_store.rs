//! Integração com o gerenciador de credenciais nativo do sistema operacional.

use keyring::{Entry, Error as KeyringError};
use zeroize::Zeroizing;

use crate::core::error::{DbgateError, Result};
use crate::secrets::{SERVICE_NAME, SecretStore};

/// Backend de cofre apoiado no keyring nativo (Keychain, Secret Service ou Credential Manager).
#[derive(Debug, Clone)]
pub struct KeyringSecretStore {
    service: String,
}

impl KeyringSecretStore {
    /// Cria o cliente do cofre usando o serviço padrão `dbgate`.
    pub fn new() -> Self {
        Self {
            service: SERVICE_NAME.to_string(),
        }
    }

    /// Cria o cliente do cofre usando um nome de serviço personalizado.
    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, key: &str) -> Result<Entry> {
        Entry::new(&self.service, key).map_err(map_keyring_error)
    }
}

impl Default for KeyringSecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretStore for KeyringSecretStore {
    fn check_health(&self) -> Result<()> {
        match Entry::store_status() {
            Ok(()) => Ok(()),
            Err(err) => Err(DbgateError::KeyringUnavailable {
                details: err.to_string(),
            }),
        }
    }

    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>> {
        let entry = self.entry(key)?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(KeyringError::NoEntry) => Ok(None),
            Err(err) => Err(map_keyring_error(err)),
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<()> {
        let entry = self.entry(key)?;
        entry.set_password(value).map_err(map_keyring_error)
    }

    fn delete(&self, key: &str) -> Result<()> {
        let entry = self.entry(key)?;
        match entry.delete_credential() {
            Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
            Err(err) => Err(map_keyring_error(err)),
        }
    }
}

fn map_keyring_error(err: KeyringError) -> DbgateError {
    match err {
        KeyringError::NoDefaultStore | KeyringError::NoStorageAccess(_) => {
            DbgateError::KeyringUnavailable {
                details: err.to_string(),
            }
        }
        KeyringError::PlatformFailure(_)
        | KeyringError::NoEntry
        | KeyringError::BadEncoding(_)
        | KeyringError::BadDataFormat(_, _)
        | KeyringError::BadStoreFormat(_)
        | KeyringError::TooLong(_, _)
        | KeyringError::Invalid(_, _)
        | KeyringError::Ambiguous(_)
        | KeyringError::NotSupportedByStore(_) => DbgateError::KeyringError {
            details: err.to_string(),
        },
        // `keyring_core::Error` é `#[non_exhaustive]` na crate externa.
        other => DbgateError::KeyringError {
            details: other.to_string(),
        },
    }
}
