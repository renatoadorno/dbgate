//! Aplicação das flags de `dbgate conn edit` sobre uma conexão existente.

use std::io::{self, IsTerminal};

use crate::cli::conn::args::EditArgs;
use crate::cli::conn::input::{
    prompt_masked_secret, read_password_from_env, read_secret_from_stdin,
};
use crate::core::error::{DbgateError, Result};
use crate::core::model::{
    ConnectionConfig, DatabaseName, DbUser, Host, PoolConfig, SecretString, SecurityPolicy,
};

impl EditArgs {
    /// Devolve uma cópia da conexão com as flags informadas aplicadas.
    pub(super) fn apply_to(self, existing: ConnectionConfig) -> Result<ConnectionConfig> {
        let password = self.resolve_password(existing.password)?;
        let security = self.apply_security(existing.security);
        let pool = self.apply_pool(existing.pool);
        let host = match self.host {
            Some(value) => Host::parse(value)?,
            None => existing.host,
        };
        let user = match self.user {
            Some(value) => DbUser::parse(value)?,
            None => existing.user,
        };
        let database = match self.database {
            Some(value) => DatabaseName::parse(value)?,
            None => existing.database,
        };
        let ca_cert_path = if self.clear_ca_cert {
            None
        } else {
            self.ca_cert.or(existing.ca_cert_path)
        };

        Ok(ConnectionConfig {
            display_name: self.display_name.unwrap_or(existing.display_name),
            description: self.description.unwrap_or(existing.description),
            environment: self.environment.unwrap_or(existing.environment),
            host,
            port: self.port.unwrap_or(existing.port),
            user,
            database,
            charset: self.charset.unwrap_or(existing.charset),
            tls_mode: self.tls_mode.unwrap_or(existing.tls_mode),
            ca_cert_path,
            password,
            pool,
            security,
            ..existing
        })
    }

    fn apply_pool(&self, existing: PoolConfig) -> PoolConfig {
        PoolConfig {
            max_connections: self.max_connections.unwrap_or(existing.max_connections),
            connect_timeout_ms: self
                .connect_timeout_ms
                .unwrap_or(existing.connect_timeout_ms),
            query_timeout_ms: self.query_timeout_ms.unwrap_or(existing.query_timeout_ms),
            ..existing
        }
    }

    fn apply_security(&self, existing: SecurityPolicy) -> SecurityPolicy {
        let allow_tables = if self.clear_allow_tables {
            Vec::new()
        } else {
            replace_patterns(existing.allow_tables, &self.allow_tables)
        };
        let deny_tables = if self.clear_deny_tables {
            Vec::new()
        } else {
            replace_patterns(existing.deny_tables, &self.deny_tables)
        };

        SecurityPolicy {
            profile: self.profile.unwrap_or(existing.profile),
            mcp_profile: self.mcp_profile.unwrap_or(existing.mcp_profile),
            max_affected_rows: self.max_affected_rows.unwrap_or(existing.max_affected_rows),
            allow_delete: self.allow_delete.unwrap_or(existing.allow_delete),
            max_rows: self.max_rows.unwrap_or(existing.max_rows),
            auto_limit: self.auto_limit.unwrap_or(existing.auto_limit),
            preflight: self.preflight.unwrap_or(existing.preflight),
            max_examined_rows: self.max_examined_rows.unwrap_or(existing.max_examined_rows),
            allow_tables,
            deny_tables,
            ..existing
        }
    }

    fn resolve_password(&self, current: SecretString) -> Result<SecretString> {
        if self.password_stdin {
            return Ok(SecretString::from(read_secret_from_stdin()?));
        }
        if let Some(var_name) = self.password_env.as_deref() {
            return read_password_from_env(var_name);
        }
        if !self.change_password {
            return Ok(current);
        }
        if !io::stdin().is_terminal() {
            return Err(DbgateError::invalid_input(
                "`--change-password` exige um terminal interativo.",
                Some("Use `--password-stdin` ou `--password-env <VAR>` em scripts."),
            ));
        }
        Ok(SecretString::from(prompt_masked_secret("Nova senha:")?))
    }
}

fn replace_patterns(current: Vec<String>, replacement: &[String]) -> Vec<String> {
    if replacement.is_empty() {
        return current;
    }
    replacement.to_vec()
}
