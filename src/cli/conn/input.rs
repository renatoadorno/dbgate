//! Entrada segura de segredos, prompts mascarados e conversão de parâmetros de pool.

use std::io::{self, IsTerminal, Read};

use inquire::{InquireError, Password, PasswordDisplayMode};
use zeroize::Zeroizing;

use crate::core::error::{DbgateError, Result};
use crate::core::model::{PoolConfig, SecretString};

/// Fonte explícita de leitura da senha no modo não interativo.
pub enum PasswordInputSource<'a> {
    /// Lê a senha pelo `stdin`.
    Stdin,
    /// Lê a senha de uma variável de ambiente nomeada.
    EnvVar(&'a str),
    /// Autoriza explicitamente cadastrar senha vazia.
    AllowEmpty,
    /// Solicita interativamente caso o terminal seja TTY.
    PromptIfInteractive,
}

/// Solicita uma senha ou URI sensível com mascaramento no terminal.
pub fn prompt_masked_secret(label: &str) -> Result<Zeroizing<String>> {
    let secret = Password::new(label)
        .with_display_mode(PasswordDisplayMode::Masked)
        .without_confirmation()
        .prompt()
        .map_err(map_inquire_error)?;
    Ok(Zeroizing::new(secret))
}

/// Resolve a senha a partir da fonte selecionada sem aceitar senha em texto plano por flag.
pub fn resolve_password(source: PasswordInputSource<'_>) -> Result<SecretString> {
    match source {
        PasswordInputSource::Stdin => {
            let secret = read_secret_from_stdin()?;
            Ok(SecretString::new(secret.as_str()))
        }
        PasswordInputSource::EnvVar(var_name) => read_password_from_env(var_name),
        PasswordInputSource::AllowEmpty => Ok(SecretString::empty()),
        PasswordInputSource::PromptIfInteractive => {
            if io::stdin().is_terminal() {
                let secret = prompt_masked_secret("Senha do MySQL:")?;
                return Ok(SecretString::new(secret.as_str()));
            }
            Err(DbgateError::invalid_input(
                "Senha não informada em modo não interativo.",
                Some(
                    "Passe a senha via `--password-stdin`, `--password-env <VAR>` ou `--allow-empty-password` (senhas não são aceitas como argumento CLI).",
                ),
            ))
        }
    }
}

/// Lê um segredo do `stdin` removendo apenas quebras de linha finais.
pub fn read_secret_from_stdin() -> Result<Zeroizing<String>> {
    let mut buffer = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut buffer).map_err(|err| {
        DbgateError::invalid_input(
            format!("Falha ao ler do stdin: {err}"),
            Option::<String>::None,
        )
    })?;

    let secret = buffer.trim_end_matches(&['\r', '\n'][..]).to_string();
    Ok(Zeroizing::new(secret))
}

/// Lê a senha a partir de uma variável de ambiente explícita.
pub fn read_password_from_env(var_name: &str) -> Result<SecretString> {
    let value = std::env::var(var_name).map_err(|_| {
        DbgateError::invalid_input(
            format!("Variável de ambiente \"{var_name}\" não está definida."),
            Some("Exporte a variável antes de executar o comando ou utilize `--password-stdin`."),
        )
    })?;
    Ok(SecretString::new(value))
}

/// Monta `PoolConfig` mesclando overrides opcionais sobre os padrões seguros.
pub fn build_pool_config(
    max_connections: Option<u32>,
    connect_timeout_ms: Option<u64>,
    query_timeout_ms: Option<u64>,
) -> PoolConfig {
    let defaults = PoolConfig::default();
    PoolConfig {
        max_connections: max_connections.unwrap_or(defaults.max_connections),
        connect_timeout_ms: connect_timeout_ms.unwrap_or(defaults.connect_timeout_ms),
        idle_timeout_ms: defaults.idle_timeout_ms,
        query_timeout_ms: query_timeout_ms.unwrap_or(defaults.query_timeout_ms),
    }
}

/// Converte erros do `inquire` em `DbgateError` de forma exaustiva.
pub fn map_inquire_error(err: InquireError) -> DbgateError {
    match err {
        InquireError::OperationCanceled | InquireError::OperationInterrupted => {
            DbgateError::InteractiveCancelled
        }
        InquireError::NotTTY
        | InquireError::InvalidConfiguration(_)
        | InquireError::IO(_)
        | InquireError::Custom(_) => DbgateError::invalid_input(
            format!("Erro no prompt interativo: {err}"),
            Option::<String>::None,
        ),
    }
}
