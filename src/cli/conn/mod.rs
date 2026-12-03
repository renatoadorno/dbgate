//! Despacho dos comandos de gestão de conexões (`dbgate conn`).

pub mod args;
mod input;
mod render;
mod wizard;

use std::io::{self, IsTerminal};

use inquire::Confirm;

use crate::cli::conn::args::{
    AddArgs, ConnAction, ConnArgs, DefaultArgs, EditArgs, ImportArgs, ListArgs, RemoveArgs,
    ShowArgs, TestArgs,
};
use crate::cli::conn::input::{
    PasswordInputSource, build_pool_config, map_inquire_error, prompt_masked_secret,
    read_password_from_env, read_secret_from_stdin, resolve_password,
};
use crate::cli::conn::render::{
    render_default, render_list, render_show, render_status, render_test_report,
    render_test_report_human,
};
use crate::cli::conn::wizard::{edit_interactively, run_add_wizard};
use crate::core::constants::DEFAULT_MYSQL_PORT;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{
    ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName, DbUser, DefaultAssignment,
    Environment, Host, HostDisplay, OutputMode, PoolConfig, ProdDefaultPolicy, SecretString,
};
use crate::db::diagnostics;
use crate::secrets::uri::parse_mysql_uri;
use crate::secrets::{ConnectionRepository, SecretStore};

/// Executa o subcomando `dbgate conn` escolhido sobre o repositório informado.
pub async fn execute<S: SecretStore>(
    args: ConnArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    repo.check_store()?;

    match args.action {
        ConnAction::Add(add_args) => handle_add(*add_args, repo, output_mode).await,
        ConnAction::Import(import_args) => handle_import(*import_args, repo, output_mode).await,
        ConnAction::List(list_args) => handle_list(list_args, repo, output_mode),
        ConnAction::Show(show_args) => handle_show(show_args, repo, output_mode),
        ConnAction::Test(test_args) => handle_test(test_args, repo, output_mode).await,
        ConnAction::Edit(edit_args) => handle_edit(*edit_args, repo, output_mode).await,
        ConnAction::Remove(remove_args) => handle_remove(remove_args, repo, output_mode),
        ConnAction::Default(default_args) => handle_default(default_args, repo, output_mode),
    }
}

async fn handle_add<S: SecretStore>(
    args: AddArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    let interactive = should_run_add_wizard(&args, output_mode);

    let (config, assignment) = if interactive {
        run_add_wizard(args, repo).await?
    } else {
        build_connection_from_flags(args, repo).await?
    };

    let alias = config.alias.clone();
    repo.add(config, assignment)?;

    let note = match assignment {
        DefaultAssignment::SetAsDefault(_) => Some("Definida como conexão padrão."),
        DefaultAssignment::KeepCurrent => None,
    };
    let message = format!("Conexão \"{alias}\" salva com segurança no cofre do sistema.");
    render_status("created", &alias, message, note, output_mode)
}

fn should_run_add_wizard(args: &AddArgs, output_mode: OutputMode) -> bool {
    output_mode == OutputMode::Human
        && io::stdin().is_terminal()
        && args.host.is_none()
        && args.user.is_none()
        && args.database.is_none()
        && !args.password_stdin
        && args.password_env.is_none()
}

async fn build_connection_from_flags<S: SecretStore>(
    args: AddArgs,
    repo: &ConnectionRepository<S>,
) -> Result<(ConnectionConfig, DefaultAssignment)> {
    let alias = parse_new_alias(args.alias.as_deref(), repo)?;
    let password = resolve_add_password(&args)?;
    let host = Host::parse(require_flag(args.host, "--host")?)?;
    let user = DbUser::parse(require_flag(args.user, "--user")?)?;
    let database = DatabaseName::parse(require_flag(args.database, "--database")?)?;

    let config = ConnectionConfig::from_draft(ConnectionDraft {
        alias,
        display_name: args.display_name,
        description: args.description,
        environment: args.environment.unwrap_or(Environment::Dev),
        host,
        port: args.port.unwrap_or(DEFAULT_MYSQL_PORT),
        user,
        password,
        database,
        charset: args.charset,
        tls_mode: args.tls_mode,
        ca_cert_path: args.ca_cert,
        pool: build_pool_config(
            args.max_connections,
            args.connect_timeout_ms,
            args.query_timeout_ms,
        ),
    });

    if args.test {
        diagnostics::test_connection(&config).await?;
    }

    let assignment = build_default_assignment(args.set_default, args.allow_prod_default);
    Ok((config, assignment))
}

fn parse_new_alias<S: SecretStore>(
    alias: Option<&str>,
    repo: &ConnectionRepository<S>,
) -> Result<ConnectionAlias> {
    let Some(alias) = alias else {
        return Err(DbgateError::invalid_input(
            "Apelido da conexão obrigatório no modo não interativo.",
            Some(
                "Exemplo: `dbgate conn add local-dev --host 127.0.0.1 --user root --database app --password-stdin`",
            ),
        ));
    };
    let alias = ConnectionAlias::parse(alias)?;
    if repo.get(&alias).is_ok() {
        return Err(DbgateError::ConnectionAlreadyExists {
            alias: alias.to_string(),
        });
    }
    Ok(alias)
}

fn build_default_assignment(set_default: bool, allow_prod_default: bool) -> DefaultAssignment {
    if set_default {
        DefaultAssignment::SetAsDefault(ProdDefaultPolicy::from_allow_flag(allow_prod_default))
    } else {
        DefaultAssignment::KeepCurrent
    }
}

fn require_flag(value: Option<String>, flag_name: &str) -> Result<String> {
    let Some(val) = value else {
        return Err(DbgateError::invalid_input(
            format!("Informe `{flag_name}` no modo não interativo."),
            Some("Ou execute `dbgate conn add` em um terminal interativo."),
        ));
    };
    Ok(val)
}

fn resolve_add_password(args: &AddArgs) -> Result<SecretString> {
    let source = if args.password_stdin {
        PasswordInputSource::Stdin
    } else if let Some(var_name) = args.password_env.as_deref() {
        PasswordInputSource::EnvVar(var_name)
    } else if args.allow_empty_password {
        PasswordInputSource::AllowEmpty
    } else {
        PasswordInputSource::PromptIfInteractive
    };
    resolve_password(source)
}

async fn handle_import<S: SecretStore>(
    args: ImportArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = ConnectionAlias::parse(args.alias)?;
    if repo.get(&alias).is_ok() {
        return Err(DbgateError::ConnectionAlreadyExists {
            alias: alias.to_string(),
        });
    }

    let uri = if io::stdin().is_terminal() {
        prompt_masked_secret("Cole a URI MySQL (mysql://usuario:senha@host:3306/banco):")?
    } else {
        read_secret_from_stdin()?
    };
    let uri = parse_mysql_uri(uri.as_str())?;

    let config = ConnectionConfig::from_draft(ConnectionDraft {
        alias: alias.clone(),
        display_name: args.display_name,
        description: args.description,
        environment: args.environment,
        host: uri.host,
        port: uri.port,
        user: uri.user,
        password: uri.password,
        database: uri.database,
        charset: None,
        tls_mode: args.tls_mode.or(uri.tls_mode),
        ca_cert_path: args.ca_cert,
        pool: PoolConfig::default(),
    });

    if args.test {
        let report = diagnostics::test_connection(&config).await?;
        if output_mode == OutputMode::Human {
            render_test_report_human(&report);
        }
    }

    let assignment = build_default_assignment(args.set_default, args.allow_prod_default);
    repo.add(config, assignment)?;

    let message =
        format!("Conexão \"{alias}\" importada no perfil readonly para o cofre do sistema.");
    render_status("imported", &alias, message, None, output_mode)
}

fn handle_list<S: SecretStore>(
    args: ListArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    let host_display = HostDisplay::from_mask_flag(args.mask_host);
    let summaries = repo.list_summaries(host_display)?;
    render_list(&summaries, output_mode)
}

fn handle_show<S: SecretStore>(
    args: ShowArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = ConnectionAlias::parse(args.alias)?;
    let host_display = HostDisplay::from_mask_flag(args.mask_host);
    let view = repo.get_view(&alias, host_display)?;
    render_show(&view, output_mode)
}

async fn handle_test<S: SecretStore>(
    args: TestArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = match args.alias {
        Some(value) => Some(ConnectionAlias::parse(value)?),
        None => None,
    };
    let config = repo.resolve(alias.as_ref())?;
    let report = diagnostics::test_connection(&config).await?;
    render_test_report(&report, output_mode)
}

async fn handle_edit<S: SecretStore>(
    args: EditArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = ConnectionAlias::parse(&args.alias)?;
    let existing = repo.get(&alias)?;
    let should_test = args.test;
    let prod_policy = ProdDefaultPolicy::from_allow_flag(args.allow_prod_default);

    let updated = if args.has_direct_changes() {
        apply_edit_flags(existing, args)?
    } else if io::stdin().is_terminal() && output_mode == OutputMode::Human {
        edit_interactively(existing)?
    } else {
        return Err(DbgateError::invalid_input(
            "Nenhum campo de atualização foi informado.",
            Some(
                "Passe flags como `--host`, `--port`, `--tls`, `--password-stdin` ou execute em terminal interativo.",
            ),
        ));
    };

    if should_test {
        let report = diagnostics::test_connection(&updated).await?;
        if output_mode == OutputMode::Human {
            render_test_report_human(&report);
        }
    }

    repo.update(updated, prod_policy)?;
    let message = format!("Conexão \"{alias}\" atualizada no cofre do sistema.");
    render_status("updated", &alias, message, None, output_mode)
}

fn apply_edit_flags(existing: ConnectionConfig, args: EditArgs) -> Result<ConnectionConfig> {
    let password = resolve_edited_password(&args, existing.password)?;
    let security = apply_security_edit_flags(existing.security, &args);
    let pool = apply_pool_edit_flags(existing.pool, &args);
    let host = match args.host {
        Some(value) => Host::parse(value)?,
        None => existing.host,
    };
    let user = match args.user {
        Some(value) => DbUser::parse(value)?,
        None => existing.user,
    };
    let database = match args.database {
        Some(value) => DatabaseName::parse(value)?,
        None => existing.database,
    };
    let ca_cert_path = if args.clear_ca_cert {
        None
    } else {
        args.ca_cert.or(existing.ca_cert_path)
    };

    Ok(ConnectionConfig {
        display_name: args.display_name.unwrap_or(existing.display_name),
        description: args.description.unwrap_or(existing.description),
        environment: args.environment.unwrap_or(existing.environment),
        host,
        port: args.port.unwrap_or(existing.port),
        user,
        database,
        charset: args.charset.unwrap_or(existing.charset),
        tls_mode: args.tls_mode.unwrap_or(existing.tls_mode),
        ca_cert_path,
        password,
        pool,
        security,
        ..existing
    })
}

fn apply_pool_edit_flags(existing: PoolConfig, args: &EditArgs) -> PoolConfig {
    PoolConfig {
        max_connections: args.max_connections.unwrap_or(existing.max_connections),
        connect_timeout_ms: args
            .connect_timeout_ms
            .unwrap_or(existing.connect_timeout_ms),
        idle_timeout_ms: existing.idle_timeout_ms,
        query_timeout_ms: args.query_timeout_ms.unwrap_or(existing.query_timeout_ms),
    }
}

fn apply_security_edit_flags(
    existing: crate::core::model::SecurityPolicy,
    args: &EditArgs,
) -> crate::core::model::SecurityPolicy {
    let allow_tables = if args.clear_allow_tables {
        Vec::new()
    } else if !args.allow_tables.is_empty() {
        args.allow_tables.clone()
    } else {
        existing.allow_tables
    };

    let deny_tables = if args.clear_deny_tables {
        Vec::new()
    } else if !args.deny_tables.is_empty() {
        args.deny_tables.clone()
    } else {
        existing.deny_tables
    };

    crate::core::model::SecurityPolicy {
        max_rows: args.max_rows.unwrap_or(existing.max_rows),
        auto_limit: args.auto_limit.unwrap_or(existing.auto_limit),
        allow_tables,
        deny_tables,
        ..existing
    }
}

fn resolve_edited_password(args: &EditArgs, current: SecretString) -> Result<SecretString> {
    if args.password_stdin {
        let secret = read_secret_from_stdin()?;
        return Ok(SecretString::new(secret.as_str()));
    }
    if let Some(var_name) = args.password_env.as_deref() {
        return read_password_from_env(var_name);
    }
    if args.change_password {
        if !io::stdin().is_terminal() {
            return Err(DbgateError::invalid_input(
                "`--change-password` exige um terminal interativo.",
                Some("Use `--password-stdin` ou `--password-env <VAR>` em scripts."),
            ));
        }
        let secret = prompt_masked_secret("Nova senha:")?;
        return Ok(SecretString::new(secret.as_str()));
    }
    Ok(current)
}

fn handle_remove<S: SecretStore>(
    args: RemoveArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = ConnectionAlias::parse(args.alias)?;
    let _ = repo.get(&alias)?;

    if !args.yes {
        confirm_removal(&alias, output_mode)?;
    }

    repo.remove(&alias)?;
    let message = format!("Conexão \"{alias}\" removida do cofre do sistema.");
    render_status("removed", &alias, message, None, output_mode)
}

fn confirm_removal(alias: &ConnectionAlias, output_mode: OutputMode) -> Result<()> {
    if !io::stdin().is_terminal() || output_mode == OutputMode::Json {
        return Err(DbgateError::invalid_input(
            "Confirmação necessária para remover conexão em modo não interativo.",
            Some("Repita o comando passando `--yes`."),
        ));
    }

    let confirmed = Confirm::new(&format!(
        "Remover permanentemente a conexão \"{alias}\" do cofre do sistema?"
    ))
    .with_default(false)
    .prompt()
    .map_err(map_inquire_error)?;

    if confirmed {
        Ok(())
    } else {
        Err(DbgateError::InteractiveCancelled)
    }
}

fn handle_default<S: SecretStore>(
    args: DefaultArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    if args.clear {
        repo.set_default(None, ProdDefaultPolicy::Deny)?;
        return render_default(None, Some("Conexão padrão removida."), output_mode);
    }

    match args.alias {
        Some(value) => {
            let alias = ConnectionAlias::parse(value)?;
            let policy = ProdDefaultPolicy::from_allow_flag(args.allow_prod_default);
            repo.set_default(Some(&alias), policy)?;
            let msg = format!("Conexão padrão definida para \"{alias}\".");
            render_default(Some(&alias), Some(&msg), output_mode)
        }
        None => {
            let current = repo.default_alias()?;
            render_default(current.as_ref(), None, output_mode)
        }
    }
}
