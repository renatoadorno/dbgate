//! Despacho dos comandos de gestão de conexões (`dbgate conn`).

pub mod args;
mod edit;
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
    PasswordInputSource, map_inquire_error, prompt_masked_secret, read_secret_from_stdin,
    resolve_password,
};
use crate::cli::conn::render::{
    StatusKind, render_default, render_list, render_show, render_status, render_test_report,
    render_test_report_human,
};
use crate::cli::conn::wizard::{edit_interactively, run_add_wizard};
use crate::core::error::{DbgateError, Result};
use crate::core::model::{
    ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName, DbUser, DefaultAssignment,
    Environment, Host, HostDisplay, OutputMode, PoolConfig, ProdDefaultPolicy, ProdWritePolicy,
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
    render_status(StatusKind::Created, &alias, message, note, output_mode)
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
    let Some(alias) = args.alias.as_deref() else {
        return Err(DbgateError::invalid_input(
            "Apelido da conexão obrigatório no modo não interativo.",
            Some(
                "Exemplo: `dbgate conn add local-dev --host 127.0.0.1 --user root --database app --password-stdin`",
            ),
        ));
    };
    let alias = ConnectionAlias::parse(alias)?;
    repo.ensure_alias_available(&alias)?;
    let password = resolve_password(add_password_source(&args))?;
    let host = Host::parse(require_flag(args.host, "--host")?)?;
    let user = DbUser::parse(require_flag(args.user, "--user")?)?;
    let database = DatabaseName::parse(require_flag(args.database, "--database")?)?;

    let config = ConnectionConfig::from_draft(ConnectionDraft {
        alias,
        display_name: args.display_name,
        description: args.description,
        environment: args.environment.unwrap_or(Environment::Dev),
        host,
        port: args.port,
        user,
        password,
        database,
        charset: Some(args.charset),
        tls_mode: args.tls_mode,
        ca_cert_path: args.ca_cert,
        pool: args.pool.to_config(),
    });

    if args.test {
        diagnostics::test_connection(&config).await?;
    }

    Ok((config, args.default.assignment()))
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

fn add_password_source(args: &AddArgs) -> PasswordInputSource<'_> {
    if args.password_stdin {
        return PasswordInputSource::Stdin;
    }
    if let Some(var_name) = args.password_env.as_deref() {
        return PasswordInputSource::EnvVar(var_name);
    }
    if args.allow_empty_password {
        return PasswordInputSource::AllowEmpty;
    }
    PasswordInputSource::PromptIfInteractive
}

async fn handle_import<S: SecretStore>(
    args: ImportArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = ConnectionAlias::parse(args.alias)?;
    repo.ensure_alias_available(&alias)?;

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

    repo.add(config, args.default.assignment())?;

    let message =
        format!("Conexão \"{alias}\" importada no perfil readonly para o cofre do sistema.");
    render_status(StatusKind::Imported, &alias, message, None, output_mode)
}

fn handle_list<S: SecretStore>(
    args: ListArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    let host_display = HostDisplay::from_mask_flag(args.mask_host);
    let listing = repo.list_summaries(host_display)?;
    render_list(&listing, output_mode)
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
    let alias = ConnectionAlias::parse_optional(args.alias)?;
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
    let prod_default = ProdDefaultPolicy::from_allow_flag(args.allow_prod_default);
    let prod_write = ProdWritePolicy::from_allow_flag(args.allow_prod_write);

    let updated = if args.has_direct_changes() {
        args.apply_to(existing)?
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

    repo.update(updated, prod_default, prod_write)?;
    let message = format!("Conexão \"{alias}\" atualizada no cofre do sistema.");
    render_status(StatusKind::Updated, &alias, message, None, output_mode)
}

fn handle_remove<S: SecretStore>(
    args: RemoveArgs,
    repo: &ConnectionRepository<S>,
    output_mode: OutputMode,
) -> Result<()> {
    let alias = ConnectionAlias::parse(args.alias)?;

    if !args.yes {
        confirm_removal(&alias, output_mode)?;
    }

    repo.remove(&alias)?;
    let message = format!("Conexão \"{alias}\" removida do cofre do sistema.");
    render_status(StatusKind::Removed, &alias, message, None, output_mode)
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

    let Some(value) = args.alias else {
        let current = repo.default_alias()?;
        return render_default(current.as_ref(), None, output_mode);
    };
    let alias = ConnectionAlias::parse(value)?;
    let policy = ProdDefaultPolicy::from_allow_flag(args.allow_prod_default);
    repo.set_default(Some(&alias), policy)?;
    let msg = format!("Conexão padrão definida para \"{alias}\".");
    render_default(Some(&alias), Some(&msg), output_mode)
}
