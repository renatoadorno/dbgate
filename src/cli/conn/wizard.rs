//! Fluxos interativos de cadastro e edição de conexões no terminal.

use inquire::{Confirm, CustomType, Select, Text};
use owo_colors::OwoColorize;

use crate::cli::conn::args::AddArgs;
use crate::cli::conn::input::{build_pool_config, map_inquire_error, prompt_masked_secret};
use crate::cli::conn::render::render_test_report_human;
use crate::core::constants::DEFAULT_MYSQL_PORT;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{
    ConnectionAlias, ConnectionConfig, ConnectionDraft, DatabaseName, DbUser, DefaultAssignment,
    Environment, Host, ProdDefaultPolicy, SecretString, TlsMode,
};
use crate::db::diagnostics;
use crate::secrets::{ConnectionRepository, SecretStore};

struct IdentityInput {
    alias: ConnectionAlias,
    display_name: String,
    description: String,
    environment: Environment,
}

struct NetworkInput {
    host: Host,
    port: u16,
    database: DatabaseName,
    user: DbUser,
    password: SecretString,
}

/// Conduz o assistente interativo completo para cadastrar uma nova conexão no cofre.
pub async fn run_add_wizard<S: SecretStore>(
    args: AddArgs,
    repo: &ConnectionRepository<S>,
) -> Result<(ConnectionConfig, DefaultAssignment)> {
    println!(
        "{}",
        "Nova conexão MySQL (armazenada no cofre do sistema)".bold()
    );

    let identity = prompt_identity(&args, repo)?;
    let network = prompt_network(&args)?;
    let (tls_mode, ca_cert_path) = prompt_tls(identity.environment, args.tls_mode, args.ca_cert)?;

    let config = ConnectionConfig::from_draft(ConnectionDraft {
        alias: identity.alias,
        display_name: Some(identity.display_name),
        description: Some(identity.description),
        environment: identity.environment,
        host: network.host,
        port: network.port,
        user: network.user,
        password: network.password,
        database: network.database,
        charset: args.charset,
        tls_mode: Some(tls_mode),
        ca_cert_path,
        pool: build_pool_config(
            args.max_connections,
            args.connect_timeout_ms,
            args.query_timeout_ms,
        ),
    });

    maybe_test_before_save(&config, args.test).await?;
    let assignment = prompt_default_assignment(
        config.environment,
        args.set_default,
        ProdDefaultPolicy::from_allow_flag(args.allow_prod_default),
        repo,
    )?;

    Ok((config, assignment))
}

/// Conduz a edição interativa de uma conexão existente e retorna a nova cópia atualizada.
pub fn edit_interactively(existing: ConnectionConfig) -> Result<ConnectionConfig> {
    println!(
        "{} {}",
        "Editando conexão:".bold(),
        existing.alias.as_str().cyan().bold()
    );

    let display_name = prompt_text("Nome amigável:", &existing.display_name)?;
    let description = prompt_text("Descrição:", &existing.description)?;
    let environment = prompt_environment(existing.environment)?;
    let host = Host::parse(prompt_text("Endereço (host):", existing.host.as_str())?)?;
    let port = prompt_port(existing.port)?;
    let database =
        DatabaseName::parse(prompt_text("Banco de dados:", existing.database.as_str())?)?;
    let user = DbUser::parse(prompt_text("Usuário:", existing.user.as_str())?)?;
    let tls_mode = prompt_tls_select(existing.tls_mode)?;
    let password = prompt_optional_password_rotation(existing.password)?;

    Ok(ConnectionConfig {
        display_name,
        description,
        environment,
        host,
        port,
        database,
        user,
        tls_mode,
        password,
        ..existing
    })
}

fn prompt_identity<S: SecretStore>(
    args: &AddArgs,
    repo: &ConnectionRepository<S>,
) -> Result<IdentityInput> {
    let alias = match &args.alias {
        Some(value) => ConnectionAlias::parse(value)?,
        None => {
            let text = prompt_text("Apelido da conexão (ex.: local-dev, staging-ro):", "")?;
            ConnectionAlias::parse(text)?
        }
    };

    if repo.get(&alias).is_ok() {
        return Err(DbgateError::ConnectionAlreadyExists {
            alias: alias.to_string(),
        });
    }

    let default_name = args.display_name.as_deref().unwrap_or(alias.as_str());
    let display_name = prompt_text("Nome amigável:", default_name)?;
    let description = prompt_text(
        "Descrição (opcional):",
        args.description.as_deref().unwrap_or(""),
    )?;
    let environment = match args.environment {
        Some(env) => env,
        None => prompt_environment(Environment::Dev)?,
    };

    Ok(IdentityInput {
        alias,
        display_name,
        description,
        environment,
    })
}

fn prompt_network(args: &AddArgs) -> Result<NetworkInput> {
    let host = Host::parse(prompt_text("Endereço (host):", "127.0.0.1")?)?;
    let port = prompt_port(args.port.unwrap_or(DEFAULT_MYSQL_PORT))?;
    let database = DatabaseName::parse(prompt_text("Banco de dados:", "")?)?;
    let user = DbUser::parse(prompt_text("Usuário:", "")?)?;
    let secret = prompt_masked_secret("Senha:")?;

    Ok(NetworkInput {
        host,
        port,
        database,
        user,
        password: SecretString::new(secret.as_str()),
    })
}

fn prompt_tls(
    environment: Environment,
    preset_mode: Option<TlsMode>,
    preset_ca: Option<String>,
) -> Result<(TlsMode, Option<String>)> {
    let tls_mode = match preset_mode {
        Some(mode) => mode,
        None => prompt_tls_select(environment.default_tls_mode())?,
    };

    if !tls_mode.uses_ca_verification() {
        return Ok((tls_mode, preset_ca));
    }

    let ca = prompt_text(
        "Caminho do certificado CA (opcional, deixe vazio para usar raiz do SO):",
        preset_ca.as_deref().unwrap_or(""),
    )?;
    let ca_cert = if ca.is_empty() { None } else { Some(ca) };
    Ok((tls_mode, ca_cert))
}

async fn maybe_test_before_save(config: &ConnectionConfig, force_test: bool) -> Result<()> {
    let should_test = if force_test {
        true
    } else {
        Confirm::new("Testar a conexão antes de salvar no cofre?")
            .with_default(true)
            .prompt()
            .map_err(map_inquire_error)?
    };

    if !should_test {
        return Ok(());
    }

    println!("{}", "Testando conectividade com o MySQL...".dimmed());
    match diagnostics::test_connection(config).await {
        Ok(report) => {
            render_test_report_human(&report);
            Ok(())
        }
        Err(err) => {
            eprintln!("{} {err}", "✗".red().bold());
            let save_anyway = Confirm::new("O teste falhou. Salvar a conexão mesmo assim?")
                .with_default(false)
                .prompt()
                .map_err(map_inquire_error)?;
            if save_anyway {
                Ok(())
            } else {
                Err(DbgateError::InteractiveCancelled)
            }
        }
    }
}

fn prompt_default_assignment<S: SecretStore>(
    environment: Environment,
    force_default: bool,
    prod_policy: ProdDefaultPolicy,
    repo: &ConnectionRepository<S>,
) -> Result<DefaultAssignment> {
    if force_default {
        return Ok(DefaultAssignment::SetAsDefault(prod_policy));
    }

    if environment == Environment::Prod {
        println!(
            "{}",
            "Conexões de produção (prod) não são sugeridas como padrão por segurança.".yellow()
        );
        return Ok(DefaultAssignment::KeepCurrent);
    }

    let should_set = Confirm::new("Definir como conexão padrão?")
        .with_default(repo.default_alias()?.is_none())
        .prompt()
        .map_err(map_inquire_error)?;

    if should_set {
        Ok(DefaultAssignment::SetAsDefault(prod_policy))
    } else {
        Ok(DefaultAssignment::KeepCurrent)
    }
}

fn prompt_text(label: &str, default_value: &str) -> Result<String> {
    let mut prompt = Text::new(label);
    if !default_value.is_empty() {
        prompt = prompt.with_default(default_value);
    }
    let value = prompt.prompt().map_err(map_inquire_error)?;
    Ok(value.trim().to_string())
}

fn prompt_port(default_port: u16) -> Result<u16> {
    CustomType::new("Porta:")
        .with_default(default_port)
        .with_error_message("Informe um número de porta válido (1 a 65535).")
        .prompt()
        .map_err(map_inquire_error)
}

fn prompt_environment(current: Environment) -> Result<Environment> {
    let options = Environment::ALL.to_vec();
    let cursor = find_index(&options, &current);
    Select::new("Ambiente:", options)
        .with_starting_cursor(cursor)
        .prompt()
        .map_err(map_inquire_error)
}

fn prompt_tls_select(current: TlsMode) -> Result<TlsMode> {
    let options = TlsMode::ALL.to_vec();
    let cursor = find_index(&options, &current);
    Select::new("Modo TLS:", options)
        .with_starting_cursor(cursor)
        .prompt()
        .map_err(map_inquire_error)
}

fn prompt_optional_password_rotation(current: SecretString) -> Result<SecretString> {
    let rotate = Confirm::new("Deseja alterar a senha?")
        .with_default(false)
        .prompt()
        .map_err(map_inquire_error)?;

    if !rotate {
        return Ok(current);
    }

    let secret = prompt_masked_secret("Nova senha:")?;
    Ok(SecretString::new(secret.as_str()))
}

fn find_index<T: PartialEq>(items: &[T], target: &T) -> usize {
    for (idx, item) in items.iter().enumerate() {
        if item == target {
            return idx;
        }
    }
    0
}
