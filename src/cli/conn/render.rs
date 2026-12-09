//! Renderização em terminal (pt-BR) e JSON para os comandos de conexão.

use owo_colors::OwoColorize;
use serde::Serialize;

use crate::cli::json::print_json;
use crate::core::error::Result;
use crate::core::model::{
    ConnectionAlias, ConnectionListing, ConnectionSummary, ConnectionTestReport, ConnectionView,
    Environment, OutputMode, PreflightAction, UnreadableConnection,
};

/// Operação concluída sobre uma conexão do cofre.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusKind {
    /// Conexão cadastrada.
    Created,
    /// Conexão importada de uma URI.
    Imported,
    /// Conexão editada.
    Updated,
    /// Conexão removida.
    Removed,
}

#[derive(Debug, Serialize)]
struct StatusMessage {
    status: StatusKind,
    message: String,
    alias: String,
}

#[derive(Debug, Serialize)]
struct DefaultResponse {
    default_alias: Option<String>,
}

/// Exibe mensagem de status de criação, atualização, importação ou remoção.
pub fn render_status(
    status: StatusKind,
    alias: &ConnectionAlias,
    message: String,
    note: Option<&str>,
    mode: OutputMode,
) -> Result<()> {
    match mode {
        OutputMode::Json => print_json(&StatusMessage {
            status,
            message,
            alias: alias.to_string(),
        }),
        OutputMode::Human => {
            println!("{} {message}", "✓".green().bold());
            if let Some(extra) = note {
                println!("  {extra}");
            }
            Ok(())
        }
    }
}

/// Exibe a lista de conexões cadastradas no cofre e as entradas que não puderam ser lidas.
pub fn render_list(listing: &ConnectionListing, mode: OutputMode) -> Result<()> {
    if mode == OutputMode::Json {
        return print_json(listing);
    }

    if listing.connections.is_empty() && listing.unreadable.is_empty() {
        println!(
            "{}",
            "Nenhuma conexão cadastrada no cofre. Use `dbgate conn add` para cadastrar a primeira."
                .yellow()
        );
        return Ok(());
    }

    if !listing.connections.is_empty() {
        render_summary_table(&listing.connections);
    }
    render_unreadable(&listing.unreadable);
    Ok(())
}

fn render_unreadable(entries: &[UnreadableConnection]) {
    for entry in entries {
        eprintln!(
            "{} {}",
            "!".yellow().bold(),
            format!(
                "Conexão \"{}\" ilegível: {}. Remova com `dbgate conn remove {} --yes` e cadastre de novo.",
                entry.alias, entry.details, entry.alias
            )
            .yellow()
        );
    }
}

fn render_summary_table(summaries: &[ConnectionSummary]) {
    println!(
        "{:<20} {:<9} {:<20} {:<15} {:<24} {}",
        "APELIDO".bold(),
        "AMBIENTE".bold(),
        "PERFIL".bold(),
        "TLS".bold(),
        "BANCO".bold(),
        "ENDEREÇO".bold(),
    );

    for item in summaries {
        let alias_label = if item.is_default {
            format!("{} *", item.alias).cyan().bold().to_string()
        } else {
            item.alias.clone()
        };
        let env_label = color_environment(&item.environment.to_string(), item.environment);
        let address = format!("{}:{}", item.host, item.port);

        println!(
            "{:<20} {:<9} {:<20} {:<15} {:<24} {}",
            alias_label,
            env_label,
            profile_label(item),
            item.tls_mode,
            item.database,
            address.dimmed()
        );
    }

    println!("\n{}", "* indica a conexão padrão.".dimmed());
    println!(
        "{}",
        "PERFIL mostra `cli/mcp` quando os perfis da CLI e do MCP diferem.".dimmed()
    );
}

fn profile_label(item: &ConnectionSummary) -> String {
    if item.profile == item.mcp_profile {
        return item.profile.to_string();
    }
    format!("{}/{}", item.profile, item.mcp_profile)
}

/// Exibe todos os detalhes de uma conexão sem expor a senha.
pub fn render_show(view: &ConnectionView, mode: OutputMode) -> Result<()> {
    if mode == OutputMode::Json {
        return print_json(view);
    }

    println!("{} {}", "Conexão:".bold(), view.alias.cyan().bold());
    println!("  Nome:                {}", view.display_name);
    if !view.description.is_empty() {
        println!("  Descrição:           {}", view.description);
    }
    println!(
        "  Ambiente:            {}",
        color_environment(&view.environment.to_string(), view.environment)
    );
    println!(
        "  Padrão:              {}",
        if view.is_default { "sim" } else { "não" }
    );
    println!("  Driver:              {}", view.driver);
    println!("  Endereço:            {}:{}", view.host, view.port);
    println!("  Banco:               {}", view.database);
    println!("  Usuário:             {}", view.user);
    println!("  Senha:               {}", format_password_state(view));
    println!("  Codificação:         {}", view.charset);
    println!("  TLS:                 {}", view.tls_mode);
    if let Some(ca) = &view.ca_cert_path {
        println!("  Certificado CA:      {ca}");
    }
    render_show_policies(view);
    println!("  Criada em:           {}", view.created_at.to_rfc3339());
    println!("  Atualizada em:       {}", view.updated_at.to_rfc3339());
    Ok(())
}

fn render_show_policies(view: &ConnectionView) {
    println!(
        "  Pool:                máx={} | conexão={}ms | ociosidade={}ms | consulta={}ms",
        view.pool.max_connections,
        view.pool.connect_timeout_ms,
        view.pool.idle_timeout_ms,
        view.pool.query_timeout_ms
    );
    println!(
        "  Segurança:           cli={} | mcp={} | máx_linhas={} | limite_automático={}",
        view.security.profile,
        view.security.mcp_profile,
        view.security.max_rows,
        if view.security.auto_limit {
            "ativo"
        } else {
            "estrito"
        }
    );
    println!(
        "  Escrita:             teto_linhas_afetadas={} | delete={}",
        view.security.max_affected_rows,
        if view.security.allow_delete {
            "liberado"
        } else {
            "bloqueado"
        }
    );
    println!(
        "  Preflight:           {} ({} em {}) | máx_linhas_examinadas={}",
        view.security.preflight,
        preflight_label(view.security.preflight.action_for(view.environment)),
        view.environment,
        view.security.max_examined_rows
    );
    if !view.security.allow_tables.is_empty() {
        println!(
            "  Tabelas permitidas:  {}",
            view.security.allow_tables.join(", ")
        );
    }
    if !view.security.deny_tables.is_empty() {
        println!(
            "  Tabelas bloqueadas:  {}",
            view.security.deny_tables.join(", ")
        );
    }
    println!(
        "  Saída:               linhas_inline={} | máx_bytes={} | máx_chars_célula={} | regras_redação={}",
        view.output.max_inline_rows,
        view.output.max_payload_bytes,
        view.output.max_cell_chars,
        view.output.redaction_rules.len()
    );
}

fn preflight_label(action: PreflightAction) -> &'static str {
    match action {
        PreflightAction::Skip => "desligado",
        PreflightAction::Warn => "só alerta",
        PreflightAction::Block => "bloqueia",
    }
}

/// Exibe o relatório completo do diagnóstico `dbgate conn test`.
pub fn render_test_report(report: &ConnectionTestReport, mode: OutputMode) -> Result<()> {
    if mode == OutputMode::Json {
        return print_json(report);
    }

    render_test_report_human(report);
    Ok(())
}

/// Renderiza o relatório de teste em formato humano no terminal.
pub fn render_test_report_human(report: &ConnectionTestReport) {
    const UNAVAILABLE_LABEL: &str = "indisponível";

    println!(
        "{} Conexão {} validada em {} ms.",
        "✓".green().bold(),
        report.alias.cyan().bold(),
        report.latency_ms
    );
    println!("  Endereço:            {}:{}", report.host, report.port);
    println!("  Banco configurado:   {}", report.database);
    if let Some(active) = &report.active_database {
        println!("  Banco ativo:         {active}");
    }
    println!("  Versão do MySQL:     {}", report.server_version);
    println!("  Usuário autenticado: {}", report.current_user);
    println!("  Modo TLS:            {}", report.tls_mode);
    println!("  TLS efetivo:         {}", format_tls_negotiated(report));
    let performance_schema = if report.performance_schema_enabled {
        "ativo".green().to_string()
    } else {
        UNAVAILABLE_LABEL.yellow().to_string()
    };
    let sys_schema = if report.sys_schema_accessible {
        "acessível".green().to_string()
    } else {
        UNAVAILABLE_LABEL.yellow().to_string()
    };
    println!("  performance_schema:  {performance_schema}");
    println!("  Schema sys:          {sys_schema}");

    if !report.grants.is_empty() {
        println!("  Privilégios:");
        for grant in &report.grants {
            println!("    - {grant}");
        }
    }

    for warning in &report.warnings {
        println!("  {} {}", "!".yellow().bold(), warning.yellow());
    }
}

/// Exibe a resposta do subcomando `dbgate conn default`.
pub fn render_default(
    alias: Option<&ConnectionAlias>,
    changed_message: Option<&str>,
    mode: OutputMode,
) -> Result<()> {
    if mode == OutputMode::Json {
        return print_json(&DefaultResponse {
            default_alias: alias.map(ToString::to_string),
        });
    }

    if let Some(msg) = changed_message {
        println!("{} {msg}", "✓".green().bold());
        return Ok(());
    }

    match alias {
        Some(current) => println!("Conexão padrão atual: {}", current.as_str().cyan().bold()),
        None => println!("{}", "Nenhuma conexão padrão definida.".yellow()),
    }
    Ok(())
}

fn format_password_state(view: &ConnectionView) -> String {
    if view.has_password {
        "[armazenada no cofre]".green().to_string()
    } else {
        "(vazia)".yellow().to_string()
    }
}

fn format_tls_negotiated(report: &ConnectionTestReport) -> String {
    match &report.tls_cipher {
        Some(cipher) => format!("ativo ({cipher})").green().to_string(),
        None => "inativo (sem criptografia)".yellow().to_string(),
    }
}

fn color_environment(label: &str, env: Environment) -> String {
    match env {
        Environment::Dev => label.green().to_string(),
        Environment::Staging => label.yellow().to_string(),
        Environment::Prod => label.red().bold().to_string(),
    }
}
