//! Trava de produção da escrita: numa conexão `prod`, a edição que amplia o que pode ser
//! escrito exige `--allow-prod-write`. Reduzir (voltar a `readonly`, desligar o `DELETE`,
//! baixar o teto) nunca exige.

use crate::core::constants::DEFAULT_MAX_AFFECTED_ROWS;
use crate::core::context::ExecutionSource;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{ConnectionConfig, Environment, ProdWritePolicy, SecurityProfile};

/// Falha quando `updated` amplia a escrita de uma conexão `prod` sem a política autorizada.
pub(super) fn ensure_prod_write_allowed(
    existing: &ConnectionConfig,
    updated: &ConnectionConfig,
    policy: ProdWritePolicy,
) -> Result<()> {
    if policy == ProdWritePolicy::Allow {
        return Ok(());
    }
    let Some(change) = widened_write(existing, updated) else {
        return Ok(());
    };
    Err(DbgateError::ProdWriteBlocked {
        alias: updated.alias.to_string(),
        change,
    })
}

/// Descreve a primeira mudança que amplia a escrita em `prod`, se houver.
///
/// A conexão que passa a ser `prod` leva junto o que já escrevia, então tudo conta como novo e
/// o teto é medido contra o padrão. `DELETE` e teto contam em qualquer perfil, porque ficam
/// armados para uma troca de perfil futura.
fn widened_write(existing: &ConnectionConfig, updated: &ConnectionConfig) -> Option<String> {
    if updated.environment != Environment::Prod {
        return None;
    }
    let was_prod = existing.environment == Environment::Prod;

    for (source, origin) in [(ExecutionSource::Cli, "CLI"), (ExecutionSource::Mcp, "MCP")] {
        let profile = updated.security.effective_profile(source);
        let before = existing.security.effective_profile(source);
        if profile != SecurityProfile::Readonly && (!was_prod || profile != before) {
            return Some(format!("o perfil `{profile}` para a {origin}"));
        }
    }

    if updated.security.allow_delete && (!was_prod || !existing.security.allow_delete) {
        return Some("liberar `DELETE`".to_string());
    }
    let ceiling = if was_prod {
        existing.security.max_affected_rows
    } else {
        DEFAULT_MAX_AFFECTED_ROWS
    };
    if updated.security.max_affected_rows > ceiling {
        return Some(format!(
            "subir o teto de linhas afetadas de {ceiling} para {}",
            updated.security.max_affected_rows
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::constants::DEFAULT_MYSQL_PORT;
    use crate::core::error::ErrorCode;
    use crate::core::model::{
        ConnectionAlias, ConnectionDraft, DatabaseName, DbUser, Host, PoolConfig, SecretString,
        TlsMode,
    };

    fn connection(environment: Environment) -> ConnectionConfig {
        ConnectionConfig::from_draft(ConnectionDraft {
            alias: ConnectionAlias::parse("main").expect("alias válido"),
            display_name: None,
            description: None,
            environment,
            host: Host::parse("db.example.internal").expect("host válido"),
            port: DEFAULT_MYSQL_PORT,
            user: DbUser::parse("app").expect("usuário válido"),
            password: SecretString::new("pass"),
            database: DatabaseName::parse("app").expect("banco válido"),
            charset: None,
            tls_mode: Some(TlsMode::Required),
            ca_cert_path: None,
            pool: PoolConfig::default(),
        })
    }

    fn writer(environment: Environment) -> ConnectionConfig {
        let mut config = connection(environment);
        config.security.profile = SecurityProfile::SafeWrite;
        config
    }

    fn denied(existing: &ConnectionConfig, updated: &ConnectionConfig) -> Option<String> {
        let result = ensure_prod_write_allowed(existing, updated, ProdWritePolicy::Deny);
        let allowed = ensure_prod_write_allowed(existing, updated, ProdWritePolicy::Allow);
        assert!(allowed.is_ok(), "`Allow` sempre libera");
        match result {
            Ok(()) => None,
            Err(err) => {
                assert_eq!(err.code(), ErrorCode::ProdWriteBlocked);
                Some(err.to_string())
            }
        }
    }

    #[test]
    fn granting_a_write_profile_on_prod_needs_the_flag() {
        let prod = connection(Environment::Prod);

        let cli = ConnectionConfig {
            security: writer(Environment::Prod).security,
            ..prod.clone()
        };
        let mut mcp = prod.clone();
        mcp.security.mcp_profile = SecurityProfile::Maintenance;

        let cli_err = denied(&prod, &cli).expect("perfil de escrita na CLI");
        assert!(cli_err.contains("`safe-write` para a CLI"), "{cli_err}");
        let mcp_err = denied(&prod, &mcp).expect("perfil de manutenção no MCP");
        assert!(mcp_err.contains("`maintenance` para a MCP"), "{mcp_err}");
    }

    #[test]
    fn becoming_prod_with_a_write_profile_needs_the_flag() {
        let staging = writer(Environment::Staging);
        let promoted = ConnectionConfig {
            environment: Environment::Prod,
            ..staging.clone()
        };

        assert!(denied(&staging, &promoted).is_some());
    }

    #[test]
    fn becoming_prod_with_delete_or_a_raised_ceiling_needs_the_flag() {
        let mut deletes = connection(Environment::Dev);
        deletes.security.allow_delete = true;
        let mut raised = connection(Environment::Dev);
        raised.security.max_affected_rows = 10_000;
        let mut modest = connection(Environment::Dev);
        modest.security.max_affected_rows = DEFAULT_MAX_AFFECTED_ROWS;
        let promote = |config: &ConnectionConfig| ConnectionConfig {
            environment: Environment::Prod,
            ..config.clone()
        };

        assert!(denied(&deletes, &promote(&deletes)).is_some_and(|err| err.contains("`DELETE`")));
        assert!(
            denied(&raised, &promote(&raised)).is_some_and(|err| err.contains("50 para 10000"))
        );
        assert_eq!(denied(&modest, &promote(&modest)), None);
    }

    #[test]
    fn delete_and_a_higher_ceiling_on_prod_need_the_flag() {
        let prod = writer(Environment::Prod);
        let mut deletes = prod.clone();
        deletes.security.allow_delete = true;
        let mut higher = prod.clone();
        higher.security.max_affected_rows = prod.security.max_affected_rows + 1;

        assert!(denied(&prod, &deletes).is_some_and(|err| err.contains("`DELETE`")));
        assert!(denied(&prod, &higher).is_some_and(|err| err.contains("teto")));
    }

    #[test]
    fn arming_delete_or_the_ceiling_without_a_write_profile_needs_the_flag() {
        let mut maintenance = connection(Environment::Prod);
        maintenance.security.profile = SecurityProfile::Maintenance;
        let mut deletes = maintenance.clone();
        deletes.security.allow_delete = true;
        let mut higher = connection(Environment::Prod);
        higher.security.max_affected_rows += 1;

        assert!(denied(&maintenance, &deletes).is_some_and(|err| err.contains("`DELETE`")));
        assert!(
            denied(&connection(Environment::Prod), &higher).is_some_and(|err| err.contains("teto"))
        );
    }

    #[test]
    fn narrowing_or_unrelated_edits_pass_without_the_flag() {
        let prod = writer(Environment::Prod);
        let mut readonly = prod.clone();
        readonly.security.profile = SecurityProfile::Readonly;
        let mut lower = prod.clone();
        lower.security.max_affected_rows = 1;
        let renamed = ConnectionConfig {
            description: "outra".to_string(),
            ..prod.clone()
        };
        let mut no_delete = prod.clone();
        no_delete.security.allow_delete = true;
        let mut delete_off = no_delete.clone();
        delete_off.security.allow_delete = false;

        assert_eq!(denied(&prod, &readonly), None);
        assert_eq!(denied(&prod, &lower), None);
        assert_eq!(denied(&prod, &renamed), None);
        assert_eq!(denied(&no_delete, &delete_off), None);
    }

    #[test]
    fn other_environments_are_not_locked() {
        let dev = connection(Environment::Dev);
        let mut opened = writer(Environment::Dev);
        opened.security.allow_delete = true;
        opened.security.max_affected_rows = 10_000;

        assert_eq!(denied(&dev, &opened), None);
    }
}
