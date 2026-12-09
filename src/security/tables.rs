//! Política de acesso a tabelas (`allow_tables`, `deny_tables` e áreas de sistema) compilada uma
//! vez e reaproveitada pelo guard e pelas ferramentas de inspeção.
//!
//! `performance_schema`, `sys` e as tabelas de sessão do `information_schema` trazem o SQL de
//! outras sessões com os literais. As tools de monitoramento leem essas fontes pelo catálogo,
//! com o SQL mascarado; a consulta do agente não as lê.

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::core::error::{DbgateError, Result};
use crate::core::model::SecurityPolicy;
use crate::security::TableRef;

/// Regras de tabela de uma conexão, prontas para consulta.
pub struct TablePolicy {
    deny: GlobSet,
    allow: Option<GlobSet>,
    block_mysql_system_schema: bool,
}

impl TablePolicy {
    /// Compila os padrões glob da política; padrão inválido é erro de configuração.
    pub fn compile(policy: &SecurityPolicy) -> Result<Self> {
        let allow = if policy.allow_tables.is_empty() {
            None
        } else {
            Some(build_glob_set(&policy.allow_tables)?)
        };
        Ok(Self {
            deny: build_glob_set(&policy.deny_tables)?,
            allow,
            block_mysql_system_schema: policy.block_mysql_system_schema,
        })
    }

    /// Recusa o schema de sistema protegido.
    pub fn check_schema(&self, schema: &str) -> Result<()> {
        let schema = schema.to_ascii_lowercase();
        let blocked = match schema.as_str() {
            "mysql" => self.block_mysql_system_schema,
            "performance_schema" | "sys" => true,
            _ => false,
        };
        if blocked {
            return Err(DbgateError::BlockedSensitiveSchema { target: schema });
        }
        Ok(())
    }

    /// Recusa a tabela negada ou fora da lista permitida.
    pub fn check(&self, table: &TableRef) -> Result<()> {
        if let Some(schema) = &table.schema {
            self.check_schema(schema)?;
            check_session_table(schema, &table.table)?;
        }
        let full_name = table.display_name();
        if self.deny.is_match(&table.table) || self.deny.is_match(&full_name) {
            return Err(DbgateError::BlockedTableAccess {
                table: full_name,
                reason: "tabela presente na lista de bloqueio (`deny_tables`)".to_string(),
            });
        }
        let Some(allow) = &self.allow else {
            return Ok(());
        };
        if !allow.is_match(&table.table) && !allow.is_match(&full_name) {
            return Err(DbgateError::BlockedTableAccess {
                table: full_name,
                reason: "tabela não autorizada na lista permitida (`allow_tables`)".to_string(),
            });
        }
        Ok(())
    }

    /// Indica se uma tabela do banco da conexão pode aparecer numa listagem.
    pub fn permits(&self, table: &str) -> bool {
        let table_ref = TableRef {
            schema: None,
            table: table.to_string(),
        };
        self.check(&table_ref).is_ok()
    }

    /// Indica se a política esconde alguma tabela (`deny_tables` ou `allow_tables`).
    pub fn hides_tables(&self) -> bool {
        !self.deny.is_empty() || self.allow.is_some()
    }
}

/// `INNODB_LOCKS` (5.7) traz em `lock_data` o valor da chave travada.
fn check_session_table(schema: &str, table: &str) -> Result<()> {
    const SESSION_TABLES: &[&str] = &["PROCESSLIST", "INNODB_TRX", "INNODB_LOCKS"];
    if !schema.eq_ignore_ascii_case("information_schema") {
        return Ok(());
    }
    for session_table in SESSION_TABLES {
        if table.eq_ignore_ascii_case(session_table) {
            return Err(DbgateError::BlockedSensitiveSchema {
                target: format!("information_schema.{session_table}"),
            });
        }
    }
    Ok(())
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            continue;
        }
        let glob = GlobBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .map_err(|err| {
                DbgateError::invalid_input(
                    format!("Padrão glob inválido na política de tabelas \"{pattern}\": {err}"),
                    Some("Use padrões glob válidos como `audit_*`, `*_secrets` ou nomes exatos."),
                )
            })?;
        builder.add(glob);
    }

    builder.build().map_err(|err| {
        DbgateError::invalid_input(
            format!("Falha ao compilar política de tabelas: {err}"),
            Option::<String>::None,
        )
    })
}
