//! Motor de validação de consultas SQL baseado em AST (`QueryGuard`).

pub mod audit;
mod columns;
mod inspector;
mod limit;
pub mod literals;
mod parser;
pub mod preflight;
mod rewrite;
mod rules;
pub mod tables;

use std::fmt;

use serde::Serialize;
use uuid::Uuid;

use crate::core::context::{ExecutionContext, ExecutionSource};
use crate::core::error::{DbgateError, Result};
use crate::core::model::{OutputPolicy, SecurityPolicy, SecurityProfile};
use crate::output::redaction::ColumnRules;

/// Categoria sintática da consulta identificada pelo AST.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementCategory {
    /// Consulta de leitura (`SELECT`, `WITH ... SELECT`, `UNION`).
    Select,
    /// Comando de inspeção `SHOW` permitido.
    Show,
    /// Comando `DESCRIBE` / `DESC` / `EXPLAIN <table>`.
    Describe,
    /// Análise de plano de execução (`EXPLAIN <query>`).
    Explain,
    /// Comando de inserção (`INSERT` / `REPLACE`).
    Insert,
    /// Comando de atualização (`UPDATE` / `MERGE`).
    Update,
    /// Comando de remoção (`DELETE`).
    Delete,
    /// Comando DDL (`CREATE`, `ALTER`, `DROP`, `TRUNCATE`, `RENAME`).
    Ddl,
    /// Comando de controle de acesso (`GRANT`, `REVOKE`).
    Dcl,
    /// Controle de transação (`START TRANSACTION`, `COMMIT`, `ROLLBACK`).
    Transaction,
    /// Administração de sessão ou comandos operacionais (`SET`, `USE`, `FLUSH`, `CALL`).
    SessionAdmin,
    /// Comando de manutenção de tabela (`OPTIMIZE`, `ANALYZE`).
    Maintenance,
    /// SQL dinâmico (`PREPARE`, `EXECUTE`, `DEALLOCATE`).
    DynamicSql,
    /// Comando não reconhecido (sempre bloqueado por padrão).
    Unknown,
}

impl fmt::Display for StatementCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Select => "select",
            Self::Show => "show",
            Self::Describe => "describe",
            Self::Explain => "explain",
            Self::Insert => "insert",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Ddl => "ddl",
            Self::Dcl => "dcl",
            Self::Transaction => "transaction",
            Self::SessionAdmin => "session_admin",
            Self::Maintenance => "maintenance",
            Self::DynamicSql => "dynamic_sql",
            Self::Unknown => "unknown",
        };
        f.write_str(label)
    }
}

/// Referência normalizada a uma tabela física detectada no AST.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct TableRef {
    /// Schema explícito, quando qualificado no SQL (`schema.tabela`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Nome da tabela física referenciada.
    pub table: String,
}

impl TableRef {
    /// Retorna o nome formatado (`schema.tabela` ou `tabela`).
    pub fn display_name(&self) -> String {
        match &self.schema {
            Some(schema) => format!("{schema}.{}", self.table),
            None => self.table.clone(),
        }
    }
}

/// Decisão emitida pelo Query Guard após validar e normalizar o SQL.
#[derive(Debug, Clone, Serialize)]
pub struct GuardDecision {
    /// Identificador único da requisição originária.
    pub request_id: Uuid,
    /// Origem da execução (CLI ou MCP).
    pub source: ExecutionSource,
    /// Consulta SQL original recebida.
    pub original_sql: String,
    /// Consulta SQL efetivamente autorizada para envio ao banco.
    pub effective_sql: String,
    /// Categoria sintática identificada no AST.
    pub category: StatementCategory,
    /// Tabelas físicas referenciadas fora de CTEs locais.
    pub referenced_tables: Vec<TableRef>,
    /// Valor de `LIMIT` injetado ou reduzido pela política, se houver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_applied: Option<u64>,
    /// Linhas que a consulta de fora pode produzir (`LIMIT` + `OFFSET` literais); ausente sem
    /// teto, como numa agregação sem `GROUP BY`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_cap: Option<u64>,
    /// Avisos de segurança ou reescrita emitidos pelo guard.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Ponto de entrada único para validação de segurança de consultas SQL.
pub struct QueryGuard;

impl QueryGuard {
    /// Valida só as regras de leitura da política de segurança, sem as colunas protegidas
    /// pela redação: quem executa o SQL usa `validate_with_redaction`.
    pub fn validate_readonly(
        sql: &str,
        policy: &SecurityPolicy,
        ctx: &ExecutionContext,
        override_limit: Option<u64>,
    ) -> Result<GuardDecision> {
        Self::validate(sql, policy, None, ctx, override_limit)
    }

    /// Regras de leitura mais as colunas protegidas pelas regras de redação da conexão.
    pub fn validate_with_redaction(
        sql: &str,
        security: &SecurityPolicy,
        output: &OutputPolicy,
        ctx: &ExecutionContext,
        override_limit: Option<u64>,
    ) -> Result<GuardDecision> {
        let protected = ColumnRules::compile(&output.redaction_rules)?;
        Self::validate(sql, security, Some(&protected), ctx, override_limit)
    }

    fn validate(
        sql: &str,
        policy: &SecurityPolicy,
        protected: Option<&ColumnRules>,
        ctx: &ExecutionContext,
        override_limit: Option<u64>,
    ) -> Result<GuardDecision> {
        let profile = policy.effective_profile(ctx.source);
        ensure_supported_v1_profile(profile)?;

        let sql = sql.trim();
        let statement = parser::parse_single_statement(sql, policy.max_query_bytes)?;
        let decision = rules::evaluate_readonly(sql, &statement, policy, ctx, override_limit)?;
        if let Some(protected) = protected {
            columns::check_protected_columns(&statement, protected)?;
        }
        Ok(decision)
    }
}

fn ensure_supported_v1_profile(profile: SecurityProfile) -> Result<()> {
    match profile {
        SecurityProfile::Readonly => Ok(()),
        SecurityProfile::SafeWrite | SecurityProfile::Maintenance | SecurityProfile::Custom => {
            Err(DbgateError::BlockedReadonlyMode {
                operation: format!(
                    "perfil `{profile}` ainda não habilitado nesta versão (v1 opera apenas em `readonly`)"
                ),
            })
        }
    }
}
