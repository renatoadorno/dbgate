//! Motor de validação de consultas SQL baseado em AST (`QueryGuard`).

pub mod audit;
mod columns;
mod inspector;
mod limit;
pub mod literals;
mod mutation;
mod parser;
pub mod preflight;
mod rewrite;
mod rules;
pub mod tables;
mod tautology;

pub use mutation::stored_function_error;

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

/// Decisão do Query Guard sobre um `INSERT`, `UPDATE` ou `DELETE` do perfil `safe-write`.
#[derive(Debug, Clone, Serialize)]
pub struct MutationDecision {
    /// Identificador único da requisição originária.
    pub request_id: Uuid,
    /// Origem da execução (CLI ou MCP).
    pub source: ExecutionSource,
    /// Mutação recebida.
    pub original_sql: String,
    /// Mutação enviada ao banco, com o freio de `LIMIT` quando ele entrou.
    pub effective_sql: String,
    /// `Insert`, `Update` ou `Delete`.
    pub category: StatementCategory,
    /// Tabela alterada.
    pub target: TableRef,
    /// Todas as tabelas físicas citadas, a alterada inclusive.
    pub referenced_tables: Vec<TableRef>,
    /// Colunas alteradas em linhas que já existem (`SET` do `UPDATE` e `ON DUPLICATE KEY
    /// UPDATE`): mudar uma chave referenciada dispara `ON UPDATE CASCADE` nas filhas.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub written_columns: Vec<String>,
    /// Funções chamadas sem schema: nativas ou armazenadas no banco da conexão, o que só o
    /// catálogo diz.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub called_functions: Vec<String>,
    /// Teto de linhas afetadas; acima dele a execução desfaz a transação.
    pub max_affected_rows: u64,
    /// `LIMIT` acrescentado como freio, se houver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_applied: Option<u64>,
    /// Avisos de reescrita emitidos pelo guard.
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

    /// Regras do perfil `safe-write` para um `INSERT`, `UPDATE` ou `DELETE`, com o freio de
    /// linhas e as colunas protegidas nos valores gravados.
    pub fn validate_mutation(
        sql: &str,
        security: &SecurityPolicy,
        output: &OutputPolicy,
        ctx: &ExecutionContext,
    ) -> Result<MutationDecision> {
        Self::require_profile(
            security,
            ctx,
            SecurityProfile::SafeWrite,
            "escrita (`INSERT`, `UPDATE`, `DELETE`)",
        )?;
        let protected = ColumnRules::compile(&output.redaction_rules)?;

        let sql = sql.trim();
        let statement = parser::parse_single_statement(sql, security.max_query_bytes)?;
        let decision = mutation::evaluate_mutation(sql, &statement, security, ctx)?;
        columns::check_written_columns(&statement, &protected)?;
        Ok(decision)
    }

    /// Falha fechado quando o perfil que vale na execução não é `required`.
    pub fn require_profile(
        security: &SecurityPolicy,
        ctx: &ExecutionContext,
        required: SecurityProfile,
        operation: &str,
    ) -> Result<()> {
        let profile = security.profile_for(ctx);
        if profile == required {
            return Ok(());
        }
        Err(DbgateError::BlockedProfile {
            operation: operation.to_string(),
            profile,
            required,
        })
    }

    fn validate(
        sql: &str,
        policy: &SecurityPolicy,
        protected: Option<&ColumnRules>,
        ctx: &ExecutionContext,
        override_limit: Option<u64>,
    ) -> Result<GuardDecision> {
        ensure_profile_reads(policy.profile_for(ctx))?;

        let sql = sql.trim();
        let statement = parser::parse_single_statement(sql, policy.max_query_bytes)?;
        let decision = rules::evaluate_readonly(sql, &statement, policy, ctx, override_limit)?;
        if let Some(protected) = protected {
            columns::check_protected_columns(&statement, protected)?;
        }
        Ok(decision)
    }
}

/// Todo perfil suportado lê; `custom` ainda não tem regras e falha fechado.
fn ensure_profile_reads(profile: SecurityProfile) -> Result<()> {
    match profile {
        SecurityProfile::Readonly | SecurityProfile::SafeWrite | SecurityProfile::Maintenance => {
            Ok(())
        }
        SecurityProfile::Custom => Err(DbgateError::BlockedProfile {
            operation: "leitura".to_string(),
            profile,
            required: SecurityProfile::Readonly,
        }),
    }
}
