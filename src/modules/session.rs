//! Sessão de uma operação: conexão resolvida, política de tabelas compilada e os dois
//! caminhos até o banco (SQL validado pelo guard e consultas fixas ao catálogo).

use crate::core::context::ExecutionContext;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{CellValue, ConnectionConfig, PreflightAction, QueryResultSet};
use crate::db::catalog::CatalogQuery;
use crate::db::identifiers::{RequestedTable, TableName};
use crate::db::mysql::MysqlPoolManager;
use crate::modules::views::check_view_sources;
use crate::security::preflight::{analyze_plan, judge};
use crate::security::tables::TablePolicy;
use crate::security::{GuardDecision, QueryGuard, StatementCategory, TableRef};

/// Contexto compartilhado pelos serviços durante uma chamada.
pub struct Session<'a> {
    config: &'a ConnectionConfig,
    ctx: &'a ExecutionContext,
    pools: &'a MysqlPoolManager,
    tables: TablePolicy,
}

impl<'a> Session<'a> {
    /// Compila a política de tabelas antes de qualquer acesso ao banco.
    pub fn open(
        config: &'a ConnectionConfig,
        ctx: &'a ExecutionContext,
        pools: &'a MysqlPoolManager,
    ) -> Result<Self> {
        Ok(Self {
            config,
            ctx,
            pools,
            tables: TablePolicy::compile(&config.security)?,
        })
    }

    /// Conexão da sessão.
    pub fn config(&self) -> &ConnectionConfig {
        self.config
    }

    /// Política de tabelas da conexão.
    pub fn tables(&self) -> &TablePolicy {
        &self.tables
    }

    /// Valida o SQL no Query Guard com o perfil da origem da chamada e as colunas protegidas
    /// pela redação da conexão.
    pub fn validate(&self, sql: &str, limit: Option<u64>) -> Result<GuardDecision> {
        QueryGuard::validate_with_redaction(
            sql,
            &self.config.security,
            &self.config.output,
            self.ctx,
            limit,
        )
    }

    /// Valida no Query Guard, confere as views citadas, passa pelo preflight e executa; é o
    /// único caminho para SQL montado com entrada externa.
    pub async fn guarded(&self, sql: &str, limit: Option<u64>) -> Result<QueryResultSet> {
        let decision = self.validate(sql, limit)?;
        check_view_sources(self, &decision.referenced_tables).await?;
        let preflight_warnings = self.preflight(&decision).await?;
        let result = self.pools.execute_readonly(self.config, &decision).await?;
        let mut warnings = result.warnings;
        warnings.extend(preflight_warnings);
        Ok(QueryResultSet { warnings, ..result })
    }

    /// Estima o custo pelo plano antes de rodar um `SELECT`, conforme o ambiente da conexão.
    async fn preflight(&self, decision: &GuardDecision) -> Result<Vec<String>> {
        let security = &self.config.security;
        let action = security.preflight.action_for(self.config.environment);
        if action == PreflightAction::Skip || decision.category != StatementCategory::Select {
            return Ok(Vec::new());
        }

        let plan = match self
            .pools
            .explain_json(self.config, &decision.effective_sql)
            .await
        {
            Ok(plan) => plan,
            Err(DbgateError::DatabaseQueryError { details }) => {
                return unreadable_plan(action, details);
            }
            Err(err) => return Err(err),
        };
        let Some(report) = analyze_plan(&plan, decision.row_cap) else {
            return unreadable_plan(
                action,
                "plano fora do formato JSON 1 (`explain_json_format_version`)".to_string(),
            );
        };
        judge(report, action, security.max_examined_rows)
    }

    /// Executa uma consulta fixa ao catálogo.
    pub async fn catalog(&self, query: &CatalogQuery) -> Result<QueryResultSet> {
        self.pools.fetch_catalog(self.config, query).await
    }

    /// Executa a primeira fonte que o servidor aceitar.
    pub async fn first_available(&self, sources: &[CatalogQuery]) -> Result<QueryResultSet> {
        self.pools.fetch_first_available(self.config, sources).await
    }

    /// Confere a política e a existência da tabela no banco da conexão; devolve o nome com a
    /// grafia do catálogo.
    pub async fn resolve_table(&self, raw: &str) -> Result<TableName> {
        let requested = RequestedTable::parse(raw)?;
        self.tables.check(&local_table(requested.as_str()))?;

        let query = CatalogQuery::new(
            "SELECT TABLE_NAME AS table_name FROM information_schema.TABLES \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?",
        )
        .bind_text(requested.as_str());
        let found = self.catalog(&query).await?;

        let Some(name) = pick_exact_match(&found, requested.as_str()) else {
            return Err(DbgateError::TableNotFound {
                table: requested.as_str().to_string(),
                database: self.config.database.as_str().to_string(),
            });
        };
        self.tables.check(&local_table(&name))?;
        Ok(TableName::confirmed(name))
    }
}

/// Em `block`, consulta sem plano legível não roda: o custo ficaria sem teto.
fn unreadable_plan(action: PreflightAction, details: String) -> Result<Vec<String>> {
    match action {
        PreflightAction::Block => Err(DbgateError::PreflightFailed { details }),
        PreflightAction::Warn | PreflightAction::Skip => Ok(vec![format!(
            "Preflight sem plano ({details}): a consulta rodou sem a estimativa de custo."
        )]),
    }
}

fn local_table(name: &str) -> TableRef {
    TableRef {
        schema: None,
        table: name.to_string(),
    }
}

/// Em servidor sem distinção de maiúsculas, mais de uma linha pode casar: vence a grafia exata.
fn pick_exact_match(found: &QueryResultSet, requested: &str) -> Option<String> {
    let mut first = None;
    for row in &found.rows {
        let Some(CellValue::String(name)) = row.first() else {
            continue;
        };
        if name == requested {
            return Some(name.clone());
        }
        if first.is_none() {
            first = Some(name.clone());
        }
    }
    first
}
