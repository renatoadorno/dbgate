//! Sessão de uma operação: conexão resolvida, política de tabelas compilada e os dois
//! caminhos até o banco (SQL validado pelo guard e consultas fixas ao catálogo).

use serde_json::Value;

use crate::core::context::ExecutionContext;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{ConnectionConfig, PreflightAction, QueryResultSet, SecurityProfile};
use crate::db::catalog::CatalogQuery;
use crate::db::identifiers::{RequestedTable, TableName};
use crate::db::mysql::{
    AdminCommand, AdminRun, MutationMode, MutationRun, MysqlPoolManager, PlanCheck, execute_admin,
};
use crate::modules::rows::{column_index, exact_or_first, text_at};
use crate::modules::views::check_view_sources;
use crate::security::preflight::{analyze_plan, judge};
use crate::security::tables::TablePolicy;
use crate::security::{GuardDecision, MutationDecision, QueryGuard, StatementCategory, TableRef};

/// Tipo e engine de uma tabela, lidos do catálogo.
#[derive(Debug, Clone)]
pub struct TableStorage {
    /// Nome com a grafia do catálogo.
    pub name: String,
    /// `true` para view (ou qualquer tipo que não seja `BASE TABLE`).
    pub is_view: bool,
    /// Engine da tabela; vazio em view.
    pub engine: Option<String>,
}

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
        let action = self.preflight_action();
        if action == PreflightAction::Skip || decision.category != StatementCategory::Select {
            return Ok(Vec::new());
        }

        let plan = match self
            .pools
            .explain_json(self.config, &decision.effective_sql)
            .await
        {
            Ok(plan) => Ok(plan),
            Err(DbgateError::DatabaseQueryError { details }) => Err(details),
            Err(err) => return Err(err),
        };
        judge_plan(
            plan,
            action,
            decision.row_cap,
            self.config.security.max_examined_rows,
        )
    }

    fn preflight_action(&self) -> PreflightAction {
        self.config
            .security
            .preflight
            .action_for(self.config.environment)
    }

    /// Valida a escrita no Query Guard com o perfil da origem e as colunas protegidas.
    pub fn validate_mutation(&self, sql: &str) -> Result<MutationDecision> {
        QueryGuard::validate_mutation(sql, &self.config.security, &self.config.output, self.ctx)
    }

    /// Executa a escrita aprovada; o preflight, quando ligado, julga o plano lido dentro da
    /// transação, antes de a escrita rodar. O `UPDATE` não informa linhas produzidas, então a
    /// estimativa fica sem o desconto do `LIMIT`.
    pub async fn execute_mutation(
        &self,
        decision: &MutationDecision,
        mode: MutationMode,
    ) -> Result<MutationRun> {
        let action = self.preflight_action();
        let max_examined_rows = self.config.security.max_examined_rows;
        let check = |plan| judge_plan(plan, action, None, max_examined_rows);
        let preflight: Option<PlanCheck<'_>> = match action {
            PreflightAction::Skip => None,
            PreflightAction::Warn | PreflightAction::Block => Some(&check),
        };
        self.pools
            .execute_mutation(self.config, decision, mode, preflight)
            .await
    }

    /// Falha fechado quando o perfil que vale na chamada não é `required`.
    pub fn require_profile(&self, required: SecurityProfile, operation: &str) -> Result<()> {
        QueryGuard::require_profile(&self.config.security, self.ctx, required, operation)
    }

    /// Origem e trava de leitura da chamada.
    pub fn context(&self) -> &ExecutionContext {
        self.ctx
    }

    /// Executa um comando de manutenção numa conexão própria, fora do pool `READ ONLY`.
    pub async fn execute_admin(&self, command: &AdminCommand) -> Result<AdminRun> {
        execute_admin(self.config, command).await
    }

    /// Tipo e engine de uma tabela do banco da conexão; `None` quando ela não existe.
    pub async fn table_storage(&self, table: &str) -> Result<Option<TableStorage>> {
        const STORAGE: &str = "SELECT TABLE_NAME AS table_name, TABLE_TYPE AS table_type, \
             ENGINE AS engine FROM information_schema.TABLES \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?";

        let found = self
            .catalog(&CatalogQuery::new(STORAGE).bind_text(table))
            .await?;
        let name = column_index(&found, "table_name");
        let Some(row) = exact_or_first(&found, name, table) else {
            return Ok(None);
        };
        Ok(Some(TableStorage {
            name: text_at(row, name).unwrap_or(table).to_string(),
            is_view: text_at(row, column_index(&found, "table_type")) != Some("BASE TABLE"),
            engine: text_at(row, column_index(&found, "engine")).map(str::to_string),
        }))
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

fn judge_plan(
    plan: std::result::Result<Value, String>,
    action: PreflightAction,
    row_cap: Option<u64>,
    max_examined_rows: u64,
) -> Result<Vec<String>> {
    let plan = match plan {
        Ok(plan) => plan,
        Err(details) => return unreadable_plan(action, details),
    };
    let Some(report) = analyze_plan(&plan, row_cap) else {
        return unreadable_plan(
            action,
            "plano fora do formato JSON 1 (`explain_json_format_version`)".to_string(),
        );
    };
    judge(report, action, max_examined_rows)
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

fn pick_exact_match(found: &QueryResultSet, requested: &str) -> Option<String> {
    let row = exact_or_first(found, Some(0), requested)?;
    text_at(row, Some(0)).map(str::to_string)
}
