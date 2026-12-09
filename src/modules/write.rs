//! Escrita controlada (`safe-write`): o guard aprova o SQL, o catálogo confirma que o teto de
//! linhas vale para a tabela alvo e a execução roda numa transação própria.
//!
//! O teto conta só as linhas da tabela alvo. Por isso a escrita recusa o que muda outras
//! tabelas sem entrar na contagem: view e engine sem transação (o `ROLLBACK` não desfaz) e
//! chave estrangeira em cascata. Trigger não é recusado, porque costuma gravar auditoria, mas
//! sai em aviso.

use serde::Serialize;

use crate::core::error::{DbgateError, Result};
use crate::core::model::{CellValue, QueryResultSet};
use crate::db::catalog::CatalogQuery;
use crate::db::mysql::MutationMode;
use crate::modules::Session;
use crate::modules::rows::column_index;
use crate::modules::views::check_view_sources;
use crate::security::{MutationDecision, StatementCategory, TableRef};

/// Desfecho de uma escrita: o que mudou ou, no `dry_run`, o que mudaria.
#[derive(Debug, Clone, Serialize)]
pub struct MutationReport {
    /// Apelido da conexão.
    pub connection: String,
    /// `insert`, `update` ou `delete`.
    pub operation: StatementCategory,
    /// Tabela alterada, com a grafia do catálogo.
    pub table: String,
    /// Linhas que o MySQL contou: casadas pelo `WHERE` no `UPDATE`, mesmo sem mudança, e 2
    /// por linha atualizada num `ON DUPLICATE KEY UPDATE`.
    pub affected_rows: u64,
    /// `true` quando a escrita foi gravada (`COMMIT`).
    pub committed: bool,
    /// `true` quando a escrita rodou só para contar e foi desfeita.
    pub dry_run: bool,
    /// Primeiro `AUTO_INCREMENT` gerado por um `INSERT` gravado.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_insert_id: Option<u64>,
    /// Teto de linhas afetadas da conexão.
    pub max_affected_rows: u64,
    /// SQL enviado ao banco, com o freio de `LIMIT` quando ele entrou.
    pub executed_sql: String,
    /// Duração do plano, da escrita e do fim da transação.
    pub execution_ms: u128,
    /// Freio aplicado, triggers da tabela e alertas do preflight.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Valida, confere a tabela alvo e executa a escrita no modo pedido.
pub async fn mutate(
    session: &Session<'_>,
    sql: &str,
    mode: MutationMode,
) -> Result<MutationReport> {
    let decision = session.validate_mutation(sql)?;
    check_view_sources(session, &decision.referenced_tables).await?;
    let table = confirm_target(session, &decision.target).await?;
    check_cascades(session, &decision, &table).await?;

    let mut warnings = decision.warnings.clone();
    warnings.extend(trigger_warnings(session, &decision, &table).await?);
    let run = session.execute_mutation(&decision, mode).await?;
    warnings.extend(run.plan_warnings);

    Ok(MutationReport {
        connection: session.config().alias.to_string(),
        operation: decision.category,
        table,
        affected_rows: run.affected_rows,
        committed: run.committed,
        dry_run: mode == MutationMode::DryRun,
        last_insert_id: run.last_insert_id,
        max_affected_rows: decision.max_affected_rows,
        executed_sql: decision.effective_sql,
        execution_ms: run.execution_ms,
        warnings,
    })
}

/// A tabela alvo precisa estar no banco da conexão e ser InnoDB; devolve a grafia do catálogo.
async fn confirm_target(session: &Session<'_>, target: &TableRef) -> Result<String> {
    const TARGET: &str = "SELECT TABLE_NAME AS table_name, TABLE_TYPE AS table_type, \
         ENGINE AS engine FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?";

    let database = session.config().database.as_str();
    if let Some(schema) = &target.schema
        && !schema.eq_ignore_ascii_case(database)
    {
        return Err(DbgateError::BlockedTableAccess {
            table: target.display_name(),
            reason: format!("a escrita só vale no banco da conexão (`{database}`)"),
        });
    }

    let found = session
        .catalog(&CatalogQuery::new(TARGET).bind_text(target.table.as_str()))
        .await?;
    let columns = TargetColumns::locate(&found);
    let Some(row) = exact_or_first(&found, columns.name, &target.table) else {
        return Err(DbgateError::TableNotFound {
            table: target.table.clone(),
            database: database.to_string(),
        });
    };

    let name = text_at(row, columns.name)
        .unwrap_or(&target.table)
        .to_string();
    let engine = text_at(row, columns.engine);
    let kind = match (text_at(row, columns.table_type), engine) {
        (Some("BASE TABLE"), Some(engine)) if engine.eq_ignore_ascii_case("InnoDB") => {
            return Ok(name);
        }
        (Some("BASE TABLE"), Some(engine)) => format!("uma tabela {engine}"),
        (Some("BASE TABLE"), None) => "uma tabela sem engine informada".to_string(),
        _ => "uma view".to_string(),
    };
    Err(DbgateError::BlockedTableEngine { table: name, kind })
}

struct TargetColumns {
    name: Option<usize>,
    table_type: Option<usize>,
    engine: Option<usize>,
}

impl TargetColumns {
    fn locate(result: &QueryResultSet) -> Self {
        Self {
            name: column_index(result, "table_name"),
            table_type: column_index(result, "table_type"),
            engine: column_index(result, "engine"),
        }
    }
}

/// Chave estrangeira em cascata muda as tabelas filhas fora da contagem do MySQL: `DELETE`
/// com `ON DELETE CASCADE`/`SET NULL`, ou chave referenciada alterada com `ON UPDATE`.
async fn check_cascades(
    session: &Session<'_>,
    decision: &MutationDecision,
    table: &str,
) -> Result<()> {
    const CHILDREN: &str = "SELECT k.TABLE_NAME AS child_table, \
         k.REFERENCED_COLUMN_NAME AS parent_column, \
         r.UPDATE_RULE AS update_rule, r.DELETE_RULE AS delete_rule \
         FROM information_schema.KEY_COLUMN_USAGE k \
         JOIN information_schema.REFERENTIAL_CONSTRAINTS r \
             ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA \
             AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME AND r.TABLE_NAME = k.TABLE_NAME \
         WHERE k.REFERENCED_TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME = ?";

    let is_delete = decision.category == StatementCategory::Delete;
    if !is_delete && decision.written_columns.is_empty() {
        return Ok(());
    }
    let found = session
        .catalog(&CatalogQuery::new(CHILDREN).bind_text(table))
        .await?;
    let child = column_index(&found, "child_table");
    let parent_column = column_index(&found, "parent_column");
    let rule = if is_delete {
        column_index(&found, "delete_rule")
    } else {
        column_index(&found, "update_rule")
    };

    let mut visible = Vec::new();
    let mut hidden = 0;
    for row in &found.rows {
        let Some(rule) = text_at(row, rule).filter(|rule| changes_children(rule)) else {
            continue;
        };
        let touches_key = is_delete
            || text_at(row, parent_column).is_some_and(|column| {
                decision
                    .written_columns
                    .iter()
                    .any(|written| written.eq_ignore_ascii_case(column))
            });
        if !touches_key {
            continue;
        }
        let child = text_at(row, child).unwrap_or("?");
        let event = if is_delete { "DELETE" } else { "UPDATE" };
        let child_ref = TableRef {
            schema: None,
            table: child.to_string(),
        };
        match session.tables().check(&child_ref) {
            Ok(()) => visible.push(format!("`{child}` (`ON {event} {rule}`)")),
            Err(_) => hidden += 1,
        }
    }
    if visible.is_empty() && hidden == 0 {
        return Ok(());
    }
    if hidden > 0 {
        visible.push(format!("{hidden} tabela(s) fora da política da conexão"));
    }
    let operation = decision.category.to_string().to_ascii_uppercase();
    Err(DbgateError::BlockedMutationShape {
        reason: format!(
            "o `{operation}` em `{table}` muda em cascata linhas de {}, que a contagem de linhas afetadas não inclui.",
            visible.join(", ")
        ),
        hint: "Altere antes as linhas das tabelas filhas, numa mutação própria dentro do teto."
            .to_string(),
    })
}

fn changes_children(rule: &str) -> bool {
    matches!(rule, "CASCADE" | "SET NULL" | "SET DEFAULT")
}

/// Trigger grava fora da contagem; o `information_schema` só mostra os das tabelas em que o
/// usuário tem o privilégio `TRIGGER`.
async fn trigger_warnings(
    session: &Session<'_>,
    decision: &MutationDecision,
    table: &str,
) -> Result<Vec<String>> {
    const TRIGGERS: &str = "SELECT TRIGGER_NAME AS trigger_name, \
         EVENT_MANIPULATION AS event FROM information_schema.TRIGGERS \
         WHERE EVENT_OBJECT_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = ? \
         ORDER BY TRIGGER_NAME";

    let found = session
        .catalog(&CatalogQuery::new(TRIGGERS).bind_text(table))
        .await?;
    let name = column_index(&found, "trigger_name");
    let event = column_index(&found, "event");
    // `ON DUPLICATE KEY UPDATE` dispara os triggers de `UPDATE` além dos de `INSERT`.
    let upserts =
        decision.category == StatementCategory::Insert && !decision.written_columns.is_empty();

    let mut warnings = Vec::new();
    for row in &found.rows {
        let (Some(name), Some(event)) = (text_at(row, name), text_at(row, event)) else {
            continue;
        };
        let fires = event.eq_ignore_ascii_case(&decision.category.to_string())
            || (upserts && event.eq_ignore_ascii_case("UPDATE"));
        if fires {
            warnings.push(format!(
                "A tabela `{table}` tem o trigger `{name}` ({event}): o que ele grava em outras tabelas fica fora da contagem e do teto de linhas afetadas."
            ));
        }
    }
    Ok(warnings)
}

/// Em servidor sem distinção de maiúsculas, mais de uma linha pode casar: vence a grafia exata.
fn exact_or_first<'r>(
    found: &'r QueryResultSet,
    name: Option<usize>,
    requested: &str,
) -> Option<&'r Vec<CellValue>> {
    for row in &found.rows {
        if text_at(row, name) == Some(requested) {
            return Some(row);
        }
    }
    found.rows.first()
}

fn text_at(row: &[CellValue], index: Option<usize>) -> Option<&str> {
    match row.get(index?)? {
        CellValue::String(text) => Some(text),
        _ => None,
    }
}
