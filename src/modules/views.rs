//! Views sob a política de tabelas: a regra vale para as tabelas que a view lê, não só para o
//! nome dela. Sem isso, `CREATE VIEW v AS SELECT * FROM negada` abriria a tabela negada.

use std::collections::HashSet;

use crate::core::error::{DbgateError, Result};
use crate::core::model::{CellValue, QueryResultSet};
use crate::db::catalog::CatalogQuery;
use crate::modules::Session;
use crate::security::TableRef;

/// Recusa o SQL que lê, por alguma view (inclusive aninhada), tabela fora da política.
///
/// Sem as dependências visíveis (falta `SHOW VIEW` ou o servidor é anterior ao 8.0.13) a view
/// é recusada: não dá para provar que ela só lê tabelas permitidas.
pub async fn check_view_sources(session: &Session<'_>, tables: &[TableRef]) -> Result<()> {
    if !session.tables().hides_tables() {
        return Ok(());
    }
    let database = session.config().database.as_str();
    for table in tables {
        let schema = table.schema.as_deref().unwrap_or(database);
        let root = TableRef {
            schema: Some(schema.to_string()),
            table: table.table.clone(),
        };
        check_one(session, root).await?;
    }
    Ok(())
}

async fn check_one(session: &Session<'_>, root: TableRef) -> Result<()> {
    // Teto de views percorridas: uma cadeia maior que isso é recusada, não seguida.
    const MAX_VIEWS: usize = 64;

    let mut pending = vec![root.clone()];
    let mut visited = HashSet::new();
    let mut views = 0;
    while let Some(object) = pending.pop() {
        if !visited.insert(object.clone()) {
            continue;
        }
        let Some(sources) = view_sources(session, &object).await? else {
            continue;
        };
        views += 1;
        if sources.is_empty() || views > MAX_VIEWS {
            return Err(blocked_view(
                &root,
                "o dbgate não consegue conferir as tabelas que ela lê (conceda `SHOW VIEW` ao usuário; no MySQL anterior ao 8.0.13 views ficam bloqueadas quando a conexão tem `allow_tables`/`deny_tables`)",
            ));
        }
        for source in sources {
            if session.tables().check(&source).is_err() {
                return Err(blocked_view(
                    &root,
                    "a view lê tabela fora da política da conexão",
                ));
            }
            pending.push(source);
        }
    }
    Ok(())
}

/// `None` quando o objeto não é view; lista vazia quando o servidor esconde as dependências.
async fn view_sources(session: &Session<'_>, object: &TableRef) -> Result<Option<Vec<TableRef>>> {
    const WITH_USAGE: &str = "SELECT t.TABLE_TYPE AS table_type, \
         u.TABLE_SCHEMA AS source_schema, u.TABLE_NAME AS source_table \
         FROM information_schema.TABLES t \
         LEFT JOIN information_schema.VIEW_TABLE_USAGE u \
         ON u.VIEW_SCHEMA = t.TABLE_SCHEMA AND u.VIEW_NAME = t.TABLE_NAME \
         WHERE t.TABLE_SCHEMA = ? AND t.TABLE_NAME = ?";
    const WITHOUT_USAGE: &str = "SELECT TABLE_TYPE AS table_type, \
         NULL AS source_schema, NULL AS source_table \
         FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?";

    let schema = object.schema.clone().unwrap_or_default();
    let sources = [
        CatalogQuery::new(WITH_USAGE)
            .bind_text(schema.clone())
            .bind_text(object.table.clone()),
        CatalogQuery::new(WITHOUT_USAGE)
            .bind_text(schema)
            .bind_text(object.table.clone()),
    ];
    let found = session.first_available(&sources).await?;
    Ok(parse_sources(&found))
}

fn parse_sources(found: &QueryResultSet) -> Option<Vec<TableRef>> {
    let first = found.rows.first()?;
    let is_view = matches!(first.first(), Some(CellValue::String(kind)) if kind == "VIEW");
    if !is_view {
        return None;
    }
    let mut sources = Vec::new();
    for row in &found.rows {
        let (Some(CellValue::String(schema)), Some(CellValue::String(table))) =
            (row.get(1), row.get(2))
        else {
            continue;
        };
        sources.push(TableRef {
            schema: Some(schema.clone()),
            table: table.clone(),
        });
    }
    Some(sources)
}

fn blocked_view(view: &TableRef, reason: &str) -> DbgateError {
    DbgateError::BlockedTableAccess {
        table: view.table.clone(),
        reason: reason.to_string(),
    }
}
