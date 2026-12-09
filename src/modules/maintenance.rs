//! Diagnóstico de manutenção: fragmentação e índices sem uso ou redundantes. Nada aqui altera
//! o banco; o `OPTIMIZE TABLE` do perfil `maintenance` fica em `admin`.

use crate::core::error::Result;
use crate::core::model::QueryResultSet;
use crate::db::catalog::CatalogQuery;
use crate::modules::Session;
use crate::modules::rows::{TABLE_STATS_CACHE_WARNING, retain_permitted_tables, with_warning};

/// Tabelas com espaço livre reaproveitável, da que mais desperdiça à que menos.
pub async fn fragmented_tables(session: &Session<'_>) -> Result<QueryResultSet> {
    const FRAGMENTED: &str = "SELECT TABLE_NAME AS table_name, ENGINE AS engine, \
         ROUND(DATA_LENGTH / POW(1024, 2), 2) AS data_mb, \
         ROUND(DATA_FREE / POW(1024, 2), 2) AS free_mb, \
         ROUND(100e0 * DATA_FREE / NULLIF(DATA_LENGTH + DATA_FREE, 0), 1) AS fragmentation_pct \
         FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE' AND DATA_FREE > 0 \
         ORDER BY DATA_FREE DESC";

    let result = session.catalog(&CatalogQuery::new(FRAGMENTED)).await?;
    let result = retain_permitted_tables(result, &["table_name"], session.tables());
    Ok(with_warning(result, TABLE_STATS_CACHE_WARNING))
}

/// Índices sem nenhuma leitura registrada desde o último restart do servidor.
pub async fn unused_indexes(session: &Session<'_>) -> Result<QueryResultSet> {
    const SYS: &str = "SELECT object_name AS table_name, index_name \
         FROM sys.schema_unused_indexes WHERE object_schema = DATABASE() \
         ORDER BY object_name, index_name";
    const PERFORMANCE_SCHEMA: &str = "SELECT OBJECT_NAME AS table_name, INDEX_NAME AS index_name \
         FROM performance_schema.table_io_waits_summary_by_index_usage \
         WHERE OBJECT_SCHEMA = DATABASE() AND INDEX_NAME IS NOT NULL \
             AND INDEX_NAME <> 'PRIMARY' AND COUNT_STAR = 0 \
         ORDER BY OBJECT_NAME, INDEX_NAME";

    let sources = [
        CatalogQuery::new(SYS),
        CatalogQuery::new(PERFORMANCE_SCHEMA),
    ];
    let result = session.first_available(&sources).await?;
    let result = retain_permitted_tables(result, &["table_name"], session.tables());
    Ok(with_warning(
        result,
        "O uso dos índices é contado desde o último restart do servidor: índice de rotina rara (relatório mensal, por exemplo) pode aparecer aqui.",
    ))
}

/// Índices cobertos por outro índice com as mesmas colunas iniciais.
pub async fn redundant_indexes(session: &Session<'_>) -> Result<QueryResultSet> {
    const SYS: &str = "SELECT table_name, redundant_index_name, redundant_index_columns, \
         dominant_index_name, dominant_index_columns \
         FROM sys.schema_redundant_indexes WHERE table_schema = DATABASE() \
         ORDER BY table_name, redundant_index_name";

    let result = session.first_available(&[CatalogQuery::new(SYS)]).await?;
    Ok(retain_permitted_tables(
        result,
        &["table_name"],
        session.tables(),
    ))
}
