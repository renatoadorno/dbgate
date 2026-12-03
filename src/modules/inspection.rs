//! Inspeção de schema: tabelas, colunas, índices e chaves estrangeiras do banco da conexão.

use crate::core::error::{DbgateError, Result};
use crate::core::model::QueryResultSet;
use crate::db::catalog::CatalogQuery;
use crate::modules::Session;
use crate::modules::rows::{retain_permitted_tables, stack_by_table};

/// Nível de detalhe da listagem de tabelas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableListing {
    /// Só os nomes.
    Names,
    /// Tipo, engine, linhas estimadas, tamanho e comentário.
    Details,
    /// Todos os campos úteis do `information_schema.TABLES`.
    VerboseDetails,
}

/// Lista as tabelas e views do banco que a política deixa ver.
pub async fn list_tables(
    session: &Session<'_>,
    filter: Option<&str>,
    listing: TableListing,
) -> Result<QueryResultSet> {
    const NAMES: &str = "SELECT TABLE_NAME AS table_name FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA = DATABASE() AND LOWER(TABLE_NAME) LIKE LOWER(?) \
         ORDER BY TABLE_NAME";
    const DETAILS: &str = "SELECT TABLE_NAME AS table_name, TABLE_TYPE AS table_type, \
         ENGINE AS engine, TABLE_ROWS AS estimated_rows, \
         ROUND(DATA_LENGTH / POW(1024, 2), 2) AS data_mb, \
         ROUND(INDEX_LENGTH / POW(1024, 2), 2) AS index_mb, TABLE_COMMENT AS comment \
         FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA = DATABASE() AND LOWER(TABLE_NAME) LIKE LOWER(?) \
         ORDER BY TABLE_NAME";
    const VERBOSE: &str = "SELECT TABLE_NAME AS table_name, TABLE_TYPE AS table_type, \
         ENGINE AS engine, ROW_FORMAT AS row_format, TABLE_ROWS AS estimated_rows, \
         AVG_ROW_LENGTH AS avg_row_bytes, ROUND(DATA_LENGTH / POW(1024, 2), 2) AS data_mb, \
         ROUND(INDEX_LENGTH / POW(1024, 2), 2) AS index_mb, \
         ROUND(DATA_FREE / POW(1024, 2), 2) AS free_mb, AUTO_INCREMENT AS auto_increment, \
         CREATE_TIME AS created_at, UPDATE_TIME AS updated_at, \
         TABLE_COLLATION AS collation, TABLE_COMMENT AS comment \
         FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA = DATABASE() AND LOWER(TABLE_NAME) LIKE LOWER(?) \
         ORDER BY TABLE_NAME";

    let sql = match listing {
        TableListing::Names => NAMES,
        TableListing::Details => DETAILS,
        TableListing::VerboseDetails => VERBOSE,
    };
    let query = CatalogQuery::new(sql).bind_text(table_filter_pattern(filter)?);
    let result = session.catalog(&query).await?;
    Ok(retain_permitted_tables(
        result,
        &["table_name"],
        session.tables(),
    ))
}

/// Converte o filtro glob (`*`, `?`) em padrão `LIKE`; sem curinga, busca por trecho do nome.
pub fn table_filter_pattern(filter: Option<&str>) -> Result<String> {
    const MAX_FILTER_CHARS: usize = 128;
    let Some(filter) = filter.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok("%".to_string());
    };
    if filter.chars().count() > MAX_FILTER_CHARS {
        return Err(DbgateError::invalid_input(
            "O filtro de tabelas passa de 128 caracteres.",
            Some("Use um trecho do nome ou um glob curto, como `order*`."),
        ));
    }

    let has_wildcard = filter.contains(['*', '?']);
    let mut pattern = String::with_capacity(filter.len() + 2);
    if !has_wildcard {
        pattern.push('%');
    }
    for ch in filter.chars() {
        match ch {
            '\\' | '%' | '_' => {
                pattern.push('\\');
                pattern.push(ch);
            }
            '*' => pattern.push('%'),
            '?' => pattern.push('_'),
            other => pattern.push(other),
        }
    }
    if !has_wildcard {
        pattern.push('%');
    }
    Ok(pattern)
}

/// Colunas de uma ou mais tabelas; com mais de uma, cada linha leva `table_name`.
pub async fn table_schema(
    session: &Session<'_>,
    tables: &[String],
    verbose: bool,
) -> Result<QueryResultSet> {
    const ESSENTIAL: &str = "SELECT COLUMN_NAME AS `column`, COLUMN_TYPE AS `type`, \
         IS_NULLABLE AS nullable, COLUMN_KEY AS `key`, COLUMN_DEFAULT AS `default`, \
         EXTRA AS extra, COLUMN_COMMENT AS comment \
         FROM information_schema.COLUMNS \
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION";
    const VERBOSE: &str = "SELECT ORDINAL_POSITION AS position, COLUMN_NAME AS `column`, \
         COLUMN_TYPE AS `type`, DATA_TYPE AS data_type, IS_NULLABLE AS nullable, \
         COLUMN_KEY AS `key`, COLUMN_DEFAULT AS `default`, EXTRA AS extra, \
         CHARACTER_MAXIMUM_LENGTH AS max_length, NUMERIC_PRECISION AS numeric_precision, \
         NUMERIC_SCALE AS numeric_scale, CHARACTER_SET_NAME AS charset, \
         COLLATION_NAME AS collation, GENERATION_EXPRESSION AS generation_expression, \
         COLUMN_COMMENT AS comment \
         FROM information_schema.COLUMNS \
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION";

    let sql = if verbose { VERBOSE } else { ESSENTIAL };
    let mut parts: Vec<(String, QueryResultSet)> = Vec::new();
    for raw in checked_table_list(tables)? {
        let name = session.resolve_table(raw).await?;
        if parts.iter().any(|(seen, _)| seen == name.as_str()) {
            continue;
        }
        let result = session
            .catalog(&CatalogQuery::new(sql).bind_text(name.as_str()))
            .await?;
        parts.push((name.as_str().to_string(), result));
    }
    stack_by_table(parts)
}

fn checked_table_list(tables: &[String]) -> Result<&[String]> {
    const MAX_TABLES_PER_CALL: usize = 20;
    if tables.is_empty() {
        return Err(DbgateError::invalid_input(
            "Informe ao menos uma tabela.",
            Some("Use `dbgate tables` (ou a tool `list_tables`) para ver os nomes disponíveis."),
        ));
    }
    if tables.len() > MAX_TABLES_PER_CALL {
        return Err(DbgateError::invalid_input(
            format!(
                "{} tabelas pedidas: o limite é {MAX_TABLES_PER_CALL} por chamada.",
                tables.len()
            ),
            Some("Divida o pedido em chamadas menores."),
        ));
    }
    Ok(tables)
}

/// Índices da tabela, com as colunas na ordem do índice.
pub async fn table_indexes(session: &Session<'_>, table: &str) -> Result<QueryResultSet> {
    const MYSQL_80: &str = "SELECT INDEX_NAME AS index_name, \
         IF(NON_UNIQUE = 0, 'YES', 'NO') AS `unique`, \
         GROUP_CONCAT(COALESCE(COLUMN_NAME, CONCAT('(', EXPRESSION, ')')) \
             ORDER BY SEQ_IN_INDEX SEPARATOR ',') AS `columns`, \
         INDEX_TYPE AS index_type, IS_VISIBLE AS visible, MAX(CARDINALITY) AS cardinality \
         FROM information_schema.STATISTICS \
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? \
         GROUP BY INDEX_NAME, NON_UNIQUE, INDEX_TYPE, IS_VISIBLE \
         ORDER BY INDEX_NAME = 'PRIMARY' DESC, INDEX_NAME";
    const MYSQL_57: &str = "SELECT INDEX_NAME AS index_name, \
         IF(NON_UNIQUE = 0, 'YES', 'NO') AS `unique`, \
         GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX SEPARATOR ',') AS `columns`, \
         INDEX_TYPE AS index_type, MAX(CARDINALITY) AS cardinality \
         FROM information_schema.STATISTICS \
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? \
         GROUP BY INDEX_NAME, NON_UNIQUE, INDEX_TYPE \
         ORDER BY INDEX_NAME = 'PRIMARY' DESC, INDEX_NAME";

    let name = session.resolve_table(table).await?;
    let sources = [
        CatalogQuery::new(MYSQL_80).bind_text(name.as_str()),
        CatalogQuery::new(MYSQL_57).bind_text(name.as_str()),
    ];
    session.first_available(&sources).await
}

/// Chaves estrangeiras que saem da tabela e que apontam para ela.
pub async fn table_relations(session: &Session<'_>, table: &str) -> Result<QueryResultSet> {
    const RELATIONS: &str = "SELECT IF(k.TABLE_NAME = ?, 'outgoing', 'incoming') AS direction, \
         k.CONSTRAINT_NAME AS constraint_name, k.TABLE_NAME AS table_name, \
         GROUP_CONCAT(k.COLUMN_NAME ORDER BY k.ORDINAL_POSITION SEPARATOR ',') AS `columns`, \
         k.REFERENCED_TABLE_NAME AS referenced_table, \
         GROUP_CONCAT(k.REFERENCED_COLUMN_NAME ORDER BY k.ORDINAL_POSITION SEPARATOR ',') \
             AS referenced_columns, \
         r.UPDATE_RULE AS on_update, r.DELETE_RULE AS on_delete \
         FROM information_schema.KEY_COLUMN_USAGE k \
         JOIN information_schema.REFERENTIAL_CONSTRAINTS r \
             ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA \
             AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME AND r.TABLE_NAME = k.TABLE_NAME \
         WHERE k.TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME IS NOT NULL \
             AND (k.TABLE_NAME = ? \
                 OR (k.REFERENCED_TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME = ?)) \
         GROUP BY k.CONSTRAINT_NAME, k.TABLE_NAME, k.REFERENCED_TABLE_NAME, \
             r.UPDATE_RULE, r.DELETE_RULE \
         ORDER BY direction DESC, k.TABLE_NAME, k.CONSTRAINT_NAME";

    let name = session.resolve_table(table).await?;
    let query = CatalogQuery::new(RELATIONS)
        .bind_text(name.as_str())
        .bind_text(name.as_str())
        .bind_text(name.as_str());
    let result = session.catalog(&query).await?;
    Ok(retain_permitted_tables(
        result,
        &["table_name", "referenced_table"],
        session.tables(),
    ))
}
