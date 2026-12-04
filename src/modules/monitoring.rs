//! Monitoramento em tempo real: processos, esperas por trava e consultas mais lentas.
//!
//! O SQL de outras sessões sai com os literais trocados por `?`: ele pode carregar senhas e
//! documentos que a redação por coluna não enxerga.

use crate::core::error::{DbgateError, Result};
use crate::core::model::{CellValue, QueryResultSet};
use crate::db::catalog::CatalogQuery;
use crate::db::identifiers::unqualified_table_name;
use crate::modules::Session;
use crate::modules::rows::{column_index, mask_sql_columns, retain_permitted_tables, with_warning};

/// Processos do servidor, do mais antigo ao mais recente, sem a própria conexão.
pub async fn process_list(session: &Session<'_>, include_idle: bool) -> Result<QueryResultSet> {
    const PERFORMANCE_SCHEMA: &str = "SELECT ID AS id, USER AS `user`, HOST AS host, DB AS db, \
         COMMAND AS command, TIME AS time_s, STATE AS state, INFO AS info \
         FROM performance_schema.processlist \
         WHERE ID <> CONNECTION_ID() AND (? = 1 OR COMMAND <> 'Sleep') ORDER BY TIME DESC";
    const INFORMATION_SCHEMA: &str = "SELECT ID AS id, USER AS `user`, HOST AS host, DB AS db, \
         COMMAND AS command, TIME AS time_s, STATE AS state, INFO AS info \
         FROM information_schema.PROCESSLIST \
         WHERE ID <> CONNECTION_ID() AND (? = 1 OR COMMAND <> 'Sleep') ORDER BY TIME DESC";

    let idle = u64::from(include_idle);
    let sources = [
        CatalogQuery::new(PERFORMANCE_SCHEMA).bind_uint(idle),
        CatalogQuery::new(INFORMATION_SCHEMA).bind_uint(idle),
    ];
    let result = session.first_available(&sources).await?;
    let result = if include_idle {
        result
    } else {
        without_idle(result)
    };
    let result = if may_lack_process_privilege(session).await? {
        with_warning(
            result,
            "A conta do banco pode não ter o privilégio `PROCESS`: sem ele, o MySQL mostra só as sessões do próprio usuário, e a lista pode sair vazia com o banco ocupado. (Privilégio recebido por role não aparece nesta checagem.)",
        )
    } else {
        result
    };
    Ok(mask_sql_columns(result, &["info"]))
}

/// Sem `PROCESS` a lista não falha: só encolhe para as sessões do próprio usuário, e sem a do
/// dbgate e as ociosas sai vazia, igual à de um banco parado.
async fn may_lack_process_privilege(session: &Session<'_>) -> Result<bool> {
    const PROCESS_GRANT: &str = "SELECT COUNT(*) AS granted \
         FROM information_schema.USER_PRIVILEGES \
         WHERE PRIVILEGE_TYPE = 'PROCESS' AND GRANTEE = CONCAT('''', \
             SUBSTRING_INDEX(CURRENT_USER(), '@', 1), '''@''', \
             SUBSTRING_INDEX(CURRENT_USER(), '@', -1), '''')";

    let found = session.catalog(&CatalogQuery::new(PROCESS_GRANT)).await?;
    let granted = match found.rows.first().and_then(|row| row.first()) {
        Some(CellValue::Int(count)) => *count > 0,
        Some(CellValue::Uint(count)) => *count > 0,
        _ => false,
    };
    Ok(!granted)
}

/// A lista de processos muda durante a leitura: uma sessão que passou no `WHERE` como ativa
/// pode chegar já em `Sleep`, então o filtro se repete aqui.
fn without_idle(result: QueryResultSet) -> QueryResultSet {
    let Some(command) = column_index(&result, "command") else {
        return result;
    };
    let mut rows = Vec::with_capacity(result.rows.len());
    for row in result.rows {
        let idle = matches!(row.get(command), Some(CellValue::String(name)) if name == "Sleep");
        if !idle {
            rows.push(row);
        }
    }
    QueryResultSet {
        row_count: rows.len(),
        rows,
        ..result
    }
}

/// Transações esperando por trava e quem as bloqueia.
pub async fn lock_waits(session: &Session<'_>) -> Result<QueryResultSet> {
    const MYSQL_80: &str = "SELECT r.trx_mysql_thread_id AS waiting_thread, \
         TIMESTAMPDIFF(SECOND, r.trx_wait_started, NOW()) AS wait_s, \
         r.trx_query AS waiting_query, l.OBJECT_NAME AS locked_table, \
         l.INDEX_NAME AS locked_index, l.LOCK_MODE AS lock_mode, \
         b.trx_mysql_thread_id AS blocking_thread, b.trx_query AS blocking_query \
         FROM performance_schema.data_lock_waits w \
         JOIN information_schema.INNODB_TRX r ON r.trx_id = w.REQUESTING_ENGINE_TRANSACTION_ID \
         JOIN information_schema.INNODB_TRX b ON b.trx_id = w.BLOCKING_ENGINE_TRANSACTION_ID \
         JOIN performance_schema.data_locks l ON l.ENGINE_LOCK_ID = w.REQUESTING_ENGINE_LOCK_ID \
         ORDER BY wait_s DESC";
    const MYSQL_57: &str = "SELECT r.trx_mysql_thread_id AS waiting_thread, \
         TIMESTAMPDIFF(SECOND, r.trx_wait_started, NOW()) AS wait_s, \
         r.trx_query AS waiting_query, l.lock_table AS locked_table, \
         l.lock_index AS locked_index, l.lock_mode AS lock_mode, \
         b.trx_mysql_thread_id AS blocking_thread, b.trx_query AS blocking_query \
         FROM information_schema.INNODB_LOCK_WAITS w \
         JOIN information_schema.INNODB_TRX r ON r.trx_id = w.requesting_trx_id \
         JOIN information_schema.INNODB_TRX b ON b.trx_id = w.blocking_trx_id \
         JOIN information_schema.INNODB_LOCKS l ON l.lock_id = w.requested_lock_id \
         ORDER BY wait_s DESC";

    let sources = [CatalogQuery::new(MYSQL_80), CatalogQuery::new(MYSQL_57)];
    let result = session.first_available(&sources).await?;
    let result = retain_permitted_tables(
        unqualified_locked_tables(result),
        &["locked_table"],
        session.tables(),
    );
    Ok(mask_sql_columns(
        result,
        &["waiting_query", "blocking_query"],
    ))
}

/// Mesmo formato de `locked_table` nas duas versões, para a política casar o nome.
fn unqualified_locked_tables(result: QueryResultSet) -> QueryResultSet {
    let Some(locked) = column_index(&result, "locked_table") else {
        return result;
    };
    let mut rows = Vec::with_capacity(result.rows.len());
    for mut row in result.rows {
        if let Some(CellValue::String(name)) = row.get(locked) {
            row[locked] = CellValue::String(unqualified_table_name(name));
        }
        rows.push(row);
    }
    QueryResultSet { rows, ..result }
}

/// Formatos normalizados das consultas mais lentas do banco, pela latência média.
pub async fn slowest_queries(session: &Session<'_>, limit: u64) -> Result<QueryResultSet> {
    const SYS: &str = "SELECT query, db, exec_count, \
         ROUND(total_latency / 1e9, 3) AS total_ms, ROUND(avg_latency / 1e9, 3) AS avg_ms, \
         ROUND(max_latency / 1e9, 3) AS max_ms, \
         CAST(rows_examined_avg AS UNSIGNED) AS rows_examined_avg, \
         CAST(rows_sent_avg AS UNSIGNED) AS rows_sent_avg, full_scan \
         FROM sys.x$statement_analysis WHERE db = DATABASE() \
         ORDER BY avg_latency DESC LIMIT ?";
    const PERFORMANCE_SCHEMA: &str = "SELECT DIGEST_TEXT AS query, SCHEMA_NAME AS db, \
         COUNT_STAR AS exec_count, ROUND(SUM_TIMER_WAIT / 1e9, 3) AS total_ms, \
         ROUND(AVG_TIMER_WAIT / 1e9, 3) AS avg_ms, ROUND(MAX_TIMER_WAIT / 1e9, 3) AS max_ms, \
         CAST(ROUND(SUM_ROWS_EXAMINED / NULLIF(COUNT_STAR, 0)) AS UNSIGNED) AS rows_examined_avg, \
         CAST(ROUND(SUM_ROWS_SENT / NULLIF(COUNT_STAR, 0)) AS UNSIGNED) AS rows_sent_avg, \
         IF(SUM_NO_INDEX_USED > 0 OR SUM_NO_GOOD_INDEX_USED > 0, '*', '') AS full_scan \
         FROM performance_schema.events_statements_summary_by_digest \
         WHERE SCHEMA_NAME = DATABASE() AND DIGEST_TEXT IS NOT NULL \
         ORDER BY AVG_TIMER_WAIT DESC LIMIT ?";

    if limit == 0 {
        return Err(DbgateError::invalid_input(
            "O limite de consultas lentas deve ser maior que zero.",
            None::<String>,
        ));
    }
    let limit = limit.min(session.config().security.max_rows);
    let sources = [
        CatalogQuery::new(SYS).bind_uint(limit),
        CatalogQuery::new(PERFORMANCE_SCHEMA).bind_uint(limit),
    ];
    let result = session.first_available(&sources).await?;
    Ok(mask_sql_columns(result, &["query"]))
}
