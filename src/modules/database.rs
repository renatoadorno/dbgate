//! Execução de consultas de leitura do usuário ou do agente.

use crate::core::error::Result;
use crate::core::model::QueryResultSet;
use crate::modules::Session;

/// Executa o SQL do chamador depois do Query Guard.
pub async fn run_query(
    session: &Session<'_>,
    sql: &str,
    limit: Option<u64>,
) -> Result<QueryResultSet> {
    session.guarded(sql, limit).await
}
