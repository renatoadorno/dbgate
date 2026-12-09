//! Servidor MCP (`dbgate mcp`) sobre stdio, com as mesmas operações da CLI.

pub mod params;
mod tools;

pub use tools::{DbgateServer, McpMode};

use rmcp::ServiceExt;
use rmcp::transport::stdio;

use crate::core::error::{DbgateError, Result};
use crate::core::model::ConnectionAlias;
use crate::modules::Gateway;
use crate::secrets::SecretStore;

/// Atende o cliente MCP pelo stdin/stdout até ele fechar a sessão.
pub async fn serve<S: SecretStore + 'static>(
    gateway: Gateway<S>,
    locked: Option<ConnectionAlias>,
    mode: McpMode,
) -> Result<()> {
    // Apelido travado inexistente falha agora, não na primeira chamada do agente.
    if let Some(alias) = &locked {
        gateway.repository().check_store()?;
        gateway.repository().get(alias)?;
    }

    let server = DbgateServer::new(gateway, locked, mode);
    let running = server.clone().serve(stdio()).await.map_err(mcp_error)?;
    let outcome = running.waiting().await;
    server.close().await;
    outcome.map(drop).map_err(mcp_error)
}

fn mcp_error(err: impl std::fmt::Display) -> DbgateError {
    DbgateError::McpServerError {
        details: err.to_string(),
    }
}
