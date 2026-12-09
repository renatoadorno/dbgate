//! Contexto propagado em todas as operações do `dbgate`.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Origem da execução, usada para aplicar políticas diferenciadas entre humano e agente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecutionSource {
    /// Chamada disparada diretamente pela linha de comando.
    Cli,
    /// Chamada disparada por um agente via servidor MCP.
    Mcp,
}

/// Contexto único de uma requisição dentro do `dbgate`.
#[derive(Debug, Clone)]
pub struct ExecutionContext {
    /// Identificador único da requisição para correlação e auditoria.
    pub request_id: Uuid,
    /// Origem da invocação (CLI ou MCP).
    pub source: ExecutionSource,
    /// Sessão travada em leitura (`dbgate mcp --readonly`): todo perfil vale como `readonly`.
    pub readonly: bool,
}

impl ExecutionContext {
    /// Cria contexto para execução pela CLI.
    pub fn cli() -> Self {
        Self {
            request_id: Uuid::new_v4(),
            source: ExecutionSource::Cli,
            readonly: false,
        }
    }

    /// Cria contexto para execução pelo servidor MCP.
    pub fn mcp() -> Self {
        Self {
            request_id: Uuid::new_v4(),
            source: ExecutionSource::Mcp,
            readonly: false,
        }
    }

    /// Cria contexto para o servidor MCP travado em leitura.
    pub fn mcp_readonly() -> Self {
        Self {
            readonly: true,
            ..Self::mcp()
        }
    }
}
