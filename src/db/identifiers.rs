//! Identificadores vindos do usuário ou do agente: validados na forma, confirmados no
//! catálogo do banco e só então escapados para entrar no SQL.

use crate::core::error::{DbgateError, Result};

/// Nome de tabela pedido, válido na forma; a existência é conferida no catálogo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedTable(String);

impl RequestedTable {
    /// Recusa nome vazio, longo demais, com caractere de controle ou qualificado por schema.
    pub fn parse(raw: &str) -> Result<Self> {
        const MAX_IDENTIFIER_CHARS: usize = 64;
        let name = raw.trim();
        if name.is_empty() {
            return Err(invalid_table(raw, "o nome está vazio"));
        }
        if name.chars().count() > MAX_IDENTIFIER_CHARS {
            return Err(invalid_table(
                raw,
                "o MySQL aceita no máximo 64 caracteres por nome",
            ));
        }
        if name.chars().any(char::is_control) {
            return Err(invalid_table(raw, "o nome tem caractere de controle"));
        }
        if name.contains('.') {
            return Err(DbgateError::invalid_input(
                format!("Tabela \"{name}\" inválida: informe o nome sem o schema."),
                Some("As ferramentas consultam só o banco configurado na conexão."),
            ));
        }
        Ok(Self(name.to_string()))
    }

    /// Nome como foi pedido, já sem espaços nas pontas.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Nome de tabela confirmado no catálogo, com a grafia que o servidor guarda.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableName(String);

impl TableName {
    /// Só o código que leu o catálogo cria um nome confirmado.
    pub(crate) fn confirmed(name: String) -> Self {
        Self(name)
    }

    /// Nome sem escape, para parâmetros ligados e mensagens.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Nome entre crases, pronto para compor SQL.
    pub fn quoted(&self) -> String {
        quote_identifier(&self.0)
    }
}

/// Escapa um identificador MySQL dobrando as crases internas.
pub fn quote_identifier(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

/// Nome da tabela sem schema nem crases. O MySQL 5.7 grava `` `app`.`orders` `` em
/// `INNODB_LOCKS` (com sufixo de partição, se houver); o 8.0 grava só `orders`, que volta igual.
pub fn unqualified_table_name(raw: &str) -> String {
    let mut parts = Vec::new();
    let mut chars = raw.trim().chars().peekable();
    while chars.peek() == Some(&'`') {
        chars.next();
        let mut part = String::new();
        loop {
            match chars.next() {
                Some('`') if chars.peek() == Some(&'`') => {
                    chars.next();
                    part.push('`');
                }
                Some('`') | None => break,
                Some(other) => part.push(other),
            }
        }
        parts.push(part);
        if chars.peek() != Some(&'.') {
            break;
        }
        chars.next();
    }
    match parts.pop() {
        Some(table) => table,
        None => raw.to_string(),
    }
}

fn invalid_table(raw: &str, reason: &str) -> DbgateError {
    DbgateError::invalid_input(
        format!("Tabela \"{}\" inválida: {reason}.", raw.trim()),
        Some("Use `dbgate tables` (ou a tool `list_tables`) para ver os nomes disponíveis."),
    )
}
