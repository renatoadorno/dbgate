//! Reescrita do `LIMIT` sobre o texto original do SQL, sem reserializar o AST.
//!
//! O `Display` do `sqlparser` não refaz o escape de `\` em literais: `'\\'` sairia como `'\'`,
//! que o MySQL lê como aspa escapada. Por isso o SQL enviado ao banco é sempre o texto recebido,
//! com no máximo um literal numérico trocado ou um `LIMIT` acrescentado ao fim.

use sqlparser::dialect::MySqlDialect;
use sqlparser::tokenizer::{Location, Span, Token, Tokenizer};

use crate::core::error::{DbgateError, Result};

/// Edição de `LIMIT` decidida sobre o AST e aplicada ao texto original.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitEdit {
    /// Acrescenta `LIMIT n` ao fim da consulta.
    Append {
        /// Teto de linhas injetado.
        limit: u64,
    },
    /// Troca o literal numérico do `LIMIT` existente.
    Replace {
        /// Posição do literal no texto analisado pelo parser.
        literal: Span,
        /// Valor pedido na consulta original.
        requested: u64,
        /// Teto de linhas que o substitui.
        limit: u64,
    },
}

impl LimitEdit {
    /// Teto de linhas que a edição impõe.
    pub fn limit(self) -> u64 {
        match self {
            Self::Append { limit } | Self::Replace { limit, .. } => limit,
        }
    }

    /// Aviso em pt-BR que descreve a edição para o usuário ou agente.
    pub fn warning(self) -> String {
        match self {
            Self::Append { limit } => {
                format!("`LIMIT {limit}` aplicado automaticamente pela política de segurança.")
            }
            Self::Replace {
                requested, limit, ..
            } => format!(
                "`LIMIT {requested}` reduzido automaticamente para {limit} pela política da conexão."
            ),
        }
    }
}

/// Devolve o corpo do statement sem `;` nem comentários finais, com a edição aplicada.
pub fn build_effective_sql(sql: &str, edit: Option<LimitEdit>) -> Result<String> {
    let body_end = end_of_statement_body(sql)?;
    let body = &sql[..body_end];

    let Some(edit) = edit else {
        return Ok(body.to_string());
    };

    match edit {
        LimitEdit::Append { limit } => Ok(format!("{body} LIMIT {limit}")),
        LimitEdit::Replace { literal, limit, .. } => {
            let start = byte_offset(body, literal.start)?;
            let end = byte_offset(body, literal.end)?;
            Ok(format!("{}{limit}{}", &body[..start], &body[end..]))
        }
    }
}

fn end_of_statement_body(sql: &str) -> Result<usize> {
    let dialect = MySqlDialect {};
    let tokens = Tokenizer::new(&dialect, sql)
        .tokenize_with_location()
        .map_err(|err| DbgateError::SqlSyntaxError {
            details: err.to_string(),
        })?;

    let mut body_end = None;
    for token in &tokens {
        if let Token::Whitespace(_) | Token::SemiColon | Token::EOF = token.token {
            continue;
        }
        body_end = Some(token.span.end);
    }

    let Some(location) = body_end else {
        return Err(DbgateError::invalid_input(
            "A consulta SQL está vazia.",
            Option::<String>::None,
        ));
    };
    byte_offset(sql, location)
}

/// Converte linha/coluna do tokenizer (contadas em caracteres) em deslocamento de bytes.
fn byte_offset(sql: &str, target: Location) -> Result<usize> {
    let mut line = 1;
    let mut column = 1;
    for (offset, ch) in sql.char_indices() {
        if line == target.line && column == target.column {
            return Ok(offset);
        }
        if ch == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }

    if line == target.line && column == target.column {
        return Ok(sql.len());
    }
    Err(DbgateError::BlockedUnsafeRewrite)
}
