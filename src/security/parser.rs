//! Parsing AST MySQL com bloqueio léxico de comentários executáveis e fallback semântico.

use sqlparser::ast::Statement;
use sqlparser::dialect::MySqlDialect;
use sqlparser::keywords::Keyword;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer};

use crate::core::error::{DbgateError, Result};

/// Valida tamanho, comentários perigosos e faz parsing de exatamente um statement MySQL.
pub fn parse_single_statement(sql: &str, max_query_bytes: usize) -> Result<Statement> {
    if sql.len() > max_query_bytes {
        return Err(DbgateError::BlockedQueryTooLarge {
            size_bytes: sql.len(),
            max_bytes: max_query_bytes,
        });
    }

    let sql = sql.trim();
    if sql.is_empty() {
        return Err(DbgateError::invalid_input(
            "A consulta SQL está vazia.",
            Some("Informe uma consulta `SELECT`, `SHOW`, `DESCRIBE` ou `EXPLAIN`."),
        ));
    }

    if contains_mysql_executable_comment(sql) {
        return Err(DbgateError::BlockedExecutableComment);
    }

    let dialect = MySqlDialect {};
    if contains_limit_all(&dialect, sql) {
        return Err(DbgateError::SqlSyntaxError {
            details: "o MySQL não aceita `LIMIT ALL`; informe a quantidade de linhas".to_string(),
        });
    }

    let mut statements = match Parser::parse_sql(&dialect, sql) {
        Ok(stmts) => stmts,
        Err(err) => {
            if let Some(block) = classify_unparsed_mysql_block(&dialect, sql) {
                return Err(block);
            }
            return Err(DbgateError::SqlSyntaxError {
                details: err.to_string(),
            });
        }
    };

    if statements.is_empty() {
        return Err(DbgateError::invalid_input(
            "Nenhum comando SQL executável foi encontrado na entrada.",
            Some("Remova comentários isolados e informe uma consulta válida."),
        ));
    }

    if statements.len() > 1 {
        return Err(DbgateError::BlockedMultipleStatements {
            count: statements.len(),
        });
    }

    Ok(statements.remove(0))
}

/// Detecta comentários executáveis MySQL (`/*! ... */`) e optimizer hints de sessão (`/*+ SET_VAR */`).
pub fn contains_mysql_executable_comment(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut idx = 0;

    while idx < bytes.len() {
        let byte = bytes[idx];
        if byte == b'\'' || byte == b'"' {
            idx = skip_quoted_string(bytes, idx, byte);
        } else if byte == b'`' {
            idx = skip_backtick_ident(bytes, idx);
        } else if byte == b'#' || is_double_dash(bytes, idx) {
            idx = skip_line_comment(bytes, idx);
        } else if is_block_comment_start(bytes, idx) {
            let (next_idx, dangerous) = scan_block_comment(sql, bytes, idx);
            if dangerous {
                return true;
            }
            idx = next_idx;
        } else {
            idx += 1;
        }
    }

    false
}

/// O `sqlparser` aceita `LIMIT ALL` sem registrar cláusula, e a injeção viraria `LIMIT ALL LIMIT n`.
fn contains_limit_all(dialect: &MySqlDialect, sql: &str) -> bool {
    let Ok(tokens) = Tokenizer::new(dialect, sql).tokenize() else {
        return false;
    };

    let mut previous_was_limit = false;
    for token in &tokens {
        if let Token::Whitespace(_) = token {
            continue;
        }
        let Token::Word(word) = token else {
            previous_was_limit = false;
            continue;
        };
        let is_keyword = word.quote_style.is_none();
        if previous_was_limit && is_keyword && word.keyword == Keyword::ALL {
            return true;
        }
        previous_was_limit = is_keyword && word.keyword == Keyword::LIMIT;
    }
    false
}

/// No MySQL, `--` só abre comentário quando seguido de espaço ou caractere de controle:
/// `1--1` é a expressão `1 - -1`, e o que vem depois dela ainda é SQL.
fn is_double_dash(bytes: &[u8], idx: usize) -> bool {
    if bytes[idx] != b'-' || idx + 1 >= bytes.len() || bytes[idx + 1] != b'-' {
        return false;
    }
    let Some(&next) = bytes.get(idx + 2) else {
        return true;
    };
    next.is_ascii_whitespace() || next.is_ascii_control()
}

fn is_block_comment_start(bytes: &[u8], idx: usize) -> bool {
    bytes[idx] == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'*'
}

fn skip_quoted_string(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut idx = start + 1;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
            idx += 2;
        } else if bytes[idx] == quote {
            if idx + 1 < bytes.len() && bytes[idx + 1] == quote {
                idx += 2;
            } else {
                return idx + 1;
            }
        } else {
            idx += 1;
        }
    }
    bytes.len()
}

fn skip_backtick_ident(bytes: &[u8], start: usize) -> usize {
    let mut idx = start + 1;
    while idx < bytes.len() {
        if bytes[idx] == b'`' {
            if idx + 1 < bytes.len() && bytes[idx + 1] == b'`' {
                idx += 2;
            } else {
                return idx + 1;
            }
        } else {
            idx += 1;
        }
    }
    bytes.len()
}

fn skip_line_comment(bytes: &[u8], start: usize) -> usize {
    let mut idx = start + 1;
    while idx < bytes.len() && bytes[idx] != b'\n' {
        idx += 1;
    }
    idx
}

fn scan_block_comment(sql: &str, bytes: &[u8], start: usize) -> (usize, bool) {
    let body_start = start + 2;
    if body_start < bytes.len() && bytes[body_start] == b'!' {
        return (bytes.len(), true);
    }

    let mut idx = body_start;
    while idx + 1 < bytes.len() && !(bytes[idx] == b'*' && bytes[idx + 1] == b'/') {
        idx += 1;
    }

    let body_end = idx.min(bytes.len());
    let is_dangerous_hint = body_start < bytes.len()
        && bytes[body_start] == b'+'
        && contains_session_override_hint(&sql[body_start..body_end]);

    let next_idx = if idx + 1 < bytes.len() {
        idx + 2
    } else {
        bytes.len()
    };

    (next_idx, is_dangerous_hint)
}

fn contains_session_override_hint(hint_body: &str) -> bool {
    let upper = hint_body.to_ascii_uppercase();
    upper.contains("SET_VAR") || upper.contains("MAX_EXECUTION_TIME")
}

fn classify_unparsed_mysql_block(dialect: &MySqlDialect, sql: &str) -> Option<DbgateError> {
    let Ok(tokens) = Tokenizer::new(dialect, sql).tokenize() else {
        return None;
    };

    let words = collect_upper_words(&tokens);
    if words.is_empty() {
        return None;
    }

    if has_word_sequence(&words, &["LOCK", "IN", "SHARE", "MODE"]) {
        return Some(DbgateError::BlockedLockingRead);
    }

    if has_word_sequence(&words, &["INTO", "OUTFILE"])
        || has_word_sequence(&words, &["INTO", "DUMPFILE"])
    {
        return Some(DbgateError::BlockedFileExport);
    }

    if words[0] == "SHOW" {
        return classify_unparsed_show(&words);
    }

    classify_unparsed_leading_keyword(&words)
}

fn collect_upper_words(tokens: &[Token]) -> Vec<String> {
    let mut words = Vec::new();
    for token in tokens {
        if let Token::Word(word) = token {
            words.push(word.value.to_ascii_uppercase());
        }
    }
    words
}

fn has_word_sequence(words: &[String], target: &[&str]) -> bool {
    if target.is_empty() || words.len() < target.len() {
        return false;
    }
    let last_start = words.len() - target.len();
    for start in 0..=last_start {
        let mut all_match = true;
        for offset in 0..target.len() {
            if words[start + offset] != target[offset] {
                all_match = false;
                break;
            }
        }
        if all_match {
            return true;
        }
    }
    false
}

fn classify_unparsed_show(words: &[String]) -> Option<DbgateError> {
    for idx in 0..words.len() {
        let is_scope = words[idx] == "FROM" || words[idx] == "IN";
        if is_scope && idx + 1 < words.len() && words[idx + 1] == "MYSQL" {
            return Some(DbgateError::BlockedSensitiveSchema {
                schema: "mysql".to_string(),
            });
        }
    }

    let label = take_label(words);
    Some(DbgateError::BlockedStatementType { operation: label })
}

fn classify_unparsed_leading_keyword(words: &[String]) -> Option<DbgateError> {
    let label = take_label(words);
    match words[0].as_str() {
        "OPTIMIZE" | "REPAIR" | "REPLACE" => {
            Some(DbgateError::BlockedReadonlyMode { operation: label })
        }
        "HANDLER" | "RESET" | "PURGE" | "SHUTDOWN" | "LOAD" | "RENAME" | "DO" | "PREPARE"
        | "EXECUTE" | "DEALLOCATE" | "LOCK" | "UNLOCK" | "FLUSH" => {
            Some(DbgateError::BlockedStatementType { operation: label })
        }
        _ => None,
    }
}

fn take_label(words: &[String]) -> String {
    let mut parts = Vec::new();
    for (idx, word) in words.iter().enumerate() {
        if idx >= 2 {
            break;
        }
        parts.push(word.as_str());
    }
    parts.join(" ")
}
