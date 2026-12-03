//! Mascaramento de literais em SQL de terceiros (processlist, travas): o texto de outra
//! sessão pode carregar senhas e documentos dentro de strings e números.
//!
//! A varredura é léxica e erra para o lado seguro: SQL truncado pelo servidor, modos como
//! `NO_BACKSLASH_ESCAPES` ou aspas dentro de comentários escondem mais texto, nunca menos.

/// Troca cada literal de texto ou número por `?`, preservando identificadores.
pub fn mask_literals(sql: &str) -> String {
    let chars: Vec<char> = sql.chars().collect();
    let mut masked = String::with_capacity(sql.len());
    let mut idx = 0;
    while idx < chars.len() {
        let current = chars[idx];
        if current == '\'' || current == '"' {
            masked.push('?');
            idx = end_of_quoted(&chars, idx);
            continue;
        }
        if current == '`' {
            let end = end_of_quoted_identifier(&chars, idx);
            masked.extend(&chars[idx..end]);
            idx = end;
            continue;
        }
        if current.is_ascii_digit() && !follows_identifier(&chars, idx) {
            masked.push('?');
            idx = end_of_number(&chars, idx);
            continue;
        }
        masked.push(current);
        idx += 1;
    }
    masked
}

/// Literal sem fechamento consome o resto do texto.
fn end_of_quoted(chars: &[char], start: usize) -> usize {
    let quote = chars[start];
    let mut idx = start + 1;
    while idx < chars.len() {
        let current = chars[idx];
        if current == '\\' {
            idx += 2;
            continue;
        }
        if current == quote {
            let is_doubled = chars.get(idx + 1) == Some(&quote);
            if !is_doubled {
                return idx + 1;
            }
            idx += 2;
            continue;
        }
        idx += 1;
    }
    chars.len()
}

fn end_of_quoted_identifier(chars: &[char], start: usize) -> usize {
    let mut idx = start + 1;
    while idx < chars.len() {
        if chars[idx] == '`' {
            let is_doubled = chars.get(idx + 1) == Some(&'`');
            if !is_doubled {
                return idx + 1;
            }
            idx += 2;
            continue;
        }
        idx += 1;
    }
    chars.len()
}

/// Cobre decimais, expoentes e hexadecimais (`0x1F`) de uma vez.
fn end_of_number(chars: &[char], start: usize) -> usize {
    let mut idx = start;
    while idx < chars.len() && (chars[idx].is_ascii_alphanumeric() || chars[idx] == '.') {
        idx += 1;
    }
    idx
}

fn follows_identifier(chars: &[char], idx: usize) -> bool {
    let Some(previous) = idx.checked_sub(1).map(|prev| chars[prev]) else {
        return false;
    };
    previous.is_alphanumeric() || previous == '_' || previous == '$'
}
