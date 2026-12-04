//! Mascaramento de literais em SQL de terceiros (processlist, travas): o texto de outra
//! sessão pode carregar senhas e documentos dentro de strings, números e comentários.
//!
//! A varredura é léxica e erra para o lado seguro: SQL truncado pelo servidor, modos como
//! `NO_BACKSLASH_ESCAPES` ou delimitadores sem par escondem mais texto, nunca menos.

/// Troca cada literal de texto ou número por `?`, remove comentários e preserva identificadores.
pub fn mask_literals(sql: &str) -> String {
    let chars: Vec<char> = sql.chars().collect();
    let mut masked = String::with_capacity(sql.len());
    let mut idx = 0;
    while idx < chars.len() {
        let current = chars[idx];
        if let Some(end) = end_of_comment(&chars, idx) {
            masked.push(' ');
            idx = end;
            continue;
        }
        if current == '\'' || current == '"' {
            masked.push('?');
            idx = end_of_quoted(&chars, idx);
            continue;
        }
        if current == '`' {
            let Some(end) = end_of_quoted_identifier(&chars, idx) else {
                masked.push('?');
                break;
            };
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

/// `/* */` (inclusive `/*!` e `/*+`), `#` e `-- ` seguido de espaço: a regra do MySQL, em que
/// `1--1` é subtração e não comentário. Comentário sem fechamento consome o resto.
fn end_of_comment(chars: &[char], start: usize) -> Option<usize> {
    let next = chars.get(start + 1).copied();
    match (chars[start], next) {
        ('/', Some('*')) => {
            let mut idx = start + 2;
            while idx + 1 < chars.len() {
                if chars[idx] == '*' && chars[idx + 1] == '/' {
                    return Some(idx + 2);
                }
                idx += 1;
            }
            Some(chars.len())
        }
        ('#', _) => Some(end_of_line(chars, start)),
        ('-', Some('-')) => {
            let opens_comment = match chars.get(start + 2) {
                Some(after) => after.is_whitespace() || after.is_control(),
                None => true,
            };
            opens_comment.then(|| end_of_line(chars, start))
        }
        _ => None,
    }
}

fn end_of_line(chars: &[char], start: usize) -> usize {
    let mut idx = start;
    while idx < chars.len() && chars[idx] != '\n' {
        idx += 1;
    }
    idx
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

/// `None` para crase sem par: o resto do texto pode ser qualquer coisa e vira `?`.
fn end_of_quoted_identifier(chars: &[char], start: usize) -> Option<usize> {
    let mut idx = start + 1;
    while idx < chars.len() {
        if chars[idx] == '`' {
            let is_doubled = chars.get(idx + 1) == Some(&'`');
            if !is_doubled {
                return Some(idx + 1);
            }
            idx += 2;
            continue;
        }
        idx += 1;
    }
    None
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
