//! Detectores de valores sensíveis que devolvem os trechos (em bytes) encontrados no texto.

use std::ops::Range;

use crate::core::model::ValuePattern;

/// Trechos do texto que casam com o padrão, em ordem e sem sobreposição.
pub fn find_spans(pattern: ValuePattern, text: &str) -> Vec<Range<usize>> {
    match pattern {
        ValuePattern::Jwt => find_jwts(text),
        ValuePattern::PemPrivateKey => find_pem_private_keys(text),
        ValuePattern::CardNumber => find_card_numbers(text),
    }
}

/// Header e payload de um JWT são objetos JSON em base64url, e `{"` vira sempre `eyJ`.
fn find_jwts(text: &str) -> Vec<Range<usize>> {
    const JSON_OBJECT_PREFIX: &str = "eyJ";
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut search_from = 0;

    while let Some(found) = text[search_from..].find(JSON_OBJECT_PREFIX) {
        let start = search_from + found;
        let mut end = start;
        while end < bytes.len() && is_jwt_byte(bytes[end]) {
            end += 1;
        }
        while end > start && bytes[end - 1] == b'.' {
            end -= 1;
        }

        let starts_token = start == 0 || !is_jwt_byte(bytes[start - 1]);
        if starts_token && is_jwt_shape(&text[start..end], JSON_OBJECT_PREFIX) {
            spans.push(start..end);
        }
        search_from = end.max(start + JSON_OBJECT_PREFIX.len());
    }
    spans
}

fn is_jwt_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.'
}

fn is_jwt_shape(token: &str, json_object_prefix: &str) -> bool {
    let mut parts = token.split('.');
    let Some(header) = parts.next() else {
        return false;
    };
    let Some(payload) = parts.next() else {
        return false;
    };
    header.starts_with(json_object_prefix) && payload.starts_with(json_object_prefix)
}

/// Só chaves privadas (inclusive `PGP PRIVATE KEY BLOCK`): certificados e chaves públicas
/// em PEM não são segredo.
fn find_pem_private_keys(text: &str) -> Vec<Range<usize>> {
    const BEGIN: &str = "-----BEGIN ";
    const DASHES: &str = "-----";
    const PRIVATE_KEY_LABEL: &str = "PRIVATE KEY";
    let mut spans = Vec::new();
    let mut search_from = 0;

    while let Some(found) = text[search_from..].find(BEGIN) {
        let start = search_from + found;
        let label_start = start + BEGIN.len();
        let Some(label_len) = text[label_start..].find(DASHES) else {
            break;
        };
        let label = &text[label_start..label_start + label_len];
        let header_end = label_start + label_len + DASHES.len();
        if !label.contains(PRIVATE_KEY_LABEL) {
            search_from = header_end;
            continue;
        }

        let footer = format!("-----END {label}-----");
        let end = match text[header_end..].find(&footer) {
            Some(offset) => header_end + offset + footer.len(),
            None => text.len(),
        };
        spans.push(start..end);
        search_from = end;
    }
    spans
}

fn find_card_numbers(text: &str) -> Vec<Range<usize>> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut idx = 0;

    while idx < bytes.len() {
        if !bytes[idx].is_ascii_digit() {
            idx += 1;
            continue;
        }
        let (end, digits) = scan_digit_group(bytes, idx);
        let starts_word = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let ends_word = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if starts_word && ends_word && is_card_number(&digits) {
            spans.push(idx..end);
        }
        idx = end;
    }
    spans
}

/// Cartões costumam vir em blocos separados por um espaço ou hífen (`4111 1111 1111 1111`).
fn scan_digit_group(bytes: &[u8], start: usize) -> (usize, Vec<u8>) {
    let mut digits = Vec::new();
    let mut idx = start;
    while idx < bytes.len() {
        let byte = bytes[idx];
        if byte.is_ascii_digit() {
            digits.push(byte - b'0');
            idx += 1;
            continue;
        }
        let is_separator = byte == b' ' || byte == b'-';
        let next_is_digit = idx + 1 < bytes.len() && bytes[idx + 1].is_ascii_digit();
        if !(is_separator && next_is_digit) {
            break;
        }
        idx += 1;
    }
    (idx, digits)
}

/// Bandeiras começam de 2 a 6; o filtro e o Luhn cortam a maioria dos IDs numéricos longos.
fn is_card_number(digits: &[u8]) -> bool {
    const MIN_DIGITS: usize = 13;
    const MAX_DIGITS: usize = 19;
    const FIRST_ISSUER_DIGIT: u8 = 2;
    const LAST_ISSUER_DIGIT: u8 = 6;

    if digits.len() < MIN_DIGITS || digits.len() > MAX_DIGITS {
        return false;
    }
    if digits[0] < FIRST_ISSUER_DIGIT || digits[0] > LAST_ISSUER_DIGIT {
        return false;
    }
    passes_luhn(digits)
}

fn passes_luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (position, digit) in digits.iter().rev().enumerate() {
        let mut value = u32::from(*digit);
        if position % 2 == 1 {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
    }
    sum.is_multiple_of(10)
}
