//! Redação, máscara e hash de dados sensíveis antes de qualquer serialização ou cache.
//!
//! As regras olham o nome da coluna (e o nome original por trás de um alias direto) e o
//! conteúdo das células. Uma coluna protegida embrulhada numa expressão
//! (`CONCAT(password, '')`) chegaria sem nome de origem: o Query Guard recusa esse SQL antes
//! (`security::columns`).

use std::hash::{BuildHasher, RandomState};
use std::ops::Range;

use globset::{GlobBuilder, GlobMatcher};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::core::error::{DbgateError, Result};
use crate::core::model::{
    BytePreview, CellValue, ColumnMeta, OutputPolicy, RedactionAction, RedactionRule, ValuePattern,
    ValueRedactionRule,
};
use crate::output::patterns::find_spans;

const REDACTED: &str = "[REDACTED]";
const MASK: &str = "***";

/// Chave de hash sorteada por sessão: o mesmo valor gera o mesmo hash só dentro dela,
/// então o agente cruza registros sem conseguir testar candidatos offline.
#[derive(Debug, Default)]
pub struct SessionHasher {
    state: RandomState,
}

impl SessionHasher {
    /// Cria a chave da sessão a partir da aleatoriedade do sistema operacional.
    pub fn new() -> Self {
        Self::default()
    }

    fn digest(&self, text: &str) -> String {
        const VISIBLE_BITS: u32 = 48;
        let value = self.state.hash_one(text) >> (u64::BITS - VISIBLE_BITS);
        format!("h:{value:012x}")
    }
}

/// Motivo pelo qual a coluna teve valores protegidos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionReason {
    /// O nome (ou nome original) da coluna casou com uma regra.
    ColumnName,
    /// Uma chave de documento JSON casou com uma regra de coluna.
    JsonKey,
    /// Um token JWT apareceu no conteúdo.
    Jwt,
    /// Uma chave privada PEM apareceu no conteúdo.
    PemPrivateKey,
    /// Um número de cartão apareceu no conteúdo.
    CardNumber,
}

impl From<ValuePattern> for RedactionReason {
    fn from(pattern: ValuePattern) -> Self {
        match pattern {
            ValuePattern::Jwt => Self::Jwt,
            ValuePattern::PemPrivateKey => Self::PemPrivateKey,
            ValuePattern::CardNumber => Self::CardNumber,
        }
    }
}

/// Coluna que teve valores protegidos, informada ao agente no envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedColumn {
    /// Nome da coluna no resultado.
    pub column: String,
    /// Ação aplicada.
    pub action: RedactionAction,
    /// Regra que disparou a ação.
    pub reason: RedactionReason,
}

/// Linhas já protegidas e a lista de colunas afetadas.
#[derive(Debug, Clone)]
pub struct RedactionOutcome {
    /// Linhas com os valores sensíveis substituídos.
    pub rows: Vec<Vec<CellValue>>,
    /// Colunas afetadas, sem repetição de coluna e motivo.
    pub redacted_columns: Vec<RedactedColumn>,
}

struct ColumnRule {
    matcher: GlobMatcher,
    action: RedactionAction,
}

/// Regras de coluna compiladas: a redação mascara por elas, e o Query Guard as usa para
/// reconhecer colunas protegidas no SQL.
pub struct ColumnRules {
    rules: Vec<ColumnRule>,
}

impl ColumnRules {
    /// Compila os padrões glob, sem distinguir maiúsculas; padrão inválido é erro de entrada.
    pub fn compile(rules: &[RedactionRule]) -> Result<Self> {
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            let glob = GlobBuilder::new(&rule.column_pattern)
                .case_insensitive(true)
                .build()
                .map_err(|err| {
                    DbgateError::invalid_input(
                        format!(
                            "Padrão de redação inválido \"{}\": {err}",
                            rule.column_pattern
                        ),
                        Some("Use padrões glob como `*password*` ou `cpf`."),
                    )
                })?;
            compiled.push(ColumnRule {
                matcher: glob.compile_matcher(),
                action: rule.action,
            });
        }
        Ok(Self { rules: compiled })
    }

    /// Ação da primeira regra que casa com o nome.
    pub fn action_for(&self, name: &str) -> Option<RedactionAction> {
        for rule in &self.rules {
            if rule.matcher.is_match(name) {
                return Some(rule.action);
            }
        }
        None
    }

    /// Sem regras, nenhuma coluna é protegida.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

#[derive(Clone, Copy)]
struct Hit {
    reason: RedactionReason,
    action: RedactionAction,
}

/// Aplica as regras de redação de uma política de saída.
pub struct Redactor<'a> {
    column_rules: ColumnRules,
    value_rules: &'a [ValueRedactionRule],
    hasher: &'a SessionHasher,
}

impl<'a> Redactor<'a> {
    /// Compila as regras da política; padrão glob inválido é erro de entrada.
    pub fn new(policy: &'a OutputPolicy, hasher: &'a SessionHasher) -> Result<Self> {
        Ok(Self {
            column_rules: ColumnRules::compile(&policy.redaction_rules)?,
            value_rules: &policy.value_rules,
            hasher,
        })
    }

    /// Protege as linhas: regra de coluna vale para a coluna inteira; padrão de valor, para o trecho.
    pub fn apply(&self, columns: &[ColumnMeta], rows: Vec<Vec<CellValue>>) -> RedactionOutcome {
        let column_actions = self.column_actions(columns);
        let mut redacted_columns = Vec::new();
        for (column, action) in columns.iter().zip(&column_actions) {
            let Some(action) = action else {
                continue;
            };
            redacted_columns.push(RedactedColumn {
                column: column.name.clone(),
                action: *action,
                reason: RedactionReason::ColumnName,
            });
        }

        let mut redacted_rows = Vec::with_capacity(rows.len());
        for row in rows {
            let mut cells = Vec::with_capacity(row.len());
            for (idx, cell) in row.into_iter().enumerate() {
                let Some(Some(action)) = column_actions.get(idx) else {
                    let (cell, hits) = self.redact_values(cell);
                    record_hits(&mut redacted_columns, columns, idx, &hits);
                    cells.push(cell);
                    continue;
                };
                cells.push(self.redact_whole(cell, *action));
            }
            redacted_rows.push(cells);
        }

        RedactionOutcome {
            rows: redacted_rows,
            redacted_columns,
        }
    }

    /// O alias não basta: `SELECT password AS p` precisa casar pelo nome original.
    fn column_actions(&self, columns: &[ColumnMeta]) -> Vec<Option<RedactionAction>> {
        let mut actions = Vec::with_capacity(columns.len());
        for column in columns {
            let by_name = self.column_rule_for(&column.name);
            let by_origin = match &column.origin {
                Some(origin) => self.column_rule_for(origin),
                None => None,
            };
            actions.push(by_name.or(by_origin));
        }
        actions
    }

    fn column_rule_for(&self, name: &str) -> Option<RedactionAction> {
        self.column_rules.action_for(name)
    }

    fn redact_whole(&self, cell: CellValue, action: RedactionAction) -> CellValue {
        let text = match &cell {
            CellValue::Null => return cell,
            CellValue::Bytes(preview) => {
                return CellValue::String(self.redact_bytes(preview, action));
            }
            CellValue::Bool(_)
            | CellValue::Int(_)
            | CellValue::Uint(_)
            | CellValue::Float(_)
            | CellValue::Decimal(_)
            | CellValue::String(_)
            | CellValue::Json(_) => cell.to_string(),
        };
        CellValue::String(self.transform(&text, action))
    }

    /// A prévia guarda só o começo: o hash leva o tamanho para blobs de mesmo começo não
    /// colidirem, e a máscara não mostra byte nenhum.
    fn redact_bytes(&self, preview: &BytePreview, action: RedactionAction) -> String {
        match action {
            RedactionAction::Redact => REDACTED.to_string(),
            RedactionAction::Mask => MASK.to_string(),
            RedactionAction::Hash => self
                .hasher
                .digest(&format!("{}:{}", preview.byte_len, preview.preview_hex)),
        }
    }

    fn redact_values(&self, cell: CellValue) -> (CellValue, Vec<Hit>) {
        match cell {
            CellValue::String(text) => {
                let (text, hits) = self.redact_text(&text);
                (CellValue::String(text), hits)
            }
            CellValue::Json(value) => {
                let (value, hits) = self.redact_json(value);
                (CellValue::Json(value), hits)
            }
            CellValue::Int(_)
            | CellValue::Uint(_)
            | CellValue::Float(_)
            | CellValue::Decimal(_) => {
                let (text, hits) = self.redact_text(&cell.to_string());
                if hits.is_empty() {
                    (cell, hits)
                } else {
                    (CellValue::String(text), hits)
                }
            }
            CellValue::Bytes(preview) => {
                let (text, hits) = self.redact_text(&String::from_utf8_lossy(preview.head()));
                if hits.is_empty() {
                    (CellValue::Bytes(preview), hits)
                } else {
                    (CellValue::String(text), hits)
                }
            }
            CellValue::Null | CellValue::Bool(_) => (cell, Vec::new()),
        }
    }

    fn redact_text(&self, text: &str) -> (String, Vec<Hit>) {
        let mut current = text.to_string();
        let mut hits = Vec::new();
        for rule in self.value_rules {
            let spans = find_spans(rule.pattern, &current);
            if spans.is_empty() {
                continue;
            }
            current = self.replace_spans(&current, &spans, rule.action);
            hits.push(Hit {
                reason: RedactionReason::from(rule.pattern),
                action: rule.action,
            });
        }
        (current, hits)
    }

    /// Age só nas folhas e nas chaves do JSON para o documento continuar válido.
    fn redact_json(&self, value: Value) -> (Value, Vec<Hit>) {
        match value {
            Value::String(text) => {
                let (text, hits) = self.redact_text(&text);
                (Value::String(text), hits)
            }
            Value::Number(number) => {
                let (text, hits) = self.redact_text(&number.to_string());
                if hits.is_empty() {
                    (Value::Number(number), hits)
                } else {
                    (Value::String(text), hits)
                }
            }
            Value::Array(items) => {
                let mut redacted = Vec::with_capacity(items.len());
                let mut hits = Vec::new();
                for item in items {
                    let (item, item_hits) = self.redact_json(item);
                    redacted.push(item);
                    hits.extend(item_hits);
                }
                (Value::Array(redacted), hits)
            }
            Value::Object(entries) => self.redact_json_object(entries),
            Value::Null | Value::Bool(_) => (value, Vec::new()),
        }
    }

    /// `{"password": ...}` dentro de uma coluna de configuração recebe a regra de coluna,
    /// e a própria chave passa pelos padrões de valor (`JSON_OBJECTAGG(token, 1)`).
    fn redact_json_object(&self, entries: Map<String, Value>) -> (Value, Vec<Hit>) {
        let mut redacted = Map::with_capacity(entries.len());
        let mut hits = Vec::new();
        for (key, item) in entries {
            let item = match self.column_rule_for(&key) {
                Some(action) => {
                    hits.push(Hit {
                        reason: RedactionReason::JsonKey,
                        action,
                    });
                    self.redact_json_whole(item, action)
                }
                None => {
                    let (item, item_hits) = self.redact_json(item);
                    hits.extend(item_hits);
                    item
                }
            };
            let (key, key_hits) = self.redact_text(&key);
            hits.extend(key_hits);
            redacted.insert(key, item);
        }
        (Value::Object(redacted), hits)
    }

    fn redact_json_whole(&self, value: Value, action: RedactionAction) -> Value {
        let text = match &value {
            Value::Null => return value,
            Value::String(text) => text.clone(),
            Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
                value.to_string()
            }
        };
        Value::String(self.transform(&text, action))
    }

    fn replace_spans(&self, text: &str, spans: &[Range<usize>], action: RedactionAction) -> String {
        let mut replaced = String::with_capacity(text.len());
        let mut last = 0;
        for span in spans {
            replaced.push_str(&text[last..span.start]);
            replaced.push_str(&self.transform(&text[span.clone()], action));
            last = span.end;
        }
        replaced.push_str(&text[last..]);
        replaced
    }

    fn transform(&self, text: &str, action: RedactionAction) -> String {
        match action {
            RedactionAction::Redact => REDACTED.to_string(),
            RedactionAction::Mask => mask(text),
            RedactionAction::Hash => self.hasher.digest(text),
        }
    }
}

fn record_hits(
    redacted_columns: &mut Vec<RedactedColumn>,
    columns: &[ColumnMeta],
    idx: usize,
    hits: &[Hit],
) {
    let Some(column) = columns.get(idx) else {
        return;
    };
    for hit in hits {
        let entry = RedactedColumn {
            column: column.name.clone(),
            action: hit.action,
            reason: hit.reason,
        };
        if !redacted_columns.contains(&entry) {
            redacted_columns.push(entry);
        }
    }
}

/// Mostra só o domínio do e-mail ou os últimos caracteres; valor curto some inteiro.
fn mask(text: &str) -> String {
    const VISIBLE_TAIL: usize = 4;
    const MIN_CHARS_FOR_TAIL: usize = 8;

    if let Some(domain) = email_domain(text) {
        return format!("{MASK}@{domain}");
    }

    let chars: Vec<char> = text.chars().collect();
    if chars.len() < MIN_CHARS_FOR_TAIL {
        return MASK.to_string();
    }
    let mut masked = String::from(MASK);
    for ch in &chars[chars.len() - VISIBLE_TAIL..] {
        masked.push(*ch);
    }
    masked
}

/// Só valor com cara de e-mail mostra o domínio: `ab@segredo123` exporia o segredo.
fn email_domain(text: &str) -> Option<&str> {
    let (local, domain) = text.rsplit_once('@')?;
    if local.is_empty() || text.contains(char::is_whitespace) {
        return None;
    }
    let (name, tld) = domain.rsplit_once('.')?;
    if name.is_empty() || tld.is_empty() {
        return None;
    }
    Some(domain)
}
