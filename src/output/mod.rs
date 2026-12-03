//! Motor de saída: redação, orçamento de contexto, formatos e cache de resultados.
//!
//! Tudo o que sai daqui passou pela redação: o cache em disco e as páginas lidas depois
//! só conhecem o [`SafeResult`], já protegido e com células encurtadas.

mod budget;
pub mod format;
mod patterns;
pub mod redaction;
pub mod spill;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::error::{DbgateError, Result};
use crate::core::model::{ColumnMeta, OutputPolicy, QueryResultSet};
use crate::output::budget::{Shrunk, rows_within_budget, serialized_len, shrink_cell};
use crate::output::redaction::{RedactedColumn, Redactor, SessionHasher};
use crate::output::spill::{ResultCache, ResultId};

/// Coluna como o agente a vê: só nome e tipo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnSchema {
    /// Nome ou alias da coluna no resultado.
    pub name: String,
    /// Tipo SQL reportado pelo servidor.
    #[serde(rename = "type")]
    pub type_name: String,
}

/// Teto de cada página entregue, gravado junto do resultado para as leituras por bloco.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct PageBudget {
    max_rows: usize,
    max_bytes: usize,
}

/// Resultado completo já redigido e encurtado: a única forma que vai a disco.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeResult {
    connection: String,
    columns: Vec<ColumnSchema>,
    rows: Vec<Vec<Value>>,
    truncated_cells: usize,
    execution_ms: u128,
    limit_applied: Option<u64>,
    redacted_columns: Vec<RedactedColumn>,
    warnings: Vec<String>,
    budget: PageBudget,
}

impl SafeResult {
    pub(crate) fn has_consistent_shape(&self) -> bool {
        for row in &self.rows {
            if row.len() != self.columns.len() {
                return false;
            }
        }
        true
    }
}

/// Resposta entregue ao agente ou à CLI, dentro do orçamento de linhas e bytes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResultEnvelope {
    /// Apelido da conexão consultada.
    pub connection: String,
    /// Esquema enxuto das colunas entregues.
    pub columns: Vec<ColumnSchema>,
    /// Linhas desta página, na ordem das colunas.
    pub rows: Vec<Vec<Value>>,
    /// Linhas do resultado completo.
    pub total_rows: usize,
    /// Linhas desta página.
    pub returned_rows: usize,
    /// Há linhas depois desta página.
    pub truncated: bool,
    /// Posição da próxima página, quando houver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    /// Id para ler o restante por blocos.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_id: Option<String>,
    /// Células encurtadas no resultado completo.
    #[serde(skip_serializing_if = "is_zero")]
    pub truncated_cells: usize,
    /// Tempo de execução da consulta em milissegundos.
    pub execution_ms: u128,
    /// `LIMIT` injetado ou ajustado pelo Query Guard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_applied: Option<u64>,
    /// Colunas que tiveram valores protegidos.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub redacted_columns: Vec<RedactedColumn>,
    /// Avisos da validação, da execução ou do motor de saída.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Pedido de leitura por blocos de um resultado em cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkRequest {
    /// Id devolvido pela consulta.
    pub result_id: String,
    /// Primeira linha da página.
    pub offset: usize,
    /// Linhas pedidas; o teto da política sempre vale.
    pub limit: Option<usize>,
    /// Colunas a projetar, sem diferenciar maiúsculas.
    pub columns: Option<Vec<String>>,
}

struct PageRequest<'a> {
    offset: usize,
    limit: usize,
    columns: &'a [usize],
    result_id: Option<ResultId>,
}

/// Pipeline único de saída de uma política.
pub struct OutputEngine<'a> {
    policy: &'a OutputPolicy,
    redactor: Redactor<'a>,
}

impl<'a> OutputEngine<'a> {
    /// Compila as regras de redação da política.
    pub fn new(policy: &'a OutputPolicy, hasher: &'a SessionHasher) -> Result<Self> {
        Ok(Self {
            policy,
            redactor: Redactor::new(policy, hasher)?,
        })
    }

    /// Protege o resultado e entrega a primeira página; o excedente vai ao cache.
    pub fn prepare(&self, result: QueryResultSet, cache: &ResultCache) -> Result<ResultEnvelope> {
        let safe = self.protect(result);
        let columns = all_columns(&safe);
        let page = page(
            &safe,
            PageRequest {
                offset: 0,
                limit: safe.budget.max_rows,
                columns: &columns,
                result_id: Some(ResultId::placeholder()),
            },
        )?;
        if !page.truncated {
            return Ok(ResultEnvelope {
                result_id: None,
                ..page
            });
        }
        let id = cache.store(&safe)?;
        Ok(ResultEnvelope {
            result_id: Some(id.to_string()),
            ..page
        })
    }

    fn protect(&self, result: QueryResultSet) -> SafeResult {
        let QueryResultSet {
            connection,
            columns,
            rows,
            row_count: _,
            execution_ms,
            executed_sql: _,
            limit_applied,
            warnings,
        } = result;
        let outcome = self.redactor.apply(&columns, rows);

        let mut truncated_cells = 0;
        let mut safe_rows = Vec::with_capacity(outcome.rows.len());
        for row in outcome.rows {
            let mut cells = Vec::with_capacity(row.len());
            for cell in row {
                match shrink_cell(cell, self.policy.max_cell_chars) {
                    Shrunk::Intact(value) => cells.push(value),
                    Shrunk::Cut(value) => {
                        truncated_cells += 1;
                        cells.push(value);
                    }
                }
            }
            safe_rows.push(cells);
        }

        SafeResult {
            connection,
            columns: column_schemas(columns),
            rows: safe_rows,
            truncated_cells,
            execution_ms,
            limit_applied,
            redacted_columns: outcome.redacted_columns,
            warnings,
            budget: PageBudget {
                max_rows: self.policy.max_inline_rows,
                max_bytes: self.policy.max_payload_bytes,
            },
        }
    }
}

/// Lê uma página de um resultado em cache, com projeção opcional de colunas.
pub fn read_chunk(cache: &ResultCache, request: &ChunkRequest) -> Result<ResultEnvelope> {
    let id = ResultId::parse(&request.result_id)?;
    if request.limit == Some(0) {
        return Err(DbgateError::invalid_input(
            "`limit` precisa ser maior que zero.",
            None::<String>,
        ));
    }
    let safe = cache.load(&id)?;
    let columns = match &request.columns {
        Some(names) => project_columns(&safe.columns, names)?,
        None => all_columns(&safe),
    };
    let limit = match request.limit {
        Some(limit) => limit.min(safe.budget.max_rows),
        None => safe.budget.max_rows,
    };
    page(
        &safe,
        PageRequest {
            offset: request.offset,
            limit,
            columns: &columns,
            result_id: Some(id),
        },
    )
}

fn column_schemas(columns: Vec<ColumnMeta>) -> Vec<ColumnSchema> {
    let mut schemas = Vec::with_capacity(columns.len());
    for column in columns {
        let ColumnMeta {
            name,
            type_name,
            origin: _,
        } = column;
        schemas.push(ColumnSchema { name, type_name });
    }
    schemas
}

fn all_columns(safe: &SafeResult) -> Vec<usize> {
    let mut indexes = Vec::with_capacity(safe.columns.len());
    for idx in 0..safe.columns.len() {
        indexes.push(idx);
    }
    indexes
}

/// Nome repetido no resultado (`a.id`, `b.id`) traz todas as colunas com esse nome.
fn project_columns(columns: &[ColumnSchema], names: &[String]) -> Result<Vec<usize>> {
    if names.is_empty() {
        return Err(DbgateError::invalid_input(
            "Informe ao menos uma coluna em `columns`.",
            None::<String>,
        ));
    }
    let mut indexes = Vec::new();
    for name in names {
        let before = indexes.len();
        for (idx, column) in columns.iter().enumerate() {
            if column.name.eq_ignore_ascii_case(name) && !indexes.contains(&idx) {
                indexes.push(idx);
            }
        }
        if indexes.len() == before {
            return Err(unknown_column(name, columns));
        }
    }
    Ok(indexes)
}

fn unknown_column(name: &str, columns: &[ColumnSchema]) -> DbgateError {
    let mut available = Vec::with_capacity(columns.len());
    for column in columns {
        available.push(column.name.as_str());
    }
    DbgateError::invalid_input(
        format!("Coluna \"{name}\" não existe no resultado."),
        Some(format!("Colunas disponíveis: {}.", available.join(", "))),
    )
}

/// O envelope sem linhas é medido com os maiores valores possíveis dos campos de
/// navegação, então trocar pelos valores reais nunca estoura o orçamento. O orçamento
/// limita as linhas: metadados (colunas, avisos, redação) sempre vão, mesmo que sozinhos
/// passem do teto, porque sem eles o agente não sabe o que ficou de fora.
fn page(safe: &SafeResult, request: PageRequest<'_>) -> Result<ResultEnvelope> {
    let total_rows = safe.rows.len();
    let start = request.offset.min(total_rows);
    let mut candidates = Vec::new();
    for row in safe.rows[start..].iter().take(request.limit) {
        let mut cells = Vec::with_capacity(request.columns.len());
        for idx in request.columns {
            cells.push(row[*idx].clone());
        }
        candidates.push(cells);
    }
    let mut columns = Vec::with_capacity(request.columns.len());
    for idx in request.columns {
        columns.push(safe.columns[*idx].clone());
    }

    let skeleton = ResultEnvelope {
        connection: safe.connection.clone(),
        columns,
        rows: Vec::new(),
        total_rows,
        returned_rows: candidates.len(),
        truncated: false,
        next_offset: Some(total_rows),
        result_id: request.result_id.map(|id| id.to_string()),
        truncated_cells: safe.truncated_cells,
        execution_ms: safe.execution_ms,
        limit_applied: safe.limit_applied,
        redacted_columns: safe.redacted_columns.clone(),
        warnings: safe.warnings.clone(),
    };
    let fitting = rows_within_budget(
        &candidates,
        serialized_len(&skeleton)?,
        safe.budget.max_bytes,
    )?;
    candidates.truncate(fitting);

    let next = start + fitting;
    let truncated = next < total_rows;
    let mut warnings = skeleton.warnings.clone();
    if fitting == 0 && truncated {
        warnings.push(format!(
            "A linha {start} sozinha passa do orçamento de {} bytes: leia o resultado com `columns` para projetar menos colunas.",
            safe.budget.max_bytes
        ));
    }
    Ok(ResultEnvelope {
        rows: candidates,
        returned_rows: fitting,
        truncated,
        next_offset: if truncated { Some(next) } else { None },
        warnings,
        ..skeleton
    })
}
