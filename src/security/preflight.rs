//! Leitura do `EXPLAIN FORMAT=JSON` (formato 1 do MySQL 5.7/8.0) para estimar as linhas que
//! a consulta examina antes de ela rodar.
//!
//! A estimativa é do otimizador e erra para os dois lados; o objetivo é barrar o que é
//! claramente caro (varredura de tabela grande, produto cartesiano), não medir com precisão.

use serde_json::{Map, Value};

use crate::core::error::{DbgateError, Result};
use crate::core::model::PreflightAction;

/// Estimativa do plano e os alertas que ele rende.
#[derive(Debug, Clone, PartialEq)]
pub struct PlanReport {
    /// Linhas examinadas estimadas, já com o desconto do `LIMIT` quando o plano para cedo.
    pub examined_rows: u64,
    /// Alertas de custo em pt-BR.
    pub warnings: Vec<String>,
    /// Tabelas que mais pesam na estimativa, da maior para a menor.
    pub hotspots: Vec<(String, u64)>,
}

/// Estima o plano; `None` quando o JSON não segue o formato 1 (`query_block` na raiz).
pub fn analyze_plan(plan: &Value, row_cap: Option<u64>) -> Option<PlanReport> {
    let block = plan.get("query_block")?.as_object()?;
    let mut walk = PlanWalk::default();
    walk.visit_object(block, 1.0, 1.0);

    let full = walk.total;
    let estimate = match (row_cap, output_rows(block)) {
        (Some(cap), Some(produced)) if !walk.reads_everything && produced > cap as f64 => {
            full * (cap as f64 / produced)
        }
        _ => full,
    };

    let mut tables = walk.tables;
    tables.sort_by(|left, right| right.1.total_cmp(&left.1));
    let mut hotspots = Vec::with_capacity(tables.len());
    for (name, rows) in tables {
        hotspots.push((name, to_rows(rows)));
    }
    Some(PlanReport {
        examined_rows: to_rows(estimate),
        warnings: walk.warnings,
        hotspots,
    })
}

/// Aplica a ação da conexão: bloqueia acima do teto em `Block`, alerta em `Warn`.
pub fn judge(
    report: PlanReport,
    action: PreflightAction,
    max_examined_rows: u64,
) -> Result<Vec<String>> {
    let mut warnings = report.warnings;
    if report.examined_rows <= max_examined_rows {
        return Ok(warnings);
    }
    match action {
        PreflightAction::Block => Err(DbgateError::BlockedExpensiveQuery {
            estimated_rows: report.examined_rows,
            max_rows: max_examined_rows,
            details: describe_hotspots(&report.hotspots),
        }),
        PreflightAction::Warn | PreflightAction::Skip => {
            warnings.push(format!(
                "Preflight: o plano estima ~{} linhas examinadas, acima do teto de {max_examined_rows} da conexão ({}).",
                report.examined_rows,
                describe_hotspots(&report.hotspots)
            ));
            Ok(warnings)
        }
    }
}

fn describe_hotspots(hotspots: &[(String, u64)]) -> String {
    const HOTSPOTS_IN_ERROR: usize = 3;
    let mut parts = Vec::new();
    for (name, rows) in hotspots.iter().take(HOTSPOTS_IN_ERROR) {
        parts.push(format!("`{name}` ~{rows}"));
    }
    if parts.is_empty() {
        return "sem tabela identificada no plano".to_string();
    }
    parts.join(", ")
}

#[derive(Default)]
struct PlanWalk {
    total: f64,
    /// Alguma etapa lê tudo antes de devolver a primeira linha (ordenação, agrupamento,
    /// tabela temporária, buffer de junção): aí o `LIMIT` não encurta a leitura.
    reads_everything: bool,
    warnings: Vec<String>,
    tables: Vec<(String, f64)>,
}

impl PlanWalk {
    /// `multiplier`: quantas vezes o bloco roda; `outer_rows`: linhas do escopo de fora,
    /// que uma subconsulta dependente repete.
    fn visit_object(&mut self, node: &Map<String, Value>, multiplier: f64, outer_rows: f64) {
        if is_dependent_subquery(node)
            && let Some(Value::Object(block)) = node.get("query_block")
        {
            self.visit_object(block, multiplier * outer_rows, 1.0);
            return;
        }
        if stops_streaming(node) {
            self.reads_everything = true;
        }
        if let Some(Value::Array(steps)) = node.get("nested_loop") {
            self.join(steps, multiplier);
        }
        if let Some(Value::Object(table)) = node.get("table") {
            self.table(table, 1.0, false, multiplier);
        }
        for (key, value) in node {
            if key == "nested_loop" || key == "table" {
                continue;
            }
            self.visit_value(value, multiplier, outer_rows);
        }
    }

    fn visit_value(&mut self, value: &Value, multiplier: f64, outer_rows: f64) {
        match value {
            Value::Object(map) => self.visit_object(map, multiplier, outer_rows),
            Value::Array(items) => {
                for item in items {
                    self.visit_value(item, multiplier, outer_rows);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }

    fn join(&mut self, steps: &[Value], multiplier: f64) {
        let mut prefix = 1.0;
        for (position, step) in steps.iter().enumerate() {
            let Some(Value::Object(table)) = step.get("table") else {
                self.visit_value(step, multiplier, prefix);
                continue;
            };
            prefix = self.table(table, prefix, position > 0, multiplier);
        }
    }

    /// Soma as linhas examinadas da tabela e devolve as produzidas, o prefixo da próxima.
    fn table(
        &mut self,
        table: &Map<String, Value>,
        prefix: f64,
        joined: bool,
        multiplier: f64,
    ) -> f64 {
        /// Varredura completa a partir deste tamanho ganha alerta mesmo dentro do teto.
        const LARGE_SCAN_ROWS: f64 = 10_000.0;
        let per_scan = number(table, "rows_examined_per_scan")
            .or_else(|| number(table, "rows"))
            .unwrap_or(0.0);
        let produced = number(table, "rows_produced_per_join").unwrap_or(per_scan);
        let buffered = table.contains_key("using_join_buffer");
        if stops_streaming(table) {
            self.reads_everything = true;
        }
        // Com buffer de junção a tabela é lida uma vez; sem ele, uma vez por linha do prefixo.
        let mut examined = if buffered {
            per_scan
        } else {
            prefix * per_scan
        };

        let name = text(table, "table_name").unwrap_or("?").to_string();
        let access = Access::parse(text(table, "access_type").unwrap_or_default());
        if access == Access::FullTable && per_scan >= LARGE_SCAN_ROWS {
            self.warnings.push(format!(
                "Preflight: leitura completa (full table scan) em `{name}` (~{} linhas): considere um índice no filtro.",
                to_rows(per_scan)
            ));
        }
        if joined && is_cartesian(table, access) {
            // As combinações geradas custam como linhas lidas, mesmo com a tabela no buffer.
            examined += produced;
            self.warnings.push(format!(
                "Preflight: junção sem condição com `{name}` (produto cartesiano, ~{} linhas).",
                to_rows(produced)
            ));
        }

        let weighted = examined * multiplier;
        self.total += weighted;
        self.tables.push((name, weighted));
        // Subconsultas presas à tabela: a dependente roda uma vez por linha examinada.
        for value in table.values() {
            self.visit_value(value, multiplier, examined.max(1.0));
        }
        produced
    }
}

fn is_dependent_subquery(node: &Map<String, Value>) -> bool {
    node.get("dependent") == Some(&Value::Bool(true)) && node.contains_key("query_block")
}

fn stops_streaming(node: &Map<String, Value>) -> bool {
    const BLOCKING_STEPS: [&str; 6] = [
        "grouping_operation",
        "duplicates_removal",
        "windowing",
        "union_result",
        "materialized_from_subquery",
        "using_join_buffer",
    ];
    for key in BLOCKING_STEPS {
        if node.contains_key(key) {
            return true;
        }
    }
    let flag = |key: &str| node.get(key) == Some(&Value::Bool(true));
    flag("using_filesort") || flag("using_temporary_table")
}

/// `access_type` do plano, reduzido ao que o preflight distingue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    /// `ALL`: lê a tabela inteira.
    FullTable,
    /// `index`: lê o índice inteiro.
    FullIndex,
    /// Busca por chave, intervalo ou constante (`ref`, `range`, `const`...).
    Lookup,
}

impl Access {
    fn parse(access_type: &str) -> Self {
        match access_type {
            "ALL" => Self::FullTable,
            "index" => Self::FullIndex,
            _ => Self::Lookup,
        }
    }
}

fn is_cartesian(table: &Map<String, Value>, access: Access) -> bool {
    let scans_everything = match access {
        Access::FullTable | Access::FullIndex => true,
        Access::Lookup => false,
    };
    scans_everything && !table.contains_key("attached_condition") && !table.contains_key("ref")
}

/// Linhas que saem do acesso de fora: a última tabela da junção do bloco principal, por
/// dentro de ordenação ou agrupamento.
fn output_rows(block: &Map<String, Value>) -> Option<f64> {
    const WRAPPERS: [&str; 4] = [
        "ordering_operation",
        "grouping_operation",
        "duplicates_removal",
        "windowing",
    ];
    let mut node = block;
    loop {
        if let Some(Value::Object(table)) = node.get("table") {
            return number(table, "rows_produced_per_join");
        }
        if let Some(Value::Array(steps)) = node.get("nested_loop") {
            let last = steps.last()?.get("table")?.as_object()?;
            return number(last, "rows_produced_per_join");
        }
        let mut inner = None;
        for key in WRAPPERS {
            if let Some(Value::Object(wrapped)) = node.get(key) {
                inner = Some(wrapped);
                break;
            }
        }
        node = inner?;
    }
}

/// O MySQL escreve contagens como número e porcentagens como texto (`"filtered": "100.00"`).
fn number(map: &Map<String, Value>, key: &str) -> Option<f64> {
    match map.get(key)? {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.parse().ok(),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
    }
}

fn text<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)?.as_str()
}

/// O cast de `f64` para `u64` satura e leva `NaN` a zero.
fn to_rows(value: f64) -> u64 {
    value.round() as u64
}
