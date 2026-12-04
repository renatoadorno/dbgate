//! Dados do banco: resumo de tamanho, contagem de registros e JSON Schema com amostra.

use serde_json::{Map, Value, json};

use crate::core::error::{DbgateError, Result};
use crate::core::model::{CellValue, OutputPolicy, QueryResultSet};
use crate::db::catalog::CatalogQuery;
use crate::modules::Session;
use crate::modules::rows::{TABLE_STATS_CACHE_WARNING, column_index, with_warning};

/// Total de tabelas, views, tamanho e linhas estimadas do banco da conexão.
pub async fn database_summary(session: &Session<'_>) -> Result<QueryResultSet> {
    const SUMMARY: &str = "SELECT DATABASE() AS database_name, \
         COUNT(IF(TABLE_TYPE = 'BASE TABLE', 1, NULL)) AS `tables`, \
         COUNT(IF(TABLE_TYPE = 'VIEW', 1, NULL)) AS views, \
         ROUND(SUM(DATA_LENGTH) / POW(1024, 2), 2) AS data_mb, \
         ROUND(SUM(INDEX_LENGTH) / POW(1024, 2), 2) AS index_mb, \
         ROUND(SUM(DATA_LENGTH + INDEX_LENGTH) / POW(1024, 2), 2) AS total_mb, \
         CAST(SUM(TABLE_ROWS) AS UNSIGNED) AS estimated_rows \
         FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()";

    let summary = session.catalog(&CatalogQuery::new(SUMMARY)).await?;
    let summary = with_warning(summary, TABLE_STATS_CACHE_WARNING);
    if !session.tables().hides_tables() {
        return Ok(summary);
    }
    Ok(with_warning(
        summary,
        "Os totais somam todas as tabelas do banco, inclusive as fora da política da conexão (só os números agregados aparecem).",
    ))
}

/// Contagem exata (`COUNT(*)` pelo Query Guard) ou estimada pelas estatísticas.
pub async fn count_records(
    session: &Session<'_>,
    table: &str,
    estimate: bool,
) -> Result<QueryResultSet> {
    const ESTIMATE: &str = "SELECT TABLE_ROWS AS estimated_total FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?";

    let name = session.resolve_table(table).await?;
    if !estimate {
        let sql = format!("SELECT COUNT(*) AS total FROM {}", name.quoted());
        return session.guarded(&sql, None).await;
    }
    let result = session
        .catalog(&CatalogQuery::new(ESTIMATE).bind_text(name.as_str()))
        .await?;
    let result = with_warning(
        result,
        "Estimativa das estatísticas do InnoDB: pode errar bastante em tabelas grandes ou recém-alteradas; views não têm estimativa.",
    );
    Ok(with_warning(result, TABLE_STATS_CACHE_WARNING))
}

/// Colunas lidas do catálogo para montar o JSON Schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnSpec {
    /// Nome da coluna.
    pub name: String,
    /// `COLUMN_TYPE` completo, como `tinyint(1)` ou `enum('a','b')`.
    pub column_type: String,
    /// `DATA_TYPE` sem parâmetros, como `tinyint`.
    pub data_type: String,
    /// Aceita `NULL`.
    pub nullable: bool,
    /// Valor preenchido pelo servidor (`auto_increment` ou coluna gerada).
    pub server_generated: bool,
    /// Tamanho máximo em caracteres, para textos.
    pub max_length: Option<u64>,
    /// Comentário da coluna.
    pub comment: String,
}

/// Schema da tabela e a amostra ainda bruta, antes do Output Engine.
pub struct JsonSchemaParts {
    /// Nome da tabela como o catálogo guarda.
    pub table: String,
    /// Documento JSON Schema (draft 2020-12).
    pub json_schema: Value,
    /// Avisos sobre o documento, como descrições cortadas pelo orçamento.
    pub warnings: Vec<String>,
    /// Linhas de exemplo lidas pelo Query Guard, quando pedidas.
    pub samples: Option<QueryResultSet>,
}

/// Monta o JSON Schema pelo `COLUMN_TYPE` e lê até `samples` linhas de exemplo.
pub async fn json_schema(
    session: &Session<'_>,
    table: &str,
    samples: u64,
) -> Result<JsonSchemaParts> {
    const COLUMNS: &str = "SELECT COLUMN_NAME AS column_name, COLUMN_TYPE AS column_type, \
         DATA_TYPE AS data_type, IS_NULLABLE AS nullable, EXTRA AS extra, \
         CHARACTER_MAXIMUM_LENGTH AS max_length, COLUMN_COMMENT AS comment \
         FROM information_schema.COLUMNS \
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION";

    let name = session.resolve_table(table).await?;
    let columns = session
        .catalog(&CatalogQuery::new(COLUMNS).bind_text(name.as_str()))
        .await?;
    let specs = column_specs(&columns);
    let (json_schema, warnings) =
        json_schema_within_budget(name.as_str(), specs, &session.config().output)?;

    let sample_rows = if samples == 0 {
        None
    } else {
        let sql = format!("SELECT * FROM {} LIMIT {samples}", name.quoted());
        Some(session.guarded(&sql, None).await?)
    };

    Ok(JsonSchemaParts {
        table: name.as_str().to_string(),
        json_schema,
        warnings,
        samples: sample_rows,
    })
}

/// O documento não passa pelo Output Engine: os comentários das colunas seguem o teto de
/// `max_cell_chars` e o todo, o de `max_payload_bytes`, como as linhas de um resultado.
pub fn json_schema_within_budget(
    table: &str,
    specs: Vec<ColumnSpec>,
    output: &OutputPolicy,
) -> Result<(Value, Vec<String>)> {
    let mut shortened = Vec::with_capacity(specs.len());
    for spec in specs {
        let comment = shorten(&spec.comment, output.max_cell_chars);
        shortened.push(ColumnSpec { comment, ..spec });
    }
    let schema = build_json_schema(table, &shortened);
    if serialized_len(&schema) <= output.max_payload_bytes {
        return Ok((schema, Vec::new()));
    }

    let mut bare = Vec::with_capacity(shortened.len());
    for spec in shortened {
        bare.push(ColumnSpec {
            comment: String::new(),
            ..spec
        });
    }
    let schema = build_json_schema(table, &bare);
    let size = serialized_len(&schema);
    if size <= output.max_payload_bytes {
        return Ok((
            schema,
            vec![format!(
                "Descrições das colunas omitidas: com elas o documento passaria de {} bytes (`max_payload_bytes`).",
                output.max_payload_bytes
            )],
        ));
    }
    Err(DbgateError::invalid_input(
        format!(
            "O JSON Schema de `{table}` tem {size} bytes e passa do orçamento de {} bytes (`max_payload_bytes`).",
            output.max_payload_bytes
        ),
        Some("Use `schema <tabela>` (tool `get_table_schema`), que pagina as colunas."),
    ))
}

fn shorten(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut cut: String = text.chars().take(max_chars).collect();
    cut.push('…');
    cut
}

fn serialized_len(value: &Value) -> usize {
    value.to_string().len()
}

fn column_specs(columns: &QueryResultSet) -> Vec<ColumnSpec> {
    let mut specs = Vec::with_capacity(columns.rows.len());
    for cells in &columns.rows {
        let row = CatalogRow { columns, cells };
        let extra = row.text("extra").to_ascii_lowercase();
        specs.push(ColumnSpec {
            name: row.text("column_name").to_string(),
            column_type: row.text("column_type").to_string(),
            data_type: row.text("data_type").to_string(),
            nullable: row.text("nullable").eq_ignore_ascii_case("YES"),
            server_generated: extra.contains("auto_increment") || extra.contains("generated"),
            max_length: match row.cell("max_length") {
                Some(CellValue::Int(value)) => u64::try_from(*value).ok(),
                Some(CellValue::Uint(value)) => Some(*value),
                _ => None,
            },
            comment: row.text("comment").to_string(),
        });
    }
    specs
}

struct CatalogRow<'a> {
    columns: &'a QueryResultSet,
    cells: &'a [CellValue],
}

impl CatalogRow<'_> {
    fn cell(&self, name: &str) -> Option<&CellValue> {
        self.cells.get(column_index(self.columns, name)?)
    }

    fn text(&self, name: &str) -> &str {
        match self.cell(name) {
            Some(CellValue::String(value)) => value,
            _ => "",
        }
    }
}

/// Documento JSON Schema que descreve as linhas como o dbgate as entrega: toda linha traz
/// todas as colunas (as nulas como `null`), por isso todas são obrigatórias.
pub fn build_json_schema(table: &str, columns: &[ColumnSpec]) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::with_capacity(columns.len());
    for column in columns {
        properties.insert(column.name.clone(), Value::Object(column_property(column)));
        required.push(Value::String(column.name.clone()));
    }
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": table,
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

/// `tinyint(1)` vira booleano pelo `COLUMN_TYPE`; `DATA_TYPE` sozinho diria inteiro.
fn column_property(column: &ColumnSpec) -> Map<String, Value> {
    let column_type = column.column_type.to_ascii_lowercase();
    let mut property = Map::new();
    let base_type = match column.data_type.to_ascii_lowercase().as_str() {
        "tinyint" if column_type.starts_with("tinyint(1)") => Some("boolean"),
        "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint" | "year" => {
            if column_type.contains("unsigned") {
                property.insert("minimum".to_string(), json!(0));
            }
            Some("integer")
        }
        "float" | "double" | "real" => Some("number"),
        "decimal" | "numeric" => {
            property.insert("format".to_string(), json!("decimal"));
            Some("string")
        }
        "date" => {
            property.insert("format".to_string(), json!("date"));
            Some("string")
        }
        // `format: time` e `date-time` exigem fuso (RFC 3339), que só o TIMESTAMP traz; TIME
        // ainda passa de 24 h e pode ser negativo.
        "time" => {
            property.insert(
                "pattern".to_string(),
                json!(r"^-?\d{2,3}:\d{2}:\d{2}(\.\d+)?$"),
            );
            Some("string")
        }
        "datetime" => {
            property.insert(
                "pattern".to_string(),
                json!(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$"),
            );
            Some("string")
        }
        "timestamp" => {
            property.insert("format".to_string(), json!("date-time"));
            Some("string")
        }
        "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" | "set" => {
            if let Some(max) = column.max_length {
                property.insert("maxLength".to_string(), json!(max));
            }
            Some("string")
        }
        "enum" => {
            property.insert("enum".to_string(), json!(enum_values(&column.column_type)));
            Some("string")
        }
        "json" => None,
        _ => {
            // Binários chegam ao agente como hex curto ou `<BLOB n KB>`, sempre texto.
            property.insert(
                "contentMediaType".to_string(),
                json!("application/octet-stream"),
            );
            Some("string")
        }
    };

    if let Some(base_type) = base_type {
        let type_value = if column.nullable {
            json!([base_type, "null"])
        } else {
            json!(base_type)
        };
        property.insert("type".to_string(), type_value);
    }
    property.insert("x-mysql-type".to_string(), json!(column.column_type));
    if column.server_generated {
        property.insert("readOnly".to_string(), json!(true));
    }
    if !column.comment.is_empty() {
        property.insert("description".to_string(), json!(column.comment));
    }
    property
}

/// Lê `enum('a','it''s')`: o catálogo dobra as aspas dentro dos valores.
fn enum_values(column_type: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut current = String::new();
    let mut inside = false;
    let mut chars = column_type.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\'' {
            if inside {
                current.push(ch);
            }
            continue;
        }
        if inside && chars.peek() == Some(&'\'') {
            current.push('\'');
            chars.next();
            continue;
        }
        if inside {
            values.push(std::mem::take(&mut current));
        }
        inside = !inside;
    }
    values
}
