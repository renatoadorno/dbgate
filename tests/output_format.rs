use dbgate::core::model::{OutputFormat, RedactionAction};
use dbgate::output::format::{ColorChoice, render};
use dbgate::output::redaction::{RedactedColumn, RedactionReason};
use dbgate::output::{ColumnSchema, ResultEnvelope};
use serde_json::{Value, json};

const RESULT_ID: &str = "3f2c1a9e-8b7d-4c6e-9f10-2a3b4c5d6e7f";

fn column(name: &str) -> ColumnSchema {
    ColumnSchema {
        name: name.to_string(),
        type_name: "VARCHAR".to_string(),
    }
}

fn envelope(columns: &[&str], rows: Vec<Vec<Value>>) -> ResultEnvelope {
    let mut schemas = Vec::new();
    for name in columns {
        schemas.push(column(name));
    }
    ResultEnvelope {
        connection: "dev".to_string(),
        columns: schemas,
        returned_rows: rows.len(),
        total_rows: rows.len(),
        rows,
        truncated: false,
        next_offset: None,
        result_id: None,
        truncated_cells: 0,
        execution_ms: 7,
        limit_applied: None,
        redacted_columns: Vec::new(),
        warnings: Vec::new(),
    }
}

fn truncated_envelope() -> ResultEnvelope {
    ResultEnvelope {
        total_rows: 30,
        truncated: true,
        next_offset: Some(25),
        result_id: Some(RESULT_ID.to_string()),
        truncated_cells: 2,
        redacted_columns: vec![
            RedactedColumn {
                column: "token".to_string(),
                action: RedactionAction::Redact,
                reason: RedactionReason::ColumnName,
            },
            RedactedColumn {
                column: "note".to_string(),
                action: RedactionAction::Mask,
                reason: RedactionReason::CardNumber,
            },
        ],
        warnings: vec!["LIMIT 200 aplicado automaticamente.".to_string()],
        ..envelope(
            &["id", "token", "note"],
            vec![vec![json!(1), json!("[REDACTED]"), json!("ok")]],
        )
    }
}

fn render_plain(envelope: &ResultEnvelope, format: OutputFormat) -> (String, Vec<String>) {
    let rendered = render(envelope, format, ColorChoice::Disabled).expect("renderização");
    (rendered.body, rendered.notices)
}

#[test]
fn compact_is_the_envelope_in_minified_json() {
    let envelope = truncated_envelope();

    let (body, notices) = render_plain(&envelope, OutputFormat::Compact);

    assert_eq!(
        body,
        serde_json::to_string(&envelope).expect("serializável")
    );
    assert!(notices.is_empty(), "metadados já vão no corpo");
}

#[test]
fn json_turns_rows_into_objects_with_unique_keys() {
    let envelope = ResultEnvelope {
        result_id: Some(RESULT_ID.to_string()),
        ..envelope(
            &["id", "id", "name"],
            vec![vec![json!(1), json!(2), json!("ana")]],
        )
    };

    let (body, notices) = render_plain(&envelope, OutputFormat::Json);

    let parsed: Value = serde_json::from_str(&body).expect("JSON válido");
    assert_eq!(
        parsed["rows"],
        json!([{ "id": 1, "id_2": 2, "name": "ana" }])
    );
    assert_eq!(parsed["result_id"], json!(RESULT_ID));
    assert_eq!(parsed["total_rows"], json!(1));
    assert!(body.contains('\n'), "json é indentado para leitura");
    assert!(notices.is_empty());
}

#[test]
fn jsonl_emits_one_object_per_line_and_moves_metadata_to_notices() {
    let envelope = truncated_envelope();

    let (body, notices) = render_plain(&envelope, OutputFormat::Jsonl);

    assert_eq!(
        body,
        "{\"id\":1,\"token\":\"[REDACTED]\",\"note\":\"ok\"}\n"
    );
    assert_eq!(
        notices,
        [
            "LIMIT 200 aplicado automaticamente.",
            "Valores protegidos: token (redact), note (mask, card_number).",
            "2 célula(s) encurtada(s) pelo limite de caracteres.",
            "Mostrando 1 de 30 linhas. Continue com: dbgate results read 3f2c1a9e-8b7d-4c6e-9f10-2a3b4c5d6e7f --offset 25",
        ]
    );
}

#[test]
fn csv_quotes_only_what_needs_quoting() {
    let envelope = envelope(
        &["id", "texto", "doc", "vazio"],
        vec![
            vec![json!(1), json!("a,b"), json!({ "k": "v" }), Value::Null],
            vec![
                json!(2.5),
                json!("diz \"oi\"\nlinha 2"),
                json!([1, 2]),
                json!(""),
            ],
        ],
    );

    let (body, _) = render_plain(&envelope, OutputFormat::Csv);

    assert_eq!(
        body,
        "id,texto,doc,vazio\n\
         1,\"a,b\",\"{\"\"k\"\":\"\"v\"\"}\",\n\
         2.5,\"diz \"\"oi\"\"\nlinha 2\",\"[1,2]\",\n"
    );
}

#[test]
fn tsv_escapes_separators_and_marks_null() {
    let envelope = envelope(
        &["a", "b"],
        vec![
            vec![json!("tab\taqui"), Value::Null],
            vec![json!("barra \\ e\nquebra"), json!("")],
        ],
    );

    let (body, _) = render_plain(&envelope, OutputFormat::Tsv);

    assert_eq!(body, "a\tb\ntab\\taqui\t\\N\nbarra \\\\ e\\nquebra\t\n");
}

#[test]
fn table_without_color_is_plain_text() {
    let long = "x".repeat(80);
    let envelope = envelope(
        &["id", "nome", "obs"],
        vec![
            vec![json!(1), json!("ana"), Value::Null],
            vec![json!(22), json!("duas\nlinhas"), json!(long)],
        ],
    );

    let (body, notices) = render_plain(&envelope, OutputFormat::Table);

    assert!(
        !body.contains('\u{1b}'),
        "sem cor fora do terminal: {body:?}"
    );
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines[0].trim_end(), "id | nome        | obs");
    assert!(lines[1].starts_with("---+-"));
    assert_eq!(lines[2].trim_end(), "1  | ana         | NULL");
    assert!(lines[3].starts_with("22 | duas linhas | "));
    assert!(lines[3].ends_with('…'));
    assert_eq!(
        lines[3].chars().count(),
        "22 | duas linhas | ".chars().count() + 60
    );
    assert_eq!(
        lines.last().copied(),
        Some("2 linha(s) em 7 ms | conexão: dev")
    );
    assert!(notices.is_empty());
}

#[test]
fn table_with_color_uses_ansi_styles() {
    let envelope = envelope(&["id"], vec![vec![json!(1)]]);

    let rendered =
        render(&envelope, OutputFormat::Table, ColorChoice::Enabled).expect("renderização");

    assert!(
        rendered.body.contains('\u{1b}'),
        "cabeçalho e rodapé coloridos no terminal"
    );
}

#[test]
fn table_reports_empty_result_and_truncation() {
    let (empty, _) = render_plain(&envelope(&["id"], Vec::new()), OutputFormat::Table);
    assert_eq!(empty, "Nenhum registro retornado (7 ms | conexão: dev).\n");

    let (body, notices) = render_plain(&truncated_envelope(), OutputFormat::Table);
    assert_eq!(
        body.lines().last(),
        Some("1 de 30 linha(s) em 7 ms | conexão: dev")
    );
    assert_eq!(notices.len(), 4);
}
