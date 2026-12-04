use dbgate::core::error::ErrorCode;
use dbgate::core::model::OutputPolicy;
use dbgate::modules::data::{ColumnSpec, build_json_schema, json_schema_within_budget};
use serde_json::json;

fn spec(name: &str, column_type: &str, data_type: &str) -> ColumnSpec {
    ColumnSpec {
        name: name.to_string(),
        column_type: column_type.to_string(),
        data_type: data_type.to_string(),
        nullable: false,
        server_generated: false,
        max_length: None,
        comment: String::new(),
    }
}

#[test]
fn tinyint_one_is_boolean_but_wider_tinyint_is_integer() {
    let schema = build_json_schema(
        "flags",
        &[
            spec("active", "tinyint(1)", "tinyint"),
            spec("level", "tinyint(4)", "tinyint"),
            spec("hits", "int unsigned", "int"),
        ],
    );

    assert_eq!(schema["properties"]["active"]["type"], json!("boolean"));
    assert_eq!(schema["properties"]["level"]["type"], json!("integer"));
    assert_eq!(schema["properties"]["hits"]["minimum"], json!(0));
    assert_eq!(
        schema["properties"]["active"]["x-mysql-type"],
        json!("tinyint(1)")
    );
}

#[test]
fn types_follow_how_dbgate_delivers_values() {
    let mut note = spec("note", "varchar(120)", "varchar");
    note.nullable = true;
    note.max_length = Some(120);
    note.comment = "observação".to_string();

    let schema = build_json_schema(
        "orders",
        &[
            spec("total", "decimal(10,2)", "decimal"),
            spec("created", "datetime", "datetime"),
            spec("synced", "timestamp", "timestamp"),
            spec("lasted", "time", "time"),
            spec("day", "date", "date"),
            spec("payload", "json", "json"),
            spec("raw", "blob", "blob"),
            note,
        ],
    );
    let props = &schema["properties"];

    assert_eq!(props["total"]["type"], json!("string"));
    assert_eq!(props["total"]["format"], json!("decimal"));
    assert!(
        props["created"].get("format").is_none(),
        "DATETIME sai sem fuso; `date-time` exige: {}",
        props["created"]
    );
    assert!(props["created"]["pattern"].is_string());
    assert_eq!(props["synced"]["format"], json!("date-time"));
    assert!(props["lasted"].get("format").is_none());
    assert_eq!(props["day"]["format"], json!("date"));
    assert!(
        props["payload"].get("type").is_none(),
        "JSON aceita qualquer valor"
    );
    assert_eq!(props["raw"]["type"], json!("string"));
    assert_eq!(props["note"]["type"], json!(["string", "null"]));
    assert_eq!(props["note"]["maxLength"], json!(120));
    assert_eq!(props["note"]["description"], json!("observação"));
}

#[test]
fn enum_values_keep_escaped_quotes() {
    let schema = build_json_schema(
        "t",
        &[spec("status", "enum('active','it''s','a,b')", "enum")],
    );
    assert_eq!(
        schema["properties"]["status"]["enum"],
        json!(["active", "it's", "a,b"])
    );
}

#[test]
fn every_row_brings_every_column_and_generated_ones_are_read_only() {
    let mut nullable = spec("nickname", "varchar(20)", "varchar");
    nullable.nullable = true;
    let mut generated = spec("id", "int", "int");
    generated.server_generated = true;

    let schema = build_json_schema(
        "t",
        &[generated, spec("email", "varchar(80)", "varchar"), nullable],
    );

    assert_eq!(schema["required"], json!(["id", "email", "nickname"]));
    assert_eq!(schema["properties"]["id"]["readOnly"], json!(true));
    assert!(schema["properties"]["email"].get("readOnly").is_none());
    assert_eq!(schema["additionalProperties"], json!(false));
    assert_eq!(schema["title"], json!("t"));
}

fn commented_columns(count: usize, comment_chars: usize) -> Vec<ColumnSpec> {
    let mut specs = Vec::with_capacity(count);
    for idx in 0..count {
        let mut column = spec(&format!("c{idx}"), "int", "int");
        column.comment = "x".repeat(comment_chars);
        specs.push(column);
    }
    specs
}

#[test]
fn long_comments_are_cut_to_the_cell_limit() {
    let output = OutputPolicy {
        max_cell_chars: 10,
        ..OutputPolicy::default()
    };

    let (schema, warnings) =
        json_schema_within_budget("t", commented_columns(1, 50), &output).expect("cabe");

    assert_eq!(
        schema["properties"]["c0"]["description"],
        json!(format!("{}…", "x".repeat(10)))
    );
    assert!(warnings.is_empty());
}

#[test]
fn oversized_schema_drops_descriptions_then_refuses() {
    let output = OutputPolicy {
        max_cell_chars: 1000,
        max_payload_bytes: 4000,
        ..OutputPolicy::default()
    };

    let (schema, warnings) = json_schema_within_budget("t", commented_columns(20, 500), &output)
        .expect("sem descrições");
    assert!(schema["properties"]["c0"].get("description").is_none());
    assert_eq!(warnings.len(), 1);

    let err = json_schema_within_budget("t", commented_columns(400, 0), &output)
        .expect_err("nem sem descrições cabe");
    assert_eq!(err.code(), ErrorCode::InvalidInput);
}
