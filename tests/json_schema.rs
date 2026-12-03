use dbgate::modules::data::{ColumnSpec, build_json_schema};
use serde_json::json;

fn spec(name: &str, column_type: &str, data_type: &str) -> ColumnSpec {
    ColumnSpec {
        name: name.to_string(),
        column_type: column_type.to_string(),
        data_type: data_type.to_string(),
        nullable: false,
        has_default: false,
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
            spec("day", "date", "date"),
            spec("payload", "json", "json"),
            spec("raw", "blob", "blob"),
            note,
        ],
    );
    let props = &schema["properties"];

    assert_eq!(props["total"]["type"], json!("string"));
    assert_eq!(props["total"]["format"], json!("decimal"));
    assert_eq!(props["created"]["format"], json!("date-time"));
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
fn required_skips_nullable_defaulted_and_generated_columns() {
    let mut nullable = spec("nickname", "varchar(20)", "varchar");
    nullable.nullable = true;
    let mut defaulted = spec("status", "varchar(10)", "varchar");
    defaulted.has_default = true;
    let mut generated = spec("id", "int", "int");
    generated.server_generated = true;

    let schema = build_json_schema(
        "t",
        &[
            generated,
            spec("email", "varchar(80)", "varchar"),
            nullable,
            defaulted,
        ],
    );

    assert_eq!(schema["required"], json!(["email"]));
    assert_eq!(schema["additionalProperties"], json!(false));
    assert_eq!(schema["title"], json!("t"));
}
