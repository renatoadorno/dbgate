//! Texto de erro do MySQL que o dbgate repassa: só os códigos que citam o SQL ou o catálogo.

use dbgate::db::server_error::client_text;

#[test]
fn errors_that_only_cite_the_statement_keep_the_server_text() {
    assert_eq!(
        client_text(1054, Some("42S22"), "Unknown column 'nome' in 'field list'"),
        "1054 (42S22): Unknown column 'nome' in 'field list'"
    );
    assert_eq!(
        client_text(1146, None, "Table 'app.x' doesn't exist"),
        "1146: Table 'app.x' doesn't exist"
    );
}

#[test]
fn errors_that_can_repeat_row_values_hide_the_server_text() {
    for (number, sqlstate, message) in [
        (1105, "HY000", "XPATH syntax error: '~tok-ana-123'"),
        (
            1062,
            "23000",
            "Duplicate entry 'tok-ana-1231' for key 'group_key'",
        ),
        (
            1772,
            "HY000",
            "Malformed GTID set specification 'tok-ana-123'.",
        ),
        (
            1411,
            "HY000",
            "Incorrect string value: 'tok-ana-123' for function uuid_to_bin",
        ),
        (1525, "HY000", "Incorrect DATE value: 'tok-ana-123'"),
    ] {
        let text = client_text(number, Some(sqlstate), message);
        assert!(!text.contains("tok-ana"), "{number} vazou: {text}");
        assert!(
            text.starts_with(&format!("{number} ({sqlstate}): ")),
            "{number}: {text}"
        );
    }
}
