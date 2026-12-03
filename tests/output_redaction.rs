use dbgate::core::error::ErrorCode;
use dbgate::core::model::{
    BytePreview, CellValue, ColumnMeta, OutputPolicy, RedactionAction, RedactionRule, ValuePattern,
};
use dbgate::output::redaction::{RedactedColumn, RedactionReason, Redactor, SessionHasher};

const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJhLWZha2U";

fn column(name: &str, origin: Option<&str>) -> ColumnMeta {
    ColumnMeta {
        name: name.to_string(),
        type_name: "VARCHAR".to_string(),
        origin: origin.map(str::to_string),
    }
}

fn text(value: &str) -> CellValue {
    CellValue::String(value.to_string())
}

fn policy_with(extra: &[(&str, RedactionAction)]) -> OutputPolicy {
    let mut policy = OutputPolicy::default();
    for (pattern, action) in extra {
        policy.redaction_rules.push(RedactionRule {
            column_pattern: pattern.to_string(),
            action: *action,
        });
    }
    policy
}

fn redacted(column: &str, action: RedactionAction, reason: RedactionReason) -> RedactedColumn {
    RedactedColumn {
        column: column.to_string(),
        action,
        reason,
    }
}

#[test]
fn column_rules_match_alias_and_original_column_name() {
    let hasher = SessionHasher::new();
    let policy = policy_with(&[("*email*", RedactionAction::Mask)]);
    let redactor = Redactor::new(&policy, &hasher).expect("regras padrão são válidas");
    let columns = [
        column("p", Some("password")),
        column("contato", Some("email")),
        column("API_KEY", None),
        column("note", None),
    ];
    let rows = vec![
        vec![
            text("s3cr3t"),
            text("ana@empresa.com"),
            text("k-123"),
            text("ok"),
        ],
        vec![
            CellValue::Null,
            CellValue::Null,
            CellValue::Null,
            CellValue::Null,
        ],
    ];

    let outcome = redactor.apply(&columns, rows);

    assert_eq!(
        outcome.rows[0],
        [
            text("[REDACTED]"),
            text("***@empresa.com"),
            text("[REDACTED]"),
            text("ok")
        ]
    );
    assert_eq!(
        outcome.rows[1],
        [
            CellValue::Null,
            CellValue::Null,
            CellValue::Null,
            CellValue::Null
        ],
        "NULL continua NULL: não há valor a proteger"
    );
    assert_eq!(
        outcome.redacted_columns,
        [
            redacted("p", RedactionAction::Redact, RedactionReason::ColumnName),
            redacted(
                "contato",
                RedactionAction::Mask,
                RedactionReason::ColumnName
            ),
            redacted(
                "API_KEY",
                RedactionAction::Redact,
                RedactionReason::ColumnName
            ),
        ]
    );
}

#[test]
fn value_patterns_catch_secrets_in_unprotected_columns() {
    let hasher = SessionHasher::new();
    let policy = OutputPolicy::default();
    let redactor = Redactor::new(&policy, &hasher).expect("regras válidas");
    let columns = [column("note", None)];
    let rows = vec![
        vec![text(&format!("Authorization: Bearer {JWT}"))],
        vec![text(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow==\n-----END RSA PRIVATE KEY-----",
        )],
        vec![text("cartão 4111 1111 1111 1111 aprovado")],
        vec![CellValue::Json(serde_json::json!({ "auth": JWT }))],
        vec![text("pedido 4111 1111 1111 1112")],
        vec![text(
            "-----BEGIN PUBLIC KEY-----\nMIIBIj==\n-----END PUBLIC KEY-----",
        )],
        vec![text("eyJ solto não é token")],
        vec![text("id 0123456789012345")],
        vec![CellValue::Json(
            serde_json::json!({ "pan": 4_111_111_111_111_111_u64 }),
        )],
    ];

    let outcome = redactor.apply(&columns, rows);

    let expected = [
        text("Authorization: Bearer [REDACTED]"),
        text("[REDACTED]"),
        text("cartão ***1111 aprovado"),
        CellValue::Json(serde_json::json!({ "auth": "[REDACTED]" })),
        text("pedido 4111 1111 1111 1112"),
        text("-----BEGIN PUBLIC KEY-----\nMIIBIj==\n-----END PUBLIC KEY-----"),
        text("eyJ solto não é token"),
        text("id 0123456789012345"),
        CellValue::Json(serde_json::json!({ "pan": "***1111" })),
    ];
    for (idx, cell) in expected.iter().enumerate() {
        assert_eq!(&outcome.rows[idx][0], cell, "linha {idx}");
    }
    assert_eq!(
        outcome.redacted_columns,
        [
            redacted("note", RedactionAction::Redact, RedactionReason::Jwt),
            redacted(
                "note",
                RedactionAction::Redact,
                RedactionReason::PemPrivateKey
            ),
            redacted("note", RedactionAction::Mask, RedactionReason::CardNumber),
        ]
    );
}

#[test]
fn hash_is_stable_within_session_and_hides_value() {
    let hasher = SessionHasher::new();
    let policy = policy_with(&[("*cliente*", RedactionAction::Hash)]);
    let redactor = Redactor::new(&policy, &hasher).expect("regras válidas");
    let columns = [column("cliente", None)];
    let rows = vec![vec![text("Maria")], vec![text("João")], vec![text("Maria")]];

    let outcome = redactor.apply(&columns, rows);

    let CellValue::String(first) = &outcome.rows[0][0] else {
        panic!("hash deveria virar texto");
    };
    assert_eq!(first.len(), "h:".len() + 12, "hash curto: {first}");
    assert!(first.starts_with("h:"));
    assert!(!first.contains("Maria"));
    assert_eq!(outcome.rows[0][0], outcome.rows[2][0]);
    assert_ne!(outcome.rows[0][0], outcome.rows[1][0]);

    let other_session = SessionHasher::new();
    let other = Redactor::new(&policy, &other_session).expect("regras válidas");
    let again = other.apply(&columns, vec![vec![text("Maria")]]);
    assert_ne!(
        again.rows[0][0], outcome.rows[0][0],
        "a chave do hash muda a cada sessão"
    );
}

#[test]
fn mask_keeps_only_safe_edges() {
    let hasher = SessionHasher::new();
    let policy = policy_with(&[("doc", RedactionAction::Mask)]);
    let redactor = Redactor::new(&policy, &hasher).expect("regras válidas");
    let columns = [column("doc", None)];
    let rows = vec![
        vec![CellValue::Int(12_345_678_900)],
        vec![text("1234567")],
        vec![text("ana@")],
    ];

    let outcome = redactor.apply(&columns, rows);

    assert_eq!(outcome.rows[0][0], text("***8900"));
    assert_eq!(
        outcome.rows[1][0],
        text("***"),
        "valor curto não mostra borda"
    );
    assert_eq!(
        outcome.rows[2][0],
        text("***"),
        "`@` sem domínio não é e-mail"
    );
}

#[test]
fn invalid_column_pattern_is_rejected() {
    let hasher = SessionHasher::new();
    let policy = policy_with(&[("[senha", RedactionAction::Redact)]);
    let Err(err) = Redactor::new(&policy, &hasher) else {
        panic!("padrão glob inválido deveria falhar");
    };
    assert_eq!(err.code(), ErrorCode::InvalidInput);
}

#[test]
fn value_rules_can_be_disabled_per_connection() {
    let hasher = SessionHasher::new();
    let mut policy = OutputPolicy::default();
    policy
        .value_rules
        .retain(|rule| rule.pattern != ValuePattern::Jwt);
    let redactor = Redactor::new(&policy, &hasher).expect("regras válidas");

    let outcome = redactor.apply(&[column("note", None)], vec![vec![text(JWT)]]);

    assert_eq!(outcome.rows[0][0], text(JWT));
    assert!(outcome.redacted_columns.is_empty());
}

#[test]
fn value_patterns_reach_floats_and_binary_previews() {
    let hasher = SessionHasher::new();
    let policy = OutputPolicy::default();
    let redactor = Redactor::new(&policy, &hasher).expect("regras válidas");
    let rows = vec![
        vec![CellValue::Float(4_111_111_111_111_111.0)],
        vec![CellValue::Bytes(BytePreview::from_slice(
            b"4111111111111111",
        ))],
        vec![CellValue::Bytes(BytePreview::from_slice(&[0x00, 0xff]))],
    ];

    let outcome = redactor.apply(&[column("note", None)], rows);

    assert_eq!(outcome.rows[0][0], text("***1111"));
    assert_eq!(outcome.rows[1][0], text("***1111"));
    assert_eq!(
        outcome.rows[2][0],
        CellValue::Bytes(BytePreview::from_slice(&[0x00, 0xff]))
    );
}

#[test]
fn json_keys_follow_column_rules_and_value_patterns() {
    let hasher = SessionHasher::new();
    let policy = OutputPolicy::default();
    let redactor = Redactor::new(&policy, &hasher).expect("regras válidas");
    let document = serde_json::json!({
        "user": "ana",
        "Password": "hunter2",
        "nested": { "api_key": 123, "vazio": null },
        "list": [{ "token": "t" }],
        JWT: 1,
    });

    let outcome = redactor.apply(
        &[column("settings", None)],
        vec![vec![CellValue::Json(document)]],
    );

    assert_eq!(
        outcome.rows[0][0],
        CellValue::Json(serde_json::json!({
            "user": "ana",
            "Password": "[REDACTED]",
            "nested": { "api_key": "[REDACTED]", "vazio": null },
            "list": [{ "token": "[REDACTED]" }],
            "[REDACTED]": 1,
        }))
    );
    assert_eq!(
        outcome.redacted_columns,
        [
            redacted(
                "settings",
                RedactionAction::Redact,
                RedactionReason::JsonKey
            ),
            redacted("settings", RedactionAction::Redact, RedactionReason::Jwt),
        ]
    );
}

#[test]
fn any_pem_private_key_label_is_redacted() {
    let hasher = SessionHasher::new();
    let policy = OutputPolicy::default();
    let redactor = Redactor::new(&policy, &hasher).expect("regras válidas");
    let pgp =
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF==\n-----END PGP PRIVATE KEY BLOCK-----";

    let outcome = redactor.apply(&[column("note", None)], vec![vec![text(pgp)]]);

    assert_eq!(outcome.rows[0][0], text("[REDACTED]"));
}

#[test]
fn mask_shows_domain_only_for_email_like_values() {
    let hasher = SessionHasher::new();
    let policy = policy_with(&[("doc", RedactionAction::Mask)]);
    let redactor = Redactor::new(&policy, &hasher).expect("regras válidas");
    let rows = vec![
        vec![text("ab@segredo123")],
        vec![text("ana@empresa.com.br")],
        vec![CellValue::Bytes(BytePreview::from_slice(
            b"segredo-binario-longo",
        ))],
    ];

    let outcome = redactor.apply(&[column("doc", None)], rows);

    assert_eq!(outcome.rows[0][0], text("***o123"));
    assert_eq!(outcome.rows[1][0], text("***@empresa.com.br"));
    assert_eq!(
        outcome.rows[2][0],
        text("***"),
        "binário mascarado não mostra bytes"
    );
}

#[test]
fn hashed_binaries_with_same_prefix_and_other_size_differ() {
    let hasher = SessionHasher::new();
    let policy = policy_with(&[("doc", RedactionAction::Hash)]);
    let redactor = Redactor::new(&policy, &hasher).expect("regras válidas");
    let rows = vec![
        vec![CellValue::Bytes(BytePreview::from_slice(&[7; 20]))],
        vec![CellValue::Bytes(BytePreview::from_slice(&[7; 30]))],
    ];

    let outcome = redactor.apply(&[column("doc", None)], rows);

    assert_ne!(outcome.rows[0][0], outcome.rows[1][0]);
}
