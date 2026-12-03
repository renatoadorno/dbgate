use std::time::Duration;

use dbgate::core::error::ErrorCode;
use dbgate::core::model::{BytePreview, CellValue, ColumnMeta, OutputPolicy, QueryResultSet};
use dbgate::output::redaction::SessionHasher;
use dbgate::output::spill::{CacheLimits, ResultCache};
use dbgate::output::{ChunkRequest, OutputEngine, ResultEnvelope, read_chunk};
use serde_json::{Value, json};

const ONE_HOUR: Duration = Duration::from_secs(3600);
const TEN_MIB: u64 = 10 * 1024 * 1024;

fn result_set(columns: &[&str], rows: Vec<Vec<CellValue>>) -> QueryResultSet {
    let mut metas = Vec::with_capacity(columns.len());
    for name in columns {
        metas.push(ColumnMeta {
            name: name.to_string(),
            type_name: "VARCHAR".to_string(),
            origin: None,
        });
    }
    QueryResultSet {
        connection: "dev".to_string(),
        columns: metas,
        row_count: rows.len(),
        rows,
        execution_ms: 7,
        executed_sql: "SELECT 1".to_string(),
        limit_applied: Some(200),
        warnings: Vec::new(),
    }
}

fn numbered_rows(count: i64) -> Vec<Vec<CellValue>> {
    let mut rows = Vec::new();
    for id in 0..count {
        rows.push(vec![
            CellValue::Int(id),
            CellValue::String(format!("item-{id}")),
        ]);
    }
    rows
}

fn open_cache(dir: &tempfile::TempDir, ttl: Duration, max_disk_bytes: u64) -> ResultCache {
    ResultCache::open(
        dir.path().join("results"),
        CacheLimits {
            ttl,
            max_disk_bytes,
        },
    )
    .expect("o cache deveria abrir no diretório temporário")
}

fn prepare(policy: &OutputPolicy, cache: &ResultCache, result: QueryResultSet) -> ResultEnvelope {
    let hasher = SessionHasher::new();
    let engine = OutputEngine::new(policy, &hasher).expect("política válida");
    engine
        .prepare(result, cache)
        .expect("o pipeline deveria passar")
}

fn chunk(result_id: &str, offset: usize, limit: Option<usize>) -> ChunkRequest {
    ChunkRequest {
        result_id: result_id.to_string(),
        offset,
        limit,
        columns: None,
    }
}

fn cached_files(dir: &tempfile::TempDir) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir.path().join("results")).expect("diretório do cache") {
        files.push(entry.expect("entrada legível").path());
    }
    files
}

#[test]
fn small_result_fits_inline_without_spill() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy::default();

    let envelope = prepare(
        &policy,
        &cache,
        result_set(&["id", "label"], numbered_rows(3)),
    );

    assert_eq!(envelope.total_rows, 3);
    assert_eq!(envelope.returned_rows, 3);
    assert!(!envelope.truncated);
    assert_eq!(envelope.result_id, None);
    assert_eq!(envelope.next_offset, None);
    assert_eq!(envelope.rows[2], [json!(2), json!("item-2")]);
    assert!(
        cached_files(&dir).is_empty(),
        "nada vai a disco sem estouro"
    );

    let serialized = serde_json::to_value(&envelope).expect("serializável");
    assert_eq!(
        serialized["columns"][0],
        json!({ "name": "id", "type": "VARCHAR" })
    );
    assert_eq!(serialized["limit_applied"], json!(200));
    assert!(serialized.get("result_id").is_none());
    assert!(serialized.get("redacted_columns").is_none());
}

#[test]
fn rows_over_inline_budget_spill_and_page_through_cache() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy::default();

    let envelope = prepare(
        &policy,
        &cache,
        result_set(&["id", "label"], numbered_rows(30)),
    );

    assert_eq!(envelope.total_rows, 30);
    assert_eq!(envelope.returned_rows, 25);
    assert!(envelope.truncated);
    assert_eq!(envelope.next_offset, Some(25));
    let Some(result_id) = envelope.result_id.clone() else {
        panic!("estouro de linhas deveria gerar result_id");
    };
    assert_eq!(cached_files(&dir).len(), 1);

    let page = read_chunk(&cache, &chunk(&result_id, 25, None)).expect("página seguinte");
    assert_eq!(page.total_rows, 30);
    assert_eq!(page.returned_rows, 5);
    assert!(!page.truncated);
    assert_eq!(page.next_offset, None);
    assert_eq!(page.rows[0], [json!(25), json!("item-25")]);
    assert_eq!(page.result_id.as_deref(), Some(result_id.as_str()));

    let capped = read_chunk(&cache, &chunk(&result_id, 0, Some(1_000))).expect("limite alto");
    assert_eq!(
        capped.returned_rows, 25,
        "chunk respeita o teto da política"
    );
}

#[test]
fn payload_budget_caps_serialized_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy {
        max_payload_bytes: 2_048,
        ..OutputPolicy::default()
    };
    let mut rows = Vec::new();
    for id in 0..10 {
        rows.push(vec![CellValue::Int(id), CellValue::String("x".repeat(400))]);
    }

    let envelope = prepare(&policy, &cache, result_set(&["id", "body"], rows));

    let size = serde_json::to_vec(&envelope).expect("serializável").len();
    assert!(
        size <= 2_048,
        "payload de {size} bytes estourou o orçamento"
    );
    assert!(envelope.returned_rows > 0 && envelope.returned_rows < 10);
    assert!(envelope.truncated);
    assert!(envelope.result_id.is_some());
}

#[test]
fn row_larger_than_budget_returns_metadata_and_hint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy {
        max_payload_bytes: 700,
        ..OutputPolicy::default()
    };
    let rows = vec![vec![
        CellValue::String("a".repeat(400)),
        CellValue::String("b".repeat(400)),
    ]];

    let envelope = prepare(&policy, &cache, result_set(&["a", "b"], rows));

    assert_eq!(envelope.returned_rows, 0);
    assert!(envelope.truncated);
    assert!(envelope.result_id.is_some());
    assert!(
        envelope.warnings.iter().any(|w| w.contains("columns")),
        "o aviso deveria sugerir projetar colunas: {:?}",
        envelope.warnings
    );
}

#[test]
fn long_cells_are_cut_with_original_size() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy {
        max_cell_chars: 10,
        ..OutputPolicy::default()
    };
    let rows = vec![vec![
        CellValue::String("áéíóúáéíóúáéíóú".to_string()),
        CellValue::Json(json!({ "chave": "valor bem longo" })),
        CellValue::String("curto".to_string()),
    ]];

    let envelope = prepare(&policy, &cache, result_set(&["texto", "doc", "ok"], rows));

    assert_eq!(
        envelope.rows[0],
        [
            json!("áéíóúáéíóú… [truncado: 15 caracteres]"),
            json!("{\"chave\":\"… [truncado: 27 caracteres]"),
            json!("curto"),
        ]
    );
    assert_eq!(envelope.truncated_cells, 2);
}

#[test]
fn blobs_become_summaries_but_short_binaries_stay_readable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy::default();
    let rows = vec![vec![
        CellValue::Bytes(BytePreview::from_slice(&[0x00, 0xff, 0x10])),
        CellValue::Bytes(BytePreview::from_slice(&vec![7; 42 * 1024])),
        CellValue::Bytes(BytePreview::from_slice(&vec![7; 2 * 1024 * 1024])),
        CellValue::Bytes(BytePreview::from_slice(&[1; 16])),
    ]];

    let envelope = prepare(&policy, &cache, result_set(&["a", "b", "c", "uuid"], rows));

    assert_eq!(
        envelope.rows[0],
        [
            json!("0x00ff10"),
            json!("<BLOB 42 KB>"),
            json!("<BLOB 2.0 MB>"),
            json!(format!("0x{}", "01".repeat(16))),
        ]
    );
    assert_eq!(envelope.truncated_cells, 2);
}

#[test]
fn cache_never_holds_unredacted_values() {
    const SECRET: &str = "s3cr3t-unico-no-disco";
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy::default();
    let mut rows = Vec::new();
    for id in 0..30 {
        rows.push(vec![
            CellValue::Int(id),
            CellValue::String(SECRET.to_string()),
        ]);
    }

    let envelope = prepare(&policy, &cache, result_set(&["id", "password"], rows));

    assert!(envelope.result_id.is_some());
    let files = cached_files(&dir);
    assert_eq!(files.len(), 1);
    let stored = std::fs::read_to_string(&files[0]).expect("arquivo do cache legível");
    assert!(
        !stored.contains(SECRET),
        "o cache gravou o segredo em claro"
    );
    assert!(stored.contains("[REDACTED]"));

    let page = read_chunk(
        &cache,
        &chunk(envelope.result_id.as_deref().unwrap_or_default(), 25, None),
    )
    .expect("página seguinte");
    assert_eq!(page.rows[0][1], json!("[REDACTED]"));
    assert_eq!(page.redacted_columns, envelope.redacted_columns);
}

#[test]
fn chunk_projects_columns_and_rejects_bad_requests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy::default();
    let envelope = prepare(
        &policy,
        &cache,
        result_set(&["id", "label"], numbered_rows(30)),
    );
    let Some(result_id) = envelope.result_id else {
        panic!("deveria ter result_id");
    };

    let projected = read_chunk(
        &cache,
        &ChunkRequest {
            columns: Some(vec!["LABEL".to_string()]),
            ..chunk(&result_id, 28, None)
        },
    )
    .expect("projeção válida");
    assert_eq!(projected.columns.len(), 1);
    assert_eq!(projected.columns[0].name, "label");
    assert_eq!(projected.rows, [[json!("item-28")], [json!("item-29")]]);

    let unknown_column = read_chunk(
        &cache,
        &ChunkRequest {
            columns: Some(vec!["nope".to_string()]),
            ..chunk(&result_id, 0, None)
        },
    );
    let Err(err) = unknown_column else {
        panic!("coluna inexistente deveria falhar");
    };
    assert_eq!(err.code(), ErrorCode::InvalidInput);

    let Err(err) = read_chunk(&cache, &chunk("../../etc/passwd", 0, None)) else {
        panic!("id fora do formato deveria falhar");
    };
    assert_eq!(err.code(), ErrorCode::InvalidInput);

    let Err(err) = read_chunk(&cache, &chunk(&result_id, 0, Some(0))) else {
        panic!("limit zero deveria falhar");
    };
    assert_eq!(err.code(), ErrorCode::InvalidInput);

    let missing = "00000000-0000-4000-8000-000000000000";
    let Err(err) = read_chunk(&cache, &chunk(missing, 0, None)) else {
        panic!("id inexistente deveria falhar");
    };
    assert_eq!(err.code(), ErrorCode::ResultNotFound);
}

#[test]
fn expired_results_are_swept_and_unreadable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, Duration::ZERO, TEN_MIB);
    let policy = OutputPolicy::default();
    let envelope = prepare(
        &policy,
        &cache,
        result_set(&["id", "label"], numbered_rows(30)),
    );
    let Some(result_id) = envelope.result_id else {
        panic!("deveria ter result_id");
    };

    let Err(err) = read_chunk(&cache, &chunk(&result_id, 0, None)) else {
        panic!("resultado expirado não pode ser lido");
    };
    assert_eq!(err.code(), ErrorCode::ResultNotFound);

    let stale = cache.sweep().expect("limpeza");
    assert_eq!(stale.removed, 1);
    assert!(cached_files(&dir).is_empty());
}

#[test]
fn disk_cap_removes_oldest_results_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let probe = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy::default();
    prepare(
        &policy,
        &probe,
        result_set(&["id", "label"], numbered_rows(30)),
    );
    let one_file = std::fs::metadata(&cached_files(&dir)[0])
        .expect("metadados")
        .len();
    std::thread::sleep(Duration::from_millis(20));
    prepare(
        &policy,
        &probe,
        result_set(&["id", "label"], numbered_rows(30)),
    );
    assert_eq!(cached_files(&dir).len(), 2);

    let capped = open_cache(&dir, ONE_HOUR, one_file + one_file / 2);
    let report = capped.sweep().expect("limpeza");

    assert_eq!(report.removed, 1);
    assert_eq!(cached_files(&dir).len(), 1);
}

#[test]
fn result_larger_than_disk_cap_is_refused_without_leftovers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, 100);
    let policy = OutputPolicy::default();
    let hasher = SessionHasher::new();
    let engine = OutputEngine::new(&policy, &hasher).expect("política válida");

    let Err(err) = engine.prepare(result_set(&["id", "label"], numbered_rows(30)), &cache) else {
        panic!("resultado maior que o teto do cache deveria falhar");
    };

    assert_eq!(err.code(), ErrorCode::ResultCacheError);
    assert!(cached_files(&dir).is_empty(), "nada fica no diretório");
}

#[test]
fn clear_removes_every_cached_result() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy::default();
    prepare(
        &policy,
        &cache,
        result_set(&["id", "label"], numbered_rows(30)),
    );
    prepare(
        &policy,
        &cache,
        result_set(&["id", "label"], numbered_rows(30)),
    );
    std::fs::write(dir.path().join("results").join("alheio.txt"), "fica").expect("escrita");
    std::fs::write(dir.path().join("results").join("notas.json"), "{}").expect("escrita");

    assert_eq!(cache.clear().expect("limpeza total"), 2);
    assert_eq!(
        cached_files(&dir).len(),
        2,
        "arquivo que não é do cache fica"
    );
}

#[cfg(unix)]
#[test]
fn cache_directory_and_files_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let results = dir.path().join("results");
    std::fs::create_dir(&results).expect("criação");
    std::fs::set_permissions(&results, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy::default();
    prepare(
        &policy,
        &cache,
        result_set(&["id", "label"], numbered_rows(30)),
    );

    let dir_mode = std::fs::metadata(&results)
        .expect("metadados")
        .permissions()
        .mode();
    assert_eq!(
        dir_mode & 0o777,
        0o700,
        "diretório aberto demais: {dir_mode:o}"
    );
    let file_mode = std::fs::metadata(&cached_files(&dir)[0])
        .expect("metadados")
        .permissions()
        .mode();
    assert_eq!(
        file_mode & 0o777,
        0o600,
        "arquivo aberto demais: {file_mode:o}"
    );
}

#[cfg(unix)]
#[test]
fn cache_refuses_symlinked_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("alvo");
    std::fs::create_dir(&target).expect("criação");
    std::os::unix::fs::symlink(&target, dir.path().join("results")).expect("symlink");

    let opened = ResultCache::open(
        dir.path().join("results"),
        CacheLimits {
            ttl: ONE_HOUR,
            max_disk_bytes: TEN_MIB,
        },
    );
    let Err(err) = opened else {
        panic!("diretório de cache por symlink deveria ser recusado");
    };
    assert_eq!(err.code(), ErrorCode::ResultCacheError);
}

#[test]
fn envelope_keeps_warnings_and_redacted_columns() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = open_cache(&dir, ONE_HOUR, TEN_MIB);
    let policy = OutputPolicy::default();
    let mut result = result_set(&["token"], vec![vec![CellValue::String("abc".to_string())]]);
    result
        .warnings
        .push("LIMIT 200 aplicado automaticamente.".to_string());

    let envelope = prepare(&policy, &cache, result);

    let serialized: Value = serde_json::to_value(&envelope).expect("serializável");
    assert_eq!(
        serialized["warnings"],
        json!(["LIMIT 200 aplicado automaticamente."])
    );
    assert_eq!(
        serialized["redacted_columns"],
        json!([{ "column": "token", "action": "redact", "reason": "column_name" }])
    );
    assert_eq!(serialized["rows"], json!([["[REDACTED]"]]));
}
