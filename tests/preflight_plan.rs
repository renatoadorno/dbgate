//! Estimativa do preflight sobre planos `EXPLAIN FORMAT=JSON` (formato 1) e o teto de linhas
//! que o Query Guard repassa a ela.

use dbgate::core::context::ExecutionContext;
use dbgate::core::error::ErrorCode;
use dbgate::core::model::{PreflightAction, SecurityPolicy};
use dbgate::security::QueryGuard;
use dbgate::security::preflight::{PlanReport, analyze_plan, judge};
use serde_json::{Value, json};

fn report(plan: Value, row_cap: Option<u64>) -> PlanReport {
    match analyze_plan(&plan, row_cap) {
        Some(report) => report,
        None => panic!("plano no formato 1 deveria ser lido: {plan}"),
    }
}

fn scan(name: &str, examined: u64, produced: u64) -> Value {
    json!({
        "table_name": name,
        "access_type": "ALL",
        "rows_examined_per_scan": examined,
        "rows_produced_per_join": produced,
        "filtered": "100.00"
    })
}

fn row_cap(sql: &str) -> Option<u64> {
    let decision = QueryGuard::validate_readonly(
        sql,
        &SecurityPolicy::default_readonly(),
        &ExecutionContext::cli(),
        None,
    )
    .expect("consulta de leitura válida");
    decision.row_cap
}

#[test]
fn limit_shortens_a_streamed_table_scan() {
    let plan = json!({"query_block": {"table": scan("events", 1_000_000, 1_000_000)}});

    let capped = report(plan.clone(), Some(500));
    let aggregate = report(plan, None);

    assert_eq!(capped.examined_rows, 500);
    assert_eq!(aggregate.examined_rows, 1_000_000);
    assert!(
        capped
            .warnings
            .iter()
            .any(|w| w.contains("full table scan") && w.contains("events")),
        "{:?}",
        capped.warnings
    );
}

#[test]
fn sorting_or_a_rare_match_reads_the_whole_table() {
    let sorted = json!({"query_block": {"ordering_operation": {
        "using_filesort": true,
        "table": scan("events", 1_000_000, 1_000_000)
    }}});
    let rare = json!({"query_block": {"table": scan("events", 1_000_000, 100)}});

    assert_eq!(report(sorted, Some(500)).examined_rows, 1_000_000);
    assert_eq!(report(rare, Some(500)).examined_rows, 1_000_000);
}

#[test]
fn index_lookups_repeat_per_outer_row_and_stream() {
    let plan = json!({"query_block": {"nested_loop": [
        {"table": scan("customers", 1_000_000, 1_000_000)},
        {"table": {
            "table_name": "orders",
            "access_type": "ref",
            "ref": ["app.customers.id"],
            "rows_examined_per_scan": 2,
            "rows_produced_per_join": 2_000_000
        }}
    ]}});

    let full = report(plan.clone(), None);
    let capped = report(plan, Some(10));

    assert_eq!(full.examined_rows, 3_000_000);
    assert_eq!(full.hotspots[0], ("orders".to_string(), 2_000_000));
    assert_eq!(capped.examined_rows, 15);
}

/// Saída real do MySQL 8.0.46 para `SELECT * FROM audit_log a JOIN audit_secrets b LIMIT 500`.
#[test]
fn hash_join_without_condition_is_a_cartesian_product() {
    let plan: Value = serde_json::from_str(
        r#"{"query_block": {"select_id": 1, "cost_info": {"query_cost": "225.33"},
            "nested_loop": [
              {"table": {"table_name": "a", "access_type": "ALL", "rows_examined_per_scan": 11,
                "rows_produced_per_join": 11, "filtered": "100.00",
                "cost_info": {"read_cost": "72.25", "eval_cost": "1.10", "prefix_cost": "73.35",
                  "data_read_per_join": "11K"}, "used_columns": ["id", "fiscal", "pad"]}},
              {"table": {"table_name": "b", "access_type": "ALL", "rows_examined_per_scan": 100,
                "rows_produced_per_join": 1100, "filtered": "100.00",
                "using_join_buffer": "hash join",
                "cost_info": {"read_cost": "41.98", "eval_cost": "110.00", "prefix_cost": "225.33",
                  "data_read_per_join": "1M"}, "used_columns": ["id", "fiscal", "pad"]}}
            ]}}"#,
    )
    .expect("JSON do MySQL");

    let report = report(plan, Some(500));

    assert_eq!(report.examined_rows, 11 + 100 + 1100);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("produto cartesiano") && w.contains("`b`")),
        "{:?}",
        report.warnings
    );
}

/// Saída real do MySQL 8.0.46 para `... WHERE id IN (SELECT customer_id FROM orders ...)`.
#[test]
fn semijoin_with_condition_is_not_cartesian() {
    let plan = json!({"query_block": {"nested_loop": [
        {"table": scan("customers", 3, 3)},
        {"table": {
            "table_name": "orders",
            "access_type": "ALL",
            "rows_examined_per_scan": 3,
            "rows_produced_per_join": 3,
            "first_match": "customers",
            "using_join_buffer": "hash join",
            "attached_condition": "(`app`.`orders`.`customer_id` = `app`.`customers`.`id`)"
        }}
    ]}});

    let report = report(plan, Some(5));

    assert_eq!(report.examined_rows, 6);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[test]
fn dependent_subquery_runs_once_per_examined_row() {
    let plan = json!({"query_block": {"table": {
        "table_name": "customers",
        "access_type": "range",
        "rows_examined_per_scan": 1000,
        "rows_produced_per_join": 1000,
        "attached_subqueries": [{
            "dependent": true,
            "cacheable": false,
            "query_block": {"table": {
                "table_name": "orders",
                "access_type": "ref",
                "ref": ["app.customers.id"],
                "rows_examined_per_scan": 50,
                "rows_produced_per_join": 50
            }}
        }]
    }}});

    assert_eq!(report(plan, None).examined_rows, 1000 + 1000 * 50);
}

#[test]
fn derived_table_counts_its_inner_scan_and_blocks_the_discount() {
    let plan = json!({"query_block": {"table": {
        "table_name": "t",
        "access_type": "ALL",
        "rows_examined_per_scan": 300_000,
        "rows_produced_per_join": 300_000,
        "materialized_from_subquery": {
            "using_temporary_table": true,
            "dependent": false,
            "query_block": {"grouping_operation": {
                "using_filesort": false,
                "table": scan("orders", 2_000_000, 2_000_000)
            }}
        }
    }}});

    assert_eq!(report(plan, Some(5)).examined_rows, 2_300_000);
}

#[test]
fn plans_without_tables_cost_nothing_and_other_formats_are_unknown() {
    let empty = report(
        json!({"query_block": {"select_id": 1, "message": "No tables used"}}),
        Some(1),
    );
    let version_two = json!({"operation": "Table scan on t", "estimated_rows": 10});

    assert_eq!(empty.examined_rows, 0);
    assert!(empty.hotspots.is_empty());
    assert!(analyze_plan(&version_two, None).is_none());
}

#[test]
fn judge_blocks_only_above_the_ceiling_in_block_mode() {
    let heavy = report(
        json!({"query_block": {"table": scan("events", 1_000_000, 1_000_000)}}),
        None,
    );

    let blocked =
        judge(heavy.clone(), PreflightAction::Block, 100_000).expect_err("acima do teto em block");
    let warned = judge(heavy.clone(), PreflightAction::Warn, 100_000).expect("warn só alerta");
    let under = judge(heavy, PreflightAction::Block, 2_000_000).expect("dentro do teto");

    assert_eq!(blocked.code(), ErrorCode::BlockedExpensiveQuery);
    assert!(
        blocked.to_string().contains("`events` ~1000000"),
        "{blocked}"
    );
    assert!(
        blocked
            .hint()
            .is_some_and(|hint| hint.contains("--max-examined-rows"))
    );
    assert!(
        warned.iter().any(|w| w.contains("acima do teto de 100000")),
        "{warned:?}"
    );
    assert!(
        !under.iter().any(|w| w.contains("acima do teto")),
        "{under:?}"
    );
}

#[test]
fn guard_reports_the_outer_row_cap() {
    assert_eq!(row_cap("SELECT * FROM t"), Some(500));
    assert_eq!(row_cap("SELECT * FROM t LIMIT 10 OFFSET 20"), Some(30));
    assert_eq!(row_cap("SELECT * FROM t LIMIT 5, 10"), Some(15));
    assert_eq!(row_cap("SELECT * FROM t LIMIT 1000 OFFSET 7"), Some(507));
    assert_eq!(row_cap("SELECT COUNT(*) FROM t"), None);
    assert_eq!(row_cap("SHOW TABLES"), None);
}
