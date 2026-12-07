use clap::{CommandFactory, Parser};
use dbgate::cli::tools::TargetArgs;
use dbgate::cli::{Cli, Command};
use dbgate::core::model::OutputFormat;
use dbgate::modules::{TableListing, ToolRequest};

fn parse(args: &[&str]) -> Command {
    let mut argv = vec!["dbgate"];
    argv.extend_from_slice(args);
    match Cli::try_parse_from(argv) {
        Ok(cli) => cli.command,
        Err(err) => panic!("argumentos {args:?} deveriam ser aceitos: {err}"),
    }
}

fn read_request(command: Command) -> (TargetArgs, ToolRequest) {
    match command {
        Command::Tables(args) => args.into_parts(),
        Command::Schema(args) => args.into_parts(),
        Command::Indexes(args) => args.into_indexes(),
        Command::Relations(args) => args.into_relations(),
        Command::Explain(args) => args.into_parts(),
        Command::Summary(target) => (target, ToolRequest::DatabaseSummary),
        Command::Count(args) => args.into_parts(),
        Command::Processlist(args) => args.into_parts(),
        Command::SlowQueries(args) => args.into_parts(),
        Command::Locks(target) => (target, ToolRequest::LockWaits),
        Command::Fragmented(target) => (target, ToolRequest::FragmentedTables),
        Command::UnusedIndexes(target) => (target, ToolRequest::UnusedIndexes),
        Command::RedundantIndexes(target) => (target, ToolRequest::RedundantIndexes),
        other => panic!("subcomando sem pedido de leitura: {other:?}"),
    }
}

#[test]
fn clap_definition_is_consistent() {
    Cli::command().debug_assert();
}

#[test]
fn tables_flags_choose_the_listing_level() {
    let (target, request) = read_request(parse(&[
        "tables",
        "--filter",
        "ord*",
        "--verbose",
        "-c",
        "dev",
        "-f",
        "csv",
    ]));
    assert_eq!(target.connection.as_deref(), Some("dev"));
    assert_eq!(target.format, Some(OutputFormat::Csv));
    assert_eq!(
        request,
        ToolRequest::ListTables {
            filter: Some("ord*".to_string()),
            listing: TableListing::VerboseDetails,
        }
    );

    let (_, plain) = read_request(parse(&["tables"]));
    assert_eq!(
        plain,
        ToolRequest::ListTables {
            filter: None,
            listing: TableListing::Names,
        }
    );
}

#[test]
fn schema_takes_several_tables() {
    let (_, request) = read_request(parse(&["schema", "orders", "customers", "--verbose"]));
    assert_eq!(
        request,
        ToolRequest::TableSchema {
            tables: vec!["orders".to_string(), "customers".to_string()],
            verbose: true,
        }
    );
    assert!(Cli::try_parse_from(["dbgate", "schema"]).is_err());
}

#[test]
fn data_commands_map_to_their_request() {
    let (_, count) = read_request(parse(&["count", "orders", "--estimate"]));
    let (_, explain) = read_request(parse(&["explain", "SELECT 1"]));
    let (target, summary) = read_request(parse(&["summary", "-c", "dev"]));
    assert_eq!(
        count,
        ToolRequest::CountRecords {
            table: "orders".to_string(),
            estimate: true,
        }
    );
    assert_eq!(
        explain,
        ToolRequest::Explain {
            sql: "SELECT 1".to_string()
        }
    );
    assert_eq!(summary, ToolRequest::DatabaseSummary);
    assert_eq!(target.connection.as_deref(), Some("dev"));

    let Command::JsonSchema(args) = parse(&["json-schema", "orders"]) else {
        panic!("json-schema deveria ser reconhecido");
    };
    assert_eq!(args.samples, 3, "padrão de amostras");
}

#[test]
fn monitoring_commands_map_to_their_request() {
    let (_, idle) = read_request(parse(&["processlist", "--all"]));
    let (_, busy) = read_request(parse(&["processlist"]));
    let (_, slow) = read_request(parse(&["slow-queries"]));
    let (_, slow_top) = read_request(parse(&["slow-queries", "--limit", "3"]));
    assert_eq!(idle, ToolRequest::ProcessList { include_idle: true });
    assert_eq!(
        busy,
        ToolRequest::ProcessList {
            include_idle: false
        }
    );
    assert_eq!(slow, ToolRequest::SlowestQueries { limit: 10 });
    assert_eq!(slow_top, ToolRequest::SlowestQueries { limit: 3 });

    let mut diagnostics = Vec::new();
    for name in ["locks", "fragmented", "unused-indexes", "redundant-indexes"] {
        diagnostics.push(read_request(parse(&[name])).1);
    }
    assert_eq!(
        diagnostics,
        [
            ToolRequest::LockWaits,
            ToolRequest::FragmentedTables,
            ToolRequest::UnusedIndexes,
            ToolRequest::RedundantIndexes
        ]
    );
}

#[test]
fn mcp_accepts_a_locked_connection() {
    let Command::Mcp(locked) = parse(&["mcp", "-c", "dev"]) else {
        panic!("mcp deveria ser reconhecido");
    };
    let Command::Mcp(open) = parse(&["mcp"]) else {
        panic!("mcp deveria ser reconhecido");
    };
    assert_eq!(locked.connection.as_deref(), Some("dev"));
    assert_eq!(open.connection, None);
}

#[test]
fn audit_reads_the_latest_operations_by_default() {
    let Command::Audit(defaults) = parse(&["audit"]) else {
        panic!("audit deveria ser reconhecido");
    };
    let Command::Audit(filtered) = parse(&["audit", "-n", "5", "-c", "prod-main", "-f", "csv"])
    else {
        panic!("audit deveria ser reconhecido");
    };
    let zero = Cli::try_parse_from(["dbgate", "audit", "--tail", "0"]);

    assert_eq!(defaults.tail, 20);
    assert_eq!(defaults.connection, None);
    assert_eq!(defaults.format, None);
    assert_eq!(filtered.tail, 5);
    assert_eq!(filtered.connection.as_deref(), Some("prod-main"));
    assert_eq!(filtered.format, Some(OutputFormat::Csv));
    assert!(zero.is_err(), "`--tail 0` não mostraria nada");
}

#[test]
fn single_table_commands_map_to_their_request() {
    let (_, indexes) = read_request(parse(&["indexes", "orders"]));
    let (_, relations) = read_request(parse(&["relations", "orders"]));
    assert_eq!(
        indexes,
        ToolRequest::TableIndexes {
            table: "orders".to_string()
        }
    );
    assert_eq!(
        relations,
        ToolRequest::TableRelations {
            table: "orders".to_string()
        }
    );
}
