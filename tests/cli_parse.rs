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
