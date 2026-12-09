//! Inspeção recursiva do AST com escopo léxico real de CTEs, funções perigosas e travas.

use std::collections::HashSet;
use std::ops::ControlFlow;
use std::ptr;

use sqlparser::ast::{
    Expr, Ident, ObjectName, Query, Select, SetExpr, ShowStatementInParentType, Statement, Table,
    Visit, Visitor,
};

use crate::core::error::{DbgateError, Result};
use crate::security::TableRef;

/// Resultado da inspeção profunda de um statement AST.
#[derive(Debug, Default)]
pub struct InspectionReport {
    /// Tabelas físicas referenciadas fora de CTEs em escopo.
    pub referenced_tables: Vec<TableRef>,
    /// Schemas referenciados diretamente (ex.: `SHOW TABLES FROM <schema>`).
    pub explicit_schemas: Vec<String>,
}

/// Inspeciona recursivamente um `Statement`, respeitando o escopo léxico de cada CTE.
pub fn inspect_statement(statement: &Statement) -> Result<InspectionReport> {
    let mut inspector = ScopeInspector::default();
    if let ControlFlow::Break(err) = statement.visit(&mut inspector) {
        return Err(err);
    }

    collect_extra_show_targets(statement, &mut inspector)?;

    Ok(InspectionReport {
        referenced_tables: deduplicate_tables(inspector.physical_tables),
        explicit_schemas: inspector.explicit_schemas,
    })
}

/// Extrai o último identificador de um `ObjectName`.
pub fn last_object_ident(name: &ObjectName) -> Option<String> {
    let last = name.0.last()?;
    let ident = last.as_ident()?;
    Some(ident.value.clone())
}

/// Converte um `ObjectName` em `TableRef` (schema opcional + tabela).
pub fn object_name_to_table_ref(name: &ObjectName) -> Option<TableRef> {
    let mut parts = Vec::new();
    for part in &name.0 {
        if let Some(ident) = part.as_ident() {
            parts.push(ident.value.clone());
        }
    }

    match parts.as_slice() {
        [] => None,
        [table] => Some(TableRef {
            schema: None,
            table: table.clone(),
        }),
        [.., schema, table] => Some(TableRef {
            schema: Some(schema.clone()),
            table: table.clone(),
        }),
    }
}

struct PendingCte {
    query_ptr: usize,
    name_lower: String,
    recursive: bool,
}

struct RecursiveActivation {
    target_ptr: usize,
    name_lower: String,
}

struct QueryScopeFrame {
    pending_ctes: Vec<PendingCte>,
    visible_ctes: HashSet<String>,
    recursive_activation: Option<RecursiveActivation>,
}

#[derive(Default)]
struct ScopeInspector {
    frames: Vec<QueryScopeFrame>,
    physical_tables: Vec<TableRef>,
    explicit_schemas: Vec<String>,
}

impl ScopeInspector {
    fn is_cte_in_scope(&self, table_name: &str) -> bool {
        let lower = table_name.to_ascii_lowercase();
        for frame in self.frames.iter().rev() {
            if frame.visible_ctes.contains(&lower) {
                return true;
            }
        }
        false
    }

    fn activate_recursive_if_target(&mut self, node_ptr: usize) {
        let Some(top) = self.frames.last_mut() else {
            return;
        };
        let Some(ref activation) = top.recursive_activation else {
            return;
        };
        if activation.target_ptr == node_ptr {
            let name = activation.name_lower.clone();
            top.visible_ctes.insert(name);
            top.recursive_activation = None;
        }
    }

    fn find_pending_recursive_in_parent(&self, query_ptr: usize) -> Option<String> {
        let parent = self.frames.last()?;
        for pending in &parent.pending_ctes {
            if pending.query_ptr == query_ptr && pending.recursive {
                return Some(pending.name_lower.clone());
            }
        }
        None
    }

    fn mark_cte_finished_in_parent(&mut self, query_ptr: usize) {
        let Some(parent) = self.frames.last_mut() else {
            return;
        };
        let mut finished_name = None;
        let mut remaining = Vec::with_capacity(parent.pending_ctes.len());
        for pending in parent.pending_ctes.drain(..) {
            if pending.query_ptr == query_ptr && finished_name.is_none() {
                finished_name = Some(pending.name_lower);
            } else {
                remaining.push(pending);
            }
        }
        parent.pending_ctes = remaining;
        if let Some(name) = finished_name {
            parent.visible_ctes.insert(name);
        }
    }

    fn record_table_ref(&mut self, table_ref: TableRef) {
        if table_ref.schema.is_none() && self.is_cte_in_scope(&table_ref.table) {
            return;
        }
        self.physical_tables.push(table_ref);
    }
}

impl Visitor for ScopeInspector {
    type Break = DbgateError;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        let query_ptr = ptr::from_ref(query) as usize;
        self.activate_recursive_if_target(query_ptr);

        if !query.locks.is_empty() {
            return ControlFlow::Break(DbgateError::BlockedLockingRead);
        }

        if let Err(err) = ensure_body_is_not_dml(query.body.as_ref()) {
            return ControlFlow::Break(err);
        }

        // Em `WITH RECURSIVE cte AS (âncora UNION ALL ramo [UNION ALL ramo ...])` o MySQL exige
        // a âncora primeiro e sem autorreferência; o nome da CTE só fica visível a partir do
        // segundo ramo. Na âncora, o mesmo nome é tratado como tabela física (fail closed).
        let recursive_activation = match self.find_pending_recursive_in_parent(query_ptr) {
            Some(cte_name) => recursive_branch_entry_ptr(query.body.as_ref()).map(|target_ptr| {
                RecursiveActivation {
                    target_ptr,
                    name_lower: cte_name,
                }
            }),
            None => None,
        };

        let pending_ctes = collect_pending_ctes(query);
        self.frames.push(QueryScopeFrame {
            pending_ctes,
            visible_ctes: HashSet::new(),
            recursive_activation,
        });

        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        let query_ptr = ptr::from_ref(query) as usize;
        // `TABLE t` não passa por `pre_visit_relation`. Aqui as CTEs da consulta já estão em
        // escopo.
        let mut leaves = Vec::new();
        collect_set_leaves(query.body.as_ref(), &mut leaves);
        for leaf in leaves {
            if let SetExpr::Table(table) = leaf
                && let Some(table_ref) = table_command_ref(table)
            {
                self.record_table_ref(table_ref);
            }
        }
        self.frames.pop();
        self.mark_cte_finished_in_parent(query_ptr);
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        let select_ptr = ptr::from_ref(select) as usize;
        self.activate_recursive_if_target(select_ptr);

        if select.into.is_some() {
            return ControlFlow::Break(DbgateError::BlockedFileExport);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        let Expr::Function(func) = expr else {
            return ControlFlow::Continue(());
        };
        if let Some(schema) = routine_schema(&func.name) {
            self.explicit_schemas.push(schema);
        }
        if let Some(fn_name) = last_object_ident(&func.name) {
            let lower = fn_name.to_ascii_lowercase();
            if is_dangerous_function(&lower) {
                return ControlFlow::Break(DbgateError::BlockedDangerousFunction {
                    function: lower,
                });
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        if let Some(table_ref) = object_name_to_table_ref(relation) {
            self.record_table_ref(table_ref);
        }
        ControlFlow::Continue(())
    }
}

fn ensure_body_is_not_dml(body: &SetExpr) -> Result<()> {
    match body {
        SetExpr::Select(_)
        | SetExpr::Query(_)
        | SetExpr::SetOperation { .. }
        | SetExpr::Values(_)
        | SetExpr::Table(_) => Ok(()),
        SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => {
            Err(DbgateError::BlockedReadonlyMode {
                operation: "DML dentro de CTE ou subquery".to_string(),
            })
        }
    }
}

fn table_command_ref(table: &Table) -> Option<TableRef> {
    let Table {
        table_name,
        schema_name,
    } = table;
    let table_name = table_name.as_ref()?;
    Some(TableRef {
        schema: schema_name.as_ref().map(|schema| schema.value.clone()),
        table: table_name.value.clone(),
    })
}

/// Schema de uma função qualificada (`sys.ps_thread_stack(...)`).
fn routine_schema(name: &ObjectName) -> Option<String> {
    let [.., schema, _] = name.0.as_slice() else {
        return None;
    };
    Some(schema.as_ident()?.value.clone())
}

fn collect_pending_ctes(query: &Query) -> Vec<PendingCte> {
    let Some(with) = &query.with else {
        return Vec::new();
    };
    let mut pending = Vec::with_capacity(with.cte_tables.len());
    for cte in &with.cte_tables {
        pending.push(PendingCte {
            query_ptr: ptr::from_ref(cte.query.as_ref()) as usize,
            name_lower: cte.alias.name.value.to_ascii_lowercase(),
            recursive: with.recursive,
        });
    }
    pending
}

fn recursive_branch_entry_ptr(body: &SetExpr) -> Option<usize> {
    let mut leaves = Vec::new();
    collect_set_leaves(body, &mut leaves);
    if leaves.len() < 2 {
        return None;
    }

    for leaf in &leaves[1..] {
        if let Some(entry_ptr) = leaf_entry_ptr(leaf) {
            return Some(entry_ptr);
        }
    }
    None
}

fn collect_set_leaves<'a>(expr: &'a SetExpr, leaves: &mut Vec<&'a SetExpr>) {
    match expr {
        SetExpr::SetOperation { left, right, .. } => {
            collect_set_leaves(left.as_ref(), leaves);
            collect_set_leaves(right.as_ref(), leaves);
        }
        SetExpr::Select(_)
        | SetExpr::Query(_)
        | SetExpr::Values(_)
        | SetExpr::Table(_)
        | SetExpr::Insert(_)
        | SetExpr::Update(_)
        | SetExpr::Delete(_)
        | SetExpr::Merge(_) => leaves.push(expr),
    }
}

fn leaf_entry_ptr(leaf: &SetExpr) -> Option<usize> {
    match leaf {
        SetExpr::Select(select) => Some(ptr::from_ref(select.as_ref()) as usize),
        SetExpr::Query(query) => Some(ptr::from_ref(query.as_ref()) as usize),
        SetExpr::SetOperation { .. }
        | SetExpr::Values(_)
        | SetExpr::Table(_)
        | SetExpr::Insert(_)
        | SetExpr::Update(_)
        | SetExpr::Delete(_)
        | SetExpr::Merge(_) => None,
    }
}

fn is_dangerous_function(name_lower: &str) -> bool {
    const DANGEROUS_FUNCTIONS: &[&str] = &[
        "sleep",
        "benchmark",
        "load_file",
        "get_lock",
        "release_lock",
        "release_all_locks",
        "is_free_lock",
        "is_used_lock",
        "sys_exec",
        "sys_eval",
        "do_system",
    ];

    for blocked in DANGEROUS_FUNCTIONS {
        if *blocked == name_lower {
            return true;
        }
    }
    false
}

fn collect_extra_show_targets(statement: &Statement, inspector: &mut ScopeInspector) -> Result<()> {
    match statement {
        Statement::ShowCreate { obj_name, .. } => {
            if let Some(table_ref) = object_name_to_table_ref(obj_name) {
                inspector.record_table_ref(table_ref);
            }
            Ok(())
        }
        Statement::ShowTables { show_options, .. } | Statement::ShowViews { show_options, .. } => {
            collect_show_schema_target(show_options, inspector);
            Ok(())
        }
        Statement::ShowColumns { show_options, .. } => {
            collect_show_columns_target(show_options, inspector);
            Ok(())
        }
        Statement::ShowVariable { variable } => collect_show_variable_targets(variable, inspector),
        Statement::ShowProcessList { .. } => Err(DbgateError::BlockedSensitiveSchema {
            target: "SHOW PROCESSLIST".to_string(),
        }),
        _ => Ok(()),
    }
}

fn collect_show_schema_target(
    show_options: &sqlparser::ast::ShowStatementOptions,
    inspector: &mut ScopeInspector,
) {
    let Some(show_in) = &show_options.show_in else {
        return;
    };
    let Some(parent_name) = &show_in.parent_name else {
        return;
    };
    if let Some(schema) = last_object_ident(parent_name) {
        inspector.explicit_schemas.push(schema);
    }
}

fn collect_show_columns_target(
    show_options: &sqlparser::ast::ShowStatementOptions,
    inspector: &mut ScopeInspector,
) {
    let Some(show_in) = &show_options.show_in else {
        return;
    };
    let Some(parent_name) = &show_in.parent_name else {
        return;
    };

    match show_in.parent_type {
        Some(ShowStatementInParentType::Database | ShowStatementInParentType::Schema) => {
            if let Some(schema) = last_object_ident(parent_name) {
                inspector.explicit_schemas.push(schema);
            }
        }
        Some(
            ShowStatementInParentType::Table
            | ShowStatementInParentType::View
            | ShowStatementInParentType::Account,
        )
        | None => {
            if let Some(table_ref) = object_name_to_table_ref(parent_name) {
                inspector.record_table_ref(table_ref);
            }
        }
    }
}

/// Extrai alvos de tabela/schema para as formas permitidas de `Statement::ShowVariable` no MySQL.
fn collect_show_variable_targets(variable: &[Ident], inspector: &mut ScopeInspector) -> Result<()> {
    let words = variable_words(variable);

    if is_show_index_variable(&words) {
        return extract_show_index_targets(&words, inspector);
    }

    if is_show_table_status_variable(&words) {
        return extract_show_table_status_targets(&words, inspector);
    }

    Err(DbgateError::BlockedStatementType {
        operation: format_show_variable_label(&words),
    })
}

/// Verifica se `Statement::ShowVariable` representa um `SHOW` seguro conhecido no MySQL.
pub fn is_allowed_show_variable(variable: &[Ident]) -> bool {
    let words = variable_words(variable);
    is_show_index_variable(&words) || is_show_table_status_variable(&words)
}

/// `SHOW TABLE STATUS` chega ao AST como `Statement::ShowVariable`.
pub fn is_show_table_status(variable: &[Ident]) -> bool {
    is_show_table_status_variable(&variable_words(variable))
}

fn variable_words(variable: &[Ident]) -> Vec<&str> {
    let mut words = Vec::with_capacity(variable.len());
    for ident in variable {
        words.push(ident.value.as_str());
    }
    words
}

fn is_show_index_variable(words: &[&str]) -> bool {
    if words.len() < 3 {
        return false;
    }
    let first = words[0];
    let second = words[1];
    let is_index_kw = first.eq_ignore_ascii_case("INDEX")
        || first.eq_ignore_ascii_case("INDEXES")
        || first.eq_ignore_ascii_case("KEYS");
    let is_from_kw = second.eq_ignore_ascii_case("FROM") || second.eq_ignore_ascii_case("IN");
    is_index_kw && is_from_kw
}

fn is_show_table_status_variable(words: &[&str]) -> bool {
    words.len() >= 2
        && words[0].eq_ignore_ascii_case("TABLE")
        && words[1].eq_ignore_ascii_case("STATUS")
}

fn extract_show_index_targets(words: &[&str], inspector: &mut ScopeInspector) -> Result<()> {
    let table_ref = match words.len() {
        3 => TableRef {
            schema: None,
            table: words[2].to_string(),
        },
        4 => TableRef {
            schema: Some(words[2].to_string()),
            table: words[3].to_string(),
        },
        5 if words[3].eq_ignore_ascii_case("FROM") || words[3].eq_ignore_ascii_case("IN") => {
            TableRef {
                schema: Some(words[4].to_string()),
                table: words[2].to_string(),
            }
        }
        _ => {
            return Err(DbgateError::BlockedStatementType {
                operation: format_show_variable_label(words),
            });
        }
    };

    inspector.record_table_ref(table_ref);
    Ok(())
}

fn extract_show_table_status_targets(words: &[&str], inspector: &mut ScopeInspector) -> Result<()> {
    if words.len() == 2 {
        return Ok(());
    }
    if words.len() >= 4
        && (words[2].eq_ignore_ascii_case("FROM") || words[2].eq_ignore_ascii_case("IN"))
    {
        inspector.explicit_schemas.push(words[3].to_string());
        return Ok(());
    }

    Err(DbgateError::BlockedStatementType {
        operation: format_show_variable_label(words),
    })
}

fn format_show_variable_label(words: &[&str]) -> String {
    let mut label = String::from("SHOW");
    for (idx, word) in words.iter().enumerate() {
        if idx >= 2 {
            break;
        }
        label.push(' ');
        label.push_str(&word.to_ascii_uppercase());
    }
    label
}

fn deduplicate_tables(tables: Vec<TableRef>) -> Vec<TableRef> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for table_ref in tables {
        let key = table_ref.display_name().to_ascii_lowercase();
        if seen.insert(key) {
            unique.push(table_ref);
        }
    }
    unique
}
