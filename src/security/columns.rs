//! Colunas protegidas pela redação (`output.redaction_rules`) dentro do SQL.
//!
//! O Output Engine reconhece uma coluna pelo nome no resultado ou pelo nome de origem que o
//! MySQL informa. Uma coluna protegida que passa por expressão, UNION, subquery, tabela
//! derivada, CTE ou função de tabela chega com outro nome e sairia sem máscara. Ela só vale
//! sozinha (com ou sem alias) na lista do SELECT principal; em filtros (`WHERE`, `JOIN`,
//! `GROUP BY`, `ORDER BY`, `HAVING`, janelas, e subqueries dentro deles), em `COUNT(...)` e
//! em `IS [NOT] NULL` o valor não volta, então o uso é livre. A atribuição `@v := coluna`
//! guarda o valor na sessão e é recusada em qualquer posição.
//!
//! O `EXPLAIN` em JSON, em árvore ou com `ANALYZE` mostra as condições com os valores das
//! tabelas que o otimizador já leu (busca por chave única), então só o formato tradicional
//! passa.

use std::ops::ControlFlow;

use sqlparser::ast::{
    AnalyzeFormat, AnalyzeFormatKind, Assignment, AssignmentTarget, BinaryOperator, Cte, Expr,
    Insert, Join, OnInsert, Query, Select, SelectItem, SetExpr, Statement, TableAlias, TableFactor,
    TableWithJoins, Update, UtilityOption, Visit, Visitor, With,
};

use crate::core::error::{DbgateError, Result};
use crate::output::redaction::ColumnRules;
use crate::security::inspector::last_object_ident;

/// Recusa o SQL que leva uma coluna protegida para fora do alcance da redação.
pub fn check_protected_columns(statement: &Statement, rules: &ColumnRules) -> Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    let walker = Walker { rules };
    match statement {
        Statement::Query(query) => walker.query(query, Projection::Result),
        Statement::Explain {
            describe_alias: _,
            analyze,
            verbose: _,
            query_plan: _,
            estimate: _,
            statement: inner,
            format,
            options,
        } => {
            if let Some(option) = plan_with_row_values(*analyze, format.as_ref(), options.as_ref())
            {
                return Err(blocked(&option, Place::Plan));
            }
            match inner.as_ref() {
                Statement::Query(query) => walker.query(query, Projection::Result),
                _ => Ok(()),
            }
        }
        // `SHOW` e `DESCRIBE` não devolvem linhas de tabela.
        _ => Ok(()),
    }
}

/// Recusa a mutação que copia uma coluna protegida para outra coluna, onde a leitura a
/// veria sem máscara. Filtros continuam livres, como na leitura; o valor só pode voltar para
/// a própria coluna (`SET email = LOWER(email)`).
pub fn check_written_columns(statement: &Statement, rules: &ColumnRules) -> Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    let walker = Walker { rules };
    match statement {
        Statement::Insert(insert) => walker.insert(insert),
        Statement::Update(update) => walker.update(update),
        // `DELETE` não grava valor.
        _ => Ok(()),
    }
}

/// Opção do `EXPLAIN` que troca o plano tradicional por um que cita valores.
fn plan_with_row_values(
    analyze: bool,
    format: Option<&AnalyzeFormatKind>,
    options: Option<&Vec<UtilityOption>>,
) -> Option<String> {
    if analyze {
        return Some("ANALYZE".to_string());
    }
    if options.is_some_and(|options| !options.is_empty()) {
        return Some("(opções)".to_string());
    }
    let (AnalyzeFormatKind::Keyword(format) | AnalyzeFormatKind::Assignment(format)) = format?;
    match format {
        AnalyzeFormat::TRADITIONAL => None,
        AnalyzeFormat::TEXT
        | AnalyzeFormat::GRAPHVIZ
        | AnalyzeFormat::JSON
        | AnalyzeFormat::TREE => Some(format!("FORMAT={format}")),
    }
}

/// Parte da consulta onde a coluna protegida apareceu, para a mensagem de erro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Expression,
    Subquery,
    SetBranch,
    ColumnList,
    ValueSubquery,
    TableFunction,
    Assignment,
    Values,
    Plan,
    WrittenValue,
}

impl Place {
    fn describe(self) -> &'static str {
        match self {
            Self::Expression => "uma expressão da lista do SELECT",
            Self::Subquery => "a lista de uma tabela derivada ou CTE",
            Self::SetBranch => "um ramo de UNION, EXCEPT ou INTERSECT",
            Self::ColumnList => "uma tabela derivada ou CTE com lista de colunas",
            Self::ValueSubquery => "uma subquery na lista do SELECT",
            Self::TableFunction => "uma função de tabela (como `JSON_TABLE`)",
            Self::Assignment => "uma atribuição a variável (`:=`)",
            Self::Values => "uma lista `VALUES`",
            Self::Plan => "um EXPLAIN cujo plano cita valores lidos das linhas",
            Self::WrittenValue => {
                "um valor gravado em outra coluna (a coluna protegida só pode alimentar ela mesma)"
            }
        }
    }
}

fn blocked(column: &str, place: Place) -> DbgateError {
    DbgateError::BlockedSensitiveColumn {
        column: column.to_string(),
        place: place.describe().to_string(),
    }
}

/// Até onde o nome das colunas da lista do SELECT chega.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Projection {
    /// SELECT principal: o nome chega ao resultado e a redação o reconhece.
    Result,
    /// Tabela derivada ou CTE sem lista de colunas: `*` mantém os nomes para a consulta de
    /// fora, mas um alias já os troca.
    NamedSource,
    /// Ramo de UNION, subquery que vira valor, derivada ou CTE com lista de colunas: tudo
    /// sai com outro nome, inclusive o que vem do `*`.
    Renamed(Place),
}

impl Projection {
    fn place(self) -> Place {
        match self {
            Self::Result => Place::Expression,
            Self::NamedSource => Place::Subquery,
            Self::Renamed(place) => place,
        }
    }
}

fn source_projection(alias: Option<&TableAlias>) -> Projection {
    match alias {
        Some(alias) if !alias.columns.is_empty() => Projection::Renamed(Place::ColumnList),
        Some(_) | None => Projection::NamedSource,
    }
}

/// Percorre a estrutura das consultas cujas colunas alimentam o resultado.
struct Walker<'r> {
    rules: &'r ColumnRules,
}

impl Walker<'_> {
    fn is_protected(&self, column: &str) -> bool {
        !column.starts_with('@') && self.rules.action_for(column).is_some()
    }

    fn query(&self, query: &Query, projection: Projection) -> Result<()> {
        let Query {
            with,
            body,
            order_by,
            limit_clause,
            fetch,
            locks: _,
            for_clause,
            settings,
            format_clause,
            pipe_operators,
        } = query;
        if let Some(With { cte_tables, .. }) = with {
            for cte in cte_tables {
                self.cte(cte)?;
            }
        }
        self.set_expr(body, projection)?;
        self.scan(order_by, Mode::Filter)?;
        self.scan(limit_clause, Mode::Filter)?;
        self.scan(fetch, Mode::Filter)?;
        let unknown = Mode::Value(projection.place());
        self.scan(for_clause, unknown)?;
        self.scan(settings, unknown)?;
        self.scan(format_clause, unknown)?;
        self.scan(pipe_operators, unknown)
    }

    fn cte(&self, cte: &Cte) -> Result<()> {
        let Cte {
            alias,
            query,
            from: _,
            materialized: _,
            closing_paren_token: _,
        } = cte;
        self.query(query, source_projection(Some(alias)))
    }

    fn set_expr(&self, body: &SetExpr, projection: Projection) -> Result<()> {
        match body {
            SetExpr::Select(select) => self.select(select, projection),
            SetExpr::Query(query) => self.query(query, projection),
            SetExpr::SetOperation {
                left,
                op: _,
                set_quantifier: _,
                right,
            } => {
                let branch = Projection::Renamed(Place::SetBranch);
                self.set_expr(left, branch)?;
                self.set_expr(right, branch)
            }
            SetExpr::Values(values) => self.scan(values, Mode::Value(Place::Values)),
            // `TABLE t` equivale a `SELECT * FROM t`.
            SetExpr::Table(_) => self.wildcard(projection),
            SetExpr::Insert(statement)
            | SetExpr::Update(statement)
            | SetExpr::Delete(statement)
            | SetExpr::Merge(statement) => self.scan(statement, Mode::Value(projection.place())),
        }
    }

    fn select(&self, select: &Select, projection: Projection) -> Result<()> {
        let Select {
            select_token: _,
            optimizer_hints: _,
            distinct,
            select_modifiers: _,
            top,
            top_before_distinct: _,
            projection: items,
            exclude: _,
            into: _,
            from,
            lateral_views,
            prewhere,
            selection,
            connect_by,
            group_by,
            cluster_by,
            distribute_by,
            sort_by,
            having,
            named_window,
            qualify,
            window_before_qualify: _,
            value_table_mode: _,
            flavor: _,
        } = select;
        for item in items {
            self.select_item(item, projection)?;
        }
        for table in from {
            self.table_with_joins(table)?;
        }
        self.scan(lateral_views, Mode::Value(Place::TableFunction))?;
        self.scan(distinct, Mode::Filter)?;
        self.scan(top, Mode::Filter)?;
        self.scan(prewhere, Mode::Filter)?;
        self.scan(selection, Mode::Filter)?;
        self.scan(connect_by, Mode::Filter)?;
        self.scan(group_by, Mode::Filter)?;
        self.scan(cluster_by, Mode::Filter)?;
        self.scan(distribute_by, Mode::Filter)?;
        self.scan(sort_by, Mode::Filter)?;
        self.scan(having, Mode::Filter)?;
        self.scan(named_window, Mode::Filter)?;
        self.scan(qualify, Mode::Filter)
    }

    fn select_item(&self, item: &SelectItem, projection: Projection) -> Result<()> {
        let value = Mode::Value(projection.place());
        match item {
            SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, alias: _ } => {
                if projection == Projection::Result && is_bare_column(expr) {
                    return Ok(());
                }
                self.scan(expr, value)
            }
            SelectItem::ExprWithAliases { expr, aliases: _ } => self.scan(expr, value),
            SelectItem::QualifiedWildcard(kind, options) => {
                self.scan(kind, value)?;
                self.scan(options, value)?;
                self.wildcard(projection)
            }
            SelectItem::Wildcard(options) => {
                self.scan(options, value)?;
                self.wildcard(projection)
            }
        }
    }

    /// Sem o catálogo não dá para saber se o `*` traz uma coluna protegida.
    fn wildcard(&self, projection: Projection) -> Result<()> {
        match projection {
            Projection::Result | Projection::NamedSource => Ok(()),
            Projection::Renamed(place) => Err(blocked("*", place)),
        }
    }

    fn table_with_joins(&self, table: &TableWithJoins) -> Result<()> {
        let TableWithJoins { relation, joins } = table;
        self.table_factor(relation)?;
        for join in joins {
            let Join {
                relation,
                global: _,
                join_operator,
            } = join;
            self.table_factor(relation)?;
            self.scan(join_operator, Mode::Filter)?;
        }
        Ok(())
    }

    fn table_factor(&self, factor: &TableFactor) -> Result<()> {
        match factor {
            TableFactor::Derived {
                lateral: _,
                subquery,
                alias,
                sample,
            } => {
                self.query(subquery, source_projection(alias.as_ref()))?;
                self.scan(sample, Mode::Filter)
            }
            TableFactor::NestedJoin {
                table_with_joins,
                alias: _,
            } => self.table_with_joins(table_with_joins),
            // Tabela comum não tem expressão; as demais recebem valores como argumento.
            TableFactor::Table { .. }
            | TableFactor::TableFunction { .. }
            | TableFactor::Function { .. }
            | TableFactor::UNNEST { .. }
            | TableFactor::JsonTable { .. }
            | TableFactor::OpenJsonTable { .. }
            | TableFactor::Pivot { .. }
            | TableFactor::Unpivot { .. }
            | TableFactor::UnpivotExpr { .. }
            | TableFactor::MatchRecognize { .. }
            | TableFactor::XmlTable { .. }
            | TableFactor::SemanticView { .. } => {
                self.scan(factor, Mode::Value(Place::TableFunction))
            }
        }
    }

    fn insert(&self, insert: &Insert) -> Result<()> {
        if let Some(source) = &insert.source {
            self.query(source, Projection::Renamed(Place::WrittenValue))?;
        }
        for assignment in &insert.assignments {
            self.assignment(assignment)?;
        }
        if let Some(OnInsert::DuplicateKeyUpdate(assignments)) = &insert.on {
            for assignment in assignments {
                self.assignment(assignment)?;
            }
        }
        Ok(())
    }

    fn update(&self, update: &Update) -> Result<()> {
        self.table_with_joins(&update.table)?;
        for assignment in &update.assignments {
            self.assignment(assignment)?;
        }
        self.scan(&update.from, Mode::Filter)?;
        self.scan(&update.selection, Mode::Filter)?;
        self.scan(&update.order_by, Mode::Filter)?;
        self.scan(&update.limit, Mode::Filter)
    }

    fn assignment(&self, assignment: &Assignment) -> Result<()> {
        let own_column = match &assignment.target {
            AssignmentTarget::ColumnName(name) => last_object_ident(name),
            AssignmentTarget::Tuple(_) => None,
        };
        self.scan_with(
            &assignment.value,
            Mode::Value(Place::WrittenValue),
            own_column.as_deref(),
        )
    }

    fn scan<T: Visit>(&self, node: &T, mode: Mode) -> Result<()> {
        self.scan_with(node, mode, None)
    }

    fn scan_with<T: Visit>(&self, node: &T, mode: Mode, own_column: Option<&str>) -> Result<()> {
        let mut scanner = Scanner {
            walker: self,
            mode,
            own_column,
            handed_off: Vec::new(),
            exempt_depth: 0,
            assignment_depth: 0,
        };
        match node.visit(&mut scanner) {
            ControlFlow::Continue(()) => Ok(()),
            ControlFlow::Break(err) => Err(err),
        }
    }
}

/// O que o valor de uma expressão vira.
#[derive(Debug, Clone, Copy)]
enum Mode {
    /// Só decide linhas ou ordem; o valor não volta.
    Filter,
    /// Volta no resultado, a partir da parte indicada.
    Value(Place),
}

/// Procura colunas protegidas numa expressão; uma subquery que produz valor volta para o
/// `Walker`, e as demais seguem com o mesmo modo.
struct Scanner<'w, 'r> {
    walker: &'w Walker<'r>,
    mode: Mode,
    /// Coluna que recebe o valor numa atribuição: lê-la de volta não expõe nada.
    own_column: Option<&'w str>,
    /// Uma entrada por subquery aberta: `true` quando o `Walker` cuida dela.
    handed_off: Vec<bool>,
    exempt_depth: usize,
    assignment_depth: usize,
}

impl Scanner<'_, '_> {
    fn inside_handed_off(&self) -> bool {
        self.handed_off.contains(&true)
    }

    fn returns_value(&self) -> bool {
        let value_mode = match self.mode {
            Mode::Value(_) => true,
            Mode::Filter => false,
        };
        value_mode && self.exempt_depth == 0
    }

    fn check(&self, column: &str) -> ControlFlow<DbgateError> {
        if !self.walker.is_protected(column) {
            return ControlFlow::Continue(());
        }
        let is_own_column = self
            .own_column
            .is_some_and(|own| own.eq_ignore_ascii_case(column));
        if is_own_column && self.assignment_depth == 0 {
            return ControlFlow::Continue(());
        }
        if self.assignment_depth > 0 {
            return ControlFlow::Break(blocked(column, Place::Assignment));
        }
        match self.mode {
            Mode::Value(place) if self.exempt_depth == 0 => {
                ControlFlow::Break(blocked(column, place))
            }
            Mode::Value(_) | Mode::Filter => ControlFlow::Continue(()),
        }
    }
}

impl Visitor for Scanner<'_, '_> {
    type Break = DbgateError;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        let hand_off = !self.inside_handed_off() && self.returns_value();
        if hand_off
            && let Err(err) = self
                .walker
                .query(query, Projection::Renamed(Place::ValueSubquery))
        {
            return ControlFlow::Break(err);
        }
        self.handed_off.push(hand_off);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.handed_off.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if self.inside_handed_off() {
            return ControlFlow::Continue(());
        }
        if is_assignment(expr) {
            self.assignment_depth += 1;
        }
        if hides_value(expr) {
            self.exempt_depth += 1;
        }
        match expr {
            Expr::Identifier(ident) => self.check(&ident.value),
            Expr::CompoundIdentifier(parts) => match parts.last() {
                Some(column) => self.check(&column.value),
                None => ControlFlow::Continue(()),
            },
            Expr::MatchAgainst { columns, .. } => {
                for column in columns {
                    if let Some(name) = last_object_ident(column) {
                        self.check(&name)?;
                    }
                }
                ControlFlow::Continue(())
            }
            _ => ControlFlow::Continue(()),
        }
    }

    fn post_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if self.inside_handed_off() {
            return ControlFlow::Continue(());
        }
        if is_assignment(expr) {
            self.assignment_depth -= 1;
        }
        if hides_value(expr) {
            self.exempt_depth -= 1;
        }
        ControlFlow::Continue(())
    }
}

fn is_bare_column(expr: &Expr) -> bool {
    matches!(expr, Expr::Identifier(_) | Expr::CompoundIdentifier(_))
}

fn is_assignment(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::BinaryOp {
            op: BinaryOperator::Assignment,
            ..
        }
    )
}

/// Devolve só uma contagem ou se o valor é nulo.
fn hides_value(expr: &Expr) -> bool {
    match expr {
        Expr::IsNull(_) | Expr::IsNotNull(_) => true,
        Expr::Function(function) => {
            last_object_ident(&function.name).is_some_and(|name| name.eq_ignore_ascii_case("count"))
        }
        _ => false,
    }
}
