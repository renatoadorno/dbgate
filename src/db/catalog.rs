//! Consultas internas do dbgate ao catálogo (`information_schema`, `performance_schema`,
//! `sys`): texto fixo no código e valores sempre ligados como parâmetro.

use sqlx::MySql;
use sqlx::mysql::MySqlArguments;
use sqlx::query::Query;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CatalogParam {
    Text(String),
    Uint(u64),
}

/// SQL estático com parâmetros; entrada externa nunca é concatenada ao texto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogQuery {
    sql: &'static str,
    params: Vec<CatalogParam>,
}

impl CatalogQuery {
    /// Consulta sem parâmetros ligados ainda.
    pub fn new(sql: &'static str) -> Self {
        Self {
            sql,
            params: Vec::new(),
        }
    }

    /// Liga o próximo `?` a um texto.
    pub fn bind_text(self, value: impl Into<String>) -> Self {
        self.with_param(CatalogParam::Text(value.into()))
    }

    /// Liga o próximo `?` a um inteiro sem sinal.
    pub fn bind_uint(self, value: u64) -> Self {
        self.with_param(CatalogParam::Uint(value))
    }

    /// Texto fixo da consulta.
    pub fn sql(&self) -> &'static str {
        self.sql
    }

    fn with_param(self, param: CatalogParam) -> Self {
        let mut params = self.params;
        params.push(param);
        Self {
            sql: self.sql,
            params,
        }
    }

    pub(crate) fn to_query(&self) -> Query<'static, MySql, MySqlArguments> {
        let mut query = sqlx::query(self.sql);
        for param in &self.params {
            query = match param {
                CatalogParam::Text(value) => query.bind(value.clone()),
                CatalogParam::Uint(value) => query.bind(*value),
            };
        }
        query
    }
}
