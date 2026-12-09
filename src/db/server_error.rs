//! Texto de erro do MySQL que chega a quem fez a consulta.
//!
//! Várias mensagens do servidor repetem um valor lido da tabela, fora do alcance do Output
//! Engine: `XPATH syntax error: '…'` (`EXTRACTVALUE`, `UPDATEXML`), `Duplicate entry '…'`,
//! `Malformed GTID set specification '…'`, `Incorrect … value: '…'`. Por isso o texto só
//! passa nos códigos cuja mensagem cita apenas o SQL enviado, o catálogo ou a sessão; os
//! demais viram uma mensagem com o número e o SQLSTATE.

use sqlx::error::DatabaseError;
use sqlx::mysql::MySqlDatabaseError;

use crate::db::mysql::sanitize_error;

/// Texto do erro do servidor como o dbgate o repassa, sem a senha da conexão.
pub(crate) fn describe(error: &dyn DatabaseError, secret: &str) -> String {
    let Some(mysql) = error.try_downcast_ref::<MySqlDatabaseError>() else {
        return withheld(None, error.code().as_deref());
    };
    let text = client_text(mysql.number(), mysql.code(), mysql.message());
    sanitize_error(&text, secret)
}

/// Texto do servidor quando o código só cita o SQL, o catálogo ou a sessão; senão, a
/// mensagem que omite o texto.
pub fn client_text(number: u16, sqlstate: Option<&str>, message: &str) -> String {
    if !cites_only_statement_or_catalog(number) {
        return withheld(Some(number), sqlstate);
    }
    match sqlstate {
        Some(state) => format!("{number} ({state}): {message}"),
        None => format!("{number}: {message}"),
    }
}

fn withheld(number: Option<u16>, sqlstate: Option<&str>) -> String {
    let number = number.map_or_else(|| "?".to_string(), |n| n.to_string());
    let sqlstate = sqlstate.unwrap_or("?");
    format!(
        "{number} ({sqlstate}): texto do servidor omitido porque pode repetir valores da tabela"
    )
}

/// Lista fechada: um código novo só entra depois de conferir que a mensagem dele não
/// interpola valor de linha.
fn cites_only_statement_or_catalog(number: u16) -> bool {
    match number {
        // Conta, privilégio e banco.
        1044 | 1045 | 1046 | 1049 | 1142 | 1143 | 1227
        // Nome de coluna, tabela, alias ou função vindo do SQL.
        | 1052 | 1054 | 1060 | 1066 | 1109 | 1146 | 1176 | 1247 | 1248 | 1305 | 1356 | 1630
        // Sintaxe e forma da consulta.
        | 1055 | 1064 | 1111 | 1140 | 1210 | 1221 | 1222 | 1235 | 1241 | 1242 | 1582 | 1583 | 3065
        // Collation.
        | 1267 | 1270 | 1271
        // Sessão: leitura apenas, travas, tempo e interrupção.
        | 1205 | 1213 | 1290 | 1317 | 1792 | 3024 => true,
        _ => false,
    }
}
