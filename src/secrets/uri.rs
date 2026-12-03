//! Parsing validado de URIs MySQL (`mysql://usuario:senha@host:porta/banco`).

use url::Url;

use crate::core::constants::DEFAULT_MYSQL_PORT;
use crate::core::error::{DbgateError, Result};
use crate::core::model::{DatabaseName, DbUser, Host, SecretString, TlsMode};

/// Componentes validados extraídos de uma URI MySQL.
#[derive(Debug)]
pub struct MysqlUri {
    /// Endereço do servidor validado.
    pub host: Host,
    /// Porta TCP do servidor.
    pub port: u16,
    /// Usuário autenticado validado.
    pub user: DbUser,
    /// Senha protegida em memória.
    pub password: SecretString,
    /// Nome do banco de dados validado.
    pub database: DatabaseName,
    /// Modo TLS extraído de query params (`ssl-mode` / `sslmode`), se informado.
    pub tls_mode: Option<TlsMode>,
}

/// Interpreta e valida uma URI no formato `mysql://usuario:senha@host:3306/banco`.
pub fn parse_mysql_uri(uri: &str) -> Result<MysqlUri> {
    let url = parse_mysql_url(uri)?;
    let (user, password) = extract_uri_credentials(&url)?;
    let host = extract_uri_host(&url)?;
    let database = extract_uri_database(&url)?;
    let port = url.port().unwrap_or(DEFAULT_MYSQL_PORT);
    let tls_mode = extract_tls_mode(&url)?;

    Ok(MysqlUri {
        host,
        port,
        user,
        password,
        database,
        tls_mode,
    })
}

fn parse_mysql_url(uri: &str) -> Result<Url> {
    let uri = uri.trim();
    if uri.is_empty() {
        return Err(DbgateError::InvalidUri {
            reason: "a URI está vazia".to_string(),
        });
    }

    let url = Url::parse(uri).map_err(|err| DbgateError::InvalidUri {
        reason: format!("não foi possível interpretar a URL ({err})"),
    })?;

    if url.scheme() != "mysql" {
        return Err(DbgateError::InvalidUri {
            reason: format!(
                "esquema \"{}\" não suportado; apenas `mysql://` é aceito",
                url.scheme()
            ),
        });
    }

    Ok(url)
}

fn extract_uri_host(url: &Url) -> Result<Host> {
    let Some(host) = url.host_str() else {
        return Err(DbgateError::InvalidUri {
            reason: "host ausente na URI".to_string(),
        });
    };
    Host::parse(host)
}

fn extract_uri_credentials(url: &Url) -> Result<(DbUser, SecretString)> {
    let user = percent_decode(url.username())?;
    let user = DbUser::parse(user).map_err(|_| DbgateError::InvalidUri {
        reason: "usuário ausente na URI".to_string(),
    })?;

    let password = match url.password() {
        Some(secret) => SecretString::new(percent_decode(secret)?),
        None => SecretString::empty(),
    };

    Ok((user, password))
}

fn extract_uri_database(url: &Url) -> Result<DatabaseName> {
    let database = percent_decode(url.path().trim_start_matches('/'))?;
    if database.is_empty() || database.contains('/') {
        return Err(DbgateError::InvalidUri {
            reason: "nome do banco ausente ou inválido no caminho da URI".to_string(),
        });
    }
    DatabaseName::parse(database)
}

fn extract_tls_mode(url: &Url) -> Result<Option<TlsMode>> {
    let mut tls_mode = None;
    for (key, value) in url.query_pairs() {
        if key.eq_ignore_ascii_case("ssl-mode") || key.eq_ignore_ascii_case("sslmode") {
            tls_mode = Some(parse_tls_mode_param(&value)?);
        }
    }
    Ok(tls_mode)
}

fn parse_tls_mode_param(value: &str) -> Result<TlsMode> {
    match value.to_ascii_lowercase().as_str() {
        "disabled" | "disable" | "false" | "0" => Ok(TlsMode::Disabled),
        "preferred" | "prefer" => Ok(TlsMode::Preferred),
        "required" | "require" | "true" | "1" => Ok(TlsMode::Required),
        "verify_ca" | "verify-ca" => Ok(TlsMode::VerifyCa),
        "verify_identity" | "verify-identity" | "verify_full" | "verify-full" => {
            Ok(TlsMode::VerifyIdentity)
        }
        other => Err(DbgateError::InvalidUri {
            reason: format!("valor de ssl-mode desconhecido: \"{other}\""),
        }),
    }
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;

    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(DbgateError::InvalidUri {
                    reason: "sequência percent-encoding incompleta na URI".to_string(),
                });
            }
            let hi = hex_digit(bytes[idx + 1])?;
            let lo = hex_digit(bytes[idx + 2])?;
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }

    String::from_utf8(out).map_err(|_| DbgateError::InvalidUri {
        reason: "sequência UTF-8 inválida após decodificação da URI".to_string(),
    })
}

fn hex_digit(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(DbgateError::InvalidUri {
            reason: "caractere hexadecimal inválido em percent-encoding na URI".to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::error::ErrorCode;

    #[test]
    fn parse_mysql_uri_with_encoded_password_and_tls() {
        let uri = parse_mysql_uri(
            "mysql://ro_user:p%40ss%2Fword%231@mysql.prod.local:3307/orders_db?ssl-mode=verify-identity",
        )
        .expect("URI válida");

        assert_eq!(uri.host.as_str(), "mysql.prod.local");
        assert_eq!(uri.port, 3307);
        assert_eq!(uri.user.as_str(), "ro_user");
        assert_eq!(uri.password.expose_secret(), "p@ss/word#1");
        assert_eq!(uri.database.as_str(), "orders_db");
        assert_eq!(uri.tls_mode, Some(TlsMode::VerifyIdentity));
    }

    #[test]
    fn parse_mysql_uri_rejects_invalid_scheme_or_missing_db() {
        let err_scheme = parse_mysql_uri("postgres://user:pass@localhost:5432/db").unwrap_err();
        assert_eq!(err_scheme.code(), ErrorCode::InvalidUri);

        let err_db = parse_mysql_uri("mysql://user:pass@localhost:3306/").unwrap_err();
        assert_eq!(err_db.code(), ErrorCode::InvalidUri);
    }
}
