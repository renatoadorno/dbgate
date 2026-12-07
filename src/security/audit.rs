//! Trilha de auditoria local em JSONL: uma linha por operação que vai ao banco, sem senha e
//! sem valores de dados (o SQL sai com os literais trocados por `?`).

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::core::context::{ExecutionContext, ExecutionSource};
use crate::core::error::{DbgateError, ErrorCode, Result};
use crate::core::model::{ConnectionAlias, ConnectionConfig, Environment};
use crate::core::private_fs::{ensure_private_dir, user_dir};
use crate::security::literals::mask_literals;

const LOG_FILE: &str = "audit.jsonl";
const ROTATED_FILE: &str = "audit.jsonl.1";
const LOCK_FILE: &str = "audit.lock";

/// Operação registrada, com o nome da tool MCP equivalente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOperation {
    /// `query` / `run_query`.
    RunQuery,
    /// `explain` / `explain_query`.
    ExplainQuery,
    /// `tables` / `list_tables`.
    ListTables,
    /// `tables --details` / `list_table_details`.
    ListTableDetails,
    /// `schema` de uma tabela / `get_table_schema`.
    GetTableSchema,
    /// `schema` de várias tabelas / `get_tables_schema`.
    GetTablesSchema,
    /// `indexes` / `get_table_indexes`.
    GetTableIndexes,
    /// `relations` / `get_table_relations`.
    GetTableRelations,
    /// `summary` / `get_database_summary`.
    GetDatabaseSummary,
    /// `count` / `count_table_records`.
    CountTableRecords,
    /// `json-schema` / `generate_table_json_schema`.
    GenerateTableJsonSchema,
    /// `processlist` / `show_process_list`.
    ShowProcessList,
    /// `locks` / `get_lock_waits`.
    GetLockWaits,
    /// `slow-queries` / `get_slowest_queries`.
    GetSlowestQueries,
    /// `fragmented` / `find_fragmented_tables`.
    FindFragmentedTables,
    /// `unused-indexes` / `find_unused_indexes`.
    FindUnusedIndexes,
    /// `redundant-indexes` / `find_redundant_indexes`.
    FindRedundantIndexes,
}

impl AuditOperation {
    /// Nome da tool MCP, o mesmo gravado na trilha.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RunQuery => "run_query",
            Self::ExplainQuery => "explain_query",
            Self::ListTables => "list_tables",
            Self::ListTableDetails => "list_table_details",
            Self::GetTableSchema => "get_table_schema",
            Self::GetTablesSchema => "get_tables_schema",
            Self::GetTableIndexes => "get_table_indexes",
            Self::GetTableRelations => "get_table_relations",
            Self::GetDatabaseSummary => "get_database_summary",
            Self::CountTableRecords => "count_table_records",
            Self::GenerateTableJsonSchema => "generate_table_json_schema",
            Self::ShowProcessList => "show_process_list",
            Self::GetLockWaits => "get_lock_waits",
            Self::GetSlowestQueries => "get_slowest_queries",
            Self::FindFragmentedTables => "find_fragmented_tables",
            Self::FindUnusedIndexes => "find_unused_indexes",
            Self::FindRedundantIndexes => "find_redundant_indexes",
        }
    }
}

/// Desfecho de uma operação.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditDecision {
    /// Executou e entregou o resultado.
    Allow,
    /// Barrada pela política: Query Guard, preflight ou conexão de produção.
    Deny,
    /// Falhou por outro motivo: banco, rede ou entrada inválida.
    Error,
}

impl AuditDecision {
    /// Rótulo gravado na trilha.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Error => "error",
        }
    }
}

/// O que o pedido trouxe, antes de qualquer acesso ao banco.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSubject<'a> {
    /// Operação pedida.
    pub operation: AuditOperation,
    /// SQL do chamador, quando a operação recebe um.
    pub sql: Option<&'a str>,
    /// Tabelas citadas pelo nome.
    pub tables: Vec<String>,
}

/// Conexão em que a operação rodou, ou a pedida quando nem chegou a ser resolvida.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditTarget {
    /// Apelido da conexão.
    pub connection: Option<String>,
    /// Ambiente da conexão resolvida.
    pub environment: Option<Environment>,
}

impl AuditTarget {
    /// Conexão resolvida no cofre.
    pub fn resolved(config: &ConnectionConfig) -> Self {
        Self {
            connection: Some(config.alias.to_string()),
            environment: Some(config.environment),
        }
    }

    /// Apelido pedido que não chegou a ser resolvido.
    pub fn requested(alias: Option<&ConnectionAlias>) -> Self {
        Self {
            connection: alias.map(ToString::to_string),
            environment: None,
        }
    }
}

/// Uma linha da trilha.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Fim da operação, em UTC.
    pub ts: DateTime<Utc>,
    /// Id da requisição, o mesmo do contexto de execução.
    pub request_id: Uuid,
    /// Origem: `cli` ou `mcp`.
    pub source: ExecutionSource,
    /// Apelido da conexão.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    /// Ambiente da conexão.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<Environment>,
    /// Operação.
    pub operation: AuditOperation,
    /// SQL do chamador com os literais trocados por `?` e sem comentários.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    /// Início do SHA-256 do SQL mascarado: agrupa consultas de mesmo formato.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql_hash: Option<String>,
    /// Tabelas citadas pelo nome.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<String>,
    /// Desfecho.
    pub decision: AuditDecision,
    /// Código do erro, quando houve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    /// Linhas lidas do banco, quando executou.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u64>,
    /// Duração total, do pedido à resposta.
    pub duration_ms: u64,
}

impl AuditRecord {
    /// Monta a linha a partir do pedido e do desfecho; o SQL é mascarado aqui.
    pub fn new(
        ctx: &ExecutionContext,
        subject: AuditSubject<'_>,
        target: AuditTarget,
        outcome: std::result::Result<u64, &DbgateError>,
        duration: Duration,
    ) -> Self {
        let normalized = subject.sql.map(normalize_sql);
        let sql_hash = normalized.as_deref().map(fingerprint);
        let sql = normalized.map(shorten);
        let (decision, code, rows) = match outcome {
            Ok(rows) => (AuditDecision::Allow, None, Some(rows)),
            Err(err) => {
                let code = err.code();
                let decision = if code.is_policy_denial() {
                    AuditDecision::Deny
                } else {
                    AuditDecision::Error
                };
                (decision, Some(code), None)
            }
        };
        Self {
            ts: Utc::now(),
            request_id: ctx.request_id,
            source: ctx.source,
            connection: target.connection,
            environment: target.environment,
            operation: subject.operation,
            sql,
            sql_hash,
            tables: subject.tables,
            decision,
            code,
            rows,
            duration_ms: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        }
    }
}

/// Literais viram `?` e espaços em sequência viram um: consultas de mesmo formato, mesmo hash.
fn normalize_sql(raw: &str) -> String {
    let masked = mask_literals(raw);
    let mut normalized = String::with_capacity(masked.len());
    for word in masked.split_whitespace() {
        if !normalized.is_empty() {
            normalized.push(' ');
        }
        normalized.push_str(word);
    }
    normalized
}

/// O hash cobre o texto todo; a linha guarda só o começo de um SQL enorme.
fn shorten(sql: String) -> String {
    const MAX_SQL_CHARS: usize = 2048;
    let Some((cut, _)) = sql.char_indices().nth(MAX_SQL_CHARS) else {
        return sql;
    };
    let mut short = sql[..cut].to_string();
    short.push('…');
    short
}

fn fingerprint(masked_sql: &str) -> String {
    const VISIBLE_BYTES: usize = 8;
    let digest = Sha256::digest(masked_sql.as_bytes());
    let mut hex = String::with_capacity(VISIBLE_BYTES * 2);
    for byte in digest.iter().take(VISIBLE_BYTES) {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Linhas lidas da trilha, da mais antiga para a mais nova.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditReading {
    /// Registros que passaram no filtro.
    pub records: Vec<AuditRecord>,
    /// Linhas que não puderam ser lidas (corrompidas ou de outra versão).
    pub unreadable: usize,
}

/// Diretório privado (`0700`) com a trilha e uma rotação anterior.
#[derive(Debug, Clone)]
pub struct AuditLog {
    dir: PathBuf,
    max_file_bytes: u64,
}

impl AuditLog {
    /// Tamanho em que o arquivo atual vira `audit.jsonl.1`, substituindo a rotação anterior.
    pub const DEFAULT_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

    /// Abre em `$XDG_STATE_HOME/dbgate/audit` ou no diretório de estado ou dados do sistema.
    pub fn open_default() -> Result<Self> {
        let base = user_dir("XDG_STATE_HOME", || {
            dirs::state_dir().or_else(dirs::data_local_dir)
        });
        let Some(base) = base else {
            return Err(DbgateError::AuditLogError {
                details: "diretório de estado do sistema não encontrado (defina `XDG_STATE_HOME`)."
                    .to_string(),
            });
        };
        Self::open(
            base.join("dbgate").join("audit"),
            Self::DEFAULT_MAX_FILE_BYTES,
        )
    }

    /// Abre a trilha num diretório, criando-o ou fechando suas permissões.
    pub fn open(dir: PathBuf, max_file_bytes: u64) -> Result<Self> {
        ensure_private_dir(&dir).map_err(|err| io_failure("preparar o diretório", &dir, err))?;
        Ok(Self {
            dir,
            max_file_bytes,
        })
    }

    /// Diretório da trilha.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Acrescenta uma linha, rotacionando antes se o arquivo passaria do teto.
    pub fn append(&self, record: &AuditRecord) -> Result<()> {
        let mut line = serde_json::to_vec(record).map_err(|err| DbgateError::AuditLogError {
            details: err.to_string(),
        })?;
        line.push(b'\n');

        // CLI, servidor MCP e tools em paralelo gravam juntos: sem a trava, duas rotações
        // simultâneas jogariam fora a anterior. A trava solta quando `lock` sai de escopo.
        let lock_path = self.dir.join(LOCK_FILE);
        let lock = open_private(&lock_path, OpenOptions::new().write(true))?;
        lock.lock()
            .map_err(|err| io_failure("travar", &lock_path, err))?;

        let path = self.dir.join(LOG_FILE);
        self.rotate_if_full(&path, line.len())?;
        let mut file = open_private(&path, OpenOptions::new().append(true))?;
        file.write_all(&line)
            .map_err(|err| io_failure("gravar", &path, err))
    }

    /// As últimas `tail` linhas da conexão pedida (ou de todas), da rotação ao arquivo atual.
    pub fn read_recent(&self, connection: Option<&str>, tail: usize) -> Result<AuditReading> {
        let mut records = VecDeque::with_capacity(tail.min(1024));
        let mut unreadable = 0;
        for name in [ROTATED_FILE, LOG_FILE] {
            let path = self.dir.join(name);
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(io_failure("ler", &path, err)),
            };
            for line in BufReader::new(file).split(b'\n') {
                let line = line.map_err(|err| io_failure("ler", &path, err))?;
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let Ok(record) = serde_json::from_slice::<AuditRecord>(&line) else {
                    unreadable += 1;
                    continue;
                };
                let wanted = match connection {
                    Some(alias) => record.connection.as_deref() == Some(alias),
                    None => true,
                };
                if !wanted {
                    continue;
                }
                records.push_back(record);
                if records.len() > tail {
                    records.pop_front();
                }
            }
        }
        Ok(AuditReading {
            records: records.into(),
            unreadable,
        })
    }

    fn rotate_if_full(&self, path: &Path, incoming: usize) -> Result<()> {
        let size = match fs::metadata(path) {
            Ok(metadata) => metadata.len(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(io_failure("ler", path, err)),
        };
        if size.saturating_add(incoming as u64) <= self.max_file_bytes {
            return Ok(());
        }
        let rotated = self.dir.join(ROTATED_FILE);
        fs::rename(path, &rotated).map_err(|err| io_failure("rotacionar", path, err))
    }
}

fn open_private(path: &Path, options: &mut OpenOptions) -> Result<File> {
    options.create(true);
    #[cfg(unix)]
    {
        const PRIVATE_FILE_MODE: u32 = 0o600;
        std::os::unix::fs::OpenOptionsExt::mode(options, PRIVATE_FILE_MODE);
    }
    options
        .open(path)
        .map_err(|err| io_failure("abrir", path, err))
}

fn io_failure(action: &str, path: &Path, err: io::Error) -> DbgateError {
    DbgateError::AuditLogError {
        details: format!("não foi possível {action} {}: {err}", path.display()),
    }
}
