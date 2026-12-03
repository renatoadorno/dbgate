//! Constantes compartilhadas entre múltiplos módulos do `dbgate`.

/// Porta padrão do servidor MySQL.
pub const DEFAULT_MYSQL_PORT: u16 = 3306;

/// Conjunto de caracteres padrão nas sessões MySQL.
pub const DEFAULT_MYSQL_CHARSET: &str = "utf8mb4";

/// Limite padrão de conexões simultâneas por pool.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 5;

/// Timeout padrão de abertura de conexão em milissegundos.
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;

/// Timeout padrão de ociosidade de conexão no pool em milissegundos.
pub const DEFAULT_IDLE_TIMEOUT_MS: u64 = 30_000;

/// Timeout padrão de execução de consulta em milissegundos.
pub const DEFAULT_QUERY_TIMEOUT_MS: u64 = 15_000;

/// Timeout mínimo aceito na validação de conexões em milissegundos.
pub const MIN_TIMEOUT_MS: u64 = 100;

/// Limite máximo padrão de linhas por consulta de leitura.
pub const DEFAULT_MAX_ROWS: u64 = 500;

/// Limite máximo padrão de linhas afetadas em mutações futuras.
pub const DEFAULT_MAX_AFFECTED_ROWS: u64 = 50;

/// Tamanho máximo padrão de uma consulta SQL em bytes.
pub const DEFAULT_MAX_QUERY_BYTES: usize = 32 * 1024;

/// Limite máximo padrão de linhas examinadas para futuro preflight EXPLAIN.
pub const DEFAULT_MAX_EXAMINED_ROWS: u64 = 100_000;

/// Quantidade padrão de linhas retornadas inline no motor de saída.
pub const DEFAULT_MAX_INLINE_ROWS: usize = 25;

/// Orçamento padrão de payload em bytes no motor de saída.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 16 * 1024;

/// Limite padrão de caracteres por célula no motor de saída.
pub const DEFAULT_MAX_CELL_CHARS: usize = 500;
