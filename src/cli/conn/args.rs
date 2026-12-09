//! Definições de argumentos `clap` para o grupo de comandos `dbgate conn`.

use clap::{Args, Subcommand};

use crate::core::constants::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_MAX_CONNECTIONS, DEFAULT_MYSQL_CHARSET, DEFAULT_MYSQL_PORT,
    DEFAULT_QUERY_TIMEOUT_MS,
};
use crate::core::model::{
    DefaultAssignment, Environment, PoolConfig, PreflightMode, ProdDefaultPolicy, SecurityProfile,
    TlsMode,
};

/// Argumentos do comando `dbgate conn`.
#[derive(Debug, Args)]
pub struct ConnArgs {
    /// Ação a executar sobre as conexões do cofre.
    #[command(subcommand)]
    pub action: ConnAction,
}

/// Subcomandos disponíveis para gestão de conexões no cofre do sistema.
#[derive(Debug, Subcommand)]
pub enum ConnAction {
    /// Adiciona uma nova conexão MySQL ao cofre do sistema (interativo ou via flags).
    Add(Box<AddArgs>),

    /// Importa uma conexão a partir de uma URI `mysql://...` lida via stdin ou prompt mascarado.
    Import(Box<ImportArgs>),

    /// Lista todas as conexões cadastradas no cofre (sem exibir senhas).
    List(ListArgs),

    /// Exibe detalhes completos de uma conexão (com senha sempre oculta).
    Show(ShowArgs),

    /// Testa conectividade, TLS negociado, privilégios e disponibilidade de monitoramento.
    Test(TestArgs),

    /// Edita uma conexão existente no cofre (via flags ou assistente interativo).
    Edit(Box<EditArgs>),

    /// Remove uma conexão do cofre do sistema.
    Remove(RemoveArgs),

    /// Exibe, define ou limpa a conexão padrão.
    Default(DefaultArgs),
}

/// Argumentos do subcomando `dbgate conn add`.
#[derive(Debug, Args)]
pub struct AddArgs {
    /// Apelido único da conexão (ex.: local-dev, staging-ro, prod-ro).
    pub alias: Option<String>,

    /// Nome amigável da conexão.
    #[arg(long)]
    pub display_name: Option<String>,

    /// Descrição curta da finalidade da conexão.
    #[arg(long)]
    pub description: Option<String>,

    /// Ambiente da conexão (dev, staging ou prod).
    #[arg(long = "env", value_enum)]
    pub environment: Option<Environment>,

    /// Endereço do servidor MySQL.
    #[arg(long)]
    pub host: Option<String>,

    /// Porta do servidor MySQL.
    #[arg(long, default_value_t = DEFAULT_MYSQL_PORT)]
    pub port: u16,

    /// Usuário de autenticação no MySQL.
    #[arg(long)]
    pub user: Option<String>,

    /// Nome do banco de dados padrão.
    #[arg(long)]
    pub database: Option<String>,

    /// Codificação da sessão.
    #[arg(long, default_value = DEFAULT_MYSQL_CHARSET)]
    pub charset: String,

    /// Modo TLS da conexão.
    #[arg(long = "tls", value_enum)]
    pub tls_mode: Option<TlsMode>,

    /// Caminho do certificado CA (usado com `verify-ca` ou `verify-identity`).
    #[arg(long)]
    pub ca_cert: Option<String>,

    /// Lê a senha a partir do stdin (evita expor a senha no histórico do shell).
    #[arg(long, conflicts_with_all = ["password_env", "allow_empty_password"])]
    pub password_stdin: bool,

    /// Lê a senha da variável de ambiente informada.
    #[arg(long, value_name = "VAR", conflicts_with_all = ["password_stdin", "allow_empty_password"])]
    pub password_env: Option<String>,

    /// Permite cadastrar senha vazia em modo não interativo.
    #[arg(long)]
    pub allow_empty_password: bool,

    /// Limites do pool de conexões.
    #[command(flatten)]
    pub pool: PoolFlags,

    /// Definição da conexão padrão.
    #[command(flatten)]
    pub default: DefaultFlags,

    /// Testa a conexão antes de salvar no cofre.
    #[arg(long)]
    pub test: bool,
}

/// Limites do pool de conexões informados no cadastro.
#[derive(Debug, Args)]
pub struct PoolFlags {
    /// Número máximo de conexões no pool.
    #[arg(long, default_value_t = DEFAULT_MAX_CONNECTIONS)]
    pub max_connections: u32,

    /// Timeout de conexão em milissegundos.
    #[arg(long, default_value_t = DEFAULT_CONNECT_TIMEOUT_MS)]
    pub connect_timeout_ms: u64,

    /// Timeout de execução de consulta em milissegundos.
    #[arg(long, default_value_t = DEFAULT_QUERY_TIMEOUT_MS)]
    pub query_timeout_ms: u64,
}

impl PoolFlags {
    /// Monta a configuração do pool com o timeout de ociosidade padrão.
    pub fn to_config(&self) -> PoolConfig {
        let Self {
            max_connections,
            connect_timeout_ms,
            query_timeout_ms,
        } = *self;
        PoolConfig {
            max_connections,
            connect_timeout_ms,
            query_timeout_ms,
            ..PoolConfig::default()
        }
    }
}

/// Flags que definem a nova conexão como padrão.
#[derive(Debug, Args)]
pub struct DefaultFlags {
    /// Define esta conexão como padrão após cadastrar.
    #[arg(long)]
    pub set_default: bool,

    /// Autoriza explicitamente definir uma conexão `prod` como padrão.
    #[arg(long)]
    pub allow_prod_default: bool,
}

impl DefaultFlags {
    /// Política de produção pedida pela flag `--allow-prod-default`.
    pub fn prod_policy(&self) -> ProdDefaultPolicy {
        ProdDefaultPolicy::from_allow_flag(self.allow_prod_default)
    }

    /// Atribuição de padrão pedida pela flag `--set-default`.
    pub fn assignment(&self) -> DefaultAssignment {
        if self.set_default {
            DefaultAssignment::SetAsDefault(self.prod_policy())
        } else {
            DefaultAssignment::KeepCurrent
        }
    }
}

/// Argumentos do subcomando `dbgate conn import`.
#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Apelido único da conexão a ser criada.
    pub alias: String,

    /// Nome amigável da conexão.
    #[arg(long)]
    pub display_name: Option<String>,

    /// Descrição curta da conexão.
    #[arg(long)]
    pub description: Option<String>,

    /// Ambiente da conexão.
    #[arg(long = "env", value_enum, default_value_t = Environment::Dev)]
    pub environment: Environment,

    /// Sobrescreve o modo TLS informado na URI.
    #[arg(long = "tls", value_enum)]
    pub tls_mode: Option<TlsMode>,

    /// Caminho opcional do certificado CA.
    #[arg(long)]
    pub ca_cert: Option<String>,

    /// Definição da conexão padrão.
    #[command(flatten)]
    pub default: DefaultFlags,

    /// Testa a conexão antes de salvar no cofre.
    #[arg(long)]
    pub test: bool,
}

/// Argumentos do subcomando `dbgate conn list`.
#[derive(Debug, Args)]
pub struct ListArgs {
    /// Mascara parcialmente os endereços na listagem.
    #[arg(long)]
    pub mask_host: bool,
}

/// Argumentos do subcomando `dbgate conn show`.
#[derive(Debug, Args)]
pub struct ShowArgs {
    /// Apelido da conexão a exibir.
    pub alias: String,

    /// Mascara parcialmente o endereço na exibição.
    #[arg(long)]
    pub mask_host: bool,
}

/// Argumentos do subcomando `dbgate conn test`.
#[derive(Debug, Args)]
pub struct TestArgs {
    /// Apelido da conexão a testar (se omitido, usa a conexão padrão).
    pub alias: Option<String>,
}

/// Argumentos do subcomando `dbgate conn edit`.
#[derive(Debug, Args)]
pub struct EditArgs {
    /// Apelido da conexão a editar.
    pub alias: String,

    /// Novo nome amigável da conexão.
    #[arg(long)]
    pub display_name: Option<String>,

    /// Nova descrição curta da conexão.
    #[arg(long)]
    pub description: Option<String>,

    /// Novo ambiente da conexão (dev, staging ou prod).
    #[arg(long = "env", value_enum)]
    pub environment: Option<Environment>,

    /// Novo endereço do servidor MySQL.
    #[arg(long)]
    pub host: Option<String>,

    /// Nova porta TCP do servidor MySQL.
    #[arg(long)]
    pub port: Option<u16>,

    /// Novo usuário de autenticação no MySQL.
    #[arg(long)]
    pub user: Option<String>,

    /// Novo nome do banco de dados padrão.
    #[arg(long)]
    pub database: Option<String>,

    /// Nova codificação da sessão MySQL.
    #[arg(long)]
    pub charset: Option<String>,

    /// Novo modo TLS da conexão.
    #[arg(long = "tls", value_enum)]
    pub tls_mode: Option<TlsMode>,

    /// Novo caminho do certificado CA para validação TLS.
    #[arg(long)]
    pub ca_cert: Option<String>,

    /// Remove o caminho de certificado CA configurado.
    #[arg(long, conflicts_with = "ca_cert")]
    pub clear_ca_cert: bool,

    /// Lê a nova senha a partir do stdin.
    #[arg(long, conflicts_with_all = ["password_env", "change_password"])]
    pub password_stdin: bool,

    /// Lê a nova senha da variável de ambiente informada.
    #[arg(long, value_name = "VAR", conflicts_with_all = ["password_stdin", "change_password"])]
    pub password_env: Option<String>,

    /// Solicita uma nova senha de forma interativa mascarada.
    #[arg(long)]
    pub change_password: bool,

    /// Novo número máximo de conexões simultâneas no pool.
    #[arg(long)]
    pub max_connections: Option<u32>,

    /// Novo timeout de abertura de conexão em milissegundos.
    #[arg(long)]
    pub connect_timeout_ms: Option<u64>,

    /// Novo timeout de execução de consulta em milissegundos.
    #[arg(long)]
    pub query_timeout_ms: Option<u64>,

    /// Novo limite máximo de linhas permitido pelo Query Guard.
    #[arg(long)]
    pub max_rows: Option<u64>,

    /// Habilita ou desabilita a injeção e redução automática de `LIMIT` em `SELECT`.
    #[arg(long)]
    pub auto_limit: Option<bool>,

    /// Define padrões glob de tabelas permitidas (substitui a lista atual; pode ser repetido).
    #[arg(long = "allow-table")]
    pub allow_tables: Vec<String>,

    /// Limpa a lista de tabelas permitidas (volta a permitir todas exceto as bloqueadas).
    #[arg(long, conflicts_with = "allow_tables")]
    pub clear_allow_tables: bool,

    /// Define padrões glob de tabelas bloqueadas (substitui a lista atual; pode ser repetido).
    #[arg(long = "deny-table")]
    pub deny_tables: Vec<String>,

    /// Limpa a lista de tabelas bloqueadas.
    #[arg(long, conflicts_with = "deny_tables")]
    pub clear_deny_tables: bool,

    /// Preflight `EXPLAIN` antes das consultas (`auto` segue o ambiente: off em dev, warn em staging, block em prod).
    #[arg(long, value_enum)]
    pub preflight: Option<PreflightMode>,

    /// Teto de linhas examinadas estimadas pelo preflight.
    #[arg(long)]
    pub max_examined_rows: Option<u64>,

    /// Perfil das chamadas da CLI: `readonly`, `safe-write` (escrita com teto de linhas) ou `maintenance` (`optimize` e `kill`).
    #[arg(long, value_enum)]
    pub profile: Option<SecurityProfile>,

    /// Perfil das chamadas do servidor MCP, ou seja, dos agentes.
    #[arg(long, value_enum)]
    pub mcp_profile: Option<SecurityProfile>,

    /// Teto de linhas afetadas por escrita; acima dele a escrita é desfeita.
    #[arg(long)]
    pub max_affected_rows: Option<u64>,

    /// Libera `DELETE` no perfil `safe-write`; `--allow-delete false` volta a bloquear.
    #[arg(long, value_name = "BOOL", num_args = 0..=1, default_missing_value = "true")]
    pub allow_delete: Option<bool>,

    /// Autoriza explicitamente que a conexão padrão passe a ser `prod`.
    #[arg(long)]
    pub allow_prod_default: bool,

    /// Autoriza ampliar a escrita numa conexão `prod`: perfil de escrita ou manutenção, `DELETE` ou teto de linhas afetadas maior.
    #[arg(long)]
    pub allow_prod_write: bool,

    /// Testa a conexão atualizada antes de salvar no cofre.
    #[arg(long)]
    pub test: bool,
}

impl EditArgs {
    /// Indica se o usuário passou ao menos uma flag direta de atualização.
    pub fn has_direct_changes(&self) -> bool {
        self.display_name.is_some()
            || self.description.is_some()
            || self.environment.is_some()
            || self.host.is_some()
            || self.port.is_some()
            || self.user.is_some()
            || self.database.is_some()
            || self.charset.is_some()
            || self.tls_mode.is_some()
            || self.ca_cert.is_some()
            || self.clear_ca_cert
            || self.password_stdin
            || self.password_env.is_some()
            || self.change_password
            || self.max_connections.is_some()
            || self.connect_timeout_ms.is_some()
            || self.query_timeout_ms.is_some()
            || self.max_rows.is_some()
            || self.auto_limit.is_some()
            || !self.allow_tables.is_empty()
            || self.clear_allow_tables
            || !self.deny_tables.is_empty()
            || self.clear_deny_tables
            || self.preflight.is_some()
            || self.max_examined_rows.is_some()
            || self.profile.is_some()
            || self.mcp_profile.is_some()
            || self.max_affected_rows.is_some()
            || self.allow_delete.is_some()
    }
}

/// Argumentos do subcomando `dbgate conn remove`.
#[derive(Debug, Args)]
pub struct RemoveArgs {
    /// Apelido da conexão a remover.
    pub alias: String,

    /// Confirma a remoção sem prompt interativo.
    #[arg(short = 'y', long)]
    pub yes: bool,
}

/// Argumentos do subcomando `dbgate conn default`.
#[derive(Debug, Args)]
pub struct DefaultArgs {
    /// Apelido da conexão a definir como padrão.
    #[arg(conflicts_with = "clear")]
    pub alias: Option<String>,

    /// Remove a conexão padrão configurada.
    #[arg(long)]
    pub clear: bool,

    /// Autoriza explicitamente definir uma conexão `prod` como padrão.
    #[arg(long)]
    pub allow_prod_default: bool,
}
