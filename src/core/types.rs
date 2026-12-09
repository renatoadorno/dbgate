//! Newtypes validados na fronteira e enums semânticos do domínio `dbgate`.

use std::fmt;

use clap::ValueEnum;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::core::error::{DbgateError, Result};

/// Wrapper seguro para segredos em memória com limpeza automática (`Zeroizing`).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Cria um segredo protegido em memória.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Cria um segredo vazio.
    pub fn empty() -> Self {
        Self(Zeroizing::new(String::new()))
    }

    /// Expõe o segredo explicitamente apenas na fronteira do driver ou do cofre.
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Indica se o segredo está vazio.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Zeroizing<String>> for SecretString {
    fn from(value: Zeroizing<String>) -> Self {
        Self(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Apelido único e validado de uma conexão no cofre.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ConnectionAlias(String);

impl ConnectionAlias {
    /// Valida e constrói um apelido de conexão.
    pub fn parse(input: impl Into<String>) -> Result<Self> {
        let alias = input.into();
        let alias = alias.trim().to_string();

        const MAX_ALIAS_LEN: usize = 64;
        if alias.is_empty() || alias.len() > MAX_ALIAS_LEN {
            return Err(DbgateError::InvalidAlias {
                alias,
                reason: format!("o apelido deve ter entre 1 e {MAX_ALIAS_LEN} caracteres"),
            });
        }

        if alias == "__index__" || alias == "default" || alias == "all" {
            return Err(DbgateError::InvalidAlias {
                alias,
                reason: "nome reservado pelo sistema".to_string(),
            });
        }

        let mut chars = alias.chars();
        let Some(first) = chars.next() else {
            return Err(DbgateError::InvalidAlias {
                alias,
                reason: "o apelido não pode ser vazio".to_string(),
            });
        };

        if !first.is_ascii_alphanumeric() {
            return Err(DbgateError::InvalidAlias {
                alias,
                reason: "deve começar com letra ou número ASCII".to_string(),
            });
        }

        for ch in chars {
            let valid = ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_';
            if !valid {
                return Err(DbgateError::InvalidAlias {
                    alias,
                    reason: "use apenas letras, números, ponto, hífen ou underscore".to_string(),
                });
            }
        }

        Ok(Self(alias))
    }

    /// Valida um apelido opcional vindo de flag ou argumento da CLI.
    pub fn parse_optional(input: Option<String>) -> Result<Option<Self>> {
        let Some(input) = input else {
            return Ok(None);
        };
        Ok(Some(Self::parse(input)?))
    }

    /// Retorna a representação textual do apelido.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for ConnectionAlias {
    type Error = DbgateError;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(value)
    }
}

impl From<ConnectionAlias> for String {
    fn from(alias: ConnectionAlias) -> Self {
        alias.0
    }
}

impl fmt::Display for ConnectionAlias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Endereço de host validado (sem espaços ou quebras de linha).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Host(String);

impl Host {
    /// Valida e constrói um endereço de host.
    pub fn parse(input: impl Into<String>) -> Result<Self> {
        let host = input.into();
        let host = host.trim().to_string();

        if host.is_empty() {
            return Err(DbgateError::invalid_input(
                "Endereço de host vazio.",
                Some("Informe um hostname ou endereço IP válido sem espaços."),
            ));
        }

        for ch in host.chars() {
            if ch.is_whitespace() {
                return Err(DbgateError::invalid_input(
                    "Endereço de host contém espaços em branco.",
                    Some("Informe um hostname ou endereço IP válido sem espaços."),
                ));
            }
        }

        Ok(Self(host))
    }

    /// Retorna o host original.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Formata o host de acordo com a política de visibilidade solicitada.
    pub fn display(&self, mode: HostDisplay) -> String {
        match mode {
            HostDisplay::Full => self.0.clone(),
            HostDisplay::Masked => mask_host(&self.0),
        }
    }
}

impl TryFrom<String> for Host {
    type Error = DbgateError;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(value)
    }
}

impl From<Host> for String {
    fn from(host: Host) -> Self {
        host.0
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn mask_host(host: &str) -> String {
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1" {
        return host.to_string();
    }

    let mut parts = Vec::new();
    for segment in host.split('.') {
        parts.push(segment);
    }

    if parts.len() >= 2 {
        let prefix = take_first_chars(parts[0], 2);
        let last = parts[parts.len() - 1];
        return format!("{prefix}***...{last}");
    }

    let prefix = take_first_chars(host, 2);
    format!("{prefix}***")
}

fn take_first_chars(text: &str, count: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in text.chars().enumerate() {
        if idx >= count {
            break;
        }
        out.push(ch);
    }
    out
}

/// Nome de usuário validado para autenticação no banco.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DbUser(String);

impl DbUser {
    /// Valida e constrói um nome de usuário não vazio.
    pub fn parse(input: impl Into<String>) -> Result<Self> {
        let user = input.into();
        let user = user.trim().to_string();

        if user.is_empty() {
            return Err(DbgateError::invalid_input(
                "O usuário do banco não pode ser vazio.",
                Option::<String>::None,
            ));
        }

        Ok(Self(user))
    }

    /// Retorna o nome de usuário.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for DbUser {
    type Error = DbgateError;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(value)
    }
}

impl From<DbUser> for String {
    fn from(user: DbUser) -> Self {
        user.0
    }
}

impl fmt::Display for DbUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Nome de banco de dados (schema padrão) validado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DatabaseName(String);

impl DatabaseName {
    /// Valida e constrói o nome do banco de dados.
    pub fn parse(input: impl Into<String>) -> Result<Self> {
        let name = input.into();
        let name = name.trim().to_string();

        if name.is_empty() {
            return Err(DbgateError::invalid_input(
                "O nome do banco de dados não pode ser vazio.",
                Option::<String>::None,
            ));
        }

        Ok(Self(name))
    }

    /// Retorna o nome do banco de dados.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for DatabaseName {
    type Error = DbgateError;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(value)
    }
}

impl From<DatabaseName> for String {
    fn from(name: DatabaseName) -> Self {
        name.0
    }
}

impl fmt::Display for DatabaseName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Modo de saída da interface de linha de comando.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    /// Saída amigável e colorida para leitura humana no terminal.
    Human,
    /// Saída estruturada em JSON para automação e scripts.
    Json,
}

impl OutputMode {
    /// Constrói o modo de saída a partir da flag booleana `--json` do `clap`.
    pub fn from_json_flag(json: bool) -> Self {
        if json { Self::Json } else { Self::Human }
    }
}

/// Política de exibição de hostnames na CLI e listagens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostDisplay {
    /// Exibe o endereço completo do host.
    Full,
    /// Oculta parte do hostname para telas compartilhadas.
    Masked,
}

impl HostDisplay {
    /// Constrói o modo de exibição a partir da flag `--mask-host`.
    pub fn from_mask_flag(mask: bool) -> Self {
        if mask { Self::Masked } else { Self::Full }
    }
}

/// Indica se uma conexão é atualmente a conexão padrão do cofre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultStatus {
    /// Conexão configurada como padrão.
    Default,
    /// Conexão comum (não padrão).
    Regular,
}

impl DefaultStatus {
    /// Converte para booleano nos DTOs serializados.
    pub fn as_bool(self) -> bool {
        match self {
            Self::Default => true,
            Self::Regular => false,
        }
    }
}

/// Política de autorização para definir uma conexão de produção como padrão.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProdDefaultPolicy {
    /// Bloqueia definir conexão `prod` como padrão (padrão seguro).
    Deny,
    /// Permite explicitamente definir conexão `prod` como padrão.
    Allow,
}

impl ProdDefaultPolicy {
    /// Constrói a política a partir da flag `--allow-prod-default`.
    pub fn from_allow_flag(allow: bool) -> Self {
        if allow { Self::Allow } else { Self::Deny }
    }
}

/// Autorização para ampliar a escrita numa conexão `prod`: perfil de escrita, `DELETE` ou teto
/// de linhas afetadas maior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProdWritePolicy {
    /// Recusa ampliar a escrita em `prod` (padrão seguro).
    Deny,
    /// Permite ampliar a escrita em `prod`.
    Allow,
}

impl ProdWritePolicy {
    /// Constrói a política a partir da flag `--allow-prod-write`.
    pub fn from_allow_flag(allow: bool) -> Self {
        if allow { Self::Allow } else { Self::Deny }
    }
}

/// Comportamento de atribuição da conexão padrão ao cadastrar uma nova conexão.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultAssignment {
    /// Mantém a conexão padrão atual inalterada.
    KeepCurrent,
    /// Define a nova conexão como padrão respeitando a política de produção.
    SetAsDefault(ProdDefaultPolicy),
}

/// Driver de banco de dados suportado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default)]
#[serde(rename_all = "lowercase")]
pub enum DriverKind {
    /// Servidor MySQL ou compatível.
    #[default]
    Mysql,
}

impl fmt::Display for DriverKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mysql => f.write_str("mysql"),
        }
    }
}

/// Classificação do ambiente da conexão para proteção adicional em produção.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    /// Ambiente local ou de desenvolvimento.
    #[default]
    Dev,
    /// Ambiente de homologação.
    Staging,
    /// Ambiente de produção.
    Prod,
}

impl Environment {
    /// Lista ordenada de ambientes para seleção interativa.
    pub const ALL: [Self; 3] = [Self::Dev, Self::Staging, Self::Prod];

    /// Retorna o modo TLS recomendado por padrão para este ambiente.
    pub fn default_tls_mode(self) -> TlsMode {
        match self {
            Self::Dev => TlsMode::Preferred,
            Self::Staging | Self::Prod => TlsMode::Required,
        }
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dev => f.write_str("dev"),
            Self::Staging => f.write_str("staging"),
            Self::Prod => f.write_str("prod"),
        }
    }
}

/// Modo TLS da conexão MySQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// Sem criptografia TLS.
    Disabled,
    /// Tenta negociar TLS se o servidor oferecer.
    #[default]
    Preferred,
    /// Exige TLS sem verificar cadeia de certificado.
    Required,
    /// Exige TLS e valida a autoridade certificadora (CA).
    VerifyCa,
    /// Exige TLS, valida a CA e o hostname do servidor.
    VerifyIdentity,
}

impl TlsMode {
    /// Lista ordenada de modos TLS para seleção interativa.
    pub const ALL: [Self; 5] = [
        Self::Required,
        Self::Preferred,
        Self::VerifyIdentity,
        Self::VerifyCa,
        Self::Disabled,
    ];

    /// Indica se este modo exige verificação de certificado CA.
    pub fn uses_ca_verification(self) -> bool {
        match self {
            Self::VerifyCa | Self::VerifyIdentity => true,
            Self::Disabled | Self::Preferred | Self::Required => false,
        }
    }
}

impl fmt::Display for TlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("disabled"),
            Self::Preferred => f.write_str("preferred"),
            Self::Required => f.write_str("required"),
            Self::VerifyCa => f.write_str("verify-ca"),
            Self::VerifyIdentity => f.write_str("verify-identity"),
        }
    }
}

/// Perfil de segurança aplicado às consultas executadas na conexão.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityProfile {
    /// Permite apenas leituras e inspeção segura.
    #[default]
    Readonly,
    /// Leitura mais `INSERT` e `UPDATE` com teto de linhas; `DELETE` só com `allow_delete`.
    SafeWrite,
    /// Leitura mais `OPTIMIZE TABLE` e `KILL QUERY`, sem escrita de dados.
    Maintenance,
    /// Reservado para regras granulares; ainda não existe, e a CLI não o aceita.
    #[value(skip)]
    Custom,
}

impl fmt::Display for SecurityProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Readonly => f.write_str("readonly"),
            Self::SafeWrite => f.write_str("safe-write"),
            Self::Maintenance => f.write_str("maintenance"),
            Self::Custom => f.write_str("custom"),
        }
    }
}

/// Preflight `EXPLAIN` antes das consultas do chamador.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default)]
#[serde(rename_all = "lowercase")]
pub enum PreflightMode {
    /// Segue o ambiente: desligado em `dev`, só alerta em `staging` e bloqueia em `prod`.
    #[default]
    Auto,
    /// Bloqueia a consulta estimada acima de `max_examined_rows`.
    Block,
    /// Só alerta, sem bloquear.
    Warn,
    /// Não roda o preflight.
    Off,
}

impl PreflightMode {
    /// O que o preflight faz no ambiente da conexão.
    pub fn action_for(self, environment: Environment) -> PreflightAction {
        match (self, environment) {
            (Self::Block, _) | (Self::Auto, Environment::Prod) => PreflightAction::Block,
            (Self::Warn, _) | (Self::Auto, Environment::Staging) => PreflightAction::Warn,
            (Self::Off, _) | (Self::Auto, Environment::Dev) => PreflightAction::Skip,
        }
    }
}

impl fmt::Display for PreflightMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Block => f.write_str("block"),
            Self::Warn => f.write_str("warn"),
            Self::Off => f.write_str("off"),
        }
    }
}

/// Efeito do preflight numa consulta, já resolvido para o ambiente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreflightAction {
    /// Não consulta o plano.
    Skip,
    /// Consulta o plano e devolve alertas.
    Warn,
    /// Consulta o plano e recusa a consulta acima do teto de linhas examinadas.
    Block,
}

/// Ação de proteção aplicada a colunas sensíveis no motor de saída.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum RedactionAction {
    /// Substitui integralmente por `[REDACTED]`.
    Redact,
    /// Preserva apenas bordas seguras do valor.
    Mask,
    /// Substitui por hash curto determinístico na sessão.
    Hash,
}

/// Padrão de valor sensível detectado no conteúdo da célula, independente do nome da coluna.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ValuePattern {
    /// Token JWT (`header.payload.assinatura` em base64url).
    Jwt,
    /// Chave privada em formato PEM.
    PemPrivateKey,
    /// Número de cartão de pagamento válido pelo algoritmo de Luhn.
    CardNumber,
}

/// Formato preferencial de saída no motor de saída.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Formato colunar enxuto otimizado para economia de tokens.
    #[default]
    Compact,
    /// Envelope JSON indentado com cada linha como objeto.
    Json,
    /// Um objeto JSON por linha.
    Jsonl,
    /// Valores separados por vírgula.
    Csv,
    /// Valores separados por tabulação.
    Tsv,
    /// Tabela legível para terminal humano.
    Table,
}
