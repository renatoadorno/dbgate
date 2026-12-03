//! Cache em disco dos resultados que passam do orçamento inline.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use uuid::Uuid;

use crate::core::error::{DbgateError, Result};
use crate::output::SafeResult;

const ENTRY_SUFFIX: &str = ".json";
const TEMP_SUFFIX: &str = ".json.tmp";

/// Limites de retenção do cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheLimits {
    /// Idade a partir da qual um resultado expira.
    pub ttl: Duration,
    /// Teto de bytes somados no diretório; os mais antigos saem primeiro.
    pub max_disk_bytes: u64,
}

impl Default for CacheLimits {
    fn default() -> Self {
        const DEFAULT_TTL: Duration = Duration::from_secs(30 * 60);
        const DEFAULT_MAX_DISK_BYTES: u64 = 128 * 1024 * 1024;
        Self {
            ttl: DEFAULT_TTL,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
        }
    }
}

/// Identificador de um resultado em cache; o formato UUID impede caminhos arbitrários.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultId(Uuid);

impl ResultId {
    /// Valida o identificador recebido do agente ou da CLI.
    pub fn parse(raw: &str) -> Result<Self> {
        let Ok(uuid) = Uuid::parse_str(raw) else {
            return Err(DbgateError::invalid_input(
                format!("`result_id` inválido: \"{raw}\"."),
                Some("Use o `result_id` devolvido pela consulta (formato UUID)."),
            ));
        };
        Ok(Self(uuid))
    }

    /// Reserva o tamanho de um id real antes de saber se o resultado vai a disco.
    pub(crate) fn placeholder() -> Self {
        Self(Uuid::nil())
    }

    fn generate() -> Self {
        Self(Uuid::new_v4())
    }
}

impl fmt::Display for ResultId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.hyphenated())
    }
}

/// Resumo de uma limpeza do cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepReport {
    /// Arquivos removidos por TTL ou pelo teto de disco.
    pub removed: usize,
}

struct CacheEntry {
    path: PathBuf,
    modified: SystemTime,
    size: u64,
}

/// Diretório privado (`0700`) com os resultados já redigidos.
#[derive(Debug, Clone)]
pub struct ResultCache {
    dir: PathBuf,
    limits: CacheLimits,
}

impl ResultCache {
    /// Abre o cache em `$XDG_CACHE_HOME/dbgate/results` ou no cache padrão do sistema.
    pub fn open_default() -> Result<Self> {
        let Some(base) = cache_base_dir() else {
            return Err(DbgateError::ResultCacheError {
                details: "diretório de cache do sistema não encontrado (defina `XDG_CACHE_HOME`)."
                    .to_string(),
            });
        };
        Self::open(base.join("dbgate").join("results"), CacheLimits::default())
    }

    /// Abre o cache num diretório, criando-o ou fechando suas permissões.
    pub fn open(dir: PathBuf, limits: CacheLimits) -> Result<Self> {
        ensure_private_dir(&dir)?;
        Ok(Self { dir, limits })
    }

    /// Grava o resultado completo e devolve o id para leitura por blocos.
    ///
    /// Um resultado maior que o teto inteiro é recusado: a limpeza seguinte o apagaria e o
    /// `result_id` entregue ao agente morreria na hora.
    pub fn store(&self, result: &SafeResult) -> Result<ResultId> {
        let id = ResultId::generate();
        let payload =
            serde_json::to_vec(result).map_err(|err| DbgateError::SerializationError {
                details: err.to_string(),
            })?;
        let size = payload.len() as u64;
        if size > self.limits.max_disk_bytes {
            return Err(DbgateError::ResultCacheError {
                details: format!(
                    "o resultado tem {size} bytes e passa do teto de {} bytes do cache; refine a consulta com filtros ou menos colunas.",
                    self.limits.max_disk_bytes
                ),
            });
        }

        let temp_path = self.dir.join(format!("{id}{TEMP_SUFFIX}"));
        let final_path = self.entry_path(&id);
        write_private(&temp_path, &payload)?;
        if let Err(err) = fs::rename(&temp_path, &final_path) {
            return Err(discard(&temp_path, io_failure("gravar", &final_path, err)));
        }
        Ok(id)
    }

    /// Lê um resultado ainda dentro do TTL.
    pub fn load(&self, id: &ResultId) -> Result<SafeResult> {
        let path = self.entry_path(id);
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(not_found(id)),
            Err(err) => return Err(io_failure("ler", &path, err)),
        };
        let modified = metadata
            .modified()
            .map_err(|err| io_failure("ler a data de", &path, err))?;
        if age(modified) >= self.limits.ttl {
            return Err(not_found(id));
        }

        let bytes = fs::read(&path).map_err(|err| io_failure("ler", &path, err))?;
        let result: SafeResult =
            serde_json::from_slice(&bytes).map_err(|err| DbgateError::ResultCacheError {
                details: format!(
                    "arquivo {} ilegível ({:?}, linha {}, coluna {}).",
                    path.display(),
                    err.classify(),
                    err.line(),
                    err.column()
                ),
            })?;
        if !result.has_consistent_shape() {
            return Err(DbgateError::ResultCacheError {
                details: format!("arquivo {} com linhas fora do esquema.", path.display()),
            });
        }
        Ok(result)
    }

    /// Remove o que passou do TTL e, se o teto de disco estourar, os mais antigos.
    pub fn sweep(&self) -> Result<SweepReport> {
        let mut removed = 0;
        let mut kept = Vec::new();
        for entry in self.entries()? {
            if age(entry.modified) >= self.limits.ttl {
                remove_entry(&entry.path)?;
                removed += 1;
                continue;
            }
            kept.push(entry);
        }

        kept.sort_by_key(|entry| entry.modified);
        let mut total = 0u64;
        for entry in &kept {
            total += entry.size;
        }
        for entry in &kept {
            if total <= self.limits.max_disk_bytes {
                break;
            }
            remove_entry(&entry.path)?;
            total -= entry.size;
            removed += 1;
        }
        Ok(SweepReport { removed })
    }

    /// Remove todos os resultados do cache e devolve quantos eram.
    pub fn clear(&self) -> Result<usize> {
        let mut removed = 0;
        for entry in self.entries()? {
            remove_entry(&entry.path)?;
            removed += 1;
        }
        Ok(removed)
    }

    fn entry_path(&self, id: &ResultId) -> PathBuf {
        self.dir.join(format!("{id}{ENTRY_SUFFIX}"))
    }

    /// Só arquivos comuns com nome de resultado: o resto do diretório não é do cache.
    fn entries(&self) -> Result<Vec<CacheEntry>> {
        let listing =
            fs::read_dir(&self.dir).map_err(|err| io_failure("listar", &self.dir, err))?;
        let mut entries = Vec::new();
        for item in listing {
            let item = item.map_err(|err| io_failure("listar", &self.dir, err))?;
            let path = item.path();
            if !is_cache_file_name(&item.file_name()) {
                continue;
            }
            let metadata =
                fs::symlink_metadata(&path).map_err(|err| io_failure("ler", &path, err))?;
            if !metadata.file_type().is_file() {
                continue;
            }
            let modified = metadata
                .modified()
                .map_err(|err| io_failure("ler a data de", &path, err))?;
            entries.push(CacheEntry {
                path,
                modified,
                size: metadata.len(),
            });
        }
        Ok(entries)
    }
}

/// `XDG_CACHE_HOME` vale em qualquer sistema; sem ele, o cache padrão do SO.
fn cache_base_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        let path = PathBuf::from(xdg);
        if path.is_absolute() {
            return Some(path);
        }
    }
    dirs::cache_dir()
}

fn is_cache_file_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let stem = match name.strip_suffix(TEMP_SUFFIX) {
        Some(stem) => stem,
        None => match name.strip_suffix(ENTRY_SUFFIX) {
            Some(stem) => stem,
            None => return false,
        },
    };
    Uuid::try_parse(stem).is_ok()
}

/// Relógio que voltou no tempo conta como recém-criado, nunca como expirado.
fn age(modified: SystemTime) -> Duration {
    let Ok(elapsed) = SystemTime::now().duration_since(modified) else {
        return Duration::ZERO;
    };
    elapsed
}

/// `symlink_metadata` não segue links: um symlink no lugar do diretório, que desviaria
/// resultados para fora do cache privado, não conta como diretório.
fn ensure_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    const PRIVATE_DIR_MODE: u32 = 0o700;

    match fs::symlink_metadata(dir) {
        Ok(metadata) if !metadata.is_dir() => {
            return Err(DbgateError::ResultCacheError {
                details: format!("{} não é um diretório comum.", dir.display()),
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, PRIVATE_DIR_MODE);
            builder
                .create(dir)
                .map_err(|err| io_failure("criar", dir, err))?;
        }
        Err(err) => return Err(io_failure("abrir", dir, err)),
    }

    #[cfg(unix)]
    restrict_dir(dir, PRIVATE_DIR_MODE)?;
    Ok(())
}

#[cfg(unix)]
fn restrict_dir(dir: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    const PERMISSION_BITS: u32 = 0o777;

    let current = fs::metadata(dir)
        .map_err(|err| io_failure("ler", dir, err))?
        .permissions()
        .mode();
    if current & PERMISSION_BITS == mode {
        return Ok(());
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))
        .map_err(|err| io_failure("restringir permissões de", dir, err))
}

/// `create_new` recusa seguir um arquivo ou symlink plantado no caminho temporário.
fn write_private(path: &Path, payload: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        const PRIVATE_FILE_MODE: u32 = 0o600;
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, PRIVATE_FILE_MODE);
    }
    let mut file = options
        .open(path)
        .map_err(|err| io_failure("criar", path, err))?;
    if let Err(err) = file.write_all(payload) {
        return Err(discard(path, io_failure("gravar", path, err)));
    }
    Ok(())
}

/// Só apaga o temporário que este processo criou; se nem isso der, a limpeza por TTL o leva.
fn discard(path: &Path, failure: DbgateError) -> DbgateError {
    let Err(cleanup) = remove_entry(path) else {
        return failure;
    };
    DbgateError::ResultCacheError {
        details: format!("{failure}; o temporário também não foi removido: {cleanup}"),
    }
}

fn remove_entry(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_failure("remover", path, err)),
    }
}

fn not_found(id: &ResultId) -> DbgateError {
    DbgateError::ResultNotFound {
        result_id: id.to_string(),
    }
}

fn io_failure(action: &str, path: &Path, err: io::Error) -> DbgateError {
    DbgateError::ResultCacheError {
        details: format!("não foi possível {action} {}: {err}", path.display()),
    }
}
