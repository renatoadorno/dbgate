//! Diretórios privados do usuário (`0700`) para o cache de resultados e a trilha de auditoria.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// `$<var>` com caminho absoluto vale em qualquer sistema; sem ele, o diretório padrão do SO.
pub fn user_dir(var: &str, fallback: impl FnOnce() -> Option<PathBuf>) -> Option<PathBuf> {
    if let Some(value) = std::env::var_os(var) {
        let path = PathBuf::from(value);
        if path.is_absolute() {
            return Some(path);
        }
    }
    fallback()
}

/// Cria o diretório com `0700` ou fecha as permissões de um existente.
///
/// `symlink_metadata` não segue links: um symlink no lugar do diretório, que desviaria os
/// arquivos para fora dele, não conta como diretório.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    const PRIVATE_DIR_MODE: u32 = 0o700;

    match fs::symlink_metadata(dir) {
        Ok(metadata) if !metadata.is_dir() => {
            return Err(io::Error::other(
                "o caminho existe e não é um diretório comum",
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, PRIVATE_DIR_MODE);
            builder.create(dir)?;
        }
        Err(err) => return Err(err),
    }

    #[cfg(unix)]
    restrict_dir(dir, PRIVATE_DIR_MODE)?;
    Ok(())
}

#[cfg(unix)]
fn restrict_dir(dir: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    const PERMISSION_BITS: u32 = 0o777;

    let current = fs::metadata(dir)?.permissions().mode();
    if current & PERMISSION_BITS == mode {
        return Ok(());
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))
}
