//! Saída JSON compartilhada pelos subcomandos da CLI.

use serde::Serialize;

use crate::core::error::{DbgateError, Result};

/// Serializa o valor em JSON formatado na saída padrão.
pub(crate) fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let serialized =
        serde_json::to_string_pretty(value).map_err(|err| DbgateError::SerializationError {
            details: err.to_string(),
        })?;
    println!("{serialized}");
    Ok(())
}
