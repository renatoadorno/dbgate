//! Camada de conectividade, decodificação e diagnóstico para servidores MySQL.

pub mod catalog;
mod decode;
pub mod diagnostics;
pub mod identifiers;
pub mod mysql;
pub mod server_error;
