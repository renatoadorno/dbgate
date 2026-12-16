//! Biblioteca central do `dbgate`: gestão segura de conexões MySQL, Query Guard AST e CLI.
#![deny(missing_docs)]
// Em release, o rustc 1.94 (a `rust-version`) passa do limite padrão de 128 ao calcular o layout
// dos futures aninhados das tools MCP. Versões mais novas compilam sem isto.
#![recursion_limit = "256"]

pub mod cli;
pub mod core;
pub mod db;
pub mod mcp;
pub mod modules;
pub mod output;
pub mod secrets;
pub mod security;
