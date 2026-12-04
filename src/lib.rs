//! Biblioteca central do `dbgate`: gestão segura de conexões MySQL, Query Guard AST e CLI.
#![deny(missing_docs)]

pub mod cli;
pub mod core;
pub mod db;
pub mod mcp;
pub mod modules;
pub mod output;
pub mod secrets;
pub mod security;
