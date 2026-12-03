//! Contract: the command line surface: spec table, parser, help, envelope, text rendering.
//! Inputs/outputs: see each module. Must not: call `geoblock-ops` (only `cmd` does).

pub mod args;
pub mod build;
pub mod command;
pub mod help;
pub mod output;
pub mod spec;
pub mod text;

#[cfg(test)]
mod args_tests;
