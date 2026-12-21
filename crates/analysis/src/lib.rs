//! Analyzers that turn parsed targets into evidence for Craft Anything.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

pub mod access_width;
pub mod flag_shape;
pub mod function_match;
pub mod insn_match;
pub mod java_decompile;
pub mod js_app;
pub mod js_compare;
pub mod js_inventory;
pub mod js_ledger;
pub mod js_projection;
pub mod js_source;
pub mod js_trace;
pub mod native;
pub mod reasm;
pub mod reasm_context;
pub mod reasm_pe_relocs;
pub mod reasm_portable;
pub mod standin;
pub mod unit_match;
pub mod web_har;
pub mod web_scripts;
