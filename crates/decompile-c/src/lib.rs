//! The matching decompiler as a library any program can load: `include/craft_anything_decompile.h`.

mod ffi;

pub use ffi::{craft_decompile_first_pass, craft_decompile_report_version};
