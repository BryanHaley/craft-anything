# libsla-sys 0.1.5, patched for Craft Anything

This is a copy of `libsla-sys` 0.1.5 (Apache-2.0, see `LICENSE`), which carries the SLEIGH part of
Ghidra (Apache-2.0) and none of Ghidra's decompiler, used through `[patch.crates-io]` in the
workspace `Cargo.toml`.

## The changes

- `build.rs` defines `_WINDOWS` when the target is Windows, so `filemanage.cc` takes its Windows
  branch, and turns C++ exceptions on for MSVC.
- `src/cpp/bridge.hh` and `src/cpp/error_handling.hh` use include guards instead of `#pragma once`.

## Why

The published crate doesn't build with MSVC: `filemanage.cc` asks for `unistd.h`, and cxx copies the
headers where it can't make symbolic links, so `#pragma once` sees two different files.

Remove this once a published version builds on Windows.
