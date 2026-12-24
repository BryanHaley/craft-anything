# Processor definitions

Compiled SLEIGH definitions (`.sla`) and processor settings (`.pspec`), copied unchanged from the
Ghidra 12.1.4 release, `Ghidra/Processors/<processor>/data/languages/`. Ghidra is by the National
Security Agency and is licensed under Apache-2.0 (`vendor/libsla-sys/LICENSE` has the text).

They describe instructions only. None of Ghidra's decompiler is here.

`ARMtTHUMB.pspec` is `ARMt.pspec` with `TMode` set to 1, for code that starts in Thumb state.

The `SuperH4` and `ppc_64` files are the same from the Ghidra 12.2 release.
