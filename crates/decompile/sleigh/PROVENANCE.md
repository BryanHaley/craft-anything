# Processor definitions

Compiled SLEIGH definitions (`.sla`) and processor settings (`.pspec`), copied unchanged from the
Ghidra 12.1.4 release, `Ghidra/Processors/<processor>/data/languages/`. Ghidra is by the National
Security Agency and is licensed under Apache-2.0 (`vendor/libsla-sys/LICENSE` has the text).

They describe instructions only. None of Ghidra's decompiler is here.

`x86-16-real.pspec` sets `x86.sla` up for 16-bit code.

`ARMtTHUMB.pspec` is `ARMt.pspec` with `TMode` set to 1, for code that starts in Thumb state.

The `SuperH4` and `ppc_64` files are the same from the Ghidra 12.2 release.

`mipsee.sla` is for the PlayStation 2's main processor. `mipsee.slaspec` (our own work) adds its
instructions to four files of the Ghidra 12.2 release, `Ghidra/Processors/MIPS/data/languages/`:
`mips.sinc`, `mips32Instructions.sinc`, `mips64Instructions.sinc` and `mipsfloat.sinc`.
`mipsee.patch` has the changes to those: registers for fractions have 4 bytes. To build it, put
them in one folder and run Ghidra's `support/sleigh -x mipsee.slaspec mipsee.sla`. The settings,
`mips64.pspec`, are unchanged.
