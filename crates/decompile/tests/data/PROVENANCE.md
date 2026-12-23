# Functions for the processor test

`functions.rs` is our own work. `functions.txt` is its machine code: processor, name and bytes of each
function, compiled with the nightly Rust compiler (`-Zbuild-std=core`, optimisation level 2, vectorising
off; MIPS with position-independent code) for `i686-unknown-linux-gnu`, `x86_64-unknown-none`,
`armv7a-none-eabi`, `thumbv7em-none-eabi`, `aarch64-unknown-none`, `powerpc-unknown-linux-gnu`,
`m68k-unknown-none-elf` (68020) and `mips-unknown-linux-gnu`.

The 68k `gcd`, `length`, `order` and `join` are from `functions_68k.rs`, also ours: the compiler (LLVM)
puts moves that change the flags between compares and their branches on the 68k.
