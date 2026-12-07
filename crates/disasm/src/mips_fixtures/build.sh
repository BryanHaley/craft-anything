#!/bin/sh
# Rebuild the MIPS fixtures from their sources (run from this folder).
set -e
L=/c/msys64/mingw64/bin
one() { # name source triple cpu
  "$L/llvm-mc" -triple "$3" -mcpu="$4" -filetype=obj "$2" -o "$1.o"
  "$L/llvm-objcopy" -O binary --only-section=.text "$1.o" "$1.bin"
  "$L/llvm-objdump" -d -z --no-show-raw-insn "$1.o" > "$1.lst"
  rm "$1.o"
}
one all32be all32.s mips-unknown-linux-gnu mips32r2
one all32el all32.s mipsel-unknown-linux-gnu mips32r2
one mips1el mips1.s mipsel-unknown-linux-gnu mips1
one all64be all64.s mips64-unknown-linux-gnu mips64r2
one all64el all64.s mips64el-unknown-linux-gnu mips64r2
# The real program: our own prog.c, compiled and linked statically with nothing else, for each
# byte order and width, and LLVM's listing of each.
for t in mips mipsel mips64; do
  "$L/clang" --target=$t-linux-gnu -O2 -fno-pic -mno-abicalls -ffreestanding -fno-builtin -nostdlib -c prog.c -o prog_$t.o
  "$L/clang" --target=$t-linux-gnu -fuse-ld=lld -nostdlib -static -Wl,-e,_start -Wl,-z,max-page-size=4096 prog_$t.o -o prog_$t.elf
  "$L/llvm-objdump" -d -z --no-show-raw-insn prog_$t.elf > prog_$t.lst
  rm prog_$t.o
done
