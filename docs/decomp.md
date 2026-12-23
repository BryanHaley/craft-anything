# The matching decompiler

`crates/decompile` turns a 32-bit Windows program's machine code into C++ that the original's own
compiler turns back into the same instructions, with no AI. It is the first pass of an instruction
matching build; the AI then works on what is left.

## How it works

1. **P-code.** SLEIGH, with Ghidra's processor definitions, lifts each instruction. P-code is the
   only intermediate form. Each operation keeps its instruction's address.
2. **SSA** (`ssa.rs`) links each operation to what it uses. Flags fold into comparisons, and the x87
   stack into values. Every function's calling convention and stack come from `shape.rs`, for the
   whole program at once.
3. **Exceptions** (`guard.rs`, `scope.rs`). The exception tables say which objects with destructors
   are there at each moment. They become declarations, arguments and class members.
4. **The source tree** (`raise.rs`, `structure.rs`, `tree.rs`): variables, expressions, then `if`,
   loops and `switch` in the original's block order.
5. **Types** (`types.rs`). Pointers that flow into each other point to the same structure. Its fields
   are every place read or written through them, anywhere in the program. A virtual table says which
   functions are one class's.
6. **C++ text** (`print.rs`), one self-contained file for each function.
7. **Search** (`search.rs`, `moves.rs`, `seen.rs`). Compile with the original's compiler, look at the
   first difference, try other ways of writing what is near it, keep the best.

Facts about the processor, compiler and language are in tables (`facts.rs`, `facts/`). No rule names
a function, address or string of a program.

## Changes to P-code

| Change | Why |
|---|---|
| String instructions (`rep movs`, `rep stos`, `repne scas`, `repe cmps`) are one operation | They come from `memcpy`, `memset`, `strlen` and `memcmp`, not from loops |
| Mathematical x87 instructions (`fsin`, `fsqrt` and others) are one named operation | They come from calls the compiler does itself |
| Calls carry their arguments and results | P-code's call has neither |
| Stack slots are places, as registers are | So SSA covers them |
| Exception state stores, and where objects begin and end, are operations | They order the objects' lifetimes |
| Instructions written by hand are one operation, kept as text | They have no C |
| On the 68k, a rotate by a register wraps its count to the operand's width | An error in the definition, found by comparing with the emulator |

## Hand-written assembly

An instruction counts as evidence only when this compiler never emits it (`facts::by_hand`). A
function that is only hard to match does not. Functions with assembly count in the totals and never
as exact.

| Program | Function | Evidence | Written as |
|---|---|---|---|
| FDNYFirefighter.exe | 0042bef0 | `pushad`, `rdtsc`, `popad` | an `__asm` block in a C++ function; all 16 instructions match |

D3DDrv.dll and Genesis.dll have none in their own code.

## Processors

P-code and our unicorn emulator agree on registers and memory after ten small functions for each of
x86, x64, ARM, Thumb, ARM64, PowerPC, 68k and MIPS (`tests/it/lift.rs`). Matching source is for x86.

## Results

"Exact code" is the share of instructions in functions that match completely. "80%+" is the share of
functions where 80% of the instructions match, in order. "Strict" compares registers and offsets as
the harness does.

400 random functions of FDNYFirefighter.exe's own code, chosen once:

| | compiled | exact functions | exact code | 80%+ |
|---|---|---|---|---|
| Ghidra | 295 | 30 (7.5%) | 0.8% | 12% |
| angr | 226 | 8 (2.0%) | 0.1% | 4% |
| Ours, one pass, first full version | 397 | 197 (49.4%) | 12.6% | 59.4% |
| Import stubs, unused `this`, signed division | 397 | 206 (51.6%) | 13.1% | 61.7% |
| Structures and classes | 398 | 206 (51.6%) | 13.1% | 61.7% |
| Search, 10 minutes, first moves | 398 | 218 (54.6%) | 15.5% | 63.2% |
| Search, callees in front, four more moves | 398 | 230 (57.6%) | 16.5% | 66.4% |
| The same with structures, callees in front broken (below) | 398 | 230 (57.6%) | 16.5% | 67.2% |

rev.ng with its optimiser off has not been run on this program.

Whole programs, one pass with no search:

| | functions | exact functions | exact code | 80%+ | 80%+ strict | time |
|---|---|---|---|---|---|---|
| FDNYFirefighter.exe | 2,864 | 1,376 (48.0%) | 11.7% | 61.1% | 58.6% | 22 s |
| D3DDrv.dll | 165 | 69 (41.8%) | 12.0% | 57.0% | 55.8% | 2 s |
| Genesis.dll | 1,309 | 515 (39.3%) | 10.2% | 53.6% | 50.3% | 5 s |

## What it cost to learn

- **Callees in the same file.** The compiler knows what a function it has already compiled touches.
  About 950 places in FDNYFirefighter.exe look like the work of a callee in front of its caller.
  In the search, 21 of the 399 answers kept have callees in front, and one of those is exact; the
  other gains of that step came from the new moves.
- **A search hides what never compiles.** Structures stopped 177 of 187 files with callees in front
  from compiling. The search dropped them silently, and the exact count stayed at 230, so only a
  count of who used callees showed it. `firstpass <split> fronted <list>` now counts them: 185 of
  187 compile.
- **One merged class.** Joining every pointer passed to a function with its argument made one class
  of nearly the whole program: base classes and helpers take many kinds. Two pointers now join only
  when the sizes of their fields agree and their virtual tables are not different ones.
- **Padding as `char` arrays** in a structure on the stack turned on the stack check (`/GS`).

## Where code and facts came from

- `libsla` and the processor definitions in `sleigh/` (from Ghidra): `sleigh/PROVENANCE.md`.
- Test functions: `tests/data/PROVENANCE.md`.
- No code is copied from a GPL or LGPL decompiler.
