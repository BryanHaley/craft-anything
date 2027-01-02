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

## A whole program, then source to read

What finishing one program by hand taught, as rules.

**Before any function is written** (`cover.rs`, `parts.rs`, `types/`): every byte of code is a
function, a library's, a table, padding or unknown, and what the split missed is found. The
toolchain's own libraries say what is theirs, and nothing is written for it. Class names, bases and
tables of virtual functions come from RTTI, constructors, destructors and the tables.

**After the first pass**, `native_match_first_pass` runs each draft that isn't exact beside the
original's function. The search only looks for a higher score, and a wording that leaves out a call
can have one. A draft that does something else is written again in other ways until one does the same;
where none does, the draft from before the search is kept.

**`native_match_readable`** then goes from drafts to source, in this order:

1. One set of declarations for the whole program (`shared.rs`, `tidy::join`).
2. What the whole program uses a thing as is what it's declared as (`agree.rs`). Each cast votes. A
   change stays when no function's code differs and there are fewer casts with it.
3. Each function says the same more plainly wherever the compiler makes the same of it (`plain.rs`).
4. Files, by the names and line numbers left in the program, else by address and calls.
5. Names, from a model, checked against the compiler all at once.
6. Whole files written again by a model. A file is kept when it does the same, loses no exact function
   and lowers no score without a reason that is written down.

**`native_match_check`** lists what a score hides: a name that stands for two places, another call,
variable or constant, a sum in another order, a function that does something else on made-up inputs,
functions that can't be run, and each file's casts, raw offsets, made-up names, jumps and lines. With
`link` it writes a program with nothing of the original's code in it, made by the toolchain's linker.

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

FDNYFirefighter.exe's own code has 2,864 functions. The split's 2,966 included 102 switch tables
taken for functions.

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
| Search, 29 minutes, restarts, callees in front mended | 398 | 232 (58.1%) | 16.7% | 67.4% |

rev.ng on D3DDrv.dll, whose C is converted for this compiler (its headers, the calling conventions
it notes, and a name for each variable):

| | functions | compiled | exact functions | exact code | 80%+ |
|---|---|---|---|---|---|
| rev.ng as it comes | 114 | 108 | 8 (7.0%) | 0.4% | 10.5% |
| rev.ng, optimiser off | 114 | 110 | 1 (0.9%) | 0.0% | 1.8% |
| Ours, one pass, the same functions | 114 | 114 | 38 (33.3%) | 10.4% | 51.8% |

"Off" leaves out `gvn`, `early-cse`, `jump-threading`, `licm`, `instsimplify` and `instcombine`.
`instcombine-noarrays` and its loop passes stay: without them its later passes stop with an error.
It does worse without the optimiser, which is what cleans up its own lifting. On FDNYFirefighter.exe it
did not finish in 5,000 s either way.

Whole programs, one pass with no search:

| | functions | exact functions | exact code | 80%+ | 80%+ strict | time |
|---|---|---|---|---|---|---|
| FDNYFirefighter.exe | 2,864 | 1,407 (49.1%) | 12.2% | 61.8% | 59.3% | 99 s |
| D3DDrv.dll | 165 | 69 (41.8%) | 12.0% | 57.0% | 55.8% | 2 s |
| Genesis.dll | 1,309 | 519 (39.6%) | 10.3% | 53.7% | 50.5% | 5 s |

Whole programs, one unattended first pass with the search and no model, on a PC busy with other
builds:

| | functions | exact functions | exact code | 80%+ | 80%+ strict | time | hybrid confirms |
|---|---|---|---|---|---|---|---|
| FDNYFirefighter.exe | 2,864 | 1,605 (56.0%) | 16.1% | 68.1% | 65.4% | 3 h 1 min | 1,593 |
| The same, code as committed, no hand in it | 2,864 | 1,585 (55.3%) | 15.5% | 67.6% | 64.8% | 25 min | 1,573 |
| D3DDrv.dll | 165 | 81 (49.1%) | 17.9% | 69.1% | 63.0% | 10 min | 77 |
| Genesis.dll | 1,309 | 608 (46.4%) | 13.9% | 62.8% | 58.7% | 40 min | 592 |

FDNYFirefighter.exe's 3-hour run is from before the rewrites of the text joined the search, and its
hybrid needed names corrected by hand before it linked. The 25-minute one went from the split to the
confirmed hybrid by itself in 43 minutes, 17 of them the hybrid's. Of the 12 not confirmed in each, 3 have labels other code uses, so they stay
assembly. The other 9 score below exact in the linked program: two (0x402930, 0x40c570) because the
harness reads only the first part of a `switch`, and the rest call or point at another copy of a function.
D3DDrv.dll has 2 set aside for such labels and 2 that differ, Genesis.dll 14 and 2.

The last steps on FDNYFirefighter.exe, one pass:

| Step | exact won | lost |
|---|---|---|
| Constructors and destructors with their virtual functions and base classes | 13 | 0 |
| `new`, and a value kept for the return though a call gave it | 18 | 0 |

### A whole program's types first, and checks on what a draft does

No model and, unless it says so, no search. "Casts" are to an integer type.

| | exact before | exact after | casts before | casts after |
|---|---|---|---|---|
| FDNYFirefighter.exe | 1,862 | 2,451 | 40,142 | 4,708 |
| The same after a 30-minute search, drafts that did something else written again | | 2,683 | | |
| D3DDrv.dll | 95 | 100 | 1,331 | 723 |
| Genesis.dll | 652 | 720 | | |
| A BREW game for ARM (ADS 1.2), 2,597 functions of its own | 1,113 | 1,114 | 36,130 | 21,214 |
| 20 other compilers, the medium set | 765 | 767 | | |

- D3DDrv.dll's and the BREW game's exact functions all stayed exact. They were only measured, and
  nothing was tuned on them but mistakes the compiler itself reported and casts their language
  doesn't need. Genesis.dll lost one, a function that is only a jump to another.
- FDNYFirefighter.exe with nothing of the original's code in it, linked by the toolchain's linker,
  plays all 12 recordings to the end, the longest 119,517 frames.
- No recording reaches 1,907 of its 3,606 functions.
- Of 19 mistakes planted one at a time, the checks caught 18. Since comparisons after a loop and what
  library functions are given are looked at too, they caught 11 of 11 others. The one missed was in a function that
  made-up inputs seldom get far into.

### Ten source files, from drafts to source, with nobody helping

Ten of FDNYFirefighter.exe's source files, 253 functions, through the readable steps with one small
local model (qwen3.8-flash-next). Before is the draft after its search.

| | before | after | wanted |
|---|---|---|---|
| Exact functions in the program | 2,683 | 2,684, none lost | none lost |
| Casts to integer types in the ten files | 1,950 | 1,896 | about 284 |
| Jumps to labels in them | 50 | 30, in 15 functions | 0 |
| Made-up names of functions, globals, classes and members in their code | nearly all | 0 | 0 |
| Others made up: variables, and types that stand in for a piece of code | over 1,000 uses | about 12 variables, 30 types | 0 |
| Recordings played to the end, linked with nothing of the original | 12 of 12 | 12 of 12 | all |
| Recordings played to the end, in the original's place | | 12 of 12 | all |

- 36 functions match less than they did, each with its reason recorded. In the last run another wording
  won back what 6 rewrites had lost, and found nothing for 13.
- In the original's place, 3,619 of 3,629 functions are ours. Two are left out as the recorder patches
  calls inside them, five have a table or an import that isn't found, and three have no room for a jump.
- **Casts are far from what was wanted.** Most come from declarations that are wrong, which no wording
  mends: the string class's inline copies and releases are written out in every caller, strings are
  passed by value as helper types, and members are reached at a number from `this`. The decompiler has
  to know these as calls before a model sees them.
- The jumps left are ones whose other wordings match less, or can't be told to do the same.
- It took several runs. The first ones finished didn't play: six rewrites were wrong and had passed
  (see below). Each became a rule, and the run was made again from the start.

### A modern x64 library

yaml-cpp.dll, built with Visual C++ 14.52 (`/O2 /MD /EHsc`), from program to drafts with no model
and no search. Nothing was tuned on another x64 program yet.

| | |
|---|---|
| Functions of its own | 680, all drafted |
| Exact | 287 (42.2%) |
| 80%+ | 357 (52.5%) |
| Drafts that aren't exact, each tried alone in the original's place | 393, all with the same output |
| All of them together, and with nothing of the original's code in it | the same output |

The output is a small program's that reads nine files with it, six of them wrong on purpose. What
those don't reach isn't tested.

- **Measured with the wrong compiler.** The first runs used 14.38, and the library came from 14.52.
  The same startup function had other code in the library files, which was the sign.
- **A library's pieces look alike.** A dozen of the compiler's libraries share most of their source,
  and short pieces fit in many places. What each piece names has to be where the others, and the
  program's table of imports, say it is.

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
- **Where the first store goes.** A constructor stores its table of virtual functions first. The
  compiler moves that store later past plain stores to fields, but not past a member's inline
  constructor or a store through a pointer just put in a variable (`facts/`).
- **What a linker sees.** Comparing one object at a time says nothing about names. The first linked
  builds failed on clean-up code, on helper classes that shared a name, and on tables of virtual
  functions one place off.
- **A request cut at a size.** What a model is shown was everything its functions lead to, cut at
  24 KB. All of one program's requests got the same 24 KB, and of three looked at, two had none of the
  types their functions use. Every answer kept its casts, and nothing said why. Requests now go
  nearest first, and nobody should trust one without reading it.
- **Padding as `char` arrays** in a structure on the stack turned on the stack check (`/GS`).
- **A name nobody holds to one address.** The score took any name a function used, so a wrong
  global in one function was exact too. The check that compares names never paired uses of variables
  until mistakes were planted to test it.
- **Exact functions hide wrong programs.** With 2,650 exact functions, the first program linked
  without the original stopped before its first frame. 28 functions were missing from the record, 22 of
  them exact constructors; the search had taken 50 wordings that did something else; and one rule
  took an argument's place for a new variable. Beside the original's code none of it showed.
- **Made-up inputs seldom sit on an edge.** Random numbers miss `<` for `<=`. The emulator now notes
  where each compared number came from, and runs again with just that number there.
- **A loop used up every run.** Each round of a loop compares another number, and every one got a run
  of its own, so nothing after the loop was tried. A lookup that could never find anything passed
  as the same. A comparison now gets a few runs, and only one before a table gets one for each number.
- **What a library function was given went unseen** when nothing said how much it takes. Who calls it
  takes that off the stack after, which says it.
- **"It can't be told" isn't "it's the same".** A function that made-up inputs don't get far into
  kept a rewrite that matched less. It had put a list's first item and a zero in one variable, and
  only a 119,517-frame recording showed it. Having it match at least as much as before wasn't enough:
  another rewrite matched 6 more of 390 instructions and was wrong too. Where running it can't tell, a
  rewrite now has to compile to the same code.
- **The text that was graded, not the one that came.** A rewrite was mended, graded and then kept as
  it was before the mending, in words the compiler doesn't have.
- **One emulator for each thread.** On Windows an emulator handles the faults of the whole process.
  Closing one while another thread is in its handler overflows the stack.

## Where code and facts came from

- `libsla` and the processor definitions in `sleigh/` (from Ghidra): `sleigh/PROVENANCE.md`.
- Test functions: `tests/data/PROVENANCE.md`.
- No code is copied from a GPL or LGPL decompiler.

## One search with the permuter

The permuter's rewrites of C and C++ text and the walk over them are in `crates/decompile/src/rewrite`,
used by both the permuter and the decompiler's search. On the 400, 20 minutes each, on a loaded PC:

| Rewrites of the text | Exact | Exact code | 80%+ | 80%+ strict |
|---|---|---|---|---|
| none | 234 | 17.1% | 272 | 263 |
| a quarter of the changes tried | 233 | 17.0% | 272 | 264 |
| 1 in 16, half once stuck | 232 | 17.0% | 270 | 263 |

The quarter stays: one exact function either way is chance, but 46 functions came out nearer and 18
further, which is what the AI starts from.

A callee put in front of its caller has its names made its own (`of_sub_…`), and the hybrid of the
first long run did not link until those names had their functions' addresses. Intrinsics keep their
names now, too.
