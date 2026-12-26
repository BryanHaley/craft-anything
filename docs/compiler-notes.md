# Compiler notes for the decompiler

A reference for making the no-AI decompiler (`crates/decompile`) work on code from many compilers. [decomp.md](decomp.md) is its log: what it does, what was tried and what each change scored. This file holds what to look for, and is not a list of what works today.

Sources, cited as **E** (Eilam, *Reversing*, 2005), **Y** (Yurichev, *Reverse Engineering for Beginners*, May 2016), **D** (Dang and others, *Practical Reverse Engineering*) with PDF page numbers. Everything is in our own words. **(i)** marks our inference, to be tested before use.

**A book is a lead, not proof.** Most listings are from Visual C++ 2003-2013, GCC 3.3-4.9 and Keil 6. The books say nothing about IDO, CodeWarrior, SN, THINK C or PowerPC code generation. A rule goes in only after compiling a sample with the real compiler.

## 1. Rules for the work

1. The decompiler uses no AI. It is the pass that runs before any AI sees the project.
2. File format, processor, calling convention, compiler and output language are separate parts. A rule asks about a *trait* ("rotates loops", "`this` in a register"), and each compiler version and flag set declares its traits. A rule that fits half the compilers is written once and applied to that half.
3. Compiler, version and flags are inputs. What the user states wins over what was detected; when several fit, say so and list them.
4. A rule learned on one compiler is run against all the others before it is made general, and the FDNY exact-function lists must not lose an entry.
5. Count separately: exact, near, not decompiled, hand-written, protected, library. Hand-written and protected code are never failures to match and never successes.
6. **The result always builds with the original compiler**: every file compiles with the detected or stated version and flags, in that version's dialect (no newer syntax for an old compiler), and the whole project links. A function that cannot be decompiled, or is hand-written, keeps its original assembly, in a form that toolchain can build or link, and is reported as such. Never leave out a function or put an empty one in its place.
7. **The result should also behave like the original.** Only a full match proves that, and the AI pass finishes the match, so report behaviour as "checked" or "not checked" and never as proved. A candidate that computes something different is worse than a plain one that is right: when nothing matches, prefer the candidate that agrees with the original.
8. **The target is a program, a shared library or a static library, and the result is the same kind.**
   - Shared (DLL, `.so`, `.dylib`, a console or phone module): keep the export names, ordinals, forwarders and entry function, and link against the same imports. Position-independent code is read as plain globals and calls.
   - Static (`.a`, `.lib`): one source file per member, rebuilt under the same member name and order, with the same public, weak and shared (COMDAT) symbols. Nothing is linked, so names, sizes and relocations come from the member itself.
   - To check behaviour, call the original and the rebuilt library from the same small program.

## 2. Which compiler made this?

Combine the evidence with weights; one sign alone is never proof.

| Evidence | Tells |
|---|---|
| Rich header, linker version, build numbers | Visual C++ version, often per object |
| `.comment` string, notes, `.mdebug`, `.reginfo`, section names | GCC, Clang, console toolchains |
| Runtime imported (Y 647) | `msvcrt`/`msvcp60` VC6; `70` 7.0; `71` 7.1; `80` 2005; `90` 2008; `100` 2010; `110` 2012; `120` 2013. MinGW also imports `msvcrt`; `cygwin1` is Cygwin |
| Symbol names (Y 543, 647-648) | `?` Visual C++; `_Z` Itanium style (GCC, Clang); `W?` Watcom; `@` Borland; a trailing `_` is Watcom's register convention |
| Runtime helpers | `__alldiv` family Visual C++; `__divdi3` family GCC; `__aeabi_*` ARM; `__intel_fast_*` Intel; `__vcomp_*` / `GOMP_*` OpenMP |
| Exception frames (Y 699-720) | first level -1 and `_except_handler3`: SEH3; -2 and a table pointer XORed with the cookie: SEH4 (2005 on); x64 uses `.pdata`/`.xdata` |
| Padding (Y 876) | Visual C++ filler by length: `90`; `8BFF`; `8D4900`; `8D642400`; `0500000000`; `8D9B`+4; `8DA424`+4; then a short jump over filler. GCC uses its own `nop`/`lea esi` forms |
| Start-up code | which runtime, and where `main` is (Y 690) |
| Debug information | exact version and often the command line (DWARF producer, CodeView compile record) |

Shapes that separate compilers (test on each version, they drift):

- **`a || b`** (E 524-528): the GCC form jumps to the body on each test and ends with an extra jump past it; the Visual C++ form inverts the last test and needs no extra jump.
- **CMOV** (E 540-544): Visual C++ 7.1 never emits it; GCC and Intel of that time do.
- **Outgoing arguments** (Y 29, 61): Visual C++ pushes; GCC aligns the stack, reserves space and stores.
- **Signed divide fix-up** (Y 490): Visual C++ adds the sign bit (`shr 31; add`); GCC subtracts the sign mask (`sar 31; sub`).
- **Float compare on x87** (Y 242-250): `fnstsw ax` then `test ah,mask` (Visual C++), then `sahf` (older GCC), or `fucomi`/`fcmov` (GCC for P6 and later). The mask and the jump together give the relation.
- **Loop end** (Y 482-486): for the same source, one compiler keeps a counter, another compares the final pointer, and a third keeps both.
- **`printf` of a plain line** becomes `puts` in GCC, even without optimisation (Y 29, 85). **String tails** are shared by GCC (Y 33).
- **`std::vector` growth** is 1.5x in Visual C++ and 2x in GCC (Y 554-560).
- Two conditional jumps in a row where the second can never run (Y 880), and duplicated identical loops (Y 484): Intel.

**Flags that show in the code:** security cookie (`/GS`, stack protector), hot-patch pad `mov edi,edi`, frame pointer kept or not, alignment filler present or not, byte- against word-sized choices (`push 3; pop eax`, a real `idiv` by a constant: size builds, E 204, 327), SSE or x87 floats, `rep movs` or calls, inlining, cold blocks far from their function (profile data, E 173, Y 891), odd field offsets (`/Zp1`, packed structs, Y 365), fortified calls such as `__printf_chk`, position-independent code (`get_pc_thunk`).

Flags whose effect is absent from a function cannot be read from it. Report those as "no evidence", never as "off". Different objects in one binary can have different flags (E 198: Windows system code matched with `/Ox /Og /Os /Oy- /GA`, a mix no default gives).

**Report-only mode:** a run that stops after this step and prints compiler, version, flags, confidence, the evidence for each, other candidates that fit, and any part of the file that seems to come from another compiler. Reuse `crates/formats/src/toolchain*.rs`, `toolchains.toml` and the `native_toolchain_identify`, `native_flags_trial` and `native_compiler_*` tools; do not start a second detector.

## 3. Calling conventions

| Target | Arguments | Notes |
|---|---|---|
| x86 cdecl | stack, last pushed first | caller cleans, and may clean several calls at once (Y 56, E 278). E 540 states the push order wrongly |
| x86 stdcall | stack | `ret n` gives the count |
| x86 fastcall | ECX, EDX, stack | callee cleans |
| x86 `this` | ECX in Visual C++; first stack argument in GCC | constructors return `this` in Visual C++ (Y 543) |
| GCC `-mregparm` | EAX, EDX, ECX | caller cleans |
| Watcom | EAX, EDX, EBX, ECX, one after another | a call changes only EAX and the registers it was given something in, so one that is read after a call before it is written was no argument of it. Functions that take any number get everything on the stack, and the caller cleans (`add esp`). A function saves the others with `push` before anything else |
| Win64 | RCX, RDX, R8, R9, XMM0-3 | 32 bytes of home space |
| System V x64 | RDI, RSI, RDX, RCX, R8, R9, XMM0-7 | AL = vector count before a variadic call; 128-byte red zone |
| ARM | R0-R3 | |
| ARM64 | X0-X7, D0-D7 | X8 = address of a returned struct |
| MIPS O32 | $a0-$a3, floats in $f12/$f14 | 16 bytes of home space; call target in $t9 for shared code |

- A register read before it is written in a private function is a **compiler-chosen convention**: the source is a `static` function with ordinary parameters (E 202).
- A first argument only written through, and returned, is a **returned struct** (Y 121).
- A cleaned-up parameter slot is reused as a local (E 221).

The PowerPC, SH, 68k, EE and N32/EABI conventions are not in the books; take them from each platform's ABI and confirm with samples.

## 4. Shapes to source

**Branches.** A compiler tests the opposite of the source condition and skips the body. `if`/`else` with the sides swapped, `?:`, and nested `if` against `&&` are search moves; many give identical code, so try each once and remember the result (Y 155: `?:` and `if`/`else` matched on the compilers shown).

**Signedness and width** come from the jump family (`jg` or `ja`), `movsx` or `movzx`, `idiv` or `div`, `sar` or `shr`.

**Range test:** one unsigned compare of `c - lo` with `hi - lo` is `c >= lo && c <= hi` (Y 500). Try both spellings.

**Loops.** A test at the bottom with a guard above is `for`/`while`; the guard is missing when the first test is provably true (E 534, Y 185). Pointers that step by a fixed stride are `a[i*k]` (Y 482). Unroll factor = the step of the counter. `continue` against the increment decides `for` or `while` (E 536). A run of stores of 0, 1, 2 may be an unrolled loop (E 503).

**Switch.**
- Compare chain, or repeated `sub`/`dec` and `je` for close values.
- Binary tree of compares for sparse values (E 531).
- Table of addresses; Visual C++ adds a byte index table when many cases share code (Y 167); x64 tables hold offsets from the image base (Y 487); ARM64 holds scaled byte offsets; ARM adds to PC; Thumb uses `TBB`/`TBH` or a helper; MIPS loads from read-only data and uses `jr`.
- The size comes from the bound check. Fall-through is a block that runs into the next case: do not copy the body.

**Multiply by a constant:** evaluate the shift/add/`lea` chain as a linear form and write `x * C`. The chain itself is a fingerprint (E 553, Y 199-204, 326).

**Divide by a constant:** with high half taken and shift `s` (E 554, Y 490-495):
- plain: `d = 2^(32+s) / M`, for x64 `2^(64+s) / M`;
- with the unsigned fix-up `((x-hi)>>1)+hi)>>s`: `d = 2^(33+s) / (M + 2^32)`.
- Round, then check by recomputing `M` from `d`. `imul` or `mul` gives signedness. `x - (x/d)*d` is `x % d`. A quotient and a remainder may stay separate (Y 781).
- GCC for MIPS can keep a real divide and a zero check with a constant divisor (Y 492).

**Without branches:** `neg; sbb; neg` is `x != 0`; `sbb` with a mask and an add is `c ? a : b` (E 540); `(x ^ (x>>31)) - (x>>31)` is absolute value (Y 515); `setcc` with `lea r,[r+r-1]` is a three-way compare (Y 397); `sub; neg; sbb; inc` is an equality test (Y 708).

**64-bit values in 32-bit registers:** pairs `add/adc`, `sub/sbb`, `shld/shrd`; ARM `adds/adc`; MIPS carry through `sltu` (Y 401-411). Join each pair into one operation. Helpers are plain `* / % << >>` on the wide type.

**Bit casts:** a move between integer and float registers with no conversion is a union, pointer cast or `memcpy` (Y 381-388). `fild`, sign test and `fadd 4294967296.0` is unsigned to float (E 266).

**Inlined library code:** `strlen` (`inc; test; jne` then subtract, or `or r,-1` first), `strcpy` (delta between pointers), `strcmp` (`repe cmpsb`, or two bytes a turn ending in `sbb`), `memcpy` (`rep movsd` and a tail, or plain moves), `memset`, `memcmp` (Y 503-511, E 215, 250). Write the call. Size limits for each form belong in that compiler version's data.

**Structs.** Fixed offsets mean a struct, scaled indexes an array (E 503). Nested structs, struct against separate locals, and 2D against flat arrays can compile the same (Y 280, 331, 361, 371), so choose by known types, then by simplicity. Passing by value copies to the stack. Repeated `(x>>k)&mask` on one value suggests bit fields.

**C++** (Y 543-570, E 555-560). Base fields come first. Each constructor writes its own vtable after calling the base one. `this + n` before a call is a conversion to a second base. Visual C++ keeps type information just before the vtable: class names and the whole hierarchy. References compile as pointers; `private` leaves no trace. Global objects show as start-up functions that register a destructor.

**ARM** (D, Y 136-150, 248): expand conditional instructions and `IT` blocks before structuring. **MIPS:** move the delay slot before the branch (Y 252). **All:** a tail call is a jump; a jump into a neighbour's identical ending is not a call (Y 369).

**What not to tidy.** Matching needs compiler leftovers: repeated tests, a dead second jump, writes to a global nobody reads (Y 606), reloads after a store through another pointer (Y 512; no reload suggests `restrict`).

**Order as a search move:** local declaration order (it changes stack slots, and differently by version, Y 53), argument evaluation order, operand order. The same instructions in another order points at the processor-tuning flag first (E 58).

### Seen in the loop

- **CH and CL (all x86).** A register's second byte is often a variable of its own (Watcom keeps an `unsigned char` in CH while CL is a shift count). Joined up as one register it reads as shifts and masks; `bytes.rs` splits it, and only where the second byte is used: elsewhere it is one variable that is looked at in part.
- **A lifter remembers addresses.** SLEIGH keeps the last eight instructions it read by address alone. Recompiled functions all start at the same address, so other code there was read as the old code. `Lifter::forget` makes it read again.
- **How code is written says the family, not the version.** On held-out files, instruction shapes alone named the right family 33 times of 33 and the right optimisation level 23 times, but the right version 7 times. Trying the nearest ones decides between versions.

## 5. Hand-written assembly

Signs (Y 173, 663, 829, 907): `loop`, `jcxz`, `rcl`/`rcr`, `pusha`, `std`, port access, `lods` outside a known inline form; registers read on entry that fit no convention; no normal start or end; results in flags; printable-only or self-changing code; `jo` as a loop exit.

Traps:
- `rol`/`ror`, `repe cmpsb`, `repne scasb`, `rep movs` do come from compilers.
- Y 146 calls several jumps after one compare a sign of hand-written code. GCC does it, and so do modern compilers: do not use it.
- Runtime helpers (`_allmul`, `memcpy`) are hand-written but should be named as library code.
- Inline assembly makes a *mixed* function: mark the block, decompile the rest.

Report "hand-written" with reasons and keep the assembly. Test set: real `.asm`/`.s` files from open-source programs, functions with inline assembly, and as the control group the same programs' compiled functions at every optimisation level. Wrongly calling compiled code hand-written is the costlier mistake, since it stops the attempt.

## 6. Protected and obfuscated code

E chapters 10-11 (357-450), Y 535-542, D chapter 5. Newer programs meet this often. The aim is to notice it, say what it is, undo what can be undone, and keep it out of the match score.

| Trick | Sign | Can we undo it? |
|---|---|---|
| Junk byte after a jump that is always taken | target inside another instruction | yes: follow flow, not address order |
| Test whose answer is fixed (E 367-374) | compare of two constants | yes: fold constants in SSA, then decide what is code |
| `mov r,label; jmp r`, `push; ret`, call used as a jump | indirect jump with one value | yes: same folding |
| Flattening (E 377-383) | one bounded table jump that most blocks return to, each after setting a state value | often: work out each block's next state; needs stores followed when the state is in memory |
| Blocks of several functions mixed | chains of always-taken jumps | yes, after folding |
| Junk arithmetic, expanded forms | results never used; `push`/`pop` for `mov` | yes: dead-code removal and folding |
| Strings built byte by byte or decoded with a key | runs of byte stores; XOR loop | yes for fixed keys |
| Functions that decrypt themselves (E 413-444) | undecodable range, XOR loop over code, jump to its start | only when the key is in the file |
| Hidden system calls (E 410-431) | `fs:[30h]` walk, name hashes compared in a loop | names yes, from a table of known hashes |
| Packed file (E 316, 402; Y 697) | odd section names, writable code, very few imports, high entropy, odd entry point | unpack first |
| Virtual machine | dispatch loop over a byte stream with a handler table | not by this tool; report it |
| Anti-debugging (E 361-366) | debugger flag read, `int 1`, trap flag, two `rdtsc`, checksum of code | flag only |

- **Order:** fold constants, thread jumps, merge chains, *then* structure. It also helps ordinary code (E 474-480).
- Cleaned code cannot match the protected bytes. Compile the result against the cleaned instructions and report it in its own column.
- Never search compiler variants of code that no compiler made.
- **Not signs of protection:** cold blocks moved away, inlining, unrolling, shared endings, strength reduction, `fs:[30h]` in runtime code, a switch inside a loop (its cases leave or continue; they do not all set a constant and return to one dispatcher).
- Prefer static work. Running a small decrypt stub in the existing routine emulator, on a copy and with a step limit, is allowed; running the program is not.
- Tests: our own small versions of each trick, programs built with an open-source obfuscator whose licence allows it, packed files with the unpacked original as the answer, and unprotected `-O3`/LTO/profile-guided builds as the control group.

## 7. Debug symbols

Test every sample with and without them. Read PDB/CodeView, DWARF, stabs, MIPS `.mdebug`, CodeWarrior and classic Mac SYM where a compiler makes them. Use names, types, prototypes, locals with their registers and slots, line numbers (statement order and boundaries), inlined ranges, and compiler and flags. Symbols are evidence like any other: check that they belong to this file (GUID, build id), and never let missing ones lower the result below today's. The gap between the two scores shows what better type recovery could gain.

## 8. Choosing test runs

All flag combinations cannot be run. For each compiler version:

1. **Sort the flags** by one-at-a-time runs over the samples: changes code, changes only data or debug information, no change. Record all; support the first group.
2. **Orthogonal array** over the first group: optimisation level as a many-level factor, on/off flags as two-level factors. L8 covers up to 7 two-level flags, L12 up to 11, L16 up to 15, L32 up to 31; L18, L36 and L54 mix two and three levels. Every pair of settings then appears equally often. A flag that is illegal with another needs a covering array (each legal pair at least once) in its place.
3. **Measure** the share of functions whose code changes, and the share matched. Rank flags by effect.
4. **Follow up.** Small arrays mix up a flag's own effect with the joint effect of two others, and compiler flags do interact (inlining with everything). Run full combinations for the top few flags, and a few random settings the array did not include as a check of its prediction.
5. **Score four things per run:** files that compile, projects that link, functions that match, and behaviour. For behaviour, run original and rebuilt functions on the same inputs in the routine emulator, and for the open-source samples rebuild the program and run its own test suite.
6. Settings used by real projects (the matching projects publish theirs) always run, whatever the array says.

**Covering the compiler's code paths.** For open-source compilers, measure coverage of the back end with an instrumented build, and add samples until a pass that changes code has been reached. For closed ones, use distinct instruction patterns and forms seen, and the branches found in Ghidra; "every path" can be approached there and not proved. Sources of samples: open-source programs, compiler test suites whose licences allow it, generated programs (random C generators), and targeted samples for one idiom each. Keep some programs aside and never tune on them.

## 9. Ideas for the code structure

- **Stages with plain data between them:** load, find functions, lift, clean, recover types, structure, print, compile, compare. Each stage gives the same output for the same input, so each can be checked alone.
- **One intermediate form** throughout, with expression trees as operands (E 489), as P-code and SSA already do.
- **Target description as data:** register sets, conventions, switch forms, helpers, filler and inline thresholds per version. Code asks for a trait and never for a compiler's name.
- **A pass list chosen by traits**, so passes can be ordered, skipped and measured.
- **Output language behind an interface.** C and C++ now; Rust and others later need only another printer, type names and compiler driver.
- **Fixed work limits, not time limits,** for searches being compared.
- **Library recognition** hashes function bytes with relocated parts masked, and brings prototypes that improve the callers' types (E 505).
- **Code can be in pieces:** functions are sets of ranges, not one range (E 545, Y 891).
- An equivalence prover can discard candidates that compute something else before compiling (Y 744-751). It proves meaning, never a match.

## 10. First regression samples

- `RtlGetElementGenericTable` (E 184-198): the book reports byte-identical code from reconstructed source with Visual C++ 13.10.3077 `/Ox /Og /Os /Oy- /GA`. Write our own source from the described behaviour; do not copy the listing.
- Divide by 3, 6, 7, 9, 10, 17, 60, 1000, 1234, signed and unsigned, 32 and 64 bit.
- Multiply by 7, 10, 11, 13, 17, 28, 30, 600, 1664525.
- Switches: dense, shared cases, fall-through, sparse with nine values, starting above zero, inside a loop.
- `a || b`, `a && (b || c)`, range tests, three-way compare, min, max, absolute value, float compares with not-a-number.
- Loops with fixed and unknown bounds, countdown, two strides, `break`, `continue`, linked list.
- Struct by value, returned struct, packed struct, bit fields, union casts, variadic function.
- Three-level class chain, two bases, virtual calls, global object, exceptions of each kind.
- 64-bit arithmetic on 32-bit targets; thread-local variables; OpenMP loop.

## 11. Pages not to trust

The text of these listings is scrambled in the PDFs; look at the page itself first: Y listings 18.12, 19.9, 21.6, 21.11, 44, 53.3, 53.4; E tables A.1-A.4 and B.1, figures A.11, A.12, B.1, B.2, C.5, C.6, and the constructor listings around E 585.

## 12. 16-bit code of DOS compilers

Seen by compiling our own samples (`samples/idioms16`) with Borland C++ 2.0 and 3.1 and Microsoft C 5.1 and 6.0.

- **How it's read** (`short.rs`): each word is read as one of four bytes and two words as one of eight, so everything after the lift sees 32-bit x86 code. Memory keeps its distances; the stack has twice its room. `Language::short` turns the sizes back when they're written.
- **Without optimisation Borland does what the source says**: `x = x + 1` is a load, `inc` and a store, `x += 1` and `x++` change memory in place. Casts, pointers and arrays for the same address are the same code. Variables get SI, DI, then the stack downwards, in the order they're declared.
- **Microsoft 6 looks at how an address is written**: a number added to an `int` is worked out first, one added to a pointer goes in the instruction. With optimisation both count loops down (`loop`, `dec`) and step pointers.
- **Numbers of two words** are added with `adc`, compared upper half first (`jl`, `jg`, then the lower half unsigned) and given back in DX and AX. Upper halves come first in Borland's stores. Multiplying, dividing and shifting call the library: `N_LXMUL@` (DX:AX by CX:BX), `N_LDIV@` and its like (stack, which they clean), `N_LXLSH@` (DX:AX by CL); `__aNlmul`, `__aNldiv` (all on the stack), and shifts one place at a time in a loop.
- **`switch`**: a table in the code after the function (Borland) or after the jump (Microsoft). Far-apart values: Borland looks through a list with `loop`, and jumps by the place found; Microsoft compares, or takes each value off in turn.
- **Fractions** come with names (`FIDRQQ`, `FIWRQQ`) that only tell the linker which instructions to replace. Microsoft's functions give one back in `__fac` with its address in AX.
- **Functions no other file calls have no name** in either's objects.

## Samples that were looked at

`samples/index.json` marks some programs as held: they are measured, never tuned on. lz4 was marked
so, but its misses were read while the first x64 rules were written (2026-12-24). Leave it out of
held-out numbers.

## 32-bit Visual C++ by version (found by compiling variants, 2026-12-24)

| What | 4.0-6.0 | 7.0-10.0 | 14.0-14.50 |
|---|---|---|---|
| Order of locals at `/Od` | by name: sixteen lists by a sum of the letters, the last declared first in each | the same with another sum | smallest first, then most used, then first used |
| `static` functions' arguments | the stack | registers it chooses, eax first | the stack |
| Result of a call that ends a function | 6.0: `pop ecx` when nobody wants it, `add esp, 4` when it's given on | the same; `jmp` when nothing is left to do | `jmp` |
| `a \|\| b` before a short `return` | the return goes after everything else | the same; two `if`s with the same return share one right after a test | both give one return at the end |
| `c ? n : 0` | `setcc; dec; and` | the same | `cmov` from 14.0 |
| `strlen` | `repne scasb` | from 9.0 at the latest a loop to the zero | the loop |
| Fractions | x87 | x87 | SSE2, results in ST0 |

- `switch` takes each case's number off what is left (`sub`/`dec` and `je`) up to 10.0 and in most cases later. An `if` chain compares.
- `shl r, 1` is `x << 1`; `x * 2` is `add r, r`.
- `(int)((__int64)x >> 32)` makes 6.0 write `sar r, 32`, which does nothing: write `x >> 31`.
- `/Od` keeps every variable in the frame, so each store is one statement of the source, and `for` puts its step before the test.
- At `/O2` names and the order of declarations don't move locals; sizes and first uses do.
- 4.2 gives `cmp` its two registers in one order whichever way round the source compares two variables. What decides the order isn't known.
- A function called in the same file is looked into (7.0 on): what it leaves alone stays in registers across the call.

## Compilers the loop doesn't run

Checked on 2026-12-25. Nothing here was made to run by working around a licence or an expiry date.

| Compiler | Targets | Why not |
|---|---|---|
| CodeWarrior (all versions) | GameCube, Wii, DS, Mac | Needs a licence we don't have, and has no evaluation mode |
| ARM `armcc` 4.x (RealView) | 3DS, phones | Licence manager |
| SN `ngccc` (ProDG) | GameCube, Wii | Contains a licence manager, and the copies we have were altered to skip it |
| SN `pspsnc` | PSP | Licence server client |
| Green Hills 5.3.22 | Wii U | Licence manager |
| MIPSpro 7.4.4 | MIPS | Licence manager |
| IDO 5.3 C++ front end | N64 | Licence check |
| Intel C++ 5.0.1 | x86 | Licence manager, and no source we may download from |
| Visual C++ 11.0 (2012) | x86, x64 | Only a release candidate was found, which doesn't start; probably expired |
| Visual C++ 12.0 (2013), 14.20 to 14.28 | x86, x64 | Not found in an official download |
| THINK C 4.0, 5.0.2, 6.0.1 and Symantec C++ 7.0 | 68k Mac | Not running in the emulated Mac; 7.0.5 and 8.6 are |
| Symantec C++ 8.6 for PowerPC | Mac | Not running yet |

What takes their place, so that each processor and system is still covered:

- GameCube, Wii and Wii U: GCC for PowerPC with the same processor settings.
- DS and 3DS: GCC for ARM. Phones: GCC for ARM too, as ARM ADS 1.2 is not among the compilers we have.
- PSP: its GCC. MIPS: IDO 4.1 to 7.1 in C.
- 68k and PowerPC Mac: Apple's MPW compilers and GCC.

A program built with one of these still decompiles by its processor and calling convention, and its
compiler can still be told from its style where samples exist. What can't be done is prove a match.
