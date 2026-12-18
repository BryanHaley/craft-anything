# Code standards

Craft Anything writes this file into every project at the start of each run; changes to it are
replaced. Hold every line you write in app/ to it. Read it before your first code, and go through
the checklist at the end before you call any step done. Where the person's request or the original
says otherwise, they win: these standards are how to write the code, not what to build.

Most of these come from reviewing real rebuilds. A kernel rebuild that printed exactly what the
original did for every typed command still had about thirty bugs, found only by reading its code
next to the original's. Each example below is one of them.

## 1. The original is the specification

- **Read the original's code for each function you rebuild,** and write yours from what it does,
  not from what such a function usually does. Programs use variants, and a step recalled wrong
  works on the easy cases and fails on the rest.
- **Keep every failure path the original has.** Each check of what a call returns, each early
  return, each "out of slots" answer. Example: `open` never checked whether a file descriptor
  could be allocated, and `sbrk` ignored its grow call's failure. Both work until a table is full
  or memory runs out. When decompiled code seems to ignore a result, read that call in the
  original again before you drop the check.
- **Copy sizes and limits from the original, not from memory.** A kernel stack of 1 KB where the
  original's was 4 KB worked until a deep call path overran it.
- **Reproduce low-level code instruction by instruction:** entry points, trap and interrupt
  vectors, context switches and anything else written in assembly. Read the original's
  instructions with the disassembly tools. Example: a trap vector restored one register the original
  leaves alone, a fault that shows only when an interrupt arrives at the wrong moment.
- **Lay out shared data exactly as the original does:** structures on disk, in memory shared with
  programs, and in system-call arguments. Take sizes and field offsets from the original's debug
  information when it has any. Check them in code, for example with a compile-time assertion on
  the size of the structure.
- **A comment that says the original does something surprising cites the evidence** (an evidence
  id or address), for example "the original never checks this". One such comment was wrong: the
  original did check, and the rebuild had dropped the check because of the comment.

## 2. Constants

- **Name every constant that means something,** and write it once. Long hex values typed out
  inline were a digit off three times in one rebuild.
- **Build derived values from the constants they come from:** `TRAPFRAME + 1`, not
  `0x3fffffe001`; `PGSIZE * 4`, not `16384`.
- **Check each constant against the original's code or debug information,** and keep it with the
  others for its area, in one place.

## 3. Correctness, line by line

Read each function as a reviewer would, looking for:

- **Off-by-one errors:** `<` against `<=`, lengths against last indexes, counts from zero or one.
- **Fixed-size tables:** what happens when one is full? Every lookup that claims a free slot needs
  a "none free" path, and a cache must reuse slots that are no longer in use. An inode cache that
  never reused a slot stopped opening files once its table had filled.
- **Resources:** every acquire is paired with a release on every path, error paths included. That
  covers locks, buffers, reference counts, pages, descriptors and interrupt-disable depth. Prefer
  a guard whose drop releases the resource, so an early return can't skip the release.
- **State that has to be reset:** when an object is emptied, truncated, freed or reused, every
  field goes back to its starting value. Example: a truncate freed the blocks but left the file's
  size alone.
- **Scenarios:** walk through the main path once, then each way it can fail (allocation fails,
  the table is full, the input is at its limit, an interrupt or another thread arrives in the
  middle), and check that everything is tidied up on each.

## 4. Errors and panics

- **Return failures as values** (`Result`, `Option`, or the original's error code), and handle or
  pass on each one. Never discard an error with `let _ =` unless the original ignores it too, and
  say so in a comment.
- **No `unwrap`, `expect` or indexing on values that come from input:** files, the disk, user
  programs, the network or the person. Use checked arithmetic where a value can overflow.
- **Panic only where the original does,** with the same message, or for a broken invariant of
  your own code that no input can reach.
- **Error types say what failed and with what,** never only "error".

## 5. Types

- **Give distinct things distinct types:** physical and virtual addresses, page numbers, file
  descriptors, process ids, sizes against counts. A newtype costs nothing at run time and turns a
  swapped argument into a compile error.
- **Use an enum for a closed set of states** (a process's state, a file's kind), not loose
  integers, and convert at the boundary where the original's numbers are read or written.
- **Make wrong states hard to write:** a value that is only valid together with another belongs
  in the same type.

## 6. Unsafe and low-level code

- **Keep `unsafe` small.** Wrap each unsafe operation in a small safe function whose callers can't
  misuse it, and write above each `unsafe` block a `// SAFETY:` comment that states what makes it
  sound. In `#![no_std]` code (a kernel, firmware), where nearly every line touches raw memory, a
  block may hold several operations, as long as its `SAFETY:` comment covers each of them.
- **Read and write device registers with volatile accesses,** never ordinary loads and stores.
- **Avoid `static mut`.** Put shared state behind a lock or an atomic, and never hold two `&mut`
  to the same data.
- **Use `#[repr(C)]` (or the original's layout) for anything shared with the hardware, the disk
  or programs.**

## 7. Concurrency

- **Every piece of shared data has one lock that protects it.** Say which in a comment where the
  data is declared, and touch the data only while holding that lock.
- **Take locks in one fixed order everywhere,** and write the order down. Two paths that take the
  same pair of locks in opposite orders will deadlock.
- **A lock an interrupt handler also takes is held with interrupts off on that CPU.** Save the
  interrupt state before you turn interrupts off, and restore what was saved. Example: a
  "disable and remember" routine read the state after it had already cleared it, so it always
  remembered "off" and interrupts never came back on.
- **Wait for a condition in a loop,** re-checking it after every wakeup, never with a single
  `if`. Release the lock and go to sleep as one step, so a wakeup between the two isn't lost.
- **Data shared without a lock uses atomics** with the ordering the algorithm needs, plus the
  fences the original has.
- **A race shows only some of the time.** Run what you changed more than once, and treat a
  failure that happens once in twelve runs as a bug, not as noise.

## 8. Persistent data

- **Write in the order the original does.** File systems rely on order (data before the metadata
  that points to it, the log before its commit) to survive a crash.
- **Keep every count and size field consistent** with what it describes after every operation:
  link counts, sizes, free maps and reference counts.

## 9. Structure and readability

- **Mirror the original's structure:** one module for each of its subsystems, with functions named
  as it names them where it has names. Someone comparing the two should find each piece in the
  same place.
- **Keep items private unless another module needs them.** Import names explicitly (no wildcard
  imports), and keep functions short enough to read at once.
- **Comments say what the code does and why,** especially where it matches something unusual in
  the original. They never tell the story of debugging it ("tried X, didn't work").
- **Comments read as the author's own,** in the program's terms. They never say how the code was
  made: no "as the .s does", "from the disassembly", "the decompiled C", "matches the assembly" or
  "to match the original". A comment that only repeats what the next line says, or adds that the
  original does the same, is left out: every line of a rebuild does what the original does.
- **No dead code:** no commented-out blocks, no functions kept only to keep an import or item
  alive, and no `allow(dead_code)` or similar attributes to quiet warnings. Fix what a warning or
  lint (for Rust, Clippy) points at, rather than silencing it.
- **Before a step is done, take out everything that was only for finding bugs:** debug prints,
  probes, test hooks and temporary limits. Your helper scripts stay in scratch/.

## 10. Tests

- **Test the build's own code,** never a copy of it kept for the tests.
- **Take expected values from the original** (its recorded outputs, its routines' results), never
  from what your code happens to produce.
- **Test the edges and the failures:** empty, one, full, the largest size, a failed allocation, a
  bad argument. Most of a program's bugs are on paths the main scenario never takes.
- **Each bug you fix gets a test that would have caught it.** Where the original ships its own
  tests (a test suite, stress programs), run them on both and compare.

## Before you call a step done

1. Every function you changed was read against the original's, failure paths included.
2. Every constant is named, derived where it can be, and checked against the original.
3. Every acquire has a release on every path, and every table has a "full" path.
4. Shared data is under its lock, locks are taken in order, and interrupt state is saved and
   restored.
5. No `unwrap` or unchecked indexing on input, and no discarded errors the original handles.
6. No debug code, dead code or silenced warnings, and `build_lint_run` passes (the rulesets are
   under "Lints" below).
7. Comments that make claims about the original cite their evidence.
8. Tests cover the edges and every bug fixed so far, with expected values from the original.

Sources: the reviews of the rebuilds made here; David Drysdale, *High-Quality Software Engineering*
(code review, data lifetimes, error paths, testing); David Drysdale, *Effective Rust* (types,
errors, panics, unsafe, visibility, Clippy); Jon Gjengset, *Rust for Rustaceans* (interfaces,
unsafe, `no_std`, testing); Remzi and Andrea Arpaci-Dusseau, *Operating Systems: Three Easy Pieces*
(locks and interrupts, condition variables, deadlock, crash consistency).
