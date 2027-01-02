# Roadmap: from a compiled program to source worth reading

What's left of instruction matching mode's larger aim: give it a program and its compiler, let it
go, and get a project that builds, behaves the same and reads well. Written 2027-01-01, when work
on it paused. How it works and what it has come to is in [decomp.md](decomp.md); this is item R5.13
of [ROADMAP.md](ROADMAP.md).

## Where it stands

| | now | wanted |
|---|---|---|
| FDNYFirefighter.exe (Visual C++ 2002, x86), first pass, no model and no search: exact functions | 2,450 of 3,630 | none lost later |
| its casts to integer types, whole program | 22,731 | about 800 |
| its jumps to labels | 774 | 0 |
| The BREW game (ADS 1.2, ARM), first pass: exact functions | 1,618 | none lost later |
| yaml-cpp.dll (Visual C++ 14.52, x64), first pass: functions drafted | 680 of 680 | all |
| its exact functions | 287 of 680 | |
| its output with nothing of the original's code in it, on nine small input files | the same | the same |

The casts here are counted over the split's whole output, so they don't compare with the 4,708 in
decomp.md, which is after types are agreed on.

The cast target is the one most in doubt. Most casts come from declarations that are wrong, and
rewriting the code around them doesn't mend those.

## What's left, in order

### 1. Readable steps on ARM and x64
- [ ] Finish a `native_match_readable` run with `parts: 3` on the BREW game. The one started
      2027-01-01 was stopped after three hours in its second step (`plain`), so **nothing after the
      shared types has been measured on ARM**. Find out why that step takes so long there first.
- [ ] Link the result with nothing of the original's in it, and play it.
- [ ] The same steps on yaml-cpp.dll through the tools. So far it has only gone through the
      `finished` and `placed` examples, not `native_match_start`.
- [ ] Exceptions on x64: drafts are plain C, so a `catch` in the program itself isn't written. C++
      for just the functions that need it.
- [ ] `classes.rs` finds classes only where pointers have four bytes.
- [ ] Plant mistakes on ARM and x64, and see that each check catches them. Done on x86 only.

### 2. Casts and noise before a model sees the code
- [ ] Objects passed by value, and the string class's inline copies and releases, read as calls.
- [ ] Virtual calls through helper types, written as calls of a named method.
- [ ] Members reached at a number from `this`, and members nobody declared.
- [ ] `(T*)((int)x + n)`, `(Data*)&local`, members that are fractions, pointers to functions in
      variables.

### 3. Libraries, classes, files and headers
- [x] The compiler's own library found in an x64 program, by what each piece names
      (`brought::borne_out`).
- [ ] Other libraries, for which there's no archive to compare with.
- [ ] Names and types from a DLL's exported and imported names, and class names from RTTI on x64.
- [ ] Files and headers without evidence in the program: by calls, shared data and address.

### 4. Names
- [ ] From strings, library calls, callers and use; the same thing named the same everywhere.
- [ ] Each name reviewed against the code, and the uncertain ones marked.

### 5. Whole files, and the finished project
- [ ] Rewrite a file with its headers, its callers and a summary of its part of the program.
- [ ] When a check fails: search other wordings, or ask again with the exact fault.
- [ ] Constants, enums, short comments, no helpers nobody uses, one format, a README, a build script.

### 6. One command
- [ ] Split, draft, check, types, files, names, rewrite, final check, report, in one run that finds
      the compiler's version and flags, goes on after a stop, and never calls partial work done.

### 7. Behaviour where nothing was recorded
- [ ] Run functions beside the original's on made-up inputs, drive the program where that's
      possible, and list what nothing reaches. No recording reaches 1,907 of FDNYFirefighter.exe's
      3,606 functions.

### 8. Proof on three programs
- [ ] FDNYFirefighter.exe and the BREW game, each from one unattended run.
- [ ] Blobby Volley 2, built with an x64 compiler. It's built, and nothing has been run on it. Keep
      it for milestones. Its source (GPL) only grades and is never copied.
- [ ] Readability, file layout and exact functions graded for each, and 50 random functions of each
      compared blind with the real source for right names.
- [ ] Before and after, time taken and what failed, in decomp.md.

## Known losses and debts
- Against the full run of 2026-12-27, the twenty other compilers lose two exact functions and gain four (767 exact against 765): `inflateEnd` on IDO 5.3, where a field gets the wrong type, and `_match_class` on VC++ 14.29 x86.
- What was added for x64 on 2027-01-01 is guarded by the twenty compilers' set and by trying each
  draft of yaml-cpp.dll in the original's place. Neither is part of `cargo test`. It needs tests of
  its own: values of sixteen bytes, choosing between libraries, arrays' `/GS` code taken out.

## Rules that hold for all of it
- General rules only: nothing in the code names a program, its addresses or its strings. Facts about
  a language, compiler or processor live in their tables.
- A failure becomes a rule, never a hint for one program.
- Finished source that exists for a test program only grades. It's never given to the harness or a
  model.
- No check is made weaker, and no recording is changed.
