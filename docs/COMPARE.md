# Running a reconstruction beside the original

`maid compare` answers one question: does this C do what that function does? It runs both on the same inputs, compares them
bit for bit, and says one of five things. It is off unless you ask for it, and it asks for your confirmation each time.

```
maid compare prog rebuilt.c sub_401a30              # the C function is called sub_401a30, like the original
maid compare prog rebuilt.c 0x401a30 --name parse   # or it has a name of its own
maid compare prog rebuilt.c 0x401a30 0x401b00 --db out/maid.db    # keep the results in a run, for `maid report`
```

| verdict | meaning |
|---|---|
| **differs** | the C is wrong: an input on which the two return, write, print or call something else. The input is shown, so you can check it by hand |
| **may differ** | there is such an input, but the C may still be right: see [below](#when-a-difference-is-not-a-mistake) |
| **verified by execution** | every way through both was run or shown impossible, and on each the results are equal for all inputs that take it |
| **no difference found, not verified** | the inputs tried agree, and the reasons there is no mark are listed |
| **not compared** | no input ran to the end on both sides |

The exit status is 0 when every function is verified, 1 when one differs or may differ, 2 when a function or its C could not be used, 3 when you
did not confirm, and 5 otherwise.

## Where the idea is from

[nvdriver](https://github.com/nvdriver/nvdriver) rebuilds a driver one function at a time, and calls each original function and its
C version with the same inputs, comparing the bits. [REA](https://github.com/morluto/rea) has an agent check its findings against the running
program. Both run the original on the real processor. maid reads files that may be malware, so it can't. It also needs an answer to a second question:
agreement on many inputs is not a proof, since `if (x == 0xdeadbeef)` survives a million random ones.

## What runs where

- **Nothing runs on the processor.** The original's instructions and the compiled reconstruction are both interpreted in Python, by the
  same model of x86 that `--emulate` uses ([TOOLS.md](TOOLS.md)). There are no system calls, and a call to a library function
  is not made: it is written down, and its result is an input like any other.
- **All of it is memory safe**, and works with the memory-safe switch on. Unicorn is not used here.
- **The C is not trusted either**, since a model may have written it. It passes three gates. maid reads it token by token and passes on only plain C, with a short
  list of attributes: no preprocessor, no includes, no assembler, no raw strings. The compiler (gcc, or clang when there is no gcc) turns it into assembler text, and maid checks
  that this holds only what a compiler writes before it is assembled. The object file may hold only code and constants. Compiler and assembler are C and C++ programs with time, memory
  and output limits. They read the C, never the sample.
- **It runs confined** like every command that reads a sample ([CONFINE.md](CONFINE.md)).
- **It is a user-only action** (`emulate-code`), asked once per command, as for `--emulate`. The risky/unknown switch is about
  running a program, so it does not matter here, and nothing here changes it.
- Each run stops after 2,000 instructions (30,000 for inputs that need more), 1 MiB of writes or 24 nested calls. A question to the solver stops at 300,000
  unknown bits. The search for each function stops after `--seconds` (30); compiling the C and the steps after a difference is found have limits of their own on top.

## How it finds differences, and when it gives the mark

1. **Two readings of every instruction.** One computes numbers. The other keeps formulas over the inputs, such as `argument 1 + 4`. After
   every instruction the formula must give the number. If it does not, the run stops and says maid is at fault. No mark can come from it.
2. **Inputs.** Registers, the memory behind pointers, the program's variables and what library calls return are inputs. The first runs use special
   values and the constants both functions compare with.
3. **Every way through.** Each branch, and each address or count that depends on the input, is a fork in a tree. For each side not taken yet, maid
   asks a small solver of its own (`bitsat.py`, pure Python) for an input that takes it. The answer is an input, which is then run, or that there is none.
4. **Equal on all inputs.** At the end of each way the results are formulas. The solver is asked for an input that takes this way and
   makes them differ. Again the answer is an input, which is run, or that there is none.

5. **The same again, with the C as it stands.** The steps above use the C compiled with `-O1`. An optimiser may settle what the C leaves open, such as the value of a
   variable nobody set, just as the original's did. So before the mark is given the C is compiled with `-O0` too, and must do the same. In that second build maid also moves
   the local variables of a function apart, where it can follow how the compiler writes their addresses, so that a C which asks where one lies from another is caught.

The mark needs all of it: no fork left open, no question left unanswered, nothing used that maid does not model. So a function with a loop that runs as
often as its input says never gets the mark. "Agrees on every input we tried" is not shown as more than that.

What is compared: the result (as wide as the C type says), every byte written outside the function's own frame, every library call with
its arguments, in order, and that the caller's registers (rbx, rbp, r12 to r15) are put back. For `printf` and its like, the text that comes
out counts, so `puts("x")` equals `printf("x\n")`. A string constant handed to a call that reads it as text is compared by its text, not by its address. When the address itself leaves
the function, as in `return "yes";`, there is no mark: the texts are compared up to their end, and what follows in the original is not known to be unused.

A buffer that a call fills is followed byte by byte. After `n = read(fd, buf, 64)` a byte is new if it lies below n and keeps its old value if not, so
a function that uses more of the buffer than it was given is seen to do so.

## When a difference is not a mistake

The original was compiled too, and its compiler may have changed more than the C shows. These differences are reported as **may differ**, with the reason:

- **It needs a library function to return a value it may never return**, such as -1 from `strlen`. For about 60 functions maid knows what they can return: that
  `atoi` gives 10 for some text, but not for the constant `"12"`, or that `dup2(a, b)` gives b or -1. It also knows calls that cannot succeed with what they are given, such as `read(-1, p, n)` or `open("", 0)`. A difference that needs only what they can return is proof.
- **The C calls a function that compilers replace or leave out**, and the original has no such call: `abs`, `sprintf`, `strlen`, `malloc` for a block nobody
  uses, `strtol` of a constant text, `sin` and `cos` of the same number, which gcc makes one call to `sincos`. Those that a header of the C library writes as another call, such as `putchar(c)` as `putc(c, stdout)`, count as that call. For `strlen`, `strcmp` and others like them, a plain version of maid's own first stands in on both sides, and the report says so.
  When the C asks for memory in more places than the program does, the compiler may have left one out, so a difference that hangs on what `malloc` gives is not proof.
- **The C crashes at an access that changes nothing**: it reads what nobody uses, or writes to a block that is given to `free` next. If the original's compiler left that out and yours
  could not, the C crashes on a bad pointer and the original does not. maid goes on past the crash to see whether anything else differs, more than once when a branch hangs on what is read there. A write that others can see is no such access, so a C that
  forgets `if (p)` before `*p = 1` differs.
- **The C has no meaning on that input**: an `int` goes past its largest value, a shift is by 32 or more, a `bool` holds 2, an index is past the end of its array. `x + 1 > x` may be compiled to 1. maid compiles the C once more so
  that it stops at such a place, and looks for a difference on the other inputs. If there is one, the verdict is "differs".
- **Compiled another way, the same C does what the original does there.** Then compilers do not agree on what the C says. So "differs" is only said after the input was tried with
  another optimisation level, and with clang too when it is installed.
- **The difference lies between two fields of a struct**, in bytes that belong to neither.
- **Time ran out** before maid had looked at the others. It takes a few seconds beyond `--seconds` for that, so this is rare.

## What a mark rests on

- **Different pointers point at different things.** When an overlap could tell the two apart, there is no mark. The same goes for `memcpy`, `strcpy` and their like when some input has them copy
  between places that overlap. A stream does not write to memory the function looks at.
- **`stdin`, `stdout` and `stderr` are the C library's.** They may be NULL or anything else when the function looks at them, as may `optarg` and `environ`. When the function itself puts another file there and
  then prints, there is no mark.
- **No pointer given to the function points into its own frame.**
- **A pointer is NULL-like or good.** Below 64 KiB or outside the user half it crashes, also in `free` unless it is NULL, and anywhere else it can be used. A system call given a
  bad pointer does not crash: it writes nothing and its result says so. Memory that can be read can be written too, but a reconstruction that writes where the original only reads gets no mark.
- **Instructions that take 16 bytes at a multiple of 16 crash elsewhere**, as on the processor. A C that declares a type with more alignment than 8 gets no mark, nor does one with a pointer to, or a struct with,
  `long double`, `__int128` or a vector: another compiler, or another level, may use such instructions where maid's did not.
- **The stack has 64 KiB more than the original uses.** A reconstruction that needs more than that gets no mark, and neither does one that writes to its caller's frame or past the end of a block from `malloc`.
- **Ways on which the original crashes are left out**, and the report counts them. What a reconstruction does there is not compared.
- **What is in a block of memory after `free`, or when nothing points to it any more, does not matter.** Reading or writing it after `free` does: then there is no mark.
- **`malloc` gives NULL or a block** at a multiple of 16. It is none of the blocks the function still holds, but it may be one that was given back, also through another pointer. Once a block's address is stored where
  others can find it, another pointer may lead to it too. It is NULL for 2^47 bytes or more, which is what an `int` below zero asks for.
- **`printf("%s", s)` prints `(null)` for NULL, and `puts` and `fputs` do not take it.** gcc writes the first as one of the others. So a C that has one where the program has the other gets the mark only where `s` cannot be NULL.
- **Nobody knows where things lie.** The program, its libraries, the stack and the C's own constants are somewhere else in every run. When either side computes with such an address (shifts it, compares it with a number, takes
  a part of it), or the C asks which of two local variables comes first, there is no mark, since the answer would hold only for where maid put them. The same goes for looking at what lies behind the end of a constant text,
  and for reading its own code.
- **The C is compiled the way maid does it**, and a mark says that it then does what the original does. Signed arithmetic wraps around (`-fwrapv`), memory may be read as another type than it was written as
  (`-fno-strict-aliasing`), a pointer that was used may still be tested for NULL (`-fno-delete-null-pointer-checks`: after `memcpy(d, s, n)` a plain `-O2` leaves out `if (!d)`, though n may be 0), `sqrt` does not set
  `errno` (`-fno-math-errno`), and a product and a sum are rounded separately (`-ffp-contract=off`). Use the same flags where it matters. A program built without them may differ from its own source where that source breaks a rule.
- **How often memory is read, and how often written before the last time, is not compared.** So `volatile` in the original is lost without a word.
- **Arguments smaller than an `int` may hold anything above their size**, and the two must agree all the same.
- **The prototype you wrote.** Only as much of the result is compared as the C returns: nothing for `void`, 32 bits for `int`. The report says so, and maid reads the places in the program that call the function.
  If one of them uses more than that, in rax, rdx, xmm0 or xmm1, there is no mark. It follows the value after the call, both ways at each branch, into the functions called next, and back into the
  caller's own caller when that is where it goes. A copy counts as a use of as much as was copied, except from one xmm register to another, which it follows too. When that takes too many steps, the value counts as used. So does one that goes to a function
  of the program with `...`, unless that one is seen to print by a format, which says what it reads. Where a caller uses a register in which the function leaves what it was given, there is no mark either: that
  may be its result. Calls through a pointer, and those from other programs to a library, are not looked at: the report says so when the program keeps the function's address or exports it, and when no
  call was found at all. A program of more than 2,000,000 instructions in one section is not read whole, and then such a C gets no mark.
- **Library functions do what the C library says**, for the ones maid models: `stat` returns 0 or -1, `read` at most what it was asked for. A call
  to any other one that could write memory means no mark, and so does one that can run a signal handler (`raise`, `kill`).
- **A call may leave `errno` as it was or set it to anything but 0**, whether it fails or not, unless the C library says that it does not touch it. So a reconstruction that forgets `errno = 0` before `strtol` differs.
- **The newer `strtol` is another function.** Programs built with glibc 2.38 or later may call `__isoc23_strtol`, which reads `0b10` as 2 when the base is 0 or 2. Beside a C that calls plain `strtol` there, no mark is given: declare and call `__isoc23_strtol` in the C.
- **A function that may be missing at run time** (a weak symbol) makes a mark impossible when the code uses its address.
- **Nothing else changes memory meanwhile**: no other thread and no signal handler.
- **Floating point is IEEE 754 with the usual rounding.** Which NaN comes out is not compared.
- **The compiler is right**, and the C will be compiled by one like it.
- **The solver and the model of x86 are right.** The model was checked against the processor on random programs made and compiled here (below).

The mark is about one function. The functions it calls inside the program are followed as part of it, unless the C defines them itself.

## The C that is accepted

Plain C with GNU extensions, and those of the compiler's built-in functions (`__builtin_…`) that mean the same to every compiler. `sub_401000` and `data_404040` are the program's own function and variable at those addresses, and a symbol of the program can be used
by its name. Declare what you call. `#include` works for `stdint.h`, `stddef.h` and `stdbool.h` only. A variable that keeps its value between calls must be the program's own
(`extern int data_404040;`). Structs passed or returned by value, 128-bit numbers, and functions with a variable number of arguments, are refused. In Mach-O files the
program's variables are found by address only (`data_100008000`).

So far: x86-64 ELF and Mach-O files, not Go. No x87, no packed `double`, no thread-local variables, and none of what the newer levels of x86-64 added (AVX, BMI), which
a compiler set to x86-64-v3 uses, as in some builds of Ubuntu 26.04. What is not modelled is named in the output. It needs gcc or clang on this
machine, and on macOS the sandbox maid runs in may refuse to start one; then it says so.

## In a run

With `--db` the result is evidence of the run (`compare.run`): the text above, the C it was made with and its hash. `maid report` shows
it under "Reconstructions run beside the original", and the evidence file holds the C, each line behind a bar so that it cannot pass for maid's own words. No claim is
changed by it. A difference shows that the reconstruction is wrong, and the claims
it was written from deserve a second look, but which of them is at fault is for a reader to say.

## How it was checked

Measured on 2026-12-25 on programs written or generated here, compiled with gcc and clang at several settings:

- **4,900 random C functions** (`tests/compare_fuzz.py`, seeds 50000 to 54899), each beside its own source or beside a copy with one thing changed:

  | | functions | verified | no difference found | may differ | differs | not compared |
  |---|---|---|---|---|---|---|
  | the same source | 1,950 | 1,584 (81%) | 350 | 9 | 0 | 7 |
  | one thing changed | 2,768 | 1,503 | 333 | 31 | 892 | 9 |

  maid refused the other 182, mostly because a compiler added something it does not take. The 1,503 changed copies that got the mark were then run on the processor
  beside the original, on up to 3,000 inputs each: none returned or wrote anything else, so those changes change nothing (runs that crashed there, from an array read out of bounds, were not counted). Each of the 892 differences was run there too, on the
  input maid shows. Of the 9 that may differ from their own source, 8 are on inputs for which C gives no meaning and one is a read nobody uses. These functions are small, and written by the same hand as maid.
- **4,000 random C functions that call the library** (`tests/compare_fuzz_calls.py`, seeds 50000 to 53999):

  | | functions | verified | no difference found | may differ | differs | not compared |
  |---|---|---|---|---|---|---|
  | the same source | 1,004 | 598 (60%) | 260 | 141 | 0 | 5 |
  | one statement swapped, left out or replaced | 2,996 | 696 | 578 | 519 | 1,201 | 2 |

  The 696 were run on the processor with a library that writes down each call, and made the same calls as the original.
- **24,000 more of both kinds**, later that day and after changes for gcc 15 and clang 21 (Ubuntu 26.04), half of them with those and half with gcc 13 and clang 18. The first 12,000 (seeds 70000
  to 75999) got no false mark, but two functions were said to differ from their own source. Both causes are fixed and kept as tests. The next 12,000 (seeds 80000 to 85999) had no wrong answer.
- **562 functions of the C library**, each called by a small function of its own with the types its header gives, compiled three ways and put beside the same source: 657 of 1,686 got the mark, 1,029 no difference
  found (maid does not know what most of these calls write), and none was said to differ.
- **37 functions of kinds real programs have**, each compiled ten ways, with gcc and clang, for 2 seconds: beside their own source 22 got the
  mark at all ten settings, 6 at some and 9 at none (a loop as long as its input, a call through a pointer, a division by an unknown number). None was said to differ.
  Of 30 rewritten versions, 28 are wrong and were said to differ at all ten settings. One does the same as the original and got the mark. One reads past the end of an array, and may differ.
- **120 functions drawn from `sort`, `gzip` and `ls`**, as Ubuntu ships them, each beside itself, for 2 seconds: 22 got the mark, 92 no difference found and 6 not compared. None
  was said to differ. So on real programs most answers are "no difference found, not verified", and the usual reason is a loop.
- **The model of x86**: about 600 forms of integer, packed and floating-point instructions give the same results and flags in the interpreter as on the
  processor (`tests/test_lockstep.py`). One that is not modelled stops the comparison.

A false mark is the failure that matters, and none is known in this version. While it was built, attempts to get one found 66 ways to do so, 57 of them by reviewers who set out to. All are
closed and kept as tests (`tests/test_compare*.py`, `tests/test_rebuilt.py`, `tests/test_resultuse.py`, `tests/test_spread.py`). There may be more, so a mark is strong evidence and not a proof.
With gcc alone, an input for which C gives no meaning may still be shown as "differs", since gcc does not trap everything that clang does.
