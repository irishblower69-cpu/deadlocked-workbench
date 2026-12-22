# Diff-guided solver — try_func.py --solve

A search that tries to turn a near miss (or a machine-made first draft) into an
exact match by itself. It has two phases: rewrite rules for known ee-gcc habits,
then, if you switch it on, a local model that is shown what still differs. Every
attempt goes through the same compile and compare as `tools/try_func.py`.

Code: `tools/solve_func.py`. Buttons: **Try** tab, **Solve this function** and
**Solve batch**.

## Reading the score

- `EXACT`: every byte agrees. Only this is a match.
- `BYTES 179/252`: 179 of 252 bytes are DIFFERENT. Lower is better; it does not
  mean 179 bytes match.
- `SIZE ours 60 / retail 64`: the wrong number of instructions. Ranked behind
  every BYTES result, then by how alike the two instruction lists are.
- `COMPILE ...`: it did not build.

Names of called functions and globals are masked in the comparison, so an EXACT
can still call the wrong thing. Read the calls and globals before landing it.

## Why near misses fail

- **128-bit copies.** `*(u128 *)d = *(u128 *)s` twice gives lq, sq, lq, sq.
  Retail often has lq, lq, sq, sq, which needs two temporaries.
- **Loop counters and delay slots.** `while (n--)`, `while (--n >= 0)` and
  `for (; n > 0; n--)` do the same work but test the counter differently, and
  that decides what lands in the branch's delay slot.
- **Pointer or index.** `*p++` and `p[i]` give different address code.
- **Signed or unsigned.** s32 against u32 picks slt or sltu, and sra or srl.
- **Field width and kind.** s8/u8, s16/u16 and s32/f32 pick lb/lbu, lh/lhu and
  lw/lwc1.
- **Register order.** Which local gets which register follows the declaration
  order, `register` hints, extra pointer copies and operand order.
- **Another compiler.** Part of the game was built with other compilers or
  flags. No C matches under the wrong one, so the flags are searched too.

## The algorithm

1. **Start.** Use the candidate given, or the function's file in `nonmatching/`,
   plus an earlier `best.c`. A function with no C starts from m2c's draft:
   fields become offsets, unknown types become s32, and the project's own
   declarations replace the guesses.
2. **Flags.** Compile the start under the flag sets that matched files use most.
3. **Rules.** Make every rewrite of the closest few versions, one change at a
   time and also everywhere at once. Compile them in parallel. Drop repeats and
   versions that give machine code already seen.
4. **Keep the closest eight**: four by bytes, four by instruction likeness. A
   rewrite that shifts the code by one word looks bad in bytes and can still be
   the right step.
5. **Repeat** steps 3 and 4 until nothing new appears.
6. **Combinations.** Apply two to five random rules in a row until something
   gets closer (back to step 3) or the time is up.
7. **Model** (optional). Send the best C and its diff, take the C it answers,
   ignore its reasoning text, refuse assembly and `volatile`, compile it. A
   closer answer goes back through step 3. The temperature starts at 0.2 and
   rises while rounds bring nothing.
8. **Check and save.** The winner is compiled once more by itself. Only then is
   it copied to `build/try/<func>/best.c`; the old one is kept as
   `best.before-solve.c`.

`src/` and `nonmatching/` are never written.

## Rules by section

| section | rules tried first |
|---|---|
| core (PS2 SDK and C runtime, below 0x00200000) | paired u128 copies, u128 through a temporary, const source pointers |
| everything else (Insomniac's code) | field getters in every width, field types, return and argument types |
| both | loop counters, signed/unsigned, pointer copies, `register`, declaration order, late initialisers, pointer or index, operand order, flipped compares |

The model gets a different description for each section, together with
`include/common.h`.

## How to use it

One function: pick it, press **Solve this function**, then **Load best.c**.

    python tools/try_func.py func_0011A41C --solve --diff

Many, smallest first (`--drafts` adds functions that have no C yet):

    python tools/try_func.py --solve-all=game --drafts --max-size=700 --count=25

A batch skips what an earlier one finished, so it can be stopped and started
again at any time. `--again` redoes them. Rules-only and model runs are counted
apart.

With the model loaded in Strata (its address and key are found by themselves):

    python tools/try_func.py func_0011A41C --solve --llm=strata

Another server: `--llm=http://.../v1/chat/completions`, `--llm-model=NAME`, and
`--llm-key-file=FILE` if it needs a key. `--llm-think` lets the model reason
first; that is much slower. The model is used one request at a time, so it
shares the engine with whatever else is using it.

## A good order of work

1. **Solve batch** with the rules alone. It is fast and needs no model.
2. Run it again with **use the model** on what is left.
3. For an EXACT: read its calls and globals, then land it as usual.
4. For a closer near miss, store it:
   `python tools/nonmatching.py stage func_X=build/try/func_X/best.c "BYTES 160/252"`
5. For the last few registers, decomp-permuter
   (`docs/contributing/permuter.md`) is worth a try. It is not installed here.

## Limits

- The functions still open are the hard ones, so most runs end with "no closer".
- About 2,800 source files, and part of the open functions, use Sony's Linux
  compilers. On Windows those need WSL 2 with virtualization switched on in the
  BIOS. Without it they are skipped and say so; with it their flags join the
  search.
- m2c drafts can only start functions whose assembly is unpacked (core, game and
  net). Functions with instructions m2c cannot read go only to the model.
- The rules may change what the C does on the way. That is fine because only
  EXACT counts, but it is a reason to read a closer near miss before keeping it.

## Tested

Fourteen matched functions were spoiled with one or two changes and given to the
rules alone, 14 seconds each: 10 came back to EXACT.
