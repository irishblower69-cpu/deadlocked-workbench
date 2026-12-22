#!/usr/bin/env python3
"""Explain the catalogue entries that hold words no EE instruction has.

  python audit_catalogue.py --repo DIR --out FILE.tsv

For main, frontbin and each level of both discs, every such function is one of:

  encrypted  real code whose body is scrambled on the disc. Its plain start passes the
             address of its own scrambled part to a decryptor, and goes on after it.
  cut        the rest of an encrypted function that the catalogue cut in two: it does
             not begin like a function. The note names the entry it belongs to.
  table      data: a decryptor's fix-up table (a count, then that many sorted keys with
             offsets), listed as a function
  code+table a real function with such a table counted in its size
  constants  real code with constants among it
  unclear    none of these: look at it
"""
import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path

import check_found as c


def signed(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def own_table_calls(start: int, words: list) -> list:
    """[(called, address inside the function)] for each call whose $a0 points into the caller."""
    out, high, value = [], {}, {}
    for i, w in enumerate(words):
        op, rs, rt, imm = w >> 26, w >> 21 & 31, w >> 16 & 31, w & 0xFFFF
        if op == 0x0F:                                      # lui
            high[rt] = imm << 16
        elif op == 9 and rs in high:                        # addiu
            value[rt] = high[rs] + signed(imm)
        elif op == 3:                                       # jal; its delay slot may still set $a0
            after = words[i + 1] if i + 1 < len(words) else 0
            if after >> 26 == 9 and after >> 16 & 31 == 4 and after >> 21 & 31 in high:
                value[4] = high[after >> 21 & 31] + signed(after & 0xFFFF)
            if start < value.get(4, 0) < start + 4 * len(words):
                out.append(((w & 0x3FFFFFF) << 2, value[4]))
            value.pop(4, None)
    return out


def tables(address: int, words: list) -> list:
    """Addresses in the function where a fix-up table starts."""
    out = []
    for i, n in enumerate(words):
        if 10 <= n <= 200 and i + 1 + 2 * n <= len(words):
            keys, offsets = words[i + 1:i + 1 + 2 * n:2], words[i + 2:i + 2 + 2 * n:2]
            if keys == sorted(set(keys)) and offsets == sorted(offsets) and offsets[0] == 0:
                out.append(address + 4 * i)
    return out


def begins(words: list) -> bool:
    """A stack frame within the first instructions."""
    return any(w >> 16 == 0x27BD and w & 0x8000 for w in words[:10])


def audit(repo: Path, version: str) -> list:
    ours, disc, rows = c.catalogue(repo, version), repo / "baserom" / version, []
    for elf in (disc / "main.elf", disc / "frontbin.elf", *sorted((disc / "levels").glob("*.elf"))):
        key = elf.stem if elf.parent == disc else elf.stem[:2]
        if key not in ours:
            continue
        sections, found, users = c.code_sections(elf), [], defaultdict(set)
        for address, (size, name, remnant, section) in sorted(ours[key].items()):
            if remnant:
                continue
            base, data = sections[section]
            words = [int.from_bytes(data[a - base:a - base + 4], "little") for a in range(address, address + size, 4)]
            calls = own_table_calls(address, words)
            for called, _ in calls:
                users[called].add(address)
            odd = [i for i, w in enumerate(words) if not c.valid(w, address)]
            if odd:
                found.append((address, size, name, words, odd, calls))
        order = sorted(ours[key])
        for address, size, name, words, odd, calls in found:
            shared = [(t, at) for t, at in calls if len(users[t]) >= 3]
            starts, at = tables(address, words), order.index(address)
            before = ours[key][order[at - 1]] if at else None
            if starts and starts[0] == address:
                kind, note = "table", ""
            elif starts:
                kind, note = "code+table", "table at " + ", ".join(f"{s:08X}" for s in starts)
            elif rows and rows[-1][5] == "code+table" and before and before[1] == rows[-1][4] and not begins(words):
                kind, note = "table", f"the rest of the table in {before[1]}"
            elif shared and begins(words):
                kind, note = "encrypted", f"func_{shared[0][0]:08X} decrypts it from {shared[0][1]:08X}"
            elif shared and before:
                kind, note = "cut", f"belongs to {before[1]}, {before[0]} + {size} = {before[0] + size} bytes"
            elif len({words[i] for i in odd}) == 1:
                kind, note = "constants", f"{words[odd[0]]:08X} at {address + 4 * odd[0]:08X}"
            else:
                kind, note = "unclear", ""
            rows.append((version, elf.stem, f"{address:08X}", size, name, kind, len(odd), note))
    return rows


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--repo", required=True)
    p.add_argument("--out", required=True)
    args = p.parse_args()
    rows = [r for v in ("us", "pal") for r in audit(Path(args.repo), v)]
    head = ("disc", "program", "address", "size", "name", "kind", "odd words", "note")
    c.replace(Path(args.out), [head, *rows])
    for version in ("us", "pal"):
        kinds = {(r[4], r[5]) for r in rows if r[0] == version}
        print(version, len({n for n, _ in kinds}), "functions:", dict(Counter(k for _, k in kinds)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
