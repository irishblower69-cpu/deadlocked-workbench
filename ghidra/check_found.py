#!/usr/bin/env python3
"""Check the functions of a bulk Ghidra run against our own catalogue.

  python check_found.py --repo DIR --out DIR --version us

bulk_analyze.py runs it when it ends. Reads <out>/<version>/functions_*.tsv, the
catalogue (config/<version>/inventory.tsv and functions.tsv) and the programs in
baserom/. Every function Ghidra found gets one verdict:

  confirmed   starts where one of ours starts, with the same extent
  size        starts where one of ours starts, with another extent (ours stands)
  new         not in the catalogue, and its code passes every test below
  review      contradicts the catalogue, but code calls it directly (jal): the catalogue is
              probably wrong there, with a start on the filler before the function or two
              functions in one entry
  rejected    contradicts the catalogue or is no function; the reason is given
  missed      (ours, not found by Ghidra)

A new function has to lie in a gap of the catalogue in a code section, start on
a word boundary right after the end of the function before it, decode as valid EE
instructions, and end in a return or a tail jump.

Writes <out>/<version>/check/: programs.tsv (counts), found.tsv (all but the
confirmed ones) and new_functions.tsv (the new ones, once each with all their
places). The repo's own catalogue is not changed.
"""
import argparse
import bisect
import os
import struct
import sys
from collections import Counter
from pathlib import Path

JR_RA = 0x03E00008
PADDING = 16        # Ghidra may count the alignment after a function as part of it


def table(path: Path):
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            yield line.split("\t")


def catalogue(repo: Path, version: str) -> dict:
    """{program: {address: (size, name, is a remnant, section)}}; levels by their two digits.

    A level whose program is a byte-identical copy of a lower-numbered one (levels.tsv's last
    column) gets that level's catalogue, so every program on the disc is a key.
    """
    out = {}
    for program, section, address, size, kind in table(repo / "config" / version / "inventory.tsv"):
        out.setdefault(program, {})[int(address, 16)] = (int(size), f"func_{address}", kind == "remnant", section)
    for name, _kind, size, _print, remnant, _levels, places in table(repo / "config" / version / "functions.tsv"):
        for place in places.split(","):
            level, address = place.split(":")
            out.setdefault(level, {})[int(address, 16)] = (int(size), name, remnant == "1", ".text")
    path = repo / "config" / version / "levels.tsv"
    if path.is_file():
        twin = {int(row[0]): int(row[-1]) for row in table(path)}
        by_number = {int(k): v for k, v in out.items() if k.isdigit()}
        for number, base in twin.items():
            key = f"{number:02d}"
            if number != base and key not in out and base in by_number:
                out[key] = dict(by_number[base])
    return out


def code_sections(path: Path) -> dict:
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as stream:
        return {s.name: (s["sh_addr"], s.data()) for s in ELFFile(stream).iter_sections()
                if s["sh_flags"] & 4 and s["sh_type"] == "SHT_PROGBITS"}


def valid(word: int, address: int) -> bool:
    import rabbitizer
    if word >> 26 == 0x10 and word >> 21 & 31 in (0, 4) and word >> 11 & 31 in (24, 25):
        return True     # mfc0/mtc0 of the debug and performance registers, which rabbitizer does not know
    return rabbitizer.Instruction(word, address, category=rabbitizer.InstrCategory.R5900).isValid()


def ends_code(word: int) -> bool:
    return word == JR_RA or word >> 26 == 2     # jr $ra, or j: a tail call


def objection(address: int, size: int, base: int, data: bytes, before_ends: int = 0) -> str:
    """Why the code at ADDRESS is not a function, or "" when it passes. BEFORE_ENDS is where
    our function before it ends: one may end without a return (an endless loop, an exit)."""
    def word(at):
        return int.from_bytes(data[at - base:at - base + 4], "little")
    if address % 4 or size < 8:
        return "too short or not on a word boundary"
    if address + size > base + len(data):
        return "runs out of the section"
    words = [word(a) for a in range(address, address + size // 4 * 4, 4)]
    while words and words[-1] == 0:
        words.pop()
    if not words or words[0] == 0:
        return "starts with padding"
    if not (ends_code(words[-1]) or len(words) > 1 and ends_code(words[-2])):
        return "does not end in a return or tail jump"
    if not all(valid(w, address + 4 * i) for i, w in enumerate(words)):
        return "holds words that are not EE instructions"
    before = address - 4
    while before >= base and word(before) == 0:
        before -= 4
    if before >= max(base, before_ends) and not (ends_code(word(before)) or before - 4 >= base and ends_code(word(before - 4))):
        return "the code before it runs into it"
    return ""


def called(sections: dict) -> Counter:
    """{address: how many jal instructions go there}"""
    out = Counter()
    for name, (_base, data) in sections.items():
        if name != ".vutext":
            out.update((w & 0x3FFFFFF) << 2 for (w,) in struct.iter_unpack("<I", data[:len(data) // 4 * 4]) if w >> 26 == 3)
    return out


def replace(path: Path, rows) -> None:
    part = path.with_suffix(".part")
    part.write_text("".join("\t".join(map(str, r)) + "\n" for r in rows), encoding="utf-8", newline="\n")
    os.replace(part, path)


def verdict(address: int, size: int, known: dict, starts: list, sections: dict, calls: Counter) -> tuple:
    """(new, review or rejected; why) for a find where none of ours starts. STARTS: KNOWN's, sorted."""
    at = next((n for n, (base, data) in sections.items() if base <= address < base + len(data)), None)
    i = bisect.bisect(starts, address)
    if at is None:
        why = "not in a code section"
    elif at == ".vutext":
        why = "VU microcode, not EE code"
    elif i and address < starts[i - 1] + known[starts[i - 1]][0]:
        why = f"starts inside {known[starts[i - 1]][1]}"
    elif i < len(starts) and address + size > starts[i]:
        why = f"runs into {known[starts[i]][1]}"
    else:
        ends = starts[i - 1] + known[starts[i - 1]][0] if i else 0
        why = objection(address, size, *sections[at], ends)
    if why and calls[address] and at not in (None, ".vutext"):
        return "review", f"called {calls[address]} times, but {why}"
    return ("rejected" if why else "new"), why


def check(repo: Path, out: Path, version: str) -> str:
    """Write the three tables; returns a one-line summary."""
    ours, folder = catalogue(repo, version), out / version
    disc = repo / "baserom" / version
    network = {a: f for a, f in ours.get("main", {}).items() if f[3] == "net.text"}
    network_code = code_sections(disc / "main.elf").get("net.text")
    programs, found, new, total = [], [], {}, Counter()
    for source in sorted(folder.glob("functions_*.tsv")):
        program = source.stem[len("functions_"):]
        resident = program in ("main", "frontbin")
        key = program if resident else program[:2]
        elf = disc / f"{program}.elf" if resident else disc / "levels" / f"{program}.elf"
        if key not in ours or not elf.is_file():
            continue
        sections, known = code_sections(elf), dict(ours[key])
        if program != "main" and sections.get("net.text") == network_code:
            known.update(network)       # the same bytes at the same place in every program
        starts, count, hit, calls = sorted(known), Counter(), set(), called(sections)
        for row in table(source):
            address, size, shape = int(row[1], 16), int(row[3]), row[4]
            mine = known.get(address)
            if mine:
                hit.add(address)
                if mine[2]:
                    continue            # a leftover tail of a function, not counted
                same = mine[0] <= size < mine[0] + PADDING
                count["confirmed" if same else "size"] += 1
                if not same:
                    found.append(("size", program, f"{address:08X}", size, mine[1], f"ours has {mine[0]} bytes"))
                continue
            state, why = verdict(address, size, known, starts, sections, calls)
            count[state] += 1
            name = f"func_{address:08X}" if resident else f"func_L{key}_{address:08X}"
            found.append((state, program, f"{address:08X}", size, name, why))
            if not why:
                new.setdefault((shape, size), [name, size, []])[2].append(f"{program}:{address:08X}")
        functions = {a for a, f in known.items() if not f[2]}
        for address in sorted(functions - hit):
            found.append(("missed", program, f"{address:08X}", known[address][0], known[address][1], "in our catalogue, not found by Ghidra"))
        count["missed"] = len(functions - hit)
        programs.append((program, len(functions), *(count[k] for k in ("confirmed", "size", "missed", "new", "rejected", "review"))))
        total.update(count)
        total["ours"] += len(functions)
    if not programs:
        return f"check: no tables in {folder} to compare"
    (folder / "check").mkdir(exist_ok=True)
    replace(folder / "check" / "found.tsv", found)
    replace(folder / "check" / "new_functions.tsv", ((n, z, ",".join(p)) for n, z, p in new.values()))
    replace(folder / "check" / "programs.tsv", programs)        # last: the Workbench looks at this one's time
    return (f"checked against our catalogue: {total['confirmed'] + total['size']} of {total['ours']} found "
            f"({total['size']} with another size), {total['missed']} missed, {len(new)} new added, "
            f"{total['review']} to review, {total['rejected']} rejected -> {folder / 'check'}")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--repo", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--version", default="us")
    args = p.parse_args()
    print(check(Path(args.repo), Path(args.out), args.version))
    return 0


if __name__ == "__main__":
    sys.exit(main())
