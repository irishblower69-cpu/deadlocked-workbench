#!/usr/bin/env python3
"""Pair every catalogued function of the US disc with its counterpart on the PAL disc.

  python match_discs.py --repo DIR [--tables DIR] --out FILE.tsv

Addresses differ between the discs, so the code is compared with its address fields blanked
(the port's tools/retail.py normalise()). Program by program, section by section:

  same      the same code, found once on each disc
  order     the same code in several places: paired by its place between `same` neighbours
  near      alone between the same neighbours, with at least 80% of the instructions equal
  us-only / pal-only   no counterpart

`words` counts the raw words that differ. Addresses are among them, but so are constants and
structure offsets, so `same` with words > 0 does not prove the two are the same C.
With --tables (the bulk Ghidra runs) each row also has Ghidra's verdict on both discs.
"""
import argparse
import bisect
import struct
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from difflib import SequenceMatcher
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_found as c


def load(repo: Path, version: str, key: str, path: Path) -> dict:
    """{section: [(address, size, name, code, normalised code)]} in address order."""
    from retail import normalise
    out, sections = defaultdict(list), c.code_sections(path)
    for address, (size, name, _remnant, _section) in sorted(c.catalogue(repo, version).get(key, {}).items()):
        for section, (base, data) in sections.items():
            if base <= address and address + size <= base + len(data):
                code = data[address - base:address - base + size]
                out[section].append((address, size, name, code, normalise(code)))
    return out


def chain(pairs: list) -> list:
    """The longest run of (i, j) pairs that rises on both sides."""
    tails, where, back = [], [], {}
    for i, j in sorted(pairs):
        at = bisect.bisect_left(tails, j)
        tails[at:at + 1], where[at:at + 1] = [j], [(i, j)]
        back[i, j] = where[at - 1] if at else None
    out, node = [], where[-1] if where else None
    while node:
        out.append(node)
        node = back[node]
    return out[::-1]


def pair(us: list, pal: list) -> dict:
    """{index in us: (index in pal, kind)}"""
    places = (defaultdict(list), defaultdict(list))
    for side, functions in zip(places, (us, pal)):
        for i, f in enumerate(functions):
            side[f[4]].append(i)
    out = {a[0]: (places[1][k][0], "same") for k, a in places[0].items() if len(a) == 1 == len(places[1].get(k, ()))}
    anchors = [(-1, -1)] + chain([(i, j) for i, (j, _) in out.items()]) + [(len(us), len(pal))]
    taken = {j for j, _ in out.values()}
    for (i0, j0), (i1, j1) in zip(anchors, anchors[1:]):
        left = [i for i in range(i0 + 1, i1) if i not in out]
        right = [j for j in range(j0 + 1, j1) if j not in taken]
        match = SequenceMatcher(None, [us[i][4] for i in left], [pal[j][4] for j in right], autojunk=False)
        gaps = []
        for tag, a, b, x, y in match.get_opcodes():
            if tag == "equal":
                for i, j in zip(left[a:b], right[x:y]):
                    out[i] = (j, "order")
                    taken.add(j)
            elif tag == "replace" and b - a == y - x:
                gaps += zip(left[a:b], right[x:y])
        for i, j in gaps:
            if SequenceMatcher(None, us[i][4], pal[j][4], autojunk=False).ratio() >= 0.8:
                out[i] = (j, "near")
                taken.add(j)
    return out


def program(job):
    repo, key, paths, verdicts = job
    sys.path.insert(0, str(repo / "tools"))
    sides, rows = [load(repo, v, key, p) for v, p in zip(("us", "pal"), paths)], []
    name = paths[0].stem
    for section in sorted(set(sides[0]) | set(sides[1])):
        us, pal = (s.get(section, []) for s in sides)
        found = pair(us, pal)
        back = {j: i for i, (j, _) in found.items()}
        cell = lambda f, v: (f"{f[0]:08X}", f[1], f[2], v.get(f[0], "found") if v is not None else "")
        empty = ("", "", "", "")
        for i, f in enumerate(us):
            j, kind = found.get(i, (None, "us-only"))
            words = "" if j is None else sum(a != b for a, b in zip(struct.iter_unpack("<I", f[3]), struct.iter_unpack("<I", pal[j][3]))) \
                + abs(f[1] - pal[j][1]) // 4
            rows.append((name, section, kind, *cell(f, verdicts[0]), *(empty if j is None else cell(pal[j], verdicts[1])), words))
        rows += [(name, section, "pal-only", *empty, *cell(f, verdicts[1]), "") for j, f in enumerate(pal) if j not in back]
    return rows


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--repo", required=True, type=Path)
    p.add_argument("--tables", type=Path)
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    a.repo = a.repo.resolve()
    disc = a.repo / "baserom"
    programs = {}
    for key in sorted(c.catalogue(a.repo, "us")):
        paths = []
        for version in ("us", "pal"):
            paths += sorted((disc / version).glob(f"levels/{key}_*.elf" if key.isdigit() else f"{key}.elf"))[:1]
        if len(paths) == 2:
            programs[key] = paths
        else:
            print(f"{key}: its two programs are not both in {disc}")
    verdicts = {}
    for version in ("us", "pal"):
        path = a.tables / version / "check" / "found.tsv" if a.tables else None
        if path and path.is_file():
            for state, name, address in (r[:3] for r in c.table(path)):
                key = name[:2] if name[:2].isdigit() else name
                if state in ("missed", "size"):
                    verdicts.setdefault(version, defaultdict(dict))[key][int(address, 16)] = state
    jobs = [(a.repo, k, v, [verdicts[d][k] if d in verdicts else None for d in ("us", "pal")]) for k, v in programs.items()]
    with ProcessPoolExecutor(4) as pool:
        done = list(pool.map(program, jobs))
    rows = [r for x in done for r in x]
    head = "program section kind us us_size us_name us_ghidra pal pal_size pal_name pal_ghidra words".split()
    c.replace(a.out, [head] + rows)
    for r in done:
        if r:
            print(f"{r[0][0]:24}", dict(Counter(x[2] for x in r)))
    print("all programs:", dict(Counter(r[2] for r in rows)))
    if a.tables:
        for mine, other, disc_name in ((6, 10, "US"), (10, 6, "PAL")):
            missed = [r for r in rows if r[mine] == "missed"]
            print(f"missed by Ghidra on {disc_name}: {len(missed)}; counterpart",
                  dict(Counter((r[other] if r[other] else "none") for r in missed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
