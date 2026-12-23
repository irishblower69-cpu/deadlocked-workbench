#!/usr/bin/env python3
"""Bring the matches of an older port folder into a newer one, so that a setup never sets progress back.

    python keep_progress.py --to NEW --from OLD [OLD ...]     # what setup.ps1 runs after unpacking
    python keep_progress.py --to NEW --from OLD --preview     # change nothing

Taken from OLD: each C file of src/ that the new folder does not have and that matches a function
nothing matches there yet, with its rows in the match maps; and the tries (build/try) of functions
that have none. A C file both have is only replaced when the old one matches more, and all that the
new one does. Nothing in OLD is changed. Afterwards both reports are counted again; when that finds
an error, the new folder is put back as it was.
"""
import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

MAPS = {"us": "config/us/map.tsv", "pal": "config/pal/map.tsv"}
REPORTS = ("progress/report.json", "progress/pal/report.json")


def is_port(p: Path) -> bool:
    return (p / "config/us/levels.tsv").is_file() and (p / "tools/progress.py").is_file()


def rows(path: Path):
    """(comment lines, [fields of each row]): name, file, status, catalogue names, places, closeness"""
    lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
    return [x for x in lines if x.startswith("#")], [x.split("\t") for x in lines if x.strip() and not x.startswith("#")]


def places(row):
    """The functions a row stands for: its places on the disc, else its name."""
    return set(row[4].split(",")) - {"", "-"} if len(row) > 4 and row[4].strip(" -") else {row[0]}


def matched(table):
    out = {}
    for r in table:
        if r[2] == "match":
            out.setdefault(r[1], set()).update(places(r))
    return out


def names_now(port: Path, v: str):
    """{place: the name the catalogue of PORT has for the function there}: names change between catalogues."""
    out = {}
    for prog, sec, at, size, *_ in rows(port / f"config/{v}/inventory.tsv")[1]:
        out[f"{prog}:{sec}:{at}:{size}"] = "func_" + at if prog == "main" else None
    for name, _, size, _, _, _, at, *_ in rows(port / f"config/{v}/functions.tsv")[1]:
        for level, a in (x.split(":") for x in at.split(",") if ":" in x):
            out[f"level_{level}:.text:{a}:{size}"] = name
    return {k: n for k, n in out.items() if n}


def renamed(row, names):
    """ROW with the catalogue names of today; as it is when a place is not in the catalogue."""
    if row[2] != "match" or len(row) < 5:
        return row
    found = [names.get(x) for x in row[4].split(",") if not x.startswith("frontbin:")]
    return row if not found or None in found else [*row[:3], ",".join(dict.fromkeys(found)), *row[4:]]


class Refused(RuntimeError):
    """The recount failed; .files are the C files it names."""

    def __init__(self, what, said):
        super().__init__(what + ": " + " | ".join(said[-4:]))
        self.files = {f for line in said if line.startswith("error:") for f in re.findall(r"\bsrc/[\w./-]+\.c\b", line)}


def recount(port: Path):
    for v in MAPS:
        for how in ("--write", "--check"):
            r = subprocess.run([sys.executable, "tools/progress.py", "--version", v, how], cwd=port, capture_output=True,
                               text=True, encoding="utf-8", errors="replace")
            if r.returncode:
                said = [x for x in (r.stdout + r.stderr).splitlines() if x.strip()]
                raise Refused(f"progress.py --version {v} {how}", said)


def carry(old: Path, new: Path, preview: bool, leave=frozenset()):
    was = {v: rows(old / p)[1] for v, p in MAPS.items()}
    now = {v: rows(new / p) for v, p in MAPS.items()}
    theirs, ours = ({v: matched(t) for v, t in x.items()} for x in (was, {v: t for v, (_, t) in now.items()}))
    have = {v: set().union(*ours[v].values()) if ours[v] else set() for v in MAPS}
    take = []
    for f in sorted({f for v in MAPS for f in theirs[v]}):
        if f in leave or not f.startswith("src/") or ".." in f or not (old / f).is_file():
            continue
        gained = any(theirs[v].get(f, set()) - have[v] for v in MAPS)
        if (new / f).is_file():
            good = gained and all(ours[v].get(f, set()) <= theirs[v].get(f, set()) for v in MAPS)
        else:   # one disc may have it from another file already: the reports count each function once
            good = gained
        if good:
            take.append(f)
            for v in MAPS:
                have[v] |= theirs[v].get(f, set())
    if preview or not take:
        return take
    keep = {p: (new / p).read_bytes() if (new / p).is_file() else None for p in [*take, *MAPS.values(), *REPORTS]}
    try:
        for f in take:
            (new / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(old / f, new / f)
        for v, p in MAPS.items():
            notes, table = now[v]
            names = names_now(new, v)
            add = [renamed(r, names) for r in was[v] if r[1] in take]
            table = sorted([r for r in table if r[1] not in take] + add, key=lambda r: (r[0], r[1]))
            (new / p).write_text("\n".join(notes + ["\t".join(r) for r in table]) + "\n", encoding="utf-8", newline="\n")
        recount(new)
    except BaseException:
        for p, data in keep.items():
            if data is None:
                (new / p).unlink(missing_ok=True)
            else:
                (new / p).write_bytes(data)
        raise
    return take


def tries(old: Path, new: Path):
    n = 0
    for d in (old / "build/try").glob("*/"):
        if not (new / "build/try" / d.name).exists():
            shutil.copytree(d, new / "build/try" / d.name)
            n += 1
    return n


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--to", type=Path, required=True)
    p.add_argument("--from", type=Path, nargs="+", required=True, dest="old")
    p.add_argument("--preview", action="store_true")
    a = p.parse_args()
    if not is_port(a.to):
        sys.exit(f"{a.to} is not the port's folder")
    for old in a.old:
        if not is_port(old) or old.resolve() == a.to.resolve():
            print(f"{old.name}: no other port folder there, nothing to keep")
            continue
        leave = set()
        try:
            while True:
                try:
                    took = carry(old, a.to, a.preview, leave)
                    break
                except Refused as e:    # leave out only the files the recount names
                    if not e.files - leave:
                        raise
                    leave |= e.files
        except (RuntimeError, OSError) as e:
            print(f"error: the matches of {old.name} were not brought over, nothing was changed: {e}")
            return 1
        print(f"{old.name}: {'would keep' if a.preview else 'kept'} {len(took)} matched C files that the new folder did not have")
        for f in took[:40]:
            print("    " + f)
        if leave:
            print("    left out, because their rows do not fit the new folder: " + ", ".join(sorted(leave)))
        if not a.preview:
            print(f"    and the tries of {tries(old, a.to)} functions")
    if not a.preview:
        recount(a.to)
    return 0


if __name__ == "__main__":
    sys.exit(main())
