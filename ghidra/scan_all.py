#!/usr/bin/env python3
"""Ghidra on every game file the Workbench's Scan lists.

  python scan_all.py --ghidra DIR --repo DIR --out DIR --dump rac4_dump_functions.py --files LIST --result FILE
                     [--again] [--only TEXT]

LIST holds one path per line. The programs of <repo>/baserom/us and /pal go through bulk_analyze.py, one disc
after the other, with its checks, Ghidra's C and the cross-check; the rest (the boot programs) get a table in
<out>/other. Finished tables are kept, so a stopped scan continues where it was. Files with the same content are
analysed once. A disc image is no program: what is on it are the files of us/ and pal/, so it is only named.
RESULT: one line that sums it up, then path, state and functions of every file.
"""
import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import bulk_analyze as bulk

SHARED = ("ghidra", "repo", "out", "dump")


def table_of(path: Path, repo: Path, out: Path) -> tuple[str, Path]:
    """(us, pal or other, the table of PATH's functions)"""
    for disc in ("us", "pal"):
        home = repo / "baserom" / disc
        if path.suffix.lower() == ".elf" and (path.parent == home / "levels"
                                              or path.parent == home and path.stem in ("main", "frontbin")):
            return disc, out / disc / f"functions_{path.stem}.tsv"
    where = path.relative_to(repo / "baserom") if path.is_relative_to(repo / "baserom") else Path(path.name)
    return "other", out / "other" / ("functions_" + re.sub(r"\W", "_", str(where)) + ".tsv")


def digest(path: Path) -> str:
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha1").hexdigest()


def fresh(table: Path, elf: Path) -> bool:
    return table.is_file() and table.stat().st_mtime >= elf.stat().st_mtime


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in (*SHARED, "files", "result"):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--only", default="")
    p.add_argument("--again", action="store_true")
    args = p.parse_args()
    args.full, args.heap = False, "3G"
    repo, out = Path(args.repo).resolve(), Path(args.out).resolve()
    listed = [l for l in Path(args.files).read_text(encoding="utf-8").splitlines() if l.strip()]
    listed = {Path(l).resolve(): l for l in listed if args.only in Path(l).name}     # the list's own spelling is reported
    files = list(listed)
    images = [f for f in files if f.suffix.lower() == ".iso"]
    programs = {f: (*table_of(f, repo, out), digest(f)) for f in files if f not in images}
    bulk.say(f"scan all: {len(files)} files, {len(programs)} programs and {len(images)} disc image(s)")

    failed = False
    for disc in ("us", "pal"):
        if any(kind == disc for kind, _, _ in programs.values()):
            bulk.say(f"--- {disc.upper()} disc")
            command = [sys.executable, "-u", str(Path(bulk.__file__).resolve()), "--version", disc]
            for name in SHARED:
                command += [f"--{name}", getattr(args, name)]
            command += ["--again"] if args.again else []
            command += [f"--only={args.only.removesuffix('.elf')}"] if args.only else []
            failed |= subprocess.run(command).returncode != 0

    done = {sha: table for f, (kind, table, sha) in programs.items() if kind != "other" and table.is_file()}
    others = [(f, table, sha) for f, (kind, table, sha) in programs.items() if kind == "other"]
    if others:
        (out / "other").mkdir(parents=True, exist_ok=True)
        lock = bulk.only_run(out / "other")  # noqa: F841 - held until the end
        bulk.say(f"--- {len(others)} other programs")
        work = Path(tempfile.mkdtemp(prefix="rac4-scan-"))
        try:
            for f, table, sha in others:
                if sha in done:
                    continue
                if args.again or not fresh(table, f):
                    bulk.say(f"analysing {f.name}")
                    try:
                        bulk.say(f"{f.name}: {bulk.analyse(f, table, args, work)} functions")
                    except Exception as error:      # one bad program must not end the scan
                        failed = True
                        bulk.say(f"ERROR {f.name}: {error}")
                        continue
                done[sha] = table
        finally:
            shutil.rmtree(work, ignore_errors=True)

    # the bulk run leaves out copies too: they share the table of the file they equal
    tables = {sha: table for f, (_, table, sha) in programs.items() if table.is_file()}
    rows, count = [], {"scanned": 0, "same": 0, "image": 0, "missing": 0}
    for f in files:
        if f in images:
            state, functions = "image", 0
        else:
            _, table, sha = programs[f]
            found = table if table.is_file() else tables.get(sha)
            state = "missing" if found is None else "scanned" if found == table else "same"
            functions = bulk.rows(found) if found else 0
        count[state] += 1
        rows.append(f"{listed[f]}\t{state}\t{functions}")
    told = f"{count['scanned'] + count['same']} of {len(files)} files scanned"
    if count["same"]:
        told += f" ({count['same']} of them with the same content as another)"
    if count["image"]:
        told += f", {count['image']} disc image left out: its programs are already in the list"
    if count["missing"]:
        told += f", {count['missing']} without a result: see the Console"
    if not args.only:
        Path(args.result).write_text("\n".join([told, *rows]) + "\n", encoding="utf-8")
    bulk.say("scan all: " + told)
    return 1 if failed or count["missing"] else 0


if __name__ == "__main__":
    sys.exit(main())
