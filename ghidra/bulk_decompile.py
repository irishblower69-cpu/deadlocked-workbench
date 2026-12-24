#!/usr/bin/env python3
"""Ghidra's C for every function of one disc, each distinct function once.

  python bulk_decompile.py --ghidra DIR --repo DIR --out DIR --version us [--jobs N] [--only TEXT] [--again]

bulk_analyze.py runs it after its check ("Analyze all" in the Workbench). A function that several
programs have is decompiled in the first of them, so the total is the catalogue's own. Writes
<out>/<version>/c/<program>.c and .tsv (address, name, size, state: ok, bad, failed). A program whose
functions have not changed since is kept. Needs the Rac4PalAnalyzer extension in Ghidra: it makes and
names our functions first. Ghidra's C is a draft: it says nothing about a match.
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import bulk_analyze as bulk
import check_found


def wanted(repo: Path, version: str) -> dict:
    """{program key: [address]}: every distinct function once. Linker remnants are no functions."""
    config = repo / "config" / version
    pairs = {row[0] for row in check_found.table(config / "frontend_pairs.tsv")}
    out = {}
    for program, _section, address, _size, kind in check_found.table(config / "inventory.tsv"):
        if kind != "remnant" and not (program == "frontbin" and f"func_FB_{address}" in pairs):
            out.setdefault(program, []).append(address)
    for _name, kind, _size, _print, remnant, _levels, places in check_found.table(config / "functions.tsv"):
        if kind in ("shared", "level") and remnant != "1":
            level, address = places.split(",")[0].split(":")
            out.setdefault(level, []).append(address)
    return out


def one(elf: Path, addresses: list, stamp: str, target: Path, args, work: Path) -> str:
    here = work / elf.stem
    (here / "proj").mkdir(parents=True)
    (here / "rac4_bulk_options.py").write_text(bulk.PRE, encoding="utf-8")
    (here / "list.txt").write_text("\n".join(addresses), encoding="utf-8")
    env = dict(os.environ, RAC4_C_LIST=str(here / "list.txt"), RAC4_C_OUT=str(here / "out.c"), _JAVA_OPTIONS=f"-Xmx{args.heap}")
    log = target.with_suffix(".log")
    scripts = Path(args.ghidra) / "Ghidra" / "Extensions" / "Rac4PalAnalyzer" / "ghidra_scripts"
    with open(log, "w", encoding="utf-8", errors="replace") as out:
        code = subprocess.run(
            [sys.executable, "-m", "pyghidra.ghidra_launch", "--install-dir", args.ghidra,
             "ghidra.app.util.headless.AnalyzeHeadless", str(here / "proj"), "bulk", "-import", str(elf),
             "-scriptPath", f"{here};{scripts}", "-preScript", "rac4_bulk_options.py", "-postScript", "FindRac4OverlayFuncs.java",
             "-postScript", "DumpRac4C.java", "-deleteProject", "-max-cpu", "4"],
            stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env).returncode
    table = here / "out.tsv"
    if not table.is_file():
        raise RuntimeError(f"Ghidra wrote no C (exit {code}), see {log}")
    states = Counter(row[3] for row in check_found.table(table))
    text = table.read_text(encoding="utf-8")
    shutil.copy(here / "out.c", target)
    part = target.with_suffix(".part")
    part.write_text(f"# {stamp} {len(addresses)}\n{text}", encoding="utf-8", newline="\n")
    os.replace(part, target.with_suffix(".tsv"))        # last: it says the C is complete
    log.unlink(missing_ok=True)
    shutil.rmtree(here, ignore_errors=True)
    return f"C of {states['ok']} of {len(addresses)} functions" + (f", {states['bad']} break off" if states["bad"] else "")


def run(args) -> int:
    repo, out = Path(args.repo), Path(args.out) / args.version / "c"
    disc = repo / "baserom" / args.version
    if not list((Path(args.ghidra) / "Ghidra" / "Extensions" / "Rac4PalAnalyzer").glob("ghidra_scripts/DumpRac4C.java")):
        bulk.say("no C: the Rac4PalAnalyzer extension in Ghidra is missing or older than this (packages/7-ghidra.zip)")
        return 1
    out.mkdir(parents=True, exist_ok=True)
    todo, kept = [], 0
    for key, addresses in sorted(wanted(repo, args.version).items(), key=lambda item: -len(item[1])):
        elf = next(iter(sorted((disc / "levels").glob(f"{key}_*.elf")) if key.isdigit() else [disc / f"{key}.elf"]), None)
        if elf is None or not elf.is_file() or args.only not in elf.stem:
            continue
        stamp = hashlib.sha1("\n".join(addresses).encode() + elf.read_bytes()).hexdigest()[:16]
        table = out / f"{elf.stem}.tsv"
        if not args.again and table.is_file() and table.read_text(encoding="utf-8").startswith(f"# {stamp} "):
            kept += 1
        else:
            todo.append((elf, addresses, stamp))
    jobs = args.jobs or max(1, min(4, int((bulk.free_gib() - 3) // 4), (os.cpu_count() or 2) // 4))
    bulk.say(f"{args.version} C: {len(todo)} programs to decompile, {kept} already done, {jobs} at a time -> {out}")
    work, turn, failed, done = Path(tempfile.mkdtemp(prefix="rac4-c-")), threading.Lock(), [], []

    def job(item):
        elf, addresses, stamp = item
        with turn:
            time.sleep(3)       # as in bulk_analyze.py: one start at a time
        began = time.monotonic()
        try:
            text = one(elf, addresses, stamp, out / f"{elf.stem}.c", args, work)
            done.append(elf)
            bulk.say(f"[{len(done)}/{len(todo)}] {elf.stem}: {text}, {time.monotonic() - began:.0f} s")
            summary(repo, Path(args.out), args.version)
        except Exception as error:      # one bad program must not end the run
            failed.append(elf.stem)
            bulk.say(f"ERROR {elf.stem}: {error}")
    try:
        with ThreadPoolExecutor(jobs) as pool:
            list(pool.map(job, todo))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    bulk.say(summary(repo, Path(args.out), args.version))
    return 1 if failed else 0


def summary(repo: Path, tables: Path, version: str) -> str:
    states, listed = Counter(), wanted(repo, version)
    for table in (tables / version / "c").glob("*.tsv"):
        # only functions the catalogue still has: a start that was a wrong split counts no more
        ours = set(listed.get(table.stem[:2] if table.stem[:2].isdigit() else table.stem, ()))
        states.update(row[3] for row in check_found.table(table) if row[0] in ours)
    total = sum(map(len, listed.values()))
    if (tables / version / "c").is_dir():       # for the Workbench's bar
        (tables / version / "c" / "summary.txt").write_text(f"{states['ok']} {states['bad']} {total}\n")
    return (f"C from Ghidra: {states['ok']} of {total} functions, {states['bad']} break off "
            f"(encrypted on the disc, or a jump out of the program), {total - states['ok'] - states['bad']} without")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("ghidra", "repo", "out"):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--version", default="us")
    p.add_argument("--jobs", type=int, default=0)
    p.add_argument("--only", default="")
    p.add_argument("--heap", default="3G")
    p.add_argument("--again", action="store_true")
    args = p.parse_args()
    folder = Path(args.out) / args.version
    folder.mkdir(parents=True, exist_ok=True)
    lock = bulk.only_run(folder)  # noqa: F841 - held until the end
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
