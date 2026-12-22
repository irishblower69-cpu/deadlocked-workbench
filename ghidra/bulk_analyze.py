#!/usr/bin/env python3
"""Bulk Ghidra analysis: every program of one disc, one function table each.

  python bulk_analyze.py --ghidra DIR --repo DIR --out DIR --version us --dump rac4_dump_functions.py
                         [--jobs N] [--only TEXT] [--again] [--full]

The Workbench runs it from the tools panel ("Analyze all"). Reads
<repo>/baserom/<version>/{main,frontbin}.elf and levels/*.elf, and writes
<out>/<version>/functions_<program>.tsv (name, start, end, size, struct, hex).
Byte-identical programs are analysed once. A finished table newer than its ELF
is kept, so a stopped run continues where it was; --again redoes all of them.
Then check_found.py compares the finds with our catalogue, bulk_decompile.py writes
Ghidra's C, and cross_match_cli.py matches US, PAL and the build. Nothing in the
repo is written.
"""
import argparse
import ctypes
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Only these passes find functions. The rest (decompiler, address tables, stack,
# types) takes most of the time and adds next to none; --full runs it all.
FIND = ("Disassemble Entry Points", "Subroutine References", "Shared Return Calls", "Function Start Search",
        "Function Start Pre Search", "Function Start Search After Code", "Function Start Search After Data",
        "Reference", "Non-Returning Functions - Known", "Call-Fixup Installer",
        "RAC4 Function Scanner", "RAC4 Pointer Recovery")      # the Rac4PalAnalyzer extension, where installed
PRE = """
options = currentProgram.getOptions("Analyzers")
keep = set(%r)
for name in list(options.getOptionNames()):
    if "." not in str(name) and str(options.getType(name)) == "BOOLEAN_TYPE" and str(name) not in keep:
        setAnalysisOption(currentProgram, str(name), "false")
print("RAC4_BULK_PASSES", sorted(str(n) for n in options.getOptionNames() if "." not in str(n)))
""" % (FIND,)
SAY = threading.Lock()


def say(text: str) -> None:
    with SAY:
        print(text, flush=True)


def free_gib() -> float:
    """Free memory, or a careful guess where it cannot be read."""
    if os.name != "nt":
        return 8.0

    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + \
                   [(n, ctypes.c_ulonglong) for n in ("total", "free", "tp", "fp", "tv", "fv", "fx")]
    status = Status()
    status.length = ctypes.sizeof(status)
    return status.free / 2**30 if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)) else 8.0


def only_run(out: Path):
    """Hold the folder's lock until this process ends; a second run on it would fight over its files."""
    lock = open(out / ".running", "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit(f"another bulk analysis is already running on {out}")
    return lock


def rows(path: Path) -> int:
    return sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())


def analyse(elf: Path, table: Path, args, work: Path) -> int:
    """One Ghidra on one program. The table appears only when it is complete."""
    here = work / table.stem
    (here / "proj").mkdir(parents=True)
    pre = here / "rac4_bulk_options.py"
    pre.write_text("" if args.full else PRE, encoding="utf-8")
    shutil.copy(args.dump, here / "rac4_dump_functions.py")
    part, log = here / "out.tsv", table.with_suffix(".log")
    env = dict(os.environ, RAC4_GHIDRA_OUT=str(part), _JAVA_OPTIONS=f"-Xmx{args.heap}")
    with open(log, "w", encoding="utf-8", errors="replace") as out:
        code = subprocess.run(
            [sys.executable, "-m", "pyghidra.ghidra_launch", "--install-dir", args.ghidra,
             "ghidra.app.util.headless.AnalyzeHeadless", str(here / "proj"), "bulk", "-import", str(elf),
             "-scriptPath", str(here), "-preScript", pre.name, "-postScript", "rac4_dump_functions.py",
             "-deleteProject", "-max-cpu", "2"],
            stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env).returncode
    if not part.is_file() or rows(part) == 0:
        raise RuntimeError(f"Ghidra wrote no functions (exit {code}), see {log}")
    os.replace(shutil.copy(part, table.with_suffix(".part")), table)
    log.unlink(missing_ok=True)
    shutil.rmtree(here, ignore_errors=True)
    return rows(table)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("ghidra", "repo", "out", "dump"):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--version", default="us")
    p.add_argument("--jobs", type=int, default=0)
    p.add_argument("--only", default="")
    p.add_argument("--heap", default="3G")
    p.add_argument("--again", action="store_true")
    p.add_argument("--full", action="store_true")
    p.add_argument("--no-c", action="store_true", help="skip Ghidra's C (bulk_decompile.py)")
    args = p.parse_args()

    disc, out = Path(args.repo) / "baserom" / args.version, Path(args.out) / args.version
    elfs = [e for e in (disc / "main.elf", disc / "frontbin.elf", *sorted((disc / "levels").glob("*.elf")))
            if e.is_file() and args.only in e.stem]
    if not elfs:
        sys.exit(f"no ELF in {disc}: run 'levels.py dump ({args.version})' on the Setup tab first")
    if not any((Path(args.ghidra) / "support" / n).is_file() for n in ("analyzeHeadless.bat", "analyzeHeadless")):
        sys.exit(f"no Ghidra in '{args.ghidra}': set its folder on the Ghidra tab")
    if subprocess.run([sys.executable, "-c", "import pyghidra"], capture_output=True).returncode:
        sys.exit(f"PyGhidra is missing: {sys.executable} -m pip install pyghidra")
    out.mkdir(parents=True, exist_ok=True)
    lock = only_run(out)  # noqa: F841 - held until the end

    seen, todo, kept, same = {}, [], 0, 0
    for elf in elfs:
        digest = hashlib.sha1(elf.read_bytes()).hexdigest()
        if digest in seen:
            same += 1
            continue
        seen[digest] = elf
        table = out / f"functions_{elf.stem}.tsv"
        if not args.again and table.is_file() and table.stat().st_mtime >= elf.stat().st_mtime:
            kept += 1
        else:
            todo.append((elf, table))
    # about 4 GB each with its heap and the decompiler, and two threads
    jobs = args.jobs or max(1, min(6, int((free_gib() - 3) // 4), (os.cpu_count() or 2) // 3))
    say(f"{args.version}: {len(todo)} programs to analyse, {kept} already done, {same} identical copies skipped, "
        f"{jobs} at a time -> {out}")

    began, done, failed = time.monotonic(), 0, []
    work = Path(tempfile.mkdtemp(prefix="rac4-bulk-"))
    turn = threading.Lock()

    def one(job):
        nonlocal done
        elf, table = job
        with turn:              # Ghidra's first seconds write its settings: one start at a time
            time.sleep(3)
        start = time.monotonic()
        try:
            count = analyse(elf, table, args, work)
            with SAY:
                done += 1
            left = (time.monotonic() - began) / done * (len(todo) - done - len(failed))
            say(f"[{done}/{len(todo)}] {elf.stem}: {count} functions, {time.monotonic() - start:.0f} s"
                + (f"   (about {left / 60:.0f} min left)" if left > 30 else ""))
        except Exception as error:      # one bad program must not end the run
            failed.append(elf.stem)
            say(f"ERROR {elf.stem}: {error}")
    try:
        with ThreadPoolExecutor(jobs) as pool:
            list(pool.map(one, todo))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    tables = [t for t in out.glob("functions_*.tsv") if re.fullmatch(r"functions_\w+\.tsv", t.name)]
    say(f"done: {sum(map(rows, tables))} functions across {len(tables)} ELFs"
        + (f"; failed: {', '.join(failed)}" if failed else ""))
    try:
        import check_found
        say(check_found.check(Path(args.repo), Path(args.out), args.version))
    except Exception as error:          # the tables are good without it
        say(f"ERROR the check against our catalogue failed: {error!r}")
        return 1
    # the C, and the cross-check of US, PAL and the build: also good to have when one of them fails
    if not args.no_c and not args.only:
        try:
            import bulk_decompile
            args.jobs = 0
            if bulk_decompile.run(args):
                failed.append("C")
        except Exception as error:
            say(f"ERROR the decompile step failed: {error!r}")
            failed.append("C")
    try:
        import cross_match_cli
        cross_match_cli.everything(Path(args.repo), Path(args.out) / "cross_check.json")
    except Exception as error:
        say(f"ERROR the cross-check failed: {error!r}")
        failed.append("cross-check")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
