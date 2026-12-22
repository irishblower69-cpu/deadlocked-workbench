#!/usr/bin/env python3
"""Write the packages setup.ps1 installs on another PC, and their SHA256SUMS.txt.

    python make-packages.py <shared folder>/packages            # all but the ones that rarely change
    python make-packages.py <shared folder>/packages 5 8        # only these numbers

update-setup.py runs this with RAC4_PACK_WORKBENCH naming a clean copy of the commit for package 1.

Needs 7-Zip. Everything is read from the folders places.py finds; a package is written under
another name first and takes its place only once it is complete and its files read back well.
The runtime (8) and the Ghidra add-ons (9) come from this PC's own installs and are not made here.
"""
import concurrent.futures
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

from places import home_of

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
PORT = "ratchet-deadlock-port"
GHIDRA = "ghidra_12.1.2_PUBLIC"
HOME = Path.home()
PORT_IN, GHIDRA_IN, CLONE_IN = (home_of(n) for n in (PORT, GHIDRA, "rac4-decomp-openrac"))
# number: (name, folder to start in, what to pack, compression, what to leave out)
PACKAGES = {
    1: ("1-workbench", BASE, ["rac4-workbench", "rac4-mcp"], 5,
        ["rac4-workbench/target", "rac4-workbench/runtime", "rac4-workbench/bin/*.previous*"]),
    # NUL is a reserved name: Windows cannot unpack a file called that
    2: ("2-port", PORT_IN, [PORT], 1, [f"{PORT}/{x}" for x in ("NUL", "asm", "build", "baserom", "rac4-workbench-main/target")]),
    3: ("3-port-asm", PORT_IN, [f"{PORT}/asm"], 1, []),
    # build/tmp is the compilers' scratch space; tools/cc.sh makes it again. build/ps2recomp is 10 GB that PS2Recomp makes again
    4: ("4-port-build", PORT_IN, [f"{PORT}/build"], 1, [f"{PORT}/build/tmp", f"{PORT}/build/ps2recomp", f"{PORT}/build/backup-*", f"{PORT}/build/openrac-backups"]),
    5: ("5-port-game", PORT_IN, [f"{PORT}/baserom"], 0, []),
    6: ("6-openrac-clone", CLONE_IN, ["rac4-decomp-openrac"], 1, []),
    7: ("7-ghidra", GHIDRA_IN, [GHIDRA], 1, [f"{GHIDRA}/*.lnk"]),
    10: ("10-ghidra-tables", HOME, ["rac4_iso/func_inventory"], 5, []),
}
USUAL = [1, 2, 4, 7, 10]


def seven_zip():
    for p in (shutil.which("7z"), Path(os.environ.get("ProgramFiles", "")) / "7-Zip/7z.exe"):
        if p and Path(p).is_file():
            return str(p)
    sys.exit("7-Zip is needed (7z.exe was not found)")


def make(number, out, exe):
    name, start, what, level, skip = PACKAGES[number]
    if number == 1:
        start = Path(os.environ.get("RAC4_PACK_WORKBENCH") or start)
    new = out / f"{name}.zip.new"
    new.unlink(missing_ok=True)
    cmd = [exe, "a", "-tzip", f"-mx{level}", "-mmt=3", "-ssw", "-bso0", "-bsp0", str(new), *what,
           *(f"-x!{s}" for s in skip), "-xr!__pycache__", "-xr!*.bak-*", *(["-xr!*.obj"] if number == 1 else [])]
    r = subprocess.run(cmd, cwd=start, capture_output=True, text=True)
    if r.returncode > 1 or not new.is_file():  # 1: a file went away while it was read
        raise RuntimeError(f"{name}: 7-Zip failed ({r.returncode})\n{r.stderr[-800:]}")
    if subprocess.run([exe, "t", "-bso0", "-bsp0", str(new)], capture_output=True).returncode:
        raise RuntimeError(f"{name}: the package does not read back well")
    with open(new, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return name, digest, r.stderr.strip()


def main():
    if len(sys.argv) < 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    out, exe = Path(sys.argv[1]).resolve(), seven_zip()
    out.mkdir(parents=True, exist_ok=True)
    wanted = [int(n) for n in sys.argv[2:]] or USUAL
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        done = list(pool.map(lambda n: make(n, out, exe), wanted))
    sums = out / "SHA256SUMS.txt"
    lines = dict(reversed(l.split(maxsplit=1)) for l in sums.read_text("utf-8-sig").splitlines() if l.strip()) if sums.is_file() else {}
    for name, digest, said in done:
        os.replace(out / f"{name}.zip.new", out / f"{name}.zip")
        lines[f"{name}.zip"] = digest
        print(f"{name}.zip  {(out / f'{name}.zip').stat().st_size / 2**20:,.0f} MB" + (f"  ({said[:300]})" if said else ""))
    order = sorted(lines, key=lambda n: int(n.split("-")[0]))
    sums.write_text("".join(f"{lines[n]}  {n}\n" for n in order), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
