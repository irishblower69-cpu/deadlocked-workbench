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
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from places import home_of, port_folder

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
PORT = "ratchet-deadlock-port"
GHIDRA = "ghidra_12.1.2_PUBLIC"
RECOMP = "PS2Recomp-main"  # beside the Workbench, where its Recomp tab looks
HOME = Path.home()
GHIDRA_IN, CLONE_IN = (home_of(n) for n in (GHIDRA, "rac4-decomp-openrac"))
PORT_IN = None  # stage_port() makes it: the port under its usual name, whatever its folder is called
# number: (name, folder to start in, what to pack, compression, what to leave out)
PACKAGES = {
    1: ("1-workbench", BASE, ["rac4-workbench", "rac4-mcp"], 5,
        ["rac4-workbench/target", "rac4-workbench/runtime", "rac4-workbench/bin/*.previous*"]),
    # NUL is a reserved name: Windows cannot unpack a file called that
    2: ("2-port", PORT_IN, [PORT, RECOMP], 1, [*(f"{PORT}/{x}" for x in ("NUL", "asm", "build", "baserom", "rac3-decomp/.git")), f"{RECOMP}/out", f"{RECOMP}/.git"]),
    3: ("3-port-asm", PORT_IN, [f"{PORT}/asm"], 1, []),
    # build/tmp is the compilers' scratch space; tools/cc.sh makes it again. build/ps2recomp is 10 GB that PS2Recomp makes again
    # build/isolated/build and build/rac4-workbench are whole copies of build and of package 1 that ended up inside build
    4: ("4-port-build", PORT_IN, [f"{PORT}/build"], 1, [f"{PORT}/build/tmp", f"{PORT}/build/ps2recomp", f"{PORT}/build/backup-*", f"{PORT}/build/openrac-backups",
        f"{PORT}/build/isolated/build", f"{PORT}/build/rac4-workbench"]),
    5: ("5-port-game", PORT_IN, [f"{PORT}/baserom"], 0, []),
    6: ("6-openrac-clone", CLONE_IN, ["rac4-decomp-openrac"], 1, []),
    7: ("7-ghidra", GHIDRA_IN, [GHIDRA], 1, [f"{GHIDRA}/*.lnk", f"{GHIDRA}/NXDecomp"]),
    10: ("10-ghidra-tables", HOME, ["rac4_iso/func_inventory"], 5, []),
}
USUAL = [1, 2, 4, 7, 10]


# What the port is made of. Other things in its folder (logs, notes, copies of other projects) stay here.
PORT_PARTS = """.crow .dockerignore .git .gitattributes .gitignore .recomp.json AGENTS.md CONTRIBUTING.md LEGAL.md LICENSE
README.md SCUS_974.65.ld THIRD_PARTY_NOTICES.md Update.cmd asm assets baserom build config diff_settings.py docs include
master-.txt master-aiplan.MD nonmatching pixi.lock pixi.toml private progress rac2-decomp-master rac3-decomp
requirements.txt research src tests toolchain tools undefined_funcs_auto.txt undefined_syms_auto.txt venv""".split()


def names_user(data):
    """True when the bytes hold this PC's user folder, in any spelling."""
    user = re.escape(HOME.name.encode())
    return re.search(rb"(?i)[/\\\\]users[/\\\\]+" + user + rb"(?![\w.-])", data) is not None


def stage_port():
    """A folder that shows the port under its usual name. The big parts are links; .git and venv are
    copies without this PC's folders, name or mail. Returns the folder; unstage() takes it away."""
    port = port_folder()
    if not port.is_dir():
        sys.exit("the port's folder was not found")
    stage = Path(tempfile.mkdtemp(prefix="rac4-port-"))
    top = stage / PORT
    top.mkdir()
    for part in PORT_PARTS:
        src, dst = port / part, top / part
        if part in (".git", "venv") and src.is_dir():
            skip = shutil.ignore_patterns("worktrees", "logs", "FETCH_HEAD", "ORIG_HEAD", "COMMIT_EDITMSG", "__pycache__")
            shutil.copytree(src, dst, ignore=skip if part == ".git" else shutil.ignore_patterns("__pycache__"))
        elif src.is_dir():
            subprocess.run(["cmd", "/c", "mklink", "/J", str(dst), str(src)], check=True, capture_output=True)
        elif src.is_file():
            shutil.copy2(src, dst)
    recomp = home_of(RECOMP, [port]) / RECOMP
    if recomp.is_dir():
        subprocess.run(["cmd", "/c", "mklink", "/J", str(stage / RECOMP), str(recomp)], check=True, capture_output=True)
    git_config = top / ".git/config"
    if git_config.is_file():
        for name in ("user.name", "user.email", "user.signingkey"):
            subprocess.run(["git", "config", "--file", str(git_config), "--unset-all", name])
    # setup.ps1 writes pyvenv.cfg and activate again; the launchers only work where they were made
    for f in (top / "venv").rglob("*"):
        if f.is_file() and f.stat().st_size < 2**25 and names_user(f.read_bytes()):
            if f.name in ("pyvenv.cfg", "activate", "activate.bat"):
                text = re.sub(r"[A-Za-z]:\\[^'\"\r\n]*\\venv(?=['\"\r\n])", lambda _: r"C:\Rac4\venv", f.read_bytes().decode("utf-8"))
                f.write_bytes(b"home = \r\n" if f.name == "pyvenv.cfg" else text.encode("utf-8"))
            elif f.parent.name == "Scripts":
                f.unlink()
    return stage


def unstage(stage):
    def writable(func, path, _):
        os.chmod(path, 0o600)
        func(path)
    inside = [*stage.iterdir(), *(stage / PORT).iterdir()]
    for p in inside:
        if p.is_junction():
            p.rmdir()  # takes away the link, never what it points at
    if not any(p.is_junction() for p in inside):
        shutil.rmtree(stage, onerror=writable)


def scratch_naming_user(start, skip):
    """Files in the port's build folder that name this PC's user folder: old logs and one-off scripts, not needed elsewhere."""
    top, out = start / PORT / "build", []
    away = {s.rpartition("/")[2] for s in skip}
    for d, dirs, files in os.walk(top):
        if Path(d) == top:
            dirs[:] = [x for x in dirs if x not in away and not x.startswith("backup-")]
        for f in files:
            p = Path(d) / f
            if p.stat().st_size < 2**24 and names_user(p.read_bytes()):
                out.append(p.relative_to(start).as_posix())
    return out


def personal(package):
    """Files in the package that hold this PC's user folder."""
    with zipfile.ZipFile(package) as z:
        return [i.filename for i in z.infolist() if i.file_size < 2**24 and names_user(z.read(i))]


def seven_zip():
    for p in (shutil.which("7z"), Path(os.environ.get("ProgramFiles", "")) / "7-Zip/7z.exe"):
        if p and Path(p).is_file():
            return str(p)
    sys.exit("7-Zip is needed (7z.exe was not found)")


def make(number, out, exe):
    name, start, what, level, skip = PACKAGES[number]
    start = start or PORT_IN
    if number == 1:
        start = Path(os.environ.get("RAC4_PACK_WORKBENCH") or start)
    new = out / f"{name}.zip.new"
    new.unlink(missing_ok=True)
    how = ["a"]
    if number == 3 and (out / f"{name}.zip").is_file():
        # 260,000 small files: start from the last package and read only what changed since; files that are gone leave it
        shutil.copyfile(out / f"{name}.zip", new)
        how = ["u", "-up0q0r2x2y2z1w2"]
    drop = scratch_naming_user(start, skip) if number == 4 else []
    if drop:
        listed = out / f"{name}.skip.txt"
        listed.write_text("\n".join(drop), encoding="utf-8")
        skip = [*skip, f"@{listed}"]
    cmd = [exe, *how, "-tzip", f"-mx{level}", "-mmt=3", "-ssw", "-bso0", "-bsp0", str(new), *what,
           *(f"-x{s}" if s[0] == "@" else f"-x!{s}" for s in skip), "-xr!__pycache__", "-xr!*.bak-*", *(["-xr!*.obj"] if number == 1 else [])]
    r = subprocess.run(cmd, cwd=start, capture_output=True, text=True)
    (out / f"{name}.skip.txt").unlink(missing_ok=True)
    if r.returncode > 1 or not new.is_file():  # 1: a file went away while it was read
        raise RuntimeError(f"{name}: 7-Zip failed ({r.returncode})\n{r.stderr[-800:]}")
    if subprocess.run([exe, "t", "-bso0", "-bsp0", str(new)], capture_output=True).returncode:
        raise RuntimeError(f"{name}: the package does not read back well")
    if number != 5 and (bad := personal(new)):
        raise RuntimeError(f"{name}: these files name this PC's user folder:\n" + "\n".join(bad[:20]))
    with open(new, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return name, digest, r.stderr.strip()


def main():
    if len(sys.argv) < 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    out, exe = Path(sys.argv[1]).resolve(), seven_zip()
    out.mkdir(parents=True, exist_ok=True)
    wanted = [int(n) for n in sys.argv[2:]] or USUAL
    global PORT_IN
    stage = stage_port() if {2, 3, 4, 5} & set(wanted) else None
    try:
        PORT_IN = stage
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            done = list(pool.map(lambda n: make(n, out, exe), wanted))
    finally:
        if stage:
            unstage(stage)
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
