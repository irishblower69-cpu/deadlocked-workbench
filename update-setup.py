#!/usr/bin/env python3
"""Turn a committed Workbench into its setup, and update every copy of that setup.

    python update-setup.py --build            # before the commit: rebuild bin/ if the code changed
    python update-setup.py                    # after the commit: make the setup from HEAD
    python update-setup.py --commit main      # ... or from another commit or branch
    python update-setup.py --packages 1 2     # write only these packages, when only they changed
    python update-setup.py --check            # change nothing; exit 1 if a copy is out of date

The Workbench and the setup files come from the commit, never from files not committed yet. The
other packages (the port, Ghidra) are read from the folders places.py finds. The result goes to the
shared folder and, without the packages, to the clone of rac4-workbench-setup beside this folder.
CHANGES.md there lists what each update added, changed and removed. Commits and pushes nothing.
"""
import argparse
import datetime
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

from places import home_of, port_folder

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
EXE = "bin/Deadlocked Workbench.exe"
# the files the exe carries inside it (include_str! in src/) are its code too
CARRIED = sorted({m for f in (HERE / "src").glob("*.rs") for m in re.findall(r'include_(?:str|bytes)!\("\.\./([^"]+)"\)', f.read_text(encoding="utf-8"))})
CODE = ["src", "Cargo.toml", "Cargo.lock", ".cargo", "build.rs", *CARRIED]
SETUP = ("setup.ps1", "SETUP.cmd", "README.txt")
SUMS = "packages/SHA256SUMS.txt"
ORIGIN = "https://github.com/irishblower69-cpu/deadlocked-workbench.git"
TITLE = "# What changed in the setup\n\nNewest first. Written by update-setup.py in rac4-workbench.\n"


def git(*args, cwd=HERE, ok=(0,), raw=False):
    r = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "core.quotepath=false", *args], cwd=cwd, capture_output=True)
    if r.returncode not in ok:
        sys.exit(f"git {' '.join(args)} failed:\n{r.stderr.decode('utf-8', 'replace')}")
    return r.stdout if raw else r.stdout.decode("utf-8").strip()


def build():
    old = HERE / EXE
    if old.is_file() and git("ls-files", "--", EXE) and not git("status", "--porcelain", "--", *CODE, EXE) and not exe_behind("HEAD"):
        return "the code is the same as in the committed build; nothing to do"
    cargo = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    flags = ["-Ctarget-feature=+crt-static", f"--remap-path-prefix={cargo}=cargo", f"--remap-path-prefix={HERE}=rac4-workbench"]
    env = dict(os.environ, CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    # a folder of its own: other flags would make every normal build start over
    if subprocess.run(["cargo", "build", "--release", "--quiet", "--target-dir", "target/public"], cwd=HERE, env=env).returncode:
        sys.exit("the Workbench did not build")
    new = HERE / "target/public/release/rac4-workbench.exe"
    if str(Path.home()).lower().replace("\\", "/").encode() in new.read_bytes().lower().replace(b"\\", b"/"):
        sys.exit("the exe holds this PC's user folder; it was not put in bin/")
    if old.is_file() and old.read_bytes() == new.read_bytes():
        return "same exe as before"
    old.parent.mkdir(exist_ok=True)
    if old.is_file():  # renaming also works while it runs
        for n in ("", *range(2, 10)):
            try:
                os.replace(old, old.with_name(f"Deadlocked Workbench.previous{n}.exe"))
                break
            except PermissionError:  # an open window still runs that older copy: take another name
                continue
        else:
            sys.exit("close the open Deadlocked Workbench windows, then build again")
    shutil.copy2(new, old)
    return f"new build in {EXE}; commit it with the change"


def exe_behind(commit):
    """True when the code changed in a commit after the one that brought the exe."""
    code, exe = (git("log", "-1", "--format=%H", commit, "--", *p) for p in (CODE, [EXE]))
    if not exe:
        return True
    return subprocess.run(["git", "merge-base", "--is-ancestor", code, exe], cwd=HERE).returncode != 0


def files_of(commit):
    """{path: blob bytes' CRC} of the commit"""
    out = {}
    for line in git("ls-tree", "-r", "-z", commit).split("\0"):
        if line:
            meta, path = line.split("\t", 1)
            out[path] = meta.split()[2]
    p = subprocess.run(["git", "cat-file", "--batch"], cwd=HERE, input="".join(b + "\n" for b in out.values()).encode(), capture_output=True, check=True).stdout
    at = 0
    for path in out:
        end = p.index(b"\n", at)
        size = int(p[at:end].split()[2])
        out[path] = zlib.crc32(p[end + 1:end + 1 + size])
        at = end + size + 2
    return out


def packed(path):
    if not path.is_file():
        return {}
    with zipfile.ZipFile(path) as z:
        return {i.filename: i.CRC for i in z.infolist() if not i.is_dir()}


def text(data):
    return data.replace(b"\r\n", b"\n")


def last_commit(changes):
    m = re.search(r"^## .*Workbench ([0-9a-f]{40})", changes, re.M)
    return m and m[1]


def forget(folder):
    def writable(func, path, _):  # git's object files are read-only
        os.chmod(path, stat.S_IWRITE)
        func(path)
    shutil.rmtree(folder, onerror=writable)


def workbench_changes(old, new):
    kinds = {"A": "Added", "M": "Changed", "T": "Changed", "D": "Removed"}
    found = {}
    parts = git("diff", "--name-status", "--no-renames", "-z", old, new).split("\0")
    for kind, path in zip(parts[::2], parts[1::2]):
        found.setdefault(kinds[kind[0]], []).append(path)
    lines = [f"- {s}" for s in git("log", "--no-merges", "--format=%s", f"{old}..{new}").splitlines()]
    for kind in ("Added", "Changed", "Removed"):
        if kind in found:
            lines += ["", f"{kind} in the Workbench:"] + [f"- `{p}`" for p in found[kind]]
    return lines


def stale(commit, shared, repo):
    files, out = files_of(commit), []
    if exe_behind(commit):
        out.append(f"{EXE}: the code changed after it was built (run --build, then commit)")
    for d in (d for d in (shared, repo) if d):
        for f in SETUP:
            if not (d / f).is_file() or text((d / f).read_bytes()) != text(git("show", f"{commit}:portable/{f}", raw=True)):
                out.append(str(d / f))
        if not (d / "CHANGES.md").is_file() or last_commit((d / "CHANGES.md").read_text("utf-8")) != commit:
            out.append(str(d / "CHANGES.md"))
    if repo and (not (repo / SUMS).is_file() or text((repo / SUMS).read_bytes()) != text((shared / SUMS).read_bytes())):
        out.append(str(repo / SUMS))
    one = shared / "packages/1-workbench.zip"
    inside = {n.removeprefix("rac4-workbench/"): c for n, c in packed(one).items()
              if n.startswith("rac4-workbench/") and not n.startswith("rac4-workbench/.git/")}
    out += [f"{one}: {f}" for f in sorted(files.keys() | inside.keys()) if files.get(f) != inside.get(f)]
    two, port = shared / "packages/2-port.zip", port_folder()
    inside = packed(two)
    out += [f"{two}: tools/{p.name}" for p in sorted(port.glob("tools/*.*"))
            if p.suffix in (".py", ".sh") and inside.get(f"ratchet-deadlock-port/tools/{p.name}") != zlib.crc32(p.read_bytes())]
    listed = dict(reversed(l.split(maxsplit=1)) for l in (shared / SUMS).read_text("utf-8-sig").splitlines() if l.strip())
    for name in ("1-workbench.zip", "2-port.zip"):
        with open(shared / "packages" / name, "rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != listed.get(name):
                out.append(f"{shared / SUMS}: {name}")
    return out


def make(commit, shared, repo, packages, since):
    if exe_behind(commit):
        sys.exit("The code changed after the exe in that commit was built. Run --build, commit bin/ and try again.")
    packs, notes = shared / "packages", shared / "CHANGES.md"
    before = {p.name: packed(p) for p in packs.glob("*.zip")}
    stage = Path(tempfile.mkdtemp(prefix="rac4-setup-"))
    try:
        # a fresh repository: no uncommitted files, and none of this PC's git settings or logs
        wb = stage / "rac4-workbench"
        git("init", "-q", "-b", "main", str(wb))
        git("config", "core.logAllRefUpdates", "false", cwd=wb)
        git("fetch", "-q", str(HERE), commit, cwd=wb)
        git("reset", "-q", "--hard", commit, cwd=wb)
        (wb / ".git/FETCH_HEAD").unlink(missing_ok=True)
        (wb / ".git/ORIG_HEAD").unlink(missing_ok=True)
        git("config", "--unset", "core.logAllRefUpdates", cwd=wb)
        git("remote", "add", "origin", ORIGIN, cwd=wb)
        shutil.copytree(home_of("rac4-mcp", (shared, shared.parent)) / "rac4-mcp", stage / "rac4-mcp")
        env = dict(os.environ, RAC4_PACK_WORKBENCH=str(stage))
        if subprocess.run([sys.executable, str(HERE / "make-packages.py"), str(packs), *packages], env=env).returncode:
            sys.exit("the packages were not all written")
    finally:
        forget(stage)
    for d in (d for d in (shared, repo) if d):
        for f in SETUP:
            data = text(git("show", f"{commit}:portable/{f}", raw=True))
            (d / f).write_bytes(data if f.endswith(".ps1") else data.replace(b"\n", b"\r\n"))
    old = notes.read_text("utf-8") if notes.is_file() else TITLE
    was = last_commit(old) or since and git("rev-parse", "--verify", f"{since}^{{commit}}")
    lines = workbench_changes(was, commit) if was and was != commit else []
    moved = []
    for p in sorted(packs.glob("*.zip"), key=lambda p: int(p.name.split("-")[0])):
        a, b = before.get(p.name, {}), packed(p)
        if p.name[:2] != "1-" and a != b:
            moved.append(f"- `{p.name}`: {len(b.keys() - a.keys()):,} files added, "
                         f"{sum(a[n] != b[n] for n in a.keys() & b.keys()):,} changed, {len(a.keys() - b.keys()):,} removed")
    if moved:
        lines += ["", "Other packages:"] + moved
    if lines or was != commit:
        entry = f"\n## {datetime.date.today()} - Workbench {commit}\n\n" + "\n".join(lines or ["- First setup made from a commit."]).strip() + "\n"
        notes.write_text(TITLE + entry + old.removeprefix(TITLE), encoding="utf-8", newline="\n")
    if repo:
        (repo / "packages").mkdir(exist_ok=True)
        shutil.copyfile(shared / SUMS, repo / SUMS)
        shutil.copyfile(notes, repo / "CHANGES.md")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--commit", default="HEAD")
    ap.add_argument("--packages", nargs="+", default=[], metavar="N", help="default: 1 2 4 7 10")
    ap.add_argument("--since", help="the commit the last setup was made from, when CHANGES.md does not say")
    ap.add_argument("--shared", type=Path, default=home_of("shared-drive-folder/workbench") / "shared-drive-folder/workbench")
    ap.add_argument("--setup-repo", type=Path, default=home_of("rac4-workbench-setup") / "rac4-workbench-setup", help="clone of the setup repository")
    a = ap.parse_args()
    if a.build:
        return print("Workbench:", build())
    if not (a.shared / "packages").is_dir():
        sys.exit(f"{a.shared} is not the shared folder; name it with --shared")
    commit = git("rev-parse", "--verify", f"{a.commit}^{{commit}}")
    if not git("ls-tree", commit, "portable/setup.ps1"):
        sys.exit(f"{a.commit} has no portable/setup.ps1: that commit is too old. Name a newer one with --commit.")
    if a.packages and "1" not in a.packages:
        a.packages.insert(0, "1")
    repo = a.setup_repo if (a.setup_repo / ".git").exists() else None
    if not a.check:
        make(commit, a.shared, repo, a.packages, a.since)
    left = stale(commit, a.shared, repo)
    print("\n".join("OUT OF DATE  " + x for x in left) or f"The setup is up to date with {commit[:7]}.")
    if not repo:
        print(f"No clone of rac4-workbench-setup at {a.setup_repo}: that repository was not updated.")
    return bool(left)


if __name__ == "__main__":
    sys.exit(main())
