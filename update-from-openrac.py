#!/usr/bin/env python3
"""Bring every function of OpenRAC/rac4-decomp into the port folder the Deadlocked Workbench shows, and update its progress bars.

    python update-from-openrac.py              # download, merge, rewrite the progress reports
    python update-from-openrac.py --preview    # only say what would change

Your own work is kept. A file is replaced only when your copy is exactly some earlier version from the OpenRAC history (line
endings aside), so nothing you wrote can be lost. Files you edited or added stay as they are and are listed. The tools and headers
work together, so one that both you and OpenRAC changed gets both sets of changes; if they touch the same lines, yours stays and
the file is named, because the other new tools may need OpenRAC's. A file listed in removed-on-purpose.txt (beside this
script) that the port folder does not have is not added again. Everything that is
replaced or removed is saved first in <port>\\build\\openrac-backups. If a step fails, the port folder is put back.
"""
import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from places import home_of, port_folder

URL = "https://git.openrac.dev/OpenRAC/rac4-decomp.git"
TOPS = ("src", "nonmatching", "include", "config", "tools")
SKIP = ("tools/ext/",)
TOGETHER = ("tools/", "include/")      # files that only work with each other's current version
MAPS = ("config/us/map.tsv", "config/pal/map.tsv")
REMOVED = Path(__file__).resolve().parent / "removed-on-purpose.txt"


def settings_repo():
    try:
        p = Path(os.environ["APPDATA"]) / "rac4-workbench" / "settings.json"
        return os.path.expandvars(json.loads(p.read_text("utf-8-sig"))["repo"])   # %USERPROFILE%\...
    except (KeyError, OSError, ValueError):
        return str(port_folder())


def git(clone, *args, data=None):
    r = subprocess.run(["git", "-C", str(clone), *args], input=data, capture_output=True,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if r.returncode:
        sys.exit("git %s failed: %s" % (args[0], r.stderr.decode("utf-8", "replace").strip()))
    return r.stdout


def removed_on_purpose():
    """The paths of REMOVED: files the port folder dropped although OpenRAC still has them."""
    lines = REMOVED.read_text("utf-8-sig").splitlines() if REMOVED.is_file() else []
    return {l.strip().replace("\\", "/") for l in lines if l.strip() and not l.strip().startswith("#")}


def lf(b):
    return b if b"\0" in b else b.replace(b"\r\n", b"\n")


def blob_id(b):
    return hashlib.sha1(b"blob %d\0" % len(b) + b).hexdigest()


def fetch(clone):
    if (clone / ".git").exists():
        print("Downloading the latest changes ...", flush=True)
        if git(clone, "rev-parse", "--is-shallow-repository").strip() == b"true":
            git(clone, "fetch", "--quiet", "--unshallow", URL)
        git(clone, "fetch", "--quiet", URL, "+HEAD:refs/workbench/upstream")
    else:
        if clone.exists() and any(clone.iterdir()):
            sys.exit("%s exists but is not a git clone. Choose another folder with --clone." % clone)
        print("Cloning %s ..." % URL, flush=True)
        r = subprocess.run(["git", "clone", "--quiet", URL, str(clone)], env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
        if r.returncode:
            sys.exit("The clone failed.")
        git(clone, "update-ref", "refs/workbench/upstream", "HEAD")
    return "refs/workbench/upstream"


def upstream_files(clone, ref):
    """{path: (blob id, bytes)} of the folders that matter, read from git itself (the clone's working files are not used)."""
    ids = {}
    for rec in git(clone, "ls-tree", "-r", "-z", ref, "--", *TOPS).split(b"\0"):
        if rec:
            meta, path = rec.split(b"\t", 1)
            mode, kind, oid = meta.decode().split()
            path = path.decode("utf-8")
            if kind == "blob" and mode != "120000" and not path.startswith(SKIP):
                ids[path] = oid
    want = sorted(set(ids.values()))
    raw, blobs, at = git(clone, "cat-file", "--batch", data=("\n".join(want) + "\n").encode()), {}, 0
    for _ in want:
        end = raw.index(b"\n", at)
        oid, _kind, size = raw[at:end].decode().split()
        blobs[oid] = raw[end + 1:end + 1 + int(size)]
        at = end + 2 + int(size)
    return {p: (o, lf(blobs[o])) for p, o in ids.items()}


def past_files(clone, ref):
    """Every (path, blob) OpenRAC ever had. The path counts: a file of yours can hold the same C as OpenRAC's file for the
    other disc, and must not be taken for an old copy of that one."""
    raw = git(clone, "log", "-m", "-z", "--raw", "--no-abbrev", "--no-renames", "--format=", ref, "--", *TOPS).decode("utf-8", "replace").split("\0")
    found, i = set(), 0
    while i + 1 < len(raw):
        meta = raw[i].strip()
        if not meta.startswith(":"):
            i += 1
            continue
        old, new = meta.split()[2:4]
        found.update({(raw[i + 1], old), (raw[i + 1], new)})
        i += 2
    return found


def combine(clone, path, mine, new, past):
    """Your changed copy of a tool with OpenRAC's changes added, or None when the two do not combine by themselves. The start
    of both is the earlier OpenRAC version nearest to yours."""
    lines, bases = set(mine.splitlines()), []
    for oid in past:
        old = lf(git(clone, "cat-file", "blob", oid))
        if old != new:
            bases.append((len(lines ^ set(old.splitlines())), oid, old))
    if not bases:
        return None
    with tempfile.TemporaryDirectory() as folder:
        names = []
        for name, data in (("mine", mine), ("base", min(bases)[2]), ("new", new)):
            names.append(str(Path(folder) / name))
            Path(names[-1]).write_bytes(data)
        r = subprocess.run(["git", "merge-file", "-p", *names], capture_output=True)
    if r.returncode:
        return None
    if path.endswith(".py"):
        try:
            compile(r.stdout, path, "exec")
        except (SyntaxError, ValueError):
            return None
    return r.stdout


def port_files(port):
    out = {}
    for top in TOPS:
        for folder, dirs, names in os.walk(port / top):
            rel = Path(folder).relative_to(port).as_posix()
            dirs[:] = [d for d in dirs if d != "__pycache__" and not (rel + "/" + d + "/").startswith(SKIP)]
            for n in names:
                out[rel + "/" + n] = (Path(folder) / n).read_bytes()
    return out


def rows_of(text):
    return [l for l in text.decode("utf-8").splitlines() if l.strip() and not l.startswith("#")]


def merge_map(ours, theirs, kept, final):
    """OpenRAC's table, with your own rows for the files you kept. A kept file without a row of its own gets none: OpenRAC's
    result is for OpenRAC's C, not yours."""
    head = [l for l in theirs.decode("utf-8").splitlines() if l.startswith("#")]
    mine = [l for l in rows_of(ours) if l.split("\t")[1] in kept]
    names = {l.split("\t")[0] for l in mine}      # one row per function: yours, where you have one
    rows = [l for l in rows_of(theirs) if l.split("\t")[1] in final and l.split("\t")[1] not in kept and l.split("\t")[0] not in names]
    return ("\n".join(head + rows + mine) + "\n").encode("utf-8")


def matched_twice(text):
    """Places with C from two different files: (place) -> files."""
    seen = {}
    for l in rows_of(text):
        c = l.split("\t")
        if len(c) > 4 and c[2] == "match":
            for place in c[4].split(","):
                seen.setdefault(place, set()).add(c[1])
    return {p: f for p, f in seen.items() if len(f) > 1}


def bars(port, version):
    p = port / "progress" / ("" if version == "us" else version) / "report.json"
    try:
        m = json.loads(p.read_text("utf-8"))["measures"]
        return m["matched_functions"], m["total_functions"], m["matched_code_percent"]
    except (OSError, ValueError, KeyError):
        return 0, 0, 0.0


def progress(port, *args):
    r = subprocess.run([sys.executable, str(port / "tools" / "progress.py"), *args], cwd=port, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    if "--check" in args:
        out = r.stderr + r.stdout
        if "Traceback" in out:
            raise RuntimeError(out[-1500:])
        return sorted({l.split("(")[1].split(")")[0] for l in out.splitlines() if "no up-to-date row" in l and "(" in l})
    if r.returncode:
        raise RuntimeError("progress.py %s failed:\n%s" % (" ".join(args), (r.stderr or r.stdout)[-1500:]))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=settings_repo(), help="the port folder (default: the one set in the Workbench)")
    ap.add_argument("--clone", help="where OpenRAC's repo is kept (default: rac4-decomp-openrac beside the port folder or the Workbench)")
    ap.add_argument("--preview", action="store_true", help="change nothing in the port folder")
    a = ap.parse_args()
    port = Path(a.repo).resolve()
    clone = Path(a.clone).resolve() if a.clone else home_of("rac4-decomp-openrac", [port.parent]) / "rac4-decomp-openrac"
    if not (port / "tools" / "progress.py").is_file() or not (port / MAPS[0]).is_file():
        sys.exit("%s does not look like the rac4 port folder." % port)
    if port == clone:
        sys.exit("The port folder and the clone must be two different folders.")

    ref = fetch(clone)
    print("Comparing functions ...", flush=True)
    theirs, ours = upstream_files(clone, ref), port_files(port)
    history = past_files(clone, ref)

    write, remove, kept, combined, clash = {}, [], [], [], []
    dropped, skipped = removed_on_purpose(), []
    past = {}
    for p, oid in history:
        if p.startswith(TOGETHER) and oid.strip("0"):
            past.setdefault(p, set()).add(oid)
    added = updated = 0
    for path, (oid, data) in theirs.items():
        if path in MAPS:
            continue
        if path not in ours:
            if path in dropped:
                skipped.append(path)
                continue
            write[path] = data
            added += path.startswith("src/")
            continue
        mine = lf(ours[path])
        if mine == data:
            continue
        if (path, blob_id(mine)) in history:
            write[path] = data
            updated += path.startswith("src/")
        elif path.startswith(TOGETHER):
            both = combine(clone, path, mine, data, past.get(path, ()))
            if both is None:
                clash.append(path)
            elif both != mine:
                write[path] = both
                combined.append(path)
            else:
                kept.append(path)        # yours has all of OpenRAC's changes already
        else:
            kept.append(path)
    for path, data in ours.items():
        if path in theirs or path in MAPS:
            continue
        if path.startswith(("src/", "nonmatching/")) and (path, blob_id(lf(data))) in history:
            remove.append(path)          # OpenRAC renamed it, or it is matched now
        elif path.startswith(("src/", "nonmatching/")):
            kept.append(path)

    final = (set(ours) | set(write)) - set(remove)
    twice = {}
    for m in MAPS:
        merged = merge_map(lf(ours[m]), theirs[m][1], set(kept), final)
        if merged != lf(ours[m]):
            write[m] = merged
        before = matched_twice(theirs[m][1])
        for place, files in matched_twice(merged).items():
            if place not in before:
                twice[place] = files

    print("\nNew functions' C files:      %d" % added)
    print("Updated C files:             %d" % updated)
    print("Outdated files to remove:    %d" % len(remove))
    print("Your own files, kept:        %d" % len(kept))
    for k in kept:
        print("    " + k)
    if skipped:
        print("Removed on purpose, not added again (%s):" % REMOVED.name)
        for k in skipped:
            print("    " + k)
    if combined:
        print("Your tools and headers that got OpenRAC's changes added to yours:")
        for k in combined:
            print("    " + k)
    if clash:
        print("CHECK THESE: you and OpenRAC changed the same lines. Yours was kept, and the updated tools may not work with it:")
        for k in clash:
            print("    " + k)
    if twice:
        print("Your file and an OpenRAC file match the same function (counted once):")
        for files in sorted({tuple(sorted(f)) for f in twice.values()}):
            print("    " + "  =  ".join(files))
    old = {v: bars(port, v) for v in ("us", "pal")}
    if a.preview:
        print("\nPreview only: nothing in %s was changed." % port)
        return

    reports = [p for p in ("progress/report.json", "progress/pal/report.json") if (port / p).is_file()]
    touched = {p: (port / p).read_bytes() for p in reports}
    for p in list(write) + remove:
        if p in ours:
            touched[p] = ours[p]
    if write or remove:
        folder = port / "build" / "openrac-backups"
        folder.mkdir(parents=True, exist_ok=True)
        backup = folder / (datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + ".zip")
        with zipfile.ZipFile(backup, "w", zipfile.ZIP_DEFLATED) as z:
            for p, data in touched.items():
                z.writestr(p, data)
        print("\nBackup: %s" % backup)
    try:
        for p, data in write.items():
            dest = (port / p).resolve()
            if port not in dest.parents:
                raise RuntimeError("refused a path outside the port folder: " + p)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        for p in remove:
            (port / p).unlink()
        print("Updating the progress bars ...", flush=True)
        unscored = {}
        for v in ("us", "pal"):
            progress(port, "--version", v, "--write")
            unscored[v] = progress(port, "--version", v, "--check")
    except BaseException as e:
        for p in write:
            if p not in touched:
                (port / p).unlink(missing_ok=True)
        for p, data in touched.items():
            (port / p).parent.mkdir(parents=True, exist_ok=True)
            (port / p).write_bytes(data)
        sys.exit("\nStopped, and the port folder was put back as it was.\n%s" % (e or type(e).__name__))
    print()
    for v in ("us", "pal"):
        o, n = old[v], bars(port, v)
        print("%-4s functions matched: %d of %d  ->  %d of %d   (code %.2f%% -> %.2f%%)" % (v.upper(), o[0], o[1], n[0], n[1], o[2], n[2]))
    for v, files in unscored.items():
        if files:
            print("\n%s: your C files not counted yet, because they have not been built and compared (Workbench: build, then match map --write):" % v.upper())
            for f in files:
                print("    " + f)
    print("\nDone. The Workbench's Progress tab shows the new bars.")


if __name__ == "__main__":
    main()
