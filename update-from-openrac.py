#!/usr/bin/env python3
"""Add the functions of OpenRAC/rac4-decomp that the port folder does not have yet, and update its progress bars.

    python update-from-openrac.py              # download, compare, add, remove the download
    python update-from-openrac.py --preview    # only say what would be added

It only adds. OpenRAC's current version is downloaded fresh into a temporary folder every time, compared with the port folder,
and deleted at the end, also when something fails. None of your C files is replaced, renamed or removed, and neither are your
function lists. A function counts as yours when a file of yours matches its place on the disc, whatever the file is called.

A new function may need a header of OpenRAC's. A new header is added. One that you have is only touched when OpenRAC's has every
line of yours and more; otherwise yours stays and the function is listed as waiting. Files named in removed-on-purpose.txt
(beside this script) are not added. The few files that do change are saved first in <port>\\build\\openrac-backups, and if
a step fails or a total would go down, the port folder is put back as it was.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from places import port_folder

URL = "https://git.openrac.dev/OpenRAC/rac4-decomp.git"
TOPS = ("src", "include", "config/us/map.tsv", "config/pal/map.tsv", "tools/cc.sh")
MAPS = {"us": "config/us/map.tsv", "pal": "config/pal/map.tsv"}
REPORTS = {"us": "progress/report.json", "pal": "progress/pal/report.json"}
REMOVED = Path(__file__).resolve().parent / "removed-on-purpose.txt"
INCLUDE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.M)
MARKER = re.compile(r"@[a-z][a-z0-9-]*")


def settings_repo():
    try:
        p = Path(os.environ["APPDATA"]) / "rac4-workbench" / "settings.json"
        return os.path.expandvars(json.loads(p.read_text("utf-8-sig"))["repo"])   # %USERPROFILE%\...
    except (KeyError, OSError, ValueError):
        return str(port_folder())


def lf(b):
    return b if b"\0" in b else b.replace(b"\r\n", b"\n")


def git(*args, data=None):
    r = subprocess.run(["git", *args], input=data, capture_output=True, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if r.returncode:
        raise RuntimeError("git %s failed: %s" % (args[0], r.stderr.decode("utf-8", "replace").strip()[-600:]))
    return r.stdout


def remove_download(folder):
    """Delete the temporary folder. git marks its files read-only, which Windows does not delete as they are."""
    def again(func, path, _error):
        os.chmod(path, stat.S_IWRITE)
        func(path)
    for _ in range(5):
        try:
            shutil.rmtree(folder, onerror=again)
            print("Removed the downloaded OpenRAC files.")
            return
        except OSError:
            time.sleep(1)                      # a virus scanner may still hold a file
    print("Could not remove the download; it can be deleted by hand: %s" % folder)


def download(folder):
    """{path: bytes} of OpenRAC's newest version, and its commit."""
    clone = str(Path(folder) / "openrac.git")
    git("clone", "--quiet", "--bare", "--depth", "1", URL, clone)
    commit = git("-C", clone, "log", "-1", "--format=%h, %cd, %s", "--date=format:%Y-%m-%d %H:%M").decode("utf-8", "replace").strip()
    ids = {}
    for rec in git("-C", clone, "ls-tree", "-r", "-z", "HEAD", "--", *TOPS).split(b"\0"):
        if rec:
            meta, path = rec.split(b"\t", 1)
            mode, kind, oid = meta.decode().split()
            if kind == "blob" and mode != "120000":
                ids[path.decode("utf-8")] = oid
    want = sorted(set(ids.values()))
    raw, blobs, at = git("-C", clone, "cat-file", "--batch", data=("\n".join(want) + "\n").encode()), {}, 0
    for _ in want:
        end = raw.index(b"\n", at)
        oid, _kind, size = raw[at:end].decode().split()
        blobs[oid] = raw[end + 1:end + 1 + int(size)]
        at = end + 2 + int(size)
    return {p: lf(blobs[o]) for p, o in ids.items()}, commit


def port_files(port):
    out = {}
    for top in ("src", "include"):
        for folder, _dirs, names in os.walk(port / top):
            rel = Path(folder).relative_to(port).as_posix()
            for n in names:
                out[rel + "/" + n] = lf((Path(folder) / n).read_bytes())
    for p in (*MAPS.values(), "tools/cc.sh"):
        out[p] = lf((port / p).read_bytes())
    return out


def removed_on_purpose():
    lines = REMOVED.read_text("utf-8-sig").splitlines() if REMOVED.is_file() else []
    return {l.strip().replace("\\", "/") for l in lines if l.strip() and not l.strip().startswith("#")}


def rows_of(text):
    return [l.split("\t") for l in text.decode("utf-8").splitlines() if l.strip() and not l.startswith("#")]


def places(row):
    """[(program and section, start, end)] of a matched row."""
    out = []
    if len(row) > 4 and row[2] == "match":
        for p in row[4].split(","):
            program, section, address, size = p.split(":")
            out.append((program + ":" + section, int(address, 16), int(address, 16) + int(size)))
    return out


class Covered:
    """The bytes of the disc that files of the port folder match."""

    def __init__(self, rows):
        self.at = {}
        for r in rows:
            self.add(r)

    def add(self, row):
        for where, start, end in places(row):
            for block in range(start >> 12, (end - 1 >> 12) + 1):
                self.at.setdefault((where, block), []).append((start, end))

    def has(self, place):
        where, start, end = place
        return any(a < end and start < b for block in range(start >> 12, (end - 1 >> 12) + 1)
                   for a, b in self.at.get((where, block), ()))


def only_adds(mine, new):
    """True when NEW has every line of MINE, in the same order: taking it loses nothing."""
    rest = iter(new.splitlines())
    return all(any(line == other for other in rest) for line in mine.splitlines())


def needed(path, theirs):
    """The files of OpenRAC's include/ that a C file uses, through other headers too."""
    seen, todo = set(), [path]
    while todo:
        for name in INCLUDE.findall(theirs[todo.pop()].decode("utf-8", "replace")):
            p = "include/" + name
            if p in theirs and p not in seen:
                seen.add(p)
                todo.append(p)
    return seen


def markers(data):
    """The compiler markers (@ee29, @stackargs ...) of a file's cflags line."""
    head = "\n".join(data.decode("utf-8", "replace").split("\n")[:3])
    m = re.search(r"/\* cflags: (.*?) \*/", head)
    return set(MARKER.findall(m[1])) if m else set()


def add_rows(ours, theirs, new_files):
    """Your table with OpenRAC's rows for the added files. A function's row as a near miss gives way to its match; every
    other line of yours stays as it is."""
    rows = {r[0]: "\t".join(r) for r in rows_of(theirs) if r[1] in new_files}
    out = []
    for line in ours.decode("utf-8").splitlines():
        name = line.split("\t")[0]
        out.append(rows.pop(name) if name in rows and not line.startswith("#") else line)
    return ("\n".join(out + list(rows.values())) + "\n").encode("utf-8")


def compare(ours, theirs, dropped):
    """What to add: ({path: data}, [waiting: (path, reason)], [names skipped on purpose], {path: matched functions})."""
    our_rows = {v: rows_of(ours[p]) for v, p in MAPS.items()}
    their_rows = {v: rows_of(theirs[p]) for v, p in MAPS.items()}
    covered = {v: Covered(r) for v, r in our_rows.items()}
    # the C symbols of your own files: a second definition would not link
    symbols = {r[0]: r[1] for rs in our_rows.values() for r in rs if r[1].startswith("src/") and r[1] in ours}
    by_file = {}
    for v, rs in their_rows.items():
        for r in rs:
            if r[1].startswith("src/") and r[1] in theirs and r[1] not in ours:
                by_file.setdefault(r[1], []).append((v, r))
    write, waiting, skipped, functions = {}, [], [], {}
    have = {m for m in MARKER.findall(ours["tools/cc.sh"].decode("utf-8", "replace"))}
    for path, rs in sorted(by_file.items()):
        found = [(v, r, p) for v, r in rs for p in places(r)]
        fresh = [(v, r) for v, r, p in found if not covered[v].has(p)]
        if not fresh:
            continue                               # nothing matched in it, or you match all of it
        if path in dropped:
            skipped.append(path)
            continue
        if len(fresh) != len(found):
            waiting.append((path, "part of it is matched by a file of yours"))
            continue
        same = sorted({symbols[r[0]] for _, r in rs if r[0] in symbols})
        if same:
            waiting.append((path, "you have your own C for it: " + ", ".join(same)))
            continue
        missing = markers(theirs[path]) - have
        if missing:
            waiting.append((path, "your tools/cc.sh does not know " + ", ".join(sorted(missing))))
            continue
        headers, held = {}, []
        for h in needed(path, theirs):
            mine = write.get(h, ours.get(h))
            if mine == theirs[h]:
                continue
            if mine is None or only_adds(mine, theirs[h]):
                headers[h] = theirs[h]
            else:
                held.append(h)
        if held:
            waiting.append((path, "needs OpenRAC's version of " + ", ".join(sorted(held)) + ", and yours has changes of its own"))
            continue
        write.update(headers)
        write[path] = theirs[path]
        functions[path] = sorted({r[0] for _, r in fresh})
        for v, r in rs:
            covered[v].add(r)
    return write, waiting, skipped, functions


def bars(port, version):
    try:
        m = json.loads((port / REPORTS[version]).read_text("utf-8"))["measures"]
        return int(m["matched_functions"]), int(m["total_functions"]), int(m["matched_code"]), float(m["matched_code_percent"])
    except (OSError, ValueError, KeyError):
        return 0, 0, 0, 0.0


def progress(port, version):
    """Rewrite one report and check it; returns the check's complaints. The Workbench may be reading the file at that moment,
    so try a few times."""
    for left in (3, 2, 1, 0):
        r = subprocess.run([sys.executable, str(port / "tools" / "progress.py"), "--version", version, "--write", "--check"], cwd=port,
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"})
        if not r.returncode:
            return ""
        if "OSError" not in r.stderr and "PermissionError" not in r.stderr:
            break
        if left:
            time.sleep(1)
    found = [l for l in (r.stdout + "\n" + r.stderr).splitlines() if l.startswith("error:")]
    if not found or "Traceback" in r.stderr:
        raise RuntimeError("progress.py failed for %s:\n%s" % (version.upper(), (r.stderr or r.stdout)[-1500:]))
    return "\n".join(found)


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=settings_repo(), help="the port folder (default: the one set in the Workbench)")
    ap.add_argument("--preview", action="store_true", help="change nothing in the port folder")
    a = ap.parse_args()
    port = Path(a.repo).resolve()
    if not (port / "tools" / "progress.py").is_file() or not all((port / m).is_file() for m in MAPS.values()):
        sys.exit("%s does not look like the rac4 port folder." % port)

    folder = tempfile.mkdtemp(prefix="openrac-fetch-")
    try:
        print("Downloading OpenRAC's newest version ...", flush=True)
        theirs, commit = download(folder)
    except RuntimeError as e:
        sys.exit("The download failed; nothing was changed.\n%s" % e)
    finally:
        remove_download(folder)
    print("OpenRAC is at %s" % commit)
    print("Comparing with your build ...", flush=True)
    ours = port_files(port)
    write, waiting, skipped, functions = compare(ours, theirs, removed_on_purpose())

    names = sorted({n for ns in functions.values() for n in ns})
    print("\nFunctions you do not have:   %d, in %d files" % (len(names), len(functions)))
    for path, ns in functions.items():
        print("    %s   %s" % (path, ", ".join(ns)))
    headers = [p for p in write if p.startswith("include/")]
    if headers:
        print("Headers they need:")
        for h in headers:
            print("    %s (%s)" % (h, "lines added, yours all kept" if h in ours else "new"))
    if waiting:
        print("Not added, look at these by hand:")
        for path, why in waiting:
            print("    %s: %s" % (path, why))
    if skipped:
        print("Left out on purpose (%s): %d" % (REMOVED.name, len(skipped)))
    if a.preview:
        print("\nPreview only: nothing in %s was changed." % port)
        return
    if not functions:
        print("\nYou have everything already. Nothing was changed.")
        return

    old = {v: bars(port, v) for v in MAPS}
    can_change = {*MAPS.values(), *REPORTS.values(), *headers}
    saved = {p: (port / p).read_bytes() for p in can_change if (port / p).is_file()}
    backup = port / "build" / "openrac-backups" / (datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + ".zip")
    backup.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(backup, "w", zipfile.ZIP_DEFLATED) as z:
        for p, data in saved.items():
            z.writestr(p, data)
    print("\nBackup of the files that change: %s" % backup)

    def back():
        for p in write:
            if p not in saved:
                (port / p).unlink(missing_ok=True)
        for p, data in saved.items():
            put(port / p, data)

    try:
        while True:
            for m in MAPS.values():
                write[m] = add_rows(ours[m], theirs[m], set(functions))
            for p, data in write.items():
                if port not in (port / p).resolve().parents:
                    raise RuntimeError("refused a path outside the port folder: " + p)
                put(port / p, data)
            print("Updating the progress bars ...", flush=True)
            with ThreadPoolExecutor(len(MAPS)) as pool:
                errors = "\n".join(e for e in pool.map(lambda v: progress(port, v), MAPS) if e)
            if not errors:
                break
            # leave out the files that the port folder's own tools cannot count, and try again with the others
            named = set(re.findall(r"\bfunc_\w+", errors))
            bad = [p for p, ns in functions.items() if named & set(ns)]
            if not bad or len(bad) == len(functions):
                raise RuntimeError("the recount found a problem:\n" + errors[:1500])
            back()
            print("Not added, your version of the tools cannot count them yet: " + ", ".join(bad))
            for p in bad:
                del write[p], functions[p]
        for v in MAPS:
            new = bars(port, v)
            if new[0] < old[v][0] or new[2] < old[v][2]:
                raise RuntimeError("the %s total would go down (%d -> %d functions)" % (v.upper(), old[v][0], new[0]))
    except BaseException as e:
        back()
        sys.exit("\nStopped, and the port folder was put back as it was.\n%s" % (e or type(e).__name__))
    print()
    for v in MAPS:
        o, n = old[v], bars(port, v)
        print("%-4s functions matched: %d of %d  ->  %d of %d   (code %.2f%% -> %.2f%%)" % (v.upper(), o[0], o[1], n[0], n[1], o[3], n[3]))
    print("\nDone. The Progress tab shows the new bars. Build before playing: the added C is not compiled yet.")


if __name__ == "__main__":
    main()
