# Checks the functions of the open Ratchet: Deadlocked program (US, PAL or your build) against our own
# catalogue, and writes them as JSON with the layout of the Workbench's cross_match_cli.py.
# found: our catalogue has it; new: it has not, and the code passes; rejected: no return or tail jump at
# the end and no caller, or it lies inside one of ours that nothing contradicts; review: it contradicts
# our catalogue, but code calls it. Needs Ghidra started with support\pyghidraRun.bat.
# @category RatchetDeadlocked
# @menupath Tools.RatchetDeadlocked.Export Progress Catalog JSON
# @runtime PyGhidra

import bisect
import hashlib
import json
import os
import re
import struct


def workbench():
    """The Workbench's settings: they hold where this PC keeps the project and the tables."""
    try:
        with open(os.path.join(os.environ["APPDATA"], "rac4-workbench", "settings.json"), encoding="utf-8-sig") as f:
            saved = json.load(f)
    except (KeyError, OSError, ValueError):
        return {}
    # its folders are written as pointers: %USERPROFILE%\\Desktop\\..., or %REPO% for the port's own folder
    def folder(path):
        for name in ("LOCALAPPDATA", "APPDATA", "USERPROFILE", "ProgramFiles"):
            path = path.replace("%" + name + "%", os.environ.get(name, ""))
        return path
    repo = folder(saved.get("repo") or "")
    return {k: folder((saved.get(k) or "").replace("%REPO%", repo)) for k in ("repo", "sweep_dir")}


def port_folder():
    """The port: the one set in the Workbench, else searched for by what is in it, whatever its folder is called."""
    def is_port(d):
        return all(os.path.isfile(os.path.join(d, *f)) for f in (("config", "us", "levels.tsv"), ("tools", "progress.py")))
    saved = workbench().get("repo") or ""
    home = os.path.expanduser("~")
    near = [saved, os.path.dirname(saved), os.path.join(home, "Desktop"), os.path.join(home, "OneDrive", "Desktop"), home]
    here = os.path.dirname(os.path.abspath(globals().get("__file__") or saved or home))
    while os.path.dirname(here) != here:
        near.append(here)
        here = os.path.dirname(here)
    for d in filter(os.path.isdir, near):
        if is_port(d):
            return d
        for name in sorted(os.listdir(d)) if os.access(d, os.R_OK) else ():
            if is_port(os.path.join(d, name)):
                return os.path.join(d, name)
    return saved or os.getcwd()


REPO = port_folder()
OUTPUT_DIR = os.path.join(workbench().get("sweep_dir") or os.path.join(os.path.expanduser("~"), "rac4_iso", "func_inventory"), "ghidra_json")

# add/logic/load/store opcodes whose immediate can be the low half of an address (as tools/retail.py)
LOW_HALF = {0x08, 0x09, 0x0C, 0x0D, 0x0A, 0x0B, 0x20, 0x21, 0x23, 0x24, 0x25, 0x28,
            0x29, 0x2B, 0x31, 0x39, 0x37, 0x3F, 0x1E, 0x1F, 0x35, 0x3D, 0x27, 0x2F}


def identify(program):
    """(US, PAL or BUILD; us or pal; main, frontbin or the level's two digits), from the ELF's folder."""
    path = str(program.getExecutablePath() or "").replace("\\", "/").lower()
    name = path.rsplit("/", 1)[-1] or str(program.getName()).lower()
    version = "pal" if "/pal/" in path or "sces" in name else "us"
    level = re.match(r"(?:level_)?(\d\d)", name)
    key = level.group(1) if level else "frontbin" if name.startswith("frontbin") else "main"
    return "BUILD" if "/build/" in path else version.upper(), version, key


def catalogue(version, key):
    """{address: (size, name)}: this program's, and the network code every program has."""
    out = {}
    with open(os.path.join(REPO, "config", version, "inventory.tsv"), encoding="utf-8") as f:
        for line in f:
            r = line.rstrip("\n").split("\t")
            if line[0] != "#" and (r[0] == key or r[1] == "net.text"):
                out[int(r[2], 16)] = (int(r[3]), "func_" + r[2])
    with open(os.path.join(REPO, "config", version, "functions.tsv"), encoding="utf-8") as f:
        for line in f:
            r = line.rstrip("\n").split("\t")
            if line[0] != "#":
                for place in r[6].split(","):
                    if place[:2] == key:
                        out[int(place[3:], 16)] = (int(r[2]), r[0])
    return out


def blank(word):
    op = word >> 26
    if op in (2, 3):
        return op << 26
    if op == 0x0F or op in LOW_HALF and word >> 21 & 31 != 29:
        return word & 0xFFFF0000
    return word


def main():
    disc, version, key = identify(currentProgram)
    ours = catalogue(version, key)
    starts = sorted(ours)
    references = currentProgram.getReferenceManager()
    found, new, rejected, functions = 0, [], [], []
    review = 0
    it = currentProgram.getFunctionManager().getFunctions(True)
    while it.hasNext():
        monitor.checkCancelled()
        f = it.next()
        entry = f.getEntryPoint()
        if f.isExternal() or not entry.getAddressSpace().isMemorySpace():
            continue
        address = int(entry.getOffset())
        last = f.getBody().getRangeContaining(entry).getMaxAddress()
        raw = bytes(b & 0xFF for b in getBytes(entry, (int(last.subtract(entry)) + 1) // 4 * 4))
        words = list(struct.unpack("<%dI" % (len(raw) // 4), raw))
        while words and not words[-1]:
            words.pop()
        row = {"addr": "0x%08X" % address, "name": str(f.getName()), "size": len(raw)}
        if address in ours:
            found += 1
        else:
            called = any(r.getReferenceType().isCall() for r in references.getReferencesTo(entry))
            returns = any(w == 0x03E00008 or w >> 26 == 2 for w in words[-2:])
            i = bisect.bisect(starts, address) - 1
            inside = i >= 0 and address < starts[i] + ours[starts[i]][0]
            why = "too small" if len(words) < 2 else \
                "outside the game's code" if i < 0 or address > starts[-1] else \
                "starts inside " + ours[starts[i]][1] if inside else \
                "runs into " + ours[starts[i + 1]][1] if i + 1 < len(starts) and address + len(raw) > starts[i + 1] else \
                "no return at the end and no caller" if not returns and not called else ""
            if why:
                review += called
                rejected.append(dict(row, reason=("called, but " if called else "") + why))
                continue
        code = struct.pack("<%dI" % len(words), *map(blank, words))
        row["hash"] = hashlib.sha256(code).hexdigest()[:16]
        functions.append(row)
        if address not in ours:
            new.append(row)
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    out = os.path.join(OUTPUT_DIR, "%s_%s.json" % (disc.lower(), key))
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"discs": {disc: {"found": found, "new": len(new), "review": review, "rejected": len(rejected) - review,
                                    "new_functions": new, "rejected_functions": rejected, "all_functions": functions}},
                   "cross_matches": []}, f)
    println("[%s %s] found=%d of %d | new=%d | review=%d | rejected=%d -> %s" % (
        disc, key, found, len(ours), len(new), review, len(rejected) - review, out))


main()
