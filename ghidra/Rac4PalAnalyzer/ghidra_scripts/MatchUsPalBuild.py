# Matches the functions of the open Ratchet: Deadlocked program with other programs by their code,
# not their address: US with PAL, or retail with your compiled build. Run it on each program: every run
# writes the program's fingerprints and compares them with all those already there.
# Needs Ghidra started with support\pyghidraRun.bat. Run FindRac4OverlayFuncs first.
# "same" means equal with the address fields blanked: a changed constant or structure offset can
# hide in that, so each match also has the number of raw words that differ.
# @category RatchetDeadlocked
# @menupath Tools.RatchetDeadlocked.Match US PAL Build Functions
# @runtime PyGhidra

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
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(REPO)), "rac4_overlay_audit")
SWEEP_DIR = workbench().get("sweep_dir") or os.path.join(os.path.expanduser("~"), "rac4_iso", "func_inventory")

# add/logic/load/store opcodes whose immediate can be the low half of an address (as tools/retail.py)
LOW_HALF = {0x08, 0x09, 0x0C, 0x0D, 0x0A, 0x0B, 0x20, 0x21, 0x23, 0x24, 0x25, 0x28,
            0x29, 0x2B, 0x31, 0x39, 0x37, 0x3F, 0x1E, 0x1F, 0x35, 0x3D, 0x27, 0x2F}


def identify(program):
    """(role, disc, key). The US and PAL programs have the same file names: go by the folder."""
    path = str(program.getExecutablePath() or "").replace("\\", "/").lower()
    name = path.rsplit("/", 1)[-1] or str(program.getName()).lower()
    role = "COMPILED_BUILD" if "/build/" in path else "RETAIL" if "/baserom/" in path else "UNKNOWN"
    disc = "pal" if "/pal/" in path or "sces" in name else "us"
    level = re.match(r"(?:level_)?(\d\d)", name)
    main = name.startswith(("sces", "scus", "main"))
    return role, disc, level.group(1) if level else "main" if main else name.rsplit(".", 1)[0]


def blank(word):
    """The instruction without its address field; branches stay, they are relative."""
    op = word >> 26
    if op in (2, 3):
        return op << 26
    if op == 0x0F or op in LOW_HALF and word >> 21 & 31 != 29:      # lui; not on the stack pointer
        return word & 0xFFFF0000
    return word


def fingerprint(function):
    first = function.getBody().getRangeContaining(function.getEntryPoint())
    size = int(first.getMaxAddress().subtract(function.getEntryPoint())) + 1
    raw = bytes(b & 0xFF for b in getBytes(function.getEntryPoint(), size // 4 * 4))
    words = [w for (w,) in struct.iter_unpack("<I", raw)]
    while words and not words[-1]:
        words.pop()
    if len(words) < 2:
        return None
    code = struct.pack("<%dI" % len(words), *map(blank, words))
    return hashlib.sha256(code).hexdigest()[:16], words


def missed(disc, key):
    path = os.path.join(SWEEP_DIR, disc, "check", "found.tsv")
    if not os.path.exists(path):
        return set()
    with open(path, encoding="utf-8") as f:
        rows = [line.split("\t") for line in f]
    return {int(r[2], 16) for r in rows if r[0] == "missed" and (r[1][:2] if r[1][:2].isdigit() else r[1]) == key}


def main():
    role, disc, key = identify(currentProgram)
    tag = "%s_%s_%s" % (role, disc, key)
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    mine, functions = {}, currentProgram.getFunctionManager().getFunctions(True)
    while functions.hasNext():
        monitor.checkCancelled()
        f = functions.next()
        if f.isExternal():
            continue
        found = fingerprint(f)
        if found:
            mine.setdefault(found[0], []).append([str(f.getName()), int(f.getEntryPoint().getOffset()), found[1]])
    with open(os.path.join(OUTPUT_DIR, "fp_%s.json" % tag), "w", encoding="utf-8") as out:
        json.dump(mine, out)
    println("%s: %d functions, %d different" % (tag, sum(map(len, mine.values())), len(mine)))

    ours_only = missed(disc, key)
    for file in sorted(os.listdir(OUTPUT_DIR)):
        # the same program part only: main with main, a level with that level
        if not (file.startswith("fp_") and file.endswith("_%s.json" % key)) or file == "fp_%s.json" % tag:
            continue
        with open(os.path.join(OUTPUT_DIR, file), encoding="utf-8") as f:
            other = json.load(f)
        rows, unique, resolved = [], 0, 0
        for digest, entries in mine.items():
            there = other.get(digest, [])
            for name, address, words in entries:
                if not there:
                    kind, where = "none", ""
                elif len(there) == 1 == len(entries):
                    kind = "same"
                    where = "%08X %s, %d words differ" % (there[0][1], there[0][0], sum(a != b for a, b in zip(words, there[0][2])))
                    unique += 1
                else:
                    kind = "ambiguous"
                    where = "%d with this code: %s" % (len(there), " ".join("%08X" % t[1] for t in there[:8]))
                listed = address in ours_only
                resolved += listed and kind != "none"
                rows.append("%08X\t%s\t%d\t%s\t%s\t%s" % (address, name, 4 * len(words), "ours only" if listed else "", kind, where))
        report = os.path.join(OUTPUT_DIR, "match_%s__%s.tsv" % (tag, file[3:-5]))
        with open(report, "w", encoding="utf-8") as out:
            out.write("address\tname\tsize\tlist\tmatch\twhere\n" + "\n".join(sorted(rows)) + "\n")
        println("%s with %s: %d matched one to one, %d ambiguous, %d without a match; %d of %d 'ours only' have one -> %s" % (
            tag, file[3:-5], unique, sum("\tambiguous\t" in r for r in rows), sum("\tnone\t" in r for r in rows),
            resolved, len(ours_only), report))


main()
