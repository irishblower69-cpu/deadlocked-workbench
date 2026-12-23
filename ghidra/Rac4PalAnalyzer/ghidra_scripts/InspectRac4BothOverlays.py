# Audits the functions Ghidra missed ("ours only" in the Workbench's Found tab) in the open Ratchet:
# Deadlocked program: extent, callers, what Ghidra has in the span, and the decompiled C. Works on the
# retail ELFs (baserom) and the compiled ones (build); run it on both and compare the two reports.
# Needs Ghidra started with support\pyghidraRun.bat. Run the analysis and FindRac4OverlayFuncs first.
# @category RatchetDeadlocked
# @menupath Tools.RatchetDeadlocked.Audit Both Overlays
# @runtime PyGhidra

import hashlib
import json
import os
import re

from ghidra.app.cmd.function import CreateFunctionCmd
from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.address import AddressSet
from ghidra.program.model.symbol import SourceType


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


# The list: None reads the Workbench's own check\found.tsv for the open program's disc. Or a path to
# another found.tsv, or to a text file with lines "<overlay> <address> <size> B <name> ours only".
REPORT_FILE = None
SWEEP_DIR = workbench().get("sweep_dir") or os.path.join(os.path.expanduser("~"), "rac4_iso", "func_inventory")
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

# Used when there is no list for the program: network code, at the same place in every program.
TARGET_FUNCS = [(None, a, z, "func_%08X" % a) for a, z in (
    (0x01EAB878, 492), (0x01EC3580, 292), (0x01EC39F0, 440), (0x01EC3BA8, 424), (0x01EC3D50, 68),
    (0x01EC5D90, 632), (0x01EC6008, 324), (0x01EC6588, 196), (0x01EC6F00, 108), (0x01EC8930, 372))]


def identify(program):
    """(role, disc, key): the key is main, frontbin or the level's two digits.

    A name ending in .elf says nothing, the retail programs are ELFs too: go by the folder.
    """
    path = str(program.getExecutablePath() or "").replace("\\", "/").lower()
    name = path.rsplit("/", 1)[-1] or str(program.getName()).lower()
    role = "COMPILED_BUILD" if "/build/" in path else "RETAIL" if "/baserom/" in path else "UNKNOWN"
    disc = "pal" if "/pal/" in path else "us"
    level = re.match(r"(?:level_)?(\d\d)", name)
    return role, disc, level.group(1) if level else name.rsplit(".", 1)[0]


def key_of(overlay):
    return overlay[:2] if overlay[:2].isdigit() else overlay


def load_targets(disc, key):
    path = REPORT_FILE or os.path.join(SWEEP_DIR, disc, "check", "found.tsv")
    out = []
    if os.path.exists(path):
        line_of = re.compile(r"^(\S+)\s+([0-9A-Fa-f]{8})\s+(\d+)\s+B\s+(\S+)\s+ours only")
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                cells = line.rstrip("\n").split("\t")
                if len(cells) >= 5 and cells[0] == "missed":
                    row = (cells[1], int(cells[2], 16), int(cells[3]), cells[4])
                else:
                    m = line_of.match(line.strip())
                    if not m:
                        continue
                    row = (m.group(1), int(m.group(2), 16), int(m.group(3)), m.group(4))
                if key_of(row[0]) == key:
                    out.append(row)
    return (out, path) if out else (TARGET_FUNCS, "the built-in list (no entries for this program in %s)" % path)


def main():
    role, disc, key = identify(currentProgram)
    targets, source = load_targets(disc, key)
    memory, listing = currentProgram.getMemory(), currentProgram.getListing()
    functions, bookmarks = currentProgram.getFunctionManager(), currentProgram.getBookmarkManager()
    references = currentProgram.getReferenceManager()
    space = currentProgram.getAddressFactory().getDefaultAddressSpace()
    decompiler = DecompInterface()
    decompiler.openProgram(currentProgram)
    category = "RAC4_OURS_ONLY_BUILD" if role == "COMPILED_BUILD" else "RAC4_OURS_ONLY_RETAIL_SPAN"

    lines = ["=== RAC4 OVERLAY AUDIT (%s, %s, %s) ===" % (role, disc, key),
             "Program: %s (%s)" % (currentProgram.getName(), currentProgram.getExecutablePath()),
             "List: %s" % source,
             "'No callers found' means no direct call: the function may be reached through a table.", ""]
    done = unmapped = uncalled = 0
    for overlay, value, size, name in targets:
        monitor.checkCancelled()
        start = space.getAddress(value)
        span = AddressSet(start, space.getAddress(value + size - 1))
        lines.append("-" * 60)
        if not memory.contains(span):
            unmapped += 1
            lines.append("[UNMAPPED] %08X %s" % (value, name))
            continue
        here = ["%s @ %s (%d B)" % (f.getName(), f.getEntryPoint(), f.getBody().getNumAddresses())
                for f in functions.getFunctionsOverlapping(span)]
        function = functions.getFunctionAt(start)
        if function is None:
            if listing.getInstructionAt(start) is None:
                disassemble(start)
            CreateFunctionCmd(name, start, span, SourceType.IMPORTED).applyTo(currentProgram)
            function = functions.getFunctionAt(start)
        bookmarks.setBookmark(start, "Info", category, "%s (%d B)" % (name, size))
        raw = bytes(b & 0xFF for b in getBytes(start, size))
        callers = []
        for ref in references.getReferencesTo(start):
            if ref.getReferenceType().isCall():
                caller = functions.getFunctionContaining(ref.getFromAddress())
                callers.append("%s @ %s" % (caller.getName() if caller else "?", ref.getFromAddress()))
        uncalled += not callers
        lines += ["%08X  %s  %d B  sha1 %s" % (value, name, size, hashlib.sha1(raw).hexdigest()[:16]),
                  "In the span before this script: %s" % (", ".join(here) or "no function"),
                  "Callers (%d): %s" % (len(callers), ", ".join(callers) or "no callers found")]
        if function is None:
            lines.append("// could not create the function here")
        else:
            result = decompiler.decompileFunction(function, 30, monitor)
            good = result is not None and result.decompileCompleted()
            lines.append(str(result.getDecompiledFunction().getC()) if good else "// decompilation failed")
        done += 1
    decompiler.dispose()

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    report = os.path.join(OUTPUT_DIR, "%s_%s_%s_audit.txt" % (role, disc, key))
    with open(report, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    println("%d audited, %d not in this program, %d without a direct caller -> %s" % (done, unmapped, uncalled, report))


main()
