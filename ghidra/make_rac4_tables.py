#!/usr/bin/env python3
"""Make the function tables that FindRac4OverlayFuncs.java (Rac4PalAnalyzer) reads in Ghidra.

  python make_rac4_tables.py --repo DIR [--scanner symboldb.jar]

One Rac4PalAnalyzer/data/rac4/<md5 of the ELF>.tsv.gz per program of each disc in
baserom/: address, size, name, Sony library. The functions are our catalogue's.
With --scanner, the names of Sony's SDK functions are found first with
sce-symbol-scanner (https://github.com/LostTemplarRH/sce-symbol-scanner) and kept in
sony_names_<version>.tsv; one counts only where a function of ours starts, has the
same size, and the scanner gives one name.
"""
import argparse
import gzip
import hashlib
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from elftools.elf.elffile import ELFFile

import check_found

HERE = Path(__file__).resolve().parent
OUT = HERE / "Rac4PalAnalyzer" / "data" / "rac4"
SECTIONS = ("core.text", "net.text", ".text")


def one_section_elf(address: int, code: bytes) -> bytes:
    """The scanner reads only the first section of an ELF, and past its end: give it one, padded."""
    code += bytes(1 << 18)
    names, start = b"\0.text\0.shstrtab\0", 0x100
    table = (start + len(code) + len(names) + 3) & ~3
    out = bytearray(table + 80)
    out[:52] = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\1\1\1" + bytes(9), 2, 8, 1, address, 0, table,
                           0x20924001, 52, 32, 0, 40, 2, 1)
    out[start:start + len(code)] = code
    out[start + len(code):start + len(code) + len(names)] = names
    out[table:] = struct.pack("<20I", 1, 1, 6, address, start, len(code), 0, 0, 4, 0,
                              7, 3, 0, 0, start + len(code), len(names), 0, 0, 1, 0)
    return bytes(out)


def scan(jar: str, repo: Path, version: str, ours: dict) -> list:
    code, seen = check_found.code_sections(repo / "baserom" / version / "main.elf"), defaultdict(set)
    with tempfile.TemporaryDirectory() as d:
        elf, csv = Path(d) / "one.elf", Path(d) / "one.csv"
        for section in SECTIONS:
            elf.write_bytes(one_section_elf(*code[section]))
            subprocess.run(["java", "-Xmx3g", "-jar", jar, "scan", "-o", str(csv), str(elf)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for line in csv.read_text().splitlines():
                address, name, size, library = line.split(",")[:4]
                seen[int(address, 16)].add((name, int(size), library))
            csv.unlink()
    rows = []
    for address, hits in sorted(seen.items()):
        mine = ours["main"].get(address)
        if mine and len({h[0] for h in hits}) == 1 and any(h[1] <= mine[0] < h[1] + check_found.PADDING for h in hits):
            rows.append((f"{address:08X}", mine[0], *sorted(hits)[0][::2]))
    return rows


def library_names(repo: Path) -> dict:
    """The repo's own names of library functions (US addresses). They are proven by matching, so they win."""
    out = {}
    for name in ("libgcc.tsv", "libm.tsv", "libc.tsv"):
        for row in check_found.table(repo / "config" / name):
            try:
                out[int(row[2], 16)] = (row[1], name[:-4])
            except (IndexError, ValueError):
                continue
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--repo", required=True)
    p.add_argument("--scanner")
    args = p.parse_args()
    repo = Path(args.repo)
    OUT.mkdir(parents=True, exist_ok=True)
    proven, sony_us = library_names(repo), {}
    for version in ("us", "pal"):
        ours, disc, kept = check_found.catalogue(repo, version), repo / "baserom" / version, HERE / f"sony_names_{version}.tsv"
        if args.scanner:
            check_found.replace(kept, scan(args.scanner, repo, version, ours))
        sony = {int(a, 16): (n, lib) for a, _z, n, lib in check_found.table(kept)} if kept.is_file() else {}
        wrong = {sony_us[a][0] for a in proven if a in sony_us and sony_us[a][0] != proven[a][0]} if version != "us" else set()
        sony = {a: n for a, n in sony.items() if n[0] not in wrong}     # the same mix-up on the other disc
        if version == "us":
            sony_us = dict(sony)
            sony.update((a, n) for a, n in proven.items() if a in ours["main"])
        network = {a: f for a, f in ours["main"].items() if f[3] == "net.text"}
        network_code = check_found.code_sections(disc / "main.elf")["net.text"]
        done = 0
        for elf in (disc / "main.elf", disc / "frontbin.elf", *sorted((disc / "levels").glob("*.elf"))):
            out = OUT / (hashlib.md5(elf.read_bytes()).hexdigest() + ".tsv.gz")
            key = elf.stem if elf.parent == disc else elf.stem[:2]
            if key not in ours:     # a byte-identical copy of a level that has its table
                continue
            mine = dict(ours[key])
            named = set(mine) if key == "main" else set()
            if key != "main" and check_found.code_sections(elf).get("net.text") == network_code:
                mine.update(network)
                named = set(network)
            lines = [f"# {version} {elf.stem}"]
            for address, (size, name, remnant, _section) in sorted(mine.items()):
                if not remnant:
                    name, library = sony.get(address, (name, "")) if address in named else (name, "")
                    lines.append(f"{address:08X}\t{size}\t{name}\t{library}")
            out.write_bytes(gzip.compress(("\n".join(lines) + "\n").encode(), mtime=0))
            done += 1
        print(f"{version}: {done} tables, {len(sony)} library names")
    return 0


if __name__ == "__main__":
    sys.exit(main())
