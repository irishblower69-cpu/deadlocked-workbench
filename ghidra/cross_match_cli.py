#!/usr/bin/env python3
"""Match functions of the US disc, the PAL disc and your build by their code, without Ghidra.

  python cross_match_cli.py --repo DIR [--out FILE.json]                all programs of both discs
  python cross_match_cli.py --us FILE --pal FILE --build FILE [--base 0x1EA0000] [--catalog FILE] [--out FILE.json]

The first form takes our own catalogue. In the second a file is an ELF, or raw code loaded at --base;
--catalog is a list of known functions: "name = 0xADDR;", "0xADDR name", or JSON {"0xADDR": "name"}.

Functions are found by a sweep: at every direct call's target and after every return. Each find gets
check_found.py's verdict (found: we have it; new; review; rejected, with the reason). For the match
the address fields (jump targets, lui, offsets on a register) are blanked, so a match can hide another
constant: "exact" says whether the bytes are the same too. The code is read as words, not through a
disassembler: those that do not know the PS2's own instructions stop at the first one.

The JSON: discs.{US,PAL,BUILD}.{found,new,review,rejected,new_functions,rejected_functions} and
cross_matches[].{hash,exact,matches[].{disc,name,program,addr,size}}.
"""
import argparse
import hashlib
import json
import re
import struct
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_found as c

FILL = 0xCDCDCDCD
# opcodes whose immediate can be the low half of an address: the port's tools/retail.py
LOW_HALF = {0x08, 0x09, 0x0C, 0x0D, 0x0A, 0x0B, 0x20, 0x21, 0x23, 0x24, 0x25, 0x28,
            0x29, 0x2B, 0x31, 0x39, 0x37, 0x3F, 0x1E, 0x1F, 0x35, 0x3D, 0x27, 0x2F}


def words_of(data: bytes) -> tuple:
    return struct.unpack(f"<{len(data) // 4}I", data[:len(data) // 4 * 4])


def blank(word: int) -> int:
    """The instruction without its address field; branches stay, they are relative."""
    op = word >> 26
    if op in (2, 3):
        return op << 26
    if op == 0x0F or op in LOW_HALF and word >> 21 & 31 != 29:
        return word & 0xFFFF0000
    return word


def fingerprint(code: bytes) -> str:
    words = list(words_of(code))
    while words and not words[-1]:
        words.pop()
    return hashlib.sha256(struct.pack(f"<{len(words)}I", *map(blank, words))).hexdigest()[:16]


def sweep(sections: dict, calls: Counter) -> list:
    """[(address, size)] of what looks like a function."""
    out = []
    for name, (base, data) in sections.items():
        if name == ".vutext":
            continue
        w = words_of(data)
        starts = {(t - base) // 4 for t in calls if base <= t < base + 4 * len(w)} | {0}
        for i, x in enumerate(w):
            if x == c.JR_RA:
                i += 2
                while i < len(w) and w[i] in (0, FILL):
                    i += 1
                starts.add(i)
        ordered = sorted(s for s in starts if s < len(w)) + [len(w)]
        for a, b in zip(ordered, ordered[1:]):
            while b > a and w[b - 1] in (0, FILL):
                b -= 1
            if b > a:
                if w[b - 1] == c.JR_RA:
                    b += 1          # the nop in its delay slot
                out.append((base + 4 * a, 4 * (b - a)))
    return out


def judge(sections: dict, known: dict) -> tuple:
    """(counts, new, rejected) of the sweep against KNOWN {address: (size, name, is a remnant, section)}."""
    calls = c.called(sections)
    starts, count, new, rejected = sorted(known), Counter(), [], []
    for address, size in sweep(sections, calls):
        if address in known:
            count["found"] += not known[address][2]
            continue
        state, why = c.verdict(address, size, known, starts, sections, calls)
        count[state] += 1
        row = {"addr": f"0x{address:08X}", "name": f"func_{address:08X}", "size": size}
        if state == "new":
            new.append(row)
        else:
            rejected.append({**row, "reason": why})
    return count, new, rejected


def one_program(job) -> tuple:
    """(disc, program, counts, new, rejected, [(name, address, size, hash, sha1)])"""
    disc, repo, key, path = job
    version = "us" if disc == "US" else "pal"
    ours, sections = c.catalogue(repo, version), c.code_sections(path)
    pairs = {row[0] for row in c.table(repo / "config" / version / "frontend_pairs.tsv")}      # the main image's
    known = dict(ours[key])
    if key != "main":
        known.update({a: f for a, f in ours["main"].items() if f[3] == "net.text"})
    found = judge(sections, known) if disc != "BUILD" else (Counter(), [], [])     # the build's bytes are compared below
    functions = []
    for address, (size, name, remnant, _section) in ours[key].items():
        code = next((d[address - b:address - b + size] for b, d in sections.values() if b <= address and address + size <= b + len(d)), None)
        if code and not remnant:
            name = f"func_FB_{address:08X}" if key == "frontbin" else name
            if name in pairs:
                continue
            functions.append((name, address, size, fingerprint(code), hashlib.sha1(code).hexdigest()[:16]))
    return disc, path.stem, *found, functions


def report(done: list) -> dict:
    discs, seen, index = {}, defaultdict(set), defaultdict(list)
    for disc, program, count, new, rejected, functions in done:
        d = discs.setdefault(disc, {"found": 0, "new": 0, "review": 0, "rejected": 0, "functions": 0, "new_functions": [], "rejected_functions": []})
        for k in ("found", "new", "review", "rejected"):
            d[k] += count[k]
        d["new_functions"] += [{**r, "program": program} for r in new]
        d["rejected_functions"] += [{**r, "program": program} for r in rejected]
        for name, address, size, digest, sha in functions:
            if name not in seen[disc]:      # once, however many programs have it
                seen[disc].add(name)
                index[digest].append((disc, name, program, address, size, sha))
    for disc in discs:
        discs[disc]["functions"] = len(seen[disc])
    matches = []
    for digest, entries in index.items():
        if len({e[0] for e in entries}) > 1:
            matches.append({"hash": digest, "exact": len({e[5] for e in entries}) == 1, "matches": [
                {"disc": d, "name": n, "program": p, "addr": f"0x{a:08X}", "size": z} for d, n, p, a, z, _ in entries]})
    for disc in discs:      # US with PAL, PAL with US, the build with PAL; or whatever there is
        partner = "PAL" if disc != "PAL" else "US"
        other = {partner} if partner in discs else set(discs) - {disc}
        discs[disc]["with"] = " or ".join(sorted(other))
        discs[disc]["matched"] = sum(m["disc"] == disc for x in matches if other & {m["disc"] for m in x["matches"]}
                                     for m in x["matches"])
    return {"discs": discs, "cross_matches": matches}


def save(result: dict, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    part = out.with_suffix(".part")
    part.write_text(json.dumps(result, separators=(",", ":")), encoding="utf-8")
    part.replace(out)
    for disc, d in result["discs"].items():
        swept = "" if disc == "BUILD" and not d["found"] else \
            f"; sweep: {d['found']} found, {d['new']} new, {d['review']} to review, {d['rejected']} rejected"
        print(f"[{disc}] {d['matched']} of {d['functions']} functions have their match in {d['with'] or 'nothing'}{swept}", flush=True)
    exact = sum(m["exact"] for m in result["cross_matches"])
    print(f"cross-check: {len(result['cross_matches'])} matches ({exact} byte for byte) -> {out}", flush=True)


def everything(repo: Path, out: Path) -> None:
    jobs = []
    for disc, version in (("US", "us"), ("PAL", "pal")):
        for key in c.catalogue(repo, version):
            path = next(iter(sorted((repo / "baserom" / version).glob(f"levels/{key}_*.elf" if key.isdigit() else f"{key}.elf"))), None)
            if path:
                jobs.append((disc, repo, key, path))
    for key in c.catalogue(repo, "pal"):        # only PAL can be built
        folder = repo / "build" / "pal" / (f"level_{key}" if key.isdigit() else key)
        path = next(iter(sorted(folder.glob("*.elf"))), None)
        if path:
            jobs.append(("BUILD", repo, key, path))
    if not jobs:
        raise FileNotFoundError(f"no programs in {repo / 'baserom'}: run 'levels.py dump' on the Setup tab first")
    with ProcessPoolExecutor(4) as pool:
        save(report(list(pool.map(one_program, jobs))), out)


def load_catalog(path: Path) -> dict:
    """{address: name} from a symbol list or JSON."""
    text = path.read_text(encoding="utf-8", errors="ignore").strip()
    number = lambda x: int(x, 16) if isinstance(x, str) else int(x)
    if text[:1] in "{[":
        data = json.loads(text)
        if isinstance(data, dict):
            return {number(k): v["name"] if isinstance(v, dict) else str(v) for k, v in data.items()}
        return {number(x.get("addr", x.get("address"))): x.get("name", "") for x in data}
    out = {}
    for line in text.splitlines():
        if m := re.search(r"([A-Za-z_]\w*)\s*=\s*0x([0-9A-Fa-f]+)", line):
            out[int(m[2], 16)] = m[1]
        elif m := re.match(r"\s*(?:0x)?([0-9A-Fa-f]{7,8})\s+([A-Za-z_]\w*)", line):
            out[int(m[1], 16)] = m[2]
    return out


def files(args) -> dict:
    listed, done = load_catalog(args.catalog) if args.catalog else {}, []
    for disc, path in (("US", args.us), ("PAL", args.pal), ("BUILD", args.build)):
        if not path:
            continue
        data = path.read_bytes()
        sections = c.code_sections(path) if data[:4] == b"\x7fELF" else {".text": (args.base or 0x01EA0000, data)}
        swept = sweep(sections, c.called(sections))
        sizes = dict(swept)
        known = {a: (sizes.get(a, 4), n, False, "") for a, n in listed.items()}
        count, new, rejected = judge(sections, known)
        bad = {r["addr"] for r in rejected}
        functions = []
        for address, size in swept:
            if f"0x{address:08X}" not in bad:
                code = next(d[address - b:address - b + size] for b, d in sections.values() if b <= address < b + len(d))
                functions.append((listed.get(address, f"func_{address:08X}"), address, size, fingerprint(code), hashlib.sha1(code).hexdigest()[:16]))
        done.append((disc, path.stem, count, new, rejected, functions))
    return report(done)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("repo", "us", "pal", "build", "catalog"):
        p.add_argument(f"--{name}", type=Path)
    p.add_argument("--base", type=lambda x: int(x, 0), help="where a raw file is loaded; default 0x01EA0000")
    p.add_argument("--out", type=Path, default=Path("progress_cross_check.json"))
    args = p.parse_args()
    if args.us or args.pal or args.build:
        save(files(args), args.out)
    elif args.repo:
        everything(args.repo.resolve(), args.out)
    else:
        p.error("give --repo, or at least one of --us, --pal and --build")
    return 0


if __name__ == "__main__":
    sys.exit(main())
