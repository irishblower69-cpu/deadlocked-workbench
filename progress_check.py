#!/usr/bin/env python3
"""The Workbench's "Progress check": bring everything on the Progress tab up to date.

  python progress_check.py --repo DIR [--tables DIR] [--result FILE]

For US and PAL at once: recount with the repo's tools/progress.py, rewrite its report
(progress/report.json, progress/pal/report.json) and check it against src/ and the match map.
With --tables, the functions the bulk Ghidra runs found on each disc are checked against
our catalogue again (ghidra/check_found.py), and those with Ghidra's C counted. Found is not matched: they get their own count.
Prints what changed, and writes the same lines to FILE for the tab.
"""
import argparse
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent / "ghidra"))      # check_found.py, when run from the source
REPORTS = {"us": "progress/report.json", "pal": "progress/pal/report.json"}


def totals(path: Path):
    try:
        m = json.loads(path.read_text(encoding="utf-8"))["measures"]
        return int(m["matched_functions"]), int(m["total_functions"]), int(m["matched_code"]), int(m["total_code"])
    except (OSError, ValueError, KeyError):
        return None


def one(repo: Path, version: str):
    path = repo / REPORTS[version]
    before = totals(path)
    run = subprocess.run([sys.executable, "tools/progress.py", "--version", version, "--write", "--check"], cwd=repo,
                         capture_output=True, text=True, encoding="utf-8", errors="replace")
    after = totals(path)
    problems = [line for line in run.stdout.splitlines() if line.startswith("error:")]
    if run.returncode and not problems:
        problems = ["error: " + ((run.stderr or run.stdout).strip().splitlines() or ["progress.py failed"])[-1]]
    if not after:
        return [f"{version.upper()}: no readable report"], problems or ["error: progress.py wrote no report"]
    line = (f"{version.upper()}: {after[0]:,} of {after[1]:,} functions ({100 * after[0] / max(after[1], 1):.1f}%), "
            f"{100 * after[2] / max(after[3], 1):.2f}% of the code")
    change = after[0] - before[0] if before else 0
    return [line + (f", {change:+,} since the last check" if change else ", no change")], problems


def ghidra(repo: Path, tables: Path, version: str):
    """The bulk Ghidra run of one disc against our catalogue as it is now."""
    if not any((tables / version).glob("functions_*.tsv")):
        return [f"{version.upper()} Ghidra: not analyzed yet"], []
    try:
        import check_found
        lines = [f"{version.upper()} Ghidra: " + check_found.check(repo, tables, version).split(" -> ")[0]]
        if (tables / version / "c").is_dir():
            import bulk_decompile
            lines.append(f"{version.upper()} " + bulk_decompile.summary(repo, tables, version))
        return lines, []
    except Exception as error:
        return [], [f"error: the check of the {version.upper()} Ghidra results failed: {error!r}"]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--repo", required=True)
    p.add_argument("--tables")
    p.add_argument("--result")
    args = p.parse_args()
    with ThreadPoolExecutor(2) as pool:
        done = list(pool.map(lambda v: one(Path(args.repo), v), REPORTS))
    if args.tables:
        done += [ghidra(Path(args.repo), Path(args.tables), v) for v in REPORTS]
    lines = [f"checked {time.strftime('%Y-%m-%d %H:%M')}"] + [x for good, _ in done for x in good]
    problems = [x for _, bad in done for x in bad]
    print("\n".join(lines + problems))
    if args.result:
        Path(args.result).write_text("\n".join(lines + problems) + "\n", encoding="utf-8")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
