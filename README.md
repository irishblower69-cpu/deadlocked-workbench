# Rac4 Workbench

A single desktop window for working the **Ratchet: Deadlocked** decompilation
(`OpenRAC/rac4-decomp`), in the same shape as the Kirikae Debugger: tabs, a
settings side panel, and a colour-coded live log of every command it runs.

It is a front end over the repository's own tooling — it drives
`tools/wave.py`, `tools/try_func.py`, `tools/claims.py`, `tools/progress.py`,
`tools/levels.py`, `tools/match_map.py`, `tools/auto_structs.py` and friends.
It never edits the repo's scripts, and it only writes candidate C files inside
`build/try/<func>/`, exactly where the repo's worker rules say they belong.
See [TOOLS.md](TOOLS.md) for the full list of tools the workbench drives and
what each one does.

## Run it

Double-click **`Launch Rac4 Workbench.cmd`**. The first run builds with cargo
and copies the exe into `bin\`; later runs start instantly.

Or install shortcuts:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

## On another PC

Nothing is tied to one PC or user name. The Workbench looks for the port (under any folder name, and also
around itself), Ghidra and the Ghidra tables beside its own folder first, then on the user's Desktop; uses the Python, Git and Java in
`runtime` when that folder is there; and replaces saved paths that no longer exist. The project's venv is
pointed at the bundled Python at start, so all the folders can be moved together. The one limit: the
PS2 compilers do not run from a path with a space or an accented letter in it.

`portable/` holds the setup for another PC. `make-packages.py <folder>/packages` writes the packages it
installs (they hold game files, so they are not in this repository); put them beside `setup.ps1`.

## The side panel (Kirikae-style)

The left panel is the control surface, borrowed from the Kirikae Debugger's
design (the toggle switches and layout only — none of its debug tooling):

- **Game** — pick the folder that holds the Ratchet: Deadlocked binaries, press
  **⟳ Scan**, and choose one from the dropdown. It looks for the retail
  `SCUS_974.65.elf/.iso` (and the PAL `SCES_532.85.*`), plus any other `.elf`/`.iso`,
  in that folder and three levels of folders below it. Picking one also selects its disc.
  The selection is remembered.
- **Tools** — every rac4 decomp tool as a switch: flip a tool **on/off**, set its
  flag/option switches (`--diff`, `--no-budget`, `--arm`, `--queue`, `--main`,
  `--near`, counts/budgets, JOBS), and press **▶** to run it with those flags.
  A filter box, **All off**, and an "N tool(s) on" count sit on top. The flips
  persist between runs.
- **Repository / Now** — the repo, python, Git Bash, owner, version, JOBS and
  wave settings, plus the running-jobs list and the disc SHA-1 check.

## The tabs

| Tab | What it does |
|---|---|
| **Setup & build** | Prerequisite checklist (disc ISO + SHA-1, toolchains, venv, overlays, asm), plus one-click buttons for the clone / venv / `setup_asm.sh` / `build.sh` / report commands. |
| **Progress** | Reads `progress/report.json`: functions and code matched, per-category bars, and a US-vs-PAL parity table. |
| **Functions** | The whole catalogue from `config/functions.tsv` + `config/overlay_functions.tsv` merged with the match map, claims, and try-folder state. Filter by name, area, size, and match status; click a row for its packet, runs log, and source path. |
| **Try** | Write a candidate C file, save it as `build/try/<func>/pN.c`, and run `tools/try_func.py` with `--diff` / `--no-budget` / `--arm`. Shows the best verdict and run count from `runs.log`. |
| **Waves** | Plan, claim, status, land, and stage waves with `tools/wave.py`. Lists every wave under `build/waves/` with exact/tried/claims counts, and generates a worker prompt you can paste into a coding agent. |
| **Claims** | `tools/claims.py` claim / release / who / list / lock / unlock, a table of everything claimed in this checkout, and the near-miss / auto-struct helpers. |
| **Checks** | Portability audit (LP64 hazards: `long`, pointer-to-int casts, MIPS address literals), a patch dry-run against an extraction, and an extracted-asset audit. |
| **Tools** | The full tool reference ([TOOLS.md](TOOLS.md), embedded at compile time): every repo tool the workbench drives, what it does, its base code, its commands and its panel switches. |
| **Ghidra** | Runs Ghidra headless (via PyGhidra) on a game ELF and lists **every function with its extent** — name, start address, end address, size. Pick the Ghidra install (auto-detected) and the ELF (defaults to `baserom/<version>/main.elf`), press **▶ Analyze**, then filter or **Export TSV**. |
| **Console** | The live log: colour-coded, filterable, followable, savable. Shows the last command as a PowerShell line you can copy, and kills running jobs. |

## Settings

Everything is remembered in `%APPDATA%\rac4-workbench\settings.json`: the repo
folder, python and Git Bash paths, your owner name, version (us/pal), JOBS,
wave budget/claim/count, size limits, and the overlays folder. The repo's own
`venv` python is picked automatically when it exists.

A new install starts with these tool switches on: `--diff` and `--no-budget` for
`try_func.py`, the solver with drafts and the model loaded in Strata (without one it
uses only its rules), and `wave.py` with 48 functions per wave and 12 runs each. Settings you already
have are kept.

The Workbench can sit in a folder of its own: it looks for the port, Ghidra,
PS2Recomp and the OpenRAC copy beside it, one folder up, and on the Desktop
(`places.py`, and `places()` in `src/settings.rs`).

`rac4-mcp/` holds the source of the small MCP server that lets Hermes and other
agents read the port; its README says how to build it.

Every command the tool runs gets `WINEDEBUG=-all`, `JOBS`, and `RAC_VERSION`
set, plus anything you put in the extra-env box.

## Notes

- The workbench respects the repo's rules: one open match PR per contributor,
  ≥10 functions per commit, generated files only in the last commit, and no
  game data or disassembly committed.
- It never commits anything itself; it only runs the repo's commands and shows
  you the results.
- **Ghidra tab** needs a Ghidra install (auto-detected; this machine has 12.2)
  and a Python 3.9–3.13 with `pyghidra` + `JPype1` for the headless script —
  the repo's `venv` (3.12) already has them. It launches Ghidra through
  `pyghidra.ghidra_launch … AnalyzeHeadless` (bare `analyzeHeadless` has no
  Python/JS engine), analyses the ELF, and a bundled postScript dumps each
  function's name + start/end/size to a TSV. Work files live under
  `%LOCALAPPDATA%\rac4-workbench\ghidra\`. Analysing `main.elf` finds ~6.7k
  functions; the 47 level ELFs are separate targets.
