# rac4-mcp — MCP server for the RAC4 (Ratchet: Deadlocked) workbench

A minimal, zero-dependency C sidecar that speaks MCP (JSON-RPC 2.0 over
newline-delimited stdio) and exposes the RAC4 decomp repo to Hermes Agent.

## Why a sidecar (and not an attach)

The Deadlocked Workbench is a Rust/egui GUI that drives the rac4-decomp repo's
Python tooling. It has **no IPC channel** and **no live EE CPU state** — it is
a static decompilation front end, not an emulator. So this server attaches to
nothing: it reads the repo directly. That also means it works whether or not
the GUI is running.

- Repo root: `ratchet-deadlock-port` beside this folder, else on your Desktop
  (override with the `RAC4_REPO` environment variable).

## Tools

| Tool | What it really does |
|---|---|
| `rac4_get_state` | Live repo state: US match progress from `progress/report.json` + disc/ELF/venv availability. (No CPU registers exist — the workbench is static.) |
| `rac4_find_func` | Case-insensitive substring search of `config/functions.tsv` + `config/overlay_functions.tsv`. Returns exact-catalog name/address/size/segment. |
| `rac4_read_mem` | Reads up to 256 bytes of retail PS2 memory from `baserom/us/main.elf` or `baserom/pal/main.elf` (`version` arg, default us) at a game address. |
| `rac4_set_bp` | Appends the address to `build/mcp_breakpoints.txt`. A persistent watchlist — there is no running target to hit breakpoints yet. |

## Build

```
:: MSVC (from this folder)
cl /O2 /MT /W3 /nologo /Fe:rac4_mcp.exe rac4_mcp.c

:: or GCC/MinGW
gcc -O2 rac4_mcp.c -o rac4_mcp.exe
```

## Hermes registration

Add to `%LOCALAPPDATA%\hermes\config.yaml`, with the folder this file is in:

```yaml
  rac4_workbench:
    command: C:\path\to\rac4-mcp\rac4_mcp.exe
    enabled: true
```

## Rules

- stdout is pure JSON-RPC; all debug logging must go to `fprintf(stderr, ...)`.
- The server never edits repo scripts and never commits; it only reads the repo
  and appends to `build/mcp_breakpoints.txt`.