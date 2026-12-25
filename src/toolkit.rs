//! The tools shown in the Kirikae-style switches panel: each repo tool with an
//! enable/disable switch and its flag/option switches. The panel reads this table
//! and persists the flip states in `Settings.tool_sw` (key = tool id to enable, or
//! "<tool>.<option id>" for a flag/option).

use crate::settings;

/// What kind of control an option switch draws.
#[derive(Clone, Copy)]
pub enum OptKind {
    /// a boolean flag, passed as `value` when on (e.g. "--diff")
    Flag(&'static str),
    /// a numeric value with a hint (e.g. a count)
    Value(&'static str),
    /// free text (e.g. a path or an arm name)
    Text(&'static str),
}

pub struct ToolOpt {
    pub id: &'static str,
    pub label: &'static str,
    pub kind: OptKind,
    pub help: &'static str,
    /// default on/value applied the first time the panel sees the switch
    pub default_on: bool,
    pub default_value: &'static str,
}

pub struct Tool {
    pub id: &'static str,
    pub name: &'static str,
    pub help: &'static str,
    pub opts: &'static [ToolOpt],
}

pub const TOOLS: &[Tool] = &[
    Tool {
        id: "try",
        name: "try_func.py",
        help: "compile one candidate in build/try/<func>/ and compare it with retail",
        opts: &[
            ToolOpt { id: "diff", label: "--diff", kind: OptKind::Flag("--diff"), help: "compare the candidate against the retail assembly", default_on: true, default_value: "" },
            ToolOpt { id: "nobudget", label: "--no-budget", kind: OptKind::Flag("--no-budget"), help: "ignore the wave budget for this run", default_on: true, default_value: "" },
            ToolOpt { id: "arm", label: "arm name", kind: OptKind::Text("work dir suffix"), help: "pass --arm=NAME to build in a separate arm folder", default_on: false, default_value: "" },
        ],
    },
    Tool {
        id: "solve",
        name: "try_func.py --solve",
        help: "search for a match by itself: compiler rules first, then a local model (Guides: diff-guided solver)",
        opts: &[
            ToolOpt { id: "llm", label: "use the model", kind: OptKind::Flag("--llm"), help: "after the rules, show the diff to a local model", default_on: true, default_value: "" },
            ToolOpt { id: "endpoint", label: "model at", kind: OptKind::Text("strata, or a /v1/chat/completions address"), help: "strata = the model loaded in Strata on this PC", default_on: false, default_value: "strata" },
            ToolOpt { id: "think", label: "--llm-think", kind: OptKind::Flag("--llm-think"), help: "let the model reason first (much slower)", default_on: false, default_value: "" },
            ToolOpt { id: "drafts", label: "--drafts", kind: OptKind::Flag("--drafts"), help: "a batch also takes functions with no C yet, from an m2c draft", default_on: true, default_value: "" },
            ToolOpt { id: "area", label: "area", kind: OptKind::Text("core, game, net, shared... empty = all"), help: "a batch stays in this area", default_on: false, default_value: "" },
            ToolOpt { id: "maxsize", label: "max size", kind: OptKind::Text("bytes"), help: "a batch takes functions of this size or less, smallest first", default_on: false, default_value: "700" },
            ToolOpt { id: "count", label: "count", kind: OptKind::Text("functions, 0 = all"), help: "a batch stops after this many", default_on: false, default_value: "25" },
            ToolOpt { id: "time", label: "seconds each", kind: OptKind::Text("seconds"), help: "limit per function for the rules", default_on: false, default_value: "60" },
        ],
    },
    Tool {
        id: "wave",
        name: "wave.py",
        help: "plan, claim, status, land and stage matching waves",
        opts: &[
            ToolOpt { id: "queue", label: "--queue", kind: OptKind::Flag("--queue"), help: "plan a queue wave (many workers share it)", default_on: true, default_value: "" },
            ToolOpt { id: "main", label: "--main", kind: OptKind::Flag("--main"), help: "plan from the main program only", default_on: false, default_value: "" },
            ToolOpt { id: "near", label: "--near", kind: OptKind::Flag("--near"), help: "include near-miss functions", default_on: false, default_value: "" },
            ToolOpt { id: "count", label: "count", kind: OptKind::Value("functions per wave"), help: "--count N", default_on: true, default_value: "48" },
            ToolOpt { id: "budget", label: "budget", kind: OptKind::Value("runs per function"), help: "--budget N", default_on: true, default_value: "12" },
        ],
    },
    Tool {
        id: "progress",
        name: "progress.py",
        help: "count matched functions/code and write progress/report.json",
        opts: &[
            ToolOpt { id: "write", label: "--write", kind: OptKind::Flag("--write"), help: "write the report instead of only printing it", default_on: false, default_value: "" },
            ToolOpt { id: "check", label: "--check", kind: OptKind::Flag("--check"), help: "verify the committed report is current (no disc needed)", default_on: false, default_value: "" },
        ],
    },
    Tool {
        id: "build",
        name: "build.sh",
        help: "compile the decompilation with the SN toolchain",
        opts: &[
            ToolOpt { id: "jobs", label: "JOBS", kind: OptKind::Value("parallel jobs"), help: "the JOBS environment variable", default_on: false, default_value: "8" },
        ],
    },
    Tool {
        id: "levels",
        name: "levels.py",
        help: "dump, config and check the level tables from the disc",
        opts: &[],
    },
    Tool {
        id: "claims",
        name: "claims.py",
        help: "the atomic local claims: claim, release, who, list, lock, unlock",
        opts: &[],
    },
    Tool {
        id: "matchmap",
        name: "match_map.py",
        help: "write and check the match map (which src/ functions match the disc)",
        opts: &[],
    },
    Tool {
        id: "structs",
        name: "auto_structs.py",
        help: "prepare, check and adopt auto-generated structs",
        opts: &[],
    },
    Tool {
        id: "audit",
        name: "audit_matches.py",
        help: "check every compiled function against the retail image (build/obj)",
        opts: &[],
    },
    Tool {
        id: "difffunc",
        name: "diff_func.py",
        help: "show one compiled function next to retail, word by word",
        opts: &[
            ToolOpt { id: "func", label: "function", kind: OptKind::Text("func name"), help: "e.g. func_00473A88; empty uses the Try tab's function", default_on: false, default_value: "" },
        ],
    },
    Tool {
        id: "checkfunc",
        name: "check_func.py",
        help: "try C for one function against a disc's bytes",
        opts: &[
            ToolOpt { id: "func", label: "function", kind: OptKind::Text("func name"), help: "the function to check; empty uses the Try tab's", default_on: false, default_value: "" },
            ToolOpt { id: "diff", label: "--diff", kind: OptKind::Flag("--diff"), help: "compare against the retail assembly", default_on: false, default_value: "" },
            ToolOpt { id: "where", label: "--where", kind: OptKind::Flag("--where"), help: "show where the function is placed", default_on: false, default_value: "" },
        ],
    },
    Tool {
        id: "convert",
        name: "convert_gl_to_us.py",
        help: "translate gladiator-native PAL bounds/stubs to SCUS-97465",
        opts: &[
            ToolOpt { id: "usmap", label: "US map", kind: OptKind::Text("config/us/map.tsv"), help: "--us-map", default_on: false, default_value: "config/us/map.tsv" },
            ToolOpt { id: "palmap", label: "PAL map", kind: OptKind::Text("config/pal/map.tsv"), help: "--pal-map", default_on: false, default_value: "config/pal/map.tsv" },
            ToolOpt { id: "palbounds", label: "PAL bounds", kind: OptKind::Text("fn_bounds_gl.tsv"), help: "--pal-bounds", default_on: false, default_value: "" },
            ToolOpt { id: "palstubs", label: "PAL stubs", kind: OptKind::Text("stubs.txt"), help: "--pal-stubs", default_on: false, default_value: "" },
            ToolOpt { id: "outb", label: "out bounds", kind: OptKind::Text("fn_bounds_us.tsv"), help: "--out-bounds", default_on: false, default_value: "" },
            ToolOpt { id: "outs", label: "out stubs", kind: OptKind::Text("stubs_us.txt"), help: "--out-stubs", default_on: false, default_value: "" },
        ],
    },
    Tool {
        id: "openracfetch",
        name: "OpenRAC fetch",
        help: "download the newest OpenRAC/rac4-decomp, add only the functions your repo does not have, delete the download and update the US and PAL progress bars; no C file of yours is replaced or removed",
        opts: &[
            ToolOpt { id: "preview", label: "preview only", kind: OptKind::Flag("--preview"), help: "say what would change without changing the repo", default_on: false, default_value: "" },
        ],
    },
    Tool {
        id: "xport",
        name: "crossport_tool.py",
        help: "cross-port donor matcher status/index/match",
        opts: &[
            ToolOpt { id: "status", label: "--status", kind: OptKind::Flag("--status"), help: "print donor match status", default_on: true, default_value: "" },
            ToolOpt { id: "index", label: "--index", kind: OptKind::Flag("--index"), help: "rebuild the donor index", default_on: false, default_value: "" },
            ToolOpt { id: "match", label: "--match", kind: OptKind::Flag("--match"), help: "run the match pass", default_on: false, default_value: "" },
        ],
    },
    Tool {
        id: "inventory",
        name: "inventory.py",
        help: "every function of a disc's programs, from the binaries alone",
        opts: &[
            ToolOpt { id: "write", label: "--write", kind: OptKind::Flag("--write"), help: "rewrite config/<version>/inventory.tsv", default_on: false, default_value: "" },
        ],
    },
    Tool {
        id: "genflist",
        name: "gen_function_list.py",
        help: "write config/functions.tsv (name/address/size catalog)",
        opts: &[],
    },
    Tool {
        id: "buildlevels",
        name: "build_levels.py",
        help: "build a disc's programs from their assembly and check each",
        opts: &[
            ToolOpt { id: "asm", label: "--asm", kind: OptKind::Flag("--asm"), help: "write each target's assembly first", default_on: false, default_value: "" },
            ToolOpt { id: "jobs", label: "parallel", kind: OptKind::Value("jobs"), help: "-P N", default_on: false, default_value: "4" },
        ],
    },
    Tool {
        id: "unpackwad",
        name: "unpack_wad.py",
        help: "unpack the retail image into its sections",
        opts: &[
            ToolOpt { id: "src", label: "src", kind: OptKind::Text("image path"), help: "argv 1; empty uses the tool default (baserom/SCUS_974.65)", default_on: false, default_value: "" },
            ToolOpt { id: "dst", label: "dst", kind: OptKind::Text("output path"), help: "argv 2; empty uses <src>.unpacked", default_on: false, default_value: "" },
        ],
    },
    Tool {
        id: "rs2c",
        name: "rs2c_convert.py",
        help: "batch-convert clean Rust .rs to C99 via a local LLM (parallel + resume + clang gate); NOT for generated recompiler output",
        opts: &[
            ToolOpt { id: "input", label: "input", kind: OptKind::Text(".rs file or dir"), help: "argv 1; Rust file or directory to convert", default_on: false, default_value: "" },
            ToolOpt { id: "endpoint", label: "--endpoint", kind: OptKind::Text("LLM URL"), help: "OpenAI-compatible chat/completions URL", default_on: false, default_value: "http://127.0.0.1:11434/v1/chat/completions" },
            ToolOpt { id: "model", label: "--model", kind: OptKind::Text("model"), help: "model name your server serves", default_on: false, default_value: "qwen" },
            ToolOpt { id: "check", label: "--check", kind: OptKind::Flag("--check"), help: "clang -fsyntax-only gate on each .c", default_on: true, default_value: "" },
            ToolOpt { id: "force", label: "--force", kind: OptKind::Flag("--force"), help: "ignore the resume cache", default_on: false, default_value: "" },
        ],
    },
];

/// The switch key for a tool's enable state.
pub fn enable_key(tool: &Tool) -> String {
    tool.id.to_string()
}

/// The switch key for one of a tool's options.
pub fn opt_key(tool: &Tool, opt: &ToolOpt) -> String {
    format!("{}.{}", tool.id, opt.id)
}

/// Every switch key in the table (used to seed defaults and for "All off").
pub fn all_keys() -> Vec<String> {
    let mut out = Vec::new();
    for t in TOOLS {
        out.push(enable_key(t));
        for o in t.opts {
            out.push(opt_key(t, o));
        }
    }
    out
}

/// Seed the default state for any switch the settings do not have yet.
pub fn seed_defaults(map: &mut std::collections::HashMap<String, settings::SwitchState>) {
    for t in TOOLS {
        // tools start enabled so their run buttons work out of the box
        map.entry(enable_key(t)).or_insert_with(|| settings::SwitchState {
            on: true,
            value: String::new(),
        });
        for o in t.opts {
            map.entry(opt_key(t, o)).or_insert_with(|| settings::SwitchState {
                on: o.default_on,
                value: o.default_value.to_string(),
            });
        }
    }
}
