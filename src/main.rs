#![windows_subsystem = "windows"]

//! Deadlocked Workbench: the one window for working the Ratchet: Deadlocked decompilation.
//! Setup and build, the progress reports, the function browser, the try loop, wave
//! planning and claims, the OpenRAC-side checks, and a live log of every command.

mod audit;
mod bar;
mod batch;
mod jobs;
mod repo;
mod settings;
mod toolkit;
#[cfg(test)]
mod ui_tests;

use eframe::egui;
use egui::{Color32, RichText};
use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bar::{cell, share, Bar};
use jobs::{Level, Log, Running};
use repo::{FnRow, Report, Wave};
use settings::Settings;
use toolkit::{OptKind, Tool, ToolOpt};

/// The job label of the bulk Ghidra analysis; poll() looks for it to recount.
const BULK_GHIDRA: &str = "bulk Ghidra";
/// The job label of the scan of every game file (ghidra/scan_all.py), which runs the bulk analysis too.
const SCAN_ALL: &str = "scan all files";
/// The job labels of tools/ghidra_bulk_prep.py.
const SANITIZE: &str = "sanitize Ghidra C";
const PROMOTE: &str = "promote";
/// The job label of the check that brings the Progress tab up to date.
const PROGRESS_CHECK: &str = "progress check";
/// The job label of cross_match_cli.py.
const CROSS_CHECK: &str = "cross-check";
/// The job label of the check on its own.
const CHECK_FOUND: &str = "check found functions";
const CHECK_FOUND_PY: &str = include_str!("../ghidra/check_found.py");

/// One program's line of check/programs.tsv.
struct FoundProgram {
    name: String,
    ours: usize,
    confirmed: usize,
    size: usize,
    missed: usize,
    new: usize,
    rejected: usize,
    review: usize,
}

impl FoundProgram {
    fn parse(line: &str) -> Option<Self> {
        let mut f = line.split('\t');
        let name = f.next()?.to_string();
        let mut n = || f.next()?.parse().ok();
        Some(Self { name, ours: n()?, confirmed: n()?, size: n()?, missed: n()?, new: n()?, rejected: n()?, review: n().unwrap_or(0) })
    }
}

/// One line of check/found.tsv, ready to show.
struct FoundRow {
    state: String,
    text: String,
}

impl FoundRow {
    fn parse(line: &str) -> Option<Self> {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 5 {
            return None;
        }
        let why = f.get(5).copied().unwrap_or("");
        Some(Self { state: f[0].to_string(), text: format!("{:26} {}  {:>6} B  {:24} {}", f[1], f[2], f[3], f[4], why) })
    }
}

/// Fill of a green or blue bar with text on it: light under dark text, dark under light text, so the
/// text reads on the filled part and past its end.
fn bar_fill(green: bool, dark: bool) -> egui::Color32 {
    match (green, dark) {
        (true, false) => egui::Color32::from_rgb(105, 210, 135),
        (true, true) => egui::Color32::from_rgb(25, 110, 55),
        (false, false) => egui::Color32::from_rgb(120, 170, 240),
        (false, true) => egui::Color32::from_rgb(40, 85, 160),
    }
}

/// Text on the progress bars of this part of the page in the page's strongest text colour.
fn readable_bars(ui: &mut egui::Ui) {
    let v = ui.visuals_mut();
    v.selection.stroke.color = v.strong_text_color();
}

fn is_elf(p: &Path) -> bool {
    let mut magic = [0u8; 4];
    std::fs::File::open(p).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic)).is_ok() && &magic == b"\x7fELF"
}

/// A Deadlocked disc image, or one of its programs.
fn is_game_file(p: &Path) -> bool {
    let name = p.file_name().map(|n| n.to_string_lossy().to_uppercase()).unwrap_or_default();
    let named = name.starts_with("SCUS_974.65") || name.starts_with("SCES_532.85");
    name.ends_with(".ISO") || (name.ends_with(".ELF") || named) && is_elf(p)
}

/// The scripts of the bulk run: they import each other, so they go into the work folder together.
const GHIDRA_SCRIPTS: [(&str, &str); 5] = [
    ("scan_all.py", include_str!("../ghidra/scan_all.py")),
    ("bulk_analyze.py", include_str!("../ghidra/bulk_analyze.py")),
    ("bulk_decompile.py", include_str!("../ghidra/bulk_decompile.py")),
    ("check_found.py", CHECK_FOUND_PY),
    ("cross_match_cli.py", include_str!("../ghidra/cross_match_cli.py")),
];

fn write_ghidra_scripts(folder: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(folder)?;
    GHIDRA_SCRIPTS.iter().try_for_each(|(name, text)| std::fs::write(folder.join(name), text))
}

/// What cross_match_cli.py wrote, ready to show.
#[derive(Default)]
struct CrossCheck {
    when: String,
    discs: Vec<String>,
    rows: Vec<String>,
}

impl CrossCheck {
    fn read(path: &Path) -> Self {
        let when = std::fs::metadata(path).and_then(|m| m.modified()).map(|t| format!("{t:?}")).unwrap_or_default();
        let Some(json) = std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) else {
            return Self { when, ..Self::default() };
        };
        let text = |v: &serde_json::Value| v.as_str().unwrap_or("").to_string();
        let mut discs = Vec::new();
        for disc in ["US", "PAL", "BUILD"] {
            let d = &json["discs"][disc];
            if d.is_object() {
                let mut line = format!("{disc}: {} of {} functions have their match in {}", d["matched"], d["functions"], text(&d["with"]));
                if disc != "BUILD" {
                    line += &format!("; sweep: {} found, {} new, {} to review, {} rejected", d["found"], d["new"], d["review"], d["rejected"]);
                }
                discs.push(line);
            }
        }
        let mut rows = Vec::new();
        for m in json["cross_matches"].as_array().into_iter().flatten() {
            let mut line = format!("{:10}", if m["exact"] == true { "identical" } else { "same code" });
            for x in m["matches"].as_array().into_iter().flatten() {
                line += &format!("  {} {} {} {} B", text(&x["disc"]), text(&x["name"]), text(&x["addr"]).trim_start_matches("0x"), x["size"]);
            }
            rows.push(line);
        }
        rows.sort_by(|a, b| a[10..].cmp(&b[10..]));
        Self { when, discs, rows }
    }
}

/// Label of the "OpenRAC fetch" job (update-from-openrac.py).
const OPENRAC_FETCH: &str = "OpenRAC fetch";

/// update-from-openrac.py, in the folder above the exe's (bin, or target/release in a dev build).
fn update_script() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors().skip(1).take(4).map(|d| d.join("update-from-openrac.py")).find(|p| p.is_file())
}

const AREAS: &[&str] = &["all", "core", "game", "net", "libgcc", "libm", "frontbin", "shared", "levels"];
const FILTERS: &[&str] = &[
    "all",
    "not matched",
    "matched",
    "exact in try",
    "bytes in try",
    "claimed",
    "near miss",
    "asm",
    "unmapped",
];
const CC_KINDS: &[&str] = &[
    "all with C code",
    "map says match",
    "check vs progress",
    "every function",
];

#[derive(Clone)]
struct Cmd {
    program: PathBuf,
    args: Vec<String>,
    cwd: PathBuf,
    env: Vec<(String, String)>,
    label: String,
}

struct Scan {
    rows: Vec<FnRow>,
    busy: bool,
    gen: u64,
    /// asked for again while it was running
    again: bool,
}

#[derive(Clone)]
struct Check {
    name: String,
    ok: bool,
    detail: String,
    fix: String,
}

#[derive(PartialEq, Copy, Clone)]
enum Tab {
    Setup,
    Progress,
    Functions,
    CCode,
    Upstream,
    Levels,
    Found,
    Try,
    Waves,
    Claims,
    Checks,
    Ghidra,
    Agent,
    Crossport,
    Recomp,
    Deps,
    Tools,
    Guides,
    Batch,
    Console,
}

/// Decode a UTF-16LE byte buffer (wsl.exe emits UTF-16 with a BOM and NUL padding).
fn utf16_le(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if units.first() == Some(&0xFEFF) {
        units.remove(0);
    }
    String::from_utf16_lossy(&units)
        .chars()
        .filter(|c| *c != '\0')
        .collect()
}

/// One function Ghidra discovered: name, its extent (start/end address, size),
/// and `struct_hash` — a hash of the function's opcode/mnemonic sequence, a
/// structural signature robust to addresses/constants. Functions sharing a hash
/// run the same algorithm (twin families), which is what decomp matching wants.
#[derive(Clone, PartialEq)]
struct GhidraFn {
    name: String,
    start: String,
    end: String,
    size: u64,
    struct_hash: String,
}

/// One Ratchet: Deadlocked level and its decomp coverage: how many functions the
/// level carries (a shared function counts toward every level it lists) and how
/// many of those already have a `.c` in `src/overlays`.
#[derive(Clone)]
struct LevelRow {
    id: String,     // L00
    name: String,   // directory, e.g. campaign/1_dreadzone_station
    text_size: u64, // overlay text size from config/overlays.tsv
    total: usize,   // functions the level carries
    matched: usize, // of those, the ones with source
}

struct App {
    s: Settings,
    saved: Settings,
    log: Log,
    // incremental filtered log view: filter, generation, consumed, indices
    view: (String, u64, usize, Vec<usize>),
    follow: bool,
    active: Vec<Running>,
    last: Option<Cmd>,
    tab: Tab,
    // the tab shown in the previous frame: entering the Progress tab reloads the reports, so a
    // commit that refreshed them shows up without hunting for the Refresh button
    last_tab: Tab,
    // Dependencies tab: detected build-prerequisite lines (None = not probed yet)
    deps_cache: Option<Vec<String>>,
    scan: Arc<Mutex<Scan>>,
    rows: Vec<FnRow>,
    rows_gen: u64,
    report: Option<Report>,
    pal: Option<Report>,
    // Progress tab: which disc's report the main graph shows (false=US, true=PAL)
    prog_pal: bool,
    // Progress tab: distinct PAL-tree C matches / catalog total
    pal_cov: (usize, u64),
    /// (plain C, matched) functions, US then PAL; None until the first count ends
    c_coded: Option<[(u64, u64); 2]>,
    c_coded_job: Option<std::sync::mpsc::Receiver<[(u64, u64); 2]>>,
    c_coded_seen: Arc<Mutex<HashMap<PathBuf, (std::time::SystemTime, bool)>>>,
    /// the levels on the US and the PAL disc: the Progress tab has its own version switch
    levels_both: [Vec<LevelRow>; 2],
    levels: Vec<LevelRow>,
    // Levels tab: per-level discovered-function drill-down (clean Ghidra sweep)
    lv_sel: Option<String>,
    lv_cache: std::collections::HashMap<String, Vec<GhidraFn>>,
    lv_text: String,
    lv_page: usize,
    lv_disc: Option<usize>,
    waves: Vec<Wave>,
    checks: Vec<Check>,
    // function browser
    f_text: String,
    f_area: usize,
    f_filter: usize,
    f_min: String,
    f_max: String,
    page: usize,
    selected: Option<FnRow>,
    // c code tab: compiled-C browser + cross-check against the Progress report
    cc_text: String,
    cc_kind: usize,
    cc_sel: Option<String>,
    cc_code: String,
    cc_code_for: String,
    cc_page: usize,
    cc_stats: Option<(usize, usize, usize, usize, usize, usize)>,
    cc_stats_gen: u64,
    // upstream tab: live compare vs the upstream repo + retrieve missing files
    up_ref: String,
    up_entries: Vec<(String, String)>,
    up_sel: std::collections::HashSet<String>,
    up_text: String,
    up_status: String,
    // try
    try_func: String,
    try_file: String,
    try_text: String,
    try_diff: bool,
    try_nb: bool,
    try_arm: String,
    notes: String,
    // waves
    wave_name: String,
    wave_id: String,
    wave_level: String,
    wave_queue: bool,
    wave_main: bool,
    wave_near: bool,
    wave_order: &'static str,
    wave_sel: Option<String>,
    // claims
    claim_func: String,
    claim_list: Vec<(String, String)>,
    // checks
    audit_dir: String,
    audit_rows: Vec<audit::Finding>,
    audit_filter: String,
    patches_dir: String,
    tree_dir: String,
    patch_rows: Vec<audit::PatchFile>,
    extract_dir: String,
    extract: Option<audit::Extract>,
    sha: Arc<Mutex<Option<String>>>,
    // game picker: binaries found in the selected folder
    game_files: Vec<(String, PathBuf)>,
    // tools switches panel
    tool_filter: String,
    // Ghidra function discovery
    ghidra_funcs: Vec<GhidraFn>,
    ghidra_busy: bool,
    ghidra_job: Option<Running>,
    ghidra_status: String,
    ghidra_filter: String,
    /// 0 = plain list, 1 = group by exact byte hash, 2 = group by opcode-structure hash
    ghidra_group: u8,
    // bulk Ghidra analysis totals (func_inventory scan): functions found + ELFs done
    bulk_funcs: usize,
    bulk_elfs: usize,
    bulk_ver: String,
    bulk_at: std::time::Instant,
    bulk_again: bool,
    /// The last scan of all files: its summary, and functions and state by path.
    scanned_note: String,
    scanned: std::collections::HashMap<String, String>,
    bulk_run_ver: String,
    prog_note: String,
    found: Vec<FoundProgram>,
    found_both: Vec<(String, Vec<FoundProgram>)>,
    /// functions of each disc with Ghidra's C, with C that breaks off, and all
    ghidra_c: Vec<(String, [usize; 3])>,
    cross: CrossCheck,
    cross_filter: String,
    found_rows: Vec<FoundRow>,
    found_new: usize,
    found_when: String,
    found_show: String,
    found_filter: String,
    // decomp agent tab: last tool output + struct/offset query
    /// when the reports and counts were last read
    read_at: std::time::Instant,
    agent_job: Option<std::sync::mpsc::Receiver<String>>,
    cross_job: Option<std::sync::mpsc::Receiver<String>>,
    agent_out: String,
    agent_query: String,
    // cross-port tab: donor matcher output + function query
    cross_out: String,
    cross_query: String,
    // batch tab: one operation over many files, in its own worker threads
    batch: batch::Batch,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_theme(egui::Theme::Dark);
        Self::with(settings::load())
    }

    fn with(s: Settings) -> Self {
        settings::use_runtime(&s);
        let mut app = App {
            checks: Vec::new(),
            saved: s.clone(),
            log: jobs::new_log(),
            view: (String::new(), 0, 0, Vec::new()),
            follow: true,
            active: Vec::new(),
            last: None,
            tab: Tab::Setup,
            last_tab: Tab::Setup,
            batch: batch::Batch::default(),
            deps_cache: None,
            scan: Arc::new(Mutex::new(Scan { rows: Vec::new(), busy: false, gen: 0, again: false })),
            rows: Vec::new(),
            rows_gen: 0,
            report: None,
            pal: None,
            prog_pal: true,
            pal_cov: (0, 0),
            c_coded: None,
            c_coded_job: None,
            c_coded_seen: Default::default(),
            levels_both: Default::default(),
            levels: Vec::new(),
            lv_sel: None,
            lv_cache: std::collections::HashMap::new(),
            lv_text: String::new(),
            lv_page: 0,
            lv_disc: None,
            waves: Vec::new(),
            s,
            f_text: String::new(),
            f_area: 0,
            f_filter: 0,
            f_min: "0".to_string(),
            f_max: String::new(),
            page: 0,
            selected: None,
            cc_text: String::new(),
            cc_kind: 0,
            cc_sel: None,
            cc_code: String::new(),
            cc_code_for: String::new(),
            cc_page: 0,
            cc_stats: None,
            cc_stats_gen: 0,
            up_ref: "gitea/main".to_string(),
            up_entries: Vec::new(),
            up_sel: std::collections::HashSet::new(),
            up_text: String::new(),
            up_status: String::new(),
            try_func: String::new(),
            try_file: "p1.c".to_string(),
            try_text: String::new(),
            try_diff: true,
            try_nb: false,
            try_arm: String::new(),
            notes: String::new(),
            wave_name: String::new(),
            wave_id: String::new(),
            wave_level: String::new(),
            wave_queue: true,
            wave_main: false,
            wave_near: false,
            wave_order: "easy",
            wave_sel: None,
            claim_func: String::new(),
            claim_list: Vec::new(),
            audit_dir: String::new(),
            audit_rows: Vec::new(),
            audit_filter: String::new(),
            patches_dir: String::new(),
            tree_dir: String::new(),
            patch_rows: Vec::new(),
            extract_dir: String::new(),
            extract: None,
            sha: Arc::new(Mutex::new(None)),
            game_files: Vec::new(),
            tool_filter: String::new(),
            ghidra_funcs: Vec::new(),
            ghidra_busy: false,
            ghidra_job: None,
            ghidra_status: String::new(),
            ghidra_filter: String::new(),
            ghidra_group: 0,
            bulk_funcs: 0,
            bulk_elfs: 0,
            bulk_ver: String::new(),
            bulk_at: std::time::Instant::now(),
            bulk_again: false,
            scanned_note: String::new(),
            scanned: std::collections::HashMap::new(),
            bulk_run_ver: String::new(),
            prog_note: String::new(),
            found: Vec::new(),
            found_both: Vec::new(),
            ghidra_c: Vec::new(),
            cross: CrossCheck::default(),
            cross_filter: String::new(),
            found_rows: Vec::new(),
            found_new: 0,
            found_when: String::new(),
            found_show: "new".to_string(),
            found_filter: String::new(),
            read_at: std::time::Instant::now(),
            agent_job: None,
            cross_job: None,
            agent_out: String::new(),
            agent_query: String::new(),
            cross_out: String::new(),
            cross_query: String::new(),
        };
        // seed the tools-panel switch defaults the settings do not have yet
        toolkit::seed_defaults(&mut app.s.tool_sw);
        if app.s.ghidra_dir.is_empty() {
            app.s.ghidra_dir = detect_ghidra();
        }
        // load any previous Ghidra results so the tab isn't empty on start
        if app.ghidra_workdir().join("rac4_functions.tsv").is_file() {
            app.ghidra_load();
        }
        app.checks = build_checks(&app.s);
        app.audit_dir = settings::repo(&app.s).join("src").display().to_string();
        app.tree_dir = settings::repo(&app.s).display().to_string();
        jobs::note(&app.log, "workbench ready: pick a tab and run a command");
        app.rescan();
        app.refresh();
        app.refresh_bulk();
        app.scan_games();
        // recount the reports in the background so the Progress tab is current every time it opens
        app.start_progress_check(false);
        app
    }

    // ---------------------------------------------------------------- commands

    fn env(&self) -> Vec<(String, String)> {
        let mut e = vec![
            ("WINEDEBUG".to_string(), "-all".to_string()),
            ("JOBS".to_string(), self.s.jobs.max(1).to_string()),
            ("RAC_VERSION".to_string(), self.s.version.clone()),
        ];
        // the drafts tools read the US tables; pass on where this PC keeps them
        let c = Path::new(self.s.sweep_dir.trim()).join("us").join("c");
        if c.is_dir() {
            e.push(("RAC4_GHIDRA_C".to_string(), c.display().to_string()));
        }
        if !self.s.overlays.is_empty() {
            e.push(("OVERLAYS".to_string(), self.s.overlays.clone()));
        }
        for line in self.s.extra_env.lines() {
            if let Some((k, v)) = line.split_once('=') {
                e.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        e
    }

    fn py(&self, args: Vec<String>, label: &str) -> Cmd {
        Cmd {
            program: settings::python_for(&self.s),
            args,
            cwd: settings::repo(&self.s),
            env: self.env(),
            label: label.to_string(),
        }
    }

    fn sh(&self, script: &str, label: &str) -> Cmd {
        Cmd {
            program: PathBuf::from(if self.s.bash.is_empty() { "bash" } else { &self.s.bash }),
            args: vec!["-lc".to_string(), script.to_string()],
            cwd: settings::repo(&self.s),
            env: self.env(),
            label: label.to_string(),
        }
    }

    fn git(&self, args: Vec<String>, label: &str) -> Cmd {
        Cmd {
            program: PathBuf::from("git"),
            args,
            cwd: settings::repo(&self.s),
            env: self.env(),
            label: label.to_string(),
        }
    }

    fn run(&mut self, cmd: Cmd) {
        self.last = Some(cmd.clone());
        let line = jobs::display(&cmd.program, &cmd.args);
        jobs::note(&self.log, format!("{}: {line}", cmd.label));
        if self.s.save_logs {
            let mut g = self.log.lock().unwrap();
            if g.file.is_none() {
                let dir = settings::log_dir(&self.s);
                let _ = std::fs::create_dir_all(&dir);
                let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                let p = dir.join(format!("runs-{secs:08}.log"));
                g.file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&p)
                    .map(std::io::BufWriter::new)
                    .ok();
            }
        }
        match jobs::start(&self.log, &cmd.label, &cmd.program, &cmd.args, &cmd.cwd, &cmd.env) {
            Ok(r) => self.active.push(r),
            Err(e) => jobs::note(&self.log, e),
        }
        self.tab = Tab::Console;
    }

    fn kill_job(&mut self, i: usize) {
        if let Some(r) = self.active.get(i) {
            jobs::kill(r);
            jobs::note(&self.log, format!("killed {}", r.label));
        }
    }

    // ---------------------------------------------------------------- background

    fn rescan(&mut self) {
        let shared = self.scan.clone();
        {
            let mut g = shared.lock().unwrap();
            if g.busy {
                g.again = true; // files may have changed since that scan read them: poll() scans once more
                return;
            }
            g.busy = true;
        }
        let root = settings::repo(&self.s);
        let version = self.s.version.clone();
        std::thread::spawn(move || {
            // a scan that fails must not leave `busy` set, or every later Rescan does nothing
            let rows = std::panic::catch_unwind(|| repo::scan(&root, &version));
            let mut g = shared.lock().unwrap();
            if let Ok(rows) = rows {
                g.rows = rows;
                g.gen += 1;
            }
            g.busy = false;
        });
    }

    /// Read everything again: the function list, the reports and the level counts.
    fn rescan_all(&mut self) {
        self.refresh();
        self.refresh_bulk();
        self.rescan();
        let matched: usize = self.levels.iter().map(|l| l.matched).sum();
        let total: usize = self.levels.iter().map(|l| l.total).sum();
        jobs::note(&self.log, format!("rescan: {} levels, {matched} of {total} level functions matched", self.levels.len()));
    }

    /// The Rescan button, the same on every tab: shows that it is working, and when it last read the files.
    fn rescan_button(&mut self, ui: &mut egui::Ui) {
        let busy = self.scan.lock().unwrap().busy;
        let tip = "read the function lists, the match maps and the progress reports of the project folder again";
        if ui.add_enabled(!busy, egui::Button::new("Rescan")).on_hover_text(tip).clicked() {
            self.rescan_all();
        }
        if busy {
            ui.spinner();
        }
        let ago = self.read_at.elapsed().as_secs();
        let ago = match ago {
            0..=4 => "read just now".to_string(),
            5..=59 => format!("read {ago} s ago"),
            _ => format!("read {} min ago", ago / 60),
        };
        ui.label(RichText::new(ago).small().weak());
    }

    fn refresh(&mut self) {
        self.read_at = std::time::Instant::now();
        self.lv_disc = None;
        self.load_scanned();
        let root = settings::repo(&self.s);
        self.report = repo::parse_report(&root.join("progress").join("report.json"));
        self.pal = repo::parse_report(&root.join("progress").join("pal").join("report.json"));
        self.lv_cache.clear();
        self.levels_both = ["us", "pal"].map(|v| compute_levels(&root, &self.s.sweep_dir, v));
        self.levels = self.levels_both[usize::from(self.s.version == "pal")].clone();
        self.waves = repo::waves(&root);
        self.claim_list = claims_of(&root);
        let total = self.pal.as_ref().map(|r| r.overall.total_functions).unwrap_or(0);
        self.pal_cov = Self::pal_tree_coverage(&root, total);
        self.count_c_coded(root.clone());
        let note = self.ghidra_workdir().join("progress_check.txt");
        let written = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
        let reports = [root.join("progress").join("report.json"), root.join("progress").join("pal").join("report.json")];
        let old = reports.iter().any(|r| written(r) > written(&note));
        self.prog_note = current_note(&std::fs::read_to_string(&note).unwrap_or_default(), old);
        if self.wave_name.is_empty() {
            self.wave_name = self.waves.first().map(|w| w.name.clone()).unwrap_or_default();
        }
    }

    /// Count the plain C aside: the first count reads every matched file.
    fn count_c_coded(&mut self, root: PathBuf) {
        let (tx, rx) = std::sync::mpsc::channel();
        let seen = self.c_coded_seen.clone();
        std::thread::spawn(move || {
            let mut seen = seen.lock().unwrap_or_else(|e| e.into_inner());
            let _ = tx.send(["us", "pal"].map(|v| repo::c_coded(&root, v, &mut seen)));
        });
        self.c_coded_job = Some(rx);
    }

    fn poll(&mut self, ctx: &egui::Context) {
        match self.c_coded_job.as_ref().map(|j| j.try_recv()) {
            Some(Ok(n)) => {
                self.c_coded = Some(n);
                self.c_coded_job = None;
            }
            Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => self.c_coded_job = None,
            Some(Err(_)) => ctx.request_repaint_after(Duration::from_millis(200)),
            None => {}
        }
        // a batch works in its own threads: take what it finished, keep watching while it runs
        self.batch.poll(&self.log);
        if self.batch.running {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        {
            let g = self.scan.lock().unwrap();
            if g.gen != self.rows_gen {
                self.rows = g.rows.clone();
                self.rows_gen = g.gen;
            }
            if g.busy {
                ctx.request_repaint_after(Duration::from_millis(400));
            }
        }
        let again = {
            let mut g = self.scan.lock().unwrap();
            !g.busy && std::mem::take(&mut g.again)
        };
        if again {
            self.rescan();
        }
        for (job, out) in [(&mut self.agent_job, &mut self.agent_out), (&mut self.cross_job, &mut self.cross_out)] {
            match job.as_ref().map(|j| j.try_recv()) {
                Some(Ok(text)) => {
                    *out = text;
                    *job = None;
                }
                Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => *job = None,
                Some(Err(_)) => ctx.request_repaint_after(Duration::from_millis(200)),
                None => {}
            }
        }
        // a finished OpenRAC fetch changed the reports and the function list: show them at once
        let bulk = self.active.iter().find(|r| r.label == BULK_GHIDRA || r.label == SCAN_ALL || r.label == CHECK_FOUND || r.label == CROSS_CHECK).map(|r| r.done.load(Ordering::SeqCst));
        // recount while a bulk run writes tables, when it ends, and after a disc switch
        if bulk == Some(true) || self.bulk_ver != self.s.version || (bulk.is_some() && self.bulk_at.elapsed().as_secs() >= 5) {
            self.refresh_bulk();
            self.load_scanned();
        }
        // and so did anything that counts progress or writes the match map
        let updated = self.active.iter().any(|r| {
            (r.label == OPENRAC_FETCH || r.label == PROMOTE || r.label.starts_with("progress") || r.label.starts_with("match_map")) && r.done.load(Ordering::SeqCst)
        });
        // claims and waves are small tables: show what the command did to them
        let tables = self.active.iter().any(|r| (r.label.starts_with("claim") || r.label.starts_with("wave")) && r.done.load(Ordering::SeqCst));
        self.active.retain(|r| !r.done.load(Ordering::SeqCst));
        if tables {
            let root = settings::repo(&self.s);
            self.waves = repo::waves(&root);
            self.claim_list = claims_of(&root);
        }
        if updated {
            self.refresh();
            self.refresh_bulk();
            self.rescan();
        }
        if !self.active.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(300));
        }
        if self.ghidra_busy {
            let done = match &self.ghidra_job {
                Some(r) => r.done.load(Ordering::SeqCst),
                None => true,
            };
            if done {
                self.ghidra_job = None;
                self.ghidra_busy = false;
                self.ghidra_load();
                ctx.request_repaint();
            } else {
                ctx.request_repaint_after(Duration::from_millis(500));
            }
        }
    }

    // ---------------------------------------------------------------- side panel

    /// The game-folder picker: choose the folder, scan it for the Deadlocked
    /// binaries, pick one. Kirikae's "App to debug", but for rac4's elf/iso.
    fn game_section(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Game").default_open(true).show(ui, |ui| {
            ui.label(RichText::new("the Ratchet: Deadlocked binaries the tools work against").weak());
            folder_row(ui, "Game folder", "folder with the Deadlocked elf/iso (empty = repo baserom/)", &mut self.s.game_dir);
            ui.horizontal(|ui| {
                if ui.button("⟳ Scan").clicked() {
                    self.scan_games();
                }
                if ui.button("Browse…").clicked() {
                    let mut d = rfd::FileDialog::new();
                    if Path::new(&self.s.game_dir).is_dir() {
                        d = d.set_directory(&self.s.game_dir);
                    }
                    if let Some(p) = d.pick_folder() {
                        self.s.game_dir = p.to_string_lossy().into_owned();
                        self.scan_games();
                    }
                }
                ui.label(RichText::new(format!("{} found", self.game_files.len())).weak()).on_hover_text("ELFs and ISOs of the game in this folder and the folders below it");
            });
            ui.horizontal(|ui| {
                if let Some(i) = self.active.iter().position(|r| r.label == SCAN_ALL) {
                    ui.spinner();
                    ui.label(RichText::new("scanning all files; progress is on the Console tab").weak());
                    if ui.button("stop").on_hover_text("finished files are kept; the next scan continues").clicked() {
                        jobs::kill(&self.active[i]);
                    }
                } else {
                    let ready = !self.active.iter().any(|r| r.label == BULK_GHIDRA);
                    let tip = "find the functions of every file in the list with Ghidra: both discs and the boot programs. \
                               Finished files are kept, so it can be stopped and continued; \"redo finished ones\" does all of them again";
                    if ui.add_enabled(ready, egui::Button::new("Scan all with Ghidra")).on_hover_text(tip).clicked() {
                        self.scan_all();
                    }
                    ui.checkbox(&mut self.bulk_again, "redo finished ones");
                }
            });
            if !self.scanned_note.is_empty() {
                ui.label(RichText::new(&self.scanned_note).small().weak());
            }
            let current = if self.s.game_selected.is_empty() {
                "(none)".to_string()
            } else {
                self.game_files
                    .iter()
                    .find(|(_, p)| p.to_string_lossy() == *self.s.game_selected)
                    .map(|(n, _)| n.clone())
                    .unwrap_or_else(|| {
                        Path::new(&self.s.game_selected)
                            .file_name()
                            .map(|f| f.to_string_lossy().into_owned())
                            .unwrap_or_else(|| self.s.game_selected.clone())
                    })
            };
            egui::ComboBox::from_id_salt("game_binary")
                .selected_text(current)
                .show_ui(ui, |ui| {
                    for (name, p) in self.game_files.clone() {
                        let sel = self.s.game_selected == p.to_string_lossy();
                        let label = match self.scanned.get(&*p.to_string_lossy()) {
                            Some(what) => format!("{name}   {what}"),
                            None => name,
                        };
                        if ui.selectable_label(sel, label).on_hover_text(p.display().to_string()).clicked() {
                            self.select_game(&p);
                        }
                    }
                });
            if self.s.game_selected.is_empty() {
                ui.label(RichText::new("no game binary selected; scan a folder with SCUS_974.65.elf/.iso").small().weak());
            } else {
                ui.label(RichText::new(&self.s.game_selected).small().weak());
            }
        });
    }

    /// The Kirikae-style tools switches panel: every rac4 decomp tool with an
    /// enable/disable switch, its flag/option switches, and a run button.
    fn tools_section(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Tools").default_open(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!(
                    "Bulk Ghidra analysis ({}): {} functions across {} ELF{}",
                    self.s.version.to_uppercase(),
                    self.bulk_funcs,
                    self.bulk_elfs,
                    if self.bulk_elfs == 1 { "" } else { "s" }
                )).strong());
                if ui.small_button("rescan").on_hover_text(format!("re-count the tables in {}", self.bulk_dir().display())).clicked() {
                    self.refresh_bulk();
                    jobs::note(
                        &self.log,
                        format!("bulk Ghidra: {} functions across {} ELFs in {}", self.bulk_funcs, self.bulk_elfs, self.bulk_dir().display()),
                    );
                }
            });
            ui.horizontal(|ui| {
                let run = self.active.iter().position(|r| r.label == BULK_GHIDRA || r.label == SCAN_ALL);
                match run {
                    Some(i) => {
                        ui.spinner();
                        ui.label(RichText::new(format!("analyzing {}, {}progress is on the Console tab", self.bulk_run_name(), self.bulk_done_text())).weak());
                        if ui.button("stop").on_hover_text("finished programs are kept; the next run continues").clicked() {
                            jobs::kill(&self.active[i]);
                        }
                    }
                    None => {
                        self.bulk_buttons(ui);
                        ui.checkbox(&mut self.bulk_again, "redo finished ones");
                    }
                }
            });
            ui.label(RichText::new("the rac4 decomp tools: flip one on, set its flags, press ▶").weak());
            ui.horizontal(|ui| {
                if ui.button("All off").clicked() {
                    for k in toolkit::all_keys() {
                        self.s.tool_sw.entry(k).or_default().on = false;
                    }
                }
                let n = toolkit::TOOLS.iter().filter(|t| self.s.sw_on(&toolkit::enable_key(t))).count();
                ui.label(format!("{n} tool(s) on"));
            });
            ui.add(egui::TextEdit::singleline(&mut self.tool_filter).hint_text("filter tools…").desired_width(f32::INFINITY));
            ui.separator();
            let filter = self.tool_filter.to_ascii_lowercase();
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                for tool in toolkit::TOOLS {
                    if !filter.is_empty()
                        && !tool.name.to_ascii_lowercase().contains(&filter)
                        && !tool.id.to_ascii_lowercase().contains(&filter)
                    {
                        continue;
                    }
                    self.tool_row(ui, tool);
                }
            });
        });
    }

    /// One tool row: enable switch, name, run button, and its option switches.
    fn tool_row(&mut self, ui: &mut egui::Ui, tool: &Tool) {
        let enabled = self.s.sw_on(&toolkit::enable_key(tool));
        let dark = ui.visuals().dark_mode;
        ui.group(|ui| {
            ui.horizontal(|ui| {
                {
                    let st = self.s.tool_sw.entry(toolkit::enable_key(tool)).or_default();
                    toggle_switch(ui, &mut st.on).on_hover_text(format!(
                        "{}\n\non = its ▶ run button works and its flags apply",
                        tool.name
                    ));
                }
                let name = if enabled {
                    RichText::new(tool.name).strong().color(Color32::from_rgb(110, 200, 130))
                } else {
                    RichText::new(tool.name)
                };
                ui.label(name).on_hover_text(tool.help);
                let run = ui
                    .add_enabled(enabled, egui::Button::new(RichText::new("▶").strong()))
                    .on_hover_text(format!("run {} with the current flags", tool.name));
                if run.clicked() {
                    self.run_tool(tool);
                }
            });
            if enabled && !tool.opts.is_empty() {
                ui.indent(tool.id, |ui| {
                    for opt in tool.opts {
                        self.tool_opt_row(ui, tool, opt);
                    }
                });
            }
            if !enabled {
                ui.label(RichText::new("switched off").small().weak());
            }
        });
        let _ = dark;
    }

    /// One option switch inside a tool: a flag toggle, a value field, or free text.
    fn tool_opt_row(&mut self, ui: &mut egui::Ui, tool: &Tool, opt: &ToolOpt) {
        let key = toolkit::opt_key(tool, opt);
        ui.horizontal(|ui| {
            match opt.kind {
                OptKind::Flag(_) => {
                    let st = self.s.tool_sw.entry(key).or_default();
                    toggle_switch(ui, &mut st.on).on_hover_text(opt.help);
                    ui.label(RichText::new(opt.label).small());
                }
                OptKind::Value(hint) => {
                    let st = self.s.tool_sw.entry(key).or_default();
                    toggle_switch(ui, &mut st.on).on_hover_text(opt.help);
                    ui.add(egui::TextEdit::singleline(&mut st.value).desired_width(55.0).hint_text(hint));
                    ui.label(RichText::new(opt.label).small());
                }
                OptKind::Text(hint) => {
                    let st = self.s.tool_sw.entry(key).or_default();
                    ui.add(egui::TextEdit::singleline(&mut st.value).desired_width(90.0).hint_text(hint));
                    ui.label(RichText::new(opt.label).small());
                }
            }
        });
    }

    /// External reverse-engineering resources (open in the browser on click).
    fn resources_section(&mut self, ui: &mut egui::Ui) {
        let _ = self;
        egui::CollapsingHeader::new("Resources").default_open(false).show(ui, |ui| {
            ui.label(RichText::new("external PS2 / function-discovery tools & reads (click to open)").weak());
            ui.add_space(2.0);
            ui.strong("PS2 / Ratchet: Deadlocked");
            let ps2 = [
                ("Chaos Compiler Collection — PS2 RE tools (stdump symbols → Ghidra)", "https://github.com/wagrenier/ccc-wag"),
                ("ghidra-emotionengine — PS2 MIPS processor module for Ghidra", "https://github.com/beardypig/ghidra-emotionengine"),
                ("ps2disSharp — PS2 disassembler + PCSX2 debugger", "https://github.com/harryhardcastle/ps2disSharp"),
                ("PCSX2 debugger docs — live memory/CPU inspection", "https://pcsx2.net/docs/advanced/debugger/"),
                ("pcsx2-cheats — tested .pnach memory patches", "https://github.com/IRISHDEVELOPERDEV/pcsx2-cheats"),
                ("chistianh/rac-deadlocked-decomp — parallel Deadlocked decomp", "https://github.com/chistianh/rac-deadlocked-decomp"),
            ];
            for (label, url) in ps2 {
                if ui.link(RichText::new(label).small()).clicked() {
                    open_url(url);
                }
            }
            ui.add_space(4.0);
            ui.strong("Discovering functions by algorithm");
            let algo = [
                ("Diaphora — binary / function diffing & similarity", "https://github.com/joxeankoret/diaphora"),
                ("Ghidrautorename — auto-name functions from strings", "https://github.com/sneaXOR/Ghidrautorename"),
                ("decomp-skills — matching-decomp agent skills (PS2)", "https://github.com/Ketbome/decomp-skills"),
                ("Topology-aware CFG hashing (paper)", "https://arxiv.org/abs/2004.06563"),
            ];
            for (label, url) in algo {
                if ui.link(RichText::new(label).small()).clicked() {
                    open_url(url);
                }
            }
        });
    }

    // ---------------------------------------------------------------- ghidra

    /// Where the bulk tables of the selected disc are.
    fn bulk_dir(&self) -> PathBuf {
        PathBuf::from(self.s.sweep_dir.trim()).join(&self.s.version)
    }

    /// Count the bulk tables of the selected disc: one functions_<program>.tsv
    /// per ELF, one row per function (ghidra/bulk_analyze.py writes them).
    fn refresh_bulk(&mut self) {
        let (mut funcs, mut elfs) = (0usize, 0usize);
        if let Ok(rd) = std::fs::read_dir(self.bulk_dir()) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("functions_") && name.ends_with(".tsv") {
                    elfs += 1;
                    if let Ok(content) = std::fs::read_to_string(entry.path()) {
                        funcs += content.lines().filter(|l| !l.trim().is_empty()).count();
                    }
                }
            }
        }
        self.bulk_funcs = funcs;
        self.bulk_elfs = elfs;
        self.bulk_ver = self.s.version.clone();
        self.bulk_at = std::time::Instant::now();
        self.load_found();
    }

    /// Read what check_found.py wrote about the selected disc, when it changed.
    fn load_found(&mut self) {
        let tables = PathBuf::from(self.s.sweep_dir.trim());
        self.found_both = ["us", "pal"]
            .iter()
            .map(|v| {
                let text = std::fs::read_to_string(tables.join(v).join("check").join("programs.tsv")).unwrap_or_default();
                (v.to_string(), text.lines().filter_map(FoundProgram::parse).collect())
            })
            .collect();
        self.ghidra_c = ["us", "pal"]
            .iter()
            .filter_map(|v| {
                let text = std::fs::read_to_string(tables.join(v).join("c").join("summary.txt")).ok()?;
                let n: Vec<usize> = text.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                Some((v.to_string(), n.try_into().ok()?))
            })
            .collect();
        let cross = tables.join("cross_check.json");
        let now = std::fs::metadata(&cross).and_then(|m| m.modified()).map(|t| format!("{t:?}")).unwrap_or_default();
        if now != self.cross.when {
            self.cross = CrossCheck::read(&cross);
        }
        let dir = self.bulk_dir().join("check");
        let when = std::fs::metadata(dir.join("programs.tsv"))
            .and_then(|m| m.modified())
            .map(|m| format!("{} {:?}", self.s.version, m))
            .unwrap_or_default();
        if when == self.found_when {
            return;
        }
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
        self.found = read("programs.tsv").lines().filter_map(FoundProgram::parse).collect();
        self.found_rows = read("found.tsv").lines().filter_map(FoundRow::parse).collect();
        self.found_new = read("new_functions.tsv").lines().count();
        self.found_when = when;
    }

    /// Compare the tables on disk with our catalogue again, without running Ghidra.
    fn check_found(&mut self) {
        let wd = self.ghidra_workdir();
        let script = wd.join("check_found.py");
        if let Err(e) = write_ghidra_scripts(&wd) {
            jobs::note(&self.log, format!("check: could not write its script: {e}"));
            return;
        }
        let args = vec![
            script.display().to_string(),
            "--repo".to_string(),
            settings::repo(&self.s).display().to_string(),
            "--out".to_string(),
            self.s.sweep_dir.trim().to_string(),
            "--version".to_string(),
            self.s.version.clone(),
        ];
        let c = self.py(args, CHECK_FOUND);
        self.run(c);
    }

    /// What the bulk Ghidra run found, against our own catalogue. Updates by itself when a run ends.
    fn found_tab(&mut self, ui: &mut egui::Ui) {
        let running = self.active.iter().any(|r| r.label == BULK_GHIDRA || r.label == SCAN_ALL);
        let checking = self.active.iter().any(|r| r.label == CHECK_FOUND);
        ui.horizontal(|ui| {
            ui.label(RichText::new("version").weak());
            for (v, name) in [("us", "US (SCUS_974.65)"), ("pal", "PAL (SCES_532.85)")] {
                if ui.selectable_label(self.s.version == v, name).clicked() {
                    self.s.version = v.to_string();
                }
            }
            ui.separator();
            if running {
                ui.spinner();
                ui.label(RichText::new(format!("analyzing {}, {}this tab updates when the run ends", self.bulk_run_ver.to_uppercase(), self.bulk_done_text())).weak());
            } else {
                self.bulk_buttons(ui);
                let tip = "compare the tables on disk with our catalogue again, without running Ghidra";
                if ui.add_enabled(!checking && self.bulk_elfs > 0, egui::Button::new("Check again")).on_hover_text(tip).clicked() {
                    self.check_found();
                }
            }
        });
        if self.found.is_empty() {
            ui.label(if self.bulk_elfs > 0 {
                "The tables of this disc are not checked yet. A run checks them when it ends; \"Check again\" does it now."
            } else {
                "No bulk Ghidra analysis of this disc yet. \"Analyze all\" starts one."
            });
            return;
        }
        readable_bars(ui);
        let dark = ui.visuals().dark_mode;
        let edge = ui.clip_rect().right().min(ui.max_rect().right()) - 14.0;
        let fit = move |ui: &egui::Ui, after: f32| (edge - ui.cursor().left() - after).max(60.0);
        let sum = |f: fn(&FoundProgram) -> usize| self.found.iter().map(f).sum::<usize>();
        let (ours, good, size) = (sum(|p| p.ours), sum(|p| p.confirmed), sum(|p| p.size));
        let (missed, rejected, review) = (sum(|p| p.missed), sum(|p| p.rejected), sum(|p| p.review));
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("found {:.1}%", 100.0 * (good + size) as f64 / ours.max(1) as f64)).strong());
            let w = fit(ui, 0.0);
            ui.add(
                Bar::new(share(good + size, ours))
                    .desired_width(w)
                    .text(format!("{} of our {} functions, over {} programs", good + size, ours, self.found.len()))
                    .fill(bar_fill(true, dark)),
            );
        });
        ui.label(
            RichText::new("Each find is checked against our catalogue. A new one counts only if it fits a gap and its code passes; our catalogue is not changed.")
                .weak(),
        );
        ui.separator();
        egui::ScrollArea::vertical().id_salt("found-programs").max_height(ui.available_height() * 0.5).auto_shrink([false, true]).show(ui, |ui| {
            for p in &self.found {
                ui.horizontal(|ui| {
                    // a cell of its own width, so that the bars start in one line
                    let left = ui.cursor().left();
                    ui.label(RichText::new(&p.name).monospace().small());
                    ui.add_space((left + 160.0 - ui.cursor().left()).max(0.0));
                    ui.label(RichText::new(format!("{}/{}", p.confirmed + p.size, p.ours)).monospace().small());
                    ui.add_space((left + 250.0 - ui.cursor().left()).max(0.0));
                    let w = fit(ui, 190.0);
                    ui.add(Bar::new(share(p.confirmed + p.size, p.ours)).desired_width(w));
                    ui.label(RichText::new(format!("{:>3} new {:>4} rejected", p.new, p.rejected)).monospace().small().weak());
                });
            }
        });
        ui.separator();
        ui.horizontal(|ui| {
            for (key, label) in [
                ("new", format!("new ({})", self.found_new)),
                ("review", format!("our catalogue may be wrong ({review})")),
                ("rejected", format!("rejected ({rejected})")),
                ("size", format!("other size ({size})")),
                ("missed", format!("missed by Ghidra ({missed})")),
            ] {
                ui.selectable_value(&mut self.found_show, key.to_string(), label);
            }
            ui.add(egui::TextEdit::singleline(&mut self.found_filter).hint_text("filter…").desired_width(180.0));
        });
        let want = self.found_filter.trim().to_lowercase();
        let idx: Vec<usize> = (0..self.found_rows.len())
            .filter(|&i| self.found_rows[i].state == self.found_show && (want.is_empty() || self.found_rows[i].text.to_lowercase().contains(&want)))
            .collect();
        if idx.is_empty() {
            ui.label(RichText::new(if want.is_empty() && self.found_show == "new" { "nothing new: our catalogue already has every function that passed" } else { "none" }).weak());
        }
        egui::ScrollArea::vertical().id_salt("found-rows").auto_shrink([false, false]).show_rows(ui, 18.0, idx.len(), |ui, range| {
            for k in range {
                ui.label(RichText::new(&self.found_rows[idx[k]].text).monospace().small());
            }
        });
    }

    /// One button per disc. The disc is selected too, so the counts and the Found tab show its run.
    fn bulk_buttons(&mut self, ui: &mut egui::Ui) {
        for version in ["us", "pal"] {
            let tip = "run Ghidra on main, frontbin and every level of this disc; \
                       finished programs are kept, so it can be stopped and continued";
            if ui.button(format!("Analyze all {}", version.to_uppercase())).on_hover_text(tip).clicked() {
                self.s.version = version.to_string();
                self.bulk_analyze();
            }
        }
    }

    /// How many tables there are, while the disc being analysed is the one shown.
    fn bulk_done_text(&self) -> String {
        if self.bulk_run_ver == self.s.version { format!("{} tables; ", self.bulk_elfs) } else { String::new() }
    }

    fn bulk_run_name(&self) -> String {
        if self.active.iter().any(|r| r.label == SCAN_ALL) { "all files".to_string() } else { self.bulk_run_ver.to_uppercase() }
    }

    /// Every file of the Game list through Ghidra (ghidra/scan_all.py).
    fn scan_all(&mut self) {
        self.scan_games();
        if self.game_files.is_empty() {
            jobs::note(&self.log, "scan all: no game files in the game folder".to_string());
            return;
        }
        let wd = self.ghidra_workdir();
        let list = wd.join("scan_all_files.txt");
        let text: String = self.game_files.iter().map(|(_, p)| format!("{}\n", p.display())).collect();
        if let Err(e) = std::fs::create_dir_all(&wd).and_then(|_| std::fs::write(&list, text)) {
            jobs::note(&self.log, format!("scan all: could not write its list: {e}"));
            return;
        }
        let more = ["--files".to_string(), list.display().to_string(), "--result".to_string(), wd.join("scan_all.txt").display().to_string()];
        self.bulk_start("scan_all.py", SCAN_ALL, &more);
    }

    /// What the last scan of all files said (scan_all.txt).
    fn load_scanned(&mut self) {
        let text = std::fs::read_to_string(self.ghidra_workdir().join("scan_all.txt")).unwrap_or_default();
        let mut lines = text.lines();
        self.scanned_note = lines.next().unwrap_or_default().to_string();
        self.scanned = lines
            .filter_map(|l| {
                let mut c = l.split('\t');
                let (path, state, functions) = (c.next()?, c.next()?, c.next()?);
                let what = match state {
                    "image" => "disc image".to_string(),
                    "missing" => "no result".to_string(),
                    "same" => format!("{functions} functions (a copy)"),
                    _ => format!("{functions} functions"),
                };
                Some((path.to_string(), what))
            })
            .collect();
    }

    /// Analyse every program of the selected disc (ghidra/bulk_analyze.py).
    fn bulk_analyze(&mut self) {
        let more = ["--version".to_string(), self.s.version.clone()];
        self.bulk_start("bulk_analyze.py", BULK_GHIDRA, &more);
    }

    fn bulk_start(&mut self, script: &str, label: &str, more: &[String]) {
        self.bulk_run_ver = self.s.version.clone();
        if !is_ghidra_install(Path::new(self.s.ghidra_dir.trim())) {
            self.s.ghidra_dir = detect_ghidra();
        }
        if self.s.sweep_dir.trim().is_empty() {
            self.s.sweep_dir = settings::default_sweep_dir();
        }
        let wd = self.ghidra_workdir();
        let (script, dump) = (wd.join(script), wd.join("rac4_dump_functions.py"));
        let written = write_ghidra_scripts(&wd)
            .and_then(|_| std::fs::write(&dump, GHIDRA_DUMP_PY));
        if let Err(e) = written {
            jobs::note(&self.log, format!("bulk Ghidra: could not write its scripts: {e}"));
            return;
        }
        let mut args = vec!["-u".to_string(), script.display().to_string()];
        for (flag, value) in [
            ("--ghidra", self.s.ghidra_dir.trim().to_string()),
            ("--repo", settings::repo(&self.s).display().to_string()),
            ("--out", self.s.sweep_dir.trim().to_string()),
            ("--dump", dump.display().to_string()),
        ] {
            args.push(flag.to_string());
            args.push(value);
        }
        args.extend_from_slice(more);
        if self.bulk_again {
            args.push("--again".to_string());
        }
        let c = self.py(args, label);
        self.run(c);
    }

    fn ghidra_workdir(&self) -> PathBuf {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        PathBuf::from(local).join("rac4-workbench").join("ghidra")
    }

    fn ghidra_default_elf(&self) -> PathBuf {
        let repo = settings::repo(&self.s);
        let primary = repo.join("baserom").join(&self.s.version).join("main.elf");
        if primary.is_file() {
            return primary;
        }
        // fall back to the other version's dump if the selected one isn't there
        let other = if self.s.version == "pal" { "us" } else { "pal" };
        let alt = repo.join("baserom").join(other).join("main.elf");
        if alt.is_file() {
            return alt;
        }
        primary
    }

    /// Run Ghidra headless (via PyGhidra) on the chosen ELF and dump every
    /// function's extent to a TSV; poll() loads it when the job finishes.
    fn ghidra_analyze(&mut self) {
        let ghidra = PathBuf::from(self.s.ghidra_dir.trim());
        let headless = ghidra.join("support").join("analyzeHeadless.bat").is_file()
            || ghidra.join("support").join("analyzeHeadless").is_file();
        if self.s.ghidra_dir.trim().is_empty() || !headless {
            self.ghidra_status = format!("Ghidra not found at '{}'", self.s.ghidra_dir);
            jobs::note(&self.log, self.ghidra_status.clone());
            return;
        }
        let elf = if self.s.ghidra_elf.trim().is_empty() {
            self.ghidra_default_elf()
        } else {
            PathBuf::from(self.s.ghidra_elf.trim())
        };
        if !elf.is_file() {
            self.ghidra_status = format!("ELF not found: {}", elf.display());
            jobs::note(&self.log, self.ghidra_status.clone());
            return;
        }
        let wd = self.ghidra_workdir();
        // start from a clean Ghidra project each run so re-analysing the same
        // ELF does not fail with "file already imported".
        let _ = std::fs::remove_dir_all(wd.join("proj"));
        if let Err(e) = std::fs::create_dir_all(wd.join("proj")) {
            self.ghidra_status = format!("could not create work dir: {e}");
            return;
        }
        let script = wd.join("rac4_dump_functions.py");
        if let Err(e) = std::fs::write(&script, GHIDRA_DUMP_PY) {
            self.ghidra_status = format!("could not write the Ghidra script: {e}");
            return;
        }
        let out = wd.join("rac4_functions.tsv");
        let _ = std::fs::remove_file(&out);
        let python = settings::python_for(&self.s);
        let args: Vec<String> = vec![
            "-m".to_string(),
            "pyghidra.ghidra_launch".to_string(),
            "--install-dir".to_string(),
            ghidra.display().to_string(),
            "ghidra.app.util.headless.AnalyzeHeadless".to_string(),
            wd.join("proj").display().to_string(),
            "rac4".to_string(),
            "-import".to_string(),
            elf.display().to_string(),
            "-postScript".to_string(),
            script.display().to_string(),
            "-scriptPath".to_string(),
            wd.display().to_string(),
        ];
        let mut env = self.env();
        env.push(("RAC4_GHIDRA_OUT".to_string(), out.display().to_string()));
        let elf_name = elf
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_else(|| elf.display().to_string());
        self.ghidra_status = format!("analyzing {elf_name} with Ghidra — this takes a few minutes…");
        jobs::note(&self.log, format!("ghidra: analyzing {elf_name}"));
        match jobs::start(&self.log, "ghidra", &python, &args, &settings::repo(&self.s), &env) {
            Ok(r) => {
                self.ghidra_job = Some(r);
                self.ghidra_busy = true;
            }
            Err(e) => {
                jobs::note(&self.log, e.clone());
                self.ghidra_status = e;
            }
        }
    }

    /// Read the TSV Ghidra wrote into the results table.
    fn ghidra_load(&mut self) {
        let out = self.ghidra_workdir().join("rac4_functions.tsv");
        match std::fs::read_to_string(&out) {
            Ok(text) => {
                let mut funcs = Vec::new();
                for line in text.lines() {
                    let mut cols = line.split('\t');
                    let name = cols.next().unwrap_or("").trim().to_string();
                    let start = cols.next().unwrap_or("").trim().to_string();
                    let end = cols.next().unwrap_or("").trim().to_string();
                    let size = cols.next().unwrap_or("0").trim().parse::<u64>().unwrap_or(0);
                    // newer dumps add an opcode-structure hash in column 5; older
                    // 4-column files simply leave it empty
                    let struct_hash = cols.next().unwrap_or("").trim().to_string();
                    if !name.is_empty() {
                        funcs.push(GhidraFn { name, start, end, size, struct_hash });
                    }
                }
                let n = funcs.len();
                self.ghidra_funcs = funcs;
                self.ghidra_status = format!("loaded {n} functions from Ghidra");
                jobs::note(&self.log, format!("ghidra: loaded {n} functions"));
            }
            Err(e) => self.ghidra_status = format!("analysis finished but no results yet ({e})"),
        }
    }

    fn ghidra_export(&mut self) {
        if self.ghidra_funcs.is_empty() {
            self.ghidra_status = "nothing to export — run an analysis first".to_string();
            return;
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name("rac4_ghidra_functions.tsv")
            .add_filter("TSV", &["tsv"])
            .save_file()
        {
            let mut text = String::from("name\tstart\tend\tsize\n");
            for f in &self.ghidra_funcs {
                text.push_str(&format!("{}\t{}\t{}\t{}\n", f.name, f.start, f.end, f.size));
            }
            match std::fs::write(&path, text) {
                Ok(_) => {
                    self.ghidra_status = format!("exported {} functions to {}", self.ghidra_funcs.len(), path.display());
                    jobs::note(&self.log, self.ghidra_status.clone());
                }
                Err(e) => self.ghidra_status = format!("export failed: {e}"),
            }
        }
    }

    /// Rac4 decomp agent: drives tools/decomp_agent_tool.py (discover, decode,
    /// verify via try_func, promote/batch) plus the struct/offset inspector and
    /// texture scans. Output lands in the pane below the buttons.
    fn agent_tab(&mut self, ui: &mut egui::Ui) {
        let py = settings::python_for(&self.s);
        let repo = settings::repo(&self.s);
        let tool = repo.join("tools").join("decomp_agent_tool.py");
        ui.horizontal(|ui| {
            for (label, arg) in [
                ("Status", "--status"),
                ("Discover .s", "--discover 256"),
                ("Discover .c", "--discover-c 256"),
                ("Scan textures", "--scan-textures"),
                ("Batch commit", "--batch-commit --force-commit"),
            ] {
                if ui.add_enabled(self.agent_job.is_none(), egui::Button::new(label)).clicked() {
                    self.agent_run(&py, &tool, &repo, arg);
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Struct / offset:");
            ui.text_edit_singleline(&mut self.agent_query);
            let q = self.agent_query.trim().to_string();
            if ui.button("Lookup").clicked() && !q.is_empty() {
                self.agent_run(&py, &tool, &repo, &format!("--lookup-struct {q}"));
            }
        });
        ui.horizontal(|ui| {
            ui.label("Exemplars for:");
            ui.monospace(self.try_func.trim());
            let f = self.try_func.trim().to_string();
            if ui.button("Show").clicked() && !f.is_empty() {
                self.agent_run(&py, &tool, &repo, &format!("--exemplars {f}"));
            }
        });
        ui.label(
            RichText::new(
                "rac4-decomp agent: discover -> decode -> draft C -> verify (tools/try_func.py) -> \
                 promote/batch-commit. MCP server: tools/rac4_mcp_server.py (register via \
                 tools/install_decomp_agent.py). Tool output below.",
            )
            .weak(),
        );
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.agent_out)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .hint_text("tool output"),
                );
            });
    }

    /// Run a tool without stopping the window; poll() puts what it printed in the tab.
    fn run_aside(&self, py: &Path, tool: &Path, repo: &Path, args: Vec<String>) -> std::sync::mpsc::Receiver<String> {
        let (tx, rx) = std::sync::mpsc::channel();
        let (py, tool, repo, env) = (py.to_path_buf(), tool.to_path_buf(), repo.to_path_buf(), self.env());
        std::thread::spawn(move || {
            let line = jobs::display(&tool, &args);
            let done = std::process::Command::new(&py)
                .arg(&tool)
                .args(&args)
                .envs(env)
                .current_dir(&repo)
                .stdin(std::process::Stdio::null())
                .creation_flags(jobs::CREATE_NO_WINDOW)
                .output();
            let _ = tx.send(match done {
                Ok(o) => format!(
                    "$ {line}\n\n{}\n{}\n[{}]",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr),
                    jobs::exit_text(o.status)
                ),
                Err(e) => format!("$ {line}\n\ncould not start: {e}"),
            });
        });
        rx
    }

    fn agent_run(&mut self, py: &Path, tool: &Path, repo: &Path, arg: &str) {
        let mut args: Vec<String> = vec!["--repo".to_string(), repo.display().to_string()];
        args.extend(arg.split_whitespace().map(str::to_string));
        self.agent_out = format!("$ {}\n\nrunning…", jobs::display(tool, &args));
        self.agent_job = Some(self.run_aside(py, tool, repo, args));
    }

    /// Cross-port tab: join the RAC4 catalogues against a public decomp donor
    /// (rac2-decomp-master next to the repo) by structural fingerprint. Output
    /// lands in build/crossport/ for the agent tools to consume.
    /// Static porting methodology guides, embedded from guides/ at compile time.
    fn guides_tab(&mut self, ui: &mut egui::Ui) {
        const GUIDES: &[(&str, &str)] = &[
            ("libm matching (core_text)", include_str!("../guides/libm-matching.md")),
            ("shared overlay matching (L00)", include_str!("../guides/shared-overlay-matching.md")),
            ("diff-guided solver (try_func.py --solve)", include_str!("../guides/diff-guided-solver.md")),
        ];
        ui.heading("Porting guides");
        ui.label("Methodology notes for deriving matches; rendered as plain text.");
        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (title, text) in GUIDES {
                ui.strong(*title);
                ui.add(egui::Label::new(egui::RichText::new(*text).monospace()).wrap());
                ui.separator();
            }
        });
    }

    /// The batch processor: pick a folder, a file pattern and an operation and it
    /// works the whole list with several threads, checkpointing each finished file.
    fn batch_tab(&mut self, ui: &mut egui::Ui) {
        self.batch.tab(ui, &self.log);
    }

    /// The tool reference: what every repo tool the workbench drives does, its
    /// base code, its commands and its panel switches. Embedded from TOOLS.md at
    /// compile time so the tab and the repo page never drift.
    fn tools_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Tool reference");
        ui.label("Every repo tool the workbench drives: functions, base code, commands and switches; rendered as plain text.");
        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add(egui::Label::new(
                egui::RichText::new(include_str!("../TOOLS.md")).monospace(),
            ).wrap());
        });
    }

    fn crossport_tab(&mut self, ui: &mut egui::Ui) {
        let py = settings::python_for(&self.s);
        let repo = settings::repo(&self.s);
        let tool = repo.join("tools").join("crossport_tool.py");
        ui.horizontal(|ui| {
            for (label, arg) in [
                ("Status", "--status"),
                ("Index donor", "--index"),
                ("Match", "--match --only-open --worklist"),
                ("Match (all sizes)", "--match --only-open --min-size 0 --worklist"),
            ] {
                if ui.add_enabled(self.cross_job.is_none(), egui::Button::new(label)).clicked() {
                    self.crossport_run(&py, &tool, &repo, arg);
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Find (RAC4 func):");
            ui.text_edit_singleline(&mut self.cross_query);
            let q = self.cross_query.trim().to_string();
            if ui.button("Candidates").clicked() && !q.is_empty() {
                self.crossport_run(&py, &tool, &repo, &format!("--find {q}"));
            }
            if ui.button("Reverse").clicked() && !q.is_empty() {
                self.crossport_run(&py, &tool, &repo, &format!("--donor-func {q}"));
            }
            if ui.button("Name").clicked() && !q.is_empty() {
                self.crossport_run(&py, &tool, &repo, &format!("--name {q}"));
            }
        });
        ui.label(
            RichText::new(
                "crossport_tool.py: donor catalogues keyed by structural fingerprint; \
                 candidates only — acceptance still needs tools/try_func.py against RAC4 retail. \
                 Output: build/crossport/matches.tsv + .json + worklist.tsv (ranked)",
            )
            .weak(),
        );
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.cross_out)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .hint_text("tool output"),
                );
            });
    }

    fn crossport_run(&mut self, py: &Path, tool: &Path, repo: &Path, arg: &str) {
        let mut args: Vec<String> = Vec::new();
        args.extend(arg.split_whitespace().map(str::to_string));
        self.cross_out = format!("$ {}\n\nrunning…", jobs::display(tool, &args));
        self.cross_job = Some(self.run_aside(py, tool, repo, args));
    }

    /// Recompiler data from ratchet-gladiator-native: pre-generated recompiled
    /// crates, bounds/stubs tables, and pointers into the cloned recompiler repos.
    fn recomp_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Recompiler data (ratchet-gladiator-native)");
        ui.label(
            RichText::new(
                "Static-recompiled game code + tables fetched from the gladiator-native recompiler. \
                 recgen's ISO reader gates on SCES-50916 / SCUS-97199, so fresh full-game runs need \
                 the disc-reader adaptation; the pre-generated crates and bounds below are usable now.",
            )
            .weak(),
        );
        ui.separator();
        let Some(recomp) = settings::recompilers() else {
            ui.label("The recompiler projects are not on this PC. They are optional; nothing else needs them.");
            ui.label(RichText::new("To use this tab, put them in a folder named \"recompilers\" beside rac4-workbench.").weak());
            return;
        };
        let port = recomp.join("ratchet-gladiator-native").join("port");
        let rec = port.join("gen_gl").join("rec");
        let out = recomp.join("rac4-rec-data");
        let n_crates = std::fs::read_dir(&rec)
            .map(|rd| rd.filter_map(|e| e.ok()).filter(|e| e.path().is_dir()).count())
            .unwrap_or(0);
        let n_pal = std::fs::read_to_string(port.join("fn_bounds_gl.tsv"))
            .map(|s| s.lines().count())
            .unwrap_or(0);
        let n_us = std::fs::read_to_string(out.join("fn_bounds_us.tsv"))
            .map(|s| s.lines().count())
            .unwrap_or(0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("rec crates: {n_crates} (boot + level 1, pre-generated)")).strong());
            ui.label(RichText::new(format!("PAL bounds: {n_pal}")).weak());
            ui.label(RichText::new(format!("US bounds: {n_us}")).weak());
        });
        ui.horizontal(|ui| {
            if ui.button("Open rec data").clicked() {
                open_folder(&self.log, &out);
            }
            if ui.button("Open port dir").clicked() {
                open_folder(&self.log, &port);
            }
        });
        ui.separator();
        ui.label(RichText::new("crates").strong());
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            if let Ok(rd) = std::fs::read_dir(&rec) {
                let mut names: Vec<String> = rd
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().is_dir())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                for n in names {
                    ui.label(RichText::new(n).monospace().small());
                }
            } else {
                ui.label(RichText::new("no rec crates found").weak());
            }
        });
    }

    /// Dependencies tab: which recompiler projects are on disk, their licenses,
    /// and the build prerequisites detected on this machine.
    fn deps_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Dependencies — recompiler projects & build prerequisites");
        ui.separator();
        let recomp = settings::recompilers().unwrap_or_default();
        let projects: &[(&str, &str, &str)] = &[
            ("ratchet-gladiator-native", "GPLv3", "Ratchet: Gladiator native AOT + wgpu; recgen tool + 262 pre-gen crates; ISO reader gated on SCES-50916/97199"),
            ("ps2-native-recomp", "MIT", "General PS2 recompiler (C++ native Windows/Linux); the only one here whose code can be adapted into C"),
            ("PS2Recomp", "GPL", "Toolkit (ps2xRuntime + ps2xIOP) for building custom native ports from USA/PAL ELFs"),
            ("OpenRAC / rac4-decomp", "-", "This repo: C decompilation port; fn_bounds_us.tsv + stubs_us.txt joined from its map.tsv pair"),
        ];
        egui::Grid::new("deps_projects").striped(true).show(ui, |ui| {
            ui.strong("project");
            ui.strong("license");
            ui.strong("on disk");
            ui.strong("role / notes");
            ui.end_row();
            for (name, lic, role) in projects {
                ui.label(*name);
                ui.label(*lic);
                let present = if *name == "OpenRAC / rac4-decomp" {
                    true
                } else if *name == "PS2Recomp" {
                    settings::ps2recomp().is_some()
                } else {
                    !recomp.as_os_str().is_empty() && recomp.join(name).exists()
                };
                ui.label(RichText::new(if present { "yes" } else { "NO" }).color(if present {
                    egui::Color32::GREEN
                } else {
                    egui::Color32::RED
                }));
                ui.label(RichText::new(*role).small().weak());
                ui.end_row();
            }
        });
        ui.horizontal(|ui| {
            if ui.button("Open recompilers folder").clicked() {
                open_folder(&self.log, &recomp);
            }
        });
        ui.separator();
        ui.label(RichText::new("build prerequisites on this machine").strong());
        if self.deps_cache.is_none() {
            self.deps_cache = Some(Self::detect_deps());
        }
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .max_height(220.0)
            .show(ui, |ui| {
                for line in self.deps_cache.as_ref().unwrap() {
                    ui.label(RichText::new(line).monospace().small());
                }
            });
        ui.label(
            RichText::new(
                "gotcha: CMake 4 rejects old cmake_minimum_required — set \
                 CMAKE_POLICY_VERSION_MINIMUM=3.5 when configuring ps2-native-recomp's \
                 bundled SDL2.",
            )
            .weak()
            .italics(),
        );
        if ui.button("Re-detect").clicked() {
            self.deps_cache = Some(Self::detect_deps());
        }
        if ui.button("Auto-install missing dependencies").clicked() {
            let missing: Vec<&'static str> = {
                let mut m = Vec::new();
                let present = |exe: &str, args: &[&str]| -> bool {
                    std::process::Command::new(exe)
                        .args(args)
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false)
                };
                if !present("git", &["--version"]) {
                    m.push("git");
                }
                if !present("cmake", &["--version"]) {
                    m.push("cmake");
                }
                if !present("cargo", &["--version"]) || !present("rustc", &["--version"]) {
                    m.push("rust");
                }
                if !present("python", &["--version"]) {
                    m.push("python");
                }
                if !present("wsl", &["-l", "-q"]) {
                    m.push("wsl");
                }
                m
            };
            if missing.is_empty() {
                jobs::note(
                    &self.log,
                    "deps: all build prerequisites already present — nothing to install.",
                );
            } else {
                jobs::note(
                    &self.log,
                    format!("deps: installing missing via winget: {}", missing.join(", ")),
                );
                let ids: [(&str, &str); 5] = [
                    ("git", "Git.Git"),
                    ("cmake", "Kitware.CMake"),
                    ("rust", "Rustlang.Rustup"),
                    ("python", "Python.Python.3.12"),
                    ("wsl", "Microsoft.WSL"),
                ];
                for name in &missing {
                    let id = ids.iter().find(|(n, _)| n == name).map(|(_, i)| *i).unwrap_or("");
                    if id.is_empty() {
                        continue;
                    }
                    let cmd = Cmd {
                        program: PathBuf::from("winget"),
                        args: vec![
                            "install".to_string(),
                            "-e".to_string(),
                            "--id".to_string(),
                            id.to_string(),
                            "--accept-source-agreements".to_string(),
                            "--accept-package-agreements".to_string(),
                        ],
                        cwd: settings::repo(&self.s),
                        env: self.env(),
                        label: format!("install {name}"),
                    };
                    self.run(cmd);
                }
                self.deps_cache = None;
                jobs::note(
                    &self.log,
                    "deps: installs run in the background — watch the Console tab. Restart the \
                     workbench after installing Rust or Python so PATH updates take effect.",
                );
            }
        }
    }

    /// Probe the build prerequisites the recompiler projects need.
    fn detect_deps() -> Vec<String> {
        let mut out = Vec::new();
        let probe = |name: &str, exe: &str, args: &[&str]| -> String {
            match std::process::Command::new(exe).args(args).output() {
                Ok(o) if o.status.success() => {
                    let s = String::from_utf8_lossy(&o.stdout);
                    let first = s.lines().next().unwrap_or("").trim().to_string();
                    format!("{name}: {first}")
                }
                Ok(_) => format!("{name}: present (version probe failed)"),
                Err(_) => format!("{name}: MISSING"),
            }
        };
        out.push(probe("git", "git", &["--version"]));
        out.push(probe("cmake", "cmake", &["--version"]));
        out.push(probe("cargo", "cargo", &["--version"]));
        out.push(probe("rustc", "rustc", &["--version"]));
        out.push(probe("python", "python", &["--version"]));
        // WSL distros (the EE-compiler profiles expect Ubuntu-22.04)
        match std::process::Command::new("wsl.exe").args(["-l", "-q"]).output() {
            Ok(o) => {
                let text = utf16_le(&o.stdout);
                let distros: Vec<String> = text
                    .lines()
                    .map(|l| l.trim().trim_start_matches('\u{feff}'))
                    .filter(|l| !l.is_empty())
                    .map(|l| l.to_string())
                    .collect();
                if distros.is_empty() {
                    out.push("wsl: present (no distros listed)".to_string());
                } else {
                    out.push(format!("wsl distros: {}", distros.join(", ")));
                }
            }
            Err(_) => out.push("wsl: MISSING".to_string()),
        }
        out
    }

    /// Match US, PAL and the build by code (cross_match_cli.py). No Ghidra needed, so it takes seconds.
    fn cross_check(&mut self) {
        let wd = self.ghidra_workdir();
        if let Err(e) = write_ghidra_scripts(&wd) {
            jobs::note(&self.log, format!("cross-check: could not write its script: {e}"));
            return;
        }
        let args = vec![
            wd.join("cross_match_cli.py").display().to_string(),
            "--repo".to_string(),
            settings::repo(&self.s).display().to_string(),
            "--out".to_string(),
            Path::new(self.s.sweep_dir.trim()).join("cross_check.json").display().to_string(),
        ];
        let c = self.py(args, CROSS_CHECK);
        self.run(c);
        self.tab = Tab::Ghidra; // its result is shown there
    }

    /// Ghidra's C into drafts the solver starts from; REPAIR only writes the missing and damaged ones.
    fn sanitize(&mut self, repair: bool) {
        let from = Path::new(self.s.sweep_dir.trim()).join("us").join("c").display().to_string();
        let mut args = vec!["-u".to_string(), "tools/ghidra_bulk_prep.py".to_string(), "sanitize".to_string(), "--drafts-dir".to_string(), from];
        if repair {
            args.push("--repair".to_string());
        }
        let c = self.py(args, SANITIZE);
        self.run(c);
        self.tab = Tab::Console;
    }

    /// The solver's exact results into src/; PREVIEW only says which.
    fn promote(&mut self, preview: bool) {
        let mut args = list(&["-u", "tools/ghidra_bulk_prep.py", "promote"]);
        if preview {
            args.push("--dry-run".to_string());
        }
        let c = self.py(args, if preview { "promote preview" } else { PROMOTE });
        self.run(c);
        self.tab = Tab::Console;
    }

    /// Whole-disc work on the Ghidra tab: the bulk run, and the match of US, PAL and the build.
    fn cross_section(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Whole discs: US, PAL and the build").default_open(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                if self.active.iter().any(|r| r.label == BULK_GHIDRA || r.label == SCAN_ALL) {
                    ui.spinner();
                    ui.label(RichText::new(format!("analyzing {}; progress is on the Console tab", self.bulk_run_name())).weak());
                } else {
                    self.bulk_buttons(ui);
                }
                let running = self.active.iter().any(|r| r.label == CROSS_CHECK);
                let tip = "match the functions of US, PAL and your build by their code, not their address; takes seconds, without Ghidra";
                if ui.add_enabled(!running, egui::Button::new("Cross-check US / PAL / build")).on_hover_text(tip).clicked() {
                    self.cross_check();
                }
                if running {
                    ui.spinner();
                }
                let sanitizing = self.active.iter().any(|r| r.label == SANITIZE);
                let tip = "turn Ghidra's C of the US functions without a match into plain C the solver starts from \
                           (build/try/<func>/sanitized_draft.c); run it again after a new bulk run";
                if ui.add_enabled(!sanitizing, egui::Button::new("Sanitize Ghidra C")).on_hover_text(tip).clicked() {
                    self.sanitize(false);
                }
                let tip = "write only the drafts that are missing or damaged (no signature, Ghidra's own names left in, undeclared calls) \
                           and leave the good ones alone; a damaged one Ghidra has no usable C for is removed";
                if ui.add_enabled(!sanitizing, egui::Button::new("Repair drafts")).on_hover_text(tip).clicked() {
                    self.sanitize(true);
                }
                if sanitizing {
                    ui.spinner();
                }
                if !self.cross.rows.is_empty() {
                    ui.add(egui::TextEdit::singleline(&mut self.cross_filter).hint_text("find a match by name or address…").desired_width(230.0));
                }
            });
            for line in &self.cross.discs {
                ui.label(RichText::new(line).small());
            }
            let want = self.cross_filter.trim().trim_start_matches("0x").to_lowercase();
            if want.is_empty() {
                return;
            }
            let hits: Vec<&String> = self.cross.rows.iter().filter(|r| r.to_lowercase().contains(&want)).collect();
            ui.label(RichText::new(format!("{} matches", hits.len())).weak());
            egui::ScrollArea::both().id_salt("cross-rows").max_height(160.0).auto_shrink([false, true]).show_rows(ui, 16.0, hits.len(), |ui, range| {
                for k in range {
                    ui.add(egui::Label::new(RichText::new(hits[k]).monospace().small()).extend());
                }
            });
        });
    }

    fn ghidra_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Ghidra function discovery");
        ui.label(
            RichText::new("Analyse a game ELF with Ghidra (headless + PyGhidra) and list every function with its extent — start, end and size.")
                .weak(),
        );
        ui.separator();
        egui::CollapsingHeader::new("Ghidra & target").default_open(true).show(ui, |ui| {
            folder_row(ui, "Ghidra dir", "Ghidra install (folder with support\\analyzeHeadless)", &mut self.s.ghidra_dir);
            ui.horizontal(|ui| {
                if ui.button("Detect").clicked() {
                    let d = detect_ghidra();
                    if d.is_empty() {
                        self.ghidra_status = "no Ghidra install found — pick it manually".to_string();
                    } else {
                        self.s.ghidra_dir = d.clone();
                        self.ghidra_status = format!("using {d}");
                    }
                }
                if ui.button("Browse…").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.s.ghidra_dir = p.to_string_lossy().into_owned();
                    }
                }
            });
            let default_elf = self.ghidra_default_elf();
            ui.horizontal(|ui| {
                ui.add_sized([70.0, 20.0], egui::Label::new("ELF"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.s.ghidra_elf)
                        .desired_width(ui.available_width() - 180.0)
                        .hint_text(default_elf.display().to_string()),
                );
                if ui.button("Browse…").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_file() {
                        self.s.ghidra_elf = p.to_string_lossy().into_owned();
                    }
                }
                if ui.button("Default").clicked() {
                    self.s.ghidra_elf = default_elf.display().to_string();
                }
            });
            ui.horizontal(|ui| {
                let run = ui.add_enabled(!self.ghidra_busy, egui::Button::new(RichText::new("▶ Analyze functions").strong()));
                if run.clicked() {
                    self.ghidra_analyze();
                }
                if self.ghidra_busy {
                    ui.spinner();
                    if ui.button("Cancel").clicked() {
                        if let Some(r) = &self.ghidra_job {
                            jobs::kill(r);
                        }
                        self.ghidra_busy = false;
                        self.ghidra_job = None;
                        self.ghidra_status = "cancelled".to_string();
                    }
                }
                if ui.button("Export TSV").clicked() {
                    self.ghidra_export();
                }
                if ui.button("Reload").clicked() {
                    self.ghidra_load();
                }
            });
            if !self.ghidra_status.is_empty() {
                ui.label(RichText::new(&self.ghidra_status).small());
            }
        });
        self.cross_section(ui);
        ui.separator();
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.ghidra_filter)
                    .hint_text("filter by name or address…")
                    .desired_width(210.0),
            );
            ui.label("Group:");
            egui::ComboBox::from_id_salt("ghidra_group")
                .selected_text(match self.ghidra_group {
                    1 => "twins — same opcode structure",
                    _ => "list",
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.ghidra_group, 0, "list");
                    ui.selectable_value(&mut self.ghidra_group, 1, "twins — same opcode structure");
                });
            ui.label(format!("{} functions", self.ghidra_funcs.len()));
        });
        ui.separator();
        let filter = self.ghidra_filter.to_ascii_lowercase();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            if self.ghidra_funcs.is_empty() {
                ui.label(RichText::new("no functions yet — pick an ELF and press ▶ Analyze functions").weak());
                return;
            }
            if self.ghidra_group == 0 {
                ui.horizontal(|ui| {
                    ui.add_sized([280.0, 16.0], egui::Label::new(RichText::new("name").strong()));
                    ui.add_sized([110.0, 16.0], egui::Label::new(RichText::new("start").strong()));
                    ui.add_sized([110.0, 16.0], egui::Label::new(RichText::new("end").strong()));
                    ui.add_sized([90.0, 16.0], egui::Label::new(RichText::new("size").strong()));
                });
                ui.separator();
                let mut shown = 0usize;
                for f in &self.ghidra_funcs {
                    if !filter.is_empty()
                        && !f.name.to_ascii_lowercase().contains(&filter)
                        && !f.start.to_ascii_lowercase().contains(&filter)
                    {
                        continue;
                    }
                    shown += 1;
                    ui.horizontal(|ui| {
                        ui.add_sized([280.0, 16.0], egui::Label::new(RichText::new(&f.name).monospace()));
                        ui.add_sized([110.0, 16.0], egui::Label::new(RichText::new(&f.start).monospace().weak()));
                        ui.add_sized([110.0, 16.0], egui::Label::new(RichText::new(&f.end).monospace().weak()));
                        ui.add_sized([90.0, 16.0], egui::Label::new(RichText::new(f.size.to_string()).monospace()));
                    });
                    if shown >= 5000 {
                        ui.label(
                            RichText::new(format!("… showing the first 5000 of {} — filter or Export TSV for the rest", self.ghidra_funcs.len()))
                                .weak(),
                        );
                        break;
                    }
                }
                return;
            }
            // ---- twin families: group functions that share an opcode-structure hash ----
            let mut map: std::collections::HashMap<String, Vec<usize>> = std::collections::HashMap::new();
            for (i, f) in self.ghidra_funcs.iter().enumerate() {
                let h = f.struct_hash.as_str();
                if h.is_empty() {
                    continue;
                }
                map.entry(h.to_string()).or_default().push(i);
            }
            let mut fams: Vec<(String, Vec<usize>)> = map.into_iter().filter(|(_, v)| v.len() >= 2).collect();
            fams.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
            let covered: usize = fams.iter().map(|(_, v)| v.len()).sum();
            ui.label(
                RichText::new(format!(
                    "{} twin families covering {} functions — same instruction sequence, so the same algorithm with possibly different data/constants",
                    fams.len(),
                    covered,
                ))
                .strong(),
            );
            ui.separator();
            let mut shown_fams = 0usize;
            for (hash, idxs) in &fams {
                shown_fams += 1;
                if shown_fams > 2000 {
                    ui.label(RichText::new(format!("… showing the first 2000 of {} families", fams.len())).weak());
                    break;
                }
                let size = self.ghidra_funcs[idxs[0]].size;
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{}× ", idxs.len())).strong());
                    ui.label(RichText::new(hash).monospace().weak());
                    ui.label(RichText::new(format!("— {} bytes each", size)).weak());
                });
                for &i in idxs {
                    let f = &self.ghidra_funcs[i];
                    if !filter.is_empty()
                        && !f.name.to_ascii_lowercase().contains(&filter)
                        && !f.start.to_ascii_lowercase().contains(&filter)
                    {
                        continue;
                    }
                    ui.horizontal(|ui| {
                        ui.add_space(16.0);
                        ui.label(
                            RichText::new(format!("{}  @{}  ({} B)", f.name, f.start, f.size))
                                .monospace()
                                .small(),
                        );
                    });
                }
                ui.separator();
            }
            if fams.is_empty() {
                ui.label(
                    RichText::new("no twin families yet — run Analyze so the dump includes opcode-structure hashes")
                        .weak(),
                );
            }
        });
    }

    fn side(&mut self, ui: &mut egui::Ui) {
        self.game_section(ui);
        self.tools_section(ui);
        self.resources_section(ui);
        egui::CollapsingHeader::new("Repository").default_open(true).show(ui, |ui| {
            folder_row(ui, "Repo folder", "the rac4-decomp checkout", &mut self.s.repo);
            folder_row(ui, "Python", "python.exe; the repo venv wins when present", &mut self.s.python);
            folder_row(ui, "Git Bash", "bash.exe for the shell scripts", &mut self.s.bash);
            ui.horizontal(|ui| {
                ui.label("owner");
                ui.add(egui::TextEdit::singleline(&mut self.s.owner).desired_width(160.0));
            });
            ui.horizontal(|ui| {
                ui.label("version");
                ui.selectable_value(&mut self.s.version, "us".to_string(), "us");
                ui.selectable_value(&mut self.s.version, "pal".to_string(), "pal");
            });
            ui.horizontal(|ui| {
                ui.label("JOBS");
                ui.add(egui::DragValue::new(&mut self.s.jobs).range(1..=32));
                ui.label("budget");
                ui.add(egui::DragValue::new(&mut self.s.budget).range(1..=20));
            });
            ui.horizontal(|ui| {
                ui.label("wave size");
                ui.add(egui::DragValue::new(&mut self.s.wave_count).range(1..=200));
                ui.label("claim");
                ui.add(egui::DragValue::new(&mut self.s.wave_claim).range(1..=20));
            });
            ui.horizontal(|ui| {
                ui.label("max size");
                ui.add(egui::DragValue::new(&mut self.s.max_size).range(0..=4000));
                ui.label("min size");
                ui.add(egui::DragValue::new(&mut self.s.min_size).range(0..=4000));
            });
            ui.add(egui::TextEdit::singleline(&mut self.s.overlays).hint_text("overlays folder (wrenchbuild unpack)"));
            ui.checkbox(&mut self.s.save_logs, "save every run to a log file");
            ui.add(egui::TextEdit::singleline(&mut self.s.extra_env).hint_text("EXTRA=value lines for every command"));
        });
        egui::CollapsingHeader::new("Now").default_open(true).show(ui, |ui| {
            if self.active.is_empty() {
                ui.label(RichText::new("nothing running").weak());
            }
            let labels: Vec<(String, u32)> = self.active.iter().map(|r| (r.label.clone(), r.pid)).collect();
            let dark = ui.visuals().dark_mode;
            for (i, (label, pid)) in labels.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{label} (pid {pid})")).strong().color(Level::Build.color(dark)));
                    if ui.small_button("kill").clicked() {
                        self.kill_job(i);
                    }
                });
            }
            if self.last.is_some() {
                if ui.button("run last again").clicked() {
                    if let Some(c) = self.last.clone() {
                        self.run(c);
                    }
                }
            }
            ui.horizontal(|ui| {
                self.rescan_button(ui);
            });
            ui.horizontal(|ui| {
                if ui.button("Disc SHA-1").clicked() {
                    self.sha1_run();
                }
                if let Some(h) = self.sha.lock().unwrap().clone() {
                    let good = h == repo::EXPECTED_SHA1;
                    ui.label(RichText::new(h).monospace().small().color(if good {
                        Level::Verdict.color(dark)
                    } else {
                        Level::Error.color(dark)
                    }));
                }
            });
            ui.label(RichText::new(format!("{} rows scanned", self.rows.len())).small().weak());
        });
    }

    fn sha1_run(&mut self) {
        let iso = settings::repo(&self.s).join("baserom").join("SCUS_974.65.iso");
        jobs::note(&self.log, format!("disc sha-1: reading {}", iso.display()));
        let log = self.log.clone();
        let sha = self.sha.clone();
        std::thread::spawn(move || {
            let out = match std::fs::read(&iso) {
                Ok(b) => repo::sha1_hex(&b),
                Err(e) => format!("read failed: {e}"),
            };
            jobs::push(&log, Level::App, format!("[workbench] disc sha-1 {out}"));
            *sha.lock().unwrap() = Some(out);
        });
    }

    /// Scan the game folder for the Deadlocked binaries (retail elf/iso/raw, the
    /// PAL equivalents, and any built .elf). Fills `game_files` (name, path).
    fn scan_games(&mut self) {
        let dir = if self.s.game_dir.is_empty() {
            settings::repo(&self.s).join("baserom")
        } else {
            PathBuf::from(&self.s.game_dir)
        };
        if !dir.is_dir() {
            self.game_files.clear();
            jobs::note(&self.log, format!("game folder not found: {}", dir.display()));
            return;
        }
        // the game's files in the folder and up to three folders below it (us/levels, pal/levels)
        let mut found: Vec<(String, PathBuf)> = Vec::new();
        let mut folders = vec![(dir.clone(), 0)];
        while let Some((folder, depth)) = folders.pop() {
            for p in std::fs::read_dir(&folder).into_iter().flatten().flatten().map(|e| e.path()) {
                if p.is_dir() {
                    if depth < 3 {
                        folders.push((p, depth + 1));
                    }
                } else if is_game_file(&p) {
                    let name = p.strip_prefix(&dir).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                    found.push((name, p));
                }
            }
        }
        found.sort_by_key(|(name, _)| (name.matches('/').count(), name.clone()));
        let n = found.len();
        self.game_files = found;
        jobs::note(&self.log, format!("game scan: {n} binar{} in {}", if n == 1 { "y" } else { "ies" }, dir.display()));
        // keep a valid selection: if the current pick is gone, take the first
        if !self.s.game_selected.is_empty() && !self.game_files.iter().any(|(_, p)| p.to_string_lossy() == *self.s.game_selected) {
            self.s.game_selected = self.game_files.first().map(|(_, p)| p.to_string_lossy().into_owned()).unwrap_or_default();
        }
        if self.s.game_selected.is_empty() {
            self.s.game_selected = self.game_files.first().map(|(_, p)| p.to_string_lossy().into_owned()).unwrap_or_default();
        }
    }

    /// Pick a game file: its disc becomes the selected version, and an ELF the Ghidra tab's target.
    fn select_game(&mut self, p: &Path) {
        self.s.game_selected = p.to_string_lossy().into_owned();
        let path = self.s.game_selected.replace('\\', "/").to_lowercase();
        if path.contains("/pal/") || path.contains("sces") {
            self.s.version = "pal".to_string();
        } else if path.contains("/us/") || path.contains("scus") {
            self.s.version = "us".to_string();
        }
        if is_elf(p) {
            self.s.ghidra_elf = self.s.game_selected.clone();
        }
    }

    /// Run one tool from the switches panel, using its current flag/option state.
    /// Each tool gets a safe default action; the panel switches decide the flags.
    fn run_tool(&mut self, tool: &Tool) {
        if !self.s.sw_on(&toolkit::enable_key(tool)) {
            jobs::note(&self.log, format!("{} is switched off in the tools panel", tool.name));
            return;
        }
        let on = |s: &Settings, opt: &str| s.sw_on(&format!("{}.{}", tool.id, opt));
        let val = |s: &Settings, opt: &str| s.sw_val(&format!("{}.{}", tool.id, opt));
        let version = self.s.version.clone();
        match tool.id {
            "try" => {
                if self.try_func.is_empty() {
                    jobs::note(&self.log, "pick a function in the Try tab first");
                    return;
                }
                let mut args = vec![
                    "tools/try_func.py".to_string(),
                    self.try_func.clone(),
                    format!("build/try/{}/{}", self.try_func, self.try_file),
                ];
                if on(&self.s, "diff") {
                    args.push("--diff".to_string());
                }
                if on(&self.s, "nobudget") {
                    args.push("--no-budget".to_string());
                }
                let arm = val(&self.s, "arm");
                if !arm.is_empty() {
                    args.push(format!("--arm={arm}"));
                }
                let c = self.py(args, "try_func");
                self.run(c);
            }
            "solve" => self.solve(None),
            "wave" => {
                let name = if self.wave_name.is_empty() { "q1".to_string() } else { self.wave_name.clone() };
                let mut args = vec!["tools/wave.py".to_string(), "plan".to_string(), name];
                if on(&self.s, "queue") {
                    args.push("--queue".to_string());
                }
                if on(&self.s, "main") {
                    args.push("--main".to_string());
                }
                if on(&self.s, "near") {
                    args.push("--near".to_string());
                }
                let count = val(&self.s, "count");
                if !count.is_empty() {
                    args.push("--count".to_string());
                    args.push(count);
                }
                let budget = val(&self.s, "budget");
                if !budget.is_empty() {
                    args.push("--budget".to_string());
                    args.push(budget);
                }
                let c = self.py(args, "wave plan");
                self.run(c);
            }
            "progress" => {
                let mut args = vec!["tools/progress.py".to_string()];
                let v = version.clone();
                if !v.is_empty() {
                    args.push("--version".to_string());
                    args.push(v);
                }
                if on(&self.s, "write") {
                    args.push("--write".to_string());
                }
                if on(&self.s, "check") {
                    args.push("--check".to_string());
                }
                let c = self.py(args, "progress");
                self.run(c);
            }
            "build" => {
                let c = self.sh("tools/build.sh", "build");
                self.run(c);
            }
            "levels" => {
                let mut args = vec!["tools/levels.py".to_string()];
                let v = version.clone();
                if !v.is_empty() {
                    args.push("--version".to_string());
                    args.push(v);
                }
                args.push("check".to_string());
                let c = self.py(args, "levels check");
                self.run(c);
            }
            "claims" => {
                let c = self.py(vec!["tools/claims.py".to_string(), "list".to_string()], "claims list");
                self.run(c);
            }
            "matchmap" => {
                let mut args = vec!["tools/match_map.py".to_string()];
                let v = version.clone();
                if !v.is_empty() {
                    args.push("--version".to_string());
                    args.push(v);
                }
                args.push("--check".to_string());
                let c = self.py(args, "match_map check");
                self.run(c);
            }
            "structs" => {
                let c = self.py(vec!["tools/auto_structs.py".to_string(), "check".to_string()], "auto_structs check");
                self.run(c);
            }
            "audit" => {
                let c = self.py(vec!["tools/audit_matches.py".to_string()], "audit_matches");
                self.run(c);
            }
            "difffunc" => {
                let name = if val(&self.s, "func").is_empty() { self.try_func.clone() } else { val(&self.s, "func") };
                if name.is_empty() {
                    jobs::note(&self.log, "pick a function in the Try tab or set the function switch");
                    return;
                }
                let label = format!("diff {name}");
                let c = self.py(vec!["tools/diff_func.py".to_string(), name], &label);
                self.run(c);
            }
            "checkfunc" => {
                let name = if val(&self.s, "func").is_empty() { self.try_func.clone() } else { val(&self.s, "func") };
                if name.is_empty() {
                    jobs::note(&self.log, "pick a function in the Try tab or set the function switch");
                    return;
                }
                let mut args = vec!["tools/check_func.py".to_string(), name.clone()];
                if on(&self.s, "where") {
                    args.insert(1, "--where".to_string());
                } else {
                    // the Try tab's file, else the C the project has for it
                    let root = settings::repo(&self.s);
                    let own = format!("build/try/{name}/{}", self.try_file);
                    let src = self.rows.iter().find(|r| r.name == name).map(|r| r.src.clone()).unwrap_or_default();
                    let Some(file) = [own, src].into_iter().find(|p| !p.is_empty() && root.join(p).is_file()) else {
                        jobs::note(&self.log, format!("{name} has no C to check yet: write it on the Try tab, or switch --where on"));
                        return;
                    };
                    args.push(file);
                    if on(&self.s, "diff") {
                        args.push("--diff".to_string());
                    }
                }
                if !version.is_empty() {
                    args.splice(1..1, ["--version".to_string(), version.clone()]);
                }
                let c = self.py(args, &format!("check {name}"));
                self.run(c);
            }
            "convert" => {
                let mut args = vec!["tools/convert_gl_to_us.py".to_string()];
                for (opt, flag) in [("usmap", "--us-map"), ("palmap", "--pal-map"), ("palbounds", "--pal-bounds"), ("palstubs", "--pal-stubs"), ("outb", "--out-bounds"), ("outs", "--out-stubs")] {
                    let v = val(&self.s, opt);
                    if !v.is_empty() {
                        args.push(flag.to_string());
                        args.push(v);
                    }
                }
                let c = self.py(args, "convert_gl_to_us");
                self.run(c);
            }
            "openracfetch" => {
                if self.active.iter().any(|r| r.label == OPENRAC_FETCH) {
                    jobs::note(&self.log, "an OpenRAC fetch is already running");
                    return;
                }
                let Some(script) = update_script() else {
                    jobs::note(&self.log, "update-from-openrac.py was not found in the Deadlocked Workbench folder");
                    return;
                };
                let mut args = vec![
                    "-u".to_string(),
                    script.display().to_string(),
                    "--repo".to_string(),
                    settings::repo(&self.s).display().to_string(),
                ];
                if on(&self.s, "preview") {
                    args.push("--preview".to_string());
                }
                let c = self.py(args, OPENRAC_FETCH);
                self.run(c);
            }
            "xport" => {
                let mut args = vec!["tools/crossport_tool.py".to_string()];
                if on(&self.s, "status") {
                    args.push("--status".to_string());
                }
                if on(&self.s, "index") {
                    args.push("--index".to_string());
                }
                if on(&self.s, "match") {
                    args.push("--match".to_string());
                }
                let c = self.py(args, "crossport_tool");
                self.run(c);
            }
            "inventory" => {
                let mut args = vec!["tools/inventory.py".to_string()];
                if on(&self.s, "write") {
                    args.push("--write".to_string());
                }
                let c = self.py(args, "inventory");
                self.run(c);
            }
            "genflist" => {
                let c = self.py(vec!["tools/gen_function_list.py".to_string()], "gen_function_list");
                self.run(c);
            }
            "buildlevels" => {
                let mut args = vec!["tools/build_levels.py".to_string()];
                if on(&self.s, "asm") {
                    args.push("--asm".to_string());
                }
                let jobs_n = val(&self.s, "jobs");
                if !jobs_n.is_empty() {
                    args.push("-P".to_string());
                    args.push(jobs_n);
                }
                // what the assembler refuses (about 11,000 instructions a level) becomes .word in the next round
                args.extend(["--rounds".to_string(), "3".to_string()]);
                let c = self.py(args, "build_levels");
                self.run(c);
            }
            "unpackwad" => {
                let mut args = vec!["tools/unpack_wad.py".to_string()];
                let src = val(&self.s, "src");
                let dst = val(&self.s, "dst");
                if !src.is_empty() {
                    args.push(src);
                    if !dst.is_empty() {
                        args.push(dst);
                    }
                }
                let c = self.py(args, "unpack_wad");
                self.run(c);
            }
            "rs2c" => {
                let input = val(&self.s, "input");
                if input.is_empty() {
                    jobs::note(&self.log, "set the rs2c input switch (a clean-Rust .rs file or directory)");
                    return;
                }
                let mut args = vec!["tools/rs2c_convert.py".to_string(), input];
                let endpoint = val(&self.s, "endpoint");
                if !endpoint.is_empty() {
                    args.push("--endpoint".to_string());
                    args.push(endpoint);
                }
                let model = val(&self.s, "model");
                if !model.is_empty() {
                    args.push("--model".to_string());
                    args.push(model);
                }
                if on(&self.s, "check") {
                    args.push("--check".to_string());
                }
                if on(&self.s, "force") {
                    args.push("--force".to_string());
                }
                let c = self.py(args, "rs2c_convert");
                self.run(c);
            }
            _ => jobs::note(&self.log, format!("no default action for {}", tool.name)),
        }
    }

    // ---------------------------------------------------------------- tabs

    fn setup_tab(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Prerequisites").default_open(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui.button("Re-check").clicked() {
                    self.checks = build_checks(&self.s);
                }
                ui.label(RichText::new(
                    "the repo's tools read these paths; hover a red line for the command that fixes it",
                )
                .weak());
            });
            let all = self.checks.clone();
            ui.columns(2, |cols| {
                for (i, c) in all.iter().enumerate() {
                    let col = &mut cols[i % 2];
                    let dark = col.visuals().dark_mode;
                    let dot = if c.ok { "✓" } else { "·" };
                    let color = if c.ok { Level::Verdict.color(dark) } else { Level::Error.color(dark) };
                    col.horizontal(|ui| {
                        ui.label(RichText::new(dot).color(color));
                        ui.label(RichText::new(&c.name).strong().small());
                        ui.label(RichText::new(c.detail.clone()).small().weak())
                            .on_hover_text(format!("fix: {}", c.fix));
                    });
                }
            });
        });
        egui::CollapsingHeader::new("Get the toolchain and the packages").default_open(true).show(ui, |ui| {
            ui.label(RichText::new("the SN compilers are free, no license, no activation: clone them into toolchain/").weak());
            for (label, cmd) in self.commands(true) {
                if ui.button(label).clicked() {
                    self.run(cmd);
                }
            }
        });
        egui::CollapsingHeader::new("Build, report, and git").default_open(true).show(ui, |ui| {
            for (label, cmd) in self.commands(false) {
                if ui.button(label).clicked() {
                    self.run(cmd);
                }
            }
            ui.separator();
            ui.label(RichText::new("the last command as PowerShell, to paste in a terminal").weak());
            if let Some(c) = &self.last {
                let line = jobs::powershell_line(&c.program, &c.args, &c.cwd);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(line.clone()).monospace().small());
                    if ui.button("copy").clicked() {
                        ui.ctx().copy_text(line);
                    }
                });
            }
        });
    }

    fn commands(&self, setup: bool) -> Vec<(String, Cmd)> {
        let mut out = Vec::new();
        let root = settings::repo(&self.s);
        let tool = root.join("toolchain");
        let ext = root.join("tools").join("ext");
        if setup {
            out.push((
                "clone toolchain/sn-prodg-3.01 (SN GCC 2.95.3 v1.36)".to_string(),
                self.git(
                    list(&["clone", "https://github.com/AngheloAlf/SN-Systems-ProDG_for_PS2_3.01"])
                        .into_iter()
                        .chain(std::iter::once(tool.join("sn-prodg-3.01").display().to_string()))
                        .collect(),
                    "clone toolchain",
                ),
            ));
            out.push((
                "clone toolchain/sn-prodg-24 (2.96)".to_string(),
                self.git(
                    list(&["clone", "https://github.com/AngheloAlf/sce_ps2_sdk_24"])
                        .into_iter()
                        .chain(std::iter::once(tool.join("sn-prodg-24").display().to_string()))
                        .collect(),
                    "clone toolchain 2.96",
                ),
            ));
            out.push((
                "clone tools/ext/m2c".to_string(),
                self.git(
                    list(&["clone", "https://github.com/matt-kempster/m2c"])
                        .into_iter()
                        .chain(std::iter::once(ext.join("m2c").display().to_string()))
                        .collect(),
                    "clone m2c",
                ),
            ));
            out.push((
                "clone tools/ext/asm-differ".to_string(),
                self.git(
                    list(&["clone", "https://github.com/simonlindholm/asm-differ"])
                        .into_iter()
                        .chain(std::iter::once(ext.join("asm-differ").display().to_string()))
                        .collect(),
                    "clone asm-differ",
                ),
            ));
            out.push(("python -m venv venv".to_string(), self.py(list(&["-m", "venv", "venv"]), "venv")));
            out.push((
                "venv pip install -r requirements.txt".to_string(),
                self.py(list(&["-m", "pip", "install", "-r", "requirements.txt"]), "pip install"),
            ));
            out.push(("setup_asm.sh: generate + compile assembly".to_string(), self.sh("tools/setup_asm.sh", "setup_asm")));
            out.push(("levels.py dump (us): baserom/us from the disc".to_string(), self.py(list(&["tools/levels.py", "dump"]), "levels dump")));
            out.push(("levels.py dump (pal)".to_string(), self.py(list(&["tools/levels.py", "--version", "pal", "dump"]), "levels dump pal")));
            out.push(("levels.py check".to_string(), self.py(list(&["tools/levels.py", "check"]), "levels check")));
            out.push(("levels.py config".to_string(), self.py(list(&["tools/levels.py", "config"]), "levels config")));
            out.push(("get_newlib.sh: private/newlib + private/include".to_string(), self.sh("tools/get_newlib.sh", "get_newlib")));
            out.push(("split_overlays.py".to_string(), self.py(list(&["tools/split_overlays.py"]), "split_overlays")));
            out.push(("gen_function_list.py".to_string(), self.py(list(&["tools/gen_function_list.py"]), "gen_function_list")));
        } else {
            out.push(("build.sh (one pass over build/)".to_string(), self.sh("tools/build.sh", "build")));
            out.push(("build_all.sh (every isolated profile)".to_string(), self.sh("tools/build_all.sh", "build_all")));
            out.push(("build_libm.sh".to_string(), self.sh("tools/build_libm.sh", "build_libm")));
            out.push(("build_libgcc.sh".to_string(), self.sh("tools/build_libgcc.sh", "build_libgcc")));
            out.push(("docker container smoke test".to_string(), self.sh("tools/docker/run.sh bash -c 'echo container ok'", "docker")));
            out.push(("progress.py (table on stdout)".to_string(), self.py(list(&["tools/progress.py"]), "progress")));
            out.push(("progress.py --write".to_string(), self.py(list(&["tools/progress.py", "--write"]), "progress write")));
            out.push(("progress.py --version pal --write".to_string(), self.py(list(&["tools/progress.py", "--version", "pal", "--write"]), "progress pal")));
            out.push(("progress.py --check".to_string(), self.py(list(&["tools/progress.py", "--check"]), "progress check")));
            out.push(("match_map.py --write".to_string(), self.py(list(&["tools/match_map.py", "--write"]), "match_map")));
            out.push(("gen_progress_report.py".to_string(), self.py(list(&["tools/gen_progress_report.py"]), "gen_progress_report")));
            out.push(("audit_matches.py".to_string(), self.py(list(&["tools/audit_matches.py"]), "audit_matches")));
            out.push(("audit_relocs.py".to_string(), self.py(list(&["tools/audit_relocs.py"]), "audit_relocs")));
            out.push(("git status --short".to_string(), self.git(list(&["status", "--short"]), "git status")));
            out.push(("git diff --stat".to_string(), self.git(list(&["diff", "--stat"]), "git diff")));
            out.push(("git log -8 --oneline".to_string(), self.git(list(&["log", "-8", "--oneline"]), "git log")));
        }
        out
    }

    /// Distinct function names with matched C under src/pal/, vs the catalog total.
    fn pal_tree_coverage(root: &std::path::Path, total: u64) -> (usize, u64) {
        let mut names = std::collections::HashSet::new();
        if let Ok(t) = std::fs::read_to_string(root.join("config").join("pal").join("map.tsv")) {
            for line in t.lines() {
                let f: Vec<&str> = line.split('\t').collect();
                if f.len() >= 4 && f[2] == "match" && f[1].starts_with("src/pal/") {
                    // the function on the disc, not the C name: two C files can hold the same one
                    names.extend(f[3].split(',').map(str::to_string));
                }
            }
        }
        (names.len(), total)
    }

    /// Bring everything on the Progress tab up to date (progress_check.py); poll() reloads it at the end.
    /// Recount US and PAL and rewrite both reports. `focus` moves to the Progress tab, where the
    /// result is shown; the start-up refresh passes false so the app stays on the tab it opened with.
    fn start_progress_check(&mut self, focus: bool) {
        let wd = self.ghidra_workdir();
        let script = wd.join("progress_check.py");
        if let Err(e) = write_ghidra_scripts(&wd).and_then(|_| std::fs::write(&script, include_str!("../progress_check.py"))) {
            jobs::note(&self.log, format!("progress check: could not write its script: {e}"));
            return;
        }
        let args = vec![
            script.display().to_string(),
            "--repo".to_string(),
            settings::repo(&self.s).display().to_string(),
            "--tables".to_string(),
            self.s.sweep_dir.trim().to_string(),
            "--result".to_string(),
            wd.join("progress_check.txt").display().to_string(),
        ];
        let c = self.py(args, PROGRESS_CHECK);
        let stay = self.tab; // run() shows the Console; keep this tab unless we mean to focus
        self.run(c);
        self.tab = if focus { Tab::Progress } else { stay };
    }

    fn progress_check(&mut self) {
        self.start_progress_check(true);
    }

    fn progress_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Refresh").clicked() {
                self.refresh();
            }
            if ui.button("progress.py table").clicked() {
                let c = self.py(list(&["tools/progress.py"]), "progress");
                self.run(c);
            }
            if ui.button("write report (us)").clicked() {
                let c = self.py(list(&["tools/progress.py", "--write"]), "progress write");
                self.run(c);
            }
            if ui.button("write report (pal)").clicked() {
                let c = self.py(list(&["tools/progress.py", "--version", "pal", "--write"]), "progress pal");
                self.run(c);
            }
            let checking = self.active.iter().any(|r| r.label == PROGRESS_CHECK);
            let tip = "recount US and PAL, rewrite both reports, check them against src/, and reload this whole tab";
            if ui.add_enabled(!checking, egui::Button::new("Progress check (US + PAL)")).on_hover_text(tip).clicked() {
                self.progress_check();
            }
            if checking {
                ui.spinner();
            }
        });
        if !self.prog_note.is_empty() {
            let dark = ui.visuals().dark_mode;
            for line in self.prog_note.lines() {
                let text = RichText::new(line).small();
                ui.label(if line.starts_with("error:") { text.color(Level::Error.color(dark)) } else { text.weak() });
            }
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new("version").weak());
            ui.selectable_value(&mut self.prog_pal, false, "US (SCUS_974.65)");
            ui.selectable_value(&mut self.prog_pal, true, "PAL (SCES_532.85)");
        });
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.progress_body(ui));
    }

    /// The bars, in one scrolling column. Each fills its row up to the edge of the window.
    fn progress_body(&mut self, ui: &mut egui::Ui) {
        // the visible edge, taken once: a row that is too wide would widen the ones after it
        let edge = ui.clip_rect().right().min(ui.max_rect().right()) - 14.0;
        // what is left of the row for a bar, keeping `after` for the text behind it
        let fit = move |ui: &egui::Ui, after: f32| (edge - ui.cursor().left() - after).max(250.0); // room for its text; the tab scrolls
        let shown = if self.prog_pal {
            self.pal.clone()
        } else {
            self.report.clone()
        };
        let Some(r) = shown else {
            let path = if self.prog_pal { "progress/pal/report.json" } else { "progress/report.json" };
            ui.label(format!(
                "{} is not readable. Run progress.py --write for that version on the Setup tab.",
                path
            ));
            return;
        };
        readable_bars(ui);
        let dark = ui.visuals().dark_mode;
        const HEAD: f32 = 210.0;
        ui.horizontal(|ui| {
            cell(ui, HEAD, RichText::new(format!("functions {:.2}% (with levels)", 100.0 * share(r.overall.matched_functions, r.overall.total_functions))).strong());
            let w = fit(ui, 240.0);
            ui.add(
                Bar::new(share(r.overall.matched_functions, r.overall.total_functions))
                    .desired_width(w)
                    .text(format!("{} of {}", r.overall.matched_functions, r.overall.total_functions))
                    .fill(bar_fill(true, dark)),
            );
        });
        // the matches that are real C, with what that means right under the bar
        let total = r.overall.total_functions;
        match self.c_coded.map(|n| n[usize::from(self.prog_pal)]) {
            Some((plain, matched)) => {
                ui.horizontal(|ui| {
                    cell(ui, HEAD, RichText::new(format!("C coded {:.2}%", 100.0 * share(plain, total))).strong());
                    let w = fit(ui, 240.0);
                    ui.add(Bar::new(share(plain, total)).desired_width(w).text(format!("{plain} of {total}")).fill(bar_fill(true, dark)));
                    ui.label(RichText::new(format!("{} matched with assembly", matched.saturating_sub(plain))).weak());
                });
            }
            None => {
                ui.label(RichText::new("C coded: counting...").weak());
            }
        }
        ui.label(RichText::new("C coded = written in plain C, and it builds to exactly the game's bytes.").weak());
        ui.collapsing("What each number means", |ui| {
            for (name, meaning) in [
                ("functions", "matched functions: they build to the game's exact bytes, in C or in assembly"),
                ("C coded", "the matched functions whose own file has no assembly; shared headers may still have some"),
                ("code", "the same matches counted by size; lower when the functions left are the big ones"),
                ("fuzzy", "like code, with part credit for C that is close but not exact"),
                ("C from Ghidra", "automatic drafts nobody has proven; they count in none of the above"),
            ] {
                ui.horizontal(|ui| {
                    cell(ui, 110.0, RichText::new(name).strong());
                    ui.label(meaning);
                });
            }
        });
        ui.horizontal(|ui| {
            cell(ui, HEAD, RichText::new(format!("code {:.2}%", r.overall.code_percent)).strong());
            let w = fit(ui, 240.0);
            ui.add(
                Bar::new(r.overall.code_percent / 100.0)
                    .desired_width(w)
                    .text(format!("{} of {}", repo::fmt_bytes(r.overall.matched_code), repo::fmt_bytes(r.overall.total_code)))
                    .fill(bar_fill(false, dark)),
            );
            ui.label(RichText::new(format!("fuzzy {:.2}%", r.overall.fuzzy)).weak());
            if let Some(core) = r.categories.iter().find(|c| c.name == "Main program") {
                ui.label(RichText::new(format!(
                    "main program {:.1}%", 100.0 * core.matched_functions as f64 / core.total_functions.max(1) as f64)).weak());
            }
        });
        ui.separator();
        if self.pal_cov.1 > 0 {
            ui.horizontal(|ui| {
                cell(ui, HEAD, RichText::new(format!("PAL-only C {:.2}%", 100.0 * share(self.pal_cov.0, self.pal_cov.1))).strong());
                let w = fit(ui, 240.0);
                ui.add(
                    Bar::new(share(self.pal_cov.0, self.pal_cov.1))
                        .desired_width(w)
                    .text(format!("{} of {}", self.pal_cov.0, self.pal_cov.1)),
                );
            });
            ui.label(RichText::new("Functions with matched C of their own in src/pal/. PAL functions matched by the C they share with US are not counted here; the bars above count both.").weak());
            ui.separator();
        }
        // what Ghidra found on each disc; found is not matched, so it has its own bars
        ui.label(RichText::new("Found by Ghidra, checked against our catalogue").strong());
        for (version, programs) in &self.found_both {
            let sum = |f: fn(&FoundProgram) -> usize| programs.iter().map(f).sum::<usize>();
            let (ours, good) = (sum(|p| p.ours), sum(|p| p.confirmed + p.size));
            ui.horizontal(|ui| {
                cell(ui, 30.0, RichText::new(version.to_uppercase()).monospace().small());
                if programs.is_empty() {
                    ui.label(RichText::new("not analyzed yet: \"Analyze all\" on the left starts it").small().weak());
                    return;
                }
                let w = fit(ui, 330.0);
                ui.add(
                    Bar::new(share(good, ours))
                        .desired_width(w)
                        .text(format!("{} of {} in {} programs ({:.1}%)", good, ours, programs.len(), 100.0 * good as f64 / ours.max(1) as f64)),
                );
                ui.label(RichText::new(format!("{} new, {} missed, {} to review, {} rejected", sum(|p| p.new), sum(|p| p.missed), sum(|p| p.review), sum(|p| p.rejected))).small().weak());
            });
        }
        ui.label(RichText::new("C from Ghidra: drafts, not matched code").strong());
        if self.ghidra_c.is_empty() {
            ui.label(RichText::new("none yet: \"Analyze all\" on the left makes it").small().weak());
        }
        for (version, [ok, bad, total]) in &self.ghidra_c {
            ui.horizontal(|ui| {
                cell(ui, 30.0, RichText::new(version.to_uppercase()).monospace().small());
                let w = fit(ui, 330.0);
                let part = share(*ok, *total);
                ui.add(Bar::new(part).desired_width(w).text(format!("{ok} of {total} functions ({:.1}%)", 100.0 * part)));
                ui.label(RichText::new(format!("{bad} break off, {} without", total.saturating_sub(ok + bad))).small().weak())
                    .on_hover_text("breaks off: the function's code is encrypted on the disc, or it jumps out of the program");
            });
        }
        ui.separator();
        // columns at fixed places: the names are too uneven for padding with spaces
        let columns = |ui: &mut egui::Ui, cells: [RichText; 4]| {
            let left = ui.cursor().left();
            for (cell, end) in cells.into_iter().zip([250.0, 350.0, 480.0, 530.0]) {
                ui.label(cell.monospace().small());
                ui.add_space((left + end - ui.cursor().left()).max(0.0));
            }
        };
        ui.horizontal(|ui| {
            columns(ui, ["name", "functions", "code", "code %"].map(|c| RichText::new(c).strong()));
            ui.add_space(fit(ui, 60.0));
            ui.label(RichText::new("fuzzy").strong().monospace().small());
        });
        ui.scope(|ui| {
            for c in &r.categories {
                ui.horizontal(|ui| {
                    columns(
                        ui,
                        [
                            RichText::new(&c.name),
                            RichText::new(format!("{} / {}", c.matched_functions, c.total_functions)),
                            RichText::new(format!("{} / {}", repo::fmt_bytes(c.matched_code), repo::fmt_bytes(c.total_code))),
                            RichText::new(format!("{:.2}", c.code_percent)),
                        ],
                    );
                    let w = fit(ui, 60.0);
                    ui.add(Bar::new(c.code_percent / 100.0).desired_width(w));
                    ui.label(RichText::new(format!("{:>5.2}", c.fuzzy)).monospace().small().weak());
                });
            }
        });
        if let (Some(u), Some(p)) = (self.report.clone(), self.pal.clone()) {
            ui.separator();
            ui.label(RichText::new("PAL parity: the same code base, the PAL disc").strong());
            header(ui, &[(38, "name"), (6, "us %"), (6, "pal %"), (6, "delta"), (12, "us | pal")]);
            for c in &u.categories {
                if let Some(q) = p.categories.iter().find(|q| q.name == c.name) {
                    let d = q.code_percent - c.code_percent;
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{:38} {:>5.2} {:>5.2}", c.name, c.code_percent, q.code_percent)).monospace().small());
                        ui.label(
                            RichText::new(format!("{:+5.2}", d))
                                .monospace()
                                .small()
                                .color(if d.abs() < 0.01 { Level::Verdict.color(dark) } else { Level::Warn.color(dark) }),
                        );
                        // the two discs side by side: US, then PAL
                        let w = ((fit(ui, 0.0) - ui.spacing().item_spacing.x) / 2.0).max(40.0);
                        ui.add(
                            Bar::new(c.code_percent / 100.0)
                                .desired_width(w)
                                .text(RichText::new(format!("US {:.2}%", c.code_percent)).small()),
                        );
                        ui.add(
                            Bar::new(q.code_percent / 100.0)
                                .desired_width(w)
                                .text(RichText::new(format!("PAL {:.2}%", q.code_percent)).small())
                                .fill(bar_fill(true, dark)),
                        );
                    });
                }
            }
            ui.label(RichText::new("the same code must land at the same percentages on both discs; a gap is a PAL-only path").weak());
        }
        if let (Some(u), Some(p)) = (self.report.clone(), self.pal.clone()) {
            ui.separator();
            ui.label(RichText::new("Matched functions: US vs PAL").strong());
            ui.horizontal(|ui| {
                cell(ui, 30.0, RichText::new("us").monospace().small());
                let w = fit(ui, 0.0);
                ui.add(
                    Bar::new(share(u.overall.matched_functions, u.overall.total_functions))
                    .desired_width(w)
                    .text(format!(
                        "{:.2}% · {} of {} matched · {} left",
                        100.0 * share(u.overall.matched_functions, u.overall.total_functions),
                        u.overall.matched_functions,
                        u.overall.total_functions,
                        u.overall.total_functions.saturating_sub(u.overall.matched_functions)
                    )),
                );
            });
            ui.horizontal(|ui| {
                cell(ui, 30.0, RichText::new("pal").monospace().small());
                let w = fit(ui, 0.0);
                ui.add(
                    Bar::new(share(p.overall.matched_functions, p.overall.total_functions))
                    .desired_width(w)
                    .text(format!(
                        "{:.2}% · {} of {} matched · {} left",
                        100.0 * share(p.overall.matched_functions, p.overall.total_functions),
                        p.overall.matched_functions,
                        p.overall.total_functions,
                        p.overall.total_functions.saturating_sub(p.overall.matched_functions)
                    )),
                );
            });
        }
        let levels = &self.levels_both[usize::from(self.prog_pal)];
        if levels.is_empty() {
            ui.separator();
            ui.label(
                RichText::new(
                    "Level inventory — no level functions found (check config/overlays.tsv, \
                     overlay_functions.tsv and src/overlays).",
                )
                .weak(),
            );
        } else {
            ui.separator();
            let tm: usize = levels.iter().map(|l| l.matched).sum();
            let tt: usize = levels.iter().map(|l| l.total).sum();
            ui.label(
                RichText::new(format!(
                    "Levels on the {} disc — {:.2}% matched (a shared function counts in every level that has it)",
                    if self.prog_pal { "PAL" } else { "US" },
                    100.0 * share(tm, tt)
                ))
                .strong(),
            );
            ui.horizontal(|ui| {
                cell(ui, 250.0, RichText::new("all levels").monospace().small());
                let w = fit(ui, 0.0);
                ui.add(Bar::new(share(tm, tt)).desired_width(w).text(format!("{} of {} matched, {} left", tm, tt, tt - tm)));
            });
            ui.scope(|ui| {
                for l in levels {
                    ui.horizontal(|ui| {
                        cell(ui, 250.0, RichText::new(format!("{:4} {}", l.id, l.name)).monospace().small());
                        let w = fit(ui, 0.0);
                        ui.add(
                            Bar::new(share(l.matched, l.total))
                                .desired_width(w)
                    .text(format!("{:.2}% · {} of {} matched · {} left", 100.0 * share(l.matched, l.total), l.matched, l.total, l.total.saturating_sub(l.matched))),
                        );
                    });
                }
            });
        }
    }

    fn levels_tab(&mut self, ui: &mut egui::Ui) {
        // wrapped: a line wider than the tab would stretch everything under it past the edge
        ui.horizontal_wrapped(|ui| {
            self.rescan_button(ui);
            ui.label(
                RichText::new(
                    "Level map — every Ratchet: Deadlocked level and how much of it is decompiled. \
                     'left' = functions the level carries that are not matched yet (shared functions count per level).",
                )
                .weak(),
            );
        });
        if self.levels.is_empty() {
            ui.label("No levels found — check the repo folder on the Setup tab, then Rescan.");
            return;
        }
        if self.lv_disc.is_none() {
            let base = std::path::Path::new(&self.s.sweep_dir);
            let p = base.join(format!("inventory_{}_levels.tsv", self.s.version));
            let p = if p.is_file() { p } else { base.join("inventory_pal_levels.tsv") };
            self.lv_disc = std::fs::read_to_string(p)
                .ok()
                .map(|t| t.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).count());
        }
        let dark = ui.visuals().dark_mode;
        let tot: usize = self.levels.iter().map(|l| l.total).sum();
        let mat: usize = self.levels.iter().map(|l| l.matched).sum();
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("{} levels", self.levels.len())).strong());
            ui.label(RichText::new(format!("functions {} matched / {} total ({} left)", mat, tot, tot.saturating_sub(mat))).strong());
            if let Some(d) = self.lv_disc {
                ui.label(RichText::new(format!("· {} discovered (inventory)", d)).strong());
            }
        });
        // on a row of its own, as wide as the tab and no wider
        let part = share(mat, tot);
        ui.add(
            Bar::new(part)
                .desired_width(ui.available_width())
                .text(format!("{:.1}%", 100.0 * part))
                .fill(bar_fill(true, dark)),
        );
        ui.separator();
        // the names get what the numbers, the bar and the button leave, so a row fits the tab
        const BAR: f32 = 90.0;
        const LIST: f32 = 40.0;
        let char_w = ui.fonts(|f| f.glyph_width(&egui::FontId::monospace(egui::TextStyle::Small.resolve(ui.style()).size), 'M'));
        let gaps = 2.0 * ui.spacing().item_spacing.x + ui.spacing().scroll.bar_width + 14.0;
        let name_w = (((ui.available_width() - BAR - LIST - gaps) / char_w) as usize).saturating_sub(46).clamp(8, 42);
        header(ui, &[(6, "level"), (name_w, "directory"), (8, "text"), (7, "funcs"), (7, "match"), (7, "left"), (6, "%")]);
        egui::ScrollArea::vertical().max_height(300.0).auto_shrink([false, false]).show(ui, |ui| {
            for l in &self.levels {
                let open = l.total.saturating_sub(l.matched);
                let pct = if l.total > 0 { 100.0 * l.matched as f64 / l.total as f64 } else { 0.0 };
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "{:<6} {:<name_w$} {:>8} {:>7} {:>7} {:>7} {:>5.1}%",
                            l.id,
                            shorten(&l.name, name_w),
                            repo::fmt_bytes(l.text_size),
                            l.total,
                            l.matched,
                            open,
                            pct
                        ))
                        .monospace()
                        .small(),
                    );
                    ui.add(
                        Bar::new(share(l.matched, l.total))
                            .desired_width(BAR)
                            .fill(if open == 0 { Level::Verdict.color(dark) } else { Level::Warn.color(dark) }),
                    );
                    if ui.button("list").clicked() {
                        self.lv_sel = Some(l.id.clone());
                        self.lv_page = 0;
                    }
                });
            }
        });
        ui.separator();
        let dir = self.s.sweep_dir.clone();
        let ver = self.s.version.clone();
        let repo_root = settings::repo(&self.s);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("discovered functions").strong());
            ui.add(
                egui::TextEdit::singleline(&mut self.lv_text)
                    .hint_text("filter name / addr…")
                    .desired_width(180.0),
            );
            match &self.lv_sel {
                Some(id) => ui.label(RichText::new(format!("{} — full inventory (tools/inventory rules), {}", id, dir)).weak()),
                None => ui.label(
                    RichText::new("press 'list' on a level row to show every function the sweep discovered for it").weak(),
                ),
            };
        });
        if let Some(id) = self.lv_sel.clone() {
            let all = self.lv_cache.entry(id.clone()).or_insert_with(|| load_level(&repo_root, &dir, &ver, &id));
            let q = self.lv_text.trim().to_lowercase();
            let idx: Vec<usize> = all
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    q.is_empty() || f.name.to_lowercase().contains(&q) || f.start.to_lowercase().contains(&q)
                })
                .map(|(i, _)| i)
                .collect();
            let page = 200usize;
            let pages = (idx.len() + page - 1) / page;
            if self.lv_page >= pages {
                self.lv_page = pages.saturating_sub(1);
            }
            ui.horizontal(|ui| {
                if ui.button("<").clicked() {
                    self.lv_page = self.lv_page.saturating_sub(1);
                }
                ui.label(format!("page {} / {} · {} discovered", self.lv_page + 1, pages.max(1), idx.len()));
                if ui.button(">").clicked() {
                    self.lv_page = (self.lv_page + 1).min(pages.saturating_sub(1));
                }
            });
            if idx.is_empty() {
                ui.label(
                    RichText::new(if all.is_empty() {
                        format!("no inventory or clean sweep for {} in {} (run level_inventory.py / clean_sweep.py first)", id, dir)
                    } else {
                        "no functions match the filter".to_string()
                    })
                    .weak(),
                );
            } else {
                header(ui, &[(22, "name"), (10, "start"), (10, "end"), (8, "size"), (18, "kind / struct")]);
                egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                    for &i in idx.iter().skip(self.lv_page * page).take(page) {
                        let f = &all[i];
                        ui.label(
                            RichText::new(format!(
                                "{:<22} {:>10} {:>10} {:>8}  {}",
                                f.name, f.start, f.end, f.size, f.struct_hash
                            ))
                            .monospace()
                            .small(),
                        );
                    }
                });
            }
        }
    }

    fn functions_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.f_text).hint_text("filter name…").desired_width(190.0));
            ui.add(egui::TextEdit::singleline(&mut self.f_min).desired_width(40.0));
            ui.label("size");
            ui.add(egui::TextEdit::singleline(&mut self.f_max).hint_text("max").desired_width(40.0));
            egui::ComboBox::from_id_salt("area")
                .selected_text(AREAS[self.f_area])
                .show_ui(ui, |ui| {
                    for (i, a) in AREAS.iter().enumerate() {
                        ui.selectable_value(&mut self.f_area, i, *a);
                    }
                });
            egui::ComboBox::from_id_salt("filter")
                .selected_text(FILTERS[self.f_filter])
                .show_ui(ui, |ui| {
                    for (i, f) in FILTERS.iter().enumerate() {
                        ui.selectable_value(&mut self.f_filter, i, *f);
                    }
                });
            self.rescan_button(ui);
            ui.label(RichText::new(format!("{} functions", self.rows.len())).weak());
        });
        let idx = self.filtered();
        let page = 150;
        let pages = (idx.len() + page - 1) / page;
        ui.horizontal(|ui| {
            if ui.button("<").clicked() {
                self.page = self.page.saturating_sub(1);
            }
            ui.label(format!("page {} / {} · {} rows", self.page + 1, pages.max(1), idx.len()));
            if ui.button(">").clicked() {
                self.page = (self.page + 1).min(pages.saturating_sub(1));
            }
            if ui.button("selected → Try").clicked() {
                if let Some(r) = self.selected.clone() {
                    self.try_func = r.name.clone();
                    settings::remember(&mut self.s.recent_funcs, &r.name);
                    self.tab = Tab::Try;
                }
            }
        });
        header(
            ui,
            &[(22, "name"), (8, "addr"), (4, "size"), (6, "area"), (6, "map"), (5, "close"), (12, "claim"), (20, "best verdict"), (2, "runs"), (34, "src")],
        );
        let dark = ui.visuals().dark_mode;
        let start = self.page * page;
        egui::ScrollArea::both()
            .auto_shrink([false, false])
            .show_rows(ui, 18.0, (idx.len() - start).min(page), |ui, range| {
                for k in range {
                    let r = &self.rows[idx[start + k]];
                    let sel = self.selected.as_ref().is_some_and(|s| s.name == r.name);
                    let best = r.best.clone();
                    let color = if best == "EXACT" {
                        Level::Verdict.color(dark)
                    } else if best.starts_with("BYTES") {
                        Level::Warn.color(dark)
                    } else if r.status == "match" {
                        Level::Build.color(dark)
                    } else {
                        Level::Normal.color(dark)
                    };
                    ui.horizontal(|ui| {
                        let text = RichText::new(format!(
                            "{:22} {:>8} {:>4} {:>6} {:>6} {:>5.2} {:>12} {:>20} {:>2} {:>34}",
                            r.name,
                            format!("{:08X}", r.addr),
                            r.size,
                            r.area,
                            if r.status.is_empty() { "-" } else { &r.status },
                            r.closeness,
                            if r.claim.is_empty() { "-" } else { &r.claim },
                            if best.is_empty() { "-" } else { &best },
                            r.runs,
                            r.src
                        ))
                        .monospace()
                        .color(color);
                        if ui.selectable_label(sel, text).clicked() {
                            self.selected = Some(r.clone());
                        }
                    });
                }
            });
        if let Some(r) = self.selected.clone() {
            ui.separator();
            let root = settings::repo(&self.s);
            let try_dir = root.join("build").join("try").join(&r.name);
            let srcp = root.join(repo::src_file(&r, &self.s.version));
            ui.label(
                RichText::new(format!("{}  {:08X}  {} bytes  area {}  {}", r.name, r.addr, r.size, r.area, r.cls))
                    .strong(),
            );
            ui.columns(2, |cols| {
                let claim = if r.claim.is_empty() { "unclaimed".to_string() } else { format!("claimed by {}", r.claim) };
                let rows1 = vec![
                    format!("src   {}", repo::src_file(&r, &self.s.version)),
                    format!("map   {}  closeness {:.2}", if r.status.is_empty() { "not mapped" } else { &r.status }, r.closeness),
                    format!("try   build/try/{}", r.name),
                    format!("packet build/try/{}/CONTEXT.md", r.name),
                    format!("runs  build/try/{}/runs.log ({} logged)", r.name, r.runs),
                    format!("asm   asm/…/{}/.s {}", r.name, if r.asm { "(present)" } else { "(not generated)" }),
                    claim,
                ];
                cols[0].label(RichText::new("where things are").strong().small());
                for line in rows1 {
                    cols[0].label(RichText::new(line).monospace().small());
                }
                let tail = tail_of(&try_dir.join("runs.log"), 12);
                cols[1].label(RichText::new("last runs").strong().small());
                if tail.is_empty() {
                    cols[1].label("no runs logged");
                }
                for line in tail {
                    cols[1].label(RichText::new(line).monospace().small());
                }
            });
            ui.horizontal(|ui| {
                if ui.button("Open src").clicked() {
                    open_file(&self.log, &srcp);
                }
                if ui.button("Open packet").clicked() {
                    open_file(&self.log, &try_dir.join("CONTEXT.md"));
                }
                if ui.button("Open try folder").clicked() {
                    open_folder(&self.log, &try_dir);
                }
                if ui.button("Claim it").clicked() {
                    let c = self.py(
                        vec!["tools/claims.py".to_string(), "claim".to_string(), self.s.owner.clone(), r.name.clone()],
                        "claim",
                    );
                    self.run(c);
                }
                if ui.button("Copy claim command").clicked() {
                    ui.ctx().copy_text(format!("python tools/claims.py claim {} {}", self.s.owner, r.name));
                }
                if ui.button("Work on it").clicked() {
                    self.try_func = r.name.clone();
                    settings::remember(&mut self.s.recent_funcs, &r.name);
                    self.tab = Tab::Try;
                }
            });
        }
    }

    /// C code tab: every function whose C is in the build tree, the source of the
    /// selected one, and a cross-check of the tree against the Progress tab's
    /// report.json numbers (matched counts, missing files, stale map rows).
    fn ccode_tab(&mut self, ui: &mut egui::Ui) {
        let root = settings::repo(&self.s);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.cc_text)
                    .hint_text("filter name or src…")
                    .desired_width(220.0),
            );
            egui::ComboBox::from_id_salt("cc_kind")
                .selected_text(CC_KINDS[self.cc_kind])
                .show_ui(ui, |ui| {
                    for (i, k) in CC_KINDS.iter().enumerate() {
                        ui.selectable_value(&mut self.cc_kind, i, *k);
                    }
                });
            ui.separator();
            ui.label("version");
            if ui
                .selectable_value(&mut self.s.version, "us".to_string(), "us")
                .clicked()
            {
                self.rescan();
            }
            if ui
                .selectable_value(&mut self.s.version, "pal".to_string(), "pal")
                .clicked()
            {
                self.rescan();
            }
            self.rescan_button(ui);
            if ui.button("Recheck").clicked() {
                self.cc_stats = None;
            }
            if ui.button("Reload reports").clicked() {
                self.refresh();
            }
        });

        // cached cross-check: (with C, map-match, missing file, defined-unmapped,
        // closeness<100, catalog total), recomputed when the scan generation changes
        if self.cc_stats.is_none() || self.cc_stats_gen != self.rows_gen {
            let mut n_c = 0usize;
            let mut n_match = 0usize;
            let mut missing = 0usize;
            let mut unmapped = 0usize;
            let mut low = 0usize;
            for r in &self.rows {
                if r.defined || !r.src.is_empty() {
                    n_c += 1;
                }
                if r.status == "match" {
                    n_match += 1;
                    if !r.src.is_empty() && !root.join(&r.src).exists() {
                        missing += 1;
                    }
                    if r.closeness > 0.0 && r.closeness < 100.0 {
                        low += 1;
                    }
                }
                if r.defined && r.status != "match" {
                    unmapped += 1;
                }
            }
            self.cc_stats = Some((n_c, n_match, missing, unmapped, low, self.rows.len()));
            self.cc_stats_gen = self.rows_gen;
        }
        let (n_c, n_match, missing, unmapped, low, total) =
            self.cc_stats.unwrap_or((0, 0, 0, 0, 0, 0));

        // cross-check strip: what the Progress tab reports vs what the tree holds
        ui.horizontal_wrapped(|ui| {
            let rep = if self.s.version == "pal" {
                self.pal.as_ref()
            } else {
                self.report.as_ref()
            };
            match rep {
                Some(rep) => {
                    let w = ui.available_width().clamp(96.0, 1600.0); // a bar takes an endless width as it is, and egui then stops
                    ui.add(
                        Bar::new(share(rep.overall.matched_functions, rep.overall.total_functions))
                            .desired_width(w)
                            .text(format!(
                                "{} / {} functions matched · {:.2}% code  [{}]",
                                rep.overall.matched_functions,
                                rep.overall.total_functions,
                                rep.overall.code_percent,
                                if self.s.version == "pal" {
                                    "progress/pal/report.json"
                                } else {
                                    "progress/report.json"
                                }
                            )),
                    );
                }
                None => {
                    ui.label(
                        RichText::new("Progress report not loaded — hit Reload reports")
                            .weak()
                            .small(),
                    );
                }
            };
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "C scan: {} functions with C · {} map-match · {} discrepancies (missing file {} / defined-not-mapped {} / under 100% {}) of {} catalogued",
                    n_c,
                    n_match,
                    missing + unmapped + low,
                    missing,
                    unmapped,
                    low,
                    total
                ))
                .small(),
            );
        });
        if self.rows.is_empty() {
            ui.label(
                RichText::new("No scan loaded yet — hit Rescan (it walks src/ and the maps; a few seconds).")
                    .weak(),
            );
        }

        // filtered list
        let needle = self.cc_text.to_lowercase();
        let idx: Vec<usize> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                let has_c = r.defined || !r.src.is_empty();
                let kind_ok = match self.cc_kind {
                    0 => has_c,
                    1 => r.status == "match",
                    2 => {
                        (r.status == "match" && !r.src.is_empty() && !root.join(&r.src).exists())
                            || (r.defined && r.status != "match")
                            || (r.status == "match" && r.closeness > 0.0 && r.closeness < 100.0)
                    }
                    _ => true,
                };
                kind_ok
                    && (needle.is_empty()
                        || r.name.to_lowercase().contains(&needle)
                        || r.src.to_lowercase().contains(&needle))
            })
            .map(|(i, _)| i)
            .collect();

        let page = 150;
        let pages = (idx.len() + page - 1) / page;
        if self.cc_page >= pages {
            self.cc_page = pages.saturating_sub(1);
        }
        ui.horizontal(|ui| {
            if ui.button("<").clicked() {
                self.cc_page = self.cc_page.saturating_sub(1);
            }
            ui.label(format!(
                "page {} / {} · {} rows",
                self.cc_page + 1,
                pages.max(1),
                idx.len()
            ));
            if ui.button(">").clicked() {
                self.cc_page = (self.cc_page + 1).min(pages.saturating_sub(1));
            }
        });

        // lazily load the selected function's C source
        if let Some(sel) = self.cc_sel.clone() {
            if self.cc_code_for != sel {
                self.cc_code_for = sel.clone();
                let src = self
                    .rows
                    .iter()
                    .find(|r| r.name == sel)
                    .map(|r| r.src.clone())
                    .unwrap_or_default();
                self.cc_code = if src.is_empty() {
                    "(no C source recorded in the map)".to_string()
                } else {
                    std::fs::read_to_string(root.join(&src))
                        .unwrap_or_else(|_| format!("(cannot read {})", src))
                };
            }
        }

        ui.columns(2, |cols| {
            header(
                &mut cols[0],
                &[(22, "name"), (7, "map"), (6, "close"), (6, "area"), (44, "src")],
            );
            let dark = cols[0].visuals().dark_mode;
            let start = self.cc_page * page;
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .show_rows(&mut cols[0], 18.0, (idx.len() - start).min(page), |ui, range| {
                    for k in range {
                        let r = &self.rows[idx[start + k]];
                        let sel = self.cc_sel.as_ref().is_some_and(|s| *s == r.name);
                        let color = if r.status == "match" {
                            Level::Build.color(dark)
                        } else if r.defined {
                            Level::Warn.color(dark)
                        } else {
                            Level::Normal.color(dark)
                        };
                        ui.horizontal(|ui| {
                            let text = RichText::new(format!(
                                "{:22} {:>7} {:>6.2} {:>6} {:>44}",
                                r.name,
                                if r.status.is_empty() { "-" } else { &r.status },
                                r.closeness,
                                r.area,
                                r.src
                            ))
                            .monospace()
                            .color(color);
                            if ui.selectable_label(sel, text).clicked() {
                                self.cc_sel = Some(r.name.clone());
                            }
                        });
                    }
                });
            let title = self
                .cc_sel
                .clone()
                .unwrap_or_else(|| "select a function to view its C".to_string());
            cols[1].label(RichText::new(title.as_str()).strong());
            if let Some(sel) = self.cc_sel.clone() {
                if let Some(r) = self.rows.iter().find(|r| r.name == sel) {
                    cols[1].label(
                        RichText::new(format!(
                            "{:08X} · {} bytes · {} · map {} · closeness {:.2} · {}",
                            r.addr,
                            r.size,
                            r.area,
                            if r.status.is_empty() { "-" } else { &r.status },
                            r.closeness,
                            r.src
                        ))
                        .small()
                        .weak(),
                    );
                    if !r.src.is_empty() && cols[1].button("Open src").clicked() {
                        open_file(&self.log, &root.join(&r.src));
                    }
                }
            }
            egui::ScrollArea::both()
                .id_salt("cc_code_area")
                .auto_shrink([false, false])
                .show(&mut cols[1], |ui| {
                    ui.label(RichText::new(self.cc_code.as_str()).monospace().small());
                });
        });
    }

    /// Upstream tab: live-compare the local checkout against the upstream repo
    /// (default gitea/main), list what we lack / differ, and retrieve selected
    /// upstream files into the working tree. Files only — the validated map-row
    /// union stays agent/skill work (upstream-code-grab skill).
    fn upstream_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("upstream ref");
            ui.add(egui::TextEdit::singleline(&mut self.up_ref).desired_width(170.0));
            if ui.button("Fetch").clicked() {
                let remote = self.up_ref.split('/').next().unwrap_or("origin").to_string();
                let refspec = format!("+refs/heads/*:refs/remotes/{remote}/*");
                let cmd = self.git(vec!["fetch".to_string(), remote, refspec], "upstream fetch");
                self.run(cmd);
            }
            if ui.button("Compare").clicked() {
                self.up_compare();
            }
        });
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.up_text).hint_text("filter path…").desired_width(240.0));
            if ui.button("Select missing (A)").clicked() {
                self.up_sel.clear();
                for (l, p) in self.up_entries.iter() {
                    if l == "A" {
                        self.up_sel.insert(p.clone());
                    }
                }
            }
            if ui.button("Clear selection").clicked() {
                self.up_sel.clear();
            }
            let na = self.up_entries.iter().filter(|(l, _)| l == "A").count();
            let nm = self.up_entries.iter().filter(|(l, _)| l == "M").count();
            let nd = self.up_entries.iter().filter(|(l, _)| l == "D").count();
            ui.label(
                RichText::new(format!("A={na} M={nm} D={nd} · selected {}", self.up_sel.len())).small(),
            );
        });
        if !self.up_status.is_empty() {
            ui.label(RichText::new(self.up_status.as_str()).weak().small());
        }
        ui.horizontal(|ui| {
            if ui.button("Retrieve selected").clicked() {
                self.up_retrieve();
            }
            ui.label(
                RichText::new("git checkout <ref> -- <paths>: adds missing files and overwrites M/D picks — select deliberately; nothing is committed and maps are untouched")
                    .weak()
                    .small(),
            );
        });
        ui.separator();
        let dark = ui.visuals().dark_mode;
        header(ui, &[(3, "st"), (100, "path")]);
        let needle = self.up_text.to_lowercase();
        let idx: Vec<usize> = self
            .up_entries
            .iter()
            .enumerate()
            .filter(|(_, (_, p))| needle.is_empty() || p.to_lowercase().contains(&needle))
            .map(|(i, _)| i)
            .collect();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show_rows(ui, 18.0, idx.len(), |ui, range| {
                for k in range {
                    let (l, p) = &self.up_entries[idx[k]];
                    let sel = self.up_sel.contains(p);
                    let color = match l.as_str() {
                        "A" => Level::Build.color(dark),
                        "M" => Level::Warn.color(dark),
                        _ => Level::Normal.color(dark),
                    };
                    ui.horizontal(|ui| {
                        let text = RichText::new(format!("{l} {p}")).monospace().color(color);
                        if ui.selectable_label(sel, text).clicked() {
                            if sel {
                                self.up_sel.remove(p);
                            } else {
                                self.up_sel.insert(p.clone());
                            }
                        }
                    });
                }
            });
    }

    /// Live compare: HEAD vs the upstream ref; fills up_entries (status, path).
    fn up_compare(&mut self) {
        let root = settings::repo(&self.s);
        let run_git = |args: &[&str]| -> Option<String> {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&root)
                .creation_flags(0x0800_0000)
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            Some(String::from_utf8_lossy(&out.stdout).into_owned())
        };
        let behind = run_git(&["rev-list", "--count", &format!("HEAD..{}", self.up_ref)]);
        match run_git(&["diff", "--name-status", "HEAD", &self.up_ref]) {
            Some(text) => {
                self.up_entries = text
                    .lines()
                    .filter_map(|l| {
                        let mut it = l.split('\t');
                        let st = it.next()?.trim().to_string();
                        let p1 = it.next()?.trim().to_string();
                        let p2 = it.next().map(|s| s.trim().to_string());
                        // renames: R<score> old new -> track the new path
                        if st.starts_with('R') {
                            if let Some(n) = p2 {
                                return Some((st, n));
                            }
                        }
                        Some((st, p1))
                    })
                    .collect();
                let na = self.up_entries.iter().filter(|(l, _)| l == "A").count();
                self.up_status = format!(
                    "HEAD vs {}: {} entries ({} missing) · {} commits behind upstream",
                    self.up_ref,
                    self.up_entries.len(),
                    na,
                    behind.as_deref().unwrap_or("?").trim()
                );
            }
            None => {
                self.up_status =
                    format!("git diff HEAD vs {} failed — is that ref fetched?", self.up_ref)
            }
        }
    }

    /// Retrieve the selected upstream files into the working tree + index.
    fn up_retrieve(&mut self) {
        let root = settings::repo(&self.s);
        if self.up_sel.is_empty() {
            self.up_status = "nothing selected".to_string();
            return;
        }
        let paths: Vec<String> = self.up_sel.iter().cloned().collect();
        let mut done = 0usize;
        let mut failed = 0usize;
        for batch in paths.chunks(80) {
            let out = std::process::Command::new("git")
                .arg("checkout")
                .arg(&self.up_ref)
                .arg("--")
                .args(batch)
                .current_dir(&root)
                .creation_flags(0x0800_0000)
                .output();
            match out {
                Ok(o) if o.status.success() => done += batch.len(),
                _ => failed += batch.len(),
            }
        }
        let extra = if failed > 0 {
            format!(" ({failed} failed)")
        } else {
            String::new()
        };
        self.up_status = format!(
            "retrieved {done} file(s) from {} into the working tree + index{extra} — commit when ready; maps untouched",
            self.up_ref
        );
        jobs::note(
            &self.log,
            format!("upstream retrieve: {done} files from {}{extra}", self.up_ref),
        );
    }

    /// The solver's buttons; they share their options with the tools panel.
    fn solve_row(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let func = self.try_func.clone();
            let one = ui.add_enabled(!func.is_empty(), egui::Button::new(RichText::new("Solve this function").strong()));
            if one.on_hover_text("search for a match from its near miss, best.c or an m2c draft; the result is best.c").clicked() {
                self.solve(Some(func));
            }
            if ui.button("Solve batch").on_hover_text("every function without a match, smallest first").clicked() {
                self.solve(None);
            }
            let busy = self.active.iter().any(|r| r.label.starts_with(PROMOTE));
            let tip = "check every result of the solver again and say which exact ones can go into src/; changes nothing there";
            if ui.add_enabled(!busy, egui::Button::new("Promote: preview")).on_hover_text(tip).clicked() {
                self.promote(true);
            }
            let tip = "put the exact results into src/, with the maps and the progress updated; \
                       each one's bytes and addresses are checked against the disc first";
            if ui.add_enabled(!busy, egui::Button::new("Promote matches")).on_hover_text(tip).clicked() {
                self.promote(false);
            }
            if busy {
                ui.spinner();
            }
            for (opt, label) in [("llm", "use the model"), ("drafts", "batch: also functions with no C")] {
                let sw = self.s.tool_sw.entry(format!("solve.{opt}")).or_default();
                ui.checkbox(&mut sw.on, label);
            }
            for (opt, label, width) in [("endpoint", "model at", 150.0), ("area", "area", 70.0), ("maxsize", "max size", 45.0), ("count", "count", 40.0), ("time", "seconds each", 40.0)] {
                ui.label(label);
                let sw = self.s.tool_sw.entry(format!("solve.{opt}")).or_default();
                ui.add(egui::TextEdit::singleline(&mut sw.value).desired_width(width));
            }
        });
    }

    /// The solver: on FUNC, or with None on every function without a match.
    fn solve(&mut self, func: Option<String>) {
        let on = |o: &str| self.s.sw_on(&format!("solve.{o}"));
        let val = |o: &str| self.s.sw_val(&format!("solve.{o}")).trim().to_string();
        let mut args = vec!["-u".to_string(), "tools/try_func.py".to_string()];
        let label = match &func {
            Some(f) => {
                args.extend([f.clone(), "--solve".to_string(), "--diff".to_string()]);
                format!("solve {f}")
            }
            None => {
                let area = val("area");
                args.push(if area.is_empty() { "--solve-all".to_string() } else { format!("--solve-all={area}") });
                if on("drafts") {
                    args.push("--drafts".to_string());
                }
                for (opt, flag) in [("maxsize", "--max-size"), ("count", "--count")] {
                    if val(opt).parse::<u32>().is_ok() {
                        args.push(format!("{flag}={}", val(opt)));
                    }
                }
                "solve batch".to_string()
            }
        };
        if val("time").parse::<u32>().is_ok() {
            args.push(format!("--time={}", val("time")));
        }
        if on("llm") {
            let at = val("endpoint");
            args.push(format!("--llm={}", if at.is_empty() { "strata" } else { &at }));
            if on("think") {
                args.push("--llm-think".to_string());
            }
        }
        let c = self.py(args, &label);
        self.run(c);
    }

    fn try_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("function").strong());
            ui.add(egui::TextEdit::singleline(&mut self.try_func).desired_width(190.0));
            egui::ComboBox::from_id_salt("recent funcs")
                .selected_text("(recent)")
                .show_ui(ui, |ui| {
                    for f in self.s.recent_funcs.clone() {
                        if ui.selectable_label(self.try_func == f, &f).clicked() {
                            self.try_func = f.clone();
                        }
                    }
                });
            if let Some(r) = self.selected.clone() {
                if ui.button("use selected").clicked() {
                    self.try_func = r.name.clone();
                }
            }
            ui.label("file");
            ui.add(egui::TextEdit::singleline(&mut self.try_file).desired_width(90.0));
        });
        if self.try_func.is_empty() {
            ui.label("Pick a function on the Functions tab, then write the candidate here.");
            self.solve_row(ui);
            return;
        }
        let root = settings::repo(&self.s);
        let work = root.join("build").join("try").join(&self.try_func);
        let cand = work.join(&self.try_file);
        ui.horizontal(|ui| {
            if ui.button("Load").clicked() {
                self.try_text = std::fs::read_to_string(&cand).unwrap_or_default();
                jobs::note(&self.log, format!("loaded {}", cand.display()));
            }
            if ui.button("Load best.c").clicked() {
                self.try_text = std::fs::read_to_string(work.join("best.c")).unwrap_or_default();
            }
            if ui.button("Load from src").clicked() {
                if let Some(r) = self.rows.iter().find(|r| r.name == self.try_func) {
                    let p = root.join(repo::src_file(r, &self.s.version));
                    self.try_text = std::fs::read_to_string(&p).unwrap_or_default();
                }
            }
            if ui.button("Save").clicked() {
                let _ = std::fs::create_dir_all(&work);
                let _ = std::fs::write(&cand, &self.try_text);
                jobs::note(&self.log, format!("saved {}", cand.display()));
            }
            if ui.button("new pN.c").clicked() {
                let runs = repo::best_logged(&work).1;
                self.try_file = format!("p{}.c", runs + 1);
            }
            ui.checkbox(&mut self.try_diff, "--diff");
            ui.checkbox(&mut self.try_nb, "--no-budget");
            ui.add(egui::TextEdit::singleline(&mut self.try_arm).desired_width(90.0).hint_text("arm name"));
        });
        let mut args = vec![
            "tools/try_func.py".to_string(),
            self.try_func.clone(),
            format!("build/try/{}/{}", self.try_func, self.try_file),
        ];
        if self.try_diff {
            args.push("--diff".to_string());
        }
        if self.try_nb {
            args.push("--no-budget".to_string());
        }
        if !self.try_arm.is_empty() {
            args.push(format!("--arm={}", self.try_arm));
        }
        ui.horizontal(|ui| {
            if ui.button(RichText::new("Run try_func.py").strong()).clicked() {
                let c = self.py(args, "try_func");
                self.run(c);
            }
            let file = format!("build/try/{}/{}", self.try_func, self.try_file);
            for (name, script, extra, tip) in [
                ("Probe flags", "tools/flags_probe.py", "", "compile this file with every compiler and the flag sets matched files use, closest first"),
                ("Find the difference", "tools/fence_search.py", "--diagnose", "try a fence, a barrier, do-while and a swap at every statement and show what brings it closer; for study, src/ and best.c stay as they are"),
                ("Permuter", "tools/permuter.py", "--time=300", "random rewrites of this file for five minutes, looking for one closer to the disc; the result is build/try/<func>/permuter/closest.c, read it before using it"),
                ("Explain order", "tools/sched_explain.py", "", "why the compiler put one instruction before another: its scheduler's choices, cycle by cycle"),
            ] {
                if ui.button(name).on_hover_text(tip).clicked() {
                    let mut args = vec!["-u".to_string(), script.to_string(), self.try_func.clone(), file.clone()];
                    if !extra.is_empty() {
                        args.push(extra.to_string());
                    }
                    let c = self.py(args, &format!("{} {}", name.to_lowercase(), self.try_func));
                    self.run(c);
                }
            }
            if ui.button("show runs.log").clicked() {
                let t = std::fs::read_to_string(work.join("runs.log")).unwrap_or_default();
                for line in t.lines() {
                    jobs::push(&self.log, Level::of(line, false), line.to_string());
                }
            }
            if ui.button("open compile log").clicked() {
                open_file(&self.log, &work.join("log.txt"));
            }
            if ui.button("open BEST_DIFF.txt").clicked() {
                open_file(&self.log, &work.join("BEST_DIFF.txt"));
            }
            let (best, runs) = repo::best_logged(&work);
            let budget = std::fs::read_to_string(work.join("BUDGET")).unwrap_or_else(|_| "not planned by a wave".to_string());
            let label = format!(
                "best: {}   runs {}   budget {}",
                if best.is_empty() { "none yet" } else { &best },
                runs,
                budget.trim()
            );
            let color = if best == "EXACT" {
                Level::Verdict.color(ui.visuals().dark_mode)
            } else if best.is_empty() {
                Level::Normal.color(ui.visuals().dark_mode)
            } else {
                Level::Warn.color(ui.visuals().dark_mode)
            };
            ui.label(RichText::new(label).color(color));
        });
        self.solve_row(ui);
        ui.horizontal(|ui| {
            ui.label(RichText::new("the candidate C the compiler sees").strong());
            if ui.button("insert header + stub").clicked() {
                let name = self.try_func.clone();
                self.try_text = format!("#include \"common.h\"\n\nvoid {name}(int a, int b, int c, int d) {{\n    \n}}\n");
            }
        });
        ui.add(
            egui::TextEdit::multiline(&mut self.try_text)
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .code_editor(),
        );
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new("NOTES.md").strong());
            if ui.button("load").clicked() {
                self.notes = std::fs::read_to_string(work.join("NOTES.md")).unwrap_or_default();
            }
            if ui.button("save").clicked() {
                let _ = std::fs::create_dir_all(&work);
                let _ = std::fs::write(work.join("NOTES.md"), &self.notes);
            }
            if ui.button("append").clicked() {
                let _ = std::fs::create_dir_all(&work);
                let old = std::fs::read_to_string(work.join("NOTES.md")).unwrap_or_default();
                let _ = std::fs::write(work.join("NOTES.md"), format!("{old}\n{}", self.notes));
            }
            ui.label(RichText::new("notes go in the function's own folder").weak());
        });
        ui.add(
            egui::TextEdit::multiline(&mut self.notes)
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .desired_rows(4),
        );
    }

    fn waves_tab(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("plan · auto · claim · status · land · release · stage").default_open(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("wave").strong());
                ui.add(egui::TextEdit::singleline(&mut self.wave_name).desired_width(150.0));
                ui.label("worker id");
                ui.add(egui::TextEdit::singleline(&mut self.wave_id).desired_width(110.0));
                ui.label("level");
                ui.add(egui::TextEdit::singleline(&mut self.wave_level).desired_width(40.0).hint_text("NN"));
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("count {} · budget {} · claim {} · max {} · min {}", self.s.wave_count, self.s.budget, self.s.wave_claim, self.s.max_size, self.s.min_size)).weak());
                ui.label("(side panel)");
            });
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.wave_queue, "--queue");
                ui.checkbox(&mut self.wave_main, "--main");
                ui.checkbox(&mut self.wave_near, "--near");
                ui.label("order");
                egui::ComboBox::from_id_salt("wave_order").selected_text(self.wave_order).show_ui(ui, |ui| {
                    for (order, what) in [
                        ("easy", "most like a matched function first"),
                        ("auto", "only what the auto button can write C for"),
                        ("shared", "the code most levels share first"),
                        ("size", "smallest first"),
                    ] {
                        ui.selectable_value(&mut self.wave_order, order, format!("{order}: {what}"));
                    }
                });
            });
            let name = self.wave_name.clone();
            let id = self.wave_id.clone();
            let level = self.wave_level.clone();
            ui.horizontal_wrapped(|ui| {
                if ui.button("plan").clicked() {
                    let mut args = vec!["tools/wave.py".to_string(), "plan".to_string(), name.clone()];
                    if self.wave_queue {
                        args.push("--queue".to_string());
                    }
                    if self.wave_main {
                        args.push("--main".to_string());
                    }
                    if self.wave_near {
                        args.push("--near".to_string());
                    }
                    args.push("--count".to_string());
                    args.push(self.s.wave_count.to_string());
                    args.push("--budget".to_string());
                    args.push(self.s.budget.to_string());
                    args.push("--min-size".to_string());
                    args.push(self.s.min_size.to_string());
                    args.push("--max-size".to_string());
                    args.push(self.s.max_size.to_string());
                    if !level.is_empty() {
                        args.push("--level".to_string());
                        args.push(level.clone());
                    }
                    args.push("--order".to_string());
                    args.push(self.wave_order.to_string());
                    let c = self.py(args, "wave plan");
                    self.run(c);
                    settings::remember(&mut self.s.recent_waves, &name);
                }
                if ui.button("auto").on_hover_text("Tries the C of matched functions with the same instructions, with this one's callees, globals and constants").clicked() {
                    let c = self.py(vec!["tools/wave.py".to_string(), "auto".to_string(), name.clone()], "wave auto");
                    self.run(c);
                }
                if ui.button("claim").clicked() {
                    let args = vec![
                        "tools/wave.py".to_string(),
                        "claim".to_string(),
                        name.clone(),
                        if id.is_empty() { self.s.owner.clone() } else { id.clone() },
                        "--count".to_string(),
                        self.s.wave_claim.to_string(),
                    ];
                    let c = self.py(args, "wave claim");
                    self.run(c);
                    settings::remember(&mut self.s.recent_ids, &id);
                }
                if ui.button("status").clicked() {
                    let c = self.py(vec!["tools/wave.py".to_string(), "status".to_string(), name.clone()], "wave status");
                    self.run(c);
                }
                if ui.button("land --dry-run").clicked() {
                    let c = self.py(vec!["tools/wave.py".to_string(), "land".to_string(), name.clone(), "--dry-run".to_string()], "wave land");
                    self.run(c);
                }
                if ui.button("land").on_hover_text("Puts the wave's EXACT functions in src/, each compiled and compared once more there").clicked() {
                    let c = self.py(vec!["tools/wave.py".to_string(), "land".to_string(), name.clone()], "wave land");
                    self.run(c);
                }
                if ui.button("release").on_hover_text("Gives back functions claimed more than 2 hours ago and still not exact").clicked() {
                    let c = self.py(vec!["tools/wave.py".to_string(), "release".to_string(), name.clone()], "wave release");
                    self.run(c);
                }
                if ui.button("stage").on_hover_text("Keeps the near misses (at most 15% of the bytes differ) in nonmatching/").clicked() {
                    let c = self.py(vec!["tools/wave.py".to_string(), "stage".to_string()], "wave stage");
                    self.run(c);
                }
                if ui.button("Refresh waves").clicked() {
                    self.refresh();
                }
            });
        });
        header(
            ui,
            &[(20, "wave"), (5, "mode"), (6, "budget"), (9, "functions"), (6, "claims"), (5, "tried"), (5, "exact"), (26, "first")],
        );
        let dark = ui.visuals().dark_mode;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for w in self.waves.clone() {
                let sel = self.wave_sel.as_ref().is_some_and(|n| *n == w.name);
                let line = format!(
                    "{:20} {:>5} {:>6} {:>9} {:>6} {:>5} {:>5} {:>26}",
                    w.name,
                    if w.queue { "queue" } else { "split" },
                    w.budget,
                    w.functions.len(),
                    w.claims,
                    w.tried,
                    w.exact,
                    w.functions.first().cloned().unwrap_or_default()
                );
                let color = if !w.functions.is_empty() && w.exact == w.functions.len() {
                    Level::Verdict.color(dark)
                } else if w.exact > 0 {
                    Level::Build.color(dark)
                } else {
                    Level::Normal.color(dark)
                };
                if ui
                    .selectable_label(sel, RichText::new(line).monospace().color(color))
                    .clicked()
                {
                    self.wave_sel = Some(w.name.clone());
                    self.wave_name = w.name.clone();
                }
            }
        });
        if let Some(name) = self.wave_sel.clone() {
            let Some(w) = self.waves.iter().find(|w| w.name == name).cloned() else {
                return;
            };
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("wave {} · {} functions · {} exact", w.name, w.functions.len(), w.exact)).strong());
                if ui.button("worker prompt → copy").clicked() {
                    let p = self.worker_prompt(&w);
                    self.notes = p.clone();
                    ui.ctx().copy_text(p);
                }
                if ui.button("open wave folder").clicked() {
                    open_folder(&self.log, &settings::repo(&self.s).join("build").join("waves"));
                }
            });
            egui::ScrollArea::vertical().auto_shrink([false, false]).max_height(200.0).show(ui, |ui| {
                for f in &w.functions {
                    let (best, runs) = repo::best_logged(&settings::repo(&self.s).join("build").join("try").join(f));
                    let color = if best == "EXACT" {
                        Level::Verdict.color(dark)
                    } else if best.is_empty() {
                        Level::Normal.color(dark)
                    } else {
                        Level::Warn.color(dark)
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{:24} runs {:>2}  {}", f, runs, best)).monospace().small().color(color));
                        if ui.small_button("packet").clicked() {
                            open_file(&self.log, &settings::repo(&self.s).join("build").join("try").join(f).join("CONTEXT.md"));
                        }
                        if ui.small_button("try").clicked() {
                            self.try_func = f.clone();
                            settings::remember(&mut self.s.recent_funcs, f);
                            self.tab = Tab::Try;
                        }
                    });
                }
            });
            ui.add(
                egui::TextEdit::multiline(&mut self.notes)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(6),
            );
            ui.label(RichText::new("paste the worker prompt into your coding agent, or run claim and work the packets").weak());
        }
    }

    fn worker_prompt(&self, w: &Wave) -> String {
        let root = settings::repo(&self.s);
        format!(
            "You are a queue worker for the Ratchet: Deadlocked decompilation in `{root}`.\n\
             Read `docs/agents/worker.md` first. Work only inside `build/try/<func>/`,\n\
             compile only with `python tools/try_func.py`, plain C: no register pins, no\n\
             inline assembly, no volatile, no `#define` aliases, no hardcoded addresses,\n\
             no barriers. Name by address, never by guess.\n\n\
             Wave `{name}`: {mode}, budget {budget} runs per function.\n\
             Claim {claim} functions at a time:\n\
             python tools/wave.py claim {name} {id} --count {claim}\n\
             For each claimed function, read its packet `build/try/<func>/CONTEXT.md` and\n\
             write candidates `build/try/<func>/pK.c`. Do not land anything yourself: the\n\
             wave owner lands exact matches with `python tools/wave.py land {name} --dry-run`.\n\
             Functions this round: {list}\n",
            root = root.display(),
            name = w.name,
            mode = if w.queue { "queue" } else { "one per worker" },
            budget = w.budget,
            claim = self.s.wave_claim,
            id = if self.wave_id.is_empty() { "<worker id>" } else { &self.wave_id },
            list = w.functions.join(", "),
        )
    }

    fn claims_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("owner").strong());
            ui.add(egui::TextEdit::singleline(&mut self.s.owner).desired_width(120.0));
            ui.add(egui::TextEdit::singleline(&mut self.claim_func).hint_text("func_L01_00631CB8").desired_width(200.0));
            let named = !self.claim_func.trim().is_empty();
            let need = "type a function's name in the box first";
            if ui.add_enabled(named, egui::Button::new("claim")).on_disabled_hover_text(need).clicked() {
                let c = self.py(
                    vec!["tools/claims.py".to_string(), "claim".to_string(), self.s.owner.clone(), self.claim_func.clone()],
                    "claims claim",
                );
                self.run(c);
            }
            if ui.add_enabled(named, egui::Button::new("release")).on_disabled_hover_text(need).clicked() {
                let c = self.py(
                    vec!["tools/claims.py".to_string(), "release".to_string(), self.s.owner.clone(), self.claim_func.clone()],
                    "claims release",
                );
                self.run(c);
            }
            if ui.add_enabled(named, egui::Button::new("who")).on_disabled_hover_text(need).clicked() {
                let c = self.py(vec!["tools/claims.py".to_string(), "who".to_string(), self.claim_func.clone()], "claims who");
                self.run(c);
            }
            if ui.button("list").clicked() {
                let c = self.py(list(&["tools/claims.py", "list"]), "claims list");
                self.run(c);
            }
            if ui.button("lock (before writing src/)").clicked() {
                let c = self.py(vec!["tools/claims.py".to_string(), "lock".to_string(), self.s.owner.clone()], "claims lock");
                self.run(c);
            }
            if ui.button("unlock").clicked() {
                let c = self.py(vec!["tools/claims.py".to_string(), "unlock".to_string(), self.s.owner.clone()], "claims unlock");
                self.run(c);
            }
        });
        ui.label(RichText::new(
            "claims are the local atomic lock: build/claims/<func> names the owner. Claim before working, release when giving up, keep a matched function claimed until it is merged.",
        )
        .weak());
        header(ui, &[(26, "function"), (14, "owner")]);
        let dark = ui.visuals().dark_mode;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (f, o) in self.claim_list.clone() {
                let mine = o == self.s.owner;
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{:26} {:>14}", f, o))
                            .monospace()
                            .small()
                            .color(if mine { Level::Verdict.color(dark) } else { Level::Normal.color(dark) }),
                    );
                    if ui.small_button("release").clicked() {
                        let c = self.py(vec!["tools/claims.py".to_string(), "release".to_string(), o.clone(), f.clone()], "claims release");
                        self.run(c);
                    }
                    if ui.small_button("work").clicked() {
                        self.try_func = f.clone();
                        settings::remember(&mut self.s.recent_funcs, &f);
                        self.tab = Tab::Try;
                    }
                });
            }
        });
        ui.label(RichText::new(format!("{} claims in this checkout", self.claim_list.len())).weak());
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new("near misses and auto structs").strong());
            if ui.button("nonmatching readme").clicked() {
                let c = self.py(list(&["tools/nonmatching.py", "readme"]), "nonmatching");
                self.run(c);
            }
            if ui.button("auto_structs prepare").clicked() {
                let c = self.py(list(&["tools/auto_structs.py", "prepare"]), "auto_structs");
                self.run(c);
            }
            if ui.button("auto_structs check").clicked() {
                let c = self.py(list(&["tools/auto_structs.py", "check"]), "auto_structs check");
                self.run(c);
            }
        });
    }

    fn checks_tab(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Portability audit (LP64 hazards)").default_open(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("tree");
                ui.add(egui::TextEdit::singleline(&mut self.audit_dir).desired_width(360.0));
                if ui.button("Audit").clicked() {
                    self.audit_rows = audit::portability(Path::new(&self.audit_dir), 4000);
                    jobs::note(&self.log, format!("portability audit: {} findings in {}", self.audit_rows.len(), self.audit_dir));
                }
                ui.add(egui::TextEdit::singleline(&mut self.audit_filter).hint_text("filter kind / file…").desired_width(150.0));
                if ui.button("save csv").clicked() {
                    if let Some(p) = rfd::FileDialog::new().set_file_name("portability.csv").save_file() {
                        let text: String = self
                            .audit_rows
                            .iter()
                            .map(|f| format!("{},{},\"{}\",\"{}\"\n", f.file, f.line, f.kind, f.text.replace('"', "\"\"")))
                            .collect();
                        let _ = std::fs::write(p, text);
                    }
                }
            });
            let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
            for r in &self.audit_rows {
                *by_kind.entry(r.kind.clone()).or_insert(0) += 1;
            }
            ui.label(RichText::new(format!(
                "{} findings · {}",
                self.audit_rows.len(),
                by_kind.iter().map(|(k, n)| format!("{k} {n}")).collect::<Vec<_>>().join(", ")
            ))
            .strong());
            let f = self.audit_filter.to_ascii_lowercase();
            let rows: Vec<audit::Finding> = self
                .audit_rows
                .iter()
                .filter(|r| f.is_empty() || r.kind.to_ascii_lowercase().contains(&f) || r.file.to_ascii_lowercase().contains(&f))
                .cloned()
                .collect();
            egui::ScrollArea::vertical().auto_shrink([false, false]).max_height(260.0).show(ui, |ui| {
                for r in rows.iter().take(600) {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{:>22}", r.kind)).monospace().small().color(Level::Warn.color(ui.visuals().dark_mode)));
                        ui.label(RichText::new(format!("{}:{}", r.file, r.line)).monospace().small());
                        ui.label(RichText::new(r.text.clone()).monospace().small().weak());
                    });
                }
            });
        });
        egui::CollapsingHeader::new("Patch dry-run against an extraction").default_open(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("patches");
                ui.add(egui::TextEdit::singleline(&mut self.patches_dir).desired_width(300.0));
                ui.label("tree");
                ui.add(egui::TextEdit::singleline(&mut self.tree_dir).desired_width(300.0));
                if ui.button("Dry-run").clicked() {
                    self.patch_rows = audit::dry_run(Path::new(&self.patches_dir), Path::new(&self.tree_dir), 800);
                    jobs::note(&self.log, format!("patch dry-run: {} files checked", self.patch_rows.len()));
                }
            });
            header(ui, &[(24, "patch"), (38, "target"), (5, "hunks"), (20, "status"), (30, "detail")]);
            let dark = ui.visuals().dark_mode;
            egui::ScrollArea::vertical().auto_shrink([false, false]).max_height(220.0).show(ui, |ui| {
                for p in self.patch_rows.clone() {
                    let color = if p.status.starts_with("applies") {
                        Level::Verdict.color(dark)
                    } else {
                        Level::Error.color(dark)
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{:24} {:>38} {:>5} {:>20}", p.name, p.target, p.hunks, p.status)).monospace().small().color(color));
                        ui.label(RichText::new(p.detail).monospace().small().weak());
                    });
                }
            });
        });
        egui::CollapsingHeader::new("Extracted asset audit").default_open(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("extraction folder");
                ui.add(egui::TextEdit::singleline(&mut self.extract_dir).desired_width(400.0));
                if ui.button("Audit").clicked() {
                    let dirs = repo::level_dirs(&settings::repo(&self.s), &self.s.version);
                    self.extract = Some(audit::extract_audit(Path::new(&self.extract_dir), &dirs));
                    jobs::note(&self.log, format!("asset audit: {}", self.extract_dir));
                }
            });
            if let Some(e) = self.extract.clone() {
                ui.columns(2, |cols| {
                    cols[0].label(RichText::new(format!(
                        "level dirs {} · WADs {} · sound banks {} · textures {} · raw {} · disc images {}",
                        e.level_dirs, e.wads, e.banks, e.textures, e.raws, e.disc_files.len()
                    ))
                    .strong());
                    cols[1].label(RichText::new(format!("missing level dirs: {}", e.missing_levels.len())).strong());
                });
                ui.label(RichText::new(e.root).monospace().small().weak());
            }
        });
    }

    fn console_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.add(egui::TextEdit::singleline(&mut self.view.0).hint_text("filter log…").desired_width(220.0)).changed() {
                // choose the lines again: the ones already shown were picked with the old filter
                self.view.2 = 0;
                self.view.3.clear();
            }
            ui.checkbox(&mut self.follow, "follow");
            if ui.button("Clear").clicked() {
                let mut l = self.log.lock().unwrap();
                l.lines.clear();
                l.generation += 1;
            }
            if ui.button("Save log as…").clicked() {
                if let Some(p) = rfd::FileDialog::new().set_file_name("rac4-workbench.log").save_file() {
                    let l = self.log.lock().unwrap();
                    let text: String = l.lines.iter().map(|(_, t)| format!("{t}\n")).collect();
                    let _ = std::fs::write(p, text);
                }
            }
            if ui.button("Copy visible").clicked() {
                let l = self.log.lock().unwrap();
                let text: String = self.view.3.iter().filter_map(|&i| l.lines.get(i)).map(|(_, t)| format!("{t}\n")).collect();
                ui.ctx().copy_text(text);
            }
            if ui.button("Open log folder").clicked() {
                open_folder(&self.log, &settings::log_dir(&self.s));
            }
            if ui.button("New log file").clicked() {
                let mut l = self.log.lock().unwrap();
                if let Some(f) = l.file.as_mut() {
                    let _ = f.flush();
                    l.file = None;
                }
            }
            let labels: Vec<(String, u32)> = self.active.iter().map(|r| (r.label.clone(), r.pid)).collect();
            let dark = ui.visuals().dark_mode;
            for (i, (label, pid)) in labels.iter().enumerate() {
                ui.label(RichText::new(format!("{label} (pid {pid})")).color(Level::Build.color(dark)));
                if ui.small_button("kill").clicked() {
                    self.kill_job(i);
                }
            }
        });
        if let Some(c) = &self.last {
            let line = jobs::powershell_line(&c.program, &c.args, &c.cwd);
            ui.horizontal(|ui| {
                ui.label(RichText::new("last command as PowerShell").weak());
                ui.label(RichText::new(line.clone()).monospace().small());
                if ui.button("copy").clicked() {
                    ui.ctx().copy_text(line);
                }
            });
        }
        let log = self.log.clone();
        let log = log.lock().unwrap();
        let f = self.view.0.to_ascii_lowercase();
        if self.view.1 != log.generation || self.view.2 > log.lines.len() {
            self.view = (self.view.0.clone(), log.generation, 0, Vec::new());
        }
        for i in self.view.2..log.lines.len() {
            let (_, t) = &log.lines[i];
            if f.is_empty() || t.to_ascii_lowercase().contains(&f) {
                self.view.3.push(i);
            }
        }
        self.view.2 = log.lines.len();
        ui.label(RichText::new(format!("{} lines ({} shown)", log.lines.len(), self.view.3.len())).small().weak());
        let row_h = ui.text_style_height(&egui::TextStyle::Monospace);
        let dark = ui.visuals().dark_mode;
        let idx = &self.view.3;
        egui::ScrollArea::both()
            .auto_shrink([false, false])
            .stick_to_bottom(self.follow)
            .show_rows(ui, row_h, idx.len(), |ui, range| {
                for &i in &idx[range] {
                    let (lvl, t) = &log.lines[i];
                    ui.add(
                        egui::Label::new(RichText::new(t).monospace().color(lvl.color(dark)))
                            .wrap_mode(egui::TextWrapMode::Extend),
                    );
                }
            });
    }
}

impl App {
    fn filtered(&self) -> Vec<usize> {
        let area = AREAS[self.f_area];
        let filter = FILTERS[self.f_filter];
        let f = self.f_text.to_ascii_lowercase();
        let f_min = self.f_min.trim().parse::<u32>().unwrap_or(0);
        let f_max = self.f_max.trim().parse::<u32>().unwrap_or(u32::MAX);
        let mut out = Vec::new();
        for (i, r) in self.rows.iter().enumerate() {
            if !f.is_empty() && !r.name.to_ascii_lowercase().contains(&f) {
                continue;
            }
            if r.size < f_min || r.size > f_max {
                continue;
            }
            if area != "all" {
                if area == "levels" {
                    if r.cls != "level" {
                        continue;
                    }
                } else if r.area != area {
                    continue;
                }
            }
            match filter {
                "all" => {}
                "not matched" => {
                    if r.status == "match" {
                        continue;
                    }
                }
                "matched" => {
                    if r.status != "match" {
                        continue;
                    }
                }
                "exact in try" => {
                    if r.best != "EXACT" {
                        continue;
                    }
                }
                "bytes in try" => {
                    if !r.best.starts_with("BYTES") {
                        continue;
                    }
                }
                "claimed" => {
                    if r.claim.is_empty() {
                        continue;
                    }
                }
                "near miss" => {
                    if r.status != "near" {
                        continue;
                    }
                }
                other => {
                    if r.status != other {
                        continue;
                    }
                }
            }
            out.push(i);
        }
        out
    }
}

// ---------------------------------------------------------------- helpers

fn list(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// What the last progress check said. Once a report is newer, its counts are out of date and would
/// contradict the bars: only its date and its errors are kept.
fn current_note(note: &str, old: bool) -> String {
    if !old || note.is_empty() {
        return note.to_string();
    }
    let date = note.lines().find_map(|l| l.strip_prefix("checked ")).unwrap_or("earlier");
    let mut out = format!("last progress check: {date}. The project changed since then; the bars show the current numbers.");
    note.lines().filter(|l| l.starts_with("error:")).for_each(|l| {
        out.push('\n');
        out.push_str(l);
    });
    out
}

/// Map every Ratchet: Deadlocked level to its decomp coverage. Reads
/// `config/overlays.tsv` for the level list, `config/overlay_functions.tsv` for
/// which functions each level carries (the `levels` column — a shared function
/// counts toward every level it lists), and scans `src/overlays` for the `.c`
/// files that already exist. One row per level; open = total - matched. The
/// repo's own catalogue and match map come first; the per-level inventory TSV
/// in `sweep_dir` is used only for a repo without them.
fn compute_levels(root: &Path, sweep_dir: &str, ver: &str) -> Vec<LevelRow> {
    // this disc's own catalogue and match map, the tables progress.py counts from: they know every
    // level a shared function is in. The sweep below credits it only to the levels its map row names.
    let fns = repo::level_functions(root, ver);
    if fns.values().any(|v| !v.is_empty()) {
        return repo::level_programs(root, ver)
            .into_iter()
            .map(|l| {
                let of = fns.get(&l.copy_of).map(Vec::as_slice).unwrap_or(&[]);
                LevelRow {
                    id: format!("L{:02}", l.number),
                    name: l.dir,
                    text_size: l.text_size,
                    total: of.len(),
                    matched: of.iter().filter(|(_, f)| f.status == "match").count(),
                }
            })
            .collect();
    }

    // the full per-level inventory (tools/inventory.py rules over the level
    // ELFs) is the denominator when its TSV exists: total = every discovered
    // function of the level, matched = those that already have a .c
    let mut inv_total: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut inv_mat: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let other = if ver == "pal" { "us" } else { "pal" };
    let inv_us = std::path::Path::new(sweep_dir).join(format!("inventory_{}_levels.tsv", ver));
    let have_us = inv_us.is_file();
    let inv_ver = if have_us { ver.to_string() } else { other.to_string() };
    let p = if have_us {
        inv_us
    } else {
        std::path::Path::new(sweep_dir).join(format!("inventory_{}_levels.tsv", other))
    };
    // authoritative per-level matched addresses: the repo's match map says which
    // functions' C builds to this disc's bytes (places: level_NN:sec:addr:size)
    let mut matched_addr: std::collections::HashMap<String, std::collections::HashSet<u64>> =
        std::collections::HashMap::new();
    if let Ok(txt) = std::fs::read_to_string(root.join("config").join(&inv_ver).join("map.tsv")) {
        for line in txt.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 5 || cols[2] != "match" {
                continue;
            }
            for place in cols[4].split(',') {
                let f: Vec<&str> = place.split(':').collect();
                if f.len() < 3 || !f[0].starts_with("level_") || f[1] != ".text" {
                    continue;
                }
                if let Ok(addr) = u64::from_str_radix(f[2], 16) {
                    matched_addr.entry(f[0].to_string()).or_default().insert(addr);
                }
            }
        }
    }
    if let Ok(txt) = std::fs::read_to_string(&p) {
        for line in txt.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 5 || cols[1] != ".text" {
                continue;
            }
            let lv = cols[0].to_string();
            let addr = u64::from_str_radix(cols[2], 16).unwrap_or(u64::MAX);
            *inv_total.entry(lv.clone()).or_insert(0) += 1;
            if matched_addr
                .get(&format!("level_{}", &lv[1..]))
                .is_some_and(|s| s.contains(&addr))
            {
                *inv_mat.entry(lv).or_insert(0) += 1;
            }
        }
    }

    // one row per level listed in overlays.tsv
    let mut rows = Vec::new();
    if let Ok(txt) = std::fs::read_to_string(root.join("config").join("overlays.tsv")) {
        for line in txt.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 4 {
                continue;
            }
            let id = cols[0].trim();
            let text_size = u64::from_str_radix(cols[3].trim().trim_start_matches("0x"), 16).unwrap_or(0);
            rows.push(LevelRow {
                id: id.to_string(),
                name: cols[1].trim().to_string(),
                text_size,
                total: *inv_total.get(id).unwrap_or(&0),
                matched: *inv_mat.get(id).unwrap_or(&0),
            });
        }
    }
    rows
}

/// One level's functions: the repo's own catalogue for this disc, each function labelled
/// matched / near / asm, else the sweep's inventory.
fn load_level(root: &Path, dir: &str, ver: &str, id: &str) -> Vec<GhidraFn> {
    let n: u32 = id.trim_start_matches('L').parse().unwrap_or(0);
    let program = repo::level_programs(root, ver).iter().find(|l| l.number == n).map_or(n, |l| l.copy_of);
    let own: Vec<GhidraFn> = repo::level_functions(root, ver)
        .remove(&program)
        .unwrap_or_default()
        .into_iter()
        .map(|(addr, f)| GhidraFn {
            name: f.name,
            start: format!("{addr:08X}"),
            end: format!("{:08X}", addr + f.size),
            size: f.size as u64,
            struct_hash: format!("{} · {}", f.area, f.status),
        })
        .collect();
    if own.is_empty() { load_sweep(dir, ver, id) } else { own }
}

/// Load one level's full function inventory. Prefers the repo-proven discovery
/// (`inventory_<ver>_levels.tsv`, the tools/inventory.py rules applied to the
/// level ELFs — ~99% of .text); falls back to the Ghidra clean-sweep TSVs when
/// the inventory file is absent. Empty when neither exists.
fn load_sweep(dir: &str, ver: &str, id: &str) -> Vec<GhidraFn> {
    // the inventory whose file actually exists: configured version first, then
    // the other one, then the Ghidra clean sweep below
    let other = if ver == "pal" { "us" } else { "pal" };
    let inv_path = std::path::Path::new(dir).join(format!("inventory_{}_levels.tsv", ver));
    let inv_path = if inv_path.is_file() {
        inv_path
    } else {
        std::path::Path::new(dir).join(format!("inventory_{}_levels.tsv", other))
    };
    if let Ok(txt) = std::fs::read_to_string(&inv_path) {
        let head = format!("{}\t", id);
        let mut out = Vec::new();
        for line in txt.lines() {
            if line.starts_with('#') || !line.starts_with(&head) {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 5 {
                continue;
            }
            let start = u64::from_str_radix(cols[2], 16).unwrap_or(0);
            let size: u64 = cols[3].parse().unwrap_or(0);
            out.push(GhidraFn {
                name: format!("func_{}_{}", id, cols[2]),
                start: cols[2].to_string(),
                end: format!("{:08X}", start.saturating_add(size)),
                size,
                struct_hash: cols[4].to_string(),
            });
        }
        if !out.is_empty() {
            return out;
        }
    }
    let num = id.strip_prefix('L').unwrap_or(id);
    let prefix = format!("functions_{:0>2}_", num);
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut path: Option<std::path::PathBuf> = None;
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if n.starts_with(&prefix) && n.ends_with(".clean.tsv") {
            path = Some(e.path());
            break;
        }
    }
    let Some(p) = path else {
        return Vec::new();
    };
    let Ok(txt) = std::fs::read_to_string(p) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in txt.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 4 {
            continue;
        }
        out.push(GhidraFn {
            name: cols[0].to_string(),
            start: cols[1].to_string(),
            end: cols[2].to_string(),
            size: cols[3].parse().unwrap_or(0),
            struct_hash: cols.get(4).copied().unwrap_or("").to_string(),
        });
    }
    out
}

fn header(ui: &mut egui::Ui, cols: &[(usize, &str)]) {
    let mut s = String::new();
    for (w, name) in cols {
        s.push_str(&format!("{name:>w$} ", w = *w));
    }
    ui.label(RichText::new(s).strong().small().monospace());
}

fn tail_of(path: &Path, n: usize) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(n);
    all[start..].iter().map(|s| s.to_string()).collect()
}

fn claims_of(root: &Path) -> Vec<(String, String)> {
    let dir = root.join("build").join("claims");
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.starts_with("func_") {
                continue;
            }
            let owner = std::fs::read_to_string(e.path())
                .ok()
                .and_then(|t| t.split_whitespace().next().map(|s| s.to_string()))
                .unwrap_or_default();
            out.push((name, owner));
        }
    }
    out.sort();
    out
}

fn build_checks(s: &Settings) -> Vec<Check> {
    let root = settings::repo(s);
    let mut out: Vec<Check> = Vec::new();
    let mut add = |name: &str, path: PathBuf, ok: bool, detail: String, fix: &str| {
        out.push(Check {
            name: name.to_string(),
            ok,
            detail,
            fix: fix.to_string(),
        });
    };
    add(
        "repo",
        root.join("config/functions.tsv"),
        root.join("config/functions.tsv").is_file(),
        root.display().to_string(),
        "clone OpenRAC/rac4-decomp and point the Repo folder at it",
    );
    let plain = root.display().to_string().chars().all(|c| c.is_ascii_alphanumeric() || r"\/:._-+~".contains(c));
    add(
        "folder name the compilers accept",
        root.clone(),
        plain,
        root.display().to_string(),
        r"the PS2 compilers fail when the full path has a space or an accented letter: move the folders to a plain one, such as C:\Rac4",
    );
    let iso = root.join("baserom").join("SCUS_974.65.iso");
    add(
        "baserom/SCUS_974.65.iso",
        iso.clone(),
        iso.is_file(),
        std::fs::metadata(&iso)
            .map(|m| format!("{:.1} GB", m.len() as f64 / 1e9))
            .unwrap_or_else(|_| "not present".to_string()),
        "your own dump; SHA-1 aa91b1c3b9b1a244320c47580b77342ef9856e95",
    );
    let elf = root.join("baserom").join("SCUS_974.65.elf");
    add(
        "baserom/SCUS_974.65.elf",
        elf.clone(),
        elf.is_file(),
        "the retail main image the audits read".to_string(),
        "bash tools/setup_asm.sh / python tools/levels.py dump",
    );
    let us = root.join("baserom/us");
    add("baserom/us", us.clone(), us.is_dir(), "dumps from levels.py dump".to_string(), "python tools/levels.py dump");
    let pal = root.join("baserom/pal");
    add("baserom/pal", pal.clone(), pal.is_dir(), "PAL dumps".to_string(), "python tools/levels.py --version pal dump");
    for t in ["sn-prodg-3.01", "sn-prodg-24"] {
        let p = root.join("toolchain").join(t);
        add(
            &format!("toolchain/{t}"),
            p.clone(),
            p.is_dir(),
            "the SN ProDG compiler profiles".to_string(),
            "clone OpenRAC/toolchain-2.95.3 and toolchain-2.96 (free, no license)",
        );
    }
    let nl = root.join("private/newlib");
    add("private/newlib", nl.clone(), nl.is_dir(), "libm headers and sources".to_string(), "bash tools/get_newlib.sh");
    let sdh = root.join("private/include/stddef.h");
    add("private/include/stddef.h", sdh.clone(), sdh.is_file(), "the header build_all.sh checks".to_string(), "bash tools/get_newlib.sh");
    let venv = root.join("venv/Scripts/python.exe");
    add("venv", venv.clone(), venv.is_file(), "the repo's python".to_string(), "python -m venv venv, then pip install -r requirements.txt");
    let ovl = if s.overlays.is_empty() { root.join("private/overlays") } else { PathBuf::from(&s.overlays) };
    add("overlays folder", ovl.clone(), ovl.is_dir(), format!("{} (wrenchbuild unpack)", ovl.display()), "run wrenchbuild unpack, then set the overlays folder");
    let m2c = root.join("tools/ext/m2c");
    add("tools/ext/m2c", m2c.clone(), m2c.is_dir(), "m2c for first candidates".to_string(), "clone github.com/mmecc2/m2c");
    let ad = root.join("tools/ext/asm-differ");
    add("tools/ext/asm-differ", ad.clone(), ad.is_dir(), "asm-differ for near misses".to_string(), "clone github.com/zixture2/asm-differ");
    let asm = root.join("asm");
    add("asm/", asm.clone(), asm.is_dir(), "the splat assembly".to_string(), "bash tools/setup_asm.sh");
    let lt = root.join("config/us/levels.tsv");
    add("config/us/levels.tsv", lt.clone(), lt.is_file(), "committed level table".to_string(), "python tools/levels.py config");
    let map = root.join("config/us/map.tsv");
    add("config/us/map.tsv", map.clone(), map.is_file(), "committed match map".to_string(), "python tools/match_map.py --write");
    let bash = PathBuf::from(if s.bash.is_empty() { "bash" } else { &s.bash });
    add("Git Bash", bash.clone(), bash.is_file(), format!("{} -lc", bash.display()), "install Git for Windows, set the Git Bash path");
    let py = settings::python_for(s);
    add("python", py.clone(), py.is_file(), format!("{} -c", py.display()), "install python 3.11+, set the Python path");
    out
}

/// TEXT in at most N characters, with an ellipsis where it was cut.
fn shorten(text: &str, n: usize) -> String {
    if text.chars().count() <= n {
        return text.to_string();
    }
    text.chars().take(n.saturating_sub(1)).chain(['…']).collect()
}

fn open_file(log: &Log, path: &Path) {
    if path.is_file() {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &path.display().to_string()])
            .creation_flags(jobs::CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .status();
    } else {
        jobs::note(log, format!("{} does not exist", path.display()));
    }
}

fn open_folder(log: &Log, path: &Path) {
    if !path.is_dir() {
        jobs::note(log, format!("{} does not exist yet", path.display()));
        return;
    }
    show_folder(path);
}

fn show_folder(path: &Path) {
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", &path.display().to_string()])
        .creation_flags(jobs::CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .status();
}

/// Open a URL in the default browser.
fn open_url(url: &str) {
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .creation_flags(jobs::CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .status();
}

/// A Kirikae-style pill toggle: green slide-right when on, grey slide-left when off.
fn toggle_switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let size = ui.spacing().interact_size.y * egui::vec2(1.9, 0.95);
    let (rect, mut response) = ui.allocate_exact_size(size, egui::Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_responsive(response.id, *on);
        let visuals = ui.style().interact_selectable(&response, *on);
        let rect = rect.expand(visuals.expansion);
        let radius = 0.5 * rect.height();
        let bg = if *on { Color32::from_rgb(45, 140, 75) } else { visuals.bg_fill };
        ui.painter().rect(rect, radius, bg, visuals.bg_stroke, egui::StrokeKind::Inside);
        let cx = egui::lerp((rect.left() + radius)..=(rect.right() - radius), t);
        ui.painter().circle(egui::pos2(cx, rect.center().y), 0.75 * radius, visuals.fg_stroke.color, visuals.fg_stroke);
    }
    response
}

fn folder_row(ui: &mut egui::Ui, label: &str, hint: &str, value: &mut String) {
    ui.horizontal(|ui| {
        ui.add_sized([105.0, 20.0], egui::Label::new(label)).on_hover_text(hint);
        ui.add(egui::TextEdit::singleline(value).desired_width((ui.available_width() - 125.0).max(110.0)).hint_text(hint));
        if ui.button("…").clicked() {
            let mut d = rfd::FileDialog::new();
            if Path::new(value.as_str()).is_dir() {
                d = d.set_directory(value.as_str());
            }
            if let Some(p) = d.pick_folder() {
                *value = p.to_string_lossy().into_owned();
            }
        }
        if ui.add_enabled(Path::new(value.as_str()).is_dir(), egui::Button::new("open")).on_disabled_hover_text("no such folder").clicked() {
            show_folder(Path::new(value.as_str()));
        }
    });
}

/// The Ghidra postScript the panel writes and runs (PyGhidra / Python 3). It
/// dumps every function's name + extent (start, end, size) to a TSV. Kept in
/// sync with tools/rac4_dump_functions.py used for headless runs.
const GHIDRA_DUMP_PY: &str = r#"# rac4_dump_functions.py — Ghidra headless postScript (PyGhidra / Python 3).
# Dumps every function's name, extent (entry, end, size) and two hashes to a TSV:
#   struct = hash of the opcode/mnemonic sequence (structural signature, robust
#            to addresses/constants — same algorithm different data still matches)
#   hex    = hash of the raw function bytes (exact twins only)
# Columns: name  start  end  size  struct  hex
# Output path: first script arg, else $RAC4_GHIDRA_OUT, else rac4_functions.tsv.
import hashlib
import os
import traceback


def _out():
    try:
        a = getScriptArgs()
        if a is not None and len(a) > 0 and a[0]:
            return a[0]
    except Exception:
        pass
    return os.environ.get("RAC4_GHIDRA_OUT") or "rac4_functions.tsv"


def _to_bytes(raw):
    """Normalise a Java byte[] (JPype) to Python bytes, tolerantly."""
    if raw is None:
        return b""
    try:
        return bytes(raw)
    except Exception:
        pass
    try:
        return bytes(bytearray(raw))
    except Exception:
        pass
    try:
        return b"".join(bytes([b]) for b in raw)
    except Exception:
        return b""


def _hashes(prog, lo, size, body):
    # exact-byte hash
    hexh = ""
    try:
        raw = _to_bytes(prog.getMemory().getBytes(lo, size))
        if raw:
            hexh = hashlib.sha256(raw).hexdigest()[:16]
    except Exception:
        hexh = ""
    # opcode-structure hash (mnemonic sequence only)
    struct = ""
    try:
        mnem = []
        iit = prog.getListing().getInstructions(body, True)
        while iit.hasNext():
            mnem.append(iit.next().getMnemonicString())
        if mnem:
            struct = hashlib.sha256(",".join(mnem).encode("utf-8", "replace")).hexdigest()[:16]
    except Exception:
        struct = ""
    return struct, hexh


def run():
    out = _out()
    prog = currentProgram
    fm = prog.getFunctionManager()
    it = fm.getFunctions(True)
    try:
        mon = getMonitor()
    except Exception:
        mon = None
    lines = []
    count = 0
    while it.hasNext() and (mon is None or not mon.isCancelled()):
        f = it.next()
        entry = f.getEntryPoint()
        body = f.getBody()
        lo = body.getMinAddress()
        hi = body.getMaxAddress()
        if lo is not None and hi is not None:
            size = int(hi.getOffset()) - int(lo.getOffset()) + 1
            ent = str(entry)
            end = str(hi)
        else:
            size = 0
            ent = "?"
            end = "?"
        struct, hexh = _hashes(prog, lo, size, body)
        lines.append("%s\t%s\t%s\t%d\t%s\t%s" % (f.getName(), ent, end, size, struct, hexh))
        count += 1
    with open(out, "w") as fh:
        fh.write("\n".join(lines))
        if lines:
            fh.write("\n")
    msg = "RAC4_GHIDRA_WROTE\t%d\t%s" % (count, out)
    try:
        println(msg)
    except Exception:
        pass
    print(msg)


try:
    run()
except Exception:
    tb = traceback.format_exc()
    print("RAC4_GHIDRA_ERROR\n" + tb)
    try:
        println("RAC4_GHIDRA_ERROR\n" + tb)
    except Exception:
        pass
"#;

fn is_ghidra_install(p: &Path) -> bool {
    p.join("support").join("analyzeHeadless.bat").is_file()
        || p.join("support").join("analyzeHeadless").is_file()
}

/// The first Ghidra install we can find (one with support\analyzeHeadless),
/// preferring the known-good 12.x on this machine, then a scan of common spots.
fn detect_ghidra() -> String {
    let names = ["ghidra_12.2_PUBLIC", "ghidra_12.1.2_PUBLIC"];
    let mut known: Vec<PathBuf> = settings::places().iter().flat_map(|p| names.map(|n| p.join(n))).collect();
    if let Ok(up) = std::env::var("USERPROFILE") {
        let up = Path::new(&up);
        let od = up.join("OneDrive").join("Desktop");
        for v in names {
            known.push(od.join("ghidra").join(v));
            known.push(od.join(v));
        }
    }
    for k in &known {
        if is_ghidra_install(k) {
            return k.display().to_string();
        }
    }
    let mut bases: Vec<PathBuf> = Vec::new();
    if let Ok(up) = std::env::var("USERPROFILE") {
        let up = Path::new(&up);
        bases.push(up.join("OneDrive").join("Desktop"));
        bases.push(up.join("Desktop"));
    }
    bases.extend(["ProgramFiles", "ProgramFiles(x86)"].iter().filter_map(std::env::var_os).map(PathBuf::from));
    let mut found: Vec<PathBuf> = Vec::new();
    for base in &bases {
        if !base.is_dir() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(base) {
            for e in entries.flatten() {
                let p = e.path();
                if !p.is_dir() {
                    continue;
                }
                if e.file_name().to_string_lossy().to_lowercase().starts_with("ghidra") && is_ghidra_install(&p) {
                    found.push(p.clone());
                }
                if let Ok(sub) = std::fs::read_dir(&p) {
                    for se in sub.flatten() {
                        let sp = se.path();
                        if sp.is_dir() && se.file_name().to_string_lossy().to_lowercase().starts_with("ghidra") && is_ghidra_install(&sp) {
                            found.push(sp);
                        }
                    }
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found.reverse();
    found.first().map(|p| p.display().to_string()).unwrap_or_default()
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.draw(ctx);
    }
}

impl App {
    fn draw(&mut self, ctx: &egui::Context) {
        self.poll(ctx);
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                ui.heading("Deadlocked Workbench");
                ui.label(RichText::new("Ratchet: Deadlocked decompilation: setup · build · progress · try · waves · claims").weak());
            });
            // wrapped, or a small window cuts the last tabs off
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Setup, "Setup & build");
                ui.selectable_value(&mut self.tab, Tab::Progress, "Progress");
                ui.selectable_value(&mut self.tab, Tab::Functions, "Functions");
                ui.selectable_value(&mut self.tab, Tab::CCode, "C Code");
                ui.selectable_value(&mut self.tab, Tab::Upstream, "Upstream");
                ui.selectable_value(&mut self.tab, Tab::Levels, "Levels");
                ui.selectable_value(&mut self.tab, Tab::Found, "Found");
                ui.selectable_value(&mut self.tab, Tab::Try, "Try");
                ui.selectable_value(&mut self.tab, Tab::Waves, "Waves");
                ui.selectable_value(&mut self.tab, Tab::Claims, "Claims");
                ui.selectable_value(&mut self.tab, Tab::Checks, "Checks");
                ui.selectable_value(&mut self.tab, Tab::Ghidra, "Ghidra");
                ui.selectable_value(&mut self.tab, Tab::Agent, "Agent");
                ui.selectable_value(&mut self.tab, Tab::Crossport, "Cross-port");
                ui.selectable_value(&mut self.tab, Tab::Recomp, "Recomp");
        ui.selectable_value(&mut self.tab, Tab::Deps, "Dependencies");
                ui.selectable_value(&mut self.tab, Tab::Tools, "Tools");
                ui.selectable_value(&mut self.tab, Tab::Guides, "Guides");
                ui.selectable_value(&mut self.tab, Tab::Batch, "Batch");
                ui.selectable_value(&mut self.tab, Tab::Console, "Console");
            });
        });
        egui::SidePanel::left("settings")
            .resizable(true)
            .default_width(390.0)
            .min_width(300.0)
            .show(ctx, |ui| self.side(ui));
        // every tab scrolls both ways when it does not fit; each keeps its own place
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::both().id_salt(("tab", self.tab as usize)).auto_shrink([false, false]).show(ui, |ui| match self.tab {
                Tab::Setup => self.setup_tab(ui),
                Tab::Progress => {
                    // entering the tab: reload the reports so whatever a commit refreshed is visible
                    if self.last_tab != Tab::Progress {
                        self.refresh();
                    }
                    self.progress_tab(ui)
                }
                Tab::Functions => self.functions_tab(ui),
                Tab::CCode => {
                    // entering the tab: reload the reports so the cross-check strip is current
                    if self.last_tab != Tab::CCode {
                        self.refresh();
                    }
                    self.ccode_tab(ui)
                }
                Tab::Upstream => self.upstream_tab(ui),
                Tab::Levels => {
                    // entering the tab: recompute levels so the bars always update
                    if self.last_tab != Tab::Levels {
                        self.refresh();
                    }
                    self.levels_tab(ui)
                }
                Tab::Found => self.found_tab(ui),
                Tab::Try => self.try_tab(ui),
                Tab::Waves => self.waves_tab(ui),
                Tab::Claims => self.claims_tab(ui),
                Tab::Checks => self.checks_tab(ui),
                Tab::Ghidra => self.ghidra_tab(ui),
                Tab::Agent => self.agent_tab(ui),
                Tab::Crossport => self.crossport_tab(ui),
                Tab::Recomp => self.recomp_tab(ui),
                Tab::Deps => self.deps_tab(ui),
                Tab::Tools => self.tools_tab(ui),
                Tab::Guides => self.guides_tab(ui),
                Tab::Batch => self.batch_tab(ui),
                Tab::Console => self.console_tab(ui),
            });
        });
        self.last_tab = self.tab;
        // another disc: its own function list and level counts (once a running scan is done)
        let other_disc = self.s.version != self.saved.version;
        if other_disc && self.scan.lock().unwrap().busy {
            ctx.request_repaint_after(Duration::from_millis(200));
            return;
        }
        if other_disc {
            self.selected = None;
            self.page = 0;
            self.rescan();
            self.refresh();
        }
        if self.s != self.saved {
            settings::save(&self.s);
            self.saved = self.s.clone();
        }
    }
}

fn main() -> eframe::Result<()> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Deadlocked Workbench")
            .with_inner_size([1300.0, 820.0])
            .with_min_inner_size([900.0, 560.0]),
        centered: true,
        ..Default::default()
    };
    eframe::run_native("Deadlocked Workbench", opts, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

#[cfg(test)]
mod level_tests {
    use super::compute_levels;
    use std::path::Path;

    /// RAC4_PORT=<port folder> cargo test every_level -- --ignored --nocapture
    #[test]
    #[ignore]
    fn every_level_is_listed_with_its_shared_functions() {
        let root = std::env::var("RAC4_PORT").expect("RAC4_PORT names the port folder");
        for ver in ["us", "pal"] {
            let rows = compute_levels(Path::new(&root), "", ver);
            let table = std::fs::read_to_string(Path::new(&root).join("config").join(ver).join("levels.tsv")).unwrap();
            assert_eq!(rows.len(), table.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).count());
            for l in &rows {
                println!("{ver} {} {} {} matched {} left", l.id, l.name, l.matched, l.total - l.matched);
                assert!(l.total > 1000 && l.matched > l.total / 2, "{} {}", ver, l.id);
            }
        }
    }
}
