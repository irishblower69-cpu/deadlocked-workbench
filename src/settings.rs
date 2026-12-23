//! Settings: the repository, the tool paths, the matching defaults. Saved to
//! `%APPDATA%\rac4-workbench\settings.json` so the tool remembers everything.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const REPO_NAME: &str = "ratchet-deadlock-port";

/// Folders above the exe: `<somewhere>\rac4-workbench\bin`, then `rac4-workbench`, then `<somewhere>`.
fn above_exe() -> Vec<PathBuf> {
    let exe = std::env::current_exe().unwrap_or_default();
    exe.ancestors().skip(1).take(5).filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf).collect()
}

fn home() -> PathBuf {
    std::env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

/// Where the project's folders may be: beside the Workbench first, then on this user's Desktop.
pub fn places() -> Vec<PathBuf> {
    let mut all = above_exe();
    all.push(home().join("Desktop"));
    all.push(home().join("OneDrive").join("Desktop"));
    all
}

/// The port's folder, whatever it is called. A leftover folder with only some of its parts is not one.
fn is_port(p: &Path) -> bool {
    p.join("config").join("us").join("levels.tsv").is_file() && p.join("tools").join("progress.py").is_file()
}

/// Around the Workbench (which may also sit inside the port), then on the Desktop: under its usual
/// name first, else any folder that is a port with its Python set up.
pub fn default_repo() -> PathBuf {
    for p in places() {
        for dir in [p.clone(), p.join(REPO_NAME)] {
            if is_port(&dir) {
                return dir;
            }
        }
    }
    let below = |p: PathBuf| std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path());
    let found = places().into_iter().flat_map(below).find(|d| is_port(d) && d.join("venv").is_dir());
    found.unwrap_or_else(|| home().join("Desktop").join(REPO_NAME))
}

/// The Python, Git and Java that setup.ps1 puts in `rac4-workbench\runtime`; None in a plain checkout.
pub fn runtime() -> Option<PathBuf> {
    above_exe().into_iter().map(|p| p.join("runtime")).find(|p| p.join("Python312").join("python.exe").is_file())
}

/// Git Bash: the bundled one, else an installed Git for Windows.
pub fn default_bash() -> String {
    let mut roots: Vec<PathBuf> = runtime().into_iter().collect();
    for (var, sub) in [("ProgramFiles", ""), ("ProgramW6432", ""), ("LOCALAPPDATA", "Programs")] {
        if let Some(v) = std::env::var_os(var) {
            roots.push(PathBuf::from(v).join(sub));
        }
    }
    let found = roots.into_iter().map(|r| r.join("Git").join("bin").join("bash.exe")).find(|p| p.is_file());
    found.map(|p| p.display().to_string()).unwrap_or_else(|| "bash".to_string())
}

/// Folder of the optional recompiler projects, if this PC has them.
pub fn recompilers() -> Option<PathBuf> {
    let tails = [Path::new("recompilers").to_path_buf(), Path::new("strata-ai").join("recompilers")];
    places().into_iter().flat_map(|p| tails.clone().map(|t| p.join(t))).find(|p| p.is_dir())
}

/// PS2Recomp: among the recompilers, or beside the Workbench under the name GitHub's zip gives it.
pub fn ps2recomp() -> Option<PathBuf> {
    let names = ["PS2Recomp", "PS2Recomp-main"];
    let roots = recompilers().into_iter().chain(places());
    roots.flat_map(|p| names.map(|n| p.join(n))).find(|p| p.join("ps2xRecomp").is_dir())
}

/// Let everything the Workbench starts find the bundled Git, Java and Python, and point the
/// project's venv at that Python. Paths are worked out at each start, so the folders can be moved.
pub fn use_runtime(s: &Settings) {
    let Some(rt) = runtime() else { return };
    let java = std::fs::read_dir(&rt).ok().and_then(|d| {
        d.flatten().map(|e| e.path()).find(|p| p.join("bin").join("java.exe").is_file())
    });
    let git = rt.join("Git");
    let mut path = vec![git.join("bin"), git.join("cmd"), git.join("usr").join("bin"), rt.join("Python312")];
    if let Some(j) = java {
        path.push(j.join("bin"));
        std::env::set_var("JAVA_HOME", &j);
    }
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
    if let Ok(p) = std::env::join_paths(path) {
        std::env::set_var("PATH", p);
    }
    repair_venv(&repo(s).join("venv").join("pyvenv.cfg"), &rt.join("Python312"));
}

/// A venv remembers the full path of its Python; when that is gone, use the bundled one.
fn repair_venv(cfg: &Path, python: &Path) {
    let Ok(text) = std::fs::read_to_string(cfg) else { return };
    let home = text.lines().find_map(|l| l.split_once('=').filter(|(k, _)| k.trim() == "home")).map(|(_, v)| v.trim().to_string());
    if home.is_some_and(|h| Path::new(&h).join("python.exe").is_file()) {
        return;
    }
    let p = python.display();
    let _ = std::fs::write(cfg, format!("home = {p}\r\ninclude-system-site-packages = false\r\nversion = 3.12.10\r\nexecutable = {p}\\python.exe\r\n"));
}

/// The folders a saved path may start with, as pointers instead of this PC's own paths. The first
/// that fits is written, so the port's folder comes before the user's.
fn pointers(repo: &str) -> Vec<(&'static str, String)> {
    let mut all = vec![("%REPO%", repo.trim_end_matches(['\\', '/']).to_string())];
    for (name, var) in [
        ("%LOCALAPPDATA%", "LOCALAPPDATA"),
        ("%APPDATA%", "APPDATA"),
        ("%USERPROFILE%", "USERPROFILE"),
        ("%ProgramFiles%", "ProgramFiles"),
    ] {
        all.push((name, std::env::var(var).unwrap_or_default().trim_end_matches('\\').to_string()));
    }
    all.retain(|(_, dir)| !dir.is_empty());
    all
}

/// `C:\Users\<name>\Desktop\x` as `%USERPROFILE%\Desktop\x`; anything else stays as it is.
fn to_pointer(path: &str, all: &[(&str, String)]) -> String {
    for (name, dir) in all {
        if let (Some(start), Some(rest)) = (path.get(..dir.len()), path.get(dir.len()..)) {
            if start.eq_ignore_ascii_case(dir) && (rest.is_empty() || rest.starts_with(['\\', '/'])) {
                return format!("{name}{rest}");
            }
        }
    }
    path.to_string()
}

fn from_pointer(path: &str, all: &[(&str, String)]) -> String {
    let hit = all.iter().find_map(|(name, dir)| path.strip_prefix(name).map(|rest| format!("{dir}{rest}")));
    hit.unwrap_or_else(|| path.to_string())
}

/// Every setting that can hold a path, except the port's folder itself.
fn paths_in(s: &mut Settings) -> Vec<&mut String> {
    let mut all = vec![
        &mut s.python, &mut s.bash, &mut s.overlays, &mut s.log_dir, &mut s.game_dir,
        &mut s.game_selected, &mut s.ghidra_dir, &mut s.ghidra_elf, &mut s.sweep_dir,
    ];
    all.extend(s.tool_sw.values_mut().map(|w| &mut w.value));
    all
}

/// The settings as they are written to the file: no folder or user name of this PC in them.
fn with_pointers(s: &Settings) -> Settings {
    let (mut out, all) = (s.clone(), pointers(&s.repo));
    out.repo = to_pointer(&s.repo, &all[usize::from(!s.repo.is_empty())..]);
    for p in paths_in(&mut out) {
        *p = to_pointer(p, &all);
    }
    out
}

/// The settings as the Workbench uses them: this PC's real folders.
fn with_folders(mut s: Settings) -> Settings {
    s.repo = from_pointer(&s.repo, &pointers(""));
    let all = pointers(&s.repo);
    for p in paths_in(&mut s) {
        *p = from_pointer(p, &all);
    }
    s
}

/// Settings can come from another PC, or from before the folders were moved. A saved path that is
/// gone is looked up in the project folder found now; failing that it goes back to the default.
pub fn repair(s: &mut Settings) {
    let old = s.repo.trim_end_matches(['\\', '/']).to_string();
    if !is_port(Path::new(&old)) {
        let now = default_repo();
        if now.is_dir() || old.is_empty() {
            s.repo = now.display().to_string();
        }
    }
    let now = s.repo.clone();
    let moved = |p: &str| -> Option<String> {
        if p.is_empty() || !Path::new(p).is_absolute() || Path::new(p).exists() {
            return Some(p.to_string());
        }
        let rest = Path::new(p).strip_prefix(&old).ok()?;
        let there = Path::new(&now).join(rest);
        there.exists().then(|| there.display().to_string())
    };
    for p in [&mut s.game_dir, &mut s.game_selected, &mut s.ghidra_elf, &mut s.overlays, &mut s.ghidra_dir] {
        *p = moved(p).unwrap_or_default();
    }
    if !Path::new(&s.bash).is_file() {
        s.bash = default_bash();
    }
    if !Path::new(&s.sweep_dir).is_dir() {
        s.sweep_dir = default_sweep_dir();
    }
    // the log folder is made when needed, so only one under a folder that is gone is wrong
    if !s.log_dir.is_empty() && !Path::new(&s.log_dir).ancestors().skip(1).take(2).any(Path::is_dir) {
        s.log_dir = String::new();
    }
    for w in s.tool_sw.values_mut() {
        w.value = moved(&w.value).unwrap_or_default();
    }
}

/// One switch in the tools panel: an on/off state plus an optional value
/// (the chosen option, a path, a number). Kirikae-style.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct SwitchState {
    pub on: bool,
    pub value: String,
}

impl Default for SwitchState {
    fn default() -> Self {
        Self { on: false, value: String::new() }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(default)]
pub struct Settings {
    /// the rac4-decomp checkout
    pub repo: String,
    /// python to run tools/*.py with (the venv's is picked automatically when present)
    pub python: String,
    /// Git Bash, for tools/*.sh
    pub bash: String,
    /// owner name for tools/claims.py and wave workers
    pub owner: String,
    /// folder made by `wrenchbuild unpack` (the level overlays), empty = private/overlays
    pub overlays: String,
    /// parallel compiler jobs for tools/build.sh
    pub jobs: usize,
    /// us = SCUS_974.65, pal = SCES_532.85
    pub version: String,
    /// runs a wave worker may spend per function
    pub budget: usize,
    /// functions per wave plan
    pub wave_count: usize,
    /// worker claims per claim call
    pub wave_claim: usize,
    pub max_size: usize,
    pub min_size: usize,
    /// extra KEY=value lines passed to every command
    pub extra_env: String,
    pub save_logs: bool,
    /// where run logs go; empty = %LOCALAPPDATA%\rac4-workbench\runs
    pub log_dir: String,
    pub recent_funcs: Vec<String>,
    pub recent_waves: Vec<String>,
    pub recent_ids: Vec<String>,
    /// folder the game picker scans for the Deadlocked binaries (elf/iso)
    pub game_dir: String,
    /// the selected game binary (path), "" = none
    pub game_selected: String,
    /// tool switches: key = tool id (enable) or "<tool>.<option>" (a flag/option).
    /// Persisted so the tools panel remembers what you flipped.
    pub tool_sw: HashMap<String, SwitchState>,
    /// Ghidra install dir (the one with support\analyzeHeadless.bat); "" = auto-detect
    pub ghidra_dir: String,
    /// the ELF the Ghidra panel analyses; "" = <repo>\baserom\<version>\main.elf
    pub ghidra_elf: String,
    /// folder of the bulk Ghidra tables, <version>/functions_<program>.tsv; older
    /// sweeps' inventories (functions_<nn>_<name>.clean.tsv) right in it are listed
    /// per level on the Levels tab
    pub sweep_dir: String,
}

impl Default for Settings {
    fn default() -> Self {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        Settings {
            repo: default_repo().display().to_string(),
            python: "python".to_string(),
            bash: default_bash(),
            owner: "strata".to_string(),
            overlays: String::new(),
            jobs: 8,
            version: "us".to_string(),
            budget: 6,
            wave_count: 24,
            wave_claim: 2,
            max_size: 400,
            min_size: 0,
            extra_env: String::new(),
            save_logs: true,
            log_dir: format!(r"{local}\rac4-workbench\runs"),
            recent_funcs: Vec::new(),
            recent_waves: Vec::new(),
            recent_ids: Vec::new(),
            game_dir: String::new(),
            game_selected: String::new(),
            tool_sw: HashMap::new(),
            ghidra_dir: String::new(),
            ghidra_elf: String::new(),
            sweep_dir: default_sweep_dir(),
        }
    }
}

/// Where the bulk Ghidra analysis puts its tables: beside the Workbench when they are there, else
/// under the user's own folder.
pub fn default_sweep_dir() -> String {
    let tables = Path::new("rac4_iso").join("func_inventory");
    let found = places().into_iter().map(|p| p.join(&tables)).find(|p| p.is_dir());
    found.unwrap_or_else(|| home().join(&tables)).display().to_string()
}

pub fn settings_path() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join("rac4-workbench").join("settings.json")
}

pub fn load() -> Settings {
    let mut s: Settings = std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok())
        .map(with_folders)
        .unwrap_or_default();
    repair(&mut s);
    s
}

pub fn save(s: &Settings) {
    let p = settings_path();
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Ok(t) = serde_json::to_string_pretty(&with_pointers(s)) {
        let _ = std::fs::write(&p, t);
    }
}

/// The python to use: the repo's venv when it has one, else the configured one.
pub fn python_for(s: &Settings) -> PathBuf {
    let venv = PathBuf::from(&s.repo).join("venv").join("Scripts").join("python.exe");
    if venv.is_file() {
        return venv;
    }
    PathBuf::from(if s.python.is_empty() { "python" } else { &s.python })
}

pub fn repo(s: &Settings) -> PathBuf {
    if s.repo.is_empty() { default_repo() } else { PathBuf::from(&s.repo) }
}

pub fn log_dir(s: &Settings) -> PathBuf {
    if !s.log_dir.is_empty() {
        return PathBuf::from(&s.log_dir);
    }
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    PathBuf::from(local).join("rac4-workbench").join("runs")
}

/// Remember a value at the front of a recent list (max 12).
pub fn remember(list: &mut Vec<String>, value: &str) {
    if value.is_empty() {
        return;
    }
    list.retain(|v| v != value);
    list.insert(0, value.to_string());
    list.truncate(12);
}

impl Settings {
    /// The stored state for a switch key (tool id, or "<tool>.<option>"), or a default.
    pub fn sw(&self, key: &str) -> SwitchState {
        self.tool_sw.get(key).cloned().unwrap_or_default()
    }
    /// Whether a switch is on.
    pub fn sw_on(&self, key: &str) -> bool {
        self.tool_sw.get(key).is_some_and(|s| s.on)
    }
    /// A switch's value ("" when unset).
    pub fn sw_val(&self, key: &str) -> String {
        self.tool_sw.get(key).map(|s| s.value.clone()).unwrap_or_default()
    }
    /// Set a switch's on/value, keeping the map tidy.
    pub fn set_sw(&mut self, key: &str, state: SwitchState) {
        self.tool_sw.insert(key.to_string(), state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_paths_name_no_folder_of_this_pc() {
        let user = std::env::var("USERPROFILE").unwrap();
        let mut s = Settings { repo: format!(r"{user}\Desktop\{REPO_NAME}"), ..Default::default() };
        s.game_dir = format!(r"{}\baserom", s.repo);
        s.sweep_dir = format!(r"{user}\rac4_iso\func_inventory");
        s.overlays = format!(r"{}2\overlays", s.repo); // another folder that only starts alike
        s.set_sw("t.map", SwitchState { on: true, value: format!(r"{}\config\us\map.tsv", s.repo) });
        s.set_sw("t.plain", SwitchState { on: true, value: "engine core".into() });
        let saved = with_pointers(&s);
        assert_eq!(saved.repo, format!(r"%USERPROFILE%\Desktop\{REPO_NAME}"));
        assert_eq!(saved.game_dir, r"%REPO%\baserom");
        assert_eq!(saved.sw_val("t.map"), r"%REPO%\config\us\map.tsv");
        assert_eq!(saved.overlays, format!(r"%USERPROFILE%\Desktop\{REPO_NAME}2\overlays"));
        assert!(!serde_json::to_string(&saved).unwrap().contains(&user.replace('\\', r"\\")));
        assert!(with_folders(saved) == s);
        assert!(with_folders(s.clone()) == s); // files saved before this still load
    }
}
