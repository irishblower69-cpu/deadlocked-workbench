//! Batch processor: one operation over many files at once.
//!
//! You point it at a folder and a file pattern, pick what to do, and it works the
//! whole list with several threads while the tab shows a live progress bar. Every
//! finished file is written to a checkpoint file as it completes, so a run you
//! stop, or that dies with the window, resumes with the files that are still to
//! do instead of starting over.

use crate::jobs;
use crate::jobs::Log;
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// The longest per-file note the tab and the report keep.
const DETAIL: usize = 220;
/// Folders a recursive walk never enters: build output, toolchains, the disc copy.
const SKIP: [&str; 8] = ["target", ".git", ".cargo", "node_modules", "venv", "toolchain", "__pycache__", ".strata"];
/// Checkpoint and report names, written in the output folder.
const CHECKPOINT: &str = "batch-checkpoint.json";
const REPORT: &str = "batch-results.csv";

/// What the batch does to each file. A transform never writes over its input:
/// it writes the result into the output folder, keeping the input's shape.
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy, Serialize, Deserialize)]
pub enum Op {
    #[default]
    Inventory,
    ToLf,
    ToCrlf,
    StripTrailing,
    RunCommand,
}

/// `(operation, name, what it does)` for the picker and the help line.
pub const OPS: &[(Op, &str, &str)] = &[
    (Op::Inventory, "Inventory report", "counts the bytes and lines of each file and lists them, with its first line, in the report"),
    (Op::ToLf, "Line endings to LF", "writes each file to the output folder with \\r\\n and lone \\r turned into \\n"),
    (Op::ToCrlf, "Line endings to CRLF", "writes each file to the output folder with every line ending turned into \\r\\n"),
    (Op::StripTrailing, "Strip trailing whitespace", "writes each file to the output folder with the padding before each line ending removed"),
    (Op::RunCommand, "Run a command per file", "runs a command for each file: {} is the file, {name} its name, {noext} the name without its extension, {out} its path in the output folder"),
];

impl Op {
    pub fn label(self) -> &'static str {
        OPS.iter().find(|(o, ..)| *o == self).map(|(_, n, _)| *n).unwrap_or("?")
    }

    pub fn help(self) -> &'static str {
        OPS.iter().find(|(o, ..)| *o == self).map(|(_, _, h)| *h).unwrap_or("")
    }
}

/// What the tab remembers between runs: the last folder, pattern and operation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub source: String,
    pub pattern: String,
    pub out: String,
    pub op: Op,
    pub command: String,
    pub workers: usize,
    pub recursive: bool,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            source: String::new(),
            pattern: String::new(),
            out: String::new(),
            op: Op::Inventory,
            command: String::new(),
            workers: 0,
            recursive: true,
        }
    }
}

impl Plan {
    /// Write the plan; the folder is created if this is the first time.
    pub fn save_to(path: &Path, plan: &Plan) {
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Ok(text) = serde_json::to_string_pretty(plan) {
            let _ = fs::write(path, text);
        }
    }

    /// Read the plan back; anything unreadable is simply no plan.
    pub fn load_from(path: &Path) -> Plan {
        fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }
}

/// Where the remembered plan lives, beside the settings.
pub fn plan_path() -> PathBuf {
    settings_dir().join("batch-plan.json")
}

/// One file's outcome, kept for the tab, the report and the checkpoint.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Item {
    pub path: String,
    pub status: String,
    pub detail: String,
}

/// What is on disk between runs. `job` is the whole plan, so a checkpoint can
/// only ever be resumed by the same plan that wrote it.
#[derive(Default, Serialize, Deserialize)]
pub struct Checkpoint {
    job: String,
    done: Vec<String>,
}

pub struct Batch {
    pub source: String,
    pub pattern: String,
    pub out: String,
    pub op: Op,
    pub command: String,
    pub workers: usize,
    pub recursive: bool,
    pub found: usize,
    pub done: usize,
    pub ok: usize,
    pub fail: usize,
    pub skipped: usize,
    pub running: bool,
    pub status: String,
    pub elapsed: Duration,
    pub problems_only: bool,
    pub preview: Vec<String>,
    pub preview_total: usize,
    pub results: Vec<Item>,
    started: Option<Instant>,
    saved: Plan,
    cancel: Arc<AtomicBool>,
    left: Arc<AtomicUsize>,
    rx: Option<Receiver<Item>>,
}

impl Default for Batch {
    fn default() -> Self {
        let p = Plan::load_from(&plan_path());
        let saved = p.clone();
        Self {
            source: p.source,
            pattern: if p.pattern.is_empty() { "*.c".into() } else { p.pattern },
            out: if p.out.is_empty() { default_out().display().to_string() } else { p.out },
            op: p.op,
            command: p.command,
            workers: if p.workers == 0 { 4 } else { p.workers.clamp(1, 16) },
            recursive: p.recursive,
            found: 0,
            done: 0,
            ok: 0,
            fail: 0,
            skipped: 0,
            running: false,
            status: "Point it at a folder, pick the files and the operation, then run.".into(),
            elapsed: Duration::ZERO,
            problems_only: false,
            preview: Vec::new(),
            preview_total: 0,
            results: Vec::new(),
            started: None,
            saved,
            cancel: Arc::new(AtomicBool::new(false)),
            left: Arc::new(AtomicUsize::new(0)),
            rx: None,
        }
    }
}

/// Where a batch keeps its output, checkpoint and report when the user does not
/// name a folder: with the other settings this tool keeps.
pub fn default_out() -> PathBuf {
    settings_dir().join("batch")
}

fn settings_dir() -> PathBuf {
    let appdata = std::env::var("APPDATA").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir());
    appdata.join("rac4-workbench")
}

/// `*` and `?` as Windows matches them, case-insensitively.
fn name_matches(name: &str, pattern: &str) -> bool {
    let (n, p): (Vec<char>, Vec<char>) = (name.to_lowercase().chars().collect(), pattern.to_lowercase().chars().collect());
    let (mut i, mut j, mut star, mut mark) = (0usize, 0usize, None, 0usize);
    while i < n.len() {
        if j < p.len() && (p[j] == '?' || p[j] == n[i]) {
            i += 1;
            j += 1;
        } else if j < p.len() && p[j] == '*' {
            star = Some(j);
            mark = i;
            j += 1;
        } else if let Some(s) = star {
            j = s + 1;
            mark += 1;
            i = mark;
        } else {
            return false;
        }
    }
    p[j..].iter().all(|c| *c == '*')
}

/// The patterns the user typed: `*` lists, separated by a space, a comma or a `;`.
fn patterns(spec: &str) -> Vec<String> {
    let v: Vec<String> = spec.split([' ', ',', ';']).map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect();
    if v.is_empty() { vec!["*".into()] } else { v }
}

fn wanted(name: &str, pats: &[String]) -> bool {
    pats.iter().any(|p| name_matches(name, p))
}

/// Every file under `source` whose name the pattern list accepts. A recursive
/// walk keeps out of build and toolchain folders, so it stays quick on this PC.
pub fn list_files(source: &Path, spec: &str, recursive: bool) -> Vec<PathBuf> {
    let pats = patterns(spec);
    let mut found = Vec::new();
    let mut stack = vec![(source.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            let Ok(meta) = e.metadata() else { continue };
            if meta.is_dir() {
                if recursive && depth < 40 && !SKIP.contains(&name.as_str()) && !name.starts_with('.') {
                    stack.push((path, depth + 1));
                }
            } else if meta.is_file() && wanted(&name, &pats) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Where a batch writes the result of one file: same shape, output folder.
fn out_path(file: &Path, source: &Path, out: &Path) -> PathBuf {
    let rel = file.strip_prefix(source).unwrap_or(file);
    out.join(rel)
}

/// Line endings to `\n`, then to `\r\n`, byte-wise, so any file survives.
fn endings(bytes: &[u8], crlf: bool) -> Vec<u8> {
    let mut lf = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lf.push(b'\n');
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 1;
            }
        } else {
            lf.push(bytes[i]);
        }
        i += 1;
    }
    if !crlf {
        return lf;
    }
    let mut v = Vec::with_capacity(lf.len() + 8);
    for b in lf {
        if b == b'\n' {
            v.push(b'\r');
        }
        v.push(b);
    }
    v
}

/// Drop the spaces and tabs before each line ending; the line endings stay put.
fn strip_trailing(bytes: &[u8]) -> Vec<u8> {
    let mut keep = vec![true; bytes.len()];
    let mut i = 0;
    while i < bytes.len() {
        // every line ending, \n or a lone \r, marks the padding before it off;
        // the loop always moves on, so a file of nothing but endings still finishes
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            let mut j = i;
            while j > 0 && (bytes[j - 1] == b' ' || bytes[j - 1] == b'\t') {
                keep[j - 1] = false;
                j -= 1;
            }
        }
        i += 1;
    }
    bytes.iter().zip(keep).filter_map(|(b, k)| k.then_some(*b)).collect()
}

/// `bytes`, decoded as UTF-8 where it is, lossily where it is not.
fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The first line of a file, for the inventory report.
fn first_line(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == b'\n').unwrap_or(bytes.len());
    let line = lossy(&bytes[..end]);
    line.trim_end_matches('\r').trim().chars().take(120).collect()
}

/// Fill in the placeholders of a per-file command.
pub fn expand(command: &str, file: &Path, out: &Path) -> String {
    let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let noext = file.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    command
        .replace("{out}", &out.display().to_string())
        .replace("{noext}", &noext)
        .replace("{name}", &name)
        .replace("{}", &file.display().to_string())
}

/// Do the operation to one file and say what happened. Never touches the input.
pub fn process(op: Op, file: &Path, source: &Path, out: &Path, command: &str) -> Item {
    let path = file.display().to_string();
    let dest = out_path(file, source, out);
    let mut item = |status: &str, detail: String| Item { path: path.clone(), status: status.into(), detail: detail.chars().take(DETAIL).collect() };
    match op {
        Op::Inventory => match fs::metadata(file).and_then(|m| fs::read(file).map(|b| (m.len(), b))) {
            Err(e) => item("error", e.to_string()),
            Ok((size, bytes)) => {
                let lines = bytes.iter().filter(|b| **b == b'\n').count() + if bytes.last() == Some(&b'\n') || bytes.is_empty() { 0 } else { 1 };
                item("ok", format!("{size} bytes, {lines} lines, first: {}", first_line(&bytes)))
            }
        },
        Op::ToLf | Op::ToCrlf | Op::StripTrailing => match fs::read(file) {
            Err(e) => item("error", e.to_string()),
            Ok(bytes) => {
                let made = match op {
                    Op::ToCrlf => endings(&bytes, true),
                    Op::ToLf => endings(&bytes, false),
                    _ => strip_trailing(&bytes),
                };
                if made == bytes {
                    return item("unchanged", "already in that form".into());
                }
                if let Some(parent) = dest.parent() {
                    if let Err(e) = fs::create_dir_all(parent) {
                        return item("error", e.to_string());
                    }
                }
                match fs::write(&dest, &made) {
                    Ok(_) => item("wrote", format!("{} -> {}", dest.display(), made.len())),
                    Err(e) => item("error", e.to_string()),
                }
            }
        },
        Op::RunCommand => {
            if command.trim().is_empty() {
                return item("error", "no command given".into());
            }
            let line = expand(command, file, &dest);
            match std::process::Command::new("cmd")
                .args(["/C", &line])
                .current_dir(source)
                .stdin(std::process::Stdio::null())
                .creation_flags(jobs::CREATE_NO_WINDOW)
                .output()
            {
                Err(e) => item("error", format!("{line}: {e}")),
                Ok(r) => {
                    let mut detail = lossy(&r.stdout);
                    if detail.trim().is_empty() {
                        detail = lossy(&r.stderr);
                    }
                    let one: String = detail.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string();
                    item(if r.status.success() { "ok" } else { "failed" }, one)
                }
            }
        }
    }
}

impl Batch {
    /// The plan, as one line: a checkpoint only resumes its own plan.
    fn job(&self) -> String {
        format!("{:?}|{}|{}|{}|{}", self.op, self.source, self.pattern, self.out, self.command)
    }

    fn checkpoint_path(&self) -> PathBuf {
        Path::new(&self.out).join(CHECKPOINT)
    }

    fn load_checkpoint(&self) -> Checkpoint {
        let p = self.checkpoint_path();
        let Ok(text) = fs::read_to_string(&p) else { return Checkpoint::default() };
        match serde_json::from_str::<Checkpoint>(&text) {
            Ok(cp) if cp.job == self.job() => cp,
            _ => Checkpoint::default(),
        }
    }

    fn save_checkpoint(out: &Path, job: &str, done: &[String]) {
        let cp = Checkpoint { job: job.into(), done: done.to_vec() };
        let _ = fs::create_dir_all(out);
        if let Ok(text) = serde_json::to_string(&cp) {
            let _ = fs::write(out.join(CHECKPOINT), text);
        }
    }

    /// Start the batch. Returns what could not be set up, with nothing started.
    pub fn start(&mut self, log: &Log) -> Result<(), String> {
        let r = self.begin(log);
        if let Err(e) = &r {
            self.status = format!("not started: {e}");
            jobs::note(log, format!("batch: not started: {e}"));
        }
        r
    }

    fn begin(&mut self, log: &Log) -> Result<(), String> {
        if self.running {
            return Err("a batch is already running".into());
        }
        let source = PathBuf::from(&self.source);
        if self.source.trim().is_empty() || !source.is_dir() {
            return Err("pick a folder that exists first".into());
        }
        let out = PathBuf::from(&self.out);
        if out == source {
            return Err("the output folder must be a different folder".into());
        }
        fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
        let found = list_files(&source, &self.pattern, self.recursive);
        // a run that writes inside the folder it reads must not work through its own output
        let all: Vec<PathBuf> = found.iter().filter(|f| !f.starts_with(&out)).cloned().collect();
        if all.len() < found.len() {
            jobs::note(log, format!("batch: {} file(s) under the output folder were left alone", found.len() - all.len()));
        }
        if all.is_empty() {
            return Err(format!("no file under {} matches {}", source.display(), self.pattern));
        }
        let cp = self.load_checkpoint();
        let skip: Vec<String> = all.iter().map(|p| p.display().to_string()).filter(|p| cp.done.contains(p)).collect();
        let todo: Vec<PathBuf> = all.iter().filter(|p| !cp.done.iter().any(|d| d == &p.display().to_string())).cloned().collect();
        self.found = all.len();
        self.done = 0;
        self.ok = 0;
        self.fail = 0;
        self.skipped = skip.len();
        self.results.clear();
        self.cancel = Arc::new(AtomicBool::new(false));
        self.left = Arc::new(AtomicUsize::new(0));
        let (tx, rx): (Sender<Item>, Receiver<Item>) = channel();
        self.rx = Some(rx);
        self.running = true;
        self.preview.clear();
        self.elapsed = Duration::ZERO;
        self.started = Some(Instant::now());
        self.status = format!("running {} file(s)", todo.len());

        let queue = Arc::new(AtomicUsize::new(0));
        let files = Arc::new(todo);
        let job = self.job();
        let recorded = Arc::new(Mutex::new(cp.done));
        let n = self.workers.clamp(1, 16).min(files.len().max(1));
        self.left.store(n, Ordering::SeqCst);
        for _ in 0..n {
            let (files, queue, tx, cancel, recorded, left) = (
                files.clone(),
                queue.clone(),
                tx.clone(),
                self.cancel.clone(),
                recorded.clone(),
                self.left.clone(),
            );
            let (source, out, op, command, job) = (source.clone(), out.clone(), self.op, self.command.clone(), job.clone());
            thread::spawn(move || {
                loop {
                    if cancel.load(Ordering::SeqCst) {
                        break;
                    }
                    let at = queue.fetch_add(1, Ordering::SeqCst);
                    let Some(file) = files.get(at) else { break };
                    let item = process(op, file, &source, &out, &command);
                    let total = {
                        let mut g = recorded.lock().unwrap();
                        if !g.contains(&item.path) {
                            g.push(item.path.clone());
                        }
                        g.len()
                    };
                    if total % 16 == 0 {
                        let g = recorded.lock().unwrap();
                        Self::save_checkpoint(&out, &job, &g);
                    }
                    if tx.send(item).is_err() {
                        break;
                    }
                }
                left.fetch_sub(1, Ordering::SeqCst);
            });
        }
        drop(tx);
        jobs::note(log, format!("batch: {} over {} file(s) in {}, {} worker(s)", self.op.label(), self.found - self.skipped, self.source, n));
        if self.skipped > 0 {
            jobs::note(log, format!("batch: {} file(s) already finished, resumed", self.skipped));
        }
        Ok(())
    }

    /// Ask a running batch to stop after the file each worker is on.
    pub fn stop(&mut self, log: &Log) {
        if self.running {
            self.cancel.store(true, Ordering::SeqCst);
            self.status = "stopping: the workers finish the file they are on".into();
            jobs::note(log, "batch: stopping");
        }
    }

    /// Take whatever the workers have finished; the frame that sees the last one
    /// writes the checkpoint and the report. Call it every frame while running.
    pub fn poll(&mut self, log: &Log) {
        if !self.running {
            return;
        }
        let mut got = 0;
        if let Some(rx) = self.rx.as_ref() {
            while let Ok(item) = rx.try_recv() {
                got += 1;
                self.done += 1;
                match item.status.as_str() {
                    "error" | "failed" => self.fail += 1,
                    _ => self.ok += 1,
                }
                self.results.push(item);
            }
        }
        if got > 0 && self.results.len() > 500 {
            let keep = self.results.len() - 500;
            self.results.drain(0..keep);
        }
        if self.left.load(Ordering::SeqCst) == 0 {
            self.finish(log);
        } else {
            let secs = self.started.map(|s| s.elapsed().as_secs_f64()).unwrap_or(0.0);
            let rate = if secs > 0.5 { self.done as f64 / secs } else { 0.0 };
            let left = self.found.saturating_sub(self.done);
            self.status = if rate > 0.0 {
                format!(
                    "{}/{} done · {} ok · {} failed · {:.0} file/s · about {:.0}s left",
                    self.done + self.skipped,
                    self.found,
                    self.ok,
                    self.fail,
                    rate,
                    left as f64 / rate
                )
            } else {
                format!("{}/{} done · {} ok · {} failed", self.done + self.skipped, self.found, self.ok, self.fail)
            };
        }
    }

    fn finish(&mut self, log: &Log) {
        self.running = false;
        self.rx = None;
        self.elapsed = self.started.map(|s| s.elapsed()).unwrap_or(Duration::ZERO);
        let out = PathBuf::from(&self.out);
        let done: Vec<String> = self.results.iter().map(|i| i.path.clone()).collect();
        if self.cancel.load(Ordering::SeqCst) {
            // keep whatever the checkpoint already had, plus these
            let mut cp = self.load_checkpoint();
            for d in done {
                if !cp.done.contains(&d) {
                    cp.done.push(d);
                }
            }
            Self::save_checkpoint(&out, &self.job(), &cp.done);
            self.status = format!("stopped at {}/{} · resume with the same settings", self.done + self.skipped, self.found);
            jobs::note(log, format!("batch: stopped, {} finished, {} to go", cp.done.len(), self.found - cp.done.len().min(self.found)));
            return;
        }
        let _ = fs::remove_file(self.checkpoint_path());
        let report = self.write_report(&out);
        self.status = format!("done in {:.1}s: {} ok, {} failed of {} file(s)", self.elapsed.as_secs_f64(), self.ok, self.fail, self.found);
        jobs::note(log, format!("batch: finished in {:.1}s, {} ok, {} failed, report at {}", self.elapsed.as_secs_f64(), self.ok, self.fail, report.display()));
    }

    /// Write every result this run saw, newest last, as a CSV the reports tab of
    /// any tool can open.
    fn write_report(&self, out: &Path) -> PathBuf {
        let p = out.join(REPORT);
        let mut text = String::from("path,status,detail\n");
        for i in &self.results {
            text.push_str(&format!("{},{},\"{}\"\n", i.path, i.status, i.detail.replace('"', "\"\"")));
        }
        let _ = fs::write(&p, text);
        p
    }

    /// Forget the checkpoint, so the next run does every file again.
    pub fn reset(&mut self, log: &Log) {
        let _ = fs::remove_file(self.checkpoint_path());
        self.skipped = 0;
        self.status = "checkpoint cleared: the next run does every file".into();
        jobs::note(log, "batch: checkpoint cleared");
    }

    /// The plan the tab is showing, as one value that can be saved and compared.
    pub fn plan(&self) -> Plan {
        Plan {
            source: self.source.clone(),
            pattern: self.pattern.clone(),
            out: self.out.clone(),
            op: self.op,
            command: self.command.clone(),
            workers: self.workers.clamp(1, 16),
            recursive: self.recursive,
        }
    }

    /// Keep the plan for the next window, when it changed.
    pub fn remember(&mut self) {
        let now = self.plan();
        if now != self.saved {
            Plan::save_to(&plan_path(), &now);
            self.saved = now;
        }
    }

    /// How many files a run would take on right now, and the first few of them,
    /// so nobody starts a batch blind.
    pub fn preview_count(&mut self) {
        let source = PathBuf::from(&self.source);
        let out = PathBuf::from(&self.out);
        if !source.is_dir() {
            self.preview.clear();
            self.preview_total = 0;
            self.status = format!("count: {} is not a folder", self.source);
            return;
        }
        let all: Vec<PathBuf> = list_files(&source, &self.pattern, self.recursive).into_iter().filter(|f| !f.starts_with(&out)).collect();
        self.preview_total = all.len();
        self.preview = all.iter().take(5).map(|f| f.display().to_string()).collect();
        self.status = format!("{} file(s) match {} in {}", all.len(), self.pattern, source.display());
    }

    fn browse(ui: &mut egui::Ui, label: &str, value: &mut String) {
        if ui.button("Browse…").clicked() {
            if let Some(p) = rfd::FileDialog::new().set_title(label).pick_folder() {
                *value = p.display().to_string();
            }
        }
    }

    /// The Batch tab. Kept to wrapped rows of ordinary widgets so it fits a small
    /// window and scrolls instead of running past the edge.
    pub fn tab(&mut self, ui: &mut egui::Ui, log: &Log) {
        ui.heading("Batch processor");
        ui.label("One operation over many files, several workers at a time. Finished files are checkpointed, so a stopped run resumes where it stopped.");
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label("Folder");
            Self::browse(ui, "Folder to work through", &mut self.source);
            ui.add(egui::TextEdit::singleline(&mut self.source).desired_width(360.0).hint_text("C:\\path\\to\\files"));
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Files");
            ui.add(egui::TextEdit::singleline(&mut self.pattern).desired_width(200.0).hint_text("*.c, *.h"));
            ui.toggle_value(&mut self.recursive, "subfolders");
            ui.label("workers");
            ui.add(egui::Slider::new(&mut self.workers, 1..=16));
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Operation");
            egui::ComboBox::from_id_salt("batch-op")
                .selected_text(self.op.label())
                .show_ui(ui, |ui| {
                    for (op, name, _) in OPS {
                        ui.selectable_value(&mut self.op, *op, *name);
                    }
                });
            ui.label(egui::RichText::new(self.op.help()).weak().size(11.0));
        });
        if self.op == Op::RunCommand {
            ui.horizontal_wrapped(|ui| {
                ui.label("Command");
                ui.add(egui::TextEdit::singleline(&mut self.command).desired_width(520.0).hint_text("python tools\\check_func.py {}"));
            });
            ui.label(egui::RichText::new("Runs from the folder above; the command runs for each file. {} file · {name} name · {noext} name without extension · {out} its path in the output folder.").weak().size(11.0));
        }
        ui.horizontal_wrapped(|ui| {
            ui.label("Output");
            Self::browse(ui, "Folder for the results", &mut self.out);
            ui.add(egui::TextEdit::singleline(&mut self.out).desired_width(360.0));
            if !Path::new(&self.out).join(REPORT).is_file() {
                ui.label(egui::RichText::new("(results and checkpoint go here)").weak().size(11.0));
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui.button("Count files").clicked() {
                self.preview_count();
            }
            if self.preview_total > 0 {
                ui.label(egui::RichText::new(format!("{} match now", self.preview_total)).weak());
            }
            for name in self.preview.clone() {
                ui.label(egui::RichText::new(name).monospace().size(11.0));
            }
        });
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(!self.running, |ui| {
                if ui.button("Run batch").clicked() {
                    let _ = self.start(log);
                }
            });
            ui.add_enabled_ui(self.running, |ui| {
                if ui.button("Stop").clicked() {
                    self.stop(log);
                }
            });
            if ui.button("Clear checkpoint").clicked() {
                self.reset(log);
            }
            if ui.button("Open output folder").clicked() && !self.out.trim().is_empty() {
                let _ = std::process::Command::new("explorer").arg(&self.out).spawn();
            }
        });
        self.poll(log);
        let finished = self.done + self.skipped;
        ui.add(egui::ProgressBar::new(if self.found == 0 { 0.0 } else { finished as f32 / self.found as f32 }).text(self.status.as_str()));
        ui.label(egui::RichText::new(format!("{} file(s) found · {} ok · {} failed · {} skipped", self.found, self.ok, self.fail, self.skipped)).weak());
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("Results, newest last").strong());
            ui.toggle_value(&mut self.problems_only, "problems only");
            if self.results.len() > 200 {
                ui.label(egui::RichText::new(format!("showing the last 200 of {} — everything is in {}", self.results.len(), REPORT)).weak().size(11.0));
            }
        });
        egui::ScrollArea::vertical().max_height(320.0).auto_shrink([false, false]).show(ui, |ui| {
            let shown = self.results.iter().rev().filter(|i| !self.problems_only || matches!(i.status.as_str(), "error" | "failed"));
            for i in shown.take(200) {
                let color = match i.status.as_str() {
                    "error" | "failed" => egui::Color32::from_rgb(220, 90, 90),
                    "unchanged" => egui::Color32::GRAY,
                    _ => egui::Color32::from_rgb(120, 200, 120),
                };
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(&i.status).color(color).monospace().size(11.0));
                    ui.label(egui::RichText::new(&i.path).monospace().size(11.0));
                    if !i.detail.is_empty() {
                        ui.label(egui::RichText::new(&i.detail).weak().size(11.0));
                    }
                });
            }
        });
        self.remember();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("rac4-batch-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn write(dir: &Path, rel: &str, text: &[u8]) -> PathBuf {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
        p
    }

    #[test]
    fn patterns_match_like_windows_does() {
        assert!(name_matches("Boot.c", "*.c"));
        assert!(name_matches("boot.C", "*.c"));
        assert!(!name_matches("boot.cs", "*.c"));
        assert!(name_matches("L01_0041E230.asm", "L01_*.asm"));
        assert!(name_matches("a1b.h", "a?b.h"));
        assert!(!name_matches("ab.h", "a?b.h"));
        assert_eq!(patterns(" *.c, *.h ;"), vec!["*.c", "*.h"]);
        assert_eq!(patterns(""), vec!["*"]);
    }

    #[test]
    fn the_walk_takes_matching_files_and_skips_build_folders() {
        let dir = tmp("walk");
        write(&dir, "a.c", b"a\n");
        write(&dir, "b.h", b"b\n");
        write(&dir, "deep\\c.c", b"c\n");
        write(&dir, "target\\skip.c", b"x\n");
        let flat = list_files(&dir, "*.c", false);
        assert_eq!(flat.len(), 1, "only the top file without subfolders");
        let deep = list_files(&dir, "*.c", true);
        assert_eq!(deep.len(), 2, "the toolchain folder is not walked: {deep:?}");
        let both = list_files(&dir, "*.c *.h", true);
        assert_eq!(both.len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_transform_writes_the_copy_and_leaves_the_input_alone() {
        let dir = tmp("tf");
        let (src, out) = (dir.join("in"), dir.join("out"));
        let f = write(&src, "sub\\messy.c", b"one  \r\ntwo\t\t\r\n");
        let lf = process(Op::ToLf, &f, &src, &out, "");
        assert_eq!(lf.status, "wrote");
        assert_eq!(fs::read(out.join("sub\\messy.c")).unwrap(), b"one  \ntwo\t\t\n");
        let cr = process(Op::ToCrlf, &f, &src, &out, "");
        assert_eq!(cr.status, "unchanged", "its lines already end with CRLF");
        let lf_file = write(&src, "lf.c", b"one\ntwo\n");
        let cr2 = process(Op::ToCrlf, &lf_file, &src, &out, "");
        assert_eq!(cr2.status, "wrote");
        assert_eq!(fs::read(out.join("lf.c")).unwrap(), b"one\r\ntwo\r\n");
        let st = process(Op::StripTrailing, &f, &src, &out, "");
        assert_eq!(st.status, "wrote");
        assert_eq!(fs::read(out.join("sub\\messy.c")).unwrap(), b"one\r\ntwo\r\n");
        assert_eq!(fs::read(&f).unwrap(), b"one  \r\ntwo\t\t\r\n", "the input never changed");
        assert_eq!(process(Op::StripTrailing, &write(&src, "ends.c", b"\n\n\r\n\r"), &src, &out, "").status, "unchanged");
        let clean = write(&src, "tidy.c", b"fine\n");
        assert_eq!(process(Op::StripTrailing, &clean, &src, &out, "").status, "unchanged");
        assert_eq!(process(Op::ToLf, &Path::new("nope.c"), &src, &out, "").status, "error");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_inventory_counts_bytes_and_lines() {
        let dir = tmp("inv");
        let f = write(&dir, "three.c", b"alpha\nbeta\n\ngamma\n");
        let item = process(Op::Inventory, &f, &dir, &dir.join("out"), "");
        assert_eq!(item.status, "ok");
        assert!(item.detail.contains("18 bytes"), "{:?}", item.detail);
        assert!(item.detail.contains("4 lines"), "{:?}", item.detail);
        assert!(item.detail.contains("alpha"), "{:?}", item.detail);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_per_file_command_runs_and_reports_its_exit() {
        let dir = tmp("cmd");
        let f = write(&dir, "x.c", b"x\n");
        let ok = process(Op::RunCommand, &f, &dir, &dir.join("out"), "echo {name} {noext}");
        assert_eq!(ok.status, "ok", "{:?}", ok.detail);
        assert!(ok.detail.contains("x.c") && ok.detail.contains("x"), "{:?}", ok.detail);
        let bad = process(Op::RunCommand, &f, &dir, &dir.join("out"), "exit /b 3");
        assert_eq!(bad.status, "failed");
        assert_eq!(process(Op::RunCommand, &f, &dir, &dir.join("out"), "  ").status, "error");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_placeholders_land_where_the_file_is() {
        let dir = tmp("exp");
        let file = dir.join("sub\\L01_0041E230.c");
        let out = dir.join("out").join("sub\\L01_0041E230.c");
        let line = expand("cp \"{}\" \"{out}\" ; echo {name} {noext}", &file, &out);
        assert!(line.contains(&file.display().to_string()));
        assert!(line.contains(&out.display().to_string()));
        assert!(line.contains("L01_0041E230.c") && line.contains("L01_0041E230"));
    }

    fn ready(dir: &Path, op: Op) -> Batch {
        Batch {
            source: dir.join("in").display().to_string(),
            pattern: "*.c".into(),
            out: dir.join("out").display().to_string(),
            op,
            command: String::new(),
            workers: 3,
            recursive: true,
            ..Default::default()
        }
    }

    fn run(b: &mut Batch, log: &Log, what: &str) {
        for _ in 0..400 {
            b.poll(log);
            if !b.running {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!("{what} did not finish: done {} of {}, {} worker(s) still running, cancel={}", b.done, b.found, b.left.load(Ordering::SeqCst), b.cancel.load(Ordering::SeqCst));
    }

    #[test]
    fn a_batch_runs_every_file_with_its_workers() {
        let dir = tmp("run");
        for i in 0..40 {
            write(&dir.join("in"), &format!("f{i:02}\\{i}.c"), b"a  \r\nb\r\n");
        }
        let log = jobs::new_log();
        let mut b = ready(&dir, Op::ToLf);
        b.start(&log).unwrap();
        assert_eq!(b.found, 40);
        assert_eq!(b.skipped, 0, "a first run does every file");
        run(&mut b, &log, "the batch");
        assert_eq!(b.done, 40);
        assert_eq!(b.ok, 40, "{:?}", b.results.iter().filter(|i| i.status != "wrote").map(|i| &i.detail).collect::<Vec<_>>());
        assert_eq!(list_files(&dir.join("out"), "*.c", true).len(), 40, "every copy is there");
        assert!(!b.checkpoint_path().exists(), "a finished run clears its checkpoint");
        assert!(dir.join("out").join(REPORT).is_file());
        let text = fs::read_to_string(dir.join("out").join(REPORT)).unwrap();
        assert!(text.starts_with("path,status,detail\n") && text.lines().count() == 41, "{:?}", text.lines().next());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stopped_run_keeps_its_checkpoint_and_the_next_run_resumes_it() {
        let dir = tmp("resume");
        for i in 0..120 {
            write(&dir.join("in"), &format!("r{i:03}.c"), b"a  \n");
        }
        let log = jobs::new_log();
        let mut b = ready(&dir, Op::StripTrailing);
        b.workers = 4;
        b.start(&log).unwrap();
        b.stop(&log);
        run(&mut b, &log, "the stopped batch");
        assert!(!b.running, "the run is over");
        if b.done < b.found {
            // stopped on the way through: what it finished stays on disk
            let text = fs::read_to_string(b.checkpoint_path()).expect("a stopped run leaves a checkpoint");
            let saved: Checkpoint = serde_json::from_str(&text).unwrap();
            assert_eq!(saved.done.len(), b.done, "the checkpoint holds the files it finished");
            let mut again = ready(&dir, Op::StripTrailing);
            again.start(&log).unwrap();
            assert_eq!(again.found, 120);
            assert_eq!(again.skipped, b.done, "the finished files are not done twice");
            run(&mut again, &log, "the resumed batch");
            assert_eq!(again.done + again.skipped, 120, "the rest got done");
            assert!(!again.checkpoint_path().exists(), "a finished run clears its checkpoint");
        } else {
            assert!(!b.checkpoint_path().exists(), "a run that got through everything clears its checkpoint");
        }
        assert_eq!(list_files(&dir.join("out"), "*.c", true).len(), 120, "every file ended up done");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_recorded_in_a_checkpoint_are_not_done_twice() {
        let dir = tmp("half");
        for i in 0..12 {
            write(&dir.join("in"), &format!("h{i:02}.c"), b"a  \n");
        }
        let log = jobs::new_log();
        let mut b = ready(&dir, Op::StripTrailing);
        let all = list_files(&PathBuf::from(&b.source), &b.pattern, b.recursive);
        let half: Vec<String> = all.iter().step_by(2).map(|f| f.display().to_string()).collect();
        Batch::save_checkpoint(Path::new(&b.out), &b.job(), &half);
        assert!(b.checkpoint_path().is_file(), "the checkpoint is there");
        b.start(&log).unwrap();
        assert_eq!(b.found, 12);
        assert_eq!(b.skipped, half.len(), "the recorded files are skipped");
        run(&mut b, &log, "the resumed batch");
        assert_eq!(b.done, 6, "only the six left over were worked");
        assert!(!b.checkpoint_path().exists(), "finishing clears the checkpoint");
        // and a different plan ignores it entirely
        Batch::save_checkpoint(Path::new(&b.out), &b.job(), &half);
        let mut other = ready(&dir, Op::Inventory);
        other.start(&log).unwrap();
        assert_eq!(other.skipped, 0, "another operation starts clean");
        run(&mut other, &log, "the other batch");
        assert_eq!(other.ok, 12);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_folder_is_refused_before_anything_starts() {
        let log = jobs::new_log();
        let mut b = Batch::default();
        assert!(b.start(&log).is_err(), "no folder picked");
        b.source = std::env::temp_dir().display().to_string();
        b.pattern = "no-such-files-xyzzy.*".into();
        assert!(b.start(&log).is_err(), "nothing matches");
        assert!(!b.running, "nothing was started");
        let dir = tmp("same");
        b.source = dir.display().to_string();
        b.out = dir.display().to_string();
        b.pattern = "*.c".into();
        write(&dir, "s.c", b"s\n");
        assert!(b.start(&log).is_err(), "output has to be another folder");
        assert!(!b.running);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_run_never_works_through_its_own_output() {
        let dir = tmp("inside");
        for i in 0..6 {
            write(&dir.join("in"), &format!("w{i}.c"), b"a  \n");
        }
        let log = jobs::new_log();
        let mut b = ready(&dir, Op::StripTrailing);
        b.out = dir.join("in").join("made").display().to_string();
        b.start(&log).unwrap();
        assert_eq!(b.found, 6, "its own output folder is not walked: {}", b.found);
        run(&mut b, &log, "the nested batch");
        assert_eq!(b.done, 6);
        assert_eq!(list_files(&dir.join("in").join("made"), "*.c", true).len(), 6);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_plan_is_kept_for_the_next_window() {
        let dir = tmp("plan");
        let file = dir.join("plan.json");
        let b = ready(&dir, Op::ToCrlf);
        assert!(Plan::default().source.is_empty(), "no plan is no folder");
        let mut b = b;
        b.command = "check {}".into();
        b.pattern = "*.h".into();
        b.workers = 7;
        b.recursive = false;
        Plan::save_to(&file, &b.plan());
        assert!(file.is_file(), "the plan was written");
        let back = Plan::load_from(&file);
        assert_eq!(back, b.plan(), "the plan came back as it went in");
        assert_eq!(back.pattern, "*.h");
        assert_eq!(back.op, Op::ToCrlf);
        assert_eq!(back.workers, 7);
        assert_eq!(Plan::load_from(&dir.join("nothing.json")), Plan::default(), "no file is no plan");
        // remember() only writes when the plan changed, so this must not touch the settings
        b.saved = b.plan();
        b.remember();
        assert_eq!(b.saved, b.plan(), "remembering an unchanged plan changes nothing");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn counting_says_what_a_run_would_take_on() {
        let dir = tmp("count");
        for i in 0..9 {
            write(&dir.join("in"), &format!("c{i}.c"), b"c\n");
        }
        write(&dir.join("in"), "skip.txt", b"t\n");
        let mut b = ready(&dir, Op::Inventory);
        b.preview_count();
        assert_eq!(b.preview_total, 9, "{:?}", b.status);
        assert_eq!(b.preview.len(), 5, "a short list to look at");
        b.source = dir.join("nowhere").display().to_string();
        b.preview_count();
        assert_eq!(b.preview_total, 0, "a folder that is not there counts nothing");
        assert!(b.status.contains("not a folder"), "{}", b.status);
        let _ = fs::remove_dir_all(&dir);
    }
}
