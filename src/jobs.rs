//! Running repository commands: spawn, stream the log, kill, and the colour-coded log buffer.

use std::io::{BufRead, Write};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use eframe::egui::Color32;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Normal,
    Stderr,
    Warn,
    Build,
    Verdict,
    Error,
    App,
}

impl Level {
    pub fn of(line: &str, stderr: bool) -> Level {
        let l = line.to_ascii_lowercase();
        if line.starts_with("EXACT") || l.contains(": exact") {
            Level::Verdict
        } else if l.contains("error")
            || l.contains("panic")
            || l.contains("fatal")
            || l.contains("failed")
            || l.contains("not found")
            || l.contains("denied")
            || l.contains("no such file")
            || l.contains("size ours")
        {
            Level::Error
        } else if l.contains("bytes ")
            || l.contains("near")
            || l.contains("conflict")
            || l.contains("queue empty")
            || l.contains("taken by")
            || l.contains("refused")
        {
            Level::Warn
        } else if l.starts_with("compiling")
            || l.starts_with("compilation unit")
            || l.contains("warming")
            || l.contains("building image")
            || l.contains("pulled")
        {
            Level::Build
        } else if stderr {
            Level::Stderr
        } else {
            Level::Normal
        }
    }

    pub fn color(self, dark: bool) -> Color32 {
        match self {
            Level::Normal => if dark { Color32::from_gray(205) } else { Color32::from_gray(35) },
            Level::Stderr => if dark { Color32::from_rgb(165, 185, 215) } else { Color32::from_rgb(45, 65, 115) },
            Level::Build => if dark { Color32::from_rgb(120, 165, 235) } else { Color32::from_rgb(30, 90, 170) },
            Level::Warn => Color32::from_rgb(220, 170, 45),
            Level::Verdict => Color32::from_rgb(60, 190, 95),
            Level::Error => Color32::from_rgb(235, 85, 85),
            Level::App => Color32::from_rgb(110, 190, 120),
        }
    }
}

pub struct LogBuf {
    pub lines: Vec<(Level, String)>,
    /// bumps when old lines are dropped, so cached filters rebuild
    pub generation: u64,
    pub file: Option<std::io::BufWriter<std::fs::File>>,
}

pub type Log = Arc<Mutex<LogBuf>>;

pub const MAX_LINES: usize = 200_000;

pub fn new_log() -> Log {
    Arc::new(Mutex::new(LogBuf {
        lines: Vec::new(),
        generation: 0,
        file: None,
    }))
}

pub fn push(log: &Log, level: Level, text: String) {
    if let Some(f) = &mut log.lock().unwrap().file {
        let _ = writeln!(f, "{text}");
    }
    let mut g = log.lock().unwrap();
    if g.lines.len() >= MAX_LINES {
        g.lines.drain(..MAX_LINES / 4);
        g.generation += 1;
    }
    g.lines.push((level, text));
}

pub fn note(log: &Log, text: impl Into<String>) {
    push(log, Level::App, format!("[workbench] {}", text.into()));
}

pub fn exit_text(status: std::process::ExitStatus) -> String {
    match status.code() {
        Some(c) if c < 0 || c > 0xFFFF => {
            let u = c as u32;
            let name = match u {
                0xC000_0005 => " access violation",
                0xC000_00FD => " stack overflow",
                0xC000_0409 => " stack buffer overrun",
                0xC000_0374 => " heap corruption",
                0xC000_0135 => " DLL not found",
                0xC000_013A => " Ctrl+C",
                _ => "",
            };
            format!("exit code 0x{u:08X}{name}")
        }
        Some(c) => format!("exit code {c}"),
        None => "terminated".into(),
    }
}

pub struct Running {
    pub label: String,
    pub pid: u32,
    pub command: String,
    pub shared: Arc<Mutex<Option<Child>>>,
    pub done: Arc<AtomicBool>,
}

/// `C:\Users\...` as Git Bash wants it: `/c/users/...` style drive prefix.
pub fn bash_path(p: &Path) -> String {
    let s = p.display().to_string().replace('\\', "/");
    let bytes = s.as_bytes();
    if bytes.len() > 2 && bytes[1] == b':' && bytes[2] == b'/' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        return format!("/{drive}{}", &s[2..]);
    }
    s
}

pub fn start(
    log: &Log,
    label: &str,
    program: &Path,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
) -> Result<Running, String> {
    if !program.is_file() && !is_command(program) {
        return Err(format!("{} is not a program on this machine", program.display()));
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let command = display(program, args);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{}: {e}", command))?;
    let pid = child.id();
    let shared = Arc::new(Mutex::new(Some(child)));
    {
        let mut g = shared.lock().unwrap();
        let c = g.as_mut().unwrap();
        let out = c.stdout.take();
        let err = c.stderr.take();
        if let Some(out) = out {
            reader_thread(log.clone(), out, false);
        }
        if let Some(err) = err {
            reader_thread(log.clone(), err, true);
        }
    }
    let log2 = log.clone();
    let shared2 = shared.clone();
    let label2 = label.to_string();
    let done = Arc::new(AtomicBool::new(false));
    let done2 = done.clone();
    thread::spawn(move || {
        let status = {
            let mut g = shared2.lock().unwrap();
            match g.as_mut() {
                Some(c) => c.wait(),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "already taken",
                )),
            }
        };
        match status {
            Ok(s) => push(&log2, Level::App, format!("[{label2}] {}", exit_text(s))),
            Err(_) => push(&log2, Level::App, format!("[{label2}] terminated")),
        }
        done2.store(true, Ordering::SeqCst);
    });
    Ok(Running {
        label: label.to_string(),
        pid,
        command,
        shared,
        done,
    })
}

fn is_command(program: &Path) -> bool {
    // "python", "git", "cargo" and friends resolve through PATH
    let name = match program.file_name() {
        Some(n) => n.to_string_lossy().to_string(),
        None => return false,
    };
    if name.contains('/') || name.contains('\\') {
        return false;
    }
    std::env::var("PATH").unwrap_or_default().split(';').any(|d| {
        let base = Path::new(d).join(&name);
        base.is_file() || Path::new(&format!("{}.exe", base.display())).is_file()
    })
}

pub fn display(program: &Path, args: &[String]) -> String {
    let mut out = program.display().to_string();
    for a in args {
        if a.contains(' ') {
            out.push_str(&format!(" \"{a}\""));
        } else {
            out.push(' ');
            out.push_str(a);
        }
    }
    out
}

fn reader_thread<S: std::io::Read + Send + 'static>(log: Log, stream: S, stderr: bool) {
    thread::spawn(move || {
        let mut reader = std::io::BufReader::new(stream);
        // bytes, not a String: one character that is not UTF-8 must not end the log
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let t = String::from_utf8_lossy(&line);
                    let t = t.trim_end();
                    if !t.is_empty() {
                        push(&log, Level::of(t, stderr), t.to_string());
                    }
                }
                Err(_) => break,
            }
        }
    });
}

pub fn kill(run: &Running) {
    // taskkill /T takes the whole tree: build.sh runs xargs, bash, the old compilers.
    let _ = Command::new("taskkill")
        .args(["/PID", &run.pid.to_string(), "/T", "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub fn running(run: &Running) -> bool {
    let Ok(out) = Command::new("tasklist")
        .args(["/FI", &format!("PID eq {}", run.pid), "/NH", "/FO", "CSV"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::piped())
        .output()
    else {
        return true;
    };
    String::from_utf8_lossy(&out.stdout).contains(&format!("\"{}\"", run.pid))
}

/// One Git Bash line, as PowerShell would run it (the command preview tab).
pub fn powershell_line(program: &Path, args: &[String], cwd: &Path) -> String {
    let mut s = format!("& '{}'", program.display());
    for a in args {
        s.push_str(&format!(" '{a}'"));
    }
    format!("Push-Location '{}'; {} ; Pop-Location", cwd.display(), s)
}
