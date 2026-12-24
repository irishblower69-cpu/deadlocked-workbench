//! Reading the repository: the function catalogues, the match map, claims, waves,
//! the try folders, the level table and the progress report.

use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const EXPECTED_SHA1: &str = "aa91b1c3b9b1a244320c47580b77342ef9856e95";
const LIBGCC_START: u32 = 0x12_EE30;
const LIBGCC_END: u32 = 0x13_1A00;

#[derive(Clone)]
pub struct FnRow {
    pub name: String,
    pub addr: u32,
    pub size: u32,
    pub area: String,
    pub cls: String,
    pub levels: String,
    pub status: String,
    pub closeness: f64,
    pub src: String,
    pub defined: bool,
    pub claim: String,
    pub best: String,
    pub runs: usize,
    pub asm: bool,
}

#[derive(Clone)]
pub struct Wave {
    pub name: String,
    pub budget: usize,
    pub queue: bool,
    pub near: bool,
    pub functions: Vec<String>,
    pub exact: usize,
    pub tried: usize,
    pub claims: usize,
}

#[derive(Clone)]
pub struct Measure {
    pub name: String,
    pub matched_functions: u64,
    pub total_functions: u64,
    pub matched_code: u64,
    pub total_code: u64,
    pub code_percent: f64,
    pub fuzzy: f64,
}

#[derive(Clone)]
pub struct Report {
    pub overall: Measure,
    pub categories: Vec<Measure>,
}

fn rows(path: &Path) -> Vec<Vec<String>> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split('\t').map(|s| s.to_string()).collect())
        .collect()
}

fn hex(s: &str) -> u32 {
    u32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0)
}

fn num(s: &str) -> u64 {
    s.replace(',', "").parse().unwrap_or(0)
}

pub fn libm_addrs(root: &Path) -> Vec<u32> {
    rows(&root.join("config").join("libm.tsv"))
        .iter()
        .filter_map(|r| r.get(2).map(|a| hex(a)))
        .collect()
}

pub fn level_titles(root: &Path, version: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for r in rows(&root.join("config").join(version).join("levels.tsv")) {
        if r.len() >= 3 {
            out.insert(r[0].clone(), r[2].clone());
        }
    }
    out
}

/// The level directory names the extractor writes, as levels.tsv spells them.
pub fn level_dirs(root: &Path, version: &str) -> Vec<String> {
    rows(&root.join("config").join(version).join("levels.tsv"))
        .iter()
        .filter_map(|r| r.get(1).map(|d| d.clone()))
        .collect()
}

/// The source file a new definition of this function goes in, as tools/layout.py does
/// (C written against PAL lives under src/pal/, named by its PAL address).
pub fn src_path(name: &str, area: &str, addr: u32, version: &str) -> String {
    let base = if version == "pal" { "src/pal" } else { "src" };
    if let Some(l) = name.strip_prefix("func_L") {
        format!("{base}/overlays/{area}/L{l}.c")
    } else if let Some(l) = name.strip_prefix("func_FB_") {
        format!("{base}/frontbin/FB_{l}.c")
    } else {
        format!("{base}/{area}/{addr:08X}.c")
    }
}

/// The file that holds this function's C (or its near miss); where new C would go if none.
pub fn src_file(r: &FnRow, version: &str) -> String {
    if r.src.is_empty() {
        src_path(&r.name, &r.area, r.addr, version)
    } else {
        r.src.clone()
    }
}

/// (program, section, address) of a function on one disc, as map.tsv spells it.
type Place = (String, String, u32);

/// One disc's catalogue: each distinct function once, counted as tools/progress.py counts
/// (so `fns.len()` is the report's total_functions), and which function is at each place.
pub struct Catalogue {
    pub fns: Vec<FnRow>,
    at: HashMap<Place, usize>,
}

/// Read config/<version>/: inventory.tsv (main image, frontbin), frontend_pairs.tsv
/// (frontbin's copies of the menus) and functions.tsv (every distinct level function).
pub fn catalogue(root: &Path, version: &str) -> Catalogue {
    let cfg = root.join("config").join(version);
    let mut c = Catalogue { fns: Vec::new(), at: HashMap::new() };
    let mut by_name: HashMap<String, usize> = HashMap::new();
    let pairs: HashMap<String, String> = rows(&cfg.join("frontend_pairs.tsv"))
        .into_iter()
        .filter(|r| r.len() >= 2)
        .map(|r| (r[0].clone(), r[1].clone()))
        .collect();
    let mut copies: Vec<(Place, String)> = Vec::new();
    let mut add = |c: &mut Catalogue, name: &str, addr: u32, size: u32, area: String, cls: &str, levels: String| {
        c.fns.push(FnRow {
            name: name.to_string(),
            addr,
            size,
            area,
            cls: cls.to_string(),
            levels,
            status: "asm".to_string(),
            closeness: 0.0,
            src: String::new(),
            defined: false,
            claim: String::new(),
            best: String::new(),
            runs: 0,
            asm: false,
        });
        by_name.insert(name.to_string(), c.fns.len() - 1);
        c.fns.len() - 1
    };
    for r in rows(&cfg.join("inventory.tsv")) {
        if r.len() < 4 {
            continue;
        }
        let frontbin = r[0] == "frontbin";
        let addr = hex(&r[2]);
        let name = if frontbin { format!("func_FB_{addr:08X}") } else { format!("func_{addr:08X}") };
        let place = (r[0].clone(), r[1].clone(), addr);
        if let Some(main) = pairs.get(&name) {
            copies.push((place, main.clone()));
            continue;
        }
        let area = match (frontbin, r[1].as_str()) {
            (true, _) => "frontbin",
            (_, "core.text") => "core",
            (_, "net.text") => "net",
            _ => "game",
        };
        let i = add(&mut c, &name, addr, r[3].parse().unwrap_or(0), area.to_string(), "", String::new());
        c.at.insert(place, i);
    }
    let dirs: HashMap<u32, String> = level_programs(root, version).into_iter().map(|l| (l.number, l.dir)).collect();
    for r in rows(&cfg.join("functions.tsv")) {
        if r.len() < 7 {
            continue;
        }
        let places: Vec<(u32, u32)> = r[6]
            .split(',')
            .filter_map(|p| p.split_once(':'))
            .map(|(l, a)| (l.parse().unwrap_or(0), hex(a)))
            .collect();
        let place = |&(l, a): &(u32, u32)| (format!("level_{l:02}"), ".text".to_string(), a);
        if r[1] != "shared" && r[1] != "level" {
            // the resident menus' code linked into a level: the main image's function
            copies.extend(places.iter().map(|p| (place(p), r[0].clone())));
            continue;
        }
        let Some(&(first, addr)) = places.first() else { continue };
        let (area, cls) = if r[1] == "shared" {
            ("shared".to_string(), "common")
        } else {
            (format!("l{}", dirs.get(&first).cloned().unwrap_or_else(|| format!("{first:02}"))), "level")
        };
        let levels = places.iter().map(|(l, _)| format!("L{l:02}")).collect::<Vec<_>>().join(",");
        let i = add(&mut c, &r[0], addr, r[2].parse().unwrap_or(0), area, cls, levels);
        for p in &places {
            c.at.insert(place(p), i);
        }
    }
    for (place, name) in copies {
        // a level copy can name a frontbin function that is itself the main image's
        let name = pairs.get(&name).unwrap_or(&name);
        if let Some(&i) = by_name.get(name) {
            c.at.insert(place, i);
        }
    }
    c
}

/// A catalogue function's status from config/<version>/map.tsv: `match` (its C builds to this
/// disc's bytes), `near` (a near miss) or `asm` (no C yet). Returns source name -> function.
fn apply_map(root: &Path, version: &str, c: &mut Catalogue) -> HashMap<String, usize> {
    let libm = libm_addrs(root);
    let mut by_source = HashMap::new();
    let mut gcc: Vec<u32> = Vec::new();
    for r in rows(&root.join("config").join(version).join("map.tsv")) {
        if r.len() < 6 || (r[2] != "match" && r[2] != "near") {
            continue;
        }
        for p in r[4].split(',') {
            let f: Vec<&str> = p.split(':').collect();
            if f.len() < 4 {
                continue;
            }
            let Some(&i) = c.at.get(&(f[0].to_string(), f[1].to_string(), hex(f[2]))) else { continue };
            by_source.entry(r[0].clone()).or_insert(i);
            let row = &mut c.fns[i];
            if r[2] == "match" {
                if row.status != "match" {
                    row.src = r[1].clone();
                }
                row.status = "match".to_string();
                row.closeness = 100.0;
                row.defined = true;
                // libgcc and libm are known by their US addresses
                if !r[1].starts_with("src/pal/") && r[0].len() == 13 {
                    let us = hex(&r[0][5..]);
                    if (LIBGCC_START..LIBGCC_END).contains(&us) {
                        row.area = "libgcc".to_string();
                        gcc.push(row.addr);
                    } else if libm.contains(&us) {
                        row.area = "libm".to_string();
                    }
                }
            } else if row.status != "match" {
                let close = r[5].parse().unwrap_or(0.0);
                if row.status != "near" || close > row.closeness {
                    row.src = r[1].clone();
                    row.closeness = close;
                }
                row.status = "near".to_string();
            }
        }
    }
    if let (Some(&lo), Some(&hi)) = (gcc.iter().min(), gcc.iter().max()) {
        for row in c.fns.iter_mut().filter(|r| r.area == "core" && (lo..=hi).contains(&r.addr)) {
            row.area = "libgcc".to_string();
        }
    }
    by_source
}

/// Every function of one disc (see `catalogue`) with its match status, claims and try runs.
pub fn scan(root: &Path, version: &str) -> Vec<FnRow> {
    let mut c = catalogue(root, version);
    let by_source = apply_map(root, version, &mut c);

    // A name used by src/, build/claims and build/try: a source name of the map, else the
    // address it spells on this disc.
    let find = |c: &Catalogue, name: &str| -> Option<usize> {
        if let Some(&i) = by_source.get(name) {
            return Some(i);
        }
        let core = name.strip_suffix("__pal").unwrap_or(name).strip_prefix("func_")?;
        let (progs, addr): (Vec<(String, &str)>, &str) = if let Some(a) = core.strip_prefix("FB_") {
            (vec![("frontbin".to_string(), ".text")], a)
        } else if let Some((l, a)) = core.strip_prefix('L').and_then(|x| x.split_once('_')) {
            (vec![(format!("level_{l}"), ".text")], a)
        } else {
            (["core.text", "net.text", ".text"].map(|s| ("main".to_string(), s)).to_vec(), core)
        };
        progs.into_iter().find_map(|(p, s)| c.at.get(&(p, s.to_string(), hex(addr))).copied())
    };

    // C in the tree that the map does not list yet: shown as `unmapped`, never as a match
    let pal_tree = root.join("src").join("pal");
    for p in walk_c(&if version == "pal" { pal_tree.clone() } else { root.join("src") }) {
        if version != "pal" && p.starts_with(&pal_tree) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else { continue };
        for name in definitions(&text) {
            if let Some(i) = find(&c, &name) {
                let row = &mut c.fns[i];
                row.defined = true;
                if row.status != "match" {
                    row.status = "unmapped".to_string();
                    row.src = p.strip_prefix(root).unwrap_or(&p).display().to_string().replace('\\', "/");
                }
            }
        }
    }

    // claims
    if let Ok(rd) = std::fs::read_dir(root.join("build").join("claims")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(i) = find(&c, &name) {
                c.fns[i].claim = std::fs::read_to_string(e.path())
                    .ok()
                    .and_then(|t| t.split_whitespace().next().map(|s| s.to_string()))
                    .unwrap_or_default();
            }
        }
    }

    // try folders: best logged verdict, runs used
    if let Ok(rd) = std::fs::read_dir(root.join("build").join("try")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(i) = find(&c, &name) {
                let (best, runs) = best_logged(&e.path());
                if runs > 0 {
                    c.fns[i].best = best;
                    c.fns[i].runs = runs;
                }
            }
        }
    }

    // assembly present (tools/asm_programs.py has written this disc's programs)
    let mut asm = std::collections::HashSet::new();
    if let Ok(programs) = std::fs::read_dir(root.join("asm").join(version)) {
        for prog in programs.flatten() {
            for sec in ["core_text", "net_text", "text"] {
                if let Ok(rd) = std::fs::read_dir(prog.path().join(sec)) {
                    asm.extend(rd.flatten().map(|e| e.file_name().to_string_lossy().to_string()));
                }
            }
        }
    }
    for row in &mut c.fns {
        row.asm = asm.contains(&format!("{}.s", row.name));
    }

    c.fns.sort_by(|a, b| a.name.cmp(&b.name));
    c.fns
}

/// A level program of config/<version>/levels.tsv; `copy_of` is the lowest-numbered level
/// with the same program (the catalogue lists only that one).
pub struct LevelProgram {
    pub number: u32,
    pub dir: String,
    pub text_size: u64,
    pub copy_of: u32,
}

pub fn level_programs(root: &Path, version: &str) -> Vec<LevelProgram> {
    rows(&root.join("config").join(version).join("levels.tsv"))
        .iter()
        .filter(|r| r.len() >= 8)
        .map(|r| LevelProgram {
            number: r[0].parse().unwrap_or(0),
            dir: r[1].clone(),
            text_size: r[6]
                .split(',')
                .find_map(|s| s.strip_prefix(".text:"))
                .and_then(|s| s.split(':').nth(1))
                .map(|s| hex(s) as u64)
                .unwrap_or(0),
            copy_of: r[7].parse().unwrap_or(0),
        })
        .collect()
}

/// Every function each distinct level program carries: (address there, function).
pub fn level_functions(root: &Path, version: &str) -> HashMap<u32, Vec<(u32, FnRow)>> {
    let mut c = catalogue(root, version);
    apply_map(root, version, &mut c);
    let mut out: HashMap<u32, Vec<(u32, FnRow)>> = HashMap::new();
    for ((prog, _, addr), &i) in &c.at {
        if let Some(n) = prog.strip_prefix("level_").and_then(|n| n.parse().ok()) {
            out.entry(n).or_default().push((*addr, c.fns[i].clone()));
        }
    }
    for v in out.values_mut() {
        v.sort_by_key(|f| f.0);
    }
    out
}

pub fn best_logged(work: &Path) -> (String, usize) {
    let Ok(text) = std::fs::read_to_string(work.join("runs.log")) else {
        return (String::new(), 0);
    };
    let mut best = String::new();
    let mut best_diff = u64::MAX;
    let mut runs = 0;
    for line in text.lines() {
        let mut parts = line.splitn(2, ' ');
        let cand = parts.next().unwrap_or("");
        let verdict = parts.next().unwrap_or("");
        if cand.is_empty() || verdict.is_empty() {
            continue;
        }
        runs += 1;
        if verdict == "EXACT" {
            best = "EXACT".to_string();
            best_diff = 0;
            continue;
        }
        if let Some(rest) = verdict.strip_prefix("BYTES ") {
            let n = rest.split('/').next().unwrap_or("0").parse().unwrap_or(u64::MAX);
            if best != "EXACT" && n < best_diff {
                best_diff = n;
                best = verdict.to_string();
            }
            continue;
        }
        // keep the first non-numeric verdict (COMPILE / SIZE) when nothing is closer yet
        if best.is_empty() {
            best = verdict.to_string();
        }
    }
    (best, runs)
}

/// Every function a C file defines: a line that starts at the margin, holds `func_...(` and
/// opens a body. Names: func_XXXXXXXX, func_LNN_XXXXXXXX, func_FB_XXXXXXXX (or __pal).
fn definitions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let rest = &text[at..];
        at += line.len();
        if !line.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || line.starts_with("extern")
            || line.starts_with("static inline")
            || line.starts_with("typedef")
            // a prototype, on one line or several, reaches `;` before any `{`
            || rest.find(['{', ';']).is_none_or(|i| rest.as_bytes()[i] == b';')
        {
            continue;
        }
        let Some((head, _)) = line.split_once('(') else { continue };
        let name = head.trim_end().rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("");
        if is_func_name(name) {
            out.push(name.to_string());
        }
    }
    out
}

fn is_func_name(s: &str) -> bool {
    let Some(core) = s.strip_suffix("__pal").unwrap_or(s).strip_prefix("func_") else {
        return false;
    };
    let addr = match core.split_once('_') {
        Some((p, a)) if p == "FB" || (p.len() == 3 && p.starts_with('L') && p[1..].bytes().all(|c| c.is_ascii_digit())) => a,
        Some(_) => return false,
        None => core,
    };
    addr.len() == 8 && addr.bytes().all(|c| c.is_ascii_hexdigit())
}

fn walk_c(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "c") {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

pub fn waves(root: &Path) -> Vec<Wave> {
    let dir = root.join("build").join("waves");
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "json") {
                if let Ok(v) = serde_json::from_str::<Value>(&std::fs::read_to_string(&p).unwrap_or_default()) {
                    let name = v["name"].as_str().unwrap_or("").to_string();
                    let functions: Vec<String> = v["functions"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                        .unwrap_or_default();
                    let mut exact = 0;
                    let mut tried = 0;
                    for f in &functions {
                        let (best, runs) = best_logged(&root.join("build").join("try").join(f));
                        if best == "EXACT" {
                            exact += 1;
                        }
                        if runs > 0 {
                            tried += 1;
                        }
                    }
                    let claims = std::fs::read_dir(dir.join(format!("{name}.claims")))
                        .map(|rd| rd.flatten().count())
                        .unwrap_or(0);
                    out.push(Wave {
                        name,
                        budget: v["budget"].as_u64().unwrap_or(0) as usize,
                        queue: v["queue"].as_bool().unwrap_or(false),
                        near: v["near"].as_bool().unwrap_or(false),
                        functions,
                        exact,
                        tried,
                        claims,
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| b.name.cmp(&a.name));
    out
}

pub fn parse_report(path: &Path) -> Option<Report> {
    let text = std::fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    // report.json mixes numbers (matched_functions) and comma strings (matched_code);
    // accept either.
    let jnum = |v: &Value, key: &str| -> u64 {
        match &v[key] {
            Value::Number(n) => n.as_u64().unwrap_or(0),
            Value::String(s) => num(s),
            _ => 0,
        }
    };
    let measure = |v: &Value, name: String| Measure {
        name,
        matched_functions: jnum(v, "matched_functions"),
        total_functions: jnum(v, "total_functions"),
        matched_code: jnum(v, "matched_code"),
        total_code: jnum(v, "total_code"),
        code_percent: v["matched_code_percent"].as_f64().unwrap_or(0.0),
        fuzzy: v["fuzzy_match_percent"].as_f64().unwrap_or(0.0),
    };
    let overall = measure(&v["measures"], "All code".to_string());
    let mut categories = Vec::new();
    if let Some(arr) = v["categories"].as_array() {
        for c in arr {
            let id = c["id"].as_str().unwrap_or("").to_string();
            if id == "total" {
                continue;
            }
            categories.push(measure(&c["measures"], c["name"].as_str().unwrap_or(&id).to_string()));
        }
    }
    Some(Report { overall, categories })
}

/// Whether a C file is plain C: no assembly in the file itself. `name(...) __asm__("label")` only
/// names a function, so it does not count as assembly.
pub fn is_plain_c(text: &str) -> bool {
    let mut code = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("/*").into_iter().chain(rest.find("//")).min() {
        code.push_str(&rest[..i]);
        code.push(' ');
        let block = rest[i..].starts_with("/*");
        rest = &rest[i + 2..];
        rest = match (block, rest.find(if block { "*/" } else { "\n" })) {
            (true, Some(e)) => &rest[e + 2..],
            (false, Some(e)) => &rest[e..],
            (_, None) => "",
        };
    }
    code.push_str(rest);
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    for asm in ["__asm__", "asm", "ASM_FUNC", "INCLUDE_ASM"] {
        for (i, _) in code.match_indices(asm) {
            let (before, after) = (&code[..i], &code[i + asm.len()..]);
            if before.ends_with(word) || after.starts_with(word) {
                continue; // part of a longer word
            }
            let line = before.rsplit('\n').next().unwrap_or("").trim_start();
            if line.starts_with("#include") {
                continue;
            }
            let label = before.trim_end().ends_with(')')
                && after
                    .trim_start()
                    .strip_prefix('(')
                    .and_then(|a| a.trim_start().strip_prefix('"'))
                    .and_then(|a| a.split_once('"'))
                    .is_some_and(|(name, end)| {
                        !name.is_empty() && name.chars().all(|c| word(c) || c == '.') && end.trim_start().starts_with(')')
                    });
            if !label {
                return false;
            }
        }
    }
    true
}

/// (functions matched in plain C, functions matched) on one disc, from its match map. `seen` keeps
/// each file's answer until the file changes, so only the first count reads the whole tree.
pub fn c_coded(root: &Path, version: &str, seen: &mut HashMap<PathBuf, (std::time::SystemTime, bool)>) -> (u64, u64) {
    let mut c = catalogue(root, version);
    apply_map(root, version, &mut c);
    let (mut plain, mut matched) = (0, 0);
    for row in c.fns.iter().filter(|r| r.status == "match") {
        matched += 1;
        let path = root.join(&row.src);
        // a file that is gone or unreadable is not proven to be C
        let Ok(at) = std::fs::metadata(&path).and_then(|m| m.modified()) else { continue };
        let is_c = match seen.get(&path) {
            Some((then, is_c)) if *then == at => *is_c,
            _ => {
                let Ok(bytes) = std::fs::read(&path) else { continue };
                let is_c = is_plain_c(&String::from_utf8_lossy(&bytes));
                seen.insert(path, (at, is_c));
                is_c
            }
        };
        plain += u64::from(is_c);
    }
    (plain, matched)
}

pub fn file_sha1(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(sha1_hex(&bytes))
}

/// Small SHA-1 so the tool can check baserom/SCUS_974.65 without any dependency.
pub fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let ml = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend((ml as u64).to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x88F1BBBC),
                _ => (b ^ c ^ d, 0xCA27C874),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

pub fn fmt_bytes(n: u64) -> String {
    match n {
        n if n >= 1 << 20 => format!("{:.1} MB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.1} KB", n as f64 / 1024.0),
        n => format!("{n} B"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_definitions_only() {
        let c = "extern void func_00100000(s32);\nvoid func_00100008(s32 a) {\n    func_00100010(a);\n}\n\
                 s32 func_L01_00200000__pal(void)\n{\nvoid *func_FB_00300000(\n    s32 a) {\nint func_00400000(int);\nint func_00500000(\n    int);\nint x() {\n";
        assert_eq!(definitions(c), ["func_00100008", "func_L01_00200000__pal", "func_FB_00300000"]);
    }

    #[test]
    fn plain_c_has_no_assembly() {
        assert!(is_plain_c("/* asm(\"nop\") */\nint x() { return plasm(1); } // __asm__\n"));
        assert!(is_plain_c("extern void *__nw(u32, void *) __asm__(\"func_0015DB80\");\nint x() { return 1; }\n"));
        assert!(is_plain_c("#include \"asm.h\"\nint x() { return 1; }\n"));
        assert!(!is_plain_c("int x() { __asm__(\"vwaitq\"); }\n"));
        assert!(!is_plain_c("ASM_FUNC(func_00100000, \"jr $31\\n\")\n"));
        assert!(!is_plain_c("int x() { register int a asm(\"$4\"); }\n"));
        assert!(!is_plain_c("int x() { if (y) __asm__(\"nop; nop\"); }\n"));
    }

    /// RAC4_REPO=<checkout> cargo test --release c_coded -- --ignored --nocapture
    #[test]
    #[ignore]
    fn c_coded_counts_what_the_report_counts() {
        let root = PathBuf::from(std::env::var("RAC4_REPO").unwrap());
        let mut seen = HashMap::new();
        for (version, report) in [("us", "progress/report.json"), ("pal", "progress/pal/report.json")] {
            let at = std::time::Instant::now();
            let (plain, matched) = c_coded(&root, version, &mut seen);
            println!("{version}: {plain} plain C of {matched} matched, {:?}", at.elapsed());
            assert_eq!(matched, parse_report(&root.join(report)).unwrap().overall.matched_functions);
            assert_eq!(c_coded(&root, version, &mut seen), (plain, matched));
        }
    }

    /// The Functions tab must count what progress.py counts. Needs the port checkout, so it is
    /// run by hand: RAC4_REPO=<checkout> cargo test --release -- --ignored --nocapture
    #[test]
    #[ignore]
    fn scan_agrees_with_the_report() {
        let root = PathBuf::from(std::env::var("RAC4_REPO").unwrap());
        for (version, report) in [("us", "progress/report.json"), ("pal", "progress/pal/report.json")] {
            let rep = parse_report(&root.join(report)).unwrap();
            let all = scan(&root, version);
            let count = |s: &str| all.iter().filter(|r| r.status == s).count();
            println!("{version}: {} functions, match {}, near {}, asm {}, unmapped {}, with asm file {}",
                all.len(), count("match"), count("near"), count("asm"), count("unmapped"), all.iter().filter(|r| r.asm).count());
            for r in all.iter().filter(|r| r.status == "unmapped").take(8) {
                println!("  unmapped {} {}", r.name, r.src);
            }
            assert_eq!(all.len() as u64, rep.overall.total_functions);
            assert_eq!(count("match") as u64, rep.overall.matched_functions);
            assert_eq!(all.iter().map(|r| r.size as u64).sum::<u64>(), rep.overall.total_code);
            for (area, cat) in [("core", "Engine core (core.text)"), ("libgcc", "libgcc"), ("libm", "libm"),
                ("net", "Network (net.text)"), ("game", "Resident menus (.text)"), ("frontbin", "frontbin's own code"), ("shared", "Shared level code")] {
                let m = rep.categories.iter().find(|c| c.name == cat).unwrap();
                let here: Vec<_> = all.iter().filter(|r| r.area == area).collect();
                assert_eq!((here.len() as u64, here.iter().filter(|r| r.status == "match").count() as u64),
                    (m.total_functions, m.matched_functions), "{version} {area}");
            }
            let missing = all.iter().filter(|r| !r.src.is_empty() && !root.join(&r.src).is_file()).count();
            assert_eq!(missing, 0);
        }
    }
}
