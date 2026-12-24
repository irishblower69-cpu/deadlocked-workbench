//! Draws the tabs without a window, with this PC's project folder, to check that nothing runs past
//! the edge and that the buttons do something. Skipped where the project folder is missing.
use super::*;
use egui::{pos2, vec2, Event, PointerButton, Pos2, RawInput, Rect, Shape};

fn app() -> Option<App> {
    let tmp = std::env::temp_dir().join("rac4-workbench-test");
    let _ = std::fs::create_dir_all(&tmp);
    std::env::set_var("APPDATA", &tmp); // never this user's own settings
    let mut s = Settings { save_logs: false, ..Default::default() };
    settings::repair(&mut s);
    settings::repo(&s).join("config").join("us").join("map.tsv").is_file().then(|| App::with(s))
}

fn frame(app: &mut App, ctx: &egui::Context, size: egui::Vec2, events: Vec<Event>) -> egui::FullOutput {
    let input = RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)), events, ..Default::default() };
    ctx.run(input, |ctx| app.draw(ctx))
}

fn walk(shape: &Shape, clip: Rect, out: &mut Vec<(String, Rect, Rect)>) {
    match shape {
        Shape::Vec(v) => v.iter().for_each(|s| walk(s, clip, out)),
        Shape::Text(t) => out.push((t.galley.text().to_string(), shape.visual_bounding_rect(), clip)),
        Shape::Rect(r) => out.push((String::new(), r.rect, clip)),
        _ => {}
    }
}

fn shapes(o: &egui::FullOutput) -> Vec<(String, Rect, Rect)> {
    let mut v = Vec::new();
    o.shapes.iter().for_each(|s| walk(&s.shape, s.clip_rect, &mut v));
    v
}

fn click(app: &mut App, ctx: &egui::Context, size: egui::Vec2, text: &str, min_x: f32) {
    let o = frame(app, ctx, size, vec![]);
    let at = shapes(&o).into_iter().find(|(t, r, _)| t == text && r.min.x > min_x).unwrap_or_else(|| panic!("no {text} button")).1.center();
    let press = |pressed| Event::PointerButton { pos: at, button: PointerButton::Primary, pressed, modifiers: Default::default() };
    frame(app, ctx, size, vec![Event::PointerMoved(at)]);
    frame(app, ctx, size, vec![press(true)]);
    frame(app, ctx, size, vec![press(false)]);
}

fn wait(app: &mut App, ctx: &egui::Context, what: &str, done: impl Fn(&App) -> bool) {
    for _ in 0..600 {
        frame(app, ctx, vec2(1300.0, 820.0), vec![]);
        if done(app) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("{what} did not finish");
}

#[test]
fn levels_fit() {
    let Some(mut app) = app() else { return };
    app.tab = Tab::Levels;
    for w in [900.0, 1100.0, 1300.0, 1920.0] {
        let ctx = egui::Context::default();
        let size = vec2(w, 820.0);
        frame(&mut app, &ctx, size, vec![]);
        let o = frame(&mut app, &ctx, size, vec![]);
        let over: Vec<_> = shapes(&o).into_iter().filter(|(_, r, clip)| r.is_finite() && r.max.x > clip.max.x.min(w) + 1.0 && r.min.x > 480.0).map(|(t, r, _)| (t, r.max.x)).collect();
        assert!(over.is_empty(), "at {w}: {over:?}");
    }
}

/// Prints what is cut off on the other tabs; `cargo test overflow -- --nocapture --ignored`.
#[test]
#[ignore]
fn overflow_report() {
    let Some(mut app) = app() else { return };
    let size = vec2(1300.0, 820.0);
    let tabs = [(Tab::Setup, "Setup"), (Tab::Progress, "Progress"), (Tab::Functions, "Functions"), (Tab::CCode, "CCode"), (Tab::Upstream, "Upstream"), (Tab::Found, "Found"), (Tab::Try, "Try"), (Tab::Waves, "Waves"), (Tab::Claims, "Claims"), (Tab::Checks, "Checks"), (Tab::Ghidra, "Ghidra"), (Tab::Agent, "Agent"), (Tab::Crossport, "Crossport"), (Tab::Recomp, "Recomp"), (Tab::Deps, "Deps"), (Tab::Batch, "Batch"), (Tab::Console, "Console")];
    for (tab, name) in tabs {
        let ctx = egui::Context::default();
        app.tab = tab;
        frame(&mut app, &ctx, size, vec![]);
        let o = frame(&mut app, &ctx, size, vec![]);
        for (t, r, clip) in shapes(&o) {
            if r.is_finite() && r.max.x > clip.max.x.min(size.x) + 2.0 && r.min.y < size.y {
                println!("{name}: {:?} ends at {:.0}, edge {:.0}", t.chars().take(70).collect::<String>(), r.max.x, clip.max.x.min(size.x));
            }
        }
    }
}

#[test]
fn rescan_reads_again() {
    let Some(mut app) = app() else { return };
    let ctx = egui::Context::default();
    let size = vec2(1300.0, 820.0);
    app.tab = Tab::Levels;
    wait(&mut app, &ctx, "first scan", |a| !a.scan.lock().unwrap().busy);
    let gen = app.rows_gen;
    app.levels.clear();
    app.lv_disc = Some(0);
    frame(&mut app, &ctx, size, vec![]);
    click(&mut app, &ctx, size, "Rescan", 395.0); // right of the side panel
    assert!(!app.levels.is_empty(), "the levels were not counted again");
    assert_ne!(app.lv_disc, Some(0));
    wait(&mut app, &ctx, "rescan", |a| a.rows_gen > gen);
}

#[test]
fn agent_and_crossport_status() {
    let Some(mut app) = app() else { return };
    let ctx = egui::Context::default();
    let size = vec2(1300.0, 820.0);
    for (tab, agent) in [(Tab::Agent, true), (Tab::Crossport, false)] {
        app.tab = tab;
        click(&mut app, &ctx, size, "Status", 0.0);
        assert!(if agent { app.agent_job.is_some() } else { app.cross_job.is_some() }, "Status did not start");
        wait(&mut app, &ctx, "Status", |a| if agent { a.agent_job.is_none() } else { a.cross_job.is_none() });
        let out = if agent { &app.agent_out } else { &app.cross_out };
        println!("{}", out.chars().take(500).collect::<String>());
        assert!(out.ends_with("[exit code 0]"), "{out}");
    }
}

#[test]
fn console_filter_chooses_again() {
    let Some(mut app) = app() else { return };
    let ctx = egui::Context::default();
    app.tab = Tab::Console;
    jobs::note(&app.log, "apple");
    jobs::note(&app.log, "pear");
    let size = vec2(1300.0, 820.0);
    let o = frame(&mut app, &ctx, size, vec![]);
    let all = app.view.3.len();
    let at = shapes(&o).into_iter().find(|(t, ..)| t == "filter log…").unwrap().1.center() + vec2(1.0, 0.0);
    let press = |pressed| Event::PointerButton { pos: pos2(at.x, at.y), button: PointerButton::Primary, pressed, modifiers: Default::default() };
    frame(&mut app, &ctx, size, vec![Event::PointerMoved(at)]);
    frame(&mut app, &ctx, size, vec![press(true)]);
    frame(&mut app, &ctx, size, vec![press(false)]);
    frame(&mut app, &ctx, size, vec![Event::Text("apple".into())]);
    frame(&mut app, &ctx, size, vec![]);
    assert!(all > 1 && app.view.3.len() == 1, "{} of {all} shown", app.view.3.len());
}

#[test]
fn log_survives_other_encodings() {
    let log = jobs::new_log();
    let py = r"import sys; sys.stdout.buffer.write(b'one\n\xff\xfe two\nthree\n')";
    let r = jobs::start(&log, "t", Path::new("python"), &["-c".to_string(), py.to_string()], Path::new("."), &[]).unwrap();
    while !r.done.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert!(log.lock().unwrap().lines.iter().any(|(_, t)| t == "three"));
}

/// In a small window every tab must fit or scroll: the wheel has to bring the far side into view.
fn small_window(tabs: &[Tab]) {
    let Some(mut app) = app() else { return };
    let size = vec2(900.0, 560.0);
    let mut stuck = Vec::new();
    for &tab in tabs {
        let ctx = egui::Context::default();
        app.tab = tab;
        for down in [false, true] {
            // how far the furthest text of the tab is cut off
            let far = |o: &egui::FullOutput| {
                let cut = |(t, r, c): (String, Rect, Rect)| match () {
                    _ if t.trim().is_empty() || !r.is_finite() || c.min.x < 395.0 || c.height() < 26.0 => 0.0, // a text box scrolls by itself
                    _ if down => r.max.y - c.max.y,
                    _ => r.max.x - c.max.x,
                };
                shapes(o).into_iter().map(cut).fold(0.0f32, f32::max)
            };
            let first = frame(&mut app, &ctx, size, vec![]);
            let endless: Vec<_> = shapes(&first).into_iter().filter(|(t, r, _)| t.is_empty() && r.width() == f32::INFINITY && r.min.x.is_finite()).collect();
            assert!(endless.is_empty(), "tab {} draws a bar without an end: {endless:?}", tab as usize);
            let first = if first.shapes.is_empty() { first } else { frame(&mut app, &ctx, size, vec![]) };
            let before = far(&first);
            if before <= 4.0 {
                continue;
            }
            let mut after = before;
            for at in [pos2(600.0, 100.0), pos2(600.0, 330.0), pos2(600.0, 480.0), pos2(430.0, 450.0)] {
                let delta = if down { vec2(0.0, -9000.0) } else { vec2(-3000.0, 0.0) };
                let wheel = Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta, modifiers: Default::default() };
                frame(&mut app, &ctx, size, vec![Event::PointerMoved(at), wheel]);
                for _ in 0..12 {
                    after = far(&frame(&mut app, &ctx, size, vec![]));
                }
            }
            if after > 4.0 {
                let o = frame(&mut app, &ctx, size, vec![]);
                let texts: Vec<_> = shapes(&o).into_iter().filter(|(t, r, c)| !t.trim().is_empty() && c.min.x >= 395.0 && if down { r.max.y > c.max.y + 4.0 } else { r.max.x > c.max.x + 4.0 })
                    .map(|(t, r, c)| format!("{} [{:.0}..{:.0} in {:.0}..{:.0}]", t.chars().take(40).collect::<String>(), r.min.x, r.max.x, c.min.x, c.max.x)).take(4).collect();
                stuck.push(format!("tab {} {}: {before:.0} cut off, still {after:.0}: {texts:?}", tab as usize, if down { "down" } else { "sideways" }));
            }
        }
    }
    assert!(stuck.is_empty(), "{stuck:#?}");
}

#[test]
fn small_window_a() {
    small_window(&[Tab::Setup, Tab::Progress, Tab::Functions, Tab::CCode, Tab::Upstream]);
}
#[test]
fn small_window_b() {
    small_window(&[Tab::Levels, Tab::Found, Tab::Try, Tab::Waves, Tab::Claims]);
}
#[test]
fn small_window_c() {
    small_window(&[Tab::Checks, Tab::Ghidra, Tab::Agent, Tab::Crossport, Tab::Recomp]);
}
#[test]
fn small_window_d() {
    small_window(&[Tab::Deps, Tab::Tools, Tab::Guides, Tab::Batch, Tab::Console]);
}

/// The batch tab runs its own threads: a run needs a folder, and must say so
/// instead of starting an empty batch.
#[test]
fn batch_tab_refuses_a_folder_it_does_not_have() {
    let Some(mut app) = app() else { return };
    let ctx = egui::Context::default();
    let size = vec2(1300.0, 820.0);
    app.tab = Tab::Batch;
    app.batch.source.clear(); // whatever the last window remembered
    frame(&mut app, &ctx, size, vec![]);
    click(&mut app, &ctx, size, "Run batch", 395.0);
    assert!(!app.batch.running, "a batch started without a folder");
    assert!(app.batch.status.contains("not started"), "{}", app.batch.status);
}

/// The button really works: the tab runs a folder of files through its own
/// threads, writes the converted copies, and the window keeps drawing over it.
#[test]
fn batch_tab_runs_a_real_folder() {
    let Some(mut app) = app() else { return };
    let root = std::env::temp_dir().join(format!("rac4-batch-ui-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (src, out) = (root.join("in"), root.join("out"));
    std::fs::create_dir_all(src.join("sub")).unwrap();
    for i in 0..25 {
        let name = if i % 5 == 0 { format!("sub\\v{i:02}.c") } else { format!("u{i:02}.c") };
        std::fs::write(src.join(name), b"line  \r\n").unwrap();
    }
    let ctx = egui::Context::default();
    let size = vec2(1300.0, 820.0);
    app.tab = Tab::Batch;
    app.batch.source = src.display().to_string();
    app.batch.out = out.display().to_string();
    app.batch.pattern = "*.c".into();
    app.batch.op = batch::Op::ToLf;
    app.batch.workers = 4;
    app.batch.recursive = true;
    click(&mut app, &ctx, size, "Run batch", 395.0);
    assert!(app.batch.running, "the button did not start a batch");
    wait(&mut app, &ctx, "the batch", |a| !a.batch.running);
    assert_eq!(app.batch.found, 25);
    assert_eq!(app.batch.ok, 25, "{:?}", app.batch.results.iter().filter(|i| i.status != "wrote").map(|i| &i.detail).collect::<Vec<_>>());
    assert_eq!(batch::list_files(&out, "*.c", true).len(), 25, "every copy is on disk");
    assert_eq!(std::fs::read(out.join("u01.c")).unwrap(), b"line  \n", "the copy has LF endings");
    assert_eq!(std::fs::read(src.join("u01.c")).unwrap(), b"line  \r\n", "the input was left alone");
    assert!(!out.join("batch-checkpoint.json").exists(), "a finished run clears its checkpoint");
    let _ = std::fs::remove_dir_all(&root);
}

/// Every bar of the Progress tab: filled to exactly the count written on it, and the level bars
/// belong to the disc chosen on the tab.
#[test]
fn progress_bars_fill_to_their_numbers() {
    let Some(mut app) = app() else { return };
    app.tab = Tab::Progress;
    let number = |w: &str| w.replace(',', "").parse::<f64>().ok();
    for (pal, version) in [(false, "us"), (true, "pal")] {
        app.prog_pal = pal;
        let ctx = egui::Context::default();
        let size = vec2(1300.0, 4000.0); // tall enough for the whole tab
        frame(&mut app, &ctx, size, vec![]);
        let all = shapes(&frame(&mut app, &ctx, size, vec![]));
        let mut seen = 0;
        for s in all.windows(4) {
            let [track, fill, edge, text] = s else { unreachable!() };
            // a bar: its ground, its fill, its frame, its text
            if !(track.0.is_empty() && fill.0.is_empty() && edge.0.is_empty() && track.1 == edge.1 && fill.1.min == track.1.min) {
                continue;
            }
            let words: Vec<&str> = text.0.split_whitespace().collect();
            let drawn = (fill.1.width() / track.1.width()) as f64;
            let Some(i) = words.iter().position(|w| *w == "of") else { continue };
            if let (Some(done), Some(of)) = (number(words[i - 1]), number(words[i + 1])) {
                assert!((drawn - done / of).abs() < 0.001, "{version}: {:?} is filled {drawn:.4}", text.0);
                if let Some(p) = words[0].strip_suffix('%') {
                    assert!((p.parse::<f64>().unwrap() - 100.0 * drawn).abs() < 0.1, "{version}: {:?}", text.0);
                }
                seen += 1;
            }
        }
        println!("{version}: {seen} bars measured");
        assert!(seen > 40, "{version}: only {seen} bars found");
        let sum = app.levels_both[usize::from(pal)].iter().fold((0, 0), |a, l| (a.0 + l.matched, a.1 + l.total));
        let want = format!("{} of {} matched, {} left", sum.0, sum.1, sum.1 - sum.0);
        assert!(all.iter().any(|(t, _, _)| *t == want), "{version}: no bar says {want}");
    }
    assert_ne!(app.levels_both[0].iter().map(|l| l.total).sum::<usize>(), app.levels_both[1].iter().map(|l| l.total).sum::<usize>());
}

#[test]
fn an_old_check_shows_no_old_counts() {
    let note = "checked 2026-12-23 07:29\nUS: 13,810 of 18,813 functions\nerror: no disc";
    assert_eq!(current_note(note, false), note);
    let old = current_note(note, true);
    assert!(old.contains("2026-12-23 07:29") && old.contains("error: no disc") && !old.contains("13,810"), "{old}");
    assert_eq!(current_note("", true), "");
}
