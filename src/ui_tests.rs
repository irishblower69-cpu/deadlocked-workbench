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
    let tabs = [(Tab::Setup, "Setup"), (Tab::Progress, "Progress"), (Tab::Functions, "Functions"), (Tab::CCode, "CCode"), (Tab::Upstream, "Upstream"), (Tab::Found, "Found"), (Tab::Try, "Try"), (Tab::Waves, "Waves"), (Tab::Claims, "Claims"), (Tab::Checks, "Checks"), (Tab::Ghidra, "Ghidra"), (Tab::Agent, "Agent"), (Tab::Crossport, "Crossport"), (Tab::Recomp, "Recomp"), (Tab::Deps, "Deps"), (Tab::Console, "Console")];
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
    small_window(&[Tab::Deps, Tab::Tools, Tab::Guides, Tab::Console]);
}
