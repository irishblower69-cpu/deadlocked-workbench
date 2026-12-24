//! The one progress bar of the Workbench. The filled part is exactly the given share of the bar:
//! egui's own bar has round ends and is never filled less than its height, so 0% looked started.
use eframe::egui::{self, Color32, CornerRadius, Rect, Response, Sense, Stroke, StrokeKind, TextStyle, TextWrapMode, Ui, Widget, WidgetText};

/// `done` of `all` as 0.0 to 1.0; nothing to do counts as 0.
pub fn share(done: impl Count, all: impl Count) -> f64 {
    let (done, all) = (done.count(), all.count());
    if all == 0 { 0.0 } else { (done as f64 / all as f64).clamp(0.0, 1.0) }
}

pub trait Count {
    fn count(self) -> u64;
}
impl Count for u64 {
    fn count(self) -> u64 {
        self
    }
}
impl Count for usize {
    fn count(self) -> u64 {
        self as u64
    }
}

/// The filled part of `outer`.
fn filled(outer: Rect, share: f64) -> Rect {
    Rect::from_min_size(outer.min, egui::vec2((outer.width() as f64 * share) as f32, outer.height()))
}

pub struct Bar {
    share: f64,
    width: Option<f32>,
    text: WidgetText,
    fill: Option<Color32>,
}

impl Bar {
    pub fn new(share: f64) -> Self {
        let share = if share.is_finite() { share.clamp(0.0, 1.0) } else { 0.0 };
        Self { share, width: None, text: WidgetText::default(), fill: None }
    }

    pub fn desired_width(mut self, width: f32) -> Self {
        self.width = Some(width);
        self
    }

    pub fn text(mut self, text: impl Into<WidgetText>) -> Self {
        self.text = text.into();
        self
    }

    pub fn fill(mut self, fill: Color32) -> Self {
        self.fill = Some(fill);
        self
    }
}

impl Widget for Bar {
    fn ui(self, ui: &mut Ui) -> Response {
        let width = self.width.unwrap_or_else(|| ui.available_size_before_wrap().x.max(96.0));
        let (outer, response) = ui.allocate_exact_size(egui::vec2(width, ui.spacing().interact_size.y), Sense::hover());
        if ui.is_rect_visible(outer) {
            let v = ui.visuals().clone();
            let p = ui.painter().with_clip_rect(outer.intersect(ui.clip_rect()));
            p.rect_filled(outer, CornerRadius::ZERO, v.extreme_bg_color);
            p.rect_filled(filled(outer, self.share), CornerRadius::ZERO, self.fill.unwrap_or(v.selection.bg_fill));
            // the frame shows where 100% is
            p.rect_stroke(outer, CornerRadius::ZERO, Stroke::new(1.0, v.widgets.noninteractive.bg_stroke.color), StrokeKind::Inside);
            if !self.text.is_empty() {
                let galley = self.text.into_galley(ui, Some(TextWrapMode::Extend), f32::INFINITY, TextStyle::Button);
                let at = outer.left_center() + egui::vec2(ui.spacing().item_spacing.x, -galley.size().y / 2.0);
                p.galley(at, galley, v.override_text_color.unwrap_or(v.selection.stroke.color));
            }
        }
        response.on_hover_text(format!("{:.2}%", 100.0 * self.share))
    }
}

/// A label in a cell of its own width, so that what follows starts in one line on every row.
pub fn cell(ui: &mut Ui, width: f32, text: impl Into<WidgetText>) {
    let left = ui.cursor().left();
    ui.label(text);
    ui.add_space((left + width - ui.cursor().left()).max(0.0));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_exactly_its_share() {
        let outer = Rect::from_min_size(egui::pos2(10.0, 5.0), egui::vec2(90.0, 18.0));
        for (share, want) in [(0.0, 0.0), (0.01, 0.9), (0.4754, 42.786), (0.9838, 88.542), (1.0, 90.0), (1.7, 90.0), (-1.0, 0.0), (f64::NAN, 0.0)] {
            let r = filled(outer, Bar::new(share).share);
            assert!((r.width() - want).abs() < 0.001, "{share}: {} not {want}", r.width());
            assert_eq!((r.min, r.height()), (outer.min, outer.height()));
        }
        assert_eq!((share(0u64, 0u64), share(9usize, 16u64), share(3u64, 2u64)), (0.0, 0.5625, 1.0));
    }
}
