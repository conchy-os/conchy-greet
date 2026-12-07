//! Bottom control strip rendered over `conchy-lock-ui`: user/session/layout pills and power buttons.

use conchy_lock_ui::{Palette, Rgb};
use cosmic_text::{
    Attrs, Buffer, Color as CtColor, Family, FontSystem, Metrics, Shaping, SwashCache, Weight,
};
use tiny_skia::{FillRule, Paint, PathBuilder, Pixmap, PixmapPaint, Stroke, Transform};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChromeAction {
    CycleUser,
    CycleSession,
    SwitchLayout,
    Reboot,
    PowerOff,
}

#[derive(Debug, Clone, Copy)]
pub struct LogicalRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl LogicalRect {
    pub fn contains(self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
}

#[derive(Debug, Clone)]
pub struct ChromeState {
    pub user_label: String,
    pub user_count: usize,
    pub session_label: String,
    pub session_count: usize,
    pub layout_label: String,
    pub hovered: Option<ChromeAction>,
}

pub struct ChromeRenderer {
    fs: FontSystem,
    swash: SwashCache,
}

impl Default for ChromeRenderer {
    fn default() -> Self {
        Self::new()
    }
}

impl ChromeRenderer {
    pub fn new() -> Self {
        Self {
            fs: FontSystem::new(),
            swash: SwashCache::new(),
        }
    }

    /// Computes bottom strip layout and hitboxes in logical coordinates, optionally drawing onto `layer`.
    pub fn render(
        &mut self,
        logical_w: u32,
        logical_h: u32,
        scale: u32,
        pal: &Palette,
        state: &ChromeState,
        mut target_layer: Option<&mut Pixmap>,
    ) -> Vec<(ChromeAction, LogicalRect)> {
        let s = scale.max(1) as f32;
        let lw = logical_w as f32;
        let lh = logical_h as f32;
        let bar_h = 34.0;
        let margin_x = 24.0;
        let margin_y = 20.0;
        let gap = 10.0;
        let y = (lh - margin_y - bar_h).max(8.0);

        let user_prefix = if state.user_count > 1 { " [Tab]" } else { "" };
        let sess_prefix = if state.session_count > 1 { " [F2]" } else { "" };

        let left_specs = [
            (
                ChromeAction::CycleUser,
                format!("User: {}{user_prefix}", state.user_label),
                false,
            ),
            (
                ChromeAction::CycleSession,
                format!("Session: {}{sess_prefix}", state.session_label),
                false,
            ),
            (
                ChromeAction::SwitchLayout,
                format!("KB: {} [F3]", state.layout_label),
                false,
            ),
        ];

        let right_specs = [
            (ChromeAction::PowerOff, "Shut Down [F10]".to_owned(), true),
            (ChromeAction::Reboot, "Reboot [F11]".to_owned(), false),
        ];

        let mut hits = Vec::with_capacity(left_specs.len() + right_specs.len());

        let mut x = margin_x;
        for (action, text, danger) in left_specs {
            let (pw, pill_pm) = self.measure_and_draw_label(&text, s, pal, danger);
            let rect = LogicalRect {
                x,
                y,
                w: pw,
                h: bar_h,
            };
            if let Some(layer) = target_layer.as_deref_mut() {
                draw_pill(
                    layer,
                    rect,
                    s,
                    pal,
                    danger,
                    state.hovered == Some(action),
                    &pill_pm,
                );
            }
            hits.push((action, rect));
            x += pw + gap;
        }

        let mut rx = lw - margin_x;
        for (action, text, danger) in right_specs {
            let (pw, pill_pm) = self.measure_and_draw_label(&text, s, pal, danger);
            rx -= pw;
            let rect = LogicalRect {
                x: rx.max(x + gap),
                y,
                w: pw,
                h: bar_h,
            };
            if let Some(layer) = target_layer.as_deref_mut() {
                draw_pill(
                    layer,
                    rect,
                    s,
                    pal,
                    danger,
                    state.hovered == Some(action),
                    &pill_pm,
                );
            }
            hits.push((action, rect));
            rx -= gap;
        }

        hits
    }

    fn measure_and_draw_label(
        &mut self,
        text: &str,
        s: f32,
        pal: &Palette,
        danger: bool,
    ) -> (f32, Pixmap) {
        let px = 13.0 * s;
        let line_h = (px * 1.35).ceil();
        let mut buf = Buffer::new(&mut self.fs, Metrics::new(px, line_h));
        buf.set_size(&mut self.fs, None, None);
        let color = if danger {
            pal.danger.lerp(Rgb(255, 255, 255), 0.45)
        } else {
            pal.text
        };
        let attrs = Attrs::new()
            .family(Family::Name("JetBrainsMono Nerd Font"))
            .weight(Weight(500));
        buf.set_text(&mut self.fs, text, &attrs, Shaping::Advanced);
        buf.shape_until_scroll(&mut self.fs, false);
        let width_phys = buf.layout_runs().map(|r| r.line_w).fold(0.0_f32, f32::max);
        let w_phys = width_phys.ceil() as u32 + (8.0 * s) as u32;
        let h_phys = line_h as u32;
        let mut pm = Pixmap::new(w_phys.max(1), h_phys.max(1)).unwrap();
        let stride = pm.width() as i32;
        let rows = pm.height() as i32;
        let data = pm.data_mut();
        let pad = (4.0 * s) as i32;
        buf.draw(
            &mut self.fs,
            &mut self.swash,
            CtColor::rgba(color.0, color.1, color.2, 255),
            |x, y, gw, gh, c| {
                let a = c.a() as u32;
                if a == 0 {
                    return;
                }
                for yy in y..y + gh as i32 {
                    for xx in x..x + gw as i32 {
                        let xx = xx + pad;
                        if xx < 0 || yy < 0 || xx >= stride || yy >= rows {
                            continue;
                        }
                        let i = ((yy * stride + xx) * 4) as usize;
                        let inv = 255 - a;
                        data[i] = ((c.r() as u32 * a + data[i] as u32 * inv) / 255) as u8;
                        data[i + 1] = ((c.g() as u32 * a + data[i + 1] as u32 * inv) / 255) as u8;
                        data[i + 2] = ((c.b() as u32 * a + data[i + 2] as u32 * inv) / 255) as u8;
                        data[i + 3] = (a + data[i + 3] as u32 * inv / 255).min(255) as u8;
                    }
                }
            },
        );
        let logical_w = (w_phys as f32 / s) + 20.0;
        (logical_w, pm)
    }
}

fn draw_pill(
    layer: &mut Pixmap,
    rect: LogicalRect,
    s: f32,
    pal: &Palette,
    danger: bool,
    hovered: bool,
    label: &Pixmap,
) {
    let px = rect.x * s;
    let py = rect.y * s;
    let pw = rect.w * s;
    let ph = rect.h * s;
    let r = ph / 2.0;

    let shape = round_rect(px, py, pw, ph, r);
    let mut fill = Paint::default();
    let bg_alpha = if hovered { 0.68 } else { 0.45 };
    fill.set_color(pal.base.lerp(Rgb(0, 0, 0), 0.35).skia(bg_alpha));
    fill.anti_alias = true;
    layer.fill_path(
        &shape,
        &fill,
        FillRule::Winding,
        Transform::identity(),
        None,
    );

    let border_col = if hovered {
        if danger {
            pal.danger
        } else {
            pal.accent
        }
    } else {
        pal.subtext
    };
    let mut border_paint = Paint::default();
    border_paint.set_color(border_col.skia(if hovered { 0.9 } else { 0.25 }));
    border_paint.anti_alias = true;
    let stroke = Stroke {
        width: 1.2 * s,
        ..Default::default()
    };
    layer.stroke_path(&shape, &border_paint, &stroke, Transform::identity(), None);

    let lx = px + (pw - label.width() as f32) / 2.0;
    let ly = py + (ph - label.height() as f32) / 2.0;
    layer.draw_pixmap(
        lx.round() as i32,
        ly.round() as i32,
        label.as_ref(),
        &PixmapPaint {
            opacity: 0.96,
            ..Default::default()
        },
        Transform::identity(),
        None,
    );
}

/// Blits an RGBA premultiplied `chrome_layer` across the bottom `bar_h_phys` rows of `xrgb_canvas`.
pub fn composite_bar_xrgb(chrome_layer: &Pixmap, pw: u32, ph: u32, canvas: &mut [u8]) {
    let strip_h = chrome_layer.height().min(ph) as usize;
    let start_row = ph as usize - strip_h;
    let w = chrome_layer.width().min(pw) as usize;
    let src = chrome_layer.data();
    for r in 0..strip_h {
        let src_row_off = r * chrome_layer.width() as usize * 4;
        let dst_row_off = (start_row + r) * pw as usize * 4;
        for c in 0..w {
            let si = src_row_off + c * 4;
            let a = src[si + 3] as u32;
            if a == 0 {
                continue;
            }
            let di = dst_row_off + c * 4;
            if a == 255 {
                canvas[di] = src[si + 2];
                canvas[di + 1] = src[si + 1];
                canvas[di + 2] = src[si];
                canvas[di + 3] = 255;
            } else {
                let inv = 255 - a;
                // Premultiplied RGBA onto opaque XRGB BGRA.
                let b = (src[si + 2] as u32 + (canvas[di] as u32 * inv) / 255).min(255) as u8;
                let g = (src[si + 1] as u32 + (canvas[di + 1] as u32 * inv) / 255).min(255) as u8;
                let r_ch = (src[si] as u32 + (canvas[di + 2] as u32 * inv) / 255).min(255) as u8;
                canvas[di] = b;
                canvas[di + 1] = g;
                canvas[di + 2] = r_ch;
                canvas[di + 3] = 255;
            }
        }
    }
}

fn round_rect(x: f32, y: f32, w: f32, h: f32, r: f32) -> tiny_skia::Path {
    let r = r.min(w / 2.0).min(h / 2.0);
    let k = r * 0.552_284_8;
    let mut pb = PathBuilder::new();
    pb.move_to(x + r, y);
    pb.line_to(x + w - r, y);
    pb.cubic_to(x + w - r + k, y, x + w, y + r - k, x + w, y + r);
    pb.line_to(x + w, y + h - r);
    pb.cubic_to(x + w, y + h - r + k, x + w - r + k, y + h, x + w - r, y + h);
    pb.line_to(x + r, y + h);
    pb.cubic_to(x + r - k, y + h, x, y + h - r + k, x, y + h - r);
    pb.line_to(x, y + r);
    pb.cubic_to(x, y + r - k, x + r - k, y, x + r, y);
    pb.close();
    pb.finish().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hitboxes_fit_within_screen_and_respond_to_clicks() {
        let mut renderer = ChromeRenderer::new();
        let pal = Palette::load();
        let state = ChromeState {
            user_label: "alice".to_owned(),
            user_count: 2,
            session_label: "Conchy OS".to_owned(),
            session_count: 2,
            layout_label: "US".to_owned(),
            hovered: None,
        };
        let mut pm = Pixmap::new(1280, 720).unwrap();
        let hits = renderer.render(1280, 720, 1, &pal, &state, Some(&mut pm));
        assert_eq!(hits.len(), 5);
        for (action, rect) in &hits {
            assert!(
                rect.x >= 0.0 && rect.x + rect.w <= 1280.0,
                "{action:?}: {rect:?}"
            );
            assert!(
                rect.y >= 600.0 && rect.y + rect.h <= 720.0,
                "{action:?}: {rect:?}"
            );
            assert!(rect.contains(rect.x + rect.w / 2.0, rect.y + rect.h / 2.0));
        }
    }
}
