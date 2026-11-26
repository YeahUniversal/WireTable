#![allow(dead_code)]

use eframe::egui::{self, Color32, Pos2, Rect, Stroke, Vec2};
use std::f32::consts::TAU;

/// Crisp geometric Lucide-style vector icons painted directly with `egui::Painter`.
/// Guarantees zero glyph tofu across all Linux distros, font setups, and DPI scales.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Shield,
    ShieldCheck,
    Dashboard,
    Split,
    Terminal,
    Settings,
    Refresh,
    Play,
    Stop,
    Plus,
    X,
    Check,
    Trash,
    Copy,
    Globe,
    Clock,
    Lock,
    Apps,
    Folder,
    Search,
    Edit,
    Code,
    Save,
    Eye,
    EyeOff,
    Alert,
    Zap,
    Server,
    ArrowDown,
    ArrowUp,
    ArrowRight,
    Download,
    Target,
    Activity,
    Info,
}

/// Allocates a square icon widget and paints the vector icon at its center.
pub fn icon(ui: &mut egui::Ui, kind: Icon, size: f32, color: Color32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        paint_icon(ui.painter(), rect, kind, color);
    }
    response
}

/// Paints a vector icon fitted neatly inside `rect`.
pub fn paint_icon(painter: &egui::Painter, rect: Rect, kind: Icon, color: Color32) {
    let c = rect.center();
    let s = rect.width().min(rect.height());
    let u = s / 16.0; // normalized 16x16 coordinate grid
    let stroke_w = (s * 0.105).clamp(1.25, 2.2);
    let stroke = Stroke::new(stroke_w, color);

    let pt = |x: f32, y: f32| Pos2::new(c.x + (x - 8.0) * u, c.y + (y - 8.0) * u);

    match kind {
        Icon::Shield => {
            let pts = vec![
                pt(8.0, 1.8),
                pt(13.5, 4.0),
                pt(13.2, 9.0),
                pt(8.0, 14.3),
                pt(2.8, 9.0),
                pt(2.5, 4.0),
                pt(8.0, 1.8),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::ShieldCheck => {
            let pts = vec![
                pt(8.0, 1.8),
                pt(13.5, 4.0),
                pt(13.2, 9.0),
                pt(8.0, 14.3),
                pt(2.8, 9.0),
                pt(2.5, 4.0),
                pt(8.0, 1.8),
            ];
            painter.add(egui::Shape::line(pts, stroke));
            painter.add(egui::Shape::line(
                vec![pt(5.5, 8.0), pt(7.3, 9.8), pt(10.8, 6.2)],
                stroke,
            ));
        }
        Icon::Dashboard => {
            let r = 1.4 * u;
            let boxes = [
                Rect::from_min_max(pt(2.0, 2.0), pt(7.0, 7.0)),
                Rect::from_min_max(pt(9.0, 2.0), pt(14.0, 7.0)),
                Rect::from_min_max(pt(2.0, 9.0), pt(7.0, 14.0)),
                Rect::from_min_max(pt(9.0, 9.0), pt(14.0, 14.0)),
            ];
            for b in boxes {
                painter.rect_stroke(b, r, stroke, egui::StrokeKind::Middle);
            }
        }
        Icon::Split => {
            // Left trunk splitting to two right branches
            painter.line_segment([pt(2.0, 8.0), pt(7.0, 8.0)], stroke);
            painter.add(egui::Shape::line(
                vec![pt(7.0, 8.0), pt(10.0, 4.2), pt(13.6, 4.2)],
                stroke,
            ));
            painter.add(egui::Shape::line(
                vec![pt(7.0, 8.0), pt(10.0, 11.8), pt(13.6, 11.8)],
                stroke,
            ));
            // Arrowheads
            painter.add(egui::Shape::line(
                vec![pt(11.8, 2.5), pt(13.8, 4.2), pt(11.8, 5.9)],
                stroke,
            ));
            painter.add(egui::Shape::line(
                vec![pt(11.8, 10.1), pt(13.8, 11.8), pt(11.8, 13.5)],
                stroke,
            ));
        }
        Icon::Terminal => {
            let box_rect = Rect::from_min_max(pt(1.8, 2.5), pt(14.2, 13.5));
            painter.rect_stroke(box_rect, 2.0 * u, stroke, egui::StrokeKind::Middle);
            painter.add(egui::Shape::line(
                vec![pt(4.5, 6.0), pt(7.0, 8.2), pt(4.5, 10.4)],
                stroke,
            ));
            painter.line_segment([pt(8.5, 10.4), pt(11.8, 10.4)], stroke);
        }
        Icon::Settings => {
            // Clean 3 horizontal sliders
            let ys = [4.0, 8.0, 12.0];
            let knobs = [5.5, 10.5, 6.5];
            for (y, kx) in ys.into_iter().zip(knobs) {
                painter.line_segment([pt(2.0, y), pt(kx - 1.6, y)], stroke);
                painter.line_segment([pt(kx + 1.6, y), pt(14.0, y)], stroke);
                painter.circle_stroke(pt(kx, y), 1.6 * u, stroke);
            }
        }
        Icon::Refresh => {
            // 270-degree circular arc + arrowhead
            let radius = 5.2 * u;
            let segments = 16;
            let start_angle = -0.35;
            let sweep = TAU * 0.78;
            let pts: Vec<Pos2> = (0..=segments)
                .map(|i| {
                    let a = start_angle + sweep * (i as f32 / segments as f32);
                    Pos2::new(c.x + a.cos() * radius, c.y + a.sin() * radius)
                })
                .collect();
            painter.add(egui::Shape::line(pts, stroke));
            // Arrowhead at top-right
            painter.add(egui::Shape::line(
                vec![pt(11.0, 3.2), pt(13.5, 5.5), pt(10.6, 6.2)],
                stroke,
            ));
        }
        Icon::Play => {
            let pts = vec![pt(4.5, 2.8), pt(13.2, 8.0), pt(4.5, 13.2)];
            painter.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
        }
        Icon::Stop => {
            let r = Rect::from_min_max(pt(3.5, 3.5), pt(12.5, 12.5));
            painter.rect_filled(r, 1.8 * u, color);
        }
        Icon::Plus => {
            painter.line_segment([pt(8.0, 3.0), pt(8.0, 13.0)], stroke);
            painter.line_segment([pt(3.0, 8.0), pt(13.0, 8.0)], stroke);
        }
        Icon::X => {
            painter.line_segment([pt(3.8, 3.8), pt(12.2, 12.2)], stroke);
            painter.line_segment([pt(12.2, 3.8), pt(3.8, 12.2)], stroke);
        }
        Icon::Check => {
            painter.add(egui::Shape::line(
                vec![pt(3.0, 8.5), pt(6.5, 12.0), pt(13.2, 4.5)],
                Stroke::new(stroke_w * 1.15, color),
            ));
        }
        Icon::Trash => {
            painter.line_segment([pt(2.8, 4.2), pt(13.2, 4.2)], stroke);
            painter.add(egui::Shape::line(
                vec![pt(6.0, 4.2), pt(6.0, 2.3), pt(10.0, 2.3), pt(10.0, 4.2)],
                stroke,
            ));
            painter.add(egui::Shape::line(
                vec![
                    pt(4.2, 4.2),
                    pt(4.8, 13.6),
                    pt(11.2, 13.6),
                    pt(11.8, 4.2),
                ],
                stroke,
            ));
            painter.line_segment([pt(6.8, 6.8), pt(6.8, 11.2)], stroke);
            painter.line_segment([pt(9.2, 6.8), pt(9.2, 11.2)], stroke);
        }
        Icon::Copy => {
            let front = Rect::from_min_max(pt(5.5, 5.5), pt(13.5, 13.5));
            painter.rect_stroke(front, 1.5 * u, stroke, egui::StrokeKind::Middle);
            painter.add(egui::Shape::line(
                vec![
                    pt(5.5, 10.5),
                    pt(2.8, 10.5),
                    pt(2.8, 2.8),
                    pt(10.5, 2.8),
                    pt(10.5, 5.5),
                ],
                stroke,
            ));
        }
        Icon::Globe => {
            let r = 5.8 * u;
            painter.circle_stroke(c, r, stroke);
            painter.line_segment([pt(2.3, 8.0), pt(13.7, 8.0)], stroke);
            // Vertical meridian arcs
            let left_arc: Vec<Pos2> = (-6..=6)
                .map(|i| {
                    let t = i as f32 / 6.0;
                    let y = 8.0 + t * 5.6;
                    let x = 8.0 - (1.0 - t * t).sqrt() * 2.6;
                    pt(x, y)
                })
                .collect();
            let right_arc: Vec<Pos2> = (-6..=6)
                .map(|i| {
                    let t = i as f32 / 6.0;
                    let y = 8.0 + t * 5.6;
                    let x = 8.0 + (1.0 - t * t).sqrt() * 2.6;
                    pt(x, y)
                })
                .collect();
            painter.add(egui::Shape::line(left_arc, stroke));
            painter.add(egui::Shape::line(right_arc, stroke));
        }
        Icon::Clock => {
            painter.circle_stroke(c, 5.8 * u, stroke);
            painter.add(egui::Shape::line(
                vec![pt(8.0, 4.5), pt(8.0, 8.2), pt(10.8, 9.8)],
                stroke,
            ));
        }
        Icon::Lock => {
            let body = Rect::from_min_max(pt(3.2, 7.2), pt(12.8, 13.8));
            painter.rect_stroke(body, 1.6 * u, stroke, egui::StrokeKind::Middle);
            // Shackle arch
            let arch: Vec<Pos2> = (0..=10)
                .map(|i| {
                    let a = std::f32::consts::PI + std::f32::consts::PI * (i as f32 / 10.0);
                    pt(8.0 + a.cos() * 2.6, 5.2 + a.sin() * 2.6)
                })
                .collect();
            let mut shackle = vec![pt(5.4, 7.2)];
            shackle.extend(arch);
            shackle.push(pt(10.6, 7.2));
            painter.add(egui::Shape::line(shackle, stroke));
        }
        Icon::Apps => {
            let win = Rect::from_min_max(pt(2.0, 2.8), pt(14.0, 13.2));
            painter.rect_stroke(win, 1.8 * u, stroke, egui::StrokeKind::Middle);
            painter.line_segment([pt(2.0, 6.0), pt(14.0, 6.0)], stroke);
            painter.circle_filled(pt(4.2, 4.4), 0.7 * u, color);
            painter.circle_filled(pt(6.4, 4.4), 0.7 * u, color);
        }
        Icon::Folder => {
            let pts = vec![
                pt(2.0, 3.8),
                pt(6.4, 3.8),
                pt(7.8, 5.4),
                pt(14.0, 5.4),
                pt(14.0, 12.8),
                pt(2.0, 12.8),
                pt(2.0, 3.8),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::Search => {
            painter.circle_stroke(pt(7.0, 7.0), 4.4 * u, stroke);
            painter.line_segment([pt(10.3, 10.3), pt(13.8, 13.8)], Stroke::new(stroke_w * 1.15, color));
        }
        Icon::Edit => {
            painter.add(egui::Shape::line(
                vec![
                    pt(10.8, 2.5),
                    pt(13.5, 5.2),
                    pt(6.0, 12.7),
                    pt(2.5, 13.5),
                    pt(3.3, 10.0),
                    pt(10.8, 2.5),
                ],
                stroke,
            ));
        }
        Icon::Code => {
            painter.add(egui::Shape::line(
                vec![pt(5.8, 4.2), pt(2.2, 8.0), pt(5.8, 11.8)],
                stroke,
            ));
            painter.add(egui::Shape::line(
                vec![pt(10.2, 4.2), pt(13.8, 8.0), pt(10.2, 11.8)],
                stroke,
            ));
            painter.line_segment([pt(9.2, 3.2), pt(6.8, 12.8)], stroke);
        }
        Icon::Save => {
            let pts = vec![
                pt(2.5, 2.5),
                pt(11.0, 2.5),
                pt(13.5, 5.0),
                pt(13.5, 13.5),
                pt(2.5, 13.5),
                pt(2.5, 2.5),
            ];
            painter.add(egui::Shape::line(pts, stroke));
            let top_slot = Rect::from_min_max(pt(5.0, 2.5), pt(10.0, 6.2));
            painter.rect_stroke(top_slot, 0.5 * u, stroke, egui::StrokeKind::Middle);
            let bot_slot = Rect::from_min_max(pt(4.8, 9.2), pt(11.2, 13.5));
            painter.rect_stroke(bot_slot, 0.5 * u, stroke, egui::StrokeKind::Middle);
        }
        Icon::Eye => {
            let top_arc: Vec<Pos2> = (-6..=6)
                .map(|i| {
                    let t = i as f32 / 6.0;
                    pt(8.0 + t * 6.0, 8.0 - (1.0 - t * t) * 3.8)
                })
                .collect();
            let bot_arc: Vec<Pos2> = (-6..=6)
                .map(|i| {
                    let t = i as f32 / 6.0;
                    pt(8.0 + t * 6.0, 8.0 + (1.0 - t * t) * 3.8)
                })
                .collect();
            painter.add(egui::Shape::line(top_arc, stroke));
            painter.add(egui::Shape::line(bot_arc, stroke));
            painter.circle_stroke(c, 2.0 * u, stroke);
        }
        Icon::EyeOff => {
            let top_arc: Vec<Pos2> = (-6..=6)
                .map(|i| {
                    let t = i as f32 / 6.0;
                    pt(8.0 + t * 5.8, 8.0 - (1.0 - t * t) * 3.5)
                })
                .collect();
            let bot_arc: Vec<Pos2> = (-6..=6)
                .map(|i| {
                    let t = i as f32 / 6.0;
                    pt(8.0 + t * 5.8, 8.0 + (1.0 - t * t) * 3.5)
                })
                .collect();
            painter.add(egui::Shape::line(top_arc, stroke));
            painter.add(egui::Shape::line(bot_arc, stroke));
            painter.line_segment([pt(2.5, 2.5), pt(13.5, 13.5)], stroke);
        }
        Icon::Alert => {
            let pts = vec![pt(8.0, 2.2), pt(14.0, 13.2), pt(2.0, 13.2), pt(8.0, 2.2)];
            painter.add(egui::Shape::line(pts, stroke));
            painter.line_segment([pt(8.0, 6.2), pt(8.0, 9.5)], stroke);
            painter.circle_filled(pt(8.0, 11.4), 0.75 * u, color);
        }
        Icon::Zap => {
            let pts = vec![
                pt(9.2, 1.8),
                pt(3.5, 8.8),
                pt(7.8, 8.8),
                pt(6.8, 14.2),
                pt(12.5, 7.2),
                pt(8.2, 7.2),
                pt(9.2, 1.8),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::Server => {
            let top = Rect::from_min_max(pt(2.2, 2.5), pt(13.8, 7.2));
            let bot = Rect::from_min_max(pt(2.2, 8.8), pt(13.8, 13.5));
            painter.rect_stroke(top, 1.5 * u, stroke, egui::StrokeKind::Middle);
            painter.rect_stroke(bot, 1.5 * u, stroke, egui::StrokeKind::Middle);
            painter.circle_filled(pt(4.6, 4.85), 0.8 * u, color);
            painter.circle_filled(pt(4.6, 11.15), 0.8 * u, color);
        }
        Icon::ArrowDown => {
            painter.line_segment([pt(8.0, 2.5), pt(8.0, 13.0)], stroke);
            painter.add(egui::Shape::line(
                vec![pt(4.2, 9.2), pt(8.0, 13.2), pt(11.8, 9.2)],
                stroke,
            ));
        }
        Icon::ArrowUp => {
            painter.line_segment([pt(8.0, 13.5), pt(8.0, 3.0)], stroke);
            painter.add(egui::Shape::line(
                vec![pt(4.2, 6.8), pt(8.0, 2.8), pt(11.8, 6.8)],
                stroke,
            ));
        }
        Icon::ArrowRight => {
            painter.line_segment([pt(2.5, 8.0), pt(13.0, 8.0)], stroke);
            painter.add(egui::Shape::line(
                vec![pt(9.2, 4.2), pt(13.2, 8.0), pt(9.2, 11.8)],
                stroke,
            ));
        }
        Icon::Download => {
            painter.line_segment([pt(8.0, 2.2), pt(8.0, 10.2)], stroke);
            painter.add(egui::Shape::line(
                vec![pt(4.8, 7.2), pt(8.0, 10.4), pt(11.2, 7.2)],
                stroke,
            ));
            painter.add(egui::Shape::line(
                vec![pt(2.5, 10.8), pt(2.5, 13.5), pt(13.5, 13.5), pt(13.5, 10.8)],
                stroke,
            ));
        }
        Icon::Target => {
            painter.circle_stroke(c, 5.8 * u, stroke);
            painter.circle_stroke(c, 3.1 * u, stroke);
            painter.circle_filled(c, 1.1 * u, color);
        }
        Icon::Activity => {
            painter.add(egui::Shape::line(
                vec![
                    pt(1.8, 8.2),
                    pt(4.5, 8.2),
                    pt(6.2, 3.2),
                    pt(9.6, 12.8),
                    pt(11.4, 8.2),
                    pt(14.2, 8.2),
                ],
                stroke,
            ));
        }
        Icon::Info => {
            painter.circle_stroke(c, 5.8 * u, stroke);
            painter.line_segment([pt(8.0, 7.4), pt(8.0, 11.4)], stroke);
            painter.circle_filled(pt(8.0, 5.1), 0.75 * u, color);
        }
    }
}

/// Generates a crisp 64x64 procedural WireTable application window icon (obsidian rounded tile + glowing sky-blue lightning shield).
pub fn app_window_icon() -> egui::IconData {
    let size: usize = 64;
    let mut rgba = vec![0u8; size * size * 4];

    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            let idx = (y * size + x) * 4;

            // Signed distance to rounded square [2..62] with radius 14
            let dx = (fx - 32.0).abs() - 16.0;
            let dy = (fy - 32.0).abs() - 16.0;
            let dist = (dx.max(0.0).hypot(dy.max(0.0))) + dx.max(dy).min(0.0) - 14.0;

            if dist > 0.7 {
                continue;
            }

            let alpha = ((0.7 - dist).clamp(0.0, 1.0) * 255.0) as u8;

            // Background gradient: deep slate to sky tint
            let grad = ((fx + fy) / (2.0 * size as f32)).clamp(0.0, 1.0);
            let mut r = 13.0 + grad * 12.0;
            let mut g = 22.0 + grad * 28.0;
            let mut b = 38.0 + grad * 46.0;

            // Subtle outer rim glow
            if dist > -2.2 {
                r = 14.0;
                g = 165.0;
                b = 233.0;
            }

            // Lightning bolt / split chevron shape in the center
            let nx = (fx - 32.0) / 22.0;
            let ny = (fy - 32.0) / 22.0;

            let in_bolt_top = ny >= -0.78
                && ny <= 0.08
                && nx >= (-0.52 - (ny + 0.08) * 0.55)
                && nx <= (0.28 - (ny + 0.78) * 0.42);
            let in_bolt_bot = ny >= -0.08
                && ny <= 0.78
                && nx >= (-0.28 + (0.78 - ny) * 0.42 - 0.35)
                && nx <= (0.52 - (ny + 0.08) * 0.55);

            if in_bolt_top || in_bolt_bot {
                r = 56.0 + (1.0 - grad) * 180.0;
                g = 195.0 + (1.0 - grad) * 55.0;
                b = 250.0;
            }

            rgba[idx] = r.clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = g.clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = b.clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = alpha;
        }
    }

    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_window_icon_valid() {
        let data = app_window_icon();
        assert_eq!(data.width, 64);
        assert_eq!(data.height, 64);
        assert_eq!(data.rgba.len(), 64 * 64 * 4);
        // Center pixel should be non-transparent
        let center_alpha = data.rgba[(32 * 64 + 32) * 4 + 3];
        assert_eq!(center_alpha, 255);
    }

    #[test]
    fn test_paint_all_icons_no_panic() {
        let ctx = egui::Context::default();
        let all = [
            Icon::Shield,
            Icon::ShieldCheck,
            Icon::Dashboard,
            Icon::Split,
            Icon::Terminal,
            Icon::Settings,
            Icon::Refresh,
            Icon::Play,
            Icon::Stop,
            Icon::Plus,
            Icon::X,
            Icon::Check,
            Icon::Trash,
            Icon::Copy,
            Icon::Globe,
            Icon::Clock,
            Icon::Lock,
            Icon::Apps,
            Icon::Folder,
            Icon::Search,
            Icon::Edit,
            Icon::Code,
            Icon::Save,
            Icon::Eye,
            Icon::EyeOff,
            Icon::Alert,
            Icon::Zap,
            Icon::Server,
            Icon::ArrowDown,
            Icon::ArrowUp,
            Icon::ArrowRight,
            Icon::Download,
            Icon::Target,
            Icon::Activity,
            Icon::Info,
        ];
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                for kind in all {
                    icon(ui, kind, 16.0, Color32::WHITE);
                }
            });
        });
    }
}
