#![allow(dead_code)]

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke, Vec2};
use wiretable_ipc::TunnelMode;

use crate::icons::{icon, Icon};
use crate::types::TrafficSample;

// Refined Obsidian / Slate Design Tokens
pub const BG_APP: Color32 = Color32::from_rgb(11, 15, 23);
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(15, 20, 30);
pub const BG_HEADER: Color32 = Color32::from_rgb(14, 18, 28);
pub const BG_CARD: Color32 = Color32::from_rgb(20, 26, 39);
pub const BG_CARD_HOVER: Color32 = Color32::from_rgb(27, 35, 52);
pub const BG_CARD_SELECTED: Color32 = Color32::from_rgb(22, 36, 58);
pub const BG_SUBTLE: Color32 = Color32::from_rgb(16, 21, 32);
pub const BG_SUBTLE_HOVER: Color32 = Color32::from_rgb(23, 30, 46);
pub const BG_INPUT: Color32 = Color32::from_rgb(10, 13, 20);
pub const BG_BUTTON_SEC: Color32 = Color32::from_rgb(26, 33, 48);
pub const BG_BUTTON_SEC_HOVER: Color32 = Color32::from_rgb(35, 44, 64);

pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(33, 42, 62);
pub const BORDER_HOVER: Color32 = Color32::from_rgb(54, 68, 98);
pub const BORDER_ACTIVE: Color32 = Color32::from_rgb(14, 165, 233);

pub const ACCENT_PRIMARY: Color32 = Color32::from_rgb(14, 165, 233); // Sky-500
pub const ACCENT_PRIMARY_HOVER: Color32 = Color32::from_rgb(56, 189, 248); // Sky-400
pub const ACCENT_CYAN: Color32 = Color32::from_rgb(34, 211, 238); // Cyan-400
pub const ACCENT_PURPLE: Color32 = Color32::from_rgb(192, 132, 252); // Purple-400
pub const ACCENT_INDIGO: Color32 = Color32::from_rgb(129, 140, 248); // Indigo-400

pub const STATUS_CONNECTED: Color32 = Color32::from_rgb(16, 185, 129); // Emerald-500
pub const STATUS_CONNECTED_HOVER: Color32 = Color32::from_rgb(52, 211, 153); // Emerald-400
pub const STATUS_CONNECTED_BG: Color32 = Color32::from_rgb(13, 44, 34);
pub const STATUS_CONNECTED_BORDER: Color32 = Color32::from_rgb(22, 92, 58);

pub const STATUS_DISCONNECTED: Color32 = Color32::from_rgb(239, 68, 68); // Red-500
pub const STATUS_DISCONNECTED_HOVER: Color32 = Color32::from_rgb(248, 113, 113); // Red-400
pub const STATUS_DISCONNECTED_BG: Color32 = Color32::from_rgb(48, 20, 25);
pub const STATUS_DISCONNECTED_BORDER: Color32 = Color32::from_rgb(127, 29, 29);

pub const STATUS_WARNING: Color32 = Color32::from_rgb(245, 158, 11); // Amber-500
pub const STATUS_WARNING_BG: Color32 = Color32::from_rgb(46, 33, 14);
pub const STATUS_WARNING_BORDER: Color32 = Color32::from_rgb(120, 53, 15);

pub const STATUS_INFO_BG: Color32 = Color32::from_rgb(14, 35, 56);
pub const STATUS_INFO_BORDER: Color32 = Color32::from_rgb(26, 75, 118);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(243, 244, 246);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(156, 163, 175);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(107, 114, 128);

/// Helper to construct consistently muted gray placeholder / hint text for TextEdits
pub fn hint(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(TEXT_MUTED)
}

/// Apply modern styling, spacing, typography, fallback fonts, and widget visuals
pub fn apply_theme(ctx: &egui::Context) {
    // Load crisp TrueType fallback fonts
    const FALLBACK_FONT_PATHS: &[&str] = &[
        "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
        "/usr/share/fonts/inter/Inter-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
    ];

    for path in FALLBACK_FONT_PATHS {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert(
                "system_fallback".to_owned(),
                std::sync::Arc::new(egui::FontData::from_owned(bytes)),
            );
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .push("system_fallback".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("system_fallback".to_owned());
            ctx.set_fonts(fonts);
            break;
        }
    }

    let mut visuals = egui::Visuals::dark();

    visuals.dark_mode = true;
    visuals.override_text_color = None;
    visuals.panel_fill = BG_APP;
    visuals.window_fill = BG_CARD;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_SUBTLE;
    visuals.code_bg_color = BG_INPUT;
    visuals.warn_fg_color = STATUS_WARNING;
    visuals.error_fg_color = STATUS_DISCONNECTED;

    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.menu_corner_radius = CornerRadius::same(8);
    visuals.window_stroke = Stroke::new(1.0, BORDER_SUBTLE);

    visuals.selection.bg_fill = Color32::from_rgb(14, 165, 233).linear_multiply(0.35);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT_PRIMARY);

    let radius = CornerRadius::same(6);

    visuals.widgets.noninteractive.bg_fill = Color32::TRANSPARENT;
    visuals.widgets.noninteractive.weak_bg_fill = BG_SUBTLE;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.noninteractive.corner_radius = radius;

    visuals.widgets.inactive.bg_fill = BG_BUTTON_SEC;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(218, 224, 234));
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.inactive.corner_radius = radius;

    visuals.widgets.hovered.bg_fill = BG_BUTTON_SEC_HOVER;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_HOVER);
    visuals.widgets.hovered.corner_radius = radius;

    visuals.widgets.active.bg_fill = Color32::from_rgb(44, 56, 80);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT_PRIMARY);
    visuals.widgets.active.corner_radius = radius;

    visuals.widgets.open.bg_fill = BG_BUTTON_SEC_HOVER;
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, ACCENT_PRIMARY);
    visuals.widgets.open.corner_radius = radius;

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(10.0, 6.0);
    style.spacing.window_margin = Margin::same(12);
    style.interaction.selectable_labels = false;
    style.interaction.multi_widget_text_select = false;
    ctx.set_style(style);
}

/// Standard modern card container frame
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

/// Full-width card container that strictly matches the parent's available width
pub fn full_width_card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    let inner_w = (ui.available_width() - 28.0).max(80.0);
    card_frame().show(ui, |ui| {
        ui.set_min_width(inner_w);
        ui.set_max_width(inner_w);
        add_contents(ui);
    });
}

/// Responsive two-sided row: lays out `add_right` pinned to the right edge FIRST,
/// then gives `add_left` the exact remaining width so left labels wrap/truncate cleanly
/// and right-hand action buttons never clip or vanish when resizing the window.
pub fn split_row(
    ui: &mut egui::Ui,
    add_left: impl FnOnce(&mut egui::Ui),
    add_right: impl FnOnce(&mut egui::Ui),
) {
    let spacing = ui.spacing().item_spacing.x;
    let full_rect = ui.available_rect_before_wrap();

    // 1. Lay out right side first, pinned to top-right of the row
    let right_rect = {
        let mut right_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(full_rect)
                .layout(egui::Layout::right_to_left(egui::Align::Min)),
        );
        add_right(&mut right_ui);
        right_ui.min_rect()
    };

    // 2. Give left side the exact remaining width
    let right_w = if right_rect.width() > 0.0 {
        right_rect.width() + spacing
    } else {
        0.0
    };
    let left_w = (full_rect.width() - right_w).max(24.0);
    let left_max_rect = Rect::from_min_max(
        full_rect.min,
        Pos2::new(full_rect.min.x + left_w, full_rect.max.y),
    );

    let left_rect = {
        let mut left_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(left_max_rect)
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        left_ui.set_max_width(left_w);
        add_left(&mut left_ui);
        left_ui.min_rect()
    };

    let combined_h = left_rect.height().max(right_rect.height());
    let final_rect = Rect::from_min_size(
        full_rect.min,
        Vec2::new(full_rect.width(), combined_h),
    );
    ui.advance_cursor_after_rect(final_rect);
}

/// Single-line responsive two-sided row where BOTH left and right items are strictly
/// vertically centered on the exact same horizontal axis of `row_height`.
pub fn split_row_centered(
    ui: &mut egui::Ui,
    row_height: f32,
    add_left: impl FnOnce(&mut egui::Ui),
    add_right: impl FnOnce(&mut egui::Ui),
) {
    let spacing = ui.spacing().item_spacing.x;
    let avail = ui.available_rect_before_wrap();
    let row_rect = Rect::from_min_size(avail.min, Vec2::new(avail.width(), row_height));

    // 1. Right side first, vertically centered inside row_rect
    let right_rect = {
        let mut right_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(row_rect)
                .layout(egui::Layout::right_to_left(egui::Align::Center)),
        );
        right_ui.set_min_height(row_height);
        add_right(&mut right_ui);
        right_ui.min_rect()
    };

    // 2. Left side in exact remaining width, vertically centered inside row_rect
    let right_w = if right_rect.width() > 0.0 {
        right_rect.width() + spacing
    } else {
        0.0
    };
    let left_w = (row_rect.width() - right_w).max(24.0);
    let left_rect_max = Rect::from_min_size(row_rect.min, Vec2::new(left_w, row_height));

    let left_rect = {
        let mut left_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(left_rect_max)
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        left_ui.set_max_width(left_w);
        left_ui.set_min_height(row_height);
        add_left(&mut left_ui);
        left_ui.min_rect()
    };

    let final_h = row_height.max(left_rect.height()).max(right_rect.height());
    let final_rect = Rect::from_min_size(row_rect.min, Vec2::new(row_rect.width(), final_h));
    ui.advance_cursor_after_rect(final_rect);
}

/// Active / selected card frame
pub fn active_card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CARD_SELECTED)
        .stroke(Stroke::new(1.5, BORDER_ACTIVE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

/// Subtle inner group frame
pub fn subtle_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_SUBTLE)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(10, 8))
}

/// Terminal / code frame
pub fn code_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
}

/// Renders a crisp section header with a vector icon + uppercase tracking label
pub fn section_header(ui: &mut egui::Ui, kind: Icon, icon_color: Color32, title: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        icon(ui, kind, 13.5, icon_color);
        ui.label(
            RichText::new(title)
                .color(TEXT_MUTED)
                .size(11.0)
                .strong(),
        );
    });
}

/// Renders a clean geometric status dot
pub fn render_status_dot(ui: &mut egui::Ui, color: Color32) {
    let size = 8.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), size / 2.0, color);
}

/// Renders a glowing live status indicator dot (soft outer halo + crisp inner dot)
pub fn render_glowing_status_dot(ui: &mut egui::Ui, color: Color32, glowing: bool) {
    let size = 12.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    if glowing {
        let halo = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 55);
        ui.painter().circle_filled(rect.center(), 6.0, halo);
    }
    ui.painter().circle_filled(rect.center(), 3.6, color);
}

/// Pill badge rendering helper
pub fn render_pill(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    let frame = egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(8, 3));
    frame.show(ui, |ui| {
        ui.label(RichText::new(text).color(fg).size(11.0).strong());
    });
}

/// Pill badge with leading vector icon
pub fn render_icon_pill(
    ui: &mut egui::Ui,
    kind: Icon,
    text: &str,
    bg: Color32,
    fg: Color32,
) {
    let frame = egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(8, 3));
    frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            icon(ui, kind, 11.5, fg);
            ui.label(RichText::new(text).color(fg).size(11.0).strong());
        });
    });
}

/// Clickable pill badge with leading vector icon + hover highlight
pub fn render_clickable_icon_pill(
    ui: &mut egui::Ui,
    id_source: impl std::hash::Hash,
    kind: Icon,
    text: &str,
    bg: Color32,
    hover_bg: Color32,
    fg: Color32,
) -> egui::Response {
    let mut prepared = egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(9, 4))
        .begin(ui);

    prepared.content_ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        icon(ui, kind, 12.0, fg);
        ui.label(RichText::new(text).color(fg).size(11.5).strong());
    });

    let rect = prepared.content_ui.min_rect().expand2(Vec2::new(9.0, 4.0));
    let hovered = ui.rect_contains_pointer(rect);
    if hovered {
        prepared.frame.fill = hover_bg;
        prepared.frame.stroke = Stroke::new(1.0, BORDER_HOVER);
    }
    let resp = prepared.end(ui);
    let interact = ui.interact(resp.rect, ui.make_persistent_id(id_source), egui::Sense::click());
    if interact.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    interact
}

/// Status pill with crisp vector dot + text
pub fn render_status_pill(
    ui: &mut egui::Ui,
    text: &str,
    dot_color: Color32,
    bg: Color32,
    fg: Color32,
) -> egui::Response {
    let frame = egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(dot_color.r(), dot_color.g(), dot_color.b(), 70),
        ))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(8, 3));
    frame
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                render_status_dot(ui, dot_color);
                ui.label(RichText::new(text).color(fg).size(11.0).strong());
            });
        })
        .response
}

/// Renders a modern styled tunnel mode chip
pub fn render_mode_badge(ui: &mut egui::Ui, mode: TunnelMode) {
    let (kind, text, bg, fg) = match mode {
        TunnelMode::Exclusive => (
            Icon::Target,
            "Whitelist",
            Color32::from_rgb(14, 38, 56),
            ACCENT_CYAN,
        ),
        TunnelMode::Inclusive => (
            Icon::Shield,
            "Blacklist",
            Color32::from_rgb(40, 24, 58),
            ACCENT_PURPLE,
        ),
    };
    render_icon_pill(ui, kind, text, bg, fg);
}

/// Interactive Navigation Tab Pill Button with vector icon, hover highlight, and optional badge
pub fn render_nav_tab(
    ui: &mut egui::Ui,
    id_source: impl std::hash::Hash,
    selected: bool,
    kind: Icon,
    label: &str,
    badge_count: Option<usize>,
) -> bool {
    let mut prepared = egui::Frame::new()
        .fill(if selected {
            Color32::from_rgb(24, 38, 60)
        } else {
            Color32::TRANSPARENT
        })
        .stroke(if selected {
            Stroke::new(1.0, BORDER_ACTIVE)
        } else {
            Stroke::new(1.0, Color32::TRANSPARENT)
        })
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(10, 5))
        .begin(ui);

    let icon_color = if selected {
        ACCENT_PRIMARY_HOVER
    } else {
        TEXT_SECONDARY
    };
    let text_color = if selected {
        Color32::WHITE
    } else {
        TEXT_SECONDARY
    };

    prepared.content_ui.set_min_height(18.0);
    prepared.content_ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        icon(ui, kind, 13.5, icon_color);
        ui.label(RichText::new(label).color(text_color).strong().size(12.5));
        if let Some(count) = badge_count {
            let badge_bg = if selected {
                ACCENT_PRIMARY
            } else {
                Color32::from_rgb(32, 41, 58)
            };
            let badge_fg = if selected { Color32::WHITE } else { TEXT_SECONDARY };
            let count_frame = egui::Frame::new()
                .fill(badge_bg)
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(5, 1));
            count_frame.show(ui, |ui| {
                ui.label(
                    RichText::new(format!("{}", count))
                        .color(badge_fg)
                        .size(10.0)
                        .strong(),
                );
            });
        }
    });

    let approx_rect = prepared.content_ui.min_rect().expand2(Vec2::new(10.0, 5.0));
    let hovered = ui.rect_contains_pointer(approx_rect);
    if hovered && !selected {
        prepared.frame.fill = Color32::from_rgb(24, 31, 46);
        prepared.frame.stroke = Stroke::new(1.0, BORDER_SUBTLE);
    }

    let resp = prepared.end(ui);
    let interact = ui.interact(resp.rect, ui.make_persistent_id(id_source), egui::Sense::click());
    if interact.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    interact.clicked()
}

/// Interactive Sub-Tab / Category Pill with optional unsaved dot
pub fn render_sub_tab(
    ui: &mut egui::Ui,
    id_source: impl std::hash::Hash,
    selected: bool,
    kind: Icon,
    label: &str,
    show_dirty_dot: bool,
) -> bool {
    let mut prepared = egui::Frame::new()
        .fill(if selected {
            BG_CARD_SELECTED
        } else {
            BG_SUBTLE
        })
        .stroke(if selected {
            Stroke::new(1.0, BORDER_ACTIVE)
        } else {
            Stroke::new(1.0, BORDER_SUBTLE)
        })
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 6))
        .begin(ui);

    let icon_color = if selected {
        ACCENT_PRIMARY_HOVER
    } else {
        TEXT_SECONDARY
    };
    let fg = if selected {
        Color32::WHITE
    } else {
        TEXT_SECONDARY
    };

    prepared.content_ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        icon(ui, kind, 13.0, icon_color);
        ui.label(RichText::new(label).color(fg).strong().size(12.0));
        if show_dirty_dot {
            render_status_dot(ui, STATUS_WARNING);
        }
    });

    let approx_rect = prepared.content_ui.min_rect().expand2(Vec2::new(10.0, 6.0));
    if ui.rect_contains_pointer(approx_rect) && !selected {
        prepared.frame.fill = BG_SUBTLE_HOVER;
        prepared.frame.stroke = Stroke::new(1.0, BORDER_HOVER);
    }

    let resp = prepared.end(ui);
    let interact = ui.interact(resp.rect, ui.make_persistent_id(id_source), egui::Sense::click());
    if interact.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    interact.clicked()
}

/// Custom vector-icon button with pixel-perfect centering, hover/press states, and pointing-hand cursor
pub fn icon_text_button(
    ui: &mut egui::Ui,
    _id_source: impl std::hash::Hash,
    kind: Icon,
    label: &str,
    fill: Color32,
    hover_fill: Color32,
    fg: Color32,
    border: Option<Color32>,
    min_size: Vec2,
    enabled: bool,
) -> egui::Response {
    let eff_fg = if enabled { fg } else { TEXT_MUTED };
    let icon_size = 13.0;
    let gap = if label.is_empty() { 0.0 } else { 6.0 };

    let font_id = egui::FontId::proportional(12.0);
    let galley = if label.is_empty() {
        None
    } else {
        Some(ui.painter().layout_no_wrap(label.to_string(), font_id, eff_fg))
    };
    let text_w = galley.as_ref().map(|g| g.size().x).unwrap_or(0.0);
    let text_h = galley.as_ref().map(|g| g.size().y).unwrap_or(0.0);

    let pad_x = 12.0;
    let pad_y = 6.0;
    let desired = Vec2::new(
        (icon_size + gap + text_w + pad_x * 2.0).max(min_size.x),
        (icon_size.max(text_h) + pad_y * 2.0).max(min_size.y),
    );

    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);

    if enabled && response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    if ui.is_rect_visible(rect) {
        let eff_fill = if !enabled {
            Color32::from_rgb(24, 29, 40)
        } else if response.is_pointer_button_down_on() {
            fill.linear_multiply(0.85)
        } else if response.hovered() {
            hover_fill
        } else {
            fill
        };

        let eff_stroke = match (enabled, border) {
            (true, Some(c)) => Stroke::new(1.0, if response.hovered() { BORDER_HOVER } else { c }),
            (false, _) => Stroke::new(1.0, BORDER_SUBTLE),
            _ => Stroke::NONE,
        };

        ui.painter().rect(
            rect,
            CornerRadius::same(6),
            eff_fill,
            eff_stroke,
            egui::StrokeKind::Inside,
        );

        let content_w = icon_size + gap + text_w;
        let start_x = rect.center().x - content_w * 0.5;
        let center_y = rect.center().y;

        let icon_rect = Rect::from_center_size(
            Pos2::new(start_x + icon_size * 0.5, center_y),
            Vec2::splat(icon_size),
        );
        crate::icons::paint_icon(ui.painter(), icon_rect, kind, eff_fg);

        if let Some(g) = galley {
            let text_pos = Pos2::new(start_x + icon_size + gap, center_y - g.size().y * 0.5);
            ui.painter().galley(text_pos, g, eff_fg);
        }
    }

    response
}

/// Compact square icon-only button
pub fn square_icon_button(
    ui: &mut egui::Ui,
    id_source: impl std::hash::Hash,
    kind: Icon,
    size: f32,
    icon_size: f32,
    fill: Color32,
    hover_fill: Color32,
    fg: Color32,
    hover_fg: Color32,
    border: Option<Color32>,
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::click());
    let hovered = response.hovered();
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if ui.is_rect_visible(rect) {
        let bg = if hovered { hover_fill } else { fill };
        let stroke = if let Some(b) = border {
            Stroke::new(1.0, if hovered { BORDER_HOVER } else { b })
        } else {
            Stroke::NONE
        };
        ui.painter().rect(
            rect,
            CornerRadius::same(5),
            bg,
            stroke,
            egui::StrokeKind::Inside,
        );
        let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(icon_size));
        crate::icons::paint_icon(ui.painter(), icon_rect, kind, if hovered { hover_fg } else { fg });
    }
    let _ = id_source;
    response
}

/// Uniform Metric Box Component with crisp vector icon, copy feedback checkmark, and strictly equal height
pub fn stat_card(
    ui: &mut egui::Ui,
    id_source: &str,
    kind: Icon,
    label: &str,
    value: &str,
    sub: &str,
    copy_val: Option<&str>,
    accent: Option<Color32>,
    copied_feedback: &Option<(String, Instant)>,
) -> Option<String> {
    let mut copied = None;

    let is_recently_copied = copy_val
        .and_then(|cv| {
            copied_feedback.as_ref().map(|(k, ts)| {
                k == cv && ts.elapsed() < Duration::from_millis(1600)
            })
        })
        .unwrap_or(false);

    let frame = egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(13, 11));

    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.set_min_height(70.0);
        ui.set_max_height(70.0);

        // 1. Top row: vector icon + label + copy button (strictly fixed 20.0 height)
        ui.allocate_ui_with_layout(
            Vec2::new(ui.available_width(), 20.0),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                icon(ui, kind, 12.5, accent.unwrap_or(ACCENT_PRIMARY));
                ui.label(
                    RichText::new(label.to_uppercase())
                        .color(TEXT_MUTED)
                        .size(10.0)
                        .strong(),
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(c) = copy_val {
                        let (btn_icon, btn_fg, tooltip) = if is_recently_copied {
                            (Icon::Check, STATUS_CONNECTED, "Copied!")
                        } else {
                            (Icon::Copy, TEXT_MUTED, "Copy to clipboard")
                        };
                        let copy_btn = square_icon_button(
                            ui,
                            ("copy", id_source),
                            btn_icon,
                            20.0,
                            12.0,
                            Color32::TRANSPARENT,
                            BG_BUTTON_SEC,
                            btn_fg,
                            if is_recently_copied {
                                STATUS_CONNECTED
                            } else {
                                Color32::WHITE
                            },
                            None,
                        )
                        .on_hover_text(tooltip);
                        if copy_btn.clicked() {
                            ui.ctx().copy_text(c.to_string());
                            copied = Some(c.to_string());
                        }
                    } else {
                        ui.allocate_exact_size(Vec2::splat(20.0), egui::Sense::hover());
                    }
                });
            },
        );

        ui.add_space(3.0);

        // 2. Value row
        let val_color = accent.unwrap_or(TEXT_PRIMARY);
        ui.add(
            egui::Label::new(
                RichText::new(value)
                    .color(val_color)
                    .strong()
                    .size(14.0),
            )
            .truncate()
            .selectable(true),
        )
        .on_hover_text(value);

        ui.add_space(2.0);

        // 3. Subtitle row
        ui.add(egui::Label::new(RichText::new(sub).color(TEXT_MUTED).size(10.5)).truncate());
    });

    copied
}

/// Real-time dual-series Rx / Tx throughput sparkline painted directly with `egui::Painter`
pub fn render_traffic_sparkline(ui: &mut egui::Ui, history: &VecDeque<TrafficSample>, height: f32) {
    let desired_size = Vec2::new(ui.available_width(), height);
    let (rect, _) = ui.allocate_exact_size(desired_size, egui::Sense::hover());

    if !ui.is_rect_visible(rect) {
        return;
    }

    let painter = ui.painter();

    // Chart background
    painter.rect(
        rect,
        CornerRadius::same(6),
        BG_INPUT,
        Stroke::new(1.0, BORDER_SUBTLE),
        egui::StrokeKind::Inside,
    );

    // Subtle horizontal gridlines
    let grid_stroke = Stroke::new(0.7, Color32::from_rgb(22, 29, 44));
    for i in 1..=2 {
        let y = rect.top() + rect.height() * (i as f32 / 3.0);
        painter.line_segment([Pos2::new(rect.left() + 4.0, y), Pos2::new(rect.right() - 4.0, y)], grid_stroke);
    }

    let max_samples = 40usize;
    let max_val = history
        .iter()
        .fold(1024.0_f64, |acc, s| acc.max(s.rx_rate).max(s.tx_rate));

    let inner = rect.shrink2(Vec2::new(6.0, 6.0));
    let count = history.len();
    if count < 2 {
        // Subtle flat baseline
        painter.line_segment(
            [
                Pos2::new(inner.left(), inner.bottom()),
                Pos2::new(inner.right(), inner.bottom()),
            ],
            Stroke::new(1.0, Color32::from_rgb(35, 52, 70)),
        );
        return;
    }

    let step_x = inner.width() / (max_samples.saturating_sub(1).max(1) as f32);
    let start_slot = max_samples.saturating_sub(count);

    let build_points = |extract: fn(&TrafficSample) -> f64| -> Vec<Pos2> {
        history
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let x = inner.left() + ((start_slot + i) as f32) * step_x;
                let norm = (extract(s) / max_val).clamp(0.0, 1.0) as f32;
                let y = inner.bottom() - norm * inner.height();
                Pos2::new(x, y)
            })
            .collect()
    };

    let rx_pts = build_points(|s| s.rx_rate);
    let tx_pts = build_points(|s| s.tx_rate);

    // Paint subtle translucent fill under Rx line using vertical quads
    let rx_fill = Color32::from_rgba_unmultiplied(ACCENT_CYAN.r(), ACCENT_CYAN.g(), ACCENT_CYAN.b(), 26);
    for w in rx_pts.windows(2) {
        let quad = vec![
            w[0],
            w[1],
            Pos2::new(w[1].x, inner.bottom()),
            Pos2::new(w[0].x, inner.bottom()),
        ];
        painter.add(egui::Shape::convex_polygon(quad, rx_fill, Stroke::NONE));
    }

    let tx_fill = Color32::from_rgba_unmultiplied(ACCENT_PRIMARY.r(), ACCENT_PRIMARY.g(), ACCENT_PRIMARY.b(), 20);
    for w in tx_pts.windows(2) {
        let quad = vec![
            w[0],
            w[1],
            Pos2::new(w[1].x, inner.bottom()),
            Pos2::new(w[0].x, inner.bottom()),
        ];
        painter.add(egui::Shape::convex_polygon(quad, tx_fill, Stroke::NONE));
    }

    painter.add(egui::Shape::line(tx_pts, Stroke::new(1.5, ACCENT_PRIMARY)));
    painter.add(egui::Shape::line(rx_pts, Stroke::new(1.8, ACCENT_CYAN)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_text_colors() {
        let ctx = egui::Context::default();
        apply_theme(&ctx);
        let text = ctx.style().visuals.text_color();
        let weak = ctx.style().visuals.weak_text_color();
        assert_ne!(text, weak);
        assert_eq!(text, TEXT_PRIMARY);
    }

    #[test]
    fn test_sparkline_and_buttons_render_headless() {
        let ctx = egui::Context::default();
        apply_theme(&ctx);
        let mut history = VecDeque::new();
        for i in 0..15 {
            history.push_back(TrafficSample {
                rx_rate: (i as f64) * 5120.0,
                tx_rate: (i as f64) * 1024.0,
            });
        }
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_traffic_sparkline(ui, &history, 54.0);
                let _ = icon_text_button(
                    ui,
                    "test_btn",
                    Icon::Play,
                    "Connect",
                    STATUS_CONNECTED,
                    STATUS_CONNECTED_HOVER,
                    Color32::WHITE,
                    None,
                    Vec2::new(120.0, 32.0),
                    true,
                );
            });
        });
    }
}
