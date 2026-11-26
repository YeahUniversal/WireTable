use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke, Vec2};
use wiretable_ipc::LogEntry;

use crate::app::WireTableApp;
use crate::icons::{icon, Icon};
use crate::theme::{
    card_frame, code_frame, hint, icon_text_button, square_icon_button, ACCENT_CYAN,
    BG_BUTTON_SEC, BG_BUTTON_SEC_HOVER, BORDER_SUBTLE, STATUS_DISCONNECTED, STATUS_WARNING,
    TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::types::GuiCommand;

fn matches_log_filter(entry: &LogEntry, filter_level: &str, search_lower: &str) -> bool {
    let entry_lvl = entry.level.to_uppercase();
    if filter_level != "ALL" {
        match (filter_level, entry_lvl.as_str()) {
            ("ERROR", l) if l != "ERROR" => return false,
            ("WARN", l) if l != "ERROR" && l != "WARN" => return false,
            ("INFO", l) if l == "DEBUG" || l == "TRACE" => return false,
            _ => {}
        }
    }

    if !search_lower.is_empty() {
        let match_msg = entry.message.to_lowercase().contains(search_lower);
        let match_tgt = entry.target.to_lowercase().contains(search_lower);
        let match_ts = entry.timestamp.to_lowercase().contains(search_lower);
        if !match_msg && !match_tgt && !match_ts {
            return false;
        }
    }
    true
}

impl WireTableApp {
    pub fn render_logs(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);

        let search_lower = self.log_search_query.trim().to_lowercase();
        let filter_level = self.log_filter_level.clone();

        let filtered_indices: Vec<usize> = self
            .logs
            .iter()
            .enumerate()
            .filter(|(_, e)| matches_log_filter(e, &filter_level, &search_lower))
            .map(|(i, _)| i)
            .collect();

        // 1. Responsive Controls Toolbar Card (never clips at any window width)
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());

            let levels = [
                (
                    "ALL",
                    Color32::WHITE,
                    Color32::from_rgb(30, 40, 60),
                    Color32::from_rgb(76, 98, 140),
                ),
                (
                    "ERROR",
                    STATUS_DISCONNECTED,
                    Color32::from_rgb(52, 22, 26),
                    STATUS_DISCONNECTED,
                ),
                (
                    "WARN",
                    STATUS_WARNING,
                    Color32::from_rgb(50, 36, 16),
                    STATUS_WARNING,
                ),
                (
                    "INFO",
                    ACCENT_CYAN,
                    Color32::from_rgb(16, 42, 56),
                    ACCENT_CYAN,
                ),
                (
                    "DEBUG",
                    Color32::from_rgb(175, 190, 220),
                    Color32::from_rgb(26, 32, 48),
                    Color32::from_rgb(84, 100, 136),
                ),
            ];

            let mut clicked_level: Option<String> = None;
            let mut do_refresh = false;
            let mut do_copy = false;

            let render_severity = |ui: &mut egui::Ui, clicked_level: &mut Option<String>| {
                const PILL_H: f32 = 26.0;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);

                    // Vertically center the "SEVERITY" label to match PILL_H
                    ui.allocate_ui_with_layout(
                        Vec2::new(58.0, PILL_H),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.label(
                                RichText::new("SEVERITY")
                                    .color(TEXT_MUTED)
                                    .size(10.5)
                                    .strong(),
                            );
                        },
                    );

                    for (lvl, fg, bg, border_color) in levels {
                        let is_sel = self.log_filter_level == lvl;
                        let font_id = egui::FontId::proportional(11.0);
                        let galley = ui.painter().layout_no_wrap(lvl.to_string(), font_id, fg);
                        let desired = Vec2::new((galley.size().x + 18.0).max(42.0), PILL_H);
                        let (rect, response) =
                            ui.allocate_exact_size(desired, egui::Sense::click());

                        if response.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }

                        if ui.is_rect_visible(rect) {
                            let fill = if is_sel || response.hovered() {
                                bg
                            } else {
                                Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 155)
                            };
                            let stroke = if is_sel {
                                Stroke::new(1.5, border_color)
                            } else if response.hovered() {
                                Stroke::new(1.0, border_color)
                            } else {
                                Stroke::new(
                                    1.0,
                                    Color32::from_rgba_unmultiplied(
                                        border_color.r(),
                                        border_color.g(),
                                        border_color.b(),
                                        90,
                                    ),
                                )
                            };
                            ui.painter().rect(
                                rect,
                                CornerRadius::same(6),
                                fill,
                                stroke,
                                egui::StrokeKind::Inside,
                            );
                            let text_pos = egui::Pos2::new(
                                rect.center().x - galley.size().x * 0.5,
                                rect.center().y - galley.size().y * 0.5,
                            );
                            ui.painter().galley(text_pos, galley, fg);
                        }

                        if response.clicked() {
                            *clicked_level = Some(lvl.to_string());
                        }
                    }
                });
            };

            let render_actions = |ui: &mut egui::Ui,
                                  auto_scroll: &mut bool,
                                  do_copy: &mut bool,
                                  do_refresh: &mut bool| {
                ui.horizontal(|ui| {
                    let copy_btn = icon_text_button(
                        ui,
                        "logs_copy_visible",
                        Icon::Copy,
                        "Copy Visible",
                        BG_BUTTON_SEC,
                        BG_BUTTON_SEC_HOVER,
                        TEXT_SECONDARY,
                        Some(BORDER_SUBTLE),
                        Vec2::new(104.0, 26.0),
                        !filtered_indices.is_empty(),
                    )
                    .on_hover_text("Copy all currently visible log lines to clipboard");
                    if copy_btn.clicked() {
                        *do_copy = true;
                    }

                    let refresh_btn = icon_text_button(
                        ui,
                        "logs_refresh",
                        Icon::Refresh,
                        "Refresh",
                        BG_BUTTON_SEC,
                        BG_BUTTON_SEC_HOVER,
                        TEXT_SECONDARY,
                        Some(BORDER_SUBTLE),
                        Vec2::new(78.0, 26.0),
                        self.daemon_online,
                    );
                    if refresh_btn.clicked() {
                        *do_refresh = true;
                    }

                    ui.checkbox(auto_scroll, "Auto-scroll");
                });
            };

            if ui.available_width() >= 680.0 {
                crate::theme::split_row_centered(
                    ui,
                    28.0,
                    |ui| render_severity(ui, &mut clicked_level),
                    |ui| {
                        render_actions(
                            ui,
                            &mut self.log_auto_scroll,
                            &mut do_copy,
                            &mut do_refresh,
                        )
                    },
                );
            } else {
                render_severity(ui, &mut clicked_level);
                ui.add_space(6.0);
                render_actions(
                    ui,
                    &mut self.log_auto_scroll,
                    &mut do_copy,
                    &mut do_refresh,
                );
            }

            if let Some(lvl) = clicked_level {
                self.log_filter_level = lvl;
            }
            if do_refresh {
                let filter = if self.log_filter_level == "ALL" {
                    None
                } else {
                    Some(self.log_filter_level.clone())
                };
                let _ = self.cmd_tx.send(GuiCommand::FetchLogs(filter));
            }
            if do_copy {
                let mut text = String::new();
                for &idx in &filtered_indices {
                    let entry = &self.logs[idx];
                    text.push_str(&format!(
                        "[{}] {:<5} {}: {}\n",
                        entry.timestamp, entry.level, entry.target, entry.message
                    ));
                }
                ui.ctx().copy_text(text);
                self.notify(
                    format!("Copied {} log entries to clipboard", filtered_indices.len()),
                    false,
                );
            }

            ui.add_space(8.0);

            // Row 2: Full-width Search Filter Box + Visible Count
            ui.horizontal(|ui| {
                icon(ui, Icon::Search, 14.0, TEXT_MUTED);
                let has_search = !self.log_search_query.is_empty();
                let count_label = format!("Showing {} / {}", filtered_indices.len(), self.logs.len());
                let reserve_right = 115.0 + if has_search { 28.0 } else { 0.0 };
                let search_w = (ui.available_width() - reserve_right).max(140.0);

                ui.add(
                    egui::TextEdit::singleline(&mut self.log_search_query)
                        .hint_text(hint("Filter logs by message, target, or timestamp..."))
                        .margin(egui::vec2(8.0, 5.0))
                        .desired_width(search_w),
                );

                if has_search
                    && square_icon_button(
                        ui,
                        "logs_clear_search",
                        Icon::X,
                        24.0,
                        11.0,
                        BG_BUTTON_SEC,
                        BG_BUTTON_SEC_HOVER,
                        TEXT_SECONDARY,
                        Color32::WHITE,
                        Some(BORDER_SUBTLE),
                    )
                    .on_hover_text("Clear search")
                    .clicked()
                {
                    self.log_search_query.clear();
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(count_label).color(TEXT_MUTED).size(11.0));
                });
            });
        });

        ui.add_space(8.0);

        // 2. Terminal Log Output Console — fills remaining height cleanly
        let remaining_h = (ui.available_height() - 4.0).max(200.0);

        code_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(remaining_h);
            ui.set_max_height(remaining_h);

            egui::ScrollArea::vertical()
                .id_salt("logs_console_scroll")
                .auto_shrink([false, false])
                .stick_to_bottom(self.log_auto_scroll)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());

                    if self.logs.is_empty() {
                        ui.add_space(48.0);
                        ui.vertical_centered(|ui| {
                            icon(ui, Icon::Terminal, 32.0, TEXT_MUTED);
                            ui.add_space(10.0);
                            if self.daemon_online {
                                ui.label(
                                    RichText::new("No Log Messages Recorded")
                                        .color(TEXT_PRIMARY)
                                        .strong()
                                        .size(14.0),
                                );
                                ui.label(
                                    RichText::new(
                                        "Daemon events will stream here automatically.",
                                    )
                                    .color(TEXT_MUTED)
                                    .size(11.5),
                                );
                            } else {
                                ui.label(
                                    RichText::new("Daemon Offline")
                                        .color(STATUS_DISCONNECTED)
                                        .strong()
                                        .size(14.0),
                                );
                                ui.label(
                                    RichText::new(
                                        "Start wiretabled to view real-time daemon logs.",
                                    )
                                    .color(TEXT_MUTED)
                                    .size(11.5),
                                );
                            }
                        });
                        return;
                    }

                    if filtered_indices.is_empty() {
                        ui.add_space(48.0);
                        ui.vertical_centered(|ui| {
                            icon(ui, Icon::Search, 28.0, TEXT_MUTED);
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("No Logs Match Active Filters")
                                    .color(TEXT_PRIMARY)
                                    .strong()
                                    .size(14.0),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "Severity: {} • Query: '{}'",
                                    self.log_filter_level,
                                    if self.log_search_query.is_empty() {
                                        "—"
                                    } else {
                                        &self.log_search_query
                                    }
                                ))
                                .color(TEXT_MUTED)
                                .size(11.5),
                            );
                            ui.add_space(10.0);
                            if icon_text_button(
                                ui,
                                "logs_reset_filters",
                                Icon::X,
                                "Reset Filters",
                                BG_BUTTON_SEC,
                                BG_BUTTON_SEC_HOVER,
                                TEXT_PRIMARY,
                                Some(BORDER_SUBTLE),
                                Vec2::new(112.0, 28.0),
                                true,
                            )
                            .clicked()
                            {
                                self.log_filter_level = "ALL".to_string();
                                self.log_search_query.clear();
                            }
                        });
                        return;
                    }

                    for &idx in &filtered_indices {
                        let entry = &self.logs[idx];
                        let entry_lvl = entry.level.to_uppercase();

                        let (lvl_color, lvl_bg) = match entry_lvl.as_str() {
                            "ERROR" => (STATUS_DISCONNECTED, Color32::from_rgb(48, 20, 24)),
                            "WARN" => (STATUS_WARNING, Color32::from_rgb(46, 33, 14)),
                            "INFO" => (ACCENT_CYAN, Color32::from_rgb(16, 40, 52)),
                            "DEBUG" | "TRACE" => (
                                Color32::from_rgb(150, 160, 185),
                                Color32::from_rgb(24, 30, 42),
                            ),
                            _ => (TEXT_SECONDARY, Color32::from_rgb(24, 30, 42)),
                        };

                        let mut job = egui::text::LayoutJob::default();
                        job.append(
                            &format!("{} ", entry.timestamp),
                            0.0,
                            egui::TextFormat {
                                font_id: egui::FontId::monospace(11.0),
                                color: TEXT_MUTED,
                                ..Default::default()
                            },
                        );
                        job.append(
                            &format!(" {:<5} ", entry_lvl),
                            0.0,
                            egui::TextFormat {
                                font_id: egui::FontId::monospace(10.5),
                                color: lvl_color,
                                background: lvl_bg,
                                ..Default::default()
                            },
                        );
                        job.append(
                            " ",
                            0.0,
                            egui::TextFormat {
                                font_id: egui::FontId::monospace(11.0),
                                color: TEXT_PRIMARY,
                                ..Default::default()
                            },
                        );
                        job.append(
                            &format!("{}: ", entry.target),
                            0.0,
                            egui::TextFormat {
                                font_id: egui::FontId::monospace(11.0),
                                color: Color32::from_rgb(140, 168, 214),
                                ..Default::default()
                            },
                        );
                        job.append(
                            &entry.message,
                            0.0,
                            egui::TextFormat {
                                font_id: egui::FontId::monospace(11.5),
                                color: TEXT_PRIMARY,
                                ..Default::default()
                            },
                        );

                        ui.add(egui::Label::new(job).wrap().selectable(true));
                        ui.add_space(3.0);
                    }
                });
        });
    }
}
