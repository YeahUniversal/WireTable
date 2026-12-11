use eframe::egui::{self, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke, Vec2};
use wiretable_ipc::TunnelMode;

use crate::app::WireTableApp;
use crate::icons::{icon, paint_icon, Icon};
use crate::theme::{
    hint, icon_text_button, render_glowing_status_dot, square_icon_button, subtle_frame,
    ACCENT_CYAN, ACCENT_PRIMARY, ACCENT_PRIMARY_HOVER, ACCENT_PURPLE, BG_BUTTON_SEC, BG_CARD,
    BG_CARD_HOVER, BG_CARD_SELECTED, BG_SIDEBAR, BORDER_ACTIVE, BORDER_HOVER, BORDER_SUBTLE,
    STATUS_CONNECTED, STATUS_CONNECTED_BG, STATUS_DISCONNECTED, STATUS_DISCONNECTED_BG, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::types::GuiCommand;

fn render_compact_rule_badge(ui: &mut egui::Ui, mode: TunnelMode, rule_count: usize) {
    let (kind, bg, fg) = match mode {
        TunnelMode::Exclusive => (
            Icon::Target,
            Color32::from_rgb(14, 38, 56),
            ACCENT_CYAN,
        ),
        TunnelMode::Inclusive => (
            Icon::Shield,
            Color32::from_rgb(40, 24, 58),
            ACCENT_PURPLE,
        ),
    };

    let frame = egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(5, 2));
    frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 3.0;
            icon(ui, kind, 10.5, fg);
            ui.label(
                RichText::new(format!("{}", rule_count))
                    .color(fg)
                    .size(10.0)
                    .strong(),
            );
        });
    });
}

fn context_menu_item(
    ui: &mut egui::Ui,
    kind: Icon,
    label: &str,
    fg: Color32,
    hover_bg: Color32,
    enabled: bool,
) -> egui::Response {
    let eff_fg = if enabled { fg } else { TEXT_MUTED };
    let desired = Vec2::new(132.0, 26.0);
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
        if enabled && response.hovered() {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(5), hover_bg);
        }

        let icon_size = 12.5;
        let icon_rect = Rect::from_center_size(
            Pos2::new(rect.left() + 14.0, rect.center().y),
            Vec2::splat(icon_size),
        );
        paint_icon(ui.painter(), icon_rect, kind, eff_fg);

        let galley = ui.painter().layout_no_wrap(
            label.to_string(),
            egui::FontId::proportional(12.0),
            eff_fg,
        );
        let text_pos = Pos2::new(rect.left() + 28.0, rect.center().y - galley.size().y * 0.5);
        ui.painter().galley(text_pos, galley, eff_fg);
    }

    response
}

impl WireTableApp {
    pub fn render_sidebar(&mut self, ctx: &egui::Context) {
        let frame = egui::Frame::new()
            .fill(BG_SIDEBAR)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .inner_margin(Margin::symmetric(8, 10));

        egui::SidePanel::left("profiles_sidebar")
            .frame(frame)
            .resizable(false)
            .show_separator_line(false)
            .exact_width(190.0)
            .show(ctx, |ui| {
                let inner_w = ui.available_width();
                ui.set_max_width(inner_w);

                // 1. Primary Action: Import WireGuard / AmneziaWG Config Button + vpn:// Link Button
                let import_btn = icon_text_button(
                    ui,
                    "sidebar_import",
                    Icon::Plus,
                    "Import Config",
                    ACCENT_PRIMARY,
                    ACCENT_PRIMARY_HOVER,
                    Color32::WHITE,
                    None,
                    Vec2::new(inner_w, 30.0),
                    true,
                );

                if import_btn.clicked() {
                    if let Some(file) = rfd::FileDialog::new()
                        .add_filter("WireGuard / AmneziaWG Config", &["conf", "awg"])
                        .pick_file()
                    {
                        let path_str = file.to_string_lossy().to_string();
                        let _ = self.cmd_tx.send(GuiCommand::ImportProfile(
                            path_str,
                            Some(TunnelMode::Exclusive),
                        ));
                    }
                }

                ui.add_space(5.0);

                if icon_text_button(
                    ui,
                    "sidebar_import_clipboard",
                    Icon::Copy,
                    "Import from Clipboard",
                    BG_BUTTON_SEC,
                    BG_CARD_HOVER,
                    TEXT_PRIMARY,
                    Some(BORDER_SUBTLE),
                    Vec2::new(inner_w, 27.0),
                    true,
                )
                .on_hover_text(
                    "Import raw WireGuard / AmneziaWG config text or vpn:// link straight from clipboard",
                )
                .clicked()
                {
                    self.trigger_import_from_clipboard(ctx);
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);

                // 2. Section Header with count badge
                let total_profiles = self.status.available_profiles.len();
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("PROFILES")
                            .color(TEXT_MUTED)
                            .size(10.0)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let badge_frame = egui::Frame::new()
                            .fill(BG_BUTTON_SEC)
                            .corner_radius(CornerRadius::same(9))
                            .inner_margin(Margin::symmetric(6, 1));
                        badge_frame.show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("{}", total_profiles))
                                    .color(TEXT_SECONDARY)
                                    .size(10.0)
                                    .strong(),
                            );
                        });
                    });
                });

                // Optional quick filter when user has more than 3 profiles
                if total_profiles > 3 {
                    ui.add_space(5.0);
                    ui.horizontal(|ui| {
                        icon(ui, Icon::Search, 12.0, TEXT_MUTED);
                        let clear_w = if self.sidebar_search.is_empty() {
                            0.0
                        } else {
                            18.0 + ui.spacing().item_spacing.x
                        };
                        let text_margin = Margin::symmetric(5, 2);
                        let w = (ui.available_width() - clear_w - text_margin.sum().x).max(40.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.sidebar_search)
                                .hint_text(hint("Filter..."))
                                .margin(text_margin)
                                .desired_width(w),
                        );
                        if !self.sidebar_search.is_empty()
                            && square_icon_button(
                                ui,
                                "clear_sidebar_search",
                                Icon::X,
                                18.0,
                                9.5,
                                BG_BUTTON_SEC,
                                BG_CARD_HOVER,
                                TEXT_SECONDARY,
                                Color32::WHITE,
                                None,
                            )
                            .clicked()
                        {
                            self.sidebar_search.clear();
                        }
                    });
                }

                ui.add_space(6.0);

                // Reserve space at bottom for subtle footer
                let list_max_height = (ui.available_height() - 30.0).max(80.0);

                // 3. Profiles List
                egui::ScrollArea::vertical()
                    .id_salt("sidebar_profiles_scroll")
                    .max_width(inner_w)
                    .max_height(list_max_height)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if self.status.available_profiles.is_empty() {
                            ui.add_space(8.0);
                            subtle_frame().show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.vertical_centered(|ui| {
                                    ui.add_space(10.0);
                                    icon(ui, Icon::Folder, 22.0, TEXT_MUTED);
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new("No Profiles")
                                            .color(TEXT_PRIMARY)
                                            .strong()
                                            .size(12.0),
                                    );
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new("Import a .conf file above.")
                                            .color(TEXT_MUTED)
                                            .size(10.5),
                                    );
                                    ui.add_space(10.0);
                                });
                            });
                            return;
                        }

                        let connected_id = self
                            .status
                            .active_profile
                            .as_ref()
                            .map(|p| p.id.clone());
                        let filter_q = self.sidebar_search.trim().to_lowercase();
                        let profiles = self.status.available_profiles.clone();
                        let mut matched_any = false;

                        for p in &profiles {
                            if !filter_q.is_empty()
                                && !p.name.to_lowercase().contains(&filter_q)
                                && !p.id.to_lowercase().contains(&filter_q)
                            {
                                continue;
                            }
                            matched_any = true;

                            let is_active_connection = self.status.is_connected
                                && connected_id.as_deref() == Some(p.id.as_str());
                            let is_selected_in_ui =
                                self.selected_profile_id.as_deref() == Some(p.id.as_str());

                            let base_bg = if is_selected_in_ui {
                                BG_CARD_SELECTED
                            } else {
                                BG_CARD
                            };

                            let base_border = if is_selected_in_ui {
                                Stroke::new(1.5, BORDER_ACTIVE)
                            } else if is_active_connection {
                                Stroke::new(1.0, STATUS_CONNECTED)
                            } else {
                                Stroke::new(1.0, BORDER_SUBTLE)
                            };

                            let rule_count = p.rules.apps.len()
                                + p.rules.folders.len()
                                + p.rules.ip_cidrs.len();

                            let mut prepared = egui::Frame::new()
                                .fill(base_bg)
                                .stroke(base_border)
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin {
                                    left: 9,
                                    right: 7,
                                    top: 6,
                                    bottom: 6,
                                })
                                .begin(ui);

                            let card_inner_w = (inner_w - 16.0).max(90.0);
                            prepared.content_ui.set_width(card_inner_w);
                            prepared.content_ui.set_max_width(card_inner_w);

                            let is_renaming = self
                                .profile_to_rename
                                .as_ref()
                                .is_some_and(|(id, _)| id == &p.id);
                            let mut rename_commit: Option<String> = None;
                            let mut rename_cancel = false;

                            crate::theme::split_row_centered(
                                &mut prepared.content_ui,
                                20.0,
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    if is_active_connection {
                                        render_glowing_status_dot(ui, STATUS_CONNECTED, true);
                                    }
                                    if is_renaming {
                                        if let Some((_, buf)) = &mut self.profile_to_rename {
                                            let edit_w = (ui.available_width() - 8.0).max(40.0);
                                            let resp = ui.add(
                                                egui::TextEdit::singleline(buf)
                                                    .id_salt(("sidebar_rename_input", &p.id))
                                                    .font(egui::FontId::proportional(12.5))
                                                    .desired_width(edit_w)
                                                    .margin(Margin::symmetric(4, 2)),
                                            );
                                            if self.rename_just_started {
                                                resp.request_focus();
                                                self.rename_just_started = false;
                                            } else if ui.input(|i| i.key_pressed(egui::Key::Escape))
                                            {
                                                rename_cancel = true;
                                            } else if resp.lost_focus() {
                                                rename_commit = Some(buf.clone());
                                            }
                                        }
                                    } else {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&p.name)
                                                    .color(if is_selected_in_ui {
                                                        Color32::WHITE
                                                    } else {
                                                        TEXT_PRIMARY
                                                    })
                                                    .strong()
                                                    .size(12.5),
                                            )
                                            .truncate(),
                                        );
                                    }
                                },
                                |ui| {
                                    render_compact_rule_badge(ui, p.mode, rule_count);
                                },
                            );

                            if rename_cancel {
                                self.profile_to_rename = None;
                            } else if let Some(new_name) = rename_commit {
                                let trimmed = new_name.trim();
                                if !trimmed.is_empty() && trimmed != p.name {
                                    let _ = self.cmd_tx.send(GuiCommand::RenameProfile(
                                        p.id.clone(),
                                        trimmed.to_string(),
                                    ));
                                }
                                self.profile_to_rename = None;
                            }

                            let approx_rect = prepared
                                .content_ui
                                .min_rect()
                                .expand2(Vec2::new(8.0, 6.0));
                            let card_hovered = ui.rect_contains_pointer(approx_rect);
                            if card_hovered && !is_selected_in_ui {
                                prepared.frame.fill = BG_CARD_HOVER;
                                prepared.frame.stroke = Stroke::new(1.0, BORDER_HOVER);
                            }

                            let card_resp = prepared.end(ui);

                            // Crisp left accent bar on selected or active card
                            if is_selected_in_ui || is_active_connection {
                                let bar_color = if is_active_connection {
                                    STATUS_CONNECTED
                                } else {
                                    ACCENT_PRIMARY
                                };
                                let r = card_resp.rect;
                                let bar = Rect::from_min_max(
                                    Pos2::new(r.left() + 1.0, r.top() + 5.0),
                                    Pos2::new(r.left() + 3.5, r.bottom() - 5.0),
                                );
                                ui.painter()
                                    .rect_filled(bar, CornerRadius::same(2), bar_color);
                            }

                            let mode_label = match p.mode {
                                TunnelMode::Exclusive if p.rules.is_empty() => {
                                    "Whitelist (0 rules — Full System VPN)".to_string()
                                }
                                TunnelMode::Exclusive => format!(
                                    "Whitelist ({} {})",
                                    rule_count,
                                    if rule_count == 1 { "rule" } else { "rules" }
                                ),
                                TunnelMode::Inclusive => format!(
                                    "Blacklist ({} {})",
                                    rule_count,
                                    if rule_count == 1 { "rule" } else { "rules" }
                                ),
                            };

                            if !is_renaming {
                                let card_id = ui.make_persistent_id(("profile_card", &p.id));
                                let card_interact = ui
                                    .interact(card_resp.rect, card_id, egui::Sense::click())
                                    .on_hover_text(format!(
                                        "{} • {}\n{}\nClick to select • Right-click for menu",
                                        p.name, mode_label, p.config_path
                                    ));

                                if card_interact.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }

                                // Right-click context menu: Connect/Disconnect, Rename, Duplicate, Delete Profile
                                let daemon_online = self.daemon_online;
                                let action_in_flight = self.action_in_flight;
                                let mut ctx_connect = false;
                                let mut ctx_disconnect = false;
                                let mut ctx_rename = false;
                                let mut ctx_duplicate = false;
                                let mut ctx_delete = false;

                                card_interact.context_menu(|ui| {
                                    ui.set_width(132.0);
                                    ui.spacing_mut().item_spacing.y = 2.0;

                                    let can_act = daemon_online && !action_in_flight;
                                    if is_active_connection {
                                        if context_menu_item(
                                            ui,
                                            Icon::Stop,
                                            "Disconnect",
                                            STATUS_DISCONNECTED,
                                            STATUS_DISCONNECTED_BG,
                                            can_act,
                                        )
                                        .clicked()
                                        {
                                            ctx_disconnect = true;
                                            ui.close_menu();
                                        }
                                    } else if context_menu_item(
                                        ui,
                                        Icon::Play,
                                        "Connect",
                                        STATUS_CONNECTED,
                                        STATUS_CONNECTED_BG,
                                        can_act,
                                    )
                                    .clicked()
                                    {
                                        ctx_connect = true;
                                        ui.close_menu();
                                    }

                                    if context_menu_item(
                                        ui,
                                        Icon::Edit,
                                        "Rename",
                                        TEXT_PRIMARY,
                                        BG_CARD_HOVER,
                                        daemon_online,
                                    )
                                    .clicked()
                                    {
                                        ctx_rename = true;
                                        ui.close_menu();
                                    }

                                    if context_menu_item(
                                        ui,
                                        Icon::Copy,
                                        "Duplicate",
                                        TEXT_PRIMARY,
                                        BG_CARD_HOVER,
                                        daemon_online,
                                    )
                                    .clicked()
                                    {
                                        ctx_duplicate = true;
                                        ui.close_menu();
                                    }

                                    ui.separator();

                                    if context_menu_item(
                                        ui,
                                        Icon::Trash,
                                        "Delete Profile",
                                        STATUS_DISCONNECTED,
                                        STATUS_DISCONNECTED_BG,
                                        daemon_online,
                                    )
                                    .clicked()
                                    {
                                        ctx_delete = true;
                                        ui.close_menu();
                                    }
                                });

                                if ctx_disconnect {
                                    self.request_disconnect();
                                } else if ctx_connect {
                                    self.selected_profile_id = Some(p.id.clone());
                                    self.request_connect(Some(p.id.clone()));
                                } else if ctx_rename {
                                    self.profile_to_rename = Some((p.id.clone(), p.name.clone()));
                                    self.rename_just_started = true;
                                } else if ctx_duplicate {
                                    let _ = self
                                        .cmd_tx
                                        .send(GuiCommand::DuplicateProfile(p.id.clone()));
                                } else if ctx_delete {
                                    self.profile_to_delete = Some((p.id.clone(), p.name.clone()));
                                } else if card_interact.clicked() && !is_selected_in_ui {
                                    self.selected_profile_id = Some(p.id.clone());
                                    let _ = self
                                        .cmd_tx
                                        .send(GuiCommand::SelectProfile(p.id.clone()));
                                }
                            }

                            ui.add_space(4.0);
                        }

                        if !matched_any {
                            ui.add_space(10.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new("No matching profiles")
                                        .color(TEXT_MUTED)
                                        .size(11.0),
                                );
                            });
                        }
                    });

                // 4. Subtle Footer
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.set_max_width(inner_w);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                                .color(TEXT_MUTED)
                                .size(10.0),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let label = if self.daemon_online {
                                "IPC Ready"
                            } else {
                                "Offline"
                            };
                            let color = if self.daemon_online {
                                STATUS_CONNECTED
                            } else {
                                TEXT_MUTED
                            };
                            ui.label(RichText::new(label).color(color).size(10.0));
                        });
                    });
                    ui.separator();
                });
            });
    }
}
