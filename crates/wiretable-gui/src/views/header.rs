use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};

use crate::app::WireTableApp;
use crate::icons::{icon, Icon};
use crate::theme::{
    icon_text_button, render_nav_tab, render_status_pill, square_icon_button, ACCENT_PRIMARY,
    BG_BUTTON_SEC, BG_BUTTON_SEC_HOVER, BG_HEADER, BORDER_SUBTLE, STATUS_CONNECTED,
    STATUS_CONNECTED_BG, STATUS_CONNECTED_HOVER, STATUS_DISCONNECTED, STATUS_DISCONNECTED_BG,
    STATUS_DISCONNECTED_HOVER, TEXT_SECONDARY,
};
use crate::types::{GuiCommand, Tab};

impl WireTableApp {
    pub fn render_header(&mut self, ctx: &egui::Context) {
        let frame = egui::Frame::new()
            .fill(BG_HEADER)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .inner_margin(Margin::symmetric(14, 9));

        egui::TopBottomPanel::top("top_header")
            .frame(frame)
            .show(ctx, |ui| {
                let total_rules = self
                    .selected_profile()
                    .map(|p| {
                        p.rules.apps.len() + p.rules.folders.len() + p.rules.ip_cidrs.len()
                    })
                    .unwrap_or(0);
                let rules_badge = (total_rules > 0).then_some(total_rules);
                let settings_badge = (matches!(
                    self.update_state,
                    crate::updater::UpdateState::Available(_)
                        | crate::updater::UpdateState::UpdatedReadyToRestart { .. }
                ) || self.daemon_version_mismatch())
                .then_some(1);
                let selected_id = self.selected_profile().map(|p| p.id.clone());
                let daemon_online = self.daemon_online;
                let action_in_flight = self.action_in_flight;
                let is_connected = self.status.is_connected;
                let mut next_tab = self.current_tab;
                let mut do_disconnect = false;
                let mut do_connect = false;
                let mut do_refresh = false;

                const HEADER_H: f32 = 32.0;

                crate::theme::split_row_centered(
                    ui,
                    HEADER_H,
                    |ui| {
                        // 1. Left: Brand Shield Emblem & Name
                        let brand_icon_frame = egui::Frame::new()
                            .fill(Color32::from_rgb(12, 42, 66))
                            .stroke(Stroke::new(1.0, ACCENT_PRIMARY))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::same(5));

                        brand_icon_frame.show(ui, |ui| {
                            icon(ui, Icon::Zap, 14.0, ACCENT_PRIMARY);
                        });

                        ui.label(
                            RichText::new("WireTable")
                                .color(Color32::WHITE)
                                .strong()
                                .size(15.5),
                        );

                        ui.add_space(4.0);
                        ui.separator();
                        ui.add_space(2.0);

                        // 2. Navigation Tabs (centered on exact same axis)
                        let tabs_w = ui.available_width().max(60.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(tabs_w, HEADER_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                egui::ScrollArea::horizontal()
                                    .id_salt("header_tabs_scroll")
                                    .scroll_bar_visibility(
                                        egui::scroll_area::ScrollBarVisibility::AlwaysHidden,
                                    )
                                    .show(ui, |ui| {
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                ui.set_min_height(HEADER_H);
                                                if render_nav_tab(
                                                    ui,
                                                    "nav_dashboard",
                                                    next_tab == Tab::Dashboard,
                                                    Icon::Dashboard,
                                                    "Dashboard",
                                                    None,
                                                ) {
                                                    next_tab = Tab::Dashboard;
                                                }

                                                if render_nav_tab(
                                                    ui,
                                                    "nav_rules",
                                                    next_tab == Tab::ConfigSettings,
                                                    Icon::Split,
                                                    "Routing",
                                                    rules_badge,
                                                ) {
                                                    next_tab = Tab::ConfigSettings;
                                                }

                                                if render_nav_tab(
                                                    ui,
                                                    "nav_logs",
                                                    next_tab == Tab::Logs,
                                                    Icon::Terminal,
                                                    "Logs",
                                                    None,
                                                ) {
                                                    next_tab = Tab::Logs;
                                                }

                                                if render_nav_tab(
                                                    ui,
                                                    "nav_settings",
                                                    next_tab == Tab::Settings,
                                                    Icon::Settings,
                                                    "Settings",
                                                    settings_badge,
                                                ) {
                                                    next_tab = Tab::Settings;
                                                }
                                            },
                                        );
                                    });
                            },
                        );
                    },
                    |ui| {
                        // 3. Right: Action Controls (right-to-left, all centered on HEADER_H)
                        let refresh_btn = square_icon_button(
                            ui,
                            "header_refresh",
                            Icon::Refresh,
                            28.0,
                            14.0,
                            BG_BUTTON_SEC,
                            BG_BUTTON_SEC_HOVER,
                            TEXT_SECONDARY,
                            Color32::WHITE,
                            Some(BORDER_SUBTLE),
                        )
                        .on_hover_text("Refresh status (Ctrl+R)");
                        if refresh_btn.clicked() {
                            do_refresh = true;
                        }

                        let can_act = daemon_online && !action_in_flight;
                        if is_connected {
                            let label = if action_in_flight {
                                "Stopping..."
                            } else {
                                "Disconnect"
                            };
                            let btn = icon_text_button(
                                ui,
                                "header_disconnect",
                                Icon::Stop,
                                label,
                                STATUS_DISCONNECTED,
                                STATUS_DISCONNECTED_HOVER,
                                Color32::WHITE,
                                None,
                                Vec2::new(104.0, 28.0),
                                can_act,
                            );
                            if btn.clicked() {
                                do_disconnect = true;
                            }
                        } else {
                            let has_profile = selected_id.is_some();
                            let label = if action_in_flight {
                                "Connecting..."
                            } else {
                                "Connect"
                            };
                            let btn = icon_text_button(
                                ui,
                                "header_connect",
                                Icon::Play,
                                label,
                                STATUS_CONNECTED,
                                STATUS_CONNECTED_HOVER,
                                Color32::WHITE,
                                None,
                                Vec2::new(92.0, 28.0),
                                can_act && has_profile,
                            )
                            .on_disabled_hover_text(if !daemon_online {
                                "Start the WireTable root daemon first"
                            } else {
                                "Import a WireGuard profile to connect"
                            });
                            if btn.clicked() {
                                do_connect = true;
                            }
                        }

                        ui.separator();

                        if daemon_online {
                            render_status_pill(
                                ui,
                                "Online",
                                STATUS_CONNECTED,
                                STATUS_CONNECTED_BG,
                                STATUS_CONNECTED,
                            )
                            .on_hover_text("Connected to wiretabled root daemon");
                        } else {
                            render_status_pill(
                                ui,
                                "Offline",
                                STATUS_DISCONNECTED,
                                STATUS_DISCONNECTED_BG,
                                STATUS_DISCONNECTED,
                            )
                            .on_hover_text("wiretabled root daemon is not running");
                        }
                    },
                );

                self.current_tab = next_tab;
                if do_disconnect {
                    self.request_disconnect();
                } else if do_connect {
                    self.request_connect(selected_id);
                }
                if do_refresh {
                    let _ = self.cmd_tx.send(GuiCommand::RefreshStatus);
                }
            });
    }
}
