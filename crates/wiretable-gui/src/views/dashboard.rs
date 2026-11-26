use std::time::Duration;

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};
use wiretable_ipc::TunnelMode;

use crate::app::WireTableApp;
use crate::icons::{icon, Icon};
use crate::system::{format_bytes, format_duration, format_handshake_time, format_rate};
use crate::theme::{
    card_frame, icon_text_button, render_glowing_status_dot, render_icon_pill,
    render_mode_badge, render_pill, render_status_pill, render_sub_tab, render_traffic_sparkline,
    section_header, square_icon_button, stat_card, ACCENT_CYAN, ACCENT_PRIMARY,
    ACCENT_PRIMARY_HOVER, BG_BUTTON_SEC, BG_CARD, BORDER_SUBTLE, STATUS_CONNECTED,
    STATUS_CONNECTED_BG, STATUS_CONNECTED_HOVER, STATUS_DISCONNECTED, STATUS_DISCONNECTED_BG,
    STATUS_DISCONNECTED_BORDER, STATUS_DISCONNECTED_HOVER, STATUS_INFO_BG, STATUS_INFO_BORDER,
    STATUS_WARNING, STATUS_WARNING_BG, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::types::{ConfigSubTab, Tab};

impl WireTableApp {
    pub fn render_dashboard(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);

        let selected_p = match self.selected_profile().cloned() {
            Some(p) => p,
            None => {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.add_space(28.0);
                        icon(ui, Icon::Shield, 38.0, TEXT_MUTED);
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("No WireGuard Profile Selected")
                                .color(TEXT_PRIMARY)
                                .strong()
                                .size(16.0),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                "Import a .conf file from the sidebar to configure and activate split-tunneling.",
                            )
                            .color(TEXT_MUTED)
                            .size(12.0),
                        );
                        ui.add_space(28.0);
                    });
                });
                return;
            }
        };

        let active_name = self
            .status
            .active_profile
            .as_ref()
            .map(|a| a.name.clone());
        let is_selected_connected = self.status.is_connected
            && self
                .status
                .active_profile
                .as_ref()
                .map(|a| a.id == selected_p.id)
                .unwrap_or(false);
        let another_profile_connected = self.status.is_connected && !is_selected_connected;

        // Cached parsed config (zero per-frame disk I/O)
        let parsed_conf = self.parsed_config_for(&selected_p);

        // 1. HERO CONNECTION STATUS CARD
        let hero_border = if is_selected_connected {
            Stroke::new(1.5, STATUS_CONNECTED)
        } else {
            Stroke::new(1.0, BORDER_SUBTLE)
        };

        let hero_bg = if is_selected_connected {
            Color32::from_rgb(15, 30, 35)
        } else {
            BG_CARD
        };

        let hero_frame = egui::Frame::new()
            .fill(hero_bg)
            .stroke(hero_border)
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(16));

        hero_frame.show(ui, |ui| {
            ui.set_width(ui.available_width());
            let iface_clone = self.status.interface.clone();
            let connected_since = self.connected_since;
            let active_pids = self.status.active_processes_count;
            let daemon_online = self.daemon_online;
            let action_in_flight = self.action_in_flight;
            let mut hero_disconnect = false;
            let mut hero_connect = false;
            let mut hero_delete = false;

            crate::theme::split_row(
                ui,
                |ui| {
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(selected_p.name.to_uppercase())
                                    .color(Color32::WHITE)
                                    .strong()
                                    .size(19.0),
                            );
                            render_mode_badge(ui, selected_p.mode);

                            if is_selected_connected {
                                render_status_pill(
                                    ui,
                                    "ACTIVE TUNNEL",
                                    STATUS_CONNECTED,
                                    STATUS_CONNECTED_BG,
                                    STATUS_CONNECTED,
                                );
                            }
                        });

                        ui.add_space(6.0);

                        ui.horizontal_wrapped(|ui| {
                            if is_selected_connected {
                                render_glowing_status_dot(ui, STATUS_CONNECTED, true);
                                ui.label(
                                    RichText::new("CONNECTED")
                                        .color(STATUS_CONNECTED)
                                        .strong()
                                        .size(14.5),
                                );
                                if let Some(iface) = &iface_clone {
                                    render_pill(
                                        ui,
                                        &format!("iface: {}", iface),
                                        Color32::from_rgb(18, 38, 48),
                                        ACCENT_CYAN,
                                    );
                                }
                                if let Some(since) = connected_since {
                                    render_icon_pill(
                                        ui,
                                        Icon::Clock,
                                        &format_duration(since.elapsed()),
                                        BG_BUTTON_SEC,
                                        TEXT_SECONDARY,
                                    );
                                }
                                render_icon_pill(
                                    ui,
                                    Icon::Activity,
                                    &format!("{} PIDs", active_pids),
                                    BG_BUTTON_SEC,
                                    TEXT_PRIMARY,
                                );
                            } else {
                                render_glowing_status_dot(ui, STATUS_DISCONNECTED, false);
                                ui.label(
                                    RichText::new("DISCONNECTED")
                                        .color(STATUS_DISCONNECTED)
                                        .strong()
                                        .size(14.5),
                                );
                            }
                        });
                    });
                },
                |ui| {
                    let del_btn = square_icon_button(
                        ui,
                        "hero_delete_profile",
                        Icon::Trash,
                        36.0,
                        14.0,
                        STATUS_DISCONNECTED_BG,
                        Color32::from_rgb(72, 26, 32),
                        STATUS_DISCONNECTED,
                        Color32::WHITE,
                        Some(STATUS_DISCONNECTED_BORDER),
                    )
                    .on_hover_text("Delete profile");
                    if del_btn.clicked() {
                        hero_delete = true;
                    }

                    let empty_whitelist =
                        selected_p.mode == TunnelMode::Exclusive && selected_p.rules.is_empty();
                    let can_act = daemon_online && !action_in_flight;
                    if is_selected_connected {
                        let label = if action_in_flight {
                            "Disconnecting..."
                        } else {
                            "DISCONNECT"
                        };
                        let btn = icon_text_button(
                            ui,
                            "hero_disconnect",
                            Icon::Stop,
                            label,
                            STATUS_DISCONNECTED,
                            STATUS_DISCONNECTED_HOVER,
                            Color32::WHITE,
                            None,
                            Vec2::new(136.0, 36.0),
                            can_act,
                        );
                        if btn.clicked() {
                            hero_disconnect = true;
                        }
                    } else {
                        let label = if action_in_flight {
                            "Connecting..."
                        } else {
                            "CONNECT"
                        };
                        let disabled_hint = if !daemon_online {
                            "Start the WireTable root daemon to connect"
                        } else if empty_whitelist {
                            "Add at least one app, folder, or IP rule in Whitelist mode before connecting"
                        } else {
                            "Connection action in progress"
                        };
                        let btn = icon_text_button(
                            ui,
                            "hero_connect",
                            Icon::Play,
                            label,
                            STATUS_CONNECTED,
                            STATUS_CONNECTED_HOVER,
                            Color32::WHITE,
                            None,
                            Vec2::new(136.0, 36.0),
                            can_act && !empty_whitelist,
                        )
                        .on_disabled_hover_text(disabled_hint);
                        if btn.clicked() {
                            hero_connect = true;
                        }
                    }
                },
            );

            if hero_delete {
                self.profile_to_delete = Some((selected_p.id.clone(), selected_p.name.clone()));
            } else if hero_disconnect {
                self.request_disconnect();
            } else if hero_connect {
                self.request_connect(Some(selected_p.id.clone()));
            }

            if !is_selected_connected
                && selected_p.mode == TunnelMode::Exclusive
                && selected_p.rules.is_empty()
            {
                ui.add_space(8.0);
                egui::Frame::new()
                    .fill(STATUS_INFO_BG)
                    .stroke(Stroke::new(1.0, STATUS_INFO_BORDER))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            icon(ui, Icon::Info, 13.0, ACCENT_PRIMARY_HOVER);
                            ui.label(
                                RichText::new(
                                    "Whitelist mode has no rules yet — add an app, folder, or IP range below before connecting.",
                                )
                                .color(TEXT_PRIMARY)
                                .size(11.5),
                            );
                        });
                    });
            }

            if another_profile_connected {
                ui.add_space(8.0);
                egui::Frame::new()
                    .fill(STATUS_INFO_BG)
                    .stroke(Stroke::new(1.0, STATUS_INFO_BORDER))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            icon(ui, Icon::Info, 13.0, ACCENT_PRIMARY_HOVER);
                            let other = active_name.as_deref().unwrap_or("another profile");
                            ui.label(
                                RichText::new(format!(
                                    "Tunnel '{}' is currently active. Connecting would switch to '{}'.",
                                    other, selected_p.name
                                ))
                                .color(TEXT_PRIMARY)
                                .size(11.5),
                            );
                        });
                    });
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);

            // Config path row with copy button & instant check feedback
            let path_copied = self
                .copied_feedback
                .as_ref()
                .map(|(v, ts)| {
                    v == &selected_p.config_path && ts.elapsed() < Duration::from_millis(1600)
                })
                .unwrap_or(false);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Config File:").color(TEXT_MUTED).size(11.0));
                ui.add(
                    egui::Label::new(
                        RichText::new(&selected_p.config_path)
                            .color(TEXT_SECONDARY)
                            .monospace()
                            .size(11.0),
                    )
                    .truncate()
                    .selectable(true),
                );
                let (copy_icon, copy_fg) = if path_copied {
                    (Icon::Check, STATUS_CONNECTED)
                } else {
                    (Icon::Copy, TEXT_MUTED)
                };
                if square_icon_button(
                    ui,
                    "copy_config_path",
                    copy_icon,
                    20.0,
                    11.5,
                    Color32::TRANSPARENT,
                    BG_BUTTON_SEC,
                    copy_fg,
                    Color32::WHITE,
                    None,
                )
                .on_hover_text(if path_copied {
                    "Copied!"
                } else {
                    "Copy config file path"
                })
                .clicked()
                {
                    ui.ctx().copy_text(selected_p.config_path.clone());
                    self.record_copy(
                        selected_p.config_path.clone(),
                        "Config path copied to clipboard",
                    );
                }
            });

            ui.add_space(10.0);

            // Routing & Config Editors picker row right under Config File
            ui.horizontal(|ui| {
                let total_rules = selected_p.rules.apps.len()
                    + selected_p.rules.folders.len()
                    + selected_p.rules.ip_cidrs.len();

                if render_sub_tab(
                    ui,
                    "dash_tab_routing",
                    false,
                    Icon::Split,
                    &format!("Routing Rules ({})", total_rules),
                    false,
                ) {
                    self.current_tab = Tab::ConfigSettings;
                }

                if render_sub_tab(
                    ui,
                    "dash_tab_editor",
                    self.config_sub_tab == ConfigSubTab::Editor,
                    Icon::Edit,
                    "Config Editor",
                    self.config_dirty && self.config_sub_tab == ConfigSubTab::Editor,
                ) {
                    self.config_sub_tab = if self.config_sub_tab == ConfigSubTab::Editor {
                        ConfigSubTab::RoutingRules
                    } else {
                        ConfigSubTab::Editor
                    };
                }

                if render_sub_tab(
                    ui,
                    "dash_tab_raw",
                    self.config_sub_tab == ConfigSubTab::RawEditor,
                    Icon::Code,
                    "Raw Editor (.conf)",
                    self.config_dirty && self.config_sub_tab == ConfigSubTab::RawEditor,
                ) {
                    self.config_sub_tab = if self.config_sub_tab == ConfigSubTab::RawEditor {
                        ConfigSubTab::RoutingRules
                    } else {
                        ConfigSubTab::RawEditor
                    };
                }

                if self.config_dirty {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        render_pill(ui, "Unsaved changes", STATUS_WARNING_BG, STATUS_WARNING);
                    });
                }
            });
        });

        match self.config_sub_tab {
            ConfigSubTab::Editor => {
                ui.add_space(12.0);
                self.render_config_editor(ui, &selected_p);
            }
            ConfigSubTab::RawEditor => {
                ui.add_space(12.0);
                self.render_raw_editor(ui, &selected_p);
            }
            ConfigSubTab::RoutingRules => {}
        }

        ui.add_space(12.0);

        // 2. NETWORK METRICS GRID (Even Sized 2x2 Tiles)
        section_header(ui, Icon::Globe, ACCENT_PRIMARY, "TUNNEL NETWORK METRICS");
        ui.add_space(6.0);

        let vpn_ip = if is_selected_connected && self.status.vpn_ip.is_some() {
            self.status.vpn_ip.clone()
        } else {
            parsed_conf.as_ref().and_then(|c| c.address.clone())
        };

        let endpoint = if is_selected_connected && self.status.endpoint.is_some() {
            self.status.endpoint.clone()
        } else {
            parsed_conf.as_ref().and_then(|c| c.endpoint.clone())
        };

        let mut ipv4_addr: Option<String> = None;
        let mut ipv6_addr: Option<String> = None;
        if let Some(ip_str) = vpn_ip.as_deref() {
            for part in ip_str.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                if part.contains(':') {
                    if ipv6_addr.is_none() {
                        ipv6_addr = Some(part.to_string());
                    }
                } else if ipv4_addr.is_none() {
                    ipv4_addr = Some(part.to_string());
                }
            }
        }

        let handshake_str = if is_selected_connected {
            format_handshake_time(self.status.last_handshake)
        } else {
            "—".to_string()
        };

        let handshake_color = if is_selected_connected && self.status.last_handshake.is_some() {
            Some(STATUS_CONNECTED)
        } else {
            None
        };

        let mut copy_trigger: Option<String> = None;

        ui.columns(2, |cols| {
            let ep_str = endpoint.as_deref().unwrap_or("—");
            if let Some(copied) = stat_card(
                &mut cols[0],
                "metric_endpoint",
                Icon::Globe,
                "Peer Endpoint",
                ep_str,
                "Remote WireGuard Gateway",
                if endpoint.is_some() { Some(ep_str) } else { None },
                None,
                &self.copied_feedback,
            ) {
                copy_trigger = Some(copied);
            }

            if let Some(copied) = stat_card(
                &mut cols[1],
                "metric_handshake",
                Icon::Clock,
                "Last Handshake",
                &handshake_str,
                "Tunnel Keepalive Activity",
                None,
                handshake_color,
                &self.copied_feedback,
            ) {
                copy_trigger = Some(copied);
            }
        });

        ui.add_space(6.0);

        ui.columns(2, |cols| {
            let v4_str = ipv4_addr.as_deref().unwrap_or("—");
            if let Some(copied) = stat_card(
                &mut cols[0],
                "metric_ipv4",
                Icon::Lock,
                "Assigned IPv4",
                v4_str,
                "Internal VPN IPv4 Address",
                if ipv4_addr.is_some() { Some(v4_str) } else { None },
                None,
                &self.copied_feedback,
            ) {
                copy_trigger = Some(copied);
            }

            let v6_str = ipv6_addr.as_deref().unwrap_or("—");
            if let Some(copied) = stat_card(
                &mut cols[1],
                "metric_ipv6",
                Icon::ShieldCheck,
                "Assigned IPv6",
                v6_str,
                "Internal VPN IPv6 Address",
                if ipv6_addr.is_some() { Some(v6_str) } else { None },
                None,
                &self.copied_feedback,
            ) {
                copy_trigger = Some(copied);
            }
        });

        if let Some(copied) = copy_trigger {
            self.record_copy(
                copied.clone(),
                format!("Copied '{}' to clipboard", copied),
            );
        }

        ui.add_space(10.0);

        // 3. LIVE DATA TRANSFER & REAL-TIME SPARKLINE (when connected)
        if is_selected_connected {
            let latest = self.traffic_history.back().copied().unwrap_or_default();
            let total_bytes = self.status.rx_bytes.saturating_add(self.status.tx_bytes);

            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    section_header(ui, Icon::Activity, ACCENT_CYAN, "LIVE DATA TRANSFER");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        render_pill(
                            ui,
                            &format!("Total: {}", format_bytes(total_bytes)),
                            BG_BUTTON_SEC,
                            TEXT_PRIMARY,
                        );
                    });
                });

                ui.add_space(8.0);

                ui.columns(2, |cols| {
                    cols[0].horizontal_wrapped(|ui| {
                        render_icon_pill(
                            ui,
                            Icon::ArrowDown,
                            "Received",
                            Color32::from_rgb(14, 38, 48),
                            ACCENT_CYAN,
                        );
                        ui.label(
                            RichText::new(format_bytes(self.status.rx_bytes))
                                .color(Color32::WHITE)
                                .strong()
                                .size(14.0),
                        );
                        ui.label(
                            RichText::new(format!("({})", format_rate(latest.rx_rate)))
                                .color(ACCENT_CYAN)
                                .size(11.5),
                        );
                    });

                    cols[1].horizontal_wrapped(|ui| {
                        render_icon_pill(
                            ui,
                            Icon::ArrowUp,
                            "Sent",
                            Color32::from_rgb(18, 34, 54),
                            ACCENT_PRIMARY_HOVER,
                        );
                        ui.label(
                            RichText::new(format_bytes(self.status.tx_bytes))
                                .color(Color32::WHITE)
                                .strong()
                                .size(14.0),
                        );
                        ui.label(
                            RichText::new(format!("({})", format_rate(latest.tx_rate)))
                                .color(ACCENT_PRIMARY_HOVER)
                                .size(11.5),
                        );
                    });
                });

                ui.add_space(8.0);
                render_traffic_sparkline(ui, &self.traffic_history, 54.0);
            });
            ui.add_space(10.0);
        }

        // 4. PROFILE DNS & ALLOWED IPS (always visible when configured)
        if let Some(conf) = &parsed_conf {
            if conf.dns.is_some() || !conf.allowed_ips.is_empty() {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        if let Some(dns) = &conf.dns {
                            ui.label(RichText::new("DNS:").color(TEXT_MUTED).size(11.5).strong());
                            render_pill(ui, dns, BG_BUTTON_SEC, TEXT_PRIMARY);
                            ui.add_space(10.0);
                        }
                        if !conf.allowed_ips.is_empty() {
                            ui.label(
                                RichText::new("Allowed IPs:")
                                    .color(TEXT_MUTED)
                                    .size(11.5)
                                    .strong(),
                            );
                            render_pill(
                                ui,
                                &conf.allowed_ips.join(", "),
                                BG_BUTTON_SEC,
                                TEXT_PRIMARY,
                            );
                        }
                    });
                });
            }
        }
    }
}
