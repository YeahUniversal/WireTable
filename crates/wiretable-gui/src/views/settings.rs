use std::time::Duration;

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};

use crate::app::WireTableApp;
use crate::icons::Icon;
use crate::system::{
    check_systemd_service_async, disable_systemd_service, install_systemd_service,
    sync_daemon_binary_async,
};
use crate::theme::{
    card_frame, icon_text_button, render_pill, section_header, subtle_frame, ACCENT_CYAN,
    ACCENT_PRIMARY, ACCENT_PRIMARY_HOVER, BG_BUTTON_SEC, BG_BUTTON_SEC_HOVER, BG_CARD_SELECTED,
    BG_SUBTLE, BG_SUBTLE_HOVER, BORDER_ACTIVE, BORDER_HOVER, BORDER_SUBTLE, STATUS_CONNECTED,
    STATUS_CONNECTED_BG, STATUS_CONNECTED_HOVER, STATUS_DISCONNECTED, STATUS_DISCONNECTED_BG,
    STATUS_DISCONNECTED_BORDER, STATUS_WARNING, STATUS_WARNING_BG, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY,
};
use crate::types::GuiCommand;
use wiretable_ipc::TunnelBackend;
use crate::updater::{
    check_for_updates_async, open_gear_lever, open_url_in_browser, perform_one_click_update,
    restart_application, InstallFormat, UpdateState, GITHUB_REPO, RELEASES_HTML_URL,
};

impl WireTableApp {
    pub fn render_settings(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);

        // 1. Auto-Connect on Startup Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                section_header(ui, Icon::Zap, ACCENT_PRIMARY, "AUTO-CONNECT ON DAEMON START");
                if !self.daemon_online {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        render_pill(
                            ui,
                            "Requires Daemon",
                            STATUS_WARNING_BG,
                            STATUS_WARNING,
                        );
                    });
                }
            });
            ui.add_space(8.0);

            ui.add_enabled_ui(self.daemon_online, |ui| {
                let mut auto_conn = self.status.auto_connect;
                if ui
                    .checkbox(
                        &mut auto_conn,
                        RichText::new(
                            "Automatically bring up WireGuard tunnel when wiretabled launches",
                        )
                        .color(if self.daemon_online {
                            Color32::WHITE
                        } else {
                            TEXT_MUTED
                        })
                        .strong()
                        .size(13.0),
                    )
                    .clicked()
                {
                    let _ = self.cmd_tx.send(GuiCommand::SetAutoConnect(auto_conn));
                    self.status.auto_connect = auto_conn;
                }
            });

            ui.add_space(5.0);
            let active_name = self
                .status
                .active_profile
                .as_ref()
                .map(|p| p.name.as_str())
                .unwrap_or("latest profile");
            ui.label(
                RichText::new(format!(
                    "When enabled, the root daemon automatically activates the WireGuard interface using '{}' as soon as the service boots.",
                    active_name
                ))
                .color(TEXT_SECONDARY)
                .size(11.5),
            );
        });

        ui.add_space(10.0);

        // 1b. Hybrid Tunnel Data-Plane Backend Selector (Embedded Rust awgtun + System awg-quick/wg-quick)
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                section_header(
                    ui,
                    Icon::Shield,
                    ACCENT_PRIMARY,
                    "TUNNEL DATA-PLANE ENGINE (WIREGUARD & AMNEZIAWG)",
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !self.daemon_online {
                        render_pill(
                            ui,
                            "Requires Daemon",
                            STATUS_WARNING_BG,
                            STATUS_WARNING,
                        );
                    } else if let Some(drv) = &self.status.active_driver {
                        render_pill(
                            ui,
                            &format!("Active: {}", drv),
                            STATUS_CONNECTED_BG,
                            STATUS_CONNECTED,
                        );
                    }
                });
            });
            ui.add_space(8.0);

            ui.label(
                RichText::new(
                    "Choose how wiretabled brings up WireGuard and AmneziaWG (1.0 / 1.5 / 2.0 / 3.0 / 3.1) interfaces:",
                )
                .color(TEXT_SECONDARY)
                .size(11.5),
            );
            ui.add_space(8.0);

            let backends = [
                (
                    TunnelBackend::Auto,
                    "Auto (Hybrid)",
                    "Kernel wg-quick for standard WireGuard; built-in pure-Rust awgtun (or amneziawg.ko if loaded) for AmneziaWG.",
                ),
                (
                    TunnelBackend::Embedded,
                    "Embedded Rust (awgtun)",
                    "Always run the built-in multi-queue Rust TUN engine with zero external binaries required.",
                ),
                (
                    TunnelBackend::System,
                    "System CLI (awg-quick / wg-quick)",
                    "Always invoke host-installed awg-quick / awg (or wg-quick / wg) tools.",
                ),
            ];

            for (backend_val, title, desc) in backends {
                let is_active = self.status.tunnel_backend == backend_val;
                let mut prepared = egui::Frame::new()
                    .fill(if is_active {
                        BG_CARD_SELECTED
                    } else {
                        BG_SUBTLE
                    })
                    .stroke(if is_active {
                        Stroke::new(1.5, BORDER_ACTIVE)
                    } else {
                        Stroke::new(1.0, BORDER_SUBTLE)
                    })
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::symmetric(12, 8))
                    .begin(ui);

                prepared
                    .content_ui
                    .set_width((ui.available_width() - 24.0).max(100.0));
                crate::theme::split_row_centered(
                    &mut prepared.content_ui,
                    20.0,
                    |ui| {
                        ui.label(
                            RichText::new(title)
                                .color(if !self.daemon_online {
                                    TEXT_MUTED
                                } else if is_active {
                                    Color32::WHITE
                                } else {
                                    ACCENT_CYAN
                                })
                                .strong()
                                .size(12.5),
                        );
                    },
                    |ui| {
                        if is_active {
                            render_pill(ui, "SELECTED", STATUS_CONNECTED_BG, STATUS_CONNECTED);
                        }
                    },
                );
                prepared.content_ui.add_space(3.0);
                prepared.content_ui.add(
                    egui::Label::new(RichText::new(desc).color(TEXT_SECONDARY).size(11.0)).wrap(),
                );

                let approx = prepared.content_ui.min_rect().expand2(Vec2::new(12.0, 8.0));
                if self.daemon_online && ui.rect_contains_pointer(approx) && !is_active {
                    prepared.frame.fill = BG_SUBTLE_HOVER;
                    prepared.frame.stroke = Stroke::new(1.0, BORDER_HOVER);
                }
                let resp = prepared.end(ui);

                let sense = if self.daemon_online {
                    egui::Sense::click()
                } else {
                    egui::Sense::hover()
                };
                let interact = ui.interact(
                    resp.rect,
                    ui.make_persistent_id(("settings_backend", title)),
                    sense,
                );
                if self.daemon_online && interact.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if self.daemon_online && interact.clicked() && !is_active {
                    let _ = self.cmd_tx.send(GuiCommand::SetTunnelBackend(backend_val));
                    self.status.tunnel_backend = backend_val;
                }
                ui.add_space(5.0);
            }
        });

        ui.add_space(10.0);

        // 2. Daemon Logging Verbosity Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                section_header(ui, Icon::Terminal, ACCENT_PRIMARY, "DAEMON LOG VERBOSITY LEVEL");
                if !self.daemon_online {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        render_pill(
                            ui,
                            "Requires Daemon",
                            STATUS_WARNING_BG,
                            STATUS_WARNING,
                        );
                    });
                }
            });
            ui.add_space(8.0);

            ui.label(
                RichText::new(
                    "Select the minimum event severity level recorded and streamed by wiretabled:",
                )
                .color(TEXT_SECONDARY)
                .size(11.5),
            );
            ui.add_space(8.0);

            let levels = ["trace", "debug", "info", "warn", "error"];
            let current_lvl = if self.status.log_level.is_empty() {
                "info".to_string()
            } else {
                self.status.log_level.clone()
            };

            ui.horizontal_wrapped(|ui| {
                for lvl in &levels {
                    let is_active = current_lvl.eq_ignore_ascii_case(lvl);

                    let mut prepared = egui::Frame::new()
                        .fill(if is_active {
                            BG_CARD_SELECTED
                        } else {
                            BG_SUBTLE
                        })
                        .stroke(if is_active {
                            Stroke::new(1.5, BORDER_ACTIVE)
                        } else {
                            Stroke::new(1.0, BORDER_SUBTLE)
                        })
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(12, 6))
                        .begin(ui);

                    let fg = if !self.daemon_online {
                        TEXT_MUTED
                    } else if is_active {
                        Color32::WHITE
                    } else {
                        TEXT_SECONDARY
                    };
                    prepared
                        .content_ui
                        .label(RichText::new(lvl.to_uppercase()).color(fg).strong().size(11.5));

                    let approx = prepared.content_ui.min_rect().expand2(Vec2::new(12.0, 6.0));
                    if self.daemon_online && ui.rect_contains_pointer(approx) && !is_active {
                        prepared.frame.fill = BG_SUBTLE_HOVER;
                        prepared.frame.stroke = Stroke::new(1.0, BORDER_HOVER);
                    }
                    let resp = prepared.end(ui);

                    let sense = if self.daemon_online {
                        egui::Sense::click()
                    } else {
                        egui::Sense::hover()
                    };
                    let interact = ui.interact(
                        resp.rect,
                        ui.make_persistent_id(("settings_lvl", lvl)),
                        sense,
                    );
                    if self.daemon_online && interact.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if self.daemon_online && interact.clicked() {
                        let _ = self.cmd_tx.send(GuiCommand::SetLogLevel(lvl.to_string()));
                        self.status.log_level = lvl.to_string();
                    }
                }
            });

            ui.add_space(8.0);
            subtle_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(
                        "• Info: Standard operational, profile, and connection events.\n• Debug / Trace: Detailed FIB policy routing, cgroup assignments, and nftables marking.",
                    )
                    .color(TEXT_MUTED)
                    .size(11.0),
                );
            });
        });

        ui.add_space(10.0);

        // 3. System Service & Auto-Start on Boot Card (Non-blocking background check!)
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_header(
                ui,
                Icon::Server,
                ACCENT_PRIMARY,
                "SYSTEM SERVICE & AUTO-START ON BOOT",
            );
            ui.add_space(8.0);

            ui.label(
                RichText::new(
                    "Install wiretabled as a systemd service so it runs automatically in the background with root privileges at system boot.",
                )
                .color(TEXT_SECONDARY)
                .size(11.5),
            );
            ui.add_space(10.0);

            // Trigger non-blocking refresh if stale
            let need_refresh = match &self.service_status_cache {
                Some((_, ts)) => ts.elapsed() > Duration::from_secs(6),
                None => true,
            };
            if need_refresh && !self.service_status_checking {
                self.service_status_checking = true;
                check_systemd_service_async(self.event_tx.clone(), ui.ctx().clone());
            }

            let service_status_str = self
                .service_status_cache
                .as_ref()
                .map(|(s, _)| s.clone())
                .unwrap_or_else(|| "Checking...".to_string());

            let is_service_active = service_status_str.contains("Active")
                || service_status_str.contains("Enabled")
                || service_status_str.contains("running");

            crate::theme::split_row_centered(
                ui,
                28.0,
                |ui| {
                    ui.label(
                        RichText::new("Systemd Service Status:")
                            .color(TEXT_SECONDARY)
                            .strong()
                            .size(12.0),
                    );
                    if is_service_active {
                        render_pill(
                            ui,
                            &service_status_str,
                            STATUS_CONNECTED_BG,
                            STATUS_CONNECTED,
                        );
                    } else {
                        render_pill(
                            ui,
                            &service_status_str,
                            STATUS_WARNING_BG,
                            STATUS_WARNING,
                        );
                    }
                },
                |ui| {
                    let check_btn = icon_text_button(
                        ui,
                        "settings_check_systemd",
                        Icon::Refresh,
                        if self.service_status_checking {
                            "Checking..."
                        } else {
                            "Check Status"
                        },
                        BG_BUTTON_SEC,
                        BG_BUTTON_SEC_HOVER,
                        TEXT_SECONDARY,
                        Some(BORDER_SUBTLE),
                        Vec2::new(108.0, 26.0),
                        !self.service_status_checking,
                    );
                    if check_btn.clicked() {
                        self.service_status_checking = true;
                        check_systemd_service_async(self.event_tx.clone(), ui.ctx().clone());
                    }
                },
            );

            ui.add_space(12.0);

            ui.horizontal_wrapped(|ui| {
                let install_btn = icon_text_button(
                    ui,
                    "settings_install_service",
                    Icon::Server,
                    "Install & Enable Service",
                    ACCENT_PRIMARY,
                    ACCENT_PRIMARY_HOVER,
                    Color32::WHITE,
                    None,
                    Vec2::new(192.0, 32.0),
                    true,
                )
                .on_hover_text(
                    "Creates /etc/systemd/system/wiretabled.service and enables it via pkexec",
                );

                if install_btn.clicked() {
                    install_systemd_service(self.event_tx.clone(), ui.ctx().clone());
                    self.service_status_checking = true;
                    self.notify(
                        "Installing and enabling wiretabled systemd service...",
                        false,
                    );
                }

                let disable_btn = icon_text_button(
                    ui,
                    "settings_disable_service",
                    Icon::Stop,
                    "Disable Service",
                    STATUS_DISCONNECTED_BG,
                    Color32::from_rgb(72, 26, 32),
                    STATUS_DISCONNECTED,
                    Some(STATUS_DISCONNECTED_BORDER),
                    Vec2::new(138.0, 32.0),
                    true,
                );

                if disable_btn.clicked() {
                    disable_systemd_service(self.event_tx.clone(), ui.ctx().clone());
                    self.service_status_checking = true;
                    self.notify("Disabling wiretabled systemd service...", false);
                }
            });
        });

        ui.add_space(10.0);

        // 4. Application Updates & Release Channel Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            crate::theme::split_row_centered(
                ui,
                22.0,
                |ui| {
                    section_header(
                        ui,
                        Icon::Download,
                        ACCENT_PRIMARY,
                        "APPLICATION UPDATES & RELEASE CHANNEL",
                    );
                },
                |ui| {
                    render_pill(
                        ui,
                        self.install_format.display_label(),
                        BG_BUTTON_SEC,
                        ACCENT_PRIMARY_HOVER,
                    );
                },
            );
            ui.add_space(8.0);

            ui.label(
                RichText::new(
                    "WireTable checks GitHub Releases automatically and embeds zsync delta metadata inside AppImage builds for 1-click updates in Gear Lever or directly inside the app.",
                )
                .color(TEXT_SECONDARY)
                .size(11.5),
            );
            ui.add_space(10.0);

            let cur_update_state = self.update_state.clone();
            let is_checking_or_updating = matches!(
                cur_update_state,
                UpdateState::Checking | UpdateState::Updating(_)
            );

            crate::theme::split_row_centered(
                ui,
                28.0,
                |ui| {
                    ui.label(
                        RichText::new("Update Status:")
                            .color(TEXT_SECONDARY)
                            .strong()
                            .size(12.0),
                    );
                    match &cur_update_state {
                        UpdateState::Idle => {
                            render_pill(
                                ui,
                                &format!("Installed v{}", env!("CARGO_PKG_VERSION")),
                                BG_BUTTON_SEC,
                                TEXT_SECONDARY,
                            );
                        }
                        UpdateState::Checking => {
                            render_pill(
                                ui,
                                "Checking GitHub Releases...",
                                BG_BUTTON_SEC,
                                ACCENT_PRIMARY_HOVER,
                            );
                        }
                        UpdateState::UpToDate => {
                            render_pill(
                                ui,
                                &format!("Up to date (v{})", env!("CARGO_PKG_VERSION")),
                                STATUS_CONNECTED_BG,
                                STATUS_CONNECTED,
                            );
                        }
                        UpdateState::Available(info) => {
                            render_pill(
                                ui,
                                &format!("Update Available: v{}", info.latest_version),
                                STATUS_WARNING_BG,
                                STATUS_WARNING,
                            );
                        }
                        UpdateState::Updating(msg) => {
                            render_pill(ui, msg, BG_BUTTON_SEC, ACCENT_PRIMARY_HOVER);
                        }
                        UpdateState::UpdatedReadyToRestart { new_version, .. } => {
                            render_pill(
                                ui,
                                &format!("Updated to v{} (Restart Required)", new_version),
                                STATUS_CONNECTED_BG,
                                STATUS_CONNECTED,
                            );
                        }
                        UpdateState::Error(err) => {
                            render_pill(ui, err, STATUS_DISCONNECTED_BG, STATUS_DISCONNECTED);
                        }
                    }
                },
                |ui| {
                    if icon_text_button(
                        ui,
                        "settings_check_updates",
                        Icon::Refresh,
                        if matches!(self.update_state, UpdateState::Checking) {
                            "Checking..."
                        } else {
                            "Check for Updates"
                        },
                        BG_BUTTON_SEC,
                        BG_BUTTON_SEC_HOVER,
                        TEXT_SECONDARY,
                        Some(BORDER_SUBTLE),
                        Vec2::new(138.0, 26.0),
                        !is_checking_or_updating,
                    )
                    .clicked()
                    {
                        self.update_state = UpdateState::Checking;
                        check_for_updates_async(
                            self.event_tx.clone(),
                            ui.ctx().clone(),
                            false,
                            Duration::ZERO,
                        );
                    }
                },
            );

            ui.add_space(10.0);

            ui.horizontal_wrapped(|ui| {
                if let UpdateState::Available(info) = self.update_state.clone() {
                    let can_direct_update = match &self.install_format {
                        InstallFormat::AppImage { .. } => info.appimage_url.is_some(),
                        InstallFormat::DebPackage => info.deb_url.is_some(),
                        InstallFormat::Standalone => false,
                    };

                    if can_direct_update
                        && icon_text_button(
                            ui,
                            "settings_one_click_update",
                            Icon::Download,
                            &format!("Install Update (v{})", info.latest_version),
                            ACCENT_PRIMARY,
                            ACCENT_PRIMARY_HOVER,
                            Color32::WHITE,
                            None,
                            Vec2::new(168.0, 30.0),
                            true,
                        )
                        .clicked()
                    {
                        perform_one_click_update(
                            info,
                            self.install_format.clone(),
                            self.event_tx.clone(),
                            ui.ctx().clone(),
                        );
                    }
                }

                if let UpdateState::UpdatedReadyToRestart { restart_target, .. } =
                    self.update_state.clone()
                {
                    if icon_text_button(
                        ui,
                        "settings_restart_app",
                        Icon::Refresh,
                        "Restart WireTable",
                        STATUS_CONNECTED,
                        STATUS_CONNECTED_HOVER,
                        Color32::WHITE,
                        None,
                        Vec2::new(150.0, 30.0),
                        true,
                    )
                    .clicked()
                    {
                        restart_application(restart_target.as_deref());
                    }
                }

                if matches!(
                    self.install_format,
                    InstallFormat::AppImage {
                        gear_lever_available: true,
                        ..
                    }
                ) && icon_text_button(
                    ui,
                    "settings_open_gearlever",
                    Icon::Apps,
                    "Open Gear Lever",
                    BG_BUTTON_SEC,
                    BG_BUTTON_SEC_HOVER,
                    TEXT_PRIMARY,
                    Some(BORDER_SUBTLE),
                    Vec2::new(136.0, 30.0),
                    true,
                )
                .clicked()
                {
                    let _ = open_gear_lever();
                }

                if self.daemon_version_mismatch()
                    && icon_text_button(
                        ui,
                        "settings_sync_daemon",
                        Icon::Server,
                        &format!("Sync Daemon to v{}", env!("CARGO_PKG_VERSION")),
                        STATUS_WARNING_BG,
                        BG_BUTTON_SEC_HOVER,
                        STATUS_WARNING,
                        Some(BORDER_SUBTLE),
                        Vec2::new(172.0, 30.0),
                        true,
                    )
                    .on_hover_text(format!(
                        "Running wiretabled is v{}, while GUI is v{}. Click to update and restart wiretabled.",
                        self.status.daemon_version,
                        env!("CARGO_PKG_VERSION")
                    ))
                    .clicked()
                {
                    sync_daemon_binary_async(
                        self.event_tx.clone(),
                        ui.ctx().clone(),
                        self.cmd_tx.clone(),
                    );
                }

                if icon_text_button(
                    ui,
                    "settings_open_github_releases",
                    Icon::Globe,
                    "GitHub Releases",
                    BG_BUTTON_SEC,
                    BG_BUTTON_SEC_HOVER,
                    TEXT_SECONDARY,
                    Some(BORDER_SUBTLE),
                    Vec2::new(134.0, 30.0),
                    true,
                )
                .on_hover_text(format!("Open https://github.com/{}/releases", GITHUB_REPO))
                .clicked()
                {
                    open_url_in_browser(RELEASES_HTML_URL);
                }
            });
        });

        ui.add_space(10.0);

        // 5. Keyboard Shortcuts & System Info Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_header(ui, Icon::Info, TEXT_SECONDARY, "KEYBOARD SHORTCUTS & ENVIRONMENT");
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                let shortcuts = [
                    ("Ctrl+1..4", "Switch Tabs"),
                    ("Ctrl+R", "Refresh Status"),
                    ("Ctrl+S", "Save Config Editor"),
                    ("Esc", "Close Modal"),
                ];
                for (keys, desc) in shortcuts {
                    subtle_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            render_pill(ui, keys, BG_BUTTON_SEC, ACCENT_PRIMARY_HOVER);
                            ui.label(RichText::new(desc).color(TEXT_SECONDARY).size(11.5));
                        });
                    });
                }
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("IPC Socket:").color(TEXT_MUTED).size(11.0));
                ui.add(
                    egui::Label::new(
                        RichText::new(wiretable_ipc::DEFAULT_SOCKET_PATH)
                            .monospace()
                            .color(TEXT_SECONDARY)
                            .size(11.0),
                    )
                    .selectable(true),
                );
                ui.add_space(12.0);
                ui.label(RichText::new("GUI Version:").color(TEXT_MUTED).size(11.0));
                ui.label(
                    RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                        .color(TEXT_PRIMARY)
                        .strong()
                        .size(11.0),
                );
                if self.daemon_online && !self.status.daemon_version.is_empty() {
                    ui.add_space(12.0);
                    ui.label(RichText::new("Daemon:").color(TEXT_MUTED).size(11.0));
                    let d_color = if self.daemon_version_mismatch() {
                        STATUS_WARNING
                    } else {
                        STATUS_CONNECTED
                    };
                    ui.label(
                        RichText::new(format!("v{}", self.status.daemon_version))
                            .color(d_color)
                            .strong()
                            .size(11.0),
                    );
                }
                ui.add_space(12.0);
                ui.label(RichText::new("Repository:").color(TEXT_MUTED).size(11.0));
                ui.add(
                    egui::Label::new(
                        RichText::new(GITHUB_REPO)
                            .monospace()
                            .color(TEXT_SECONDARY)
                            .size(11.0),
                    )
                    .selectable(true),
                );
            });
        });
    }
}
