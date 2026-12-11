use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};
use wiretable_ipc::{ProfileConfig, TunnelMode};

use crate::app::WireTableApp;
use crate::icons::{icon, Icon};
use crate::system::{is_valid_ip_or_cidr, rescan_desktop_apps_async};
use crate::theme::{
    code_frame, full_width_card, hint, icon_text_button, render_pill, render_sub_tab,
    section_header, square_icon_button, subtle_frame, ACCENT_CYAN, ACCENT_PRIMARY,
    ACCENT_PRIMARY_HOVER, ACCENT_PURPLE, BG_BUTTON_SEC, BG_BUTTON_SEC_HOVER, BG_CARD_SELECTED,
    BG_SUBTLE, BG_SUBTLE_HOVER, BORDER_ACTIVE, BORDER_HOVER, BORDER_SUBTLE, STATUS_CONNECTED,
    STATUS_CONNECTED_BG, STATUS_CONNECTED_HOVER, STATUS_DISCONNECTED, STATUS_DISCONNECTED_BG,
    STATUS_DISCONNECTED_BORDER, STATUS_INFO_BG, STATUS_INFO_BORDER, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY,
};
use crate::types::{GuiCommand, RulesCategory};

impl WireTableApp {
    pub fn render_config_settings(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);

        let profile = match self.selected_profile().cloned() {
            Some(p) => p,
            None => {
                full_width_card(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(28.0);
                        icon(ui, Icon::Split, 36.0, TEXT_MUTED);
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("No Profile Selected")
                                .color(TEXT_PRIMARY)
                                .strong()
                                .size(16.0),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Import or select a WireGuard profile from the sidebar to configure routing rules.",
                                )
                                .color(TEXT_MUTED)
                                .size(12.0),
                            )
                            .wrap(),
                        );
                        ui.add_space(28.0);
                    });
                });
                return;
            }
        };

        self.render_routing_rules_content(ui, &profile);
    }

    fn render_routing_rules_content(&mut self, ui: &mut egui::Ui, profile: &ProfileConfig) {
        let profile_id = profile.id.clone();

        // 1. Interactive 2-Card Mode Selector (Whitelist / Blacklist)
        full_width_card(ui, |ui| {
            section_header(ui, Icon::Split, ACCENT_PRIMARY, "TUNNEL ROUTING MODE");
            ui.add_space(8.0);

            let modes = [
                (
                    TunnelMode::Exclusive,
                    Icon::Target,
                    "Whitelist (Exclusive)",
                    "ONLY selected items route through WireGuard. With no rules, routes all system traffic (Full System VPN).",
                    ACCENT_CYAN,
                ),
                (
                    TunnelMode::Inclusive,
                    Icon::Shield,
                    "Blacklist (Inclusive)",
                    "ALL traffic routes through WireGuard, EXCEPT selected items which bypass VPN.",
                    ACCENT_PURPLE,
                ),
            ];

            let render_mode_card = |ui: &mut egui::Ui,
                                    i: usize,
                                    mode: TunnelMode,
                                    kind: Icon,
                                    title: &str,
                                    desc: &str,
                                    accent_color: Color32,
                                    stacked: bool| {
                let is_active = profile.mode == mode;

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
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(11))
                    .begin(ui);

                prepared
                    .content_ui
                    .set_width((ui.available_width() - 22.0).max(100.0));
                if !stacked {
                    prepared.content_ui.set_min_height(82.0);
                }

                crate::theme::split_row_centered(
                    &mut prepared.content_ui,
                    22.0,
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        icon(ui, kind, 14.0, accent_color);
                        ui.add(
                            egui::Label::new(
                                RichText::new(title)
                                    .color(if is_active {
                                        Color32::WHITE
                                    } else {
                                        accent_color
                                    })
                                    .strong()
                                    .size(12.5),
                            )
                            .truncate(),
                        );
                    },
                    |ui| {
                        if is_active {
                            render_pill(ui, "ACTIVE", STATUS_CONNECTED_BG, STATUS_CONNECTED);
                        }
                    },
                );

                prepared.content_ui.add_space(5.0);
                prepared.content_ui.add(
                    egui::Label::new(RichText::new(desc).color(TEXT_SECONDARY).size(11.0)).wrap(),
                );

                let approx = prepared
                    .content_ui
                    .min_rect()
                    .expand2(Vec2::new(11.0, 11.0));
                if ui.rect_contains_pointer(approx) && !is_active {
                    prepared.frame.fill = BG_SUBTLE_HOVER;
                    prepared.frame.stroke = Stroke::new(1.0, BORDER_HOVER);
                }
                let resp = prepared.end(ui);

                let interact = ui.interact(
                    resp.rect,
                    ui.make_persistent_id(("mode_card", i)),
                    egui::Sense::click(),
                );
                if interact.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if interact.clicked() && !is_active {
                    let _ = self
                        .cmd_tx
                        .send(GuiCommand::SetMode(Some(profile_id.clone()), mode));
                }
            };

            if ui.available_width() >= 520.0 {
                ui.columns(2, |cols| {
                    for (i, (mode, kind, title, desc, accent_color)) in modes.iter().enumerate() {
                        render_mode_card(
                            &mut cols[i],
                            i,
                            *mode,
                            *kind,
                            title,
                            desc,
                            *accent_color,
                            false,
                        );
                    }
                });
            } else {
                for (i, (mode, kind, title, desc, accent_color)) in modes.iter().enumerate() {
                    render_mode_card(ui, i, *mode, *kind, title, desc, *accent_color, true);
                    if i + 1 < modes.len() {
                        ui.add_space(5.0);
                    }
                }
            }

            if profile.mode == TunnelMode::Exclusive && profile.rules.is_empty() {
                ui.add_space(8.0);
                egui::Frame::new()
                    .fill(STATUS_INFO_BG)
                    .stroke(Stroke::new(1.0, STATUS_INFO_BORDER))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            icon(ui, Icon::Info, 13.5, ACCENT_PRIMARY_HOVER);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "No whitelist rules applied — connecting will run in Full System VPN mode (all traffic via WireGuard). Add an app, folder, or IP range below to enable split tunneling.",
                                    )
                                    .color(TEXT_PRIMARY)
                                    .size(11.5),
                                )
                                .wrap(),
                            );
                        });
                    });
            }
        });

        ui.add_space(8.0);

        // 2. Sub-category Navigation (Applications / Folders / IP Ranges)
        ui.horizontal(|ui| {
            if render_sub_tab(
                ui,
                "rules_cat_apps",
                self.rules_category == RulesCategory::Applications,
                Icon::Apps,
                &format!("Applications ({})", profile.rules.apps.len()),
                false,
            ) {
                self.rules_category = RulesCategory::Applications;
            }

            if render_sub_tab(
                ui,
                "rules_cat_folders",
                self.rules_category == RulesCategory::Folders,
                Icon::Folder,
                &format!("Folders ({})", profile.rules.folders.len()),
                false,
            ) {
                self.rules_category = RulesCategory::Folders;
            }

            if render_sub_tab(
                ui,
                "rules_cat_ips",
                self.rules_category == RulesCategory::IpRanges,
                Icon::Globe,
                &format!("IP Ranges ({})", profile.rules.ip_cidrs.len()),
                false,
            ) {
                self.rules_category = RulesCategory::IpRanges;
            }
        });

        ui.add_space(8.0);

        match self.rules_category {
            RulesCategory::Applications => self.render_applications_section(ui, profile),
            RulesCategory::Folders => self.render_folders_section(ui, profile),
            RulesCategory::IpRanges => self.render_ip_ranges_section(ui, profile),
        }
    }

    pub(crate) fn render_config_editor(&mut self, ui: &mut egui::Ui, profile: &ProfileConfig) {
        // Editor Action Bar
        ui.horizontal(|ui| {
            section_header(
                ui,
                Icon::Edit,
                ACCENT_PRIMARY,
                "STRUCTURED WIREGUARD CONFIGURATION",
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let save_fill = if self.config_dirty {
                    STATUS_CONNECTED
                } else {
                    ACCENT_PRIMARY
                };
                let save_hover = if self.config_dirty {
                    STATUS_CONNECTED_HOVER
                } else {
                    ACCENT_PRIMARY_HOVER
                };
                let save_btn = icon_text_button(
                    ui,
                    "editor_save_btn",
                    Icon::Save,
                    "Save Changes",
                    save_fill,
                    save_hover,
                    Color32::WHITE,
                    None,
                    Vec2::new(126.0, 28.0),
                    self.daemon_online,
                )
                .on_hover_text("Save configuration to disk (Ctrl+S)");

                if save_btn.clicked() {
                    self.save_current_editor();
                }

                if icon_text_button(
                    ui,
                    "editor_reload_btn",
                    Icon::Refresh,
                    "Reload",
                    BG_BUTTON_SEC,
                    BG_BUTTON_SEC_HOVER,
                    TEXT_SECONDARY,
                    Some(BORDER_SUBTLE),
                    Vec2::new(82.0, 28.0),
                    self.daemon_online,
                )
                .on_hover_text("Discard unsaved changes and reload from daemon")
                .clicked()
                {
                    let _ = self
                        .cmd_tx
                        .send(GuiCommand::GetConfigContent(profile.id.clone()));
                }
            });
        });

        ui.add_space(8.0);

        // [Interface] Section Card
        full_width_card(ui, |ui| {
            let input_col_w = (ui.available_width() - 150.0).max(100.0);
            section_header(ui, Icon::Settings, ACCENT_CYAN, "[Interface] PARAMETERS");
                    ui.add_space(10.0);

                    egui::Grid::new("interface_grid")
                        .num_columns(2)
                        .spacing([14.0, 10.0])
                        .min_col_width(120.0)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Profile Name:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.editor_fields.name)
                                        .hint_text(hint("e.g. tunnel1 (# Name = ...)"))
                                        .desired_width(input_col_w),
                                )
                                .changed()
                            {
                                self.config_dirty = true;
                            }
                            ui.end_row();

                            ui.label(
                                RichText::new("Address:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            let mut addr = self.editor_fields.address.clone().unwrap_or_default();
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut addr)
                                        .hint_text(hint("e.g. 10.0.0.2/24, fd00::2/64"))
                                        .desired_width(input_col_w),
                                )
                                .changed()
                            {
                                self.editor_fields.address = if addr.trim().is_empty() {
                                    None
                                } else {
                                    Some(addr)
                                };
                                self.config_dirty = true;
                            }
                            ui.end_row();

                            ui.label(
                                RichText::new("DNS:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            let mut dns = self.editor_fields.dns.clone().unwrap_or_default();
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut dns)
                                        .hint_text(hint("e.g. 1.1.1.1, 8.8.8.8"))
                                        .desired_width(input_col_w),
                                )
                                .changed()
                            {
                                self.editor_fields.dns = if dns.trim().is_empty() {
                                    None
                                } else {
                                    Some(dns)
                                };
                                self.config_dirty = true;
                            }
                            ui.end_row();

                            ui.label(
                                RichText::new("Private Key:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            ui.horizontal(|ui| {
                                let mut pkey =
                                    self.editor_fields.private_key.clone().unwrap_or_default();
                                let field_w = (input_col_w - 84.0).max(120.0);
                                let edit = ui.add(
                                    egui::TextEdit::singleline(&mut pkey)
                                        .hint_text(hint("base64 private key..."))
                                        .password(!self.show_private_key)
                                        .desired_width(field_w),
                                );
                                if edit.changed() {
                                    self.editor_fields.private_key = if pkey.trim().is_empty() {
                                        None
                                    } else {
                                        Some(pkey)
                                    };
                                    self.config_dirty = true;
                                }
                                let (eye_icon, eye_lbl) = if self.show_private_key {
                                    (Icon::EyeOff, "Hide")
                                } else {
                                    (Icon::Eye, "Show")
                                };
                                if icon_text_button(
                                    ui,
                                    "toggle_privkey",
                                    eye_icon,
                                    eye_lbl,
                                    BG_BUTTON_SEC,
                                    BG_BUTTON_SEC_HOVER,
                                    TEXT_SECONDARY,
                                    Some(BORDER_SUBTLE),
                                    Vec2::new(76.0, 24.0),
                                    true,
                                )
                                .clicked()
                                {
                                    self.show_private_key = !self.show_private_key;
                                }
                            });
                            ui.end_row();

                            ui.label(
                                RichText::new("MTU:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            ui.horizontal(|ui| {
                                if ui
                                    .add(
                                        egui::TextEdit::singleline(&mut self.editor_mtu_buf)
                                            .hint_text(hint("e.g. 1280 or 1420"))
                                            .desired_width(140.0),
                                    )
                                    .changed()
                                {
                                    let t = self.editor_mtu_buf.trim();
                                    self.editor_fields.mtu = if t.is_empty() {
                                        None
                                    } else {
                                        t.parse::<u32>().ok()
                                    };
                                    self.config_dirty = true;
                                }
                                let t = self.editor_mtu_buf.trim();
                                if !t.is_empty() && t.parse::<u32>().is_err() {
                                    ui.label(
                                        RichText::new("Must be a valid number")
                                            .color(STATUS_DISCONNECTED)
                                            .size(11.0),
                                    );
                                }
                            });
                            ui.end_row();

                            ui.label(
                                RichText::new("Listen Port:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            ui.horizontal(|ui| {
                                if ui
                                    .add(
                                        egui::TextEdit::singleline(&mut self.editor_port_buf)
                                            .hint_text(hint("e.g. 51820"))
                                            .desired_width(140.0),
                                    )
                                    .changed()
                                {
                                    let t = self.editor_port_buf.trim();
                                    self.editor_fields.listen_port = if t.is_empty() {
                                        None
                                    } else {
                                        t.parse::<u16>().ok()
                                    };
                                    self.config_dirty = true;
                                }
                                let t = self.editor_port_buf.trim();
                                if !t.is_empty() && t.parse::<u16>().is_err() {
                                    ui.label(
                                        RichText::new("Port must be 0–65535")
                                            .color(STATUS_DISCONNECTED)
                                            .size(11.0),
                                    );
                                }
                            });
                            ui.end_row();
                        });
                });

                ui.add_space(10.0);

                // [Peer] Section Card
                full_width_card(ui, |ui| {
                    let input_col_w = (ui.available_width() - 150.0).max(100.0);
                    section_header(ui, Icon::Globe, STATUS_CONNECTED, "[Peer] GATEWAY PARAMETERS");
                    ui.add_space(10.0);

                    egui::Grid::new("peer_grid")
                        .num_columns(2)
                        .spacing([14.0, 10.0])
                        .min_col_width(120.0)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Endpoint:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            let mut ep = self.editor_fields.endpoint.clone().unwrap_or_default();
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut ep)
                                        .hint_text(hint("e.g. vpn.example.com:51820"))
                                        .desired_width(input_col_w),
                                )
                                .changed()
                            {
                                self.editor_fields.endpoint = if ep.trim().is_empty() {
                                    None
                                } else {
                                    Some(ep)
                                };
                                self.config_dirty = true;
                            }
                            ui.end_row();

                            ui.label(
                                RichText::new("Public Key:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            ui.horizontal(|ui| {
                                let mut pubkey =
                                    self.editor_fields.public_key.clone().unwrap_or_default();
                                let w = (input_col_w - 32.0).max(120.0);
                                if ui
                                    .add(
                                        egui::TextEdit::singleline(&mut pubkey)
                                            .hint_text(hint("base64 public key..."))
                                            .desired_width(w),
                                    )
                                    .changed()
                                {
                                    self.editor_fields.public_key = if pubkey.trim().is_empty() {
                                        None
                                    } else {
                                        Some(pubkey.clone())
                                    };
                                    self.config_dirty = true;
                                }
                                if !pubkey.is_empty()
                                    && square_icon_button(
                                        ui,
                                        "copy_pubkey",
                                        Icon::Copy,
                                        24.0,
                                        12.0,
                                        BG_BUTTON_SEC,
                                        BG_BUTTON_SEC_HOVER,
                                        TEXT_SECONDARY,
                                        Color32::WHITE,
                                        Some(BORDER_SUBTLE),
                                    )
                                    .on_hover_text("Copy public key")
                                    .clicked()
                                {
                                    ui.ctx().copy_text(pubkey.clone());
                                    self.record_copy(pubkey, "Public key copied to clipboard");
                                }
                            });
                            ui.end_row();

                            ui.label(
                                RichText::new("Preshared Key:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            ui.horizontal(|ui| {
                                let mut psk = self
                                    .editor_fields
                                    .preshared_key
                                    .clone()
                                    .unwrap_or_default();
                                let field_w = (input_col_w - 84.0).max(120.0);
                                let edit = ui.add(
                                    egui::TextEdit::singleline(&mut psk)
                                        .hint_text(hint("optional base64 preshared key..."))
                                        .password(!self.show_preshared_key)
                                        .desired_width(field_w),
                                );
                                if edit.changed() {
                                    self.editor_fields.preshared_key = if psk.trim().is_empty() {
                                        None
                                    } else {
                                        Some(psk)
                                    };
                                    self.config_dirty = true;
                                }
                                let (eye_icon, eye_lbl) = if self.show_preshared_key {
                                    (Icon::EyeOff, "Hide")
                                } else {
                                    (Icon::Eye, "Show")
                                };
                                if icon_text_button(
                                    ui,
                                    "toggle_psk",
                                    eye_icon,
                                    eye_lbl,
                                    BG_BUTTON_SEC,
                                    BG_BUTTON_SEC_HOVER,
                                    TEXT_SECONDARY,
                                    Some(BORDER_SUBTLE),
                                    Vec2::new(76.0, 24.0),
                                    true,
                                )
                                .clicked()
                                {
                                    self.show_preshared_key = !self.show_preshared_key;
                                }
                            });
                            ui.end_row();

                            ui.label(
                                RichText::new("Allowed IPs:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            let mut allowed_str = self.editor_fields.allowed_ips.join(", ");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut allowed_str)
                                        .hint_text(hint("e.g. 0.0.0.0/0, ::/0"))
                                        .desired_width(input_col_w),
                                )
                                .changed()
                            {
                                self.editor_fields.allowed_ips = allowed_str
                                    .split(',')
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect();
                                self.config_dirty = true;
                            }
                            ui.end_row();

                            ui.label(
                                RichText::new("Keepalive:")
                                    .color(TEXT_SECONDARY)
                                    .strong()
                                    .size(12.0),
                            );
                            ui.horizontal(|ui| {
                                if ui
                                    .add(
                                        egui::TextEdit::singleline(&mut self.editor_keepalive_buf)
                                            .hint_text(hint("e.g. 25 (seconds)"))
                                            .desired_width(140.0),
                                    )
                                    .changed()
                                {
                                    let t = self.editor_keepalive_buf.trim();
                                    self.editor_fields.persistent_keepalive = if t.is_empty() {
                                        None
                                    } else {
                                        t.parse::<u16>().ok()
                                    };
                                    self.config_dirty = true;
                                }
                                let t = self.editor_keepalive_buf.trim();
                                if !t.is_empty() && t.parse::<u16>().is_err() {
                                    ui.label(
                                        RichText::new("Must be a valid number")
                                            .color(STATUS_DISCONNECTED)
                                            .size(11.0),
                                    );
                                }
                            });
                            ui.end_row();
                        });
                });
    }

    pub(crate) fn render_raw_editor(&mut self, ui: &mut egui::Ui, profile: &ProfileConfig) {
        let line_count = self.raw_config_text.lines().count().max(1);

        ui.horizontal(|ui| {
            section_header(
                ui,
                Icon::Code,
                ACCENT_PRIMARY,
                &format!("RAW CONFIGURATION (.CONF) — {} LINES", line_count),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let save_fill = if self.config_dirty {
                    STATUS_CONNECTED
                } else {
                    ACCENT_PRIMARY
                };
                let save_hover = if self.config_dirty {
                    STATUS_CONNECTED_HOVER
                } else {
                    ACCENT_PRIMARY_HOVER
                };

                if icon_text_button(
                    ui,
                    "raw_save_btn",
                    Icon::Save,
                    "Save Config",
                    save_fill,
                    save_hover,
                    Color32::WHITE,
                    None,
                    Vec2::new(118.0, 28.0),
                    self.daemon_online,
                )
                .on_hover_text("Save raw configuration (Ctrl+S)")
                .clicked()
                {
                    self.save_current_editor();
                }

                if icon_text_button(
                    ui,
                    "raw_reload_btn",
                    Icon::Refresh,
                    "Reload",
                    BG_BUTTON_SEC,
                    BG_BUTTON_SEC_HOVER,
                    TEXT_SECONDARY,
                    Some(BORDER_SUBTLE),
                    Vec2::new(82.0, 28.0),
                    self.daemon_online,
                )
                .clicked()
                {
                    let _ = self
                        .cmd_tx
                        .send(GuiCommand::GetConfigContent(profile.id.clone()));
                }

                if icon_text_button(
                    ui,
                    "raw_copy_btn",
                    Icon::Copy,
                    "Copy",
                    BG_BUTTON_SEC,
                    BG_BUTTON_SEC_HOVER,
                    TEXT_SECONDARY,
                    Some(BORDER_SUBTLE),
                    Vec2::new(72.0, 28.0),
                    !self.raw_config_text.is_empty(),
                )
                .clicked()
                {
                    ui.ctx().copy_text(self.raw_config_text.clone());
                    self.notify("Configuration copied to clipboard", false);
                }
            });
        });

        ui.add_space(8.0);

        let remaining_h = (ui.available_height() - 4.0).max(340.0);
        let code_inner_w = (ui.available_width() - 20.0).max(80.0);

        code_frame().show(ui, |ui| {
            ui.set_min_width(code_inner_w);
            ui.set_max_width(code_inner_w);
            ui.set_min_height(remaining_h);
            ui.set_max_height(remaining_h);

            egui::ScrollArea::both()
                .id_salt("raw_editor_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let resp = ui.add(
                        egui::TextEdit::multiline(&mut self.raw_config_text)
                            .font(egui::TextStyle::Monospace)
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .desired_rows(((remaining_h - 24.0) / 16.0).max(12.0) as usize),
                    );
                    if resp.changed() {
                        self.config_dirty = true;
                    }
                });
        });
    }

    fn render_applications_section(&mut self, ui: &mut egui::Ui, profile: &ProfileConfig) {
        let profile_id = Some(profile.id.clone());

        // 1. ACTIVE APPLICATION RULES (always on top)
        full_width_card(ui, |ui| {
            section_header(
                ui,
                Icon::Apps,
                ACCENT_CYAN,
                &format!("ACTIVE APPLICATION RULES ({})", profile.rules.apps.len()),
            );
            ui.add_space(8.0);

            if profile.rules.apps.is_empty() {
                subtle_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.add_space(8.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "No active application rules yet. Add a custom binary or pick from discovered system apps below.",
                                )
                                .color(TEXT_MUTED)
                                .size(11.5),
                            )
                            .wrap(),
                        );
                        ui.add_space(8.0);
                    });
                });
            } else {
                for (i, app) in profile.rules.apps.iter().enumerate() {
                    subtle_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        crate::theme::split_row_centered(
                            ui,
                            24.0,
                            |ui| {
                                icon(ui, Icon::Apps, 13.5, ACCENT_CYAN);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(app)
                                            .color(Color32::WHITE)
                                            .strong()
                                            .size(12.5),
                                    )
                                    .truncate()
                                    .selectable(true),
                                )
                                .on_hover_text(app);
                            },
                            |ui| {
                                let rem_btn = icon_text_button(
                                    ui,
                                    ("rem_active_app", i, app),
                                    Icon::X,
                                    "Remove",
                                    STATUS_DISCONNECTED_BG,
                                    Color32::from_rgb(72, 26, 32),
                                    STATUS_DISCONNECTED,
                                    Some(STATUS_DISCONNECTED_BORDER),
                                    Vec2::new(82.0, 24.0),
                                    true,
                                );
                                if rem_btn.clicked() {
                                    let _ = self.cmd_tx.send(GuiCommand::RemoveApp(
                                        profile_id.clone(),
                                        app.clone(),
                                    ));
                                }
                            },
                        );
                    });
                    ui.add_space(3.0);
                }
            }
        });

        ui.add_space(8.0);

        // 2. CUSTOM APPLICATION / BINARY (with Enter-to-submit!)
        full_width_card(ui, |ui| {
            section_header(
                ui,
                Icon::Plus,
                ACCENT_PRIMARY,
                "CUSTOM APPLICATION / BINARY",
            );
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Binary / Name:")
                        .color(TEXT_SECONDARY)
                        .size(12.0),
                );
                let buttons_w = 92.0 + 92.0 + ui.spacing().item_spacing.x * 2.0 + 20.0;
                let text_w = (ui.available_width() - buttons_w).max(100.0);
                let input_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.manual_app_input)
                        .hint_text(hint("e.g. firefox, steam, or /usr/bin/curl (Enter to add)"))
                        .margin(egui::vec2(8.0, 5.0))
                        .desired_width(text_w),
                );

                let enter_pressed =
                    input_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

                let can_add = !self.manual_app_input.trim().is_empty();
                let add_btn = icon_text_button(
                    ui,
                    "add_manual_app_btn",
                    Icon::Plus,
                    "Add Rule",
                    ACCENT_PRIMARY,
                    ACCENT_PRIMARY_HOVER,
                    Color32::WHITE,
                    None,
                    Vec2::new(92.0, 26.0),
                    can_add,
                );
                if (add_btn.clicked() || enter_pressed) && can_add {
                    let app = self.manual_app_input.trim().to_string();
                    let _ = self.cmd_tx.send(GuiCommand::AddApp(profile_id.clone(), app));
                    self.manual_app_input.clear();
                }

                if icon_text_button(
                    ui,
                    "browse_app_btn",
                    Icon::Folder,
                    "Browse...",
                    BG_BUTTON_SEC,
                    BG_BUTTON_SEC_HOVER,
                    TEXT_SECONDARY,
                    Some(BORDER_SUBTLE),
                    Vec2::new(92.0, 26.0),
                    true,
                )
                .clicked()
                {
                    if let Some(file) = rfd::FileDialog::new().pick_file() {
                        let path_str = file.to_string_lossy().to_string();
                        let _ = self
                            .cmd_tx
                            .send(GuiCommand::AddApp(profile_id.clone(), path_str));
                    }
                }
            });
        });

        ui.add_space(8.0);

        // 3. DISCOVERED SYSTEM APPLICATIONS (Application Finder)
        let search = self.app_search_query.trim().to_lowercase();
        let filtered_apps: Vec<usize> = self
            .desktop_apps
            .iter()
            .enumerate()
            .filter(|(_, app)| {
                let is_added = profile.rules.apps.contains(&app.name)
                    || profile.rules.apps.contains(&app.id);
                if self.apps_filter_added_only && !is_added {
                    return false;
                }
                if !search.is_empty()
                    && !app.name.to_lowercase().contains(&search)
                    && !app.exec.to_lowercase().contains(&search)
                    && !app.id.to_lowercase().contains(&search)
                {
                    return false;
                }
                true
            })
            .map(|(i, _)| i)
            .collect();

        full_width_card(ui, |ui| {
            crate::theme::split_row(
                ui,
                |ui| {
                    section_header(
                        ui,
                        Icon::Search,
                        ACCENT_PRIMARY,
                        "DISCOVERED SYSTEM APPLICATIONS",
                    );
                },
                |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{}/{}",
                                filtered_apps.len(),
                                self.desktop_apps.len()
                            ))
                            .color(TEXT_MUTED)
                            .size(11.0),
                        );

                        let added_fill = if self.apps_filter_added_only {
                            BG_CARD_SELECTED
                        } else {
                            BG_BUTTON_SEC
                        };
                        let added_border = if self.apps_filter_added_only {
                            BORDER_ACTIVE
                        } else {
                            BORDER_SUBTLE
                        };
                        let added_fg = if self.apps_filter_added_only {
                            Color32::WHITE
                        } else {
                            TEXT_SECONDARY
                        };
                        if icon_text_button(
                            ui,
                            "apps_filter_added",
                            Icon::Check,
                            "Added Only",
                            added_fill,
                            BG_BUTTON_SEC_HOVER,
                            added_fg,
                            Some(added_border),
                            Vec2::new(96.0, 24.0),
                            true,
                        )
                        .clicked()
                        {
                            self.apps_filter_added_only = !self.apps_filter_added_only;
                        }

                        let rescan_btn = icon_text_button(
                            ui,
                            "apps_rescan_btn",
                            Icon::Refresh,
                            if self.apps_rescanning {
                                "Scanning..."
                            } else {
                                "Rescan"
                            },
                            BG_BUTTON_SEC,
                            BG_BUTTON_SEC_HOVER,
                            TEXT_SECONDARY,
                            Some(BORDER_SUBTLE),
                            Vec2::new(78.0, 24.0),
                            !self.apps_rescanning,
                        )
                        .on_hover_text("Rescan system .desktop entries");
                        if rescan_btn.clicked() {
                            self.apps_rescanning = true;
                            rescan_desktop_apps_async(self.event_tx.clone(), ui.ctx().clone());
                        }
                    });
                },
            );

            ui.add_space(8.0);

            // Prominent full-width search bar
            ui.horizontal(|ui| {
                icon(ui, Icon::Search, 15.0, TEXT_MUTED);
                let has_clear = !self.app_search_query.is_empty();
                let clear_btn_w = if has_clear {
                    28.0 + ui.spacing().item_spacing.x
                } else {
                    0.0
                };
                let search_w = (ui.available_width() - clear_btn_w - 20.0).max(120.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.app_search_query)
                        .hint_text(hint(
                            "Search system applications by name or binary (e.g. Firefox, Steam, Discord)...",
                        ))
                        .font(egui::FontId::proportional(13.0))
                        .margin(egui::vec2(9.0, 7.0))
                        .desired_width(search_w),
                );
                if has_clear
                    && square_icon_button(
                        ui,
                        "apps_clear_search",
                        Icon::X,
                        28.0,
                        12.0,
                        BG_BUTTON_SEC,
                        BG_BUTTON_SEC_HOVER,
                        TEXT_SECONDARY,
                        Color32::WHITE,
                        Some(BORDER_SUBTLE),
                    )
                    .on_hover_text("Clear search")
                    .clicked()
                {
                    self.app_search_query.clear();
                }
            });

            ui.add_space(10.0);

            if filtered_apps.is_empty() {
                subtle_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("No applications match your search.")
                                .color(TEXT_MUTED)
                                .size(12.0),
                        );
                        ui.add_space(12.0);
                    });
                });
            } else {
                // Render directly inside the parent scroll area (no nested scrollbar trap!)
                // Cap displayed items cleanly when search is empty for fast rendering, show all when searching
                let display_limit = if search.is_empty() && !self.apps_filter_added_only {
                    60
                } else {
                    filtered_apps.len()
                };

                for &idx in filtered_apps.iter().take(display_limit) {
                    let app = &self.desktop_apps[idx];
                    let matched_rule = if profile.rules.apps.contains(&app.name) {
                        Some(app.name.clone())
                    } else if profile.rules.apps.contains(&app.id) {
                        Some(app.id.clone())
                    } else {
                        None
                    };
                    let is_added = matched_rule.is_some();

                    let row_frame = egui::Frame::new()
                        .fill(if is_added {
                            Color32::from_rgb(16, 29, 38)
                        } else {
                            BG_SUBTLE
                        })
                        .stroke(Stroke::new(
                            1.0,
                            if is_added {
                                Color32::from_rgb(24, 68, 86)
                            } else {
                                BORDER_SUBTLE
                            },
                        ))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(10, 8));

                    let resp = row_frame.show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        crate::theme::split_row(
                            ui,
                            |ui| {
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&app.name)
                                                    .color(Color32::WHITE)
                                                    .strong()
                                                    .size(12.5),
                                            )
                                            .truncate(),
                                        );
                                        if is_added {
                                            render_pill(
                                                ui,
                                                "ADDED",
                                                STATUS_CONNECTED_BG,
                                                STATUS_CONNECTED,
                                            );
                                        }
                                    });
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&app.exec)
                                                .color(TEXT_MUTED)
                                                .monospace()
                                                .size(10.5),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&app.exec);
                                });
                            },
                            |ui| {
                                if let Some(rule_key) = matched_rule {
                                    let rem_btn = icon_text_button(
                                        ui,
                                        ("sys_app_rem", &app.id),
                                        Icon::X,
                                        "Remove",
                                        STATUS_DISCONNECTED_BG,
                                        Color32::from_rgb(72, 26, 32),
                                        STATUS_DISCONNECTED,
                                        Some(STATUS_DISCONNECTED_BORDER),
                                        Vec2::new(82.0, 24.0),
                                        true,
                                    );
                                    if rem_btn.clicked() {
                                        let _ = self.cmd_tx.send(GuiCommand::RemoveApp(
                                            profile_id.clone(),
                                            rule_key,
                                        ));
                                    }
                                } else {
                                    let add_btn = icon_text_button(
                                        ui,
                                        ("sys_app_add", &app.id),
                                        Icon::Plus,
                                        "Add",
                                        ACCENT_PRIMARY,
                                        ACCENT_PRIMARY_HOVER,
                                        Color32::WHITE,
                                        None,
                                        Vec2::new(82.0, 24.0),
                                        true,
                                    );
                                    if add_btn.clicked() {
                                        let _ = self.cmd_tx.send(GuiCommand::AddApp(
                                            profile_id.clone(),
                                            app.name.clone(),
                                        ));
                                    }
                                }
                            },
                        );
                    });

                    if let Some(comment) = &app.comment {
                        if !comment.is_empty() {
                            resp.response.on_hover_text(comment);
                        }
                    }

                    ui.add_space(3.0);
                }

                if filtered_apps.len() > display_limit {
                    ui.add_space(4.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Showing first {} of {} apps — type in the search box above to filter all apps.",
                                display_limit,
                                filtered_apps.len()
                            ))
                            .color(TEXT_MUTED)
                            .size(11.0),
                        );
                    });
                }
            }
        });
    }

    fn render_folders_section(&mut self, ui: &mut egui::Ui, profile: &ProfileConfig) {
        let profile_id = Some(profile.id.clone());

        full_width_card(ui, |ui| {
            ui.horizontal(|ui| {
                section_header(
                    ui,
                    Icon::Folder,
                    ACCENT_PRIMARY,
                    "SPLIT-TUNNELED DIRECTORY TREES",
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let browse_btn = icon_text_button(
                        ui,
                        "folders_add_btn",
                        Icon::Plus,
                        "Add Directory...",
                        ACCENT_PRIMARY,
                        ACCENT_PRIMARY_HOVER,
                        Color32::WHITE,
                        None,
                        Vec2::new(136.0, 28.0),
                        true,
                    );
                    if browse_btn.clicked() {
                        if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                            let _ = self
                                .cmd_tx
                                .send(GuiCommand::AddFolder(profile_id.clone(), folder));
                        }
                    }
                });
            });

            ui.add_space(5.0);
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Any binary executed inside these directories (and their child processes) automatically inherits this profile's split-tunnel rule.",
                    )
                    .color(TEXT_SECONDARY)
                    .size(11.5),
                )
                .wrap(),
            );

            ui.add_space(10.0);

            if profile.rules.folders.is_empty() {
                subtle_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.add_space(10.0);
                        icon(ui, Icon::Folder, 24.0, TEXT_MUTED);
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "No directories configured yet. Click 'Add Directory...' above.",
                            )
                            .color(TEXT_MUTED)
                            .size(11.5),
                        );
                        ui.add_space(10.0);
                    });
                });
            } else {
                for (i, folder) in profile.rules.folders.iter().enumerate() {
                    let path_str = folder.to_string_lossy().to_string();
                    subtle_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        crate::theme::split_row_centered(
                            ui,
                            24.0,
                            |ui| {
                                icon(ui, Icon::Folder, 14.0, ACCENT_PRIMARY);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&path_str)
                                            .monospace()
                                            .color(Color32::WHITE)
                                            .size(12.0),
                                    )
                                    .truncate()
                                    .selectable(true),
                                )
                                .on_hover_text(&path_str);
                            },
                            |ui| {
                                let rem_btn = icon_text_button(
                                    ui,
                                    ("rem_folder", i),
                                    Icon::X,
                                    "Remove",
                                    STATUS_DISCONNECTED_BG,
                                    Color32::from_rgb(72, 26, 32),
                                    STATUS_DISCONNECTED,
                                    Some(STATUS_DISCONNECTED_BORDER),
                                    Vec2::new(82.0, 24.0),
                                    true,
                                );
                                if rem_btn.clicked() {
                                    let _ = self.cmd_tx.send(GuiCommand::RemoveFolder(
                                        profile_id.clone(),
                                        folder.clone(),
                                    ));
                                }
                            },
                        );
                    });
                    ui.add_space(3.0);
                }
            }
        });
    }

    fn render_ip_ranges_section(&mut self, ui: &mut egui::Ui, profile: &ProfileConfig) {
        let profile_id = Some(profile.id.clone());

        full_width_card(ui, |ui| {
            section_header(
                ui,
                Icon::Globe,
                ACCENT_PRIMARY,
                "CUSTOM REMOTE IP / CIDR ROUTING RULES",
            );
            ui.add_space(8.0);

            let trimmed = self.new_ip_input.trim();
            let valid = is_valid_ip_or_cidr(trimmed);
            let show_invalid = !trimmed.is_empty() && !valid;

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("IP / CIDR:")
                        .color(TEXT_SECONDARY)
                        .size(12.0),
                );
                let btn_w = 100.0 + ui.spacing().item_spacing.x + 20.0;
                let text_w = (ui.available_width() - btn_w).max(120.0);
                let input_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.new_ip_input)
                        .hint_text(hint(
                            "e.g. 192.168.1.0/24, 10.8.0.0/16, 1.1.1.1/32 (Enter to add)",
                        ))
                        .margin(egui::vec2(8.0, 5.0))
                        .desired_width(text_w),
                );

                let enter_pressed =
                    input_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

                let add_btn = icon_text_button(
                    ui,
                    "add_ip_route_btn",
                    Icon::Plus,
                    "Add Route",
                    ACCENT_PRIMARY,
                    ACCENT_PRIMARY_HOVER,
                    Color32::WHITE,
                    None,
                    Vec2::new(100.0, 26.0),
                    valid,
                );
                if (add_btn.clicked() || enter_pressed) && valid {
                    let cidr = self.new_ip_input.trim().to_string();
                    let _ = self.cmd_tx.send(GuiCommand::AddIp(profile_id.clone(), cidr));
                    self.new_ip_input.clear();
                }
            });

            if show_invalid {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    icon(ui, Icon::Alert, 12.0, STATUS_DISCONNECTED);
                    ui.label(
                        RichText::new(
                            "Enter a valid IPv4/IPv6 address or CIDR range (e.g. 10.0.0.0/8 or 1.1.1.1/32).",
                        )
                        .color(STATUS_DISCONNECTED)
                        .size(11.0),
                    );
                });
            }

            ui.add_space(10.0);

            if profile.rules.ip_cidrs.is_empty() {
                subtle_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.add_space(10.0);
                        icon(ui, Icon::Globe, 24.0, TEXT_MUTED);
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("No custom IP routes configured for this profile.")
                                .color(TEXT_MUTED)
                                .size(11.5),
                        );
                        ui.add_space(10.0);
                    });
                });
            } else {
                for (i, ip) in profile.rules.ip_cidrs.iter().enumerate() {
                    subtle_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        crate::theme::split_row_centered(
                            ui,
                            24.0,
                            |ui| {
                                icon(ui, Icon::Globe, 14.0, ACCENT_CYAN);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(ip)
                                            .monospace()
                                            .color(Color32::WHITE)
                                            .strong()
                                            .size(12.5),
                                    )
                                    .truncate()
                                    .selectable(true),
                                )
                                .on_hover_text(ip);
                            },
                            |ui| {
                                let rem_btn = icon_text_button(
                                    ui,
                                    ("rem_ip", i, ip),
                                    Icon::X,
                                    "Remove",
                                    STATUS_DISCONNECTED_BG,
                                    Color32::from_rgb(72, 26, 32),
                                    STATUS_DISCONNECTED,
                                    Some(STATUS_DISCONNECTED_BORDER),
                                    Vec2::new(82.0, 24.0),
                                    true,
                                );
                                if rem_btn.clicked() {
                                    let _ = self.cmd_tx.send(GuiCommand::RemoveIp(
                                        profile_id.clone(),
                                        ip.clone(),
                                    ));
                                }
                            },
                        );
                    });
                    ui.add_space(3.0);
                }
            }
        });
    }
}
