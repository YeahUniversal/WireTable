use crossbeam_channel::{unbounded, Receiver, Sender};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};
use std::collections::VecDeque;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

use wiretable_core::config::{parse_wireguard_conf, parse_wireguard_conf_str, WireGuardProfile};
use wiretable_core::desktop::{scan_desktop_apps, DesktopApp};
use wiretable_ipc::{LogEntry, ProfileConfig, TunnelStatus, WireTableClient};

use crate::icons::{icon, Icon};
use crate::system;
use crate::theme::{
    icon_text_button, square_icon_button, BG_BUTTON_SEC, BG_BUTTON_SEC_HOVER, BG_CARD,
    BORDER_SUBTLE, STATUS_CONNECTED, STATUS_CONNECTED_BG, STATUS_CONNECTED_BORDER,
    STATUS_DISCONNECTED, STATUS_DISCONNECTED_BG, STATUS_DISCONNECTED_BORDER,
    STATUS_DISCONNECTED_HOVER, STATUS_WARNING, STATUS_WARNING_BG, STATUS_WARNING_BORDER,
    TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::types::{ConfigSubTab, GuiCommand, GuiEvent, RulesCategory, Tab, TrafficSample};

const TOAST_DURATION: Duration = Duration::from_secs(3);
const MAX_TRAFFIC_SAMPLES: usize = 40;

#[derive(Debug, Clone, Default)]
pub(crate) struct AwgEditorBuffers {
    pub jc: String,
    pub jmin: String,
    pub jmax: String,
    pub s1: String,
    pub s2: String,
    pub s3: String,
    pub s4: String,
}

pub struct WireTableApp {
    pub(crate) current_tab: Tab,
    pub(crate) config_sub_tab: ConfigSubTab,
    pub(crate) rules_category: RulesCategory,
    pub(crate) status: TunnelStatus,
    pub(crate) selected_profile_id: Option<String>,
    pub(crate) daemon_online: bool,
    pub(crate) action_in_flight: bool,

    // Desktop apps & filtering
    pub(crate) desktop_apps: Vec<DesktopApp>,
    pub(crate) apps_rescanning: bool,
    pub(crate) app_search_query: String,
    pub(crate) apps_filter_added_only: bool,
    pub(crate) manual_app_input: String,
    pub(crate) new_ip_input: String,
    pub(crate) sidebar_search: String,

    // Notifications & copy feedback
    pub(crate) notification: Option<(String, bool, Instant)>,
    pub(crate) copied_feedback: Option<(String, Instant)>,

    // Logs
    pub(crate) logs: Vec<LogEntry>,
    pub(crate) log_filter_level: String,
    pub(crate) log_search_query: String,
    pub(crate) log_auto_scroll: bool,

    // Async systemd status cache
    pub(crate) service_status_cache: Option<(String, Instant)>,
    pub(crate) service_status_checking: bool,

    // Auto-updates & package format
    pub(crate) install_format: crate::updater::InstallFormat,
    pub(crate) update_state: crate::updater::UpdateState,
    pub(crate) update_banner_dismissed: bool,

    // Config & editor state (cached to avoid per-frame disk I/O)
    pub(crate) raw_config_text: String,
    pub(crate) raw_config_profile_id: Option<String>,
    pub(crate) editor_fields: WireGuardProfile,
    pub(crate) editor_profile_id: Option<String>,
    pub(crate) editor_mtu_buf: String,
    pub(crate) editor_port_buf: String,
    pub(crate) editor_keepalive_buf: String,
    pub(crate) editor_awg_bufs: AwgEditorBuffers,
    pub(crate) config_dirty: bool,
    pub(crate) cached_parsed_conf: Option<(String, WireGuardProfile)>,
    pub(crate) show_private_key: bool,
    pub(crate) show_preshared_key: bool,
    pub(crate) show_header_protection_key: bool,
    pub(crate) profile_to_rename: Option<(String, String)>,
    pub(crate) rename_just_started: bool,
    pub(crate) profile_to_delete: Option<(String, String)>,
    pub(crate) pending_clipboard_import: bool,

    // Live connection telemetry & sparkline
    pub(crate) connected_since: Option<Instant>,
    pub(crate) last_traffic_sample: Option<(Instant, u64, u64)>,
    pub(crate) traffic_history: VecDeque<TrafficSample>,

    // Branding logo texture
    pub(crate) brand_logo_texture: Option<egui::TextureHandle>,

    // Channels
    pub(crate) cmd_tx: UnboundedSender<GuiCommand>,
    pub(crate) event_tx: Sender<GuiEvent>,
    pub(crate) event_rx: Receiver<GuiEvent>,
}

impl WireTableApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        crate::theme::apply_theme(&cc.egui_ctx);

        let (cmd_tx, mut cmd_rx) = unbounded_channel::<GuiCommand>();
        let (event_tx, event_rx) = unbounded::<GuiEvent>();
        let worker_event_tx = event_tx.clone();
        let repaint_ctx = cc.egui_ctx.clone();

        // Background worker for event-driven async IPC (zero polling lag)
        thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("Failed to create tokio runtime for GUI IPC");

            rt.block_on(async move {
                let mut client_opt: Option<WireTableClient> = None;
                let mut poll_interval = tokio::time::interval(Duration::from_millis(1500));
                poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

                let send_event = |evt: GuiEvent| {
                    let _ = worker_event_tx.send(evt);
                    repaint_ctx.request_repaint();
                };

                loop {
                    tokio::select! {
                        biased;

                        // Instant (<1ms) wake-up on GUI commands
                        maybe_cmd = cmd_rx.recv() => {
                            let Some(cmd) = maybe_cmd else { break; };

                            // Drain & coalesce any burst of commands cleanly
                            let mut batch = vec![cmd];
                            while let Ok(next) = cmd_rx.try_recv() {
                                batch.push(next);
                            }

                            let mut need_status_refresh = false;

                            for cmd in batch {
                                let is_action = matches!(
                                    cmd,
                                    GuiCommand::Connect(_) | GuiCommand::Disconnect
                                );
                                let is_silent = matches!(
                                    cmd,
                                    GuiCommand::SilentRefresh
                                        | GuiCommand::GetConfigContent(_)
                                        | GuiCommand::SelectProfile(_)
                                );

                                // If offline, attempt a quick reconnect before failing
                                if client_opt.is_none() {
                                    if let Ok(client) = WireTableClient::connect().await {
                                        client_opt = Some(client);
                                        send_event(GuiEvent::DaemonConnected(true));
                                    }
                                }

                                if let Some(client) = &mut client_opt {
                                    let res: Result<String, wiretable_ipc::IpcError> = match cmd {
                                        GuiCommand::Connect(profile) => {
                                            client.connect_tunnel(profile).await
                                        }
                                        GuiCommand::Disconnect => client.disconnect_tunnel().await,
                                        GuiCommand::SelectProfile(id) => client.select_profile(id).await,
                                        GuiCommand::ImportProfile(path, mode) => {
                                            client.import_profile(path, mode).await
                                        }
                                        GuiCommand::ImportPayload(payload, mode) => {
                                            client.import_payload(payload, mode).await
                                        }
                                        GuiCommand::DuplicateProfile(id) => {
                                            client.duplicate_profile(id).await
                                        }
                                        GuiCommand::RenameProfile(id, new_name) => {
                                            match client.rename_profile(id.clone(), new_name).await {
                                                Ok(msg) => {
                                                    if let Ok(fresh) =
                                                        client.get_config_content(id.clone()).await
                                                    {
                                                        send_event(GuiEvent::ConfigContentReceived(
                                                            id, fresh,
                                                        ));
                                                    }
                                                    Ok(msg)
                                                }
                                                Err(e) => Err(e),
                                            }
                                        }
                                        GuiCommand::DeleteProfile(id) => client.delete_profile(id).await,
                                        GuiCommand::SetMode(profile_id, mode) => {
                                            client.set_mode(profile_id, mode).await
                                        }
                                        GuiCommand::AddApp(profile_id, app) => {
                                            client.add_app(profile_id, app).await
                                        }
                                        GuiCommand::RemoveApp(profile_id, app) => {
                                            client.remove_app(profile_id, app).await
                                        }
                                        GuiCommand::AddFolder(profile_id, folder) => {
                                            client.add_folder(profile_id, folder).await
                                        }
                                        GuiCommand::RemoveFolder(profile_id, folder) => {
                                            client.remove_folder(profile_id, folder).await
                                        }
                                        GuiCommand::AddIp(profile_id, cidr) => {
                                            client.add_ip(profile_id, cidr).await
                                        }
                                        GuiCommand::RemoveIp(profile_id, cidr) => {
                                            client.remove_ip(profile_id, cidr).await
                                        }
                                        GuiCommand::RefreshStatus => Ok("Status refreshed".to_string()),
                                        GuiCommand::SilentRefresh => Ok(String::new()),
                                        GuiCommand::FetchLogs(min_lvl) => {
                                            match client.get_logs(Some(300), min_lvl).await {
                                                Ok(logs) => {
                                                    send_event(GuiEvent::LogsReceived(logs));
                                                    Ok("Logs refreshed".to_string())
                                                }
                                                Err(e) => Err(e),
                                            }
                                        }
                                        GuiCommand::SetLogLevel(lvl) => client.set_log_level(lvl).await,
                                        GuiCommand::SetAutoConnect(enabled) => {
                                            client.set_auto_connect(enabled).await
                                        }
                                        GuiCommand::SetTunnelBackend(backend) => {
                                            client.set_tunnel_backend(backend).await
                                        }
                                        GuiCommand::GetConfigContent(id) => {
                                            match client.get_config_content(id.clone()).await {
                                                Ok(content) => {
                                                    send_event(GuiEvent::ConfigContentReceived(id, content));
                                                    Ok(String::new())
                                                }
                                                Err(e) => Err(e),
                                            }
                                        }
                                        GuiCommand::SaveConfigContent(id, content) => {
                                            match client.save_config_content(id.clone(), content).await {
                                                Ok(msg) => {
                                                    send_event(GuiEvent::ConfigSaved);
                                                    if let Ok(fresh) =
                                                        client.get_config_content(id.clone()).await
                                                    {
                                                        send_event(GuiEvent::ConfigContentReceived(id, fresh));
                                                    }
                                                    Ok(msg)
                                                }
                                                Err(e) => Err(e),
                                            }
                                        }
                                    };

                                    match res {
                                        Ok(msg) => {
                                            if !is_silent && !msg.is_empty() {
                                                send_event(GuiEvent::Notification(msg, false));
                                            }
                                            need_status_refresh = true;
                                        }
                                        Err(e) => {
                                            if matches!(e, wiretable_ipc::IpcError::Disconnected | wiretable_ipc::IpcError::Io(_)) {
                                                client_opt = None;
                                                send_event(GuiEvent::DaemonConnected(false));
                                            }
                                            if !is_silent {
                                                send_event(GuiEvent::Notification(e.to_string(), true));
                                            }
                                        }
                                    }
                                } else if !is_silent {
                                    send_event(GuiEvent::Notification(
                                        "Cannot execute command: Daemon offline".into(),
                                        true,
                                    ));
                                }

                                if is_action {
                                    send_event(GuiEvent::ActionFinished);
                                }
                            }

                            // Single status refresh after the batch instead of once per queued command
                            if need_status_refresh {
                                if let Some(client) = &mut client_opt {
                                    if let Ok(st) = client.get_status().await {
                                        send_event(GuiEvent::StatusUpdate(st));
                                    }
                                }
                            }
                        }

                        // Periodic background reconnect + status & log poll (1.5s, fires immediately on startup)
                        _ = poll_interval.tick() => {
                            if client_opt.is_none() {
                                match WireTableClient::connect().await {
                                    Ok(client) => {
                                        client_opt = Some(client);
                                        send_event(GuiEvent::DaemonConnected(true));
                                    }
                                    Err(_) => {
                                        send_event(GuiEvent::DaemonConnected(false));
                                    }
                                }
                            }

                            let mut disconnected = false;
                            if let Some(client) = &mut client_opt {
                                match client.get_status().await {
                                    Ok(status) => {
                                        send_event(GuiEvent::StatusUpdate(status));
                                    }
                                    Err(_) => {
                                        disconnected = true;
                                    }
                                }

                                if !disconnected {
                                    if let Ok(logs) = client.get_logs(Some(300), None).await {
                                        send_event(GuiEvent::LogsReceived(logs));
                                    }
                                }
                            }

                            if disconnected {
                                client_opt = None;
                                send_event(GuiEvent::DaemonConnected(false));
                            }
                        }
                    }
                }
            });
        });

        let desktop_apps = scan_desktop_apps();
        let install_format = crate::updater::InstallFormat::detect();
        let brand_logo_texture = crate::icons::load_brand_logo_texture(&cc.egui_ctx);

        // Non-blocking startup update check against GitHub Releases (2s after launch)
        crate::updater::check_for_updates_async(
            event_tx.clone(),
            cc.egui_ctx.clone(),
            true,
            Duration::from_secs(2),
        );

        Self {
            current_tab: Tab::Dashboard,
            config_sub_tab: ConfigSubTab::RoutingRules,
            rules_category: RulesCategory::Applications,
            status: TunnelStatus::default(),
            selected_profile_id: None,
            daemon_online: false,
            action_in_flight: false,
            desktop_apps,
            apps_rescanning: false,
            app_search_query: String::new(),
            apps_filter_added_only: false,
            manual_app_input: String::new(),
            new_ip_input: String::new(),
            sidebar_search: String::new(),
            notification: None,
            copied_feedback: None,
            logs: Vec::new(),
            log_filter_level: "ALL".to_string(),
            log_search_query: String::new(),
            log_auto_scroll: true,
            service_status_cache: None,
            service_status_checking: false,
            install_format,
            update_state: crate::updater::UpdateState::Checking,
            update_banner_dismissed: false,
            raw_config_text: String::new(),
            raw_config_profile_id: None,
            editor_fields: WireGuardProfile::default(),
            editor_profile_id: None,
            editor_mtu_buf: String::new(),
            editor_port_buf: String::new(),
            editor_keepalive_buf: String::new(),
            editor_awg_bufs: AwgEditorBuffers::default(),
            config_dirty: false,
            cached_parsed_conf: None,
            show_private_key: false,
            show_preshared_key: false,
            show_header_protection_key: false,
            profile_to_rename: None,
            rename_just_started: false,
            profile_to_delete: None,
            pending_clipboard_import: false,
            connected_since: None,
            last_traffic_sample: None,
            traffic_history: VecDeque::with_capacity(MAX_TRAFFIC_SAMPLES),
            brand_logo_texture,
            cmd_tx,
            event_tx,
            event_rx,
        }
    }

    pub fn notify(&mut self, msg: impl Into<String>, is_err: bool) {
        let s = msg.into();
        if s.trim().is_empty() {
            return;
        }
        // Avoid resetting the countdown if the exact same toast is already visible
        if let Some((existing, existing_err, _)) = &self.notification {
            if existing == &s && *existing_err == is_err {
                return;
            }
        }
        self.notification = Some((s, is_err, Instant::now()));
    }

    pub fn record_copy(&mut self, val: String, toast_msg: impl Into<String>) {
        self.copied_feedback = Some((val, Instant::now()));
        self.notify(toast_msg, false);
    }

    pub fn request_connect(&mut self, profile: Option<String>) {
        self.action_in_flight = true;
        let _ = self.cmd_tx.send(GuiCommand::Connect(profile));
    }

    pub fn request_disconnect(&mut self) {
        self.action_in_flight = true;
        let _ = self.cmd_tx.send(GuiCommand::Disconnect);
    }

    /// Immediately import the latest text content from the system clipboard (raw .conf, vpn://, wireguard://, awg://).
    pub fn trigger_import_from_clipboard(&mut self, ctx: &egui::Context) {
        if !self.daemon_online {
            self.notify(
                "Start the WireTable root daemon first to import profiles",
                true,
            );
            return;
        }

        if let Ok(mut cb) = arboard::Clipboard::new() {
            if let Ok(text) = cb.get_text() {
                if text.trim().is_empty() {
                    self.notify("Clipboard is empty", true);
                } else {
                    let _ = self.cmd_tx.send(GuiCommand::ImportPayload(
                        text,
                        Some(wiretable_ipc::TunnelMode::Exclusive),
                    ));
                }
                return;
            }
        }

        // Fallback for compositors (e.g. GNOME Wayland) that restrict background clipboard reads
        // and deliver clipboard text through the focused window surface via `Event::Paste`.
        self.pending_clipboard_import = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
    }

    pub fn sync_editor_buffers_from_fields(&mut self) {
        self.editor_mtu_buf = self
            .editor_fields
            .mtu
            .map(|v| v.to_string())
            .unwrap_or_default();
        self.editor_port_buf = self
            .editor_fields
            .listen_port
            .map(|v| v.to_string())
            .unwrap_or_default();
        self.editor_keepalive_buf = self
            .editor_fields
            .persistent_keepalive
            .clone()
            .unwrap_or_default();

        let awg = &self.editor_fields.amnezia;
        self.editor_awg_bufs = AwgEditorBuffers {
            jc: awg.jc.map(|v| v.to_string()).unwrap_or_default(),
            jmin: awg.jmin.map(|v| v.to_string()).unwrap_or_default(),
            jmax: awg.jmax.map(|v| v.to_string()).unwrap_or_default(),
            s1: awg.s1.map(|v| v.to_string()).unwrap_or_default(),
            s2: awg.s2.map(|v| v.to_string()).unwrap_or_default(),
            s3: awg.s3.map(|v| v.to_string()).unwrap_or_default(),
            s4: awg.s4.map(|v| v.to_string()).unwrap_or_default(),
        };
    }

    pub fn parsed_config_for(&mut self, profile: &ProfileConfig) -> Option<WireGuardProfile> {
        if self.editor_profile_id.as_deref() == Some(&profile.id) {
            return Some(self.editor_fields.clone());
        }
        if let Some((cached_id, parsed)) = &self.cached_parsed_conf {
            if cached_id == &profile.id {
                return Some(parsed.clone());
            }
        }
        // One-time fallback parse from disk if IPC hasn't returned content yet
        if let Ok(parsed) = parse_wireguard_conf(Path::new(&profile.config_path)) {
            self.cached_parsed_conf = Some((profile.id.clone(), parsed.clone()));
            return Some(parsed);
        }
        None
    }

    pub fn check_events(&mut self) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                GuiEvent::StatusUpdate(st) => {
                    let was_connected = self.status.is_connected;
                    let prev_active_id = self
                        .status
                        .active_profile
                        .as_ref()
                        .map(|p| p.id.clone());
                    let new_active_id = st.active_profile.as_ref().map(|p| p.id.clone());

                    // Update session uptime & traffic sparkline
                    if st.is_connected {
                        if !was_connected || prev_active_id != new_active_id {
                            self.connected_since = Some(Instant::now());
                            self.traffic_history.clear();
                            self.last_traffic_sample =
                                Some((Instant::now(), st.rx_bytes, st.tx_bytes));
                        } else if let Some((prev_t, prev_rx, prev_tx)) = self.last_traffic_sample {
                            let dt = prev_t.elapsed().as_secs_f64();
                            if dt >= 0.4 {
                                let rx_rate =
                                    st.rx_bytes.saturating_sub(prev_rx) as f64 / dt;
                                let tx_rate =
                                    st.tx_bytes.saturating_sub(prev_tx) as f64 / dt;
                                if self.traffic_history.len() >= MAX_TRAFFIC_SAMPLES {
                                    self.traffic_history.pop_front();
                                }
                                self.traffic_history
                                    .push_back(TrafficSample { rx_rate, tx_rate });
                                self.last_traffic_sample =
                                    Some((Instant::now(), st.rx_bytes, st.tx_bytes));
                            }
                        } else {
                            self.last_traffic_sample =
                                Some((Instant::now(), st.rx_bytes, st.tx_bytes));
                        }
                    } else {
                        self.connected_since = None;
                        self.last_traffic_sample = None;
                        self.traffic_history.clear();
                    }

                    self.status = st;

                    // Keep selected_profile_id valid
                    let selection_exists = self
                        .selected_profile_id
                        .as_ref()
                        .map(|id| {
                            self.status
                                .available_profiles
                                .iter()
                                .any(|p| &p.id == id)
                        })
                        .unwrap_or(false);
                    if !selection_exists {
                        if let Some(active) = &self.status.active_profile {
                            self.selected_profile_id = Some(active.id.clone());
                        } else if let Some(first) = self.status.available_profiles.first() {
                            self.selected_profile_id = Some(first.id.clone());
                        } else {
                            self.selected_profile_id = None;
                        }
                    }
                }
                GuiEvent::DaemonConnected(online) => {
                    self.daemon_online = online;
                    if !online {
                        self.action_in_flight = false;
                        self.connected_since = None;
                    }
                }
                GuiEvent::Notification(msg, is_err) => {
                    self.notify(msg, is_err);
                }
                GuiEvent::LogsReceived(l) => {
                    self.logs = l;
                }
                GuiEvent::ConfigContentReceived(id, content) => {
                    self.raw_config_text = content.clone();
                    self.raw_config_profile_id = Some(id.clone());
                    self.config_dirty = false;
                    if let Ok(mut parsed) = parse_wireguard_conf_str(
                        &content,
                        Path::new(&format!("{}.conf", id)),
                    ) {
                        if !parsed.explicit_name {
                            if let Some(p) = self
                                .status
                                .available_profiles
                                .iter()
                                .find(|p| p.id == id)
                            {
                                parsed.name = p.name.clone();
                            }
                        }
                        self.editor_fields = parsed.clone();
                        self.editor_profile_id = Some(id.clone());
                        self.cached_parsed_conf = Some((id, parsed));
                        self.sync_editor_buffers_from_fields();
                    }
                }
                GuiEvent::ConfigSaved => {
                    self.config_dirty = false;
                }
                GuiEvent::ServiceStatus(status_str) => {
                    self.service_status_cache = Some((status_str, Instant::now()));
                    self.service_status_checking = false;
                }
                GuiEvent::DesktopAppsScanned(apps) => {
                    let count = apps.len();
                    self.desktop_apps = apps;
                    self.apps_rescanning = false;
                    self.notify(format!("Detected {} installed applications", count), false);
                }
                GuiEvent::UpdateCheckFinished(state) => {
                    if matches!(state, crate::updater::UpdateState::Available(_)) {
                        self.update_banner_dismissed = false;
                    }
                    self.update_state = state;
                }
                GuiEvent::ActionFinished => {
                    self.action_in_flight = false;
                }
            }
        }

        // Auto-fetch config content when selected profile changes
        if self.daemon_online {
            if let Some(sel_id) = self.selected_profile().map(|p| p.id.clone()) {
                if self.raw_config_profile_id.as_deref() != Some(&sel_id) {
                    let _ = self.cmd_tx.send(GuiCommand::GetConfigContent(sel_id.clone()));
                    self.raw_config_profile_id = Some(sel_id);
                    self.config_dirty = false;
                }
            }
        }

        if let Some((_, _, time)) = self.notification {
            if time.elapsed() > TOAST_DURATION {
                self.notification = None;
            }
        }

        if let Some((_, time)) = self.copied_feedback {
            if time.elapsed() > Duration::from_secs(2) {
                self.copied_feedback = None;
            }
        }
    }

    /// Currently viewed profile (from sidebar selection or active profile)
    pub fn selected_profile(&self) -> Option<&ProfileConfig> {
        if let Some(id) = &self.selected_profile_id {
            if let Some(p) = self.status.available_profiles.iter().find(|p| &p.id == id) {
                return Some(p);
            }
        }
        self.status
            .active_profile
            .as_ref()
            .or_else(|| self.status.available_profiles.first())
    }

    pub fn launch_daemon(&self) {
        system::launch_daemon(self.cmd_tx.clone());
    }

    pub fn daemon_version_mismatch(&self) -> bool {
        self.daemon_online
            && !self.status.daemon_version.is_empty()
            && self.status.daemon_version != env!("CARGO_PKG_VERSION")
    }

    fn render_update_banner(&mut self, ui: &mut egui::Ui) {
        use crate::theme::{
            ACCENT_PRIMARY, ACCENT_PRIMARY_HOVER, STATUS_CONNECTED_HOVER, STATUS_INFO_BG,
            STATUS_INFO_BORDER,
        };
        use crate::updater::{
            open_gear_lever, open_url_in_browser, perform_one_click_update, restart_application,
            InstallFormat, UpdateState,
        };

        // 1. Post-update restart banner
        if let UpdateState::UpdatedReadyToRestart {
            new_version,
            restart_target,
        } = self.update_state.clone()
        {
            let frame = egui::Frame::new()
                .fill(STATUS_CONNECTED_BG)
                .stroke(Stroke::new(1.0, STATUS_CONNECTED_BORDER))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(14, 10));

            frame.show(ui, |ui| {
                ui.set_width(ui.available_width());
                crate::theme::split_row_centered(
                    ui,
                    28.0,
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        icon(ui, Icon::Check, 15.0, STATUS_CONNECTED);
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "WireTable v{} has been installed — restart to finish updating",
                                    new_version
                                ))
                                .color(Color32::WHITE)
                                .strong()
                                .size(12.5),
                            )
                            .truncate(),
                        );
                    },
                    |ui| {
                        if icon_text_button(
                            ui,
                            "banner_restart_updated_app",
                            Icon::Refresh,
                            "Restart App",
                            STATUS_CONNECTED,
                            STATUS_CONNECTED_HOVER,
                            Color32::WHITE,
                            None,
                            Vec2::new(118.0, 28.0),
                            true,
                        )
                        .clicked()
                        {
                            restart_application(restart_target.as_deref());
                        }
                    },
                );
            });
            ui.add_space(8.0);
            return;
        }

        // 2. Update available banner
        if !self.update_banner_dismissed {
            if let UpdateState::Available(info) = self.update_state.clone() {
                let frame = egui::Frame::new()
                    .fill(STATUS_INFO_BG)
                    .stroke(Stroke::new(1.0, STATUS_INFO_BORDER))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(14, 10));

                frame.show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    crate::theme::split_row_centered(
                        ui,
                        28.0,
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            icon(ui, Icon::Download, 15.0, ACCENT_PRIMARY_HOVER);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "Update Available: WireTable v{} (current v{})",
                                        info.latest_version,
                                        env!("CARGO_PKG_VERSION")
                                    ))
                                    .color(Color32::WHITE)
                                    .strong()
                                    .size(12.5),
                                )
                                .truncate(),
                            );
                        },
                        |ui| {
                            if square_icon_button(
                                ui,
                                "dismiss_update_banner",
                                Icon::X,
                                24.0,
                                11.0,
                                Color32::TRANSPARENT,
                                BG_BUTTON_SEC_HOVER,
                                TEXT_SECONDARY,
                                Color32::WHITE,
                                None,
                            )
                            .on_hover_text("Dismiss for this session")
                            .clicked()
                            {
                                self.update_banner_dismissed = true;
                            }

                            if matches!(
                                self.install_format,
                                InstallFormat::AppImage {
                                    gear_lever_available: true,
                                    ..
                                }
                            ) && icon_text_button(
                                ui,
                                "banner_open_gearlever",
                                Icon::Apps,
                                "Gear Lever",
                                BG_BUTTON_SEC,
                                BG_BUTTON_SEC_HOVER,
                                TEXT_PRIMARY,
                                Some(BORDER_SUBTLE),
                                Vec2::new(102.0, 28.0),
                                true,
                            )
                            .on_hover_text("Open Gear Lever to delta-update via embedded zsync")
                            .clicked()
                            {
                                let _ = open_gear_lever();
                            }

                            let can_direct_update = match &self.install_format {
                                InstallFormat::AppImage { .. } => info.appimage_url.is_some(),
                                InstallFormat::DebPackage => info.deb_url.is_some(),
                                InstallFormat::Standalone => false,
                            };

                            let primary_label = if can_direct_update {
                                "Update Now"
                            } else {
                                "View Release"
                            };

                            if icon_text_button(
                                ui,
                                "banner_one_click_update",
                                Icon::Download,
                                primary_label,
                                ACCENT_PRIMARY,
                                ACCENT_PRIMARY_HOVER,
                                Color32::WHITE,
                                None,
                                Vec2::new(116.0, 28.0),
                                true,
                            )
                            .clicked()
                            {
                                if can_direct_update {
                                    perform_one_click_update(
                                        info.clone(),
                                        self.install_format.clone(),
                                        self.event_tx.clone(),
                                        ui.ctx().clone(),
                                    );
                                } else {
                                    open_url_in_browser(&info.html_url);
                                }
                            }
                        },
                    );
                });
                ui.add_space(8.0);
            }
        }

        // 3. Updating progress indicator banner
        if let UpdateState::Updating(step_msg) = self.update_state.clone() {
            let frame = egui::Frame::new()
                .fill(STATUS_INFO_BG)
                .stroke(Stroke::new(1.0, STATUS_INFO_BORDER))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(14, 9));
            frame.show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    icon(ui, Icon::Download, 14.0, ACCENT_PRIMARY_HOVER);
                    ui.label(
                        RichText::new(step_msg)
                            .color(Color32::WHITE)
                            .strong()
                            .size(12.0),
                    );
                });
            });
            ui.add_space(8.0);
        }
    }

    pub fn save_current_editor(&mut self) {
        let Some(profile) = self.selected_profile().cloned() else {
            return;
        };
        match self.config_sub_tab {
            ConfigSubTab::Editor => {
                self.editor_fields.wiretable_mode = Some(profile.mode);
                self.editor_fields.wiretable_apps = profile.rules.apps.clone();
                self.editor_fields.wiretable_folders = profile.rules.folders.clone();
                self.editor_fields.wiretable_ips = profile.rules.ip_cidrs.clone();
                let serialized =
                    wiretable_core::config::serialize_wireguard_conf(&self.editor_fields);
                self.raw_config_text = serialized.clone();
                let _ = self
                    .cmd_tx
                    .send(GuiCommand::SaveConfigContent(profile.id, serialized));
            }
            ConfigSubTab::RawEditor => {
                let _ = self.cmd_tx.send(GuiCommand::SaveConfigContent(
                    profile.id,
                    self.raw_config_text.clone(),
                ));
            }
            ConfigSubTab::RoutingRules => {}
        }
    }

    fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context) {
        if self.pending_clipboard_import {
            let pasted = ctx.input(|i| {
                i.events.iter().find_map(|ev| match ev {
                    egui::Event::Paste(text) => Some(text.clone()),
                    _ => None,
                })
            });
            if let Some(text) = pasted {
                self.pending_clipboard_import = false;
                if text.trim().is_empty() {
                    self.notify("Clipboard is empty", true);
                } else {
                    let _ = self.cmd_tx.send(GuiCommand::ImportPayload(
                        text,
                        Some(wiretable_ipc::TunnelMode::Exclusive),
                    ));
                }
                return;
            }
        }

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.profile_to_rename.is_some() {
                self.profile_to_rename = None;
                return;
            }
            if self.profile_to_delete.is_some() {
                self.profile_to_delete = None;
                return;
            }
        }

        let modifiers = ctx.input(|i| i.modifiers);
        if modifiers.command {
            if ctx.input(|i| i.key_pressed(egui::Key::Num1)) {
                self.current_tab = Tab::Dashboard;
            } else if ctx.input(|i| i.key_pressed(egui::Key::Num2)) {
                self.current_tab = Tab::ConfigSettings;
            } else if ctx.input(|i| i.key_pressed(egui::Key::Num3)) {
                self.current_tab = Tab::Logs;
            } else if ctx.input(|i| i.key_pressed(egui::Key::Num4)) {
                self.current_tab = Tab::Settings;
            } else if ctx.input(|i| i.key_pressed(egui::Key::R)) {
                let _ = self.cmd_tx.send(GuiCommand::RefreshStatus);
            } else if ctx.input(|i| i.key_pressed(egui::Key::S))
                && self.current_tab == Tab::Dashboard
                && matches!(
                    self.config_sub_tab,
                    ConfigSubTab::Editor | ConfigSubTab::RawEditor
                )
            {
                self.save_current_editor();
            }
        }
    }

    fn render_floating_toast(&mut self, ctx: &egui::Context) {
        let Some((msg, is_err, created)) = self.notification.clone() else {
            return;
        };

        let elapsed = created.elapsed().as_secs_f32();
        let progress = (1.0 - elapsed / TOAST_DURATION.as_secs_f32()).clamp(0.0, 1.0);
        if progress <= 0.0 {
            self.notification = None;
            return;
        }

        let (bg, border, fg, kind) = if is_err {
            (
                STATUS_DISCONNECTED_BG,
                STATUS_DISCONNECTED_BORDER,
                STATUS_DISCONNECTED,
                Icon::Alert,
            )
        } else {
            (
                STATUS_CONNECTED_BG,
                STATUS_CONNECTED_BORDER,
                STATUS_CONNECTED,
                Icon::Check,
            )
        };

        let mut dismiss = false;

        egui::Area::new(egui::Id::new("floating_toast"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -16.0))
            .show(ctx, |ui| {
                let frame = egui::Frame::new()
                    .fill(bg)
                    .stroke(Stroke::new(1.0, border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 9))
                    .shadow(egui::Shadow {
                        offset: [0, 4],
                        blur: 14,
                        spread: 0,
                        color: Color32::from_black_alpha(120),
                    });

                let resp = frame.show(ui, |ui| {
                    ui.set_max_width(420.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        icon(ui, kind, 14.0, fg);
                        ui.add(
                            egui::Label::new(RichText::new(&msg).color(TEXT_PRIMARY).strong().size(12.0))
                                .wrap(),
                        );
                        if square_icon_button(
                            ui,
                            "dismiss_toast",
                            Icon::X,
                            18.0,
                            10.0,
                            Color32::TRANSPARENT,
                            Color32::from_white_alpha(20),
                            TEXT_SECONDARY,
                            Color32::WHITE,
                            None,
                        )
                        .clicked()
                        {
                            dismiss = true;
                        }
                    });
                });

                // Subtle bottom lifetime progress bar
                let rect = resp.response.rect;
                let bar_y = rect.bottom() - 2.0;
                let bar_w = (rect.width() - 12.0) * progress;
                if bar_w > 1.0 {
                    ui.painter().line_segment(
                        [
                            egui::Pos2::new(rect.left() + 6.0, bar_y),
                            egui::Pos2::new(rect.left() + 6.0 + bar_w, bar_y),
                        ],
                        Stroke::new(2.0, fg),
                    );
                }
            });

        if dismiss {
            self.notification = None;
        }
    }

    fn render_delete_modal(&mut self, ctx: &egui::Context) {
        let Some((del_id, del_name)) = self.profile_to_delete.clone() else {
            return;
        };

        // Full-screen dimmed backdrop scrim blocking clicks behind modal
        let screen_rect = ctx.screen_rect();
        egui::Area::new(egui::Id::new("modal_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(screen_rect.min)
            .show(ctx, |ui| {
                let (rect, response) =
                    ui.allocate_exact_size(screen_rect.size(), egui::Sense::click());
                ui.painter()
                    .rect_filled(rect, 0.0, Color32::from_black_alpha(150));
                if response.clicked() {
                    self.profile_to_delete = None;
                }
            });

        egui::Window::new("Delete Profile")
            .id(egui::Id::new("delete_profile_modal"))
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(
                egui::Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0, STATUS_DISCONNECTED_BORDER))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(18))
                    .shadow(egui::Shadow {
                        offset: [0, 8],
                        blur: 24,
                        spread: 2,
                        color: Color32::from_black_alpha(170),
                    }),
            )
            .show(ctx, |ui| {
                ui.set_max_width(390.0);

                ui.horizontal(|ui| {
                    let badge = egui::Frame::new()
                        .fill(STATUS_DISCONNECTED_BG)
                        .stroke(Stroke::new(1.0, STATUS_DISCONNECTED_BORDER))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(7));
                    badge.show(ui, |ui| {
                        icon(ui, Icon::Alert, 16.0, STATUS_DISCONNECTED);
                    });

                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("Delete Profile")
                                .color(Color32::WHITE)
                                .strong()
                                .size(15.0),
                        );
                        ui.label(
                            RichText::new("This action cannot be undone")
                                .color(TEXT_SECONDARY)
                                .size(11.5),
                        );
                    });
                });

                ui.add_space(12.0);
                ui.label(
                    RichText::new(format!(
                        "Are you sure you want to permanently delete '{}'?",
                        del_name
                    ))
                    .color(TEXT_PRIMARY)
                    .strong()
                    .size(13.0),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "The managed WireGuard configuration file and all associated split-tunnel routing rules will be removed.",
                    )
                    .color(TEXT_SECONDARY)
                    .size(12.0),
                );
                ui.add_space(16.0);

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icon_text_button(
                        ui,
                        "confirm_delete_btn",
                        Icon::Trash,
                        "Delete Profile",
                        STATUS_DISCONNECTED,
                        STATUS_DISCONNECTED_HOVER,
                        Color32::WHITE,
                        None,
                        Vec2::new(124.0, 32.0),
                        true,
                    )
                    .clicked()
                    {
                        let _ = self.cmd_tx.send(GuiCommand::DeleteProfile(del_id.clone()));
                        if self.selected_profile_id.as_deref() == Some(&del_id) {
                            self.selected_profile_id = None;
                            self.raw_config_profile_id = None;
                            self.editor_profile_id = None;
                            self.cached_parsed_conf = None;
                            self.raw_config_text.clear();
                            self.config_dirty = false;
                        }
                        self.profile_to_delete = None;
                    }

                    if icon_text_button(
                        ui,
                        "cancel_delete_btn",
                        Icon::X,
                        "Cancel",
                        BG_BUTTON_SEC,
                        BG_BUTTON_SEC_HOVER,
                        TEXT_PRIMARY,
                        Some(BORDER_SUBTLE),
                        Vec2::new(90.0, 32.0),
                        true,
                    )
                    .clicked()
                    {
                        self.profile_to_delete = None;
                    }
                });
            });
    }
}

impl eframe::App for WireTableApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.check_events();
        self.handle_keyboard_shortcuts(ctx);
        // Smooth 60 FPS animation while toast or copy checkmark is active; low-power 1s idle wakeup otherwise
        if self.notification.is_some() || self.copied_feedback.is_some() {
            ctx.request_repaint();
        } else if self.status.is_connected {
            ctx.request_repaint_after(Duration::from_millis(500));
        } else {
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        // Top Navigation Header
        self.render_header(ctx);

        // Left Sidebar: Configurations List
        self.render_sidebar(ctx);

        // Main Content Area
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(crate::theme::BG_APP)
                    .inner_margin(Margin::symmetric(14, 10)),
            )
            .show(ctx, |ui| {
                self.render_update_banner(ui);

                if !self.daemon_online {
                    let warning_frame = egui::Frame::new()
                        .fill(STATUS_WARNING_BG)
                        .stroke(Stroke::new(1.0, STATUS_WARNING_BORDER))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(14, 11));

                    warning_frame.show(ui, |ui| {
                        ui.set_width(ui.available_width());

                        crate::theme::split_row_centered(
                            ui,
                            28.0,
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                icon(ui, Icon::Alert, 16.0, STATUS_WARNING);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new("WireTable Root Daemon is Offline")
                                            .color(STATUS_WARNING)
                                            .strong()
                                            .size(13.5),
                                    )
                                    .truncate(),
                                );
                            },
                            |ui| {
                                if icon_text_button(
                                    ui,
                                    "banner_start_daemon",
                                    Icon::Zap,
                                    "Start Daemon Service",
                                    STATUS_CONNECTED,
                                    crate::theme::STATUS_CONNECTED_HOVER,
                                    Color32::WHITE,
                                    None,
                                    Vec2::new(164.0, 28.0),
                                    true,
                                )
                                .clicked()
                                {
                                    self.launch_daemon();
                                }
                            },
                        );

                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "WireTable requires root privileges to manage WireGuard interfaces and split-tunnel routing. Click 'Start Daemon Service' or run this command in a terminal:",
                                )
                                .color(TEXT_SECONDARY)
                                .size(11.5),
                            )
                            .wrap(),
                        );

                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            let code_bg = egui::Frame::new()
                                .fill(Color32::from_rgb(28, 22, 12))
                                .stroke(Stroke::new(1.0, STATUS_WARNING_BORDER))
                                .corner_radius(CornerRadius::same(5))
                                .inner_margin(Margin::symmetric(8, 3));
                            code_bg.show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new("sudo wiretabled")
                                            .monospace()
                                            .color(Color32::WHITE)
                                            .size(11.5),
                                    )
                                    .extend()
                                    .selectable(true),
                                );
                            });

                            let cmd_copied = self
                                .copied_feedback
                                .as_ref()
                                .map(|(v, ts)| {
                                    v == "sudo wiretabled"
                                        && ts.elapsed() < Duration::from_millis(1600)
                                })
                                .unwrap_or(false);
                            if square_icon_button(
                                ui,
                                "copy_daemon_cmd",
                                if cmd_copied { Icon::Check } else { Icon::Copy },
                                22.0,
                                12.0,
                                Color32::TRANSPARENT,
                                Color32::from_rgb(64, 44, 18),
                                if cmd_copied {
                                    STATUS_CONNECTED
                                } else {
                                    STATUS_WARNING
                                },
                                Color32::WHITE,
                                None,
                            )
                            .on_hover_text(if cmd_copied {
                                "Copied!"
                            } else {
                                "Copy command"
                            })
                            .clicked()
                            {
                                ui.ctx().copy_text("sudo wiretabled".to_string());
                                self.record_copy(
                                    "sudo wiretabled".to_string(),
                                    "Copied 'sudo wiretabled' to clipboard",
                                );
                            }
                        });
                    });
                    ui.add_space(8.0);
                }

                match self.current_tab {
                    Tab::Dashboard => {
                        egui::ScrollArea::vertical()
                            .id_salt("dashboard_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                self.render_dashboard(ui);
                            });
                    }
                    Tab::ConfigSettings => {
                        egui::ScrollArea::vertical()
                            .id_salt("routing_rules_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                egui::Frame::new()
                                    .inner_margin(Margin {
                                        left: 0,
                                        right: 12,
                                        top: 0,
                                        bottom: 0,
                                    })
                                    .show(ui, |ui| {
                                        self.render_config_settings(ui);
                                    });
                            });
                    }
                    Tab::Logs => {
                        self.render_logs(ui);
                    }
                    Tab::Settings => {
                        egui::ScrollArea::vertical()
                            .id_salt("settings_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                self.render_settings(ui);
                            });
                    }
                }
            });

        // Floating Overlay Toast (zero layout jump)
        self.render_floating_toast(ctx);

        // Delete Confirmation Modal with dimmed backdrop
        self.render_delete_modal(ctx);
    }
}
