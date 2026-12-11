use anyhow::{Context, Result};
use clap::Parser;
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};
use tracing_subscriber::layer::{Context as TracingContext, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

use wiretable_core::cgroup::{
    bypass_cgroup_path, ensure_cgroups, evacuate_cgroup, list_cgroup_pids, tunnel_cgroup_path,
};
use wiretable_core::config::{parse_wireguard_conf, WireTableConfig};
use wiretable_core::nftables::{setup_cgroup_marking, teardown_nftables};
use wiretable_core::process_monitor::scan_and_assign_processes;
use wiretable_core::routing::RoutingManager;
use wiretable_core::tunnel::{cleanup_stale_interface, ActiveDriverKind, TunnelRuntime};
use wiretable_ipc::{
    IpcRequest, IpcResponse, LogEntry, TunnelMode, TunnelStatus, DEFAULT_SOCKET_PATH,
    FALLBACK_SOCKET_PATH,
};

#[derive(Parser, Debug)]
#[command(author, version, about = "WireTable background daemon for WireGuard split-tunneling")]
struct Args {
    /// Custom path for the Unix domain socket
    #[arg(short, long)]
    socket: Option<PathBuf>,
}

fn current_timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let millis = now.subsec_millis();
    let hours = (secs / 3600) % 24;
    let mins = (secs / 60) % 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}.{:03}", hours, mins, s, millis)
}

#[derive(Default)]
struct MessageVisitor {
    message: String,
}

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{:?}", value);
        } else {
            if !self.message.is_empty() {
                self.message.push(' ');
            }
            self.message.push_str(&format!("{}={:?}", field.name(), value));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            if !self.message.is_empty() {
                self.message.push(' ');
            }
            self.message.push_str(&format!("{}={}", field.name(), value));
        }
    }
}

pub struct RingBufferLayer {
    buffer: Arc<StdMutex<VecDeque<LogEntry>>>,
    max_capacity: usize,
}

impl RingBufferLayer {
    pub fn new(buffer: Arc<StdMutex<VecDeque<LogEntry>>>, max_capacity: usize) -> Self {
        Self { buffer, max_capacity }
    }
}

impl<S> Layer<S> for RingBufferLayer
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: TracingContext<'_, S>) {
        let metadata = event.metadata();
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);

        let entry = LogEntry {
            timestamp: current_timestamp(),
            level: metadata.level().to_string(),
            target: metadata.target().to_string(),
            message: visitor.message,
        };

        if let Ok(mut buf) = self.buffer.lock() {
            if buf.len() >= self.max_capacity {
                buf.pop_front();
            }
            buf.push_back(entry);
        }
    }
}

type ReloadHandle = tracing_subscriber::reload::Handle<tracing_subscriber::EnvFilter, tracing_subscriber::Registry>;

struct DaemonState {
    config: WireTableConfig,
    is_connected: bool,
    routing: Option<RoutingManager>,
    tunnel_runtime: Option<TunnelRuntime>,
    active_profile_id: Option<String>,
    active_effective_mode: Option<TunnelMode>,
    log_buffer: Arc<StdMutex<VecDeque<LogEntry>>>,
    reload_handle: ReloadHandle,
    current_log_level: String,
}

/// Resolve the effective kernel routing mode for a profile.
/// In Whitelist (Exclusive) mode with no rules applied, fall back to Full System VPN
/// (Inclusive mode with an empty bypass list) so all system traffic routes through WireGuard.
fn effective_tunnel_mode(profile: &wiretable_ipc::ProfileConfig) -> TunnelMode {
    if profile.mode == TunnelMode::Exclusive && profile.rules.is_empty() {
        TunnelMode::Inclusive
    } else {
        profile.mode
    }
}

impl DaemonState {
    fn new(log_buffer: Arc<StdMutex<VecDeque<LogEntry>>>, reload_handle: ReloadHandle) -> Self {
        let config = WireTableConfig::load();
        Self {
            config,
            is_connected: false,
            routing: None,
            tunnel_runtime: None,
            active_profile_id: None,
            active_effective_mode: None,
            log_buffer,
            reload_handle,
            current_log_level: "info".to_string(),
        }
    }

    fn get_status(&self) -> TunnelStatus {
        let active_profile = self
            .active_profile_id
            .as_deref()
            .and_then(|id| self.config.get_profile(id))
            .or_else(|| self.config.active_profile())
            .cloned();

        let active_cgroup = match active_profile.as_ref().map(|p| p.mode) {
            Some(TunnelMode::Inclusive) => bypass_cgroup_path(),
            _ => tunnel_cgroup_path(),
        };

        let mut status = TunnelStatus {
            is_connected: self.is_connected,
            interface: Some(wiretable_core::DEFAULT_INTERFACE.to_string()),
            active_profile: active_profile.clone(),
            available_profiles: self.config.list_profiles(),
            active_processes_count: list_cgroup_pids(&active_cgroup)
                .map(|p| p.len())
                .unwrap_or(0),
            auto_connect: self.config.auto_connect,
            log_level: self.current_log_level.clone(),
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            tunnel_backend: self.config.tunnel_backend,
            active_driver: self
                .tunnel_runtime
                .as_ref()
                .map(|rt| rt.driver_kind().label().to_string()),
            ..Default::default()
        };

        if let Some(rt) = &self.tunnel_runtime {
            if let Ok((rx, tx, endpoint, last_handshake)) = rt.query_stats() {
                status.rx_bytes = rx;
                status.tx_bytes = tx;
                status.endpoint = endpoint;
                status.last_handshake = last_handshake;
            }
        } else if let Some(routing) = &self.routing {
            if let Ok((rx, tx, endpoint, last_handshake)) = routing.query_wg_stats() {
                status.rx_bytes = rx;
                status.tx_bytes = tx;
                status.endpoint = endpoint;
                status.last_handshake = last_handshake;
            }
        }

        if let Some(profile) = &active_profile {
            if let Ok(wg_prof) = parse_wireguard_conf(Path::new(&profile.config_path)) {
                status.vpn_ip = wg_prof.address;
                if status.endpoint.is_none() {
                    status.endpoint = wg_prof.endpoint;
                }
            }
        }

        status
    }

    /// Remove any leftover WireTable runtime interface, rules, or nftables state
    /// without affecting any other VPNs on the system.
    fn cleanup_stale_runtime(&mut self) {
        let iface = wiretable_core::DEFAULT_INTERFACE;

        let _ = RoutingManager::new(iface).disable();
        let _ = teardown_nftables();
        let _ = evacuate_cgroup(&tunnel_cgroup_path());
        let _ = evacuate_cgroup(&bypass_cgroup_path());

        if let Some(mut rt) = self.tunnel_runtime.take() {
            rt.stop();
        }
        cleanup_stale_interface(iface);
    }

    fn connect(&mut self, profile_target: Option<String>) -> Result<String> {
        let profile_id = match profile_target {
            Some(target) => {
                let trimmed = target.trim();
                if trimmed.ends_with(".conf") || trimmed.ends_with(".awg") || Path::new(trimmed).exists() {
                    self.config.ensure_profile(trimmed, TunnelMode::Exclusive)
                } else if let Some(p) = self.config.get_profile(trimmed) {
                    p.id.clone()
                } else if trimmed.contains("://") || trimmed.contains("[Interface]") {
                    let imported = self.config.import_payload(trimmed, TunnelMode::Exclusive)?;
                    let _ = self.config.save();
                    imported.id
                } else {
                    anyhow::bail!("Unknown profile or file path: '{}'", target);
                }
            }
            None => {
                if let Some(p) = self.config.active_profile() {
                    p.id.clone()
                } else {
                    anyhow::bail!("No profile specified and no saved profiles found");
                }
            }
        };

        let profile = self
            .config
            .get_profile(&profile_id)
            .cloned()
            .context("Profile not found")?;

        let conf_path = &profile.config_path;
        let path = Path::new(conf_path);
        if !path.exists() {
            anyhow::bail!("WireGuard configuration file not found at: {}", conf_path);
        }

        let full_system_fallback =
            profile.mode == TunnelMode::Exclusive && profile.rules.is_empty();
        let effective_mode = effective_tunnel_mode(&profile);

        // Always tear down any existing or stale WireTable tunnel state before connecting
        if self.is_connected {
            let _ = self.disconnect();
        } else {
            self.cleanup_stale_runtime();
        }

        if full_system_fallback {
            info!(
                "Connecting profile '{}' in Full System VPN mode (Whitelist has no rules) with config: {}",
                profile.name, conf_path
            );
        } else {
            info!(
                "Connecting profile '{}' in mode '{}' with config: {}",
                profile.name, profile.mode, conf_path
            );
        }

        // Use WireTable's dedicated interface name ('wt0') so we never collide with
        // an existing system/default VPN (e.g. wg0) or exceed Linux's 15-char IFNAMSIZ limit.
        let iface = wiretable_core::DEFAULT_INTERFACE;
        let raw_content = std::fs::read_to_string(conf_path)
            .with_context(|| format!("Failed to read WireGuard config at {}", conf_path))?;

        let mut tunnel_runtime = match TunnelRuntime::start(
            iface,
            &raw_content,
            self.config.tunnel_backend,
            wiretable_core::WIRETABLE_WG_FWMARK,
        ) {
            Ok(rt) => rt,
            Err(e) => {
                self.cleanup_stale_runtime();
                return Err(e);
            }
        };
        let driver_kind = tunnel_runtime.driver_kind();

        // Initialize and enable isolated policy routing for this profile's effective mode
        let routing = RoutingManager::new(iface);
        if let Err(e) = routing.enable_with_driver(effective_mode, driver_kind) {
            tunnel_runtime.stop();
            self.cleanup_stale_runtime();
            return Err(e);
        }

        // Ensure cgroup directories exist before nftables references them
        let _ = ensure_cgroups();

        // Setup isolated nftables/cgroup marking according to effective mode
        match effective_mode {
            TunnelMode::Exclusive => {
                if let Err(e) = setup_cgroup_marking("wiretable", 0x50, iface) {
                    tunnel_runtime.stop();
                    self.cleanup_stale_runtime();
                    return Err(e);
                }
                let _ = scan_and_assign_processes(&profile.rules.apps, &profile.rules.folders, &tunnel_cgroup_path());
            }
            TunnelMode::Inclusive => {
                if let Err(e) = setup_cgroup_marking("wiretable_bypass", 0x60, iface) {
                    tunnel_runtime.stop();
                    self.cleanup_stale_runtime();
                    return Err(e);
                }
                if !full_system_fallback {
                    let _ = scan_and_assign_processes(&profile.rules.apps, &profile.rules.folders, &bypass_cgroup_path());
                }
            }
        }

        self.is_connected = true;
        self.routing = Some(routing);
        self.tunnel_runtime = Some(tunnel_runtime);
        self.active_profile_id = Some(profile_id.clone());
        self.active_effective_mode = Some(effective_mode);
        self.config.active_profile_id = Some(profile_id);
        let _ = self.config.save();

        if full_system_fallback {
            Ok(format!(
                "WireTable connected: '{}' via {} (Full System VPN — no whitelist rules applied)",
                profile.name,
                driver_kind.label()
            ))
        } else {
            Ok(format!(
                "WireTable connected: '{}' via {} ({})",
                profile.name,
                driver_kind.label(),
                profile.mode
            ))
        }
    }

    /// Re-apply policy routing and nftables marking if the currently connected profile's
    /// effective mode changed (e.g. Whitelist transitioning between 0 rules and 1+ rules, or mode switch).
    fn sync_active_routing(&mut self) {
        if !self.is_connected {
            return;
        }
        let Some(active_id) = self.active_profile_id.clone() else {
            return;
        };
        let Some(profile) = self.config.get_profile(&active_id).cloned() else {
            return;
        };
        let desired_mode = effective_tunnel_mode(&profile);
        if self.active_effective_mode == Some(desired_mode) {
            return;
        }

        let iface = wiretable_core::DEFAULT_INTERFACE;
        let Some(routing) = &self.routing else {
            return;
        };

        let driver_kind = self
            .tunnel_runtime
            .as_ref()
            .map(|rt| rt.driver_kind())
            .unwrap_or(ActiveDriverKind::SystemWgQuick);

        info!(
            "Active profile '{}' effective routing mode changed ({:?} -> {:?}); updating policy routing",
            profile.name, self.active_effective_mode, desired_mode
        );
        if let Err(e) = routing.enable_with_driver(desired_mode, driver_kind) {
            warn!("Failed to update active policy routing: {}", e);
            return;
        }
        let _ = ensure_cgroups();
        match desired_mode {
            TunnelMode::Exclusive => {
                if let Err(e) = setup_cgroup_marking("wiretable", 0x50, iface) {
                    warn!("Failed to update nftables marking for Exclusive mode: {}", e);
                    return;
                }
                let _ = scan_and_assign_processes(
                    &profile.rules.apps,
                    &profile.rules.folders,
                    &tunnel_cgroup_path(),
                );
            }
            TunnelMode::Inclusive => {
                if let Err(e) = setup_cgroup_marking("wiretable_bypass", 0x60, iface) {
                    warn!("Failed to update nftables marking for Inclusive mode: {}", e);
                    return;
                }
                if profile.mode == TunnelMode::Inclusive {
                    let _ = scan_and_assign_processes(
                        &profile.rules.apps,
                        &profile.rules.folders,
                        &bypass_cgroup_path(),
                    );
                }
            }
        }
        self.active_effective_mode = Some(desired_mode);
    }

    fn disconnect(&mut self) -> Result<String> {
        info!("Stopping WireTable tunnel");

        if let Some(routing) = self.routing.take() {
            let _ = routing.disable();
        }
        self.cleanup_stale_runtime();

        self.is_connected = false;
        self.active_effective_mode = None;
        Ok("WireTable tunnel disconnected".to_string())
    }
}


type SharedState = Arc<Mutex<DaemonState>>;

#[tokio::main]
async fn main() -> Result<()> {
    let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
    );

    let log_buffer = Arc::new(StdMutex::new(VecDeque::with_capacity(500)));
    let ring_layer = RingBufferLayer::new(Arc::clone(&log_buffer), 500);

    tracing_subscriber::registry()
        .with(filter_layer)
        .with(tracing_subscriber::fmt::layer())
        .with(ring_layer)
        .init();

    let args = Args::parse();

    // Ensure cgroups are initialized
    if let Err(e) = ensure_cgroups() {
        warn!("Cgroup initialization warning: {}", e);
    }

    // Determine socket path
    let socket_path = if let Some(p) = args.socket {
        p
    } else {
        let primary = Path::new(DEFAULT_SOCKET_PATH);
        if let Some(parent) = primary.parent() {
            if fs::create_dir_all(parent).is_ok() {
                primary.to_path_buf()
            } else {
                PathBuf::from(FALLBACK_SOCKET_PATH)
            }
        } else {
            PathBuf::from(FALLBACK_SOCKET_PATH)
        }
    };

    // Remove old socket if present
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("Failed to bind Unix socket at {:?}", socket_path))?;

    // Allow desktop users to communicate with the socket
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666));
    }

    println!("═══════════════════════════════════════════════════════════════");
    println!(
        "  ⚡ WireTable Root Daemon v{} (wiretabled)",
        env!("CARGO_PKG_VERSION")
    );
    println!("═══════════════════════════════════════════════════════════════");
    println!("  • Socket Path:    {:?}", socket_path);
    println!("  • Cgroup Root:    /sys/fs/cgroup/wiretable");
    println!("  • Status:         READY (Listening for CLI & GUI commands)");
    println!("  • Running:        In foreground (Press Ctrl+C to stop)");
    println!("═══════════════════════════════════════════════════════════════");

    info!("wiretabled listening on Unix socket: {:?}", socket_path);

    let state: SharedState = Arc::new(Mutex::new(DaemonState::new(log_buffer, reload_handle)));

    // Auto-connect if enabled in settings
    let (auto_connect, active_prof) = {
        let s = state.lock().await;
        (s.config.auto_connect, s.config.active_profile().cloned())
    };
    if auto_connect {
        if let Some(prof) = active_prof {
            info!("⚡ Auto-connect enabled in settings. Connecting tunnel for '{}'...", prof.name);
            let mut s = state.lock().await;
            if let Err(e) = s.connect(Some(prof.id)) {
                warn!("Auto-connect failed on startup: {}", e);
            }
        }
    }

    // Background application & folder monitoring loop
    let monitor_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_millis(1000)).await;
            let (apps, folders, is_connected, mode) = {
                let s = monitor_state.lock().await;
                if let Some(p) = s.config.active_profile() {
                    (p.rules.apps.clone(), p.rules.folders.clone(), s.is_connected, p.mode)
                } else {
                    (Vec::new(), Vec::new(), false, TunnelMode::Exclusive)
                }
            };

            if is_connected && (!apps.is_empty() || !folders.is_empty()) {
                match mode {
                    TunnelMode::Exclusive => {
                        let _ = scan_and_assign_processes(&apps, &folders, &tunnel_cgroup_path());
                    }
                    TunnelMode::Inclusive => {
                        let _ = scan_and_assign_processes(&apps, &folders, &bypass_cgroup_path());
                    }
                }
            }
        }
    });

    // Accept client connections until SIGINT / Ctrl+C
    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let client_state = Arc::clone(&state);
                        tokio::spawn(async move {
                            if let Err(e) = handle_client(stream, client_state).await {
                                debug!("Client connection closed: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        error!("Error accepting client connection: {}", e);
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                info!("Received shutdown signal; tearing down active WireTable tunnel state...");
                let mut guard = state.lock().await;
                if guard.is_connected {
                    let _ = guard.disconnect();
                } else {
                    guard.cleanup_stale_runtime();
                }
                let _ = fs::remove_file(&socket_path);
                break;
            }
        }
    }

    Ok(())
}

async fn handle_client(mut stream: UnixStream, state: SharedState) -> Result<()> {
    let (reader, mut writer) = stream.split();
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();

    loop {
        line.clear();
        let bytes_read = buf_reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }

        let request: IpcRequest = match serde_json::from_str(&line) {
            Ok(req) => req,
            Err(e) => {
                let resp = IpcResponse::Error {
                    message: format!("Malformed request: {}", e),
                };
                send_response(&mut writer, &resp).await?;
                continue;
            }
        };

        let response = {
            let mut guard = state.lock().await;
            match request {
                IpcRequest::GetStatus => IpcResponse::Status(guard.get_status()),

                IpcRequest::ListProfiles => {
                    IpcResponse::Profiles(guard.config.list_profiles())
                }

                IpcRequest::ImportProfile { config_path, mode } => {
                    let default_mode = mode.unwrap_or(TunnelMode::Exclusive);
                    let trimmed = config_path.trim();
                    if !Path::new(trimmed).exists()
                        && (trimmed.contains("://") || trimmed.contains("[Interface]"))
                    {
                        match guard.config.import_payload(trimmed, default_mode) {
                            Ok(imported) => {
                                guard.config.active_profile_id = Some(imported.id.clone());
                                let _ = guard.config.save();
                                IpcResponse::Ok {
                                    message: format!(
                                        "Profile '{}' imported successfully",
                                        imported.name
                                    ),
                                }
                            }
                            Err(e) => IpcResponse::Error {
                                message: e.to_string(),
                            },
                        }
                    } else {
                        let id = guard.config.ensure_profile(trimmed, default_mode);
                        let _ = guard.config.save();
                        IpcResponse::Ok {
                            message: format!("Profile '{}' imported successfully", id),
                        }
                    }
                }

                IpcRequest::ImportPayload { payload, mode } => {
                    let default_mode = mode.unwrap_or(TunnelMode::Exclusive);
                    match guard.config.import_payload(&payload, default_mode) {
                        Ok(imported) => {
                            guard.config.active_profile_id = Some(imported.id.clone());
                            let _ = guard.config.save();
                            IpcResponse::Ok {
                                message: format!(
                                    "Imported profile '{}' from clipboard",
                                    imported.name
                                ),
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }

                IpcRequest::DuplicateProfile { id_or_name } => {
                    match guard.config.duplicate_profile(&id_or_name) {
                        Ok(dup) => {
                            let _ = guard.config.save();
                            IpcResponse::Ok {
                                message: format!("Profile duplicated as '{}'", dup.name),
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }

                IpcRequest::RenameProfile { id_or_name, new_name } => {
                    match guard.config.rename_profile(&id_or_name, &new_name) {
                        Ok(renamed) => {
                            let _ = guard.config.save();
                            IpcResponse::Ok {
                                message: format!("Profile renamed to '{}'", renamed.name),
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }

                IpcRequest::DeleteProfile { id_or_name } => {
                    let target_id = if guard.config.profiles.contains_key(&id_or_name) {
                        Some(id_or_name.clone())
                    } else {
                        guard.config.get_profile(&id_or_name).map(|p| p.id.clone())
                    };

                    if let Some(tid) = target_id {
                        if guard.is_connected
                            && (guard.active_profile_id.as_deref() == Some(&tid)
                                || guard.config.active_profile_id.as_deref() == Some(&tid))
                        {
                            let _ = guard.disconnect();
                        }
                        if let Some(removed) = guard.config.remove_profile(&tid) {
                            let _ = guard.config.save();
                            IpcResponse::Ok {
                                message: format!("Profile '{}' deleted", removed.name),
                            }
                        } else {
                            IpcResponse::Error {
                                message: format!("Profile '{}' not found", id_or_name),
                            }
                        }
                    } else {
                        IpcResponse::Error {
                            message: format!("Profile '{}' not found", id_or_name),
                        }
                    }
                }

                IpcRequest::SelectProfile { id_or_name } => {
                    let found = guard
                        .config
                        .get_profile(&id_or_name)
                        .map(|p| (p.id.clone(), p.name.clone()));
                    if let Some((id, name)) = found {
                        guard.config.active_profile_id = Some(id);
                        let _ = guard.config.save();
                        IpcResponse::Ok {
                            message: format!("Active profile set to '{}'", name),
                        }
                    } else {
                        IpcResponse::Error {
                            message: format!("Profile '{}' not found", id_or_name),
                        }
                    }
                }

                IpcRequest::Connect { profile } => match guard.connect(profile) {
                    Ok(msg) => IpcResponse::Ok { message: msg },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },

                IpcRequest::Disconnect => match guard.disconnect() {
                    Ok(msg) => IpcResponse::Ok { message: msg },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },

                IpcRequest::SetMode { profile_id, mode } => {
                    let target_id = profile_id.as_deref();
                    let updated_info = if let Some(id) = target_id {
                        guard.config.get_profile_mut(id).map(|p| {
                            p.mode = mode;
                            p.name.clone()
                        })
                    } else {
                        guard.config.active_profile_mut().map(|p| {
                            p.mode = mode;
                            p.name.clone()
                        })
                    };

                    if let Some(name) = updated_info {
                        let _ = guard.config.save();
                        guard.sync_active_routing();
                        IpcResponse::Ok {
                            message: format!("Profile '{}' mode set to: {}", name, mode),
                        }
                    } else {
                        IpcResponse::Error {
                            message: "No active profile to update mode".to_string(),
                        }
                    }
                }

                IpcRequest::AddApp {
                    profile_id,
                    name_or_path,
                } => {
                    let target_id = profile_id.as_deref();
                    let updated_info = if let Some(id) = target_id {
                        guard.config.get_profile_mut(id).map(|p| {
                            if !p.rules.apps.contains(&name_or_path) {
                                p.rules.apps.push(name_or_path.clone());
                            }
                            p.name.clone()
                        })
                    } else {
                        guard.config.active_profile_mut().map(|p| {
                            if !p.rules.apps.contains(&name_or_path) {
                                p.rules.apps.push(name_or_path.clone());
                            }
                            p.name.clone()
                        })
                    };

                    if let Some(name) = updated_info {
                        let _ = guard.config.save();
                        guard.sync_active_routing();
                        IpcResponse::Ok {
                            message: format!("Added application '{}' to profile '{}'", name_or_path, name),
                        }
                    } else {
                        IpcResponse::Error {
                            message: "No active profile to add application".to_string(),
                        }
                    }
                }

                IpcRequest::RemoveApp {
                    profile_id,
                    name_or_path,
                } => {
                    let target_id = profile_id.as_deref();
                    let updated_info = if let Some(id) = target_id {
                        guard.config.get_profile_mut(id).map(|p| {
                            p.rules.apps.retain(|a| a != &name_or_path);
                            p.name.clone()
                        })
                    } else {
                        guard.config.active_profile_mut().map(|p| {
                            p.rules.apps.retain(|a| a != &name_or_path);
                            p.name.clone()
                        })
                    };

                    if let Some(name) = updated_info {
                        let _ = guard.config.save();
                        guard.sync_active_routing();
                        IpcResponse::Ok {
                            message: format!("Removed application '{}' from profile '{}'", name_or_path, name),
                        }
                    } else {
                        IpcResponse::Error {
                            message: "No active profile to remove application".to_string(),
                        }
                    }
                }

                IpcRequest::AddFolder { profile_id, path } => {
                    let target_id = profile_id.as_deref();
                    let updated_info = if let Some(id) = target_id {
                        guard.config.get_profile_mut(id).map(|p| {
                            if !p.rules.folders.contains(&path) {
                                p.rules.folders.push(path.clone());
                            }
                            p.name.clone()
                        })
                    } else {
                        guard.config.active_profile_mut().map(|p| {
                            if !p.rules.folders.contains(&path) {
                                p.rules.folders.push(path.clone());
                            }
                            p.name.clone()
                        })
                    };

                    if let Some(name) = updated_info {
                        let _ = guard.config.save();
                        guard.sync_active_routing();
                        IpcResponse::Ok {
                            message: format!("Added folder {:?} to profile '{}'", path, name),
                        }
                    } else {
                        IpcResponse::Error {
                            message: "No active profile to add folder".to_string(),
                        }
                    }
                }

                IpcRequest::RemoveFolder { profile_id, path } => {
                    let target_id = profile_id.as_deref();
                    let updated_info = if let Some(id) = target_id {
                        guard.config.get_profile_mut(id).map(|p| {
                            p.rules.folders.retain(|f| f != &path);
                            p.name.clone()
                        })
                    } else {
                        guard.config.active_profile_mut().map(|p| {
                            p.rules.folders.retain(|f| f != &path);
                            p.name.clone()
                        })
                    };

                    if let Some(name) = updated_info {
                        let _ = guard.config.save();
                        guard.sync_active_routing();
                        IpcResponse::Ok {
                            message: format!("Removed folder {:?} from profile '{}'", path, name),
                        }
                    } else {
                        IpcResponse::Error {
                            message: "No active profile to remove folder".to_string(),
                        }
                    }
                }

                IpcRequest::AddIp { profile_id, cidr } => {
                    let target_id = profile_id.as_deref();
                    let updated_info = if let Some(id) = target_id {
                        guard.config.get_profile_mut(id).map(|p| {
                            if !p.rules.ip_cidrs.contains(&cidr) {
                                p.rules.ip_cidrs.push(cidr.clone());
                            }
                            p.name.clone()
                        })
                    } else {
                        guard.config.active_profile_mut().map(|p| {
                            if !p.rules.ip_cidrs.contains(&cidr) {
                                p.rules.ip_cidrs.push(cidr.clone());
                            }
                            p.name.clone()
                        })
                    };

                    if let Some(name) = updated_info {
                        let _ = guard.config.save();
                        guard.sync_active_routing();
                        IpcResponse::Ok {
                            message: format!("Added IP route '{}' to profile '{}'", cidr, name),
                        }
                    } else {
                        IpcResponse::Error {
                            message: "No active profile to add IP route".to_string(),
                        }
                    }
                }

                IpcRequest::RemoveIp { profile_id, cidr } => {
                    let target_id = profile_id.as_deref();
                    let updated_info = if let Some(id) = target_id {
                        guard.config.get_profile_mut(id).map(|p| {
                            p.rules.ip_cidrs.retain(|i| i != &cidr);
                            p.name.clone()
                        })
                    } else {
                        guard.config.active_profile_mut().map(|p| {
                            p.rules.ip_cidrs.retain(|i| i != &cidr);
                            p.name.clone()
                        })
                    };

                    if let Some(name) = updated_info {
                        let _ = guard.config.save();
                        guard.sync_active_routing();
                        IpcResponse::Ok {
                            message: format!("Removed IP route '{}' from profile '{}'", cidr, name),
                        }
                    } else {
                        IpcResponse::Error {
                            message: "No active profile to remove IP route".to_string(),
                        }
                    }
                }

                IpcRequest::GetRules { profile_id } => {
                    let target_id = profile_id.as_deref();
                    let profile_rules = if let Some(id) = target_id {
                        guard.config.get_profile(id).map(|p| p.rules.clone())
                    } else {
                        guard.config.active_profile().map(|p| p.rules.clone())
                    };

                    if let Some(rules) = profile_rules {
                        IpcResponse::Rules(rules)
                    } else {
                        IpcResponse::Error {
                            message: "No profile found".to_string(),
                        }
                    }
                }

                IpcRequest::AssignPid { pid, is_bypass } => {
                    let target_cgroup = if is_bypass {
                        bypass_cgroup_path()
                    } else {
                        tunnel_cgroup_path()
                    };
                    match wiretable_core::cgroup::assign_pid_to_cgroup(&target_cgroup, pid) {
                        Ok(_) => IpcResponse::Ok {
                            message: format!("Assigned PID {} to {:?}", pid, target_cgroup),
                        },
                        Err(e) => IpcResponse::Error {
                            message: format!("Failed to assign PID {}: {}", pid, e),
                        },
                    }
                }

                IpcRequest::GetLogs { limit, min_level } => {
                    let max_count = limit.unwrap_or(200);
                    let logs = if let Ok(buf) = guard.log_buffer.lock() {
                        let filtered: Vec<LogEntry> = buf
                            .iter()
                            .filter(|e| {
                                if let Some(min) = &min_level {
                                    if min == "ALL" {
                                        return true;
                                    }
                                    match (min.to_uppercase().as_str(), e.level.to_uppercase().as_str()) {
                                        ("ERROR", l) => l == "ERROR",
                                        ("WARN", l) => l == "ERROR" || l == "WARN",
                                        ("INFO", l) => l == "ERROR" || l == "WARN" || l == "INFO",
                                        ("DEBUG", _) => true,
                                        ("TRACE", _) => true,
                                        _ => true,
                                    }
                                } else {
                                    true
                                }
                            })
                            .cloned()
                            .collect();
                        let start = if filtered.len() > max_count {
                            filtered.len() - max_count
                        } else {
                            0
                        };
                        filtered[start..].to_vec()
                    } else {
                        Vec::new()
                    };
                    IpcResponse::Logs(logs)
                }

                IpcRequest::SetLogLevel { level } => {
                    let filter_str = level.to_lowercase();
                    match tracing_subscriber::EnvFilter::try_new(&filter_str) {
                        Ok(new_filter) => {
                            match guard.reload_handle.modify(|filter| *filter = new_filter) {
                                Ok(_) => {
                                    guard.current_log_level = level.clone();
                                    info!("Daemon log level switched to: {}", level);
                                    IpcResponse::Ok {
                                        message: format!("Log level set to {}", level),
                                    }
                                }
                                Err(e) => IpcResponse::Error {
                                    message: format!("Failed to reload log filter: {}", e),
                                },
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            message: format!("Invalid log filter '{}': {}", level, e),
                        },
                    }
                }

                IpcRequest::SetAutoConnect { enabled } => {
                    guard.config.auto_connect = enabled;
                    let _ = guard.config.save();
                    info!("Auto-connect preference updated to: {}", enabled);
                    IpcResponse::Ok {
                        message: format!("Auto-connect {}", if enabled { "enabled" } else { "disabled" }),
                    }
                }

                IpcRequest::SetTunnelBackend { backend } => {
                    guard.config.tunnel_backend = backend;
                    let _ = guard.config.save();
                    info!("Tunnel backend preference updated to: {}", backend);
                    let suffix = if guard.is_connected {
                        " (reconnect tunnel to switch active driver)"
                    } else {
                        ""
                    };
                    IpcResponse::Ok {
                        message: format!("Tunnel backend set to {}{}", backend, suffix),
                    }
                }

                IpcRequest::GetConfigContent { profile_id } => {
                    if let Some(profile) = guard.config.get_profile(&profile_id) {
                        match std::fs::read_to_string(&profile.config_path) {
                            Ok(content) => IpcResponse::ConfigContent { content },
                            Err(e) => IpcResponse::Error {
                                message: format!("Failed to read config file {}: {}", profile.config_path, e),
                            },
                        }
                    } else {
                        IpcResponse::Error {
                            message: format!("Profile '{}' not found", profile_id),
                        }
                    }
                }

                IpcRequest::SaveConfigContent { profile_id, content } => {
                    if let Some(profile) = guard.config.get_profile_mut(&profile_id) {
                        let conf_path = std::path::PathBuf::from(&profile.config_path);
                        if let Err(e) = std::fs::write(&conf_path, &content) {
                            IpcResponse::Error {
                                message: format!("Failed to write config file {}: {}", profile.config_path, e),
                            }
                        } else {
                            // Re-parse config to update embedded name, rules and mode
                            if let Ok(parsed) = wiretable_core::config::parse_wireguard_conf(&conf_path) {
                                if parsed.explicit_name && !parsed.name.trim().is_empty() {
                                    profile.name = parsed.name;
                                }
                                if let Some(m) = parsed.wiretable_mode {
                                    profile.mode = m;
                                }
                                if !parsed.wiretable_apps.is_empty() || !parsed.wiretable_folders.is_empty() || !parsed.wiretable_ips.is_empty() {
                                    profile.rules.apps = parsed.wiretable_apps;
                                    profile.rules.folders = parsed.wiretable_folders;
                                    profile.rules.ip_cidrs = parsed.wiretable_ips;
                                }
                            }
                            let _ = guard.config.save();
                            guard.sync_active_routing();
                            IpcResponse::Ok {
                                message: "Config saved successfully".to_string(),
                            }
                        }
                    } else {
                        IpcResponse::Error {
                            message: format!("Profile '{}' not found", profile_id),
                        }
                    }
                }

            }
        };

        send_response(&mut writer, &response).await?;
    }

    Ok(())
}

async fn send_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    response: &IpcResponse,
) -> Result<()> {
    let mut data = serde_json::to_string(response)?;
    data.push('\n');
    writer.write_all(data.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}
