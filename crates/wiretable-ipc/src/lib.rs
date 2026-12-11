use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

pub const DEFAULT_SOCKET_PATH: &str = "/run/wiretable/wiretable.sock";
pub const FALLBACK_SOCKET_PATH: &str = "/tmp/wiretable.sock";

#[derive(Error, Debug)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Daemon reported error: {0}")]
    Daemon(String),
    #[error("Daemon disconnected unexpectedly")]
    Disconnected,
    #[error("Protocol error: {0}")]
    Protocol(String),
}

/// Split-tunnel routing mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    /// Tunnel ONLY matched applications, folders, and IP ranges. All other traffic uses default ISP (Whitelist).
    #[serde(alias = "full_system")]
    Exclusive,
    /// Tunnel ALL traffic EXCEPT matched applications, folders, and IP ranges which bypass the tunnel (Blacklist).
    Inclusive,
}

impl Default for TunnelMode {
    fn default() -> Self {
        Self::Exclusive
    }
}

impl std::fmt::Display for TunnelMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exclusive => write!(f, "exclusive (whitelist: selected apps/folders only)"),
            Self::Inclusive => write!(f, "inclusive (blacklist: bypass selected apps/folders)"),
        }
    }
}

/// Tunnel data-plane backend preference for WireGuard and AmneziaWG (v1.0–v3.1) connections
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TunnelBackend {
    /// Automatic: uses kernel module (`wg-quick` for WG, `amneziawg.ko` + `awg-quick` if loaded for AWG),
    /// otherwise runs the built-in pure-Rust `awgtun` userspace TUN engine with zero external dependencies.
    #[default]
    Auto,
    /// Built-in pure-Rust userspace TUN engine (`awgtun`) for all profiles (supports WG + AWG 1.0–3.1).
    Embedded,
    /// System CLI tools (`awg-quick`/`awg` for AmneziaWG, `wg-quick`/`wg` for standard WireGuard).
    System,
}

impl std::fmt::Display for TunnelBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::Embedded => write!(f, "embedded (built-in Rust awgtun)"),
            Self::System => write!(f, "system (awg-quick / wg-quick)"),
        }
    }
}

/// Split-tunneling rules for a specific profile
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitRules {
    pub apps: Vec<String>,
    pub folders: Vec<PathBuf>,
    pub ip_cidrs: Vec<String>,
}

impl SplitRules {
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty() && self.folders.is_empty() && self.ip_cidrs.is_empty()
    }
}

/// Per-profile configuration holding its own independent routing rules and mode
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub id: String,
    pub name: String,
    pub config_path: String,
    pub mode: TunnelMode,
    pub rules: SplitRules,
}

impl ProfileConfig {
    pub fn new(config_path: &str, mode: TunnelMode) -> Self {
        let path = Path::new(config_path);
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "default".to_string());
        let id = name.to_lowercase().replace(' ', "-");

        Self {
            id,
            name,
            config_path: config_path.to_string(),
            mode,
            rules: SplitRules::default(),
        }
    }
}

/// Log entry recorded by the daemon
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub target: String,
    pub message: String,
}

/// Comprehensive runtime status of WireTable
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub is_connected: bool,
    pub interface: Option<String>,
    pub active_profile: Option<ProfileConfig>,
    pub available_profiles: Vec<ProfileConfig>,
    pub vpn_ip: Option<String>,
    pub endpoint: Option<String>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub active_processes_count: usize,
    pub last_handshake: Option<u64>,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub log_level: String,
    #[serde(default)]
    pub daemon_version: String,
    #[serde(default)]
    pub tunnel_backend: TunnelBackend,
    #[serde(default)]
    pub active_driver: Option<String>,
}

/// Request sent from Client (CLI / GUI) to Daemon
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum IpcRequest {
    GetStatus,
    Connect { profile: Option<String> },
    Disconnect,
    ListProfiles,
    ImportProfile { config_path: String, mode: Option<TunnelMode> },
    #[serde(alias = "ImportVpnUri")]
    ImportPayload {
        #[serde(alias = "uri")]
        payload: String,
        mode: Option<TunnelMode>,
    },
    DuplicateProfile { id_or_name: String },
    RenameProfile { id_or_name: String, new_name: String },
    DeleteProfile { id_or_name: String },
    SelectProfile { id_or_name: String },
    SetMode { profile_id: Option<String>, mode: TunnelMode },
    AddApp { profile_id: Option<String>, name_or_path: String },
    RemoveApp { profile_id: Option<String>, name_or_path: String },
    AddFolder { profile_id: Option<String>, path: PathBuf },
    RemoveFolder { profile_id: Option<String>, path: PathBuf },
    AddIp { profile_id: Option<String>, cidr: String },
    RemoveIp { profile_id: Option<String>, cidr: String },
    GetRules { profile_id: Option<String> },
    AssignPid { pid: u32, is_bypass: bool },
    GetLogs { limit: Option<usize>, min_level: Option<String> },
    SetLogLevel { level: String },
    SetAutoConnect { enabled: bool },
    SetTunnelBackend { backend: TunnelBackend },
    GetConfigContent { profile_id: String },
    SaveConfigContent { profile_id: String, content: String },
}

/// Response sent from Daemon to Client
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum IpcResponse {
    Status(TunnelStatus),
    Profiles(Vec<ProfileConfig>),
    Rules(SplitRules),
    Logs(Vec<LogEntry>),
    ConfigContent { content: String },
    Ok { message: String },
    Error { message: String },
}

/// Asynchronous WireTable IPC Client
pub struct WireTableClient {
    stream: UnixStream,
}

impl WireTableClient {
    /// Connect to the WireTable daemon via Unix socket
    pub async fn connect() -> Result<Self, IpcError> {
        let path = if Path::new(DEFAULT_SOCKET_PATH).exists() {
            Path::new(DEFAULT_SOCKET_PATH)
        } else if Path::new(FALLBACK_SOCKET_PATH).exists() {
            Path::new(FALLBACK_SOCKET_PATH)
        } else {
            Path::new(DEFAULT_SOCKET_PATH)
        };

        Self::connect_to(path).await
    }

    /// Connect to a specific socket path
    pub async fn connect_to(path: &Path) -> Result<Self, IpcError> {
        let stream = UnixStream::connect(path).await.map_err(IpcError::Io)?;
        Ok(Self { stream })
    }

    /// Send a request and wait for a response (newline-delimited JSON)
    pub async fn send(&mut self, request: &IpcRequest) -> Result<IpcResponse, IpcError> {
        let mut json = serde_json::to_string(request)?;
        json.push('\n');

        self.stream.write_all(json.as_bytes()).await?;
        self.stream.flush().await?;

        let mut reader = BufReader::new(&mut self.stream);
        let mut line = String::new();
        let bytes_read = reader.read_line(&mut line).await?;

        if bytes_read == 0 {
            return Err(IpcError::Disconnected);
        }

        let response: IpcResponse = serde_json::from_str(&line)?;
        Ok(response)
    }

    pub async fn get_status(&mut self) -> Result<TunnelStatus, IpcError> {
        match self.send(&IpcRequest::GetStatus).await? {
            IpcResponse::Status(status) => Ok(status),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn connect_tunnel(&mut self, profile: Option<String>) -> Result<String, IpcError> {
        match self.send(&IpcRequest::Connect { profile }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn disconnect_tunnel(&mut self) -> Result<String, IpcError> {
        match self.send(&IpcRequest::Disconnect).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn list_profiles(&mut self) -> Result<Vec<ProfileConfig>, IpcError> {
        match self.send(&IpcRequest::ListProfiles).await? {
            IpcResponse::Profiles(profiles) => Ok(profiles),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn import_profile(
        &mut self,
        config_path: String,
        mode: Option<TunnelMode>,
    ) -> Result<String, IpcError> {
        match self.send(&IpcRequest::ImportProfile { config_path, mode }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn import_payload(
        &mut self,
        payload: String,
        mode: Option<TunnelMode>,
    ) -> Result<String, IpcError> {
        match self.send(&IpcRequest::ImportPayload { payload, mode }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn import_vpn_uri(
        &mut self,
        uri: String,
        mode: Option<TunnelMode>,
    ) -> Result<String, IpcError> {
        self.import_payload(uri, mode).await
    }

    pub async fn duplicate_profile(&mut self, id_or_name: String) -> Result<String, IpcError> {
        match self.send(&IpcRequest::DuplicateProfile { id_or_name }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn rename_profile(
        &mut self,
        id_or_name: String,
        new_name: String,
    ) -> Result<String, IpcError> {
        match self.send(&IpcRequest::RenameProfile { id_or_name, new_name }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn delete_profile(&mut self, id_or_name: String) -> Result<String, IpcError> {
        match self.send(&IpcRequest::DeleteProfile { id_or_name }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn select_profile(&mut self, id_or_name: String) -> Result<String, IpcError> {
        match self.send(&IpcRequest::SelectProfile { id_or_name }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn set_mode(
        &mut self,
        profile_id: Option<String>,
        mode: TunnelMode,
    ) -> Result<String, IpcError> {
        match self.send(&IpcRequest::SetMode { profile_id, mode }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn add_app(
        &mut self,
        profile_id: Option<String>,
        name_or_path: String,
    ) -> Result<String, IpcError> {
        match self.send(&IpcRequest::AddApp { profile_id, name_or_path }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn remove_app(
        &mut self,
        profile_id: Option<String>,
        name_or_path: String,
    ) -> Result<String, IpcError> {
        match self.send(&IpcRequest::RemoveApp { profile_id, name_or_path }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn add_folder(
        &mut self,
        profile_id: Option<String>,
        path: PathBuf,
    ) -> Result<String, IpcError> {
        match self.send(&IpcRequest::AddFolder { profile_id, path }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn remove_folder(
        &mut self,
        profile_id: Option<String>,
        path: PathBuf,
    ) -> Result<String, IpcError> {
        match self.send(&IpcRequest::RemoveFolder { profile_id, path }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn add_ip(
        &mut self,
        profile_id: Option<String>,
        cidr: String,
    ) -> Result<String, IpcError> {
        match self.send(&IpcRequest::AddIp { profile_id, cidr }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn remove_ip(
        &mut self,
        profile_id: Option<String>,
        cidr: String,
    ) -> Result<String, IpcError> {
        match self.send(&IpcRequest::RemoveIp { profile_id, cidr }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn assign_pid(&mut self, pid: u32, is_bypass: bool) -> Result<String, IpcError> {
        match self.send(&IpcRequest::AssignPid { pid, is_bypass }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn get_logs(
        &mut self,
        limit: Option<usize>,
        min_level: Option<String>,
    ) -> Result<Vec<LogEntry>, IpcError> {
        match self.send(&IpcRequest::GetLogs { limit, min_level }).await? {
            IpcResponse::Logs(logs) => Ok(logs),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn set_log_level(&mut self, level: String) -> Result<String, IpcError> {
        match self.send(&IpcRequest::SetLogLevel { level }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn set_auto_connect(&mut self, enabled: bool) -> Result<String, IpcError> {
        match self.send(&IpcRequest::SetAutoConnect { enabled }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn set_tunnel_backend(&mut self, backend: TunnelBackend) -> Result<String, IpcError> {
        match self.send(&IpcRequest::SetTunnelBackend { backend }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn get_config_content(&mut self, profile_id: String) -> Result<String, IpcError> {
        match self.send(&IpcRequest::GetConfigContent { profile_id }).await? {
            IpcResponse::ConfigContent { content } => Ok(content),
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }

    pub async fn save_config_content(&mut self, profile_id: String, content: String) -> Result<String, IpcError> {
        match self.send(&IpcRequest::SaveConfigContent { profile_id, content }).await? {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message } => Err(IpcError::Daemon(message)),
            _ => Err(IpcError::Protocol("Unexpected response variant".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipc_request_serialization() {
        let req = IpcRequest::SetMode {
            profile_id: Some("work-vpn".to_string()),
            mode: TunnelMode::Exclusive,
        };
        let serialized = serde_json::to_string(&req).unwrap();
        let deserialized: IpcRequest = serde_json::from_str(&serialized).unwrap();
        match deserialized {
            IpcRequest::SetMode { profile_id, mode } => {
                assert_eq!(profile_id.as_deref(), Some("work-vpn"));
                assert_eq!(mode, TunnelMode::Exclusive);
            }
            _ => panic!("Expected SetMode request"),
        }
    }

    #[test]
    fn test_ipc_response_serialization() {
        let mut status = TunnelStatus::default();
        status.is_connected = true;
        status.vpn_ip = Some("10.0.0.2".to_string());

        let mut profile = ProfileConfig::new("/home/user/wg0.conf", TunnelMode::Exclusive);
        profile.rules.apps.push("steam".to_string());
        status.active_profile = Some(profile);

        let resp = IpcResponse::Status(status);
        let serialized = serde_json::to_string(&resp).unwrap();
        let deserialized: IpcResponse = serde_json::from_str(&serialized).unwrap();
        match deserialized {
            IpcResponse::Status(st) => {
                assert!(st.is_connected);
                assert_eq!(st.vpn_ip.as_deref(), Some("10.0.0.2"));
                assert_eq!(
                    st.active_profile.unwrap().rules.apps,
                    vec!["steam"]
                );
            }
            _ => panic!("Expected Status response"),
        }
    }
}


