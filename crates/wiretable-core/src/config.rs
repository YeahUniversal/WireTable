use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{debug, info};
use wiretable_ipc::{ProfileConfig, TunnelBackend, TunnelMode};

use crate::amnezia::{
    decode_32_byte_key, decode_import_payload, format_awg_bool, parse_awg_bool, AmneziaConfig,
    AmneziaProtocol, DecodedVpnUri,
};

pub const SYSTEM_CONFIG_PATH: &str = "/etc/wiretable/config.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireTableConfig {
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
    #[serde(default = "default_interface")]
    pub interface: String,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub tunnel_backend: TunnelBackend,
}

fn default_interface() -> String {
    "wg0".to_string()
}

impl Default for WireTableConfig {
    fn default() -> Self {
        Self {
            active_profile_id: None,
            profiles: BTreeMap::new(),
            interface: default_interface(),
            auto_connect: false,
            tunnel_backend: TunnelBackend::Auto,
        }
    }
}

impl WireTableConfig {
    /// Add or update a profile
    pub fn add_or_update_profile(&mut self, profile: ProfileConfig) {
        let id = profile.id.clone();
        if self.active_profile_id.is_none() {
            self.active_profile_id = Some(id.clone());
        }
        self.profiles.insert(id, profile);
    }

    /// Retrieve a profile by ID or by name
    pub fn get_profile(&self, id_or_name: &str) -> Option<&ProfileConfig> {
        if let Some(p) = self.profiles.get(id_or_name) {
            return Some(p);
        }
        self.profiles
            .values()
            .find(|p| p.name.eq_ignore_ascii_case(id_or_name) || p.config_path == id_or_name)
    }

    /// Retrieve a mutable profile by ID or by name
    pub fn get_profile_mut(&mut self, id_or_name: &str) -> Option<&mut ProfileConfig> {
        if self.profiles.contains_key(id_or_name) {
            return self.profiles.get_mut(id_or_name);
        }
        self.profiles
            .values_mut()
            .find(|p| p.name.eq_ignore_ascii_case(id_or_name) || p.config_path == id_or_name)
    }

    /// Retrieve the currently active profile
    pub fn active_profile(&self) -> Option<&ProfileConfig> {
        self.active_profile_id
            .as_deref()
            .and_then(|id| self.get_profile(id))
            .or_else(|| self.profiles.values().next())
    }

    /// Retrieve the currently active profile mutably
    pub fn active_profile_mut(&mut self) -> Option<&mut ProfileConfig> {
        let active_id = self.active_profile_id.clone();
        if let Some(id) = active_id {
            if self.profiles.contains_key(&id) {
                return self.profiles.get_mut(&id);
            }
        }
        self.profiles.values_mut().next()
    }

    /// Remove a profile
    pub fn remove_profile(&mut self, id_or_name: &str) -> Option<ProfileConfig> {
        let target_id = if self.profiles.contains_key(id_or_name) {
            id_or_name.to_string()
        } else if let Some(p) = self.get_profile(id_or_name) {
            p.id.clone()
        } else {
            return None;
        };

        if self.active_profile_id.as_deref() == Some(&target_id) {
            self.active_profile_id = None;
        }

        if let Some(removed) = self.profiles.remove(&target_id) {
            let p_path = Path::new(&removed.config_path);
            let managed_dir = profiles_dir();
            if p_path.starts_with(&managed_dir) && p_path.exists() {
                let _ = fs::remove_file(p_path);
            }
            Some(removed)
        } else {
            None
        }
    }

    /// List all profiles
    pub fn list_profiles(&self) -> Vec<ProfileConfig> {
        self.profiles.values().cloned().collect()
    }

    /// Ensure a profile exists for a given config path and return its ID.
    /// Automatically copies the config into the managed profiles directory and loads any embedded rules.
    pub fn ensure_profile(&mut self, config_path: &str, default_mode: TunnelMode) -> String {
        let src_path = Path::new(config_path);
        let parsed_src = if src_path.exists() {
            parse_wireguard_conf(src_path).ok()
        } else {
            None
        };
        let name = parsed_src
            .as_ref()
            .map(|p| p.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| {
                src_path
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "default".to_string())
            });
        let id = name.to_lowercase().replace([' ', '/', '\\'], "-");

        if let Some(existing) = self.get_profile(&id) {
            return existing.id.clone();
        }

        // Copy config into managed profiles dir if it's not already there
        let profiles_dir = profiles_dir();
        let _ = fs::create_dir_all(&profiles_dir);
        let managed_path = profiles_dir.join(format!("{}.conf", id));

        let final_path_str = if src_path.exists() && src_path != managed_path {
            match fs::copy(src_path, &managed_path) {
                Ok(_) => managed_path.to_string_lossy().to_string(),
                Err(e) => {
                    tracing::warn!("Failed to copy config {:?} to {:?}: {}", src_path, managed_path, e);
                    config_path.to_string()
                }
            }
        } else if managed_path.exists() {
            managed_path.to_string_lossy().to_string()
        } else {
            config_path.to_string()
        };

        // Check if config has embedded WireTable rules
        let mut mode = default_mode;
        let mut rules = wiretable_ipc::SplitRules::default();
        if let Ok(parsed) = parse_wireguard_conf(Path::new(&final_path_str)) {
            if let Some(m) = parsed.wiretable_mode {
                mode = m;
            }
            if !parsed.wiretable_apps.is_empty() || !parsed.wiretable_folders.is_empty() || !parsed.wiretable_ips.is_empty() {
                rules.apps = parsed.wiretable_apps;
                rules.folders = parsed.wiretable_folders;
                rules.ip_cidrs = parsed.wiretable_ips;
            }
        }

        let mut new_profile = ProfileConfig::new(&final_path_str, mode);
        new_profile.id = id.clone();
        new_profile.name = name;
        new_profile.rules = rules;

        // Sync rules back to the file so the embedded comments exist
        let _ = sync_wiretable_rules_to_conf(Path::new(&final_path_str), &new_profile.rules, new_profile.mode);

        self.add_or_update_profile(new_profile);
        id
    }

    /// Decode an AmneziaVPN `vpn://...` share link, raw `.conf` text, Amnezia JSON container,
    /// or a local `.conf` / QR image file path, write it into the managed profiles directory,
    /// and register it as a WireTable profile.
    pub fn import_vpn_uri(&mut self, uri: &str, default_mode: TunnelMode) -> Result<ProfileConfig> {
        self.import_payload(uri, default_mode)
    }

    /// Universal profile importer accepting raw `.conf` text, `vpn://...`, JSON containers,
    /// or paths (`file://...` or filesystem paths) to `.conf`, `.awg`, or QR code image files.
    pub fn import_payload(
        &mut self,
        payload: &str,
        default_mode: TunnelMode,
    ) -> Result<ProfileConfig> {
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            anyhow::bail!("Clipboard or import payload is empty");
        }

        // Check if payload is a single-line local `.conf` / `.awg` file path or `file://` URI
        if !trimmed.contains('\n') {
            let candidate_path_str = trimmed
                .strip_prefix("file://")
                .unwrap_or(trimmed)
                .trim();
            let candidate_path = Path::new(candidate_path_str);
            if candidate_path.is_file() {
                let id = self.ensure_profile(candidate_path_str, default_mode);
                return self
                    .get_profile(&id)
                    .cloned()
                    .context("Failed to retrieve imported profile");
            }
        }

        let decoded = decode_import_payload(trimmed)?;
        self.save_decoded_profile(decoded, default_mode)
    }

    pub fn save_decoded_profile(
        &mut self,
        decoded: DecodedVpnUri,
        default_mode: TunnelMode,
    ) -> Result<ProfileConfig> {
        let dir = profiles_dir();
        fs::create_dir_all(&dir)
            .with_context(|| format!("Failed to create profiles dir {:?}", dir))?;

        let base_name = if decoded.name.trim().is_empty() {
            "AmneziaWG".to_string()
        } else {
            decoded.name.trim().to_string()
        };

        let mut suffix = 1usize;
        let (final_name, final_id, final_path) = loop {
            let candidate_name = if suffix == 1 {
                base_name.clone()
            } else {
                format!("{} {}", base_name, suffix)
            };
            let slug: String = candidate_name
                .to_lowercase()
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let candidate_id = slug.trim_matches('-').to_string();
            let candidate_id = if candidate_id.is_empty() {
                format!("profile-{}", suffix)
            } else {
                candidate_id
            };
            let candidate_path = dir.join(format!("{}.conf", candidate_id));
            if !self.profiles.contains_key(&candidate_id) && !candidate_path.exists() {
                break (candidate_name, candidate_id, candidate_path);
            }
            suffix += 1;
        };

        fs::write(&final_path, &decoded.conf_content)
            .with_context(|| format!("Failed to write imported config to {:?}", final_path))?;
        let _ = set_wireguard_conf_name_comment(&final_path, &final_name);

        // Preserve embedded WireTable split-tunnel comments if the pasted raw `.conf` already had them
        let mut mode = default_mode;
        let mut rules = wiretable_ipc::SplitRules::default();
        if let Ok(parsed) = parse_wireguard_conf(&final_path) {
            if let Some(m) = parsed.wiretable_mode {
                mode = m;
            }
            if !parsed.wiretable_apps.is_empty()
                || !parsed.wiretable_folders.is_empty()
                || !parsed.wiretable_ips.is_empty()
            {
                rules.apps = parsed.wiretable_apps;
                rules.folders = parsed.wiretable_folders;
                rules.ip_cidrs = parsed.wiretable_ips;
            }
        }

        let final_path_str = final_path.to_string_lossy().to_string();
        let mut new_profile = ProfileConfig::new(&final_path_str, mode);
        new_profile.id = final_id;
        new_profile.name = final_name;
        new_profile.rules = rules;

        let _ = sync_wiretable_rules_to_conf(&final_path, &new_profile.rules, new_profile.mode);
        self.add_or_update_profile(new_profile.clone());
        Ok(new_profile)
    }

    /// Duplicate an existing profile (both its WireGuard config file and its split-tunnel rules)
    pub fn duplicate_profile(&mut self, id_or_name: &str) -> Result<ProfileConfig> {
        let src = self
            .get_profile(id_or_name)
            .cloned()
            .with_context(|| format!("Profile '{}' not found", id_or_name))?;

        let src_path = Path::new(&src.config_path);
        if !src_path.exists() {
            anyhow::bail!("Source config file not found at {}", src.config_path);
        }

        let dir = profiles_dir();
        fs::create_dir_all(&dir)
            .with_context(|| format!("Failed to create profiles dir {:?}", dir))?;

        // Pick a unique copy name and ID
        let mut suffix = 1usize;
        let (new_name, new_id, new_path) = loop {
            let candidate_name = if suffix == 1 {
                format!("{} Copy", src.name)
            } else {
                format!("{} Copy {}", src.name, suffix)
            };
            let candidate_id = candidate_name.to_lowercase().replace(' ', "-");
            let candidate_path = dir.join(format!("{}.conf", candidate_id));
            if !self.profiles.contains_key(&candidate_id) && !candidate_path.exists() {
                break (candidate_name, candidate_id, candidate_path);
            }
            suffix += 1;
        };

        fs::copy(src_path, &new_path).with_context(|| {
            format!("Failed to copy {:?} to {:?}", src_path, new_path)
        })?;

        let new_path_str = new_path.to_string_lossy().to_string();
        let new_profile = ProfileConfig {
            id: new_id,
            name: new_name,
            config_path: new_path_str.clone(),
            mode: src.mode,
            rules: src.rules.clone(),
        };

        let _ = set_wireguard_conf_name_comment(Path::new(&new_path_str), &new_profile.name);
        let _ = sync_wiretable_rules_to_conf(
            Path::new(&new_path_str),
            &new_profile.rules,
            new_profile.mode,
        );

        self.add_or_update_profile(new_profile.clone());
        Ok(new_profile)
    }

    /// Rename an existing profile (updates both config metadata and `# Name = ...` in the .conf file)
    pub fn rename_profile(&mut self, id_or_name: &str, new_name: &str) -> Result<ProfileConfig> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            anyhow::bail!("Profile name cannot be empty");
        }

        let target_id = self
            .get_profile(id_or_name)
            .map(|p| p.id.clone())
            .with_context(|| format!("Profile '{}' not found", id_or_name))?;

        if self
            .profiles
            .values()
            .any(|p| p.id != target_id && p.name.eq_ignore_ascii_case(trimmed))
        {
            anyhow::bail!("A profile named '{}' already exists", trimmed);
        }

        let updated = {
            let profile = self
                .profiles
                .get_mut(&target_id)
                .with_context(|| format!("Profile '{}' not found", id_or_name))?;
            profile.name = trimmed.to_string();
            let conf_path = Path::new(&profile.config_path);
            if conf_path.exists() {
                set_wireguard_conf_name_comment(conf_path, trimmed)?;
            }
            profile.clone()
        };

        Ok(updated)
    }
}

impl WireTableConfig {
    /// Determine the best configuration path to use
    pub fn config_path() -> PathBuf {
        let sys_path = PathBuf::from(SYSTEM_CONFIG_PATH);
        if sys_path.exists() {
            return sys_path;
        }

        if let Some(config_dir) = dirs::config_dir() {
            let user_path = config_dir.join("wiretable").join("config.toml");
            if user_path.exists() {
                return user_path;
            }
        }

        // Default write location: system if root, user otherwise
        if unsafe { libc::geteuid() == 0 } {
            sys_path
        } else if let Some(config_dir) = dirs::config_dir() {
            config_dir.join("wiretable").join("config.toml")
        } else {
            sys_path
        }
    }

    /// Load configuration from disk
    pub fn load() -> Self {
        let path = Self::config_path();
        if !path.exists() {
            debug!("Config file {:?} does not exist, using defaults", path);
            return Self::default();
        }

        match fs::read_to_string(&path) {
            Ok(content) => match toml::from_str::<WireTableConfig>(&content) {
                Ok(config) => {
                    info!("Loaded WireTable config from {:?}", path);
                    config
                }
                Err(e) => {
                    tracing::warn!("Failed to parse config at {:?}: {}, using defaults", path, e);
                    Self::default()
                }
            },
            Err(e) => {
                tracing::warn!("Failed to read config at {:?}: {}, using defaults", path, e);
                Self::default()
            }
        }
    }

    /// Save configuration to disk
    pub fn save(&self) -> Result<()> {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("Failed to create config dir {:?}", parent))?;
            }
        }

        let content = toml::to_string_pretty(self)
            .context("Failed to serialize WireTableConfig to TOML")?;

        fs::write(&path, content)
            .with_context(|| format!("Failed to write configuration to {:?}", path))?;

        debug!("Saved WireTable configuration to {:?}", path);
        Ok(())
    }
}

/// Managed profiles directory where imported configs are safely copied and stored
pub fn profiles_dir() -> PathBuf {
    if unsafe { libc::geteuid() == 0 } {
        PathBuf::from("/etc/wiretable/profiles")
    } else if let Some(config_dir) = dirs::config_dir() {
        config_dir.join("wiretable").join("profiles")
    } else {
        PathBuf::from("/etc/wiretable/profiles")
    }
}

/// Parsed `[Peer]` entry inside a WireGuard / AmneziaWG configuration
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardPeer {
    pub public_key: Option<String>,
    pub preshared_key: Option<String>,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    /// Single interval in seconds (`"25"`) or AWG 3.0+ randomized range (`"20-35"`)
    pub persistent_keepalive: Option<String>,
    /// AmneziaWG 3.0+ per-peer `AdvancedSecurity` toggle
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advanced_security: Option<bool>,
}

/// Parsed WireGuard / AmneziaWG (1.0–3.1) configuration profile
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WireGuardProfile {
    pub name: String,
    #[serde(default, skip_serializing)]
    pub explicit_name: bool,
    pub path: PathBuf,
    // [Interface]
    pub private_key: Option<String>,
    pub address: Option<String>,
    pub dns: Option<String>,
    pub mtu: Option<u32>,
    pub listen_port: Option<u16>,
    /// AmneziaWG 1.0 / 1.5 / 2.0 / 3.0 / 3.1 interface obfuscation parameters
    #[serde(default)]
    pub amnezia: AmneziaConfig,
    /// Preserved non-standard `[Interface]` lines (e.g. `PreUp`, `PostUp`, `PreDown`, `PostDown`, `FwMark`)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_interface_lines: Vec<String>,
    // Primary [Peer]
    pub public_key: Option<String>,
    pub preshared_key: Option<String>,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    /// Single interval (`"25"`) or AWG 3.0+ range (`"20-35"`)
    pub persistent_keepalive: Option<String>,
    /// AmneziaWG 3.0+ per-peer `AdvancedSecurity` flag
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advanced_security: Option<bool>,
    /// Additional `[Peer]` sections beyond the primary peer
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_peers: Vec<WireGuardPeer>,
    // [WireTable] metadata embedded in comments
    pub wiretable_mode: Option<TunnelMode>,
    pub wiretable_apps: Vec<String>,
    pub wiretable_folders: Vec<PathBuf>,
    pub wiretable_ips: Vec<String>,
}

impl WireGuardProfile {
    /// True if any AmneziaWG 1.0–3.1 parameter is active on `[Interface]` or any `[Peer]`.
    pub fn is_amnezia(&self) -> bool {
        self.detected_protocol().is_amnezia()
    }

    /// Detect exact protocol version (`WireGuard`, `AmneziaWG 1.0`, `1.5`, `2.0`, `3.0`, or `3.1`).
    pub fn detected_protocol(&self) -> AmneziaProtocol {
        let primary = self.amnezia.detected_protocol(
            self.persistent_keepalive.as_deref(),
            self.advanced_security,
        );
        if primary != AmneziaProtocol::WireGuard {
            return primary;
        }
        for peer in &self.extra_peers {
            let p_proto = self.amnezia.detected_protocol(
                peer.persistent_keepalive.as_deref(),
                peer.advanced_security,
            );
            if p_proto != AmneziaProtocol::WireGuard {
                return p_proto;
            }
        }
        AmneziaProtocol::WireGuard
    }

    /// Return all configured peers (primary peer followed by any additional `[Peer]` sections).
    pub fn all_peers(&self) -> Vec<WireGuardPeer> {
        let mut peers = Vec::with_capacity(1 + self.extra_peers.len());
        if self.public_key.is_some()
            || self.endpoint.is_some()
            || !self.allowed_ips.is_empty()
            || self.preshared_key.is_some()
        {
            peers.push(WireGuardPeer {
                public_key: self.public_key.clone(),
                preshared_key: self.preshared_key.clone(),
                endpoint: self.endpoint.clone(),
                allowed_ips: self.allowed_ips.clone(),
                persistent_keepalive: self.persistent_keepalive.clone(),
                advanced_security: self.advanced_security,
            });
        }
        peers.extend(self.extra_peers.iter().cloned());
        peers
    }
}

fn strip_inline_comment(val: &str) -> &str {
    val.split('#').next().unwrap_or(val).trim()
}

/// Parse a standard WireGuard .conf file
pub fn parse_wireguard_conf(path: &Path) -> Result<WireGuardProfile> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("Failed to read WireGuard config at {:?}", path))?;

    parse_wireguard_conf_str(&content, path)
}

/// Parse a WireGuard configuration from text
pub fn parse_wireguard_conf_str(content: &str, path: &Path) -> Result<WireGuardProfile> {
    let name = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "wg0".to_string());

    let mut profile = WireGuardProfile {
        name,
        path: path.to_path_buf(),
        ..Default::default()
    };

    let mut in_interface = false;
    let mut in_peer = false;
    let mut peer_section_count: usize = 0;
    let mut in_wiretable = false;
    let mut has_comment_name = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Check for WireTable embedded comments or leading `# Name = ...` metadata
        if trimmed.starts_with('#') {
            let comment = trimmed.trim_start_matches('#').trim();
            if comment.eq_ignore_ascii_case("[WireTable]") || comment.eq_ignore_ascii_case("WireTable") {
                in_wiretable = true;
                continue;
            }
            if in_wiretable {
                if let Some((k, v)) = comment.split_once('=') {
                    let key = k.trim().to_lowercase();
                    let val = v.trim();
                    match key.as_str() {
                        "mode" => {
                            profile.wiretable_mode = match val.to_lowercase().as_str() {
                                "exclusive" | "whitelist" | "full_system" | "full" => Some(TunnelMode::Exclusive),
                                "inclusive" | "blacklist" => Some(TunnelMode::Inclusive),
                                _ => None,
                            };
                        }
                        "app" => {
                            if !val.is_empty() && !profile.wiretable_apps.contains(&val.to_string()) {
                                profile.wiretable_apps.push(val.to_string());
                            }
                        }
                        "folder" => {
                            let p = PathBuf::from(val);
                            if !profile.wiretable_folders.contains(&p) {
                                profile.wiretable_folders.push(p);
                            }
                        }
                        "ip" | "iproute" | "cidr" => {
                            if !val.is_empty() && !profile.wiretable_ips.contains(&val.to_string()) {
                                profile.wiretable_ips.push(val.to_string());
                            }
                        }
                        _ => {}
                    }
                }
            } else if !in_interface && !in_peer && !has_comment_name {
                if let Some((k, v)) = comment.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("name") {
                        let val = v.trim();
                        if !val.is_empty() {
                            profile.name = val.to_string();
                            profile.explicit_name = true;
                            has_comment_name = true;
                        }
                    }
                }
            }
            continue;
        }

        if trimmed.eq_ignore_ascii_case("[Interface]") {
            in_interface = true;
            in_peer = false;
            in_wiretable = false;
            continue;
        } else if trimmed.eq_ignore_ascii_case("[Peer]") {
            in_interface = false;
            in_peer = true;
            in_wiretable = false;
            peer_section_count += 1;
            if peer_section_count > 1 {
                profile.extra_peers.push(WireGuardPeer::default());
            }
            continue;
        }

        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            let clean_val = strip_inline_comment(val);

            if in_interface {
                match key.to_lowercase().as_str() {
                    "privatekey" if profile.private_key.is_none() => {
                        profile.private_key = Some(clean_val.to_string())
                    }
                    "address" => {
                        if !clean_val.is_empty() {
                            match &mut profile.address {
                                Some(existing) => {
                                    existing.push_str(", ");
                                    existing.push_str(clean_val);
                                }
                                None => profile.address = Some(clean_val.to_string()),
                            }
                        }
                    }
                    "dns" => {
                        if !clean_val.is_empty() {
                            match &mut profile.dns {
                                Some(existing) => {
                                    existing.push_str(", ");
                                    existing.push_str(clean_val);
                                }
                                None => profile.dns = Some(clean_val.to_string()),
                            }
                        }
                    }
                    "mtu" if profile.mtu.is_none() => profile.mtu = clean_val.parse::<u32>().ok(),
                    "listenport" if profile.listen_port.is_none() => {
                        profile.listen_port = clean_val.parse::<u16>().ok()
                    }
                    // --- AmneziaWG 1.0 ---
                    "jc" => profile.amnezia.jc = clean_val.parse::<u16>().ok(),
                    "jmin" => profile.amnezia.jmin = clean_val.parse::<u16>().ok(),
                    "jmax" => profile.amnezia.jmax = clean_val.parse::<u16>().ok(),
                    "s1" => profile.amnezia.s1 = clean_val.parse::<u16>().ok(),
                    "s2" => profile.amnezia.s2 = clean_val.parse::<u16>().ok(),
                    "h1" if !clean_val.is_empty() => {
                        profile.amnezia.h1 = Some(clean_val.to_string())
                    }
                    "h2" if !clean_val.is_empty() => {
                        profile.amnezia.h2 = Some(clean_val.to_string())
                    }
                    "h3" if !clean_val.is_empty() => {
                        profile.amnezia.h3 = Some(clean_val.to_string())
                    }
                    "h4" if !clean_val.is_empty() => {
                        profile.amnezia.h4 = Some(clean_val.to_string())
                    }
                    // --- AmneziaWG 1.5 (CPS & legacy 1.5 beta) ---
                    "i1" if !val.is_empty() => profile.amnezia.i1 = Some(val.to_string()),
                    "i2" if !val.is_empty() => profile.amnezia.i2 = Some(val.to_string()),
                    "i3" if !val.is_empty() => profile.amnezia.i3 = Some(val.to_string()),
                    "i4" if !val.is_empty() => profile.amnezia.i4 = Some(val.to_string()),
                    "i5" if !val.is_empty() => profile.amnezia.i5 = Some(val.to_string()),
                    "j1" if !val.is_empty() => profile.amnezia.j1 = Some(val.to_string()),
                    "j2" if !val.is_empty() => profile.amnezia.j2 = Some(val.to_string()),
                    "j3" if !val.is_empty() => profile.amnezia.j3 = Some(val.to_string()),
                    "itime" => profile.amnezia.itime = clean_val.parse::<u32>().ok(),
                    // --- AmneziaWG 2.0 ---
                    "s3" => profile.amnezia.s3 = clean_val.parse::<u16>().ok(),
                    "s4" => profile.amnezia.s4 = clean_val.parse::<u16>().ok(),
                    // --- AmneziaWG 3.0 ---
                    "headerprotectionkey" | "header_protection_key" if !clean_val.is_empty() => {
                        profile.amnezia.header_protection_key = Some(clean_val.to_string())
                    }
                    "contentpaddingaddition" | "content_padding_addition"
                        if !clean_val.is_empty() =>
                    {
                        profile.amnezia.content_padding_addition = Some(clean_val.to_string())
                    }
                    "rekeyaftertime" | "rekey_after_time" if !clean_val.is_empty() => {
                        profile.amnezia.rekey_after_time = Some(clean_val.to_string())
                    }
                    "rekeytimeout" | "rekey_timeout" if !clean_val.is_empty() => {
                        profile.amnezia.rekey_timeout = Some(clean_val.to_string())
                    }
                    "rejectaftertime" | "reject_after_time" if !clean_val.is_empty() => {
                        profile.amnezia.reject_after_time = Some(clean_val.to_string())
                    }
                    "keepalivetimeout" | "keepalive_timeout" if !clean_val.is_empty() => {
                        profile.amnezia.keepalive_timeout = Some(clean_val.to_string())
                    }
                    "maxhandshakeattempts" | "max_handshake_attempts" if !clean_val.is_empty() => {
                        profile.amnezia.max_handshake_attempts = Some(clean_val.to_string())
                    }
                    // --- AmneziaWG 3.1 ---
                    "randomtrailers" | "random_trailers" => {
                        profile.amnezia.random_trailers = parse_awg_bool(clean_val)
                    }
                    "disablecookies" | "disable_cookies" => {
                        profile.amnezia.disable_cookies = parse_awg_bool(clean_val)
                    }
                    "table" => {}
                    _ => {
                        profile.extra_interface_lines.push(trimmed.to_string());
                    }
                }
            } else if in_peer {
                if peer_section_count <= 1 {
                    match key.to_lowercase().as_str() {
                        "publickey" if profile.public_key.is_none() => {
                            profile.public_key = Some(clean_val.to_string())
                        }
                        "presharedkey" if profile.preshared_key.is_none() => {
                            profile.preshared_key = Some(clean_val.to_string())
                        }
                        "endpoint" if profile.endpoint.is_none() => {
                            profile.endpoint = Some(clean_val.to_string())
                        }
                        "persistentkeepalive" if profile.persistent_keepalive.is_none() => {
                            if !clean_val.is_empty() {
                                profile.persistent_keepalive = Some(clean_val.to_string());
                            }
                        }
                        "advancedsecurity" | "advanced_security" => {
                            profile.advanced_security = parse_awg_bool(clean_val);
                        }
                        "allowedips" => {
                            for ip in clean_val.split(',') {
                                let ip = ip.trim();
                                if !ip.is_empty() {
                                    profile.allowed_ips.push(ip.to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                } else if let Some(extra_peer) = profile.extra_peers.last_mut() {
                    match key.to_lowercase().as_str() {
                        "publickey" => extra_peer.public_key = Some(clean_val.to_string()),
                        "presharedkey" => extra_peer.preshared_key = Some(clean_val.to_string()),
                        "endpoint" => extra_peer.endpoint = Some(clean_val.to_string()),
                        "persistentkeepalive" if !clean_val.is_empty() => {
                            extra_peer.persistent_keepalive = Some(clean_val.to_string())
                        }
                        "advancedsecurity" | "advanced_security" => {
                            extra_peer.advanced_security = parse_awg_bool(clean_val)
                        }
                        "allowedips" => {
                            for ip in clean_val.split(',') {
                                let ip = ip.trim();
                                if !ip.is_empty() {
                                    extra_peer.allowed_ips.push(ip.to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    Ok(profile)
}

/// Format WireTable split-tunnel rules as portable comment lines inside a .conf file
pub fn format_wiretable_rules_comments(rules: &wiretable_ipc::SplitRules, mode: TunnelMode) -> String {
    let mode_str = match mode {
        TunnelMode::Exclusive => "exclusive",
        TunnelMode::Inclusive => "inclusive",
    };

    let mut out = String::new();
    out.push_str("\n# --- WireTable Split-Tunnel Configuration ---\n");
    out.push_str("# [WireTable]\n");
    out.push_str(&format!("# mode = {}\n", mode_str));
    for app in &rules.apps {
        out.push_str(&format!("# app = {}\n", app));
    }
    for folder in &rules.folders {
        out.push_str(&format!("# folder = {}\n", folder.to_string_lossy()));
    }
    for ip in &rules.ip_cidrs {
        out.push_str(&format!("# ip = {}\n", ip));
    }
    out
}

/// Safely synchronize WireTable rules and mode directly into the .conf file as embedded comments
pub fn sync_wiretable_rules_to_conf(conf_path: &Path, rules: &wiretable_ipc::SplitRules, mode: TunnelMode) -> Result<()> {
    if !conf_path.exists() {
        return Ok(());
    }
    let content = fs::read_to_string(conf_path)?;
    // Strip existing # [WireTable] or # --- WireTable ... block
    let mut cleaned_lines = Vec::new();
    let mut in_wiretable_block = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("# --- WireTable") || trimmed.eq_ignore_ascii_case("# [WireTable]") {
            in_wiretable_block = true;
            continue;
        }
        if in_wiretable_block {
            if trimmed.starts_with('#') {
                continue; // Skip comments in wiretable block
            } else if trimmed.is_empty() {
                continue;
            } else {
                in_wiretable_block = false;
            }
        }
        cleaned_lines.push(line);
    }

    let mut new_content = cleaned_lines.join("\n").trim_end().to_string();
    new_content.push_str(&format_wiretable_rules_comments(rules, mode));
    new_content.push('\n');

    fs::write(conf_path, new_content)?;
    Ok(())
}

/// Build a sanitized runtime WireGuard `.conf` for `wg-quick` with `Table = off`
/// injected in `[Interface]` (so `wg-quick` never installs global catch-all rules
/// that conflict with other active VPNs) and optional `DNS` stripping for split-tunnel modes.
pub fn build_runtime_wg_conf(raw_conf: &str, strip_dns: bool) -> String {
    let mut out = Vec::new();
    let mut in_interface = false;
    let mut injected_table = false;

    for line in raw_conf.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_interface && !injected_table {
                out.push("Table = off".to_string());
                injected_table = true;
            }
            in_interface = trimmed.eq_ignore_ascii_case("[Interface]");
            out.push(line.to_string());
            if in_interface && !injected_table {
                out.push("Table = off".to_string());
                injected_table = true;
            }
            continue;
        }

        if in_interface {
            if let Some((k, _)) = trimmed.split_once('=') {
                let key = k.trim();
                if key.eq_ignore_ascii_case("Table") {
                    continue;
                }
                if strip_dns && key.eq_ignore_ascii_case("DNS") {
                    continue;
                }
            }
        }

        out.push(line.to_string());
    }

    let mut result = out.join("\n");
    if !result.ends_with('\n') {
        result.push('\n');
    }
    result
}

/// Build a sanitized runtime AmneziaWG `.conf` for `awg-quick` with `Table = off`,
/// optional `DNS` stripping, and seamless translation of legacy AWG 1.5 beta fields
/// (`J1`–`J3`, `ITime`, `<c>` counter tags) so modern `awg-quick` v2.0/v3.1 connects cleanly.
pub fn build_runtime_awg_conf(raw_conf: &str, strip_dns: bool) -> String {
    if let Ok(mut parsed) = parse_wireguard_conf_str(raw_conf, Path::new("wt0.conf")) {
        parsed.amnezia = parsed.amnezia.normalized_for_runtime();
        if let Some(hpk) = parsed.amnezia.header_protection_key.as_deref() {
            if let Ok(bytes) = decode_32_byte_key(hpk) {
                use base64::Engine as _;
                parsed.amnezia.header_protection_key =
                    Some(base64::engine::general_purpose::STANDARD.encode(bytes));
            }
        }
        if strip_dns {
            parsed.dns = None;
        }
        let serialized = serialize_wireguard_conf(&parsed);
        return build_runtime_wg_conf(&serialized, strip_dns);
    }
    build_runtime_wg_conf(raw_conf, strip_dns)
}

/// Set or update the leading `# Name = ...` comment in a WireGuard .conf file
pub fn set_wireguard_conf_name_comment(conf_path: &Path, new_name: &str) -> Result<()> {
    let trimmed_name = new_name.trim();
    if trimmed_name.is_empty() || !conf_path.exists() {
        return Ok(());
    }
    let content = fs::read_to_string(conf_path)
        .with_context(|| format!("Failed to read WireGuard config at {:?}", conf_path))?;

    let mut lines: Vec<String> = Vec::new();
    let mut replaced = false;
    let mut in_section = false;

    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            in_section = true;
        }
        if !in_section && !replaced && t.starts_with('#') {
            let comment = t.trim_start_matches('#').trim();
            if let Some((k, _)) = comment.split_once('=') {
                if k.trim().eq_ignore_ascii_case("name") {
                    lines.push(format!("# Name = {}", trimmed_name));
                    replaced = true;
                    continue;
                }
            }
        }
        lines.push(line.to_string());
    }

    if !replaced {
        lines.insert(0, format!("# Name = {}", trimmed_name));
    }

    let mut out = lines.join("\n");
    if content.ends_with('\n') || !out.ends_with('\n') {
        out.push('\n');
    }
    fs::write(conf_path, out)
        .with_context(|| format!("Failed to write WireGuard config at {:?}", conf_path))?;
    Ok(())
}

/// Serialize a structured WireGuardProfile into standard .conf file content
pub fn serialize_wireguard_conf(profile: &WireGuardProfile) -> String {
    let mut out = String::new();
    if !profile.name.trim().is_empty() {
        out.push_str(&format!("# Name = {}\n", profile.name.trim()));
    }
    out.push_str("[Interface]\n");
    if let Some(key) = &profile.private_key {
        out.push_str(&format!("PrivateKey = {}\n", key));
    }
    if let Some(addr) = &profile.address {
        out.push_str(&format!("Address = {}\n", addr));
    }
    if let Some(dns) = &profile.dns {
        out.push_str(&format!("DNS = {}\n", dns));
    }
    if let Some(mtu) = profile.mtu {
        out.push_str(&format!("MTU = {}\n", mtu));
    }
    if let Some(port) = profile.listen_port {
        out.push_str(&format!("ListenPort = {}\n", port));
    }

    // AmneziaWG 1.0 / 1.5 / 2.0 / 3.0 / 3.1 interface parameters
    let awg = &profile.amnezia;
    if let Some(v) = awg.jc {
        out.push_str(&format!("Jc = {}\n", v));
    }
    if let Some(v) = awg.jmin {
        out.push_str(&format!("Jmin = {}\n", v));
    }
    if let Some(v) = awg.jmax {
        out.push_str(&format!("Jmax = {}\n", v));
    }
    if let Some(v) = awg.s1 {
        out.push_str(&format!("S1 = {}\n", v));
    }
    if let Some(v) = awg.s2 {
        out.push_str(&format!("S2 = {}\n", v));
    }
    if let Some(v) = awg.s3 {
        out.push_str(&format!("S3 = {}\n", v));
    }
    if let Some(v) = awg.s4 {
        out.push_str(&format!("S4 = {}\n", v));
    }
    for (k, h_opt) in [
        ("H1", &awg.h1),
        ("H2", &awg.h2),
        ("H3", &awg.h3),
        ("H4", &awg.h4),
    ] {
        if let Some(h) = h_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            out.push_str(&format!("{} = {}\n", k, h));
        }
    }
    for (k, i_opt) in [
        ("I1", &awg.i1),
        ("I2", &awg.i2),
        ("I3", &awg.i3),
        ("I4", &awg.i4),
        ("I5", &awg.i5),
        ("J1", &awg.j1),
        ("J2", &awg.j2),
        ("J3", &awg.j3),
    ] {
        if let Some(i_val) = i_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            out.push_str(&format!("{} = {}\n", k, i_val));
        }
    }
    if let Some(itime) = awg.itime {
        out.push_str(&format!("ITime = {}\n", itime));
    }
    if let Some(hpk) = awg
        .header_protection_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("HeaderProtectionKey = {}\n", hpk));
    }
    for (k, r_opt) in [
        ("ContentPaddingAddition", &awg.content_padding_addition),
        ("RekeyAfterTime", &awg.rekey_after_time),
        ("RekeyTimeout", &awg.rekey_timeout),
        ("RejectAfterTime", &awg.reject_after_time),
        ("KeepaliveTimeout", &awg.keepalive_timeout),
        ("MaxHandshakeAttempts", &awg.max_handshake_attempts),
    ] {
        if let Some(r_val) = r_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            out.push_str(&format!("{} = {}\n", k, r_val));
        }
    }
    if let Some(rt) = awg.random_trailers {
        out.push_str(&format!("RandomTrailers = {}\n", format_awg_bool(rt)));
    }
    if let Some(dc) = awg.disable_cookies {
        out.push_str(&format!("DisableCookies = {}\n", format_awg_bool(dc)));
    }
    for extra_line in &profile.extra_interface_lines {
        out.push_str(extra_line);
        out.push('\n');
    }

    out.push_str("\n[Peer]\n");
    if let Some(key) = &profile.public_key {
        out.push_str(&format!("PublicKey = {}\n", key));
    }
    if let Some(psk) = &profile.preshared_key {
        out.push_str(&format!("PresharedKey = {}\n", psk));
    }
    if let Some(adv) = profile.advanced_security {
        out.push_str(&format!("AdvancedSecurity = {}\n", format_awg_bool(adv)));
    }
    if let Some(ep) = &profile.endpoint {
        out.push_str(&format!("Endpoint = {}\n", ep));
    }
    if !profile.allowed_ips.is_empty() {
        out.push_str(&format!("AllowedIPs = {}\n", profile.allowed_ips.join(", ")));
    }
    if let Some(ka) = profile
        .persistent_keepalive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("PersistentKeepalive = {}\n", ka));
    }

    for extra_peer in &profile.extra_peers {
        out.push_str("\n[Peer]\n");
        if let Some(key) = &extra_peer.public_key {
            out.push_str(&format!("PublicKey = {}\n", key));
        }
        if let Some(psk) = &extra_peer.preshared_key {
            out.push_str(&format!("PresharedKey = {}\n", psk));
        }
        if let Some(adv) = extra_peer.advanced_security {
            out.push_str(&format!("AdvancedSecurity = {}\n", format_awg_bool(adv)));
        }
        if let Some(ep) = &extra_peer.endpoint {
            out.push_str(&format!("Endpoint = {}\n", ep));
        }
        if !extra_peer.allowed_ips.is_empty() {
            out.push_str(&format!(
                "AllowedIPs = {}\n",
                extra_peer.allowed_ips.join(", ")
            ));
        }
        if let Some(ka) = extra_peer
            .persistent_keepalive
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push_str(&format!("PersistentKeepalive = {}\n", ka));
        }
    }

    // Embed WireTable section
    let rules = wiretable_ipc::SplitRules {
        apps: profile.wiretable_apps.clone(),
        folders: profile.wiretable_folders.clone(),
        ip_cidrs: profile.wiretable_ips.clone(),
    };
    let mode = profile.wiretable_mode.unwrap_or(TunnelMode::Exclusive);
    out.push_str(&format_wiretable_rules_comments(&rules, mode));

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_parse_wireguard_conf() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"[Interface]
Address = 10.200.200.2/24, fd00:200:200::2/64
PrivateKey = aaaaaabbbbbbccccccddddddeeeeeeffffff=
DNS = 1.1.1.1, 8.8.8.8

[Peer]
PublicKey = gggggghhhhhhiiiiiiijjjjjjkkkkkkllllll=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
"#
        )
        .unwrap();

        let profile = parse_wireguard_conf(file.path()).unwrap();
        assert_eq!(profile.address.as_deref(), Some("10.200.200.2/24, fd00:200:200::2/64"));
        assert_eq!(profile.dns.as_deref(), Some("1.1.1.1, 8.8.8.8"));
        assert_eq!(profile.endpoint.as_deref(), Some("vpn.example.com:51820"));
        assert_eq!(profile.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
    }

    #[test]
    fn test_embedded_wiretable_rules() {
        let conf = r#"[Interface]
Address = 10.0.0.2/32
PrivateKey = aaaaaa=

[Peer]
PublicKey = bbbbbb=
Endpoint = 1.2.3.4:51820

# [WireTable]
# mode = inclusive
# app = Waterfox
# app = steam
# folder = /home/user/games
# ip = 1.1.1.1/32
"#;
        let profile = parse_wireguard_conf_str(conf, Path::new("test.conf")).unwrap();
        assert_eq!(profile.wiretable_mode, Some(TunnelMode::Inclusive));
        assert_eq!(profile.wiretable_apps, vec!["Waterfox", "steam"]);
        assert_eq!(profile.wiretable_folders, vec![PathBuf::from("/home/user/games")]);
        assert_eq!(profile.wiretable_ips, vec!["1.1.1.1/32"]);

        // Test serialization preserves rules
        let serialized = serialize_wireguard_conf(&profile);
        assert!(serialized.contains("# [WireTable]"));
        assert!(serialized.contains("# mode = inclusive"));
        assert!(serialized.contains("# app = Waterfox"));
        assert!(serialized.contains("# folder = /home/user/games"));
        assert!(serialized.contains("# ip = 1.1.1.1/32"));
    }

    #[test]
    fn test_parse_comment_name_header() {
        let conf_spaced = r#"# Name = tunnel1
[Interface]
PrivateKey = aaaaaa=
"#;
        let p1 = parse_wireguard_conf_str(conf_spaced, Path::new("wg-random.conf")).unwrap();
        assert_eq!(p1.name, "tunnel1");

        let conf_compact = r#"#Name=tunnel2
[Interface]
PrivateKey = aaaaaa=
"#;
        let p2 = parse_wireguard_conf_str(conf_compact, Path::new("wg-random.conf")).unwrap();
        assert_eq!(p2.name, "tunnel2");

        // `# Name = ...` inside [Interface] should not override the file stem
        let conf_inside = r#"[Interface]
# Name = ignored
PrivateKey = aaaaaa=
"#;
        let p3 = parse_wireguard_conf_str(conf_inside, Path::new("wg-random.conf")).unwrap();
        assert_eq!(p3.name, "wg-random");
        assert!(!p3.explicit_name);
    }

    #[test]
    fn test_set_wireguard_conf_name_comment() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"[Interface]
PrivateKey = aaaaaa=
"#
        )
        .unwrap();

        set_wireguard_conf_name_comment(file.path(), "tunnel1").unwrap();
        let parsed = parse_wireguard_conf(file.path()).unwrap();
        assert_eq!(parsed.name, "tunnel1");
        assert!(parsed.explicit_name);

        // Updating existing `# Name = ...` replaces in place instead of duplicating
        set_wireguard_conf_name_comment(file.path(), "tunnel2").unwrap();
        let content = fs::read_to_string(file.path()).unwrap();
        assert_eq!(content.matches("# Name =").count(), 1);
        let parsed2 = parse_wireguard_conf(file.path()).unwrap();
        assert_eq!(parsed2.name, "tunnel2");
    }

    #[test]
    fn test_build_runtime_wg_conf() {
        let raw = r#"# Name = tunnel1
[Interface]
PrivateKey = aaaaaa=
Address = 10.0.0.2/32
DNS = 1.1.1.1
Table = auto

[Peer]
PublicKey = bbbbbb=
Endpoint = 1.2.3.4:51820
AllowedIPs = 0.0.0.0/0
"#;
        let split = build_runtime_wg_conf(raw, true);
        assert!(split.contains("Table = off"));
        assert!(!split.contains("Table = auto"));
        assert!(!split.contains("DNS = 1.1.1.1"));

        let full = build_runtime_wg_conf(raw, false);
        assert!(full.contains("Table = off"));
        assert!(!full.contains("Table = auto"));
        assert!(full.contains("DNS = 1.1.1.1"));
    }

    #[test]
    fn test_build_runtime_awg_conf_normalizes_legacy_1_5_and_preserves_3_1() {
        let raw = r#"# Name = awg-hybrid
[Interface]
PrivateKey = RGluZ0RvbmcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.2/32
DNS = 1.1.1.1
Jc = 4
Jmin = 50
Jmax = 120
S1 = 20
S2 = 24
S3 = 16
S4 = 16
H1 = 100000-199999
H2 = 200000-299999
H3 = 300000-399999
H4 = 400000-499999
I1 = <b 0x160301><c><r 16>
J2 = 0xcafebabe
ITime = 15
HeaderProtectionKey = 4242424242424242424242424242424242424242424242424242424242424242
ContentPaddingAddition = 0-48
RekeyAfterTime = 115-145
RandomTrailers = on
DisableCookies = on

[Peer]
PublicKey = UHVibGljS2V5VGVzdAAAAAAAAAAAAAAAAAAAAAAAAAA=
AdvancedSecurity = on
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 20-35
"#;

        let sanitized = build_runtime_awg_conf(raw, true);
        assert!(sanitized.contains("Table = off"));
        assert!(!sanitized.contains("DNS ="));
        assert!(!sanitized.contains("J2 ="));
        assert!(!sanitized.contains("ITime ="));
        assert!(!sanitized.contains("<c>"));
        assert!(sanitized.contains("I1 = <b 0x160301><b 0x00000001><r 16>"));
        assert!(sanitized.contains("I2 = <b 0xcafebabe>"));
        // Hex HPK is normalized to standard Base64 for awg setconf compatibility
        assert!(sanitized.contains("HeaderProtectionKey = QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI="));
        assert!(sanitized.contains("RandomTrailers = on"));
        assert!(sanitized.contains("DisableCookies = on"));
        assert!(sanitized.contains("AdvancedSecurity = on"));
        assert!(sanitized.contains("PersistentKeepalive = 20-35"));
    }
}

