use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{debug, info};
use wiretable_ipc::{ProfileConfig, TunnelMode};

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

/// Parsed WireGuard configuration profile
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
    // [Peer]
    pub public_key: Option<String>,
    pub preshared_key: Option<String>,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    // [WireTable] metadata embedded in comments
    pub wiretable_mode: Option<TunnelMode>,
    pub wiretable_apps: Vec<String>,
    pub wiretable_folders: Vec<PathBuf>,
    pub wiretable_ips: Vec<String>,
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
            continue;
        }

        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();

            if in_interface {
                match key.to_lowercase().as_str() {
                    "privatekey" if profile.private_key.is_none() => profile.private_key = Some(val.to_string()),
                    "address" if profile.address.is_none() => profile.address = Some(val.to_string()),
                    "dns" if profile.dns.is_none() => profile.dns = Some(val.to_string()),
                    "mtu" if profile.mtu.is_none() => profile.mtu = val.parse::<u32>().ok(),
                    "listenport" if profile.listen_port.is_none() => profile.listen_port = val.parse::<u16>().ok(),
                    _ => {}
                }
            } else if in_peer {
                match key.to_lowercase().as_str() {
                    "publickey" if profile.public_key.is_none() => profile.public_key = Some(val.to_string()),
                    "presharedkey" if profile.preshared_key.is_none() => profile.preshared_key = Some(val.to_string()),
                    "endpoint" if profile.endpoint.is_none() => profile.endpoint = Some(val.to_string()),
                    "persistentkeepalive" if profile.persistent_keepalive.is_none() => {
                        profile.persistent_keepalive = val.parse::<u16>().ok();
                    }
                    "allowedips" => {
                        for ip in val.split(',') {
                            let ip = ip.trim();
                            if !ip.is_empty() {
                                profile.allowed_ips.push(ip.to_string());
                            }
                        }
                    }
                    _ => {}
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

    out.push_str("\n[Peer]\n");
    if let Some(key) = &profile.public_key {
        out.push_str(&format!("PublicKey = {}\n", key));
    }
    if let Some(psk) = &profile.preshared_key {
        out.push_str(&format!("PresharedKey = {}\n", psk));
    }
    if let Some(ep) = &profile.endpoint {
        out.push_str(&format!("Endpoint = {}\n", ep));
    }
    if !profile.allowed_ips.is_empty() {
        out.push_str(&format!("AllowedIPs = {}\n", profile.allowed_ips.join(", ")));
    }
    if let Some(ka) = profile.persistent_keepalive {
        out.push_str(&format!("PersistentKeepalive = {}\n", ka));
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
}

