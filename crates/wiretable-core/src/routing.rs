use anyhow::{Context, Result};
use std::process::Command;
use tracing::{debug, info, warn};
use wiretable_ipc::TunnelMode;

pub const DEFAULT_INTERFACE: &str = "wt0";
pub const DEFAULT_TABLE_ID: u32 = 100;
pub const DEFAULT_FWMARK: u32 = 0x50;
pub const BYPASS_FWMARK: u32 = 0x60;
/// Dedicated WireGuard outer-packet fwmark for WireTable (distinct from wg-quick's 0xca6c)
pub const WIRETABLE_WG_FWMARK: u32 = 0xca6d;

#[derive(Debug, Clone)]
pub struct RoutingConfig {
    pub table_id: u32,
    pub fwmark: u32,
    pub bypass_fwmark: u32,
    pub wg_fwmark: u32,
    pub interface: String,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            table_id: DEFAULT_TABLE_ID,
            fwmark: DEFAULT_FWMARK,
            bypass_fwmark: BYPASS_FWMARK,
            wg_fwmark: WIRETABLE_WG_FWMARK,
            interface: DEFAULT_INTERFACE.to_string(),
        }
    }
}

pub struct RoutingManager {
    config: RoutingConfig,
}

impl RoutingManager {
    pub fn new(interface: &str) -> Self {
        Self {
            config: RoutingConfig {
                interface: interface.to_string(),
                ..Default::default()
            },
        }
    }

    /// Enable policy routing rules and route table based on the specified TunnelMode
    pub fn enable(&self, mode: TunnelMode) -> Result<()> {
        info!(
            "Configuring policy routing for interface '{}' in mode '{}' (table {}, fwmark {:#x})",
            self.config.interface, mode, self.config.table_id, self.config.fwmark
        );

        // 0. Clear any stale WireTable-owned policy rules from prior runs (never touches other VPNs)
        self.clear_wiretable_rules();

        // 1. Ensure loose reverse-path filtering to allow asymmetric return traffic
        self.set_sysctl("net.ipv4.conf.all.rp_filter", "2")?;
        self.set_sysctl("net.ipv4.conf.default.rp_filter", "2")?;
        let iface_rp = format!("net.ipv4.conf.{}.rp_filter", self.config.interface);
        let _ = self.set_sysctl(&iface_rp, "2");

        // 2. Mark WireTable's outer WireGuard UDP packets with our dedicated fwmark (0xca6d)
        // so they never loop into table 100 and never collide with another VPN's 0xca6c mark.
        let wg_fwmark_str = format!("{:#x}", self.config.wg_fwmark);
        let wg_mark_status = Command::new("wg")
            .args(["set", &self.config.interface, "fwmark", &wg_fwmark_str])
            .status();
        if let Ok(s) = wg_mark_status {
            if !s.success() {
                warn!("Failed to set WireGuard fwmark {} on {}", wg_fwmark_str, self.config.interface);
            }
        }

        let fwmark_str = format!("{:#x}", self.config.fwmark);
        let bypass_str = format!("{:#x}", self.config.bypass_fwmark);
        let table_str = self.config.table_id.to_string();

        // 3. Add default route in custom table 100 via the WireGuard interface (IPv4 + best-effort IPv6)
        let route_status = Command::new("ip")
            .args(["route", "replace", "default", "dev", &self.config.interface, "table", &table_str])
            .status()
            .context("Failed to add default route to custom table")?;
        if !route_status.success() {
            anyhow::bail!("ip route replace default dev {} table {} failed", self.config.interface, table_str);
        }
        let _ = Command::new("ip")
            .args(["-6", "route", "replace", "default", "dev", &self.config.interface, "table", &table_str])
            .status();

        // 4. Configure FIB policy rules according to mode (strictly isolated to WireTable's priorities & table)
        match mode {
            TunnelMode::Exclusive => {
                // Route only marked sockets (0x50) to table 100; leave all other traffic & VPNs untouched
                let _ = Command::new("ip")
                    .args(["rule", "add", "fwmark", &fwmark_str, "table", &table_str, "priority", "1000"])
                    .status();
                info!("Exclusive split-tunneling active (only marked packets route via VPN)");
            }
            TunnelMode::Inclusive => {
                // 1. Bypassed apps (0x60) stay in table main (physical ISP / default route)
                let _ = Command::new("ip")
                    .args(["rule", "add", "fwmark", &bypass_str, "table", "main", "priority", "900"])
                    .status();

                // 2. Keep LAN / non-default routes in main
                let _ = Command::new("ip")
                    .args(["rule", "add", "table", "main", "suppress_prefixlength", "0", "priority", "950"])
                    .status();

                // 3. All other traffic routes to table 100 (VPN), except outer WireGuard UDP packets
                let _ = Command::new("ip")
                    .args(["rule", "add", "not", "fwmark", &wg_fwmark_str, "table", &table_str, "priority", "1000"])
                    .status();
                info!("Inclusive split-tunneling active (all traffic routed except bypassed apps and wireguard socket)");
            }
        }

        Ok(())
    }

    /// Disable and cleanup WireTable policy routing rules (never touches other VPNs)
    pub fn disable(&self) -> Result<()> {
        info!("Tearing down policy routing for table {}", self.config.table_id);

        self.clear_wiretable_rules();

        let table_str = self.config.table_id.to_string();
        let _ = Command::new("ip")
            .args(["route", "flush", "table", &table_str])
            .status();
        let _ = Command::new("ip")
            .args(["-6", "route", "flush", "table", &table_str])
            .status();

        debug!("Policy routing table {} flushed", self.config.table_id);
        Ok(())
    }

    /// Remove only WireTable-owned `ip rule` entries (priorities 900/950/1000 or referencing table 100 / 0x50 / 0x60)
    pub fn clear_wiretable_rules(&self) {
        let table_lookup = format!("lookup {}", self.config.table_id);
        let fwmark_hex = format!("fwmark {:#x}", self.config.fwmark);
        let bypass_hex = format!("fwmark {:#x}", self.config.bypass_fwmark);

        if let Ok(output) = Command::new("ip").args(["rule", "show"]).output() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let Some((prio_str, rule_part)) = line.split_once(':') else {
                    continue;
                };
                let prio = prio_str.trim();
                let is_ours = line.contains(&table_lookup)
                    || line.contains(&fwmark_hex)
                    || line.contains(&bypass_hex)
                    || (prio == "950" && line.contains("suppress_prefixlength 0"));

                if is_ours {
                    let tokens: Vec<&str> = rule_part.split_whitespace().collect();
                    let status = Command::new("ip")
                        .args(["rule", "del", "priority", prio])
                        .args(&tokens)
                        .status();
                    if let Ok(s) = status {
                        if s.success() {
                            debug!("Removed WireTable ip rule (prio {}): {:?}", prio, tokens);
                        }
                    }
                }
            }
        }
    }

    /// Helper to execute sysctl
    fn set_sysctl(&self, key: &str, value: &str) -> Result<()> {
        let arg = format!("{}={}", key, value);
        let status = Command::new("sysctl")
            .args(["-w", &arg])
            .output()
            .with_context(|| format!("Failed to set sysctl {}", arg))?;

        if !status.status.success() {
            debug!("sysctl {} may have failed or permission denied", arg);
        }
        Ok(())
    }

    /// Query WireGuard interface fwmark
    pub fn query_wg_fwmark(&self) -> Result<u32> {
        let output = Command::new("wg")
            .args(["show", &self.config.interface, "fwmark"])
            .output()?;
        if output.status.success() {
            let s = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if let Some(stripped) = s.strip_prefix("0x") {
                if let Ok(v) = u32::from_str_radix(stripped, 16) {
                    return Ok(v);
                }
            } else if let Ok(v) = s.parse::<u32>() {
                return Ok(v);
            }
        }
        Ok(0xca6c)
    }

    /// Query statistics directly from WireGuard interface via `wg show`
    pub fn query_wg_stats(&self) -> Result<(u64, u64, Option<String>, Option<u64>)> {
        let output = Command::new("wg")
            .args(["show", &self.config.interface, "dump"])
            .output();

        if let Ok(out) = output {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines().skip(1) {
                    let parts: Vec<&str> = line.split('\t').collect();
                    if parts.len() >= 7 {
                        let endpoint = if parts[2] != "(none)" { Some(parts[2].to_string()) } else { None };
                        let last_handshake = parts[4].parse::<u64>().ok().filter(|&ts| ts > 0);
                        let rx: u64 = parts[5].parse().unwrap_or(0);
                        let tx: u64 = parts[6].parse().unwrap_or(0);
                        return Ok((rx, tx, endpoint, last_handshake));
                    }
                }
            }
        }
        Ok((0, 0, None, None))
    }
}
