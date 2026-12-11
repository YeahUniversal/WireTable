use anyhow::{Context, Result};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::io::IntoRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};
use wiretable_ipc::TunnelBackend;

use crate::amnezia::{build_uapi_set_payload, validate_amnezia_profile};
use crate::config::{
    build_runtime_awg_conf, build_runtime_wg_conf, parse_wireguard_conf_str, WireGuardProfile,
};

/// Active data-plane driver powering the connected tunnel interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveDriverKind {
    /// Built-in pure-Rust userspace TUN engine (`awgtun`) — zero external binaries required.
    EmbeddedAwgtun,
    /// System AmneziaWG CLI (`awg-quick` + `awg`, backed by `amneziawg.ko` or `amneziawg-go`).
    SystemAwgQuick,
    /// System standard WireGuard CLI (`wg-quick` + `wg`, backed by `wireguard.ko`).
    SystemWgQuick,
}

impl ActiveDriverKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::EmbeddedAwgtun => "embedded-awgtun",
            Self::SystemAwgQuick => "awg-quick",
            Self::SystemWgQuick => "wg-quick",
        }
    }
}

/// Live tunnel statistics `(rx_bytes, tx_bytes, endpoint, last_handshake_unix_sec)`.
pub type TunnelStats = (u64, u64, Option<String>, Option<u64>);

/// Running embedded pure-Rust `awgtun` TUN device + private UAPI control socket.
pub struct EmbeddedTunnel {
    iface: String,
    uapi: Mutex<UnixStream>,
    handle: Option<awgtun::device::DeviceHandle>,
}

impl EmbeddedTunnel {
    pub fn start(iface: &str, profile: &WireGuardProfile, wg_fwmark: u32) -> Result<Self> {
        let uapi_set = build_uapi_set_payload(profile, wg_fwmark)?;

        // Try multi-queue TUN first; fall back to single-queue if kernel lacks IFF_MULTI_QUEUE
        let (mut client_sock, handle) = match Self::spawn_device(iface, true) {
            Ok(pair) => pair,
            Err(first_err) => {
                debug!(
                    "Multi-queue TUN init failed on '{}' ({}), retrying single-queue",
                    iface, first_err
                );
                Self::spawn_device(iface, false).with_context(|| {
                    format!(
                        "Failed to open TUN device '{}' (ensure /dev/net/tun is available and root privileges are active)",
                        iface
                    )
                })?
            }
        };

        let _ = client_sock.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = client_sock.set_write_timeout(Some(Duration::from_secs(3)));

        // Push WireGuard + AmneziaWG 1.0–3.1 configuration over the private UAPI socketpair
        if let Err(e) = Self::apply_uapi_set(&mut client_sock, &uapi_set) {
            drop(client_sock);
            drop(handle);
            wait_for_iface_gone(iface, Duration::from_millis(400));
            return Err(e);
        }

        // Assign interface IPv4 / IPv6 addresses and MTU, then bring the link UP
        if let Err(e) = Self::configure_interface_network(iface, profile) {
            drop(client_sock);
            drop(handle);
            wait_for_iface_gone(iface, Duration::from_millis(400));
            return Err(e);
        }

        info!(
            "Started embedded pure-Rust awgtun engine on '{}' ({})",
            iface,
            profile.detected_protocol().display_name()
        );

        Ok(Self {
            iface: iface.to_string(),
            uapi: Mutex::new(client_sock),
            handle: Some(handle),
        })
    }

    fn spawn_device(
        iface: &str,
        multi_queue: bool,
    ) -> Result<(UnixStream, awgtun::device::DeviceHandle)> {
        let (client_sock, device_sock) =
            UnixStream::pair().context("Failed to create UAPI UnixStream socketpair")?;
        let uapi_fd = device_sock.into_raw_fd();
        // IMPORTANT: `use_connected_socket` MUST be `false` under Linux policy routing!
        // In `mirage-awgtun` / `boringtun`, `Peer::connect_endpoint()` calls `udp_conn.connect()`
        // *before* `udp_conn.set_mark(fwmark)`. Once `not fwmark 0xca6d lookup 100` is active,
        // `connect()` performs its FIB lookup with `mark == 0`, matching `table 100` (`wt0`) and
        // permanently binding the outer UDP socket's local source IP to the tunnel IP (`10.x.x.x`),
        // which blackholes all post-handshake transport packets. Using the pre-marked unconnected
        // listener sockets (`udp4`/`udp6`, which have `SO_MARK = 0xca6d` set upfront) routes every
        // handshake and transport datagram cleanly out the physical gateway.
        let cfg = awgtun::device::DeviceConfig {
            n_threads: if multi_queue { 4 } else { 1 },
            use_connected_socket: false,
            use_multi_queue: multi_queue,
            uapi_fd,
        };
        match awgtun::device::DeviceHandle::new(iface, cfg) {
            Ok(handle) => Ok((client_sock, handle)),
            Err(e) => {
                // If Device::new failed before register_api_fd took ownership, close uapi_fd safely
                unsafe {
                    libc::close(uapi_fd);
                }
                anyhow::bail!("{}", e)
            }
        }
    }

    fn apply_uapi_set(stream: &mut UnixStream, payload: &str) -> Result<()> {
        stream
            .write_all(payload.as_bytes())
            .context("Failed to write UAPI configuration to embedded awgtun")?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut errno_code: Option<i32> = None;
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .context("Failed reading UAPI response from embedded awgtun")?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                if errno_code.is_some() {
                    break;
                }
                continue;
            }
            if let Some(val) = trimmed.strip_prefix("errno=") {
                errno_code = val.parse::<i32>().ok();
            }
        }

        match errno_code {
            Some(0) => Ok(()),
            Some(code) => anyhow::bail!(
                "Embedded awgtun engine rejected UAPI configuration (errno={})",
                code
            ),
            None => anyhow::bail!("Embedded awgtun engine closed UAPI socket without status"),
        }
    }

    fn configure_interface_network(iface: &str, profile: &WireGuardProfile) -> Result<()> {
        if let Some(addr_list) = profile.address.as_deref() {
            for raw_addr in addr_list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let family_flag = if raw_addr.contains(':') { "-6" } else { "-4" };
                let out = Command::new("ip")
                    .args([family_flag, "address", "replace", raw_addr, "dev", iface])
                    .output()
                    .with_context(|| format!("Failed to assign address {} to {}", raw_addr, iface))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    anyhow::bail!(
                        "Failed to assign address '{}' to '{}': {}",
                        raw_addr,
                        iface,
                        stderr
                    );
                }
            }
        }

        // Account for AmneziaWG S4 per-packet transport prefix padding when MTU is unspecified
        let default_mtu = 1420u32
            .saturating_sub(u32::from(profile.amnezia.s4.unwrap_or(0)))
            .max(1280);
        let mtu_str = profile.mtu.unwrap_or(default_mtu).to_string();
        let link_out = Command::new("ip")
            .args(["link", "set", "mtu", &mtu_str, "up", "dev", iface])
            .output()
            .with_context(|| format!("Failed to bring link '{}' up", iface))?;
        if !link_out.status.success() {
            let stderr = String::from_utf8_lossy(&link_out.stderr).trim().to_string();
            anyhow::bail!("Failed to bring interface '{}' up: {}", iface, stderr);
        }

        Ok(())
    }

    pub fn query_stats(&self) -> Result<TunnelStats> {
        let mut guard = self
            .uapi
            .lock()
            .map_err(|_| anyhow::anyhow!("Embedded UAPI mutex poisoned"))?;
        guard.write_all(b"get=1\n\n")?;
        guard.flush()?;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut reader = BufReader::new(&mut *guard);
        let mut line = String::new();
        let mut total_rx: u64 = 0;
        let mut total_tx: u64 = 0;
        let mut endpoint: Option<String> = None;
        let mut latest_handshake: Option<u64> = None;
        let mut saw_errno = false;

        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                if saw_errno {
                    break;
                }
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                match k {
                    "endpoint" if endpoint.is_none() && !v.is_empty() && v != "(none)" => {
                        endpoint = Some(v.to_string());
                    }
                    "rx_bytes" => {
                        if let Ok(rx) = v.parse::<u64>() {
                            total_rx = total_rx.saturating_add(rx);
                        }
                    }
                    "tx_bytes" => {
                        if let Ok(tx) = v.parse::<u64>() {
                            total_tx = total_tx.saturating_add(tx);
                        }
                    }
                    "last_handshake_time_sec" => {
                        if let Ok(sec) = v.parse::<u64>() {
                            // awgtun/boringtun emits elapsed seconds since last handshake when a session is active,
                            // whereas kernel/amneziawg-go emits Unix epoch timestamps. Handle both seamlessly.
                            let ts = if sec < 1_000_000_000 {
                                now_unix.saturating_sub(sec)
                            } else {
                                sec
                            };
                            latest_handshake = Some(
                                latest_handshake.map_or(ts, |prev| prev.max(ts)),
                            );
                        }
                    }
                    "errno" => {
                        saw_errno = true;
                    }
                    _ => {}
                }
            }
        }

        Ok((total_rx, total_tx, endpoint, latest_handshake))
    }

    pub fn stop(&mut self) {
        if let Some(handle) = self.handle.take() {
            drop(handle);
        }
        wait_for_iface_gone(&self.iface, Duration::from_millis(500));
    }
}

impl Drop for EmbeddedTunnel {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Active hybrid tunnel runtime managing either the embedded pure-Rust `awgtun` device
/// or a system `awg-quick` / `wg-quick` interface.
pub enum TunnelRuntime {
    Embedded(EmbeddedTunnel),
    System {
        iface: String,
        runtime_conf: String,
        is_awg: bool,
    },
}

impl TunnelRuntime {
    /// Bring up interface `iface` for `raw_conf` honoring `backend_pref` and `wg_fwmark`.
    pub fn start(
        iface: &str,
        raw_conf: &str,
        backend_pref: TunnelBackend,
        wg_fwmark: u32,
    ) -> Result<Self> {
        let parsed = parse_wireguard_conf_str(raw_conf, Path::new(&format!("{}.conf", iface)))
            .context("Failed to parse tunnel configuration")?;

        let report = validate_amnezia_profile(&parsed);
        if !report.is_valid() {
            anyhow::bail!(
                "Configuration validation failed: {}",
                report.errors.join(" ")
            );
        }
        for warning in &report.warnings {
            info!("AWG config notice: {}", warning);
        }

        let is_awg = parsed.is_amnezia();

        match backend_pref {
            TunnelBackend::Embedded => {
                let emb = EmbeddedTunnel::start(iface, &parsed, wg_fwmark)?;
                Ok(Self::Embedded(emb))
            }
            TunnelBackend::System => {
                Self::start_system(iface, raw_conf, is_awg)
            }
            TunnelBackend::Auto => {
                if !is_awg {
                    // Standard WireGuard: prefer kernel module via wg-quick if installed, else embedded Rust engine
                    if command_exists("wg-quick") && command_exists("wg") {
                        match Self::start_system(iface, raw_conf, false) {
                            Ok(rt) => return Ok(rt),
                            Err(e) => {
                                warn!(
                                    "wg-quick failed ({}), falling back to embedded Rust awgtun engine",
                                    e
                                );
                            }
                        }
                    }
                    let emb = EmbeddedTunnel::start(iface, &parsed, wg_fwmark)?;
                    Ok(Self::Embedded(emb))
                } else {
                    // AmneziaWG (1.0–3.1): if native amneziawg kernel module is loaded in kernel + awg-quick exists,
                    // prefer kernel space; otherwise use built-in pure-Rust awgtun (zero external deps, full v1.0–v3.1).
                    if is_amneziawg_kernel_module_loaded()
                        && command_exists("awg-quick")
                        && command_exists("awg")
                    {
                        match Self::start_system(iface, raw_conf, true) {
                            Ok(rt) => return Ok(rt),
                            Err(e) => {
                                warn!(
                                    "Kernel awg-quick failed ({}), falling back to embedded Rust awgtun engine",
                                    e
                                );
                            }
                        }
                    }

                    match EmbeddedTunnel::start(iface, &parsed, wg_fwmark) {
                        Ok(emb) => Ok(Self::Embedded(emb)),
                        Err(emb_err) => {
                            if command_exists("awg-quick") && command_exists("awg") {
                                warn!(
                                    "Embedded awgtun failed ({}), attempting system awg-quick fallback",
                                    emb_err
                                );
                                Self::start_system(iface, raw_conf, true)
                            } else {
                                Err(emb_err)
                            }
                        }
                    }
                }
            }
        }
    }

    fn start_system(iface: &str, raw_conf: &str, is_awg: bool) -> Result<Self> {
        let quick_bin = if is_awg { "awg-quick" } else { "wg-quick" };
        let ctl_bin = if is_awg { "awg" } else { "wg" };

        if !command_exists(quick_bin) || !command_exists(ctl_bin) {
            if is_awg {
                anyhow::bail!(
                    "System tools '{}' / '{}' not found in PATH. Switch Tunnel Backend to 'Auto' or 'Embedded' in Settings to connect using WireTable's built-in Rust AmneziaWG engine.",
                    quick_bin,
                    ctl_bin
                );
            } else {
                anyhow::bail!("System tools '{}' / '{}' not found in PATH", quick_bin, ctl_bin);
            }
        }

        let runtime_content = if is_awg {
            build_runtime_awg_conf(raw_conf, true)
        } else {
            build_runtime_wg_conf(raw_conf, true)
        };

        let runtime_conf = format!("/run/wiretable/{}.conf", iface);
        fs::create_dir_all("/run/wiretable")
            .context("Failed to create /run/wiretable runtime directory")?;
        fs::write(&runtime_conf, runtime_content)
            .with_context(|| format!("Failed to write runtime config to {}", runtime_conf))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&runtime_conf, fs::Permissions::from_mode(0o600));
        }

        let out = Command::new(quick_bin)
            .args(["up", &runtime_conf])
            .output()
            .with_context(|| format!("Failed to execute {}", quick_bin))?;

        if !out.status.success() {
            let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            warn!("{} up failed: {}", quick_bin, err_msg);
            let _ = fs::remove_file(&runtime_conf);
            cleanup_stale_interface(iface);
            anyhow::bail!(
                "Failed to bring up {} interface '{}': {}",
                if is_awg { "AmneziaWG" } else { "WireGuard" },
                iface,
                if err_msg.is_empty() {
                    "command exited with error"
                } else {
                    &err_msg
                }
            );
        }

        // Verify interface came up
        if !interface_exists(iface) {
            cleanup_stale_interface(iface);
            anyhow::bail!("Tunnel interface '{}' did not come up", iface);
        }

        Ok(Self::System {
            iface: iface.to_string(),
            runtime_conf,
            is_awg,
        })
    }

    pub fn driver_kind(&self) -> ActiveDriverKind {
        match self {
            Self::Embedded(_) => ActiveDriverKind::EmbeddedAwgtun,
            Self::System { is_awg: true, .. } => ActiveDriverKind::SystemAwgQuick,
            Self::System { is_awg: false, .. } => ActiveDriverKind::SystemWgQuick,
        }
    }

    pub fn query_stats(&self) -> Result<TunnelStats> {
        match self {
            Self::Embedded(emb) => emb.query_stats(),
            Self::System { iface, is_awg, .. } => {
                let bin = if *is_awg { "awg" } else { "wg" };
                query_cli_dump_stats(bin, iface)
            }
        }
    }

    pub fn stop(&mut self) {
        match self {
            Self::Embedded(emb) => {
                emb.stop();
            }
            Self::System {
                iface,
                runtime_conf,
                is_awg,
            } => {
                let quick_bin = if *is_awg { "awg-quick" } else { "wg-quick" };
                if Path::new(runtime_conf).exists() {
                    let _ = Command::new(quick_bin).args(["down", runtime_conf]).output();
                    let _ = fs::remove_file(&*runtime_conf);
                }
                cleanup_stale_interface(iface);
            }
        }
    }
}

/// Parse `<wg|awg> show <iface> dump` output into `(rx, tx, endpoint, last_handshake)`.
pub fn query_cli_dump_stats(ctl_bin: &str, iface: &str) -> Result<TunnelStats> {
    let output = Command::new(ctl_bin).args(["show", iface, "dump"]).output();
    if let Ok(out) = output {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut total_rx = 0u64;
            let mut total_tx = 0u64;
            let mut endpoint: Option<String> = None;
            let mut last_hs: Option<u64> = None;
            let mut saw_peer = false;

            for line in text.lines().skip(1) {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() >= 7 {
                    saw_peer = true;
                    if endpoint.is_none() && parts[2] != "(none)" && !parts[2].is_empty() {
                        endpoint = Some(parts[2].to_string());
                    }
                    if let Some(ts) = parts[4].parse::<u64>().ok().filter(|&ts| ts > 0) {
                        last_hs = Some(last_hs.map_or(ts, |prev| prev.max(ts)));
                    }
                    total_rx = total_rx.saturating_add(parts[5].parse().unwrap_or(0));
                    total_tx = total_tx.saturating_add(parts[6].parse().unwrap_or(0));
                }
            }
            if saw_peer {
                return Ok((total_rx, total_tx, endpoint, last_hs));
            }
        }
    }
    Ok((0, 0, None, None))
}

/// Remove any leftover runtime `.conf`, UAPI sockets, or kernel/TUN netdevice for `iface`.
pub fn cleanup_stale_interface(iface: &str) {
    let runtime_conf = format!("/run/wiretable/{}.conf", iface);
    if Path::new(&runtime_conf).exists() {
        if command_exists("awg-quick") {
            let _ = Command::new("awg-quick")
                .args(["down", &runtime_conf])
                .output();
        }
        if command_exists("wg-quick") {
            let _ = Command::new("wg-quick")
                .args(["down", &runtime_conf])
                .output();
        }
        let _ = fs::remove_file(&runtime_conf);
    }

    if interface_exists(iface) {
        let _ = Command::new("ip")
            .args(["link", "del", "dev", iface])
            .output();
    }

    for sock in [
        format!("/var/run/amneziawg/{}.sock", iface),
        format!("/var/run/wireguard/{}.sock", iface),
    ] {
        if Path::new(&sock).exists() {
            let _ = fs::remove_file(&sock);
        }
    }
}

pub fn command_exists(bin: &str) -> bool {
    let Ok(path_var) = std::env::var("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(bin);
        if full.is_file() {
            return true;
        }
    }
    false
}

pub fn is_amneziawg_kernel_module_loaded() -> bool {
    Path::new("/sys/module/amneziawg").exists()
}

fn interface_exists(iface: &str) -> bool {
    Path::new(&format!("/sys/class/net/{}", iface)).exists()
}

fn wait_for_iface_gone(iface: &str, timeout: Duration) {
    let start = std::time::Instant::now();
    while interface_exists(iface) && start.elapsed() < timeout {
        std::thread::sleep(Duration::from_millis(10));
    }
    if interface_exists(iface) {
        let _ = Command::new("ip")
            .args(["link", "del", "dev", iface])
            .output();
    }
}
