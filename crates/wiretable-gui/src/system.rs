use crossbeam_channel::Sender;
use eframe::egui;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;

use crate::types::{GuiCommand, GuiEvent};

fn is_ephemeral_fuse_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.starts_with("/tmp/.mount_") || std::env::var_os("APPIMAGE").is_some()
}

/// Returns `(bundled_wiretabled, optional_bundled_wiretable_cli)` when running inside an AppImage mount.
pub fn bundled_appimage_binaries() -> Option<(PathBuf, Option<PathBuf>)> {
    let exe = std::env::current_exe().ok()?;
    if !is_ephemeral_fuse_path(&exe) {
        return None;
    }
    let parent = exe.parent()?;
    let daemon = parent.join("wiretabled");
    if !daemon.exists() {
        return None;
    }
    let cli = parent.join("wiretable");
    Some((daemon, cli.exists().then_some(cli)))
}

fn files_identical(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) else {
        return false;
    };
    if ma.len() != mb.len() {
        return false;
    }
    match (fs::read(a), fs::read(b)) {
        (Ok(ba), Ok(bb)) => ba == bb,
        _ => false,
    }
}

/// Copies bundled AppImage binaries out of the user-only FUSE mount (`/tmp/.mount_*`) into a
/// world-readable temporary staging directory in `/tmp` so `pkexec` (root) can install them to `/usr/local/bin`.
fn stage_appimage_binaries() -> Option<(PathBuf, PathBuf, Option<PathBuf>)> {
    let (bundled_daemon, bundled_cli) = bundled_appimage_binaries()?;
    let sys_daemon = PathBuf::from("/usr/local/bin/wiretabled");
    let sys_cli = PathBuf::from("/usr/local/bin/wiretable");

    let daemon_matches = files_identical(&bundled_daemon, &sys_daemon);
    let cli_matches = bundled_cli
        .as_ref()
        .map(|c| files_identical(c, &sys_cli))
        .unwrap_or(true);

    if daemon_matches && cli_matches {
        return None;
    }

    let stage_dir = PathBuf::from(format!("/tmp/wiretable-stage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir).ok()?;
    let _ = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o755));

    let staged_daemon = stage_dir.join("wiretabled");
    fs::copy(&bundled_daemon, &staged_daemon).ok()?;
    let _ = fs::set_permissions(&staged_daemon, fs::Permissions::from_mode(0o755));

    let staged_cli = if let Some(cli) = bundled_cli {
        let dst = stage_dir.join("wiretable");
        if fs::copy(&cli, &dst).is_ok() {
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
            Some(dst)
        } else {
            None
        }
    } else {
        None
    };

    Some((stage_dir, staged_daemon, staged_cli))
}

fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

pub fn find_daemon_binary() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if !is_ephemeral_fuse_path(&exe) {
            if let Some(parent) = exe.parent() {
                let sibling = parent.join("wiretabled");
                if sibling.exists() {
                    return sibling;
                }
            }
        }
    }
    let dev = PathBuf::from("./target/debug/wiretabled");
    if dev.exists() {
        if let Ok(canonical) = dev.canonicalize() {
            return canonical;
        }
        return dev;
    }
    let release = PathBuf::from("./target/release/wiretabled");
    if release.exists() {
        if let Ok(canonical) = release.canonicalize() {
            return canonical;
        }
        return release;
    }
    let usr_local = PathBuf::from("/usr/local/bin/wiretabled");
    if usr_local.exists() {
        return usr_local;
    }
    let usr_bin = PathBuf::from("/usr/bin/wiretabled");
    if usr_bin.exists() {
        return usr_bin;
    }
    PathBuf::from("wiretabled")
}

pub fn launch_daemon(cmd_tx: UnboundedSender<GuiCommand>) {
    thread::spawn(move || {
        let staged = stage_appimage_binaries();

        // Check if systemd service is already installed
        let is_service = std::process::Command::new("systemctl")
            .args(["cat", "wiretabled"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        if let Some((stage_dir, staged_daemon, staged_cli)) = staged {
            // Install/update persistent binaries from AppImage to /usr/local/bin and launch in one Polkit prompt
            let mut script = format!(
                "install -Dm755 {} /usr/local/bin/wiretabled",
                shell_quote(&staged_daemon)
            );
            if let Some(cli) = &staged_cli {
                script.push_str(&format!(
                    " && install -Dm755 {} /usr/local/bin/wiretable",
                    shell_quote(cli)
                ));
            }
            if is_service {
                script.push_str(" && systemctl restart wiretabled");
            } else {
                script.push_str(" && nohup /usr/local/bin/wiretabled >/dev/null 2>&1 &");
            }

            let _ = std::process::Command::new("pkexec")
                .arg("--disable-internal-agent")
                .args(["sh", "-c", &script])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();

            let _ = fs::remove_dir_all(&stage_dir);
        } else if is_service {
            let started = std::process::Command::new("systemctl")
                .args(["start", "wiretabled"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

            if !started {
                let _ = std::process::Command::new("pkexec")
                    .arg("--disable-internal-agent")
                    .args(["systemctl", "start", "wiretabled"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        } else {
            let daemon_bin = find_daemon_binary();
            // Launch via pkexec with --disable-internal-agent and null stdio.
            // This prevents pkexec's terminal agent from conflicting with GNOME Shell's
            // desktop PAM conversation agent (which caused the password dialog to close instantly).
            let _ = std::process::Command::new("pkexec")
                .arg("--disable-internal-agent")
                .arg(&daemon_bin)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        }

        // Quietly poll for socket connection over the next 15 seconds without spamming toasts
        for _ in 0..15 {
            thread::sleep(Duration::from_millis(1000));
            let _ = cmd_tx.send(GuiCommand::SilentRefresh);
        }
    });
}

/// Syncs a newer bundled `wiretabled` binary (e.g. after Gear Lever updates the AppImage) and restarts the daemon.
pub fn sync_daemon_binary_async(
    event_tx: Sender<GuiEvent>,
    ctx: egui::Context,
    cmd_tx: UnboundedSender<GuiCommand>,
) {
    thread::spawn(move || {
        let is_service = std::process::Command::new("systemctl")
            .args(["cat", "wiretabled"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        let ok = if let Some((stage_dir, staged_daemon, staged_cli)) = stage_appimage_binaries() {
            let mut script = format!(
                "install -Dm755 {} /usr/local/bin/wiretabled",
                shell_quote(&staged_daemon)
            );
            if let Some(cli) = &staged_cli {
                script.push_str(&format!(
                    " && install -Dm755 {} /usr/local/bin/wiretable",
                    shell_quote(cli)
                ));
            }
            if is_service {
                script.push_str(" && systemctl restart wiretabled");
            } else {
                script.push_str(
                    " && (pkill -x wiretabled || true) && sleep 0.3 && nohup /usr/local/bin/wiretabled >/dev/null 2>&1 &",
                );
            }

            let res = std::process::Command::new("pkexec")
                .arg("--disable-internal-agent")
                .args(["sh", "-c", &script])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let _ = fs::remove_dir_all(&stage_dir);
            res
        } else {
            let daemon_bin = find_daemon_binary();
            let script = if is_service {
                "systemctl restart wiretabled".to_string()
            } else {
                format!(
                    "(pkill -x wiretabled || true) && sleep 0.3 && nohup {} >/dev/null 2>&1 &",
                    shell_quote(&daemon_bin)
                )
            };
            std::process::Command::new("pkexec")
                .arg("--disable-internal-agent")
                .args(["sh", "-c", &script])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };

        if ok {
            let _ = event_tx.send(GuiEvent::Notification(
                format!(
                    "Daemon updated and restarted (v{})",
                    env!("CARGO_PKG_VERSION")
                ),
                false,
            ));
            let _ = cmd_tx.send(GuiCommand::SilentRefresh);
        } else {
            let _ = event_tx.send(GuiEvent::Notification(
                "Daemon sync cancelled or failed".to_string(),
                true,
            ));
        }
        ctx.request_repaint();
    });
}

pub fn check_systemd_service() -> String {
    let output_active = std::process::Command::new("systemctl")
        .args(["is-active", "wiretabled"])
        .output();
    let is_active = output_active
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false);

    let output_enabled = std::process::Command::new("systemctl")
        .args(["is-enabled", "wiretabled"])
        .output();
    let is_enabled = output_enabled
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "enabled")
        .unwrap_or(false);

    if is_active && is_enabled {
        "Active & Enabled (Runs on Boot)".to_string()
    } else if is_active {
        "Active (Manual)".to_string()
    } else if is_enabled {
        "Enabled (Inactive)".to_string()
    } else {
        "Disabled / Not Installed".to_string()
    }
}

/// Non-blocking systemd status check so the GUI thread never stalls on subprocesses.
pub fn check_systemd_service_async(event_tx: Sender<GuiEvent>, ctx: egui::Context) {
    thread::spawn(move || {
        let status = check_systemd_service();
        let _ = event_tx.send(GuiEvent::ServiceStatus(status));
        ctx.request_repaint();
    });
}

/// Non-blocking desktop application rescan.
pub fn rescan_desktop_apps_async(event_tx: Sender<GuiEvent>, ctx: egui::Context) {
    thread::spawn(move || {
        let apps = wiretable_core::desktop::scan_desktop_apps();
        let _ = event_tx.send(GuiEvent::DesktopAppsScanned(apps));
        ctx.request_repaint();
    });
}

pub fn install_systemd_service(event_tx: Sender<GuiEvent>, ctx: egui::Context) {
    thread::spawn(move || {
        let staged = stage_appimage_binaries();
        let target_bin = if staged.is_some() || bundled_appimage_binaries().is_some() {
            PathBuf::from("/usr/local/bin/wiretabled")
        } else {
            find_daemon_binary()
        };

        let bin_path_str = target_bin.to_string_lossy().to_string();
        let service_content = format!(
            "[Unit]\nDescription=WireTable Root Daemon\nAfter=network.target network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=\"{}\"\nRestart=on-failure\nRestartSec=3s\n\n[Install]\nWantedBy=multi-user.target\n",
            bin_path_str
        );

        let mut script = String::new();
        if let Some((_, ref staged_daemon, ref staged_cli)) = staged {
            script.push_str(&format!(
                "install -Dm755 {} /usr/local/bin/wiretabled && ",
                shell_quote(staged_daemon)
            ));
            if let Some(cli) = staged_cli {
                script.push_str(&format!(
                    "install -Dm755 {} /usr/local/bin/wiretable && ",
                    shell_quote(cli)
                ));
            }
        }
        script.push_str(&format!(
            "printf '%s' '{}' > /etc/systemd/system/wiretabled.service && systemctl daemon-reload && systemctl enable --now wiretabled",
            service_content
        ));

        let ok = std::process::Command::new("pkexec")
            .arg("--disable-internal-agent")
            .args(["sh", "-c", &script])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        if let Some((stage_dir, _, _)) = staged {
            let _ = fs::remove_dir_all(&stage_dir);
        }

        let status = check_systemd_service();
        let _ = event_tx.send(GuiEvent::ServiceStatus(status));
        if ok {
            let _ = event_tx.send(GuiEvent::Notification(
                "wiretabled systemd service installed & enabled".to_string(),
                false,
            ));
        } else {
            let _ = event_tx.send(GuiEvent::Notification(
                "Service installation cancelled or failed".to_string(),
                true,
            ));
        }
        ctx.request_repaint();
    });
}

pub fn disable_systemd_service(event_tx: Sender<GuiEvent>, ctx: egui::Context) {
    thread::spawn(move || {
        let ok = std::process::Command::new("pkexec")
            .arg("--disable-internal-agent")
            .args([
                "sh",
                "-c",
                "systemctl disable --now wiretabled && rm -f /etc/systemd/system/wiretabled.service && systemctl daemon-reload",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        let status = check_systemd_service();
        let _ = event_tx.send(GuiEvent::ServiceStatus(status));
        if ok {
            let _ = event_tx.send(GuiEvent::Notification(
                "wiretabled systemd service disabled".to_string(),
                false,
            ));
        } else {
            let _ = event_tx.send(GuiEvent::Notification(
                "Service disable cancelled or failed".to_string(),
                true,
            ));
        }
        ctx.request_repaint();
    });
}

pub fn format_handshake_time(last_handshake: Option<u64>) -> String {
    if let Some(ts) = last_handshake {
        if ts > 0 {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let diff = now.saturating_sub(ts);
            if diff < 5 {
                return "Just now".to_string();
            } else if diff < 60 {
                return format!("{}s ago", diff);
            } else if diff < 3600 {
                let mins = diff / 60;
                let secs = diff % 60;
                return format!("{}m {}s ago", mins, secs);
            } else if diff < 86400 {
                let hours = diff / 3600;
                let mins = (diff % 3600) / 60;
                return format!("{}h {}m ago", hours, mins);
            } else {
                return format!("{} days ago", diff / 86400);
            }
        }
    }
    "—".to_string()
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;

    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

pub fn format_rate(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    if bytes_per_sec >= GB {
        format!("{:.2} GB/s", bytes_per_sec / GB)
    } else if bytes_per_sec >= MB {
        format!("{:.2} MB/s", bytes_per_sec / MB)
    } else if bytes_per_sec >= KB {
        format!("{:.1} KB/s", bytes_per_sec / KB)
    } else {
        format!("{:.0} B/s", bytes_per_sec.max(0.0))
    }
}

pub fn format_duration(dur: Duration) -> String {
    let secs = dur.as_secs();
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;
    if hours > 0 {
        format!("{}h {:02}m {:02}s", hours, mins, s)
    } else if mins > 0 {
        format!("{}m {:02}s", mins, s)
    } else {
        format!("{}s", s)
    }
}

/// Validates IPv4/IPv6 address or CIDR notation (e.g. `192.168.1.0/24`, `1.1.1.1`, `fd00::/8`).
pub fn is_valid_ip_or_cidr(input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
        let Ok(prefix) = prefix_str.parse::<u8>() else {
            return false;
        };
        if let Ok(ip) = addr_str.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(_) => prefix <= 32,
                std::net::IpAddr::V6(_) => prefix <= 128,
            }
        } else {
            false
        }
    } else {
        trimmed.parse::<std::net::IpAddr>().is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1024 * 1024 * 5), "5.00 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024 * 2), "2.00 GB");
    }

    #[test]
    fn test_is_valid_ip_or_cidr() {
        assert!(is_valid_ip_or_cidr("192.168.1.0/24"));
        assert!(is_valid_ip_or_cidr("1.1.1.1/32"));
        assert!(is_valid_ip_or_cidr("10.0.0.1"));
        assert!(is_valid_ip_or_cidr("fd00::/8"));
        assert!(is_valid_ip_or_cidr("2001:db8::1/128"));
        assert!(!is_valid_ip_or_cidr(""));
        assert!(!is_valid_ip_or_cidr("999.1.1.1/24"));
        assert!(!is_valid_ip_or_cidr("192.168.1.0/33"));
        assert!(!is_valid_ip_or_cidr("not-an-ip"));
    }
}
