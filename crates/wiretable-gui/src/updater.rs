use crossbeam_channel::Sender;
use eframe::egui;
use serde::Deserialize;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use crate::types::GuiEvent;

pub const GITHUB_REPO: &str = "YeahUniversal/WireTable";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELEASES_API_URL: &str =
    "https://api.github.com/repos/YeahUniversal/WireTable/releases/latest";
pub const RELEASES_HTML_URL: &str = "https://github.com/YeahUniversal/WireTable/releases/latest";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallFormat {
    /// Running from a portable `.AppImage` (e.g. integrated via Gear Lever or standalone)
    AppImage {
        appimage_path: PathBuf,
        gear_lever_available: bool,
    },
    /// Installed system-wide via `.deb` (`dpkg -s wiretable`)
    DebPackage,
    /// Standalone binary or development build
    Standalone,
}

impl InstallFormat {
    pub fn detect() -> Self {
        if let Some(appimage_os) = std::env::var_os("APPIMAGE") {
            let path = PathBuf::from(appimage_os);
            if !path.as_os_str().is_empty() {
                return Self::AppImage {
                    appimage_path: path,
                    gear_lever_available: detect_gear_lever(),
                };
            }
        }

        let is_deb = Command::new("dpkg")
            .args(["-s", "wiretable"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if is_deb {
            return Self::DebPackage;
        }

        Self::Standalone
    }

    pub fn display_label(&self) -> &'static str {
        match self {
            Self::AppImage {
                gear_lever_available: true,
                ..
            } => "AppImage (Gear Lever Ready)",
            Self::AppImage {
                gear_lever_available: false,
                ..
            } => "AppImage (Portable)",
            Self::DebPackage => "Debian Package (.deb)",
            Self::Standalone => "Standalone Binary",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReleaseUpdateInfo {
    pub latest_version: String,
    pub html_url: String,
    pub appimage_url: Option<String>,
    pub deb_url: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub enum UpdateState {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available(ReleaseUpdateInfo),
    Updating(String),
    UpdatedReadyToRestart {
        new_version: String,
        restart_target: Option<PathBuf>,
    },
    Error(String),
}

#[derive(Deserialize)]
struct GithubReleaseResponse {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

pub fn detect_gear_lever() -> bool {
    let native = Command::new("sh")
        .args(["-c", "command -v gearlever >/dev/null 2>&1"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if native {
        return true;
    }
    Command::new("flatpak")
        .args(["info", "it.mijorus.gearlever"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn open_gear_lever() -> bool {
    if Command::new("sh")
        .args(["-c", "command -v gearlever >/dev/null 2>&1"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        return Command::new("gearlever")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok();
    }
    Command::new("flatpak")
        .args(["run", "it.mijorus.gearlever"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

pub fn open_url_in_browser(url: &str) {
    let _ = Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// Parses a semantic version like `"v1.2.3"` or `"1.2.3-rc1"` into `(major, minor, patch)`.
pub fn parse_semver(ver: &str) -> Option<(u64, u64, u64)> {
    let cleaned = ver.trim().trim_start_matches(['v', 'V']);
    let core = cleaned.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` when `latest` is strictly newer than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

fn fetch_url_text(url: &str) -> Result<String, String> {
    // 1. Prefer curl
    if let Ok(out) = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "10",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: WireTable-Updater",
            url,
        ])
        .output()
    {
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let code = out.status.code().unwrap_or(-1);
        if code == 22 {
            // HTTP 404 (e.g. before first GitHub release is published) or HTTP error
            return Err("No published release found on GitHub yet".to_string());
        }
    }

    // 2. Fallback to wget
    if let Ok(out) = Command::new("wget")
        .args([
            "-qO-",
            "--timeout=10",
            "--header=Accept: application/vnd.github+json",
            "--header=User-Agent: WireTable-Updater",
            url,
        ])
        .output()
    {
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
    }

    Err("Could not reach GitHub Releases API".to_string())
}

fn download_file(url: &str, dest: &Path) -> Result<(), String> {
    let dest_str = dest.to_string_lossy().to_string();

    if let Ok(status) = Command::new("curl")
        .args([
            "-fL",
            "--retry",
            "2",
            "--connect-timeout",
            "15",
            "-H",
            "User-Agent: WireTable-Updater",
            "-o",
            &dest_str,
            url,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        if status.success() && dest.exists() {
            return Ok(());
        }
    }

    if let Ok(status) = Command::new("wget")
        .args([
            "-q",
            "--timeout=20",
            "--header=User-Agent: WireTable-Updater",
            "-O",
            &dest_str,
            url,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        if status.success() && dest.exists() {
            return Ok(());
        }
    }

    let _ = fs::remove_file(dest);
    Err("Failed to download update asset from GitHub Releases".to_string())
}

pub fn parse_github_release_json(json_str: &str) -> Result<Option<ReleaseUpdateInfo>, String> {
    let rel: GithubReleaseResponse = serde_json::from_str(json_str)
        .map_err(|e| format!("Invalid GitHub release metadata: {}", e))?;

    if rel.draft {
        return Ok(None);
    }

    let latest_clean = rel.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    if !is_newer_version(CURRENT_VERSION, &latest_clean) {
        return Ok(None);
    }

    let mut appimage_url = None;
    let mut deb_url = None;

    for asset in rel.assets {
        let lower = asset.name.to_ascii_lowercase();
        if lower.ends_with(".appimage") && !lower.ends_with(".zsync") {
            appimage_url = Some(asset.browser_download_url);
        } else if lower.ends_with(".deb") {
            deb_url = Some(asset.browser_download_url);
        }
    }

    Ok(Some(ReleaseUpdateInfo {
        latest_version: latest_clean,
        html_url: rel.html_url,
        appimage_url,
        deb_url,
    }))
}

/// Checks GitHub Releases in a background thread (`silent_on_startup` avoids error noise when offline or pre-release).
pub fn check_for_updates_async(
    event_tx: Sender<GuiEvent>,
    ctx: egui::Context,
    silent_on_startup: bool,
    initial_delay: Duration,
) {
    thread::spawn(move || {
        if !initial_delay.is_zero() {
            thread::sleep(initial_delay);
        }

        match fetch_url_text(RELEASES_API_URL) {
            Ok(body) => match parse_github_release_json(&body) {
                Ok(Some(info)) => {
                    let ver = info.latest_version.clone();
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Available(
                        info,
                    )));
                    if !silent_on_startup {
                        let _ = event_tx.send(GuiEvent::Notification(
                            format!("Update v{} is available!", ver),
                            false,
                        ));
                    }
                }
                Ok(None) => {
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::UpToDate));
                    if !silent_on_startup {
                        let _ = event_tx.send(GuiEvent::Notification(
                            format!("WireTable v{} is up to date", CURRENT_VERSION),
                            false,
                        ));
                    }
                }
                Err(err) => {
                    if silent_on_startup {
                        let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Idle));
                    } else {
                        let _ =
                            event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Error(err)));
                    }
                }
            },
            Err(err) => {
                if silent_on_startup {
                    // Silently treat unpublished repo / offline startup cleanly without alarming user
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::UpToDate));
                } else if err.contains("No published release") {
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::UpToDate));
                    let _ = event_tx.send(GuiEvent::Notification(
                        format!("Running latest version (v{})", CURRENT_VERSION),
                        false,
                    ));
                } else {
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Error(
                        err.clone(),
                    )));
                    let _ = event_tx.send(GuiEvent::Notification(err, true));
                }
            }
        }
        ctx.request_repaint();
    });
}

/// Executes a 1-click self-update for either `.AppImage` (in-place atomic replacement compatible with Gear Lever)
/// or `.deb` (privileged `apt-get install` via `pkexec`).
pub fn perform_one_click_update(
    info: ReleaseUpdateInfo,
    install_format: InstallFormat,
    event_tx: Sender<GuiEvent>,
    ctx: egui::Context,
) {
    thread::spawn(move || {
        match install_format {
            InstallFormat::AppImage { appimage_path, .. } => {
                let Some(url) = info.appimage_url.clone() else {
                    open_url_in_browser(&info.html_url);
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Available(
                        info,
                    )));
                    ctx.request_repaint();
                    return;
                };

                let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Updating(
                    format!("Downloading WireTable v{} AppImage...", info.latest_version),
                )));
                ctx.request_repaint();

                let parent = appimage_path
                    .parent()
                    .unwrap_or_else(|| Path::new("/tmp"));
                let staging_path = parent.join(format!(
                    ".wiretable-update-{}-{}.AppImage.part",
                    info.latest_version,
                    std::process::id()
                ));

                if let Err(e) = download_file(&url, &staging_path) {
                    let _ = fs::remove_file(&staging_path);
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Error(
                        e.clone(),
                    )));
                    let _ = event_tx.send(GuiEvent::Notification(e, true));
                    ctx.request_repaint();
                    return;
                }

                // Verify ELF header before replacing user's AppImage
                let valid_elf = fs::read(&staging_path)
                    .map(|bytes| bytes.len() > 1024 && bytes.starts_with(b"\x7fELF"))
                    .unwrap_or(false);
                if !valid_elf {
                    let _ = fs::remove_file(&staging_path);
                    let msg = "Downloaded AppImage failed integrity check".to_string();
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Error(
                        msg.clone(),
                    )));
                    let _ = event_tx.send(GuiEvent::Notification(msg, true));
                    ctx.request_repaint();
                    return;
                }

                let _ = fs::set_permissions(&staging_path, fs::Permissions::from_mode(0o755));

                if let Err(e) = fs::rename(&staging_path, &appimage_path) {
                    let _ = fs::remove_file(&staging_path);
                    let msg = format!("Failed to replace AppImage at {:?}: {}", appimage_path, e);
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Error(
                        msg.clone(),
                    )));
                    let _ = event_tx.send(GuiEvent::Notification(msg, true));
                    ctx.request_repaint();
                    return;
                }

                let _ = event_tx.send(GuiEvent::UpdateCheckFinished(
                    UpdateState::UpdatedReadyToRestart {
                        new_version: info.latest_version.clone(),
                        restart_target: Some(appimage_path),
                    },
                ));
                let _ = event_tx.send(GuiEvent::Notification(
                    format!(
                        "Updated to v{}! Click 'Restart App' to launch the new version.",
                        info.latest_version
                    ),
                    false,
                ));
                ctx.request_repaint();
            }

            InstallFormat::DebPackage => {
                let Some(url) = info.deb_url.clone() else {
                    open_url_in_browser(&info.html_url);
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Available(
                        info,
                    )));
                    ctx.request_repaint();
                    return;
                };

                let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Updating(
                    format!("Downloading wiretable_{}_amd64.deb...", info.latest_version),
                )));
                ctx.request_repaint();

                let deb_path = PathBuf::from(format!(
                    "/tmp/wiretable-update-{}-{}.deb",
                    info.latest_version,
                    std::process::id()
                ));

                if let Err(e) = download_file(&url, &deb_path) {
                    let _ = fs::remove_file(&deb_path);
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Error(
                        e.clone(),
                    )));
                    let _ = event_tx.send(GuiEvent::Notification(e, true));
                    ctx.request_repaint();
                    return;
                }

                let valid_deb = fs::read(&deb_path)
                    .map(|bytes| bytes.len() > 512 && bytes.starts_with(b"!<arch>\n"))
                    .unwrap_or(false);
                if !valid_deb {
                    let _ = fs::remove_file(&deb_path);
                    let msg = "Downloaded .deb package failed integrity check".to_string();
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Error(
                        msg.clone(),
                    )));
                    let _ = event_tx.send(GuiEvent::Notification(msg, true));
                    ctx.request_repaint();
                    return;
                }

                let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Updating(
                    "Installing .deb package (waiting for authentication)...".to_string(),
                )));
                ctx.request_repaint();

                let deb_str = deb_path.to_string_lossy().to_string();
                let script = format!(
                    "apt-get install -y '{}' || dpkg -i '{}'",
                    deb_str.replace('\'', "'\\''"),
                    deb_str.replace('\'', "'\\''")
                );

                let ok = Command::new("pkexec")
                    .arg("--disable-internal-agent")
                    .args(["sh", "-c", &script])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);

                let _ = fs::remove_file(&deb_path);

                if ok {
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(
                        UpdateState::UpdatedReadyToRestart {
                            new_version: info.latest_version.clone(),
                            restart_target: Some(PathBuf::from("/usr/bin/wiretable-gui")),
                        },
                    ));
                    let _ = event_tx.send(GuiEvent::Notification(
                        format!(
                            "Installed WireTable v{}! Click 'Restart App' to reload.",
                            info.latest_version
                        ),
                        false,
                    ));
                } else {
                    let msg = "Package installation cancelled or failed".to_string();
                    let _ = event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Available(
                        info,
                    )));
                    let _ = event_tx.send(GuiEvent::Notification(msg, true));
                }
                ctx.request_repaint();
            }

            InstallFormat::Standalone => {
                open_url_in_browser(&info.html_url);
                let _ =
                    event_tx.send(GuiEvent::UpdateCheckFinished(UpdateState::Available(info)));
                ctx.request_repaint();
            }
        }
    });
}

pub fn restart_application(target: Option<&Path>) {
    let exe = target
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("APPIMAGE").map(PathBuf::from))
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("wiretable-gui"));

    if Command::new(&exe)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
    {
        std::process::exit(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_semver_and_comparison() {
        assert_eq!(parse_semver("1.0.0"), Some((1, 0, 0)));
        assert_eq!(parse_semver("v1.2.4"), Some((1, 2, 4)));
        assert_eq!(parse_semver("V2.0.1-beta.1"), Some((2, 0, 1)));
        assert!(is_newer_version("1.0.0", "1.0.1"));
        assert!(is_newer_version("1.0.0", "v1.1.0"));
        assert!(is_newer_version("1.0.0", "2.0.0"));
        assert!(!is_newer_version("1.0.0", "1.0.0"));
        assert!(!is_newer_version("1.2.0", "1.1.9"));
    }

    #[test]
    fn test_parse_github_release_json() {
        let sample = r#"{
            "tag_name": "v99.1.0",
            "html_url": "https://github.com/YeahUniversal/WireTable/releases/tag/v99.1.0",
            "published_at": "2026-11-26T12:00:00Z",
            "draft": false,
            "assets": [
                {
                    "name": "WireTable-99.1.0-x86_64.AppImage",
                    "browser_download_url": "https://github.com/YeahUniversal/WireTable/releases/download/v99.1.0/WireTable-99.1.0-x86_64.AppImage"
                },
                {
                    "name": "WireTable-99.1.0-x86_64.AppImage.zsync",
                    "browser_download_url": "https://github.com/YeahUniversal/WireTable/releases/download/v99.1.0/WireTable-99.1.0-x86_64.AppImage.zsync"
                },
                {
                    "name": "wiretable_99.1.0_amd64.deb",
                    "browser_download_url": "https://github.com/YeahUniversal/WireTable/releases/download/v99.1.0/wiretable_99.1.0_amd64.deb"
                }
            ]
        }"#;

        let parsed = parse_github_release_json(sample).unwrap().unwrap();
        assert_eq!(parsed.latest_version, "99.1.0");
        assert_eq!(
            parsed.appimage_url.as_deref(),
            Some("https://github.com/YeahUniversal/WireTable/releases/download/v99.1.0/WireTable-99.1.0-x86_64.AppImage")
        );
        assert_eq!(
            parsed.deb_url.as_deref(),
            Some("https://github.com/YeahUniversal/WireTable/releases/download/v99.1.0/wiretable_99.1.0_amd64.deb")
        );
    }
}
