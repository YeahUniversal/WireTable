use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopApp {
    pub id: String,
    pub name: String,
    pub exec: String,
    pub icon: Option<String>,
    pub comment: Option<String>,
    pub desktop_file_path: PathBuf,
}

/// Standard paths where Linux desktop entries reside
pub fn standard_desktop_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/usr/local/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
    ];

    if let Some(home) = dirs::home_dir() {
        dirs.push(home.join(".local/share/applications"));
        dirs.push(home.join(".local/share/flatpak/exports/share/applications"));
    }

    dirs
}

/// Scan system directories and return all valid desktop applications
pub fn scan_desktop_apps() -> Vec<DesktopApp> {
    let mut apps = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();

    for dir in standard_desktop_dirs() {
        if !dir.exists() {
            continue;
        }

        for entry in WalkDir::new(&dir).max_depth(2).into_iter().filter_map(|e| e.ok()) {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("desktop") {
                if let Some(app) = parse_desktop_file(path) {
                    if !seen_ids.contains(&app.id) {
                        seen_ids.insert(app.id.clone());
                        apps.push(app);
                    }
                }
            }
        }
    }

    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps
}

/// Parse a single `.desktop` file
pub fn parse_desktop_file(path: &Path) -> Option<DesktopApp> {
    let content = fs::read_to_string(path).ok()?;
    let mut name = None;
    let mut exec = None;
    let mut icon = None;
    let mut comment = None;
    let mut no_display = false;
    let mut is_desktop_entry = false;

    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            is_desktop_entry = line == "[Desktop Entry]";
            continue;
        }

        if !is_desktop_entry || line.starts_with('#') {
            continue;
        }

        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let value = v.trim();

            match key {
                "Name" if name.is_none() => name = Some(value.to_string()),
                "Exec" if exec.is_none() => {
                    // Strip desktop spec field codes (%f, %F, %u, %U, etc.)
                    let cleaned = sanitize_exec(value);
                    exec = Some(cleaned);
                }
                "Icon" if icon.is_none() => icon = Some(value.to_string()),
                "Comment" if comment.is_none() => comment = Some(value.to_string()),
                "NoDisplay" if value.eq_ignore_ascii_case("true") => no_display = true,
                _ => {}
            }
        }
    }

    if no_display {
        return None;
    }

    let file_stem = path.file_stem()?.to_string_lossy().to_string();

    Some(DesktopApp {
        id: file_stem,
        name: name.unwrap_or_else(|| path.file_stem().unwrap().to_string_lossy().to_string()),
        exec: exec?,
        icon,
        comment,
        desktop_file_path: path.to_path_buf(),
    })
}

/// Strip field codes from desktop Exec keys
fn sanitize_exec(raw: &str) -> String {
    let parts: Vec<&str> = raw
        .split_whitespace()
        .filter(|part| !part.starts_with('%'))
        .collect();
    parts.join(" ")
}
