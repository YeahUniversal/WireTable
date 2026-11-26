use crate::cgroup::{assign_pid_to_cgroup, evacuate_cgroup, list_cgroup_pids, remove_pid_from_cgroup};
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{debug, info};

/// Normalize an app or process identifier for fuzzy matching (lowercase, strip spaces/hyphens/underscores)
fn normalize_app_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Read the parent PID (PPID) of a process from `/proc/<pid>/stat`
fn read_ppid(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    // Format: "pid (comm with spaces/parens) state ppid ..."
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    let mut parts = after.split_whitespace();
    let _state = parts.next()?;
    parts.next()?.parse::<u32>().ok()
}

pub struct FolderMatcher {
    watched_directories: Vec<PathBuf>,
}

impl FolderMatcher {
    pub fn new(directories: &[PathBuf]) -> Self {
        let canonical_dirs: Vec<PathBuf> = directories
            .iter()
            .filter_map(|d| fs::canonicalize(d).ok())
            .collect();

        Self {
            watched_directories: canonical_dirs,
        }
    }

    /// Check if an executable path starts with any of our watched folders
    pub fn matches_path(&self, exe_path: &Path) -> bool {
        if let Ok(canonical) = fs::canonicalize(exe_path) {
            for dir in &self.watched_directories {
                if canonical.starts_with(dir) {
                    return true;
                }
            }
        }
        false
    }

    /// Check if a PID executable lives inside any watched folder,
    /// OR if its current working directory (cwd) is inside any watched folder
    pub fn matches_pid(&self, pid: u32) -> bool {
        // 1. Check executable file location (e.g. games, portable binaries, app dirs)
        let exe_link = format!("/proc/{}/exe", pid);
        if let Ok(real_path) = fs::read_link(&exe_link) {
            if self.matches_path(&real_path) {
                return true;
            }
        }

        // 2. Check current working directory (e.g. shell terminals or commands operating in the folder)
        let cwd_link = format!("/proc/{}/cwd", pid);
        if let Ok(real_cwd) = fs::read_link(&cwd_link) {
            if self.matches_path(&real_cwd) {
                return true;
            }
        }

        false
    }
}

pub struct AppMatcher {
    apps: Vec<(String, String)>,
}

impl AppMatcher {
    pub fn new(apps: &[String]) -> Self {
        Self {
            apps: apps
                .iter()
                .map(|a| {
                    let lower = a.trim().to_lowercase();
                    let norm = normalize_app_token(&lower);
                    (lower, norm)
                })
                .filter(|(l, _)| !l.is_empty())
                .collect(),
        }
    }

    fn matches_str(&self, haystack: &str) -> bool {
        let lower = haystack.to_lowercase();
        let norm = normalize_app_token(&lower);
        for (app_lower, app_norm) in &self.apps {
            if lower.contains(app_lower) {
                return true;
            }
            if app_norm.len() >= 3 && norm.contains(app_norm) {
                return true;
            }
        }
        false
    }

    /// Check if a PID corresponds to any configured target application
    pub fn matches_pid(&self, pid: u32) -> bool {
        if self.apps.is_empty() {
            return false;
        }

        // 1. Check comm (process name, e.g. "waterfox-bin", "limusic")
        if let Ok(comm) = fs::read_to_string(format!("/proc/{}/comm", pid)) {
            let comm_trimmed = comm.trim();
            if !comm_trimmed.is_empty() && self.matches_str(comm_trimmed) {
                return true;
            }
        }

        // 2. Check exe symlink target (e.g. "/app/opt/waterfox/waterfox-bin")
        if let Ok(real_exe) = fs::read_link(format!("/proc/{}/exe", pid)) {
            if self.matches_str(&real_exe.to_string_lossy()) {
                return true;
            }
        }

        // 3. Check cmdline (e.g. flatpak command line, Electron app.asar path, or launcher args)
        if let Ok(cmdline_bytes) = fs::read(format!("/proc/{}/cmdline", pid)) {
            let cmdline = String::from_utf8_lossy(&cmdline_bytes);
            if self.matches_str(&cmdline) {
                return true;
            }
        }

        // 4. Check cgroup (detects Flatpak scopes like "app-flatpak-net.waterfox.waterfox-*.scope")
        if let Ok(cgroup_str) = fs::read_to_string(format!("/proc/{}/cgroup", pid)) {
            if self.matches_str(&cgroup_str) {
                return true;
            }
        }

        false
    }
}

/// Scan running processes in /proc and synchronize the target cgroup:
/// - Assign matching processes (and all their descendant child processes) to `target_cgroup`
/// - Evacuate any processes currently in `target_cgroup` that no longer match the rules
pub fn scan_and_assign_processes(
    apps: &[String],
    folders: &[PathBuf],
    target_cgroup: &Path,
) -> Result<usize> {
    if apps.is_empty() && folders.is_empty() {
        let _ = evacuate_cgroup(target_cgroup);
        return Ok(0);
    }

    let folder_matcher = FolderMatcher::new(folders);
    let app_matcher = AppMatcher::new(apps);

    let mut all_pids = Vec::new();
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();

    let proc_entries = fs::read_dir("/proc")?;
    for entry in proc_entries.filter_map(|e| e.ok()) {
        if let Some(name_str) = entry.file_name().to_str() {
            if let Ok(pid) = name_str.parse::<u32>() {
                all_pids.push(pid);
                if let Some(ppid) = read_ppid(pid) {
                    children_map.entry(ppid).or_default().push(pid);
                }
            }
        }
    }

    let mut to_assign: HashSet<u32> = HashSet::new();
    let mut queue: Vec<u32> = Vec::new();

    for pid in all_pids {
        if folder_matcher.matches_pid(pid) || app_matcher.matches_pid(pid) {
            if to_assign.insert(pid) {
                queue.push(pid);
            }
        }
    }

    // Propagate to all descendant processes (e.g. Electron/Chromium/WebKit network helper processes)
    while let Some(parent) = queue.pop() {
        if let Some(children) = children_map.get(&parent) {
            for &child in children {
                if to_assign.insert(child) {
                    queue.push(child);
                }
            }
        }
    }

    let current_pids: HashSet<u32> = list_cgroup_pids(target_cgroup)
        .unwrap_or_default()
        .into_iter()
        .collect();

    // Evacuate PIDs that are no longer matched by any rule
    let mut evicted_count = 0;
    for &pid in &current_pids {
        if !to_assign.contains(&pid) {
            if remove_pid_from_cgroup(pid).is_ok() {
                evicted_count += 1;
            }
        }
    }
    if evicted_count > 0 {
        info!(
            "Evacuated {} unmatched processes from {:?}",
            evicted_count, target_cgroup
        );
    }

    // Assign newly matched PIDs that aren't already in target_cgroup
    let mut assigned_count = 0;
    for pid in to_assign {
        if current_pids.contains(&pid) {
            continue;
        }
        match assign_pid_to_cgroup(target_cgroup, pid) {
            Ok(_) => {
                debug!("Auto-assigned matching PID {} to {:?}", pid, target_cgroup);
                assigned_count += 1;
            }
            Err(e) => {
                debug!("Could not assign PID {} to {:?}: {}", pid, target_cgroup, e);
            }
        }
    }

    if assigned_count > 0 {
        info!("Assigned {} matching processes to {:?}", assigned_count, target_cgroup);
    }

    Ok(assigned_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_matcher_normalized_and_no_short_false_positives() {
        let matcher = AppMatcher::new(&["LiMusic".to_string()]);
        assert!(matcher.matches_str("limusic"));
        assert!(matcher.matches_str("li-music"));
        assert!(matcher.matches_str("/opt/Li Music/app.asar"));
        // Short unrelated process names must NOT match via reverse substring
        assert!(!matcher.matches_str("sh"));
        assert!(!matcher.matches_str("li"));
        assert!(!matcher.matches_str("mu"));
    }
}
