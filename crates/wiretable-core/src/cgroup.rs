use anyhow::{Context, Result};
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use tracing::{debug, info, warn};

pub const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";
pub const CGROUP_TUNNEL_NAME: &str = "wiretable";
pub const CGROUP_BYPASS_NAME: &str = "wiretable_bypass";

pub fn tunnel_cgroup_path() -> PathBuf {
    PathBuf::from(CGROUP_V2_ROOT).join(CGROUP_TUNNEL_NAME)
}

pub fn bypass_cgroup_path() -> PathBuf {
    PathBuf::from(CGROUP_V2_ROOT).join(CGROUP_BYPASS_NAME)
}

/// Check whether the unified cgroup v2 hierarchy is mounted
pub fn is_cgroup_v2_available() -> bool {
    let controllers_file = Path::new(CGROUP_V2_ROOT).join("cgroup.controllers");
    controllers_file.exists()
}

/// Create the necessary cgroup v2 directories if they don't already exist
pub fn ensure_cgroups() -> Result<()> {
    if !is_cgroup_v2_available() {
        warn!("Unified cgroup v2 not detected at {}. Check kernel flags.", CGROUP_V2_ROOT);
    }

    let tunnel_path = tunnel_cgroup_path();
    if !tunnel_path.exists() {
        fs::create_dir_all(&tunnel_path)
            .with_context(|| format!("Failed to create tunnel cgroup at {:?}", tunnel_path))?;
        info!("Created cgroup v2 slice at {:?}", tunnel_path);
    }

    let bypass_path = bypass_cgroup_path();
    if !bypass_path.exists() {
        fs::create_dir_all(&bypass_path)
            .with_context(|| format!("Failed to create bypass cgroup at {:?}", bypass_path))?;
        info!("Created bypass cgroup v2 slice at {:?}", bypass_path);
    }

    // Set permissive permissions so desktop users can write PIDs to cgroup.procs
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tunnel_path, fs::Permissions::from_mode(0o777));
        let procs = tunnel_path.join("cgroup.procs");
        if procs.exists() {
            let _ = fs::set_permissions(&procs, fs::Permissions::from_mode(0o666));
        }

        let _ = fs::set_permissions(&bypass_path, fs::Permissions::from_mode(0o777));
        let bypass_procs = bypass_path.join("cgroup.procs");
        if bypass_procs.exists() {
            let _ = fs::set_permissions(&bypass_procs, fs::Permissions::from_mode(0o666));
        }
    }

    Ok(())
}


/// Assign a process by PID to a target cgroup
pub fn assign_pid_to_cgroup(cgroup_path: &Path, pid: u32) -> Result<()> {
    let procs_file = cgroup_path.join("cgroup.procs");
    fs::write(&procs_file, pid.to_string())
        .with_context(|| format!("Failed to write PID {} to {:?}", pid, procs_file))?;
    debug!("Assigned PID {} to cgroup {:?}", pid, cgroup_path);
    Ok(())
}

/// Move a process out of a WireTable cgroup back to the root cgroup
pub fn remove_pid_from_cgroup(pid: u32) -> Result<()> {
    let root_procs = Path::new(CGROUP_V2_ROOT).join("cgroup.procs");
    fs::write(&root_procs, pid.to_string())
        .with_context(|| format!("Failed to move PID {} back to root cgroup", pid))?;
    debug!("Moved PID {} back to root cgroup", pid);
    Ok(())
}

/// Evacuate all PIDs currently inside a WireTable cgroup back to the root cgroup
pub fn evacuate_cgroup(cgroup_path: &Path) -> Result<usize> {
    let pids = list_cgroup_pids(cgroup_path)?;
    let mut moved = 0;
    for pid in pids {
        if remove_pid_from_cgroup(pid).is_ok() {
            moved += 1;
        }
    }
    if moved > 0 {
        info!("Evacuated {} PIDs from {:?}", moved, cgroup_path);
    }
    Ok(moved)
}

/// Read all active PIDs currently running inside the cgroup
pub fn list_cgroup_pids(cgroup_path: &Path) -> Result<Vec<u32>> {
    let procs_file = cgroup_path.join("cgroup.procs");
    if !procs_file.exists() {
        return Ok(Vec::new());
    }

    let content = fs::read_to_string(&procs_file)
        .with_context(|| format!("Failed to read {:?}", procs_file))?;

    let pids = content
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect();

    Ok(pids)
}

/// Execute a command with its child process atomically placed into the cgroup prior to exec
pub fn run_in_cgroup(
    command: &str,
    args: &[String],
    cgroup_path: &Path,
) -> Result<ExitStatus> {
    ensure_cgroups()?;

    let procs_path = cgroup_path.join("cgroup.procs");
    let procs_path_clone = procs_path.clone();

    let mut cmd = Command::new(command);
    cmd.args(args);

    // Atomically move the child process into cgroup.procs right before execvp
    unsafe {
        cmd.pre_exec(move || {
            // In Linux cgroup v2, writing '0' adds the calling process itself
            if let Err(e) = std::fs::write(&procs_path_clone, "0") {
                eprintln!(
                    "WireTable pre-exec: failed to assign process to cgroup {:?}: {}",
                    procs_path_clone, e
                );
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn command '{}'", command))?;

    let status = child
        .wait()
        .with_context(|| format!("Failed to wait for child process '{}'", command))?;

    Ok(status)
}
