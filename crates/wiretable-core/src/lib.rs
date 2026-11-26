pub mod cgroup;
pub mod config;
pub mod desktop;
pub mod nftables;
pub mod process_monitor;
pub mod routing;

pub use cgroup::{
    bypass_cgroup_path, ensure_cgroups, evacuate_cgroup, list_cgroup_pids, remove_pid_from_cgroup,
    run_in_cgroup, tunnel_cgroup_path,
};
pub use config::{
    build_runtime_wg_conf, parse_wireguard_conf, parse_wireguard_conf_str, profiles_dir,
    serialize_wireguard_conf, sync_wiretable_rules_to_conf, WireGuardProfile, WireTableConfig,
};
pub use desktop::{scan_desktop_apps, DesktopApp};
pub use nftables::{setup_cgroup_marking, teardown_nftables};
pub use routing::{RoutingManager, DEFAULT_INTERFACE, WIRETABLE_WG_FWMARK};
