pub mod amnezia;
pub mod cgroup;
pub mod config;
pub mod desktop;
pub mod nftables;
pub mod process_monitor;
pub mod routing;
pub mod tunnel;

pub use amnezia::{
    apply_amnezia_preset, apply_cps_decoy_preset, build_uapi_set_payload, decode_32_byte_key,
    decode_amnezia_vpn_uri, decode_import_payload, encode_amnezia_vpn_uri,
    ensure_header_protection_min_paddings, format_awg_bool, generate_header_protection_key,
    parse_awg_bool, parse_u32_range, validate_amnezia_profile, validate_cps_chain, AmneziaConfig,
    AmneziaPreset, AmneziaProtocol, AmneziaValidationReport, CpsDecoyPreset, DecodedVpnUri,
    HEADER_PROTECTION_MIN_PADDING,
};
pub use cgroup::{
    bypass_cgroup_path, ensure_cgroups, evacuate_cgroup, list_cgroup_pids, remove_pid_from_cgroup,
    run_in_cgroup, tunnel_cgroup_path,
};
pub use config::{
    build_runtime_awg_conf, build_runtime_wg_conf, parse_wireguard_conf, parse_wireguard_conf_str,
    profiles_dir, serialize_wireguard_conf, sync_wiretable_rules_to_conf, WireGuardPeer,
    WireGuardProfile, WireTableConfig,
};
pub use desktop::{scan_desktop_apps, DesktopApp};
pub use nftables::{setup_cgroup_marking, teardown_nftables};
pub use routing::{RoutingManager, DEFAULT_INTERFACE, WIRETABLE_WG_FWMARK};
pub use tunnel::{
    cleanup_stale_interface, command_exists, is_amneziawg_kernel_module_loaded, ActiveDriverKind,
    EmbeddedTunnel, TunnelRuntime,
};
