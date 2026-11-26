use anyhow::{Context, Result};
use std::io::Write;
use std::process::{Command, Stdio};
use tracing::{debug, info, warn};

pub const NFT_TABLE_NAME: &str = "wiretable";
const IPTABLES_MANGLE_CHAIN: &str = "WIRETABLE_MANGLE";
const IPTABLES_NAT_CHAIN: &str = "WIRETABLE_NAT";

/// Check if the `nft` CLI tool is installed and available
pub fn is_nftables_available() -> bool {
    Command::new("nft")
        .arg("--version")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// Configure nftables ruleset to mark packets originating from the cgroup and masquerade VPN traffic
pub fn setup_cgroup_marking(cgroup_name: &str, fwmark: u32, iface: &str) -> Result<()> {
    // Always start from a clean WireTable firewall state (never flushes system chains!)
    let _ = teardown_nftables();

    if !is_nftables_available() {
        warn!("nft command not found; using isolated iptables fallback chains");
        setup_iptables_mangle(cgroup_name, fwmark);
        setup_iptables_masquerade(iface, fwmark);
        return Ok(());
    }

    info!(
        "Configuring nftables ruleset for cgroup '{}' -> mark {:#x} on iface '{}'",
        cgroup_name, fwmark, iface
    );

    let bypass_masq = if fwmark == 0x60 {
        "\n        oifname != \"lo\" meta mark 0x60 masquerade"
    } else {
        ""
    };

    let script = format!(
        r#"table inet {table} {{
    chain output {{
        type route hook output priority mangle; policy accept;
        meta mark 0 socket cgroupv2 level 1 "{cgroup}" meta mark set {mark:#x}
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "{iface}" masquerade{bypass_masq}
    }}
    chain mangle_postrouting {{
        type filter hook postrouting priority mangle; policy accept;
        oifname "{iface}" tcp flags syn tcp option maxseg size set rt mtu
    }}
}}
"#,
        table = NFT_TABLE_NAME,
        cgroup = cgroup_name,
        mark = fwmark,
        iface = iface,
        bypass_masq = bypass_masq,
    );

    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Failed to spawn nft")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .context("Failed to write nftables script to stdin")?;
    }

    let output = child
        .wait_with_output()
        .context("Failed to wait for nft")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        warn!("nftables ruleset load failed: {}", stderr);
        anyhow::bail!("Failed to load nftables ruleset: {}", stderr);
    }

    info!("Successfully installed isolated nftables mark & NAT masquerade rules");
    Ok(())
}

fn setup_iptables_mangle(cgroup_name: &str, fwmark: u32) {
    let fwmark_str = format!("{:#x}", fwmark);
    let _ = Command::new("iptables")
        .args(["-t", "mangle", "-N", IPTABLES_MANGLE_CHAIN])
        .status();
    let _ = Command::new("iptables")
        .args(["-t", "mangle", "-F", IPTABLES_MANGLE_CHAIN])
        .status();
    let _ = Command::new("iptables")
        .args([
            "-t", "mangle", "-A", IPTABLES_MANGLE_CHAIN,
            "-m", "mark", "--mark", "0",
            "-m", "cgroup", "--path", cgroup_name,
            "-j", "MARK", "--set-mark", &fwmark_str,
        ])
        .status();
    let check = Command::new("iptables")
        .args(["-t", "mangle", "-C", "OUTPUT", "-j", IPTABLES_MANGLE_CHAIN])
        .status();
    if !check.map(|s| s.success()).unwrap_or(false) {
        let _ = Command::new("iptables")
            .args(["-t", "mangle", "-A", "OUTPUT", "-j", IPTABLES_MANGLE_CHAIN])
            .status();
    }
}

fn teardown_iptables_mangle() {
    // Only remove WireTable's own jump & chain — never flush OUTPUT!
    let _ = Command::new("iptables")
        .args(["-t", "mangle", "-D", "OUTPUT", "-j", IPTABLES_MANGLE_CHAIN])
        .status();
    let _ = Command::new("iptables")
        .args(["-t", "mangle", "-F", IPTABLES_MANGLE_CHAIN])
        .status();
    let _ = Command::new("iptables")
        .args(["-t", "mangle", "-X", IPTABLES_MANGLE_CHAIN])
        .status();
}

fn setup_iptables_masquerade(iface: &str, fwmark: u32) {
    let _ = Command::new("iptables")
        .args(["-t", "nat", "-N", IPTABLES_NAT_CHAIN])
        .status();
    let _ = Command::new("iptables")
        .args(["-t", "nat", "-F", IPTABLES_NAT_CHAIN])
        .status();
    let _ = Command::new("iptables")
        .args(["-t", "nat", "-A", IPTABLES_NAT_CHAIN, "-o", iface, "-j", "MASQUERADE"])
        .status();
    if fwmark == 0x60 {
        let _ = Command::new("iptables")
            .args(["-t", "nat", "-A", IPTABLES_NAT_CHAIN, "!", "-o", "lo", "-m", "mark", "--mark", "0x60", "-j", "MASQUERADE"])
            .status();
    }
    let check = Command::new("iptables")
        .args(["-t", "nat", "-C", "POSTROUTING", "-j", IPTABLES_NAT_CHAIN])
        .status();
    if !check.map(|s| s.success()).unwrap_or(false) {
        let _ = Command::new("iptables")
            .args(["-t", "nat", "-A", "POSTROUTING", "-j", IPTABLES_NAT_CHAIN])
            .status();
    }
}

fn remove_iptables_masquerade() {
    // Only remove WireTable's own jump & chain — never flush POSTROUTING or nat!
    let _ = Command::new("iptables")
        .args(["-t", "nat", "-D", "POSTROUTING", "-j", IPTABLES_NAT_CHAIN])
        .status();
    let _ = Command::new("iptables")
        .args(["-t", "nat", "-F", IPTABLES_NAT_CHAIN])
        .status();
    let _ = Command::new("iptables")
        .args(["-t", "nat", "-X", IPTABLES_NAT_CHAIN])
        .status();
}

/// Teardown only WireTable's isolated nftables table and fallback iptables chains
pub fn teardown_nftables() -> Result<()> {
    if is_nftables_available() {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", NFT_TABLE_NAME])
            .status();
    }

    teardown_iptables_mangle();
    remove_iptables_masquerade();
    debug!("WireTable nftables / iptables rules cleaned up");
    Ok(())
}
