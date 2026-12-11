use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use colored::*;
use std::path::PathBuf;
use wiretable_core::cgroup::{bypass_cgroup_path, run_in_cgroup, tunnel_cgroup_path};
use wiretable_ipc::{IpcRequest, IpcResponse, TunnelBackend, TunnelMode, WireTableClient};

#[derive(Parser, Debug)]
#[command(
    name = "wiretable",
    author,
    version,
    about = "WireTable: WireGuard split-tunneling CLI for Linux",
    long_about = "WireTable lets you split-tunnel any WireGuard VPN by application, directory tree, or direct command execution using Linux cgroup v2 and policy routing."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Bring up the WireGuard tunnel (using active profile or specified profile/file)
    #[command(alias = "connect")]
    Up {
        /// Profile name or path to WireGuard .conf file
        profile: Option<String>,
    },

    /// Tear down the WireGuard tunnel
    #[command(alias = "disconnect")]
    Down,

    /// Show current tunnel status, active profile, mode, and routing rules
    Status,

    /// Manage WireGuard connection profiles
    Profile {
        #[command(subcommand)]
        cmd: ProfileCommands,
    },

    /// Set or view routing mode: 'full', 'exclusive' (whitelist), or 'inclusive' (blacklist)
    Mode {
        /// Mode to set: 'full', 'exclusive', or 'inclusive'
        mode: Option<String>,
        /// Optional profile ID to update (defaults to active profile)
        #[arg(short, long)]
        profile: Option<String>,
    },

    /// Set or view tunnel data-plane backend: 'auto', 'embedded' (Rust awgtun), or 'system' (awg-quick/wg-quick)
    Backend {
        /// Backend to set: 'auto', 'embedded', or 'system'
        backend: Option<String>,
    },

    /// Manage split-tunneled desktop applications
    App {
        #[command(subcommand)]
        cmd: AppCommands,
    },

    /// Manage split-tunneled folder paths
    Folder {
        #[command(subcommand)]
        cmd: FolderCommands,
    },

    /// Manage custom IP CIDR ranges
    Ip {
        #[command(subcommand)]
        cmd: IpCommands,
    },

    /// Run any command directly inside the split-tunnel cgroup (or bypass cgroup)
    #[command(trailing_var_arg = true)]
    Run {
        /// Run in the bypass cgroup (direct ISP) instead of tunnel cgroup
        #[arg(long, short)]
        bypass: bool,
        /// The executable to run inside the split-tunnel
        command: String,
        /// Arguments to pass to the executable
        args: Vec<String>,
    },

    /// Launch the WireTable egui Desktop GUI
    Gui,
}

#[derive(Subcommand, Debug)]
enum ProfileCommands {
    /// List all configured WireGuard profiles
    List,
    /// Import a WireGuard / AmneziaWG .conf file, raw config string, or share link
    Add {
        /// Path to .conf file, raw [Interface]/[Peer] config text, or vpn:// / awg:// link
        path: String,
        /// Initial routing mode: 'full', 'exclusive' (default), or 'inclusive'
        #[arg(short, long, default_value = "exclusive")]
        mode: String,
    },
    /// Switch the active profile
    Use { name: String },
    /// Remove a profile
    Remove { name: String },
}

#[derive(Subcommand, Debug)]
enum AppCommands {
    /// List configured applications for the active profile
    List {
        #[arg(short, long)]
        profile: Option<String>,
    },
    /// Add an application to the split-tunnel rules
    Add {
        name: String,
        #[arg(short, long)]
        profile: Option<String>,
    },
    /// Remove an application from the split-tunnel rules
    Remove {
        name: String,
        #[arg(short, long)]
        profile: Option<String>,
    },
    /// Scan and display installed desktop applications
    Scan,
}

#[derive(Subcommand, Debug)]
enum FolderCommands {
    /// List configured folders for the active profile
    List {
        #[arg(short, long)]
        profile: Option<String>,
    },
    /// Add a directory tree to the split-tunnel rules
    Add {
        path: PathBuf,
        #[arg(short, long)]
        profile: Option<String>,
    },
    /// Remove a directory tree from the split-tunnel rules
    Remove {
        path: PathBuf,
        #[arg(short, long)]
        profile: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum IpCommands {
    /// List configured IP ranges for the active profile
    List {
        #[arg(short, long)]
        profile: Option<String>,
    },
    /// Add an IP / CIDR range
    Add {
        cidr: String,
        #[arg(short, long)]
        profile: Option<String>,
    },
    /// Remove an IP / CIDR range
    Remove {
        cidr: String,
        #[arg(short, long)]
        profile: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Up { profile } => {
            let mut client = connect_client().await?;
            let msg = client.connect_tunnel(profile).await?;
            println!("{} {}", "✔".green().bold(), msg.green());
        }

        Commands::Down => {
            let mut client = connect_client().await?;
            let msg = client.disconnect_tunnel().await?;
            println!("{} {}", "✔".yellow().bold(), msg.yellow());
        }

        Commands::Status => {
            let mut client = connect_client().await?;
            let status = client.get_status().await?;

            println!("{}", "═══════════════════════════════════════════════════════════════".dimmed());
            println!(
                "                 {} {} {}",
                "WireTable".cyan().bold(),
                format!("v{}", env!("CARGO_PKG_VERSION")).dimmed(),
                "Tunnel Status".white().bold()
            );
            println!("{}", "═══════════════════════════════════════════════════════════════".dimmed());

            if status.is_connected {
                println!("  Status:           {}", "CONNECTED".green().bold());
            } else {
                println!("  Status:           {}", "DISCONNECTED".red().bold());
            }
            if !status.daemon_version.is_empty() {
                println!("  Daemon Version:   v{}", status.daemon_version.white());
            }

            if let Some(profile) = &status.active_profile {
                println!("  Active Profile:   {} ({})", profile.name.white().bold(), profile.config_path.dimmed());
                println!("  Routing Mode:     {}", profile.mode.to_string().magenta().bold());
            } else {
                println!("  Active Profile:   {}", "None configured".yellow());
            }

            if let Some(iface) = &status.interface {
                println!("  Interface:        {}", iface.cyan());
            }
            if let Some(driver) = &status.active_driver {
                println!(
                    "  Tunnel Driver:    {} (backend: {})",
                    driver.cyan().bold(),
                    status.tunnel_backend
                );
            } else {
                println!("  Tunnel Backend:   {}", status.tunnel_backend.to_string().dimmed());
            }
            if let Some(vpn_ip) = &status.vpn_ip {
                println!("  Assigned VPN IP:  {}", vpn_ip.green());
            }
            if let Some(endpoint) = &status.endpoint {
                println!("  Peer Endpoint:    {}", endpoint.white());
            }

            if let Some(ts) = status.last_handshake {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let diff = now.saturating_sub(ts);
                let text = if diff < 60 {
                    format!("{} seconds ago", diff)
                } else if diff < 3600 {
                    format!("{}m {}s ago", diff / 60, diff % 60)
                } else {
                    format!("{}h ago", diff / 3600)
                };
                println!("  Last Handshake:   {}", text.green());
            }

            println!(
                "  Active In-Tunnel: {} processes",
                status.active_processes_count.to_string().cyan()
            );

            if status.rx_bytes > 0 || status.tx_bytes > 0 {
                let rx_mb = status.rx_bytes as f64 / (1024.0 * 1024.0);
                let tx_mb = status.tx_bytes as f64 / (1024.0 * 1024.0);
                println!("  Transfer:         ↓ {:.2} MB  ↑ {:.2} MB", rx_mb, tx_mb);
            }

            if let Some(profile) = &status.active_profile {
                println!("{}", "───────────────────────────────────────────────────────────────".dimmed());
                println!("  Rules for Profile '{}':", profile.name.cyan().bold());
                match profile.mode {
                    TunnelMode::Exclusive => {
                        println!("    • Mode is EXCLUSIVE: Only matched items route through WireGuard.");
                    }
                    TunnelMode::Inclusive => {
                        println!("    • Mode is INCLUSIVE: All traffic routes through WireGuard EXCEPT matched items.");
                    }
                }

                if !profile.rules.folders.is_empty() {
                    println!("    Folders ({}):", profile.rules.folders.len());
                    for f in &profile.rules.folders {
                        println!("      • {:?}", f);
                    }
                }
                if !profile.rules.apps.is_empty() {
                    println!("    Applications ({}):", profile.rules.apps.len());
                    for a in &profile.rules.apps {
                        println!("      • {}", a);
                    }
                }
                if !profile.rules.ip_cidrs.is_empty() {
                    println!("    IP Ranges ({}):", profile.rules.ip_cidrs.len());
                    for ip in &profile.rules.ip_cidrs {
                        println!("      • {}", ip);
                    }
                }
            }

            println!("{}", "═══════════════════════════════════════════════════════════════".dimmed());
        }

        Commands::Profile { cmd } => match cmd {
            ProfileCommands::List => {
                let mut client = connect_client().await?;
                let status = client.get_status().await?;
                println!("{}", "Configured WireGuard Profiles:".bold());
                if status.available_profiles.is_empty() {
                    println!("  No profiles added yet. Import one with: wiretable profile add <file.conf>");
                }
                for p in &status.available_profiles {
                    let is_active = status.active_profile.as_ref().map(|a| a.id == p.id).unwrap_or(false);
                    let mark = if is_active { "★ [ACTIVE]".green().bold() } else { " ".normal() };
                    println!(
                        "  {} {:<20} {:<15} {}",
                        mark,
                        p.name.bold(),
                        format!("[{}]", p.mode).magenta(),
                        p.config_path.dimmed()
                    );
                }
            }
            ProfileCommands::Add { path, mode } => {
                let parsed_mode = parse_mode(&mode)?;
                let mut client = connect_client().await?;
                let msg = if !std::path::Path::new(path.trim()).exists()
                    && (path.contains("://") || path.contains("[Interface]"))
                {
                    client.import_payload(path, Some(parsed_mode)).await?
                } else {
                    client.import_profile(path, Some(parsed_mode)).await?
                };
                println!("{} {}", "✔".green(), msg);
            }
            ProfileCommands::Use { name } => {
                let mut client = connect_client().await?;
                let msg = client.select_profile(name).await?;
                println!("{} {}", "✔".green(), msg);
            }
            ProfileCommands::Remove { name } => {
                let mut client = connect_client().await?;
                let msg = client.delete_profile(name).await?;
                println!("{} {}", "✔".yellow(), msg);
            }
        },

        Commands::Mode { mode, profile } => {
            let mut client = connect_client().await?;
            if let Some(m) = mode {
                let parsed_mode = parse_mode(&m)?;
                let msg = client.set_mode(profile, parsed_mode).await?;
                println!("{} {}", "✔".green(), msg);
            } else {
                let status = client.get_status().await?;
                if let Some(p) = &status.active_profile {
                    println!("Profile '{}' mode: {}", p.name.cyan(), p.mode.to_string().magenta().bold());
                } else {
                    println!("No active profile configured.");
                }
            }
        }

        Commands::Backend { backend } => {
            let mut client = connect_client().await?;
            if let Some(b) = backend {
                let parsed_backend = parse_backend(&b)?;
                let msg = client.set_tunnel_backend(parsed_backend).await?;
                println!("{} {}", "✔".green(), msg);
            } else {
                let status = client.get_status().await?;
                println!(
                    "Tunnel backend: {}",
                    status.tunnel_backend.to_string().cyan().bold()
                );
                if let Some(drv) = &status.active_driver {
                    println!("Active driver:  {}", drv.green().bold());
                }
            }
        }

        Commands::App { cmd } => match cmd {
            AppCommands::List { profile } => {
                let mut client = connect_client().await?;
                let resp = client.send(&IpcRequest::GetRules { profile_id: profile }).await?;
                if let IpcResponse::Rules(rules) = resp {
                    println!("{}", "Configured Applications:".bold());
                    for app in rules.apps {
                        println!("  • {}", app.cyan());
                    }
                }
            }
            AppCommands::Add { name, profile } => {
                let mut client = connect_client().await?;
                let msg = client.add_app(profile, name).await?;
                println!("{} {}", "✔".green(), msg);
            }
            AppCommands::Remove { name, profile } => {
                let mut client = connect_client().await?;
                let msg = client.remove_app(profile, name).await?;
                println!("{} {}", "✔".yellow(), msg);
            }
            AppCommands::Scan => {
                let apps = wiretable_core::desktop::scan_desktop_apps();
                println!("Found {} desktop applications:", apps.len().to_string().cyan());
                for app in apps.iter().take(25) {
                    println!("  • {:<28} {}", app.name.bold(), app.exec.dimmed());
                }
                if apps.len() > 25 {
                    println!("  ... and {} more apps.", apps.len() - 25);
                }
            }
        },

        Commands::Folder { cmd } => match cmd {
            FolderCommands::List { profile } => {
                let mut client = connect_client().await?;
                let resp = client.send(&IpcRequest::GetRules { profile_id: profile }).await?;
                if let IpcResponse::Rules(rules) = resp {
                    println!("{}", "Configured Folders:".bold());
                    for folder in rules.folders {
                        println!("  • {:?}", folder);
                    }
                }
            }
            FolderCommands::Add { path, profile } => {
                let mut client = connect_client().await?;
                let canonical = std::fs::canonicalize(&path).unwrap_or(path);
                let msg = client.add_folder(profile, canonical).await?;
                println!("{} {}", "✔".green(), msg);
            }
            FolderCommands::Remove { path, profile } => {
                let mut client = connect_client().await?;
                let canonical = std::fs::canonicalize(&path).unwrap_or(path);
                let msg = client.remove_folder(profile, canonical).await?;
                println!("{} {}", "✔".yellow(), msg);
            }
        },

        Commands::Ip { cmd } => match cmd {
            IpCommands::List { profile } => {
                let mut client = connect_client().await?;
                let resp = client.send(&IpcRequest::GetRules { profile_id: profile }).await?;
                if let IpcResponse::Rules(rules) = resp {
                    println!("{}", "Configured IP Ranges:".bold());
                    for ip in rules.ip_cidrs {
                        println!("  • {}", ip);
                    }
                }
            }
            IpCommands::Add { cidr, profile } => {
                let mut client = connect_client().await?;
                let msg = client.add_ip(profile, cidr).await?;
                println!("{} {}", "✔".green(), msg);
            }
            IpCommands::Remove { cidr, profile } => {
                let mut client = connect_client().await?;
                let msg = client.remove_ip(profile, cidr).await?;
                println!("{} {}", "✔".yellow(), msg);
            }
        },

        Commands::Run { bypass, command, args } => {
            let target_name = if bypass { "bypass" } else { "tunnel" };
            println!(
                "{} Launching '{}' inside WireTable {} cgroup...",
                "🚀".cyan(),
                command.bold(),
                target_name.bold()
            );

            // 1. Assign this runner process to the split-tunnel (or bypass) cgroup via the root daemon.
            // In Linux cgroup v2, spawned child processes automatically inherit the parent's cgroup!
            let mut assigned_via_daemon = false;
            if let Ok(mut client) = WireTableClient::connect().await {
                if let Ok(_) = client.assign_pid(std::process::id(), bypass).await {
                    assigned_via_daemon = true;
                }
            }

            let status = if assigned_via_daemon {
                std::process::Command::new(&command)
                    .args(&args)
                    .status()
                    .with_context(|| format!("Failed to run command '{}'", command))?
            } else {
                let target_path = if bypass {
                    bypass_cgroup_path()
                } else {
                    tunnel_cgroup_path()
                };
                run_in_cgroup(&command, &args, &target_path)
                    .context("Failed to run command inside WireTable cgroup")?
            };

            std::process::exit(status.code().unwrap_or(1));
        }

        Commands::Gui => {
            println!("{} Launching WireTable egui Desktop GUI...", "⚡".cyan());
            let status = std::process::Command::new("wiretable-gui").status();
            match status {
                Ok(s) => std::process::exit(s.code().unwrap_or(0)),
                Err(e) => {
                    anyhow::bail!(
                        "Could not launch 'wiretable-gui': {}. Make sure it is installed and in PATH.",
                        e
                    );
                }
            }
        }
    }

    Ok(())
}

fn parse_mode(s: &str) -> Result<TunnelMode> {
    match s.to_lowercase().as_str() {
        "exclusive" | "whitelist" | "select" | "split" => Ok(TunnelMode::Exclusive),
        "inclusive" | "blacklist" | "bypass" => Ok(TunnelMode::Inclusive),
        _ => anyhow::bail!("Invalid mode '{}'. Options: 'exclusive' (whitelist), 'inclusive' (blacklist)", s),
    }
}

fn parse_backend(s: &str) -> Result<TunnelBackend> {
    match s.to_lowercase().as_str() {
        "auto" | "hybrid" => Ok(TunnelBackend::Auto),
        "embedded" | "rust" | "awgtun" | "builtin" => Ok(TunnelBackend::Embedded),
        "system" | "cli" | "awg-quick" | "wg-quick" | "kernel" => Ok(TunnelBackend::System),
        _ => anyhow::bail!(
            "Invalid backend '{}'. Options: 'auto', 'embedded' (built-in Rust awgtun), 'system' (awg-quick / wg-quick)",
            s
        ),
    }
}

async fn connect_client() -> Result<WireTableClient> {
    WireTableClient::connect().await.context(
        "Could not connect to WireTable daemon (wiretabled).\n\
         Please make sure wiretabled is running (e.g., 'sudo wiretabled' or 'systemctl start wiretabled').",
    )
}
