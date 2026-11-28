<p align="center">
  <img src="packaging/wiretable-logo.png" alt="WireTable Logo" width="128" />
</p>

# WireTable

**WireGuard per-application, per-folder, and IP split-tunneling for Linux.**

WireTable is a lightweight, Linux WireGuard split-tunneling suite built in **Rust** with **cgroup v2**, **nftables**, **policy routing**, and a fast native **egui** desktop interface.

Bring any standard WireGuard configuration (`.conf`) and choose exactly which apps, folders, or IP ranges route through—or bypass—your VPN tunnel without isolating Wayland/X11, PipeWire/PulseAudio, or desktop D-Bus.

## Features

- **Bring Any WireGuard Config (`.conf`)**: Works with commercial VPN providers and self-hosted WireGuard servers alike, using an isolated `wt0` interface.
- **Two Split-Tunneling Modes**:
  - **Exclusive (Whitelist)**: *Only* selected applications, directory trees, and IP/CIDR blocks use the VPN; everything else stays on your direct ISP connection.
  - **Inclusive (Blacklist)**: *All* system traffic uses the VPN *except* selected applications, directory trees, and IP/CIDR blocks, which bypass the tunnel directly.
- **Three Granular Routing Targets**:
  - **Applications**: Auto-detected installed desktop apps (`.desktop` scanner) or custom executable names/paths.
  - **Folders / Directory Trees**: Include or bypass entire directories. Any binary or subprocess launched from inside those folders (including Wine/Proton games) inherits the rule automatically.
  - **IP / CIDR Blocks**: Custom IPv4 and IPv6 destination prefixes.
- **Instant CLI Wrapper**: Run any one-off command inside the tunnel (`wiretable run -- curl ifconfig.me`) or explicitly bypass it (`wiretable run --bypass -- <cmd>`).
- **Dual Native Interfaces**:
  - **`wiretable-gui`**: Native Wayland/X11 desktop GUI with live throughput telemetry, built-in `.conf` editor, daemon service controls, and 1-click updates.
  - **`wiretable`**: Scriptable command-line client for terminals and headless workflows.

---

## Installation

Download the latest release from [**GitHub Releases**](https://github.com/YeahUniversal/WireTable/releases/latest).

### Option 1: Portable AppImage + Gear Lever

1. Download `WireTable-1.0.0-x86_64.AppImage`.
2. **With [Gear Lever](https://github.com/mijorus/gearlever) (Recommended)**: Open the `.AppImage` in Gear Lever and click **Move to App Menu**. WireTable embeds native `gh-releases-zsync` update metadata directly inside the AppImage, so **Gear Lever automatically detects updates**.
3. **Or run directly**:
   ```bash
   chmod +x WireTable-1.0.0-x86_64.AppImage
   ./WireTable-1.0.0-x86_64.AppImage
   ```

> **Runtime prerequisites on host**: `wireguard-tools` (`wg-quick`), `iproute2` (`ip`), `nftables` (`nft`), and `pkexec` (Polkit).

### Option 2: Debian / Ubuntu Package (`.deb`)

Installs `wiretable-gui`, `wiretable` (CLI), `wiretabled` (root systemd daemon), Polkit policy, and desktop launcher, and automatically enables `wiretabled.service`:

```bash
sudo apt install ./wiretable_1.0.0_amd64.deb
```

### Option 3: Build from Source

```bash
cargo build --release --workspace
```

To build distributable `.deb`, `.AppImage`, and `.AppImage.zsync` packages locally into `dist/`:

```bash
./scripts/package.sh
```

---

## Quick CLI Usage

```bash
# Import a WireGuard profile (defaults to exclusive/whitelist mode)
wiretable profile add ~/Downloads/wg-us.conf

# Add applications, folders, or IP ranges to the active profile
wiretable app add firefox
wiretable folder add ~/Games
wiretable ip add 10.20.0.0/16

# Switch between 'exclusive' (whitelist) and 'inclusive' (blacklist)
wiretable mode exclusive

# Connect, inspect live tunnel telemetry, or disconnect
wiretable up
wiretable status
wiretable down

# Run a single command inside the tunnel (or --bypass)
wiretable run -- curl https://ifconfig.me
```

---

## Architecture Overview

WireTable separates unprivileged user interfaces (`wiretable-gui` and `wiretable`) from privileged network operations (`wiretabled`) over a local Unix domain socket (`/run/wiretable/wiretable.sock`):

```mermaid
flowchart TD
    subgraph Clients ["User Session (Unprivileged)"]
        CLI["WireTable CLI (wiretable)"]
        GUI["WireTable GUI (wiretable-gui)"]
    end

    subgraph IPC ["Local IPC"]
        SOCKET["Unix Domain Socket (/run/wiretable/wiretable.sock)"]
        CLI --> SOCKET
        GUI --> SOCKET
    end

    subgraph Daemon ["Privileged Root Service (wiretabled)"]
        CFG["Profile & Rule Manager"]
        MON["Process & Folder Monitor (procfs / cwd)"]
        NET["Routing & Firewall Controller (ip rule / nftables / wg-quick)"]

        SOCKET --> CFG
        CFG --> MON
        CFG --> NET
    end

    subgraph Kernel ["Linux Kernel"]
        CGROUP["cgroup v2 Hierarchy (/sys/fs/cgroup/wiretable/)"]
        NFT["nftables Socket Cgroup Marking (fwmark)"]
        FIB["Policy Routing Table -> wt0"]

        MON -->|"Assign matching PIDs"| CGROUP
        CGROUP --> NFT
        NFT --> FIB
    end
```