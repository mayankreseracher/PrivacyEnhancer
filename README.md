# 🛡️ TrackerControl PC — Sovereign Desktop Privacy & Telemetry Guard

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-blue.svg)](https://github.com/mayankreseracher/PrivacyEnhancer)
[![Python](https://img.shields.io/badge/Python-3.10%2B-green.svg)](https://python.org)
[![Architecture](https://img.shields.io/badge/Architecture-Universal%20%7C%20x86__64%20%7C%20ARM64-orange.svg)](#-downloads--packages)

> A specialized, high-performance desktop privacy suite and GlassWire-style network sentinel engineered natively for Windows, macOS, and all Linux distributions.

TrackerControl on Android popularized per-app tracker visibility and blocking using local VPN loopback. However, desktop computers are an even larger surveillance blindspot: desktop applications continue to leak telemetry, tracking SDKs, OS diagnostics, and ad-tech data without app-level visibility. TrackerControl PC bridges that gap by combining process attribution, DNS sinkholing, firewall enforcement, app discovery, and live network telemetry in one privacy-first desktop control plane.

### Recent Fixes and Improvements (`v1.2.3`)

- **WireGuard Config & Port-Forwarder Hardening**: Sanitized WireGuard tunnel names against path traversal, stripped `wg-quick` shell hooks (`PostUp`/`PreUp`/`PostDown`/`PreDown`) from imported configs, enforced `0600` umask on config writes, restricted port-forwarding listeners to `127.0.0.1` by default, and validated port ranges and IP/hostname targets before invoking `netsh` or `iptables`.
- **Launcher, Updater & UI Hardening**: Resolved symlinks (`os.path.realpath`) before interpreter allowlist checks in `/api/vpn/launch-app`, enforced batch metacharacter and directory-escape checks in `AutoUpdater`, eliminated remaining inline `onclick` JS interpolation in `frontend/app.js`, and fixed desktop CSV export (`exportTelemetryCsv`) to route via `DesktopBridge`.
- **Authenticated Zero-Pickle Desktop IPC**: `DesktopIPCServer` uses bounded UTF-8 JSON framing over Win32 Named Pipes (with SDDL DACLs for `SYSTEM`, `Administrators`, and the active user SID) and `0600` Unix Domain Sockets with peer-UID checks and per-session HMAC secrets—eliminating `pickle` deserialization.
- **Hardened Auto-Updater & UI Security**: Enforced ZIP path-traversal/symlink checks in `AutoUpdater`, sanitized CSV exports against formula injection, eliminated inline HTML-attribute JS interpolation in the dashboard, and fixed tray tab switching (`window.switchTab`).
- **Pure Desktop Architecture (Zero Localhost)**: Native `pywebview` window renders `frontend/index.html` over `file://` and communicates in-memory via `DesktopBridge` (direct ASGI) with zero TCP/HTTP ports opened by default.
- **GlassWire-Style Split Service & Tray Persistence**: Background service mode (`--service` / `--minimized`) runs DNS sinkhole, firewall enforcement, and WireGuard tunnels continuously in the background while serving on-demand desktop UI windows (`--ui-client`) over OS-native Win32 Named Pipes (`AF_PIPE`) or Unix Domain Sockets (`AF_UNIX`).
- **Hardened Firewall Kill Switches & Encrypted DNS**: Windows (`netsh`) kill switch carves out configured VPN endpoints; Linux enforces VPN interface restriction before `ESTABLISHED,RELATED` and mandates IPv6 parity; macOS configures `pfctl` anchors; encrypted DoH/DoT DNS includes fail-closed leak protection.
- **Process & DNS Attribution**: Local socket-to-PID/executable correlation with graceful fallback under restricted permissions.

---

## 🌟 Flagship GlassWire-Style Features

* 📈 Live Network Activity Wave Graph: Real-time dual glowing wave graph (Download in Cyan `#00e5ff`, Upload in Magenta `#ff007f`) with amber markers pinpointing blocked tracker drops along the timeline.
* 🚨 Instant Security Alerts Feed: Real-time notifications whenever a newly installed application connects to the internet for the first time, or whenever a high-risk tracker is neutralized.
* 📱 Per-Application 3-Way Firewall: GlassWire-style 1-click toggles directly on application cards:
  * 🟢 Allow All: Clearnet whitelist.
  * 🛡️ Drop Trackers: Silent neutralization of ads, tracking SDKs, and telemetry while the application functions normally.
  * 🚫 Firewall App: Full outbound isolation via operating system kernel packet filters.
* 🖥️ OS Privacy Debloaters:
  * Windows: DiagTrack, dmwappushservice, and Advertising ID suppression.
  * macOS: `AutoSubmitDiagnostics` (CrashReporter), `allowApplePersonalizedAdvertising`, `SuppressSearchSuggestions` (Safari & Siri keystroke leaks), and `analyticsd`.
  * Linux: `whoopsie`, `apport`, `popularity-contest`, `ubuntu-report`, `abrt`, and `insights-client`.
* 🛡️ Multi-Tunnel WireGuard & Proton VPN: Concurrent tunnels with speedometers, split-tunneling per application, and direct Proton VPN server fleet deployment.
* 🔀 Multi-VPN Port Forwarding & Relay Engine: Bidirectional TCP & UDP socket forwarder, custom tunnel interface binding (`tunnel_id`: Proton WireGuard, Custom WireGuard, Orbot/Tor, or Generic Tunnel), and NAT traversal.
* ⚡ Proton VPN Dynamic NAT-PMP Engine (RFC 6886): Dynamic P2P port allocation directly via Proton WireGuard gateway (`10.2.0.1:5351` via UDP), automated lease renewal loops, and instant route adaptation.
* 🧅 Built-in Orbot / Tor Gateway: SOCKS5 and HTTP proxy routing with ControlPort `SIGNAL NEWNYM` circuit cycling.
* 🚀 Cross-Platform Auto-Update Engine: Native updater checking GitHub Releases API, streaming downloads with real-time speedometers and progress tracking, and non-blocking detached self-repair.

---

## 📦 Official App Releases & Direct Downloads

Official pre-built desktop releases with bundled Python runtime, threat database, and assets are available on the [Official GitHub Releases Page](https://github.com/mayankreseracher/PrivacyEnhancer/releases).

| OS / Distribution | Package Type | Direct Download Link | Description |
|---|---|---|---|
| Windows 10 / 11 | Standalone Executable | [TrackerControl-PC.exe](https://github.com/mayankreseracher/PrivacyEnhancer/releases/tag/v1.2.3) | Single-file portable desktop app |
| Windows 10 / 11 | Release ZIP | [TrackerControl-PC-Windows-x64.zip](https://github.com/mayankreseracher/PrivacyEnhancer/releases/tag/v1.2.3) | Portable ZIP bundle |
| macOS (Apple Silicon & Intel) | Native Disk Image (.dmg) | [TrackerControl-v1.2.3-macOS.dmg](https://github.com/mayankreseracher/PrivacyEnhancer/releases/tag/v1.2.3) | Native desktop app image |
| macOS (Apple Silicon & Intel) | App Bundle Archive | [TrackerControl-v1.2.3-macOS-universal.tar.gz](https://github.com/mayankreseracher/PrivacyEnhancer/releases/tag/v1.2.3) | Portable archive |
| macOS (Apple Silicon & Intel) | Universal Release ZIP | [TrackerControl-v1.2.3-macOS-universal.zip](https://github.com/mayankreseracher/PrivacyEnhancer/releases/tag/v1.2.3) | ZIP release |
| macOS (Homebrew) | Homebrew Cask | [`packaging/macos/trackercontrol.rb`](packaging/macos/trackercontrol.rb) | `brew install --cask trackercontrol.rb` |
| Debian / Ubuntu / Mint | Native `.deb` | [trackercontrol_1.2.3_amd64.deb](https://github.com/mayankreseracher/PrivacyEnhancer/releases/tag/v1.2.3) | Debian package |
| Fedora / RHEL / openSUSE | Native `.rpm` | [trackercontrol-1.2.3-1.x86_64.rpm](https://github.com/mayankreseracher/PrivacyEnhancer/releases/tag/v1.2.3) | RPM package |
| Universal Linux | Standalone Binary | [trackercontrol-linux](https://github.com/mayankreseracher/PrivacyEnhancer/releases/tag/v1.2.3) | Native 64-bit ELF binary |
| Universal Linux | Portable Tarball | [trackercontrol-v1.2.3-linux-x86_64.tar.gz](https://github.com/mayankreseracher/PrivacyEnhancer/releases/tag/v1.2.3) | Portable Linux bundle |
| Arch Linux / Manjaro | PKGBUILD | [`packaging/arch/PKGBUILD`](packaging/arch/PKGBUILD) | AUR / Arch build recipe |
| Fedora / RHEL / openSUSE | RPM Spec | [`packaging/rpm/trackercontrol.spec`](packaging/rpm/trackercontrol.spec) | RPM packaging spec |

---

## 💻 Cross-Platform Architecture Matrix

| Capability | Windows 10 / 11 | macOS (Sonoma / Sequoia) | Linux (All Distributions) |
|---|---|---|---|
| Process Attribution | Windows sockets + `psutil` + PID/exe mapping | BSD socket inspection + `psutil` | `/proc` socket checks + `psutil` |
| DNS Attribution | Local socket -> PID / exe lookup | Local socket -> PID / exe lookup | Local socket -> PID / exe lookup |
| App Discovery | Windows Registry & `%LocalAppData%\Programs` | `/Applications`, `/System/Applications` & `Info.plist` | Freedesktop `.desktop`, Flatpak, Snap, `/usr/bin` |
| Firewall Engine | Windows Advanced Firewall (`netsh`) | BSD Packet Filter (`pfctl` anchors) + `socketfilterfw` | `iptables`, `ip6tables`, `nftables`, `ufw`, `firewalld` |
| OS Privacy Debloater | DiagTrack, dmwappushservice, Advertising ID | CrashReporter, Personalized Ads, Siri suggestions, `analyticsd` | `whoopsie`, `apport`, `popcon`, `ubuntu-report`, `abrt` |
| WireGuard VPN | Wintun / WireGuard Windows Service | `wg-quick` with `utun` virtual interfaces | Standard `wg-quick` & kernel module |
| Orbot / Tor | Local SOCKS5 (`9050`) + ControlPort (`9051`) | Native Tor daemon / SOCKS5 + ControlPort | Native Tor daemon / SOCKS5 + ControlPort |
| Desktop GUI & IPC | Native WebView2 (`file://`) + Named Pipe (`AF_PIPE`) | Native WebKit Cocoa (`file://`) + Domain Socket (`AF_UNIX`) | Native WebKitGTK (`file://`) + Domain Socket (`AF_UNIX`) |

---

## ⚡ Why TrackerControl PC is Way More Powerful

| Capability | TrackerControl (Android) | GlassWire | TrackerControl PC (Sovereign) |
|---|---|---|---|
| Monitoring Scope | Android apps only | Network stats & firewall | Every PC process (Spotify, Discord, Games, Steam, VS Code, background services) |
| Process Attribution | Basic UID mapping | Process name | Full PID, executable path, process tree, and DNS socket correlation |
| DNS Threat Interception | Basic local loopback | ❌ None | 0.0.0.0 high-speed async DNS sinkhole + curated signature matching |
| Live Network Graph | ❌ None | Dual-color wave | Live Glowing Dual-Wave Canvas Graph with blocked threat markers |
| Security Alerts Feed | ❌ None | App alerts | First-connection alerts, neutralized tracker log, OS telemetry feed |
| OS Privacy Debloater | ❌ N/A | ❌ None | Native DiagTrack / Ad ID (Windows), Apple Analytics (macOS), Whoopsie / Apport (Linux) |
| Multi-Tunnel WireGuard | ❌ Single tunnel | ❌ None | Concurrent multi-tunnel manager with live Rx/Tx speedometers |
| Proton VPN Integration | ❌ None | ❌ None | Direct Proton credential vault & verified global server deployment |
| Split Tunneling | Basic app selection | ❌ None | Per-app granular routing: WireGuard vs Orbot/Tor vs Clearnet vs Block |

---

## 🚀 Installation & Quickstart

### 🪟 Windows (10 & 11)

1. Direct Standalone Executable:
   ```powershell
   .\dist\TrackerControl-PC.exe
   ```
2. Or via Batch Launcher:
   ```powershell
   .\start_trackercontrol.bat
   ```

---

### 🍎 macOS

1. Portable Bundle Launch:
   ```bash
   tar -xzf dist/macos/TrackerControl-v1.2.3-macOS-universal.tar.gz
   chmod +x run_trackercontrol.sh
   ./run_trackercontrol.sh
   ```
2. Or via macOS Launcher Script (Elevated for `pfctl` support):
   ```bash
   chmod +x start_trackercontrol_mac.sh
   sudo ./start_trackercontrol_mac.sh
   ```
3. Via Homebrew Cask:
   ```bash
   brew install --cask packaging/macos/trackercontrol.rb
   ```

---

### 🐧 Linux

#### 1. Debian / Ubuntu / Linux Mint / Pop!_OS (`.deb`)
```bash
sudo dpkg -i dist/linux/trackercontrol_1.2.3_amd64.deb
sudo trackercontrol
```

#### 2. Fedora / RHEL / openSUSE / Rocky Linux (`.rpm`)
```bash
sudo rpm -i dist/linux/trackercontrol-1.2.3-1.x86_64.rpm
# Or with dnf / zypper:
sudo dnf install dist/linux/trackercontrol-1.2.3-1.x86_64.rpm
sudo trackercontrol
```

#### 3. Universal Standalone Tarball (Any Linux Distro)
```bash
tar -xzf dist/linux/trackercontrol-v1.2.3-linux-x86_64.tar.gz
cd trackercontrol-1.2.3
sudo ./install.sh
```

#### 4. Standalone Binary Launch
```bash
chmod +x dist/linux/trackercontrol-linux
sudo ./dist/linux/trackercontrol-linux
```
*(Or run `sudo ./start_trackercontrol.sh`)*

> Requirement: For best process attribution and full OS-wide DNS interception, run as Administrator or root. On Linux/macOS, incomplete socket visibility may reduce attribution accuracy unless elevated privileges are granted.

---

### 🖥️ Pure Desktop Application Modes (Zero Localhost)

TrackerControl PC runs as a **pure desktop application** using `pywebview` (`file://`), in-process ASGI (`DesktopBridge`), and OS-native Named Pipes / Unix Domain Sockets (`DesktopIPCServer`) with **no localhost HTTP ports opened by default**:

- **Default Desktop Launch** (`python main.py` or `TrackerControl-PC.exe`): Opens the native desktop window with persistent system tray background protection (closing the window minimizes to tray while DNS sinkhole, firewall rules, and VPN tunnels stay active).
- **Background Service Mode** (`--service` / `--daemon` / `--minimized`): Runs silently in the background with system tray controls and serves UI clients over Named Pipe / Unix Domain Socket.
- **Detached UI Client** (`--ui-client`): Launches a lightweight pure-desktop window attached to an already-running `--service` instance over IPC.
- **Explicit Browser Mode** (`--browser` / `--headless`): Optional CLI-only web dashboard on authenticated loopback `127.0.0.1:8000` (never used unless explicitly requested).
- **Emergency DNS Recovery** (`--restore-dns`): Immediately restores host DHCP/OS DNS adapters and exits.

Control Center capabilities:
* 📈 Live Network Graph: Monitor real-time upload and download bandwidth curves, inspect peak transfer rates, and see exact moments where privacy threats were dropped.
* 🚨 Security Alerts Feed: Review background network attempts by unfamiliar software, verify newly running executables, and shield them with one click.
* 🛰️ Live Tracker Radar: Sub-second waterfall of all outbound sockets, process attribution, categories, and block status.
* 📱 App Privacy Matrix: Visual 3-way firewall buttons (`🟢 Allow All`, `🛡️ Drop Trackers`, `🚫 Firewall App`) for every application.
* 🛡️ OS Privacy Debloater: Kernel and service-level privacy controls for Windows, macOS, and Linux.
* 🔒 WireGuard & Proton VPN Engine: Multi-tunnel concurrency, Proton VPN server selector, and per-app split tunneling.

---

## 📁 Repository Structure

```text
PrivacyEnhancer/
├── .github/
│   └── workflows/
├── backend/
│   ├── app_discovery.py
│   ├── autostart_service.py
│   ├── credential_vault.py
│   ├── database.py
│   ├── desktop_bridge.py
│   ├── desktop_ipc.py
│   ├── dns_proxy.py
│   ├── engine.py
│   ├── firewall_enforcer.py
│   ├── orbot_service.py
│   ├── platform_helper.py
│   ├── port_forwarder.py
│   ├── process_monitor.py
│   ├── proton_service.py
│   ├── server.py
│   ├── socks5_gateway.py
│   ├── tracker_intelligence.py
│   ├── tray_service.py
│   ├── updater.py
│   └── wireguard_manager.py
├── data/
│   ├── app_vpn_bindings.json
│   ├── companies.json
│   ├── port_forwarding.json
│   ├── trackers.json
│   ├── windows_telemetry.json
│   └── wireguard_tunnels.json
├── docs/
│   └── SECURITY_AUDIT.md
├── frontend/
│   ├── app.js
│   ├── index.html
│   └── styles.css
├── packaging/
│   ├── arch/
│   ├── macos/
│   ├── rpm/
│   ├── package_linux_releases.sh
│   ├── package_windows.py
│   └── publish_github_release.py
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE
├── README.md
├── SECURITY.md
├── TrackerControl.spec
├── build_linux.sh
├── install_linux.sh
├── main.py
├── requirements.txt
├── start_trackercontrol.bat
├── start_trackercontrol.sh
├── start_trackercontrol_mac.sh
└── trackercontrol.service
```

---

## 📬 Contact & Inquiries

For questions, feedback, contributions, or security reports:
- **Email**: [tiger.sasquatch115@passinbox.com](mailto:tiger.sasquatch115@passinbox.com)
- **Security Policy & Disclosures**: See [SECURITY.md](SECURITY.md)

---

## 📜 License

This project is licensed under the [MIT License](LICENSE) — see the [LICENSE](LICENSE) file for details.
