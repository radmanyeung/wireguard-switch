WireGuard Switch for macOS (Apple Silicon) — v0.5.0
==================================================

This private-use package contains:

- WireguardSplitTunnel.app
- Start WireGuard Split Tunnel.command
- check-mac-deps.sh
- README-Mac.txt

It does not contain any .conf files. WireGuard configs often contain private keys, so keep them separate and share them only with trusted devices.

Requirements
------------

1. Apple Silicon Mac.
2. Homebrew installed.
3. WireGuard tools and Homebrew Bash:

   brew install wireguard-tools bash

4. A real WireGuard config from your VPN provider or WireGuard server.

Configuration Setup
-------------------

   sudo mkdir -p /opt/homebrew/etc/wireguard
   sudo cp "/path/to/your-vpn.conf" /opt/homebrew/etc/wireguard/
   sudo chown "$USER" /opt/homebrew/etc/wireguard/*.conf
   sudo chmod 600 /opt/homebrew/etc/wireguard/*.conf

Before Opening / First Launch
-----------------------------

   ./check-mac-deps.sh
   xattr -dr com.apple.quarantine WireguardSplitTunnel.app
   open "Start WireGuard Split Tunnel.command"

What's New in v0.5.0
--------------------

1. Multi-Profile Manager & Live Quick Switching:
   - Edit display names, region tags, and favorites in Settings -> VPN Profile
     Manager without copying any .conf contents or private keys.
   - Switch profiles live from the Dashboard or Menu Bar -> Switch VPN Profile
     in a single macOS password prompt.
2. Endpoint Latency Probe & Connect Fastest:
   - Non-privileged ICMP median latency probe across discovered configs.
   - One-click Connect Fastest picks the lowest-latency reachable profile.
3. Network Extension Evaluation:
   - Documents WireGuardKit / NEPacketTunnelProvider requirements and tradeoffs.

What's New in v0.4.0
--------------------

1. Network Stability & Self-Healing:
   - Detects sleep/wake, Wi-Fi/Ethernet switches, and periodic AI IP drift.
   - Choose Off / Prompt me (recommended) / Auto (wake/network change only,
     throttled to once per 10 minutes) in Settings -> Stability & Self-Healing.
   - Repairs missing /32 routes and newly rotated AI IPs in one elevation batch.
2. Tunnel Stall, DNS & Live Exit Node Detection:
   - Pings a verified AI /32 IP through wgst-split and checks utun RX counters.
   - Non-privileged scutil --dns check flags stale VPN DNS or missing MagicDNS.
   - Alerts immediately in Dashboard and Menu Bar if Tailscale Exit Node is
     turned on mid-session.
3. In-App macOS Self-Update:
   - Downloads from GitHub Releases with SHA-256 digest, host allowlist,
     Info.plist, and codesign verification, disconnects cleanly first, and
     rolls back to .old on failure. Falls back to install-mac.sh if needed.

What's New in v0.3.0
--------------------

1. Unified Avalonia Dashboard (shared design with Windows):
   - Single-click AI Split Tunnel connect/disconnect with batched single-prompt
     elevation (wg-quick up + /32 route add in one macOS password prompt).
   - Truthful status verification: Connected is displayed only after tunnel up
     and active AI /32 routes are verified in the routing table.
   - Live lightweight traffic sparkline on Dashboard (zero subprocesses);
     detailed socket/process Monitor runs only when the Monitor tab is open.
2. Independent AI Service Toggles + Batch Apply:
   - Toggle ChatGPT/OpenAI, Claude/Anthropic, Google Gemini (optional
     accounts.google.com), Grok/xAI (excludes x.com), and Perplexity
     independently, plus custom domains with shared-domain reference counting.
   - Toggles made while connected stage cleanly and apply in one batch prompt.
3. macOS Menu Bar Quick Control:
   - Closing the main window hides it to the Menu Bar while keeping AI split
     routing connected (configurable in Settings).
   - Choose Quit & Restore from the Menu Bar (or Cmd+Q) to clean up app-owned
     routes and stop wgst-split without touching Tailscale or MagicDNS.
4. Tailscale Coexistence & Health Checks:
   - Ordinary Tailscale and MagicDNS remain enabled alongside wgst-split.
   - Tailscale Exit Node is detected and cleanly blocked to avoid VPN-over-VPN.
5. Bilingual UI & Safer Advanced Mode:
   - Live Traditional Chinese / English language switching with Light/Dark theme.
   - Full Tunnel (Raw Config) is tucked under Settings -> Advanced & Troubleshooting.
   - GitHub Releases update checker guides upgrades via install-mac.sh.

Notes
-----

- True per-app routing on macOS requires a signed Apple Network Extension
  entitlement; v0.3.0 clearly notes this limitation in Rules.
- This package is osx-arm64 only and self-contained (no .NET SDK required).
