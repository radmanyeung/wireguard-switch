# WireGuard Switch v0.4.0

## Highlights
- **Wake & Network-Change Self-Healing**: Detects sleep/wake clock jumps, OS network changes, default-route transitions, and periodic AI IP drift (configurable 5 / 10 / 30 min interval).
- **Mac Prompt-First Repair & Throttled Auto Mode**: Choose **Off**, **Prompt me (recommended)**, or **Auto (wake / network change only, max once per 10 min)** in Settings. Missing routes and new AI CDN IPs apply in one single-prompt batch; stale IPs are retained unless a domain exceeds 24 entries and is no longer resolved.
- **Tunnel Stall & DNS / MagicDNS Integrity Checks**: macOS now pings a verified AI `/32` host route (instead of off-tunnel `1.1.1.1`) and combines consecutive failures with `utun` RX byte inactivity. Windows queries `wg show <tunnel> latest-handshakes` (never `dump`). Non-privileged `scutil --dns` checks detect stale VPN DNS and missing Tailscale MagicDNS without modifying Tailscale.
- **Mid-Session Tailscale Exit Node Alerts**: Flags `Degraded` status and displays a clear warning banner in both Dashboard and Menu Bar if an Exit Node takes over the default route while connected.
- **macOS In-App One-Click Update**: Verifies GitHub Release asset SHA-256 digest, allowlisted HTTPS hosts, bundle ID/version, and `codesign --verify --deep --strict`, safely disconnects active tunnels first, swaps with automatic `.old` rollback, and restarts cleanly. Fails closed to `install-mac.sh` if any check fails.

## Notes
- `state.json` remains Schema v1 compatible (`RollbackCompatibleFromVersion: 0.2.0`).
- Windows retains its existing transactional auto-updater, NordVPN Config Test, close-disconnect verification, and subprocess TCP destination learning.
